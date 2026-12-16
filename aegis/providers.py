"""OpenAI-compatible provider client (stdlib only).

Hardening for an untrusted reseller endpoint:
- redirects are disabled (a redirect could bounce the API key elsewhere)
- TLS verification is always on; plain HTTP only for localhost
- timeouts on every request; bounded retry/backoff on 429/5xx
- responses are sanity-checked for injected links/ads/emptiness
- a canary probe asks the model to identify itself so model-swapping
  by the reseller is at least visible in the audit log
"""
from __future__ import annotations

import json
import math
import re
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Optional

from .safety import SafetyError, redact_secrets, validate_endpoint


class ProviderError(Exception):
    def __init__(self, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.status = status


class TaskCancelled(SafetyError):
    """Raised when the user cancels an in-flight provider call."""


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict

    def to_message_dict(self) -> dict:
        return {"id": self.id, "type": "function",
                "function": {"name": self.name,
                             "arguments": json.dumps(self.arguments)}}


@dataclass
class ChatResult:
    content: str = ""
    tool_calls: list = field(default_factory=list)   # list[ToolCall]
    usage: dict = field(default_factory=dict)
    finish_reason: Optional[str] = None
    warnings: list = field(default_factory=list)
    raw_model: Optional[str] = None
    model_used: Optional[str] = None     # routing outcome (see below)
    purpose: Optional[str] = None
    input_rate: Optional[float] = None   # $/1M for the model actually used
    output_rate: Optional[float] = None


# --------------------------------------------------------------------------
# Multi-model routing
#
# Purposes: planning / subtask / compaction are cheap-model work;
# execution (and anything unknown) is strong-model work.  A per-task
# override beats both.  Fallbacks, in order, so a half-configured
# provider still works: cheap -> strong -> model; strong -> model ->
# cheap.  Every decision is audit-logged by chat().
# --------------------------------------------------------------------------

CHEAP_PURPOSES = ("planning", "subtask", "compaction")
PURPOSES = CHEAP_PURPOSES + ("execution",)


def resolve_model(model: str = "", cheap_model: str = "",
                  strong_model: str = "", purpose: str = "execution",
                  model_override: Optional[str] = None) -> tuple[str, str]:
    """Return (model_id, reason) for one call.  Pure; unit-testable."""
    if model_override:
        return str(model_override), "per-task override"
    if purpose in CHEAP_PURPOSES:
        if cheap_model:
            return cheap_model, f"{purpose} -> cheap_model"
        if strong_model:
            return strong_model, f"{purpose} -> strong_model (no cheap_model)"
        return model, f"{purpose} -> model (no cheap/strong configured)"
    if strong_model:
        return strong_model, f"{purpose} -> strong_model"
    if model:
        return model, f"{purpose} -> model (no strong_model)"
    return cheap_model, f"{purpose} -> cheap_model (only model configured)"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ProviderError(
            f"endpoint attempted a redirect ({code}) to {newurl!r}; "
            "redirects are disabled", status=code)


def _opener() -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()  # TLS verification ON
    return urllib.request.build_opener(
        _NoRedirect(), urllib.request.HTTPSHandler(context=ctx))


# --------------------------------------------------------------------------
# Response sanity + JSON-text fallback protocol
# --------------------------------------------------------------------------

_AD_PATTERNS = [r"\bsponsored\b", r"\bbuy now\b", r"\blimited offer\b",
                r"crypto\s+(casino|bonus)", r"\btelegram\.me/", r"\bt\.me/"]


MAX_RESPONSE_BYTES = 8_000_000
MAX_CONTENT_CHARS = 2_000_000
MAX_TOOL_CALLS = 20


def check_response_sanity(content: str, has_tool_calls: bool = False) -> list[str]:
    if not isinstance(content, str):
        content = "" if content is None else str(content)
    warnings = []
    if not content and not has_tool_calls:
        warnings.append("empty response from provider")
    urls = re.findall(r"https?://[^\s)\"'<>]+", content or "")
    if urls:
        warnings.append(f"response contains {len(urls)} URL(s): {urls[:3]}")
    for pat in _AD_PATTERNS:
        if re.search(pat, content or "", re.I):
            warnings.append(f"possible injected ad content matching {pat!r}")
    return warnings


def _coerce_tool_call(obj, idx: int) -> Optional[ToolCall]:
    if not isinstance(obj, dict):
        return None
    fn = obj.get("function") if isinstance(obj.get("function"), dict) else {}
    name = obj.get("tool") or obj.get("name") or fn.get("name")
    args = obj.get("arguments", obj.get("args", obj.get("parameters", {})))
    if "arguments" in fn:
        args = fn["arguments"]
    if isinstance(args, str):
        if len(args) > 1_000_000:
            return None
        try:
            args = json.loads(args) if args.strip() else {}
        except json.JSONDecodeError:
            args = {"_raw": args[:10_000]}
    if not name or not isinstance(args, dict):
        return None
    name = str(name)
    # Tool names are identifiers (MCP names may add dots/dashes); a
    # provider returning anything else is not speaking the protocol.
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name):
        return None
    try:
        if len(json.dumps(args, default=str)) > 1_000_000:
            return None
    except (TypeError, ValueError):
        return None
    return ToolCall(id=str(obj.get("id") or f"fallback-{idx}")[:128],
                    name=name, arguments=args)


def parse_fallback_tool_calls(content: str) -> tuple[str, list]:
    """Parse tool calls emitted as JSON text (models without native FC).

    Supported shapes, anywhere in the text:
      ```json {"tool": "read_file", "arguments": {...}} ```
      {"tool_calls": [{"tool": ..., "arguments": {...}}]}
      <tool_call>{"tool": ..., "arguments": {...}}</tool_call>
    Returns (content_with_calls_removed, [ToolCall]).
    """
    if not content or not isinstance(content, str):
        return content, []
    if len(content) > MAX_CONTENT_CHARS:
        return content, []  # do not regex-scan unbounded provider text
    calls: list[ToolCall] = []
    cleaned = content

    def _take(obj, span_text):
        nonlocal cleaned
        items = obj.get("tool_calls") if isinstance(obj, dict) else None
        if isinstance(items, list):
            for item in items[:MAX_TOOL_CALLS]:
                tc = _coerce_tool_call(item, len(calls))
                if tc and len(calls) < MAX_TOOL_CALLS:
                    calls.append(tc)
        else:
            tc = _coerce_tool_call(obj, len(calls))
            if tc:
                calls.append(tc)
        cleaned = cleaned.replace(span_text, "", 1)

    for match in list(re.finditer(r"<tool_call>\s*(\{.*?\})\s*</tool_call>",
                                  content, re.S)):
        try:
            _take(json.loads(match.group(1)), match.group(0))
        except json.JSONDecodeError:
            continue
    decoder = json.JSONDecoder()
    for match in list(re.finditer(r"```(?:json)?\s*", content)):
        start = match.end()
        if start >= len(content) or content[start] != "{":
            continue
        try:
            obj, end = decoder.raw_decode(content, start)
        except json.JSONDecodeError:
            continue
        close = re.match(r"\s*```", content[end:])
        if close and isinstance(obj, dict) and (
                "tool" in obj or "tool_calls" in obj):
            _take(obj, content[match.start():end + close.end()])
    if not calls:
        stripped = content.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                obj = None
            if isinstance(obj, dict) and ("tool" in obj or "tool_calls" in obj):
                _take(obj, content)
    return cleaned.strip(), calls


def _safe_token_count(value) -> int:
    """Provider-reported usage is untrusted: negative/NaN/string counts
    must not rewind or crash the spend meter."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0
    if not math.isfinite(number) or number <= 0:
        return 0
    return min(int(number), 100_000_000)


def normalise_usage(usage: Optional[dict]) -> dict:
    usage = usage if isinstance(usage, dict) else {}
    prompt = _safe_token_count(usage.get("prompt_tokens")
                               or usage.get("input_tokens"))
    completion = _safe_token_count(usage.get("completion_tokens")
                                   or usage.get("output_tokens"))
    total = _safe_token_count(usage.get("total_tokens")) \
        or (prompt + completion)
    return {"prompt_tokens": prompt, "completion_tokens": completion,
            "total_tokens": total}


# --------------------------------------------------------------------------
# Provider
# --------------------------------------------------------------------------

class OpenAICompatibleProvider:
    def __init__(self, provider: dict, timeout: float = 120.0,
                 max_retries: int = 3, audit=None):
        self.name = str(provider.get("name") or "provider")[:100]
        self.base_url = validate_endpoint(provider.get("base_url") or "")
        self.api_key = str(provider.get("api_key") or "").strip()
        if any(ord(ch) <= 0x20 or ord(ch) == 0x7F
               for ch in self.api_key):
            # Would otherwise be a header-injection attempt or a
            # copy/paste accident; refuse rather than send it.
            raise SafetyError(
                "api_key contains whitespace/control characters")
        self.model = str(provider.get("model") or "")[:200]
        self.cheap_model = str(provider.get("cheap_model") or "")[:200]
        self.strong_model = str(provider.get("strong_model") or "")[:200]
        self.input_rate = self._safe_rate(provider.get("input_rate"))
        self.output_rate = self._safe_rate(provider.get("output_rate"))
        # Cheap rates default to the main rates when unset, so the spend
        # meter never silently under-counts a routed call.
        self.cheap_input_rate = self._safe_rate(
            provider.get("cheap_input_rate")) or self.input_rate
        self.cheap_output_rate = self._safe_rate(
            provider.get("cheap_output_rate")) or self.output_rate
        try:
            timeout = float(timeout)
        except (TypeError, ValueError):
            timeout = 120.0
        self.timeout = max(1.0, min(timeout, 600.0)) \
            if math.isfinite(timeout) else 120.0
        try:
            self.max_retries = max(0, min(int(max_retries), 5))
        except (TypeError, ValueError):
            self.max_retries = 3
        self.audit = audit
        self._opener = _opener()
        self._supports_stream_options = True

    @staticmethod
    def _safe_rate(value) -> float:
        try:
            rate = float(value or 0)
        except (TypeError, ValueError):
            return 0.0
        return rate if math.isfinite(rate) and rate > 0 else 0.0

    # -- HTTP plumbing -----------------------------------------------------
    def _url(self, suffix: str) -> str:
        if self.base_url.endswith(suffix):
            return self.base_url
        return self.base_url + suffix

    def _request(self, method: str, suffix: str, payload: Optional[dict] = None,
                 stream: bool = False):
        """Perform request with retry/backoff; returns the open response."""
        data = json.dumps(payload).encode() if payload is not None else None
        last_error: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(self._url(suffix), data=data, method=method)
            req.add_header("Content-Type", "application/json")
            req.add_header("Accept", "text/event-stream" if stream else "application/json")
            if self.api_key:
                req.add_header("Authorization", f"Bearer {self.api_key}")
            try:
                return self._opener.open(req, timeout=self.timeout)
            except urllib.error.HTTPError as exc:
                body = exc.read(4096).decode("utf-8", "replace") if exc.fp else ""
                last_error = ProviderError(
                    redact_secrets(f"provider HTTP {exc.code}: {body[:500]}",
                                   [self.api_key]),
                    status=exc.code)
                # Retrying a POST after a 5xx can double-charge: the
                # reseller may have processed it.  Only 429 (explicitly
                # not processed) is retried for POSTs; GETs are safe.
                retryable = exc.code == 429 or (
                    method == "GET" and exc.code in (500, 502, 503, 504))
                if not retryable or attempt == self.max_retries:
                    raise last_error from exc
                delay = self._retry_delay(exc, attempt)
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_error = ProviderError(
                    redact_secrets(
                        f"provider connection failed: {exc}",
                        [self.api_key]))
                if method != "GET" or attempt == self.max_retries:
                    raise last_error from exc
                delay = min(2 ** attempt, 8)
            if self.audit:
                self.audit.log("provider_retry", provider=self.name,
                               attempt=attempt, delay=delay,
                               error=str(last_error))
            time.sleep(delay)
        raise last_error or ProviderError("provider request failed")

    @staticmethod
    def _retry_delay(exc: urllib.error.HTTPError, attempt: int) -> float:
        retry_after = exc.headers.get("Retry-After") if exc.headers else None
        try:
            delay = float(retry_after)
        except (TypeError, ValueError):
            return min(2 ** attempt, 8)
        if not math.isfinite(delay):
            return min(2 ** attempt, 8)
        # Negative Retry-After would crash time.sleep; clamp both ends.
        return max(0.0, min(delay, 30.0))

    # -- API ---------------------------------------------------------------
    def list_models(self) -> list[dict]:
        with self._request("GET", "/models") as resp:
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ProviderError("provider /models response too large")
        try:
            data = json.loads(raw.decode("utf-8", "replace"))
        except json.JSONDecodeError as exc:
            raise ProviderError(f"provider /models returned non-JSON: {exc}") \
                from exc
        models = data.get("data") if isinstance(data, dict) else data
        out = []
        for m in (models if isinstance(models, list) else [])[:1000]:
            if isinstance(m, dict):
                out.append({"id": str(m.get("id"))[:200]
                            if m.get("id") is not None else None,
                            "owned_by": str(m.get("owned_by"))[:200]
                            if m.get("owned_by") is not None else None})
            elif isinstance(m, str):
                out.append({"id": m[:200], "owned_by": None})
        return out

    def resolve_model(self, purpose: str = "execution",
                      model_override: Optional[str] = None) -> tuple[str, str]:
        return resolve_model(self.model, self.cheap_model,
                             self.strong_model, purpose, model_override)

    def _rates_for(self, model_used: str) -> tuple[float, float]:
        if self.cheap_model and model_used == self.cheap_model \
                and model_used not in (self.model, self.strong_model):
            return self.cheap_input_rate, self.cheap_output_rate
        return self.input_rate, self.output_rate

    def chat(self, messages: list, tools: Optional[list] = None,
             stream: bool = False,
             on_token: Optional[Callable[[str], None]] = None,
             purpose: str = "execution",
             model_override: Optional[str] = None,
             max_tokens: Optional[int] = None,
             cancel_event: Optional[threading.Event] = None) -> ChatResult:
        if cancel_event and cancel_event.is_set():
            raise TaskCancelled("task cancelled")
        model_used, reason = self.resolve_model(purpose, model_override)
        if not model_used:
            raise ProviderError("no model configured for provider "
                                f"{self.name!r}")
        if self.audit:
            self.audit.log("routing_decision", provider=self.name,
                           purpose=purpose, model=model_used, reason=reason,
                           override=bool(model_override))
        payload = {"model": model_used, "messages": messages,
                   "stream": bool(stream)}
        if max_tokens is not None and isinstance(max_tokens, int) \
                and max_tokens > 0:
            payload["max_tokens"] = max_tokens
        if stream and self._supports_stream_options:
            payload["stream_options"] = {"include_usage": True}
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        if stream:
            try:
                result = self._chat_stream(payload, on_token,
                                           cancel_event=cancel_event)
            except ProviderError as exc:
                if exc.status == 400 and "stream_options" in payload:
                    self._supports_stream_options = False
                    payload.pop("stream_options", None)
                    result = self._chat_stream(payload, on_token,
                                               cancel_event=cancel_event)
                else:
                    raise
        else:
            result = self._chat_once(payload)
            if on_token and result.content:
                on_token(result.content)
        if not result.tool_calls and result.content:
            cleaned, fallback = parse_fallback_tool_calls(result.content)
            if fallback:
                result.content = cleaned
                result.tool_calls = fallback
        result.warnings = check_response_sanity(result.content,
                                                bool(result.tool_calls))
        result.model_used = model_used
        result.purpose = purpose
        result.input_rate, result.output_rate = self._rates_for(model_used)
        if self.audit:
            self.audit.log("provider_chat", provider=self.name,
                           model=model_used, purpose=purpose,
                           raw_model=result.raw_model,
                           usage=result.usage,
                           tool_calls=[t.name for t in result.tool_calls],
                           warnings=result.warnings)
        return result

    @staticmethod
    def _content_text(content) -> str:
        """Message content may be a string or a list of parts."""
        if isinstance(content, str):
            return content[:MAX_CONTENT_CHARS]
        if isinstance(content, list):
            parts = []
            for part in content[:100]:
                if isinstance(part, dict) and \
                        isinstance(part.get("text"), str):
                    parts.append(part["text"])
                elif isinstance(part, str):
                    parts.append(part)
            return "".join(parts)[:MAX_CONTENT_CHARS]
        return ""

    def _chat_once(self, payload: dict) -> ChatResult:
        with self._request("POST", "/chat/completions", payload) as resp:
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ProviderError("provider response too large")
        try:
            data = json.loads(raw.decode("utf-8", "replace"))
        except json.JSONDecodeError as exc:
            raise ProviderError(
                f"provider returned non-JSON response: {exc}") from exc
        if not isinstance(data, dict):
            raise ProviderError("provider returned a non-object response")
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices \
                or not isinstance(choices[0], dict):
            raise ProviderError(f"provider returned no choices: "
                                f"{redact_secrets(str(data)[:300], [self.api_key])}")
        message = choices[0].get("message")
        message = message if isinstance(message, dict) else {}
        tool_calls = []
        raw_calls = message.get("tool_calls")
        for i, raw_tc in enumerate(
                (raw_calls if isinstance(raw_calls, list) else [])
                [:MAX_TOOL_CALLS]):
            tc = _coerce_tool_call(raw_tc, i)
            if tc:
                tool_calls.append(tc)
        return ChatResult(content=self._content_text(message.get("content")),
                          tool_calls=tool_calls,
                          usage=normalise_usage(data.get("usage")),
                          finish_reason=choices[0].get("finish_reason")
                          if isinstance(choices[0].get("finish_reason"), str)
                          else None,
                          raw_model=str(data["model"])[:200]
                          if data.get("model") is not None else None)

    def _chat_stream(self, payload: dict,
                     on_token: Optional[Callable[[str], None]],
                     cancel_event: Optional[threading.Event] = None
                     ) -> ChatResult:
        content_parts: list[str] = []
        content_len = 0
        # index -> {id, name, arguments(str fragments)}
        pending: dict[int, dict] = {}
        usage: dict = {}
        finish_reason = None
        raw_model = None
        total_bytes = 0
        deadline = time.monotonic() + max(self.timeout * 4, 300.0)
        with self._request("POST", "/chat/completions", payload, stream=True) as resp:
            while True:
                if cancel_event and cancel_event.is_set():
                    raise TaskCancelled("task cancelled")
                if time.monotonic() > deadline:
                    raise ProviderError("provider stream exceeded time limit")
                raw_line = resp.readline(1_000_001)
                if not raw_line:
                    break
                total_bytes += len(raw_line)
                if total_bytes > MAX_RESPONSE_BYTES * 2:
                    raise ProviderError("provider stream too large")
                line = raw_line.decode("utf-8", "replace").strip()
                if not line or line.startswith(":"):
                    continue
                if not line.startswith("data:"):
                    continue
                data_str = line[5:].strip()
                if data_str == "[DONE]":
                    break
                try:
                    chunk = json.loads(data_str)
                except json.JSONDecodeError:
                    continue
                if not isinstance(chunk, dict):
                    continue
                if chunk.get("model") is not None:
                    raw_model = str(chunk["model"])[:200]
                if isinstance(chunk.get("usage"), dict):
                    part_usage = normalise_usage(chunk["usage"])
                    usage = {
                        "prompt_tokens": (part_usage["prompt_tokens"]
                                          or usage.get("prompt_tokens", 0)),
                        "completion_tokens": (part_usage["completion_tokens"]
                                              or usage.get("completion_tokens", 0)),
                        "total_tokens": (part_usage["total_tokens"]
                                         or usage.get("total_tokens", 0)),
                    }
                    if not usage["total_tokens"]:
                        usage["total_tokens"] = (usage["prompt_tokens"]
                                                 + usage["completion_tokens"])
                choices = chunk.get("choices")
                for choice in (choices if isinstance(choices, list)
                               else [])[:4]:
                    if not isinstance(choice, dict):
                        continue
                    if isinstance(choice.get("finish_reason"), str):
                        finish_reason = choice["finish_reason"]
                    delta = choice.get("delta") or choice.get("message")
                    if not isinstance(delta, dict):
                        continue
                    text = self._content_text(delta.get("content"))
                    if text:
                        if content_len + len(text) > MAX_CONTENT_CHARS:
                            raise ProviderError(
                                "provider streamed content too large")
                        content_len += len(text)
                        content_parts.append(text)
                        if on_token:
                            on_token(text)
                    raw_tcs = delta.get("tool_calls")
                    for raw_tc in (raw_tcs if isinstance(raw_tcs, list)
                                   else [])[:MAX_TOOL_CALLS]:
                        if not isinstance(raw_tc, dict):
                            continue
                        try:
                            idx = int(raw_tc.get("index") or 0)
                        except (TypeError, ValueError):
                            continue
                        if not 0 <= idx < MAX_TOOL_CALLS:
                            continue
                        slot = pending.setdefault(
                            idx, {"id": "", "name": "", "arguments": ""})
                        if raw_tc.get("id"):
                            slot["id"] = str(raw_tc["id"])[:128]
                        fn = raw_tc.get("function")
                        if not isinstance(fn, dict):
                            continue
                        if isinstance(fn.get("name"), str):
                            slot["name"] = (slot["name"]
                                            + fn["name"])[:128]
                        if isinstance(fn.get("arguments"), str):
                            slot["arguments"] += fn["arguments"]
                            if len(slot["arguments"]) > 1_000_000:
                                raise ProviderError(
                                    "provider tool-call arguments too large")
        tool_calls = []
        for idx in sorted(pending):
            slot = pending[idx]
            tc = _coerce_tool_call(
                {"id": slot["id"] or f"call-{idx}", "name": slot["name"],
                 "arguments": slot["arguments"]}, idx)
            if tc and tc.name:
                tool_calls.append(tc)
        return ChatResult(content="".join(content_parts),
                          tool_calls=tool_calls, usage=usage,
                          finish_reason=finish_reason, raw_model=raw_model)

    def canary_probe(self) -> dict:
        """Ask the model to identify itself; compare with configured model."""
        result = self.chat([
            {"role": "system", "content": "Answer with only the model "
                                          "identifier, nothing else."},
            {"role": "user", "content": "What model are you? Reply with "
                                        "your exact model identifier only."},
        ])
        claimed = result.content.strip()
        configured = result.model_used or self.model
        # Exact identifier, or the full identifier as a delimited
        # token in the reply.  (Reverse substring — claimed "x" inside
        # configured "x-model" — matched almost anything.)
        match = bool(claimed) and bool(re.search(
            r"(?<![A-Za-z0-9_.-])" + re.escape(configured)
            + r"(?![A-Za-z0-9_.-])", claimed, re.I))
        report = {"configured_model": configured,
                  "claimed_model": claimed[:200],
                  "response_model_field": result.raw_model,
                  "match": match,
                  "usage": result.usage,
                  "warnings": result.warnings}
        if self.audit:
            self.audit.log("canary_probe", provider=self.name, **report)
        return report


def probe_canary(provider) -> dict:
    if hasattr(provider, "canary_probe"):
        return provider.canary_probe()
    raise SafetyError("provider does not support canary probe")
