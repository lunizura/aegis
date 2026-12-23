"""Local HTTP server: JSON API + SSE, bound to 127.0.0.1 only.

Local-API protection (other local processes, DNS rebinding, CSRF):
- Host header must be a loopback name, Origin (if sent) must be loopback,
  Sec-Fetch-Site: cross-site is refused
- the UI at ``/`` and ``/static/*`` require the per-run auth token too:
  serving the page (with the token embedded for the JS client) to
  unauthenticated loopback callers would hand the token to any local
  process and make the API check meaningless
- every /api/* request needs the token; state-changing POSTs need it in
  a header (``X-Aegis-Token`` / ``Authorization: Bearer …``) so a
  cross-site form/fetch riding the cookie cannot drive the API.
  GETs also accept the HttpOnly SameSite=Strict cookie set when the UI
  is opened with ``?token=…`` (EventSource cannot set headers).
"""
from __future__ import annotations

import gzip
import json
import mimetypes
import secrets as _secrets
import shutil
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, urlparse

from .config import (configured_secrets, default_config_path, get_provider,
                     load_config, mask_config, merge_masked_keys,
                     save_config, wipe_config)
from .ledger import SpendLedger, default_ledger_path
from .manager import TERMINAL, TaskManager
from .presets import list_presets
from .providers import OpenAICompatibleProvider, ProviderError
from .safety import (AuditLog, SafetyError, confine_path, redact_obj,
                     redact_secrets)
from .sandbox import sandbox_status
from .tools import ToolExecutor

MAX_BODY = 1_000_000
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


class AegisServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, *, workspace, static_dir,
                 config_path=None, session_dir=None, audit_path=None,
                 ledger_path=None,
                 auth_token=None, manager=None,
                 allow_any_workspace: bool = False,
                 ephemeral: bool = False):
        super().__init__(address, handler)
        self.workspace = str(Path(workspace).expanduser().resolve())
        self.static_dir = Path(static_dir).expanduser().resolve() \
            if static_dir else None
        self.config_path = config_path
        self.allow_any_workspace = bool(allow_any_workspace)
        self.ephemeral = bool(ephemeral)
        self.auth_token = auth_token or _secrets.token_urlsafe(24)
        self.manager = manager or TaskManager(
            config_path=config_path, session_dir=session_dir,
            audit_path=audit_path, ledger_path=ledger_path,
            ephemeral=self.ephemeral)
        self.manager.load_persisted_sessions()
        self.session_dir = self.manager.session_dir
        # mtime-validated caches: static bodies (plain + gzipped) and
        # the configured-secrets list used to redact every JSON reply.
        self._static_cache: dict = {}
        self._secrets_cache: tuple | None = None
        self._cache_lock = threading.Lock()
        self._conn_semaphore = threading.BoundedSemaphore(64)

    def server_close(self):
        try:
            self.manager.close_all()
        finally:
            super().server_close()

    def process_request(self, request, client_address):
        # Bound handler threads: a local process opening thousands of
        # connections must not exhaust memory/threads.
        if not self._conn_semaphore.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._conn_semaphore.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_semaphore.release()


def make_server(port: int = 8765, workspace: str = ".", static_dir=None,
                config_path=None, session_dir=None, audit_path=None,
                ledger_path=None,
                auth_token=None, manager=None,
                allow_any_workspace: bool = False,
                ephemeral: bool = False) -> AegisServer:
    if static_dir is None:
        # PyInstaller bundle, <repo>/static next to aegis, or installed data_files.
        meipass = getattr(sys, "_MEIPASS", None)
        candidate = (Path(meipass) / "static") if meipass \
            else (Path(__file__).resolve().parent.parent / "static")
        if not candidate.is_dir():
            candidate = Path(__file__).resolve().parent.parent / "static"
        if not candidate.is_dir():
            installed = Path(sys.prefix) / "share" / "aegis" / "static"
            if installed.is_dir():
                candidate = installed
        static_dir = candidate
    return AegisServer(("127.0.0.1", port), _Handler, workspace=workspace,
                       static_dir=static_dir, config_path=config_path,
                       session_dir=session_dir, audit_path=audit_path,
                       ledger_path=ledger_path,
                       auth_token=auth_token, manager=manager,
                       allow_any_workspace=allow_any_workspace,
                       ephemeral=ephemeral)


class _Handler(BaseHTTPRequestHandler):
    server: AegisServer
    protocol_version = "HTTP/1.1"

    # -- plumbing ----------------------------------------------------------
    def log_message(self, fmt, *args):  # keep tokens out of logs
        msg = redact_secrets(fmt % args, [self.server.auth_token])
        import sys
        sys.stderr.write(f"[aegis] {self.address_string()} {msg}\n")

    def _send(self, status, body: bytes, content_type="application/json",
              extra_headers=None, gzipped: bytes | None = None):
        # gzip text payloads when the client accepts it: index.html is
        # ~118 KB -> ~33 KB, task/file JSON shrinks similarly.  Callers
        # with a cached body pass its pre-gzipped form.
        headers = dict(extra_headers or {})
        if "gzip" in (self.headers.get("Accept-Encoding") or "") \
                and len(body) > 1024:
            body = gzipped if gzipped is not None \
                else gzip.compress(body, 6)
            headers["Content-Encoding"] = "gzip"
            headers["Vary"] = "Accept-Encoding"
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        if content_type.startswith("text/html"):
            # The UI is one inline script/style file; nothing external
            # may load, frame, or be framed.  This is the backstop if
            # model/file content ever reaches the DOM unescaped.
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                "connect-src 'self'; font-src 'self' data:; "
                "object-src 'none'; base-uri 'none'; "
                "form-action 'self'; frame-ancestors 'none'")
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _configured_secrets(self) -> list:
        path = Path(self.server.config_path) if self.server.config_path \
            else default_config_path()
        try:
            mtime_ns = path.stat().st_mtime_ns
        except OSError:
            mtime_ns = None
        with self.server._cache_lock:
            cache = self.server._secrets_cache
            if cache is not None and cache[0] == str(path) \
                    and cache[1] == mtime_ns:
                return cache[2]
        try:
            secrets = configured_secrets(
                load_config(self.server.config_path))
        except Exception:
            secrets = []
        with self.server._cache_lock:
            self.server._secrets_cache = (str(path), mtime_ns, secrets)
        return secrets

    def _json(self, status, obj, extra_headers=None):
        secrets = self._configured_secrets() + [self.server.auth_token]
        body = json.dumps(
            redact_obj(obj, secrets), default=str,
            separators=(",", ":")).encode()
        self._send(status, body, extra_headers=extra_headers)

    def _error(self, status, message):
        self._json(status, {"error": str(message)})

    def _body_json(self) -> dict:
        if self.headers.get("Transfer-Encoding"):
            raise SafetyError("chunked request bodies are not accepted")
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise SafetyError("invalid Content-Length") from None
        # Negative lengths made rfile.read(-n) read to EOF, bypassing
        # the size cap and hanging the handler thread.
        if length < 0 or length > MAX_BODY:
            raise SafetyError("request body too large")
        if not length:
            return {}
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip()
        if ctype and ctype != "application/json":
            raise SafetyError("request body must be application/json")
        self._body_consumed = True
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise SafetyError("request body truncated")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise SafetyError(f"invalid JSON body: {exc}") from exc
        if not isinstance(data, dict):
            raise SafetyError("JSON body must be an object")
        return data

    def _check_host(self) -> bool:
        raw_host = (self.headers.get("Host") or "").strip()
        # Parse properly: userinfo, whitespace, or a non-loopback name
        # (DNS rebinding) all fail closed.
        host = urlparse(f"//{raw_host}").hostname or ""
        if host not in _LOOPBACK or "@" in raw_host \
                or any(ch.isspace() for ch in raw_host):
            self._error(403, "forbidden Host header (loopback only)")
            return False
        origin = self.headers.get("Origin")
        if origin:
            parsed_origin = urlparse(origin)
            if parsed_origin.scheme not in ("http", "https") \
                    or (parsed_origin.hostname or "") not in _LOOPBACK \
                    or parsed_origin.username or parsed_origin.password:
                self._error(403, "forbidden Origin (loopback only)")
                return False
        if (self.headers.get("Sec-Fetch-Site") or "").lower() == "cross-site":
            self._error(403, "cross-site requests are refused")
            return False
        return True

    def _authed(self, query: dict, header_only: bool = False) -> bool:
        token = self.server.auth_token
        supplied = (self.headers.get("X-Aegis-Token")
                    or (self.headers.get("Authorization") or "")
                    .removeprefix("Bearer ").strip())
        if not supplied and not header_only:
            supplied = (query.get("token") or [None])[0]
        if not supplied and not header_only:
            for part in (self.headers.get("Cookie") or "").split(";"):
                name, _, value = part.strip().partition("=")
                if name == "aegis_token":
                    supplied = value
        if not supplied:
            return False
        # compare_digest on str raises for non-ASCII input; compare
        # encoded bytes so a garbage token is a 401, not a 500.
        return _secrets.compare_digest(
            str(supplied).encode("utf-8", "replace"),
            token.encode("utf-8"))

    # -- routing -------------------------------------------------------------
    def setup(self):
        super().setup()
        # Slow-loris guard: no single read/write may stall forever.
        # (SSE heartbeats every 15s keep that connection inside it.)
        self.request.settimeout(30)
        self._body_consumed = False

    def do_GET(self):
        self._route()

    def do_POST(self):
        self._route()


    def _route(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query)
        try:
            if not self._check_host():
                return
            if self.command not in ("GET", "POST", "DELETE"):
                return self._error(405, "method not allowed")
            if path == "/" and self.command == "GET":
                return self._index(query)
            if path.startswith("/static/") and self.command == "GET":
                return self._static(path[len("/static/"):], query)
            if path.startswith("/api/"):
                # State-changing requests (POST/DELETE): header token only,
                # so the cookie alone (CSRF) can never drive them.
                if not self._authed(
                        query, header_only=self.command in ("POST", "DELETE")):
                    return self._error(
                        401, "missing or wrong auth token "
                             "(X-Aegis-Token header)")
                return self._api(path, query)
            return self._error(404, f"not found: {path}")
        except SafetyError as exc:
            return self._error(400, exc)
        except ProviderError as exc:
            return self._error(502, exc)
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception as exc:  # never leak internals to the client
            import sys
            sys.stderr.write("[aegis] internal error: "
                             + redact_secrets(str(exc),
                                              [self.server.auth_token])
                             + "\n")
            return self._error(500, "internal error")
        finally:
            # If an error path never read the request body, the bytes
            # would be parsed as the next request on a keep-alive
            # connection; close instead of desynchronising.
            try:
                unread = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                unread = 1
            if unread and not getattr(self, "_body_consumed", False):
                self.close_connection = True
                self._drain_unread_body(unread)

    def _drain_unread_body(self, unread: int) -> None:
        """Discard a rejected request body before closing.

        Closing with unread bytes in flight resets the connection
        while the client is still sending, so the client dies with
        BrokenPipeError and may never see the error response (seen
        on macOS CI for the oversized-import rejection). Drain what
        was declared, bounded in bytes and time so a trickling or
        lying client cannot hold the handler thread.
        """
        remaining = min(unread, 8 * MAX_BODY)
        try:
            self.request.settimeout(2)
            while remaining > 0:
                chunk = self.rfile.read(min(65_536, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
        except (OSError, ValueError):
            pass

    do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _route

    # -- static / index --------------------------------------------------------
    def _index(self, query):
        # The page embeds the auth token for its JS client, so it is
        # itself authenticated: an unauthenticated loopback caller
        # (any local process, a rebinding site) gets no token.
        if not self._authed(query):
            body = (b"<!doctype html><title>Aegis</title>"
                    b"<h1>Aegis</h1><p>Open the URL printed at startup "
                    b"(it carries the per-run auth token) to use the "
                    b"UI.</p>")
            return self._send(401, body, "text/html; charset=utf-8")
        headers = {}
        # Opening /?token=… once sets a SameSite=Strict HttpOnly cookie
        # so reloads/EventSource can authenticate; the JS client reads
        # the embedded token and strips it from the address bar.
        if (query.get("token") or [None])[0] == self.server.auth_token:
            headers["Set-Cookie"] = (
                f"aegis_token={self.server.auth_token}; Path=/; "
                "SameSite=Strict; HttpOnly")
        index = self.server.static_dir / "index.html" \
            if self.server.static_dir else None
        if index and index.is_file():
            body, gzipped = self._cached_body(
                index, replace=(b"__AEGIS_TOKEN__",
                                self.server.auth_token.encode()))
            return self._send(200, body, "text/html; charset=utf-8",
                              headers, gzipped=gzipped)
        body = (b"<!doctype html><title>Aegis</title>"
                b"<h1>Aegis backend is running</h1>"
                b"<p>Frontend (static/index.html) is not built yet. "
                b"The JSON API is under /api/ and needs the "
                b"X-Aegis-Token header printed at startup.</p>")
        return self._send(200, body, "text/html; charset=utf-8", headers)

    def _cached_body(self, target: Path, replace=None):
        """File body + gzipped form, cached until mtime/size changes."""
        stat = target.stat()
        key = (str(target), replace[1] if replace else None)
        with self.server._cache_lock:
            cached = self.server._static_cache.get(key)
            if cached is not None and cached[0] == stat.st_mtime_ns \
                    and cached[1] == stat.st_size:
                return cached[2], cached[3]
        body = target.read_bytes()
        if replace:
            body = body.replace(replace[0], replace[1])
        gzipped = gzip.compress(body, 6) if len(body) > 1024 else None
        with self.server._cache_lock:
            self.server._static_cache[key] = (stat.st_mtime_ns, stat.st_size,
                                              body, gzipped)
        return body, gzipped

    def _static(self, rel: str, query: dict):
        if not self.server.static_dir:
            return self._error(404, "no static dir")
        try:
            target = confine_path(self.server.static_dir, rel)
        except SafetyError:
            return self._error(403, "path escapes static dir")
        if not self._authed(query):
            return self._error(401, "missing or wrong auth token")
        if not target.is_file():
            return self._error(404, f"not found: {rel}")
        ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        body, gzipped = self._cached_body(target)
        headers = {}
        if ctype in ("text/html", "image/svg+xml"):
            # Static HTML/SVG must never run script in the UI origin.
            headers["Content-Security-Policy"] = "sandbox"
        self._send(200, body, ctype, headers, gzipped=gzipped)

    @staticmethod
    def _int_query(query: dict, name: str, default: int,
                   low: int, high: int) -> int:
        try:
            value = int((query.get(name) or [str(default)])[0])
        except (TypeError, ValueError):
            return default
        return max(low, min(value, high))

    def _task_workspace(self, requested: Optional[str]) -> str:
        ws = (requested or "").strip() or self.server.workspace
        resolved = Path(ws).expanduser().resolve()
        if not self.server.allow_any_workspace:
            base = Path(self.server.workspace)
            if resolved != base and base not in resolved.parents:
                raise SafetyError(
                    "task workspace must be inside the server workspace")
        return str(resolved)

    # -- API -------------------------------------------------------------------
    def _api(self, path: str, query: dict):
        method = self.command
        manager = self.server.manager
        parts = [p for p in path.split("/") if p]  # ['api', ...]

        if path == "/api/config":
            if method == "GET":
                cfg_out = mask_config(load_config(self.server.config_path))
                cfg_out["workspace"] = self.server.workspace
                return self._json(200, cfg_out)
            if method == "POST":
                existing = load_config(self.server.config_path)
                merged = merge_masked_keys(self._body_json(), existing)
                saved = save_config(merged, self.server.config_path)
                manager.config = None  # force reload on next task
                manager.invalidate_config_cache()
                with self.server._cache_lock:
                    self.server._secrets_cache = None
                cfg_out = mask_config(saved)
                cfg_out["workspace"] = self.server.workspace
                return self._json(200, cfg_out)

        if path == "/api/presets" and method == "GET":
            cfg = load_config(self.server.config_path)
            return self._json(200, {
                "presets": list_presets(overrides=cfg.get("preset_prompts"))})

        if path == "/api/models" and method == "GET":
            if (query.get("demo") or [""])[0] in ("1", "true"):
                from .mock import MockProvider
                return self._json(200, {"models": MockProvider().list_models()})
            cfg = load_config(self.server.config_path)
            provider = get_provider(cfg, (query.get("provider") or [None])[0])
            if not provider:
                return self._error(400, "no provider configured")
            client = OpenAICompatibleProvider(provider)
            return self._json(200, {"provider": provider["name"],
                                    "models": client.list_models()})

        if path == "/api/canary" and method == "POST":
            body = self._body_json()
            if body.get("demo"):
                from .mock import MockProvider
                return self._json(200, MockProvider().canary_probe())
            cfg = load_config(self.server.config_path)
            provider = get_provider(cfg, body.get("provider"))
            if not provider:
                return self._error(400, "no provider configured")
            # A canary probe is a real (paid) model call: same global/
            # daily caps as agent tasks, checked before and recorded.
            ledger = SpendLedger.from_config(cfg, manager.ledger_path)
            ledger.check_before_call()
            audit = manager.make_audit_log(configured_secrets(cfg))
            report = OpenAICompatibleProvider(
                provider, audit=audit).canary_probe()
            ledger.record(
                report.get("usage"), provider.get("input_rate"),
                provider.get("output_rate"),
                model=report.get("configured_model") or provider.get("model"),
                provider=provider.get("name"), task_id="canary")
            return self._json(200, report)

        if path == "/api/tasks":
            if method == "GET":
                return self._json(200, {"tasks": manager.list_tasks(),
                                        "inbox": manager.inbox[-50:]})
            if method == "POST":
                body = self._body_json()
                ws = self._task_workspace(body.get("workspace"))
                task = manager.create_task(
                    prompt=body.get("prompt") or body.get("task") or "",
                    workspace=ws,
                    mode=body.get("mode"),
                    provider_name=body.get("provider"),
                    demo=bool(body.get("demo")),
                    max_steps=body.get("max_steps"),
                    model_override=body.get("model_override")
                    or body.get("model"),
                    whitelist=body.get("whitelist"),
                    preset=body.get("preset"),
                    system_prompt=body.get("system_prompt"))
                return self._json(201, task)

        if path == "/api/demo" and method == "POST":
            body = self._body_json()
            ws = self._task_workspace(body.get("workspace"))
            task = manager.create_task(
                prompt=body.get("prompt") or "Demo task: create and edit demo.txt",
                workspace=ws,
                mode=body.get("mode") or "full-auto", demo=True)
            return self._json(201, task)

        if len(parts) >= 3 and parts[1] == "tasks":
            task_id = parts[2]
            if len(parts) == 3 and method == "GET":
                task = manager.get_task(task_id)
                return self._json(200, task) if task else \
                    self._error(404, f"unknown task: {task_id}")
            if len(parts) == 3 and method == "DELETE":
                return self._json(200, manager.delete_task(task_id))
            if len(parts) == 4 and parts[3] == "events" and method == "GET":
                return self._events(task_id, query)
            if len(parts) == 4 and parts[3] == "approve" and method == "POST":
                body = self._body_json()
                if "approved" not in body:
                    return self._error(400, "body must include {approved: bool}")
                return self._json(200, manager.approve(
                    task_id, bool(body["approved"]), body.get("request_id")))
            if len(parts) == 4 and parts[3] == "cancel" and method == "POST":
                return self._json(200, manager.cancel_task(task_id))
            if len(parts) == 4 and parts[3] == "compact" and method == "POST":
                body = self._body_json()
                return self._json(200, manager.compact_task(
                    task_id, focus=body.get("focus"),
                    keep_recent=body.get("keep_recent")))
            if len(parts) == 4 and parts[3] == "message" and method == "POST":
                body = self._body_json()
                return self._json(200, manager.send_message(
                    task_id, body.get("message") or ""))
            if len(parts) == 4 and parts[3] == "export" and method == "GET":
                if not manager.get_task(task_id):
                    return self._error(404, f"unknown task: {task_id}")
                from .sessions import export_from_manager
                include_audit = (query.get("include_audit")
                                 or [""])[0] in ("1", "true")
                doc = export_from_manager(
                    manager, task_id, include_audit=include_audit,
                    secrets=configured_secrets(
                        load_config(self.server.config_path))
                    + [self.server.auth_token])
                return self._json(200, doc, extra_headers={
                    "Content-Disposition":
                        f'attachment; filename="aegis-session-{task_id}.json"'})

        if path == "/api/sessions/import" and method == "POST":
            from .sessions import import_into_manager
            task = import_into_manager(manager, self._body_json(),
                                       workspace=self.server.workspace)
            return self._json(201, task)

        if path == "/api/evals" and method == "GET":
            from .evals import CATEGORIES, SUITE_NAME, SUITE_VERSION, list_cases
            return self._json(200, {"suite": SUITE_NAME,
                                    "version": SUITE_VERSION,
                                    "categories": list(CATEGORIES),
                                    "cases": list_cases()})

        if path == "/api/evals/run" and method == "POST":
            from .evals import run_evals
            body = self._body_json()
            only = body.get("only")
            if only is not None and not isinstance(only, list):
                return self._error(400, "only must be a list of case ids "
                                        "or categories")
            return self._json(200, run_evals(only=only or None))

        if path in ("/api/files", "/api/file", "/api/diff") and method == "GET":
            root = (query.get("root") or [self.server.workspace])[0]
            # The file browser is confined to the server workspace or a
            # workspace a task was actually created for; an arbitrary
            # root= would turn the token into a whole-filesystem read.
            root_path = Path(root).expanduser().resolve()
            allowed = [Path(self.server.workspace)]
            task_workspaces = getattr(manager, "task_workspaces", None)
            if task_workspaces:
                allowed += [Path(w).expanduser().resolve()
                            for w in task_workspaces()]
            if not any(root_path == base or base in root_path.parents
                       for base in allowed):
                return self._error(
                    403, "root is outside the server/task workspaces")
            root = str(root_path)
            executor = ToolExecutor(root)
            if path == "/api/files":
                rel = (query.get("path") or ["."])[0]
                limit = (query.get("limit") or [None])[0]
                offset = self._int_query(query, "offset", 0, 0, 1_000_000)
                entries, total = executor.list_entries_paged(
                    rel, limit=(self._int_query(query, "limit", 0, 0, 100_000)
                                if limit is not None else None),
                    offset=offset)
                return self._json(200, {"root": root, "path": rel,
                                        "entries": entries, "total": total,
                                        "offset": offset,
                                        "truncated": offset + len(entries)
                                                     < total})
            if path == "/api/file":
                rel = (query.get("path") or [""])[0]
                if not rel:
                    return self._error(400, "path query parameter is required")
                return self._json(200, {"root": root, "path": rel,
                                        "content": executor.read_file(rel)})
            return self._json(200, {"root": root,
                                    "status": executor.git_status(),
                                    "diff": executor.git_diff(
                                        (query.get("path") or [None])[0])})

        if path == "/api/checkpoints" and method == "GET":
            task_id = (query.get("task_id") or [""])[0]
            if not task_id:
                return self._error(400, "task_id query parameter is required")
            return self._json(200, {"task_id": task_id,
                                    "checkpoints": manager.checkpoints(task_id)})

        if path == "/api/undo" and method == "POST":
            body = self._body_json()
            if not body.get("task_id"):
                return self._error(400, "task_id is required")
            return self._json(200, manager.undo(
                body["task_id"], body.get("checkpoint_id")))

        if path == "/api/sandbox" and method == "GET":
            cfg = manager._config()
            return self._json(200, sandbox_status(
                cfg.get("sandbox") or "auto",
                bool(cfg.get("sandbox_network")),
                workspace=self.server.workspace))

        if path == "/api/usage" and method == "GET":
            limit = self._int_query(query, "limit", 50, 1, 1000)
            return self._json(200, manager.usage_status(limit))

        if path == "/api/audit" and method == "GET":
            limit = self._int_query(query, "limit", 100, 1, 1000)
            return self._json(200, {"events": manager.audit_tail(limit)})

        if path == "/api/audit/verify" and method == "GET":
            return self._json(200, manager.verify_audit())

        if path == "/api/wipe" and method == "POST":
            body = self._body_json()
            if body.get("confirm") is not True:
                return self._error(400, "wipe requires {confirm: true}")
            wiped = {"config": wipe_config(self.server.config_path)}
            if body.get("sessions"):
                session_dir = Path(self.server.session_dir).resolve()
                # Never rmtree a misconfigured root/home directory.
                if session_dir.parent == session_dir \
                        or session_dir == Path.home().resolve() \
                        or len(session_dir.parts) < 3:
                    return self._error(
                        400, "refusing to wipe suspicious session dir")
                manager.close_all()
                with manager._lock:
                    manager._tasks.clear()
                    manager.inbox.clear()
                shutil.rmtree(session_dir, ignore_errors=True)
                wiped["sessions"] = True
            if body.get("audit"):
                Path(manager.audit_path).unlink(missing_ok=True)
                wiped["audit"] = True
            if body.get("ledger"):
                lpath = Path(manager.ledger_path) if manager.ledger_path \
                    else default_ledger_path()
                lpath.unlink(missing_ok=True)
                wiped["ledger"] = True
            manager.config = None
            manager.invalidate_config_cache()
            with self.server._cache_lock:
                self.server._secrets_cache = None
            return self._json(200, {"wiped": wiped})

        return self._error(404, f"not found: {method} {path}")

    def _events(self, task_id: str, query: dict):
        manager = self.server.manager
        if not manager.get_task(task_id):
            return self._error(404, f"unknown task: {task_id}")
        since = self._int_query(query, "since", 0, 0, 10_000_000)
        last_id = self.headers.get("Last-Event-ID")
        if last_id and last_id.isdigit():
            since = int(last_id) + 1
        # No Content-Length on a stream: closing the connection is how
        # the client learns a terminal task's replay has ended.
        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        index = since
        secrets = self._configured_secrets() + [self.server.auth_token]
        try:
            self._events_loop(task_id, index, secrets)
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    def _events_loop(self, task_id, index, secrets):
        manager = self.server.manager
        while True:
            # Block on the manager's condition (wakes on each event)
            # instead of polling; timeout drives the heartbeat.
            events, status = manager.wait_events(task_id, since=index,
                                                 timeout=15)
            if events:
                frames = []
                for event in events:
                    # Events are redacted at emit time; redact again
                    # here so a secret can never ride SSE even if a
                    # future event type forgets.
                    payload = json.dumps(
                        redact_obj(event, secrets), default=str,
                        separators=(",", ":"))
                    frames.append(f"id: {index}\ndata: {payload}\n\n")
                    index += 1
                self.wfile.write("".join(frames).encode())
                self.wfile.flush()
            if status in TERMINAL:
                # One last drain, then close so clients/tests can finish.
                events, _ = manager.get_events(task_id, since=index)
                if not events:
                    break
                continue
            if not events:
                self.wfile.write(b": heartbeat\n\n")
                self.wfile.flush()


def serve(port: int = 8765, workspace: str = ".", static_dir=None,
          config_path=None, session_dir=None,
          allow_any_workspace: bool = False,
          open_browser: bool = False) -> None:
    try:
        server = make_server(port=port, workspace=workspace, static_dir=static_dir,
                             config_path=config_path, session_dir=session_dir,
                             allow_any_workspace=allow_any_workspace)
    except OSError:
        if not open_browser or port == 0:
            raise
        # Desktop-shortcut UX: if the default port is busy, fall back to an
        # ephemeral port rather than flashing an error and exiting.
        server = make_server(port=0, workspace=workspace, static_dir=static_dir,
                             config_path=config_path, session_dir=session_dir,
                             allow_any_workspace=allow_any_workspace)
    url = f"http://127.0.0.1:{server.server_address[1]}/?token={server.auth_token}"
    print(f"Aegis listening on {url}", flush=True)
    print(f"Auth token (X-Aegis-Token header): {server.auth_token}", flush=True)
    print(f"Workspace: {server.workspace}  (Ctrl-C to stop)", flush=True)
    if open_browser:
        import webbrowser
        timer = threading.Timer(0.35, webbrowser.open, args=(url,))
        timer.daemon = True
        timer.start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        server.server_close()
