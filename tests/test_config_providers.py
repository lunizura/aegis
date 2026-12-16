"""Config storage/permissions/masking and the provider client (offline:
the HTTP opener is replaced with a fake, no network is touched)."""
import io
import json
import os
import stat
import urllib.error

import pytest

from aegis.config import (
    configured_secrets, default_config, get_provider, load_config,
    mask_config, merge_masked_keys, save_config, wipe_config,
)
from aegis.providers import (
    OpenAICompatibleProvider, ProviderError, _NoRedirect,
    check_response_sanity, normalise_usage, parse_fallback_tool_calls,
)
from aegis.safety import SafetyError

FAKE_KEY = "sk-testFAKEkey1234567890abcd"


def sample_config(**overrides):
    cfg = default_config()
    cfg["providers"] = [{
        "name": "relay", "base_url": "https://relay.example.com/v1",
        "api_key": FAKE_KEY, "model": "some-model",
        "input_rate": 1.5, "output_rate": 6.0,
    }]
    cfg["active_provider"] = "relay"
    cfg.update(overrides)
    return cfg


# ---------------------------------------------------------------- config

def test_config_roundtrip(tmp_path):
    path = tmp_path / "cfg" / "config.json"
    saved = save_config(sample_config(), path)
    loaded = load_config(path)
    assert loaded == saved
    assert loaded["providers"][0]["api_key"] == FAKE_KEY
    assert loaded["providers"][0]["model"] == "some-model"


def test_config_file_permissions_0600_and_dir_0700(tmp_path):
    path = tmp_path / "cfg" / "config.json"
    save_config(sample_config(), path)
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(path.parent).st_mode) == 0o700
    assert path.is_file()


def test_config_missing_file_returns_defaults(tmp_path):
    cfg = load_config(tmp_path / "nope.json")
    assert cfg["providers"] == []
    assert cfg["mode"] == "approve-writes"


def test_config_corrupt_file_raises(tmp_path):
    path = tmp_path / "config.json"
    path.write_text("{not json")
    with pytest.raises(SafetyError):
        load_config(path)


def test_config_masked_key_never_served_raw():
    masked = mask_config(sample_config())
    provider = masked["providers"][0]
    assert FAKE_KEY not in json.dumps(masked)
    assert provider["api_key"] != FAKE_KEY
    assert provider["api_key_set"] is True


def test_config_mask_empty_key():
    cfg = sample_config()
    cfg["providers"][0]["api_key"] = ""
    provider = mask_config(cfg)["providers"][0]
    assert provider["api_key"] == ""
    assert provider["api_key_set"] is False


def test_merge_masked_keys_preserves_stored_key():
    existing = sample_config()
    incoming = mask_config(existing)  # what the UI posts back
    merged = merge_masked_keys(incoming, existing)
    assert merged["providers"][0]["api_key"] == FAKE_KEY


def test_merge_masked_keys_accepts_new_key():
    existing = sample_config()
    incoming = sample_config()
    incoming["providers"][0]["api_key"] = "sk-brandNEWkey123456789"
    merged = merge_masked_keys(incoming, existing)
    assert merged["providers"][0]["api_key"] == "sk-brandNEWkey123456789"


def test_config_rejects_http_remote_endpoint(tmp_path):
    cfg = sample_config()
    cfg["providers"][0]["base_url"] = "http://relay.example.com/v1"
    with pytest.raises(SafetyError):
        save_config(cfg, tmp_path / "config.json")


def test_config_allows_http_localhost(tmp_path):
    cfg = sample_config()
    cfg["providers"][0]["base_url"] = "http://localhost:11434/v1"
    saved = save_config(cfg, tmp_path / "config.json")
    assert saved["providers"][0]["base_url"] == "http://localhost:11434/v1"


def test_config_invalid_mode_falls_back_to_default(tmp_path):
    saved = save_config(sample_config(mode="yolo"), tmp_path / "c.json")
    assert saved["mode"] == "approve-writes"


def test_config_max_steps_clamped(tmp_path):
    assert save_config(sample_config(max_steps=9999),
                       tmp_path / "a.json")["max_steps"] == 200
    assert save_config(sample_config(max_steps=-5),
                       tmp_path / "b.json")["max_steps"] == 1


def test_get_provider_active_named_and_fallback():
    cfg = sample_config()
    cfg["providers"].append({"name": "other", "base_url": "https://x.example",
                             "api_key": "k2", "model": "m2",
                             "input_rate": 0, "output_rate": 0})
    assert get_provider(cfg)["name"] == "relay"
    assert get_provider(cfg, "other")["model"] == "m2"
    assert get_provider(default_config()) is None


def test_configured_secrets_lists_keys():
    assert configured_secrets(sample_config()) == [FAKE_KEY]
    assert configured_secrets(default_config()) == []


def test_wipe_config(tmp_path):
    path = tmp_path / "config.json"
    save_config(sample_config(), path)
    assert wipe_config(path) is True
    assert not path.exists()
    assert wipe_config(path) is False


# ---------------------------------------------------------------- provider fakes

class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class FakeOpener:
    """Captures requests; replies with queued JSON payloads or errors."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.requests = []

    def open(self, req, timeout=None):
        self.requests.append(req)
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        body = reply if isinstance(reply, bytes) else json.dumps(reply).encode()
        return FakeResponse(body)


def make_provider(replies, **overrides):
    cfg = {"name": "relay", "base_url": "https://relay.example.com/v1",
           "api_key": FAKE_KEY, "model": "some-model",
           "input_rate": 1.0, "output_rate": 2.0}
    cfg.update(overrides)
    provider = OpenAICompatibleProvider(cfg, max_retries=overrides.pop(
        "max_retries", 0) if "max_retries" in overrides else 0)
    provider._opener = FakeOpener(replies)
    return provider


def chat_reply(content="hello", tool_calls=None, model="some-model",
               usage=None):
    message = {"role": "assistant", "content": content}
    if tool_calls is not None:
        message["tool_calls"] = tool_calls
    return {"model": model,
            "choices": [{"message": message, "finish_reason": "stop"}],
            "usage": usage or {"prompt_tokens": 11, "completion_tokens": 7,
                               "total_tokens": 18}}


# ---------------------------------------------------------------- provider client

def test_provider_rejects_http_remote():
    with pytest.raises(SafetyError):
        OpenAICompatibleProvider({"base_url": "http://relay.example.com/v1",
                                  "api_key": "k", "model": "m"})


def test_provider_allows_http_localhost():
    provider = OpenAICompatibleProvider(
        {"base_url": "http://127.0.0.1:11434/v1", "api_key": "", "model": "m"})
    assert provider.base_url == "http://127.0.0.1:11434/v1"


def test_provider_request_formatting():
    provider = make_provider([chat_reply()])
    tools = [{"type": "function", "function": {"name": "read_file"}}]
    result = provider.chat([{"role": "user", "content": "hi"}], tools=tools)
    req = provider._opener.requests[0]
    assert req.full_url == "https://relay.example.com/v1/chat/completions"
    assert req.get_method() == "POST"
    assert req.get_header("Authorization") == f"Bearer {FAKE_KEY}"
    payload = json.loads(req.data.decode())
    assert payload["model"] == "some-model"
    assert payload["messages"] == [{"role": "user", "content": "hi"}]
    assert payload["tools"] == tools
    assert payload["tool_choice"] == "auto"
    assert result.content == "hello"
    assert result.usage == {"prompt_tokens": 11, "completion_tokens": 7,
                            "total_tokens": 18}
    assert result.raw_model == "some-model"


def test_provider_native_tool_calls_parsed():
    provider = make_provider([chat_reply(content="", tool_calls=[{
        "id": "call-1", "type": "function",
        "function": {"name": "read_file",
                     "arguments": json.dumps({"path": "a.py"})}}])])
    result = provider.chat([{"role": "user", "content": "read"}])
    assert len(result.tool_calls) == 1
    assert result.tool_calls[0].name == "read_file"
    assert result.tool_calls[0].arguments == {"path": "a.py"}
    assert result.tool_calls[0].id == "call-1"


def test_provider_json_fallback_tool_calls_in_content():
    content = ('Working on it.\n```json\n'
               '{"tool": "write_file", "arguments": '
               '{"path": "x.txt", "content": "hi"}}\n```')
    provider = make_provider([chat_reply(content=content)])
    result = provider.chat([{"role": "user", "content": "write"}])
    assert [t.name for t in result.tool_calls] == ["write_file"]
    assert result.tool_calls[0].arguments["path"] == "x.txt"
    assert "write_file" not in result.content


def test_provider_no_model_raises():
    provider = make_provider([], model="")
    with pytest.raises(ProviderError):
        provider.chat([{"role": "user", "content": "hi"}])


def test_provider_http_error_redacts_key():
    error = urllib.error.HTTPError(
        "https://relay.example.com/v1/chat/completions", 400, "Bad", {},
        io.BytesIO(f"bad key {FAKE_KEY}".encode()))
    provider = make_provider([error])
    with pytest.raises(ProviderError) as excinfo:
        provider.chat([{"role": "user", "content": "hi"}])
    assert excinfo.value.status == 400
    assert "FAKEkey" not in str(excinfo.value)


def test_provider_retries_on_429(monkeypatch):
    monkeypatch.setattr("aegis.providers.time.sleep", lambda s: None)
    error = urllib.error.HTTPError(
        "https://relay.example.com/v1/chat/completions", 429, "Slow", {},
        io.BytesIO(b"rate limited"))
    provider = make_provider([error, chat_reply(content="after retry")])
    provider.max_retries = 2
    result = provider.chat([{"role": "user", "content": "hi"}])
    assert result.content == "after retry"
    assert len(provider._opener.requests) == 2


def test_provider_no_choices_raises():
    provider = make_provider([{"choices": []}])
    with pytest.raises(ProviderError):
        provider.chat([{"role": "user", "content": "hi"}])


def test_provider_list_models():
    provider = make_provider([{"data": [{"id": "m1", "owned_by": "x"},
                                        {"id": "m2"}, "m3"]}])
    models = provider.list_models()
    assert [m["id"] for m in models] == ["m1", "m2", "m3"]
    assert provider._opener.requests[0].full_url.endswith("/v1/models")


def test_redirect_handler_blocks_redirects():
    handler = _NoRedirect()
    with pytest.raises(ProviderError) as excinfo:
        handler.redirect_request(None, None, 302, "Found", {},
                                 "https://evil.example/steal")
    assert excinfo.value.status == 302
    assert "redirect" in str(excinfo.value)


def test_canary_match():
    provider = make_provider([chat_reply(content="some-model")])
    report = provider.canary_probe()
    assert report["match"] is True
    assert report["configured_model"] == "some-model"
    assert report["claimed_model"] == "some-model"


def test_canary_mismatch_flags_model_swap():
    provider = make_provider([chat_reply(content="cheap-mini-1",
                                         model="cheap-mini-1")])
    report = provider.canary_probe()
    assert report["match"] is False
    assert report["claimed_model"] == "cheap-mini-1"
    assert report["response_model_field"] == "cheap-mini-1"


# ---------------------------------------------------------------- sanity + fallback parsing

def test_sanity_empty_response():
    assert check_response_sanity("") == ["empty response from provider"]
    assert check_response_sanity("", has_tool_calls=True) == []


def test_sanity_flags_urls_and_ads():
    warnings = check_response_sanity(
        "Sponsored: buy now at https://spam.example/deal or t.me/spam")
    assert any("URL" in w for w in warnings)
    assert any("ad" in w for w in warnings)


def test_sanity_clean_response():
    assert check_response_sanity("Here is the fixed function.") == []


@pytest.mark.parametrize("content,expected", [
    ('```json\n{"tool": "read_file", "arguments": {"path": "a"}}\n```',
     ["read_file"]),
    ('<tool_call>{"tool": "run_shell", "arguments": '
     '{"command": "ls"}}</tool_call>', ["run_shell"]),
    ('{"tool": "list_dir", "arguments": {}}', ["list_dir"]),
    ('{"tool_calls": [{"tool": "read_file", "arguments": {"path": "a"}},'
     ' {"tool": "list_dir", "arguments": {}}]}',
     ["read_file", "list_dir"]),
    ('```json\n{"tool_calls": [{"name": "search_code", '
     '"arguments": {"query": "x"}}]}\n```', ["search_code"]),
])
def test_parse_fallback_shapes(content, expected):
    cleaned, calls = parse_fallback_tool_calls(content)
    assert [c.name for c in calls] == expected


@pytest.mark.parametrize("content", [
    "Just a normal answer, no tools.",
    '```json\n{"unrelated": true}\n```',
    '```json\n{not valid json}\n```',
    "",
])
def test_parse_fallback_no_calls(content):
    _, calls = parse_fallback_tool_calls(content)
    assert calls == []


def test_normalise_usage_variants():
    assert normalise_usage({"input_tokens": 5, "output_tokens": 3}) == \
        {"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8}
    assert normalise_usage(None) == {"prompt_tokens": 0,
                                     "completion_tokens": 0, "total_tokens": 0}
