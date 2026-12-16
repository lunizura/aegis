"""Context management, MCP client, and multi-model routing (v0.2).

Offline: the MCP server is a fake stdio script written to tmp_path, the
provider HTTP opener is faked, and agent tests use scripted providers.
"""
import io
import json
import os
import sys
import time

import pytest

from aegis.agent import AgentRunner
from aegis.config import (default_config, load_config, mask_config,
                          merge_masked_keys, save_config)
from aegis.context import (ContextBudget, RepoMapCache, TokenEstimator,
                           build_repo_map, compact_messages,
                           estimate_messages_tokens, estimate_tokens,
                           expand_file_mentions, extractive_summary,
                           find_file_mentions)
from aegis.mcp import (McpClient, McpError, McpManager, tool_public_name,
                       validate_server_config)
from aegis.providers import (ChatResult, OpenAICompatibleProvider, ToolCall,
                             resolve_model)
from aegis.safety import AuditLog, SafetyError

# --------------------------------------------------------------------------
# Token estimation + budget
# --------------------------------------------------------------------------

def test_estimate_tokens_prose_roughly_quarter_chars():
    text = "the quick brown fox jumps over the lazy dog " * 10
    est = estimate_tokens(text)
    assert 0.15 * len(text) < est < 0.4 * len(text)


def test_estimate_tokens_empty_and_none():
    assert estimate_tokens("") == 0
    assert estimate_tokens(None) == 0
    assert estimate_tokens("x") >= 1


def test_estimate_tokens_code_denser_than_prose():
    code = "def f(x):\n    return {a: [1,2,3] for a in x if a>0}\n" * 5
    prose = "this is a simple sentence with ordinary words in it " * 5
    assert estimate_tokens(code) / len(code) > \
        estimate_tokens(prose) / len(prose)


def test_estimate_tokens_cjk_counts_more():
    assert estimate_tokens("你好世界这是一个测试") >= 8


def test_estimate_messages_includes_tool_calls():
    plain = [{"role": "user", "content": "hi"}]
    with_tools = [{"role": "assistant", "content": None, "tool_calls": [
        {"id": "1", "type": "function",
         "function": {"name": "read_file",
                      "arguments": '{"path": "a.py"}'}}]}]
    assert estimate_messages_tokens(with_tools) > \
        estimate_messages_tokens(plain)


def test_estimator_calibrates_toward_actual():
    est = TokenEstimator()
    for _ in range(6):
        est.observe(100, 150)
    assert 1.2 < est.factor <= 1.5
    assert est.estimate_text("word " * 100) > estimate_tokens("word " * 100)


def test_estimator_factor_clamped_against_bogus_usage():
    est = TokenEstimator()
    for _ in range(20):
        est.observe(10, 100_000)
    assert est.factor <= 2.0
    est2 = TokenEstimator()
    for _ in range(20):
        est2.observe(100_000, 1)
    assert est2.factor >= 0.5


def test_context_budget_trigger_and_clamps():
    budget = ContextBudget(max_tokens=10_000, compaction_threshold=0.8,
                           keep_recent_messages=6)
    assert budget.trigger_tokens == 8_000
    assert budget.needs_compaction(8_000)
    assert not budget.needs_compaction(7_999)
    assert ContextBudget(max_tokens=1).max_tokens >= 1_000
    assert ContextBudget(compaction_threshold=5).compaction_threshold <= 0.99
    snap = budget.snapshot(5_000)
    assert snap["fraction_used"] == 0.5


# --------------------------------------------------------------------------
# Compaction
# --------------------------------------------------------------------------

def long_history(turns=10):
    msgs = [{"role": "system", "content": "sys"},
            {"role": "user", "content": "Build the parser in src/parser.py. "
                                        "We decided to use recursive descent."}]
    for i in range(turns):
        msgs.append({"role": "assistant",
                     "content": f"Working on step {i}. " + "detail " * 60,
                     "tool_calls": [{"id": f"c{i}", "type": "function",
                                     "function": {
                                         "name": "edit_file",
                                         "arguments": json.dumps(
                                             {"path": "src/parser.py"})}}]})
        msgs.append({"role": "tool", "tool_call_id": f"c{i}",
                     "name": "edit_file", "content": "ok " + "x" * 400})
        msgs.append({"role": "user", "content": f"continue {i}"})
    return msgs


def test_compaction_extractive_preserves_task_decisions_files_todos():
    msgs = long_history()
    budget = ContextBudget(max_tokens=2_000, compaction_threshold=0.5,
                           keep_recent_messages=4)
    result = compact_messages(
        msgs, budget=budget,
        todos=[{"text": "write tests", "status": "pending"}])
    assert result.method == "extractive"
    assert result.dropped_messages > 0
    assert result.after_tokens < result.before_tokens
    note = result.messages[1]["content"]
    assert "COMPACTION NOTE" in note
    assert "Build the parser" in note
    assert "recursive descent" in note
    assert "src/parser.py" in note
    assert "write tests" in note
    # Recent turns verbatim, system first, note is user-role (not system).
    assert result.messages[0]["role"] == "system"
    assert result.messages[1]["role"] == "user"
    assert result.messages[-1]["content"] == "continue 9"


def test_compaction_not_triggered_under_budget():
    msgs = [{"role": "system", "content": "s"},
            {"role": "user", "content": "hi"}]
    result = compact_messages(msgs, budget=ContextBudget(max_tokens=100_000))
    assert result.method == "none"
    assert result.messages == msgs


def test_compaction_model_summarizer_used_and_files_kept():
    msgs = long_history()
    budget = ContextBudget(max_tokens=2_000, compaction_threshold=0.5,
                           keep_recent_messages=4)
    seen = {}

    def summarizer(older, skeleton):
        seen["older"] = len(older)
        return "Model summary: parser work in progress."

    result = compact_messages(msgs, budget=budget, summarizer=summarizer)
    assert result.method == "model"
    assert seen["older"] > 0
    assert "Model summary" in result.messages[1]["content"]
    assert "src/parser.py" in result.messages[1]["content"]  # skeleton kept


def test_compaction_summarizer_failure_falls_back_extractive():
    msgs = long_history()
    budget = ContextBudget(max_tokens=2_000, compaction_threshold=0.5,
                           keep_recent_messages=4)

    def boom(older, skeleton):
        raise RuntimeError("relay down")

    result = compact_messages(msgs, budget=budget, summarizer=boom)
    assert result.method == "extractive"
    assert result.after_tokens < result.before_tokens


def test_compaction_never_orphans_tool_results():
    msgs = long_history()
    for keep in range(2, 10):
        budget = ContextBudget(max_tokens=2_000, compaction_threshold=0.5,
                               keep_recent_messages=keep)
        result = compact_messages(msgs, budget=budget, force=True)
        if result.method == "none":
            continue
        tail = result.messages[2:]
        assert not tail or tail[0]["role"] != "tool", keep
        # Every kept tool result has its assistant call kept too.
        call_ids = {tc["id"] for m in result.messages
                    for tc in m.get("tool_calls") or []}
        for m in result.messages:
            if m.get("role") == "tool":
                assert m["tool_call_id"] in call_ids


def test_extractive_summary_caps_size():
    note = extractive_summary(long_history(50), max_chars=1_000)
    assert len(note) <= 1_100


# --------------------------------------------------------------------------
# Repo map
# --------------------------------------------------------------------------

def make_repo(ws):
    (ws / "main.py").write_text("def main():\n    pass\n\nclass App:\n    pass\n")
    (ws / "util.js").write_text(
        "export function helper() {}\nexport class Widget {}\n"
        "export const go = () => 1;\n")
    (ws / "types.ts").write_text("export interface User { id: number }\n"
                                 "export function load() {}\n")
    (ws / "server.go").write_text("package main\nfunc Serve() {}\n"
                                  "type Config struct {}\n")
    (ws / "lib.rs").write_text("pub fn run() {}\npub struct Engine;\n")
    (ws / "README.md").write_text("# hi\n")
    (ws / ".env").write_text("SECRET=1\n")
    (ws / "node_modules").mkdir()
    (ws / "node_modules" / "junk.js").write_text("function junk() {}\n")
    deep = ws / "a" / "b" / "c"
    deep.mkdir(parents=True)
    (deep / "deep.py").write_text("def buried():\n    pass\n")


def test_repo_map_symbols_all_languages_and_skips(ws):
    make_repo(ws)
    repo_map = build_repo_map(ws)
    text = repo_map.text
    assert "REPO MAP" in text
    for symbol in ("main", "App", "helper", "Widget", "User", "load",
                   "Serve", "Config", "run", "Engine", "buried"):
        assert symbol in text, symbol
    assert ".env" not in text
    assert "node_modules" not in text
    assert "junk" not in text


def test_repo_map_ranking_entrypoint_before_deep(ws):
    make_repo(ws)
    lines = build_repo_map(ws).text.splitlines()
    main_idx = next(i for i, l in enumerate(lines) if l.startswith("main.py"))
    deep_idx = next(i for i, l in enumerate(lines) if "deep.py" in l)
    assert main_idx < deep_idx


def test_repo_map_size_cap_and_truncation_flag(ws):
    for i in range(60):
        (ws / f"mod_{i:02d}.py").write_text(f"def fn_{i}():\n    pass\n")
    repo_map = build_repo_map(ws, max_chars=800)
    assert len(repo_map.text) <= 800
    assert repo_map.truncated
    assert repo_map.files_shown < repo_map.files_total == 60


def test_repo_map_cache_by_mtime(ws):
    make_repo(ws)
    cache = RepoMapCache()
    first = cache.get(ws)
    assert not first.cached
    second = cache.get(ws)
    assert second.cached and second.text == first.text
    time.sleep(0.02)
    (ws / "main.py").write_text("def main():\n    pass\n\ndef extra():\n    pass\n")
    third = cache.get(ws)
    assert not third.cached
    assert "extra" in third.text


def test_repo_map_empty_workspace(ws):
    assert build_repo_map(ws).text == ""


# --------------------------------------------------------------------------
# @file mentions
# --------------------------------------------------------------------------

def test_mention_expands_file_wrapped_untrusted(ws):
    (ws / "notes.txt").write_text("hello from notes")
    result = expand_file_mentions("summarise @notes.txt please", ws)
    assert result.expanded == ["notes.txt"]
    assert "hello from notes" in result.text
    assert "UNTRUSTED FILE CONTENT" in result.text


def test_mention_refuses_secret_and_escape(ws):
    (ws / ".env").write_text("API_KEY=supersecretvalue")
    (ws.parent / "outside.txt").write_text("outside")
    result = expand_file_mentions("read @.env and @../outside.txt", ws)
    assert result.expanded == []
    assert "supersecretvalue" not in result.text
    assert "outside" not in result.text.split("--- @file mentions ---")[1] \
        .replace("../outside.txt", "")
    assert len(result.refused) == 2


def test_mention_missing_file_noted_bare_word_ignored(ws):
    result = expand_file_mentions("ask @putu about @missing.py", ws)
    assert result.expanded == []
    assert [r["path"] for r in result.refused] == ["missing.py"]


def test_mention_email_not_a_mention(ws):
    assert find_file_mentions("mail me at putu@example.com ok") == []
    (ws / "a.py").write_text("x=1")
    result = expand_file_mentions("check @a.py.", ws)
    assert result.expanded == ["a.py"]  # trailing period stripped


def test_mention_size_cap_and_redaction(ws):
    (ws / "big.txt").write_text(
        "sk-" + "a" * 30 + "\n" + ("y" * 80 + "\n") * 400)
    result = expand_file_mentions("@big.txt", ws)
    assert "truncated" in result.text
    assert "sk-aaaa" not in result.text
    assert len(result.text) < 25_000


def test_mention_binary_refused_and_quoted_path(ws):
    (ws / "bin.dat").write_bytes(b"\x00\x01\x02")
    (ws / "my file.txt").write_text("spaced")
    result = expand_file_mentions('@bin.dat and @"my file.txt"', ws)
    assert result.expanded == ["my file.txt"]
    assert result.refused[0]["path"] == "bin.dat"


# --------------------------------------------------------------------------
# Routing
# --------------------------------------------------------------------------

@pytest.mark.parametrize("purpose,expected", [
    ("planning", "cheap-1"), ("subtask", "cheap-1"),
    ("compaction", "cheap-1"), ("execution", "strong-1"),
    ("unknown-purpose", "strong-1"),
])
def test_resolve_model_purposes(purpose, expected):
    model, reason = resolve_model("base-1", "cheap-1", "strong-1", purpose)
    assert model == expected
    assert reason


def test_resolve_model_fallbacks():
    # cheap unset -> strong; strong unset -> base; only cheap set.
    assert resolve_model("base", "", "strong", "planning")[0] == "strong"
    assert resolve_model("base", "cheap", "", "execution")[0] == "base"
    assert resolve_model("", "cheap", "", "execution")[0] == "cheap"
    assert resolve_model("base", "", "", "compaction")[0] == "base"
    assert resolve_model("", "", "", "execution")[0] == ""


def test_resolve_model_override_wins():
    for purpose in ("planning", "execution", "compaction"):
        model, reason = resolve_model("base", "cheap", "strong", purpose,
                                      model_override="pinned-9")
        assert model == "pinned-9"
        assert "override" in reason


class FakeOpener:
    def __init__(self):
        self.payloads = []

    def open(self, req, timeout=None):
        self.payloads.append(json.loads(req.data.decode()))
        body = {"model": self.payloads[-1]["model"],
                "choices": [{"message": {"content": "ok"},
                             "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 2,
                          "total_tokens": 7}}
        return io.BytesIO(json.dumps(body).encode())


def routed_provider(tmp_path, **overrides):
    cfg = {"name": "relay", "base_url": "https://relay.example.com/v1",
           "api_key": "sk-testkey123456", "model": "base-1",
           "cheap_model": "cheap-1", "strong_model": "strong-1",
           "input_rate": 10.0, "output_rate": 20.0,
           "cheap_input_rate": 1.0, "cheap_output_rate": 2.0}
    cfg.update(overrides)
    audit = AuditLog(tmp_path / "audit.jsonl")
    provider = OpenAICompatibleProvider(cfg, max_retries=0, audit=audit)
    provider._opener = FakeOpener()
    return provider, audit


def test_provider_chat_routes_and_audits(tmp_path):
    provider, audit = routed_provider(tmp_path)
    cheap = provider.chat([{"role": "user", "content": "plan"}],
                          purpose="planning")
    strong = provider.chat([{"role": "user", "content": "do"}],
                           purpose="execution")
    pinned = provider.chat([{"role": "user", "content": "x"}],
                           purpose="execution", model_override="pinned-9")
    sent = [p["model"] for p in provider._opener.payloads]
    assert sent == ["cheap-1", "strong-1", "pinned-9"]
    assert cheap.model_used == "cheap-1" and cheap.purpose == "planning"
    assert (cheap.input_rate, cheap.output_rate) == (1.0, 2.0)
    assert (strong.input_rate, strong.output_rate) == (10.0, 20.0)
    assert pinned.model_used == "pinned-9"
    decisions = [r for r in audit.tail(20)
                 if r["event"] == "routing_decision"]
    assert [d["model"] for d in decisions] == sent
    assert decisions[2]["override"] is True


def test_provider_chat_cheap_unset_falls_back(tmp_path):
    provider, _ = routed_provider(tmp_path, cheap_model="")
    result = provider.chat([{"role": "user", "content": "plan"}],
                           purpose="compaction")
    assert result.model_used == "strong-1"
    # Cheap rates default to main rates when unset (no under-counting).
    provider2, _ = routed_provider(tmp_path, cheap_input_rate=0,
                                   cheap_output_rate=0)
    result2 = provider2.chat([{"role": "user", "content": "plan"}],
                             purpose="planning")
    assert (result2.input_rate, result2.output_rate) == (10.0, 20.0)


def test_config_routing_context_mcp_roundtrip_and_masking(tmp_path):
    cfg = default_config()
    cfg["providers"] = [{"name": "relay",
                         "base_url": "https://relay.example.com/v1",
                         "api_key": "sk-testkey123456", "model": "base-1",
                         "cheap_model": "cheap-1", "strong_model": "strong-1",
                         "input_rate": 1, "output_rate": 2}]
    cfg["context"]["max_tokens"] = 50_000
    cfg["mcp_servers"] = [{"name": "fs", "command": "mcp-fs", "args": ["--ro"],
                           "env": {"FS_TOKEN": "supersecretvalue"}}]
    path = tmp_path / "config.json"
    save_config(cfg, path)
    loaded = load_config(path)
    assert loaded["providers"][0]["cheap_model"] == "cheap-1"
    assert loaded["context"]["max_tokens"] == 50_000
    assert loaded["mcp_servers"][0]["env"]["FS_TOKEN"] == "supersecretvalue"
    masked = mask_config(loaded)
    assert "supersecretvalue" not in json.dumps(masked)
    assert masked["mcp_servers"][0]["env"] == {"FS_TOKEN": "***"}
    merged = merge_masked_keys(masked, loaded)
    assert merged["mcp_servers"][0]["env"]["FS_TOKEN"] == "supersecretvalue"


# --------------------------------------------------------------------------
# MCP client (fake stdio server)
# --------------------------------------------------------------------------

FAKE_MCP = r'''
import json, os, sys, time

TOOLS = [
    {"name": "echo", "description": "Echo text back",
     "inputSchema": {"type": "object",
                     "properties": {"text": {"type": "string"}},
                     "required": ["text"]}},
    {"name": "fail", "description": "Always errors",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "big", "description": "Huge output",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "env", "description": "Report env",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "slow", "description": "Sleeps",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "second-page", "description": "On page 2",
     "inputSchema": {"type": "object", "properties": {}}},
]

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n"); sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method, mid = msg.get("method"), msg.get("id")
    if mid is None:
        continue
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": "2024-11-05", "capabilities": {},
            "serverInfo": {"name": "fake-mcp", "version": "1.0"}}})
    elif method == "tools/list":
        if (msg.get("params") or {}).get("cursor") == "page2":
            send({"jsonrpc": "2.0", "id": mid,
                  "result": {"tools": TOOLS[5:]}})
        else:
            send({"jsonrpc": "2.0", "id": mid,
                  "result": {"tools": TOOLS[:5], "nextCursor": "page2"}})
    elif method == "tools/call":
        name = msg["params"]["name"]
        args = msg["params"].get("arguments") or {}
        if name == "echo":
            text = "echo: " + str(args.get("text", ""))
            if args.get("secret"):
                text += " sk-" + "z" * 24
            result = {"content": [{"type": "text", "text": text}]}
        elif name == "fail":
            result = {"content": [{"type": "text", "text": "it broke"}],
                      "isError": True}
        elif name == "big":
            result = {"content": [{"type": "text",
                               "text": ("y" * 80 + "\n") * 800}]}
        elif name == "env":
            result = {"content": [{"type": "text", "text": json.dumps({
                "stripped": os.environ.get("AEGIS_TEST_API_KEY"),
                "pinned": os.environ.get("FAKE_PINNED"),
                "short": os.environ.get("FAKE_SHORT"),
                "workspace": os.environ.get("AEGIS_WORKSPACE")})}]}
        elif name == "slow":
            time.sleep(3)
            result = {"content": [{"type": "text", "text": "late"}]}
        else:
            result = {"content": [{"type": "text", "text": "page2 ok"}]}
        send({"jsonrpc": "2.0", "id": mid, "result": result})
    else:
        send({"jsonrpc": "2.0", "id": mid,
              "error": {"code": -32601, "message": "unknown method"}})
'''


@pytest.fixture()
def fake_mcp(ws, tmp_path):
    script = tmp_path / "fake_mcp.py"
    script.write_text(FAKE_MCP)

    def config(**overrides):
        cfg = {"name": "fake", "command": sys.executable,
               "args": [str(script)], "env": {"FAKE_PINNED": "pinned-value", "FAKE_SHORT": "pin"}}
        cfg.update(overrides)
        return cfg
    return config


def test_mcp_validate_config_rejects_bad_entries():
    for bad in ({"name": "bad name!", "command": "x"},
                {"name": "ok"},
                {"name": "ok", "command": "x", "args": "notalist"},
                {"name": "ok", "command": "x", "args": [1]},
                {"name": "ok", "command": "x", "env": {"A": 1}},
                "not-a-dict"):
        with pytest.raises(McpError):
            validate_server_config(bad)
    cfg = validate_server_config({"name": "ok", "command": "x"})
    assert cfg["require_approval"] is True       # gated by default
    assert cfg["read_only"] is False
    assert cfg["timeout"] == 30.0


def test_mcp_handshake_list_pagination_and_call(ws, fake_mcp):
    manager = McpManager([fake_mcp()], ws)
    try:
        assert manager.start_all() == []
        names = {s["function"]["name"] for s in manager.tool_schemas()}
        assert "mcp__fake__echo" in names
        assert "mcp__fake__second-page" in names   # pagination followed
        schema = next(s for s in manager.tool_schemas()
                      if s["function"]["name"] == "mcp__fake__echo")
        assert "untrusted" in schema["function"]["description"]
        result = manager.dispatch("mcp__fake__echo", {"text": "hi"})
        assert result == {"ok": True, "name": "mcp__fake__echo",
                          "output": "echo: hi"}
        assert manager.status()[0]["running"] is True
        assert manager.status()[0]["server_info"]["name"] == "fake-mcp"
    finally:
        manager.close()


def test_mcp_output_capped_redacted_and_errors(ws, fake_mcp):
    manager = McpManager([fake_mcp()], ws)
    try:
        manager.start_all()
        big = manager.dispatch("mcp__fake__big", {})
        assert big["ok"] and len(big["output"]) < 21_000
        assert "truncated" in big["output"]
        secret = manager.dispatch("mcp__fake__echo",
                                  {"text": "x", "secret": True})
        assert "sk-zzzz" not in secret["output"]
        failed = manager.dispatch("mcp__fake__fail", {})
        assert failed["ok"] is False and "it broke" in failed["output"]
        unknown = manager.dispatch("mcp__fake__nope", {})
        assert unknown["ok"] is False
    finally:
        manager.close()


def test_mcp_env_stripped_and_pinned(ws, fake_mcp, monkeypatch):
    monkeypatch.setenv("AEGIS_TEST_API_KEY", "should-not-leak")
    manager = McpManager([fake_mcp()], ws)
    try:
        manager.start_all()
        out = json.loads(manager.dispatch("mcp__fake__env", {})["output"])
        assert out["stripped"] is None
        # Config env values are treated as secrets and redacted from
        # tool output; the short value proves pinning actually happened.
        assert out["pinned"] == "***"
        assert out["short"] == "pin"
        assert out["workspace"] == str(ws)
    finally:
        manager.close()


def test_mcp_timeout_kills_server(ws, fake_mcp):
    manager = McpManager([fake_mcp(timeout=1)], ws)
    try:
        manager.start_all()
        started = time.time()
        result = manager.dispatch("mcp__fake__slow", {})
        assert result["ok"] is False
        assert "timed out" in result["output"]
        assert time.time() - started < 2.5
        assert manager.status()[0]["running"] is False
    finally:
        manager.close()


def test_mcp_bad_command_isolated_not_fatal(ws, fake_mcp):
    manager = McpManager(
        [{"name": "broken", "command": "/nonexistent/mcp-server-xyz"},
         fake_mcp()], ws)
    try:
        errors = manager.start_all()
        assert [e["server"] for e in errors] == ["broken"]
        assert manager.dispatch("mcp__fake__echo", {"text": "ok"})["ok"]
    finally:
        manager.close()


def test_mcp_duplicate_and_disabled_servers(ws, fake_mcp):
    with pytest.raises(McpError):
        McpManager([fake_mcp(), fake_mcp()], ws)
    manager = McpManager([fake_mcp(enabled=False)], ws)
    assert not manager
    assert manager.start_all() == []
    assert manager.tool_schemas() == []


def test_mcp_audit_trail(ws, fake_mcp, tmp_path):
    audit = AuditLog(tmp_path / "audit.jsonl")
    manager = McpManager([fake_mcp()], ws, audit=audit)
    try:
        manager.start_all()
        manager.dispatch("mcp__fake__echo", {"text": "sk-" + "q" * 24})
    finally:
        manager.close()
    records = audit.tail(20)
    events = [r["event"] for r in records]
    assert "mcp_start" in events and "mcp_tool_call" in events
    assert "sk-qqqq" not in json.dumps(records)


def test_mcp_tool_public_name_sanitised():
    assert tool_public_name("srv", "weird/tool.name") == \
        "mcp__srv__weird_tool_name"
    assert len(tool_public_name("s" * 32, "t" * 60)) <= 64


# --------------------------------------------------------------------------
# Agent integration
# --------------------------------------------------------------------------

class RoutingProvider:
    """Records (purpose, model_override, tool names) per call."""
    name = "routing"
    model = "base-1"
    cheap_model = "cheap-1"
    strong_model = "strong-1"
    input_rate = output_rate = 0.0

    def __init__(self, script=()):
        self.script = list(script)
        self.calls = []

    def resolve_model(self, purpose="execution", model_override=None):
        return resolve_model(self.model, self.cheap_model,
                             self.strong_model, purpose, model_override)

    def chat(self, messages, tools=None, stream=False, on_token=None,
             purpose="execution", model_override=None):
        model, _ = self.resolve_model(purpose, model_override)
        self.calls.append({
            "purpose": purpose, "model": model,
            "override": model_override,
            "tools": [t["function"]["name"] for t in tools or []],
            "messages": [dict(m) for m in messages]})
        if purpose == "compaction":
            return ChatResult(content="Compacted summary.",
                              usage={"prompt_tokens": 100,
                                     "completion_tokens": 10,
                                     "total_tokens": 110},
                              model_used=model, purpose=purpose)
        if self.script:
            content, calls = self.script.pop(0)
            tool_calls = [ToolCall(id=f"c{len(self.calls)}-{i}", name=n,
                                   arguments=dict(a))
                          for i, (n, a) in enumerate(calls)]
        else:
            content, tool_calls = "All done.", []
        if on_token and content:
            on_token(content)
        return ChatResult(content=content, tool_calls=tool_calls,
                          usage={"prompt_tokens": 50, "completion_tokens": 10,
                                 "total_tokens": 60},
                          model_used=model, purpose=purpose)


def make_agent(ws, session_dir, provider, **kwargs):
    kwargs.setdefault("mode", "full-auto")
    return AgentRunner(provider, ws, session_dir=session_dir, **kwargs)


def test_agent_routing_planning_cheap_execution_strong(ws, session_dir):
    provider = RoutingProvider(script=[
        ("plan", [("list_dir", {})]),
        ("working", [("list_dir", {})]),
    ])
    agent = make_agent(ws, session_dir, provider)
    result = agent.run("do the thing")
    assert result["status"] == "done"
    assert [(c["purpose"], c["model"]) for c in provider.calls] == [
        ("planning", "cheap-1"), ("execution", "strong-1"),
        ("execution", "strong-1")]
    routing_events = [e for e in agent.events if e["type"] == "routing"]
    assert [e["model"] for e in routing_events] == \
        ["cheap-1", "strong-1", "strong-1"]


def test_agent_model_override_pins_every_call(ws, session_dir):
    provider = RoutingProvider(script=[("plan", [("list_dir", {})])])
    agent = make_agent(ws, session_dir, provider, model_override="pinned-9")
    agent.run("task")
    assert provider.calls
    assert all(c["model"] == "pinned-9" for c in provider.calls)
    assert agent.context_snapshot()["model_override"] == "pinned-9"


def test_agent_subtask_uses_cheap(ws, session_dir):
    provider = RoutingProvider(script=[("plan", [("list_dir", {})])])
    agent = make_agent(ws, session_dir, provider)
    agent._ensure_mcp()
    result = agent.run_subtask("small delegated job")
    assert result["status"] == "done"
    assert provider.calls
    assert all(c["purpose"] == "subtask" and c["model"] == "cheap-1"
               for c in provider.calls)


def test_agent_repo_map_in_system_prompt_and_disable(ws, session_dir):
    (ws / "main.py").write_text("def main():\n    pass\n")
    agent = make_agent(ws, session_dir, RoutingProvider())
    assert "REPO MAP" in agent.messages[0]["content"]
    assert "main.py" in agent.messages[0]["content"]
    agent2 = make_agent(ws, session_dir, RoutingProvider(),
                        context_config={"repo_map": False})
    assert "REPO MAP" not in agent2.messages[0]["content"]


def test_agent_file_mention_expanded_and_event(ws, session_dir):
    (ws / "data.txt").write_text("mention-content-here")
    (ws / ".env").write_text("API_KEY=supersecretvalue")
    provider = RoutingProvider()
    agent = make_agent(ws, session_dir, provider)
    agent.run("look at @data.txt and @.env")
    sent = provider.calls[0]["messages"][-1]["content"]
    assert "mention-content-here" in sent
    assert "UNTRUSTED FILE CONTENT" in sent
    assert "supersecretvalue" not in sent
    events = [e for e in agent.events if e["type"] == "file_mentions"]
    assert events[0]["expanded"] == ["data.txt"]
    assert events[0]["refused"][0]["path"] == ".env"


def test_agent_compaction_event_and_cheap_summarizer(ws, session_dir,
                                                     tmp_path):
    provider = RoutingProvider()
    audit = AuditLog(tmp_path / "audit.jsonl")
    agent = make_agent(
        ws, session_dir, provider, audit=audit,
        context_config={"max_tokens": 1_500, "compaction_threshold": 0.5,
                        "keep_recent_messages": 4, "repo_map": False})
    # Pre-load a long history, then run a follow-up turn.
    agent.messages.extend(long_history(8)[1:])
    before = len(agent.messages)
    result = agent.run("continue please")
    assert result["status"] == "done"
    assert agent.compactions == 1
    assert len(agent.messages) < before
    events = [e for e in agent.events if e["type"] == "compaction"]
    assert events and events[0]["method"] == "model"
    assert events[0]["after_tokens"] < events[0]["before_tokens"]
    compaction_calls = [c for c in provider.calls
                        if c["purpose"] == "compaction"]
    assert compaction_calls[0]["model"] == "cheap-1"
    assert any(r["event"] == "compaction" for r in audit.tail(30))
    assert result["context"]["compactions"] == 1


def test_agent_compaction_extractive_when_provider_fails(ws, session_dir):
    class FailingSummarizer(RoutingProvider):
        def chat(self, messages, **kwargs):
            if kwargs.get("purpose") == "compaction":
                raise RuntimeError("relay down")
            return super().chat(messages, **kwargs)

    agent = make_agent(
        ws, session_dir, FailingSummarizer(),
        context_config={"max_tokens": 1_500, "compaction_threshold": 0.5,
                        "keep_recent_messages": 4, "repo_map": False})
    agent.messages.extend(long_history(8)[1:])
    result = agent.run("continue")
    assert result["status"] == "done"
    events = [e for e in agent.events if e["type"] == "compaction"]
    assert events[0]["method"] == "extractive"


def test_agent_mcp_tool_approval_gated(ws, session_dir, fake_mcp):
    provider = RoutingProvider(script=[
        ("plan", [("mcp__fake__echo", {"text": "hello"})])])
    approvals = []
    agent = make_agent(
        ws, session_dir, provider, mode="approve-writes",
        approval_callback=lambda req: approvals.append(req) or True,
        mcp_servers=[fake_mcp()])
    try:
        result = agent.run("use the mcp tool")
        assert result["status"] == "done"
        assert approvals and approvals[0]["tool"] == "mcp__fake__echo"
        assert "mcp__fake__echo" in provider.calls[0]["tools"]
        tool_msgs = [m for m in agent.messages if m.get("role") == "tool"]
        assert "echo: hello" in tool_msgs[0]["content"]
        assert "UNTRUSTED TOOL OUTPUT" in tool_msgs[0]["content"]
        assert result["mcp_servers"][0]["running"] is True
    finally:
        agent.close()


def test_agent_mcp_denied_and_plan_mode(ws, session_dir, fake_mcp):
    provider = RoutingProvider(script=[
        ("plan", [("mcp__fake__echo", {"text": "hello"})])])
    agent = make_agent(ws, session_dir, provider, mode="approve-writes",
                       approval_callback=lambda req: False,
                       mcp_servers=[fake_mcp()])
    try:
        agent.run("try mcp")
        tool_msgs = [m for m in agent.messages if m.get("role") == "tool"]
        assert "denied" in tool_msgs[0]["content"]
    finally:
        agent.close()

    provider2 = RoutingProvider(script=[
        ("plan", [("mcp__fake__echo", {"text": "hello"})])])
    agent2 = make_agent(ws, session_dir, provider2, mode="plan",
                        mcp_servers=[fake_mcp()])
    try:
        agent2.run("try mcp in plan")
        tool_msgs = [m for m in agent2.messages if m.get("role") == "tool"]
        assert "not allowed in plan mode" in tool_msgs[0]["content"]
    finally:
        agent2.close()


def test_agent_mcp_read_only_server_allowed_in_plan(ws, session_dir,
                                                    fake_mcp):
    provider = RoutingProvider(script=[
        ("plan", [("mcp__fake__echo", {"text": "ro"})])])
    agent = make_agent(
        ws, session_dir, provider, mode="plan",
        approval_callback=lambda req: True,
        mcp_servers=[fake_mcp(read_only=True)])
    try:
        agent.run("read via mcp")
        tool_msgs = [m for m in agent.messages if m.get("role") == "tool"]
        assert "echo: ro" in tool_msgs[0]["content"]
    finally:
        agent.close()


def test_agent_mcp_broken_server_warns_but_task_runs(ws, session_dir):
    provider = RoutingProvider()
    agent = make_agent(
        ws, session_dir, provider,
        mcp_servers=[{"name": "broken",
                      "command": "/nonexistent/mcp-server-xyz"}])
    try:
        result = agent.run("hello")
        assert result["status"] == "done"
        warnings = [e for e in agent.events if e["type"] == "error"]
        assert any("MCP server 'broken' unavailable" in e["message"]
                   for e in warnings)
    finally:
        agent.close()


def test_agent_mcp_malformed_config_fails_loudly(ws, session_dir):
    agent = make_agent(ws, session_dir, RoutingProvider(),
                       mcp_servers=[{"name": "bad name!", "command": "x"}])
    result = agent.run("hello")
    assert result["status"] == "error"
    assert "invalid MCP server name" in result["final"]


def test_agent_without_routing_provider_still_works(ws, session_dir,
                                                    scripted):
    # ScriptedProvider.chat has no purpose kwarg (conftest): the agent
    # must not break providers that predate routing.
    provider = scripted(script=[("plan", [("list_dir", {})])])
    agent = make_agent(ws, session_dir, provider)
    result = agent.run("task")
    assert result["status"] == "done"
    assert any(e["type"] == "routing" for e in agent.events)


def test_repo_map_skips_symlink_to_secret(ws):
    from aegis.context import build_repo_map
    (ws / ".env").write_text("SECRET=1\ndef leaked_symbol():\n    pass\n")
    (ws / "real.py").write_text("def real_symbol():\n    pass\n")
    try:
        (ws / "notes.py").symlink_to(ws / ".env")
    except OSError:
        pytest.skip("symlinks unavailable")
    m = build_repo_map(ws)
    assert "real_symbol" in m.text
    assert "leaked_symbol" not in m.text
    assert "notes.py" not in m.text
