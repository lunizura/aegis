"""OS sandbox (bubblewrap/firejail/sandbox-exec) + cross-task spend
ledger (global/daily caps).  Detection/command construction is mocked;
real confinement tests run only where bubblewrap actually works."""
import http.client
import json
import os
import shutil
import stat
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from aegis import sandbox
from aegis.agent import AgentRunner
from aegis.cli import main
from aegis.config import (default_config, load_config,
                          merge_masked_keys, save_config)
from aegis.ledger import SpendLedger, caps_from_config, format_status_text
from aegis.manager import TaskManager
from aegis.safety import SafetyError, SpendLimitExceeded
from aegis.sandbox import (SandboxUnavailable, build_argv, detect_level,
                           plan_shell, sandbox_status, scrub_env)
from aegis.server import make_server
from aegis.tools import ToolExecutor
from conftest import wait_until


def fake_which(*names):
    return lambda name: f"/usr/bin/{name}" if name in names else None


# ---------------------------------------------------------------- sandbox: detection

def test_detect_prefers_bubblewrap_on_linux():
    assert detect_level(fake_which("bwrap", "firejail"), "Linux") == \
        ("bubblewrap", "/usr/bin/bwrap")


def test_detect_firejail_fallback_on_linux():
    assert detect_level(fake_which("firejail"), "Linux")[0] == "firejail"


def test_detect_sandbox_exec_on_macos():
    assert detect_level(fake_which("sandbox-exec"), "Darwin")[0] == \
        "sandbox-exec"
    # Linux tools do not count on macOS and vice versa.
    assert detect_level(fake_which("bwrap"), "Darwin") == ("none", None)
    assert detect_level(fake_which("sandbox-exec"), "Linux") == ("none", None)


def test_detect_none_when_nothing_installed():
    assert detect_level(fake_which(), "Linux") == ("none", None)
    assert detect_level(fake_which("bwrap"), "Windows") == ("none", None)


# ---------------------------------------------------------------- sandbox: argv construction

def _env(ws):
    return scrub_env({"MY_API_KEY": "leak-me", "LANG": "en_US.UTF-8"}, ws, True)


def test_bwrap_argv_confines_and_cuts_network(ws):
    (ws / ".env").write_text("SECRET=leak-me")
    argv = build_argv("bubblewrap", "/usr/bin/bwrap", "echo hi", ws,
                      network=False, env=_env(ws))
    assert "--unshare-all" in argv            # includes --unshare-net
    assert argv[argv.index("--bind") + 1] == str(ws.resolve())
    assert "--ro-bind" in argv and "/usr" in argv
    # Whole /etc is never bound (would expose /etc/shadow); tmpfs instead.
    assert "--tmpfs" in argv and "/etc" in argv
    assert not any(a == "/etc" and argv[i - 1] == "--ro-bind"
                   for i, a in enumerate(argv))
    # Secret file inside the workspace is masked with /dev/null.
    assert str(ws.resolve() / ".env") in argv
    assert "/dev/null" in argv
    assert argv[-3:] == ["/bin/sh", "-c", "echo hi"]
    assert "leak-me" not in " ".join(argv)


def test_bwrap_argv_network_on_keeps_net_namespace(ws):
    argv = build_argv("bubblewrap", "/usr/bin/bwrap", "echo hi", ws,
                      network=True, env=_env(ws))
    assert "--unshare-all" not in argv
    assert "--unshare-net" not in argv
    assert "/etc/resolv.conf" in argv


def test_firejail_argv(ws):
    (ws / ".env").write_text("SECRET=x")
    argv = build_argv("firejail", "/usr/bin/firejail", "echo hi", ws,
                      network=False, env=_env(ws))
    assert f"--private={ws.resolve()}" in argv
    assert "--net=none" in argv
    assert f"--blacklist={ws.resolve() / '.env'}" in argv
    argv_net = build_argv("firejail", "/usr/bin/firejail", "echo hi", ws,
                          network=True, env=_env(ws))
    assert "--net=none" not in argv_net


def test_sandbox_exec_profile(ws):
    (ws / ".env").write_text("SECRET=x")
    argv = build_argv("sandbox-exec", "/usr/bin/sandbox-exec", "echo hi",
                      ws, network=False, env=_env(ws))
    profile = argv[argv.index("-p") + 1]
    ws_escaped = str(ws.resolve()).replace("\\", "\\\\").replace('"', '\\"')
    env_escaped = str(ws.resolve() / ".env").replace("\\", "\\\\").replace('"', '\\"')
    assert "(deny default)" in profile
    assert "(deny network*)" in profile
    assert f'(subpath "{ws_escaped}")' in profile
    assert f'(deny file-read* file-write* (subpath "{env_escaped}"))' \
        in profile
    argv_net = build_argv("sandbox-exec", "/usr/bin/sandbox-exec", "echo hi",
                          ws, network=True, env=_env(ws))
    assert "(allow network*)" in argv_net[argv_net.index("-p") + 1]


def test_scrub_env_sandboxed_is_allowlist(ws):
    env = scrub_env({"MY_API_KEY": "x", "RANDOM_VAR": "y",
                     "LANG": "C.UTF-8", "PATH": "/evil/bin"}, ws, True)
    assert "MY_API_KEY" not in env and "RANDOM_VAR" not in env
    assert env["PATH"].startswith("/usr/local/sbin")
    assert "/evil" not in env["PATH"]
    assert env["LANG"] == "C.UTF-8"
    assert env["AEGIS_WORKSPACE"] == str(ws)


def test_scrub_env_unsandboxed_strips_secret_names(ws):
    env = scrub_env({"MY_API_KEY": "x", "EDITOR": "vim"}, ws, False)
    assert "MY_API_KEY" not in env and env["EDITOR"] == "vim"


# ---------------------------------------------------------------- sandbox: modes / fallback

def test_plan_never_is_unsandboxed_and_honest(ws):
    plan = plan_shell("echo hi", ws, mode="never", network=False,
                      which_fn=fake_which("bwrap"), system="Linux")
    assert plan.argv is None
    assert plan.info.level == "none"
    assert plan.info.network is True       # unsandboxed shell has network
    assert plan.info.requested_network is False


def test_plan_auto_without_sandbox_falls_back_with_warning(ws):
    plan = plan_shell("echo hi", ws, mode="auto", network=False,
                      which_fn=fake_which(), system="Linux")
    assert plan.argv is None
    assert plan.info.level == "none" and plan.info.network is True
    assert "UNSANDBOXED" in plan.warning


def test_plan_always_without_sandbox_refuses(ws):
    with pytest.raises(SandboxUnavailable, match="sandbox=always"):
        plan_shell("echo hi", ws, mode="always",
                   which_fn=fake_which(), system="Linux")


def test_plan_always_probe_failure_refuses(ws):
    with pytest.raises(SandboxUnavailable, match="unusable"):
        plan_shell("echo hi", ws, mode="always",
                   which_fn=fake_which("bwrap"), system="Linux",
                   probe_fn=lambda argv, w, e: (False, "userns disabled"))


def test_plan_auto_probe_failure_falls_back(ws):
    plan = plan_shell("echo hi", ws, mode="auto",
                      which_fn=fake_which("bwrap"), system="Linux",
                      probe_fn=lambda argv, w, e: (False, "userns disabled"))
    assert plan.argv is None and plan.info.level == "none"
    assert "userns disabled" in plan.warning


def test_plan_sandboxed_info(ws):
    plan = plan_shell("echo hi", ws, mode="auto", network=False,
                      which_fn=fake_which("bwrap"), system="Linux",
                      probe_fn=lambda argv, w, e: (True, ""))
    assert plan.argv[0] == "/usr/bin/bwrap"
    assert plan.info.level == "bubblewrap"
    assert plan.info.network is False and plan.info.available


def test_plan_rejects_unknown_mode(ws):
    with pytest.raises(SafetyError, match="unknown sandbox mode"):
        plan_shell("echo hi", ws, mode="sometimes")


def test_sandbox_status_always_unavailable_reports_error(ws):
    status = sandbox_status("always", False, workspace=ws,
                            which_fn=fake_which(), system="Linux")
    assert status["level"] == "none" and status["enforced"] is False
    assert status["network"] is True
    assert "sandbox=always" in status["error"]


def test_sandbox_status_never_and_detection_only():
    status = sandbox_status("never", False, which_fn=fake_which("bwrap"),
                            system="Linux")
    assert status["level"] == "none" and status["network"] is True
    status = sandbox_status("auto", False, which_fn=fake_which("firejail"),
                            system="Linux")
    assert status["level"] == "firejail" and status["network"] is False
    assert status["label"] == "firejail · network off"


def test_tool_executor_always_without_sandbox_refuses_shell(ws, monkeypatch):
    monkeypatch.setattr(sandbox, "_which", lambda name: None)
    tools = ToolExecutor(ws, sandbox_mode="always")
    result = tools.dispatch("run_shell", {"command": "echo hi"})
    assert not result["ok"]
    assert "sandbox=always" in result["output"]


def test_config_sandbox_and_caps_normalised(tmp_path):
    cfg = default_config()
    cfg["sandbox"] = "bogus"
    cfg["sandbox_network"] = "yes"          # non-bool must not enable net
    cfg["spend_caps"] = {"daily_max_tokens": 5000,
                         "global_max_cost_usd": 2.5,
                         "daily_max_cost_usd": -1,
                         "global_max_tokens": "junk"}
    path = tmp_path / "config.json"
    save_config(cfg, path)
    loaded = load_config(path)
    assert loaded["sandbox"] == "auto"
    assert loaded["sandbox_network"] is False
    assert loaded["spend_caps"]["daily_max_tokens"] == 5000
    assert loaded["spend_caps"]["global_max_cost_usd"] == 2.5
    assert loaded["spend_caps"]["daily_max_cost_usd"] is None
    assert loaded["spend_caps"]["global_max_tokens"] is None
    assert caps_from_config(loaded)["daily_max_tokens"] == 5000


def test_config_post_omitting_safety_settings_preserves_them():
    existing = default_config()
    existing["sandbox"] = "always"
    existing["sandbox_network"] = True
    existing["spend_caps"]["daily_max_tokens"] = 1234
    # Settings UI shape: only per-task caps, no sandbox fields.
    incoming = {"providers": [], "mode": "approve-writes",
                "spend_caps": {"max_tokens": 999, "max_cost_usd": None}}
    merged = merge_masked_keys(incoming, existing)
    assert merged["sandbox"] == "always"
    assert merged["sandbox_network"] is True
    assert merged["spend_caps"]["daily_max_tokens"] == 1234
    assert merged["spend_caps"]["max_tokens"] == 999
    # Explicit values still win, including clearing a cap with null.
    merged = merge_masked_keys(
        {"sandbox": "never",
         "spend_caps": {"daily_max_tokens": None}}, existing)
    assert merged["sandbox"] == "never"
    assert merged["spend_caps"]["daily_max_tokens"] is None


# ---------------------------------------------------------------- sandbox: real bubblewrap

def _real_bwrap_level(ws):
    if not shutil.which("bwrap"):
        return "none"
    return sandbox_status("auto", False, workspace=ws)["level"]


@pytest.fixture()
def bwrap_ws(ws):
    if _real_bwrap_level(ws) != "bubblewrap":
        pytest.skip("bubblewrap not usable in this environment")
    return ws


def test_real_bwrap_confines_to_workspace(bwrap_ws, tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("outside-secret")
    (bwrap_ws / "in.txt").write_text("inside")
    (bwrap_ws / ".env").write_text("SECRET=env-secret")
    tools = ToolExecutor(bwrap_ws)
    # Constructed filename slips past the shell denylist, so this
    # exercises the sandbox mask itself, not the string check.
    out = tools.dispatch("run_shell", {"command":
        "cat in.txt; "
        "python3 -c \"print(open('.'+'env').read())\"; "
        f"cat {outside}; cat /etc/shadow; echo done"}
        )["output"]
    assert "[sandbox: bubblewrap, network off]" in out
    assert "inside" in out and "done" in out
    assert "env-secret" not in out
    assert "outside-secret" not in out
    assert "root:" not in out               # /etc/shadow contents


def test_real_bwrap_no_network_and_workspace_writable(bwrap_ws):
    tools = ToolExecutor(bwrap_ws)
    out = tools.dispatch("run_shell", {"command":
        "echo wrote > out.txt && cat out.txt; "
        "python3 -c \"import socket; "
        "socket.create_connection(('1.1.1.1', 53), 2)\"; echo net_rc:$?"}
        )["output"]
    assert "wrote" in out
    assert (bwrap_ws / "out.txt").read_text().strip() == "wrote"
    assert "net_rc:0" not in out            # connection must fail


def test_real_bwrap_env_scrubbed(bwrap_ws, monkeypatch):
    monkeypatch.setenv("MY_API_KEY", "should-not-leak-123")
    tools = ToolExecutor(bwrap_ws)
    out = tools.dispatch("run_shell",
                         {"command": 'echo "[$MY_API_KEY][$HOME]"'})["output"]
    assert "should-not-leak-123" not in out
    assert "[][/tmp/home]" in out


# ---------------------------------------------------------------- ledger

def test_ledger_records_and_survives_restart(tmp_path):
    path = tmp_path / "ledger.jsonl"
    ledger = SpendLedger(path)
    result = ledger.record({"prompt_tokens": 100, "completion_tokens": 50},
                           input_rate=1.0, output_rate=2.0,
                           model="m1", provider="relay", task_id="t1")
    assert result["entry"]["total_tokens"] == 150
    assert result["entry"]["cost_usd"] == pytest.approx(0.0002)
    assert result["entry"]["model"] == "m1"
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    again = SpendLedger(path)               # simulated restart
    status = again.status()
    assert status["global"]["total_tokens"] == 150
    assert status["today"]["requests"] == 1
    assert again.entries()[0]["task_id"] == "t1"


def test_ledger_total_tokens_fallback(tmp_path):
    ledger = SpendLedger(tmp_path / "l.jsonl")
    entry = ledger.record({"total_tokens": 42})["entry"]
    assert entry["prompt_tokens"] == 42 and entry["total_tokens"] == 42


def test_ledger_daily_cap_blocks_before_call(tmp_path):
    ledger = SpendLedger(tmp_path / "l.jsonl", daily_max_tokens=100)
    ledger.check_before_call()
    ledger.record({"prompt_tokens": 100, "completion_tokens": 0})
    with pytest.raises(SpendLimitExceeded, match="daily spend cap"):
        ledger.check_before_call()


def test_ledger_global_cost_cap_blocks(tmp_path):
    ledger = SpendLedger(tmp_path / "l.jsonl", global_max_cost_usd=0.001)
    result = ledger.record({"prompt_tokens": 2000, "completion_tokens": 0},
                           input_rate=1.0)
    assert result["hard_stop"] is True
    with pytest.raises(SpendLimitExceeded, match="global spend cap"):
        ledger.check_before_call()


def test_ledger_no_caps_never_blocks(tmp_path):
    ledger = SpendLedger(tmp_path / "l.jsonl")
    ledger.record({"prompt_tokens": 10 ** 9, "completion_tokens": 0},
                  input_rate=100.0)
    ledger.check_before_call()              # must not raise
    assert ledger.status()["exceeded"] is None


def test_ledger_80_percent_warning_fires_once_on_crossing(tmp_path):
    ledger = SpendLedger(tmp_path / "l.jsonl", daily_max_tokens=100)
    assert ledger.record({"prompt_tokens": 70})["warning"] is None
    crossed = ledger.record({"prompt_tokens": 15})   # 85%
    assert crossed["warning"] and "85%" in crossed["warning"]
    assert ledger.record({"prompt_tokens": 5})["warning"] is None
    assert ledger.status()["warning"] is True


def test_ledger_date_rollover_resets_daily_not_global(tmp_path):
    clock = {"now": datetime(2026, 12, 12, 23, 0, tzinfo=timezone.utc)}
    ledger = SpendLedger(tmp_path / "l.jsonl", daily_max_tokens=100,
                         global_max_tokens=1000,
                         now_fn=lambda: clock["now"])
    ledger.record({"prompt_tokens": 100})
    with pytest.raises(SpendLimitExceeded, match="daily"):
        ledger.check_before_call()
    clock["now"] += timedelta(days=1)       # next local day
    ledger.check_before_call()              # daily cap reset
    status = ledger.status()
    assert status["today"]["total_tokens"] == 0
    assert status["global"]["total_tokens"] == 100
    assert status["date"] == "2026-12-13"


def test_ledger_corrupt_line_fails_closed_with_caps(tmp_path):
    path = tmp_path / "l.jsonl"
    ledger = SpendLedger(path, daily_max_tokens=100)
    ledger.record({"prompt_tokens": 1})
    with open(path, "a") as fh:
        fh.write("{not json\n")
    assert ledger.status()["corrupt_lines"] == 1
    with pytest.raises(SafetyError, match="corrupt"):
        ledger.check_before_call()
    # Without caps there is nothing to under-count; do not block.
    SpendLedger(path).check_before_call()


def test_ledger_concurrent_appends_are_atomic(tmp_path):
    path = tmp_path / "l.jsonl"

    def worker(n):
        ledger = SpendLedger(path)          # separate instance/process-like
        for _ in range(10):
            ledger.record({"prompt_tokens": 1}, task_id=f"t{n}")

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    status = SpendLedger(path).status()
    assert status["global"]["requests"] == 40
    assert status["global"]["total_tokens"] == 40
    assert status["corrupt_lines"] == 0


def test_ledger_from_config_and_format(tmp_path):
    cfg = default_config()
    cfg["spend_caps"]["daily_max_tokens"] = 1000
    ledger = SpendLedger.from_config(cfg, tmp_path / "l.jsonl")
    assert ledger.caps["daily_max_tokens"] == 1000
    ledger.record({"prompt_tokens": 10})
    text = format_status_text(ledger.status())
    assert "Today" in text and "Global" in text and "1000 tokens" in text


# ---------------------------------------------------------------- agent / manager / CLI / API integration

def test_agent_blocked_before_call_when_daily_cap_reached(
        ws, session_dir, scripted, tmp_path):
    ledger = SpendLedger(tmp_path / "l.jsonl", daily_max_tokens=10)
    ledger.record({"prompt_tokens": 10}, task_id="earlier-task")
    provider = scripted()
    agent = AgentRunner(provider, ws, mode="full-auto",
                        session_dir=session_dir, ledger=ledger)
    result = agent.run("do work")
    assert result["status"] == "error"
    assert "daily spend cap" in result["final"]
    assert provider.calls == []             # never spent


def test_agent_records_usage_and_next_task_sees_it(
        ws, session_dir, scripted, tmp_path):
    ledger = SpendLedger(tmp_path / "l.jsonl", daily_max_tokens=20)
    provider = scripted(usage={"prompt_tokens": 12, "completion_tokens": 5,
                               "total_tokens": 17})
    agent = AgentRunner(provider, ws, mode="full-auto",
                        session_dir=session_dir, ledger=ledger)
    result = agent.run("first task")
    assert result["status"] == "done"
    usage_events = [e for e in agent.events if e["type"] == "usage"]
    assert usage_events[0]["spend"]["ledger"]["today"]["total_tokens"] == 17
    assert any(e["type"] == "error" and "85%" in e["message"]
               for e in agent.events)       # 80% warning event
    # Cross-task: a fresh runner sharing the ledger is stopped up front
    # once the cap is actually reached.
    ledger.record({"prompt_tokens": 3}, task_id="other")
    provider2 = scripted()
    agent2 = AgentRunner(provider2, ws, mode="full-auto",
                         session_dir=session_dir, ledger=ledger)
    assert agent2.run("second task")["status"] == "error"
    assert provider2.calls == []


def test_manager_demo_does_not_touch_ledger(ws, tmp_path):
    ledger_path = tmp_path / "l.jsonl"
    manager = TaskManager(config=default_config(),
                          session_dir=tmp_path / "sessions",
                          audit_path=tmp_path / "audit.jsonl",
                          ledger_path=ledger_path)
    task = manager.create_task("demo", str(ws), mode="full-auto", demo=True)
    finished = wait_until(
        lambda: manager.get_task(task["id"])["status"] in ("done", "error")
        and manager.get_task(task["id"]))
    assert finished["status"] == "done"
    assert not ledger_path.exists()         # fake demo usage not recorded
    assert manager.usage_status()["global"]["requests"] == 0


def test_manager_real_task_records_to_ledger(ws, tmp_path, scripted):
    cfg = default_config()
    cfg["spend_caps"]["daily_max_tokens"] = 100000
    manager = TaskManager(
        config=cfg, session_dir=tmp_path / "sessions",
        audit_path=tmp_path / "audit.jsonl",
        ledger_path=tmp_path / "l.jsonl",
        provider_factory=lambda c, name, audit: scripted())
    task = manager.create_task("real", str(ws), mode="full-auto")
    wait_until(lambda: manager.get_task(task["id"])["status"] == "done")
    usage = manager.usage_status()
    assert usage["today"]["total_tokens"] == 15
    assert usage["entries"][0]["task_id"] == task["id"]
    assert usage["caps"]["daily_max_tokens"] == 100000


def test_cli_usage_text_and_json(tmp_path, capsys):
    cfg = default_config()
    cfg["spend_caps"]["daily_max_cost_usd"] = 5.0
    config_path = tmp_path / "config.json"
    save_config(cfg, config_path)
    ledger_path = tmp_path / "l.jsonl"
    SpendLedger(ledger_path).record({"prompt_tokens": 10,
                                     "completion_tokens": 5},
                                    model="m1", task_id="t1")
    assert main(["--config", str(config_path), "usage",
                 "--ledger", str(ledger_path)]) == 0
    out = capsys.readouterr().out
    assert "Today" in out and "15 tokens" in out and "model=m1" in out
    assert main(["--config", str(config_path), "usage", "--json",
                 "--ledger", str(ledger_path)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["today"]["total_tokens"] == 15
    assert data["caps"]["daily_max_cost_usd"] == 5.0
    assert data["entries"][0]["task_id"] == "t1"


def test_server_sandbox_and_usage_endpoints(ws, tmp_path):
    cfg = default_config()
    cfg["sandbox"] = "never"
    cfg["spend_caps"]["global_max_tokens"] = 1000
    cfg["spend_caps"]["daily_max_tokens"] = 7
    cfg["providers"] = [{"name": "relay",
                         "base_url": "https://relay.example.com/v1",
                         "api_key": "sk-test", "model": "some-model",
                         "input_rate": 1.0, "output_rate": 2.0}]
    cfg["active_provider"] = "relay"
    config_path = tmp_path / "config.json"
    save_config(cfg, config_path)
    ledger_path = tmp_path / "l.jsonl"
    SpendLedger(ledger_path).record({"prompt_tokens": 7}, task_id="t9")
    srv = make_server(port=0, workspace=str(ws),
                      static_dir=str(Path(__file__).parent.parent / "static"),
                      config_path=str(config_path),
                      session_dir=str(tmp_path / "sessions"),
                      audit_path=str(tmp_path / "audit.jsonl"),
                      ledger_path=str(ledger_path),
                      auth_token="test-token")
    thread = threading.Thread(target=lambda: srv.serve_forever(0.05),
                              daemon=True)
    thread.start()
    try:
        def get(path):
            conn = http.client.HTTPConnection(
                "127.0.0.1", srv.server_address[1], timeout=10)
            conn.request("GET", path, headers={"X-Aegis-Token": "test-token"})
            resp = conn.getresponse()
            body = json.loads(resp.read().decode())
            conn.close()
            return resp.status, body

        status, body = get("/api/sandbox")
        assert status == 200
        assert body["mode"] == "never" and body["level"] == "none"
        assert body["network"] is True and body["enforced"] is False

        status, body = get("/api/usage")
        assert status == 200
        assert body["global"]["total_tokens"] == 7
        assert body["caps"]["global_max_tokens"] == 1000
        assert body["entries"][0]["task_id"] == "t9"

        # Canary is a paid call: daily cap (7/7 seeded) blocks it before
        # any network traffic to the provider.
        conn = http.client.HTTPConnection("127.0.0.1",
                                          srv.server_address[1], timeout=10)
        conn.request("POST", "/api/canary", body="{}",
                     headers={"X-Aegis-Token": "test-token",
                              "Content-Type": "application/json"})
        resp = conn.getresponse()
        assert resp.status == 400
        assert "daily spend cap" in resp.read().decode()
        conn.close()

        conn = http.client.HTTPConnection("127.0.0.1",
                                          srv.server_address[1], timeout=10)
        conn.request("GET", "/api/usage")   # no token
        assert conn.getresponse().status == 401
        conn.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_index_has_sandbox_badge():
    html = (Path(__file__).parent.parent / "static" / "index.html") \
        .read_text(encoding="utf-8")
    assert 'id="sandbox-badge"' in html
    assert "/api/sandbox" in html
    assert "network " in html
