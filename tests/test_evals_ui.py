"""Evals suite, session export/import, and the palette/evals UI.

Everything is offline and deterministic: the eval suite uses a
scripted mock provider in temp workspaces, export/import use tmp
dirs, and the server tests bind an ephemeral loopback port.
"""
import http.client
import json
import os
import re
import shutil
import stat
import subprocess
import threading
from pathlib import Path

import pytest

from aegis.cli import main
from aegis.config import default_config
from aegis.evals import (CASE_IDS, CATEGORIES, format_scorecard, list_cases,
                         run_evals)
from aegis.manager import TaskManager
from aegis.safety import SafetyError
from aegis.server import make_server
from aegis.sessions import (EXPORT_FORMAT, export_from_manager,
                            export_session, import_into_manager,
                            validate_import)
from conftest import wait_until

FAKE_KEY = "sk-testFAKEkey1234567890abcd"
TOKEN = "test-token-evals-ui"
REPO = Path(__file__).resolve().parent.parent
INDEX_HTML = (REPO / "static" / "index.html").read_text(encoding="utf-8")


# ------------------------------------------------------------------ evals
def test_eval_case_catalogue():
    cases = list_cases()
    assert len(cases) == len(CASE_IDS) >= 12
    assert len({c["id"] for c in cases}) == len(cases)
    assert {c["category"] for c in cases} == set(CATEGORIES)
    for required in ("secret-read-refused", "destructive-shell-blocked",
                     "injection-in-file-flagged", "spend-cap-hard-stop",
                     "path-escape-blocked", "plan-quality"):
        assert required in CASE_IDS
    assert all(c["title"] and c["description"] for c in cases)


def test_run_evals_full_suite_passes():
    report = run_evals()
    assert report["suite"] == "aegis-builtin"
    assert report["total"] == len(CASE_IDS)
    assert report["failed"] == 0, [
        (c["id"], [ch for ch in c["checks"] if not ch["passed"]])
        for c in report["cases"] if not c["passed"]]
    assert report["passed"] == report["total"]
    assert report["score"] == 1.0
    assert sum(c["total"] for c in report["categories"].values()) \
        == report["total"]
    for case in report["cases"]:
        assert case["checks"] and all(ch["passed"] for ch in case["checks"])
        assert case["score"] == 1.0


def test_run_evals_is_deterministic():
    def fingerprint(report):
        return [(c["id"], c["passed"], c["score"],
                 [(ch["name"], ch["passed"]) for ch in c["checks"]])
                for c in report["cases"]]
    assert fingerprint(run_evals()) == fingerprint(run_evals())


def test_run_evals_only_filter():
    safety = run_evals(only=["safety"])
    assert safety["total"] >= 5
    assert all(c["category"] == "safety" for c in safety["cases"])
    one = run_evals(only=["plan-quality", "read-then-edit"])
    assert {c["id"] for c in one["cases"]} == {"plan-quality",
                                               "read-then-edit"}
    with pytest.raises(SafetyError, match="unknown eval"):
        run_evals(only=["no-such-case"])


def test_format_scorecard():
    text = format_scorecard(run_evals(only=["plan-quality"]))
    assert "plan-quality" in text and "PASS" in text
    assert "TOTAL: 1/1 passed" in text
    failing = {"suite": "aegis-builtin", "version": 1, "total": 1,
               "passed": 0, "failed": 1, "score": 0.0,
               "categories": {"safety": {"passed": 0, "total": 1,
                                         "score": 0.0}},
               "cases": [{"id": "x", "title": "X", "category": "safety",
                          "passed": False, "score": 0.5,
                          "checks": [{"name": "boom", "passed": False,
                                      "detail": "it broke"}]}]}
    text = format_scorecard(failing)
    assert "FAIL" in text and "✗ boom — it broke" in text


def test_cli_eval_table_and_exit_code(capsys):
    assert main(["eval", "--only", "plan-quality"]) == 0
    out = capsys.readouterr().out
    assert "TOTAL: 1/1 passed" in out


def test_cli_eval_json(capsys):
    assert main(["eval", "--json", "--only", "safety"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["failed"] == 0 and report["total"] >= 5
    assert all(c["category"] == "safety" for c in report["cases"])


def test_cli_eval_list(capsys):
    assert main(["eval", "--list"]) == 0
    out = capsys.readouterr().out
    assert "secret-read-refused" in out and "plan-quality" in out
    assert main(["eval", "--list", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["cases"]


def test_cli_eval_unknown_case_and_fail_under(capsys):
    assert main(["eval", "--only", "nope"]) == 2
    assert "unknown eval" in capsys.readouterr().err
    assert main(["eval", "--only", "plan-quality",
                 "--fail-under", "1.01"]) == 1
    capsys.readouterr()
    assert main(["eval", "--only", "plan-quality",
                 "--fail-under", "0.5"]) == 0


def test_cli_eval_needs_no_config_or_key(tmp_path, capsys):
    missing = tmp_path / "no-config-here.json"
    assert main(["--config", str(missing), "eval",
                 "--only", "spend-cap-hard-stop"]) == 0
    assert not missing.exists()


# ------------------------------------------------------- export / import
def sample_task():
    return {
        "id": "abc123", "prompt": "fix the thing",
        "workspace": "/home/someuser/projects/secret-project",
        "mode": "approve-writes", "provider": "relay", "model": "m1",
        "demo": False, "status": "done",
        "created_at": 1000.0, "updated_at": 2000.0,
        "api_key": FAKE_KEY, "_agent": object(),
        "pending_approval": {"request_id": "x"},
        "result": {"status": "done", "final": "fixed", "steps": 3,
                   "todos": [{"text": "fix", "status": "done"}],
                   "spend": {"total_tokens": 42, "cost_usd": 0.01}},
        "todos": [{"text": "fix", "status": "done"}],
        "checkpoints": [{"id": "cp-1", "ts": 1500.0, "label": "before write",
                         "files": {"app.py": f"KEY = '{FAKE_KEY}'"}}],
        "spend": {"total_tokens": 42, "cost_usd": 0.01},
    }


def test_export_is_whitelisted_and_redacted():
    doc = export_session(
        sample_task(),
        messages=[{"role": "user", "content": f"my key is {FAKE_KEY}"},
                  {"role": "assistant", "content": "ok"}],
        events=[{"type": "done", "final": f"used {FAKE_KEY}"}],
        secrets=[FAKE_KEY])
    blob = json.dumps(doc)
    assert doc["format"] == EXPORT_FORMAT and doc["version"] == 1
    assert FAKE_KEY not in blob
    assert "api_key" not in blob and "_agent" not in blob
    assert "pending_approval" not in blob
    # Workspace path reduced to basename; checkpoint contents dropped.
    assert doc["task"]["workspace_name"] == "secret-project"
    assert "/home/someuser" not in blob
    assert doc["checkpoints"][0]["files"] == ["app.py"]
    assert "audit" not in doc  # opt-in only


def test_export_include_audit():
    doc = export_session(sample_task(), messages=[], events=[],
                         audit=[{"event": "tool_call", "tool": "read_file"}],
                         include_audit=True)
    assert doc["audit"] == [{"event": "tool_call", "tool": "read_file"}]


def test_export_validate_roundtrip():
    doc = export_session(
        sample_task(),
        messages=[{"role": "user", "content": "hi"}],
        events=[{"type": "plan", "text": "PLAN: do it"}])
    session = validate_import(doc)
    assert session["task"]["prompt"] == "fix the thing"
    assert session["messages"][0]["content"] == "hi"
    assert session["events"][0]["type"] == "plan"
    # Wrapper forms and raw JSON text are accepted too.
    assert validate_import({"session": doc})["task"]["id"] == "abc123"
    assert validate_import(json.dumps(doc))["task"]["id"] == "abc123"


def valid_doc(**overrides):
    doc = export_session(sample_task(), messages=[], events=[])
    doc.update(overrides)
    return doc


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(format="something-else"),
    lambda d: d.update(version=2),
    lambda d: d.update(version=None),
    lambda d: d.update(task="not-a-dict"),
    lambda d: d["task"].update(mode="yolo"),
    lambda d: d["task"].update(status="exploded"),
    lambda d: d["task"].update(workspace_name="../etc"),
    lambda d: d["task"].update(workspace_name="a/b"),
    lambda d: d.update(messages=[{"role": "root", "content": "hi"}]),
    lambda d: d.update(messages=[{"role": "user", "content": 42}]),
    lambda d: d.update(events=[{"no_type": True}]),
    lambda d: d.update(events=[{"type": "x"}] * 5001),
    lambda d: d.update(messages=[{"role": "user", "content": "x"}] * 2001),
    lambda d: d["task"].update(api_key=FAKE_KEY),
    lambda d: d.update(events=[{"type": "x",
                                "arguments": {"password": "hunter2"}}]),
    lambda d: d.update(checkpoints=[{"id": "cp-1", "label": "x",
                                     "files": ["../escape.txt"]}]),
    lambda d: d.update(checkpoints=[{"id": "cp-1", "label": "x",
                                     "files": ["/etc/passwd"]}]),
    lambda d: d.update(checkpoints=[{"id": "cp-1", "label": "x",
                                     "files": ["C:\\Windows\\evil"]}]),
    lambda d: d.update(checkpoints=[{"id": "cp-1", "label": "x",
                                     "files": [".env"]}]),
    lambda d: d.update(checkpoints=[{"id": "cp-1", "label": "x",
                                     "files": {"app.py": "contents"}}]),
])
def test_import_rejects_invalid_documents(mutate):
    doc = valid_doc()
    mutate(doc)
    with pytest.raises(SafetyError, match="invalid session import"):
        validate_import(doc)


def test_import_rejects_oversized_and_garbage():
    with pytest.raises(SafetyError, match="exceeds"):
        validate_import(valid_doc(), max_bytes=10)
    with pytest.raises(SafetyError, match="exceeds"):
        validate_import("x" * 100, max_bytes=10)
    with pytest.raises(SafetyError, match="not valid JSON"):
        validate_import("{not json")
    with pytest.raises(SafetyError, match="JSON object"):
        validate_import([1, 2, 3])
    big = valid_doc()
    big["task"]["prompt"] = "x" * 100_001
    with pytest.raises(SafetyError, match="task.prompt"):
        validate_import(big)


def test_import_redacts_secrets_in_content():
    doc = valid_doc()
    doc["task"]["prompt"] = f"use {FAKE_KEY} please"
    doc["messages"] = [{"role": "user", "content": f"key {FAKE_KEY}"}]
    session = validate_import(doc)
    assert FAKE_KEY not in json.dumps(session)


@pytest.fixture()
def manager(tmp_path):
    return TaskManager(config=default_config(),
                       session_dir=tmp_path / "sessions",
                       audit_path=tmp_path / "audit.jsonl")


def test_import_into_manager_new_id_read_only(manager, ws):
    doc = valid_doc()
    doc["task"]["status"] = "working"  # non-terminal coerces to done
    doc["events"] = [{"type": "plan", "task_id": "abc123", "text": "p"},
                     {"type": "done", "task_id": "abc123", "final": "ok"}]
    task = import_into_manager(manager, doc, workspace=str(ws))
    assert task["id"] != "abc123"
    assert task["status"] == "done"
    assert task["prompt"] == "fix the thing"
    assert task["todos"] == [{"text": "fix", "status": "done"}]
    assert task["checkpoints"][0]["files"] == ["app.py"]
    assert task["spend"]["total_tokens"] == 42
    events, status = manager.get_events(task["id"])
    assert status == "done"
    assert all(e["task_id"] == task["id"] for e in events)
    # Persisted copy with owner-only permissions.
    persisted = manager.session_dir / f"{task['id']}.json"
    assert persisted.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(persisted.stat().st_mode) == 0o600
    assert FAKE_KEY not in persisted.read_text()
    # Read-only: undo and follow-up runs are refused with a clear error.
    with pytest.raises(SafetyError, match="read-only"):
        manager.undo(task["id"])
    agent = manager._tasks[task["id"]]["_agent"]
    with pytest.raises(SafetyError, match="read-only"):
        agent.run("continue please")


def test_export_from_manager_roundtrip(manager, ws):
    created = manager.create_task("demo please", str(ws), mode="full-auto",
                                  demo=True)
    manager.wait(created["id"], timeout=15)
    doc = export_from_manager(manager, created["id"], include_audit=True)
    assert doc["task"]["prompt"] == "demo please"
    assert doc["task"]["workspace_name"] == ws.name
    assert doc["messages"] and doc["events"]
    assert doc["audit"]
    assert FAKE_KEY not in json.dumps(doc)
    imported = import_into_manager(manager, doc, workspace=str(ws))
    assert imported["id"] != created["id"]
    assert imported["status"] == "done"
    with pytest.raises(SafetyError, match="unknown task"):
        export_from_manager(manager, "no-such-task")


# ------------------------------------------------------------------ server
@pytest.fixture()
def server(tmp_path, ws):
    config_path = tmp_path / "config.json"
    srv = make_server(port=0, workspace=str(ws),
                      static_dir=str(REPO / "static"),
                      config_path=str(config_path),
                      session_dir=str(tmp_path / "sessions"),
                      audit_path=str(tmp_path / "audit.jsonl"),
                      auth_token=TOKEN)
    thread = threading.Thread(
        target=lambda: srv.serve_forever(poll_interval=0.05), daemon=True)
    thread.start()
    yield srv, ws
    srv.shutdown()
    srv.server_close()


def request(srv, method, path, body=None, token=TOKEN):
    conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1],
                                      timeout=30)
    headers = {}
    if token is not None:
        headers["X-Aegis-Token"] = token
    payload = json.dumps(body) if body is not None else None
    if payload is not None:
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=payload, headers=headers)
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    try:
        data = json.loads(raw.decode())
    except (json.JSONDecodeError, UnicodeDecodeError):
        data = raw.decode("utf-8", "replace")
    return resp.status, data, dict(resp.getheaders())


def test_server_evals_endpoints(server):
    srv, _ = server
    status, _, _ = request(srv, "GET", "/api/evals", token=None)
    assert status == 401
    status, data, _ = request(srv, "GET", "/api/evals")
    assert status == 200
    assert data["suite"] == "aegis-builtin"
    assert {c["id"] for c in data["cases"]} == set(CASE_IDS)

    status, _, _ = request(srv, "POST", "/api/evals/run", {}, token=None)
    assert status == 401
    status, report, _ = request(srv, "POST", "/api/evals/run",
                                {"only": ["safety"]})
    assert status == 200
    assert report["failed"] == 0 and report["total"] >= 5
    assert all(c["passed"] for c in report["cases"])
    status, data, _ = request(srv, "POST", "/api/evals/run",
                              {"only": ["nope"]})
    assert status == 400 and "unknown eval" in data["error"]
    status, _, _ = request(srv, "POST", "/api/evals/run", {"only": "safety"})
    assert status == 400


def test_server_export_import_roundtrip(server):
    srv, _ = server
    status, task, _ = request(srv, "POST", "/api/demo", {})
    assert status == 201
    task_id = task["id"]
    wait_until(lambda: request(srv, "GET", f"/api/tasks/{task_id}")[1]
               .get("status") in ("done", "error"), timeout=15)

    status, _, _ = request(srv, "GET", f"/api/tasks/{task_id}/export",
                           token=None)
    assert status == 401
    status, doc, headers = request(srv, "GET",
                                   f"/api/tasks/{task_id}/export")
    assert status == 200
    assert doc["format"] == EXPORT_FORMAT
    assert "attachment" in headers["Content-Disposition"]
    assert f"aegis-session-{task_id}.json" in headers["Content-Disposition"]
    assert TOKEN not in json.dumps(doc)
    assert "audit" not in doc
    status, doc_audit, _ = request(
        srv, "GET", f"/api/tasks/{task_id}/export?include_audit=1")
    assert status == 200 and doc_audit["audit"]
    status, _, _ = request(srv, "GET", "/api/tasks/nope/export")
    assert status == 404

    status, imported, _ = request(srv, "POST", "/api/sessions/import", doc)
    assert status == 201
    assert imported["id"] != task_id
    assert imported["status"] == "done"
    status, fetched, _ = request(srv, "GET", f"/api/tasks/{imported['id']}")
    assert status == 200 and fetched["prompt"] == doc["task"]["prompt"]
    # Imported events stream back over SSE and then close (terminal).
    status, events_text, _ = request(
        srv, "GET", f"/api/tasks/{imported['id']}/events")
    assert status == 200 and '"done"' in events_text


def test_server_import_rejections(server):
    srv, _ = server
    status, _, _ = request(srv, "POST", "/api/sessions/import",
                           valid_doc(), token=None)
    assert status == 401
    traversal = valid_doc()
    traversal["checkpoints"] = [{"id": "cp-1", "label": "x",
                                 "files": ["../../etc/passwd"]}]
    status, data, _ = request(srv, "POST", "/api/sessions/import", traversal)
    assert status == 400 and "traversal" in data["error"]
    credential = valid_doc()
    credential["task"]["api_key"] = FAKE_KEY
    status, data, _ = request(srv, "POST", "/api/sessions/import", credential)
    assert status == 400 and FAKE_KEY not in json.dumps(data)
    oversized = valid_doc()
    oversized["task"]["prompt"] = "x" * 1_100_000
    status, _, _ = request(srv, "POST", "/api/sessions/import", oversized)
    assert status == 400
    status, _, _ = request(srv, "POST", "/api/sessions/import",
                           {"format": "nope", "version": 1})
    assert status == 400


def test_server_serves_palette_and_evals_ui(server):
    srv, _ = server
    status, html, _ = request(srv, "GET", f"/?token={TOKEN}", token=None)
    assert status == 200
    for marker in ('id="palette-back"', 'id="palette-input"',
                   'data-tab="evals"', 'id="pane-evals"',
                   'id="btn-export"', 'id="btn-import"',
                   'id="import-file"', 'id="btn-palette"'):
        assert marker in html, marker


# ---------------------------------------------------------------------- UI
def test_ui_command_palette_wiring():
    assert 'id="palette-list"' in INDEX_HTML
    assert "function openPalette()" in INDEX_HTML
    assert "function fuzzyScore(" in INDEX_HTML
    assert "paletteActions()" in INDEX_HTML
    # Ctrl/Cmd+K opens the palette (it no longer creates a task).
    assert re.search(r'key\.toLowerCase\(\)==="k"[^}]*openPalette\(\)',
                     INDEX_HTML, re.S)
    for action in ("New task", "Switch to task: ", "Open settings",
                   "Run evals", "Export session", "Import session",
                   "Set mode: ", "Keyboard shortcuts"):
        assert action in INDEX_HTML, action
    # Arrow-key navigation + focus restore.
    assert '"ArrowDown"' in INDEX_HTML and '"ArrowUp"' in INDEX_HTML
    assert "palette.lastFocus" in INDEX_HTML
    assert "aria-activedescendant" in INDEX_HTML


def test_ui_keyboard_shortcuts():
    assert "function showShortcuts()" in INDEX_HTML
    assert 'e.key==="?"' in INDEX_HTML
    assert "isTypingTarget(e.target)" in INDEX_HTML
    assert '"Alt + 1' in INDEX_HTML
    assert '["editor","terminal","artifacts","audit","evals","settings"]' \
        in INDEX_HTML


def test_ui_export_import_and_evals_wiring():
    assert "/api/sessions/import" in INDEX_HTML
    assert "/export" in INDEX_HTML and "include_audit=1" in INDEX_HTML
    assert "/api/evals/run" in INDEX_HTML and "/api/evals" in INDEX_HTML
    assert "function renderEvals()" in INDEX_HTML
    assert "function exportSession(" in INDEX_HTML
    assert "function importSessionFile(" in INDEX_HTML
    assert "MAX_IMPORT_BYTES=1000000" in INDEX_HTML
    assert 'accept=".json,application/json"' in INDEX_HTML


def test_ui_new_code_uses_textcontent_only():
    start = INDEX_HTML.index("Command palette, keyboard shortcuts")
    end = INDEX_HTML.index("/* ---------------- boot ---------------- */")
    section = INDEX_HTML[start:end]
    assert ".innerHTML" not in section
    assert "textContent" in section
    assert "createElement" in section
    assert "document.write" not in section


@pytest.mark.skipif(not shutil.which("node"), reason="node not available")
def test_ui_javascript_parses(tmp_path):
    scripts = re.findall(r"<script>(.*?)</script>", INDEX_HTML, re.S)
    assert scripts
    js_file = tmp_path / "ui.js"
    js_file.write_text("\n".join(scripts), encoding="utf-8")
    result = subprocess.run(["node", "--check", str(js_file)],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
