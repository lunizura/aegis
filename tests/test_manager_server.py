"""Task manager (multi-task, approvals, inbox) and the HTTP API server
(ephemeral port, auth token, Host/Origin checks). No external network."""
import http.client
import json
import threading

import pytest

from aegis.config import default_config, save_config
from aegis.manager import TaskManager
from aegis.safety import SafetyError
from aegis.server import make_server
from conftest import wait_until

FAKE_KEY = "sk-testFAKEkey1234567890abcd"
TOKEN = "test-auth-token-123"


@pytest.fixture()
def manager(tmp_path):
    return TaskManager(config=default_config(),
                       session_dir=tmp_path / "sessions",
                       audit_path=tmp_path / "audit.jsonl")


# ---------------------------------------------------------------- manager

def test_manager_demo_task_completes(manager, ws):
    task = manager.create_task("demo please", str(ws), mode="full-auto",
                               demo=True)
    assert task["status"] in ("planning", "working")
    finished = manager.wait(task["id"], timeout=15)
    assert finished["status"] == "done"
    assert (ws / "demo.txt").read_text().startswith("Hello, Aegis")
    assert finished["checkpoints"]
    assert finished["spend"]["total_tokens"] > 0


def test_manager_inbox_records_completion(manager, ws):
    task = manager.create_task("demo", str(ws), mode="full-auto", demo=True)
    manager.wait(task["id"], timeout=15)
    assert len(manager.inbox) == 1
    entry = manager.inbox[0]
    assert entry["task_id"] == task["id"]
    assert entry["status"] == "done"


def test_manager_list_and_get(manager, ws):
    a = manager.create_task("demo a", str(ws), mode="full-auto", demo=True)
    b = manager.create_task("demo b", str(ws), mode="full-auto", demo=True)
    manager.wait(a["id"], timeout=15)
    manager.wait(b["id"], timeout=15)
    listed = manager.list_tasks()
    assert {t["id"] for t in listed} == {a["id"], b["id"]}
    assert all(t["status"] == "done" for t in listed)
    assert manager.get_task(a["id"])["prompt"] == "demo a"
    assert manager.get_task("no-such-task") is None


def test_manager_parallel_tasks_both_finish(manager, tmp_path):
    ws1 = tmp_path / "ws1"
    ws2 = tmp_path / "ws2"
    ws1.mkdir()
    ws2.mkdir()
    a = manager.create_task("demo", str(ws1), mode="full-auto", demo=True)
    b = manager.create_task("demo", str(ws2), mode="full-auto", demo=True)
    assert manager.wait(a["id"], timeout=15)["status"] == "done"
    assert manager.wait(b["id"], timeout=15)["status"] == "done"
    assert (ws1 / "demo.txt").exists() and (ws2 / "demo.txt").exists()
    assert len(manager.inbox) == 2


def test_manager_empty_prompt_rejected(manager, ws):
    with pytest.raises(SafetyError):
        manager.create_task("   ", str(ws), demo=True)


def test_manager_no_provider_configured(manager, ws):
    with pytest.raises(SafetyError):
        manager.create_task("real task", str(ws), demo=False)



def drive_approvals(manager, task_id, decision):
    """Approve/deny every pending request until the task is terminal."""
    seen = set()
    for _ in range(20):
        def probe():
            task = manager.get_task(task_id)
            if task["status"] in ("done", "error"):
                return ("terminal", task)
            pending = task["pending_approval"]
            if pending and pending["request_id"] not in seen:
                return ("pending", pending)
            return None
        kind, value = wait_until(probe, timeout=15)
        if kind == "terminal":
            return value
        seen.add(value["request_id"])
        manager.approve(task_id, decision, request_id=value["request_id"])
    raise AssertionError("too many approval rounds")

def test_manager_approval_flow_approve(manager, ws):
    task = manager.create_task("demo", str(ws), mode="approve-writes",
                               demo=True)
    finished = drive_approvals(manager, task["id"], True)
    assert finished["status"] == "done"
    assert manager.wait(task["id"], timeout=15)["status"] == "done"
    assert (ws / "demo.txt").exists()


def test_manager_approval_flow_deny(manager, ws):
    task = manager.create_task("demo", str(ws), mode="approve-writes",
                               demo=True)
    finished = drive_approvals(manager, task["id"], False)
    assert finished["status"] == "done"
    manager.wait(task["id"], timeout=15)
    assert not (ws / "demo.txt").exists()


def test_manager_approve_when_not_waiting_raises(manager, ws):
    task = manager.create_task("demo", str(ws), mode="full-auto", demo=True)
    manager.wait(task["id"], timeout=15)
    with pytest.raises(SafetyError):
        manager.approve(task["id"], True)


def test_manager_approve_unknown_task_raises(manager):
    with pytest.raises(SafetyError):
        manager.approve("no-such-task", True)


def test_manager_send_message_followup(manager, ws):
    task = manager.create_task("demo", str(ws), mode="full-auto", demo=True)
    manager.wait(task["id"], timeout=15)
    reply = manager.send_message(task["id"], "thanks, anything else?")
    assert reply["queued"] is False  # finished task restarts a turn
    finished = manager.wait(task["id"], timeout=15)
    assert finished["status"] == "done"
    assert len(manager.inbox) == 2


def test_manager_checkpoints_and_undo(manager, ws):
    task = manager.create_task("demo", str(ws), mode="full-auto", demo=True)
    manager.wait(task["id"], timeout=15)
    checkpoints = manager.checkpoints(task["id"])
    assert checkpoints
    outcome = manager.undo(task["id"], checkpoints[0]["id"])
    assert "demo.txt" in outcome["restored"]
    assert not (ws / "demo.txt").exists()


def test_manager_audit_tail(manager, ws):
    task = manager.create_task("demo", str(ws), mode="full-auto", demo=True)
    manager.wait(task["id"], timeout=15)
    events = manager.audit_tail()
    kinds = {e["event"] for e in events}
    assert "task_start" in kinds and "task_end" in kinds


def test_manager_events_stream(manager, ws):
    task = manager.create_task("demo", str(ws), mode="full-auto", demo=True)
    manager.wait(task["id"], timeout=15)
    events, status = manager.get_events(task["id"], since=0)
    assert status == "done"
    assert events[-1]["type"] == "done"
    later, _ = manager.get_events(task["id"], since=len(events))
    assert later == []


# ---------------------------------------------------------------- server

@pytest.fixture()
def server(tmp_path, ws):
    static_dir = tmp_path / "static"
    static_dir.mkdir()
    (static_dir / "index.html").write_text(
        "<html><title>Aegis</title><script>"
        "window.TOKEN='__AEGIS_TOKEN__';</script></html>")
    config_path = tmp_path / "config" / "config.json"
    cfg = default_config()
    cfg["providers"] = [{"name": "relay",
                         "base_url": "https://relay.example.com/v1",
                         "api_key": FAKE_KEY, "model": "some-model",
                         "input_rate": 1.0, "output_rate": 2.0}]
    cfg["active_provider"] = "relay"
    save_config(cfg, config_path)
    srv = make_server(port=0, workspace=str(ws), static_dir=str(static_dir),
                      config_path=str(config_path),
                      session_dir=str(tmp_path / "sessions"),
                      audit_path=str(tmp_path / "audit.jsonl"),
                      auth_token=TOKEN)
    thread = threading.Thread(target=lambda: srv.serve_forever(poll_interval=0.05), daemon=True)
    thread.start()
    yield srv, ws, config_path
    srv.shutdown()
    srv.server_close()


def request(srv, method, path, body=None, token=TOKEN, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1],
                                      timeout=10)
    hdrs = dict(headers or {})
    if token is not None:
        hdrs.setdefault("X-Aegis-Token", token)
    payload = json.dumps(body) if body is not None else None
    if payload is not None:
        hdrs.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=payload, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    try:
        data = json.loads(raw.decode())
    except (json.JSONDecodeError, UnicodeDecodeError):
        data = raw.decode("utf-8", "replace")
    return resp.status, data, dict(resp.getheaders())


def wait_task_done(srv, task_id):
    def check():
        status, data, _ = request(srv, "GET", f"/api/tasks/{task_id}")
        assert status == 200
        return data if data["status"] in ("done", "error") else None
    return wait_until(check, timeout=15)


def test_server_requires_auth_token(server):
    srv, _, _ = server
    status, data, _ = request(srv, "GET", "/api/tasks", token=None)
    assert status == 401
    status, _, _ = request(srv, "GET", "/api/tasks", token="wrong-token")
    assert status == 401


def test_server_accepts_bearer_token(server):
    srv, _, _ = server
    status, data, _ = request(srv, "GET", "/api/tasks", token=None,
                              headers={"Authorization": f"Bearer {TOKEN}"})
    assert status == 200
    assert data == {"tasks": [], "inbox": []}


def test_server_host_header_check(server):
    srv, _, _ = server
    status, _, _ = request(srv, "GET", "/api/tasks",
                           headers={"Host": "evil.example.com"})
    assert status == 403


def test_server_origin_check(server):
    srv, _, _ = server
    status, _, _ = request(srv, "GET", "/api/tasks",
                           headers={"Origin": "https://evil.example.com"})
    assert status == 403
    status, _, _ = request(srv, "GET", "/api/tasks",
                           headers={"Origin": "http://127.0.0.1:8765"})
    assert status == 200


def test_server_index_and_token_cookie(server):
    srv, _, _ = server
    status, data, headers = request(srv, "GET", f"/?token={TOKEN}",
                                    token=None)
    assert status == 200
    assert "Aegis" in data
    assert "aegis_token=" in headers.get("Set-Cookie", "")
    assert "SameSite=Strict" in headers["Set-Cookie"]


def test_server_static_traversal_blocked(server):
    srv, _, _ = server
    status, _, _ = request(srv, "GET", "/static/../config/config.json",
                           token=None)
    assert status in (403, 404)


def test_server_config_get_is_masked(server):
    srv, _, _ = server
    status, data, _ = request(srv, "GET", "/api/config")
    assert status == 200
    assert FAKE_KEY not in json.dumps(data)
    assert data["providers"][0]["api_key_set"] is True


def test_server_config_post_roundtrip_keeps_masked_key(server):
    srv, _, config_path = server
    status, current, _ = request(srv, "GET", "/api/config")
    current["mode"] = "plan"
    status, saved, _ = request(srv, "POST", "/api/config", body=current)
    assert status == 200
    assert saved["mode"] == "plan"
    # The real key survived the masked round-trip on disk.
    from aegis.config import load_config
    assert load_config(config_path)["providers"][0]["api_key"] == FAKE_KEY


def test_server_config_post_rejects_http_remote(server):
    srv, _, _ = server
    _, current, _ = request(srv, "GET", "/api/config")
    current["providers"][0]["base_url"] = "http://relay.example.com/v1"
    status, data, _ = request(srv, "POST", "/api/config", body=current)
    assert status == 400
    assert "error" in data


def test_server_demo_endpoint_runs_task(server):
    srv, ws, _ = server
    status, task, _ = request(srv, "POST", "/api/demo", body={})
    assert status == 201
    finished = wait_task_done(srv, task["id"])
    assert finished["status"] == "done"
    assert (ws / "demo.txt").read_text().startswith("Hello, Aegis")
    status, listing, _ = request(srv, "GET", "/api/tasks")
    assert status == 200
    assert [t["id"] for t in listing["tasks"]] == [task["id"]]
    assert listing["inbox"] and listing["inbox"][0]["status"] == "done"


def test_server_tasks_crud_and_unknown(server):
    srv, ws, _ = server
    status, task, _ = request(srv, "POST", "/api/tasks", body={
        "prompt": "demo via tasks", "workspace": str(ws),
        "mode": "full-auto", "demo": True})
    assert status == 201
    assert wait_task_done(srv, task["id"])["status"] == "done"
    status, _, _ = request(srv, "GET", "/api/tasks/no-such-id")
    assert status == 404
    status, data, _ = request(srv, "POST", "/api/tasks",
                              body={"prompt": "", "demo": True})
    assert status == 400


def test_server_models_and_canary_demo(server):
    srv, _, _ = server
    status, data, _ = request(srv, "GET", "/api/models?demo=1")
    assert status == 200
    assert data["models"][0]["id"] == "mock-1"
    status, data, _ = request(srv, "POST", "/api/canary",
                              body={"demo": True})
    assert status == 200
    assert data["match"] is True


def test_server_files_endpoints_and_secret_block(server):
    srv, ws, _ = server
    (ws / "hello.txt").write_text("hello aegis")
    (ws / ".env").write_text("API_KEY=supersecret")
    status, data, _ = request(srv, "GET", "/api/files?path=.")
    assert status == 200
    names = {e["name"]: e for e in data["entries"]}
    assert names["hello.txt"]["secret"] is False
    assert names[".env"]["secret"] is True
    status, data, _ = request(srv, "GET", "/api/file?path=hello.txt")
    assert status == 200 and data["content"] == "hello aegis"
    status, data, _ = request(srv, "GET", "/api/file?path=.env")
    assert status == 400
    assert "supersecret" not in json.dumps(data)


def test_server_checkpoints_and_undo(server):
    srv, ws, _ = server
    _, task, _ = request(srv, "POST", "/api/demo", body={})
    wait_task_done(srv, task["id"])
    status, data, _ = request(
        srv, "GET", f"/api/checkpoints?task_id={task['id']}")
    assert status == 200 and data["checkpoints"]
    status, outcome, _ = request(srv, "POST", "/api/undo", body={
        "task_id": task["id"],
        "checkpoint_id": data["checkpoints"][0]["id"]})
    assert status == 200
    assert not (ws / "demo.txt").exists()


def test_server_audit_endpoint(server):
    srv, _, _ = server
    _, task, _ = request(srv, "POST", "/api/demo", body={})
    wait_task_done(srv, task["id"])
    status, data, _ = request(srv, "GET", "/api/audit")
    assert status == 200
    assert any(e["event"] == "task_end" for e in data["events"])
    assert FAKE_KEY not in json.dumps(data)


def test_server_wipe_requires_confirmation(server):
    srv, _, config_path = server
    status, _, _ = request(srv, "POST", "/api/wipe", body={})
    assert status == 400
    assert config_path.exists()
    status, data, _ = request(srv, "POST", "/api/wipe",
                              body={"confirm": True})
    assert status == 200
    assert data["wiped"]["config"] is True
    assert not config_path.exists()


def test_server_unknown_route_404(server):
    srv, _, _ = server
    status, _, _ = request(srv, "GET", "/api/bogus")
    assert status == 404
