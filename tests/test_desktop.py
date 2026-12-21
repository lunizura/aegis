"""Tests for native desktop launcher, RAM-only private chats, and live config."""
from __future__ import annotations

import json
import sys
import time
import types
import urllib.error
import urllib.request
from pathlib import Path

from aegis.cli import main as cli_main
from aegis.config import load_config
from aegis.desktop import _secure_wipe_dir, launch_desktop, resolve_static_dir
from aegis.manager import TaskManager


def test_resolve_static_dir_finds_repo_static():
    static = resolve_static_dir()
    assert static.is_dir()
    assert (static / "index.html").is_file()
    assert (static / "aegis.ico").is_file()


def test_resolve_static_dir_prefers_meipass(tmp_path, monkeypatch):
    bundle_static = tmp_path / "static"
    bundle_static.mkdir()
    (bundle_static / "index.html").write_text("<html></html>", encoding="utf-8")
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    assert resolve_static_dir() == bundle_static.resolve()


def test_secure_wipe_dir_removes_nested_files(tmp_path):
    vault = tmp_path / "vault"
    sub = vault / "sessions"
    sub.mkdir(parents=True)
    secret_file = sub / "chat1.json"
    secret_file.write_text('{"messages":["private chat"]}', encoding="utf-8")
    _secure_wipe_dir(vault)
    assert not vault.exists()


def test_ephemeral_manager_writes_zero_chat_or_audit_files(tmp_path):
    session_dir = tmp_path / "sessions"
    audit_path = tmp_path / "audit.jsonl"
    cfg_path = tmp_path / "config.json"
    mgr = TaskManager(config_path=cfg_path, session_dir=session_dir,
                      audit_path=audit_path, ephemeral=True)
    task = mgr.create_task("hello secret chat", workspace=tmp_path,
                           mode="full-auto", demo=True)
    # Wait for demo task completion
    deadline = time.time() + 10
    while time.time() < deadline:
        t = mgr.get_task(task["id"])
        if t and t["status"] in ("done", "error"):
            break
        time.sleep(0.05)
    assert mgr.get_task(task["id"])["status"] == "done"
    # Zero chat or audit files ever hit disk
    assert not session_dir.exists()
    assert not audit_path.exists()
    # Audit still works in RAM inside the app
    assert mgr.verify_audit()["ok"] is True
    assert len(mgr.audit_tail(50)) > 0


def test_cli_set_prompt_and_live_config_sync(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.json"
    rc = cli_main([
        "--config", str(cfg_path),
        "config", "set-prompt",
        "--preset", "cybersec",
        "--prompt", "Be ultra concise and direct.",
    ])
    assert rc == 0
    cfg = load_config(cfg_path)
    assert cfg["preset_prompts"]["cybersec"] == "Be ultra concise and direct."

    # Reset back to default
    rc = cli_main([
        "--config", str(cfg_path),
        "config", "set-prompt",
        "--preset", "cybersec",
        "--reset",
    ])
    assert rc == 0
    assert "cybersec" not in load_config(cfg_path)["preset_prompts"]


def test_launch_desktop_private_mode_ram_only_and_live_settings(tmp_path, monkeypatch):
    captured = {}

    class _FakeHook:
        def __iadd__(self, fn):
            return self

    class _FakeEvents:
        def __init__(self):
            self.shown = _FakeHook()

    class _FakeWindow:
        def __init__(self):
            self.events = _FakeEvents()

    fake_webview = types.ModuleType("webview")

    def fake_create_window(title, url=None, **kwargs):
        captured["title"] = title
        captured["url"] = url
        captured["kwargs"] = kwargs
        return _FakeWindow()

    cfg_path = tmp_path / "config.json"

    def fake_start(**kwargs):
        captured["start_kwargs"] = kwargs
        url = captured["url"]
        base_url, query = url.split("?", 1)
        token = query.split("token=")[1]
        # Unauthenticated loopback request must be rejected (401)
        try:
            urllib.request.urlopen(base_url, timeout=5)
            captured["unauth_status"] = 200
        except urllib.error.HTTPError as exc:
            captured["unauth_status"] = exc.code
        # External settings edit while desktop app is running is picked up live
        cli_main([
            "--config", str(cfg_path),
            "config", "set-prompt",
            "--preset", "general",
            "--prompt", "Live external prompt update",
        ])
        req = urllib.request.Request(
            f"{base_url}api/presets",
            headers={"X-Aegis-Token": token},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            presets = json.loads(resp.read().decode("utf-8"))["presets"]
            gen = [p for p in presets if p["id"] == "general"][0]
            captured["live_prompt"] = gen["system_prompt"]

    fake_webview.create_window = fake_create_window
    fake_webview.start = fake_start
    monkeypatch.setitem(sys.modules, "webview", fake_webview)

    rc = launch_desktop(workspace=tmp_path, config_path=cfg_path, private=True)
    assert rc == 0
    assert captured["title"] == "Aegis — Private"
    assert captured["start_kwargs"]["private_mode"] is True
    assert captured["unauth_status"] == 401
    assert captured["live_prompt"] == "Live external prompt update"
