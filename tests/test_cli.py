"""CLI surface: config show/set-provider/wipe and demo run (offline)."""
import json

from aegis.cli import main

FAKE_KEY = "sk-testFAKEkey1234567890abcd"


def test_cli_no_command_shows_help(capsys):
    assert main([]) == 2
    assert "serve" in capsys.readouterr().out


def test_cli_config_show_masks_key(tmp_path, capsys, monkeypatch):
    config = tmp_path / "config.json"
    monkeypatch.setenv("AEGIS_API_KEY", FAKE_KEY)
    assert main(["--config", str(config), "config", "set-provider",
                 "--name", "relay", "--base-url",
                 "https://relay.example.com/v1", "--model", "some-model",
                 "--no-key-prompt"]) == 0
    out = capsys.readouterr().out
    assert FAKE_KEY not in out
    assert main(["--config", str(config), "config", "show"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["providers"][0]["api_key_set"] is True
    assert FAKE_KEY not in json.dumps(shown)


def test_cli_config_wipe_yes(tmp_path, capsys):
    config = tmp_path / "config.json"
    config.write_text("{}")
    assert main(["--config", str(config), "config", "wipe",
                 "--yes"]) == 0
    assert not config.exists()


def test_cli_run_demo(ws, tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    assert main(["run", "demo task", "--workspace", str(ws), "--demo",
                 "--auto", "--session-dir",
                 str(tmp_path / "sessions")]) == 0
    assert (ws / "demo.txt").read_text().startswith("Hello, Aegis")
    assert "status=done" in capsys.readouterr().out


def test_cli_run_without_provider_errors(ws, tmp_path, capsys):
    assert main(["--config", str(tmp_path / "empty.json"), "run", "task",
                 "--workspace", str(ws)]) == 2
    assert "No provider configured" in capsys.readouterr().err
