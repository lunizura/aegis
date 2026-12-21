"""Native desktop wrapper for Aegis (Edge WebView2 via pywebview).

Runs Aegis's local server on an ephemeral loopback port (127.0.0.1:0) with
an in-memory per-launch auth token and renders the full Aegis UI (Settings,
Providers, Presets, Spend Caps, Canary Probe, Chat) in a native window.

Privacy model (default ``private=True``):
- Settings (``~/.config/aegis/config.json``) and aggregate spend totals
  persist normally so provider keys, models, and caps stay configured.
- Chat sessions and prompt audit logs live in a temporary private vault
  and WebView2 runs in ``private_mode=True`` (no browser cache/history).
- On window close, all temporary chat/audit files are overwritten and
  removed so zero chat transcripts remain on disk.
- The per-launch HTTP auth token stays strictly in process memory and is
  never printed to stdout/stderr, preventing other local tools/agents
  from querying the running UI or reading active chats.
"""
from __future__ import annotations

import atexit
import ctypes
import os
import secrets as _secrets
import shutil
import sys
import tempfile
import threading
from pathlib import Path
from typing import Optional

from .server import make_server


def resolve_static_dir(explicit: Optional[str | Path] = None) -> Path:
    """Locate Aegis's static assets in dev, installed, or PyInstaller builds."""
    if explicit:
        return Path(explicit).expanduser().resolve()
    candidates = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(Path(meipass) / "static")
    candidates.append(Path(__file__).resolve().parent.parent / "static")
    candidates.append(Path(sys.prefix) / "share" / "aegis" / "static")
    for cand in candidates:
        if cand.is_dir() and (cand / "index.html").is_file():
            return cand.resolve()
    return candidates[0]


def _secure_wipe_dir(path: Path) -> None:
    """Overwrite files in *path* with zeros before unlinking the directory."""
    if not path.exists():
        return
    try:
        for root, _, files in os.walk(path, topdown=False):
            for name in files:
                fpath = Path(root) / name
                try:
                    size = fpath.stat().st_size
                    if size > 0:
                        with open(fpath, "r+b") as fh:
                            fh.write(b"\x00" * min(size, 16_000_000))
                            fh.flush()
                            os.fsync(fh.fileno())
                except OSError:
                    pass
                try:
                    fpath.unlink(missing_ok=True)
                except OSError:
                    pass
    finally:
        shutil.rmtree(path, ignore_errors=True)


def _set_windows_app_id(app_id: str = "Aegis.Desktop.App") -> None:
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(app_id)
    except Exception:
        pass


def _apply_windows_dark_titlebar(window_title: str) -> None:
    """Enable native dark titlebar on Windows 10/11 via DWM."""
    if sys.platform != "win32":
        return
    try:
        hwnd = ctypes.windll.user32.FindWindowW(None, window_title)
        if not hwnd:
            return
        dwmapi = ctypes.windll.dwmapi
        dark = ctypes.c_int(1)
        # 20 = DWMWA_USE_IMMERSIVE_DARK_MODE (Win10 20H1+ / Win11), 19 = older Win10
        for attr in (20, 19):
            dwmapi.DwmSetWindowAttribute(
                hwnd, attr, ctypes.byref(dark), ctypes.sizeof(dark))
    except Exception:
        pass


def launch_desktop(
    *,
    workspace: str | Path = ".",
    config_path: Optional[str | Path] = None,
    static_dir: Optional[str | Path] = None,
    private: bool = True,
    width: int = 1280,
    height: int = 840,
    debug: bool = False,
) -> int:
    """Launch Aegis as a native desktop window."""
    try:
        import webview  # type: ignore
    except ImportError as exc:
        sys.stderr.write(
            "pywebview is required for desktop mode. "
            "Install with: pip install pywebview\n"
        )
        raise SystemExit(2) from exc

    _set_windows_app_id()

    resolved_static = resolve_static_dir(static_dir)
    icon_file = resolved_static / "aegis.ico"
    icon_path = str(icon_file) if icon_file.is_file() else None

    ws_path = Path(workspace).expanduser()
    if not ws_path.exists() or not ws_path.is_dir():
        ws_path = Path.home()

    token = _secrets.token_urlsafe(32)
    server = make_server(
        port=0,
        workspace=str(ws_path.resolve()),
        static_dir=resolved_static,
        config_path=config_path,
        auth_token=token,
        allow_any_workspace=True,
        ephemeral=bool(private),
    )
    bound_port = server.server_address[1]
    url = f"http://127.0.0.1:{bound_port}/?token={token}"

    server_thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.25},
        name="aegis-desktop-server",
        daemon=True,
    )
    server_thread.start()

    title = "Aegis — Private" if private else "Aegis"
    window = webview.create_window(
        title,
        url=url,
        width=max(820, int(width)),
        height=max(560, int(height)),
        min_size=(820, 560),
        resizable=True,
        text_select=True,
        background_color="#131316",
    )

    def _on_shown() -> None:
        _apply_windows_dark_titlebar(title)

    if window is not None and hasattr(window, "events"):
        window.events.shown += _on_shown

    gui = "edgechromium" if sys.platform == "win32" else None
    try:
        webview.start(
            gui=gui,
            debug=debug,
            private_mode=bool(private),
            icon=icon_path,
        )
    finally:
        try:
            server.shutdown()
        except Exception:
            pass
        try:
            server.server_close()
        except Exception:
            pass
        server_thread.join(timeout=3.0)
    return 0
