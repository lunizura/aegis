"""PyInstaller entrypoint for Aegis Desktop."""
from __future__ import annotations

import argparse
from pathlib import Path

from aegis.desktop import launch_desktop


def main() -> int:
    parser = argparse.ArgumentParser(prog="Aegis", description="Aegis Desktop")
    parser.add_argument("--workspace", default=str(Path.home()))
    parser.add_argument("--persist", action="store_true",
                        help="persist chat sessions to disk instead of private ephemeral mode")
    parser.add_argument("--width", type=int, default=1280)
    parser.add_argument("--height", type=int, default=840)
    parser.add_argument("--config", default=None)
    args = parser.parse_args()
    return launch_desktop(
        workspace=args.workspace,
        config_path=args.config,
        private=not args.persist,
        width=args.width,
        height=args.height,
    )


if __name__ == "__main__":
    raise SystemExit(main())
