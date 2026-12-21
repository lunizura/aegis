"""Command line interface.

  python -m aegis serve [--port 8765] [--workspace .]
  python -m aegis run "task" --workspace . [--auto|--mode MODE] [--demo]
  python -m aegis eval [--json] [--list] [--only ID_OR_CATEGORY ...]
  python -m aegis usage [--json]   (cross-task spend ledger + caps)
  python -m aegis config [show|set-provider|wipe]
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import sys

# Only config/safety at module level: --help and `config show` should
# not pay for the agent, providers (ssl/urllib), or the ledger.  The
# heavy imports happen inside the commands that need them.
from .config import (MODES, NETWORK_MODES, configured_secrets,
                     default_data_dir, get_provider, load_config, mask_config,
                     save_config, wipe_config)
from .presets import PRESET_IDS, list_presets
from .safety import AuditLog, SafetyError, SpendTracker


_CONTROL_CHARS = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _term_safe(text) -> str:
    """Strip terminal escape/control sequences from model/tool text.

    Provider or file content printed raw could clear the screen,
    spoof an approval prompt, or use OSC sequences (clipboard,
    hyperlinks) against the user's terminal.
    """
    return _CONTROL_CHARS.sub("", str(text or ""))


def _make_event_printer():
    state = {"streamed": False}

    def printer(event: dict) -> None:
        type_ = event["type"]
        if type_ == "token":
            text = _term_safe(event.get("text", ""))
            if text:
                state["streamed"] = True
                sys.stdout.write(text)
                sys.stdout.flush()
        elif type_ == "plan":
            if event.get("text"):
                print(f"\n[plan] {_term_safe(event.get('text', ''))}")
        elif type_ == "tool_call":
            state["streamed"] = False
            args = json.dumps(event.get("arguments") or {}, default=str)[:200]
            print(f"\n[tool] {_term_safe(event['tool'])} {_term_safe(args)}")
        elif type_ == "tool_result":
            mark = "ok" if event.get("ok") else "FAILED"
            out = _term_safe(event.get("output") or "").strip().splitlines()
            print(f"[result:{mark}] {out[0][:200] if out else ''}")
        elif type_ == "usage":
            usage = event.get("usage") or {}
            spend = event.get("spend") or {}
            ctx = event.get("context") or {}
            tin = int(usage.get("prompt_tokens") or 0)
            tout = int(usage.get("completion_tokens") or 0)
            ttot = int(usage.get("total_tokens") or (tin + tout))
            prefix = "\n" if state["streamed"] else ""
            state["streamed"] = False
            ctx_note = ""
            if ctx.get("fraction_used") is not None:
                ctx_note = f" | ctx {ctx['fraction_used'] * 100:.0f}%"
            print(f"{prefix}[tokens] {ttot} tok ({tin} in / {tout} out) "
                  f"| session {spend.get('total_tokens', 0)} tok "
                  f"${spend.get('cost_usd', 0):.4f}{ctx_note}")
        elif type_ == "compaction":
            print(f"\n[compaction:{event.get('method')}] "
                  f"{event.get('before_tokens')} -> {event.get('after_tokens')} "
                  f"est. tokens, {event.get('dropped_messages')} messages "
                  "summarised")
        elif type_ == "file_mentions":
            print(f"\n[@file] expanded={event.get('expanded')} "
                  f"refused={[r['path'] for r in event.get('refused') or []]}")
        elif type_ == "error":
            print(f"[{event.get('level', 'error')}] "
                  f"{_term_safe(event.get('message', ''))}",
                  file=sys.stderr)
        elif type_ == "done":
            print(f"\n[done] {event.get('steps')} steps")

    return printer, state


def _cli_approval(request: dict) -> bool:
    # Show the *whole* arguments: truncating at 300 chars let a long
    # command hide its destructive tail past the cut-off.
    args = json.dumps(request["arguments"], default=str)
    print(f"\nApproval needed: {_term_safe(request['tool'])} "
          f"{_term_safe(args)}")
    try:
        answer = input("Approve? [y/N] ").strip().lower()
    except EOFError:
        return False
    return answer in ("y", "yes")


def cmd_serve(args) -> int:
    from .server import serve
    serve(port=args.port, workspace=args.workspace,
          static_dir=args.static_dir, config_path=args.config,
          allow_any_workspace=bool(getattr(args, "allow_any_workspace", False)),
          open_browser=bool(getattr(args, "open", False)))
    return 0


def cmd_desktop(args) -> int:
    from .desktop import launch_desktop
    return launch_desktop(
        workspace=args.workspace,
        config_path=args.config,
        static_dir=args.static_dir,
        private=not bool(getattr(args, "persist", False)),
        width=args.width,
        height=args.height,
        debug=bool(getattr(args, "debug", False)),
    )


def cmd_run(args) -> int:
    from .agent import AgentRunner
    from .ledger import SpendLedger
    from .mock import MockProvider
    from .providers import OpenAICompatibleProvider
    cfg = load_config(args.config)
    secrets = configured_secrets(cfg)
    audit = AuditLog(default_data_dir() / "audit.jsonl", extra_secrets=secrets)
    if args.demo:
        provider = MockProvider(audit=audit)
    else:
        provider_cfg = get_provider(cfg, args.provider)
        if not provider_cfg:
            print("No provider configured. Run `python -m aegis config "
                  "set-provider ...` or use --demo.", file=sys.stderr)
            return 2
        provider = OpenAICompatibleProvider(provider_cfg, audit=audit)
    mode = "full-auto" if args.auto else (args.mode or cfg.get("mode")
                                          or "approve-writes")
    caps = cfg.get("spend_caps") or {}
    printer, print_state = _make_event_printer()
    if getattr(args, "no_sandbox_network", False):
        sandbox_network = False
    elif getattr(args, "sandbox_network", False):
        sandbox_network = True
    else:
        sandbox_network = cfg.get("sandbox_network", True) is not False
    network_mode = (getattr(args, "network_mode", None)
                    or cfg.get("network_mode") or "open")
    preset = getattr(args, "preset", None) or cfg.get("preset") or "general"
    preset_override = (cfg.get("preset_prompts") or {}).get(preset)
    agent = AgentRunner(
        provider, args.workspace, mode=mode,
        approval_callback=None if mode == "full-auto" else _cli_approval,
        event_callback=printer,
        max_steps=args.max_steps or cfg.get("max_steps") or 25,
        spend_tracker=SpendTracker(max_tokens=caps.get("max_tokens"),
                                   max_cost_usd=caps.get("max_cost_usd")),
        audit=audit, session_dir=args.session_dir,
        configured_secrets=secrets,
        whitelist=getattr(args, "whitelist", None),
        ledger=None if args.demo else SpendLedger.from_config(
            cfg, getattr(args, "ledger", None)),
        sandbox_mode=getattr(args, "sandbox", None) or cfg.get("sandbox")
        or "auto",
        sandbox_network=sandbox_network,
        network_mode=network_mode,
        preset=preset,
        system_prompt=preset_override,
        web_fetch_allowlist=cfg.get("web_fetch_allowlist") or [],
        model_override=getattr(args, "model", None),
        context_config=cfg.get("context") or {},
        mcp_servers=None if args.demo else (cfg.get("mcp_servers") or []))
    try:
        result = agent.run(args.task)
    finally:
        agent.close()  # stop any MCP server subprocesses
    if result["final"] and not print_state["streamed"]:
        print(_term_safe(result["final"]))
    elif print_state["streamed"]:
        print()
    print(f"status={result['status']} steps={result['steps']} "
          f"tokens={result['spend']['total_tokens']} "
          f"cost=${result['spend']['cost_usd']:.4f} "
          f"checkpoints={[c['id'] for c in result['checkpoints']]}")
    return 0 if result["status"] == "done" else 1


def cmd_usage(args) -> int:
    """Show cross-task spend: today + global vs daily/global caps."""
    from .ledger import SpendLedger, format_status_text
    cfg = load_config(args.config)
    ledger = SpendLedger.from_config(cfg, getattr(args, "ledger", None))
    status = ledger.status()
    if args.json:
        print(json.dumps({**status,
                          "entries": ledger.entries(args.limit)}, indent=2))
    else:
        print(format_status_text(status))
        for entry in ledger.entries(args.limit):
            print(f"  {entry.get('date')} task={entry.get('task_id')} "
                  f"model={entry.get('model')} "
                  f"tokens={entry.get('total_tokens')} "
                  f"cost=${float(entry.get('cost_usd') or 0):.4f}")
    return 0


def cmd_eval(args) -> int:
    """Built-in eval suite: scripted mock provider, offline, no key."""
    from .evals import format_scorecard, list_cases, run_evals
    if args.list:
        cases = list_cases()
        if args.json:
            print(json.dumps({"cases": cases}, indent=2))
        else:
            for case in cases:
                print(f"{case['id']:<28} {case['category']:<13} "
                      f"{case['title']} — {case['description']}")
        return 0
    report = run_evals(only=args.only or None)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_scorecard(report))
    if args.fail_under is not None:
        return 0 if report["score"] >= args.fail_under else 1
    return 0 if report["failed"] == 0 else 1


def cmd_canary(args) -> int:
    """Run the canary model-identity probe against the configured provider."""
    from .ledger import SpendLedger
    from .mock import MockProvider
    from .providers import OpenAICompatibleProvider
    if args.demo:
        report = MockProvider().canary_probe()
    else:
        cfg = load_config(args.config)
        secrets = configured_secrets(cfg)
        audit = AuditLog(default_data_dir() / "audit.jsonl",
                         extra_secrets=secrets)
        provider_cfg = get_provider(cfg, args.provider)
        if not provider_cfg:
            print("No provider configured.", file=sys.stderr)
            return 2
        ledger = SpendLedger.from_config(cfg, getattr(args, "ledger", None))
        ledger.check_before_call()
        report = OpenAICompatibleProvider(
            provider_cfg, audit=audit).canary_probe()
        ledger.record(
            report.get("usage"), provider_cfg.get("input_rate"),
            provider_cfg.get("output_rate"),
            model=report.get("configured_model") or provider_cfg.get("model"),
            provider=provider_cfg.get("name"), task_id="canary")
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        status = "MATCH" if report.get("match") else "MISMATCH"
        print(f"canary: {status} | configured={report.get('configured_model')} "
              f"claimed={_term_safe(report.get('claimed_model'))} "
              f"response_model={_term_safe(report.get('response_model_field'))}")
        for w in report.get("warnings") or []:
            print(f"  warning: {_term_safe(w)}")
    return 0 if report.get("match") else 1


def cmd_audit(args) -> int:
    """Inspect or verify the SHA-256 hash-chained audit log."""
    import shutil
    from pathlib import Path
    audit_path = Path(args.audit_path) if getattr(args, "audit_path", None) \
        else default_data_dir() / "audit.jsonl"
    cfg = load_config(args.config)
    log = AuditLog(audit_path, extra_secrets=configured_secrets(cfg))
    if args.verify:
        verdict = log.verify_chain()
        if args.json:
            print(json.dumps(verdict, indent=2))
        else:
            state = "OK" if verdict["ok"] else f"TAMPERED (line {verdict['first_bad_line']})"
            print(f"Audit chain {audit_path}: {state} "
                  f"({verdict['records']} records, {verdict['legacy']} legacy)")
        return 0 if verdict["ok"] else 1
    events = log.tail(args.tail)
    if args.json:
        print(json.dumps({"events": events}, indent=2))
    else:
        for ev in events:
            print(f"{ev.get('ts')} [{_term_safe(ev.get('event'))}] "
                  f"{_term_safe(json.dumps({k: v for k, v in ev.items() if k not in ('ts', 'event', 'prev_hash', 'hash')}, default=str))}")
    return 0


def cmd_presets(args) -> int:
    """List built-in chat presets and their system prompts."""
    cfg = load_config(args.config)
    presets = list_presets(overrides=cfg.get("preset_prompts"))
    if args.json:
        print(json.dumps({"presets": presets}, indent=2))
        return 0
    for p in presets:
        tag = " (custom)" if p.get("customized") else ""
        print(f"{p['id']:<10} [{p['default_mode']}] {p['name']}{tag}: {p['description']}")
    return 0


def cmd_config(args) -> int:
    import shutil
    action = args.config_action or "show"
    if action == "show":
        print(json.dumps(mask_config(load_config(args.config)), indent=2))
        return 0
    if action == "wipe":
        if not args.yes:
            answer = input("Delete stored config incl. API keys? [y/N] ")
            if answer.strip().lower() not in ("y", "yes"):
                print("Aborted.")
                return 1
        wiped = wipe_config(args.config)
        data_dir = default_data_dir()
        if args.all or args.sessions:
            shutil.rmtree(data_dir / "sessions", ignore_errors=True)
        if args.all or args.audit:
            (data_dir / "audit.jsonl").unlink(missing_ok=True)
        if args.all or args.ledger:
            (data_dir / "spend-ledger.jsonl").unlink(missing_ok=True)
        print("Config wiped." if wiped else "No config file existed.")
        return 0
    if action == "set":
        cfg = load_config(args.config)
        if getattr(args, "mode", None) is not None:
            cfg["mode"] = args.mode
        if getattr(args, "preset", None) is not None:
            cfg["preset"] = args.preset
        if getattr(args, "network_mode", None) is not None:
            cfg["network_mode"] = args.network_mode
        if getattr(args, "sandbox", None) is not None:
            cfg["sandbox"] = args.sandbox
        if getattr(args, "sandbox_network", None) is not None:
            cfg["sandbox_network"] = args.sandbox_network == "on"
        if getattr(args, "max_steps", None) is not None:
            cfg["max_steps"] = args.max_steps
        caps = cfg.setdefault("spend_caps", {})
        for attr, key in (("max_tokens", "max_tokens"),
                          ("max_cost_usd", "max_cost_usd"),
                          ("daily_max_tokens", "daily_max_tokens"),
                          ("daily_max_cost_usd", "daily_max_cost_usd"),
                          ("global_max_tokens", "global_max_tokens"),
                          ("global_max_cost_usd", "global_max_cost_usd")):
            val = getattr(args, attr, None)
            if val is not None:
                caps[key] = None if val <= 0 else val
        saved = save_config(cfg, args.config)
        print(json.dumps(mask_config(saved), indent=2))
        return 0
    if action == "set-provider":
        cfg = load_config(args.config)
        api_key = os.environ.get("AEGIS_API_KEY") or ""
        if not api_key and not args.no_key_prompt:
            api_key = getpass.getpass("API key (hidden, blank to keep): ")
        existing = [p for p in cfg["providers"] if p["name"] == args.name]
        base = dict(existing[0]) if existing else {}
        provider = {
            "name": args.name,
            "base_url": args.base_url or base.get("base_url", ""),
            "api_key": api_key or base.get("api_key", ""),
            "model": args.model or base.get("model", ""),
            "cheap_model": (args.cheap_model
                            if getattr(args, "cheap_model", None) is not None
                            else base.get("cheap_model", "")),
            "strong_model": (args.strong_model
                             if getattr(args, "strong_model", None) is not None
                             else base.get("strong_model", "")),
            "input_rate": (args.input_rate if args.input_rate is not None
                           else base.get("input_rate", 0.0)),
            "output_rate": (args.output_rate if args.output_rate is not None
                            else base.get("output_rate", 0.0)),
            "cheap_input_rate": (
                args.cheap_input_rate
                if getattr(args, "cheap_input_rate", None) is not None
                else base.get("cheap_input_rate", 0.0)),
            "cheap_output_rate": (
                args.cheap_output_rate
                if getattr(args, "cheap_output_rate", None) is not None
                else base.get("cheap_output_rate", 0.0)),
        }
        cfg["providers"] = [p for p in cfg["providers"]
                            if p["name"] != args.name] + [provider]
        cfg["active_provider"] = args.name
        saved = save_config(cfg, args.config)
        print(json.dumps(mask_config(saved), indent=2))
        return 0
    if action == "set-prompt":
        cfg = load_config(args.config)
        pid = (getattr(args, "preset", None) or cfg.get("preset") or "general").strip().lower()
        if pid not in PRESET_IDS:
            print(f"unknown preset: {pid}", file=sys.stderr)
            return 2
        overrides = dict(cfg.get("preset_prompts") or {})
        if getattr(args, "reset", False):
            overrides.pop(pid, None)
        else:
            prompt_text = getattr(args, "prompt", None)
            prompt_file = getattr(args, "prompt_file", None)
            if prompt_file:
                from pathlib import Path
                prompt_text = Path(prompt_file).read_text(encoding="utf-8")
            if not isinstance(prompt_text, str) or not prompt_text.strip():
                print("provide --prompt TEXT, --prompt-file PATH, or --reset",
                      file=sys.stderr)
                return 2
            overrides[pid] = prompt_text.strip()[:16_000]
        cfg["preset_prompts"] = overrides
        saved = save_config(cfg, args.config)
        print(json.dumps({"preset": pid,
                          "preset_prompts": saved.get("preset_prompts", {})},
                         indent=2))
        return 0
    print(f"unknown config action: {action}", file=sys.stderr)
    return 2


def _port_number(value: str) -> int:
    port = int(value)
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"invalid port: {value}")
    return port


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aegis",
                                     description="Aegis local agent harness")
    parser.add_argument("--config", help="config file path "
                                         "(default ~/.config/aegis/config.json)")
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("serve", help="start the local web UI/API server")
    p.add_argument("--port", type=_port_number, default=8765)
    p.add_argument("--workspace", default=".")
    p.add_argument("--static-dir", default=None)
    p.add_argument("--allow-any-workspace", action="store_true",
                   help="allow tasks outside the server workspace")
    p.add_argument("--open", action="store_true",
                   help="open the web UI automatically in your default browser")
    p.add_argument("--config", default=argparse.SUPPRESS)
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("desktop", help="launch the native desktop app (private chat mode by default)")
    p.add_argument("--workspace", default=".")
    p.add_argument("--static-dir", default=None)
    p.add_argument("--persist", action="store_true",
                   help="persist chat sessions to disk instead of wiping on exit")
    p.add_argument("--width", type=int, default=1280)
    p.add_argument("--height", type=int, default=840)
    p.add_argument("--debug", action="store_true")
    p.add_argument("--config", default=argparse.SUPPRESS)
    p.set_defaults(func=cmd_desktop)

    p = sub.add_parser("run", help="run one task in the terminal")
    p.add_argument("task")
    p.add_argument("--workspace", default=".")
    p.add_argument("--auto", action="store_true",
                   help="full-auto mode (no approvals)")
    p.add_argument("--mode", choices=MODES, default=None)
    p.add_argument("--preset", choices=PRESET_IDS, default=None,
                   help="chat preset / system prompt profile")
    p.add_argument("--demo", action="store_true",
                   help="use the scripted mock provider (no network)")
    p.add_argument("--provider", default=None)
    p.add_argument("--model", default=None,
                   help="per-task model override (beats cheap/strong routing)")
    p.add_argument("--max-steps", type=int, default=None)
    p.add_argument("--session-dir", default=None)
    p.add_argument("--whitelist", action="append", default=None,
                   help="explicitly allow reading a secret file for this run")
    p.add_argument("--sandbox", choices=["auto", "always", "never"],
                   default=None,
                   help="OS sandbox for shell (default: config, auto)")
    p.add_argument("--sandbox-network", action="store_true",
                   help="allow network inside the shell sandbox")
    p.add_argument("--no-sandbox-network", action="store_true",
                   help="disable network inside the shell sandbox")
    p.add_argument("--network-mode", choices=NETWORK_MODES, default=None,
                   help="outbound network policy (default: config, open)")
    p.add_argument("--ledger", default=None,
                   help="spend ledger path (default: data dir)")
    p.add_argument("--config", default=argparse.SUPPRESS)
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("canary", help="probe the active provider's claimed model")
    p.add_argument("--provider", default=None)
    p.add_argument("--demo", action="store_true")
    p.add_argument("--json", action="store_true")
    p.add_argument("--ledger", default=None)
    p.add_argument("--config", default=argparse.SUPPRESS)
    p.set_defaults(func=cmd_canary)

    p = sub.add_parser("audit", help="inspect or verify the audit log")
    p.add_argument("--verify", action="store_true",
                   help="verify SHA-256 hash chain integrity")
    p.add_argument("--tail", type=int, default=50)
    p.add_argument("--json", action="store_true")
    p.add_argument("--audit-path", default=None)
    p.add_argument("--config", default=argparse.SUPPRESS)
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("usage", help="show cross-task spend ledger "
                                     "(today + global vs caps)")
    p.add_argument("--json", action="store_true",
                   help="print ledger status + entries as JSON")
    p.add_argument("--limit", type=int, default=20,
                   help="recent entries to show")
    p.add_argument("--ledger", default=None,
                   help="spend ledger path (default: data dir)")
    p.add_argument("--config", default=argparse.SUPPRESS)
    p.set_defaults(func=cmd_usage)

    p = sub.add_parser("eval", help="run the built-in agent eval suite "
                                    "(offline, scripted mock provider)")
    p.add_argument("--json", action="store_true",
                   help="print the full report as JSON")
    p.add_argument("--list", action="store_true",
                   help="list eval cases without running them")
    p.add_argument("--only", nargs="+", metavar="ID_OR_CATEGORY",
                   help="run only these case ids or categories "
                        "(tool-use, safety, plan-quality)")
    p.add_argument("--fail-under", type=float, default=None, metavar="SCORE",
                   help="exit 1 if the overall score is below SCORE (0-1); "
                        "default: exit 1 if any case fails")
    p.add_argument("--config", default=argparse.SUPPRESS)
    p.set_defaults(func=cmd_eval)

    p = sub.add_parser("presets", help="list built-in chat presets")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_presets)

    p = sub.add_parser("config", help="show / set-provider / set / set-prompt / wipe config")
    p.add_argument("config_action", nargs="?",
                   choices=["show", "set-provider", "set", "set-prompt", "wipe"],
                   default="show")
    p.add_argument("--name", default="default")
    p.add_argument("--base-url", default="")
    p.add_argument("--model", default="")
    p.add_argument("--cheap-model", default=None)
    p.add_argument("--strong-model", default=None)
    p.add_argument("--input-rate", type=float, default=None,
                   help="USD per 1M input tokens")
    p.add_argument("--output-rate", type=float, default=None,
                   help="USD per 1M output tokens")
    p.add_argument("--cheap-input-rate", type=float, default=None)
    p.add_argument("--cheap-output-rate", type=float, default=None)
    p.add_argument("--mode", choices=MODES, default=None)
    p.add_argument("--preset", choices=PRESET_IDS, default=None)
    p.add_argument("--network-mode", choices=NETWORK_MODES, default=None)
    p.add_argument("--sandbox", choices=["auto", "always", "never"], default=None)
    p.add_argument("--sandbox-network", choices=["on", "off"], default=None)
    p.add_argument("--max-steps", type=int, default=None)
    p.add_argument("--max-tokens", type=int, default=None)
    p.add_argument("--max-cost-usd", type=float, default=None)
    p.add_argument("--daily-max-tokens", type=int, default=None)
    p.add_argument("--daily-max-cost-usd", type=float, default=None)
    p.add_argument("--global-max-tokens", type=int, default=None)
    p.add_argument("--global-max-cost-usd", type=float, default=None)
    p.add_argument("--no-key-prompt", action="store_true",
                   help="take the key only from $AEGIS_API_KEY")
    p.add_argument("--prompt", default=None,
                   help="custom system prompt text for set-prompt")
    p.add_argument("--prompt-file", default=None,
                   help="read custom system prompt from a file for set-prompt")
    p.add_argument("--reset", action="store_true",
                   help="reset preset system prompt back to default")
    p.add_argument("--yes", action="store_true", help="confirm wipe")
    p.add_argument("--all", action="store_true",
                   help="also wipe sessions, audit log, and spend ledger")
    p.add_argument("--sessions", action="store_true")
    p.add_argument("--audit", action="store_true")
    p.add_argument("--ledger", action="store_true")
    p.add_argument("--config", default=argparse.SUPPRESS)
    p.set_defaults(func=cmd_config)
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 2
    try:
        return args.func(args)
    except SafetyError as exc:
        print(f"error: {_term_safe(exc)}", file=sys.stderr)
        return 2
    except Exception as exc:
        # ProviderError and friends: a clean message, not a traceback
        # (which could also carry request details into scrollback).
        if type(exc).__name__ == "ProviderError":
            print(f"error: {_term_safe(exc)}", file=sys.stderr)
            return 2
        raise
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
