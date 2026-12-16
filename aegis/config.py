"""Configuration storage for Aegis.

Config lives at ``~/.config/aegis/config.json`` with 0600 permissions
(directory 0700).  It holds provider entries — including the API key for
the grey-market endpoint — so it is never served unmasked and never
written inside a workspace.
"""
from __future__ import annotations

import copy
import json
import math
import os
import tempfile
from pathlib import Path
from typing import Optional

from .presets import PRESET_IDS
from .safety import SafetyError, is_masked_key, mask_key, validate_endpoint

DEFAULT_MODE = "approve-writes"
MODES = ("plan", "approve-writes", "approve-shell", "full-auto")
NETWORK_MODES = ("open", "restricted")


def _xdg_base(env_name: str, fallback: Path) -> Path:
    xdg = os.environ.get(env_name)
    # XDG spec: relative paths must be ignored.  Honouring one would
    # write the API key into whatever directory the process runs in
    # (potentially inside a workspace the model can read).
    if xdg and Path(xdg).is_absolute():
        return Path(xdg)
    return fallback


def default_config_path() -> Path:
    return _xdg_base("XDG_CONFIG_HOME",
                     Path.home() / ".config") / "aegis" / "config.json"


def default_data_dir() -> Path:
    return _xdg_base("XDG_DATA_HOME",
                     Path.home() / ".local" / "share") / "aegis"


def default_config() -> dict:
    return {
        "providers": [],          # [{name, base_url, api_key, model,
                                  #   cheap_model, strong_model,
                                  #   input_rate, output_rate,
                                  #   cheap_input_rate, cheap_output_rate}]
                                  #   rates are $/1M tokens
        "active_provider": None,  # provider name
        "mode": DEFAULT_MODE,
        "preset": "general",
        "preset_prompts": {},
        "max_steps": 25,
        # Per-task caps (max_*) plus cross-task ledger caps enforced
        # before every call (see aegis/ledger.py).  None = no cap.
        "spend_caps": {"max_tokens": None, "max_cost_usd": None,
                       "global_max_tokens": None,
                       "global_max_cost_usd": None,
                       "daily_max_tokens": None,
                       "daily_max_cost_usd": None},
        # Outbound network policy for cybersecurity / web testing:
        # open = unrestricted outbound HTTP/HTTPS/shell network access;
        # restricted = HTTPS-only public-IP web_fetch + approval gate + strict shell net denylist.
        "network_mode": "open",
        # OS sandbox for run_shell (see aegis/sandbox.py):
        # auto = use bubblewrap/firejail/sandbox-exec when available,
        # always = refuse shell without one, never = no confinement.
        "sandbox": "auto",
        "sandbox_network": True,
        # Context management (see aegis/context.py).
        "context": {"max_tokens": 120_000, "compaction_threshold": 0.8,
                    "keep_recent_messages": 12, "repo_map": True,
                    "repo_map_max_chars": 4_000},
        # MCP stdio servers allowlist (see aegis/mcp.py).  Command+args
        # are pinned here by the user; the model can never add a server.
        # [{name, command, args, env, timeout, enabled,
        #   require_approval, read_only}]
        "mcp_servers": [],
        # Optional list of allowed hostnames for web_fetch ([] = any
        # globally routable HTTPS host).
        "web_fetch_allowlist": [],
    }


def _normalise(config: dict) -> dict:
    cfg = default_config()
    if isinstance(config, dict):
        cfg.update({k: v for k, v in config.items() if k in cfg})
    if not isinstance(cfg["providers"], list):
        cfg["providers"] = []
    def _safe_rate(value):
        try:
            rate = float(value or 0)
        except (TypeError, ValueError, OverflowError):
            return 0.0
        # Negative/NaN/inf rates would rewind or disable spend caps.
        return rate if math.isfinite(rate) and rate > 0 else 0.0

    providers_by_name: dict[str, dict] = {}
    for p in cfg["providers"][:32]:
        if not isinstance(p, dict):
            continue
        pname = str(p.get("name") or "provider")[:100]
        providers_by_name[pname] = {
            "name": pname,
            "base_url": str(p.get("base_url") or "")[:500],
            "api_key": str(p.get("api_key") or "").strip(),
            "model": str(p.get("model") or "")[:200],
            # Routing: planning/subtask/compaction -> cheap_model,
            # execution -> strong_model (falls back to model, then to
            # each other; see providers.resolve_model).
            "cheap_model": str(p.get("cheap_model") or "")[:200],
            "strong_model": str(p.get("strong_model") or "")[:200],
            "input_rate": _safe_rate(p.get("input_rate")),
            "output_rate": _safe_rate(p.get("output_rate")),
            "cheap_input_rate": _safe_rate(p.get("cheap_input_rate")),
            "cheap_output_rate": _safe_rate(p.get("cheap_output_rate")),
        }
    cfg["providers"] = list(providers_by_name.values())
    if cfg["mode"] not in MODES:
        cfg["mode"] = DEFAULT_MODE
    if cfg.get("preset") not in PRESET_IDS:
        cfg["preset"] = "general"
    raw_pp = cfg.get("preset_prompts")
    if isinstance(raw_pp, dict):
        cfg["preset_prompts"] = {
            str(k): v.strip()[:16_000]
            for k, v in raw_pp.items()
            if str(k) in PRESET_IDS and isinstance(v, str) and v.strip()
        }
    else:
        cfg["preset_prompts"] = {}
    try:
        cfg["max_steps"] = max(1, min(200, int(cfg["max_steps"] or 25)))
    except (TypeError, ValueError, OverflowError):
        cfg["max_steps"] = 25
    if not isinstance(cfg.get("active_provider"), str):
        cfg["active_provider"] = None
    caps = cfg["spend_caps"] if isinstance(cfg["spend_caps"], dict) else {}

    def _pos_int(value):
        try:
            value = int(value)
        except (TypeError, ValueError, OverflowError):
            return None
        return value if value > 0 else None

    def _pos_float(value):
        try:
            value = float(value)
        except (TypeError, ValueError, OverflowError):
            return None
        # inf cap = no cap, silently; treat as unset like NaN.
        return value if math.isfinite(value) and value > 0 else None

    cfg["spend_caps"] = {
        "max_tokens": _pos_int(caps.get("max_tokens")),
        "max_cost_usd": _pos_float(caps.get("max_cost_usd")),
        "global_max_tokens": _pos_int(caps.get("global_max_tokens")),
        "global_max_cost_usd": _pos_float(caps.get("global_max_cost_usd")),
        "daily_max_tokens": _pos_int(caps.get("daily_max_tokens")),
        "daily_max_cost_usd": _pos_float(caps.get("daily_max_cost_usd")),
    }
    if cfg.get("network_mode") not in NETWORK_MODES:
        cfg["network_mode"] = "open"
    if cfg.get("sandbox") not in ("auto", "always", "never"):
        cfg["sandbox"] = "auto"
    raw_sn = (config.get("sandbox_network")
              if isinstance(config, dict) and "sandbox_network" in config
              else True)
    cfg["sandbox_network"] = raw_sn if isinstance(raw_sn, bool) else False
    ctx = cfg["context"] if isinstance(cfg["context"], dict) else {}

    def _ctx_int(key, default, floor):
        try:
            return max(floor, int(ctx.get(key) or default))
        except (TypeError, ValueError, OverflowError):
            return default

    try:
        threshold = float(ctx.get("compaction_threshold") or 0.8)
        if not math.isfinite(threshold):
            threshold = 0.8
    except (TypeError, ValueError, OverflowError):
        threshold = 0.8
    cfg["context"] = {
        "max_tokens": _ctx_int("max_tokens", 120_000, 1_000),
        "compaction_threshold": min(0.99, max(0.1, threshold)),
        "keep_recent_messages": _ctx_int("keep_recent_messages", 12, 2),
        "repo_map": ctx.get("repo_map") is not False,
        "repo_map_max_chars": _ctx_int("repo_map_max_chars", 4_000, 500),
    }
    # MCP entries are kept structurally intact here; aegis.mcp validates
    # them strictly at start time.  Only the shape is normalised so a
    # malformed entry cannot break config load/masking.
    servers = cfg["mcp_servers"] if isinstance(cfg["mcp_servers"], list) else []
    cfg["mcp_servers"] = [s for s in servers if isinstance(s, dict)][:16]
    allow = cfg.get("web_fetch_allowlist")
    if not isinstance(allow, list):
        allow = []
    cfg["web_fetch_allowlist"] = [
        str(h).strip().lower() for h in allow
        if isinstance(h, str) and h.strip()][:100]
    return cfg


def load_config(path: Optional[str | Path] = None) -> dict:
    p = Path(path).expanduser() if path else default_config_path()
    if not p.exists():
        return default_config()
    try:
        return _normalise(json.loads(p.read_text(encoding="utf-8")))
    except (json.JSONDecodeError, OSError, ValueError,
            OverflowError) as exc:
        raise SafetyError(f"cannot read config {p}: {exc}") from exc


def save_config(config: dict, path: Optional[str | Path] = None) -> dict:
    """Validate and persist config with 0600 perms.  Returns normalised cfg."""
    cfg = _normalise(config)
    for provider in cfg["providers"]:
        if provider["base_url"]:
            provider["base_url"] = validate_endpoint(provider["base_url"])
        if is_masked_key(provider["api_key"]):
            raise SafetyError(
                "cannot save masked API key placeholder; re-enter the key "
                "if you renamed the provider")
        if any(ord(ch) <= 0x20 or ord(ch) == 0x7F
               for ch in provider["api_key"]):
            raise SafetyError(
                "api_key contains whitespace/control characters")
    p = Path(path).expanduser() if path else default_config_path()
    parent_existed = p.parent.exists()
    p.parent.mkdir(parents=True, exist_ok=True)
    if not parent_existed or p.parent.name == "aegis":
        # Only tighten a directory we created (or our own aegis dir);
        # chmod-ing a shared parent the user pointed us at is hostile.
        try:
            os.chmod(p.parent, 0o700)
        except OSError:
            pass
    # mkstemp (O_EXCL, unpredictable name) + rename: a pre-planted
    # symlink at a predictable .tmp path must not redirect the key
    # write, and a crash never leaves a half-written config.
    fd, tmp_name = tempfile.mkstemp(dir=str(p.parent),
                                    prefix=".aegis-config-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, indent=2)
            fh.write("\n")
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, p)
        os.chmod(p, 0o600)
    finally:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
    return cfg


def mask_config(config: dict) -> dict:
    """Deep copy with every API key masked — safe to serve over the API."""
    cfg = copy.deepcopy(_normalise(config))
    for provider in cfg["providers"]:
        provider["api_key"] = mask_key(provider["api_key"])
        provider["api_key_set"] = bool(provider["api_key"])
    for server in cfg["mcp_servers"]:
        # MCP env values may be secrets; never serve them.
        env = server.get("env")
        if isinstance(env, dict):
            server["env"] = {k: "***" for k in env}
    return cfg


def merge_masked_keys(incoming: dict, existing: dict) -> dict:
    """Preserve stored keys when a POST sends back the masked placeholder.

    Also preserves safety settings the client did not mention at all
    (sandbox mode/network, global/daily spend caps): the Settings UI
    only sends per-task caps, and saving it must not silently drop a
    sandbox=always or a daily cap.  An explicit value (incl. null for
    a cap) in the POST still wins.
    """
    raw = incoming if isinstance(incoming, dict) else {}
    existing_norm = _normalise(existing)
    incoming = _normalise(incoming)
    if "sandbox" not in raw:
        incoming["sandbox"] = existing_norm["sandbox"]
    if "sandbox_network" not in raw:
        incoming["sandbox_network"] = existing_norm["sandbox_network"]
    for key in ("context", "mcp_servers", "max_steps", "web_fetch_allowlist",
                "network_mode", "preset", "preset_prompts"):
        if key not in raw:
            incoming[key] = copy.deepcopy(existing_norm[key])
    raw_caps = raw.get("spend_caps") if isinstance(
        raw.get("spend_caps"), dict) else {}
    for key in ("global_max_tokens", "global_max_cost_usd",
                "daily_max_tokens", "daily_max_cost_usd"):
        if key not in raw_caps:
            incoming["spend_caps"][key] = existing_norm["spend_caps"][key]
    raw_providers = {
        str(p.get("name") or "provider")[:100]: p
        for p in (raw.get("providers") or []) if isinstance(p, dict)}
    by_name = {p["name"]: p for p in existing_norm["providers"]}
    for provider in incoming["providers"]:
        old = by_name.get(provider["name"])
        raw_p = raw_providers.get(provider["name"]) or {}
        if old:
            if is_masked_key(provider["api_key"]) or not provider["api_key"]:
                provider["api_key"] = old["api_key"]
            for field in ("cheap_model", "strong_model",
                          "cheap_input_rate", "cheap_output_rate"):
                if field not in raw_p:
                    provider[field] = old[field]
    old_servers = {s.get("name"): s
                   for s in existing_norm["mcp_servers"]}
    for server in incoming["mcp_servers"]:
        env = server.get("env")
        old_env = (old_servers.get(server.get("name")) or {}).get("env") or {}
        if isinstance(env, dict):
            server["env"] = {
                k: (old_env.get(k, "") if v == "***" else v)
                for k, v in env.items()}
    return incoming


def get_provider(config: dict, name: Optional[str] = None) -> Optional[dict]:
    cfg = _normalise(config)
    wanted = name or cfg.get("active_provider")
    for provider in cfg["providers"]:
        if wanted and provider["name"] == wanted:
            return provider
    if wanted:
        # A named/active provider that does not exist must not silently
        # fall back to another provider: that would send the user's
        # key + code to an endpoint they did not select.
        return None
    return cfg["providers"][0] if cfg["providers"] else None


def configured_secrets(config: dict) -> list[str]:
    cfg = _normalise(config)
    secrets = [p["api_key"] for p in cfg["providers"] if p["api_key"]]
    for srv in cfg["mcp_servers"]:
        env = srv.get("env")
        if isinstance(env, dict):
            for val in env.values():
                if isinstance(val, str) and len(val) >= 4:
                    secrets.append(val)
    return secrets


def wipe_config(path: Optional[str | Path] = None) -> bool:
    """Overwrite then delete the config file.  Returns True if one existed."""
    p = Path(path).expanduser() if path else default_config_path()
    if p.is_symlink():
        p.unlink()  # never overwrite through a symlink
        return True
    if not p.exists():
        return False
    try:
        size = p.stat().st_size
        with open(p, "r+b") as fh:
            fh.write(b"\0" * size)
            fh.flush()
            os.fsync(fh.fileno())
    except OSError:
        pass
    p.unlink()
    return True
