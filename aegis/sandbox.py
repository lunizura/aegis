"""OS-level sandboxing for ``run_shell``.

The destructive-command denylist and workspace confinement in
:mod:`aegis.safety` are string/path checks; a shell command that passes
them can still read ``~/.ssh`` or phone home.  This module confines the
shell process itself with whatever the host OS offers:

- Linux: bubblewrap (``bwrap``) preferred, firejail as fallback
- macOS: ``sandbox-exec`` with a generated Seatbelt profile

Modes (config key ``sandbox``):

- ``auto``   use a sandbox when one is installed *and* a probe run
  succeeds; otherwise run unsandboxed but say so loudly in the output
- ``always`` refuse to run shell commands at all without a sandbox
- ``never``  no OS confinement (denylist/confinement still apply)

Network is off inside the sandbox unless ``sandbox_network`` is true.
The environment is scrubbed to an allowlist when sandboxed (the API key
and friends never reach the shell either way).

Honesty rule: the reported level/network state is the *effective* one.
An unsandboxed shell always reports ``level="none"`` and
``network=True``, whatever was requested.
"""
from __future__ import annotations

import os
import platform
import re
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from shutil import which as _which
from typing import Callable, Iterable, Optional

from .safety import SafetyError, is_secret_path

SANDBOX_MODES = ("auto", "always", "never")
LEVELS = ("none", "bubblewrap", "firejail", "sandbox-exec")

# Sensitive directories masked even when they sit inside the workspace
# (e.g. the user picked their home directory as the workspace).
_MASKED_SUBDIRS = (".ssh", ".aws", ".gnupg", ".azure", ".kube",
                   ".docker", ".config/aegis")
_SANDBOX_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv",
                      ".tox", "dist", "build", ".pytest_cache", "target"}
_SAFE_ETC = ("/etc/ld.so.cache", "/etc/ssl", "/etc/ca-certificates",
             "/etc/localtime", "/etc/hosts")
_SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


class SandboxUnavailable(SafetyError):
    """sandbox=always but no usable OS sandbox exists on this host."""


@dataclass(frozen=True)
class SandboxInfo:
    mode: str = "auto"
    level: str = "none"            # effective level
    network: bool = True           # effective network access of the shell
    requested_network: bool = False
    binary: Optional[str] = None
    available: bool = False        # a usable sandbox was found
    reason: Optional[str] = None   # why not, when level == "none"
    error: Optional[str] = None    # set when mode=always cannot be honoured

    def as_dict(self) -> dict:
        return {
            "mode": self.mode,
            "level": self.level,
            "enforced": self.level != "none",
            "available": self.available,
            "network": self.network,
            "requested_network": self.requested_network,
            "binary": self.binary,
            "reason": self.reason,
            "error": self.error,
            "label": (f"{self.level} · network "
                      f"{'on' if self.network else 'off'}"),
        }


@dataclass
class ShellPlan:
    argv: Optional[list]           # None => run via shell=True unsandboxed
    env: dict
    info: SandboxInfo
    warning: Optional[str] = None


def _platform_system() -> str:
    return platform.system()


def normalise_mode(mode: Optional[str]) -> str:
    mode = str(mode or "auto").lower()
    if mode not in SANDBOX_MODES:
        raise SafetyError(
            f"unknown sandbox mode {mode!r}; expected one of {SANDBOX_MODES}")
    return mode


def detect_level(which_fn: Optional[Callable] = None,
                 system: Optional[str] = None) -> tuple[str, Optional[str]]:
    """Return (level, binary path) for the best sandbox on this host."""
    which_fn = which_fn or _which
    system = system or _platform_system()
    if system == "Darwin":
        binary = which_fn("sandbox-exec")
        return ("sandbox-exec", binary) if binary else ("none", None)
    if system == "Linux":
        for level, name in (("bubblewrap", "bwrap"), ("firejail", "firejail")):
            binary = which_fn(name)
            if binary:
                return level, binary
    return "none", None


def scrub_env(base_env: Optional[dict], workspace: Path,
              sandboxed: bool) -> dict:
    """Environment for the shell process.

    Sandboxed: strict allowlist (fixed PATH, throwaway HOME).
    Unsandboxed: previous behaviour — inherit minus secret-shaped names.
    """
    base = dict(os.environ if base_env is None else base_env)
    if not sandboxed:
        env = {k: v for k, v in base.items()
               if not re.search(r"(API_KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)",
                                k, re.I)}
        env["AEGIS_WORKSPACE"] = str(workspace)
        return env
    env = {"PATH": _SYSTEM_PATH, "HOME": "/tmp/home", "TMPDIR": "/tmp",
           "AEGIS_WORKSPACE": str(workspace), "AEGIS_SANDBOX": "1"}
    for key in ("LANG", "LC_ALL", "TERM", "TZ"):
        if base.get(key):
            env[key] = base[key]
    return env


def _masked_paths(workspace: Path,
                  whitelist: Iterable[str] = ()) -> tuple[list, list]:
    """(secret files, sensitive dirs) inside the workspace to mask."""
    allowed = {str(Path(w).resolve()) for w in whitelist or ()}
    files, dirs = [], []
    for rel in _MASKED_SUBDIRS:
        target = workspace / rel
        if target.is_dir() and not any(
                a == str(target.resolve())
                or a.startswith(str(target.resolve()) + os.sep)
                for a in allowed):
            dirs.append(target)
    git_cfg = workspace / ".git" / "config"
    if git_cfg.is_file() and str(git_cfg.resolve()) not in allowed:
        files.append(git_cfg)
    masked_dir_set = {str(d) for d in dirs}
    seen = 0
    stack = [(workspace, 0)]
    while stack and seen < 2_000:
        cur, depth = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        for entry in entries:
            seen += 1
            if seen > 2_000:
                break
            p = Path(entry.path)
            try:
                if entry.is_dir(follow_symlinks=False):
                    if entry.name in _SANDBOX_SKIP_DIRS \
                            or entry.path in masked_dir_set:
                        continue
                    if depth < 6:
                        stack.append((p, depth + 1))
                elif entry.is_file(follow_symlinks=False) \
                        and is_secret_path(p) \
                        and str(p.resolve()) not in allowed:
                    files.append(p)
            except OSError:
                continue
    return files, dirs


# --------------------------------------------------------------------------
# Command construction (pure; unit-testable without the tools installed)
# --------------------------------------------------------------------------

def _interpreter_ro_binds(workspace) -> list:
    """Read-only binds so the running Python works inside bwrap.

    Only /usr (and friends) are bound by default, so an interpreter
    installed elsewhere — CI toolcaches (/opt/hostedtoolcache/...),
    venvs, pyenv — simply does not exist inside the sandbox and any
    shell command invoking sys.executable dies with exit 127.
    Bind the interpreter prefix(es) read-only, unless they are
    already covered or would expose more than the interpreter
    (the home directory itself, an ancestor of it, or /).
    """
    covered = ("/usr", "/bin", "/lib", "/lib64", "/sbin")
    home = Path.home().resolve()
    binds: list = []
    for prefix in (sys.prefix, sys.base_prefix):
        try:
            p = Path(prefix).resolve()
        except (OSError, RuntimeError):
            continue
        s = str(p)
        if not p.is_dir() or s == p.anchor:
            continue
        if any(s == c or s.startswith(c + os.sep) for c in covered):
            continue
        if s == str(workspace) or s.startswith(str(workspace) + os.sep):
            continue  # already bound read-write as the workspace
        if s == str(home) or str(home).startswith(s + os.sep):
            continue  # never bind home (or an ancestor of it) wholesale
        if any(s == b or s.startswith(b + os.sep) for b in binds):
            continue
        binds = [b for b in binds if not b.startswith(s + os.sep)]
        binds.append(s)
    return binds


def _bwrap_argv(binary, command, workspace, network, env, whitelist):
    argv = [binary, "--die-with-parent", "--new-session"]
    if network:
        argv += ["--unshare-user", "--unshare-pid", "--unshare-ipc",
                 "--unshare-uts", "--unshare-cgroup-try"]
    else:
        argv += ["--unshare-all"]  # includes --unshare-net
    argv += ["--clearenv"]
    for key, value in env.items():
        argv += ["--setenv", key, value]
    argv += ["--ro-bind", "/usr", "/usr"]
    for path in ("/bin", "/lib", "/lib64", "/sbin"):
        p = Path(path)
        if p.is_symlink():
            argv += ["--symlink", os.readlink(p), path]
        elif p.exists():
            argv += ["--ro-bind", path, path]
    # Minimal /etc: binding all of it would expose /etc/shadow to a
    # root-mapped user namespace. Only loader cache / CA certs / tz.
    argv += ["--tmpfs", "/etc"]
    for path in _SAFE_ETC:
        argv += ["--ro-bind-try", path, path]
    if network:
        argv += ["--ro-bind-try", "/etc/resolv.conf", "/etc/resolv.conf",
                 "--ro-bind-try", "/etc/nsswitch.conf", "/etc/nsswitch.conf"]
    argv += ["--dev", "/dev", "--tmpfs", "/proc", "--tmpfs", "/tmp",
             "--dir", "/tmp/home",
             "--bind", str(workspace), str(workspace)]
    # After the /tmp tmpfs so a venv under /tmp is not hidden by it;
    # before secret masking so masking still wins inside the prefix.
    for prefix in _interpreter_ro_binds(workspace):
        argv += ["--ro-bind-try", prefix, prefix]
    files, dirs = _masked_paths(workspace, whitelist)
    for secret in files:
        argv += ["--ro-bind", "/dev/null", str(secret)]
    for directory in dirs:
        argv += ["--tmpfs", str(directory)]
    argv += ["--chdir", str(workspace), "/bin/sh", "-c", command]
    return argv


def _firejail_argv(binary, command, workspace, network, env, whitelist):
    argv = [binary, "--quiet", "--noprofile",
            f"--private={workspace}", "--private-tmp", "--private-dev",
            "--caps.drop=all", "--nonewprivs", "--noroot",
            "--read-only=/", "--blacklist=/root", "--blacklist=/var/tmp",
            "--blacklist=/dev/shm"]
    if not network:
        argv.append("--net=none")
    files, dirs = _masked_paths(workspace, whitelist)
    home = Path.home()
    for path in files + dirs:
        argv.append(f"--blacklist={path}")
        try:
            rel = path.relative_to(workspace)
            aliased = home / rel
            if aliased != path:
                argv.append(f"--blacklist={aliased}")
        except ValueError:
            pass
    # --private=<ws> makes the workspace $HOME; force cwd there too
    # without interpolating the command into a quoted string.
    argv += ["/bin/sh", "-c",
             'cd -- "$1" || exit 1; exec /bin/sh -c "$2"',
             "aegis-sandbox", str(workspace), command]
    return argv


def _seatbelt_profile(workspace, network, whitelist) -> str:
    def sub(path) -> str:
        escaped = str(path).replace("\\", "\\\\").replace('"', '\\"')
        return f'(subpath "{escaped}")'

    sandbox_tmp = Path(tempfile.gettempdir()).resolve() / "aegis-sandbox"
    lines = [
        "(version 1)",
        "(deny default)",
        "(allow process-exec process-fork signal (target self))",
        "(allow sysctl-read mach-lookup)",
        "(allow file-read* " + " ".join(sub(p) for p in (
            "/usr", "/bin", "/sbin", "/System", "/Library",
            "/private/etc", "/etc", "/dev")) + ")",
        "(allow file-read* file-write* " + " ".join(
            [sub(workspace), sub(sandbox_tmp),
             '(literal "/dev/null")', sub("/dev/fd")]) + ")",
    ]
    files, dirs = _masked_paths(workspace, whitelist)
    for path in files + dirs:
        lines.append(f"(deny file-read* file-write* {sub(path)})")
    lines.append("(allow network*)" if network else "(deny network*)")
    return "\n".join(lines)


def _sandbox_exec_argv(binary, command, workspace, network, env, whitelist):
    return [binary, "-p", _seatbelt_profile(workspace, network, whitelist),
            "/bin/sh", "-c", command]


_BUILDERS = {"bubblewrap": _bwrap_argv, "firejail": _firejail_argv,
             "sandbox-exec": _sandbox_exec_argv}


def build_argv(level, binary, command, workspace, network, env,
               whitelist=()) -> list:
    return _BUILDERS[level](binary, command, Path(workspace), network,
                            env, whitelist)


# --------------------------------------------------------------------------
# Probing: a binary on PATH is not proof user namespaces are allowed.
# --------------------------------------------------------------------------

_probe_cache: dict = {}
_probe_lock = threading.Lock()


def _probe_plan(argv: list, workspace: Path, env: dict) -> tuple[bool, str]:
    try:
        proc = subprocess.run(argv, cwd=workspace, env=env,
                              capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"sandbox probe failed to start: {exc}"
    if proc.returncode == 0:
        return True, ""
    detail = (proc.stderr or proc.stdout or "").strip().splitlines()
    return False, ("sandbox probe failed: "
                   + (detail[0][:200] if detail else f"exit {proc.returncode}"))


def _probe(level, binary, workspace, network, env, whitelist,
           probe_fn) -> tuple[bool, str]:
    key = (level, binary, str(workspace), bool(network))
    with _probe_lock:
        if key in _probe_cache:
            return _probe_cache[key]
    argv = build_argv(level, binary, "true", workspace, network, env,
                      whitelist)
    result = (probe_fn or _probe_plan)(argv, workspace, env)
    with _probe_lock:
        _probe_cache[key] = result
    return result


def clear_probe_cache() -> None:
    with _probe_lock:
        _probe_cache.clear()


# --------------------------------------------------------------------------
# Planning / status
# --------------------------------------------------------------------------

def plan_shell(command: str, workspace: str | Path, mode: str = "auto",
               network: bool = False, base_env: Optional[dict] = None,
               whitelist: Iterable[str] = (),
               which_fn: Optional[Callable] = None,
               system: Optional[str] = None,
               probe: bool = True,
               probe_fn: Optional[Callable] = None) -> ShellPlan:
    """Decide how to run *command*; raise if mode=always cannot be met."""
    mode = normalise_mode(mode)
    ws = Path(workspace).expanduser().resolve()
    if mode == "never":
        info = SandboxInfo(mode=mode, level="none", network=True,
                           requested_network=bool(network),
                           reason="sandbox disabled by config (sandbox=never)")
        return ShellPlan(None, scrub_env(base_env, ws, False), info)

    level, binary = detect_level(which_fn, system)
    reason = None
    if level != "none" and ws == Path(ws.anchor):
        level, binary = "none", None
        reason = "workspace is the filesystem root; cannot confine to it"
    if level == "none":
        reason = reason or ("no OS sandbox found (install bubblewrap or "
                            "firejail on Linux; sandbox-exec ships with macOS)")
        if mode == "always":
            raise SandboxUnavailable(
                f"sandbox=always but {reason}; refusing to run shell "
                "commands unsandboxed")
        info = SandboxInfo(mode=mode, level="none", network=True,
                           requested_network=bool(network), reason=reason)
        return ShellPlan(None, scrub_env(base_env, ws, False), info,
                         warning=f"{reason}; shell ran UNSANDBOXED "
                                 "with network access")

    env = scrub_env(base_env, ws, True)
    if level == "sandbox-exec":
        env["HOME"] = "/tmp"
    elif level == "firejail":
        env["HOME"] = str(ws)  # --private=<ws> makes it $HOME
    if probe:
        ok, detail = _probe(level, binary, ws, network, env, whitelist,
                            probe_fn)
        if not ok:
            if mode == "always":
                raise SandboxUnavailable(
                    f"sandbox=always but {level} is unusable ({detail}); "
                    "refusing to run shell commands unsandboxed")
            info = SandboxInfo(mode=mode, level="none", network=True,
                               requested_network=bool(network),
                               binary=binary, reason=detail)
            return ShellPlan(None, scrub_env(base_env, ws, False), info,
                             warning=f"{detail}; shell ran UNSANDBOXED "
                                     "with network access")
    argv = build_argv(level, binary, command, ws, network, env, whitelist)
    info = SandboxInfo(mode=mode, level=level, network=bool(network),
                       requested_network=bool(network), binary=binary,
                       available=True)
    return ShellPlan(argv, env, info)


def sandbox_status(mode: str = "auto", network: bool = False,
                   workspace: Optional[str | Path] = None,
                   which_fn: Optional[Callable] = None,
                   system: Optional[str] = None,
                   probe: bool = True,
                   probe_fn: Optional[Callable] = None) -> dict:
    """Effective sandbox state for the API/UI badge. Never raises for
    mode=always-without-sandbox; reports it in ``error`` instead."""
    try:
        mode = normalise_mode(mode)
    except SafetyError as exc:
        return SandboxInfo(mode=str(mode), error=str(exc),
                           requested_network=bool(network)).as_dict()
    if mode == "never":
        return SandboxInfo(mode=mode, requested_network=bool(network),
                           reason="sandbox disabled by config "
                                  "(sandbox=never)").as_dict()
    if workspace is not None:
        try:
            plan = plan_shell("true", workspace, mode=mode, network=network,
                              which_fn=which_fn, system=system, probe=probe,
                              probe_fn=probe_fn)
            return plan.info.as_dict()
        except SandboxUnavailable as exc:
            level, binary = detect_level(which_fn, system)
            return SandboxInfo(mode=mode, binary=binary,
                               requested_network=bool(network),
                               reason=str(exc), error=str(exc)).as_dict()
    level, binary = detect_level(which_fn, system)
    if level == "none":
        err = ("sandbox=always but no OS sandbox found; shell commands "
               "will be refused") if mode == "always" else None
        return SandboxInfo(mode=mode, requested_network=bool(network),
                           reason="no OS sandbox found", error=err).as_dict()
    return SandboxInfo(mode=mode, level=level, network=bool(network),
                       requested_network=bool(network), binary=binary,
                       available=True).as_dict()
