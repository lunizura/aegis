"""Cross-task spend ledger: global + daily caps that survive restarts.

Per-task caps (:class:`aegis.safety.SpendTracker`) reset every task, so a
grey-market key can still be drained task by task.  This ledger is the
backstop: every model call's usage is appended to a JSONL file under the
data directory (``0600``, directory ``0700`` — it reveals usage patterns,
never keys), and caps are checked *before* each call:

- ``global_max_tokens`` / ``global_max_cost_usd`` — all time, all tasks
- ``daily_max_tokens``  / ``daily_max_cost_usd``  — local calendar day;
  yesterday's entries stop counting against the daily cap automatically

Appends are single ``O_APPEND`` writes + fsync under a thread lock and
an ``flock`` (where available), so concurrent tasks/processes cannot
interleave a record.  A corrupt line fails closed when caps are set:
under-counting spend is exactly the failure this file exists to prevent.
"""
from __future__ import annotations

import json
import math
import os
import threading
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

try:
    import fcntl
except ImportError:  # Windows: shared per-path lock + O_APPEND still apply
    fcntl = None

from .config import default_data_dir
from .safety import SafetyError, SpendLimitExceeded, SpendTracker

WARNING_FRACTION = 0.8

_LEDGER_LOCKS: dict[str, threading.Lock] = {}
_LEDGER_LOCKS_GUARD = threading.Lock()


def _ledger_lock_for(path: Path) -> threading.Lock:
    key = str(path.resolve())
    with _LEDGER_LOCKS_GUARD:
        lock = _LEDGER_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _LEDGER_LOCKS[key] = lock
        return lock


def _pos_int(value) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(num) or num <= 0:
        return None
    return int(num)


def _pos_float(value) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return num if math.isfinite(num) and num > 0 else None


def default_ledger_path() -> Path:
    return default_data_dir() / "spend-ledger.jsonl"


def caps_from_config(config: dict) -> dict:
    caps = (config or {}).get("spend_caps") or {}
    return {k: caps.get(k) for k in (
        "global_max_tokens", "global_max_cost_usd",
        "daily_max_tokens", "daily_max_cost_usd")}


class SpendLedger:
    def __init__(self, path: Optional[str | Path] = None, *,
                 global_max_tokens: Optional[int] = None,
                 global_max_cost_usd: Optional[float] = None,
                 daily_max_tokens: Optional[int] = None,
                 daily_max_cost_usd: Optional[float] = None,
                 now_fn: Optional[Callable[[], datetime]] = None):
        self.path = Path(path).expanduser() if path else default_ledger_path()
        self.caps = {
            "global_max_tokens": _pos_int(global_max_tokens),
            "global_max_cost_usd": _pos_float(global_max_cost_usd),
            "daily_max_tokens": _pos_int(daily_max_tokens),
            "daily_max_cost_usd": _pos_float(daily_max_cost_usd),
        }
        self._now = now_fn or (lambda: datetime.now().astimezone())
        self._lock = _ledger_lock_for(self.path)

    @classmethod
    def from_config(cls, config: dict,
                    path: Optional[str | Path] = None) -> "SpendLedger":
        return cls(path, **caps_from_config(config))

    @property
    def has_caps(self) -> bool:
        return any(self.caps.values())

    def _today(self) -> str:
        return self._now().date().isoformat()

    # -- reading -----------------------------------------------------------
    def _read_entries(self) -> tuple[list, int]:
        """(entries, corrupt_line_count). Missing file == empty ledger."""
        if not self.path.exists():
            return [], 0
        entries, corrupt = [], 0
        try:
            lines = self.path.read_text(encoding="utf-8",
                                        errors="replace").splitlines()
        except OSError as exc:
            raise SafetyError(f"cannot read spend ledger {self.path}: {exc}") \
                from exc
        for line in lines:
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
                if not isinstance(entry, dict):
                    raise ValueError("not an object")
            except (json.JSONDecodeError, ValueError):
                corrupt += 1
                continue
            entries.append(entry)
        return entries, corrupt

    @staticmethod
    def _sum(entries: list) -> dict:
        prompt = sum(SpendTracker._safe_count(e.get("prompt_tokens"))
                     for e in entries)
        completion = sum(SpendTracker._safe_count(e.get("completion_tokens"))
                         for e in entries)
        cost = sum(SpendTracker._safe_rate(e.get("cost_usd")) for e in entries)
        return {
            "prompt_tokens": prompt,
            "completion_tokens": completion,
            "total_tokens": prompt + completion,
            "cost_usd": round(cost, 6),
            "requests": len(entries),
        }

    def totals(self) -> dict:
        entries, corrupt = self._read_entries()
        today = self._today()
        return {
            "date": today,
            "global": self._sum(entries),
            "today": self._sum([e for e in entries
                                if e.get("date") == today]),
            "corrupt_lines": corrupt,
        }

    def _fractions(self, totals: dict) -> dict:
        out = {}
        for scope in ("global", "daily"):
            used = totals["global" if scope == "global" else "today"]
            fracs = []
            max_tokens = self.caps[f"{scope}_max_tokens"]
            max_cost = self.caps[f"{scope}_max_cost_usd"]
            if max_tokens:
                fracs.append(used["total_tokens"] / max_tokens)
            if max_cost:
                fracs.append(used["cost_usd"] / max_cost)
            out[scope] = max(fracs) if fracs else 0.0
        return out

    def _exceeded(self, totals: dict) -> Optional[str]:
        """Human-readable cap breach, or None."""
        for scope, label in (("global", "global"), ("daily", "daily")):
            used = totals["global" if scope == "global" else "today"]
            max_tokens = self.caps[f"{scope}_max_tokens"]
            max_cost = self.caps[f"{scope}_max_cost_usd"]
            if max_tokens and used["total_tokens"] >= max_tokens:
                return (f"{label} spend cap reached: {used['total_tokens']} "
                        f"of {max_tokens} tokens"
                        + (" today" if scope == "daily" else ""))
            if max_cost and used["cost_usd"] >= max_cost:
                return (f"{label} spend cap reached: "
                        f"${used['cost_usd']:.4f} of ${max_cost:.4f}"
                        + (" today" if scope == "daily" else ""))
        return None

    def _status_unlocked(self) -> dict:
        totals = self.totals()
        fractions = self._fractions(totals)
        worst = max(fractions.values())
        return {
            "path": str(self.path),
            "date": totals["date"],
            "caps": dict(self.caps),
            "global": totals["global"],
            "today": totals["today"],
            "fraction_used": {k: round(v, 4) for k, v in fractions.items()},
            "warning": worst >= WARNING_FRACTION,
            "exceeded": self._exceeded(totals),
            "corrupt_lines": totals["corrupt_lines"],
        }

    def status(self) -> dict:
        with self._lock:
            return self._status_unlocked()

    def entries(self, limit: int = 50) -> list:
        with self._lock:
            entries, _ = self._read_entries()
        return entries[-max(0, limit):] if limit else []

    def remaining_tokens(self) -> Optional[int]:
        """Tightest remaining token headroom across global/daily caps."""
        if not (self.caps["global_max_tokens"]
                or self.caps["daily_max_tokens"]):
            return None
        with self._lock:
            totals = self.totals()
        rem = []
        if self.caps["global_max_tokens"]:
            rem.append(max(0, self.caps["global_max_tokens"]
                           - totals["global"]["total_tokens"]))
        if self.caps["daily_max_tokens"]:
            rem.append(max(0, self.caps["daily_max_tokens"]
                           - totals["today"]["total_tokens"]))
        return min(rem) if rem else None

    # -- enforcement ---------------------------------------------------------
    def check_before_call(self) -> dict:
        """Hard-stop before a model call when a cap is already reached.

        Returns the status dict (callers may surface the 80% warning).
        """
        with self._lock:
            status = self._status_unlocked()
        if status["corrupt_lines"] and self.has_caps:
            raise SafetyError(
                f"spend ledger {self.path} has "
                f"{status['corrupt_lines']} corrupt line(s); refusing "
                "model calls until it is repaired or removed "
                "(failing closed so spend cannot be under-counted)")
        if status["exceeded"]:
            raise SpendLimitExceeded(
                status["exceeded"] + "; refusing further model calls "
                "(raise the cap in Settings or wait for the daily reset)")
        return status

    # -- recording -----------------------------------------------------------
    def record(self, usage: Optional[dict], input_rate: float = 0.0,
               output_rate: float = 0.0, *, model: Optional[str] = None,
               provider: Optional[str] = None,
               task_id: Optional[str] = None) -> dict:
        """Append one request's usage; return entry + cap status.

        ``warning`` is set only on the record that crosses 80% of a cap,
        so the UI event fires once per crossing, not on every call.
        """
        usage = usage if isinstance(usage, dict) else {}
        prompt = SpendTracker._safe_count(
            usage.get("prompt_tokens") if usage.get("prompt_tokens") is not None
            else usage.get("input_tokens"))
        completion = SpendTracker._safe_count(
            usage.get("completion_tokens")
            if usage.get("completion_tokens") is not None
            else usage.get("output_tokens"))
        if not prompt and not completion:
            prompt = SpendTracker._safe_count(usage.get("total_tokens"))
        in_rate = SpendTracker._safe_rate(input_rate)
        out_rate = SpendTracker._safe_rate(output_rate)
        cost = (prompt * in_rate + completion * out_rate) / 1_000_000
        now = self._now()
        entry = {
            "ts": now.timestamp(),
            "date": now.date().isoformat(),
            "task_id": task_id,
            "provider": provider,
            "model": model,
            "prompt_tokens": prompt,
            "completion_tokens": completion,
            "total_tokens": prompt + completion,
            "cost_usd": round(cost, 6),
        }
        with self._lock:
            before = self._fractions(self.totals())
            self._append(entry)
            status = self._status_unlocked()
        after = status["fraction_used"]
        warning = None
        for scope in ("global", "daily"):
            if before[scope] < WARNING_FRACTION <= after[scope] < 1.0:
                warning = (f"{scope} spend at {after[scope]:.0%} of cap "
                           f"({status['today' if scope == 'daily' else 'global']['total_tokens']} "
                           "tokens, "
                           f"${status['today' if scope == 'daily' else 'global']['cost_usd']:.4f})")
                break
        if status["exceeded"]:
            warning = status["exceeded"] + "; hard stop"
        # status["warning"] is a bool; the record warning (str|None,
        # crossing-only) must win for the agent's usage event.
        return {**status, "entry": entry, "warning": warning,
                "hard_stop": bool(status["exceeded"])}

    def _append(self, entry: dict) -> None:
        parent_existed = self.path.parent.exists()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not parent_existed or self.path.parent.name == "aegis":
            try:
                os.chmod(self.path.parent, 0o700)
            except OSError:
                pass
        line = (json.dumps(entry) + "\n").encode("utf-8")
        fd = os.open(
            self.path,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND
            | getattr(os, "O_NOFOLLOW", 0),
            0o600)
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                os.write(fd, line)  # one write: atomic under O_APPEND
                os.fsync(fd)
            finally:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass


def format_status_text(status: dict) -> str:
    caps, glob, today = status["caps"], status["global"], status["today"]

    def cap_text(scope):
        parts = []
        if caps[f"{scope}_max_tokens"]:
            parts.append(f"{caps[f'{scope}_max_tokens']} tokens")
        if caps[f"{scope}_max_cost_usd"]:
            parts.append(f"${caps[f'{scope}_max_cost_usd']:.4f}")
        return " / ".join(parts) if parts else "no cap"

    lines = [
        f"Spend ledger: {status['path']}",
        f"Today ({status['date']}): {today['total_tokens']} tokens "
        f"({today['prompt_tokens']} in / {today['completion_tokens']} out), "
        f"${today['cost_usd']:.4f}, {today['requests']} request(s) "
        f"[daily cap: {cap_text('daily')}]",
        f"Global (all time): {glob['total_tokens']} tokens "
        f"({glob['prompt_tokens']} in / {glob['completion_tokens']} out), "
        f"${glob['cost_usd']:.4f}, {glob['requests']} request(s) "
        f"[global cap: {cap_text('global')}]",
    ]
    if status["exceeded"]:
        lines.append(f"⛔ {status['exceeded']} — model calls are refused.")
    elif status["warning"]:
        lines.append("⚠ Spend is at or above 80% of a cap.")
    if status["corrupt_lines"]:
        lines.append(f"⚠ {status['corrupt_lines']} corrupt line(s) in ledger.")
    return "\n".join(lines)
