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
import os
import threading
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

try:
    import fcntl
except ImportError:  # Windows: thread lock + O_APPEND still apply
    fcntl = None

from .config import default_data_dir
from .safety import SafetyError, SpendLimitExceeded

WARNING_FRACTION = 0.8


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
            "global_max_tokens": global_max_tokens or None,
            "global_max_cost_usd": global_max_cost_usd or None,
            "daily_max_tokens": daily_max_tokens or None,
            "daily_max_cost_usd": daily_max_cost_usd or None,
        }
        self._now = now_fn or (lambda: datetime.now().astimezone())
        self._lock = threading.Lock()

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
        prompt = sum(int(e.get("prompt_tokens") or 0) for e in entries)
        completion = sum(int(e.get("completion_tokens") or 0) for e in entries)
        return {
            "prompt_tokens": prompt,
            "completion_tokens": completion,
            "total_tokens": prompt + completion,
            "cost_usd": round(sum(float(e.get("cost_usd") or 0)
                                  for e in entries), 6),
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

    def status(self) -> dict:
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

    def entries(self, limit: int = 50) -> list:
        entries, _ = self._read_entries()
        return entries[-max(0, limit):] if limit else []

    # -- enforcement ---------------------------------------------------------
    def check_before_call(self) -> dict:
        """Hard-stop before a model call when a cap is already reached.

        Returns the status dict (callers may surface the 80% warning).
        """
        status = self.status()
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
        usage = usage or {}
        prompt = int(usage.get("prompt_tokens")
                     or usage.get("input_tokens") or 0)
        completion = int(usage.get("completion_tokens")
                         or usage.get("output_tokens") or 0)
        if not prompt and not completion and usage.get("total_tokens"):
            prompt = int(usage["total_tokens"])
        cost = (prompt * (input_rate or 0)
                + completion * (output_rate or 0)) / 1_000_000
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
            status = self.status()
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
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        line = (json.dumps(entry) + "\n").encode("utf-8")
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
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
