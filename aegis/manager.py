"""Multi-task manager: parallel agent tasks in threads, with an inbox
of completions and blocking approval hand-off to the UI/CLI."""
from __future__ import annotations

import copy
import json
import re
import threading
import time
import uuid
from pathlib import Path
from typing import Callable, Optional

from .agent import AgentRunner, default_session_dir
from .config import (configured_secrets, default_config_path,
                     default_data_dir, get_provider, load_config)
from .ledger import SpendLedger
from .presets import get_preset
from .safety import AuditLog, MemoryAuditLog, SafetyError, SpendTracker

TERMINAL = ("done", "error", "cancelled")
MAX_ACTIVE_TASKS = 16
MAX_TASKS = 200
MAX_TASK_EVENTS = 10_000


class TaskManager:
    def __init__(self, config: Optional[dict] = None, config_path=None,
                 session_dir=None, audit_path=None,
                 provider_factory: Optional[Callable] = None,
                 ledger_path=None, ephemeral: bool = False):
        self.config = config
        self.config_path = config_path
        self.ephemeral = bool(ephemeral)
        self.session_dir = Path(session_dir) if session_dir else default_session_dir()
        self.audit_path = Path(audit_path) if audit_path else \
            default_data_dir() / "audit.jsonl"
        self._mem_audit = MemoryAuditLog() if self.ephemeral else None
        self.provider_factory = provider_factory
        self.ledger_path = ledger_path
        self._tasks: dict[str, dict] = {}
        self._lock = threading.Lock()
        # SSE waiters block on this instead of polling get_events every
        # 200 ms (which also added up to 200 ms of streaming latency).
        self._events_cond = threading.Condition(self._lock)
        self._config_cache: tuple | None = None  # (path, mtime_ns, cfg)
        self.inbox: list[dict] = []   # completion notifications

    # -- internals ---------------------------------------------------------
    def invalidate_config_cache(self) -> None:
        with self._lock:
            self._config_cache = None

    def make_audit_log(self, secrets=None):
        if self._mem_audit is not None:
            self._mem_audit.update_secrets(secrets)
            return self._mem_audit
        return AuditLog(self.audit_path, extra_secrets=secrets)

    def _config(self) -> dict:
        if self.config is not None:
            return self.config
        # load_config reads+parses the file; audit_tail/create_task call
        # this often.  Cache keyed by mtime so edits still take effect.
        path = Path(self.config_path) if self.config_path \
            else default_config_path()
        try:
            mtime_ns = path.stat().st_mtime_ns
        except OSError:
            mtime_ns = None
        with self._lock:
            cache = self._config_cache
            if cache is not None and cache[0] == str(path) \
                    and cache[1] == mtime_ns:
                return cache[2]
        cfg = load_config(self.config_path)
        with self._lock:
            self._config_cache = (str(path), mtime_ns, cfg)
        return cfg

    def _evict_old_tasks_locked(self) -> None:
        if len(self._tasks) <= MAX_TASKS:
            return
        terminal = sorted(
            (t for t in self._tasks.values()
             if t.get("status") in TERMINAL and not t.get("_placeholder")),
            key=lambda t: t.get("updated_at") or t.get("created_at") or 0)
        for old in terminal[:max(0, len(self._tasks) - MAX_TASKS)]:
            self._tasks.pop(old["id"], None)
            agent = old.get("_agent")
            if agent is not None and hasattr(agent, "close"):
                try:
                    agent.close()
                except Exception:
                    pass

    def _make_provider(self, cfg, provider_name, demo, audit):
        if demo:
            from .mock import MockProvider
            return MockProvider(audit=audit)
        if self.provider_factory:
            return self.provider_factory(cfg, provider_name, audit)
        provider = get_provider(cfg, provider_name)
        if not provider:
            raise SafetyError(
                "no provider configured; add one in Settings or use demo mode")
        if not provider.get("model"):
            raise SafetyError(f"provider {provider['name']!r} has no model set")
        from .providers import OpenAICompatibleProvider
        return OpenAICompatibleProvider(provider, audit=audit)

    def _approval_callback(self, task: dict):
        def callback(request: dict) -> bool:
            event = threading.Event()
            with self._lock:
                task["status"] = "waiting_approval"
                task["pending_approval"] = request
                task["_approval_event"] = event
                task["_approval_decision"] = False
            # Generous timeout so a forgotten prompt cannot hang forever.
            event.wait(timeout=3600)
            with self._lock:
                task["pending_approval"] = None
                if task["status"] == "waiting_approval":
                    task["status"] = "working"
                return bool(task["_approval_decision"])
        return callback

    def _run_task(self, task: dict, prompt: str) -> None:
        agent: AgentRunner = task["_agent"]
        with self._lock:
            task["status"] = "working"
        try:
            result = agent.run(prompt)
        except Exception as exc:  # AgentRunner already catches; belt+braces
            result = {"status": "error", "final": str(exc)}
        finally:
            try:
                agent.close()
            except Exception:
                pass
        with self._lock:
            task["status"] = result["status"]
            task["result"] = result
            task["error"] = result["final"] if result["status"] == "error" else None
            task["updated_at"] = time.time()
            task["pending_approval"] = None
            self.inbox.append({"task_id": task["id"], "status": task["status"],
                               "prompt": task["prompt"][:200],
                               "ts": time.time()})
            del self.inbox[:-200]
            self._events_cond.notify_all()

    # -- public API ----------------------------------------------------------
    def create_task(self, prompt: str, workspace: str, mode: Optional[str] = None,
                    provider_name: Optional[str] = None, demo: bool = False,
                    max_steps: Optional[int] = None,
                    model_override: Optional[str] = None,
                    whitelist: Optional[list] = None,
                    preset: Optional[str] = None,
                    system_prompt: Optional[str] = None) -> dict:
        if not prompt or not isinstance(prompt, str) \
                or not prompt.strip():
            raise SafetyError("task prompt is required")
        if len(prompt) > 200_000:
            raise SafetyError("task prompt too large")
        task_id = uuid.uuid4().hex[:12]
        with self._lock:
            active = sum(1 for t in self._tasks.values()
                         if t["status"] not in TERMINAL)
            if active >= MAX_ACTIVE_TASKS:
                raise SafetyError(
                    f"too many concurrent tasks ({MAX_ACTIVE_TASKS}); "
                    "wait for some to finish")
            self._tasks[task_id] = {
                "id": task_id, "prompt": prompt, "workspace": str(workspace),
                "status": "planning", "events": [],
                "created_at": time.time(), "updated_at": time.time(),
                "_placeholder": True,
            }
        try:
            cfg = self._config()
            secrets = configured_secrets(cfg)
            audit = self.make_audit_log(secrets)
            provider = self._make_provider(cfg, provider_name, demo, audit)
            caps = cfg.get("spend_caps") or {}
            preset_id = get_preset(preset or cfg.get("preset") or "general")["id"]
            preset_override = (cfg.get("preset_prompts") or {}).get(preset_id)
            task: dict = {
                "id": task_id, "prompt": prompt, "workspace": str(workspace),
                "mode": mode or cfg.get("mode") or "approve-writes",
                "preset": preset_id,
                "demo": bool(demo), "status": "planning",
                "provider": getattr(provider, "name", None),
                "model": getattr(provider, "model", None),
                "model_override": model_override or None,
                "cheap_model": getattr(provider, "cheap_model", None),
                "strong_model": getattr(provider, "strong_model", None),
                "created_at": time.time(), "updated_at": time.time(),
                "events": [], "result": None, "error": None,
                "pending_approval": None, "_queued_messages": [],
            }

            def on_event(event: dict) -> None:
                with self._lock:
                    if len(task["events"]) < MAX_TASK_EVENTS \
                            or event["type"] in ("done", "error"):
                        task["events"].append(event)
                    task["updated_at"] = time.time()
                    if event["type"] == "approval_needed":
                        task["status"] = "waiting_approval"
                    elif task["status"] in ("planning", "waiting_approval") \
                            and event["type"] in ("token", "tool_call", "plan"):
                        task["status"] = "working"
                    self._events_cond.notify_all()

            def pending_messages() -> list:
                with self._lock:
                    queued, task["_queued_messages"] = task["_queued_messages"], []
                    return queued

            agent = AgentRunner(
                provider, workspace, mode=task["mode"],
                approval_callback=self._approval_callback(task),
                event_callback=on_event,
                max_steps=max_steps or cfg.get("max_steps") or 25,
                spend_tracker=SpendTracker(max_tokens=caps.get("max_tokens"),
                                           max_cost_usd=caps.get("max_cost_usd")),
                audit=audit, session_dir=self.session_dir, session_id=task_id,
                configured_secrets=secrets, whitelist=whitelist,
                pending_messages=pending_messages,
                # Demo usage is fake: never record it or let caps block it.
                ledger=None if demo else SpendLedger.from_config(
                    cfg, self.ledger_path),
                sandbox_mode=cfg.get("sandbox") or "auto",
                sandbox_network=cfg.get("sandbox_network", True) is not False,
                network_mode=cfg.get("network_mode") or "open",
                web_fetch_allowlist=cfg.get("web_fetch_allowlist") or [],
                model_override=model_override or None,
                preset=preset_id,
                system_prompt=system_prompt or preset_override,
                context_config=cfg.get("context") or {},
                ephemeral=self.ephemeral,
                # Demo tasks never spawn MCP servers.
                mcp_servers=None if demo else (cfg.get("mcp_servers") or []))
            task["_agent"] = agent
            with self._lock:
                self._tasks[task_id] = task
                self._evict_old_tasks_locked()
                pub = self._public_task_locked(task)
            thread = threading.Thread(target=self._run_task, args=(task, prompt),
                                      name=f"aegis-task-{task_id}", daemon=True)
            task["_thread"] = thread
            thread.start()
            return pub
        except BaseException:
            with self._lock:
                cur = self._tasks.get(task_id)
                if cur and cur.get("_placeholder"):
                    self._tasks.pop(task_id, None)
            raise

    def _public_task_locked(self, task: dict, include_events: bool = False,
                            slim: bool = False) -> dict:
        agent = task.get("_agent")
        out = copy.deepcopy(
            {k: v for k, v in task.items()
             if not k.startswith("_")
             and (include_events or k != "events")})
        if not include_events:
            out["event_count"] = len(task.get("events") or [])
        if slim:
            if isinstance(out.get("prompt"), str):
                out["prompt"] = out["prompt"][:200]
            if isinstance(out.get("error"), str):
                out["error"] = out["error"][:500]
            result = out.get("result")
            if isinstance(result, dict) and isinstance(
                    result.get("final"), str) and len(result["final"]) > 500:
                out["result"] = {**result, "final": result["final"][:500]}
        out["checkpoints"] = agent.public_checkpoints() if agent else []
        out["todos"] = copy.deepcopy(agent.tools.todos) if agent else []
        out["spend"] = agent.spend.snapshot() if agent else None
        out["context"] = None if slim else \
            (agent.context_snapshot() if agent else None)
        out["mcp_servers"] = agent.mcp_status if agent else []
        return out

    def public_task(self, task: dict, include_events: bool = False,
                    slim: bool = False) -> dict:
        with self._lock:
            return self._public_task_locked(
                task, include_events=include_events, slim=slim)

    def list_tasks(self) -> list[dict]:
        with self._lock:
            tasks = sorted(
                (t for t in self._tasks.values() if not t.get("_placeholder")),
                key=lambda t: t["created_at"], reverse=True)
            return [self._public_task_locked(t, slim=True) for t in tasks]

    def get_task(self, task_id: str) -> Optional[dict]:
        with self._lock:
            task = self._tasks.get(task_id)
            if not task or task.get("_placeholder"):
                return None
            return self._public_task_locked(task)

    def _require(self, task_id: str) -> dict:
        with self._lock:
            task = self._tasks.get(task_id)
        if not task or task.get("_placeholder"):
            raise SafetyError(f"unknown task: {task_id}")
        return task

    def task_workspaces(self) -> list[str]:
        with self._lock:
            return [t["workspace"] for t in self._tasks.values()
                    if not t.get("_placeholder") and t.get("workspace")]

    def get_events(self, task_id: str, since: int = 0) -> tuple[list, str]:
        task = self._require(task_id)
        since = max(0, int(since or 0))
        with self._lock:
            return list(task["events"][since:]), task["status"]

    def wait_events(self, task_id: str, since: int = 0,
                    timeout: float = 15.0) -> tuple[list, str]:
        """Like get_events, but block until new events or *timeout*.

        Returns immediately when events are already available or the
        task is terminal; otherwise wakes the moment an event lands
        (SSE streaming latency ~0 instead of up to one poll interval).
        """
        task = self._require(task_id)
        deadline = time.monotonic() + max(0.0, timeout)
        with self._events_cond:
            while len(task["events"]) <= since \
                    and task["status"] not in TERMINAL:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._events_cond.wait(remaining)
            return list(task["events"][since:]), task["status"]

    def approve(self, task_id: str, approved: bool,
                request_id: Optional[str] = None) -> dict:
        task = self._require(task_id)
        with self._lock:
            pending = task.get("pending_approval")
            if not pending:
                raise SafetyError("task is not waiting for approval")
            # The decision must name the exact request the user saw;
            # otherwise a stale click could approve a later, unseen
            # request that replaced the one on screen.
            if not request_id or pending.get("request_id") != request_id:
                raise SafetyError("approval request_id does not match pending request")
            task["_approval_decision"] = bool(approved)
            event = task.get("_approval_event")
        if event:
            event.set()
        return {"task_id": task_id, "approved": bool(approved)}

    def compact_task(self, task_id: str, focus: Optional[str] = None,
                     keep_recent: Optional[int] = None) -> dict:
        """Compact an idle/completed task's context on demand (/compact)."""
        task = self._require(task_id)
        with self._lock:
            if task.get("imported") or task.get("persisted"):
                raise SafetyError(
                    "imported/reloaded sessions are read-only; start a new "
                    "task to continue this work")
            if task["status"] not in TERMINAL:
                raise SafetyError(
                    "wait for or stop the running turn before compacting")
            agent = task.get("_agent")
        if agent is None or not hasattr(agent, "compact_now"):
            raise SafetyError("task session cannot be compacted")
        res = agent.compact_now(focus=focus, keep_recent=keep_recent)
        with self._lock:
            task["updated_at"] = time.time()
            self._events_cond.notify_all()
        return {"task_id": task_id, **res}

    def send_message(self, task_id: str, message: str) -> dict:
        task = self._require(task_id)
        if not message or not isinstance(message, str) \
                or not message.strip():
            raise SafetyError("message is required")
        if len(message) > 200_000:
            raise SafetyError("message too large")
        stripped = message.strip()
        if stripped.lower() == "/compact" or stripped.lower().startswith("/compact "):
            focus = stripped[8:].strip() or None
            res = self.compact_task(task_id, focus=focus)
            return {**res, "compacted": True, "queued": False}
        with self._lock:
            if task.get("imported") or task.get("persisted"):
                raise SafetyError(
                    "imported/reloaded sessions are read-only; start a new "
                    "task to continue this work")
            status = task["status"]
            if status not in TERMINAL:
                if len(task["_queued_messages"]) >= 50:
                    raise SafetyError("too many queued messages")
                task["_queued_messages"].append(message)
                return {"task_id": task_id, "queued": True, "status": status}
            task["status"] = "working"
        # Finished task: continue the same agent/session with a new turn.
        thread = threading.Thread(target=self._run_task, args=(task, message),
                                  name=f"aegis-task-{task_id}-followup",
                                  daemon=True)
        task["_thread"] = thread
        thread.start()
        return {"task_id": task_id, "queued": False, "status": "working"}

    def cancel_task(self, task_id: str) -> dict:
        task = self._require(task_id)
        with self._lock:
            if task["status"] in TERMINAL:
                return {"task_id": task_id, "cancelled": False,
                        "status": task["status"]}
            agent = task.get("_agent")
            if agent is not None and hasattr(agent, "cancel"):
                agent.cancel()
            task["_approval_decision"] = False
            event = task.get("_approval_event")
            if event:
                event.set()
            self._events_cond.notify_all()
        return {"task_id": task_id, "cancelled": True, "status": "cancelling"}

    def delete_task(self, task_id: str) -> dict:
        task = self._require(task_id)
        if task["status"] not in TERMINAL:
            self.cancel_task(task_id)
            thread = task.get("_thread")
            if thread:
                thread.join(timeout=2)
        with self._lock:
            removed = self._tasks.pop(task_id, None)
            self._events_cond.notify_all()
        if removed:
            agent = removed.get("_agent")
            if agent is not None and hasattr(agent, "close"):
                try:
                    agent.close()
                except Exception:
                    pass
        if not self.ephemeral and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", str(task_id)):
            try:
                (self.session_dir / f"{task_id}.json").unlink(missing_ok=True)
            except OSError:
                pass
        return {"task_id": task_id, "deleted": True}

    def close_all(self) -> None:
        with self._lock:
            tasks = list(self._tasks.values())
        for task in tasks:
            agent = task.get("_agent")
            if agent is not None:
                if hasattr(agent, "cancel"):
                    try:
                        agent.cancel()
                    except Exception:
                        pass
                if hasattr(agent, "close"):
                    try:
                        agent.close()
                    except Exception:
                        pass

    def verify_audit(self) -> dict:
        if self._mem_audit is not None:
            return self._mem_audit.verify_chain()
        return AuditLog(self.audit_path).verify_chain()

    def load_persisted_sessions(self, limit: int = 50) -> int:
        """Load persisted sessions from disk as read-only tasks."""
        if self.ephemeral or not self.session_dir.exists():
            return 0
        from .sessions import _ImportedAgent, validate_import
        files = []
        try:
            for p in self.session_dir.iterdir():
                if p.is_file() and p.suffix == ".json" \
                        and not p.name.startswith(".") \
                        and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", p.stem):
                    try:
                        files.append((p.stat().st_mtime, p))
                    except OSError:
                        continue
        except OSError:
            return 0
        files.sort(key=lambda item: item[0], reverse=True)
        loaded = 0
        for mtime, p in files[:max(0, limit)]:
            try:
                raw = json.loads(p.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(raw, dict):
                continue
            sid = str(raw.get("session_id") or p.stem)
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", sid):
                continue
            with self._lock:
                if sid in self._tasks:
                    continue
            if raw.get("format") == "aegis-session":
                try:
                    session = validate_import(raw)
                except SafetyError:
                    continue
                meta = session["task"]
                prompt = meta["prompt"] or "Imported session"
                status = meta["status"] if meta["status"] in TERMINAL else "done"
                events = [dict(e, task_id=sid) for e in session["events"]]
                task = {
                    "id": sid, "prompt": prompt,
                    "workspace": str(raw.get("workspace") or ""),
                    "mode": meta["mode"], "demo": meta["demo"],
                    "status": status, "provider": meta["provider"],
                    "model": meta["model"],
                    "created_at": meta["created_at"] or mtime,
                    "updated_at": raw.get("updated_at") or mtime,
                    "events": events,
                    "result": {"task_id": sid, "status": status,
                               "final": meta["final"], "steps": meta["steps"],
                               "spend": session.get("spend"),
                               "todos": session["todos"],
                               "checkpoints": session["checkpoints"]},
                    "error": meta["final"] if status == "error" else None,
                    "pending_approval": None,
                    "imported": bool(raw.get("imported", True)),
                    "persisted": True,
                    "_queued_messages": [],
                    "_agent": _ImportedAgent(session),
                    "_thread": None,
                }
            elif "session_id" in raw and isinstance(raw.get("messages"), list):
                msgs = raw["messages"]
                user_msgs = [m for m in msgs if isinstance(m, dict)
                             and m.get("role") == "user"]
                asst_msgs = [m for m in msgs if isinstance(m, dict)
                             and m.get("role") == "assistant"]
                prompt = (user_msgs[0].get("content") if user_msgs else "") or "Saved session"
                final = (asst_msgs[-1].get("content") if asst_msgs else "") or ""
                status = raw.get("status") if raw.get("status") in TERMINAL else "done"
                updated = float(raw.get("updated_at") or mtime)
                events = []
                for m in msgs:
                    if not isinstance(m, dict):
                        continue
                    role = m.get("role")
                    if role == "user" and m.get("content"):
                        events.append({"type": "user", "task_id": sid,
                                       "ts": updated,
                                       "text": str(m["content"])})
                    elif role == "assistant" and m.get("content"):
                        events.append({"type": "token", "task_id": sid,
                                       "ts": updated,
                                       "text": str(m["content"])})
                events.append({"type": "done", "task_id": sid, "ts": updated,
                               "final": final})
                cps = [
                    {"id": str(c.get("id") or ""), "ts": c.get("ts"),
                     "label": str(c.get("label") or ""),
                     "files": sorted(c["files"]) if isinstance(c.get("files"), dict)
                     else list(c.get("files") or [])}
                    for c in (raw.get("checkpoints") or []) if isinstance(c, dict)
                ]
                standin = {
                    "messages": msgs,
                    "checkpoints": cps,
                    "todos": raw.get("todos") or [],
                    "spend": raw.get("spend") or {},
                }
                task = {
                    "id": sid, "prompt": str(prompt)[:2000],
                    "workspace": str(raw.get("workspace") or ""),
                    "mode": raw.get("mode") or "approve-writes",
                    "demo": False, "status": status,
                    "provider": raw.get("provider"),
                    "model": raw.get("model"),
                    "created_at": updated, "updated_at": updated,
                    "events": events,
                    "result": {"task_id": sid, "status": status,
                               "final": final, "steps": len(asst_msgs),
                               "spend": raw.get("spend"),
                               "todos": raw.get("todos") or [],
                               "checkpoints": cps},
                    "error": final if status == "error" else None,
                    "pending_approval": None,
                    "persisted": True,
                    "_queued_messages": [],
                    "_agent": _ImportedAgent(standin),
                    "_thread": None,
                }
            else:
                continue
            with self._lock:
                self._tasks[sid] = task
                self._evict_old_tasks_locked()
            loaded += 1
        return loaded

    def checkpoints(self, task_id: str) -> list[dict]:
        return self._require(task_id)["_agent"].public_checkpoints()

    def undo(self, task_id: str, checkpoint_id: Optional[str] = None) -> dict:
        task = self._require(task_id)
        with self._lock:
            if task["status"] not in TERMINAL:
                raise SafetyError("cannot undo while the task is running")
            previous = task["status"]
            task["status"] = "undoing"  # blocks send_message races
        try:
            return task["_agent"].undo_to_checkpoint(checkpoint_id)
        finally:
            with self._lock:
                if task["status"] == "undoing":
                    task["status"] = previous

    def wait(self, task_id: str, timeout: Optional[float] = None) -> dict:
        task = self._require(task_id)
        thread = task.get("_thread")
        if thread:
            thread.join(timeout)
        return self.public_task(task, include_events=True)

    def usage_status(self, limit: int = 50) -> dict:
        """Cross-task ledger status + recent entries (API/CLI)."""
        ledger = SpendLedger.from_config(self._config(), self.ledger_path)
        return {**ledger.status(), "entries": ledger.entries(limit)}

    def audit_tail(self, limit: int = 100) -> list[dict]:
        if self._mem_audit is not None:
            return self._mem_audit.tail(limit)
        secrets = configured_secrets(self._config())
        return AuditLog(self.audit_path, extra_secrets=secrets).tail(limit)
