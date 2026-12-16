"""Multi-task manager: parallel agent tasks in threads, with an inbox
of completions and blocking approval hand-off to the UI/CLI."""
from __future__ import annotations

import copy
import threading
import time
import uuid
from pathlib import Path
from typing import Callable, Optional

from .agent import AgentRunner, default_session_dir
from .config import (configured_secrets, default_config_path,
                     default_data_dir, get_provider, load_config)
from .ledger import SpendLedger
from .safety import AuditLog, SafetyError, SpendTracker

TERMINAL = ("done", "error")


class TaskManager:
    def __init__(self, config: Optional[dict] = None, config_path=None,
                 session_dir=None, audit_path=None,
                 provider_factory: Optional[Callable] = None,
                 ledger_path=None):
        self.config = config
        self.config_path = config_path
        self.session_dir = Path(session_dir) if session_dir else default_session_dir()
        self.audit_path = Path(audit_path) if audit_path else \
            default_data_dir() / "audit.jsonl"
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
        cache = self._config_cache
        if cache is not None and cache[0] == str(path) \
                and cache[1] == mtime_ns:
            return cache[2]
        cfg = load_config(self.config_path)
        self._config_cache = (str(path), mtime_ns, cfg)
        return cfg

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
                    model_override: Optional[str] = None) -> dict:
        if not prompt or not isinstance(prompt, str) \
                or not prompt.strip():
            raise SafetyError("task prompt is required")
        if len(prompt) > 200_000:
            raise SafetyError("task prompt too large")
        with self._lock:
            active = sum(1 for t in self._tasks.values()
                         if t["status"] not in TERMINAL)
        if active >= 16:
            raise SafetyError(
                "too many concurrent tasks (16); wait for some to finish")
        cfg = self._config()
        secrets = configured_secrets(cfg)
        audit = AuditLog(self.audit_path, extra_secrets=secrets)
        provider = self._make_provider(cfg, provider_name, demo, audit)
        caps = cfg.get("spend_caps") or {}
        task_id = uuid.uuid4().hex[:12]
        task: dict = {
            "id": task_id, "prompt": prompt, "workspace": str(workspace),
            "mode": mode or cfg.get("mode") or "approve-writes",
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
            configured_secrets=secrets, pending_messages=pending_messages,
            # Demo usage is fake: never record it or let caps block it.
            ledger=None if demo else SpendLedger.from_config(
                cfg, self.ledger_path),
            sandbox_mode=cfg.get("sandbox") or "auto",
            sandbox_network=bool(cfg.get("sandbox_network")),
            model_override=model_override or None,
            context_config=cfg.get("context") or {},
            # Demo tasks never spawn MCP servers.
            mcp_servers=None if demo else (cfg.get("mcp_servers") or []))
        task["_agent"] = agent
        with self._lock:
            self._tasks[task_id] = task
        thread = threading.Thread(target=self._run_task, args=(task, prompt),
                                  name=f"aegis-task-{task_id}", daemon=True)
        task["_thread"] = thread
        thread.start()
        return self.public_task(task)

    def public_task(self, task: dict, include_events: bool = False,
                    slim: bool = False) -> dict:
        agent = task.get("_agent")
        # Deep copy: callers serialise this while the task thread keeps
        # mutating pending_approval/result/events.  Exclude events
        # *before* copying — deepcopying the whole event history only
        # to pop it made list_tasks O(total events) per poll.
        out = copy.deepcopy(
            {k: v for k, v in task.items()
             if not k.startswith("_")
             and (include_events or k != "events")})
        if not include_events:
            out["event_count"] = len(task["events"])
        if slim:
            # List view (polled by the UI): trim long text and skip the
            # per-task context estimate, which scans the whole history
            # for every task on every poll.  get_task stays complete.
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

    def list_tasks(self) -> list[dict]:
        with self._lock:
            tasks = sorted(self._tasks.values(),
                           key=lambda t: t["created_at"], reverse=True)
        return [self.public_task(t, slim=True) for t in tasks]

    def get_task(self, task_id: str) -> Optional[dict]:
        with self._lock:
            task = self._tasks.get(task_id)
        return self.public_task(task) if task else None

    def _require(self, task_id: str) -> dict:
        with self._lock:
            task = self._tasks.get(task_id)
        if not task:
            raise SafetyError(f"unknown task: {task_id}")
        return task

    def task_workspaces(self) -> list[str]:
        with self._lock:
            return [t["workspace"] for t in self._tasks.values()]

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

    def send_message(self, task_id: str, message: str) -> dict:
        task = self._require(task_id)
        if not message or not isinstance(message, str) \
                or not message.strip():
            raise SafetyError("message is required")
        if len(message) > 200_000:
            raise SafetyError("message too large")
        with self._lock:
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
        secrets = configured_secrets(self._config())
        return AuditLog(self.audit_path, extra_secrets=secrets).tail(limit)
