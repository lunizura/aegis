"""Session export / import: portable, redacted JSON transcripts.

Export format (``aegis-session`` v1) is a whitelist-built document:
task metadata, messages, events, todos, public checkpoints (file
*names* only, never contents), spend, and optionally audit events.
API keys and other credential fields are never copied, and every
string is run through :func:`~aegis.safety.redact_secrets`, so an
export is safe to attach to a bug report.

Import is the mirror image and treats the file as hostile: schema and
size are validated, credential fields and path traversal (absolute
paths, ``..`` segments, drive letters) are rejected, secret-shaped
strings are redacted again, and the session lands under a brand-new
id as a read-only task.  Imported sessions never execute anything —
their events are display data only.
"""
from __future__ import annotations

import json
import math
import os
import re
import tempfile
import time
import uuid
from pathlib import Path
from typing import Optional

from .config import MODES
from .safety import SafetyError, is_secret_path, redact_obj

EXPORT_FORMAT = "aegis-session"
EXPORT_VERSION = 1

# Matches the HTTP API body cap so anything exportable is importable
# through the UI; also bounds memory for direct callers.
MAX_IMPORT_BYTES = 1_000_000
MAX_MESSAGES = 2_000
MAX_EVENTS = 5_000
MAX_TODOS = 500
MAX_CHECKPOINTS = 500
MAX_AUDIT_EVENTS = 1_000
MAX_TEXT_CHARS = 200_000
MAX_PROMPT_CHARS = 100_000

_ROLES = {"system", "user", "assistant", "tool"}
_STATUSES = {"planning", "working", "waiting_approval", "done", "error",
             "idle"}
# Keys that must never ride along in either direction.
_CREDENTIAL_KEYS = {"api_key", "apikey", "auth_token", "access_token",
                    "refresh_token", "password", "passwd", "secret",
                    "authorization", "cookie", "private_key"}
_DRIVE_RE = re.compile(r"^[A-Za-z]:")


# --------------------------------------------------------------------------
# Export
# --------------------------------------------------------------------------

def _redacted(obj, secrets):
    """Deep-copy *obj* with strings redacted safely (no JSON re-parse)."""
    return redact_obj(obj, secrets)


def _public_checkpoint(cp: dict) -> dict:
    files = cp.get("files") or []
    if isinstance(files, dict):  # persisted form: {relpath: content}
        files = sorted(files)
    return {"id": str(cp.get("id") or ""), "ts": cp.get("ts"),
            "label": str(cp.get("label") or ""),
            "files": [str(f) for f in files]}


def export_session(task: dict, *, messages=None, events=None, audit=None,
                   include_audit: bool = False, secrets=()) -> dict:
    """Build a redacted ``aegis-session`` document from a task dict.

    *task* is a manager public-task dict (or a persisted session
    payload); *messages* / *events* default to whatever the task dict
    already carries.  Only whitelisted fields are copied — internal
    keys (``_agent``, approval state, credentials) cannot leak.
    """
    task = task or {}
    result = task.get("result") or {}
    workspace = str(task.get("workspace") or "")
    all_events = list(events if events is not None
                      else task.get("events") or [])
    all_messages = list(messages if messages is not None
                        else task.get("messages") or [])
    truncated = len(all_events) > MAX_EVENTS or \
        len(all_messages) > MAX_MESSAGES
    doc = {
        "format": EXPORT_FORMAT,
        "version": EXPORT_VERSION,
        "exported_at": time.time(),
        "truncated": truncated,
        "task": {
            "id": str(task.get("id") or task.get("session_id") or ""),
            "prompt": str(task.get("prompt") or ""),
            # Basename only: an export should not leak the local
            # directory layout / username.
            "workspace_name": Path(workspace).name if workspace else "",
            "mode": task.get("mode") if task.get("mode") in MODES
                    else "approve-writes",
            "provider": task.get("provider"),
            "model": task.get("model"),
            "demo": bool(task.get("demo")),
            "status": task.get("status") or result.get("status") or "done",
            "created_at": task.get("created_at"),
            "updated_at": task.get("updated_at"),
            "final": result.get("final") or "",
            "steps": result.get("steps"),
        },
        "messages": all_messages[-MAX_MESSAGES:],
        "events": all_events[-MAX_EVENTS:],
        "todos": list(task.get("todos") or result.get("todos") or []),
        "checkpoints": [_public_checkpoint(cp) for cp in
                        (task.get("checkpoints")
                         or result.get("checkpoints") or [])],
        "spend": task.get("spend") or result.get("spend"),
    }
    if include_audit:
        doc["audit"] = list(audit or [])[-MAX_AUDIT_EVENTS:]
    return _redacted(doc, secrets)


def export_from_manager(manager, task_id: str, *,
                        include_audit: bool = False, secrets=()) -> dict:
    """Export one manager task (with its agent transcript) by id."""
    task = manager.get_task(task_id)
    if not task:
        raise SafetyError(f"unknown task: {task_id}")
    events, _status = manager.get_events(task_id)
    messages = None
    with manager._lock:  # same-process access to the live agent
        internal = manager._tasks.get(task_id) or {}
        agent = internal.get("_agent")
        if agent is not None and hasattr(agent, "messages"):
            messages = list(agent.messages)
            task = {**task, "todos": getattr(agent.tools, "todos", []),
                    "checkpoints": agent.public_checkpoints(),
                    "spend": agent.spend.snapshot()}
    audit = manager.audit_tail(MAX_AUDIT_EVENTS) if include_audit else None
    return export_session(task, messages=messages, events=events,
                          audit=audit, include_audit=include_audit,
                          secrets=secrets)


# --------------------------------------------------------------------------
# Import validation
# --------------------------------------------------------------------------

def _fail(message: str):
    raise SafetyError(f"invalid session import: {message}")


_REDACTED_SENTINELS = {"***", "•••", "[REDACTED]", "[redacted]"}


def _check_no_credentials(obj, where: str = "session") -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if str(key).lower() in _CREDENTIAL_KEYS and value:
                if isinstance(value, str) and value.strip() in _REDACTED_SENTINELS:
                    continue
                _fail(f"credential field {key!r} in {where} "
                      "(exports never contain credentials)")
            _check_no_credentials(value, where)
    elif isinstance(obj, list):
        for item in obj:
            _check_no_credentials(item, where)


def _check_relative_path(path, where: str) -> str:
    """Reject absolute / traversal / secret paths in imported data."""
    if not isinstance(path, str) or not path:
        _fail(f"{where} must be a non-empty relative path string")
    if len(path) > 1024:
        _fail(f"{where} is too long")
    normalised = path.replace("\\", "/")
    if normalised.startswith("/") or _DRIVE_RE.match(normalised):
        _fail(f"{where} must be relative, got {path!r}")
    if any(part == ".." for part in normalised.split("/")):
        _fail(f"{where} contains path traversal: {path!r}")
    if "\x00" in path:
        _fail(f"{where} contains a NUL byte")
    if is_secret_path(normalised):
        _fail(f"{where} points at a secret file: {path!r}")
    return path


def _check_text(value, where: str, limit: int = MAX_TEXT_CHARS,
                allow_none: bool = False):
    if value is None and allow_none:
        return None
    if not isinstance(value, str):
        _fail(f"{where} must be a string")
    if len(value) > limit:
        _fail(f"{where} exceeds {limit} chars")
    return value


def validate_import(data, *, max_bytes: int = MAX_IMPORT_BYTES) -> dict:
    """Validate + normalise an imported document; return the session.

    Raises SafetyError on any schema, size, credential, or traversal
    violation.  The returned dict is a fresh, redacted copy with the
    same shape :func:`export_session` produces.
    """
    if isinstance(data, (bytes, str)):
        raw = data.encode("utf-8") if isinstance(data, str) else data
        if len(raw) > max_bytes:
            _fail(f"file exceeds {max_bytes} bytes")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            _fail(f"not valid JSON: {exc}")
    if not isinstance(data, dict):
        _fail("top level must be a JSON object")
    # Accept a {"session": {...}} / {"data": {...}} wrapper too.
    if data.get("format") != EXPORT_FORMAT:
        for key in ("session", "data"):
            if isinstance(data.get(key), dict) and \
                    data[key].get("format") == EXPORT_FORMAT:
                data = data[key]
                break
    if len(json.dumps(data, default=str).encode("utf-8")) > max_bytes:
        _fail(f"document exceeds {max_bytes} bytes")
    if data.get("format") != EXPORT_FORMAT:
        _fail(f"format must be {EXPORT_FORMAT!r}")
    version = data.get("version")
    if version != EXPORT_VERSION:
        _fail(f"unsupported version {version!r} (expected {EXPORT_VERSION})")
    _check_no_credentials(data)

    task = data.get("task")
    if not isinstance(task, dict):
        _fail("task must be an object")
    prompt = _check_text(task.get("prompt") or "", "task.prompt",
                         MAX_PROMPT_CHARS)
    mode = task.get("mode") or "approve-writes"
    if mode not in MODES:
        _fail(f"task.mode must be one of {MODES}")
    status = task.get("status") or "done"
    if status not in _STATUSES:
        _fail(f"task.status {status!r} is not recognised")
    workspace_name = task.get("workspace_name") or ""
    if workspace_name:
        if not isinstance(workspace_name, str) or \
                "/" in workspace_name or "\\" in workspace_name or \
                workspace_name in (".", ".."):
            _fail("task.workspace_name must be a plain directory name")

    messages = data.get("messages") or []
    if not isinstance(messages, list) or len(messages) > MAX_MESSAGES:
        _fail(f"messages must be a list of at most {MAX_MESSAGES}")
    clean_messages = []
    for i, message in enumerate(messages):
        if not isinstance(message, dict):
            _fail(f"messages[{i}] must be an object")
        role = message.get("role")
        if role not in _ROLES:
            _fail(f"messages[{i}].role {role!r} is not recognised")
        content = _check_text(message.get("content"),
                              f"messages[{i}].content", allow_none=True)
        entry = {"role": role, "content": content}
        if message.get("tool_calls") is not None:
            if not isinstance(message["tool_calls"], list):
                _fail(f"messages[{i}].tool_calls must be a list")
            entry["tool_calls"] = message["tool_calls"]
        for key in ("tool_call_id", "name"):
            if message.get(key) is not None:
                entry[key] = _check_text(str(message[key]),
                                         f"messages[{i}].{key}", 512)
        clean_messages.append(entry)

    events = data.get("events") or []
    if not isinstance(events, list) or len(events) > MAX_EVENTS:
        _fail(f"events must be a list of at most {MAX_EVENTS}")
    for i, event in enumerate(events):
        if not isinstance(event, dict) or \
                not isinstance(event.get("type"), str):
            _fail(f"events[{i}] must be an object with a string type")

    todos = data.get("todos") or []
    if not isinstance(todos, list) or len(todos) > MAX_TODOS:
        _fail(f"todos must be a list of at most {MAX_TODOS}")
    clean_todos = []
    for i, todo in enumerate(todos):
        if isinstance(todo, str):
            todo = {"text": todo, "status": "pending"}
        if not isinstance(todo, dict):
            _fail(f"todos[{i}] must be an object")
        todo_status = todo.get("status") or "pending"
        if todo_status not in ("pending", "in_progress", "done"):
            todo_status = "pending"
        clean_todos.append({
            "text": _check_text(str(todo.get("text") or ""),
                                f"todos[{i}].text", 4096),
            "status": todo_status})

    checkpoints = data.get("checkpoints") or []
    if not isinstance(checkpoints, list) or \
            len(checkpoints) > MAX_CHECKPOINTS:
        _fail(f"checkpoints must be a list of at most {MAX_CHECKPOINTS}")
    clean_checkpoints = []
    for i, cp in enumerate(checkpoints):
        if not isinstance(cp, dict):
            _fail(f"checkpoints[{i}] must be an object")
        files = cp.get("files") or []
        if isinstance(files, dict):
            _fail(f"checkpoints[{i}].files must be a list of names "
                  "(file contents are never imported)")
        if not isinstance(files, list):
            _fail(f"checkpoints[{i}].files must be a list")
        clean_checkpoints.append({
            "id": _check_text(str(cp.get("id") or f"cp-{i + 1}"),
                              f"checkpoints[{i}].id", 128),
            "ts": cp.get("ts") if isinstance(cp.get("ts"), (int, float))
                  else None,
            "label": _check_text(str(cp.get("label") or ""),
                                 f"checkpoints[{i}].label", 1024),
            "files": [_check_relative_path(f, f"checkpoints[{i}].files")
                      for f in files],
        })

    spend = data.get("spend")
    if spend is not None:
        if not isinstance(spend, dict):
            _fail("spend must be an object")
        spend = {k: v for k, v in spend.items()
                 if v is None or (not isinstance(v, bool)
                                  and isinstance(v, (int, float))
                                  and math.isfinite(v))}

    audit = data.get("audit")
    if audit is not None and (not isinstance(audit, list)
                              or len(audit) > MAX_AUDIT_EVENTS):
        _fail(f"audit must be a list of at most {MAX_AUDIT_EVENTS}")

    session = {
        "format": EXPORT_FORMAT, "version": EXPORT_VERSION,
        "exported_at": data.get("exported_at"),
        "truncated": bool(data.get("truncated")),
        "task": {
            "id": str(task.get("id") or "")[:128],
            "prompt": prompt,
            "workspace_name": workspace_name,
            "mode": mode,
            "provider": task.get("provider") if
                        isinstance(task.get("provider"), str) else None,
            "model": task.get("model") if
                     isinstance(task.get("model"), str) else None,
            "demo": bool(task.get("demo")),
            "status": status,
            "created_at": task.get("created_at")
                          if isinstance(task.get("created_at"), (int, float))
                          else None,
            "updated_at": task.get("updated_at")
                          if isinstance(task.get("updated_at"), (int, float))
                          else None,
            "final": _check_text(str(task.get("final") or ""),
                                 "task.final"),
            "steps": task.get("steps")
                     if isinstance(task.get("steps"), int) else None,
        },
        "messages": clean_messages,
        "events": events,
        "todos": clean_todos,
        "checkpoints": clean_checkpoints,
        "spend": spend,
    }
    if audit is not None:
        session["audit"] = audit
    # Defence in depth: an imported file may itself contain secrets.
    return _redacted(session, ())


# --------------------------------------------------------------------------
# Import into a TaskManager (read-only task under a fresh id)
# --------------------------------------------------------------------------

class _ImportedAgent:
    """Read-only stand-in so manager.public_task/checkpoints/undo work."""

    def __init__(self, session: dict):
        self.messages = session["messages"]
        self._checkpoints = session["checkpoints"]
        self._spend = session.get("spend") or {
            "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0,
            "cost_usd": 0.0, "max_tokens": None, "max_cost_usd": None,
            "fraction_used": 0.0}

        class _Tools:
            todos = session["todos"]

        class _Spend:
            def __init__(self, snapshot):
                self._snapshot = snapshot

            def snapshot(self):
                return dict(self._snapshot)

        self.tools = _Tools()
        self.spend = _Spend(self._spend)

    def public_checkpoints(self) -> list[dict]:
        return [dict(cp) for cp in self._checkpoints]

    def context_snapshot(self) -> dict:
        return {"messages": len(self.messages), "compactions": 0,
                "imported": True}

    def __getattr__(self, name):
        # Tolerate future read-only snapshot accessors the manager may
        # call on agents; anything stateful is defined explicitly above
        # (run/undo refuse).  Private attributes still raise.
        if name.startswith("_"):
            raise AttributeError(name)
        return lambda *args, **kwargs: None

    def undo_to_checkpoint(self, checkpoint_id=None):
        raise SafetyError(
            "imported sessions are read-only; checkpoints cannot be "
            "restored (start a new task to make changes)")

    def run(self, prompt: str):
        raise SafetyError(
            "imported sessions are read-only; start a new task to "
            "continue this work")


def import_into_manager(manager, data, *, workspace: str,
                        max_bytes: int = MAX_IMPORT_BYTES) -> dict:
    """Validate *data* and register it as a read-only task.

    Returns the manager public-task dict.  The imported session always
    gets a fresh id (never the exported one), a terminal status, and a
    persisted copy under the manager's session dir (0600).
    """
    session = validate_import(data, max_bytes=max_bytes)
    task_meta = session["task"]
    new_id = uuid.uuid4().hex[:12]
    while new_id == task_meta["id"]:
        new_id = uuid.uuid4().hex[:12]
    status = task_meta["status"] if task_meta["status"] in ("done", "error") \
        else "done"
    now = time.time()
    events = []
    for event in session["events"]:
        event = dict(event)
        event["task_id"] = new_id
        events.append(event)
    task = {
        "id": new_id,
        "prompt": task_meta["prompt"],
        "workspace": str(workspace),
        "mode": task_meta["mode"],
        "demo": task_meta["demo"],
        "status": status,
        "provider": task_meta["provider"],
        "model": task_meta["model"],
        "created_at": task_meta["created_at"] or now,
        "updated_at": now,
        "events": events,
        "result": {"task_id": new_id, "status": status,
                   "final": task_meta["final"],
                   "steps": task_meta["steps"],
                   "spend": session.get("spend"),
                   "todos": session["todos"],
                   "checkpoints": session["checkpoints"]},
        "error": task_meta["final"] if status == "error" else None,
        "pending_approval": None,
        "imported": True,
        "imported_from": task_meta["id"] or None,
        "_queued_messages": [],
        "_agent": _ImportedAgent(session),
        "_thread": None,
    }
    with manager._lock:
        manager._tasks[new_id] = task
        if hasattr(manager, "_evict_old_tasks_locked"):
            manager._evict_old_tasks_locked()
    # Persist alongside real sessions so the import survives as a record.
    try:
        session_dir = Path(manager.session_dir)
        existed = session_dir.exists()
        session_dir.mkdir(parents=True, exist_ok=True)
        if not existed or session_dir.name == "sessions":
            try:
                os.chmod(session_dir, 0o700)
            except OSError:
                pass
        path = session_dir / f"{new_id}.json"
        payload = {**session, "session_id": new_id,
                   "workspace": str(workspace), "imported": True,
                   "imported_from": task_meta["id"] or None,
                   "updated_at": now}
        fd, tmp_name = tempfile.mkstemp(
            dir=str(session_dir), prefix=".aegis-session-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
                json.dump(payload, fh, indent=2)
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, path)
        finally:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
    except OSError:
        pass  # the in-memory task is the import; disk is best-effort
    return manager.public_task(task)
