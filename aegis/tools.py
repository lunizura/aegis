"""Agent tools.  Every path is confined to the workspace and every
secret-file access is denied unless the user whitelisted it this session.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import json
import math
import os
import re
import signal
import socket
import stat as stat_mod
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Callable, Optional

from .sandbox import plan_shell, sandbox_status
from .safety import (SafetyError, assert_shell_allowed, check_secret_path,
                     confine_path, is_secret_path, redact_secrets,
                     resolve_workspace, validate_fetch_url)

MAX_OUTPUT_CHARS = 20_000
MAX_READ_BYTES = 512_000
MAX_WRITE_CHARS = 2_000_000
MAX_SHELL_OUTPUT_BYTES = 1_000_000
_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv",
              ".tox", "dist", "build", ".idea"}

WRITE_TOOLS = {"write_file", "edit_file", "delete_file"}
SHELL_TOOLS = {"run_shell"}
NETWORK_TOOLS = {"web_fetch", "http_request"}
READ_ONLY_HTTP_METHODS = {"GET", "HEAD", "OPTIONS"}
_VALID_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
# In restricted mode, web_fetch/http_request need approval except in full-auto.
# In open mode, network tools run freely without an approval prompt.

# Decoded file contents for search_code, shared across executors (the
# HTTP layer builds a fresh ToolExecutor per request).  Keyed by absolute
# path, validated by (mtime_ns, size) on every hit, so edits — ours or
# external — are never served stale.  ``None`` text caches the
# "unreadable / not UTF-8" verdict under the same validation.  Bounded:
# the whole cache is dropped rather than evicting entry by entry.
_SEARCH_CACHE: dict[str, tuple[int, int, Optional[str]]] = {}
_SEARCH_CACHE_BYTES = 0
_SEARCH_CACHE_MAX_BYTES = 32 * 1024 * 1024
_SEARCH_CACHE_LOCK = threading.Lock()


def _search_cache_get(path: str, mtime_ns: int, size: int):
    with _SEARCH_CACHE_LOCK:
        entry = _SEARCH_CACHE.get(path)
    if entry is not None and entry[0] == mtime_ns and entry[1] == size:
        return entry[2], True
    return None, False


def _search_cache_put(path: str, mtime_ns: int, size: int,
                      text: Optional[str]) -> None:
    global _SEARCH_CACHE_BYTES
    with _SEARCH_CACHE_LOCK:
        old = _SEARCH_CACHE.pop(path, None)
        if old is not None and old[2]:
            _SEARCH_CACHE_BYTES -= len(old[2])
        if _SEARCH_CACHE_BYTES + (len(text) if text else 0) \
                > _SEARCH_CACHE_MAX_BYTES:
            _SEARCH_CACHE.clear()
            _SEARCH_CACHE_BYTES = 0
        _SEARCH_CACHE[path] = (mtime_ns, size, text)
        if text:
            _SEARCH_CACHE_BYTES += len(text)


def invalidate_search_cache(path: str | Path) -> None:
    """Drop one cached file (called after our own writes)."""
    global _SEARCH_CACHE_BYTES
    with _SEARCH_CACHE_LOCK:
        old = _SEARCH_CACHE.pop(str(path), None)
        if old is not None and old[2]:
            _SEARCH_CACHE_BYTES -= len(old[2])


def _regex_required_literal(query: str) -> Optional[str]:
    """Longest literal substring every match of *query* must contain.

    Conservative top-level scan used as a search precheck (``find`` is
    far cheaper than a regex scan of every file): groups, classes and
    escapes break literal runs, a quantifier makes the preceding char
    optional, and top-level alternation means nothing is mandatory.
    Returns None when no run of >= 2 chars is guaranteed.
    """
    if "(?i" in query:  # case-insensitive: literal find would miss
        return None
    runs, current, depth, i = [], [], 0, 0
    while i < len(query):
        char = query[i]
        if char == "\\" and i + 1 < len(query):
            nxt = query[i + 1]
            if depth == 0 and not nxt.isalnum():
                current.append(nxt)  # escaped punctuation is literal
            else:
                runs.append("".join(current)); current = []
            i += 2
            continue
        if char == "(":
            depth += 1
            runs.append("".join(current)); current = []
        elif char == ")":
            depth = max(0, depth - 1)
            runs.append("".join(current)); current = []
        elif depth > 0:
            pass  # group contents are not provably mandatory
        elif char == "|":
            return None
        elif char in "*+?":
            if current:
                current.pop()  # quantified char may be absent/repeated
            runs.append("".join(current)); current = []
        elif char == "{":
            if current:
                current.pop()
            runs.append("".join(current)); current = []
            end = query.find("}", i)
            i = end if end != -1 else i
        elif char in ".[]^$":
            runs.append("".join(current)); current = []
            if char == "[":  # skip the class
                end = query.find("]", i + 1)
                i = end if end != -1 else i
        else:
            current.append(char)
        i += 1
    runs.append("".join(current))
    best = max(runs, key=len, default="")
    return best if len(best) >= 2 else None


def _is_unsafe_regex(query: str) -> bool:
    """Detect common catastrophic-backtracking patterns for stdlib re."""
    if re.search(r"\([^)]*\|[^)]*\)\s*(?:[+*]|\{\d*,)", query):
        return True
    if re.search(r"(?:(?:\.\*|\.\+).*?){4}", query):
        return True
    stack: list[bool] = []
    i = 0
    n = len(query)
    while i < n:
        ch = query[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "[":
            i += 1
            if i < n and query[i] == "]":
                i += 1
            while i < n and query[i] != "]":
                if query[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    i += 1
            i += 1
            continue
        if ch == "(":
            stack.append(False)
            i += 1
            continue
        if ch == ")":
            has_inner_q = stack.pop() if stack else False
            j = i + 1
            while j < n and query[j].isspace():
                j += 1
            outer_q = j < n and (
                query[j] in "*+"
                or (query[j] == "{"
                    and bool(re.match(r"\{\d*,", query[j:]))))
            if has_inner_q and outer_q:
                return True
            if stack and (has_inner_q or outer_q):
                stack[-1] = True
            i += 1
            continue
        if ch in "*+" or (ch == "{" and bool(re.match(r"\{\d*,", query[i:]))):
            if stack:
                stack[-1] = True
        i += 1
    return False


def _schema(name, description, properties, required):
    return {"type": "function", "function": {
        "name": name, "description": description,
        "parameters": {"type": "object", "properties": properties,
                       "required": required}}}


TOOL_SCHEMAS = [
    _schema("read_file", "Read a UTF-8 text file inside the workspace "
                         "(optionally specify 1-indexed start_line / end_line).",
            {"path": {"type": "string"},
             "start_line": {"type": "integer"},
             "end_line": {"type": "integer"}}, ["path"]),
    _schema("write_file", "Create or overwrite a file inside the workspace.",
            {"path": {"type": "string"}, "content": {"type": "string"}},
            ["path", "content"]),
    _schema("edit_file", "Replace an exact string in a file (must match once "
                         "unless replace_all is true).",
            {"path": {"type": "string"}, "old_text": {"type": "string"},
             "new_text": {"type": "string"},
             "replace_all": {"type": "boolean"}},
            ["path", "old_text", "new_text"]),
    _schema("delete_file", "Delete a regular file inside the workspace.",
            {"path": {"type": "string"}}, ["path"]),
    _schema("list_dir", "List a directory inside the workspace.",
            {"path": {"type": "string"}}, []),
    _schema("glob_files", "Find workspace files matching a glob pattern.",
            {"pattern": {"type": "string"}, "path": {"type": "string"}},
            ["pattern"]),
    _schema("search_code", "Search file contents (literal by default).",
            {"query": {"type": "string"}, "path": {"type": "string"},
             "glob": {"type": "string"}, "regex": {"type": "boolean"}},
            ["query"]),
    _schema("run_shell", "Run a shell command with cwd=workspace "
                         "(OS-sandboxed to the workspace, network off, "
                         "when a sandbox is available).",
            {"command": {"type": "string"}, "timeout": {"type": "number"}}, ["command"]),
    _schema("git_status", "git status --porcelain in the workspace.", {}, []),
    _schema("git_diff", "git diff in the workspace.",
            {"path": {"type": "string"}}, []),
    _schema("web_fetch", "Fetch an http/https URL as text (or raw HTTP response).",
            {"url": {"type": "string"},
             "raw": {"type": "boolean"},
             "verify_tls": {"type": "boolean"}}, ["url"]),
    _schema("http_request", "Send a full HTTP/HTTPS request with custom method, "
                            "headers, body, redirect and TLS options.",
            {"url": {"type": "string"},
             "method": {"type": "string"},
             "headers": {"type": "object"},
             "body": {"type": "string"},
             "follow_redirects": {"type": "boolean"},
             "verify_tls": {"type": "boolean"},
             "timeout": {"type": "number"}}, ["url"]),
    _schema("todo_write", "Replace the task todo list.",
            {"todos": {"type": "array", "items": {"type": "object",
                        "properties": {"text": {"type": "string"},
                                       "status": {"type": "string"}},
                        "required": ["text"]}}}, ["todos"]),
]
TOOL_NAMES = {s["function"]["name"] for s in TOOL_SCHEMAS}


class ToolExecutor:
    def __init__(self, workspace: str | Path, whitelist=None, audit=None,
                 configured_secrets=None,
                 on_before_write: Optional[Callable[[Path], None]] = None,
                 allow_web_fetch: bool = False,
                 sandbox_mode: str = "auto",
                 sandbox_network: bool = False,
                 web_fetch_allowlist=None,
                 cancel_event: Optional[threading.Event] = None,
                 network_mode: str = "restricted"):
        self.workspace = resolve_workspace(workspace)
        self.whitelist = set(whitelist or ())
        self.audit = audit
        self.configured_secrets = list(configured_secrets or ())
        self.on_before_write = on_before_write
        self.allow_web_fetch = allow_web_fetch
        self.sandbox_mode = sandbox_mode
        self.sandbox_network = bool(sandbox_network)
        self.network_mode = (network_mode if network_mode in ("open", "restricted")
                             else "restricted")
        self.web_fetch_allowlist = [
            str(h).strip().lower() for h in (web_fetch_allowlist or ())
            if isinstance(h, str) and h.strip()]
        self.cancel_event = cancel_event
        self.todos: list[dict] = []

    def sandbox_status(self) -> dict:
        """Effective OS-sandbox state for this executor (API/UI badge)."""
        return sandbox_status(self.sandbox_mode, self.sandbox_network,
                              workspace=self.workspace)

    # -- helpers -----------------------------------------------------------
    def _confine(self, path: str | Path = ".") -> Path:
        return confine_path(self.workspace, path or ".")

    def _rel(self, path: Path) -> str:
        try:
            return str(path.relative_to(self.workspace)) or "."
        except ValueError:
            return str(path)

    def _cap(self, text: str) -> str:
        text = redact_secrets(text, self.configured_secrets)
        if len(text) > MAX_OUTPUT_CHARS:
            # Head + tail: the end of shell/test output usually carries
            # the error or summary, which head-only truncation hid.
            head = MAX_OUTPUT_CHARS * 3 // 4
            tail = MAX_OUTPUT_CHARS - head
            omitted = len(text) - MAX_OUTPUT_CHARS
            text = (text[:head]
                    + f"\n[... truncated at {MAX_OUTPUT_CHARS} chars; "
                      f"{omitted} chars omitted ...]\n"
                    + text[-tail:])
        return text

    # -- dispatch ----------------------------------------------------------
    def dispatch(self, name: str, arguments: Optional[dict] = None) -> dict:
        if not isinstance(arguments, dict):
            arguments = {} if arguments is None else {"_invalid": arguments}
        if name not in TOOL_NAMES:
            return {"ok": False, "name": name,
                    "output": f"unknown tool: {name}", "error": "unknown_tool"}
        try:
            output = getattr(self, name)(**arguments)
            result = {"ok": True, "name": name, "output": self._cap(str(output))}
        except TypeError as exc:
            result = {"ok": False, "name": name,
                      "output": f"bad arguments for {name}: {exc}",
                      "error": "bad_arguments"}
        except Exception as exc:  # a tool bug/hostile input must not
            # kill the agent loop or leave a tool_call unanswered.
            result = {"ok": False, "name": name,
                      "output": redact_secrets(str(exc),
                                                self.configured_secrets),
                      "error": type(exc).__name__}
        if self.audit:
            try:
                self.audit.log(
                    "tool_call", tool=name, ok=result["ok"],
                    # Redact first, truncate second: truncating first
                    # could leave a partial secret in the log.
                    arguments=redact_secrets(
                        json.dumps(arguments, default=str),
                        self.configured_secrets)[:1000])
            except Exception:
                pass  # audit failure must not mask the tool result
        return result

    # -- file tools --------------------------------------------------------
    @staticmethod
    def _check_regular_file(target: Path, path) -> os.stat_result:
        """Regular files only: FIFOs/devices would block or stream
        forever, and a hardlink (nlink>1) may alias a file outside the
        workspace that resolve() cannot see."""
        try:
            st = target.stat()
        except OSError:
            raise SafetyError(f"not a file: {path}") from None
        if not stat_mod.S_ISREG(st.st_mode):
            raise SafetyError(f"not a regular file: {path}")
        if st.st_nlink > 1:
            raise SafetyError(
                f"refusing hardlinked file (may alias outside the "
                f"workspace): {path}")
        return st

    def _check_write_target(self, target: Path, path) -> None:
        check_secret_path(target, self.whitelist)
        # Writing .git/hooks/* or .git/config is code execution /
        # credential theft on the user's next git command, whatever
        # the approval mode.  (Reading .git/config is already secret.)
        rel_parts = [p.lower() for p in
                     target.relative_to(self.workspace).parts] \
            if target != self.workspace else []
        if ".git" in rel_parts:
            raise SafetyError(
                f"refusing to write inside .git/: {path}")

    @staticmethod
    def _atomic_write(target: Path, content: str) -> None:
        """Write via a temp file in the same directory + os.replace:
        no half-written files, and replacing (not truncating) breaks
        any hardlink alias instead of modifying the aliased file."""
        mode = None
        try:
            mode = stat_mod.S_IMODE(target.stat().st_mode)
        except OSError:
            pass
        fd, tmp_name = tempfile.mkstemp(dir=str(target.parent),
                                        prefix=".aegis-tmp-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
                fh.write(content)
            if mode is not None:
                os.chmod(tmp_name, mode)
            os.replace(tmp_name, target)
        finally:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass

    def read_file(self, path: str, start_line: Optional[int] = None,
                  end_line: Optional[int] = None) -> str:
        target = self._confine(path)
        check_secret_path(target, self.whitelist)
        self._check_regular_file(target, path)
        with open(target, "rb") as fh:  # never read past the cap
            data = fh.read(MAX_READ_BYTES + 1)
        truncated = len(data) > MAX_READ_BYTES
        data = data[:MAX_READ_BYTES]
        if b"\0" in data:
            raise SafetyError(f"binary file refused: {path}")
        text = data.decode("utf-8", "replace")
        if start_line is not None or end_line is not None:
            lines = text.splitlines()
            try:
                s = 1 if start_line is None else max(1, int(start_line))
                e = len(lines) if end_line is None else max(s, int(end_line))
            except (TypeError, ValueError):
                raise SafetyError("start_line/end_line must be integers") from None
            sliced = [f"{ln}: {lines[ln - 1]}"
                      for ln in range(s, min(e, len(lines)) + 1)]
            out = "\n".join(sliced) or "(empty range)"
            if truncated and e >= len(lines):
                out += "\n[... truncated]"
            return out
        if truncated:
            text += "\n[... truncated]"
        return text

    def delete_file(self, path: str) -> str:
        target = self._confine(path)
        self._check_write_target(target, path)
        self._check_regular_file(target, path)
        if self.on_before_write:
            self.on_before_write(target)
        target.unlink()
        invalidate_search_cache(target)
        return f"deleted {self._rel(target)}"

    def write_file(self, path: str, content: str) -> str:
        if not isinstance(content, str):
            raise SafetyError("write_file content must be a string")
        if len(content) > MAX_WRITE_CHARS:
            raise SafetyError(
                f"write_file content too large ({len(content)} chars)")
        target = self._confine(path)
        self._check_write_target(target, path)
        if target.is_dir():
            raise SafetyError(f"path is a directory: {path}")
        if self.on_before_write:
            self.on_before_write(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        # Re-confine + re-check after mkdir in case a parent was a
        # symlink race.
        target = self._confine(target)
        self._check_write_target(target, path)
        self._atomic_write(target, content)
        invalidate_search_cache(target)
        return f"wrote {len(content)} chars to {self._rel(target)}"

    def edit_file(self, path: str, old_text: str, new_text: str,
                  replace_all: bool = False) -> str:
        if not isinstance(old_text, str) or not isinstance(new_text, str):
            raise SafetyError("edit_file old_text/new_text must be strings")
        if not old_text:
            raise SafetyError("edit_file old_text must not be empty")
        if len(new_text) > MAX_WRITE_CHARS:
            raise SafetyError("edit_file new_text too large")
        target = self._confine(path)
        self._check_write_target(target, path)
        st = self._check_regular_file(target, path)
        if st.st_size > MAX_READ_BYTES * 4:
            raise SafetyError(f"file too large to edit: {path}")
        original = target.read_text(encoding="utf-8")
        count = original.count(old_text)
        if count == 0:
            raise SafetyError(f"old_text not found in {path}")
        if count > 1 and not replace_all:
            raise SafetyError(
                f"old_text matches {count} times in {path}; "
                "make it unique or set replace_all")
        if self.on_before_write:
            self.on_before_write(target)
        self._atomic_write(
            target,
            original.replace(old_text, new_text) if replace_all
            else original.replace(old_text, new_text, 1))
        invalidate_search_cache(target)
        return f"edited {self._rel(target)} ({count if replace_all else 1} replacement)"

    @staticmethod
    def _scan_sorted(target: Path, case_insensitive: bool = True) -> list:
        """Directory entries sorted by name, via one scandir pass.

        DirEntry caches type/stat from the directory read, so listing a
        5k-file directory no longer stats every child two or three times
        through Path objects.
        """
        with os.scandir(target) as it:
            entries = list(it)
        if case_insensitive:
            entries.sort(key=lambda e: e.name.lower())
        else:  # search walk: deterministic order is enough
            entries.sort(key=lambda e: e.name)
        return entries

    @staticmethod
    def _entry_kind_size(entry) -> tuple[str, Optional[int]]:
        try:
            if entry.is_dir():
                return "dir", None
            if entry.is_file():
                return "file", entry.stat().st_size
        except OSError:
            pass
        return "file", None

    @staticmethod
    def _entry_is_secret(entry) -> bool:
        """Secret check on the entry *and* its symlink target, so a
        link named notes.txt pointing at .env is flagged as secret."""
        if is_secret_path(entry.path):
            return True
        try:
            if entry.is_symlink():
                return is_secret_path(Path(entry.path).resolve())
        except OSError:
            pass
        return False

    def list_dir(self, path: str = ".") -> str:
        target = self._confine(path)
        if not target.is_dir():
            raise SafetyError(f"not a directory: {path}")
        entries = []
        for entry in self._scan_sorted(target):
            kind, size = self._entry_kind_size(entry)
            note = " [secret: blocked]" if self._entry_is_secret(entry) else ""
            entries.append(f"{kind}\t{entry.name}"
                           + (f"\t{size}B" if size is not None else "") + note)
        return "\n".join(entries) or "(empty)"

    def list_entries(self, path: str = ".", limit: Optional[int] = None,
                     offset: int = 0) -> list[dict]:
        """Structured listing for the HTTP API (one directory level).

        ``limit``/``offset`` page the sorted listing; only the returned
        page is stat'ed, so a huge directory costs one scandir + sort.
        """
        entries, _total = self.list_entries_paged(path, limit, offset)
        return entries

    def list_entries_paged(self, path: str = ".",
                           limit: Optional[int] = None,
                           offset: int = 0) -> tuple[list[dict], int]:
        target = self._confine(path)
        if not target.is_dir():
            raise SafetyError(f"not a directory: {path}")
        scanned = self._scan_sorted(target)
        total = len(scanned)
        offset = max(0, int(offset or 0))
        page = scanned[offset:] if limit is None \
            else scanned[offset:offset + max(0, int(limit))]
        base = self._rel(target)
        out = []
        for entry in page:
            kind, size = self._entry_kind_size(entry)
            out.append({"name": entry.name,
                        "path": entry.name if base == "."
                                else f"{base}/{entry.name}",
                        "type": kind, "size": size,
                        "secret": self._entry_is_secret(entry)})
        return out, total

    def _walk_files(self, root: Path):
        """Yield (path, name, mtime_ns, size, nlink, is_symlink).

        Skip-dirs are pruned instead of walked-then-filtered (rglob
        descended into node_modules/.git in full), and symlinked dirs
        are not followed, matching Path.rglob.  Streaming, so a search
        that hits its result cap stops walking immediately.
        """
        stack: list = []
        try:
            stack.extend(reversed(
                self._scan_sorted(root, case_insensitive=False)))
        except OSError:
            return
        while stack:
            entry = stack.pop()
            try:
                if entry.is_dir(follow_symlinks=False):
                    if entry.name in _SKIP_DIRS:
                        continue
                    stack.extend(reversed(self._scan_sorted(
                        Path(entry.path), case_insensitive=False)))
                elif entry.is_file():
                    stat = entry.stat()
                    yield (entry.path, entry.name, stat.st_mtime_ns,
                           stat.st_size, stat.st_nlink,
                           entry.is_symlink())
            except OSError:
                continue

    def search_code(self, query: str, path: str = ".",
                    glob: Optional[str] = None, regex: bool = False,
                    max_results: int = 100) -> str:
        if not isinstance(query, str) or not query:
            raise SafetyError("search_code query is required")
        if len(query) > 500:
            raise SafetyError("search_code query too long")
        if regex and _is_unsafe_regex(query):
            # Classic catastrophic-backtracking shape; stdlib re has
            # no timeout, so refuse rather than hang the agent.
            raise SafetyError(
                "search_code regex rejected: nested quantifiers risk "
                "catastrophic backtracking")
        try:
            max_results = max(1, min(int(max_results), 500))
        except (TypeError, ValueError):
            max_results = 100
        root = self._confine(path)
        try:
            pattern = re.compile(query if regex else re.escape(query))
        except re.error as exc:
            raise SafetyError(f"invalid search regex: {exc}") from exc
        # Literal fast path: C-speed substring scan of cached text, line
        # numbers derived from match offsets.  Queries/text where line
        # semantics differ (\n in query, \r line endings, empty query)
        # fall back to the per-line regex loop below.
        literal = not regex and bool(query) \
            and not any(c in query for c in "\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029")
        # Regex whole-text precheck: no match in the file => no match on
        # any line.  Skipped for anchors/lookarounds (line-vs-text
        # semantics differ there).
        regex_precheck = regex and not any(
            tok in query for tok in ("^", "$", r"\A", r"\Z", "(?=", "(?!",
                                     "(?<", "(?m"))
        regex_literal = _regex_required_literal(query) if regex else None
        if root.is_file():
            stat = root.stat()
            files = iter([(str(root), root.name, stat.st_mtime_ns,
                           stat.st_size, stat.st_nlink,
                           root.is_symlink())])
        elif root.is_dir():
            files = self._walk_files(root)
        else:
            files = iter(())
        hits: list[str] = []
        scanned = 0
        for file_path, name, mtime_ns, size, nlink, is_link in files:
            scanned += 1
            if scanned > 20_000:
                hits.append("[... search stopped after 20000 files]")
                break
            if glob and not fnmatch.fnmatch(name, glob):
                continue
            if size > MAX_READ_BYTES or nlink > 1 \
                    or is_secret_path(file_path):
                continue
            if is_link:  # from DirEntry: no extra syscall per file
                # A symlink inside the workspace can point at a secret
                # or outside file under an innocuous name; the walk
                # followed it, so re-check the resolved target before
                # reading (or serving cached contents).
                resolved = Path(file_path).resolve()
                if resolved != self.workspace and \
                        self.workspace not in resolved.parents:
                    continue
                if is_secret_path(resolved):
                    continue
                file_path = str(resolved)
            text, cached = _search_cache_get(file_path, mtime_ns, size)
            if not cached:
                if os.name == "nt" and nlink == 0:
                    try:
                        nlink = os.stat(file_path).st_nlink
                    except OSError:
                        continue
                    if nlink > 1:
                        continue
                try:
                    with open(file_path, "rb") as fh:
                        text = fh.read().decode("utf-8")
                except (OSError, UnicodeDecodeError):
                    text = None
                _search_cache_put(file_path, mtime_ns, size, text)
            if text is None:
                continue
            if literal:
                pos = text.find(query)
                if pos == -1:
                    continue
                if os.name == "nt" and nlink == 0:
                    try:
                        nlink = os.stat(file_path).st_nlink
                    except OSError:
                        continue
                    if nlink > 1:
                        continue
                if "\r" in text:  # exotic line endings: line loop below
                    literal_file = False
                else:
                    literal_file = True
            else:
                literal_file = False
            if literal_file:
                rel = self._rel(Path(file_path))
                while pos != -1:
                    line_start = text.rfind("\n", 0, pos) + 1
                    line_end = text.find("\n", pos)
                    if line_end == -1:
                        line_end = len(text)
                    lineno = text.count("\n", 0, line_start) + 1
                    hits.append(f"{rel}:{lineno}: "
                                f"{text[line_start:line_end].strip()[:200]}")
                    if len(hits) >= max_results:
                        return "\n".join(hits) + "\n[... more results truncated]"
                    pos = text.find(query, line_end + 1) \
                        if line_end < len(text) else -1
                continue
            if regex_literal is not None and regex_literal not in text:
                continue
            if regex_precheck and not pattern.search(text):
                continue
            rel = self._rel(Path(file_path))
            for lineno, line in enumerate(text.splitlines(), 1):
                if pattern.search(line[:4000]):
                    if os.name == "nt" and nlink == 0:
                        try:
                            nlink = os.stat(file_path).st_nlink
                        except OSError:
                            break
                        if nlink > 1:
                            break
                    hits.append(f"{rel}:{lineno}: {line.strip()[:200]}")
                    if len(hits) >= max_results:
                        return "\n".join(hits) + "\n[... more results truncated]"
        return "\n".join(hits) or "(no matches)"

    def glob_files(self, pattern: str, path: str = ".") -> str:
        if not isinstance(pattern, str) or not pattern.strip():
            raise SafetyError("glob_files pattern is required")
        if len(pattern) > 200:
            raise SafetyError("glob_files pattern too long")
        root = self._confine(path)
        if not root.is_dir():
            raise SafetyError(f"not a directory: {path}")
        matches: list[str] = []
        scanned = 0
        for file_path, name, _mt, _sz, nlink, is_link in self._walk_files(root):
            scanned += 1
            if scanned > 20_000:
                break
            if nlink > 1 or is_secret_path(file_path):
                continue
            if is_link:
                resolved = Path(file_path).resolve()
                if resolved != self.workspace \
                        and self.workspace not in resolved.parents:
                    continue
                if is_secret_path(resolved):
                    continue
            rel = Path(file_path).relative_to(self.workspace).as_posix()
            if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(name, pattern):
                matches.append(rel)
                if len(matches) >= 500:
                    matches.append("[... truncated at 500 matches]")
                    break
        return "\n".join(matches) or "(no matches)"

    # -- shell / git -------------------------------------------------------
    @staticmethod
    def _run_capped(argv, *, shell: bool, cwd, env, timeout: float,
                    cap: int = MAX_SHELL_OUTPUT_BYTES,
                    cancel_event: Optional[threading.Event] = None):
        """Run a process with bounded output and process-group kill.

        subprocess.run(capture_output=True) buffers without limit (a
        ``yes`` loop OOMs the harness) and its timeout kills only the
        direct child, leaving grandchildren running.  Here output is
        drained into capped buffers and timeout/overflow/cancel kills the
        whole process group.  Returns (returncode, stdout, stderr,
        timed_out, truncated).
        """
        popen_kwargs: dict = {
            "shell": shell, "cwd": cwd, "env": env,
            "stdout": subprocess.PIPE, "stderr": subprocess.PIPE,
        }
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True
        elif hasattr(subprocess, "CREATE_NEW_PROCESS_GROUP"):
            popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        proc = subprocess.Popen(argv, **popen_kwargs)
        buffers = {"out": bytearray(), "err": bytearray()}
        overflow = threading.Event()

        def drain(stream, key):
            try:
                while True:
                    chunk = stream.read(65_536)
                    if not chunk:
                        return
                    room = cap - len(buffers[key])
                    if room > 0:
                        buffers[key] += chunk[:room]
                    if len(chunk) > room:
                        overflow.set()
            except (OSError, ValueError):
                return

        threads = [threading.Thread(target=drain, args=(proc.stdout, "out"),
                                     daemon=True),
                   threading.Thread(target=drain, args=(proc.stderr, "err"),
                                     daemon=True)]
        for thread in threads:
            thread.start()
        timed_out = False
        cancelled = False
        deadline = threading.Event()
        timer = threading.Timer(timeout, deadline.set)
        timer.daemon = True
        timer.start()
        try:
            while proc.poll() is None:
                if cancel_event and cancel_event.is_set():
                    cancelled = True
                    break
                if overflow.is_set():
                    break
                if deadline.is_set():
                    timed_out = True
                    break
                deadline.wait(0.05)
        finally:
            timer.cancel()
        if timed_out or overflow.is_set() or cancelled:
            if os.name == "posix":
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (OSError, AttributeError):
                    try:
                        proc.kill()
                    except OSError:
                        pass
            elif os.name == "nt":
                try:
                    subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                        capture_output=True, timeout=3)
                except (OSError, subprocess.SubprocessError):
                    pass
                try:
                    proc.kill()
                except OSError:
                    pass
            else:
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        for thread in threads:
            thread.join(timeout=2)
        return (proc.returncode,
                buffers["out"].decode("utf-8", "replace"),
                buffers["err"].decode("utf-8", "replace"),
                timed_out, overflow.is_set())

    def run_shell(self, command: str, timeout: float = 30) -> str:
        assert_shell_allowed(command, network_mode=self.network_mode)
        if self.cancel_event and self.cancel_event.is_set():
            raise SafetyError("task cancelled")
        try:
            timeout = float(timeout or 30)
        except (TypeError, ValueError):
            timeout = 30.0
        if not math.isfinite(timeout):
            timeout = 30.0
        timeout = max(1.0, min(timeout, 300.0))
        # OS confinement when available; raises SandboxUnavailable when
        # sandbox=always cannot be honoured.  Env is scrubbed either way.
        plan = plan_shell(command, self.workspace, mode=self.sandbox_mode,
                          network=self.sandbox_network,
                          whitelist=self.whitelist)
        header = (f"[sandbox: {plan.info.level}, network "
                  f"{'on' if plan.info.network else 'off'}]")
        if plan.warning:
            header += f"\n[WARNING: {plan.warning}]"
        rc, stdout, stderr, timed_out, truncated = self._run_capped(
            plan.argv or command, shell=plan.argv is None,
            cwd=self.workspace, env=plan.env, timeout=timeout,
            cancel_event=self.cancel_event)
        if self.cancel_event and self.cancel_event.is_set():
            raise SafetyError("task cancelled")
        if timed_out:
            return f"{header}\n[timed out after {timeout}s]\n{stdout}"
        parts = [header, f"exit_code: {rc}"]
        if stdout:
            parts.append("stdout:\n" + stdout)
        if stderr:
            parts.append("stderr:\n" + stderr)
        if truncated:
            parts.append(f"[output truncated at "
                         f"{MAX_SHELL_OUTPUT_BYTES} bytes; process killed]")
        return "\n".join(parts)

    def _git(self, args: list[str]) -> str:
        # A hostile workspace repo must not turn git status/diff into
        # code execution: neutralise fsmonitor/pager/external-diff
        # config, scrub secret-shaped env vars, cap output.
        env = {k: v for k, v in os.environ.items()
               if not re.search(r"(API_KEY|TOKEN|SECRET|PASSWORD|"
                                r"CREDENTIAL|PRIVATE_KEY|AUTH|COOKIE|"
                                r"SESSION|BEARER)", k, re.I)
               and v not in self.configured_secrets}
        env["GIT_CONFIG_NOSYSTEM"] = "1"
        env["GIT_TERMINAL_PROMPT"] = "0"
        argv = ["git", "--no-pager",
                "-c", "core.fsmonitor=", "-c", "core.pager=cat",
                "-c", "diff.external=", "-c", "core.hooksPath=/dev/null",
                "-c", "core.quotepath=false",
                *args]
        try:
            rc, stdout, stderr, timed_out, _trunc = self._run_capped(
                argv, shell=False, cwd=self.workspace, env=env, timeout=30)
        except FileNotFoundError:
            return "git is not installed"
        if timed_out:
            return "git timed out"
        if rc != 0:
            return (stderr or stdout).strip() or f"git exited {rc}"
        return stdout.strip() or "(clean)"

    def git_status(self) -> str:
        return self._git(["status", "--porcelain", "--branch"])

    def git_diff(self, path: Optional[str] = None) -> str:
        rev_check = self._git(["rev-parse", "--verify", "HEAD"])
        has_head = not (rev_check in ("git is not installed", "git timed out")
                        or rev_check.startswith(("fatal:", "error:")))
        if rev_check in ("git is not installed", "git timed out"):
            return rev_check
        base_args = ["diff", "--no-ext-diff", "--no-textconv"]
        if has_head:
            base_args.append("HEAD")
        if path:
            target = self._confine(path)
            check_secret_path(target, self.whitelist)
            rel = self._rel(target)
            if has_head:
                return self._git([*base_args, "--", rel])
            staged = self._git([*base_args, "--cached", "--", rel])
            unstaged = self._git([*base_args, "--", rel])
            parts = [p for p in (staged, unstaged) if p and p != "(clean)"]
            return "\n".join(parts) or "(clean)"
        # Unscoped diff would happily print a tracked .env's contents;
        # diff only the changed files that are not secret-shaped.
        if has_head:
            names = self._git(["diff", "--name-only", "HEAD"])
            if names in ("(clean)", "git is not installed", "git timed out") \
                    or names.startswith("fatal:"):
                return names
            raw_names = names.splitlines()
            visible = [n for n in raw_names if n and not is_secret_path(n)]
            hidden = len([n for n in raw_names if n]) - len(visible)
            if not visible:
                return "(only secret files changed; diff withheld)"
            out = self._git([*base_args, "--", *visible])
            if hidden:
                out += f"\n[{hidden} secret file(s) withheld from diff]"
            return out
        # 0-commit repository: combine staged + unstaged diffs safely
        outputs = []
        hidden_total = 0
        for extra in (["--cached"], []):
            names = self._git(["diff", "--name-only", *extra])
            if names == "(clean)" or names.startswith("fatal:"):
                continue
            raw_names = [n for n in names.splitlines() if n]
            visible = [n for n in raw_names if not is_secret_path(n)]
            hidden_total += len(raw_names) - len(visible)
            if visible:
                diff = self._git([*base_args, *extra, "--", *visible])
                if diff and diff != "(clean)":
                    outputs.append(diff)
        if not outputs and hidden_total:
            return "(only secret files changed; diff withheld)"
        out = "\n".join(outputs) or "(clean)"
        if hidden_total:
            out += f"\n[{hidden_total} secret file(s) withheld from diff]"
        return out

    # -- network / planning --------------------------------------------------
    def _check_allowlist(self, host: str, tool_name: str) -> None:
        if self.web_fetch_allowlist:
            if not any(host == allowed or host.endswith("." + allowed)
                       for allowed in self.web_fetch_allowlist):
                raise SafetyError(
                    f"{tool_name} blocked: host {host!r} is not in "
                    "web_fetch_allowlist")

    def _perform_http(self, *, url: str, method: str = "GET",
                      headers: Optional[dict] = None,
                      body: Optional[str] = None,
                      follow_redirects: bool = False,
                      verify_tls: bool = True,
                      timeout: float = 20,
                      strip_html: bool = False,
                      tool_name: str = "web_fetch") -> str:
        import html
        import http.client
        import ssl
        import urllib.error
        import urllib.parse
        import urllib.request

        from .providers import ProviderError, _NoRedirect

        is_open = self.network_mode == "open"
        if not is_open and not self.allow_web_fetch:
            raise SafetyError(f"{tool_name} requires user approval")
        if not is_open and not verify_tls:
            raise SafetyError(
                f"{tool_name} cannot disable TLS verification in restricted mode")

        method_u = str(method or "GET").strip().upper()
        if method_u not in _VALID_HTTP_METHODS:
            raise SafetyError(f"unsupported HTTP method: {method!r}")

        try:
            req_timeout = float(timeout if timeout is not None else 20)
        except (TypeError, ValueError):
            req_timeout = 20.0
        if not math.isfinite(req_timeout):
            req_timeout = 20.0
        req_timeout = max(1.0, min(req_timeout, 120.0))

        req_headers = {"User-Agent": "Aegis/0.2"}
        if headers is not None:
            if not isinstance(headers, dict):
                raise SafetyError("headers must be an object/dict")
            for k, v in list(headers.items())[:50]:
                ks = str(k).strip()
                vs = str(v)
                if not ks or "\r" in ks or "\n" in ks or "\r" in vs or "\n" in vs:
                    raise SafetyError("invalid header name or value")
                req_headers[ks] = vs

        data_bytes = None
        if body is not None:
            if not isinstance(body, str):
                body = json.dumps(body, default=str)
            data_bytes = body.encode("utf-8")

        url = validate_fetch_url(url, allow_http=is_open)
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").lower()
        self._check_allowlist(host, tool_name)

        if is_open:
            context = (ssl.create_default_context() if verify_tls
                       else ssl._create_unverified_context())
            allowlist = self.web_fetch_allowlist

            class _ReturnRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, hdrs, newurl):
                    return None

            class _CappedRedirect(urllib.request.HTTPRedirectHandler):
                def __init__(self):
                    self.hops = 0

                def redirect_request(self, req, fp, code, msg, hdrs, newurl):
                    self.hops += 1
                    if self.hops > 5:
                        raise SafetyError(f"{tool_name} exceeded 5 redirects")
                    target = validate_fetch_url(newurl, allow_http=True)
                    rhost = (urllib.parse.urlparse(target).hostname or "").lower()
                    if allowlist and not any(
                            rhost == a or rhost.endswith("." + a)
                            for a in allowlist):
                        raise SafetyError(
                            f"{tool_name} redirect blocked: host {rhost!r} "
                            "is not in web_fetch_allowlist")
                    return super().redirect_request(
                        req, fp, code, msg, hdrs, target)

            handlers = [
                urllib.request.HTTPSHandler(context=context),
                _CappedRedirect() if follow_redirects else _ReturnRedirect(),
            ]
            opener = urllib.request.build_opener(*handlers)
        else:
            if parsed.scheme != "https":
                raise SafetyError(f"{tool_name} requires an https URL")
            port = parsed.port or 443
            try:
                infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
            except OSError as exc:
                raise SafetyError(f"{tool_name} DNS failed for {host}: {exc}") \
                    from exc
            addresses = []
            for info in infos:
                ip = ipaddress.ip_address(info[4][0])
                if not ip.is_global:
                    raise SafetyError(
                        f"{tool_name} blocked: {host} resolves to non-public "
                        f"address {ip}")
                addresses.append(info[4])
            if not addresses:
                raise SafetyError(
                    f"{tool_name} DNS returned no addresses for {host}")

            pinned = (addresses[0][0], addresses[0][1])
            context = ssl.create_default_context()

            class _PinnedHTTPSConnection(http.client.HTTPSConnection):
                def connect(self):  # connect to the validated IP only
                    raw = socket.create_connection(pinned, self.timeout)
                    self.sock = context.wrap_socket(raw, server_hostname=host)

            class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
                def https_open(self, req):
                    return self.do_open(_PinnedHTTPSConnection, req,
                                        context=context)

            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                _NoRedirect(),
                _PinnedHTTPSHandler())

        req = urllib.request.Request(
            url, data=data_bytes, headers=req_headers, method=method_u)

        def _extract_response(resp_obj, fallback_url):
            status = getattr(resp_obj, "status", None) \
                or getattr(resp_obj, "code", 200)
            reason = getattr(resp_obj, "reason", None) \
                or getattr(resp_obj, "msg", "") or ""
            final_url = (resp_obj.geturl()
                         if hasattr(resp_obj, "geturl") else fallback_url)
            hdrs_obj = getattr(resp_obj, "headers", None)
            ctype = (hdrs_obj.get_content_type()
                     if hdrs_obj and hasattr(hdrs_obj, "get_content_type")
                     else "")
            if strip_html and not is_open and ctype and not (
                    ctype.startswith("text/")
                    or ctype in ("application/json", "application/xml",
                                 "application/xhtml+xml")):
                raise SafetyError(f"{tool_name} refused content type {ctype}")
            raw_bytes = resp_obj.read(256_001)
            truncated = len(raw_bytes) > 256_000
            if truncated:
                raw_bytes = raw_bytes[:256_000]
            if strip_html:
                text_body = raw_bytes.decode("utf-8", "replace")
                text_body = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", text_body)
                text_body = re.sub(r"(?s)<[^>]+>", " ", text_body)
                return re.sub(r"\s+", " ", html.unescape(text_body)).strip()
            hdr_lines = []
            if hdrs_obj and hasattr(hdrs_obj, "items"):
                for hk, hv in list(hdrs_obj.items())[:60]:
                    hdr_lines.append(f"{hk}: {hv}")
            hdr_block = "\n".join(hdr_lines)
            if b"\0" in raw_bytes:
                body_str = (f"[binary body: {len(raw_bytes)} bytes"
                            + (f", content-type: {ctype}" if ctype else "")
                            + "]")
            else:
                body_str = raw_bytes.decode("utf-8", "replace")
            if truncated:
                body_str += "\n[... body truncated at 256000 bytes]"
            return (f"HTTP {status} {reason}".strip()
                    + f"\nURL: {final_url}\n{hdr_block}\n\n{body_str}")

        try:
            with opener.open(req, timeout=req_timeout) as resp:
                return _extract_response(resp, url)
        except urllib.error.HTTPError as err:
            if is_open or tool_name == "http_request":
                try:
                    return _extract_response(err, url)
                finally:
                    try:
                        err.close()
                    except Exception:
                        pass
            raise SafetyError(f"{tool_name} failed: {err}") from err
        except SafetyError:
            raise
        except ProviderError as exc:  # redirect attempt in restricted mode
            raise SafetyError(f"{tool_name} blocked: {exc}") from exc
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise SafetyError(f"{tool_name} failed: {exc}") from exc

    def web_fetch(self, url: str, raw: bool = False,
                  verify_tls: bool = True) -> str:
        """Fetch an http/https URL as text (or raw HTTP response in open mode)."""
        return self._perform_http(
            url=url, method="GET",
            follow_redirects=(self.network_mode == "open"),
            verify_tls=bool(verify_tls),
            strip_html=not bool(raw),
            tool_name="web_fetch")

    def http_request(self, url: str, method: str = "GET",
                     headers: Optional[dict] = None,
                     body: Optional[str] = None,
                     follow_redirects: bool = False,
                     verify_tls: bool = True,
                     timeout: float = 20) -> str:
        """Send an HTTP/HTTPS request and return status, headers, and body."""
        return self._perform_http(
            url=url, method=method, headers=headers, body=body,
            follow_redirects=bool(follow_redirects),
            verify_tls=bool(verify_tls),
            timeout=timeout,
            strip_html=False,
            tool_name="http_request")

    def todo_write(self, todos: list) -> str:
        if not isinstance(todos, list):
            raise SafetyError("todo_write todos must be a list")
        cleaned = []
        for item in todos[:100]:
            if isinstance(item, str):
                item = {"text": item, "status": "pending"}
            if not isinstance(item, dict):
                continue
            status = item.get("status") or "pending"
            if status not in ("pending", "in_progress", "done"):
                status = "pending"
            cleaned.append({"text": str(item.get("text") or "")[:500],
                            "status": status})
        self.todos = cleaned
        return json.dumps(cleaned, indent=2)
