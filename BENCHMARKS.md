# Aegis performance benchmarks

Second-pass performance work: profile first, optimise the hot paths,
keep behaviour identical (exceptions listed at the bottom), and lock the
wins in with `tests/test_perf.py` (generous thresholds, mostly
correctness tests for the new caches/pagination).

## Method

One script, run before and after the optimisation pass, medians of
repeated runs (`time.perf_counter`), Python 3.12, this machine
(1.5 shared CPUs — absolute numbers will differ elsewhere, ratios are
the point):

- **Synthetic repo**: 100 packages × 100 files ≈ 10,000 Python files
  (~42 lines each, a rare needle in 4 of them), plus 2,000 files under
  `node_modules/` + `.git/` as skip-dir bait, and a flat directory of
  5,000 files for tree listing.
- **Session**: 2,000 messages, ~500 chars each (~1 MB JSON).
- **Streaming**: 2,000 token events; 200 `tool_result` events with
  20k-char output (the tool-output cap).
- **Audit**: 50,000-line JSONL (5.6 MB), `tail(100)`.
- **Manager/payloads**: 200 finished tasks with 500 events each.
- **Imports**: fresh interpreter per sample, median of 7.

Caveat: the rest of the v0.2 second pass (context/MCP, sandbox+spend,
evals+UI, audit) landed in parallel with this work, so a few rows
measure their new features too — `index.html` grew 118 → 146 KB with UI
features, `audit log()` now maintains a hash chain under `flock`, and
`list_tasks` deep-copies task dicts for thread safety. Those rows are
annotated rather than hidden. Search "cold" after the first search is
cache-warm by design: the content cache is shared across executors
(the HTTP layer builds a fresh `ToolExecutor` per request), so only
the first search in a process pays full read cost.

## Before / after

| benchmark | before | after | speedup |
|---|---|---|---|
| import aegis (ms) | 19.79 | 17.91 | 1.1x |
| import aegis.cli (ms) | 128.49 | 85.77 | 1.5x |
| import aegis.agent (ms) | 113.96 | 104.42 | 1.1x |
| import aegis.server (ms) | 124.05 | 137.39 | 0.9x¹ |
| list_entries root 100 dirs (ms) | 5.16 | 0.29 | 17.8x |
| list_entries flat 5000 files (ms) | 269.72 | 27.82 | 9.7x |
| list_dir flat 5000 files (ms) | 132.67 | 26.82 | 4.9x |
| search rare needle cold (ms) | 568.57 | 252.75 | 2.2x |
| search rare needle warm (ms) | 573.85 | 70.91 | 8.1x |
| search absent term cold (ms) | 580.87 | 71.47 | 8.1x² |
| search absent term warm (ms) | 576.39 | 70.83 | 8.1x |
| search common term (cap 100) cold (ms) | 25.44 | 1.17 | 21.7x |
| search common term (cap 100) warm (ms) | 23.43 | 0.82 | 28.6x |
| search regex absent cold (ms) | 553.7 | 71.3 | 7.8x |
| search regex absent warm (ms) | 557.26 | 71.7 | 7.8x |
| session _persist 2000 msgs (ms) | 147.85 | 8.78 | 16.8x |
| session file size (KB) | 1086 | 1036 | 1.0x |
| session json load (ms) | 3.64 | 2.22 | 1.6x |
| session _persist +1 msg (ms) | 150.84 | 8.75 | 17.2x |
| emit 2000 token events (ms) | 71.71 | 34.47 | 2.1x |
| emit 200 tool_result 20k (ms) | 633.82 | 37.72 | 16.8x |
| redact 20k clean text x200 (ms) | 553.68 | 34.01 | 16.3x |
| detect_injection 20k x200 (ms) | 514.12 | 17.13 | 30.0x |
| audit tail(100) of 50k (ms) | 16.41 | 0.41 | 40.0x |
| audit log() x100 (ms) | 4.59 | 13.4 | 0.3x³ |
| manager list_tasks 200 (ms) | 0.48 | 2.59 | 0.2x⁴ |
| GET /api/tasks payload 200 tasks (KB) | 206 | 209 | 1.0x⁵ |
| server _json redact tasks payload x20 (ms) | 585.97 | 72.22 | 8.1x |
| index.html (KB) | 118 | 146 | grew⁶ |
| index.html gzip (KB) | 33 | 40 | — |
| index read+token replace x50 (ms) | 3.94 | 10.0 | off hot path⁷ |
| index gzip compress x10 (ms) | 51.62 | 64.92 | off hot path⁷ |

¹ Server/agent imports now also pull in the new context/MCP, ledger,
sandbox and sessions modules. Lazy imports (below) kept `aegis.cli`
--help/`config` from paying for agent+providers at all; `-X importtime`
cumulative for `aegis.cli` fell 155 → 62 ms.
² "Cold" here is a fresh executor, but the shared content cache was
filled by the preceding search in the same process — which is exactly
how the server behaves across requests.
³ Hash-chained audit records + `flock` (audit pass); fsync retained.
Still ~0.13 ms/record.
⁴ Before: shallow copy, no context fields. After: thread-safe deepcopy
plus context/mcp fields, but events are excluded *before* copying and
the list view is slim (below) — mid-pass this measured ~25 ms before
that fix, now 2.6 ms.
⁵ Bench serialises with default separators; on the wire the payload is
compact JSON and gzipped when the client accepts it, and the list view
trims prompt/error/final text.
⁶ UI features (palette, evals, sessions). Served gzipped: 146 → 40 KB.
⁷ Index/static bodies and their gzipped forms are cached by
mtime+size, so read/replace/compress happen once per file change, not
per request.

Not in the table (no browser in the bench harness):

- **Streaming render**: the frontend rebuilt the entire stream DOM and
  rebound every listener *per token* — O(events²) over a task. Renders
  are now coalesced per animation frame (`scheduleRender`), tool-result
  card lookup is O(1) via an id map (was a reverse scan per result),
  and terminal/audit appends are frame-coalesced too.
- **SSE latency**: the events endpoint polled every 200 ms (avg +100 ms
  token latency, constant wakeups). It now blocks on a manager
  condition variable and wakes on each event; heartbeat on timeout.
- **File tree**: one level per request with `limit`/`offset`
  pagination; directories lazy-load on first expand in the UI instead
  of the tree being root-only. File view caps highlighted lines at
  2,000 with an expand button.

## What was optimised

**Search & tree** (`aegis/tools.py`, `aegis/safety.py`)
- `search_code` walked with `Path.rglob` (descending into
  `node_modules`/`.git`, then filtering), stat'ed and re-read every
  file on every search, and regex-scanned line by line. Now: scandir
  DFS that prunes skip-dirs and streams (result cap stops the walk),
  decoded contents cached process-wide (32 MB bound) validated by
  `(mtime_ns, size)` per file, literal search via substring find with
  line numbers from offsets, regex search gated by a mandatory-literal
  extraction + whole-text precheck. Warm full-repo search ~71 ms is
  now mostly walk + stat + secret-check of 10k files.
- `list_entries`/`list_dir` use one scandir pass (DirEntry type/stat
  caching) instead of 2–3 `Path` stats per child; pagination stats
  only the returned page. `/api/files` accepts `limit`/`offset` and
  reports `total`/`truncated` (additive).
- `is_secret_path` is string ops with extension-set/first-char gates
  instead of 13 `fnmatch` calls + `Path` construction per file
  (semantics preserved, incl. the audit pass's expanded denylist).
- `read_file` reads at most the cap instead of reading whole files
  then slicing.

**Events, redaction, persistence** (`aegis/agent.py`, `aegis/safety.py`,
`aegis/context.py`)
- `emit()` serialised every event to JSON, ran 8+ redaction regexes
  over it, and parsed it back — per streamed token. `redact_obj` walks
  the structure; `redact_secrets` skips all regexes when no literal
  marker is present (clean text is the common case). Same marker
  trick for `detect_injection` (13 regexes → probe + combined scan).
- `_persist()` re-serialised + re-redacted the whole history with
  `indent=2` after every step: O(history²) over a task. Now compact
  JSON, redacted-prefix cache (identity-validated, compaction-safe),
  and the context token estimate is incremental over appended
  messages instead of 3 regexes over the full history per snapshot.
- Tool-output truncation keeps head **and tail** (errors/summaries live
  at the end of shell/test output) within the same 20k cap.
- `public_checkpoints` cached; undo's restored-list scan is a set;
  provider routing signature check memoised.

**Manager & server** (`aegis/manager.py`, `aegis/server.py`)
- `wait_events()` condition variable for SSE (above); config cached by
  mtime in manager and for the server's per-response redaction secrets
  (was: read+parse config file on *every* JSON response).
- `list_tasks` slim view: prompt/error/final trimmed, no per-task
  context-estimate scan, events excluded before deepcopy.
  `get_task` remains complete.
- gzip for text/JSON bodies > 1 KB when accepted; index/static bodies
  + gzipped forms cached by mtime+size; compact JSON separators;
  SSE frames batched into one write.
- `AuditLog.tail` reads backwards in 64 KB chunks instead of the whole
  (ever-growing) file; `log()` no longer mkdir/chmod per record
  (fsync kept — audit durability).

**Startup** (`aegis/cli.py`, `aegis/tools.py`, `aegis/manager.py`,
`aegis/server.py`)
- CLI imports only config+safety at module level; agent/providers/
  ledger/mock load inside the commands that need them. `tools` no
  longer imports urllib/providers at module level (`web_fetch` only);
  manager/server construct providers lazily.

**Frontend** (`static/index.html`)
- Frame-coalesced renders, O(1) tool-card lookup, lazy tree expansion
  with paginated fetches, 2,000-line render cap, debounced settings
  input, rAF-coalesced composer autogrow.

## Intentional behaviour changes

Everything else is behaviour-identical; these are deliberate:

1. Search results are in deterministic sorted DFS order (was
   filesystem order). Searching *inside* a directory named e.g.
   `build/` now works (was: any path containing a skip-dir component
   matched nothing, including a workspace under `~/build/`).
2. Tool-output truncation keeps head+tail with an omitted-count marker
   instead of head-only.
3. Session files are compact JSON (still plain JSON, same schema).
4. `list_tasks` trims long prompt/error/final and reports
   `context: null`; `get_task` is unchanged. `/api/files` gained
   `total`/`offset`/`truncated` fields.
5. `AuditLog.tail(0)` returns `[]` (was: the whole file, via
   `lines[-0:]`).
6. Redaction of configured secrets containing quotes/newlines now
   actually redacts them in events/sessions (the old
   serialise-then-redact form escaped and missed them). JSON
   `true`/`false`/`null`/numeric values under secret-ish keys are no
   longer mangled into invalid JSON.
7. Responses may be gzipped when the client sends
   `Accept-Encoding: gzip`.

## Remaining hot spots (assessed, not changed)

- Warm search floor (~71 ms/10k files) is walk + per-file stat +
  secret check. A directory-mtime-validated file-list cache could cut
  the walk, but content validation still needs per-file stat, so the
  win is bounded and the staleness risk real; skipped.
- `_persist` still rewrites the whole session file per step
  (~9 ms at 2,000 messages, mostly JSON serialisation of 1 MB).
  Append-only JSONL sessions would fix it properly but change the
  on-disk format; deferred.
- `aegis.safety` import (~27 ms cumulative) compiles ~50 regexes.
  Lazy compilation would complicate the audit pass's patterns for a
  one-off startup cost; skipped.
- Audit `log()` fsync per record is a deliberate durability choice.
