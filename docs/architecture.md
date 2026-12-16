# Architecture

Aegis is a local agent harness: a Python standard-library backend, a
single-file static frontend, and exactly one kind of network egress — chat
calls to the OpenAI-compatible endpoint you configure.

## Components

| Module | Responsibility |
|---|---|
| `aegis/safety.py` | Security primitives: workspace confinement (symlink/hardlink-aware), secret-file denylist + session whitelist, secret redaction/masking, destructive-shell denylist, endpoint/fetch URL validation, per-task spend tracking, prompt-injection detection/wrapping, hash-chained redacted audit log. |
| `aegis/ledger.py` | Persistent cross-task global + daily spend ledger (`0600`), fail-closed on corruption, remaining-token budget helper. |
| `aegis/sandbox.py` | OS shell sandboxing (`bubblewrap`, `firejail`, `sandbox-exec`) with nested secret masking, configurable `sandbox_network` (on by default), and probe validation. |
| `aegis/context.py` | Self-calibrating token estimator, model/extractive compaction, cached repo map, confined `@file` mentions. |
| `aegis/mcp.py` | Config-allowlisted stdio MCP client with process-group cleanup, schema redaction, output caps, and untrusted wrapping. |
| `aegis/sessions.py` | Redacted, schema-validated `aegis-session` v1 export and read-only import. |
| `aegis/evals.py` | 15 deterministic offline eval cases driving `AgentRunner` with `ScriptedProvider`. |
| `aegis/config.py` | Config at `~/.config/aegis/config.json` (`0600`, dir `0700`, atomic writes): providers, routing, caps, sandbox, `web_fetch_allowlist`, MCP allowlist. |
| `aegis/providers.py` | OpenAI-compatible client: `/chat/completions` (streaming + non-streaming, `max_tokens`, `stream_options` fallback) and `/models`; no redirects; TLS on; 429 retry; JSON-text tool fallback; sanity checks; canary probe. |
| `aegis/mock.py` | Scripted offline provider for demo mode and smoke tests. |
| `aegis/tools.py` | Tool executor + schemas: `read_file` (with line ranges), `write_file`, `edit_file`, `delete_file`, `list_dir`, `glob_files`, `search_code`, `run_shell`, `git_status`, `git_diff`, `web_fetch`, `http_request`, `todo_write`. |
| `aegis/agent.py` | Agent loop: modes, approval diff previews, checkpoints/undo, stuck-loop breaker, model-drift detection, cancellation, session persistence (`0600`). |
| `aegis/manager.py` | Multi-task manager: threads, approvals, cancellation, MCP lifecycle cleanup, persisted session reload on startup, inbox, audit verification. |
| `aegis/server.py` | Loopback-only HTTP server: authenticated UI/static, JSON API, SSE streams, token/Host/Origin/CSRF checks. |
| `aegis/cli.py` | `serve`, `run`, `usage`, `eval`, `canary`, `audit`, `config`. |
| `static/index.html` | Single-file UI: Agent Manager, chat timeline with plan/approval/tool cards, file tree + code/diff viewer, terminal/artifacts/audit/evals/settings. |

## Task lifecycle

1. The UI (or CLI) creates a task with a prompt, workspace, mode, and
   provider. The manager spawns a thread with its own `AgentRunner`,
   `SpendTracker` (from configured caps), and audit handle.
2. Each step: check the spend cap → send history + tool schemas to the
   provider (streaming tokens to the UI) → record usage/cost (warn at 80%,
   hard-stop at 100%) → sanity-check the response.
3. Tool calls are gated by mode: writes/shell are refused in `plan` (read-only
   HTTP/web is allowed when `network_mode="open"`), paused for approval in
   `approve-writes`/`approve-shell`, executed immediately in `full-auto`
   (network tools run freely in `open` mode or ask in `restricted` mode).
   Workspace confinement, secret-file denylists, and redaction apply regardless.
4. Before any write, the current file content is snapshotted as a
   checkpoint. Undo restores newest-first down to the chosen checkpoint.
5. Tool output is redacted, wrapped as untrusted data, flagged if it looks
   like an injection, appended to history, and the session is persisted.
6. The loop ends on a final answer, the step limit, a spend hard stop, or
   an error. The manager records the result and an inbox entry; follow-up
   messages continue the same agent/session.

## Data on disk

| Path | Contents | Permissions |
|---|---|---|
| `~/.config/aegis/config.json` | Providers incl. API keys, mode, caps | `0600` (dir `0700`) |
| `~/.local/share/aegis/sessions/<id>.json` | Messages (redacted), checkpoints, todos, spend | `0600` |
| `~/.local/share/aegis/audit.jsonl` | Append-only audit events (redacted) | `0600` |

`XDG_CONFIG_HOME` / `XDG_DATA_HOME` are honoured. Nothing is written into
the workspace except the files the agent itself creates/edits and whatever
shell commands do.

## Trust boundaries

- **Browser ↔ local server:** loopback bind + per-run token + Host/Origin
  checks. The token is embedded in the served page for the UI's own use.
- **Aegis ↔ relay:** HTTPS, no redirects, key sent only as the
  `Authorization` header to the configured base URL. Everything in the
  request body is visible to the relay — see SECURITY.md.
- **Model ↔ local machine:** the model never touches the filesystem
  directly; it requests tool calls, which pass confinement, denylists,
  approval gating, redaction, and audit. The exception is `run_shell`,
  which executes as your user — approval-gated by mode, denylist-checked,
  but not OS-sandboxed.
