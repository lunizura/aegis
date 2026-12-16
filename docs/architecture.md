# Architecture

Aegis is a local agent harness: a Python standard-library backend, a
single-file static frontend, and exactly one kind of network egress — chat
calls to the OpenAI-compatible endpoint you configure.

## Components

| Module | Responsibility |
|---|---|
| `aegis/safety.py` | The security primitives everything else goes through: workspace confinement (symlink-aware), secret-file denylist + session whitelist, secret redaction/masking, destructive-shell denylist, endpoint validation (HTTPS/localhost), spend tracking (80% warn, hard stop), prompt-injection detection/wrapping, append-only redacted audit log. |
| `aegis/config.py` | Config at `~/.config/aegis/config.json` (`0600`, dir `0700`, atomic writes): providers (name, base URL, key, model, $/1M-token rates), active provider, mode, max steps, spend caps. Masking for API responses, masked-key merge on save, overwrite-then-delete wipe. |
| `aegis/providers.py` | OpenAI-compatible client: `/chat/completions` (streaming + non-streaming) and `/models`; redirects disabled; TLS verification on; timeouts; bounded retry/backoff on 429/5xx honouring `Retry-After`; native tool-call parsing plus JSON-text fallback for models without function calling; response sanity checks; canary probe. |
| `aegis/mock.py` | Scripted offline provider for demo mode and smoke tests. Stateless: the script step is derived from the number of tool results in history. |
| `aegis/tools.py` | Tool executor + schemas: `read_file`, `write_file`, `edit_file`, `list_dir`, `search_code`, `run_shell`, `git_status`, `git_diff`, `web_fetch`, `todo_write`. Every path is confined and secret-checked; output is redacted and size-capped; shell env is stripped of secret-like variables. |
| `aegis/agent.py` | The agent loop for one task: system prompt, mode-based approval gating, checkpoint snapshots before writes, spend accounting, injection-flagged tool results wrapped as untrusted data, event emission, session persistence (`0600`). |
| `aegis/manager.py` | Multi-task manager: one thread per task, statuses, blocking approval hand-off to the UI/CLI, queued follow-up messages, completion inbox, checkpoint/undo and audit access. |
| `aegis/server.py` | Loopback-only HTTP server: static UI, JSON API, SSE event streams. Per-run auth token on `/api/*`, loopback `Host`/`Origin` enforcement, body size cap, secret-redacted responses and logs. |
| `aegis/cli.py` | `serve`, `run`, `config show|set-provider|wipe`. Keys come from `$AEGIS_API_KEY` or a hidden prompt, never argv. |
| `static/index.html` | The whole UI: Agent Manager, chat timeline with plan/approval/tool cards, file tree + code/diff panes, terminal/artifacts/audit panes, spend meter, settings. |

## Task lifecycle

1. The UI (or CLI) creates a task with a prompt, workspace, mode, and
   provider. The manager spawns a thread with its own `AgentRunner`,
   `SpendTracker` (from configured caps), and audit handle.
2. Each step: check the spend cap → send history + tool schemas to the
   provider (streaming tokens to the UI) → record usage/cost (warn at 80%,
   hard-stop at 100%) → sanity-check the response.
3. Tool calls are gated by mode: refused in `plan`, paused for approval in
   `approve-writes`/`approve-shell` (web fetch always asks except in
   `full-auto`), executed immediately in `full-auto`. Denylists and
   confinement apply regardless.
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
