# HTTP API reference

The server binds `127.0.0.1` (default port 8765) and serves the UI at `/`.
All `/api/*` routes require the per-run auth token printed at startup,
sent as `X-Aegis-Token: <token>`, `Authorization: Bearer <token>`, the
`aegis_token` cookie (set when you open `/?token=…`), or `?token=…`
(the query form exists for `EventSource`, which cannot set headers). State-changing
`POST` and `DELETE` requests require the header token only (never cookie/query).

Requests with a non-loopback `Host` or `Origin` header are rejected with
`403` (DNS-rebinding protection). Missing/wrong token → `401`. Errors are
JSON: `{"error": "…"}`. API keys and the auth token are redacted from all
responses.

## Config and providers

| Route | Description |
|---|---|
| `GET /api/config` | Current config with API keys masked (`api_key_set` indicates presence) and the server `workspace`. |
| `POST /api/config` | Save config. Posting back a masked key preserves the stored key (omitted `mcp_servers`/`context`/`max_steps`/`sandbox`/global+daily caps are preserved). Non-HTTPS remote base URLs are rejected (`400`). |
| `GET /api/presets` | List built-in chat presets (`general`, `cybersec`, `study`, `research`) with system prompts and starter prompts. |
| `GET /api/models?provider=<name>` | List models from the provider's `/models`. `?demo=1` returns the mock model. |
| `POST /api/canary` | Run the canary probe (audit-logged and metered). Body: `{"provider": "<name>"}` or `{"demo": true}`. |
| `GET /api/sandbox` | Effective OS shell sandbox level (`bubblewrap`, `firejail`, `sandbox-exec`, or `none`) and network state. |
| `GET /api/usage?limit=<n>` | Cross-task global/daily spend ledger totals, caps, and recent entries. |
| `POST /api/wipe` | Body `{"confirm": true}` overwrites + deletes the config; add `"sessions": true`, `"audit": true`, and/or `"ledger": true` to clear those too. |

Config shape:

```json
{
  "providers": [
    {"name": "relay", "base_url": "https://relay.example.com/v1",
     "api_key": "sk-…", "model": "some-model",
     "input_rate": 1.5, "output_rate": 6.0}
  ],
  "active_provider": "relay",
  "mode": "approve-writes",
  "network_mode": "open",
  "sandbox": "auto",
  "sandbox_network": true,
  "max_steps": 25,
  "spend_caps": {"max_tokens": null, "max_cost_usd": null}
}
```

Rates are USD per 1M tokens. Modes: `plan`, `approve-writes`,
`approve-shell`, `full-auto`. `network_mode`: `open` (default, unrestricted
outbound web/HTTP/shell networking) or `restricted` (HTTPS-only public-IP +
approval-gated).

## Tasks

| Route | Description |
|---|---|
| `GET /api/tasks` | `{tasks: [...], inbox: [...]}` — task summaries (status, mode, provider/model, checkpoints, todos, spend, event count) and recent completions. |
| `POST /api/tasks` | Create a task. Body: `{"prompt", "workspace"?, "mode"?, "preset"?, "system_prompt"?, "provider"?, "demo"?, "max_steps"?}` → `201` task. |
| `POST /api/demo` | Create a mock-provider demo task (defaults to `full-auto`). Body fields optional: `prompt`, `workspace`, `mode`. |
| `GET /api/tasks/<id>` | One task summary, or `404`. |
| `DELETE /api/tasks/<id>` | Cancel if running and delete task + persisted session file. |
| `GET /api/tasks/<id>/events?since=<n>` | SSE stream of task events (`id:` + `data:` JSON), honouring `Last-Event-ID`; closes after the terminal event. |
| `POST /api/tasks/<id>/approve` | Body `{"approved": true|false, "request_id": "..."}` resolves a pending approval (`request_id` required). |
| `POST /api/tasks/<id>/cancel` | Cancel an in-flight or waiting task cleanly. |
| `POST /api/tasks/<id>/compact` | Compress older turns on demand (`{"focus"?, "keep_recent"?}`). Also triggered by sending `/compact [focus]` via `/message`. |
| `POST /api/tasks/<id>/message` | Body `{"message": "…"}` — queued if the task is running, otherwise starts a follow-up turn in the same session. |
| `GET /api/tasks/<id>/export?include_audit=1` | Download a redacted `aegis-session` v1 JSON export. |
| `POST /api/sessions/import` | Validate and import an `aegis-session` v1 JSON transcript as a read-only task. |
| `GET /api/checkpoints?task_id=<id>` | Checkpoint list (`id`, `ts`, `label`, `files`). |
| `POST /api/undo` | Body `{"task_id", "checkpoint_id"?}` restores files to a checkpoint (default: most recent). Only for finished tasks. |
| `GET /api/evals` | List built-in offline eval cases (`tool-use`, `safety`, `plan-quality`). |
| `POST /api/evals/run` | Run offline eval cases (`{"only": [...]}` optional). |

Task statuses: `planning`, `working`, `waiting_approval`, `done`, `error`, `cancelled`.

Event types: `token`, `plan`, `tool_call`, `tool_result`,
`approval_needed`, `usage`, `done`, `error` (warnings use
`level: "warning"`). Every event carries `task_id` and `ts`; secrets are
redacted before emission.

## Workspace and audit

| Route | Description |
|---|---|
| `GET /api/files?path=<rel>&root=<ws>` | Directory entries with `name`, `path`, `type`, `size`, and `secret` flag. |
| `GET /api/file?path=<rel>&root=<ws>` | File content. Secret files and paths escaping the workspace are refused (`400`). |
| `GET /api/diff?path=<rel>&root=<ws>` | `git status` + `git diff` for the workspace (optionally one path, 0-commit safe). |
| `GET /api/audit?limit=<n>` | Most recent audit events (default 100, max 1000), secrets redacted. |
| `GET /api/audit/verify` | Verify SHA-256 hash-chain integrity of `audit.jsonl`. |

`root` defaults to the workspace the server was started with.

## Example

```bash
TOKEN=…   # printed by `python -m aegis serve`
curl -s -H "X-Aegis-Token: $TOKEN" http://127.0.0.1:8765/api/tasks
curl -s -H "X-Aegis-Token: $TOKEN" -H 'Content-Type: application/json' \
     -d '{}' http://127.0.0.1:8765/api/demo
curl -s -H "X-Aegis-Token: $TOKEN" \
     "http://127.0.0.1:8765/api/tasks/<id>/events"
```
