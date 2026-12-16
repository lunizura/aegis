# Changelog

All notable changes to Aegis are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security & Hardening
- Fixed quadratic $O(N^2)$ ReDoS in `redact_secrets`, missing `private_key` fast-path marker, and `elif` encoded-secret bypass.
- Replaced JSON-string redaction in `AuditLog`, `server._json`, SSE streaming, and `sessions.py` with `redact_obj()` so quotes/backslashes in secret-named fields cannot corrupt JSON.
- Closed H6 bypass where `POST /api/tasks` and `POST /api/demo` accepted workspaces outside `--workspace` (added `--allow-any-workspace` opt-in).
- Hardened `expand_file_mentions` (hardlink/FIFO refusal, bounded reads, redaction before truncation, delimiter stripping, injection detection).
- Hardened `SpendLedger` (non-negative/finite sanitization, per-path lock across Windows/POSIX threads, `remaining_tokens()`, shared-parent chmod guard).
- Hardened `sandbox.py` (nested secret & `.git/config` masking, Firejail `--read-only=/` + `$HOME`-alias blacklisting, dedicated sandbox temp dir on macOS).
- Hardened `mcp.py` (redaction before truncation, bounded line reads, write lock, `inputSchema` redaction/cap, process-group kill, env secrets in `configured_secrets`).
- Fixed `web_fetch` query/fragment URL validation (`validate_fetch_url`), IPv6 4-tuple connect crash, proxy bypass (`ProxyHandler({})`), and added `web_fetch_allowlist`.
- Blocked nested-paren/alternation ReDoS bypasses in `search_code`, Windows `del /f /s /q`, `.ssh/.env.example`, and `.config/gh`/`gcloud`/`.jks`/`.tfvars`/`.vault-token`.

### Added & Fixed
- Added on-demand compaction (`/compact [focus]`, `POST /api/tasks/<id>/compact`, UI `🗜 Compact` button + Command Palette action) and 4 built-in chat presets (`general`, `cybersec`, `study`, `research`) with tailored system prompts (`aegis/presets.py`, `GET /api/presets`, CLI `presets`/`--preset`, and UI preset switcher).
- Added `network_mode` (`"open"` default for cybersecurity/web testing, `"restricted"` option for strict HTTPS-only public-IP pinning + approval gating), enabled `sandbox_network: true` by default, added full-featured `http_request` tool (custom method/headers/body/redirects/TLS options), enhanced `web_fetch` with `raw` and `verify_tls`, and exposed `--network-mode` / `--no-sandbox-network` in CLI and Settings UI.
- Fixed live UI ↔ backend mismatches in `static/index.html` (initial workspace, `/api/checkpoints?task_id=`, `/api/undo`, `/api/wipe`, `/api/files` `entries`, `/api/audit` `events`, usage/spend meter, `tool_call.arguments`, plan parsing, warning strips, follow-up SSE resume, diff viewer, Unix-second timestamps, real canary probe button, settings preservation).
- Fixed Windows `\r\r\n` file corruption in `ToolExecutor._atomic_write`, Windows process-tree kill, and Windows CI portability.
- Added task cancellation (`POST /api/tasks/<id>/cancel`, UI Stop button), `DELETE /api/tasks/<id>`, `GET /api/audit/verify`, diff-preview approval cards, `max_tokens` budget capping, stuck-loop breaker, mid-task model-drift detection, persisted session reload on startup, `read_file` line ranges, `glob_files`, `delete_file`, CLI `canary`/`audit`/`config set`/`--whitelist`, and `pyproject.toml` static asset packaging.

## [0.2.0] - 2026-12-12

Second pass: full security/correctness audit (see AUDIT.md),
performance work (see BENCHMARKS.md), and overkill features.
531 tests passing.

### Added
- OS shell sandbox: bubblewrap/firejail/sandbox-exec detection with a
  probe run, workspace-only mounts, network off by default, secret
  masking, `sandbox: auto|always|never`, UI badge showing the
  effective level. Unsandboxed fallback is loudly labelled.
- Global + daily spend caps with a persistent append-only ledger
  (`aegis usage`), checked before every paid call incl. canary and
  compaction; 80% warning, fail-closed on corruption.
- Context management: calibrated token estimation, automatic
  compaction (cheap-model summary + extractive skeleton, fallback
  extractive), ranked repo map, `@file` mentions under confinement.
- MCP client (stdio, config-allowlisted servers only, approval-gated,
  output capped/redacted/untrusted-wrapped).
- Multi-model routing: cheap model for planning/subtasks/compaction,
  strong for execution, per-task override, routed spend rates.
- Built-in eval suite (`aegis eval`, 15 deterministic mock cases:
  tool use, safety refusals, plan quality) + UI evals tab.
- Session export/import (redacted, validated, read-only imports),
  command palette (Ctrl/Cmd+K), keyboard shortcuts.

### Security (audit fixes, see AUDIT.md)
- `GET /` no longer leaks the API token to unauthenticated loopback
  callers; index/static require auth, cookie HttpOnly+SameSite=Strict.
- `search_code` symlink/hardlink secret leak closed; repo map skips
  symlinked/hardlinked/secret files.
- Approval cards actually show arguments; exact `request_id` required.
- `web_fetch` SSRF hardening: https-only, global-IP validation,
  connection pinned to validated IP, DNS-rebinding resistant.
- Redaction rewrite (JSON/env/URL-userinfo/JWT/more key shapes,
  encoded configured key, split-stream buffering); shell denylist
  normalisation + secret-path blocks; spend sanitisation (negative/
  NaN/inf), POST retries only on 429.
- CSRF/Host/Origin/CSP hardening, request size/thread limits,
  `.git/hooks` write refusal, hash-chained audit log.

### Performance (see BENCHMARKS.md)
- Warm code search ~8x faster on a 10k-file repo, file listing ~10x,
  session persist ~17x, audit tail ~40x, gzipped cached UI,
  rAF-coalesced streaming render, lazy file tree.

## [0.1.0] - 2026-12-12

Initial release: an Antigravity-style local agent harness for
OpenAI-compatible endpoints, designed for grey-market/reseller API keys.
Pure Python 3.10+ standard library; no runtime dependencies.

### Added

- **Agent Manager UI** (single static HTML file): parallel tasks with
  statuses and a completion inbox, streaming chat over SSE, plan/todo
  display, approval cards, file tree + code/diff panes, terminal and
  artifacts panes, audit viewer, spend meter, settings.
- **Agent loop** with four approval modes (`plan`, `approve-writes`,
  `approve-shell`, `full-auto`), step limits, follow-up messages, and
  session persistence (`0600`).
- **Tools**: `read_file`, `write_file`, `edit_file`, `list_dir`,
  `search_code`, `run_shell` (timeout, secret-stripped env), `git_status`,
  `git_diff`, approval-gated `web_fetch`, `todo_write`.
- **Checkpoints/undo**: snapshot before every write; undo to any
  checkpoint restores content and removes agent-created files.
- **Provider client** for any OpenAI-compatible base URL: streaming,
  native tool calls plus JSON-text fallback parsing, bounded retries with
  backoff on 429/5xx, usage normalisation, model listing.
- **Demo mode**: scripted mock provider (plan → read → write → edit →
  shell → summary) with no key and no network, via UI, API, and CLI.
- **CLI**: `serve`, `run`, and `config show|set-provider|wipe`.

### Security

- Workspace confinement for file tools, including symlink-escape refusal.
- Secret-file denylist (`.env*`, `*.pem`, `*.key`, `id_rsa*`,
  `credentials*`, `.git/config`, …) with session-only whitelisting;
  `.env.example`-style templates allowed.
- Secret redaction (known key shapes + configured key) across tool
  output, events, sessions, audit log, and API responses.
- HTTPS-only endpoints (localhost HTTP excepted), TLS verification always
  on, redirects disabled so keys can't be bounced to third parties.
- Destructive-shell denylist enforced in every mode.
- Spend caps (tokens and/or USD) with 80% warning and hard stop.
- Prompt-injection wrapping/flagging of tool output; response sanity
  checks for empty replies and injected URLs/ads; canary probe for model
  substitution.
- Loopback-only server with per-run auth token and `Host`/`Origin`
  checks (DNS-rebinding protection).
- Config stored `0600`/`0700`, keys only served masked, overwrite-then-
  delete wipe; append-only redacted audit log (`0600`).

### Known limitations

- The endpoint sees every prompt and every file the agent reads, by design.
- `run_shell` is not an OS sandbox (see SECURITY.md).
- Canary/sanity/redaction checks are heuristics, not guarantees.
