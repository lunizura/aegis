# Changelog

All notable changes to Aegis are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
