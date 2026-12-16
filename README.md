# Aegis — a local agent harness for API keys you don't fully trust

![Aegis screenshot](docs/assets/screenshot-v02.png)

> **Why "Aegis"?** In Greek myth the aegis is the shield of Zeus and Athena —
> protection you carry into a fight you didn't choose the terms of. That is
> exactly the situation with a grey-market API key: you want the model, but
> you don't trust the relay selling it to you. Aegis is the shield between
> that endpoint and your machine: it confines the agent to one workspace,
> refuses to hand it your secrets, caps what it can spend, and writes down
> everything it does.

Aegis is an Antigravity-style local coding agent — an Agent Manager with
parallel tasks, plans, approval cards, checkpoints/undo, a spend meter, and
an audit trail — built for one specific job: **using an OpenAI-compatible
endpoint you bought from a reseller/relay** (a "grey-market" key) without
giving that relay, or the model behind it, free run of your computer.

It is pure Python 3.10+ standard library. No dependencies, no build step,
no telemetry, no account. The UI is a single static HTML file served by a
loopback-only local server; everything except the model calls themselves
stays on your machine.

> ⚠️ **Read this first.** Aegis can limit what the agent *does* on your
> machine. It cannot change what the relay *sees*: every prompt, every file
> the agent reads, and every tool result is sent to the endpoint, because
> that is how the model works. Treat the relay as a stranger reading over
> your shoulder. See the [grey-market safety guide](#grey-market-safety-guide)
> below and [SECURITY.md](SECURITY.md) for the full threat model.

## Features

**Antigravity-like workflow**

- **Agent Manager** — run several tasks in parallel threads, each with its
  own status (`planning`, `working`, `waiting_approval`, `done`, `error`),
  event timeline, and a completion inbox.
- **Plans and todos** — the agent starts with a plan and maintains a todo
  list you can watch update.
- **Approval modes** — `plan` (read-only), `approve-writes`,
  `approve-shell`, and `full-auto`; write/shell/web tool calls pause for
  your click depending on the mode.
- **Checkpoints and undo** — every file write snapshots the previous
  content first; undo to any checkpoint restores files (and removes files
  the agent created).
- **Artifacts panes** — file tree, code/diff view, terminal output, and an
  audit log next to the chat.
- **Streaming** — tokens stream to the UI over server-sent events; follow-up
  messages continue the same session.
- **Demo mode** — a scripted mock provider runs a full task (plan → read →
  write → edit → shell → summary) with no key and no network, so you can
  see the whole loop before trusting it with anything real.
- **Command palette + shortcuts** — Ctrl/Cmd+K fuzzy actions, `?` help,
  Alt+1–6 tabs; session export/import (redacted, read-only imports).
- **Context management & on-demand `/compact`** — calibrated token estimation,
  automatic AND on-demand compaction (`/compact [focus]`, `🗜 Compact` button,
  `POST /api/tasks/<id>/compact`), ranked repo map, `@file` mentions.
- **Chat presets (ready system prompts)** — built-in `general`, `cybersec`,
  `study`, and `research` profiles (`aegis presets`, `--preset`, UI switcher).
- **MCP tools** — config-allowlisted local MCP servers (stdio) as extra
  approval-gated tools. The model can never choose a server.
- **Multi-model routing** — cheap model plans/compacts, strong model
  executes; per-task override.
- **Built-in evals** — `python -m aegis eval`: 15 deterministic mock
  cases scoring tool use and safety refusals, no key needed.

**Built for untrusted endpoints**

- **Workspace confinement** — file tools resolve symlinks and refuse any
  path that escapes the workspace (`../`, absolute paths outside, symlink
  escapes).
- **Secret denylist** — `.env*`, `*.pem`, `*.key`, `id_rsa*`,
  `credentials*`, `.git/config`, and friends are refused by read/write/edit/
  search unless you explicitly whitelist a file for the session.
  `.env.example`-style templates are allowed.
- **Redaction everywhere** — known key shapes (`sk-…`, `Bearer …`, AWS,
  GitHub, Slack, Google, private-key blocks) plus your configured key value
  are scrubbed from tool output, events, sessions, audit logs, and API
  responses.
- **HTTPS-only endpoints** (plain HTTP allowed only for localhost), TLS
  verification always on, and **redirects disabled** — a relay cannot
  bounce your key to a third party with a 302.
- **Destructive-shell denylist** — `rm -rf /`, `mkfs`, raw-disk writes,
  fork bombs, `curl … | sh`, force-push to `main`, and similar are blocked
  in every mode, including full-auto. Shell commands run with API-key-like
  environment variables stripped.
- **Spend caps** — per-task, global, and daily token/USD caps with a
  persistent ledger (`python -m aegis usage`), 80% warning, hard stop
  checked before every paid call.
- **OS shell sandbox** — bubblewrap/firejail/sandbox-exec when available:
  workspace-only, secrets masked, network on by default for security/web work
  (toggleable via `sandbox_network: false` / `--no-sandbox-network`), UI badge
  shows the effective level. `sandbox: always` refuses shell without it.
- **Unrestricted outbound web & HTTP testing (`network_mode: "open"` default)** —
  built-in `web_fetch` (with `raw` + `verify_tls`) and `http_request` (custom
  method, headers, body, redirect & TLS toggles), plus outbound shell tools
  (`curl`, `nc`, `nmap`, etc.) run freely for cybersecurity research and API
  testing while workspace confinement, secret-file blocks, and redaction remain
  enforced. Switch to `network_mode: "restricted"` for strict HTTPS-only
  public-IP SSRF pinning and approval-gated web access.
- **Prompt-injection wrapping** — tool output is fed back to the model
  explicitly labelled as untrusted data, and instruction-like content
  ("ignore previous instructions…") is flagged in the UI and audit log.
- **Response sanity checks + canary probe** — empty replies, injected
  URLs/ads in responses, and a "what model are you?" probe that compares
  the claimed model and the response `model` field against what you
  configured, so model-swapping is at least visible.
- **Local API hardening** — the server binds `127.0.0.1` only, requires a
  per-run auth token on every `/api/*` call, and rejects non-loopback
  `Host`/`Origin` headers (DNS-rebinding protection).
- **Config hygiene** — `~/.config/aegis/config.json` at `0600` (directory
  `0700`), keys only ever served masked, and a one-click wipe that
  overwrites the config before deleting it.
- **JSON tool-call fallback** — models without native function calling can
  still drive the tools by emitting tool calls as JSON text.
- **Append-only audit log** — JSONL, `0600`, SHA-256 hash-chained,
  secrets redacted before writing: task starts/ends, tool calls,
  approvals, provider calls, retries, canary results, undos.
- **Audited** — [AUDIT.md](AUDIT.md) documents the v0.2 security/
  correctness audit, every finding and fix, and residual risks;
  [BENCHMARKS.md](BENCHMARKS.md) has before/after performance numbers.

## Quickstart

Requires Python 3.10+. No packages to install.

```bash
git clone <this-repo> aegis && cd aegis

# 1. Try the offline demo first — no key, no network:
python -m aegis run "demo task" --workspace . --demo --auto

# 2. Start the web UI (prints a URL containing your per-run auth token):
python -m aegis serve --workspace /path/to/your/project
# → Aegis listening on http://127.0.0.1:8765/?token=…
```

Open the printed URL, then in **Settings** add your provider:

| Field | What to enter |
|---|---|
| Base URL | The reseller's OpenAI-compatible base, e.g. `https://relay.example.com/v1` (must be HTTPS) |
| API key | Your (throwaway, balance-capped) key — stored locally at `0600`, only ever shown masked |
| Model | The exact model id the relay claims to serve |
| Rates | Input/output price per 1M tokens, if you know them (drives the spend meter) |
| Spend caps | Max tokens and/or max USD per task |

Then run the **canary probe** (Settings / `POST /api/canary`) to see what
model actually answers, set a conservative spend cap, and start your first
task in `plan` or `approve-writes` mode.

Prefer the terminal? The same configuration and agent loop are available
via CLI:

```bash
# Key is read from $AEGIS_API_KEY or a hidden prompt — never pass it as an argument.
python -m aegis config set-provider --name relay \
    --base-url https://relay.example.com/v1 --model some-model \
    --input-rate 1.5 --output-rate 6.0
python -m aegis config show          # masked, safe to paste in a bug report
python -m aegis run "add tests for parser.py" --workspace . --mode approve-writes
python -m aegis config wipe          # overwrite + delete stored keys
```

## Approval modes

| Mode | File writes | Shell | Web fetch | Use when |
|---|---|---|---|---|
| `plan` | refused | refused | allowed (`open`) / refused (`restricted`) | Exploring / read-only recon; mutating HTTP still refused |
| `approve-writes` (default) | your approval | runs (denylist still applies) | open (`open`) / approval (`restricted`) | Normal coding & cybersecurity work with write checkpoints |
| `approve-shell` | runs | your approval | open (`open`) / approval (`restricted`) | You trust edits more than commands |
| `full-auto` | runs | runs | runs | Throwaway workspace, tight spend cap, you accept the risk |

Denylists, confinement, redaction, and spend caps apply in **every** mode.
Note the honest caveat: on Linux/macOS `run_shell` uses `bwrap`/`firejail`/
`sandbox-exec` when available (and `sandbox: always` refuses unsandboxed runs),
while on Windows shell runs as your user — see [Limitations](#limitations).

## Grey-market safety guide

A grey-market key usually means a reseller relaying requests to a real
provider (or to something claiming to be one) at a discount. That relay is
a man-in-the-middle **by design**. Assume the worst and work accordingly:

**What the reseller can see**

- Every prompt you type, the system prompt, and the full conversation
  history resent on each step.
- **Every file the agent reads** and every tool result (search hits, shell
  output, diffs) — if the agent reads it, the relay gets a copy.
- Your IP address, request timing, token counts, and the key itself.
- It can also *change* things: swap in a cheaper model, truncate context,
  inject ads/links/instructions into responses, or log everything for
  later. Aegis flags some of this (canary, sanity checks, injection
  wrapping) but cannot prevent it.

**Rules that keep you safe**

1. **Never send secrets.** Don't paste keys, passwords, private data, or
   proprietary code you can't afford to leak — into the prompt *or* into
   files in the workspace. Aegis blocks known secret files, but it can't
   know that `notes.txt` contains your production password.
2. **Use a throwaway key with a hard balance cap.** Top up only what you
   can afford to lose entirely. The reseller can drain the balance, vanish,
   or resell your key. Never reuse a key that matters elsewhere, and never
   use your real provider key through a relay.
3. **Rotate and revoke.** Rotate the key regularly and immediately if
   anything looks off (unexpected usage, model changes, injected content).
   Aegis's wipe removes the local copy; revocation is up to the reseller —
   another reason the balance should stay small.
4. **Verify the model with the canary.** Run the canary probe when you
   first connect and whenever answers feel off. A mismatch between the
   configured model, the claimed model, and the response `model` field is
   a red flag — though a determined relay can fake all three, so treat a
   pass as weak evidence, not proof.
5. **Expect pricing opacity.** Quoted per-token rates may not match what
   you're actually charged; usage numbers come from the relay and can be
   inflated. Set Aegis spend caps anyway (they bound the damage per task),
   and reconcile against the reseller's balance after a few tasks.
6. **Start read-only.** First task in a new workspace: `plan` mode. Move to
   `approve-writes` once behaviour looks sane. Reserve `full-auto` for
   disposable directories.
7. **Keep the workspace clean.** Point Aegis at a project directory, not
   your home directory. Anything readable in the workspace is one
   `read_file` away from the relay.
8. **Watch the audit log.** It's your record of what was sent where, which
   tools ran, and what you approved.

## How Aegis compares

Honest version — Aegis is a small, single-purpose tool, not an IDE.

| | Aegis | Google Antigravity | Cursor |
|---|---|---|---|
| Form factor | Local web UI + CLI, Python stdlib, one static HTML file | Full IDE (VS Code fork) with agent manager | Full IDE (VS Code fork) |
| Model endpoint | **Any OpenAI-compatible base URL + key you supply** — including grey-market relays | Google's models via your Google account | Cursor's hosted models / your own keys for some features |
| Designed for untrusted relays | **Yes — that's the point** (confinement, denylists, spend caps, canary, audit) | No | No |
| Parallel agent tasks | Yes, threaded tasks + inbox | Yes, agent manager is the headline feature | Background agents (plan-dependent) |
| Approvals / checkpoints / undo | Yes / yes / yes | Yes / artifacts & review flow | Yes / checkpoints |
| Code completion, codebase indexing | **No** | Yes | Yes — its core strength |
| Browser / computer use | No (approval-gated text fetch only) | Yes | Limited |
| Cost | Free; you pay your endpoint | Free tier / Google plans | Subscription |
| Data leaving your machine | Only model calls, to the endpoint *you* chose | To Google | To Cursor / model providers |
| Maturity | v0.2, audited test suite, zero dependencies | Polished product | Polished product |

If you have a first-party subscription and want an IDE, use Antigravity or
Cursor. Aegis exists for the case they don't cover: a cheap relay key you
want to use with your eyes open.

## Architecture

```
static/index.html        single-file UI (Agent Manager, chat, panes, settings)
aegis/
  server.py              loopback HTTP API + SSE, token/Host/Origin checks
  manager.py             parallel tasks, approval hand-off, cancel, persistence
  agent.py               agent loop: modes, approvals, diff previews, checkpoints, spend
  tools.py               read/write/edit/delete/glob/search/shell/git/web/todo tools
  providers.py           OpenAI-compatible client (no redirects, retries,
                         streaming, JSON tool-call fallback, canary, max_tokens)
  mock.py                scripted offline demo provider
  safety.py              confinement, denylists, redaction, spend, audit
  ledger.py              cross-task global + daily spend ledger
  sandbox.py             bubblewrap / firejail / sandbox-exec OS confinement
  context.py             calibrated token estimation, compaction, repo map, @file
  mcp.py                 config-allowlisted stdio MCP client
  sessions.py            redacted, validated session export / import
  evals.py               15 offline deterministic agent eval cases
  config.py              0600 config storage, masking, wipe
  cli.py                 serve / run / usage / eval / canary / audit / config
```

Request flow: UI → local API (token-checked) → TaskManager thread →
AgentRunner loop → provider chat call (the only network egress) → tool
calls gated by mode/approval → ToolExecutor (confined, denylisted,
redacted) → results wrapped as untrusted data → back to the model. Every
step emits events to the UI and records to the audit log; sessions persist
under `~/.local/share/aegis/sessions/` at `0600`.

More detail: [docs/architecture.md](docs/architecture.md) ·
[docs/api.md](docs/api.md) · [docs/grey-market-safety.md](docs/grey-market-safety.md)

## Development

```bash
pip install pytest
python -m pytest tests/ -q     # offline; tmp dirs + fake openers only
```

The suite covers confinement/symlink escapes, the secret denylist,
redaction, the shell denylist, endpoint validation, spend caps, injection
wrapping, audit logging, config permissions/masking, provider formatting/
redirect-blocking/fallback parsing/canary, tools, the agent loop in every
mode, checkpoints/undo, the task manager, the HTTP API, and the CLI.
See [CONTRIBUTING.md](CONTRIBUTING.md).

## Roadmap

- Signed release builds / Homebrew / winget formulas
- Multi-hunk visual patch editor in approval cards
- Optional OS-level Windows AppContainer / Job Object shell confinement

## Limitations

- **The relay sees your prompts and any file the agent reads.** No local
  tool can change that; if the code is sensitive, don't send it to a
  reseller. Full stop.
- **Shell sandbox depends on your OS.** With bubblewrap/firejail/
  sandbox-exec available, `run_shell` is confined to the workspace with
  network off (badge shows the level; sandboxed shell only sees `/usr`
  + workspace, so tools in `/opt` or venvs outside won't run). Without
  one, shell runs as your user — use `sandbox: always` to refuse that,
  and `approve-shell` mode with untrusted models. Note the default
  `approve-writes` mode does not gate shell; see AUDIT.md.
- **Canary and sanity checks are heuristics.** A relay determined to fake a
  model identity or hide injected content can do so.
- **Spend numbers are only as honest as the relay's usage reporting** and
  the rates you entered.
- **Redaction is pattern-based.** A secret in an unrecognised format in a
  normal file can still be sent if the agent reads that file.
- POSIX file permissions (`0600`/`0700`) are best-effort on Windows.
- Single-user, single-machine, no collaboration, no codebase indexing, no
  tab completion. Model quality is whatever your endpoint actually serves.

## License

[MIT](LICENSE). Security policy and threat model: [SECURITY.md](SECURITY.md).
