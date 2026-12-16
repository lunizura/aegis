# Aegis security audit — second pass

Scope: `aegis/*.py` as of commit `8a71313` (0.1.0) plus the modules added
in parallel during this pass (context, mcp, sandbox, ledger, evals,
sessions — those were skimmed for dangerous patterns, not deep-audited;
see Residual risks). Method: full read of safety/server/tools/config/
providers/agent/manager/cli + frontend rendering paths, targeted probes
confirming each finding before fixing, regression tests in
`tests/test_audit.py` (109 tests). Baseline was 240 tests passing.

Threat model (unchanged): the model endpoint is a grey-market reseller
that may log prompts, swap models, or inject content; tool output may
carry third-party instructions; other local processes and websites the
user visits must not drive the local API; the user's API key and
workspace-external files must not leak to the model, the UI, logs, or
disk beyond their intended homes.

Severity: **Critical** = key/workspace compromise by a realistic
attacker · **High** = serious leak or unauthorised action ·
**Medium** = DoS, integrity, or defence-in-depth failure ·
**Low** = hardening/robustness.

---

## Critical

### C1. Unauthenticated `GET /` handed out the API auth token
`_index` served `index.html` with `__AEGIS_TOKEN__` replaced by the real
per-run token to *any* loopback caller, no auth check. Any local process
(and, via DNS-rebinding nuances, potentially a website) could
`curl localhost:8765/` and extract the token, making the whole
`/api/*` auth check theatre — then read files, change config (point the
key at an attacker endpoint), start full-auto tasks, or wipe data.
**Fix:** `/` and `/static/*` now require the token (query bootstrap,
cookie, or header); unauthenticated callers get a bare 401 page with no
token. Cookie is `HttpOnly; SameSite=Strict`. The JS client uses the
embedded token and strips `?token=` from the address bar/history.
**UX change to note:** opening `http://127.0.0.1:8765/` without the
printed token URL now shows a 401 hint instead of the UI.

### C2. `search_code` leaked secret and outside-workspace files via symlinks
The walk followed symlinked files and checked only the link's name:
`notes.txt -> .env` and `link.txt -> /home/user/secret` were searched
and their matching lines returned to the model. (The perf child's
search cache compounded this: contents were cached by link path.)
**Fix:** symlinked entries are resolved and re-checked for workspace
confinement + secret denylist before reading or serving cache; the
resolved path is used thereafter. Hardlinked files (`nlink > 1`, which
`resolve()` cannot see through) are skipped in search and refused in
`read_file`/`edit_file`.

## High

### H1. Approval card did not show what was being approved
Backend approval events carry `{tool, arguments, request_id}`; the
frontend card read `d.args`, so real approvals showed only the tool
name — the user approved shell commands/writes blind. It also never
sent `request_id`, so the server could not bind the decision to the
request on screen (a stale click could approve a later, unseen
request). **Fix:** card renders `arguments`; decision sends
`request_id`; manager now *requires* an exact `request_id` match.
CLI approval likewise truncated arguments at 300 chars (destructive
tail could hide past the cut) — now shown in full, terminal-escaped.

### H2. `web_fetch` SSRF to private/loopback/metadata addresses
Only the scheme was checked: `https://169.254.169.254/…`,
`https://192.168.1.1/…`, `https://localhost/…` were all fetchable by
the model (approval-gated except full-auto), and a hostname resolving
to a private address (DNS rebinding) was unchecked. Redirects raised
`ProviderError`, which dispatch didn't catch — crashing the agent loop.
**Fix:** https only; hostname resolved first, *every* IP must be
globally routable; the TLS connection is pinned to a validated IP with
SNI/cert verification against the original hostname (rebinding between
check and connect cannot swap the address); redirects and non-text
content types refused as clean tool errors; size capped.

### H3. Redaction missed the common secret shapes
JSON (`"api_key": "…"`), env-prefixed (`MY_API_KEY=…`), URL userinfo
(`https://user:pass@host`), JWTs, `github_pat_`, `glpat-`, Basic auth,
and base64/URL-encoded echoes of the configured key all passed through
`redact_secrets` — which guards events, audit log, session files, API
responses, and provider errors. **Fix:** rewritten patterns (quoted
keys, prefixed env names, userinfo, JWT, more token families, encoded
forms of configured secrets), numeric values exempted so token counts
survive. Frontend `redact()` brought to parity. Streamed model text is
additionally buffered to whitespace boundaries in the agent so a key
echoed across token chunks cannot leak split; SSE payloads are
re-redacted at send time; the run result's `final` is redacted.

### H4. Shell denylist trivially bypassed; shell could read the key
`rm -rf .`, `rm -rf *`, `rm --recursive --force /`, `rm -rf -- /`,
`find . -delete`, `curl … | python3`, `git push -f`, `> /dev/nvme0n1`,
`rm${IFS}-rf${IFS}/` all passed. Worse, nothing stopped
`cat ~/.config/aegis/config.json` — in the default `approve-writes`
mode shell is *not* approval-gated, so one prompt injection could read
and exfiltrate the key (sandbox child now confines the shell when
bubblewrap/firejail/sandbox-exec is present; unsandboxed fallback
remains). **Fix:** normalisation (`${IFS}`, empty quotes, backslash
escapes), token-level recursive-`rm` target analysis (root/home/
parent/workspace/absolute-outside-`/tmp`), find-delete, pipe-to-any-
interpreter, process-substitution/eval of remote scripts, all
force-pushes, secret-path references in shell commands (`.env`,
`.ssh/`, `.aws/`, `.config/aegis`, key files; `.env.example` excepted),
curl/wget file upload, persistence shapes (authorized_keys, crontab,
shell-rc redirects), netcat listeners, mass-kill, disk tools.
Still a denylist — see Residual risks.

### H5. Spend meter could be rewound by the provider
Negative `prompt_tokens` subtracted from the meter; NaN/inf caps or
rates silently disabled the hard stop (`nan >= 1.0` is False); string
usage crashed the loop. Retrying POSTs after 5xx/connection errors
could double-charge at the reseller. **Fix:** usage/rates/caps
sanitised (finite, non-negative, clamped) in safety, providers, and
config; POSTs retry only on 429; negative `Retry-After` clamped (it
crashed `time.sleep`); tools are not executed after a hard-stop step;
tool calls capped at 20/step. (Cross-task ledger is the spend child's
module; the per-task tracker fixes here are the minimal safe version.)

### H6. File-browser API read anywhere on disk
`/api/file?root=/etc&path=passwd` — `root` was arbitrary, so the token
was a whole-filesystem read (secret denylist aside). **Fix:** `root`
must be the server workspace or a workspace a task was created for.
Frontend `openFile` now passes the same root as the tree.

## Medium

- **CSRF:** state-changing POSTs accepted cookie/query auth. Now
  header-token only; `Sec-Fetch-Site: cross-site` refused; Host/Origin
  parsed properly (userinfo/whitespace/`null` origin fail closed);
  CSP + `X-Frame-Options: DENY` + `Referrer-Policy: no-referrer` on
  HTML; static HTML/SVG served with `CSP: sandbox`.
- **Request smuggling / hangs:** negative `Content-Length` made
  `rfile.read(-n)` read to EOF (cap bypass + hung thread); invalid
  lengths/JSON raised 500s; unread bodies desynced keep-alive
  connections; no socket timeout (slow-loris); unbounded handler
  threads. All fixed (validation, close-on-unread, 30 s timeout,
  64-connection semaphore, generic 500s).
- **Secret denylist gaps:** `.envrc`, `.netrc`, `.npmrc`, `secrets.json`,
  anything under `.ssh/.aws/.gnupg/.azure/.kube`, `.config/aegis`,
  `*.ppk/kdbx/keytab/ovpn/tfstate`, trailing-dot/space and NTFS-ADS
  (`x.key::$DATA`) name tricks. All covered now.
- **`.git` write = code execution:** `write_file .git/hooks/pre-commit`
  was allowed. Writes anywhere under `.git/` are refused (tool and
  undo paths).
- **Git as an execution vector:** `git status/diff` inherited secret
  env vars and honoured hostile repo config (`core.fsmonitor`,
  external diff drivers via `.gitattributes`). Now env-scrubbed,
  `core.fsmonitor=`/`diff.external=`/hooks neutralised,
  `--no-ext-diff --no-textconv`, and unscoped `git_diff` withholds
  secret files (a tracked `.env` diff previously printed its contents).
- **Audit log integrity:** plain JSONL, whole-file reads, `tail(0)`
  returned everything, file created world-readable then chmodded.
  Now SHA-256 hash-chained (`prev_hash`/`hash`, `verify_chain()`),
  flock-serialised across instances/processes, created `0600`,
  parent dir `0700` when created, tail clamped. Tamper-*evidence*
  only — see Residual risks.
- **Config storage:** predictable `config.json.tmp` symlink could
  redirect the key write; parent dir chmodded `0700` even when shared;
  relative `XDG_CONFIG_HOME` wrote the key into the CWD (possibly a
  workspace); `get_provider(unknown_name)` silently fell back to the
  first provider (key+code to an unselected endpoint); numeric fields
  crashed on hostile values; wipe overwrote through symlinks. All
  fixed (mkstemp, conditional chmod, XDG spec, no fallback, sanitised
  numerics, symlink-safe wipe).
- **Hostile provider payloads:** non-dict JSON, list content, string
  usage, non-dict stream chunks/tool calls, huge bodies/streams/tool
  arguments, thousands of tool calls — several crashed the loop with
  `AttributeError`/`TypeError`, others were unbounded memory. All
  type-guarded and size-capped; canary match no longer reverse-
  substring (`"x"` matching `"x-model"`).
- **Checkpoint/undo:** binary files snapshot with `errors="replace"`
  (silent corruption on undo), unbounded snapshot size, repeated
  fallback tool-call ids merging distinct writes into one checkpoint,
  undo writing through a swapped symlink to a secret file, undo racing
  a follow-up message. All fixed (strict decode + unrestorable flag
  with pre-validation, 2 MB cap, per-execution sequence, secret/
  confinement re-checks, atomic replace, manager status lock).
- **Session persistence:** `session_id` was a filename (traversal),
  session file written through pre-planted symlinks, dir world-
  listable. Validated id, mkstemp+replace, `0700` dir.
- **Shell/git output:** unbounded `capture_output` (a `yes` loop OOMs
  the harness) and timeouts that left grandchildren running. Bounded
  draining (1 MB/stream), process-group kill on timeout/overflow.
- **Misc robustness:** FIFO/device reads blocking forever; catastrophic
  search regexes (`(a+)+$`, no `re` timeout exists); empty
  `old_text` edit inserting everywhere; non-string write content
  truncating the target before failing; `todo_write` type confusion
  crashing dispatch; audit-argument truncation before redaction
  (partial secrets); tool-output delimiter spoofing
  (`[END UNTRUSTED TOOL OUTPUT]` in file content); terminal escape
  injection via model/tool text in the CLI; endpoint URLs with
  query/fragment/bad ports; workspace = `/`; unbounded tasks/messages/
  inbox; shallow-copied task state serialised while mutating.

## Low / verified OK

- **XSS:** frontend rendering was already disciplined (`esc`/`safe` on
  model/file/task content, markdown-lite escapes before formatting,
  syntax highlighter escapes). No unescaped interpolation of untrusted
  data found. Added class-name sanitisation and CSP as backstop.
- **Zero-dependency claim:** verified — every `aegis/*.py` import is
  stdlib or intra-package, including the new parallel modules.
  `pyproject.toml` declares `dependencies = []`. No `eval`/`exec`/
  pickle/`os.system` anywhere.
- Token comparison was already constant-time (now bytes-based so
  non-ASCII tokens 401 instead of 500); redirects already refused for
  provider calls; TLS verification already on; config already `0600`;
  masked config serving already in place (MCP env values masked too).

## Residual risks (honest)

1. **Approval-mode semantics.** `approve-writes` (the default) does not
   gate `run_shell`, and `approve-shell` does not gate writes. This is
   documented, tested behaviour, so it was not changed unilaterally —
   but it means prompt injection in the default mode reaches a shell.
   The OS sandbox (parallel work) is the mitigation when available;
   when it falls back to unsandboxed, the denylist + secret-path
   blocks are a speed bump, not a boundary. **Recommendation:** gate
   shell in `approve-writes` too, or make `sandbox=always` the
   default where a sandbox exists. Parent decision.
2. **Denylists are bypassable.** Shell and secret-file denylists match
   shapes; encoding, variables, interpreters (`python -c …`), and
   novel filenames can evade them. Approval + sandbox are the real
   controls. `.env.example` is readable and sometimes contains real
   secrets. Hardlink refusal may annoy legitimate workflows (rare).
3. **TOCTOU.** Path confinement resolves then opens; a concurrent
   local attacker swapping symlinks between check and use can still
   race file tools/undo (mitigated by re-checks and atomic replace,
   not eliminated). Same for DNS in provider calls: the user-configured
   provider endpoint may legitimately be private/localhost-https, so
   it is not IP-pinned like `web_fetch`.
4. **Spend caps are post-hoc.** A single call can overshoot before
   usage is reported; no `max_tokens` is sent to the provider; a
   reseller that under-reports usage under-counts. Caps bound damage,
   they do not prevent a large single charge.
5. **Audit chain is tamper-evident, not tamper-proof.** Anyone who can
   rewrite the whole file can recompute the chain. Session files store
   checkpoint file contents unredacted (they must, for undo) — protected
   by `0600`/`0700` only. `mask_key` reveals first 3 + last 4 chars.
6. **Fallback tool-call protocol.** JSON tool calls in model *prose*
   (e.g. quoting an example) execute as real calls. Inherent to
   supporting models without native function calling; approval modes
   are the control. Injection detection is a heuristic wordlist.
7. **Parallel modules not deep-audited:** context, mcp (config
   allowlist + approval gating by design; env values masked in API),
   sandbox, ledger, evals, sessions (import validation exists). These
   need their own pass before being trusted equally. (Integration note:
   the repo-map symlink/hardlink/secret leak spotted here was fixed
   during integration with a regression test; the rest stands.)
8. **Local trust boundary.** Anything running as the user can read the
   config key directly; Aegis cannot defend against that, only against
   the model, websites, and other users/processes without the token.

## Files changed (audit child)

`aegis/safety.py`, `aegis/tools.py`, `aegis/server.py`,
`aegis/manager.py`, `aegis/agent.py`, `aegis/providers.py`,
`aegis/config.py`, `aegis/cli.py`, `static/index.html`,
`tests/test_audit.py` (new, 109 tests), `AUDIT.md` (this file).
README/SECURITY/CHANGELOG untouched for parent integration.
Behaviour changes needing doc updates: index/static auth + 401 page,
POST header-only auth, file-root restriction, approval `request_id`
required, hardlink/FIFO refusal, `.git` write refusal, shell secret-
path blocks, audit hash-chain fields, `get_provider` no-fallback.
