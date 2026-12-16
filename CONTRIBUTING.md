# Contributing to Aegis

Thanks for helping. Aegis is small on purpose: pure Python 3.10+ standard
library for the backend, one static HTML file for the UI, no build step.
Please keep it that way unless there's a compelling reason not to.

## Ground rules

- **No runtime dependencies.** If it isn't in the standard library, it
  doesn't ship. (Dev-only tooling like pytest is fine.)
- **Security changes need tests.** Anything touching confinement, the
  secret/shell denylists, redaction, endpoint validation, spend caps,
  injection handling, auth, or config permissions must come with tests
  that fail without the change. When in doubt, add the test that tries to
  break it.
- **Never commit a real API key** — not in code, tests, fixtures, docs, or
  screenshots. Use obviously fake keys (`sk-testFAKE…`) in tests.
- **Tests must be offline.** Use tmp directories, the mock/scripted
  providers, and fake HTTP openers. No test may touch the network or the
  developer's real config/home directory.
- **Honesty in docs.** If a feature is a heuristic, say so. Aegis's value
  is that users can trust what it claims; don't oversell a mitigation.

## Development setup

```bash
git clone <this-repo> aegis && cd aegis
python -m aegis run "demo task" --workspace . --demo --auto   # smoke test
python -m aegis serve --workspace .                            # UI on 127.0.0.1:8765
```

## Running tests

```bash
pip install pytest
python -m pytest tests/ -q
```

The suite (200+ tests) covers safety primitives, config storage, the
provider client, tools, the agent loop in every approval mode,
checkpoints/undo, the task manager, the HTTP API on an ephemeral port,
and the CLI. CI runs it on Python 3.10–3.13.

Useful subsets while iterating:

```bash
python -m pytest tests/test_safety.py -q
python -m pytest tests/ -q -k "approval or checkpoint"
```

## Project layout

```
aegis/            backend package (safety, config, providers, tools,
                  agent, manager, server, mock, cli)
static/index.html single-file frontend
tests/            pytest suite (offline, tmp dirs only)
docs/             architecture, API reference, grey-market safety guide
```

See [docs/architecture.md](docs/architecture.md) for how the pieces fit
and [SECURITY.md](SECURITY.md) for the threat model your change should
respect.

## Making changes

1. Fork/branch, make the change, add or update tests.
2. Run the full suite; make sure the demo still works
   (`python -m aegis run "demo" --workspace /tmp/demo-ws --demo --auto`
   after creating the directory).
3. Update `CHANGELOG.md` under `[Unreleased]`, and the README/SECURITY.md
   if behaviour or guarantees change.
4. Keep commits focused; describe *why*, not just *what*, especially for
   safety-related changes.

## Reporting bugs and vulnerabilities

- Ordinary bugs: open an issue with reproduction steps. The demo provider
  (`--demo`) is ideal for repros — no key needed. Redact any real key,
  prompt, or file content from logs before posting (`config show` output
  is already masked).
- Security vulnerabilities: report privately to the maintainer first (see
  SECURITY.md). Please don't publish exploit details for confinement,
  denylist, redaction, or auth bypasses before a fix is available.
