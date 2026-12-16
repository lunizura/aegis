# Grey-market safety guide

The long version of the README's safety section. A "grey-market" key here
means an API key bought from a reseller/relay rather than the model
provider directly: cheaper, often with a prepaid balance, and with a
middleman who terminates your TLS connection and forwards requests (or
something resembling them) upstream.

## What the reseller can see and do

**See:**

- Your API key, IP address, request timing and sizes.
- Every prompt, the system prompt, and the full conversation history —
  resent on every agent step, so a long task gives them the whole story
  many times over.
- Every file the agent reads, search result, shell output, and diff that
  enters the conversation. If the agent read it, they have it.
- Token usage per request, which reveals a lot about what you're building.

**Do:**

- Log, retain, resell, or train on your traffic.
- Serve a cheaper/different model than the one you paid for, truncate
  context, or degrade quality at peak times.
- Inject content into responses: ads, links, "system" notices, or outright
  instructions aimed at the agent.
- Inflate usage/billing, drain your balance, revoke your key, or vanish.
- Rate-limit or cut you off without notice or recourse.

None of this requires the reseller to be cartoonishly evil — a sloppy or
compromised relay produces most of the same outcomes. Aegis assumes the
relay is hostile and tries to bound the damage; it cannot make the relay
trustworthy.

## Before you connect

1. **Decide what must never be sent.** Proprietary code, customer data,
   credentials, personal documents: if the relay seeing it would hurt,
   keep it out of the workspace entirely. Aegis blocks known secret files,
   but a clean workspace is the real control.
2. **Buy small.** Top up the minimum. Treat the entire balance as already
   lost; be pleasantly surprised if it isn't. Never let a reseller hold
   money you'd miss.
3. **Use a dedicated key.** One key for Aegis, used nowhere else, so
   rotation/revocation is painless and leaks are attributable.
4. **Check the endpoint.** Base URL must be HTTPS (Aegis enforces this).
   A relay asking you to use plain HTTP, disable TLS verification, or
   install a root certificate is asking to read your traffic twice — walk
   away.

## First session checklist

1. Run the offline demo (`--demo`) so you know what normal looks like.
2. Add the provider in Settings; set spend caps (tokens and/or USD) lower
   than you think you need.
3. Run the **canary probe**. Note the claimed model and the response
   `model` field. A mismatch means stop and ask questions. A match is
   weak evidence — a relay can fake both — but it catches lazy swapping.
4. First real task in **`plan` mode** in a throwaway or public-code
   workspace. Watch what it reads and whether answers match the model you
   paid for.
5. Reconcile billing: compare Aegis's token counts against the reseller's
   balance movement. Large discrepancies mean inflated usage or rates
   different from those quoted — pricing opacity is the norm, so verify
   early while amounts are small.
6. Only then move to `approve-writes`, and keep `full-auto` for disposable
   directories.

## Day-to-day rules

- **Never paste secrets into prompts**, and don't keep secret files in the
  workspace "just in case" — the denylist is a safety net, not a vault.
- **Read approval cards.** Especially shell commands: `run_shell` is not
  sandboxed, so an approved command runs as you. Look for reads outside
  the workspace, network calls, and anything touching `~/.ssh`, `~/.aws`,
  or credential stores.
- **Watch for injection.** Aegis flags instruction-like content in tool
  output and response URLs/ads. If the agent suddenly wants to fetch a
  URL, print a key, or ignore its rules, deny and investigate — that
  instruction came from somewhere.
- **Rotate the key** on a schedule and immediately after any anomaly:
  unexpected balance drops, model changes, injected content, or the
  reseller changing domains/ownership.
- **Review the audit log** after important tasks: what ran, what you
  approved, what the provider returned.
- **Wipe when done** with a key: `python -m aegis config wipe` (or the UI
  wipe) removes the local copy; also revoke at the reseller if they
  support it.

## Red flags — stop using the relay if you see

- Canary mismatch, or model quality/identity changing between sessions.
- Injected ads, links, or "verify your account/key" messages in responses.
- Billing that doesn't reconcile with token counts, or rates changing
  without notice.
- Requests to move to HTTP, install certificates, or send keys through a
  web form/chat.
- The agent being steered (via responses) toward reading secret files or
  contacting external services.

## The honest bottom line

A grey-market key trades money for trust. Aegis makes that trade safer —
confinement, denylists, redaction, caps, approvals, checkpoints, audit —
but the fundamental exposure remains: **the relay reads everything you
send it.** Use it for work you could show a stranger, keep balances small
and keys disposable, and use a first-party provider for anything
sensitive. See [SECURITY.md](../SECURITY.md) for the full threat model.
