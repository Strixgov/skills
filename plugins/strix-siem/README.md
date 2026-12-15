# strix-siem

Drive the Strix SIEM forwarder from Claude. Inspect the release gates, choose
signed evidence, rehearse a delivery locally, and reconcile what a receiver
actually indexed.

> **Operator and authorized design-partner preview.** This plugin drives a
> separately provisioned `@strixgov/siem-forwarder`. That package is private
> and UNLICENSED: it is **not bundled here, not published on npm, and not in
> the public `Strixgov/strix` mirror** (all three observed 2026-12-15). Without
> an authorized installation every command refuses. If you need one, write to
> hello@strixgov.com naming the SIEM you intend to forward to.

**This plugin carries no SIEM transport, no event schema, no signer and no
verifier.** `@strixgov/siem-forwarder` already has all four. The plugin finds
your installation and calls it. Without one it exits 4 and explains why.

## Install

```
/plugin marketplace add Strixgov/skills
/plugin install strix-siem@strixgov
```

Point it at an authorized forwarder checkout once:

```
export STRIX_SIEM_FORWARDER_HOME=/path/to/packages/strixgov-siem-forwarder
```

There is no `npm install` for it, by design — see the banner above.

## Commands

| Command | What it does |
|---|---|
| `/siem-preflight` | find the forwarder, run its tests, report open gates and what is permitted |
| `/siem-gates` | the full gate table and the standing claim ceiling |
| `/siem-select` | show what is in the records you are about to forward — transmits nothing |
| `/siem-dryrun` | preview records as SIEM events — the inert form runs with nothing configured and contacts no destination |
| `/siem-forward` | forward to a real destination; refuses while a legal gate or the owner hold is open |
| `/siem-reconcile` | read back what the receiver indexed and compare it record by record |
| `/siem-health` | summarize matched / missing / mismatched / accepted-but-unchecked across reports — offline |

## What it refuses, and why that is the point

Eleven of the forwarder's fourteen common release gates are open, including the
licence decision (C7, Owner + Counsel) and the owner's Clause 1 hold (C14). The
preflight derives its answer from those gates rather than from a hardcoded
list, so:

- `forwardToRealDestination: REFUSED` while either is open;
- `redistributeTheForwarder: REFUSED` while the licence is undecided;
- `GATED_BY_OPERATOR` once they close — a person decides, never a session.

Local inspection, dry runs and re-verification stay available throughout. An
open gate stops transmission; it is not a lockout.

## Four facts this plugin keeps apart

**Accepted** (the collector returned 200) · **indexed** (a search returns it) ·
**verified** (the signature checks out of the receiver's own copy) ·
**executed** (something happened in the world).

A Strix event proves a signed authorization record. It does not prove the
authorized thing ran.

## What is actually established

One Splunk Cloud trial stack received three real signed records over HEC with
certificate pinning, indexed them, returned them on search, and all three
re-verified. 2026-10-09. CrowdStrike is implemented and locally tested; no
Falcon tenant has received anything. No independent customer acceptance. No
confirmed standing production deployment.

## Tests

```
node tests/test_preflight.mjs    # gate-derived refusals, credential redaction
node tests/test_commands.mjs     # command files against the real script and CLI
```

Run them separately. They are standalone scripts, so `node --test` would report
two files and hide the assertion count.

`test_commands.mjs` needs a real `@strixgov/siem-forwarder` installation —
it checks the command files against the actual script and CLI. Without one it
**exits 3** (skipped), not 0: a skip that exits 0 is indistinguishable from a
pass to anything reading an exit code. Point at a checkout with
`STRIX_SIEM_FORWARDER_HOME`, or set `STRIX_SIEM_ALLOW_SKIP=1` if your caller
should treat a skip as success. Exit 1 still means a real failure.

## Documents

`docs/` — capability inventory, reuse matrix, ADR-001, packaging and licensing,
gate report, verification results, and the remaining blockers (generated from
the forwarder's gates file by `scripts/regen_blockers.sh`).
