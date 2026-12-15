---
description: Summarize what a receiver actually holds against what was sent — matched, missing, mismatched, or accepted but never independently checked.
argument-hint: "--report <forward-report.json> [--readback <readback.json>] [--out health.json]"
---

Offline. Reads files the forward and readback already wrote; contacts nothing.

```bash
FWD="$(node "${CLAUDE_PLUGIN_ROOT}/scripts/siem_preflight.mjs" --print-dir)" || { echo "forwarder not found"; exit 4; }
node "$FWD/bin/strix-siem-forward.mjs" health $ARGUMENTS
```

A readback artifact comes from `/siem-reconcile` run with `--out`. Without one,
health can only report that the collector accepted the bytes — which is the
answer it will give, and it is not a pass.

> **Requires a forwarder that implements `health` and a `verify-delivery` that
> honours `--out`.** Both landed together; an older installation will refuse the
> subcommand (and an older `verify-delivery` silently writes nothing, leaving
> you with no readback to hand back here). `/siem-preflight` prints the
> installation's version — check it before relying on this command.

Report the four states separately. They are different facts with different
remedies, and averaging them is the thing this command exists to prevent:

| State | What it means |
|---|---|
| `MATCHED_AND_VERIFIED` | the receiver returned it and its signature still verifies out of the receiver's own copy |
| `ACCEPTED_NOT_INDEPENDENTLY_VERIFIED` | the collector took the bytes and **nobody has checked the SIEM holds them** |
| `NOT_FOUND` | sent, and the receiver does not have it |
| `MISMATCH` | the receiver has something, and it is **not what was sent** |

Exit codes carry the same distinction: `0` all matched, `3` incomplete,
`6` a stored copy differs. Read the code, not just the summary line.

## What a health report does not say

Its scope is `DECLARED_EXPECTED_SET_ONLY`. It describes the events named in
the reports you handed it. It is **not** evidence that the source issued
nothing else, and **not** evidence that anything executed — the artifact
carries `sourceIssuanceComplete: false`, `consequenceObserved: false` and
`executionCovenantComplete: false`, and you should say so when quoting it.

A tenant cannot be supplied. It is read from the `tenantId` the reports carry,
and the command refuses if the reports disagree. If you are tempted to reach for
a `--tenant` flag, there isn't one, by design.

**But read that precisely.** `health` is an offline reader of files you hand it.
It loads no JWKS and checks no signature of its own, so the tenant it prints is
the tenant *those files assert* — it is not an attested fact, and someone who
can edit the report can change it. Signature verification happens on the forward
and reverify paths, against the record itself. The guarantee here is narrower:
the reports you supplied agree with each other. Do not quote a health report's
tenant as proof of origin.
