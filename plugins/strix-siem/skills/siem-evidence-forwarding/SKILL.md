---
name: siem-evidence-forwarding
description: How to move signed Strix evidence into a SIEM without overstating what arrived. Use when someone asks to forward evidence to Splunk or CrowdStrike, to check whether a SIEM integration exists, or to describe what the Strix SIEM capability proves.
---

# Forwarding Strix evidence to a SIEM

## The forwarder already exists. Do not build another one.

`@strixgov/siem-forwarder` is a real package in the Strix platform repository
at `packages/strixgov-siem-forwarder`. It has a Splunk dialect, a CrowdStrike
dialect, an OCSF projection, an encrypted outbox, certificate pinning, a
recipient-authorization model, a delivery-health report, an outside-reader
attestation kit, and its own test suite.

This plugin drives that package. It carries no transport, no event schema, no
signer and no verifier of its own. If the forwarder is not installed, the
honest answer is "the forwarder is not here", not a second implementation.

## What is actually established

One real Splunk Cloud trial stack received three real signed Strix records
over HEC with certificate pinning, indexed them, returned them on search, and
all three re-verified out of the receiver's own copy. That happened on
2026-10-09 and the specimen is retained in the package.

Everything else is weaker than it sounds:

- CrowdStrike is implemented and locally tested. No Falcon tenant has
  received anything.
- No independent customer has accepted the integration.
- No standing production deployment is confirmed.
- The package is private and UNLICENSED, so it may not be redistributed.
- Eleven of fourteen common release gates are open, including the licence
  decision and the owner's hold.

The standing claim ceiling, which is the strongest permitted statement:
*locally demonstrated SIEM-compatible transport of independently
re-verifiable Strix signed evidence, plus one bounded real Splunk Cloud trial
stack. Events prove a signed authorization record only.*

## Four facts that are not the same fact

Collapsing these is the main way a SIEM claim goes wrong.

1. **Accepted** — the collector returned 200. The bytes left.
2. **Indexed** — the receiver stored it and a search returns it.
3. **Verified** — the signature still checks out of the receiver's own copy.
4. **Executed** — something happened in the world.

A Strix event proves that an authorization was signed. It does not prove the
authorized thing ran. `SIGNED_EVIDENCE_V1_RECORD_ONLY` is in the event for
that reason; leave it there and quote it.

## What a SIEM copy is worth

It is searchable, not authoritative. The value is the pointer: every row
carries the evidence hash and id, so an analyst who finds something in the
index can re-verify it against the signed chain with
`npx @strixgov/verifier@latest <id>` and never has to trust the SIEM's copy.
That is the sentence to use. "Tamper-proof audit trail in your SIEM" is not.

## Before any forward

- Check the gates (`/siem-preflight`). An open legal gate or an owner hold
  refuses the forward. That refusal is the control working.
- Look at what is in the records (`/siem-select`). Evidence metadata can
  carry the original request payload. For a healthcare tenant that is a PHI
  path into a searchable index, and it has to be named before the forward,
  not after.
- Rehearse (`/siem-dryrun`). Then reconcile (`/siem-reconcile`). Never report
  a forward as delivered on the strength of the send alone.

## Never

- Provision a sandbox credential to make a demo work.
- Accept a HEC token in conversation, or echo one back.
- Forward on your own initiative because the gates happen to be clear.
- Describe a dry run, a local rehearsal, or a trial stack as production.
