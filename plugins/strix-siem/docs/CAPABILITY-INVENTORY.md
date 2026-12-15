# Existing capability inventory

What `@strixgov/siem-forwarder` already does, read from the package at
`packages/strixgov-siem-forwarder` in `Strixgov/strix-platform`
(HEAD `8108f54a`, read 2026-12-15). **1,030 lines in `src/`** (12 modules),
plus a CLI, two distribution trees, a proof monitor, an outside-reader kit,
and **17** test files — about 4,900 lines of `.mjs` in the package as a whole.

> *Corrected 2026-12-15 after independent audit. This read "roughly 4,277 lines
> across `src/`", which overstated `src/` about fourfold by counting the whole
> package — including every item the same sentence lists as "plus".*

| Area | Module | What it does |
|---|---|---|
| Event shape | `src/event.mjs` | The `strixgov` SIEM event, one per signed record |
| Dialects | `src/dialects.mjs` | Splunk HEC and CrowdStrike Falcon Next-Gen HEC |
| Normalisation | `src/ocsf-projection.mjs` | OCSF projection of a Strix record |
| Transport | `src/transport.mjs` | HTTPS with certificate pinning (`--pin-cert-sha256`) |
| Durability | `src/encrypted-outbox.mjs` | Encrypted outbox and retry |
| Authorisation | `src/recipient-authorization.mjs` | Destination bound to a signed recipient scope |
| Verification | `src/verify.mjs`, `src/reverify.mjs` | Re-verify an event out of its own file |
| Reconciliation | `src/delivery-health.mjs`, `src/expected-set-manifest.mjs` | What was sent vs what a receiver returned |
| Evidence | `src/specimen.mjs`, `specimens/` | Retained run specimens |
| Independent check | `reader/` | Outside-reader attestation kit |
| Distribution | `distribution/` | Splunkbase and CrowdStrike build + validate, and the gates |
| CLI | `bin/strix-siem-forward.mjs` | `forward`, `reverify`, `verify-delivery` |

**Test state, read by running the package's own declared test command:
105 tests, 105 pass, 0 fail**, as at the 2026-12-15 read of `8108f54a`.
The pasted brief said 89/89; that was the figure on 2026-10-12 and the suite
has grown since.

> *Superseded the same day: this work added tests to the package itself, and
> the forwarder's `main` now runs **113**. Any figure in these documents is the
> count at the stated revision, not a standing figure — check it against the
> revision you hold.*

## What is demonstrated, and how far

| Claim | State |
|---|---|
| Splunk HEC forward → index → read back → re-verify | **Real**, one Splunk Cloud trial stack, 3 records, 2026-10-09 |
| CrowdStrike HEC | Implemented, locally tested. No Falcon tenant has received anything |
| Independent customer acceptance | Not established |
| Standing production deployment | Not confirmed |
| Marketplace distribution | Not confirmed — and blocked by the open gates |

## Corrections to the brief this work started from

- Tests are **105/105**, not 89/89.
- The repository is **`Strixgov/strix-platform`**. It moved from the `Tarshann`
  user to the `Strixgov` org on 2026-12-08, which is why the old URL returned a
  permanent redirect. The redirect resolves; the repository is reachable.
- `f14e7daf54d13a4fc64bf5c5a3581e43d8dc4843` is real — it is the merge commit
  for PR #2620. All five cited PRs (#2561, #2572, #2575, #2593, #2620) are real
  and merged, verified against the GitHub API rather than from the brief.
