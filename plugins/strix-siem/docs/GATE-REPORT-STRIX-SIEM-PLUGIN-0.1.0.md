# Gate report — `strix-siem` plugin 0.1.0

**Subject:** the Claude plugin that drives `@strixgov/siem-forwarder`.
**Not the subject:** the forwarder itself, which carries its own gates in
`distribution/release-gates.json` and is unchanged by this work.

**Verdict: PASS for drive-an-existing-install scope. BLOCKED for anything that
forwards to a real destination, redistributes the forwarder, or makes a public
claim about the SIEM integration.**

---

### Gate D — Design / Architectural Coherence · **PASS**

One decision, recorded in ADR-001: drive, do not bundle. It follows from C7
(the package is private and UNLICENSED) rather than from preference. The three
rejected alternatives — vendoring, reimplementing, a hosted push endpoint — are
recorded with the reason each fails.

The plugin adds discovery, a gate-derived refusal, and operator commands. It
adds no transport, schema, signer or verifier. The reuse matrix is the record;
`tests/test_commands.mjs` holds the boundary mechanically.

### Gate E — Enforcement / Integrity · **PASS at plugin scope**

The enforceable claim is narrow and it is tested: **an open legal gate or the
owner's hold refuses a forward, and no gate state makes a forward automatic.**

Five preflight tests, each mutation-checked:
an open licence gate refuses redistribution *and* forwarding; an owner hold
refuses forwarding on its own; with every gate met the answer is
`GATED_BY_OPERATOR`, never `yes`; local inspection stays available, because an
open gate is a refusal to transmit, not a lockout; a credential **value** never
reaches the output while its **name** does.

What this does not enforce: the plugin cannot stop a person running the
forwarder's CLI directly. It is a governed front door, not a seal on the
binary. Said plainly because the opposite is the easy thing to imply.

### Gate F — Integration / Embodiment · **PASS**

The preflight locates a real forwarder, reads its real gates, and runs the
package's **own declared test command** — 105/105 observed, not asserted. Each
command invokes a subcommand the forwarder's CLI documents, checked by test.

Observed end to end on 2026-12-15: the shipped inert-preview block fetched
evidence 5686, 69190 and 69191 from production, verified each, and projected
three events, contacting no destination. Those are the same three records as
the Splunk Cloud specimen.

Host compatibility is split rather than averaged: Claude Code and Claude
Desktop yes; browser artifacts **no**, permanently, because a page cannot hold
a HEC token or pin a certificate.

### Gate G — Reliability / Failure Modes · **PASS**

| Condition | Behaviour |
|---|---|
| forwarder absent | exit 4, names the two ways to point at one, prints the 12 paths it searched (no path is *inferred* or guessed at, but the search list is shown — the earlier wording "prints no path" was wrong, corrected 2026-12-15) |
| gates file absent | gates report empty; refusals stay in force, not relaxed |
| forwarder tests fail | reported as the forwarder's own result, never translated |
| credentials unset | reported as unset by name; no provisioning is offered |
| unknown flag | ignored by the script — so flag checking is done against the parsed source, not an exit code |
| tenant scope unset | `dryRunWritingArtifacts: REFUSED_UNCONFIGURED`, naming the variable |
| destination unresolvable | refused by name — recipient authorization cannot run |

**A second finding, found by running the plugin end to end rather than by
reading it.** The shipped `/siem-dryrun` passed `--out` and `--report`, and the
forwarder refused it: it counts a written file as a disclosure and requires the
tenant scope frozen first, then the recipient authorized against a resolvable
destination. So the command failed on first use for every user, and the
preflight's `dryRun: true` — derived from gates alone — had just told them it
would not. `permitted` now reports `inertPreview` and `dryRunWritingArtifacts`
separately, gated on configuration as well as on gates, and the command leads
with the inert form, which runs with nothing configured.

The last row is a finding about the plugin's own tests, kept because it was
nearly a vacuous pass: the first version of the flag test checked an exit code
the script never returns non-zero for, so it would have approved any string.

### Gate H — Observability / Proof · **PASS, with the ceiling restated**

The skill holds four facts apart — accepted, indexed, verified, executed — and
states what a Strix event proves: a signed authorization record, and not that
the authorized thing ran.

The blockers document is **generated** from the forwarder's gates file rather
than transcribed, so a closed gate cannot leave a stale claim behind here.

The standing ceiling is unchanged and unraised by this plugin: *locally
demonstrated SIEM-compatible transport of independently re-verifiable Strix
signed evidence, plus one bounded real Splunk Cloud trial stack.*

### Gate J — Specialized Crypto Gate · **INHERITED, now named per assertion**

This plugin performs no cryptography. Gate J is inherited from the forwarder's
suite — but the mapping below is now to specific **assertions**, not filenames,
and **no adversarial case is unowned**.

| Case | Owning assertions in `@strixgov/siem-forwarder` |
|---|---|
| destination substitution | `recipient-authorization`: *different destination fails closed* · *signed exact body and TLS certificate binding authorizes* · *altered outbound bytes refuse* · *unsigned connection identity refuses* · *legacy policy cannot authorize connection-bound export* |
| recipient revocation | `recipient-revocation`: *signed revocation list blocks an otherwise valid recipient policy* |
| tenant mismatch | `e2e-cli`: *missing tenant scope refuses outbound export before artifact creation* · *wrong signed tenant refuses before sending or writing local export* · `recipient-authorization`: *wrong tenant fails closed* · `p2-projection-health`: *health alerts on cross-tenant or undeclared event* · `proof-monitor-offline`: *wrong tenant or capability cannot be reported as verified* |
| certificate mismatch | `pinning` (5) incl. *a different pin is refused, never retried, and nothing is sent* · `e2e-cli`: *signed wrong TLS certificate fingerprint refuses before receiver observes application bytes* |
| tampering | `evidence`: *editing the signed bytes is detected* · *editing a display field inside the SIEM is detected even though the signature still holds* · *widening the claim ceiling inside the SIEM is detected even with a valid signature* · `e2e-cli`: *a stored copy altered inside the SIEM is reported as MISMATCH* · `reader-capture-verifier`: *refuses 6 semantic mutations* |
| **replay / duplicate** | `encrypted-outbox`: *…refuses duplicates* · `recipient-authorization`: *duplicate evidence ids fail closed* · `expected-set-manifest`: *tamper, wrong tenant, duplicate and expiry refuse* · `p2-projection-health`: *health never silently accepts duplicate event observations* |
| **missing credentials** | `transport`: *an absent credential refuses before anything is sent, on both dialects* · *the missing-credential guard runs before every other transport check* — **added 2026-12-15**, see below |
| delivery failure / retry | `transport`: *wrong token is REJECTED and not retried* · *503 then success: bounded retry delivers on attempt 3* · *retries are capped* · *a timeout is UNKNOWN, not FAILED* · *connection refused is FAILED* |
| incomplete receiver readback | `e2e-cli`: *an event the SIEM never stored is NOT_FOUND, not a pass* · `expected-set-manifest`: *signed declared expected set verifies but does not claim complete issuance* · `p2-projection-health`: *observed set is not source completeness* |

#### Two corrections to the previous version of this section

**Replay/duplicate suppression was never uncovered.** The earlier claim came
from a grep using `replay\|duplicate` under `grep -E`, where `\|` is a literal
pipe rather than alternation — a false zero. A companion `revok` pattern could
never have matched `revocation`, which has no `k`. Both cases were covered all
along; the audit instrument was broken, not the suite. This is the same
wrong-unit class the earlier filename-level mapping already illustrated once.

**Missing credentials was a real gap, and is now closed.** `postHec`'s first
statement refuses an absent token before the headers are built, and nothing
exercised it — one reorder from an unauthenticated POST reaching a customer's
SIEM. Two assertions now cover it, mutation-checked so they discriminate:
deleting the guard fails both, *moving* it below the header build fails only
the ordering test, and weakening it to `undefined`-only fails only the
nothing-sent test. The load-bearing assertion is that the receiver observed
**zero requests** — a refusal that still touches the destination has already
failed. Suite 105 → 107.

#### What is still inherited, and what still settles it

The assertions above live in the forwarder and were written by the same party
that wrote the code. **Gate J is not closed by this**, and no amount of
self-authored testing closes it. **C5 — the independent security review —
remains the gate that settles it.** What changed is that the inheritance now
names assertions instead of filenames, and no case is unowned.

The forwarder's `siem-forwarder.yml` carries **no paths filter** — its own
comment cites the CI-GUARANTEE-1 failure class — so every assertion above is a
standing CI guarantee rather than a local pass.

## Standing refusals

- No forward to a real destination from this session, on any gate state.
- No sandbox credential provisioned to make a demonstration work.
- No HEC token accepted in conversation or echoed back.
- No forwarder source vendored, published, or added as a dependency.
- No claim beyond the forwarder's own ceiling.
