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
| forwarder absent | exit 4, names the two ways to point at one, prints no path |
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

### Gate J — Specialized Crypto Gate · **NOT APPLICABLE to this plugin; INHERITED from the forwarder**

This plugin performs no cryptography. The brief's adversarial list maps onto
the forwarder's existing suite, by file and subject:

| Case | Where it lives |
|---|---|
| destination substitution | `recipient-authorization.test.mjs` (15) |
| recipient revocation | `recipient-revocation.test.mjs` (1) |
| certificate mismatch | `pinning.test.mjs` (5) |
| tampering | `evidence.test.mjs` (18) |
| delivery failure / retry | `transport.test.mjs` (12), `encrypted-outbox.test.mjs` (2) |
| incomplete receiver readback | `expected-set-manifest.test.mjs` (2), `p2-projection-health.test.mjs` (6) |
| end-to-end CLI | `e2e-cli.test.mjs` (10) |

**This mapping is by file name and subject. It is not an audited line-by-line
correspondence**, and two of the brief's cases — replay/duplicate suppression
and missing-credential handling — have no file that obviously owns them. Gate J
is therefore **inherited, not independently re-established here**, and C5 (the
independent security review) remains the gate that would settle it.

---

## Standing refusals

- No forward to a real destination from this session, on any gate state.
- No sandbox credential provisioned to make a demonstration work.
- No HEC token accepted in conversation or echoed back.
- No forwarder source vendored, published, or added as a dependency.
- No claim beyond the forwarder's own ceiling.
