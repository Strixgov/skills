# Owner-reviewable release candidate — `strix-siem` 0.1.0

## What you are approving, in one line

A Claude plugin that **drives** the SIEM forwarder you already have, refuses to
forward while your Clause 1 hold stands, and carries none of the forwarder's
code.

## What it changes about the forwarder

**CORRECTED 2026-12-15 — the original text here was materially false and is
kept below so the correction is visible.** It read: *"No file in it was edited
by this work, with one exception recorded in full: a symlink…"*. That was true
when written and stopped being true the same day.

`@strixgov/siem-forwarder` stays private and UNLICENSED — that part holds, and
no licence, gate or claim changed. But the work **did edit the package**:

| Merged to the forwarder's `main` | Lines |
|---|---|
| `test/transport.test.mjs` | +54 |
| `scripts/local-rehearsal.mjs` | +189 / −30 |
| `test/local-rehearsal.test.mjs` | +90 |

and two further commits, stranded off `main` at the time of writing, add
`src/index.mjs` (+1 export) and `bin/strix-siem-forward.mjs` (+95). Four commits
in total, authored 2026-12-15.

None changes runtime behaviour of an existing path and none touches the licence,
but an owner reading "nothing was edited" would have been misled about a package
whose licence gate is open and theirs to decide. The symlink
(`node_modules/@strixgov/verifier`) is also real, gitignored, and never
committed.

## What it changes about the claims

Nothing. The ceiling is still the forwarder's own, quoted rather than restated.
The blockers document is generated from your gates file, so it cannot carry a
stale claim forward.

## Decisions that are yours, not this plugin's

| Decision | Gate | Effect if you move it |
|---|---|---|
| licence for distributed artifacts | C7 | unblocks redistribution; the plugin's answer changes with no edit |
| release the Clause 1 hold | C14 | `forwardToRealDestination` becomes `GATED_BY_OPERATOR` — still a person's call, every time |
| independent security review | C5 | the only thing that settles Gate J, which is inherited here, not re-established |

## Review surface

| Read this | For |
|---|---|
| `docs/ADR-001-drive-not-bundle.md` | why drive and not bundle, and what was rejected |
| `docs/PACKAGING-AND-LICENSING.md` | how C7 is resolved without touching C7 |
| `docs/GATE-REPORT-…0.1.0.md` | D/E/F/G/H/J, with Gate J marked inherited |
| `docs/VERIFICATION-RESULTS.md` | real output, including the mutation checks |
| `scripts/siem_preflight.mjs` | the ~300 lines that derive every refusal |
| `commands/siem-forward.md` | the refusal text a user will actually meet |

Three findings worth a minute of your time, all in the verification document:
the brief's 89/89 is now 105/105; the repository moved to the `Strixgov` org on
2026-12-08, which is why its URL redirected; and a flag test in this plugin
could not fail until it was rewritten, which is recorded rather than quietly
fixed.

## Not done

- Not installed into a Claude host and exercised by a person.
- No forward performed. No CrowdStrike tenant contacted, here or ever.
- Not published. Publishing this plugin is a separate decision and does not
  publish the forwarder.
