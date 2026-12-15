# CDR-1 — marketplace distribution reconciliation

**Specimen 1 · the public marketplace merge at `947fca89`** (2026-12-15T17:08:58Z,
PR #3, `Strixgov/skills` → `main`).

`Strixgov/skills` is public and is what `/plugin marketplace add Strixgov/skills`
resolves to. Merging to `main` is therefore a distribution event, not only a code
merge: `strix-siem` became installable by anyone running `/plugin marketplace
update` at that moment.

CDR-1 is the practice of checking, after such a merge, that four things agree:
what is publicly distributed, whether its dependencies are obtainable, which
hosts it runs on, and how operationally ready it is. The merge above is the first
specimen because it was the first entry where they did not.

## The discrepancy this specimen records

`strix-siem` shipped to a public marketplace while its only dependency was
obtainable by nobody outside Strix. The plugin was honest at every point — it
refuses without a forwarder and says what it does not ship — but the listing
implied general availability, and the refusal said "not found", which reads as
*you forgot to install it* rather than *this cannot be installed*.

Nothing about the forwarder's gates, licence or claim ceiling changed, then or
now. What changed is what the marketplace says about itself.

## Dependency availability, measured 2026-12-15

| Package | npm | public `Strixgov/strix` mirror | Needed by |
|---|---|---|---|
| `@strixgov/siem-forwarder` | **absent** (404) | **absent** (404) | strix-siem |
| `@strixgov/verifier` | 1.25.0 | present | strix-verifier (pins 1.25.0 — agrees), strix-personal, strix-proof-room, strix-siem |
| `@strixgov/tool-gateway` | 0.5.3 | present | strix-verifier |
| `@strixgov/mcp-proxy` | 0.3.2 | present | — |
| `@strixgov/proof-fabric-drop-adapter` | **absent** | not checked | strix-proof-room — but **vendored verbatim**, so not a gap |
| `solo-builder-core` | absent from npm (it is a PyPI package) | — | strix-personal — but **vendored**, and its helper says so explicitly |

The mirror result is an observation with a control, not an inference: three
packages return 200 at the identical `raw.githubusercontent.com/Strixgov/strix/
main/packages/<name>/package.json` path shape while `strixgov-siem-forwarder`
returns 404, and the mirror's own README lists 23 packages and mentions SIEM
zero times. The GitHub *API* path was refused to the auditing session (403, a
restriction on the session rather than an answer about the repository), which is
why the raw path and the control were used instead.

## The other four entries

Audited for the same four axes. **No entry besides strix-siem has an
unobtainable dependency.**

| Plugin | Distribution | Dependencies | Host | Readiness |
|---|---|---|---|---|
| strix-personal 0.2.4 | public, self-contained | vendored Python scanner; `npx @strixgov/verifier` published | **needs `python3`** — undeclared | general |
| strix-governance 0.2.12 | public, but `source` is the **whole repository** (`{source: github, repo: Strixgov/skills}`), not a subdirectory like its siblings | none unobtainable | node | general |
| strix-verifier 1.25.0 | public, self-contained | pins `@strixgov/verifier` 1.25.0 — **matches npm exactly** | node | general |
| strix-proof-room 0.1.0 | public, self-contained | DROP adapter **vendored verbatim**, README says so | node | general |
| strix-siem 0.1.0 | public | **forwarder unobtainable** — corrected by this change | node; **not browser Claude** | operator / authorized design-partner preview |

### Findings carried forward, not fixed here

Each is real, none is a correctness defect, and none is in scope for a bounded
distribution correction:

1. **No entry declares host requirements.** `strix-personal` needs `python3`;
   every entry needs `node`. A reader cannot tell from the listing.
2. **`strix-governance` has a different `source` shape** from its four siblings —
   the whole repository rather than a subdirectory. Whether that is intentional
   is an owner question.
3. **`strix-proof-room`'s README cites `@strixgov/proof-fabric-drop-adapter`**, a
   package name that does not resolve on npm. The code is vendored so nothing
   breaks, but a reader may try to install it.
4. **A stale `github.com/Tarshann/solo-builder-core` URL** sits in
   `strix-personal/scripts/_vendor/action_scanner.py` as the SARIF tool
   information URI. It redirects; it is the pre-2026-12-08 org name.

## What this specimen does NOT do

It moves no release gate, changes no licence, grants no operational
authorization, provisions no credential, and downloads no restricted
implementation. The SIEM claim ceiling is unchanged and still the forwarder's
own: *locally demonstrated SIEM-compatible transport of independently
re-verifiable Strix signed evidence, plus one bounded real Splunk Cloud trial
stack. Events prove a signed authorization record only.*
