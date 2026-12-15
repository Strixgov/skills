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
| `@strixgov/proof-fabric-drop-adapter` | **absent** (404) | **absent** (404, both plausible names; README mentions it zero times) | strix-proof-room — **vendored verbatim**, so no functional gap, but the README cited it as published |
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
| strix-personal 0.2.4 | public, self-contained | vendored Python scanner; `npx @strixgov/verifier` published | needs `python3` — now declared | general |
| strix-governance 0.2.12 | public; the **repository root is the plugin** — its manifest and `skills/` live there, so `{source: github, repo: Strixgov/skills}` is correct | none unobtainable | **needs `python3`** too | general |
| strix-verifier 1.25.0 | public, self-contained | pins `@strixgov/verifier` 1.25.0 — **matches npm exactly** | node | general |
| strix-proof-room 0.1.0 | public, self-contained | DROP adapter **vendored verbatim** — absent from npm and the mirror; README corrected | node | general |
| strix-siem 0.1.0 | public | **forwarder unobtainable** — corrected by this change | node; **not browser Claude** | operator / authorized design-partner preview |

### Findings carried forward — all resolved 2026-12-15

Investigating them to fix them changed two of the four. Both are recorded as
they turned out, not as they were filed.

**1. No entry declared host requirements — FIXED.** Every marketplace entry now
states them, measured by grepping each plugin for the interpreters it actually
invokes rather than assumed: Node.js 18+ throughout (the floor already declared
in the tree), plus `python3` for `strix-personal` **and `strix-governance`** —
the latter was missed in the original filing; its root `skills/` call `python3`
13 times. The classifier throws on an unlisted plugin, so a sixth entry cannot
be added without declaring its requirements.

**2. `strix-governance`'s `source` shape — NOT A DEFECT. Withdrawn.** The filing
asked whether the whole-repository source was intentional. It is: there is no
`plugins/strix-governance/` because *the repository root is the plugin* — the
root `.claude-plugin/plugin.json` names `strix-governance` 0.2.12 and the root
`skills/` holds its five skills. `{source: github, repo: Strixgov/skills}`
resolves exactly that. Repo-as-plugin and subdirectory-as-plugin are both valid
layouts and this marketplace uses each correctly.

Restructuring it was considered and rejected: moving it under `plugins/` would
relocate the root manifest and `skills/` of an already-published plugin, and no
Claude plugin host was available here to test that existing installs survive.
A cosmetic consistency gain is not worth that risk. **The finding is withdrawn
rather than fixed, because there was nothing wrong.**

**3. `strix-proof-room` cited an unresolvable package — FIXED, and it was worse
than filed.** The README called the adapter "MIT-**published**" and named
`https://github.com/Strixgov/strix` as its source. Checked 2026-12-15:
`@strixgov/proof-fabric-drop-adapter` is **404 on npm** *and* **404 in that
mirror** under both plausible package names, while a known-present package
returns 200 at the identical path shape, and the mirror's README names it zero
times. So the citation was wrong twice — not published, and not at the source it
named. The README now says the vendored `lib/drop-adapter.mjs` *is* the public
copy, carries this repository's MIT licence, and that there is nothing to
install.

**4. The stale `Tarshann/` URL — FIXED, and sharper than filed.** It was filed as
a cosmetic org rename. It is not: `_TOOL_INFORMATION_URI` is emitted as SARIF
`run.tool.driver.informationUri` **and** as the base of every rule's `helpUri`,
so GitHub code scanning and IDEs follow it. The repository is not publicly
readable under *either* org name (raw returned 404 for `Strixgov/` and
`Tarshann/` alike while a public control returned 200), so every one of those
links was a dead end for anyone outside Strix — and flipping the org would have
kept it one. It now points at `https://www.strixgov.com`: public (verified 200),
stable across the 2026-12-08 rename, and what the package's own PyPI metadata
lists as its Homepage.

Two caveats carried with that fix. It is a **local edit to a vendored file**,
marked as such in a comment, and the real fix belongs upstream in
`solo-builder-core`; a future re-vendor must re-apply it. And the `#capability-…`
fragment in `helpUri` has no matching anchor at the new base — it had none at the
old one either, so this is unchanged, not introduced. Verified by generating real
SARIF: both URIs public, zero `Tarshann` references in the output.

### A fifth instance, deliberately NOT fixed

Fixing finding 4 surfaced the same stale-`Tarshann/` reference in
`plugins/strix-verifier/vendor/strixgov-verifier/src/device-attestation.mjs`.
It stays.

That tree is a **verbatim copy of the MIT-published `@strixgov/verifier@1.25.0`**,
which the plugin's README states as a property and which anyone can check. The
published 1.25.0 tarball carries the identical comment on the identical line —
verified by `npm pack` and comparing. Editing the copy to tidy a code comment
that is emitted nowhere, read by nothing, and linked from no artifact would
break a genuine checkable claim in order to fix nothing. The fix belongs in the
upstream package and arrives here on the next vendor bump.

The distinction from finding 4 is worth keeping: that one was an **emitted URI**
that external SARIF consumers follow into an unreadable repository. This one is
a comment. Same stale string, different consequence, different answer.

## What this specimen does NOT do

It moves no release gate, changes no licence, grants no operational
authorization, provisions no credential, and downloads no restricted
implementation. The SIEM claim ceiling is unchanged and still the forwarder's
own: *locally demonstrated SIEM-compatible transport of independently
re-verifiable Strix signed evidence, plus one bounded real Splunk Cloud trial
stack. Events prove a signed authorization record only.*
