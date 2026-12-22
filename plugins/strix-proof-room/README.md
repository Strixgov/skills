# Strix Proof Room — Claude Code plugin

Render a Strix **Proof Room** manifest into a page that verifies itself in the
reader's browser, right from your Claude Code session. Each evidence record
travels inside the page as the exact signed bytes, its signature and the
**public** key; the browser runs the Ed25519 check with WebCrypto. The rendered
page makes **no network call to verify** — so it keeps working inside a
published Claude artifact, a CSP'd intranet page, or an offline mirror, where a
third-party verification script is blocked *silently*, with no error on the
page. The renderer shows proof; it never decides a verdict. No Strix account,
SDK, or API key.

It also ships `/strix-artifact`, a read-only scan that tells you — before you
publish — whether a page's proof will actually verify where it lands.

## Install

```
/plugin marketplace add Strixgov/skills
/plugin install strix-proof-room@strixgov
```

## Use — slash command

```
/strix-proof-room --example                      # render the bundled minimal example
/strix-proof-room room.json --out room.html      # render your own manifest to a file
/strix-proof-room --manifest room.json           # print HTML to stdout
/strix-proof-room room.json --bundle-dir ./b     # offline: read bundles from disk
/strix-artifact page.html                        # will this page's proof survive publishing?
/strix-govern-artifact page.html --out fixed.html   # scan, diagnose, apply, evidence — one pass
```

## Documenting verification is not performing it

Detectors are scoped to regions of a page, so prose, `<code>` samples and
`<script type="text/plain">` blocks are read as what they are: the page writing
*about* proof, not making any. A scan can now answer **this page makes no proof
claim** — which is an answer, not a clean bill of health, and it is kept out of
coverage rather than counted as governed.

Two deliberate exceptions, both one-way. The credential and private-key rules
read the whole page, because publishing publishes every byte and a key pasted
into a paragraph is just as leaked. And a visible uppercase verdict band still
counts as a proof claim, so a page asserting `VERIFIED` with nothing behind it stays
governable instead of being waved through. Lowercase wording such as "verified" in
prose is not a claim, and a claim with no check is blocked (`NO_CHECK_PRESENT`) rather
than read as governed.

## One sentence

> *Scan this artifact, diagnose its governance gaps, apply the appropriate Strix
> controls and provide independently verifiable evidence.*

`/strix-govern-artifact` answers exactly that. It scans, names the gaps, applies
the one control a page can carry — **the page carries its own proof** — re-scans,
and runs a browser tamper cycle for evidence.

The control is applied *surgically*. The remote verification script and the
`<strix-verify>` elements are replaced; every other byte of your page is left
alone. It is not a re-render, and it will not turn your page into our template.

Where there is no gap it says so and changes nothing. Where a gap cannot be
closed mechanically it names the gap and stops — it will never hand-edit a page
to make its own report look better. Every report ends with an `UNCHECKED` line.

## Use — CLI

The same renderer is a plain Node script (zero dependencies):

```
node bin/strix-proof-room <manifest.json> [--out room.html] [--title "..."]
node bin/strix-proof-room <manifest.json> --bundle-dir ./bundles   # no network
node bin/strix-proof-room <manifest.json> --no-bundles             # links only
node bin/strix-proof-room --example --out room.html
node scripts/artifact_scan.mjs page.html [--json]                  # read-only diagnosis
node scripts/govern_artifact.mjs page.html --out fixed.html        # the full pass
node scripts/upgrade_page.mjs page.html --out fixed.html           # apply the control only
```

Exit codes: `0` rendered · `1` invalid/unreadable manifest · `2` usage error.

## What's in the box

| Path | What it is |
|---|---|
| `commands/strix-proof-room.md` | The `/strix-proof-room` slash command. |
| `bin/strix-proof-room` | Node CLI: manifest JSON → standalone HTML page. |
| `lib/drop-adapter.mjs` | Verbatim MIT `@strixgov/proof-fabric-drop-adapter`, **vendored here — it is not published on npm, so there is nothing to install**. Renders proof, never determines it. |
| `examples/proof-room-minimal.json` | A complete, valid minimal manifest (record 5686). |

## Manifest contract (what makes a room renderable)

A room manifest is a small JSON object. The renderer enforces the same
binding rules the Strix Console enforces before it will publish a room:

- `proofRoomVersion: "1.0"`, a slug `roomId` and `recipientScope`.
- `status: "ACTIVE"` and a future `expiresAt` (a room is bounded; an expired or
  revoked room renders a closed notice, and the records stay verifiable).
- `evidenceReferences[]` — each `{ sourceType, sourceId, verificationUrl }`,
  where `verificationUrl` is an `https://www.strixgov.com/...` URL.
- `claims[]` — each `{ claimId, status, sourceEvidenceIds[] }`:
  - `PROVEN` must bind **≥1** declared evidence id;
  - `ROADMAP` must carry **zero** evidence (it is never rendered as live);
  - every referenced evidence id must appear in `evidenceReferences`.
- `analyticsPolicy: { consentRequired: true, rawPiiAllowed: false }`.

See `examples/proof-room-minimal.json` for a working starting point.

## Privacy and data

- **Sent:** when a page cites a Strix record, the plugin requests that record's
  public proof from the canonical Strix hosts. The request contains the record id.
  Your page is read and rewritten locally and is not uploaded.
- **Stored:** nothing outside the files you ask it to write.
- There is no analytics or telemetry, and no account is needed.
- **Your readers:** a rewritten page checks the embedded records in the reader's
  browser. Its links to Strix contact `www.strixgov.com` only when followed.

Privacy policy: <https://www.strixgov.com/privacy>. Questions: <hello@strixgov.com>.

## Scope

This plugin **renders** a manifest locally. Publishing a governed, signed Proof
Room — a `manifestHash` content-address plus a signed `decision_evidence`
receipt bound to the publish — is a separate, authenticated step on the Strix
Console (Proof Fabric). To verify any one record independently, use the
`strix-verifier` plugin or `npx @strixgov/verifier@latest <evidenceId>`.

The bundled adapter is a verbatim copy of `@strixgov/proof-fabric-drop-adapter`
— never a re-implementation. **That package is not published on npm and is not
in the public `Strixgov/strix` mirror** (both checked 2026-12-15), so
`lib/drop-adapter.mjs` in this plugin is the public copy. It carries the MIT
licence of this repository; read the file itself rather than looking for a
package to install.

## How it joins the lifecycle

`/strix-artifact` is the detail view. The rollup lives in **strix-personal**:
`/strix-scan` and `/strix-status` now place published pages on the same
`DETECTED → … → VERIFIED` lifecycle as call sites, because a page is an action
point too — it makes a claim to a reader, and the ungoverned form is a claim
with no check that can run where it lands.

A page sits at `wrappable` while its check cannot run, and at `wrapped` once it
carries one. The static ceiling is `wrapped`, as everywhere else: reaching
`tested` needs a recorded tamper run in which the page's own check *rejected*
altered bytes.

Both scanners execute one shared rule table, `rules/artifact-claim-rules.json`.
strix-personal vendors a copy; `tests/test_rules_parity.mjs` fails the build if
the copies drift or if the Node and Python implementations disagree on a page.
