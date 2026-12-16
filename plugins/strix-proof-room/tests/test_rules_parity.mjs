#!/usr/bin/env node
/**
 * The Node scanner and strix-personal's Python scanner must agree on what
 * "unsound" means. They execute the same rule table; this fails the build if
 * the vendored copy drifts, or if the two implementations disagree on a page.
 *
 * Run: node tests/test_rules_parity.mjs
 */
import { execFileSync } from "node:child_process";
import { readFileSync, existsSync, writeFileSync, mkdtempSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { findings } from "../scripts/artifact_scan.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const CANON = join(HERE, "..", "rules", "artifact-claim-rules.json");
const VENDORED = join(HERE, "..", "..", "strix-personal", "scripts", "_artifact", "artifact-claim-rules.json");
const PYSCAN = join(HERE, "..", "..", "strix-personal", "scripts", "_artifact");

let pass = 0, fail = 0;
const ok = (c, m) => { if (c) pass++; else { fail++; console.error("FAIL: " + m); } };
const sha = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");

// strix-personal may simply not be installed beside this plugin — a standalone
// install of strix-proof-room is a supported configuration, not a failure. Exit
// 3 (the repo runner's SKIP) so it is reported as "did not run" rather than
// passing silently or failing a user who installed one plugin.
if (!existsSync(VENDORED)) {
  console.log("SKIP: strix-personal is not installed beside this plugin, so the " +
              "two scanners could not be compared. 0 passed, 0 failed.");
  process.exit(3);
}
ok(sha(CANON) === sha(VENDORED),
   `vendored rule table drifted from the canonical one.\n  Fix: cp ${CANON} ${VENDORED}`);

// Every rule must be executable by both sides: no JS-only regex syntax.
const rules = JSON.parse(readFileSync(CANON, "utf8"));
for (const r of rules.rules.filter((r) => r.type === "regex")) {
  ok(!/\(\?<|\\p\{/.test(r.pattern), `rule ${r.code} uses syntax Python's re cannot share`);
}
for (const [name, pat] of Object.entries(rules.detectors)) {
  ok(!/\(\?<|\\p\{/.test(pat), `detector ${name} uses syntax Python's re cannot share`);
}
ok(rules.detectors.proof_claim.length > rules.detectors.verification_present.length,
   "the proof_claim gate stays wider than verification_present (a narrow gate hides broken pages)");

// Same corpus through both implementations; the finding codes must match.
const DIR = mkdtempSync(join(tmpdir(), "strix-parity-"));
const CORPUS = {
  "embed.html": `<script src="https://verify.strixgov.com/embed.js"></script><strix-verify></strix-verify>`,
  "clean.html": `<script>crypto.subtle.verify(1,2,3); var b={recordCanonicalJson:"{}"};
   /* does not mean the action was executed */ // npx @strixgov/verifier@latest 1</script>`,
  "unearned.html": `<h1>VERIFIED</h1><p>/api/public/proof/1</p>`,
  "fetchy.html": `<script>fetch("https://example.org/x"); var c=canonicalJson;</script>`,
  "nodecrypto.html": `<script type="module">import {x} from "node:crypto"; var y=signedBytes;</script>`,
  "jwkd.html": `<script>var j={kty:"OKP",crv:"Ed25519","d":"zz"}; crypto.subtle.verify(1,2,3)</script>`,
  "cdn.html": `<script src="https://cdn.jsdelivr.net/gh/a/b.js"></script><p>recordCanonicalJson</p>`,
  // Rule-table v2 regions. These pages DESCRIBE proof; they perform none. Both
  // scanners must agree that they are clean AND that they make no claim —
  // disagreeing here is how a documentation tree reported itself 100% governed.
  "doc-prose.html": `<p>Call <code>crypto.subtle.verify</code> over <code>recordCanonicalJson</code>.</p>`,
  "doc-raw.html": `<script type="text/plain" id="raw">crypto.subtle.verify + recordCanonicalJson</script><script>var a=1;</script>`,
  "doc-token.html": `<p>Never write a static <code>VERIFIED</code> into a page.</p>`,
  "doc-url.html": `<p>Fetch it from <code>https://www.strixgov.com/api/public/proof/1</code>.</p>`,
  "doc-quoted-embed.html": `<p>Use <code>&lt;strix-verify&gt;</code> with a <code>proof-base</code>.</p>`,
  "handler.html": `<div onclick='fetch("https://example.org/x")'>go</div>`,
  // A lifecycle status page: chips name the stages, and the page lays out the
  // whole lifecycle. Not a verdict about this page.
  "lifecycle.html": `<ol>` +
    ["DETECTED", "WRAPPABLE", "WRAPPED", "TESTED", "ENFORCED", "VERIFIED"]
      .map((s) => `<li><span class="chip">${s}</span></li>`).join("") +
    `</ol><p>Reached VERIFIED: 0 of 35 action points.</p>`,
  // Two stage names are not the lifecycle; a bare verdict band still fires.
  "partial-legend.html": `<ol><li>WRAPPED</li><li>VERIFIED</li></ol>`,
  // A status page whose legend is one heading sentence, with one chip per
  // operation. The sentence lays out all six stages, so the chips are vocabulary.
  "lifecycle-sentence.html": `<h2>Governance lifecycle: DETECTED -&gt; WRAPPABLE -&gt; WRAPPED -&gt; TESTED -&gt; ENFORCED -&gt; VERIFIED</h2>` +
    `<table>` + Array.from({ length: 35 }, (_, i) => `<tr><td>op ${i}</td><td><span class="chip">VERIFIED</span></td></tr>`).join("") +
    `</table><p>Reached VERIFIED: 0 of 35 action points</p>`,
  // The same heading with its last stage highlighted: a separate text node.
  "lifecycle-highlight.html": `<h2>Governance lifecycle: DETECTED -&gt; WRAPPABLE -&gt; WRAPPED -&gt; TESTED -&gt; ENFORCED -&gt; <span class="current">VERIFIED</span></h2>`,
  // A lifecycle that stops short of VERIFIED excuses nothing: a bare band is a claim.
  "lifecycle-short-band.html": `<h2>Governance lifecycle: DETECTED -&gt; WRAPPABLE -&gt; WRAPPED -&gt; TESTED -&gt; ENFORCED</h2>\n<p class="verdict">VERIFIED</p>`,
  // A remote embed fetches its verdict at view time: blocking in both scanners.
  "embed-only.html": `<strix-verify evidence-id="5686" proof-base="https://www.strixgov.com"></strix-verify>`,
  // Verdict-like wording with no check: the Command, Watchtower and Governance
  // views. "verified" in lowercase, and a title-case tile, are not proof claims.
  "wording-command.html": `<h1>Command</h1><p>Deadlines not fully verified. Confirm each date.</p>` +
    `<div class="tile"><span>Verified</span><strong>0</strong></div>`,
  "wording-watchtower.html": `<h1>Watchtower</h1><ul><li>Deadlines not fully verified</li><li>Filings count as verified</li></ul>`,
  "wording-governance.html": `<div class="tile"><span>Verified</span><b>0</b></div>` +
    `<p>Controls count as verified only after a tamper run has passed.</p>`,
  // A table row naming the verifier package: a label, not a claim (rule v7).
  "doc-package-label.html": `<table><tr><td><b>Strix Verifier (@strixgov/verifier)</b></td></tr></table>`,
  // A claim (signed records inlined) with no check: NO_CHECK_PRESENT in both.
  "claim-no-check.html": `<script type="application/json" id="strix-evidence-bundles">` +
    `[{"recordCanonicalJson":"{}","signature":"AA"}]</script><p>Signed records below.</p>`,
};

// Pages that only talk about proof, and the verdict both scanners must reach.
// The wording pages belong here too: verdict-like text is not a proof claim.
const DOCUMENTATION = ["doc-prose.html", "doc-raw.html", "doc-token.html",
                       "doc-url.html", "doc-quoted-embed.html",
                       "wording-command.html", "wording-watchtower.html", "wording-governance.html",
                       "doc-package-label.html"];
for (const [name, html] of Object.entries(CORPUS)) writeFileSync(join(DIR, name), html);

const py = JSON.parse(execFileSync("python3", ["-c", `
import sys, json
sys.path.insert(0, ${JSON.stringify(PYSCAN)})
import claim_scanner as c
from pathlib import Path
r = c.load_rules()
out = {}
for p in sorted(Path(${JSON.stringify(DIR)}).glob("*.html")):
    html = p.read_text()
    res = c.scan_page(html, r)
    out[p.name] = {
        "codes": sorted(f.code for f in res),
        "claims": c._claims_proof(html, r),
        "matched": sorted(str(getattr(f, "matched", None)) for f in res if f.code == "UNEARNED_VERDICT"),
    }
print(json.dumps(out))
`], { encoding: "utf8" }));

for (const [name, html] of Object.entries(CORPUS)) {
  const jsCodes = [...new Set(findings(html).map((f) => f.code))].sort();
  const pyCodes = [...new Set(py[name].codes)].sort();
  ok(JSON.stringify(jsCodes) === JSON.stringify(pyCodes),
     `${name}: Node and Python disagree\n  node:   ${jsCodes.join(",") || "(none)"}\n  python: ${pyCodes.join(",") || "(none)"}`);
}

// Documenting verification is not performing it — in BOTH languages.
for (const name of DOCUMENTATION) {
  ok(findings(CORPUS[name]).length === 0, `${name}: Node reports a finding on a page that only describes proof`);
  ok(py[name].codes.length === 0, `${name}: Python reports a finding on a page that only describes proof`);
  ok(py[name].claims === false, `${name}: a page that only describes proof must not register as a proof claim`);
}

// Every detector must say where it is allowed to match; an unscoped detector
// silently reverts to the whole-document behaviour this version removed.
for (const name of Object.keys(rules.detectors)) {
  ok(Array.isArray(rules.detector_scopes?.[name]) && rules.detector_scopes[name].length > 0,
     `detector ${name} has no detector_scopes entry`);
}
const REGIONS = new Set(["script_exec", "script_data", "script_text", "markup",
                         "prose", "prose_standalone", "code_sample", "document"]);
for (const [name, scope] of Object.entries(rules.detector_scopes)) {
  for (const r of scope) ok(REGIONS.has(r), `detector ${name} names unknown region "${r}"`);
}
// Publishing publishes every byte: the two leak rules must never be narrowed.
for (const name of ["jwk_private_scalar", "jwk_ed25519"]) {
  ok(rules.detector_scopes[name].includes("document"),
     `${name} must stay document-wide: a key in prose is just as published`);
}

// A mixed scope must not apply the prose_standalone length rule to markup.
// proof_claim's scope names prose_standalone AND markup; flattening the two let
// the length limit reject any long tag, so a fully-attributed <strix-verify>
// silently stopped counting as a proof claim. The tag below is deliberately
// longer than prose_standalone_max_chars.
const LONG_TAG = `<strix-verify evidence-id="5686" proof-base="https://www.strixgov.com"></strix-verify>`;
ok(LONG_TAG.length > rules.prose_standalone_max_chars,
   "the fixture is longer than the standalone limit, or it proves nothing");
writeFileSync(join(DIR, "longtag.html"), LONG_TAG);
const pyLong = JSON.parse(execFileSync("python3", ["-c", `
import sys, json
sys.path.insert(0, ${JSON.stringify(PYSCAN)})
import claim_scanner as c
print(json.dumps(c._claims_proof(open(${JSON.stringify(join(DIR, "longtag.html"))}).read(), c.load_rules())))
`], { encoding: "utf8" }));
ok(pyLong === true, "a long <strix-verify> tag still registers as a proof claim (Python)");

// The page this whole change exists to fix must be seen as an action point.
ok(py["embed.html"].claims === true,
   "the embed-script page registers as a proof claim (otherwise the broken page is invisible)");
ok(findings(CORPUS["embed.html"]).some((f) => f.code === "SCRIPT_HOST_BLOCKED"),
   "the embed-script page is flagged blocking");

// Lifecycle vocabulary and remote verification, asserted in BOTH languages (not
// only agreement between them): the two scanners must reach the same verdict.
ok(!findings(CORPUS["lifecycle.html"]).some((f) => f.code === "UNEARNED_VERDICT"),
   "lifecycle.html: Node does not read a stage legend as an unearned verdict");
ok(!py["lifecycle.html"].codes.includes("UNEARNED_VERDICT"),
   "lifecycle.html: Python does not read a stage legend as an unearned verdict");
ok(findings(CORPUS["partial-legend.html"]).some((f) => f.code === "UNEARNED_VERDICT"),
   "partial-legend.html: Node still catches a bare verdict beside a partial legend");
ok(py["partial-legend.html"].codes.includes("UNEARNED_VERDICT"),
   "partial-legend.html: Python still catches a bare verdict beside a partial legend");
ok(findings(CORPUS["embed-only.html"]).some((f) => f.code === "REMOTE_VERIFICATION"),
   "embed-only.html: Node flags a view-time remote verification as blocking");
ok(py["embed-only.html"].codes.includes("REMOTE_VERIFICATION"),
   "embed-only.html: Python flags a view-time remote verification as blocking");

// A lifecycle stated as a sentence excuses its chips in BOTH languages; a
// lifecycle that stops short of VERIFIED excuses nothing, and both name the match.
for (const name of ["lifecycle-sentence.html", "lifecycle-highlight.html"]) {
  ok(!findings(CORPUS[name]).some((f) => f.code === "UNEARNED_VERDICT"),
     `${name}: Node reads a lifecycle sentence as vocabulary`);
  ok(!py[name].codes.includes("UNEARNED_VERDICT"),
     `${name}: Python reads a lifecycle sentence as vocabulary`);
}
const shortBand = findings(CORPUS["lifecycle-short-band.html"]).find((f) => f.code === "UNEARNED_VERDICT");
ok(shortBand !== undefined, "lifecycle-short-band.html: Node still catches the bare band");
ok(py["lifecycle-short-band.html"].codes.includes("UNEARNED_VERDICT"),
   "lifecycle-short-band.html: Python still catches the bare band");
ok(shortBand?.matched === "VERIFIED" && JSON.stringify(py["lifecycle-short-band.html"].matched) === JSON.stringify(["VERIFIED"]),
   `lifecycle-short-band.html: both scanners report the same matched text (node ${shortBand?.matched}, python ${JSON.stringify(py["lifecycle-short-band.html"].matched)})`);

// verification_present must not accept a stage name, in either language.
for (const stage of rules.lifecycle_stages) {
  ok(!new RegExp(rules.detectors.verification_present, "i").test(stage),
     `verification_present (Node) does not accept ${stage}`);
}

// The lifecycle stage vocabulary the rule table excuses must be strix-personal's
// own: a stage added or renamed there must reach the scanner, not drift from it.
// SUPPRESSED is a lifecycle state, not a stage a page lays out, so it is excluded.
const actionStates = JSON.parse(execFileSync("python3", ["-c", `
import sys, json
sys.path.insert(0, ${JSON.stringify(join(HERE, "..", "..", "strix-personal", "scripts", "_vendor"))})
from lifecycle import ActionState
print(json.dumps([s.name for s in ActionState if s.name != "SUPPRESSED"]))
`], { encoding: "utf8" }));
ok(JSON.stringify(rules.lifecycle_stages) === JSON.stringify(actionStates),
   `lifecycle_stages drifted from strix-personal's ActionState: ${JSON.stringify(rules.lifecycle_stages)} vs ${JSON.stringify(actionStates)}`);

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
