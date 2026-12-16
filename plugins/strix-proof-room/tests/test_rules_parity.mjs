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
              "two scanners could not be compared. This suite did NOT run (0 passed, 0 failed).");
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
  // Lifecycle stage labels (rule table v3). The Governance view of a status page
  // prints the stage names; none is a verdict, and neither scanner may say so.
  "stage-view.html": `<h2>Governance lifecycle: <span>DETECTED</span> → <span>WRAPPABLE</span> → `
    + `<span>WRAPPED</span> → <span>TESTED</span> → <span>ENFORCED</span> → <span>VERIFIED</span></h2>`
    + `<div class="tile"><span>Reached VERIFIED</span><b>0</b></div>`
    + `<table><tr><td><span>DETECTED</span></td><td><span>WRAPPABLE</span></td><td><span>WRAPPED</span></td>`
    + `<td><span>TESTED</span></td><td><span>ENFORCED</span></td><td><span>VERIFIED</span></td></tr></table>`,
  // An embed that carries no check of its own (rule table v4). Both scanners
  // must call it a gap, and must not call an embed that carries its own check
  // a gap: the embed alone is the problem, not the element.
  "embed-only.html": `<strix-verify evidence-id="5686" proof-base="https://www.strixgov.com"></strix-verify>`,
  "embed-checked.html": `<strix-verify evidence-id="5686" proof-base="https://www.strixgov.com"></strix-verify>`
    + `<script>crypto.subtle.verify("Ed25519",k,s,b);var x={recordCanonicalJson:"{}"};</script>`,
  // The genuine case the exemption must not swallow: a bare band with no check.
  "band.html": `<h1>VERIFIED</h1>`,
};

// Pages that only talk about proof, and the verdict both scanners must reach.
const DOCUMENTATION = ["doc-prose.html", "doc-raw.html", "doc-token.html",
                       "doc-url.html", "doc-quoted-embed.html", "stage-view.html"];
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
    out[p.name] = {
        "codes": sorted(f.code for f in c.scan_page(html, r)),
        "claims": c._claims_proof(html, r),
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

for (const name of ["embed-only.html"]) {
  ok(findings(CORPUS[name]).some((f) => f.code === "EMBED_WITHOUT_CHECK"),
     `${name}: Node names the missing check (EMBED_WITHOUT_CHECK)`);
  ok(py[name].codes.includes("EMBED_WITHOUT_CHECK"),
     `${name}: Python names the missing check (EMBED_WITHOUT_CHECK)`);
}
ok(!findings(CORPUS["embed-checked.html"]).some((f) => f.code === "EMBED_WITHOUT_CHECK"),
   "an embed that carries its own check is not an EMBED_WITHOUT_CHECK gap (Node)");
ok(!py["embed-checked.html"].codes.includes("EMBED_WITHOUT_CHECK"),
   "an embed that carries its own check is not an EMBED_WITHOUT_CHECK gap (Python)");

// A bare verdict band with no check is a verdict in BOTH languages. Pinned here
// because it is the case a stage-label exemption could most easily swallow.
ok(findings(CORPUS["band.html"]).some((f) => f.code === "UNEARNED_VERDICT"),
   "a bare verdict band is an UNEARNED_VERDICT in Node");
ok(py["band.html"].codes.includes("UNEARNED_VERDICT"),
   "a bare verdict band is an UNEARNED_VERDICT in Python");

// The page this whole change exists to fix must be seen as an action point.
ok(py["embed.html"].claims === true,
   "the embed-script page registers as a proof claim (otherwise the broken page is invisible)");
ok(findings(CORPUS["embed.html"]).some((f) => f.code === "SCRIPT_HOST_BLOCKED"),
   "the embed-script page is flagged blocking");

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
