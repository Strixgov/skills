#!/usr/bin/env node
/** Pins the artifact scanner. Run: node tests/test_artifact_scan.mjs */
import { execFileSync } from "node:child_process";
import { writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { scopeOf, claimsProof, findings } from "../scripts/artifact_scan.mjs";

const SCAN = join(dirname(fileURLToPath(import.meta.url)), "..", "scripts", "artifact_scan.mjs");
const DIR = mkdtempSync(join(tmpdir(), "strix-scan-"));
let pass = 0, fail = 0;
const ok = (c, m) => { if (c) pass++; else { fail++; console.error("FAIL: " + m); } };

function scan(html, name = "p.html") {
  const f = join(DIR, name);
  writeFileSync(f, html);
  try {
    const out = execFileSync("node", [SCAN, f, "--json"], { encoding: "utf8" });
    return { exit: 0, ...JSON.parse(out) };
  } catch (e) {
    return { exit: e.status, ...JSON.parse(e.stdout) };
  }
}
const codes = (r) => r.findings.map((f) => f.code);

// A clean self-contained proof page.
const CLEAN = `<html><script>crypto.subtle.verify("Ed25519",k,s,b);
var x={recordCanonicalJson:"{}"}; // does not mean the action was executed
// npx @strixgov/verifier@latest 5686
</script></html>`;
const clean = scan(CLEAN);
ok(clean.blocking === 0, "a self-contained page has no blocking finding");
ok(clean.exit === 0, "a clean page exits 0");

// The exact bug this release fixes.
const embed = scan(`<html><script src="https://verify.strixgov.com/embed.js"></script></html>`);
ok(codes(embed).includes("SCRIPT_HOST_BLOCKED"), "catches a script from a non-allowed host");
ok(embed.exit === 1, "a blocking finding exits 1");

// Allowed hosts are not flagged.
ok(scan(`<script src="https://cdn.jsdelivr.net/npm/x@1/x.js"></script>`).blocking === 0,
   "jsDelivr /npm/ is allowed");
ok(codes(scan(`<script src="https://cdn.jsdelivr.net/gh/u/r/x.js"></script>`)).includes("JSDELIVR_NON_NPM"),
   "jsDelivr outside /npm/ is flagged");
ok(scan(`<script src="https://cdnjs.cloudflare.com/ajax/libs/x/x.js"></script>`).blocking === 0,
   "cdnjs is allowed");

// Runtime fetch to a host an artifact cannot reach.
ok(codes(scan(`<script>fetch("https://www.strixgov.com/api/public/proof/5686")</script>`)).includes("RUNTIME_FETCH_BLOCKED"),
   "catches a view-time fetch to a blocked host");

// Node-only module in a browser page.
ok(codes(scan(`<script type="module">import {x} from "node:crypto";</script>`)).includes("NODE_BUILTIN_IMPORT"),
   "catches a node: builtin import");

// A verdict nothing could have produced.
ok(codes(scan(`<html><h1>VERIFIED</h1></html>`)).includes("UNEARNED_VERDICT"),
   "catches a stated verdict with no verification in the page");
ok(!codes(scan(CLEAN)).includes("UNEARNED_VERDICT"),
   "does not flag a page that actually runs the check");

// Publishing hazards.
ok(codes(scan(`<script>var k="sk-abcdefghijklmnopqrstuvwx";</script>`)).includes("SECRET_IN_PAGE"),
   "catches a credential-shaped string");
ok(codes(scan(`<script>var jwk={kty:"OKP",crv:"Ed25519","d":"zzz"}</script>`)).includes("PRIVATE_SCALAR_IN_PAGE"),
   "catches an Ed25519 JWK that may carry the private scalar");
ok(!JSON.stringify(scan(`<script>var k="sk-abcdefghijklmnopqrstuvwx";</script>`)).includes("abcdefghijklmnopqrstuvwx"),
   "does NOT echo the credential value into its own report");

// Honesty advisories.
ok(codes(scan(`<script>crypto.subtle.verify(a,b,c);var r={recordCanonicalJson:1}</script>`)).includes("SCOPE_NOT_STATED"),
   "advises stating that VERIFIED is not EXECUTED");
ok(codes(scan(`<script>crypto.subtle.verify(a,b,c);var r={recordCanonicalJson:1}</script>`)).includes("NO_INDEPENDENT_PATH"),
   "advises carrying an off-page verification path");

// ---- REGIONS: documenting verification is not performing it ---------------
// Before rule-table v2 every detector matched the whole document, so each of
// these pages was accused of something. They describe proof; they make none.

const DOC_PROSE = `<html><body>
  <p>In a browser call <code>crypto.subtle.verify</code> directly.</p>
  <p>Inline the <code>recordCanonicalJson</code> bytes beside it.</p>
</body></html>`;
ok(codes(scan(DOC_PROSE)).length === 0,
   "prose naming crypto.subtle.verify is documentation, not a check");

const DOC_RAW = `<html><body><p>Copy this:</p>
  <script type="text/plain" id="raw">call crypto.subtle.verify over recordCanonicalJson</script>
  <script>document.getElementById("raw");</script></body></html>`;
ok(codes(scan(DOC_RAW)).length === 0,
   "a text/plain copy block is a blob for a human, not executable code");

ok(codes(scan(`<p>No static <code>VERIFIED</code>, ever.</p>`)).length === 0,
   "a page NAMING the token VERIFIED is not asserting a verdict");

ok(codes(scan(`<p>The lifecycle ends at VERIFIED once a tamper run has passed.</p>`)).length === 0,
   "VERIFIED inside a sentence is prose about a verdict, not a verdict");

ok(codes(scan(`<p>Fetch it from <code>https://www.strixgov.com/api/public/proof/5686</code>.</p>`))
     .length === 0,
   "a URL quoted in prose is not a runtime fetch");

// The data deliberately carries a fetch-context word, so this fails unless the
// detector is genuinely scoped to code that runs.
ok(!codes(scan(`<script type="application/json">{"how":"fetch this","url":"https://example.org/x"}</script>`))
     .includes("RUNTIME_FETCH_BLOCKED"),
   "a URL in inlined JSON data is not a fetch, even next to the word fetch");

// ---- and the real thing still fires ---------------------------------------
ok(codes(scan(`<div class="band">PROOF VERIFIED</div>`)).includes("UNEARNED_VERDICT"),
   "a verdict band with no check is still caught");
ok(codes(scan(`<p>Status: VERIFIED</p>`)).includes("UNEARNED_VERDICT"),
   "a short labelled verdict is still caught");
ok(codes(scan(`<script>fetch("https://example.org/x")</script>`)).includes("RUNTIME_FETCH_BLOCKED"),
   "a fetch in code that RUNS is still caught");
ok(codes(scan(`<div onclick='fetch("https://example.org/x")'>go</div>`))
     .includes("RUNTIME_FETCH_BLOCKED"),
   "an on* handler is code and is still read as code");
ok(codes(scan(`<p>key <code>{"kty":"OKP","crv":"Ed25519","d":"zz"}</code></p>`))
     .includes("PRIVATE_SCALAR_IN_PAGE"),
   "a private scalar is flagged even in prose: publishing publishes every byte");
ok(codes(scan(`<p>token <code>sk-abcdefghijklmnopqrstuvwx</code></p>`)).includes("SECRET_IN_PAGE"),
   "a credential is flagged even in prose, for the same reason");

// A URL sitting in code that runs is still only a fetch if something fetches
// it. The word "fetch" in a neighbouring paragraph must not reach into the
// script and turn an ordinary string into a network call.
ok(codes(scan(`<p>You can fetch it yourself.</p><script>var u="https://example.org/x";</script>`))
     .length === 0,
   "a fetch-context word in prose does not reach into a script");
ok(codes(scan(`<script>var u="https://example.org/x";</script><p>then fetch it</p>`)).length === 0,
   "...nor does one that follows the script");

// ---- lifecycle stage labels are not verdicts (defect: Governance view) -----
// The Governance view of a Strix status page printed the stage names as
// labels: a row of chips whose LAST chip reads VERIFIED, a tile reading
// "Reached VERIFIED", and a heading ending in the same word. None of them
// states a verification result, and each tripped UNEARNED_VERDICT.
const CHIP_ROW = (name) => `<tr><td>${name}</td><td><span class="chip">DETECTED</span></td>`
  + `<td><span class="chip">WRAPPABLE</span></td><td><span class="chip">WRAPPED</span></td>`
  + `<td><span class="chip">TESTED</span></td><td><span class="chip">ENFORCED</span></td>`
  + `<td><span class="chip">VERIFIED</span></td></tr>`;
const GOV_VIEW = `<html><body>
  <h2>Governance lifecycle: <span>DETECTED</span> → <span>WRAPPABLE</span> → <span>WRAPPED</span>`
  + ` → <span>TESTED</span> → <span>ENFORCED</span> → <span>VERIFIED</span></h2>
  <div class="tile"><span>Reached VERIFIED</span><b>0</b></div>
  <table>${CHIP_ROW("op-1")}${CHIP_ROW("op-2")}${CHIP_ROW("op-3")}</table>
</body></html>`;
const govView = scan(GOV_VIEW);
ok(!codes(govView).includes("UNEARNED_VERDICT"),
   "a stage-chip row, a 'Reached VERIFIED' tile and a stage heading are not verdicts");
ok(govView.blocking === 0, "the Governance view is not blocked by its own lifecycle labels");

ok(!codes(scan(`<table>${CHIP_ROW("op-1")}</table>`)).includes("UNEARNED_VERDICT"),
   "a single stage-chip row is not a verdict");
ok(!codes(scan(`<h2>Governance lifecycle: <span>DETECTED</span> → <span>WRAPPABLE</span> → `
  + `<span>WRAPPED</span> → <span>TESTED</span> → <span>ENFORCED</span> → <span>VERIFIED</span></h2>`))
     .includes("UNEARNED_VERDICT"),
   "a heading whose stage chips are separate text nodes is not a verdict");
ok(!codes(scan(`<div class="tile"><span>Reached VERIFIED</span><b>0</b></div>`)).includes("UNEARNED_VERDICT"),
   "the tile label 'Reached VERIFIED' is a lifecycle label, not a verdict");

// The heading as ONE text node was never the trigger: it is far longer than
// the standalone limit. Pinned so that a change which starts matching long
// prose is caught here rather than on a live page.
ok(!codes(scan(`<h2>Governance lifecycle: DETECTED → WRAPPABLE → WRAPPED → TESTED → ENFORCED → VERIFIED</h2>`))
     .includes("UNEARNED_VERDICT"),
   "a long sentence naming VERIFIED is prose about a verdict, as a single text node");

// ...and the genuine verdicts must still fire, with the words they matched.
const BAND = scan(`<html><body><p>Status: VERIFIED</p></body></html>`);
ok(codes(BAND).includes("UNEARNED_VERDICT"), "a labelled verdict with no check still fires");
const bandFinding = findings(`<p>Status: VERIFIED</p>`).find((f) => f.code === "UNEARNED_VERDICT");
ok(bandFinding && /Status: VERIFIED/.test(bandFinding.detail),
   "the UNEARNED_VERDICT finding names the text it matched, so a reviewer can see why it fired");
ok(codes(scan(`<h1>VERIFIED</h1>`)).includes("UNEARNED_VERDICT"),
   "a bare verdict band with no check still fires");
ok(codes(scan(`<section><p>Lifecycle: DETECTED, WRAPPED, TESTED, ENFORCED, VERIFIED.</p></section>`
  + `<p>Result</p><h1>VERIFIED</h1>`)).includes("UNEARNED_VERDICT"),
   "a lifecycle legend elsewhere on the page does NOT excuse a verdict band that stands apart from it");
ok(codes(scan(`<p><span>DETECTED</span> <span>WRAPPED</span> <span>TESTED</span></p>`
  + `<p>Status:</p><h1>VERIFIED</h1>`)).includes("UNEARNED_VERDICT"),
   "a verdict band is not excused by a stage row when ordinary prose sits between them");

// KNOWN LIMIT, pinned deliberately. A VERIFIED that directly continues a run
// of three or more lifecycle words reads as a stage label, because a chip and
// a bare band are the same text node. A page that prints a stage row and then a
// bare band with nothing between them will not be flagged. The scanner reads
// text, not intent; this is the residual, stated rather than hidden.
ok(!codes(scan(`<p><span>DETECTED</span> <span>WRAPPED</span> <span>TESTED</span></p>`
  + `<h1>VERIFIED</h1>`)).includes("UNEARNED_VERDICT"),
   "KNOWN LIMIT: a band directly continuing a stage row reads as a stage label");

// A detector with no scope must stop the scan, not quietly match everywhere:
// reverting to whole-document matching is the exact bug this version removes.
try { scopeOf("no_such_detector"); fail++; console.error("FAIL: an unscoped detector must throw"); }
catch { ok(true, "an unscoped detector throws rather than defaulting to the whole document"); }

// proof_claim mixes prose_standalone with markup. The standalone length rule
// belongs to prose alone: applied to markup it rejected any long tag, so a
// fully-attributed <strix-verify> stopped counting as a proof claim.
const LONG = `<strix-verify evidence-id="5686" proof-base="https://www.strixgov.com"></strix-verify>`;
ok(LONG.length > 40, "the fixture is longer than the standalone limit, or it proves nothing");
ok(claimsProof(LONG) === true, "a long <strix-verify> tag still registers as a proof claim");
ok(claimsProof(`<h1>VERIFIED</h1>`) === true, "a bare verdict band is a proof claim");
ok(claimsProof(`<p>Never write a static <code>VERIFIED</code> into a page.</p>`) === false,
   "naming the token in quoted material is not a proof claim");

// A page that quotes its own source must not be read as running it.
ok(codes(scan(`<pre>&lt;script&gt;crypto.subtle.verify(1)&lt;/script&gt;</pre>`)).length === 0,
   "a <pre> block quoting a script is quoted material, not a script");

// Usage.
try { execFileSync("node", [SCAN], { encoding: "utf8", stdio: "pipe" }); fail++; console.error("FAIL: no-arg should exit 2"); }
catch (e) { ok(e.status === 2, "no argument exits 2"); }

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
