#!/usr/bin/env node
/** Pins the artifact scanner. Run: node tests/test_artifact_scan.mjs */
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { findings, scopeOf, claimsProof, RULES } from "../scripts/artifact_scan.mjs";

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

// Relative script paths: any path that is not an absolute URL is flagged,
// including bare paths like js/app.js (the form multi-file pages use).
for (const src of ["js/app.js", "./js/app.js", "../js/app.js", "/shim.js"]) {
  ok(codes(scan(`<script src="${src}"></script>`)).includes("RELATIVE_SCRIPT"),
     `RELATIVE_SCRIPT fires for ${src}`);
}
ok(!codes(scan(`<script src="https://cdnjs.cloudflare.com/ajax/libs/x/x.js"></script>`)).includes("RELATIVE_SCRIPT"),
   "an absolute https URL is not a relative script");

// A file beside the page is served with it: advisory. Anything else still blocks.
{
  const root = mkdtempSync(join(tmpdir(), "strix-rel-"));
  mkdirSync(join(root, "page", "js"), { recursive: true });
  writeFileSync(join(root, "page", "js", "app.js"), "");
  writeFileSync(join(root, "outside.js"), "");
  const at = (src) => findings(`<script src="${src}"></script>`, join(root, "page")).map((f) => `${f.code}:${f.severity}`).join();
  for (const src of ["js/app.js", "./js/app.js?v=3"])
    ok(at(src) === "SCRIPT_FILE_NOT_READ:advisory", `present beside the page: ${src} -> ${at(src)}`);
  for (const src of ["js/missing.js", "../outside.js", "/js/app.js", "js"])
    ok(at(src) === "RELATIVE_SCRIPT:blocking", `not served beside the page: ${src} -> ${at(src)}`);
}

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

// ---- LIFECYCLE VOCABULARY: a status page is not a verdict -----------------
// strix-personal's status page renders the action lifecycle as chips. A chip
// names a stage in a vocabulary; it does not assert a result about this page.
// Before this fix every chip fired UNEARNED_VERDICT, so a correctly built status
// page was blocked as an unearned claim.
const STAGES = ["DETECTED", "WRAPPABLE", "WRAPPED", "TESTED", "ENFORCED", "VERIFIED"];
const legend = STAGES.map((s) => `<li><span class="chip">${s}</span></li>`).join("");
const STATUS_PAGE = `<html><body><h1>Where each action point sits</h1>
  <ol>${legend}</ol><p>Reached VERIFIED: 0 of 35</p></body></html>`;
ok(!codes(scan(STATUS_PAGE)).includes("UNEARNED_VERDICT"),
   "a lifecycle legend that names VERIFIED as a stage is not an unearned verdict");
// Rule table v6: a lifecycle legend is vocabulary for the claim test too. The
// status page is not a proof claim, so it is not an action point and is not counted.
ok(!claimsProof(STATUS_PAGE), "a lifecycle status page is not a proof claim");
ok(scan(STATUS_PAGE).blocking === 0, "a lifecycle status page has no blocking finding");
// The counter a status page prints beside its chips, in its exact form.
ok(!codes(scan(`<html><body><ol>${legend}</ol><p>Reached VERIFIED: 0 of 35 action points.</p></body></html>`))
     .includes("UNEARNED_VERDICT"),
   "the 'Reached VERIFIED: n of m action points' counter is lifecycle vocabulary");
// A count attached to a claim about a record is still a claim: the excused nouns
// are a closed set, not any words after a number.
ok(codes(scan(`<html><body><ol>${legend}</ol><p>VERIFIED: 1 record signed</p></body></html>`))
     .includes("UNEARNED_VERDICT"),
   "a count that states a verdict about a record is still an unearned verdict");

// The same word standing alone is still a verdict band. Two stage names are
// not the lifecycle, so they do not license a bare VERIFIED.
const PARTIAL_LEGEND = `<html><body><ol><li>WRAPPED</li><li>VERIFIED</li></ol></body></html>`;
ok(codes(scan(PARTIAL_LEGEND)).includes("UNEARNED_VERDICT"),
   "a partial list of stage names does not excuse a bare VERIFIED");
ok(codes(scan(`<p class="verdict">VERIFIED</p>`)).includes("UNEARNED_VERDICT"),
   "a bare verdict band with no lifecycle around it is still caught");

// ---- REMOTE VERIFICATION: an embed that fetches its verdict at view time --
// The governor's control exists to inline signed bytes, but it only runs on a
// blocking finding. A page whose verdict is fetched from a proof host has no
// blocking finding today, so the control never reached it.
const EMBED_ONLY = `<html><body><h1>Refund Authorisation Record</h1>
  <p>This page displays a signed Strix execution record.</p>
  <strix-verify evidence-id="5686" proof-base="https://www.strixgov.com"></strix-verify></body></html>`;
ok(codes(scan(EMBED_ONLY)).includes("REMOTE_VERIFICATION"),
   "a <strix-verify> embed that fetches its verdict at view time is a blocking finding");
ok(scan(EMBED_ONLY).exit === 1, "the remote-verification embed exits 1, so the governor acts on it");
ok(!codes(scan(`<html><body><article data-strix-evidence="5686"><p>Signed evidence, record only.</p>
  <script type="application/json" id="strix-evidence-bundles">[]</script><script>crypto.subtle.verify(1,2,3)</script>
  </article><p>does not mean the action it describes was executed</p><p>npx @strixgov/verifier@latest 5686</p>
  <p>recordCanonicalJson</p></body></html>`)).includes("REMOTE_VERIFICATION"),
   "an upgraded page with inlined bytes and no embed is not a remote-verification finding");

// ---- LIFECYCLE STATED IN PROSE: a legend that is one sentence, not six chips --
// A status page can state the whole lifecycle in one heading sentence and then
// print one chip per operation. The chips are the page's vocabulary: the page
// lays out every stage, so a stage name is not a verdict about the page. Before
// this fix only a legend of six standalone chips excused the chips, so a page
// that stated the lifecycle as a sentence was blocked as an unearned claim.
const SENTENCE_LEGEND = "Governance lifecycle: DETECTED -&gt; WRAPPABLE -&gt; WRAPPED -&gt; TESTED -&gt; ENFORCED -&gt; VERIFIED";
const OPERATION_CHIPS = Array.from({ length: 35 }, (_, i) =>
  `<tr><td>operation ${i}</td><td><span class="chip">VERIFIED</span></td></tr>`).join("");
const STATUS_SENTENCE = `<html><body><h2>${SENTENCE_LEGEND}</h2>
  <p>Reached VERIFIED: 0 of 35 action points</p><table>${OPERATION_CHIPS}</table></body></html>`;
ok(!codes(scan(STATUS_SENTENCE)).includes("UNEARNED_VERDICT"),
   "a status page whose lifecycle is one heading sentence does not read its 35 chips as unearned verdicts");
// The same heading with its last stage highlighted: that stage is its own text
// node, so it reaches the standalone check. The sentence still lays out all six.
const STATUS_HIGHLIGHT = `<html><body><h2>Governance lifecycle: DETECTED -&gt; WRAPPABLE -&gt; WRAPPED -&gt; TESTED -&gt; ENFORCED -&gt; <span class="current">VERIFIED</span></h2></body></html>`;
ok(!codes(scan(STATUS_HIGHLIGHT)).includes("UNEARNED_VERDICT"),
   "a highlighted final stage inside the lifecycle sentence is vocabulary, not a verdict");
// Rule table v6: the highlighted lifecycle sentence is vocabulary, not a claim.
ok(!claimsProof(STATUS_HIGHLIGHT), "a lifecycle sentence with a highlighted stage is not a proof claim");
ok(scan(STATUS_HIGHLIGHT).blocking === 0, "a lifecycle sentence with a highlighted stage has no blocking finding");
// A heading that states the lifecycle with no verdict anywhere is clean.
ok(!codes(scan(`<html><body><h2>${SENTENCE_LEGEND}</h2></body></html>`)).includes("UNEARNED_VERDICT"),
   "a lifecycle heading on its own is not a verdict");
// A lifecycle that stops short of VERIFIED excuses nothing: the bare band is a claim.
const FIVE_THEN_BAND = `<html><body><h2>Governance lifecycle: DETECTED -&gt; WRAPPABLE -&gt; WRAPPED -&gt; TESTED -&gt; ENFORCED</h2>
<p class="verdict">VERIFIED</p></body></html>`;
ok(codes(scan(FIVE_THEN_BAND)).includes("UNEARNED_VERDICT"),
   "a lifecycle that stops short of VERIFIED does not excuse a bare verdict band");
// The finding names the text it matched and where, so a reviewer sees the word.
const band = scan(FIVE_THEN_BAND).findings.find((f) => f.code === "UNEARNED_VERDICT");
ok(band && band.matched === "VERIFIED",
   `UNEARNED_VERDICT reports the matched text (got ${JSON.stringify(band?.matched)})`);
ok(band && band.line === 2, `UNEARNED_VERDICT reports its line (got ${JSON.stringify(band?.line)})`);

// A stage name is never a check. verification_present must not accept any
// lifecycle stage, or a status page could read itself as a page that verifies.
for (const stage of RULES.lifecycle_stages) {
  ok(!new RegExp(RULES.detectors.verification_present, "i").test(stage),
     `verification_present does not accept the stage name ${stage}`);
}

// An embed is NOT a check that runs in the page. A page whose only "verification"
// is a remote embed still has no check of its own, so a bare verdict beside it is
// still an unearned verdict, and the embed itself is a blocking remote finding.
// This is what lets the governor's control fire on it instead of being bypassed.
const EMBED_AND_BAND = `<html><body><strix-verify evidence-id="5686" proof-base="https://www.strixgov.com"></strix-verify>
<p class="verdict">VERIFIED</p></body></html>`;
ok(codes(scan(EMBED_AND_BAND)).includes("REMOTE_VERIFICATION"),
   "an embed beside a verdict band is a blocking remote-verification finding");
ok(codes(scan(EMBED_AND_BAND)).includes("UNEARNED_VERDICT"),
   "an embed does not count as verification_present: a bare verdict beside it is still unearned");

// Usage.
try { execFileSync("node", [SCAN], { encoding: "utf8", stdio: "pipe" }); fail++; console.error("FAIL: no-arg should exit 2"); }
catch (e) { ok(e.status === 2, "no argument exits 2"); }

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);

// ---- rule table v6: where the legend excuse stops -------------------------
// A bare band with no legend is still a claim, and with no check it is an unearned verdict.
ok(claimsProof("<html><body><h1>VERIFIED</h1></body></html>"), "a bare VERIFIED band with no legend is a claim");
ok(codes(scan("<html><body><h1>VERIFIED</h1></body></html>")).includes("UNEARNED_VERDICT"),
   "a bare VERIFIED band with no legend is still an unearned verdict");
// Two stage names are not a legend, so they excuse nothing.
ok(claimsProof("<html><body><ol><li>WRAPPED</li><li>VERIFIED</li></ol></body></html>"),
   "a partial stage list does not excuse a bare VERIFIED from the claim test");
// Known limit, accepted under v6: a full legend AND a bare VERIFIED elsewhere cannot be
// told apart from the legend by its text, so the page is not a claim.
ok(!claimsProof(`<html><body><ol>${legend}</ol><p>VERIFIED</p></body></html>`),
   "known limit: a full legend with a bare VERIFIED elsewhere is not a claim under v6");

// ---- rule table v7: a package name in a prose label is not a claim -------
// A table row naming the verifier package is a description, not a proof claim.
ok(!claimsProof("<table><tr><td><b>Strix Verifier (@strixgov/verifier)</b></td></tr></table>"),
   "a package name in a short prose label is not a proof claim");
// The same name inside code that verifies is still a claim: the check is what makes it one.
ok(claimsProof("<script>crypto.subtle.verify(1,2,3); // npx @strixgov/verifier@latest 5686</script>"),
   "a package name beside a real verification check is still a proof claim");
