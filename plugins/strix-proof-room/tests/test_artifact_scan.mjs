#!/usr/bin/env node
/** Pins the artifact scanner. Run: node tests/test_artifact_scan.mjs */
import { execFileSync } from "node:child_process";
import { writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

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

// Usage.
try { execFileSync("node", [SCAN], { encoding: "utf8", stdio: "pipe" }); fail++; console.error("FAIL: no-arg should exit 2"); }
catch (e) { ok(e.status === 2, "no argument exits 2"); }

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
