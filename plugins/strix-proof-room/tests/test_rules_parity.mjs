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
};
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

// The page this whole change exists to fix must be seen as an action point.
ok(py["embed.html"].claims === true,
   "the embed-script page registers as a proof claim (otherwise the broken page is invisible)");
ok(findings(CORPUS["embed.html"]).some((f) => f.code === "SCRIPT_HOST_BLOCKED"),
   "the embed-script page is flagged blocking");

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
