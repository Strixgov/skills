#!/usr/bin/env node
/**
 * The Node CLIs must not report a page with no check as governed, and must not
 * say a check exists when none does. Black-box: these run the real commands on
 * the wording the Command, Watchtower and Governance views carry, and on a page
 * that claims proof with no check.
 *
 * Run: node tests/test_verdict_wording.mjs   (exit 0 pass, 1 fail)
 */
import { execFileSync } from "node:child_process";
import { writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const SCAN = join(HERE, "..", "scripts", "artifact_scan.mjs");
const GOVERN = join(HERE, "..", "scripts", "govern_artifact.mjs");

let pass = 0, fail = 0;
const ok = (c, m) => { if (c) pass++; else { fail++; console.error("FAIL: " + m); } };

const DIR = mkdtempSync(join(tmpdir(), "strix-wording-"));
const file = (name, html) => { const p = join(DIR, name); writeFileSync(p, html); return p; };

// Wording only: no check, no signed records, no verdict. None is a proof claim.
const COMMAND = `<!doctype html><html><head><title>Command</title></head><body>
<h1>Command</h1><p>Deadlines not fully verified. Confirm each date against the filing calendar.</p>
<div class="tile"><span class="label">Verified</span><strong class="count">0</strong></div></body></html>`;
const WATCHTOWER = `<!doctype html><html><body><h1>Watchtower</h1>
<ul class="chips"><li>Deadlines not fully verified</li><li>Filings count as verified</li></ul></body></html>`;
const GOVERNANCE = `<!doctype html><html><body><h1>Governance</h1>
<div class="tile"><span>Verified</span><b>0</b></div>
<p>Controls count as verified only after a tamper run has passed.</p></body></html>`;

// Claims proof (signed bytes inlined) and carries no check.
const CLAIM_NO_CHECK = `<!doctype html><html><body>
<script type="application/json" id="strix-evidence-bundles">
[{"evidenceId":"5686","recordCanonicalJson":"{}","signature":"AA"}]
</script><p>Signed records are listed below.</p></body></html>`;

// Claims proof and carries a runnable check, with its limit and independent path.
const GOVERNED = `<!doctype html><html><body><script>
crypto.subtle.verify("Ed25519", k, s, b);
var x = { recordCanonicalJson: "{}" }; // does not mean the action was executed
// npx @strixgov/verifier@latest 5686
</script></body></html>`;

const scanJson = (path) => {
  try { return JSON.parse(execFileSync("node", [SCAN, path, "--json"], { encoding: "utf8" })); }
  catch (e) { return JSON.parse(e.stdout); }
};
const govern = (path, extra = []) => {
  try { return JSON.parse(execFileSync("node", [GOVERN, path, "--json", ...extra], { encoding: "utf8" })); }
  catch (e) { return JSON.parse(e.stdout); }
};

// ---- 1. wording is not a proof claim, and is not governed ------------------
for (const [name, html] of [["command.html", COMMAND], ["watchtower.html", WATCHTOWER],
                            ["governance.html", GOVERNANCE]]) {
  const p = file(name, html);
  const s = scanJson(p);
  ok(s.claims_proof === false, `${name}: not a proof claim (claims_proof=${s.claims_proof})`);
  ok(s.governed === false, `${name}: not reported as governed (governed=${s.governed})`);
  ok(s.check_present === false, `${name}: no check is reported present (check_present=${s.check_present})`);

  const g = govern(p, ["--dry-run"]);
  ok(g.outcome === "not_a_proof_page", `${name}: govern ends not_a_proof_page (got ${g.outcome})`);
  ok(g.control?.applied !== true, `${name}: no control is applied`);
  const said = JSON.stringify(g);
  ok(!/carries a check|already carries|a check that can run/.test(said),
     `${name}: the report does not say a check exists`);
}

// ---- 2. a claim with no check is blocking, and says so ---------------------
{
  const p = file("claim-no-check.html", CLAIM_NO_CHECK);
  const s = scanJson(p);
  ok(s.claims_proof === true, "a page inlining signed records is a proof claim");
  ok(s.check_present === false, "a page with no check reports check_present false");
  ok(s.governed === false, `a claiming page with no check is not governed (governed=${s.governed})`);
  ok(s.findings.some((f) => f.code === "NO_CHECK_PRESENT" && f.severity === "blocking"),
     "the claim with no check raises a blocking NO_CHECK_PRESENT");

  const g = govern(p, ["--dry-run"]);
  ok(g.outcome !== "governed_and_evidenced" && g.outcome !== "governed_not_evidenced",
     `govern does not call a check-less claim governed (got ${g.outcome})`);
  ok(!/already carries a check|carries a check/.test(JSON.stringify(g)),
     "govern does not claim a check exists on a page with none");
}

// ---- 3. a governed page is governed, and reports its check -----------------
{
  const p = file("governed.html", GOVERNED);
  const s = scanJson(p);
  ok(s.claims_proof === true, "the governed baseline is a proof claim");
  ok(s.check_present === true, "the governed baseline reports check_present true");
  ok(s.governed === true, `the governed baseline is governed (governed=${s.governed}, blocking=${s.blocking})`);
}

rmSync(DIR, { recursive: true, force: true });
console.log(`${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
