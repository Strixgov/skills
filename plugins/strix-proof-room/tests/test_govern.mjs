#!/usr/bin/env node
/** Pins the one-sentence governance pass and the surgical upgrade.
 *  Run: node tests/test_govern.mjs */
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync, mkdtempSync, readdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { findEmbeds, assertCanonical, upgrade } from "../scripts/upgrade_page.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const GOVERN = join(HERE, "..", "scripts", "govern_artifact.mjs");
const DIR = mkdtempSync(join(tmpdir(), "strix-gov-t-"));
let pass = 0, fail = 0;
const ok = (c, m) => { if (c) pass++; else { fail++; console.error("FAIL: " + m); } };
const throws = (fn, re, m) => {
  try { fn(); fail++; console.error("FAIL (no throw): " + m); }
  catch (e) { re.test(e.message) ? pass++ : (fail++, console.error(`FAIL: ${m}\n  got: ${e.message}`)); }
};

const BUNDLE = {
  evidenceId: "5686",
  recordCanonicalJson: JSON.stringify({ evidenceId: 5686, capabilityId: "demo", action: "x" }),
  signature: "AAAA_BBBB-CCCC", signatureAlgorithm: "Ed25519", signingKeyId: "k1",
  publicKey: { kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" },
  display: { capabilityId: "demo", action: "x", actorId: null, createdAt: null, environment: null, tenantId: null },
};

// ---- finding what to upgrade ----------------------------------------------
const PAGE = `<!doctype html><html><head><title>Customer Page</title>
<style>.brand{color:rebeccapurple}</style></head><body>
<h1 class="brand">Our governance page</h1>
<p>Bespoke copy the customer wrote.</p>
<script src="https://verify.strixgov.com/embed.js" async></script>
<strix-verify evidence-id="5686" proof-base="https://www.strixgov.com"></strix-verify>
<footer>Customer footer</footer></body></html>`;

const embeds = findEmbeds(PAGE);
ok(embeds.length === 1 && embeds[0].sourceId === "5686", "finds a <strix-verify> and its evidence id");
ok(findEmbeds("<p>nothing here</p>").length === 0, "finds nothing in a page with no embeds");
ok(findEmbeds('<strix-verify evidence-id="1"/>').length === 1, "finds a self-closing embed");

// ---- fail-closed host check (PF-8 / Gate J) -------------------------------
ok(assertCanonical("https://www.strixgov.com", "1") === "https://www.strixgov.com", "accepts a canonical host");
throws(() => assertCanonical("https://evil.example.com", "1"), /not a canonical Strix host/, "refuses a non-canonical proof host");
throws(() => assertCanonical("http://www.strixgov.com", "1"), /must be https/, "refuses plain http");
throws(() => assertCanonical("not a url", "1"), /is not a URL/, "refuses a malformed proof-base");

// ---- the transform is surgical --------------------------------------------
embeds[0].origin = "https://www.strixgov.com";
const { html: up, removedScripts } = upgrade(PAGE, embeds, new Map([["5686", BUNDLE]]));
ok(!/verify\.strixgov\.com/.test(up), "the remote verification script is gone");
ok(removedScripts.length === 1, "it reports what it removed");
ok(!/<strix-verify/.test(up), "the embed element is replaced");
ok(up.includes("rebeccapurple"), "the customer's CSS survives");
ok(up.includes("Bespoke copy the customer wrote."), "the customer's copy survives");
ok(up.includes("<title>Customer Page</title>"), "the customer's title survives");
ok(up.includes("Customer footer"), "content after the embed survives");
ok(up.includes("recordCanonicalJson"), "the signed bytes are inlined");
ok(/crypto\.subtle\.verify/.test(up), "the in-browser check is inlined");
ok(/CHECKING/.test(up) && !/>VERIFIED</.test(up), "it ships CHECKING, never a static verdict");
ok(up.indexOf("strix-evidence-bundles") < up.indexOf("</body>"), "the payload goes inside <body>");
ok(up.includes("npx @strixgov/verifier@latest 5686"), "the independent path survives the upgrade");
ok(/does not mean the action it describes was executed/.test(up), "the claim ceiling is stated on the card");

// A page with no </body> still gets the payload appended.
const noBody = upgrade(`<strix-verify evidence-id="5686" proof-base="https://www.strixgov.com">`,
  [{ ...embeds[0], raw: `<strix-verify evidence-id="5686" proof-base="https://www.strixgov.com">` }],
  new Map([["5686", BUNDLE]])).html;
ok(noBody.includes("strix-evidence-bundles"), "a page with no </body> still receives the payload");

// ---- the one-sentence pass -------------------------------------------------
const run = (name, body, extra = []) => {
  const f = join(DIR, name);
  writeFileSync(f, body);
  const sha = createHash("sha256").update(readFileSync(f)).digest("hex");
  let out, code = 0;
  try { out = execFileSync("node", [GOVERN, f, "--json", ...extra], { encoding: "utf8" }); }
  catch (e) { out = e.stdout; code = e.status; }
  const after = createHash("sha256").update(readFileSync(f)).digest("hex");
  return { ...JSON.parse(out), __code: code, __untouched: sha === after };
};

const plain = run("plain.html", "<html><body><h1>Q4 deck</h1></body></html>");
ok(plain.outcome === "not_a_proof_page", "a page that claims no proof is not governed, it is left alone");
ok(plain.__code === 0, "that is not an error");
ok(plain.__untouched, "it does not touch a page it has no business touching");
ok(/no proof claim/.test(plain.unchecked.join(" ")), "it says why there was nothing to do");

const liar = run("liar.html", "<html><body><h1>PROOF VERIFIED</h1><p>/api/public/proof/5686</p></body></html>");
ok(liar.outcome === "gap_remains", "a verdict with nothing behind it is a gap that remains");
ok(liar.__code === 1, "an unclosed gap exits nonzero");
ok(liar.__untouched, "it does NOT hand-edit a page to clear a finding");
ok(liar.control.applied === false && /cannot be closed mechanically/.test(liar.control.reason),
   "it says the gap cannot be closed mechanically rather than guessing");

const dry = run("dry.html", PAGE, ["--dry-run"]);
ok(dry.outcome === "dry_run" && dry.__untouched, "--dry-run diagnoses and changes nothing");
ok(dry.scan_before.blocking === 1, "--dry-run still reports the gap");

// ---- the report's own honesty ----------------------------------------------
ok(Array.isArray(plain.unchecked) && plain.unchecked.length > 0, "every report carries an UNCHECKED line");
ok(liar.unchecked.length > 0, "a refusal reports what it left unchecked");
for (const r of [plain, liar, dry]) {
  ok(r.schema === "strix.govern_artifact/v1", "the report is versioned");
}


// ---- the claim gate is the rule table's, not a second copy ----------------
// govern_artifact.mjs used to carry its own CLAIMS regex matching the whole
// document. A documentation page naming crypto.subtle.verify was then reported
// as "already carries a check that can run here" — a page with no check at all.
const DOC_PAGE = `<html><body><h1>How we verify</h1>
  <p>Call <code>crypto.subtle.verify</code> over <code>recordCanonicalJson</code>.</p>
  <p>Offline: <code>npx @strixgov/verifier@latest 5686</code>.</p></body></html>`;
{
  const r = run("docpage.html", DOC_PAGE, ["--dry-run"]);
  ok(r.outcome === "not_a_proof_page",
     `a documentation page is not governed (got ${r.outcome})`);
  ok(r.__untouched, "a page that makes no proof claim is left untouched");
  ok(r.control === null || r.control?.applied !== true,
     "no control is applied to a page that makes no proof claim");
}
{
  // ...and a page that really does defer to an embed is still a proof claim.
  const r = run("embedclaim.html",
    `<html><body><strix-verify evidence-id="1"></strix-verify></body></html>`, ["--dry-run"]);
  ok(r.outcome !== "not_a_proof_page", "an embed page still registers as a proof claim");
}
{
  // A visible verdict band with nothing behind it is a claim to the reader,
  // whatever the code says — it must stay governable, not be waved through.
  const r = run("band.html", `<html><body><h1>VERIFIED</h1></body></html>`, ["--dry-run"]);
  ok(r.outcome !== "not_a_proof_page", "a bare verdict band still registers as a proof claim");
}

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
