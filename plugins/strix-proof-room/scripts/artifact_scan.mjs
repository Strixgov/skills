#!/usr/bin/env node
/**
 * strix-artifact-scan — read-only diagnosis of whether a page's proof will
 * actually verify where it is going to be viewed.
 *
 * WHY THIS IS A SEPARATE SCANNER
 *
 * strix-personal's scanner asks "which call sites perform consequential
 * actions, and are they governed?" over .py/.ts/.js/.go/.rb source. That is the
 * right question for a codebase and the wrong one for a published artifact: an
 * artifact is one HTML file, it performs no server-side action, and its failure
 * mode is not an ungoverned call site. It is that the page CLAIMS proof and the
 * host silently prevents the check from running — so a reader sees a confident
 * page and no error, which is worse than a page that admits it cannot verify.
 *
 * This is read-only. It never edits, publishes, or fetches.
 *
 *   artifact_scan.mjs <page.html> [--json]
 *
 * Exit: 0 no blocking finding · 1 blocking finding · 2 usage/read error.
 */
import { readFileSync } from "node:fs";

// Script origins a published Claude artifact is permitted to load. Anything
// else is blocked by CSP with NO console error on the page — which is exactly
// why a human reviewer does not catch it by looking.
const ARTIFACT_SCRIPT_HOSTS = [
  "cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com",
  "cdn.tailwindcss.com", "code.jquery.com", "cdn.plot.ly",
];
const JSDELIVR_NPM_ONLY = "cdn.jsdelivr.net";

const SECRET_RE =
  /\b(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;

function findings(html) {
  const out = [];
  const add = (severity, code, detail, remedy) => out.push({ severity, code, detail, remedy });

  // 1. External scripts the artifact host will refuse, silently.
  const srcs = [...html.matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi)].map((m) => m[1]);
  for (const src of srcs) {
    if (src.startsWith("/") || src.startsWith("./") || src.startsWith("../")) {
      add("blocking", "RELATIVE_SCRIPT",
        `<script src="${src}"> is a relative path`,
        "A published artifact is a single document; a relative script has nothing to resolve against. Inline it.");
      continue;
    }
    let u; try { u = new URL(src, "https://example.invalid"); } catch { continue; }
    if (u.hostname === "example.invalid") continue;
    if (!ARTIFACT_SCRIPT_HOSTS.includes(u.hostname)) {
      add("blocking", "SCRIPT_HOST_BLOCKED",
        `<script src> loads from ${u.hostname}, which an artifact's CSP does not allow`,
        "The script will not load and NOTHING will appear on the page — no error, no fallback. Inline the code, or serve it from an allowed CDN.");
    } else if (u.hostname === JSDELIVR_NPM_ONLY && !u.pathname.startsWith("/npm/")) {
      add("blocking", "JSDELIVR_NON_NPM",
        `jsDelivr path "${u.pathname}" is outside /npm/`,
        "Only cdn.jsdelivr.net/npm/ is allowed. Use the /npm/ path.");
    }
  }

  // 2. Runtime fetches to hosts an artifact cannot reach.
  const urls = [...html.matchAll(/https?:\/\/([a-z0-9.-]+)[^\s"'`<>]*/gi)];
  const fetched = new Set();
  for (const m of urls) {
    const host = m[1].toLowerCase();
    const around = html.slice(Math.max(0, m.index - 120), m.index + 40);
    if (/\b(fetch|XMLHttpRequest|\.open|WebSocket|axios|EventSource)\b/.test(around)) fetched.add(host);
  }
  for (const host of fetched) {
    add("blocking", "RUNTIME_FETCH_BLOCKED",
      `the page fetches from ${host} at view time`,
      "An artifact's connect-src does not allow it. The request fails silently and any verdict that depends on it never arrives. Inline the data instead.");
  }

  // 3. node: builtins — these are not available in a browser at all.
  if (/["']node:[a-z_]+["']/.test(html)) {
    add("blocking", "NODE_BUILTIN_IMPORT",
      "the page imports a node: builtin",
      "A Node-only module (for example @strixgov/verifier, which imports node:crypto) cannot run in a browser. Call WebCrypto directly.");
  }

  // 4. A stated verdict with nothing that could have produced it.
  const checks = /crypto\.subtle\.verify|subtle\.verify|\bverifyAsync\b|\bed25519\.verify\b/i.test(html);
  const asserts = /\b(VERIFIED|SIGNATURE VALID|PROOF VERIFIED)\b/.test(html);
  if (asserts && !checks) {
    add("blocking", "UNEARNED_VERDICT",
      "the page states a verdict but contains no verification",
      "A static VERIFIED is a claim about a claim. Either run the check in the page, or say what was not checked and link to where it can be.");
  }
  if (checks && !/recordCanonicalJson|signedBytes|canonicalJson/i.test(html)) {
    add("advisory", "CHECK_WITHOUT_BYTES",
      "a signature check is present but no signed bytes are inlined",
      "Confirm the bytes the check runs over travel with the page; otherwise the check depends on a fetch that an artifact will block.");
  }

  // 5. Publishing an artifact publishes everything in it.
  if (SECRET_RE.test(html)) {
    add("blocking", "SECRET_IN_PAGE",
      "the page contains something shaped like a live credential",
      "Publishing an artifact makes this readable by anyone with the link. Remove it and rotate the credential. (Value withheld from this report on purpose.)");
  }
  if (/"d"\s*:|'d'\s*:/.test(html) && /Ed25519|OKP/.test(html)) {
    add("blocking", "PRIVATE_SCALAR_IN_PAGE",
      "an Ed25519 JWK in the page may carry \"d\", the private scalar",
      "Inline only kty/crv/x. A published private key is a key that must be rotated.");
  }

  // 6. What the page is honest about.
  if (checks && !/does not mean.*executed/i.test(html)) {
    add("advisory", "SCOPE_NOT_STATED",
      "the page verifies signatures but does not state the limit of that claim",
      "A verified signature means the record is unchanged. It does not mean the action it describes was executed. Say so on the page.");
  }
  if (checks && !/npx |@strixgov\/verifier/.test(html)) {
    add("advisory", "NO_INDEPENDENT_PATH",
      "the page offers no way to verify without trusting the page",
      "Carry the canonical URL and the npx command, so the proof survives this page being edited or deleted.");
  }

  return out;
}

const argv = process.argv.slice(2);
const asJson = argv.includes("--json");
const file = argv.find((a) => !a.startsWith("-"));
if (!file) { process.stderr.write("Usage: artifact_scan.mjs <page.html> [--json]\n"); process.exit(2); }

let html;
try { html = readFileSync(file, "utf8"); }
catch (e) { process.stderr.write(`cannot read ${file}: ${e.message}\n`); process.exit(2); }

const results = findings(html);
const blocking = results.filter((r) => r.severity === "blocking");
const advisory = results.filter((r) => r.severity === "advisory");

if (asJson) {
  console.log(JSON.stringify({ file, blocking: blocking.length, advisory: advisory.length, findings: results }, null, 2));
} else {
  console.log(`\nStrix artifact scan — ${file}`);
  console.log("=".repeat(60));
  if (results.length === 0) {
    console.log("\nNo finding. This page's proof does not depend on anything an");
    console.log("artifact host blocks, and it does not state a verdict it cannot reach.");
  }
  for (const r of results) {
    console.log(`\n[${r.severity.toUpperCase()}] ${r.code}`);
    console.log(`  ${r.detail}`);
    console.log(`  → ${r.remedy}`);
  }
  console.log("\n" + "-".repeat(60));
  console.log(`${blocking.length} blocking · ${advisory.length} advisory`);
  console.log("\nMeasurement boundary: this reads the page's text. It does not");
  console.log("execute it, fetch anything, or verify any signature. A clean scan");
  console.log("means nothing here will silently fail — not that the proof is valid.");
  console.log("To check the signatures themselves, open the page and read its own verdict.");
}
process.exit(blocking.length > 0 ? 1 : 0);
