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
 * The rules live in ../rules/artifact-claim-rules.json, NOT in this file, because
 * strix-personal executes the same table in Python to place artifact pages on the
 * action lifecycle. Two scanners, one definition of what "unsound" means.
 *
 * This is read-only. It never edits, publishes, or fetches.
 *
 *   artifact_scan.mjs <page.html> [--json]
 *
 * Exit: 0 no blocking finding · 1 blocking finding · 2 usage/read error.
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
export const RULES = JSON.parse(
  readFileSync(join(HERE, "..", "rules", "artifact-claim-rules.json"), "utf8"),
);

const byCode = new Map(RULES.rules.map((r) => [r.code, r]));
const det = (name, flags = "i") => new RegExp(RULES.detectors[name], flags);

/** Run the shared rule table over a page. Pure: no IO, no network. */
export function findings(html) {
  const out = [];
  const fire = (code, detail) => {
    const r = byCode.get(code);
    // A rule referenced but not defined is a bug in the table, not a clean page.
    if (!r) throw new Error(`rule "${code}" is not in the rule table`);
    out.push({ severity: r.severity, code, lifecycle: r.lifecycle, detail: detail ?? r.detail, remedy: r.remedy });
  };

  // ---- structural: script origins the artifact host refuses, silently -------
  const srcs = [...html.matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi)].map((m) => m[1]);
  for (const src of srcs) {
    if (src.startsWith("/") || src.startsWith("./") || src.startsWith("../")) {
      fire("RELATIVE_SCRIPT", `<script src="${src}"> is a relative path`);
      continue;
    }
    let u; try { u = new URL(src, "https://example.invalid"); } catch { continue; }
    if (u.hostname === "example.invalid") continue;
    if (!RULES.script_hosts_allowed.includes(u.hostname)) {
      fire("SCRIPT_HOST_BLOCKED", `<script src> loads from ${u.hostname}, which an artifact's CSP does not allow`);
    } else if (u.hostname === "cdn.jsdelivr.net" && !u.pathname.startsWith(RULES.jsdelivr_required_prefix)) {
      fire("JSDELIVR_NON_NPM", `jsDelivr path "${u.pathname}" is outside ${RULES.jsdelivr_required_prefix}`);
    }
  }

  // ---- structural: runtime fetches to hosts an artifact cannot reach --------
  const ctx = det("fetch_context");
  const fetched = new Set();
  for (const m of html.matchAll(/https?:\/\/([a-z0-9.-]+)[^\s"'`<>]*/gi)) {
    if (ctx.test(html.slice(Math.max(0, m.index - 120), m.index + 40))) fetched.add(m[1].toLowerCase());
  }
  for (const host of fetched) {
    fire("RUNTIME_FETCH_BLOCKED", `the page fetches from ${host} at view time`);
  }

  // ---- structural: a verdict nothing in the page could have produced -------
  const checks = det("verification_present").test(html);
  if (det("verdict_asserted", "").test(html) && !checks) fire("UNEARNED_VERDICT");
  if (checks && !det("signed_bytes_present").test(html)) fire("CHECK_WITHOUT_BYTES");

  // ---- structural: publishing an artifact publishes everything in it -------
  if (det("jwk_private_scalar").test(html) && det("jwk_ed25519").test(html)) fire("PRIVATE_SCALAR_IN_PAGE");

  // ---- structural: what the page is honest about ---------------------------
  if (checks && !det("scope_stated").test(html)) fire("SCOPE_NOT_STATED");
  if (checks && !det("independent_path").test(html)) fire("NO_INDEPENDENT_PATH");

  // ---- regex rules from the table ------------------------------------------
  for (const r of RULES.rules) {
    if (r.type !== "regex") continue;
    // A redacting rule must never put the matched value in its own report.
    if (new RegExp(r.pattern).test(html)) fire(r.code);
  }

  return out;
}

function report(file, html, asJson) {
  const results = findings(html);
  const blocking = results.filter((r) => r.severity === "blocking");
  const advisory = results.filter((r) => r.severity === "advisory");

  if (asJson) {
    console.log(JSON.stringify({
      schema: "strix.artifact_scan/v1", file,
      blocking: blocking.length, advisory: advisory.length,
      governed: blocking.length === 0,
      findings: results,
    }, null, 2));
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
  return blocking.length > 0 ? 1 : 0;
}

// Only act as a CLI when run directly, so tests can import findings().
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const argv = process.argv.slice(2);
  const file = argv.find((a) => !a.startsWith("-"));
  if (!file) { process.stderr.write("Usage: artifact_scan.mjs <page.html> [--json]\n"); process.exit(2); }
  let html;
  try { html = readFileSync(file, "utf8"); }
  catch (e) { process.stderr.write(`cannot read ${file}: ${e.message}\n`); process.exit(2); }
  process.exit(report(file, html, argv.includes("--json")));
}
