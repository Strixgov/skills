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
 * artifact is a page, sometimes with files of its own beside it; it performs no server-side action, and its failure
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
 *
 * JSON (--json), schema strix.artifact_scan/v1. The fields mean different things,
 * and only one of them says whether a page is governed:
 *   claims_proof  the page presents proof to a reader (an identifier, or an uppercase
 *                 verdict band). A page that only writes about proof is false here.
 *   check_present a check is in the page's executable code. The scanner reads the text
 *                 and runs nothing; it does not say the check passes.
 *   governed      WRAPPED: claims_proof AND check_present AND no blocking finding. A page
 *                 that makes no claim is never governed, and neither is a claim with no
 *                 check (that page carries NO_CHECK_PRESENT, which is blocking).
 *   blocking      the count of blocking findings. "No blocking finding" alone is not governance.
 */
import { readFileSync, realpathSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, isAbsolute, join, relative } from "node:path";
import { regions, segmentsFor } from "../lib/regions.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
export const RULES = JSON.parse(
  readFileSync(join(HERE, "..", "rules", "artifact-claim-rules.json"), "utf8"),
);

const byCode = new Map(RULES.rules.map((r) => [r.code, r]));
const det = (name, flags = "i") => new RegExp(RULES.detectors[name], flags);

/** The regions a detector may match in. A detector with no entry is a table bug. */
export function scopeOf(name) {
  const s = RULES.detector_scopes?.[name];
  if (!s) throw new Error(`detector "${name}" has no entry in detector_scopes`);
  return s;
}

/**
 * Does this detector match anywhere it is ALLOWED to match?
 *
 * Segments are tested one at a time. "prose_standalone" additionally requires
 * the match to be the point of the text node rather than a word inside a
 * sentence: either the node is nothing but the match, or it is short enough
 * that it reads as a verdict band and not as prose about one.
 */
function matchesIn(reg, name, flags = "i", excuse = null) {
  const scope = scopeOf(name);
  const re = det(name, flags);
  // The standalone rule is about PROSE. It must not be applied to markup or
  // script segments that happen to share a mixed scope.
  const standaloneProse = scope.includes("prose_standalone") && !scope.includes("prose");
  const whole = new RegExp(`^(?:${RULES.detectors[name]})$`, flags);
  const limit = RULES.prose_standalone_max_chars ?? 40;
  for (const [region, segs] of segmentsFor(reg, scope)) {
    const strict = standaloneProse && region === "prose";
    for (const seg of segs) {
      if (!strict) {
        const m = re.exec(seg.text);
        if (m) return { text: m[0], offset: seg.offset + m.index };
        continue;
      }
      const t = seg.text.trim();
      if (!t) continue;
      // `excuse` names text that is vocabulary rather than a claim (see lifecycleExcuse).
      if (excuse && excuse(t)) continue;
      const at = seg.offset + seg.text.indexOf(t);
      if (whole.test(t)) return { text: t, offset: at };
      const m = t.length <= limit ? re.exec(t) : null;
      if (m) return { text: m[0], offset: at + m.index };
    }
  }
  return null;
}

/** Line number of a character offset in the page (1-based). */
function lineOf(html, offset) {
  return html.slice(0, offset).split("\n").length;
}

/**
 * A page that lays out the WHOLE action lifecycle uses its stage names as
 * vocabulary: a status page's chips name stages, they do not state a verdict
 * about the page. Returns a predicate that excuses a standalone stage label from
 * a verdict match, and one that excuses nothing unless every stage is laid out.
 * Two stage names are not a lifecycle, so they do not license a bare VERIFIED.
 */
function lifecycleExcuse(reg) {
  const label = det("lifecycle_label", "");
  const seen = new Set();
  for (const seg of reg.prose ?? []) {
    const m = label.exec(seg.text.trim());
    if (m) seen.add(m[1]);
  }
  // A lifecycle laid out as one sentence (a heading, say) names every stage in
  // one run of prose, even when a stage is highlighted in its own element.
  const complete = RULES.lifecycle_stages.every((s) => seen.has(s)) ||
    (reg.prose_runs ?? []).some(laysOutLifecycle);
  return complete ? (t) => label.test(t) : () => false;
}

/** Does this run of prose name every lifecycle stage, in order? */
function laysOutLifecycle(text) {
  let at = 0;
  for (const s of RULES.lifecycle_stages) {
    const m = new RegExp(`(?<![A-Za-z])${s}(?![A-Za-z])`).exec(text.slice(at));
    if (!m) return false;
    at += m.index + s.length;
  }
  return true;
}

/** Is `src` a file inside `pageDir`, the way a published artifact serves its own files? */
function besidePage(pageDir, src) {
  if (!pageDir || src.startsWith("/")) return false;
  try {
    const dir = realpathSync(pageDir);
    const file = realpathSync(join(dir, src.split(/[?#]/)[0]));
    const rel = relative(dir, file);
    return !rel.startsWith("..") && !isAbsolute(rel) && statSync(file).isFile();
  } catch { return false; }
}

/**
 * Run the shared rule table over a page. No network. The only IO is asking whether
 * a relative script exists in `pageDir`; without `pageDir` it is treated as missing.
 */
export function findings(html, pageDir = null) {
  const out = [];
  const reg = regions(html, RULES.script_exec_types, RULES.quoted_elements, RULES.script_data_types,
    RULES.run_inline_tags ?? []);
  const fire = (code, detail, extra = {}) => {
    const r = byCode.get(code);
    // A rule referenced but not defined is a bug in the table, not a clean page.
    if (!r) throw new Error(`rule "${code}" is not in the rule table`);
    out.push({ severity: r.severity, code, lifecycle: r.lifecycle, detail: detail ?? r.detail, remedy: r.remedy, ...extra });
  };

  // ---- structural: script origins the artifact host refuses, silently -------
  const srcs = [...html.matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi)].map((m) => m[1]);
  for (const src of srcs) {
    // Not an absolute URL (scheme:) or protocol-relative (//): a path, bare or not.
    if (!/^(\/\/|[a-z][a-z0-9+.-]*:)/i.test(src)) {
      if (besidePage(pageDir, src)) fire("SCRIPT_FILE_NOT_READ", `<script src="${src}"> loads a file beside the page, which this scan did not read`);
      else fire("RELATIVE_SCRIPT", `<script src="${src}"> is a relative path`);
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
  // Only code that RUNS can fetch. A URL in a paragraph, or in a text/plain
  // block quoting a page's source, is documentation; flagging it was the bug.
  const ctx = det("fetch_context");
  const fetched = new Set();
  for (const [, segs] of segmentsFor(reg, scopeOf("fetch_context"))) for (const seg of segs) {
    for (const m of seg.text.matchAll(/https?:\/\/([a-z0-9.-]+)[^\s"'`<>]*/gi)) {
      // Context is read inside this segment only: text must not borrow
      // meaning from a line it never touches.
      const around = seg.text.slice(Math.max(0, m.index - 120), m.index + 40);
      if (ctx.test(around)) fetched.add(m[1].toLowerCase());
    }
  }
  for (const host of fetched) {
    fire("RUNTIME_FETCH_BLOCKED", `the page fetches from ${host} at view time`);
  }

  // ---- structural: a verdict nothing in the page could have produced -------
  // "checks" means code that RUNS verifies something — not a page that
  // describes verification. That distinction is the whole point of regions.
  const checks = matchesIn(reg, "verification_present");
  const verdict = matchesIn(reg, "verdict_asserted", "", lifecycleExcuse(reg));
  if (verdict && !checks) {
    // Name the word that fired and where, so the finding can be checked by eye.
    const line = lineOf(html, verdict.offset);
    fire("UNEARNED_VERDICT",
      `${RULES.rules.find((r) => r.code === "UNEARNED_VERDICT").detail} — matched "${verdict.text}" on line ${line}`,
      { matched: verdict.text, line });
  }
  if (checks && !matchesIn(reg, "signed_bytes_present")) fire("CHECK_WITHOUT_BYTES");

  // ---- structural: a verdict fetched from a proof host at view time ---------
  // A <strix-verify> embed is not a check that runs here: it asks a proof host
  // for the verdict when the page is viewed. An artifact host that blocks that
  // request leaves the reader with no verdict and no error, so it is a blocking
  // finding, and the governor's control is what inlines the bytes to close it.
  const embed = matchesIn(reg, "embed_remote");
  if (embed) fire("REMOTE_VERIFICATION", undefined, { matched: embed.text.slice(0, 200), line: lineOf(html, embed.offset) });

  // ---- structural: publishing an artifact publishes everything in it -------
  // Scoped to the whole document ON PURPOSE. Publishing a page publishes every
  // byte of it, so a key pasted into a paragraph is just as leaked as one in a
  // script. For a security rule the safe error is firing too often.
  if (matchesIn(reg, "jwk_private_scalar") && matchesIn(reg, "jwk_ed25519")) fire("PRIVATE_SCALAR_IN_PAGE");

  // ---- structural: what the page is honest about ---------------------------
  // Negative checks: matching more widely means accusing less, so these read
  // the whole document. A scope note is honest whether prose or script paints it.
  if (checks && !matchesIn(reg, "scope_stated")) fire("SCOPE_NOT_STATED");
  if (checks && !matchesIn(reg, "independent_path")) fire("NO_INDEPENDENT_PATH");

  // ---- regex rules from the table ------------------------------------------
  for (const r of RULES.rules) {
    if (r.type !== "regex") continue;
    // A redacting rule must never put the matched value in its own report.
    if (new RegExp(r.pattern).test(html)) fire(r.code);
  }

  // ---- a claim with nothing that checks it (rule table v5) -----------------
  // Raised only when nothing else already blocks, so one absence never produces
  // two findings. Mirrors claim_scanner.py's NO_CHECK_PRESENT exactly.
  if (claimsIn(reg) && !checks && !out.some((f) => f.severity === "blocking")) fire("NO_CHECK_PRESENT");

  return out;
}

/**
 * Does this page present proof to a reader at all?
 *
 * Deliberately WIDER than "runs a check": a page that defers verification to an
 * embed is still making a proof claim, and it is the likeliest to be broken.
 * But scoped to markup, script and data regions, so a page that merely writes
 * ABOUT proof is not governed as though it made one.
 *
 * Exported because govern_artifact.mjs needs the same answer. It used to carry
 * its own copy of this test, which meant the rule table had a second, silent
 * definition that drifted the moment this one was scoped.
 */
export function claimsProof(html) {
  return claimsIn(regions(html, RULES.script_exec_types, RULES.quoted_elements, RULES.script_data_types,
    RULES.run_inline_tags ?? []));
}

/**
 * Does a page present proof by its identifiers or by an uppercase verdict? Rule
 * table v5: verdict words are case-sensitive and count only as a prose assertion
 * (verdict_asserted, the detector UNEARNED_VERDICT uses). Before v5 proof_claim
 * matched "verified" in any case, so ordinary filing wording read as a claim.
 */
function claimsIn(reg) {
  // Rule table v6: a lifecycle legend is vocabulary, so its stage names are not a
  // claim (the same excuse UNEARNED_VERDICT uses). A bare band with no legend still is.
  return matchesIn(reg, "proof_claim") !== null
    || matchesIn(reg, "verdict_asserted", "", lifecycleExcuse(reg)) !== null;
}

/**
 * Does the page carry a check that runs in the reader's browser? This reads the
 * text and runs nothing. Whether the check rejects altered bytes is the tamper
 * run's question, answered by strix-personal, not by this scanner.
 */
export function checkPresent(html) {
  return matchesIn(regions(html, RULES.script_exec_types, RULES.quoted_elements, RULES.script_data_types,
    RULES.run_inline_tags ?? []), "verification_present") !== null;
}

function report(file, html, asJson) {
  const results = findings(html, dirname(file));
  const blocking = results.filter((r) => r.severity === "blocking");
  const advisory = results.filter((r) => r.severity === "advisory");

  if (asJson) {
    console.log(JSON.stringify({
      schema: "strix.artifact_scan/v1", file,
      blocking: blocking.length, advisory: advisory.length,
      // A page making no proof claim is not "governed" — there is nothing here
      // to govern. Reporting it as governed inflates every coverage number.
      claims_proof: claimsProof(html),
      // Does the page carry a check that runs in the reader's browser? Read from the
      // text. Nothing is executed, so this is presence, not a run.
      check_present: checkPresent(html),
      // WRAPPED: the page makes a claim, carries a check, and nothing blocks it.
      // A page making no claim is not governed (there is nothing to govern), and
      // "no blocking finding" alone is not governance.
      governed: claimsProof(html) && checkPresent(html) && blocking.length === 0,
      findings: results,
    }, null, 2));
  } else {
    console.log(`\nStrix artifact scan — ${file}`);
    console.log("=".repeat(60));
    if (results.length === 0 && !claimsProof(html)) {
      console.log("\nThis page makes no proof claim. It names no evidence, runs no");
      console.log("check, and states no verdict — so there is nothing here to govern.");
    } else if (results.length === 0) {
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
