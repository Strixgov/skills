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

// ---- lifecycle stage labels (rule table v3) --------------------------------
// The action lifecycle prints its own stage names as labels. A chip row whose
// last chip reads VERIFIED, a tile reading "Reached VERIFIED", and a heading
// ending in the same word are not verdicts. See the v3 note in the rule table.
const STAGE_SET = new Set(RULES.lifecycle_stages ?? []);
const STAGE_VERB_LABEL = new RegExp(
  `^(?:${(RULES.lifecycle_stage_verbs ?? []).join("|")})\\s+(?:${[...STAGE_SET].join("|")})$`,
);
const STAGE_RUN_MIN = RULES.lifecycle_run_min_stages ?? 3;
// Separators between chips: arrows, bullets, pipes, slashes, dashes, commas, whitespace.
const STAGE_SEPARATORS = /->|[\s→›·|/—–,-]+/;
const clip = (s, n = 80) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

/** The words of a text node, with separators removed. Empty for separator-only text. */
function stageTokens(text) {
  return text.split(STAGE_SEPARATORS).filter(Boolean);
}

/**
 * The prose segments that are lifecycle stage labels rather than verdicts.
 *
 * A run is consecutive prose segments in document order that contain only stage
 * words and separators. Ordinary prose breaks a run. A run of at least
 * lifecycle_run_min_stages stage words marks every segment in it that carries
 * the word VERIFIED. The rule is local: a legend elsewhere on the page does not
 * reach a verdict band that stands apart from it.
 *
 * @returns {Set<object>} the segment objects (identity) that are stage labels
 */
export function stageLabelSegments(prose) {
  const labels = new Set();
  let run = [];
  let stages = 0;
  const close = () => {
    if (stages >= STAGE_RUN_MIN) {
      for (const s of run) if (stageTokens(s.text).includes("VERIFIED")) labels.add(s);
    }
    run = [];
    stages = 0;
  };
  for (const seg of prose) {
    const toks = stageTokens(seg.text);
    if (toks.every((t) => STAGE_SET.has(t))) {
      run.push(seg);
      stages += toks.length;
    } else {
      close();
    }
  }
  close();
  return labels;
}

/**
 * The first text the detector matches in the regions it is ALLOWED to match,
 * or null. Returning the text, not just a boolean, is what lets a finding say
 * what it fired on.
 *
 * Segments are tested one at a time. "prose_standalone" additionally requires
 * the match to be the point of the text node rather than a word inside a
 * sentence: either the node is nothing but the match, or it is short enough
 * that it reads as a verdict band and not as prose about one.
 *
 * With stageLabels, prose that is a lifecycle stage label is not a match.
 */
function firstMatchIn(reg, name, flags = "i", { stageLabels = false } = {}) {
  const scope = scopeOf(name);
  const re = det(name, flags);
  // The standalone rule is about PROSE. It must not be applied to markup or
  // script segments that happen to share a mixed scope.
  const standaloneProse = scope.includes("prose_standalone") && !scope.includes("prose");
  const whole = new RegExp(`^(?:${RULES.detectors[name]})$`, flags);
  const limit = RULES.prose_standalone_max_chars ?? 40;
  const labels = stageLabels ? stageLabelSegments(reg.prose ?? []) : null;
  for (const [region, segs] of segmentsFor(reg, scope)) {
    const strict = standaloneProse && region === "prose";
    for (const seg of segs) {
      if (!strict) { if (re.test(seg.text)) return seg.text.trim(); continue; }
      const t = seg.text.trim();
      if (!t) continue;
      if (labels?.has(seg)) continue;
      if (stageLabels && STAGE_VERB_LABEL.test(t)) continue;
      if (whole.test(t)) return t;
      if (t.length <= limit && re.test(t)) return t;
    }
  }
  return null;
}

/** Does this detector match anywhere it is ALLOWED to match? */
function matchesIn(reg, name, flags = "i", opts) {
  return firstMatchIn(reg, name, flags, opts) !== null;
}

/** Run the shared rule table over a page. Pure: no IO, no network. */
export function findings(html) {
  const out = [];
  const reg = regions(html, RULES.script_exec_types, RULES.quoted_elements, RULES.script_data_types);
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
  const verdict = firstMatchIn(reg, "verdict_asserted", "", { stageLabels: true });
  if (verdict !== null && !checks) {
    // Say what was matched. A rule that names only itself leaves the reviewer
    // to extract the page text by hand to learn why it fired.
    fire("UNEARNED_VERDICT", `${byCode.get("UNEARNED_VERDICT").detail}. Matched text: "${clip(verdict)}"`);
  }
  if (checks && !matchesIn(reg, "signed_bytes_present")) fire("CHECK_WITHOUT_BYTES");
  // An embed is a claim the page does not carry out. Without its own check, the
  // verdict depends on a remote script the host may block. See rule table v4.
  if (matchesIn(reg, "embed_element") && !checks) fire("EMBED_WITHOUT_CHECK");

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
  // Stage labels are lifecycle positions, not claims: a Governance view that
  // prints a row of stage chips is not itself a proof page.
  return matchesIn(regions(html, RULES.script_exec_types, RULES.quoted_elements, RULES.script_data_types),
    "proof_claim", "i", { stageLabels: true });
}

function report(file, html, asJson) {
  const results = findings(html);
  const blocking = results.filter((r) => r.severity === "blocking");
  const advisory = results.filter((r) => r.severity === "advisory");

  if (asJson) {
    console.log(JSON.stringify({
      schema: "strix.artifact_scan/v1", file,
      blocking: blocking.length, advisory: advisory.length,
      // A page making no proof claim is not "governed" — there is nothing here
      // to govern. Reporting it as governed inflates every coverage number.
      claims_proof: claimsProof(html),
      governed: blocking.length === 0,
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
