#!/usr/bin/env node
/**
 * strix-govern-artifact — scan, diagnose, apply, and evidence, in one pass.
 *
 * This exists so a customer can say one sentence — "scan this artifact,
 * diagnose its governance gaps, apply the appropriate Strix controls and
 * provide independently verifiable evidence" — and get a dependable sequence
 * rather than an agent improvising the order.
 *
 * What "apply the appropriate control" means here is deliberately narrow. For a
 * published page there is exactly one control this tool can apply: make the
 * page carry its own proof, so the verdict is computed where the page is read
 * instead of being fetched from somewhere the host will block. It is applied
 * surgically — the page stays the customer's page.
 *
 * Where there is no gap, it says so and changes nothing. Where a gap cannot be
 * closed mechanically, it names the gap and stops. It never edits a page to
 * make a report look better.
 *
 *   govern_artifact.mjs <page.html> [--out fixed.html] [--bundle-dir ./b]
 *                                   [--json] [--dry-run]
 *
 * Exit: 0 governed (or nothing to do) · 1 a gap remains · 2 usage · 3 evidence
 *       unavailable.
 */
import { readFileSync, writeFileSync, existsSync, mkdtempSync, copyFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join, resolve, basename } from "node:path";
import { tmpdir } from "node:os";
import { findings, claimsProof } from "./artifact_scan.mjs";
import { findEmbeds } from "./upgrade_page.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const UPGRADE = join(HERE, "upgrade_page.mjs");
// strix-personal carries the browser tamper run. It may not be installed.
const TAMPER = join(HERE, "..", "..", "strix-personal", "scripts", "strix_test_page.py");

const argv = process.argv.slice(2);
const flag = (f) => argv.includes(f);
const at = (f) => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : null; };
const asJson = flag("--json");
const dryRun = flag("--dry-run");
const file = argv.find((a) => !a.startsWith("-") && a !== at("--out") && a !== at("--bundle-dir"));
if (!file) { process.stderr.write("Usage: govern_artifact.mjs <page.html> [--out f.html] [--bundle-dir ./b] [--json] [--dry-run]\n"); process.exit(2); }

const src = resolve(file);
let html;
try { html = readFileSync(src, "utf8"); }
catch (e) { process.stderr.write(`cannot read ${src}: ${e.message}\n`); process.exit(2); }

const report = {
  schema: "strix.govern_artifact/v1",
  page: basename(src),
  scan_before: null, diagnosis: [], control: null, scan_after: null,
  evidence: null, unchecked: [], outcome: null,
};

// ---- 1. SCAN ---------------------------------------------------------------
const before = findings(html, dirname(src));
report.scan_before = {
  blocking: before.filter((f) => f.severity === "blocking").length,
  advisory: before.filter((f) => f.severity === "advisory").length,
};
report.diagnosis = before.map((f) => ({ code: f.code, severity: f.severity, detail: f.detail, remedy: f.remedy }));

// A page that claims no proof is not ours to govern. Saying so is the answer.
// The test comes from the shared rule table via claimsProof(), NOT from a local
// regex: a second copy here meant a documentation page that merely mentioned
// crypto.subtle.verify was reported as already carrying a check it never had.
if (!claimsProof(html)) {
  report.outcome = "not_a_proof_page";
  report.control = { applied: false, reason: "the page makes no proof claim, so there is no control to apply" };
  report.unchecked.push("nothing — this page makes no proof claim, so there is no control to apply");
  emit(0);
}

// ---- 2. APPLY --------------------------------------------------------------
// Count the embeds the upgrader can ACT ON (those with an evidence id), not the
// tags. A tag with no evidence id cannot be inlined; sending it to the control
// only produces a hidden failure.
const actionableEmbeds = findEmbeds(html).length;
const blocking = before.filter((f) => f.severity === "blocking");
let working = src;

if (blocking.length === 0) {
  // Reached only for a page that makes a claim: NO_CHECK_PRESENT blocks any claim
  // with no check, so a clean page here carries a check. The text says what was
  // observed, not what the browser will do with it: the tamper run decides that.
  report.control = { applied: false, reason: "no blocking gap — the page carries a check that runs in the reader's browser; the tamper run decides whether it holds" };
} else if (actionableEmbeds === 0) {
  // The gap is real but not one this tool can close without rewriting someone
  // else's page. Name it and stop rather than guess.
  report.control = {
    applied: false,
    reason: "a blocking gap remains that cannot be closed mechanically",
    gaps: blocking.map((f) => f.code),
  };
  report.unchecked.push("the gaps above were not fixed; they need the remedy in the diagnosis");
  report.outcome = "gap_remains";
  emit(1);
} else if (dryRun) {
  report.control = { applied: false, reason: "--dry-run: the control was not applied" };
  report.outcome = "dry_run";
  emit(0);
} else {
  const dest = at("--out") ?? join(mkdtempSync(join(tmpdir(), "strix-gov-")), basename(src));
  const args = [UPGRADE, src, "--out", dest, "--json"];
  if (at("--bundle-dir")) args.push("--bundle-dir", at("--bundle-dir"));
  try {
    const out = JSON.parse(execFileSync("node", args, { encoding: "utf8" }));
    report.control = {
      applied: true,
      control: "self-verification: signed bytes inlined, Ed25519 checked in the reader's browser",
      records: out.records, evidence_ids: out.evidence_ids,
      removed_remote_verification: out.removed_scripts,
      wrote: dest,
    };
    working = dest;
  } catch (e) {
    report.control = { applied: false, reason: (e.stderr || e.message || "").toString().trim().slice(0, 400) };
    report.outcome = "control_failed";
    emit(3);
  }
}

// ---- 3. RE-SCAN ------------------------------------------------------------
// Judged as a replacement for the original page, so beside the original's files.
const after = findings(readFileSync(working, "utf8"), dirname(src));
report.scan_after = {
  blocking: after.filter((f) => f.severity === "blocking").length,
  advisory: after.filter((f) => f.severity === "advisory").length,
  remaining: after.map((f) => f.code),
};

// ---- 4. EVIDENCE -----------------------------------------------------------
// The report is our assertion. The page is the evidence: anyone can open it,
// tamper with it, and watch the verdict flip, without trusting us.
if (!existsSync(TAMPER)) {
  report.evidence = { ran: false, reason: "strix-personal is not installed beside this plugin, so the browser tamper run did not happen" };
  report.unchecked.push("whether the page's check REJECTS altered bytes — not established");
} else {
  const dir = mkdtempSync(join(tmpdir(), "strix-ev-"));
  const copy = join(dir, basename(working));
  copyFileSync(working, copy);
  try {
    const out = JSON.parse(execFileSync("python3", [TAMPER, "--root", dir, copy, "--no-record", "--json"],
                                        { encoding: "utf8" }));
    report.evidence = {
      ran: true, passed: out.passed, clean: out.clean_verdict, tampered: out.tampered_verdict,
      network_calls: out.offdisk_requests_blocked, reason: out.reason,
      means: "the page verified untouched and rejected one altered byte, in a browser, with no network",
      does_not_mean: "that the action any record describes was executed",
      verify_it_yourself: "open the page, change one character inside recordCanonicalJson, reload",
    };
    if (!out.passed) report.unchecked.push(`the tamper run did not pass: ${out.reason}`);
  } catch (e) {
    let parsed = null;
    try { parsed = JSON.parse((e.stdout || "").toString()); } catch { /* not JSON */ }
    report.evidence = parsed
      ? { ran: true, passed: false, reason: parsed.reason, detail: parsed.detail }
      : { ran: false, reason: (e.stderr || e.message || "").toString().trim().slice(0, 300) };
    report.unchecked.push("whether the page's check rejects altered bytes — the run did not complete");
  }
}

report.outcome =
  report.scan_after.blocking > 0 ? "gap_remains"
  : report.evidence?.passed ? "governed_and_evidenced"
  : "governed_not_evidenced";

emit(report.scan_after.blocking > 0 ? 1 : 0);

function emit(code) {
  if (report.unchecked.length === 0) report.unchecked.push("nothing");
  if (asJson) { console.log(JSON.stringify(report, null, 2)); process.exit(code); }

  const L = (s = "") => console.log(s);
  L(`\nStrix — govern artifact: ${report.page}`);
  L("=".repeat(68));
  L(`\n  SCAN       ${report.scan_before.blocking} blocking · ${report.scan_before.advisory} advisory`);
  for (const d of report.diagnosis) L(`    [${d.severity}] ${d.code} — ${d.detail}`);

  L(`\n  CONTROL    ${report.control?.applied ? report.control.control : "not applied — " + (report.control?.reason ?? "n/a")}`);
  if (report.control?.applied) {
    L(`             ${report.control.records} record(s): ${report.control.evidence_ids.join(", ")}`);
    if (report.control.removed_remote_verification?.length)
      L(`             removed remote verification: ${report.control.removed_remote_verification.join(", ")}`);
    L(`             wrote ${report.control.wrote}`);
  }

  if (report.scan_after) {
    L(`\n  RE-SCAN    ${report.scan_after.blocking} blocking · ${report.scan_after.advisory} advisory`);
  }

  if (report.evidence) {
    if (report.evidence.ran && report.evidence.passed) {
      L(`\n  EVIDENCE   untouched: ${report.evidence.clean} · altered: ${report.evidence.tampered} · ` +
        `${report.evidence.network_calls} network calls`);
      L(`             means: ${report.evidence.means}`);
      L(`             does NOT mean: ${report.evidence.does_not_mean}`);
      L(`             check it yourself: ${report.evidence.verify_it_yourself}`);
    } else {
      L(`\n  EVIDENCE   not established — ${report.evidence.reason}`);
    }
  }

  L(`\n  UNCHECKED  ${report.unchecked.join("; ")}`);
  L(`\n  OUTCOME    ${report.outcome}`);
  L("\n" + "-".repeat(68));
  L("This report is an assertion by this tool. The evidence is the page: anyone");
  L("can open it, alter a byte, and watch the verdict flip, without trusting us.");
  L("");
  process.exit(code);
}
