#!/usr/bin/env node
/**
 * Run a real tamper cycle against a proof page, in a real browser.
 *
 * WHY A BROWSER AND NOT A LIBRARY CHECK
 *
 * The fact we want to record is narrow: *this page's own check rejected altered
 * bytes*. Re-verifying the signature in Node or Python would establish a
 * different fact — that the bytes and signature are consistent — and would say
 * nothing about whether the page's check runs, is wired to the right bytes, or
 * reports a failure when it should. Those are exactly the ways a proof page
 * goes wrong, so substituting the easier check would record a claim nobody
 * tested. If no browser is available this exits 4 and records nothing.
 *
 * The original file is never written to. Tampering happens on copies in a
 * temp directory, which is removed before exit.
 *
 *   page_tamper.mjs <page.html>    ->  JSON on stdout
 *
 * Exit: 0 cycle completed (read "passed") · 3 page not testable · 4 no browser.
 *
 *   page_tamper.mjs --probe-browser  ->  exit 0 if Playwright resolves, 4 if not
 */
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";

const out = (o, code) => { console.log(JSON.stringify(o, null, 2)); process.exit(code); };

/**
 * Find Playwright's chromium, in this order. The same resolver serves the run
 * and the --probe-browser mode the test suite asks, so the probe and the run
 * cannot disagree about whether a browser is there.
 *
 *   1. the working directory: the project being checked, or the repository root
 *      where CI installs Playwright and walks up from the suite's directory;
 *   2. the plugin's own location, for an install that carries its own modules;
 *   3. NODE_PATH, for a machine that provisions Playwright globally;
 *   4. /opt/node-tools/, where the build container provisions it.
 *
 * Returns null, not a throw, when none resolves: "no browser" is a normal,
 * reportable state, and the caller decides what to record.
 */
export async function loadChromium() {
  const attempts = [
    () => createRequire(process.cwd() + "/"),
    () => createRequire(import.meta.url),
    ...(process.env.NODE_PATH ?? "").split(delimiter).filter(Boolean)
      .map((d) => () => createRequire(join(d, "/"))),
    () => createRequire("/opt/node-tools/"),
  ];
  for (const from of attempts) {
    try {
      const mod = from()("playwright");
      if (mod && mod.chromium) return mod.chromium;
    } catch { /* not here; try the next place */ }
  }
  return null;
}

if (process.argv[2] === "--probe-browser") {
  const found = (await loadChromium()) !== null;
  out({ available: found }, found ? 0 : 4);
}

const file = resolve(process.argv[2] ?? "");
const chromium = await loadChromium();
if (!chromium) {
  out({ passed: false, reason: "no_browser",
        detail: "Playwright is not available, so the page's own check could not be run. " +
                "Nothing was recorded: re-verifying the signature another way would be a " +
                "different claim from the one this signal makes." }, 4);
}

const html = readFileSync(file, "utf8");
const sha = createHash("sha256").update(html).digest("hex");

// The page must carry inlined bundles; there is nothing to tamper with otherwise.
const m = html.match(/<script type="application\/json" id="strix-evidence-bundles">([\s\S]*?)<\/script>/);
if (!m) {
  out({ passed: false, reason: "no_inlined_bundles",
        detail: "The page inlines no evidence bundles, so a tamper run cannot prove its check " +
                "rejects altered bytes. Render it with strix-proof-room first." }, 3);
}

const DIR = mkdtempSync(join(tmpdir(), "strix-tamper-"));
const cleanup = () => { try { rmSync(DIR, { recursive: true, force: true }); } catch {} };

/** Load a page offline and report the verdict it computed for itself. */
async function verdictOf(browser, path) {
  const page = await browser.newPage();
  const offDisk = [];
  await page.route("**", (r) => {
    const u = r.request().url();
    if (u.startsWith("file://")) return r.continue();
    offDisk.push(u);
    return r.abort(); // the check must not be able to phone home for its answer
  });
  await page.goto("file://" + path);
  await page.waitForFunction(
    () => {
      const n = document.querySelector("[data-strix-summary]");
      return n && n.getAttribute("data-strix-state") !== "checking";
    },
    { timeout: 10000 },
  ).catch(() => {});
  const state = await page.getAttribute("[data-strix-summary]", "data-strix-state").catch(() => null);
  const text = await page.textContent("[data-strix-summary]").catch(() => "");
  await page.close();
  return { state, text: (text || "").trim(), offDisk };
}

const browser = await chromium.launch({ args: ["--no-sandbox"] });
try {
  // --- leg 1: the untouched page must verify ------------------------------
  const cleanPath = join(DIR, "clean.html");
  writeFileSync(cleanPath, html);
  const before = await verdictOf(browser, cleanPath);
  if (before.state !== "verified") {
    cleanup(); await browser.close();
    out({ passed: false, reason: "clean_page_did_not_verify", state: before.state,
          detail: `The untouched page reported "${before.state}". A tamper run only means ` +
                  `something if the page verifies to begin with.`, summary: before.text }, 3);
  }

  // --- leg 2: altering the signed bytes must be REJECTED -------------------
  // Flip one character inside recordCanonicalJson — the bytes the signature
  // covers. Nothing else on the page changes.
  const bundlesRaw = m[1];
  const tampered = bundlesRaw.replace(
    /(\\"evidenceId\\":)(\d)/,
    (s0, k, d) => k + (d === "9" ? "8" : String(Number(d) + 1)),
  );
  if (tampered === bundlesRaw) {
    cleanup(); await browser.close();
    out({ passed: false, reason: "could_not_tamper",
          detail: "No signed-bytes field was found to alter, so no tamper run happened. " +
                  "Reporting this rather than recording an untested pass." }, 3);
  }
  const tamperedPath = join(DIR, "tampered.html");
  writeFileSync(tamperedPath, html.replace(bundlesRaw, tampered));
  const after = await verdictOf(browser, tamperedPath);

  // --- leg 3: the original file is untouched -------------------------------
  const shaNow = createHash("sha256").update(readFileSync(file, "utf8")).digest("hex");

  const passed = after.state === "failed" && shaNow === sha;
  out({
    passed,
    reason: passed ? "tamper_rejected"
          : after.state !== "failed" ? "tamper_accepted" : "source_file_modified",
    page_sha256: sha,
    source_unmodified: shaNow === sha,
    clean_verdict: before.state,
    tampered_verdict: after.state,
    offdisk_requests_blocked: before.offDisk.length + after.offDisk.length,
    detail: passed
      ? "The page verified untouched, and REJECTED one altered byte in the bytes its " +
        "signature covers. Both verdicts were computed in the browser with no network."
      : after.state !== "failed"
      ? `The page reported "${after.state}" over altered bytes. Its check does not reject ` +
        `tampering, so no passing signal is justified.`
      : "The source file changed during the run; refusing to record a result about bytes " +
        "that are no longer there.",
    summaries: { clean: before.text, tampered: after.text },
  }, 0);
} finally {
  cleanup();
  await browser.close().catch(() => {});
}
