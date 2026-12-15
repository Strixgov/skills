#!/usr/bin/env node
/**
 * strix-upgrade-page — apply the self-verification control to a page that
 * already exists, without replacing it.
 *
 * WHY THIS IS NOT `strix-proof-room`
 *
 * The renderer builds a room FROM A MANIFEST. Pointing it at a customer's page
 * would throw their page away and leave our template in its place — their
 * layout, copy and branding gone, in the name of governance. That is not a fix.
 *
 * So this is surgical. It finds the parts of the page that delegate
 * verification to a remote script, replaces exactly those with the signed bytes
 * and an in-browser Ed25519 check, and leaves every other byte alone. The page
 * stays the customer's page; only the thing that could not work where it is
 * published changes.
 *
 * What it changes, and nothing else:
 *   - <script src="…embed.js"> that an artifact host blocks silently  -> removed
 *   - <strix-verify evidence-id proof-base>                           -> a card
 *     that ships saying CHECKING and reaches its own verdict in the browser
 *   - appends the inlined bundles + the verification script before </body>
 *
 * It refuses rather than guessing: a non-canonical proof host, a bundle whose
 * signed bytes are for another record, or a page with nothing to upgrade.
 *
 *   upgrade_page.mjs <page.html> [--out out.html] [--bundle-dir ./b] [--json]
 *
 * Exit: 0 upgraded · 1 nothing to upgrade · 2 usage · 3 evidence unavailable.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { slimBundle, validateBundle, bundleUrlFor, VERIFY_SCRIPT } from "../lib/offline-bundle.mjs";
import { verifierCommand } from "../lib/drop-adapter.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const CANONICAL_HOSTS = new Set(["www.strixgov.com", "strixgov.com"]);

const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;")
  .replace(/>/g, "&gt;").replace(/"/g, "&quot;");

/** Every <strix-verify> on the page, with its attributes. */
export function findEmbeds(html) {
  const out = [];
  const re = /<strix-verify\b([^>]*)>([\s\S]*?)<\/strix-verify\s*>|<strix-verify\b([^>]*)\/?>/gi;
  for (const m of html.matchAll(re)) {
    const attrs = m[1] ?? m[3] ?? "";
    const id = /evidence-id\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1];
    const base = /proof-base\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1];
    if (id) out.push({ raw: m[0], sourceId: id, proofBase: base ?? "https://www.strixgov.com" });
  }
  return out;
}

/** The fail-closed host re-check (PF-8 / Gate J) applied to an embed's proof-base. */
export function assertCanonical(proofBase, sourceId) {
  let u;
  try { u = new URL(proofBase); } catch { throw new Error(`evidence "${sourceId}": proof-base ${JSON.stringify(proofBase)} is not a URL`); }
  if (u.protocol !== "https:") throw new Error(`evidence "${sourceId}": proof-base must be https`);
  if (!CANONICAL_HOSTS.has(u.hostname)) {
    throw new Error(`evidence "${sourceId}": proof-base host "${u.hostname}" is not a canonical Strix host. ` +
                    `Refusing to inline evidence fetched from somewhere else.`);
  }
  return u.origin;
}

function card(ev, bundle) {
  const d = bundle.display;
  const rows = [["Capability", d.capabilityId], ["Action", d.action], ["Actor", d.actorId],
                ["Recorded", d.createdAt], ["Environment", d.environment],
                ["Signing key", bundle.signingKeyId]]
    .filter(([, v]) => v)
    .map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("");
  const url = `${ev.origin}/api/public/proof/${encodeURIComponent(ev.sourceId)}`;
  return (
    `<article class="strix-evidence" data-strix-evidence="${esc(ev.sourceId)}" data-strix-state="checking">` +
    `<h3>Record ${esc(ev.sourceId)} <span data-strix-verdict>CHECKING…</span></h3>` +
    (rows ? `<dl>${rows}</dl>` : "") +
    `<p class="strix-scope">Signed evidence, record only. A verified signature means this record is ` +
    `unchanged since it was signed. It does not mean the action it describes was executed.</p>` +
    `<p class="strix-independent">Independent of this page: <a href="${esc(url)}">${esc(url)}</a> ` +
    `· <code>${esc(verifierCommand(ev.sourceId))}</code></p>` +
    `<noscript><p>Scripts are off, so the in-page check did not run. Use the link or the command above.</p></noscript>` +
    `</article>`
  );
}

async function loadBundle(ev, bundleDir) {
  if (bundleDir) {
    const file = join(bundleDir, `${ev.sourceId}.json`);
    const parsed = JSON.parse(readFileSync(file, "utf8"));
    validateBundle(parsed, ev.sourceId);
    return parsed;
  }
  const url = bundleUrlFor(ev.origin, ev.sourceId);
  const res = await fetch(url, { headers: { accept: "application/json" } });
  if (!res.ok) throw new Error(`evidence "${ev.sourceId}": ${url} returned HTTP ${res.status}`);
  const parsed = await res.json();
  validateBundle(parsed, ev.sourceId);
  return parsed;
}

/** Apply the control. Pure given its bundles; the CLI does the fetching. */
export function upgrade(html, embeds, bundles) {
  let out = html;
  const removedScripts = [];

  // 1. Remove script tags whose only job was to fetch a verdict from elsewhere.
  out = out.replace(/<script\b[^>]*\bsrc\s*=\s*["']([^"']*)["'][^>]*>\s*<\/script\s*>/gi, (m, src) => {
    if (/\bverify\.strixgov\.com\b|\bembed\.js\b/i.test(src)) { removedScripts.push(src); return ""; }
    return m;
  });

  // 2. Replace each embed in place. Everything around it is untouched.
  for (const ev of embeds) {
    out = out.replace(ev.raw, card(ev, bundles.get(String(ev.sourceId))));
  }

  // 3. Append the evidence and the check. </body> if there is one, else the end.
  const slim = embeds.map((ev) => bundles.get(String(ev.sourceId)));
  const payload =
    `\n<p data-strix-summary data-strix-state="checking">Checking ${slim.length} signed ` +
    `record${slim.length === 1 ? "" : "s"} in this browser…</p>\n` +
    `<script type="application/json" id="strix-evidence-bundles">` +
    JSON.stringify(slim).replace(/</g, "\\u003c") + `</script>\n` +
    `<script>${VERIFY_SCRIPT}</script>\n`;
  out = /<\/body\s*>/i.test(out) ? out.replace(/<\/body\s*>/i, payload + "</body>") : out + payload;

  return { html: out, removedScripts };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const argv = process.argv.slice(2);
  const at = (f) => { const i = argv.indexOf(f); return i >= 0 ? argv[i + 1] : null; };
  const asJson = argv.includes("--json");
  const file = argv.find((a) => !a.startsWith("-") && a !== at("--out") && a !== at("--bundle-dir"));
  const die = (c, m) => { process.stderr.write(`strix-upgrade-page: ${m}\n`); process.exit(c); };
  if (!file) die(2, "Usage: upgrade_page.mjs <page.html> [--out out.html] [--bundle-dir ./b] [--json]");

  let html;
  try { html = readFileSync(file, "utf8"); } catch (e) { die(2, `cannot read ${file}: ${e.message}`); }

  const embeds = findEmbeds(html);
  if (embeds.length === 0) {
    // Not a failure of the page — there may be nothing here that needs the control.
    if (asJson) console.log(JSON.stringify({ upgraded: false, reason: "no_embeds", records: 0 }, null, 2));
    else process.stderr.write("strix-upgrade-page: no <strix-verify> elements found; nothing to upgrade.\n");
    process.exit(1);
  }

  const bundles = new Map();
  for (const ev of embeds) {
    try { ev.origin = assertCanonical(ev.proofBase, ev.sourceId); }
    catch (e) { die(3, e.message); }
    try { bundles.set(String(ev.sourceId), slimBundle(await loadBundle(ev, at("--bundle-dir")), ev.sourceId)); }
    catch (e) { die(3, `${e.message}\n  Nothing was written. The page still delegates verification.`); }
  }

  const { html: out, removedScripts } = upgrade(html, embeds, bundles);
  const dest = at("--out");
  if (dest) writeFileSync(dest, out); else process.stdout.write(out);

  const summary = {
    upgraded: true, records: embeds.length,
    evidence_ids: embeds.map((e) => e.sourceId),
    removed_scripts: removedScripts,
    bytes_before: html.length, bytes_after: out.length,
    out: dest ?? "(stdout)",
  };
  if (asJson) console.log(JSON.stringify(summary, null, 2));
  else if (dest) {
    process.stderr.write(
      `strix-upgrade-page: ${embeds.length} record${embeds.length === 1 ? "" : "s"} now verify in the ` +
      `reader's browser; removed ${removedScripts.length} remote verification script` +
      `${removedScripts.length === 1 ? "" : "s"}. Wrote ${dest}\n`);
  }
}
