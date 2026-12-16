#!/usr/bin/env node
/**
 * Release agreement: the marketplace listing, each plugin's manifest, and the
 * version its own README tells a reader to expect must name the same release.
 *
 * Shipped 0.5.0 advertised 0.2.4 (strix-personal) and 0.1.0 (strix-proof-room) in
 * the marketplace, and its README said 0.2.3, while the manifests said 0.5.0.
 * A reader following the README would install or look for a version that does
 * not exist. This fails the build when any of the four disagree.
 *
 * Run from the repository root: node scripts/test_release_versions.mjs
 * Exit 0 agree · 1 disagree.
 */
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p) => readFileSync(join(ROOT, p), "utf8");
const json = (p) => JSON.parse(read(p));

let pass = 0, fail = 0;
const ok = (cond, msg) => { if (cond) pass++; else { fail++; console.error("FAIL: " + msg); } };

// ---- every locally sourced plugin: listing == manifest --------------------
const market = json(".claude-plugin/marketplace.json");
const local = market.plugins.filter((p) => typeof p.source === "string");
ok(local.length >= 2, "the marketplace lists at least two locally sourced plugins (the check would be vacuous otherwise)");
const manifests = {};
for (const entry of local) {
  const manifest = json(join(entry.source, ".claude-plugin", "plugin.json"));
  manifests[entry.name] = manifest.version;
  ok(manifest.name === entry.name, `${entry.name}: the marketplace names it ${entry.name}, its manifest names it ${manifest.name}`);
  ok(manifest.version === entry.version,
     `${entry.name}: marketplace advertises ${entry.version}, its plugin.json is ${manifest.version}`);
}

// ---- each plugin's README names the version a reader should expect -------
// Only the statements that name THIS plugin's release are checked. A README can
// mention other products' versions; those are not claims about this release.
const versionIn = (text, re) => [...text.matchAll(re)].map((m) => m[1]);
const checkReadme = (plugin, { must, mustNot }) => {
  const text = read(join("plugins", plugin, "README.md"));
  const want = manifests[plugin];
  for (const re of must) {
    const found = versionIn(text, re);
    ok(found.length > 0, `${plugin} README: no statement matching ${re} (the check would be vacuous)`);
    for (const v of found) ok(v === want, `${plugin} README says ${v} where its release is ${want} (${re})`);
  }
  for (const re of mustNot) {
    for (const v of versionIn(text, re)) ok(v === want, `${plugin} README names ${v}; its release is ${want} (${re})`);
  }
};

checkReadme("strix-personal", {
  must: [/This release is \*\*(\d+\.\d+\.\d+)\*\*/g],
  mustNot: [/\bv(\d+\.\d+\.\d+)\b/g, /strix-personal\/(\d+\.\d+\.\d+)\//g],
});
checkReadme("strix-proof-room", {
  must: [],
  mustNot: [/\bv(\d+\.\d+\.\d+)\b/g, /strix-proof-room\/(\d+\.\d+\.\d+)\//g],
});

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
