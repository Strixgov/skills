#!/usr/bin/env node
/**
 * Version agreement across the marketplace and the plugins' own documentation.
 *
 * Two things must not drift, and neither was checked before this suite:
 *
 *   1. Each plugin's .claude-plugin/plugin.json is the authority for its version.
 *      The root marketplace.json repeats it per plugin; a stale copy there is
 *      what installers read.
 *   2. A plugin's documentation must not name a different version of ITSELF.
 *      The strix-personal README said 0.2.3 for a plugin shipping 0.5.0, in
 *      install paths and in "this release is ...". Any version token in a
 *      plugin's markdown must be the plugin's own version, or be a package pin
 *      (@scope/name@x.y.z), which names some other package on purpose.
 *
 * Derived, not typed: the expected value is read from plugin.json every run.
 *
 * Run from the repository root: node scripts/test_versions.mjs
 * Exit: 0 all agree · 1 disagreement · 2 cannot read the manifests.
 */
import { readFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { dirname } from "node:path";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p) => readFileSync(join(ROOT, p), "utf8");

let pass = 0, fail = 0;
const ok = (cond, msg) => { if (cond) pass++; else { fail++; console.error("FAIL: " + msg); } };

let marketplace;
try { marketplace = JSON.parse(read(".claude-plugin/marketplace.json")); }
catch (e) { console.error(`cannot read marketplace.json: ${e.message}`); process.exit(2); }

const pluginVersion = (dir) => {
  const p = join(dir, ".claude-plugin", "plugin.json");
  if (!existsSync(p)) return null;
  return JSON.parse(readFileSync(p, "utf8")).version;
};

// ---- 1. marketplace agrees with each plugin.json it points at -------------
for (const entry of marketplace.plugins ?? []) {
  // A remote source (an object) is not vendored in this tree, so there is no plugin.json to compare.
  if (typeof entry.source !== "string") continue;
  const dir = join(ROOT, entry.source);
  const own = pluginVersion(dir);
  if (own === null) continue; // the entry's source is not vendored in this tree
  ok(entry.version === own,
     `marketplace lists ${entry.name} at ${entry.version}, but its plugin.json says ${own}. ` +
     `Set the marketplace entry to ${own}.`);
}

// ---- 2. a plugin's docs name only its own version ------------------------
// A version token that is not a package pin. Lookbehind keeps "@x/y@1.2.3" out
// (a pin names another package); the trailing guard keeps "1.2.3.4" out.
const VERSION_TOKEN = /(?<![@\w.])v?(\d+\.\d+\.\d+)(?![\d]|\.\d)/g;

function markdownUnder(dir) {
  const out = [];
  const walk = (d) => {
    for (const name of readdirSync(d)) {
      if (name === "node_modules" || name.startsWith(".")) continue;
      const p = join(d, name);
      if (statSync(p).isDirectory()) walk(p);
      else if (name.endsWith(".md")) out.push(p);
    }
  };
  walk(dir);
  return out;
}

// Scoped to the two plugins this change touches. Other plugins' docs legitimately
// name the versions of the packages they wrap, so they are not checked here.
for (const plugin of ["strix-personal", "strix-proof-room"]) {
  const dir = join(ROOT, "plugins", plugin);
  const own = pluginVersion(dir);
  ok(own !== null, `${plugin} has no .claude-plugin/plugin.json`);
  if (own === null) continue;
  for (const file of markdownUnder(dir)) {
    const lines = readFileSync(file, "utf8").split("\n");
    lines.forEach((line, i) => {
      for (const m of line.matchAll(VERSION_TOKEN)) {
        ok(m[1] === own,
           `${relative(ROOT, file)}:${i + 1} names ${m[1]}, but ${plugin} is ${own}: ${line.trim().slice(0, 100)}`);
      }
    });
  }
}

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
