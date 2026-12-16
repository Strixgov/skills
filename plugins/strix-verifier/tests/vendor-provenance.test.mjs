#!/usr/bin/env node
/**
 * The vendored @strixgov/verifier is a verbatim copy of a published package.
 * vendor/PROVENANCE.json says so with a digest over the extracted tree. This
 * recomputes that digest and fails on any manual edit, so the note in
 * PROVENANCE.json ("CI recomputes to detect any manual edit") is true.
 *
 * Run: node tests/vendor-provenance.test.mjs   (exit 0 pass, 1 fail)
 */
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const VENDOR = join(ROOT, "vendor", "strixgov-verifier");
let pass = 0, fail = 0;
const ok = (c, m) => { if (c) pass++; else { fail++; console.error("FAIL: " + m); } };

// Same algorithm as scripts/vendor-verifier.mjs treeDigest(): files sorted by
// relative path, each contributing "<relpath>\0<content>\0".
const walk = (d) => readdirSync(d, { withFileTypes: true }).flatMap((e) => {
  const p = join(d, e.name);
  return e.isDirectory() ? walk(p) : [p];
});
function treeDigest(root) {
  const h = createHash("sha256");
  for (const f of walk(root).sort()) {
    h.update(relative(root, f).replace(/\\/g, "/"));
    h.update("\0");
    h.update(readFileSync(f));
    h.update("\0");
  }
  return h.digest("hex");
}

const prov = JSON.parse(readFileSync(join(ROOT, "vendor", "PROVENANCE.json"), "utf8"));
const config = JSON.parse(readFileSync(join(ROOT, "config.json"), "utf8"));
const pkg = JSON.parse(readFileSync(join(VENDOR, "package.json"), "utf8"));

ok(treeDigest(VENDOR) === prov.vendoredTreeSha256,
   "the vendored tree no longer matches vendor/PROVENANCE.json: a file was edited by hand. Re-vendor with scripts/vendor-verifier.mjs");
ok(prov.version === pkg.version, `PROVENANCE says ${prov.version} but the vendored package.json is ${pkg.version}`);
ok(config.verifierVersion === prov.version,
   `config.json pins verifier ${config.verifierVersion}, but the vendored copy is ${prov.version}`);
ok(prov.source === "npm" && /^sha512-/.test(prov.tarballIntegrity),
   "PROVENANCE pins the npm registry artifact by sha512 integrity");

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
