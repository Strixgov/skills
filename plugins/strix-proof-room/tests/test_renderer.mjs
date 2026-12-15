#!/usr/bin/env node
/**
 * Pins the laws the inlined-bundle renderer must keep. Run: node tests/test_renderer.mjs
 * Exit 0 all pass · 1 any fail.
 */
import { renderRoom, toHtml, renderRoomHtml } from "../lib/drop-adapter.mjs";
import { slimBundle, validateBundle, bundleUrlFor } from "../lib/offline-bundle.mjs";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
let pass = 0, fail = 0;
const ok = (c, m) => { if (c) { pass++; } else { fail++; console.error("FAIL: " + m); } };
const throws = (fn, re, m) => {
  try { fn(); fail++; console.error("FAIL (no throw): " + m); }
  catch (e) { if (re.test(e.message)) pass++; else { fail++; console.error(`FAIL: ${m}\n  got: ${e.message}`); } }
};

const MANIFEST = JSON.parse(readFileSync(join(HERE, "..", "examples", "proof-room-minimal.json"), "utf8"));
const RECORD = JSON.stringify({ schemaVersion: 1, evidenceId: 5686, capabilityId: "demo.capability", action: "demo", createdAt: "2026-10-08T00:00:00Z" });
const BUNDLE = {
  bundleVersion: 1, signatureAlgorithm: "Ed25519", recordCanonicalJson: RECORD,
  signature: "AAAA_BBBB-CCCC", signingKeyId: "key-2026-10",
  publicKey: { kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" },
};
const clone = (o) => JSON.parse(JSON.stringify(o));
const html = (bundles) => toHtml(renderRoom(MANIFEST, { bundles }));

// --- The embed script is gone, and nothing reintroduces a remote script host.
const live = html({ 5686: BUNDLE });
ok(!/verify\.strixgov\.com/.test(live), "no verify.strixgov.com host remains");
ok(!/<strix-verify/.test(live), "no <strix-verify> custom element remains");
ok(!/<script[^>]+src=/.test(live), "page loads NO external script (artifact CSP would block it silently)");

// --- The law: renders proof, never determines it.
ok(/CHECKING/.test(live), "ships saying CHECKING, not a verdict");
ok(!/>VERIFIED</.test(live), "never emits a static VERIFIED in the markup");
ok(/data-strix-state="checking"/.test(live), "record card starts in the checking state");

// --- The signed material actually travels with the page.
ok(live.includes("recordCanonicalJson"), "the exact signed bytes are inlined");
ok(live.includes(BUNDLE.publicKey.x), "the public key is inlined");
ok(/crypto\.subtle\.verify/.test(live), "the in-page check calls WebCrypto directly");

// --- Forwarding survival: proof outlives this page.
ok(live.includes("npx @strixgov/verifier@latest 5686"), "carries the npx verifier command");
ok(live.includes("https://www.strixgov.com/api/public/proof/5686"), "carries the canonical proof URL");
ok(/<noscript>/.test(live), "carries a noscript path for scripts-off readers");

// --- A record with no bundle degrades visibly, never silently.
const bare = html({});
ok(/data-strix-state="absent"/.test(bare), "a record with no bundle is marked absent");
ok(/NOT CHECKED HERE/.test(bare), "an unbundled record says so rather than looking pending forever");
ok(bare.includes("npx @strixgov/verifier@latest 5686"), "an unbundled record still carries the command");

// --- The claim ceiling is stated on the page, not just in our docs.
ok(/does not mean the action it describes was executed/i.test(live), "states that VERIFIED != EXECUTED");

// --- ROADMAP stays separated (pre-existing law, re-pinned).
ok(/data-status="ROADMAP"/.test(live), "roadmap claims stay marked");
ok(/\(roadmap\)/.test(live), "roadmap claims are visibly labelled");

// --- Fail-closed on bundles that would make the room a lie.
const wrongRecord = clone(BUNDLE);
wrongRecord.recordCanonicalJson = JSON.stringify({ evidenceId: 9999 });
throws(() => slimBundle(wrongRecord, "5686"), /signed bytes are for evidence/, "refuses one record's signature over another's claims");

const privKey = clone(BUNDLE);
privKey.publicKey.d = "SECRET_SCALAR";
throws(() => slimBundle(privKey, "5686"), /PRIVATE scalar/, "refuses a JWK carrying the private scalar d");

const badAlg = clone(BUNDLE); badAlg.signatureAlgorithm = "RS256";
throws(() => slimBundle(badAlg, "5686"), /only does Ed25519/, "refuses an algorithm the in-browser check cannot do");

const badVer = clone(BUNDLE); badVer.bundleVersion = 2;
throws(() => slimBundle(badVer, "5686"), /unsupported bundleVersion/, "refuses an unknown bundle version");

const noBytes = clone(BUNDLE); delete noBytes.recordCanonicalJson;
throws(() => slimBundle(noBytes, "5686"), /no recordCanonicalJson/, "refuses a bundle with no signed bytes");

const badSig = clone(BUNDLE); badSig.signature = "not base64url!!";
throws(() => slimBundle(badSig, "5686"), /not base64url/, "refuses a malformed signature");

const secret = clone(BUNDLE); secret.apiKey = "sk-live-xxxx";
throws(() => slimBundle(secret, "5686"), /looks like private material/, "refuses a bundle carrying a secret-shaped key");

// --- ...but an identifier is not material. Regression: signingKeyId must pass.
ok(slimBundle(clone(BUNDLE), "5686").signingKeyId === "key-2026-10",
   "signingKeyId is treated as a reference, not as key material");

// --- JSON embedded in a script block cannot break out of it.
const breakout = clone(BUNDLE);
breakout.recordCanonicalJson = JSON.stringify({ evidenceId: 5686, note: "</script><script>alert(1)</script>" });
const esc = html({ 5686: breakout });
ok(!/<\/script><script>alert/.test(esc), "an inlined </script> cannot close the JSON block early");

// --- A closed room still tells the reader the evidence is verifiable elsewhere.
const expired = clone(MANIFEST);
expired.expiresAt = "2020-01-01T00:00:00Z";
const closed = renderRoomHtml(expired);
ok(/ROOM EXPIRED/.test(closed), "an expired room says so");
ok(closed.includes("npx @strixgov/verifier@latest 5686"), "a closed room still carries the verifier command");
ok(!/recordCanonicalJson/.test(closed), "a closed room inlines no evidence");

// --- Canonical-host re-check still fail-closed (PF-8 / Gate J).
const offHost = clone(MANIFEST);
offHost.evidenceReferences[0].verificationUrl = "https://evil.example.com/api/public/proof/5686";
throws(() => renderRoomHtml(offHost), /./, "refuses a non-canonical verification host");

// --- Bundle URL is built on the canonical origin the manifest declared.
ok(bundleUrlFor("https://www.strixgov.com", "5686") === "https://www.strixgov.com/api/public/proof/bundle/5686",
   "bundle URL is derived from the canonical origin");

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
