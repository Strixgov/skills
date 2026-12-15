// Offline evidence bundles for the Proof Fabric drop adapter.
//
// WHY THIS EXISTS
//
// The adapter used to emit one <strix-verify> embed per record, loaded from
// https://verify.strixgov.com/embed.js. That works on a page you control and
// fails on a page you don't: a sandboxed host — a Claude artifact, a CSP'd
// intranet page, a static mirror — blocks a script from an unlisted origin,
// and blocks it SILENTLY, with no console error on the page. The room then
// renders as a claims list with nothing under it, and the reader cannot tell
// the difference between "not yet verified" and "never going to verify".
//
// So the material travels with the room instead. A bundle carries the exact
// bytes the signature covers, the signature, and the PUBLIC key — about 2.7 KB
// a record — and the visitor's browser does the Ed25519 check itself with
// WebCrypto. No script host, no proof API, no network at view time at all.
//
// WHAT THIS DOES NOT CHANGE
//
// The adapter's law holds: it RENDERS proof, it never DETERMINES it. Nothing
// here emits a static "VERIFIED". The HTML ships saying CHECKING, and the
// verdict is computed in the visitor's browser — the same place as before,
// from bytes they hold rather than bytes a third party serves them.
//
// This module is pure. It fetches nothing; the CLI fetches and passes bundles
// in, which keeps the adapter testable and keeps network policy in one place.

/** Keys that would mean a bundle is carrying material it must never carry. */
const FORBIDDEN_KEY_RE =
  /(privatekey|signingkey|secretkey|secret|seed|mnemonic|passphrase|password|apikey|api_key)/i;

export class BundleError extends Error {
  constructor(message) { super(message); this.name = "BundleError"; }
}
const refuse = (msg) => { throw new BundleError(msg); };

/** Where a record's offline bundle lives, on the already-validated canonical host. */
export function bundleUrlFor(proofBase, sourceId) {
  return `${String(proofBase).replace(/\/$/, "")}/api/public/proof/bundle/${encodeURIComponent(String(sourceId))}`;
}

function scanForSecrets(value, path = "bundle") {
  if (value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    value.forEach((v, i) => scanForSecrets(v, `${path}[${i}]`));
    return;
  }
  for (const [k, v] of Object.entries(value)) {
    // "signingKeyId" names a key; it is not one. A name ending in id/ids is a
    // reference, so it is exempt — without this the scanner refuses every real
    // bundle, and a scanner that always fires teaches people to bypass it.
    const isReference = /ids?$/i.test(k);
    if (!isReference && FORBIDDEN_KEY_RE.test(k)) {
      refuse(`${path}.${k} looks like private material; refusing to inline it`);
    }
    scanForSecrets(v, `${path}.${k}`);
  }
}

/**
 * Fail closed on anything that would make the inlined room misleading or unsafe.
 *
 * The private-key check is the one that matters most here. Referencing a record
 * by URL could never leak a signing key; embedding its key material can. A JWK's
 * `d` IS the private scalar, so a bundle carrying one is refused outright rather
 * than stripped — if a proof surface ever served that, the right response is to
 * stop, not to quietly publish a room built from it.
 */
export function validateBundle(bundle, sourceId, { proofBase } = {}) {
  if (!bundle || typeof bundle !== "object") refuse(`evidence "${sourceId}": bundle is not an object`);
  if (bundle.bundleVersion !== 1) {
    refuse(`evidence "${sourceId}": unsupported bundleVersion ${JSON.stringify(bundle.bundleVersion)} (this adapter renders version 1)`);
  }
  if (bundle.signatureAlgorithm !== "Ed25519") {
    refuse(`evidence "${sourceId}": signatureAlgorithm is ${JSON.stringify(bundle.signatureAlgorithm)}; the in-browser check only does Ed25519`);
  }
  if (typeof bundle.recordCanonicalJson !== "string" || bundle.recordCanonicalJson === "") {
    refuse(`evidence "${sourceId}": bundle has no recordCanonicalJson, so there are no signed bytes to check`);
  }
  if (typeof bundle.signature !== "string" || !/^[A-Za-z0-9_-]+$/.test(bundle.signature)) {
    refuse(`evidence "${sourceId}": signature is missing or is not base64url`);
  }

  const pk = bundle.publicKey;
  if (!pk || typeof pk !== "object") refuse(`evidence "${sourceId}": bundle carries no public key`);
  if (pk.kty !== "OKP" || pk.crv !== "Ed25519" || typeof pk.x !== "string" || pk.x === "") {
    refuse(`evidence "${sourceId}": public key is not an Ed25519 OKP JWK`);
  }
  if ("d" in pk) refuse(`evidence "${sourceId}": publicKey carries "d", the PRIVATE scalar. Refusing to inline it. Report this to Strix; do not publish a room built from this bundle.`);
  scanForSecrets(bundle, `evidence "${sourceId}" bundle`);

  // The bundle must be the record the manifest declared, not a different one.
  let record;
  try { record = JSON.parse(bundle.recordCanonicalJson); }
  catch { return refuse(`evidence "${sourceId}": recordCanonicalJson is not valid JSON`); }
  if (String(record.evidenceId) !== String(sourceId)) {
    refuse(`evidence "${sourceId}": the bundle's signed bytes are for evidence ${JSON.stringify(record.evidenceId)}. Refusing to present one record's signature over another's claims.`);
  }
  if (bundle.record && String(bundle.record.evidenceId) !== String(sourceId)) {
    refuse(`evidence "${sourceId}": bundle.record is evidence ${JSON.stringify(bundle.record.evidenceId)}`);
  }

  return { bundle, record, proofBase };
}

/**
 * Keep only what the browser needs to verify and what a reader needs to judge.
 * A room is a public artifact: it should carry the evidence, not a copy of
 * everything the proof surface happened to return.
 */
export function slimBundle(bundle, sourceId) {
  const { record } = validateBundle(bundle, sourceId);
  const r = bundle.record ?? record;
  return {
    evidenceId: String(sourceId),
    recordCanonicalJson: bundle.recordCanonicalJson,
    signature: bundle.signature,
    signatureAlgorithm: bundle.signatureAlgorithm,
    signingKeyId: bundle.signingKeyId ?? r.signingKeyId ?? null,
    publicKey: { kty: bundle.publicKey.kty, crv: bundle.publicKey.crv, x: bundle.publicKey.x },
    display: {
      capabilityId: r.capabilityId ?? null,
      action: r.action ?? null,
      actorId: r.actorId ?? null,
      actorRole: r.actorRole ?? null,
      createdAt: r.createdAt ?? null,
      environment: r.environment ?? null,
      tenantId: r.tenantId ?? null,
    },
  };
}

/**
 * The in-browser check. It runs on bytes already in the page, so it needs no
 * network; it counts fetch and XMLHttpRequest while it runs and prints the
 * measured number rather than asserting a reassuring zero.
 *
 * Every state it can end in is distinct, because collapsing them is how a page
 * ends up implying more than it checked:
 *   VERIFIED      the signature covers these exact bytes
 *   FAILED        it does not — the bytes or the signature are not what was signed
 *   CANNOT CHECK  this browser has no WebCrypto Ed25519. NOT a verdict on the record.
 */
export const VERIFY_SCRIPT = `
(function () {
  "use strict";
  var el = document.getElementById("strix-evidence-bundles");
  if (!el) { return; }
  var bundles = JSON.parse(el.textContent);
  var calls = 0, realFetch = window.fetch, realOpen = XMLHttpRequest.prototype.open;
  window.fetch = function () { calls++; return realFetch.apply(this, arguments); };
  XMLHttpRequest.prototype.open = function () { calls++; return realOpen.apply(this, arguments); };

  function bytes(b64u) {
    var t = b64u.replace(/-/g, "+").replace(/_/g, "/");
    while (t.length % 4) { t += "="; }
    var raw = atob(t), out = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i++) { out[i] = raw.charCodeAt(i); }
    return out;
  }

  function paint(node, state, text) {
    node.setAttribute("data-strix-state", state);
    var v = node.querySelector("[data-strix-verdict]");
    if (v) { v.textContent = text; }
  }

  function check(b) {
    var node = document.querySelector('[data-strix-evidence="' + b.evidenceId + '"]');
    if (!node) { return Promise.resolve(null); }
    if (!window.crypto || !crypto.subtle) {
      paint(node, "unavailable", "CANNOT CHECK HERE");
      return Promise.resolve(null);
    }
    return crypto.subtle.importKey("jwk",
      { kty: b.publicKey.kty, crv: b.publicKey.crv, x: b.publicKey.x },
      { name: "Ed25519" }, false, ["verify"])
      .then(function (key) {
        return crypto.subtle.verify("Ed25519", key, bytes(b.signature),
          new TextEncoder().encode(b.recordCanonicalJson));
      })
      .then(function (ok) {
        paint(node, ok ? "verified" : "failed", ok ? "VERIFIED" : "SIGNATURE FAILED");
        return ok;
      })
      .catch(function () {
        paint(node, "unavailable", "CANNOT CHECK HERE");
        return null;
      });
  }

  Promise.all(bundles.map(check)).then(function (results) {
    window.fetch = realFetch;
    XMLHttpRequest.prototype.open = realOpen;
    var ok = results.filter(function (r) { return r === true; }).length;
    var bad = results.filter(function (r) { return r === false; }).length;
    var unknown = results.filter(function (r) { return r === null; }).length;
    var summary = document.querySelector("[data-strix-summary]");
    if (!summary) { return; }
    var state = bad > 0 ? "failed" : (unknown > 0 ? "unavailable" : "verified");
    summary.setAttribute("data-strix-state", state);
    var line = bad > 0
      ? bad + " of " + results.length + " records FAILED to verify. Do not rely on them."
      : (unknown > 0
          ? "This browser cannot run the Ed25519 check. The records are unchanged; the check did not run."
          : ok + " of " + results.length + " records verified in this browser.");
    summary.textContent = line + " Network calls made by the check: " + calls + " (counted, not asserted).";
  });
})();
`;
