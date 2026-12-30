/**
 * Key resolution for Signed Evidence v1 — deterministic evaluation of eligible
 * candidates (verification-result spec: docs/specs/signed-evidence-verification-result-v1.md).
 *
 * Why this exists. One kid can legitimately name more than one public key
 * (production serves two under `strix-prod-2026-05`). RFC 7517 makes `kid` a
 * hint, so "which key signed this?" cannot be answered by the kid alone. This
 * module answers it in three ordered steps and never by JWKS order:
 *
 *   1. STRUCTURAL eligibility  — OKP / Ed25519, 32-byte `x`, and, where the JWK
 *      declares them, `use: sig`, `alg: EdDSA`, `key_ops` containing `verify`.
 *      An ineligible JWK is skipped, never thrown on: a malformed neighbour must
 *      not hide a valid key (and a lone malformed key must not read as tampering).
 *   2. STANDING eligibility    — only when the JWK carries standing metadata
 *      (`strix_status`, `strix_not_before`, `strix_not_after`, `strix_revoked_at`,
 *      `strix_environments`). Evaluated against the SIGNED createdAt/environment,
 *      never the clock and never process.env. A JWK with no metadata has standing
 *      NOT_ESTABLISHED: the JWKS then says nothing about whether the key was
 *      authorised for this record, and that is reported, not assumed.
 *   3. DETERMINISTIC trial     — eligible candidates are de-duplicated by public-key
 *      fingerprint and tried in fingerprint order (so JWKS order cannot change the
 *      outcome). Exactly one validating fingerprint is a resolution; two distinct
 *      validating fingerprints is an ambiguity and is never resolved by picking one.
 *
 * Nothing here relaxes a check. It only decides WHICH keys are tried, and records
 * which one validated.
 */
import crypto from "node:crypto";


/**
 * Kid matching for the Signed Evidence v1 verification path (SE-KR-07). IDENTICAL in Node, Python and the browser
 * embed: exact kid, else an EXPLICIT alias table. No case folding, no suffix matching, no union of near-matches.
 * A JWKS entry whose kid merely differs in case is NOT a candidate unless the table names it.
 * Add an entry only for a documented incident; never generalise.
 */
export const LEGACY_KID_ALIASES = Object.freeze({
  // ~727 production records were minted with an uppercase env segment by a signer-config defect (issue #1306).
  // jwks-kid-casing-allow: documented legacy alias key (issue #1306); the uppercase form is the historical record kid, matched explicitly, never by case folding.
  "strix-PROD-2026-05": "strix-prod-2026-05",
});

/** @returns {{matches: object[], basis: "exact"|"legacy-alias"|"none"}} */
export function matchKid(kid, jwks) {
  const keys = Array.isArray(jwks?.keys) ? jwks.keys.filter((k) => k && typeof k === "object") : [];
  if (typeof kid !== "string") return { matches: [], basis: "none" };
  const exact = keys.filter((k) => k.kid === kid);
  if (exact.length) return { matches: exact, basis: "exact" };
  const target = Object.prototype.hasOwnProperty.call(LEGACY_KID_ALIASES, kid) ? LEGACY_KID_ALIASES[kid] : undefined;
  if (target !== undefined) {
    const aliased = keys.filter((k) => k.kid === target);
    if (aliased.length) return { matches: aliased, basis: "legacy-alias" };
  }
  return { matches: [], basis: "none" };
}

const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/** `sha256:<hex>` over the 32 raw public-key bytes. Null when `x` is not a 32-byte base64url value. */
export function jwkFingerprint(jwk) {
  const raw = rawKeyBytes(jwk);
  return raw ? `sha256:${crypto.createHash("sha256").update(raw).digest("hex")}` : null;
}

function rawKeyBytes(jwk) {
  if (!jwk || typeof jwk.x !== "string" || !/^[A-Za-z0-9_-]+$/.test(jwk.x)) return null;
  const raw = Buffer.from(jwk.x, "base64url");
  return raw.length === 32 ? raw : null;
}

/** Structural check. Returns null when eligible, else a stable reason string. */
export function structuralIneligibility(jwk) {
  if (!jwk || typeof jwk !== "object") return "MALFORMED_JWK";
  if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519") return "UNSUPPORTED_ALGORITHM";
  if (jwk.alg !== undefined && jwk.alg !== "EdDSA") return "UNSUPPORTED_ALGORITHM";
  if (jwk.use !== undefined && jwk.use !== "sig") return "KEY_NOT_FOR_SIGNATURE_VERIFICATION";
  if (jwk.key_ops !== undefined && !(Array.isArray(jwk.key_ops) && jwk.key_ops.includes("verify"))) {
    return "KEY_NOT_FOR_SIGNATURE_VERIFICATION";
  }
  if (!rawKeyBytes(jwk)) return "MALFORMED_JWK";
  return null;
}

const STANDING_FIELDS = [
  "strix_status",
  "strix_not_before",
  "strix_not_after",
  "strix_revoked_at",
  "strix_environments",
];

/**
 * MINIMUM authoritative standing evidence (SE-KR-01). Standing is ESTABLISHED only when the JWK states ALL of:
 *   strix_status (active|retired|revoked), strix_not_before, strix_environments (non-empty list of strings);
 * plus strix_not_after when status is retired, and strix_revoked_at when status is revoked. Anything less is
 * NOT_ESTABLISHED (STANDING_METADATA_INCOMPLETE): metadata that is present but partial is never read as
 * authorization. Evidence of INVALIDITY in partial metadata (wrong environment, outside window, revoked) still FAILS.
 */
export const REQUIRED_STANDING_FIELDS = ["strix_status", "strix_not_before", "strix_environments"];

// Timestamp semantics (SE-KR-04), identical in the Python verifier:
// RFC 3339 only, uppercase T and Z, calendar-valid (leap years honoured), hour 0-23, minute 0-59, second 0-59
// (leap second 60 is refused), numeric offset hh 00-23 / mm 00-59, 1-9 fractional digits. Instants are compared
// as exact integer nanoseconds since the epoch, so offsets and fractional precision never round.
const RFC3339 = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(?:Z|([+-])(\d{2}):(\d{2}))$/;
function daysFromCivil(y, m, d) {
  y -= m <= 2 ? 1 : 0;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}
const isLeap = (y) => (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
/** @returns {bigint|null} exact nanoseconds since the Unix epoch, or null if not a valid RFC 3339 instant */
export function parseInstantNs(v) {
  if (typeof v !== "string") return null;
  const m = RFC3339.exec(v);
  if (!m) return null;
  const [y, mo, d, h, mi, se] = [m[1], m[2], m[3], m[4], m[5], m[6]].map(Number);
  if (y < 1 || mo < 1 || mo > 12) return null;
  const dim = [31, isLeap(y) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1];
  if (d < 1 || d > dim || h > 23 || mi > 59 || se > 59) return null;
  let offsetSec = 0;
  if (m[8] !== undefined) {
    const oh = Number(m[9]);
    const om = Number(m[10]);
    if (oh > 23 || om > 59) return null;
    offsetSec = (m[8] === "-" ? -1 : 1) * (oh * 3600 + om * 60);
  }
  const secs = BigInt(daysFromCivil(y, mo, d)) * 86400n + BigInt(h * 3600 + mi * 60 + se) - BigInt(offsetSec);
  const frac = BigInt((m[7] ?? "").padEnd(9, "0") || "0");
  return secs * 1000000000n + frac;
}

const RANK = { ESTABLISHED: 0, NOT_ESTABLISHED: 1, UNDETERMINABLE: 2, FAILED: 3 };
const st = (state, reason = null, note = null, timeBasis = null, missing = null) => ({ state, reason, note, timeBasis, missing });

/**
 * Standing of one structurally-eligible JWK for one signed record.
 * `signed.createdAt` is the signer's CLAIMED time (SE-KR-03). `assertedSigningTime` is a caller-supplied instant: it is
 * NOT authenticated and NOT bound to the evidence, so it is never independent evidence (SE-KR-06). It is stricter-only:
 * it can prove INVALIDITY (outside the window / at-or-after revocation) but can never establish standing. A bounded key
 * (retired, not_after, revoked) therefore never reaches ESTABLISHED on any time the verifier cannot authenticate.
 * @returns {{state:"ESTABLISHED"|"NOT_ESTABLISHED"|"FAILED"|"UNDETERMINABLE", reason:string|null, note:string|null, timeBasis:string|null, missing:string[]|null}}
 */
export function evaluateStanding(jwk, signed, ctx = {}) {
  if (!STANDING_FIELDS.some((f) => jwk[f] !== undefined)) return st("NOT_ESTABLISHED", "NO_STANDING_METADATA");
  const claimed = parseInstantNs(signed?.createdAt);
  let asserted = null;
  if (ctx.assertedSigningTime !== undefined && ctx.assertedSigningTime !== null) {
    asserted = parseInstantNs(ctx.assertedSigningTime);
    if (asserted === null) return st("UNDETERMINABLE", "ASSERTED_SIGNING_TIME_MALFORMED");
  }
  const bad = (reason) => st("UNDETERMINABLE", reason);
  if (jwk.strix_status !== undefined && !["active", "retired", "revoked"].includes(jwk.strix_status)) return bad("KEY_METADATA_MALFORMED");
  if (jwk.strix_environments !== undefined) {
    const e = jwk.strix_environments;
    if (!Array.isArray(e) || e.length === 0 || !e.every((x) => typeof x === "string")) return bad("KEY_METADATA_MALFORMED");
    if (typeof signed?.environment !== "string") return bad("KEY_ENVIRONMENT_UNDETERMINABLE");
    if (!e.includes(signed.environment)) return st("FAILED", "KEY_ENVIRONMENT_MISMATCH");
  }
  const nb = jwk.strix_not_before === undefined ? undefined : parseInstantNs(jwk.strix_not_before);
  const na = jwk.strix_not_after === undefined ? undefined : parseInstantNs(jwk.strix_not_after);
  const rv = jwk.strix_revoked_at === undefined ? undefined : parseInstantNs(jwk.strix_revoked_at);
  if (nb === null || na === null || rv === null) return bad("KEY_METADATA_MALFORMED");
  if ((nb !== undefined || na !== undefined || rv !== undefined) && claimed === null) return bad("SIGNING_TIME_UNDETERMINABLE");
  // A time is evidence of INVALIDITY if the claim OR the independent time falls outside; either alone suffices.
  for (const t of [claimed, asserted]) {
    if (t === null) continue;
    if (nb !== undefined && t < nb) return st("FAILED", "KEY_OUTSIDE_VALIDITY_WINDOW");
    if (na !== undefined && t > na) return st("FAILED", "KEY_OUTSIDE_VALIDITY_WINDOW");
    if (rv !== undefined && t >= rv) return st("FAILED", "KEY_REVOKED_BEFORE_SIGNING");
  }
  if (jwk.strix_status === "revoked" && rv === undefined) return bad("KEY_REVOCATION_TIME_ABSENT");
  const missing = REQUIRED_STANDING_FIELDS.filter((f) => jwk[f] === undefined);
  if (jwk.strix_status === "retired" && na === undefined) missing.push("strix_not_after");
  if (missing.length) return st("NOT_ESTABLISHED", "STANDING_METADATA_INCOMPLETE", null, null, missing);
  const bounded = na !== undefined || rv !== undefined || jwk.strix_status !== "active";
  if (bounded) {
    return st("NOT_ESTABLISHED", "SIGNING_TIME_NOT_INDEPENDENT", rv !== undefined ? "REVOKED_AFTER_CLAIMED_SIGNING" : "CLAIMED_WITHIN_BOUNDS", "SIGNED_CLAIM");
  }
  return st("ESTABLISHED", null, null, "SIGNED_CLAIM");
}

/**
 * @param {object} p
 * @param {object[]} p.matches        JWKs whose kid matched (exact or via an explicit alias)
 * @param {string}   p.matchBasis     "exact" | "legacy-alias" | "redacted-suffix"
 * @param {object}   p.signed         the signed payload (createdAt, environment)
 * @returns {{eligible: object[], candidates: object[], outcome: string|null}}
 *   outcome null => try `eligible`; otherwise a terminal key-resolution outcome:
 *   NO_STRUCTURALLY_ELIGIBLE_KEY | NO_STANDING_ELIGIBLE_KEY | KEY_STANDING_UNDETERMINABLE
 */
export function selectEligibleKeys({ matches, matchBasis, signed, assertedSigningTime }) {
  // SE-KR-02: identical key material is ONE key. Every JWK carrying it is reconciled BEFORE selection, worst
  // verdict wins, so neither JWKS order nor a metadata-free duplicate can override explicit invalid standing.
  const groups = new Map();
  const loose = [];
  for (const jwk of matches) {
    const fp = jwkFingerprint(jwk);
    if (fp === null) loose.push(jwk);
    else (groups.get(fp) ?? groups.set(fp, []).get(fp)).push(jwk);
  }
  const candidates = [];
  const eligible = [];
  let structurallyOk = 0;
  let standingFailed = 0;
  let standingUndeterminable = 0;
  for (const jwk of loose) {
    candidates.push({ fingerprint: null, kid: jwk?.kid ?? null, eligible: false, reason: structuralIneligibility(jwk) ?? "MALFORMED_JWK" });
  }
  for (const [fp, jwks] of [...groups.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const structural = jwks.map(structuralIneligibility).filter(Boolean).sort();
    if (structural.length) {
      candidates.push({ fingerprint: fp, kid: jwks[0].kid ?? null, eligible: false, reason: structural[0], duplicates: jwks.length });
      continue;
    }
    structurallyOk += 1;
    const standings = jwks.map((j) => evaluateStanding(j, signed, { assertedSigningTime }));
    const worst = [...standings].sort((a, b) => RANK[b.state] - RANK[a.state] || String(a.reason).localeCompare(String(b.reason)))[0];
    const states = new Set(standings.map((x) => x.state));
    const conflict = states.size > 1;
    const note = [worst.note, conflict ? "DUPLICATE_METADATA_CONFLICT" : null].filter(Boolean).sort().join("+") || null;
    if (worst.state === "FAILED" || worst.state === "UNDETERMINABLE") {
      if (worst.state === "FAILED") standingFailed += 1;
      else standingUndeterminable += 1;
      candidates.push({ fingerprint: fp, kid: jwks[0].kid, eligible: false, reason: worst.reason, duplicates: jwks.length, conflict });
      continue;
    }
    candidates.push({ fingerprint: fp, kid: jwks[0].kid, eligible: true, reason: worst.reason, standing: worst.state, duplicates: jwks.length, conflict });
    eligible.push({
      fingerprint: fp,
      kid: jwks[0].kid,
      standing: worst.state,
      standingReason: worst.reason,
      standingNote: note,
      signingTimeBasis: worst.timeBasis,
      missingStandingFields: worst.missing,
      publicKey: crypto.createPublicKey({
        key: Buffer.concat([SPKI_ED25519_PREFIX, rawKeyBytes(jwks[0])]),
        format: "der",
        type: "spki",
      }),
    });
  }
  let outcome = null;
  if (eligible.length === 0) {
    if (structurallyOk === 0) outcome = "NO_STRUCTURALLY_ELIGIBLE_KEY";
    // A proven failure is reported only when EVERY structurally usable candidate failed. If any candidate's standing is
    // undeterminable, which key signed is not established, so uncertainty must not become a proven violation (SE-KR-10).
    else if (standingFailed > 0 && standingUndeterminable === 0) outcome = "NO_STANDING_ELIGIBLE_KEY";
    else outcome = "KEY_STANDING_UNDETERMINABLE";
  }
  return { eligible, candidates, outcome, matchBasis };
}
