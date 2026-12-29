/**
 * Who approved each tool-gateway receipt.
 *
 * A receipt's `approvedBy` is not covered by its signature. With
 * `approval.keepEvidence` on, the gateway also keeps what the approver signed.
 * This checks that record against approver keys the caller supplies, and that it
 * is for the same call as the signed receipt.
 *
 * Independent of @strixgov/tool-gateway: same bytes, separate code.
 *
 * APPROVED means: the holder of that key signed "yes" to exactly this call,
 * shortly before the receipt. It does not say which person held the key, that
 * they understood the call, or that the tool did only what was approved.
 */
import crypto from "node:crypto";

const RISKS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
/** The gateway tolerates an approver clock up to a minute ahead. */
const CLOCK_SKEW_MS = 60_000;
const DEFAULT_MAX_AGE_MS = 10 * 60_000;

const sha256 = (text) => crypto.createHash("sha256").update(text).digest("hex");

function canonicalJSON(v) {
  if (v === null || typeof v === "string" || typeof v === "boolean" || typeof v === "number") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonicalJSON).join(",")}]`;
  return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonicalJSON(v[k])}`).join(",")}}`;
}

/** The hash a receipt commits to for the call it authorized. */
export function receiptInvocationHash(call) {
  return sha256(canonicalJSON({
    capabilityId: call.capabilityId,
    action: call.action,
    args: call.args ?? null,
    actorId: call.actorId ?? "",
    actorRole: call.actorRole ?? "",
  }));
}

function loadKeys(approverKeys) {
  const keys = new Map();
  for (const { publicKey, label } of approverKeys) {
    const raw = typeof publicKey === "string" && /^[A-Za-z0-9_-]+$/.test(publicKey) ? Buffer.from(publicKey, "base64url") : null;
    if (raw?.length !== 32) throw new Error("approver key must be a base64url Ed25519 public key (32 bytes)");
    const kid = sha256(raw).slice(0, 16);
    keys.set(kid, { kid, label, key: crypto.createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKey }, format: "jwk" }) });
  }
  return keys;
}

/** Check one stored approval against one receipt. Returns { status, reason? , approver?, decidedAt? }. */
function check(record, receipt, keys, maxAgeMs) {
  const invalid = (reason) => ({ status: "INVALID", reason });
  if (String(record.schemaVersion) !== "1") return { status: "UNVERIFIABLE", reason: "UNKNOWN_RECORD_VERSION" };
  const { request, response } = record;
  if (typeof request !== "string" || typeof response?.signature !== "string") return invalid("MALFORMED");
  if (response.approved !== true) return invalid("NOT_AN_APPROVAL");
  if (typeof response.decidedAt !== "string" || !ISO_UTC.test(response.decidedAt)) return invalid("MALFORMED");
  const signer = keys.get(response.kid);
  if (!signer) return { status: "UNVERIFIABLE", reason: "APPROVER_KEY_NOT_SUPPLIED" };
  const asked = JSON.parse(request);
  const signed = [
    "strix-guard-approval/v1",
    `request:${asked.requestId}`,
    `requestSha256:${sha256(request)}`,
    "approved:true",
    `decidedAt:${response.decidedAt}`,
    `kid:${signer.kid}`,
  ].join("\n");
  if (!crypto.verify(null, Buffer.from(signed), signer.key, Buffer.from(response.signature, "base64url"))) return invalid("SIGNATURE_INVALID");
  if (receiptInvocationHash(asked.invocation) !== receipt.invocationHash) return invalid("DIFFERENT_CALL");
  const age = Date.parse(receipt.timestamp) - Date.parse(response.decidedAt);
  if (!(age >= -CLOCK_SKEW_MS && age <= maxAgeMs + CLOCK_SKEW_MS)) return invalid("OUTSIDE_TIME_WINDOW");
  return { status: "APPROVED", approver: { kid: signer.kid, label: signer.label }, decidedAt: response.decidedAt };
}

/**
 * @param {{
 *   receipts: object[],
 *   receiptResults: Array<{ verificationStatus: string }>, // verifyReceiptChain(...).receipts, same order
 *   records: object[],                                     // signed-approvals.jsonl
 *   approverKeys: Array<{ publicKey: string, label?: string }>,
 *   requireFor?: string[],  // risk levels (signed) whose allowed calls must have an approval
 *   maxAgeMs?: number,      // the gateway's maxResponseAgeMs, default 10 minutes
 * }} args
 */
export function verifyReceiptApprovals({ receipts, receiptResults, records, approverKeys, requireFor = [], maxAgeMs = DEFAULT_MAX_AGE_MS }) {
  for (const r of requireFor) if (!RISKS.includes(r)) throw new Error(`unknown risk level '${r}' (use ${RISKS.join(", ")})`);
  if (receipts.length === 0) throw new Error("no receipts to check approvals against");
  const keys = loadKeys(approverKeys);

  const byReceipt = new Map();
  const uses = new Map();
  for (const record of records) {
    byReceipt.set(record?.receiptId, [...(byReceipt.get(record?.receiptId) ?? []), record]);
    const request = typeof record?.request === "string" ? sha256(record.request) : null;
    uses.set(request, (uses.get(request) ?? 0) + 1);
  }

  const out = [];
  receipts.forEach((receipt, i) => {
    const mine = byReceipt.get(receipt.receiptId) ?? [];
    // `risk` is signed. `approvalReason` is not: stripping it hides that a
    // person was asked, which is what requireFor is for.
    const needed = mine.length > 0 || receipt.approvalReason === "USER_APPROVED" || requireFor.includes(receipt.risk);
    if (receipt.decision !== "ALLOW" || !needed) return;
    byReceipt.delete(receipt.receiptId);
    let verdict;
    if (receiptResults[i]?.verificationStatus !== "VERIFIED") verdict = { status: "INVALID", reason: "RECEIPT_NOT_VERIFIED" };
    else if (mine.length === 0) verdict = { status: "MISSING", reason: "NO_SIGNED_APPROVAL" };
    else if (mine.length > 1) verdict = { status: "INVALID", reason: "MORE_THAN_ONE_APPROVAL" };
    else if (uses.get(typeof mine[0].request === "string" ? sha256(mine[0].request) : null) > 1) verdict = { status: "INVALID", reason: "APPROVAL_REUSED" };
    else {
      try { verdict = check(mine[0], receipt, keys, maxAgeMs); } catch { verdict = { status: "INVALID", reason: "MALFORMED" }; }
    }
    out.push({ receiptId: receipt.receiptId, capabilityId: receipt.capabilityId, risk: receipt.risk, ...verdict });
  });

  // Left over: an approval whose receipt was removed, or a gateway that stopped
  // between storing the approval and writing the receipt. Either needs a look.
  const unmatched = [...byReceipt.keys()].map((receiptId) => ({ receiptId, reason: "NO_ALLOWED_RECEIPT_FOR_THIS_APPROVAL" }));
  const approved = out.filter((r) => r.status === "APPROVED").length;
  return { checked: out.length, approved, ok: approved === out.length && unmatched.length === 0, receipts: out, unmatched };
}
