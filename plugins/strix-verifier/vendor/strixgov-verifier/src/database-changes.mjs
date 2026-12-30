/**
 * Which database changes did not come through Strix?
 *
 * Compares the database's own change log (sql/postgres-change-log.sql) with
 * verified receipts. Each transaction must name one receipt that allowed a
 * write, shortly before it, and no two transactions may name the same one.
 *
 * What it cannot see: a change to a table the log does not watch, one made by
 * someone able to switch the log off (the table's owner or a superuser), or one
 * that reuses the id of an allowed write that changed nothing. It shows that a
 * receipt allowed a write, not that the write did what was approved: compare
 * the row counts.
 */

const CLOCK_SKEW_MS = 60_000;
const DEFAULT_MAX_AGE_MS = 10 * 60_000;

/**
 * @param {{
 *   changes: object[],                                      // the exported log
 *   receipts: object[],
 *   receiptResults: Array<{ verificationStatus: string }>,  // verifyReceiptChain(...).receipts, same order
 *   otherLogins?: string[],  // logins that change data without Strix on purpose, such as your own app
 *   maxAgeMs?: number,       // longest time from receipt to change, default 10 minutes
 * }} args
 */
export function verifyDatabaseChanges({ changes, receipts, receiptResults, otherLogins = [], maxAgeMs = DEFAULT_MAX_AGE_MS }) {
  if (changes.length === 0) throw new Error("the change log is empty, so nothing was checked. Is it installed on the right tables?");
  const byId = new Map();
  receipts.forEach((r, i) => byId.set(r.receiptId, { receipt: r, verified: receiptResults[i]?.verificationStatus === "VERIFIED" }));

  const groups = new Map();
  for (const c of changes) {
    if (typeof c?.txid !== "string" || typeof c.login !== "string" || typeof c.table_name !== "string" || Number.isNaN(Date.parse(c.at))) {
      throw new Error("this does not look like an export of the Strix change log");
    }
    groups.set(c.txid, [...(groups.get(c.txid) ?? []), c]);
  }

  const excused = new Map();
  const transactions = [];
  const uses = new Map();
  for (const [txid, rows] of groups) {
    // Excused only when every change in the transaction is by a listed login.
    if (rows.every((c) => otherLogins.includes(c.login))) {
      excused.set(rows[0].login, (excused.get(rows[0].login) ?? 0) + 1);
      continue;
    }
    const ids = [...new Set(rows.map((c) => c.receipt_id || null))];
    transactions.push({
      txid,
      at: rows[0].at,
      login: [...new Set(rows.map((c) => c.login))].join(", "),
      ids,
      receiptId: ids.length === 1 ? ids[0] : null,
      changes: rows.map((c) => ({ table: c.table_name, operation: c.operation, rows: c.row_count ?? null })),
      times: rows.map((c) => Date.parse(c.at)),
    });
    for (const id of ids) uses.set(id, (uses.get(id) ?? 0) + 1);
  }

  function reasonFor(t) {
    if (t.ids.every((id) => id === null)) return "NO_RECEIPT";
    if (t.ids.length > 1) return "MORE_THAN_ONE_RECEIPT_IN_A_TRANSACTION";
    const known = byId.get(t.receiptId);
    if (!known) return "UNKNOWN_RECEIPT";
    if (!known.verified) return "RECEIPT_NOT_VERIFIED";
    if (known.receipt.decision !== "ALLOW") return "RECEIPT_REFUSED_THE_CALL";
    if (known.receipt.mode === "READ") return "RECEIPT_WAS_FOR_A_READ";
    if (uses.get(t.receiptId) > 1) return "RECEIPT_USED_MORE_THAN_ONCE";
    const from = Date.parse(known.receipt.timestamp) - CLOCK_SKEW_MS;
    const to = Date.parse(known.receipt.timestamp) + maxAgeMs + CLOCK_SKEW_MS;
    if (!t.times.every((at) => at >= from && at <= to)) return "OUTSIDE_TIME_WINDOW";
    return null;
  }
  const out = transactions.map(({ ids, times, ...t }) => {
    const reason = reasonFor({ ids, times, ...t });
    return { ...t, status: reason ? "UNMATCHED" : "MATCHED", reason };
  });
  const matched = out.filter((t) => t.status === "MATCHED").length;
  const allowedWithoutChange = [...byId.values()].filter(({ receipt: r }) => r.decision === "ALLOW" && r.mode !== "READ" && !uses.has(r.receiptId)).length;
  return {
    ok: matched === out.length,
    matched,
    transactions: out,
    otherLogins: [...excused].map(([login, n]) => ({ login, transactions: n })),
    allowedWithoutChange,
  };
}
