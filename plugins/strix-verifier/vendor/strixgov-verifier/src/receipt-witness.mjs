/**
 * Was a receipt removed? A receipt file cannot answer that about its own end:
 * a chain with its last receipts cut off is still a valid chain. So compare it
 * with the second copy the gateway wrote somewhere else (`receiptWitness`).
 *
 * If someone can edit both copies and trims them equally, this sees nothing.
 */

/**
 * @param {{ receipts: object[], heads: Array<{ receiptId: string, proofChainHash: string }> }} args
 * @returns {{ ok: boolean, matched: number, before: number, missing: string[], unwitnessed: string[], outOfOrder: boolean }}
 */
export function verifyReceiptWitness({ receipts, heads }) {
  if (heads.length === 0) throw new Error("the second copy is empty, so nothing can be compared");
  const mark = (r) => `${r?.receiptId}|${r?.proofChainHash}`;
  const here = new Set(receipts.map(mark));
  const there = new Set(heads.map(mark));
  const missing = heads.filter((h) => !here.has(mark(h))).map((h) => String(h?.receiptId));
  // The second copy may have been switched on later: ignore what came before it.
  const start = receipts.findIndex((r) => there.has(mark(r)));
  const compared = start === -1 ? [] : receipts.slice(start);
  const unwitnessed = compared.filter((r) => !there.has(mark(r))).map((r) => r.receiptId);
  const inBoth = compared.filter((r) => there.has(mark(r))).map(mark);
  const expected = heads.map(mark).filter((m) => here.has(m));
  const outOfOrder = inBoth.length !== expected.length || inBoth.some((m, i) => m !== expected[i]);
  return {
    ok: missing.length === 0 && unwitnessed.length === 0 && !outOfOrder,
    matched: inBoth.length,
    before: start === -1 ? receipts.length : start,
    missing, unwitnessed, outOfOrder,
  };
}
