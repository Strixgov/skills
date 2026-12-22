#!/usr/bin/env node
/**
 * The page helper against a store that applies the planned rules itself.
 * The store here is a model of the platform's, so this proves the helper's
 * behaviour, not the platform's enforcement.
 *
 * Run: node tests/test_page_approvals.mjs   (exit 0 pass, 1 fail)
 */
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPTS = join(dirname(fileURLToPath(import.meta.url)), "..", "scripts");
(0, eval)(readFileSync(join(SCRIPTS, "_artifact", "strix-approvals.js"), "utf8"));
const { rules } = JSON.parse(execFileSync("python3", [join(SCRIPTS, "strix_page_control.py"), "--root",
  mkdtempSync(join(tmpdir(), "strix-page-")), "--protect", "cases", "--no-current-rules", "--json"], { encoding: "utf8" }));

let pass = 0, fail = 0;
const ok = (c, m) => { if (c) pass++; else { fail++; console.error("FAIL: " + m); } };
const code = async (p) => { try { await p; return "ok"; } catch (e) { return e.code; } };

const LEVEL = { view: 0, interact: 1, admin: 2, owner: 3, self: 4 };
const rows = new Map(), leases = new Map();
function store(uid, level) {
  const need = (path) => {
    const own = path.split("/")[1] === uid && rules.find((r) => r.path === `${path.split("/")[0]}/{self}`);
    const r = rules.find((x) => x.path === path.split("/")[0]);
    return Math.min(...[r, own].filter(Boolean).map((x) => LEVEL[x.write]), r ? Infinity : LEVEL.interact);
  };
  const guard = (path) => { if (LEVEL[level] < need(path)) throw Object.assign(new Error("refused"), { code: "invalid_argument" }); };
  const snap = (path) => ({ id: path.split("/").pop(), exists: rows.has(path), data: () => rows.get(path), metadata: { fromCache: false } });
  const merge = (a, b) => { const o = { ...a }; for (const k in b) o[k] = b[k] && typeof b[k] === "object" && !Array.isArray(b[k]) ? merge(o[k] || {}, b[k]) : b[k]; return o; };
  return {
    doc: (path) => ({
      get: async () => snap(path),
      set: async (v) => { guard(path); rows.set(path, structuredClone(v)); },
      update: async (v) => { guard(path); rows.set(path, merge(rows.get(path), v)); },
      delete: async () => { guard(path); rows.delete(path); },
      acquire: async ({ holder }) => { guard(path); if (leases.has(path)) return { acquired: false }; leases.set(path, holder); if (!rows.has(path)) rows.set(path, {}); return { acquired: true }; },
    }),
    collection: (c) => ({ get: async () => ({ docs: [...rows.keys()].filter((k) => k.startsWith(c + "/") && k.split("/").length === c.split("/").length + 1).map(snap) }) }),
  };
}
const contributorDb = store("ann", "interact");
const ann = StrixApprovals({ db: contributorDb, uid: "ann", protect: ["cases"] });
const boss = StrixApprovals({ db: store("bo", "admin"), uid: "bo", protect: ["cases"] });
const settle = async (approve) => { const r = await code(boss.decide((await boss.pending())[0], approve).then((x) => { throw { code: x }; })); leases.clear(); return r; };

rows.set("cases/c1", { stage: "open", money: { due: 5, paid: 0 } });
ok(await code(contributorDb.doc("cases/c1").update({ stage: "closed" })) === "invalid_argument", "a contributor cannot write the record directly");
ok(await code(contributorDb.doc("change-requests/zed/items/x").set({})) === "invalid_argument", "nor file a request as someone else");

await ann.request("cases/c1", { stage: "closed", money: { paid: 5 } }, "done");
ok(rows.get("cases/c1").stage === "open", "a request changes nothing");
let [req] = await boss.pending();
ok(req.by === "ann" && req.op === "update", "the approver sees who asked, from the path");
ok(await code(ann.decide(req, true)) === "invalid_argument", "the requester cannot decide it");
ok(rows.get("cases/c1").stage === "open", "and the record is untouched");
ok(await settle(true) === "applied", "an approved change applies, nested fields included");
ok(rows.get("cases/c1").stage === "closed" && rows.get("cases/c1").money.due === 5, "exactly that change");
const rec = rows.get(`change-decisions/ann--${req.id}`);
ok(rec.outcome === "applied" && rec.decidedBy === "bo" && rec.selfApproved === false, "and leaves a decision record");
ok((await boss.pending()).length === 0, "decided requests leave the list");
ok(await code(boss.decide(req, true)) === "decided", "and cannot be replayed"); leases.clear();

// Requester swaps the change after the approver opened it.
const id = await ann.request("cases/c1", { stage: "reopened" }, "");
[req] = await boss.pending();
await contributorDb.doc(`change-requests/ann/items/${id}`).update({ patch: { stage: "written-off" } });
ok(await code(boss.decide(req, true)) === "changed", "a swapped request is refused"); leases.clear();
ok(rows.get("cases/c1").stage === "closed", "and nothing is applied");
ok(await settle(false) === "denied" && rows.get("cases/c1").stage === "closed", "a denial changes nothing");

await ann.request("cases/c1", { stage: "reopened" }, "");
rows.set("cases/c1", { ...rows.get("cases/c1"), stage: "paid" });
ok(await settle(true) === "stale" && rows.get("cases/c1").stage === "paid", "a record that moved on is not overwritten");
[req] = await boss.pending();
leases.set(`change-decisions/ann--${req.id}`, "other");
ok(await code(boss.decide(req, true)) === "busy", "two approvers cannot decide at once"); leases.clear();
await settle(false);

await ann.request("cases/c2", { stage: "new" }, "", "create");
ok(await settle(true) === "applied" && rows.get("cases/c2").stage === "new", "create");
await ann.request("cases/c2", null, "dup", "delete");
ok(await settle(true) === "applied" && !rows.has("cases/c2"), "delete");
await boss.request("cases/c1", { stage: "x" }, "");
await settle(true);
ok([...rows.values()].some((r) => r.selfApproved === true), "an approver's own request is marked self-approved");
for (const t of ["notes/n1", "cases", "cases//x"]) ok(await code(ann.request(t, { a: 1 }, "")) === "bad_target", `refuses target ${t}`);

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
