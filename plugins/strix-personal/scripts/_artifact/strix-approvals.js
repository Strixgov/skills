/* Strix approvals for a Claude artifact's shared data.
   The enforcement is the artifact's database rules, not this file: see
   strix-db-rules.json. Without those rules declared, this is only a convention.

   const approvals = StrixApprovals({ db, uid, protect: ["cases"] });
   await approvals.request("cases/c1", { stage: "closed" }, "Client signed off");
   await approvals.request("cases/c2", null, "Duplicate", "delete");   // or "create"
   const waiting = await approvals.pending();          // for the approver's list
   await approvals.decide(waiting[0], true);           // Editors and the owner only

   As with the store's own update(), objects inside a change are merged.
   Show `op`, `target`, `patch` and `reason` as text, never as HTML: other people wrote them. */
(function (root) {
  "use strict";
  const REQUESTS = "change-requests", DECISIONS = "change-decisions", OPS = ["update", "create", "delete"];
  const isObj = (v) => !!v && typeof v === "object" && !Array.isArray(v);

  // Key order must not matter: the store may return fields in another order.
  function canon(v) {
    if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
    if (isObj(v)) return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
    return JSON.stringify(v === undefined ? null : v);
  }
  // Does `whole` hold everything in `part`, the way a merge leaves it?
  const covers = (whole, part) => isObj(part)
    ? isObj(whole) && Object.keys(part).every((k) => covers(whole[k], part[k]))
    : canon(whole) === canon(part);
  async function digest(v) {
    const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(v === null ? "absent" : canon(v)));
    return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
  }
  const fail = (code, message) => { throw Object.assign(new Error(message), { code }); };

  root.StrixApprovals = function ({ db, uid, protect }) {
    if (!db || !uid) fail("signed_out", "Sign in to request or decide a change.");

    // The stored body, or null. A cached copy can be out of date, so it never decides anything.
    async function read(path) {
      const snap = await db.doc(path).get();
      if (snap.metadata && snap.metadata.fromCache) fail("offline", "The data could not be confirmed. Try again.");
      return snap.exists ? snap.data() : null;
    }
    function check(target, op, patch) {
      const parts = String(target).split("/");
      if (parts.length % 2 || parts.some((p) => !p) || !protect.includes(parts[0])) fail("bad_target", "That record is not in a protected list.");
      if (!OPS.includes(op)) fail("bad_op", "That kind of change is not supported.");
      if (op !== "delete" && (!isObj(patch) || !Object.keys(patch).length)) fail("empty", "There is no change to request.");
    }
    function checkState(op, body) {
      if (op === "create" && body) fail("exists", "That record already exists.");
      if (op !== "create" && !body) fail("missing", "The record no longer exists.");
    }

    return {
      /** File a change. It changes nothing until an approver decides it. */
      async request(target, patch, reason, op = "update") {
        check(target, op, patch);
        const body = await read(target);
        checkState(op, body);
        const id = Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 8);
        const at = new Date().toISOString();
        await db.doc(`${REQUESTS}/${uid}/items/${id}`).set({
          op, target, patch: op === "delete" ? null : patch, before: await digest(body), reason: reason || "", at,
        });
        await db.doc(`${REQUESTS}/${uid}`).set({ at }); // lets approvers find this person's requests
        return id;
      },

      /** Requests nobody has decided. `by` comes from the path, which the rules tie to the account. */
      async pending() {
        const decided = new Set((await db.collection(DECISIONS).get()).docs.filter((d) => d.data().decision).map((d) => d.id));
        const out = [];
        for (const person of (await db.collection(REQUESTS).get()).docs) {
          for (const d of (await db.collection(`${REQUESTS}/${person.id}/items`).get()).docs) {
            if (!decided.has(`${person.id}--${d.id}`)) out.push({ ...d.data(), id: d.id, by: person.id });
          }
        }
        return out;
      },

      /** Decide the request exactly as shown. Pass the object the approver was looking at. */
      async decide(shown, approve, note) {
        const { op, target, patch, before, by, id } = shown;
        check(target, op, patch);
        const path = `${DECISIONS}/${by}--${id}`, decision = db.doc(path);
        const lease = await decision.acquire({ holder: uid + ":" + Math.random().toString(36).slice(2), ttlMs: 15000 });
        if (!lease.acquired) fail("busy", "Someone else is deciding this request.");
        if (((await read(path)) || {}).decision) fail("decided", "This request was already decided.");
        const live = await read(`${REQUESTS}/${by}/items/${id}`);
        if (!live) fail("withdrawn", "This request was withdrawn.");
        // The requester can still edit their request, so what was shown must be what is there.
        if (canon([live.op, live.target, live.patch, live.before]) !== canon([op, target, patch, before])) fail("changed", "The request changed after you opened it. Review it again.");
        const record = {
          op, target, patch, requestedBy: by, decidedBy: uid, selfApproved: by === uid,
          note: note || "", at: new Date().toISOString(),
        };
        if (!approve) { await decision.set({ ...record, decision: "denied", outcome: "not_applied" }); return "denied"; }
        const body = await read(target);
        checkState(op, body);
        if (await digest(body) !== before) fail("stale", "The record changed since the request. Ask for a new one.");
        // Recorded first, so an interrupted change stays visible as "applying".
        await decision.set({ ...record, decision: "approved", outcome: "applying" });
        const doc = db.doc(target);
        if (op === "delete") await doc.delete();
        else if (op === "create") await doc.set(patch);
        else await doc.update(patch);
        const after = await read(target);
        const outcome = (op === "delete" ? after === null : covers(after, patch)) ? "applied" : "readback_mismatch";
        await decision.set({ ...record, decision: "approved", outcome });
        return outcome;
      },
    };
  };
})(typeof window === "undefined" ? globalThis : window);
