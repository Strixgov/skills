#!/usr/bin/env python3
"""Pins the artifact-page extension to the action lifecycle.

Run: python3 tests/test_claim_lifecycle.py   (exit 0 pass, 1 fail)
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts" / "_vendor"))
sys.path.insert(0, str(HERE.parent / "scripts" / "_artifact"))

import claim_scanner as cs  # noqa: E402
from lifecycle import (  # noqa: E402
    MAX_STATIC_STATE,
    ActionState,
    LifecycleError,
    RuntimeSignal,
    ScanReport,
    initial_state,
    promote,
)

PASS = FAIL = 0


def ok(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print(f"FAIL: {msg}", file=sys.stderr)


BROKEN = '<script src="https://verify.strixgov.com/embed.js"></script><strix-verify></strix-verify>'
GOOD = ('<script>crypto.subtle.verify(1,2,3); var b={recordCanonicalJson:"{}"};'
        '/* does not mean the action was executed */ /* npx @strixgov/verifier */</script>')
NOT_A_PROOF_PAGE = "<html><body><h1>Marketing page</h1><p>We are great.</p></body></html>"

rules = cs.load_rules()

# --- the gate: only pages that present proof are action points at all -------
ok(cs._claims_proof(BROKEN, rules), "an embed-based page IS a proof claim (else the broken page is invisible)")
ok(cs._claims_proof(GOOD, rules), "a self-checking page is a proof claim")
ok(not cs._claims_proof(NOT_A_PROOF_PAGE, rules), "an ordinary page is not an action point")

# --- scanning a tree ---------------------------------------------------------
with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    (root / "broken.html").write_text(BROKEN)
    (root / "good.html").write_text(GOOD)
    (root / "plain.html").write_text(NOT_A_PROOF_PAGE)
    (root / "node_modules").mkdir()
    (root / "node_modules" / "vendored.html").write_text(BROKEN)

    cands = cs.scan(root, rules)
    files = sorted(c.file for c in cands)
    ok(files == ["broken.html", "good.html"], f"scans proof pages only, skipping deps; got {files}")

    by_file = {c.file: c for c in cands}
    ok(by_file["broken.html"].governed is False, "a page whose check cannot run is NOT governed")
    ok(by_file["good.html"].governed is True, "a page carrying a runnable check is governed")
    ok(by_file["broken.html"].severity == "error", "a blocking page is severity error")
    ok(by_file["good.html"].severity == "note", "a clean page is severity note")
    ok(by_file["broken.html"].kind == "claim", "page candidates use the claim kind")
    ok("SCRIPT_HOST_BLOCKED" in by_file["broken.html"].snippet, "the snippet names why it is open")

    # --- lifecycle placement -------------------------------------------------
    ok(initial_state(by_file["broken.html"]) is ActionState.WRAPPABLE,
       "a broken page is WRAPPABLE (fixable), not DETECTED (nothing to do)")
    ok(initial_state(by_file["good.html"]) is ActionState.WRAPPED,
       "a page with a runnable check sits at WRAPPED")

    report = ScanReport.from_candidates(cands)
    ok(abs(report.coverage() - 0.5) < 1e-9, f"coverage counts pages; got {report.coverage()}")

    # --- the static ceiling holds for pages exactly as for call sites --------
    for c in cands:
        st = initial_state(c)
        ok(st in (ActionState.WRAPPABLE, ActionState.WRAPPED, ActionState.DETECTED),
           "a scan never places a page past the static ceiling")
    ok(MAX_STATIC_STATE is ActionState.WRAPPED, "the static ceiling is still WRAPPED")

    # A page cannot leap to VERIFIED, and cannot reach TESTED without a signal.
    entry = next(e for e in report.entries if e.candidate.file == "good.html")
    try:
        promote(entry, ActionState.VERIFIED)
        ok(False, "a page must not leap WRAPPED -> VERIFIED")
    except LifecycleError:
        ok(True, "a page must not leap WRAPPED -> VERIFIED")

    try:
        promote(entry, ActionState.TESTED)
        ok(False, "TESTED must require a runtime signal, even for a page")
    except LifecycleError:
        ok(True, "TESTED must require a runtime signal, even for a page")

    promote(entry, ActionState.TESTED, signal=RuntimeSignal(kind="test", passed=True),
            reason="tamper run rejected altered bytes")
    ok(entry.state is ActionState.TESTED, "a passing tamper signal moves a page to TESTED")

# --- the legend must not claim a page is inside a governed_action() wrap -----
ok("governed_action" not in cs.KIND_LEGEND["states"]["wrapped"],
   "the page legend does not borrow call-site wording")
ok("NOT a statement that any signature is valid" in cs.KIND_LEGEND["states"]["wrapped"],
   "the page legend states what WRAPPED does not mean")
ok("Static text analysis only" in cs.KIND_LEGEND["boundary"],
   "the page legend states its measurement boundary")

print(f"{PASS} passed, {FAIL} failed")
sys.exit(0 if FAIL == 0 else 1)
