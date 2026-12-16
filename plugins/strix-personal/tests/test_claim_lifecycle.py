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

# --- regions: a page that DESCRIBES proof is not an action point ------------
# This is what rule-table v2 fixes. Before it, a documentation tree scanned
# itself as a set of proof pages and reported 100% governed, because every
# detector matched the whole document.
_RULES = cs.load_rules()

for _name, _html in [
    ("prose naming the API", "<p>Call <code>crypto.subtle.verify</code> yourself.</p>"),
    ("a text/plain copy blob",
     '<script type="text/plain">crypto.subtle.verify recordCanonicalJson</script><script>var a=1;</script>'),
    ("the token named, not asserted", "<p>Never write a static <code>VERIFIED</code>.</p>"),
    ("a URL quoted in prose", "<p>Fetch from <code>https://www.strixgov.com/api/public/proof/1</code>.</p>"),
    ("markup quoted as an example", "<p>Use <code>&lt;strix-verify&gt;</code> here.</p>"),
]:
    ok(cs.scan_page(_html, _RULES) == [],
       f"a page that only describes proof is clean: {_name}")
    ok(cs._claims_proof(_html, _RULES) is False,
       f"a page that only describes proof makes no claim: {_name}")

# --- and the pages that really are proof pages still register ---------------
ok(cs._claims_proof('<script src="https://verify.strixgov.com/embed.js"></script>'
                    "<strix-verify></strix-verify>", _RULES) is True,
   "the embed page still registers as a proof claim")
ok(cs._claims_proof('<script>crypto.subtle.verify(1,2,3)</script>', _RULES) is True,
   "a page that runs the check still registers as a proof claim")
ok(any(f.code == "UNEARNED_VERDICT" for f in cs.scan_page("<h1>VERIFIED</h1>", _RULES)),
   "a verdict band with no check is still blocking")
ok(any(f.code == "RUNTIME_FETCH_BLOCKED"
       for f in cs.scan_page('<div onclick=\'fetch("https://example.org/x")\'>go</div>', _RULES)),
   "an on* handler is still read as code that runs")
ok(any(f.code == "PRIVATE_SCALAR_IN_PAGE"
       for f in cs.scan_page('<p><code>{"kty":"OKP","crv":"Ed25519","d":"z"}</code></p>', _RULES)),
   "a private scalar in prose is still flagged: publishing publishes every byte")

# A fetch-context word in prose must not reach into a script and turn an
# ordinary string into a network call.
ok(cs.scan_page('<p>You can fetch it yourself.</p><script>var u="https://example.org/x";</script>',
                _RULES) == [],
   "a fetch-context word in prose does not reach into a script")

# A detector with no scope must stop the scan, not quietly match everywhere.
try:
    cs._scope_of(_RULES, "no_such_detector")
    ok(False, "an unscoped detector must raise rather than default to the whole document")
except KeyError:
    ok(True, "an unscoped detector raises rather than defaulting to the whole document")

# A finding's line number must still point into the real document.
_multi = "\n".join(["<html>", "<body>", '<script>fetch("https://example.org/x")</script>', "</body>"])
_f = [f for f in cs.scan_page(_multi, _RULES) if f.code == "RUNTIME_FETCH_BLOCKED"]
ok(_f and _f[0].line == 3, "a finding inside a segment still reports its line in the whole page")

# ---- a lifecycle stated in prose, and the matched text a verdict reports -----
# Mirrors test_artifact_scan.mjs: the Python scanner must reach the same verdicts
# on the same pages, and report the same matched text.
_STAGES = "DETECTED -&gt; WRAPPABLE -&gt; WRAPPED -&gt; TESTED -&gt; ENFORCED -&gt; VERIFIED"
_CHIPS = "".join(f'<tr><td>operation {i}</td><td><span class="chip">VERIFIED</span></td></tr>' for i in range(35))
_status = (f"<html><body><h2>Governance lifecycle: {_STAGES}</h2>"
           f"<p>Reached VERIFIED: 0 of 35 action points</p><table>{_CHIPS}</table></body></html>")
ok(not any(f.code == "UNEARNED_VERDICT" for f in cs.scan_page(_status, _RULES)),
   "a status page whose lifecycle is one heading sentence does not read its chips as unearned verdicts")
_highlight = ("<html><body><h2>Governance lifecycle: DETECTED -&gt; WRAPPABLE -&gt; WRAPPED -&gt; TESTED "
              '-&gt; ENFORCED -&gt; <span class="current">VERIFIED</span></h2></body></html>')
ok(not any(f.code == "UNEARNED_VERDICT" for f in cs.scan_page(_highlight, _RULES)),
   "a highlighted final stage inside the lifecycle sentence is vocabulary, not a verdict")
_short = ("<h2>Governance lifecycle: DETECTED -&gt; WRAPPABLE -&gt; WRAPPED -&gt; TESTED -&gt; ENFORCED</h2>\n"
          '<p class="verdict">VERIFIED</p>')
_band = [f for f in cs.scan_page(_short, _RULES) if f.code == "UNEARNED_VERDICT"]
ok(bool(_band), "a lifecycle that stops short of VERIFIED does not excuse a bare verdict band")
ok(bool(_band) and getattr(_band[0], "matched", None) == "VERIFIED",
   f"UNEARNED_VERDICT reports the matched text (got {getattr(_band[0], 'matched', None) if _band else None!r})")
ok(bool(_band) and _band[0].line == 2, "UNEARNED_VERDICT reports its line")
import re as _re  # noqa: E402
for _stage in _RULES["lifecycle_stages"]:
    ok(_re.search(_RULES["detectors"]["verification_present"], _stage, _re.I) is None,
       f"verification_present does not accept the stage name {_stage}")

print(f"{PASS} passed, {FAIL} failed")
sys.exit(0 if FAIL == 0 else 1)
