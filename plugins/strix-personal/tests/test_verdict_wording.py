#!/usr/bin/env python3
"""A page with no check must not read as governed.

Two defects reached the Command, Watchtower and Governance views together:

1. The proof-claim pattern matched "verified" case-insensitively, so ordinary
   filing wording ("Deadlines not fully verified", "count as verified") and a
   "Verified" tile with a count of 0 registered as proof claims.
2. ``governed`` meant "no blocking finding". A claiming page with no check and
   no blocking finding therefore read as WRAPPED.

Fixed in the shared rule table: verdict words match case-sensitively and only as
a prose assertion, and a claiming page with no check raises NO_CHECK_PRESENT
(blocking). These tests use the wording those views carry.

Run: python3 tests/test_verdict_wording.py   (exit 0 pass, 1 fail)
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PERSONAL = HERE.parent
sys.path.insert(0, str(PERSONAL / "scripts" / "_vendor"))
sys.path.insert(0, str(PERSONAL / "scripts" / "_artifact"))

import claim_scanner as cs  # noqa: E402

SCAN = PERSONAL / "scripts" / "strix_scan.py"
RULES = cs.load_rules()

passed = failed = 0


def ok(cond: bool, msg: str) -> None:
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print(f"FAIL: {msg}", file=sys.stderr)


# The wording the three views carry. No check exists in any of them.
COMMAND = """<!doctype html><html><head><title>Command</title></head><body>
<h1>Command</h1>
<section><h2>Filing deadlines</h2>
<p>Deadlines not fully verified. Confirm each date against the filing calendar.</p>
</section>
<div class="tile"><span class="label">Verified</span><strong class="count">0</strong></div>
</body></html>"""

WATCHTOWER = """<!doctype html><html><head><title>Watchtower</title></head><body>
<h1>Watchtower</h1>
<ul class="chips"><li>Deadlines not fully verified</li><li>Filings count as verified</li></ul>
</body></html>"""

GOVERNANCE = """<!doctype html><html><head><title>Governance</title></head><body>
<h1>Governance</h1>
<div class="tile"><span>Verified</span><b>0</b></div>
<p>Controls count as verified only after a tamper run has passed.</p>
</body></html>"""

WORDING = {"command.html": COMMAND, "watchtower.html": WATCHTOWER, "governance.html": GOVERNANCE}

# A page that claims proof and carries NO check: signed bytes are inlined, and
# nothing in the page runs a verification.
CLAIM_NO_CHECK = """<!doctype html><html><body>
<script type="application/json" id="strix-evidence-bundles">
[{"evidenceId":"5686","recordCanonicalJson":"{}","signature":"AA"}]
</script>
<p>Signed records are listed below.</p>
</body></html>"""

# A page that claims proof and carries a check: the governed baseline.
GOVERNED = """<!doctype html><html><body><script>
crypto.subtle.verify("Ed25519", k, s, b);
var x = { recordCanonicalJson: "{}" }; // does not mean the action was executed
// npx @strixgov/verifier@latest 5686
</script></body></html>"""

# Regression guards: an uppercase verdict band is still a claim, and a page that
# only documents verification is still not one.
BAND = "<html><body><h1>VERIFIED</h1></body></html>"
DOC = "<html><body><p>Never write a static <code>VERIFIED</code> into a page.</p></body></html>"

# ---- 1. the wording is not a proof claim ----------------------------------
for name, html in WORDING.items():
    ok(cs._claims_proof(html, RULES) is False,
       f"{name}: verdict-like wording (lowercase 'verified' or a title-case tile) is not a proof claim")

with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    for name, html in WORDING.items():
        (root / name).write_text(html, encoding="utf-8")
    cands = cs.scan(root, RULES)
    ok(cands == [],
       f"a tree of wording-only pages yields no action points (got {len(cands)}: "
       f"{[c.file + ':' + c.governance_status for c in cands]})")

    # Through the real CLI: the headline must not render 100% over zero points.
    r = subprocess.run([sys.executable, str(SCAN), "--root", str(root), "--json"],
                       capture_output=True, text=True)
    payload = json.loads(r.stdout) if r.returncode == 0 else {}
    ok(r.returncode == 0 and payload.get("total") == 0 and payload.get("coverage") is None,
       f"strix_scan over wording-only pages reports total 0 and no coverage (rc={r.returncode}, "
       f"total={payload.get('total')!r}, coverage={payload.get('coverage')!r})")
    ok(payload.get("by_state", {}).get("wrapped", 0) == 0,
       f"no wording-only page is reported WRAPPED (by_state={payload.get('by_state')})")

# ---- 2. a claiming page with no check is not governed ----------------------
ok(cs._claims_proof(CLAIM_NO_CHECK, RULES) is True,
   "a page inlining signed records is a proof claim (the no-check case is real)")
codes = {f.code for f in cs.scan_page(CLAIM_NO_CHECK, RULES)}
ok("NO_CHECK_PRESENT" in codes,
   f"a claiming page with no check raises NO_CHECK_PRESENT (got {sorted(codes)})")
ok(any(f.severity == "blocking" for f in cs.scan_page(CLAIM_NO_CHECK, RULES)),
   "NO_CHECK_PRESENT blocks governance")

with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    (root / "nocheck.html").write_text(CLAIM_NO_CHECK, encoding="utf-8")
    cands = cs.scan(root, RULES)
    ok(len(cands) == 1 and cands[0].governed is False,
       f"a claiming page with no check is not WRAPPED (got {[(c.file, c.governed) for c in cands]})")

# ---- 3. a claiming page with a check, and nothing blocking, is governed ----
ok(not any(f.severity == "blocking" for f in cs.scan_page(GOVERNED, RULES)),
   "the governed baseline has no blocking finding")
with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    (root / "governed.html").write_text(GOVERNED, encoding="utf-8")
    cands = cs.scan(root, RULES)
    ok(len(cands) == 1 and cands[0].governed is True,
       f"a page carrying a runnable check and no blocking finding is WRAPPED (got {[(c.file, c.governed) for c in cands]})")

# ---- 4. uppercase verdicts and documentation keep their meaning -------------
ok(cs._claims_proof(BAND, RULES) is True, "a bare uppercase verdict band is still a proof claim")
ok(cs._claims_proof(DOC, RULES) is False, "a page that names VERIFIED inside code is not a proof claim")

print(f"{passed} passed, {failed} failed")
sys.exit(0 if failed == 0 else 1)

# ---- rule table v7: a package name in a prose label is not a claim ----------
LABEL = "<table><tr><td><b>Strix Verifier (@strixgov/verifier)</b></td></tr></table>"
ok(cs._claims_proof(LABEL, RULES) is False,
   "a package name in a short prose label is not a proof claim (Python)")
