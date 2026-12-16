#!/usr/bin/env python3
"""A scan that found nothing must not read as fully covered.

With no action points, ``(governed + suppressed) / total`` was defined as 1.0
and the JSON headline printed "Coverage: 100.0%" - a clean result in the shape
of a complete one. That is the vacuous-green class: a check reporting clean over
an empty set. The plain-text report was corrected earlier; the JSON headline was
not. Run: python3 tests/test_zero_findings_coverage.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCAN = HERE.parent / "scripts" / "strix_scan.py"

passed = failed = 0


def ok(cond: bool, msg: str) -> None:
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print(f"FAIL: {msg}", file=sys.stderr)


def scan(root: Path, as_json: bool = True) -> subprocess.CompletedProcess:
    args = [sys.executable, str(SCAN), "--root", str(root)]
    if as_json:
        args.append("--json")
    return subprocess.run(args, capture_output=True, text=True)


# A page that really is governed: it runs its check, inlines its bytes, states
# its limit and carries an independent path. One candidate, no blocking finding.
GOVERNED_PAGE = """<html><body><script>
crypto.subtle.verify("Ed25519", k, s, b);
var x = { recordCanonicalJson: "{}" }; // does not mean the action was executed
// npx @strixgov/verifier@latest 5686
</script></body></html>"""

with tempfile.TemporaryDirectory() as d:
    empty = Path(d) / "empty"
    empty.mkdir()

    r = scan(empty)
    ok(r.returncode == 0, f"an empty scan exits 0 (got {r.returncode}: {r.stderr.strip()[:200]})")
    payload = json.loads(r.stdout)
    ok(payload["total"] == 0, "the fixture really is empty")
    ok(payload["coverage"] is None,
       f"an empty scan reports coverage as not applicable, not 1.0 (got {payload['coverage']!r})")
    ok(payload.get("coverage_applicable") is False,
       "an empty scan says the coverage figure does not apply")
    ok("100" not in payload["headline"],
       f"an empty scan headline does not render 100% coverage (got {payload['headline']!r})")
    ok("not applicable" in payload["headline"],
       f"the empty headline names the figure as not applicable (got {payload['headline']!r})")

    text = scan(empty, as_json=False).stdout
    ok("100.0%" not in text, "the plain-text report does not render 100.0% for an empty scan")

    root = Path(d) / "governed"
    root.mkdir()
    (root / "proof.html").write_text(GOVERNED_PAGE)
    r = scan(root)
    payload = json.loads(r.stdout)
    ok(payload["total"] >= 1, "the governed fixture is a candidate, or the test proves nothing")
    ok(isinstance(payload["coverage"], (int, float)),
       "a non-empty scan keeps a numeric coverage figure")
    ok(payload.get("coverage_applicable") is True,
       "a non-empty scan says the coverage figure applies")

    # A status page listing 35 operations, none governed, that the scanner does
    # not treat as an action point (no proof claim anywhere on it). Zero action
    # points must read as not applicable, never as 100% of 35 operations covered.
    thirty_five = Path(d) / "operations"
    thirty_five.mkdir()
    rows = "".join(f'<tr><td>operation {i}</td><td><span class="chip">DETECTED</span></td></tr>'
                   for i in range(35))
    (thirty_five / "status.html").write_text(f"<html><body><table>{rows}</table></body></html>")
    r = scan(thirty_five)
    payload = json.loads(r.stdout)
    ok(payload["total"] == 0, f"35 operations with no proof claim are not action points (total={payload['total']})")
    ok(payload["coverage"] is None and payload.get("coverage_applicable") is False,
       f"zero action points out of 35 operations reads as not applicable (got {payload['coverage']!r})")
    ok("100" not in payload["headline"] and "not applicable" in payload["headline"],
       f"the headline for 35 ungoverned operations does not render 100% (got {payload['headline']!r})")

print(f"{passed} passed, {failed} failed")
sys.exit(0 if failed == 0 else 1)
