#!/usr/bin/env python3
"""Pins what a scan says about coverage when it found nothing.

With zero action points, coverage is 0 of 0. It is not a measurement, and it
must never be printed as 100%: that reads as "everything is governed" to anyone
who sees the headline and not the count. A clean scan means the patterns did
not match, not that the repo has no consequential actions.

Run: python3 tests/test_scan_coverage.py   (exit 0 pass, 1 fail)
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "scripts"
SCAN = SCRIPTS / "strix_scan.py"
STATUS = SCRIPTS / "strix_status.py"

PASS = FAIL = 0


def ok(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print(f"FAIL: {msg}", file=sys.stderr)


def run(script, root, *extra):
    return subprocess.run([sys.executable, str(script), "--root", str(root), *extra],
                          capture_output=True, text=True)


def empty_root() -> Path:
    d = Path(tempfile.mkdtemp())
    (d / "README.md").write_text("# nothing consequential here\n")
    return d


# ---- zero findings ----------------------------------------------------------
root = empty_root()

p = run(SCAN, root, "--json")
payload = json.loads(p.stdout)
ok(payload["total"] == 0, "the empty root really has zero action points (the fixture means it)")
ok(payload["coverage"] is None,
   f"zero action points: coverage is not defined, so it is null (got {payload['coverage']!r})")
ok("100" not in payload["headline"] and "Coverage: n/a" in payload["headline"],
   f"zero action points: the headline does not claim 100% (got {payload['headline']!r})")
ok("0 of 0" in payload.get("coverage_basis", ""),
   "zero action points: the basis names 0 of 0, so the number cannot be read as a measurement")
ok("not 100%" in payload.get("coverage_basis", "") or "not defined" in payload.get("coverage_basis", ""),
   "zero action points: the basis says plainly that coverage is not defined")

s = run(STATUS, root, "--json")
status = json.loads(s.stdout)
ok(status["coverage"] is None, f"status --json: coverage is null on an empty scan (got {status['coverage']!r})")
ok(status.get("coverage_basis") and "0 of 0" in status["coverage_basis"],
   "status --json: the basis names 0 of 0")

t = run(STATUS, root)
ok("100" not in t.stdout and "Coverage: n/a" in t.stdout,
   f"status text: the headline does not claim 100% on an empty scan (got {t.stdout.splitlines()[1:2]!r})")

# ---- with findings, coverage is still a real number --------------------------
mixed = Path(tempfile.mkdtemp())
# A page that claims proof and CARRIES its check: governed.
(mixed / "clean.html").write_text(
    '<html><script>crypto.subtle.verify("Ed25519",k,s,b);var x={recordCanonicalJson:"{}"};'
    '// does not mean the action was executed\n// npx @strixgov/verifier@latest 5686</script></html>')
# A page that claims proof and carries nothing: open.
(mixed / "blocked.html").write_text(
    '<html><script src="https://verify.strixgov.com/embed.js"></script><strix-verify></strix-verify></html>')

m = json.loads(run(SCAN, mixed, "--json").stdout)
ok(m["total"] >= 2, f"the mixed root has at least the two pages (got {m['total']})")
ok(isinstance(m["coverage"], float) and 0.0 <= m["coverage"] < 1.0,
   f"a root with an open page has a real, sub-100% coverage number (got {m['coverage']!r})")
ok("Coverage: n/a" not in m["headline"], "a root with findings does not say n/a")

print(f"{PASS} passed, {FAIL} failed")
sys.exit(0 if FAIL == 0 else 1)
