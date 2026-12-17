#!/usr/bin/env python3
"""strix_apply's exit codes mean three different things, and targeting is explicit.

0 = wrappable (planned, applied, or rolled back)
1 = found and DECLINED, with a reason; the site stays WRAPPABLE
2 = nothing to act on, or the request could not be resolved safely

Targeting regression: _find_candidate used to fall back to the FIRST action point
in the file whenever the exact line missed. A stale or mistyped --line therefore
planned a DIFFERENT call site than the one asked for, printed a diff, and exited
0 — and with --apply it would have written to the wrong target. The fallback is
now limited to a file holding exactly one action point, and it announces itself.

Run: python3 tests/test_apply_exit_codes.py   (exit 0 pass, 1 fail)
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
APPLY = HERE.parent / "scripts" / "strix_apply.py"
PASS = FAIL = 0


def ok(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", msg)


def run(root, *args):
    r = subprocess.run(
        [sys.executable, "-I", str(APPLY), "--root", str(root), *args],
        capture_output=True, text=True, check=False,
    )
    return r.returncode, r.stdout + r.stderr


ASYNC_ONE = 'async function ok(id, d) {\n  var r = S.db.doc("t/" + id).update(d);\n  return r;\n}\n'
PLAIN_ONE = 'function notAsync(id, d) {\n  var r = S.db.doc("t/" + id).update(d);\n  return r;\n}\n'
MULTI = (
    'async function first(id, d) {\n  var a = S.db.doc("alpha/" + id).update(d);\n  return a;\n}\n'
    'async function second(id, d) {\n  var b = S.db.doc("BRAVO/" + id).update(d);\n  return b;\n}\n'
)

with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    (root / "one.js").write_text(ASYNC_ONE, encoding="utf-8")
    (root / "plain.js").write_text(PLAIN_ONE, encoding="utf-8")
    (root / "multi.js").write_text(MULTI, encoding="utf-8")
    (root / "none.js").write_text("var x = 1;\n", encoding="utf-8")

    code, out = run(root, "--file", "one.js", "--line", "2")
    ok(code == 0, f"0: a wrappable site plans cleanly (got {code})")
    ok("--- a/one.js" in out, "0: the plan shows a diff")

    code, out = run(root, "--file", "plain.js", "--line", "2")
    ok(code == 1, f"1: a declined site exits 1, not 0 or 2 (got {code})")
    ok("NOT auto-wrappable" in out and "async" in out, "1: the reason is printed")

    code, out = run(root, "--file", "none.js", "--line", "1")
    ok(code == 2, f"2: a file with no action point exits 2 (got {code})")

    # The targeting regression, both directions.
    code, out = run(root, "--file", "multi.js", "--line", "6")
    # Check the CHANGED lines only: the other site legitimately appears as
    # unchanged context in the unified diff.
    changed = [ln for ln in out.splitlines() if ln[:1] in "+-" and not ln.startswith(("---", "+++"))]
    ok(code == 0, f"exact line plans cleanly (got {code})")
    ok(any("BRAVO" in ln for ln in changed), "exact line modifies the site asked for")
    ok(not any("alpha" in ln for ln in changed), "exact line does NOT modify the other site")

    code, out = run(root, "--file", "multi.js", "--line", "99")
    ok(code == 2, f"ambiguous fallback refuses rather than guessing (got {code})")
    ok("alpha" not in out and "BRAVO" not in out, "it plans NO site when ambiguous")
    ok("lines 2, 6" in out, "it names the available lines")

    code, out = run(root, "--file", "one.js", "--line", "99")
    ok(code == 0, "a single-action-point file still resolves a shifted line")
    ok("not an action point" in out and "line 2" in out, "and it announces the fallback")

    # Apply then roll back.
    (root / "live.js").write_text(ASYNC_ONE, encoding="utf-8")
    code, _ = run(root, "--file", "live.js", "--line", "2", "--apply")
    ok(code == 0, "0: --apply writes")
    ok("governedAction" in (root / "live.js").read_text(encoding="utf-8"), "the wrap was written")
    code, _ = run(root, "--file", "live.js", "--line", "2", "--rollback")
    ok(code == 0, "0: --rollback restores")
    ok((root / "live.js").read_text(encoding="utf-8") == ASYNC_ONE, "restored byte-identical")
    code, _ = run(root, "--file", "none.js", "--line", "1", "--rollback")
    ok(code == 2, "2: rollback with no backup")

print(f"{PASS} passed, {FAIL} failed")
sys.exit(0 if FAIL == 0 else 1)
