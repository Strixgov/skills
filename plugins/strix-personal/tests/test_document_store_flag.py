#!/usr/bin/env python3
"""The plugin scan surfaces document-store writes by default, and never as governed.

Run: python3 tests/test_document_store_flag.py   (exit 0 pass, 1 fail)
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCAN = HERE.parent / "scripts" / "strix_scan.py"
PASS = FAIL = 0


def ok(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", msg)


def run(root: Path, *extra: str) -> dict:
    out = subprocess.run(
        [sys.executable, "-I", str(SCAN), "--root", str(root), "--json", "--limit", "500", *extra],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(out.stdout)


with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    (root / "store.js").write_text(
        "function cas(path, rev, patch) {\n  var ref = S.db.doc(path);\n  return ref.update(patch);\n}\n",
        encoding="utf-8",
    )
    (root / "views.js").write_text(
        "function editTask(t) {\n  S.cas('tasks/' + t.id, t.rev, {});\n}\n"
        "const m = new Map();\nm.set('k', 1);\n",
        encoding="utf-8",
    )

    off = run(root, "--no-document-stores")
    ok(off["total"] == 0, "--no-document-stores adds nothing")

    default = run(root)
    ok(default["total"] == 2, f"document stores are on by default: total={default['total']}")

    flagged = run(root, "--document-stores")
    entries = flagged.get("entries", [])
    caps = sorted(e.get("capability_id") for e in entries)
    # store.js: the boundary write (line 3); views.js: the helper call (line 2).
    # The Map.set in views.js is ordinary and must not appear.
    ok(caps == ["database.write.boundary", "database.write.helper_call"], f"flag surfaces exactly two writes: {caps}")
    ok(all(e.get("governed") is False for e in entries), "no document-store entry is reported governed")
    ok(all(e.get("state") == "wrappable" for e in entries), "document-store entries stay at DETECTED or WRAPPABLE, never higher")
    ok(flagged.get("coverage") == 0.0, f"coverage is 0.0 with nothing governed: {flagged.get('coverage')}")

print(f"{PASS} passed, {FAIL} failed")
sys.exit(0 if FAIL == 0 else 1)
