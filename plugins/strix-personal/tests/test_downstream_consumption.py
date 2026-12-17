#!/usr/bin/env python3
"""The workflow commands agree on one population of action points.

/strix-scan surfaced document-store writes as "wrappable" while /strix-apply
answered "no governable action point found" and /strix-status reported zero on
the same tree: the downstream scripts called the scanner without
include_document_stores. A user was told a site was wrappable and then told it
did not exist.

Run: python3 tests/test_downstream_consumption.py   (exit 0 pass, 1 fail)
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "scripts"
PASS = FAIL = 0


def ok(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", msg)


def run(script, *args):
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPTS / script), *args], capture_output=True, text=True, check=False
    )


FIXTURE = "function saveTask(id, data) {\n  var r = S.db.doc('tasks/' + id).update(data);\n  return r;\n}\n"

with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    (root / "app.js").write_text(FIXTURE, encoding="utf-8")

    scan = json.loads(run("strix_scan.py", "--root", str(root), "--json").stdout)
    ok(scan["total"] == 1, f"strix-scan finds the document-store write: total={scan['total']}")
    cap = scan["entries"][0]["capability_id"]
    ok(cap.startswith("database.write"), f"capability id is a document-store write: {cap}")

    status = run("strix_status.py", "--root", str(root))
    ok("Total: 1" in status.stdout, "strix-status agrees with strix-scan on the same tree")
    ok(
        "Total: 0" in run("strix_status.py", "--root", str(root), "--no-document-stores").stdout,
        "--no-document-stores still opts out",
    )

    apply_dry = run("strix_apply.py", "--root", str(root), "--file", "app.js", "--line", "2")
    ok(
        "no governable action point" not in (apply_dry.stdout + apply_dry.stderr),
        "strix-apply does not refuse a site strix-scan called wrappable",
    )
    ok(cap in apply_dry.stdout, f"strix-apply plans against the same capability id ({cap})")

print(f"{PASS} passed, {FAIL} failed")
sys.exit(0 if FAIL == 0 else 1)
