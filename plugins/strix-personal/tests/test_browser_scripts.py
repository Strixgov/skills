#!/usr/bin/env python3
"""A call site that runs in a page is never auto-wrapped.

The wrap imports server code. Added to a script a page loads the classic way, the
import is a syntax error: the browser drops the whole file and the app breaks.

Run: python3 tests/test_browser_scripts.py   (exit 0 pass, 1 fail)
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
PASS = FAIL = 0
SITE = 'async function rm(id) {\n  const r = await S.db.doc("t/" + id).delete();\n  return r;\n}\n'


def ok(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", msg)


def run(script, root, *args):
    r = subprocess.run(
        [sys.executable, "-I", str(SCRIPTS / script), "--root", str(root), *args],
        capture_output=True, text=True, check=False,
    )
    return r.returncode, r.stdout + r.stderr


def tree(root, files):
    for name, text in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    tree(root, {
        "index.html": '<script src="js/classic.js?v=2"></script>'
                      '<script type="module" src="./js/entry.js"></script>'
                      '<script src="https://cdnjs.cloudflare.com/server.js"></script>',
        "public/page.html": '<script src="/abs.js"></script>',
        "js/classic.js": SITE,
        "js/entry.js": 'import { rm } from "./deep/api";\nrm(1);\n',
        "js/deep/api.ts": "export " + SITE,
        "public/abs.js": SITE,
        "server.js": SITE,
        "node_modules/x/index.html": '<script src="../../server.js"></script>',
    })
    for name, page in [("js/classic.js", "index.html"), ("js/deep/api.ts", "index.html"),
                       ("public/abs.js", "public/page.html")]:
        before = (root / name).read_text(encoding="utf-8")
        code, out = run("strix_apply.py", root, "--file", name, "--line", "2", "--apply")
        ok(code == 1, f"{name}: declined with exit 1 (got {code})")
        ok("runs in the browser" in out and page in out, f"{name}: names the page that loads it")
        ok("by hand under review" not in out, f"{name}: does not suggest hand-wrapping with the helper")
        ok((root / name).read_text(encoding="utf-8") == before, f"{name}: file untouched")
        ok(not (root / (name + ".strix-bak")).exists(), f"{name}: no backup written")

    code, out = run("strix_apply.py", root, "--file", "server.js", "--line", "2")
    ok(code == 0, f"server.js: no page of this project loads it, so it still plans (got {code})")

    code, out = run("strix_scan.py", root, "--no-legend")
    ok("Runs in the browser: 3 of 4" in out, "scan says how many sites run in a page")
    code, out = run("strix_scan.py", root, "--json")
    where = {e["file"]: e["browser_page"] for e in json.loads(out)["entries"]}
    ok(where.get("js/classic.js") == "index.html", "JSON names the page")
    ok("server.js" in where and where["server.js"] is None, "JSON leaves server code unmarked")

with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    tree(root, {"server.js": SITE})
    code, out = run("strix_scan.py", root, "--no-legend")
    ok("Runs in the browser" not in out, "no browser note when no page loads anything")

print(f"{PASS} passed, {FAIL} failed")
sys.exit(0 if FAIL == 0 else 1)
