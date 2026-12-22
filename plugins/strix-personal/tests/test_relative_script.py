#!/usr/bin/env python3
"""Pins RELATIVE_SCRIPT: any <script src> that is not an absolute URL is flagged.

Bare relative paths (js/app.js) were silently passed before; ./, ../ and
root-absolute paths were already flagged and stay flagged.

Run: python3 tests/test_relative_script.py   (exit 0 pass, 1 fail)
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts" / "_vendor"))
sys.path.insert(0, str(HERE.parent / "scripts" / "_artifact"))

import claim_scanner as cs  # noqa: E402

PASS = FAIL = 0


def ok(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", msg)


def codes(src):
    html = f'<html><body><script src="{src}"></script></body></html>'
    return [f.code for f in cs.scan_page(html)]


for src in ["js/app.js", "./js/app.js", "../js/app.js", "/shim.js"]:
    ok("RELATIVE_SCRIPT" in codes(src), f"RELATIVE_SCRIPT fires for {src!r}")

for src in ["https://cdnjs.cloudflare.com/ajax/libs/x/x.js", "//cdnjs.cloudflare.com/x.js"]:
    ok("RELATIVE_SCRIPT" not in codes(src), f"absolute/protocol-relative not flagged: {src!r}")

# A file beside the page is served with it, so it is advisory. Anything else blocks.
with tempfile.TemporaryDirectory() as d:
    base = Path(d) / "page"
    (base / "js").mkdir(parents=True)
    (base / "js" / "app.js").write_text("", encoding="utf-8")
    (Path(d) / "outside.js").write_text("", encoding="utf-8")

    def at(src):
        return {f.code: f.severity for f in cs.scan_page(f'<script src="{src}"></script>', page_dir=base)}

    for src in ["js/app.js", "./js/app.js?v=3"]:
        ok(at(src) == {"SCRIPT_FILE_NOT_READ": "advisory"}, f"present beside the page: {src!r} -> {at(src)}")
    for src in ["js/missing.js", "../outside.js", "/js/app.js", "js"]:
        ok(at(src) == {"RELATIVE_SCRIPT": "blocking"}, f"not served beside the page: {src!r} -> {at(src)}")

print(f"{PASS} passed, {FAIL} failed")
sys.exit(0 if FAIL == 0 else 1)
