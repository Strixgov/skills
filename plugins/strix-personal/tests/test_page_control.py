#!/usr/bin/env python3
"""Planning the page control: it never loosens a rule and never guesses.

Run: python3 tests/test_page_control.py   (exit 0 pass, 1 fail)
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

TOOL = Path(__file__).resolve().parent.parent / "scripts" / "strix_page_control.py"
PASS = FAIL = 0


def ok(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", msg)


def run(root, *args):
    r = subprocess.run([sys.executable, "-I", str(TOOL), "--root", str(root), *args],
                       capture_output=True, text=True, check=False)
    return r.returncode, r.stdout, r.stderr


with tempfile.TemporaryDirectory() as d:
    root = Path(d) / "app"
    root.mkdir()
    (root / "index.html").write_text('<script src="app.js"></script>', encoding="utf-8")
    (root / "app.js").write_text(
        'async function a(id) {\n  await db.doc("cases/" + id).update({ x: 1 });\n'
        '  await db.collection("notes").add({ x: 1 });\n  await db.doc(path).delete();\n}\n', encoding="utf-8")
    (root / "server.js").write_text('db.doc("cases/1").delete();\n', encoding="utf-8")
    rules_file = Path(d) / "rules.json"

    def plan(current, protect="cases"):
        rules_file.write_text(json.dumps(current), encoding="utf-8")
        code, out, err = run(root, "--protect", protect, "--rules", str(rules_file), "--json")
        return code, ({r["path"]: (r.get("read"), r.get("write")) for r in json.loads(out)["rules"]} if code == 0 else err)

    code, out, _ = run(root, "--json")
    inv = json.loads(out)
    ok(code == 0 and set(inv["lists"]) == {"cases"}, f"lists read from page code only: {inv['lists']}")
    ok(len(inv["lists"]["cases"]) == 1, "server.js is not page code")
    ok([w["line"] for w in inv["unresolved"]] == [4], "a computed path is reported, not guessed")

    code, _, err = run(root, "--protect", "cases")
    ok(code == 1 and "current rules" in err, "declines without the current rules: declaring replaces them all")

    _, out, _ = run(root, "--protect", "notes", "--no-current-rules", "--json")
    ok([w["line"] for w in json.loads(out)["mentions"]] == [3], "a write the scanner misses is still listed by name")

    code, got = plan([])
    ok(got == {"cases": ("view", "admin"), "change-requests": ("view", "admin"),
               "change-decisions": ("view", "admin"), "change-requests/{self}": ("interact", "interact")}, f"plain plan: {got}")
    ok(plan([{"path": "", "read": "admin", "write": "owner"}])[1]["cases"] == ("admin", "owner"), "a stricter root is not loosened")
    ok(plan([{"path": "cases", "read": "interact", "write": "owner"}])[1]["cases"] == ("interact", "owner"), "a stricter list is kept")
    ok(plan([{"path": "cases", "write": "interact"}])[1]["cases"] == ("view", "admin"), "a looser list is tightened")
    ok(plan([{"path": "ledger/{self}", "write": "interact"}])[0] == 0, "unrelated rules do not matter")
    ok(plan({"db": {"rules": [{"path": "x", "read": "view", "write": "owner"}]}, "user": {}})[1]["x"] == ("view", "owner"),
       "reads a whole declaration and keeps its rules")
    ok(plan([{"path": "cases/{self}", "write": "interact"}])[0] == 1, "declines a deeper rule that would reopen the list")
    ok(plan([{"path": f"p{i}"} for i in range(62)])[0] == 1, "declines past the platform's rule limit")
    ok(plan([], "change-decisions")[0] == 1 and plan([], "a/b")[0] == 1, "declines names it cannot protect")
    ok(plan([{"path": "x", "write": "everyone"}])[0] == 1, "declines a rule it cannot read")

    before = sorted(p.name for p in root.iterdir())
    run(root, "--protect", "cases", "--no-current-rules")
    ok(sorted(p.name for p in root.iterdir()) == before, "a dry run writes nothing")
    code, _, _ = run(root, "--protect", "cases", "--no-current-rules", "--apply")
    ok(code == 0 and (root / "strix-approvals.js").is_file() and (root / "strix-db-rules.json").is_file(), "--apply writes both files")
    ok(run(root, "--protect", "cases", "--no-current-rules", "--apply")[0] == 1, "--apply does not overwrite")

print(f"{PASS} passed, {FAIL} failed")
sys.exit(0 if FAIL == 0 else 1)
