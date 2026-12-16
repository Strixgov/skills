#!/usr/bin/env python3
"""The status and scan scripts run under isolated and safe-path Python.

``python3 -I`` ignores PYTHON* variables and leaves the script's own directory
off ``sys.path``; ``PYTHONSAFEPATH`` does the same for the path. The scripts
import sibling modules that live beside them (``coverage_figures``), so each
run here must go through an explicit path, not the caller's working directory.
Each script is run from a directory outside the plugin to make the point.

Run: python3 tests/test_isolated_imports.py   (exit 0 pass, 1 fail)
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "scripts"

passed = failed = 0


def ok(cond: bool, msg: str) -> None:
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print(f"FAIL: {msg}", file=sys.stderr)


def run(script: str, cwd: Path, flags: list[str], env_extra: dict[str, str]) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env.update(env_extra)
    return subprocess.run([sys.executable, *flags, str(SCRIPTS / script), "--root", str(cwd), "--json"],
                          cwd=str(cwd), capture_output=True, text=True, env=env)


with tempfile.TemporaryDirectory() as d:
    work = Path(d)  # an empty directory outside the plugin: nothing here is on the path
    for script in ("strix_scan.py", "strix_status.py"):
        for label, flags, env in (
            ("plain", [], {}),
            ("isolated (-I)", ["-I"], {}),
            ("PYTHONSAFEPATH=1", [], {"PYTHONSAFEPATH": "1"}),
        ):
            r = run(script, work, flags, env)
            ok(r.returncode == 0,
               f"{script} {label}: exits 0 (got {r.returncode}; stderr: {r.stderr.strip()[-200:]!r})")
            ok("ModuleNotFoundError" not in r.stderr,
               f"{script} {label}: imports resolve without the caller's path ({r.stderr.strip()[-160:]!r})")
            if r.returncode == 0:
                try:
                    json.loads(r.stdout)
                    parsed = True
                except json.JSONDecodeError:
                    parsed = False
                ok(parsed, f"{script} {label}: prints the JSON it promises")

print(f"{passed} passed, {failed} failed")
sys.exit(0 if failed == 0 else 1)
