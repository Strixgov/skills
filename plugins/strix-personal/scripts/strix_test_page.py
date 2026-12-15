#!/usr/bin/env python3
"""strix-personal: run a tamper cycle against a proof page and record the result.

This is the page half of ``/strix-test``. A page reaches ``wrapped`` from a
static scan — it carries a check that *can* run. Reaching ``tested`` requires a
fact no scan can produce: that the page's own check **rejected** altered bytes.

So this runs the page in a real browser, offline, twice: untouched (must
verify) and with one byte of the signed payload altered (must fail). A signal is
written only when both legs hold and the source file is byte-identical
afterwards. Every other outcome is reported and records nothing — a page whose
check does not reject tampering is precisely the page that must not be shown as
tested.

    python3 scripts/strix_test_page.py --root . <page.html> [--json]

Exit: 0 recorded · 1 tamper not rejected · 3 page not testable · 4 no browser.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "_vendor"))
sys.path.insert(0, str(HERE / "_artifact"))

import claim_scanner  # noqa: E402
import signals  # noqa: E402

RUNNER = HERE / "_artifact" / "page_tamper.mjs"


def run_tamper(page: Path) -> tuple[dict, int]:
    try:
        proc = subprocess.run(
            ["node", str(RUNNER), str(page)],
            capture_output=True, text=True, timeout=180,
        )
    except FileNotFoundError:
        return ({
            "passed": False, "reason": "no_node",
            "detail": "Node is not installed, so the page's own check could not be run. "
                      "Nothing was recorded.",
        }, 4)
    except subprocess.TimeoutExpired:
        return ({
            "passed": False, "reason": "timeout",
            "detail": "The browser run did not finish. Nothing was recorded.",
        }, 3)
    try:
        return json.loads(proc.stdout), proc.returncode
    except json.JSONDecodeError:
        return ({
            "passed": False, "reason": "runner_failed",
            "detail": (proc.stderr or proc.stdout or "the tamper runner produced no result").strip()[:600],
        }, 3)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Tamper-test a proof page and record the signal.")
    p.add_argument("page", help="Path to the page to test.")
    p.add_argument("--root", default=".", help="Repository root (default: cwd).")
    p.add_argument("--json", action="store_true", help="Emit JSON.")
    p.add_argument("--no-record", action="store_true",
                   help="Run the cycle but write no signal.")
    args = p.parse_args(argv)

    root = Path(args.root).resolve()
    page = Path(args.page).resolve()
    if not page.is_file():
        print(f"error: {page} is not a file", file=sys.stderr)
        return 3

    # The candidate must come from the same scan /strix-status runs, so the
    # binding we record is the binding it will later re-derive.
    candidates = [c for c in claim_scanner.scan(root) if (root / c.file).resolve() == page]
    if not candidates:
        print(f"error: {page} is not a proof page in {root} "
              f"(it makes no proof claim, or lies outside --root)", file=sys.stderr)
        return 3
    cand = candidates[0]

    if not cand.governed:
        print(f"error: {cand.file} is at `wrappable`, not `wrapped` — its check cannot run "
              f"where it lands ({cand.snippet}).\n"
              f"       Fix it first: /strix-artifact {cand.file}", file=sys.stderr)
        return 3

    result, code = run_tamper(page)
    passed = bool(result.get("passed"))

    recorded = False
    if passed and not args.no_record:
        journal = signals.SignalJournal.for_root(root)
        journal.append(signals.record_site(
            kind="test",
            candidate=cand,
            passed=True,
            source="/strix-test",
            detail="page check rejected altered signed bytes in a browser, offline",
        ))
        recorded = True

    if args.json:
        print(json.dumps({
            "schema": "strix_personal.page_tamper/v1",
            "page": cand.file, "capability_id": cand.capability_id,
            "recorded": recorded, **result,
        }, indent=2))
    else:
        print(f"\nTamper run — {cand.file}")
        print("=" * 60)
        if passed:
            print("  clean page     VERIFIED")
            print("  altered bytes  REJECTED")
            print(f"  source file    unmodified ({result['page_sha256'][:16]}…)")
            print(f"  network        {result.get('offdisk_requests_blocked', 0)} off-disk requests, all blocked")
            print(f"\n  {result['detail']}")
            print(f"\n  {'Signal recorded' if recorded else 'Signal NOT recorded (--no-record)'}"
                  f" — /strix-status will show this page at `tested`." if recorded
                  else "\n  Signal NOT recorded (--no-record).")
            print("\n  This says the page's check rejects tampering. It does not say the")
            print("  action any record describes was executed.")
        else:
            print(f"  NOT RECORDED — {result.get('reason', 'unknown')}")
            print(f"\n  {result.get('detail', '')}")
        print("")

    if passed:
        return 0
    return code if code in (3, 4) else 1


if __name__ == "__main__":
    sys.exit(main())
