#!/usr/bin/env python3
"""strix-personal: scan a repo for consequential actions and report lifecycle.

Zero-install: imports the vendored core from ``_vendor/`` — no ``pip install``
required. Run by the ``/strix-scan`` command, or standalone:

    python3 scripts/strix_scan.py --root . [--include-ai] [--json]

Output is the DETECTED → … inventory with coverage. It NEVER wraps or executes
anything — scanning is read-only.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# This directory holds coverage_figures.py. Put it on the path explicitly: under
# `python3 -I` or PYTHONSAFEPATH the script's own directory is not searched.
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent / "_vendor"))
sys.path.insert(0, str(Path(__file__).resolve().parent / "_artifact"))

import action_scanner  # noqa: E402  (vendored)
import claim_scanner  # noqa: E402  (artifact pages)
import coverage_figures  # noqa: E402  (empty-scan coverage is not 100%)
import patcher  # noqa: E402  (vendored; finds scripts that run in a page)
from lifecycle import (  # noqa: E402  (vendored)
    CONFIDENCE_MEANING,
    FAST_PATH_COMMAND,
    MEASUREMENT_DISCLAIMER,
    PIPELINE,
    SEVERITY_MEANING,
    STATE_MEANING,
    ScanReport,
)

# Compatibility coverage for the public Wire happy-path fixture. The canonical
# catalog historically described pathlib unlink but omitted its regex, so a
# normal ``target = Path(...); target.unlink()`` action was invisible. Keep the
# scope deliberately narrow: a named Python receiver followed by ``.unlink()``.
_PATHLIB_UNLINK_PATTERN = (
    r"\b[A-Za-z_][A-Za-z0-9_]*\.unlink\s*\(",
    "mutation",
    "file-delete",
    "filesystem.delete",
    "medium",
    frozenset({".py"}),
)
if _PATHLIB_UNLINK_PATTERN not in action_scanner.MUTATION_PATTERNS:
    action_scanner.MUTATION_PATTERNS.insert(0, _PATHLIB_UNLINK_PATTERN)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Scan for consequential (governable) actions.")
    p.add_argument("--root", default=".", help="Repository root to scan (default: cwd).")
    p.add_argument("--include-ai", action="store_true", help="Also surface AI call sites.")
    p.add_argument("--only-ai", action="store_true", help="Only AI surfaces.")
    p.add_argument("--include-deps", action="store_true", help="Scan dependency manifests too.")
    p.add_argument(
        "--no-pages",
        action="store_true",
        help="Skip published pages (.html) that make a proof claim.",
    )
    p.add_argument("--limit", type=int, default=50, help="Max candidates (default 50).")
    p.add_argument("--json", action="store_true", help="Emit JSON instead of the human report.")
    p.add_argument(
        "--document-stores",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Discover document-store writes (database.write.*) in JavaScript/TypeScript: shared boundary, "
        "business, helper call, or unresolved. On by default. Discovery only, not enforcement evidence. "
        "Use --no-document-stores to skip them.",
    )
    p.add_argument(
        "--no-legend",
        action="store_true",
        help="Omit the 'how to read this' block from the text report. The measurement "
        "boundary is printed either way.",
    )
    args = p.parse_args(argv)

    root = Path(args.root).resolve()
    if not root.is_dir():
        print(f"error: --root {root} is not a directory", file=sys.stderr)
        return 3

    candidates = action_scanner.scan(
        root,
        limit=args.limit,
        include_mutations=not args.only_ai,
        include_ai=args.include_ai or args.only_ai,
        include_deps=args.include_deps,
        include_document_stores=args.document_stores,
    )
    # A published page is an action point too: it makes a claim to a reader, and
    # the ungoverned form is a claim with no check that can run where it lands.
    if not args.no_pages and not args.only_ai:
        candidates.extend(claim_scanner.scan(root))
    report = ScanReport.from_candidates(candidates)
    pages = patcher.browser_scripts(root)
    in_browser = [e for e in report.entries if e.candidate.file in pages]

    if args.json:
        payload = {
            "schema": "strix_personal.scan_report/v1",
            **({"kind_legend": claim_scanner.KIND_LEGEND} if claim_scanner.has_claims(candidates) else {}),
            "headline": coverage_figures.headline(report),
            "total": report.total,
            "coverage": coverage_figures.coverage_value(report),
            "coverage_applicable": coverage_figures.coverage_applicable(report),
            "by_state": report.by_state(),
            "by_severity": report.by_severity(),
            "measurement": MEASUREMENT_DISCLAIMER,
            "legend": {
                "severity": SEVERITY_MEANING,
                "confidence": CONFIDENCE_MEANING,
                "state": STATE_MEANING,
                "coverage": "(governed + suppressed) / total",
                "blocking": "ungoverned AND unsuppressed AND severity == error",
            },
            "pipeline": [
                {"command": c, "verb": v, "effect": e, "does": d} for c, v, e, d in PIPELINE
            ],
            "fast_path": {
                "command": FAST_PATH_COMMAND,
                "in_pipeline": False,
                "executes_wrapped_action": True,
                "note": "one-shot: scans, wraps, and RUNS the action once to mint evidence",
            },
            "entries": [
                {
                    "state": e.state.value,
                    "capability_id": e.capability_id,
                    "file": e.candidate.file,
                    "line": e.candidate.line,
                    "severity": e.candidate.severity,
                    "confidence": e.candidate.confidence,
                    "snippet": e.candidate.snippet.strip(),
                    "governed": e.candidate.governed,
                    "browser_page": pages.get(e.candidate.file),
                }
                for e in report.entries
            ],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(report.render(legend=not args.no_legend))
        if in_browser:
            print(
                f"\nRuns in the browser: {len(in_browser)} of {report.total}. /strix-apply will not wrap "
                "these: its helper is server code.\nControl them on the server or in the store's access "
                "rules. A check inside the page can be bypassed.\n"
                "For a Claude artifact's shared data, strix_page_control.py plans that control."
            )

    return 0


if __name__ == "__main__":
    sys.exit(main())
