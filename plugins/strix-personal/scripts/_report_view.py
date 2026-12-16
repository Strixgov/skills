"""How a scan report presents its coverage, for every command that prints one.

WHY THIS IS NOT THE VENDORED NUMBER

The vendored ``ScanReport.coverage()`` returns 1.0 for an empty report: a
vacuous truth, kept in solo-builder-core for the CLI that inherits it. Printed
as-is, it turns "the patterns matched nothing" into "100% governed". That is
the same mistake as a check that passes over an empty set.

So the number is decided here, once, and every command that prints coverage
calls these helpers. A zero-finding scan reports coverage as null, with the
0 of 0 basis written beside it, and its headline says ``n/a``. Nothing reads
as full coverage that was never measured.
"""
from __future__ import annotations

NOT_DEFINED_BASIS = (
    "0 of 0 action points governed. Coverage is not defined for an empty scan, so "
    "it is not reported as 100%. A clean scan means the patterns did not match, "
    "not that the repository has no consequential actions."
)


def coverage_value(report) -> float | None:
    """The measured coverage, or None when nothing was measured."""
    return None if report.total == 0 else report.coverage()


def coverage_basis(report) -> str | None:
    """What the coverage number is over, when it is not a plain measurement."""
    return NOT_DEFINED_BASIS if report.total == 0 else None


def headline(report) -> str:
    """The one-line summary. Says n/a, never 100%, when nothing was found."""
    if report.total == 0:
        return "Total: 0 · Coverage: n/a (0 of 0) · Blocking: 0 · Governed: 0"
    return report.headline()
