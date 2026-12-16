"""The coverage figure, as a consumer may print it.

``ScanReport.coverage()`` (vendored from lifecycle.py, which stays byte-for-byte
as its header requires) is defined as 1.0 for an empty report. That is the
vacuous-green class: a result reading as fully covered over zero action points.
Every consumer that prints the figure goes through here, so an empty report is
"not applicable" in the JSON headline, the JSON coverage field, and the status
line alike, and no surface can render "100.0%" for nothing.
"""
from __future__ import annotations

NOT_APPLICABLE = "not applicable (no action points)"


def coverage_applicable(report) -> bool:
    """True only when there is at least one action point to be covered."""
    return report.total > 0


def coverage_value(report):
    """The numeric coverage, or None when there is nothing to cover."""
    return report.coverage() if coverage_applicable(report) else None


def headline(report) -> str:
    """The one-line headline. Identical to ScanReport.headline() when non-empty."""
    if coverage_applicable(report):
        return report.headline()
    return (
        f"Total: 0 · Coverage: {NOT_APPLICABLE} · "
        f"Blocking: {len(report.open_blocking())} · Governed: {report.governed_count()}"
    )
