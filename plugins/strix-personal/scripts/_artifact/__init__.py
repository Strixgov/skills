"""Artifact-page claim scanning for strix-personal.

Kept out of ``_vendor`` on purpose: ``_vendor`` mirrors the upstream platform
core and must not acquire local edits, so the one extension this needed there
(teaching ``_is_wrappable`` about ``kind == "claim"``) is a single documented
line and everything else lives here.
"""
