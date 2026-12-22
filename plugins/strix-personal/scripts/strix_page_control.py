#!/usr/bin/env python3
"""strix-personal: put an enforced approval step on a Claude artifact's shared data.

A check written into a page can be bypassed by anyone who can open the page. The
artifact's database rules cannot: the platform applies them to every write, from
the page or not. This plans rules under which only approvers may write the lists
you protect, and everyone else files a change request under their own account.

    # What does the page write, and to which lists? (read-only)
    python3 scripts/strix_page_control.py --root .

    # Plan the control for two lists. Writes nothing.
    python3 scripts/strix_page_control.py --root . --protect cases,clients --rules current-rules.json

    # Write the rules file and the page helper beside the page.
    python3 scripts/strix_page_control.py --root . --protect cases,clients --rules current-rules.json --apply

It never changes a live artifact. Declaring the rules is a separate, confirmed step.

Exit: 0 planned or written; 1 declined, with the reason; 2 usage or read error.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "_vendor"))

import action_scanner  # noqa: E402  (vendored)
import patcher  # noqa: E402  (vendored)

LEVELS = ("view", "interact", "admin", "owner", "self")
REQUESTS = "change-requests"
DECISIONS = "change-decisions"
HELPER = "strix-approvals.js"
RULES_OUT = "strix-db-rules.json"
_NAME = re.compile(r"[A-Za-z0-9_-]+\Z")
_PATH_LITERAL = re.compile(r"""["'`]([A-Za-z0-9_-]+)/|\bcollection\(\s*["'`]([A-Za-z0-9_-]+)["'`]""")
MAX_RULES = 64  # the platform's limit


class Declined(Exception):
    """The control cannot be planned safely; the message says why."""


def page_writes(root: Path) -> list[dict]:
    """Document-store writes in scripts a page loads, with the list each one names."""
    pages = patcher.browser_scripts(root)
    out = []
    found = action_scanner.scan(root, limit=5000, include_ai=False, include_document_stores=True)
    for c in found:
        if c.file not in pages or not c.capability_id.startswith("database.write"):
            continue
        lines = (root / c.file).read_text(encoding="utf-8", errors="replace").splitlines()
        text = lines[c.line - 1] if 0 < c.line <= len(lines) else c.snippet
        names = dict.fromkeys(a or b for a, b in _PATH_LITERAL.findall(text)) or [None]
        out.extend({"file": c.file, "line": c.line, "page": pages[c.file], "list": n} for n in names)
    return out


def page_mentions(root: Path, protect: list[str], known: list[dict]) -> list[dict]:
    """Page lines that name a protected list but were not recognised as a write.

    An app that writes through its own wrapper hides the write from the scanner,
    so these are shown for a person to sort into reads and writes.
    """
    seen = {(w["file"], w["line"]) for w in known}
    out = []
    for file, page in sorted(patcher.browser_scripts(root).items()):
        lines = (root / file).read_text(encoding="utf-8", errors="replace").splitlines()
        for n, text in enumerate(lines, 1):
            for name in dict.fromkeys(a or b for a, b in _PATH_LITERAL.findall(text)):
                if name in protect and (file, n) not in seen:
                    out.append({"file": file, "line": n, "page": page, "list": name})
    return out


def _stricter(a: str, b: str) -> str:
    return max(a, b, key=LEVELS.index)


def plan_rules(current: list[dict], protect: list[str]) -> list[dict]:
    """``current`` plus the control. Never loosens a rule that is already there."""
    rules = [dict(r) for r in current]
    for r in rules:
        if not isinstance(r.get("path"), str) or any(r.get(k, "view") not in LEVELS for k in ("read", "write")):
            raise Declined(f"cannot read this existing rule: {json.dumps(r)}")
    own = f"{REQUESTS}/{{self}}"
    for name in (*protect, REQUESTS, DECISIONS):
        # A deeper rule overrides its prefix, so it could reopen a protected list.
        deeper = [r["path"] for r in rules if r["path"].startswith(name + "/") and r["path"] != own]
        if deeper:
            raise Declined(f"{name} already has a deeper rule ({', '.join(deeper)}) that this could not guarantee")
    # A list with no rule of its own inherits from the root, so start from that.
    top = next((r for r in rules if r["path"] == ""), {})
    base_read, base_write = top.get("read", "view"), top.get("write", "interact")
    for name in (*protect, REQUESTS, DECISIONS):
        rule = next((r for r in rules if r["path"] == name), None)
        if rule is None:
            rule = {"path": name}
            rules.append(rule)
        rule["read"] = rule.get("read", base_read)
        rule["write"] = _stricter(_stricter(rule.get("write", base_write), "admin"), rule["read"])
    rules = [r for r in rules if r["path"] != own]
    rules.append({"path": own, "read": "interact", "write": "interact"})
    if len(rules) > MAX_RULES:
        raise Declined(f"that would be {len(rules)} rules; an artifact can declare {MAX_RULES}")
    return rules


def load_rules(path: str | None) -> list[dict]:
    if path is None:
        return []
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict):  # a whole declaration, or its db part
        data = data.get("capabilities", data)
        data = data.get("db", data).get("rules", [])
    if not isinstance(data, list):
        raise ValueError("expected a list of rules")
    return data


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Plan an enforced approval step for a Claude artifact's data.")
    p.add_argument("--root", default=".", help="The artifact's source folder.")
    p.add_argument("--protect", default="", help="Comma-separated lists only approvers may write.")
    p.add_argument("--rules", help="JSON file of the rules the artifact declares now.")
    p.add_argument("--no-current-rules", action="store_true", help="State that the artifact declares no rules.")
    p.add_argument("--apply", action="store_true", help="Write the rules file and the page helper.")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    root = Path(args.root).resolve()
    if not root.is_dir():
        print(f"error: --root {root} is not a directory", file=sys.stderr)
        return 2

    writes = page_writes(root)
    protect = list(dict.fromkeys(x.strip() for x in args.protect.split(",") if x.strip()))
    by_list: dict[str, list[dict]] = {}
    for w in writes:
        by_list.setdefault(w["list"] or "", []).append(w)
    unresolved = by_list.pop("", [])

    if not protect:
        if args.json:
            print(json.dumps({"lists": by_list, "unresolved": unresolved}, indent=2))
            return 0
        print(f"Writes from the page: {len(writes)}")
        for name, sites in sorted(by_list.items(), key=lambda kv: -len(kv[1])):
            print(f"  {name:<24} {len(sites)}")
        if unresolved:
            print(f"  (list not readable from the line)  {len(unresolved)}")
            for w in unresolved:
                print(f"    {w['file']}:{w['line']}")
        print("\nNext: re-run with --protect <lists> to plan the control.")
        return 0

    try:
        bad = [n for n in protect if not _NAME.match(n) or n in (REQUESTS, DECISIONS)]
        if bad:
            raise Declined(f"not a list this can protect: {', '.join(bad)}")
        if not args.rules and not args.no_current_rules:
            raise Declined(
                "the artifact's current rules are needed, because declaring rules replaces all of them. "
                "Pass --rules <file>, or --no-current-rules if it has none"
            )
        rules = plan_rules(load_rules(args.rules), protect)
    except Declined as exc:
        print(f"DECLINED: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, AttributeError) as exc:
        print(f"error: cannot read --rules: {exc}", file=sys.stderr)
        return 2

    sites = [w for n in protect for w in by_list.get(n, [])]
    mentions = page_mentions(root, protect, sites)
    if args.json:
        print(json.dumps({"rules": rules, "protect": protect, "rewrite": sites, "mentions": mentions, "check": unresolved}, indent=2))
    else:
        print("Rules to declare (all of them; declaring replaces the whole set):")
        for r in rules:
            print("  " + json.dumps(r))
        print(f"\nCalls to change: {len(sites)}. Once the rules are live, these fail for everyone but approvers:")
        for w in sites:
            print(f"  {w['file']}:{w['line']}  {w['list']}")
        if mentions:
            print(f"\nAlso name a protected list: {len(mentions)}. Change each one that writes:")
            for w in mentions:
                print(f"  {w['file']}:{w['line']}  {w['list']}")
        if unresolved:
            print(f"\nCheck by hand: {len(unresolved)} write(s) whose list could not be read:")
            for w in unresolved:
                print(f"  {w['file']}:{w['line']}")
        print(
            "\nWhat this enforces: a person below Editor cannot add, change or delete a protected record, approve a\n"
            "request, or file one as someone else, from the page or around it.\n"
            "What it does not: approvers are every Editor and the owner. They can write directly and can change\n"
            "these rules. A rule covers a whole list, not one field. Decisions are records, not signed receipts."
        )
    if not args.apply:
        if not args.json:
            print("\n(dry run: nothing written)")
        return 0

    pages = sorted({w["page"] for w in writes}) or ["index.html"]
    folder = (root / pages[0]).parent
    targets = [folder / HELPER, folder / RULES_OUT]
    taken = [t.name for t in targets if t.exists()]
    if taken:
        print(f"DECLINED: {', '.join(taken)} already exists; move it first", file=sys.stderr)
        return 1
    shutil.copyfile(HERE / "_artifact" / HELPER, targets[0])
    targets[1].write_text(json.dumps(rules, indent=2) + "\n", encoding="utf-8")
    if not args.json:
        print(f"\nwrote {targets[0].relative_to(root)} and {targets[1].relative_to(root)}. The live artifact is unchanged.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
