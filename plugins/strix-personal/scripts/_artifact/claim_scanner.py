"""Place published pages on the action lifecycle.

WHY A PAGE IS AN ACTION POINT AT ALL

The lifecycle asks of every call site: this can do something consequential —
is it governed? A published page performs no server-side call, so at first it
looks like nothing to govern. But it does do something consequential: it makes
a claim to a reader. The ungoverned form of that is a page asserting proof with
no check the reader can run — and under a sandboxed host the check is blocked
*silently*, so the page looks confident and says nothing is wrong.

That is the same shape as an unwrapped mutation: a consequential thing happening
with nothing standing behind it. So a page is a candidate, ``governed`` means
"the page carries a check that can actually run here", and the static ceiling is
WRAPPED exactly as it is everywhere else. TESTED still requires a runtime signal
— for a page, a tamper run that the check actually rejected.

The rule table is shared with strix-proof-room's Node scanner so the two cannot
drift on what "unsound" means; strix-proof-room's ``tests/test_rules_parity.mjs``
fails the build (.github/workflows/tests.yml) if
the vendored copy diverges.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

RULES_PATH = Path(__file__).resolve().parent / "artifact-claim-rules.json"

#: Pages we never scan: build output, dependencies, and coverage reports are
#: not published artifacts, and flagging them trains people to ignore the tool.
_SKIP_DIRS = (
    "node_modules", ".git", "dist", "build", "coverage", "htmlcov",
    ".next", ".nuxt", "vendor", "__pycache__", ".venv", "site-packages",
)

_PAGE_EXTS = (".html", ".htm")

CAPABILITY_ID = "artifact.proof.render"
CATEGORY = "artifact-page"
KIND = "claim"


def load_rules(path: Path | None = None) -> dict:
    return json.loads((path or RULES_PATH).read_text(encoding="utf-8"))


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    lifecycle: str
    detail: str
    remedy: str
    line: int = 1


def _det(rules: dict, name: str, flags: int = re.I) -> re.Pattern:
    return re.compile(rules["detectors"][name], flags)


def _line_of(html: str, index: int) -> int:
    return html.count("\n", 0, index) + 1


def scan_page(html: str, rules: dict | None = None) -> list[Finding]:
    """Run the shared rule table over one page's text. Pure: no IO, no network."""
    rules = rules or load_rules()
    by_code = {r["code"]: r for r in rules["rules"]}
    out: list[Finding] = []

    def fire(code: str, detail: str | None = None, line: int = 1) -> None:
        # A rule referenced but not defined is a bug in the table, not a clean page.
        r = by_code[code]
        out.append(Finding(code, r["severity"], r["lifecycle"], detail or r["detail"], r["remedy"], line))

    # ---- structural: script origins the artifact host refuses, silently -----
    allowed = set(rules["script_hosts_allowed"])
    prefix = rules["jsdelivr_required_prefix"]
    for m in re.finditer(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", html, re.I):
        src = m.group(1)
        line = _line_of(html, m.start())
        if src.startswith(("/", "./", "../")):
            fire("RELATIVE_SCRIPT", f'<script src="{src}"> is a relative path', line)
            continue
        hm = re.match(r"^https?://([^/?#]+)(/[^?#]*)?", src, re.I)
        if not hm:
            continue
        host = hm.group(1).lower()
        path = hm.group(2) or "/"
        if host not in allowed:
            fire("SCRIPT_HOST_BLOCKED",
                 f"<script src> loads from {host}, which an artifact's CSP does not allow", line)
        elif host == "cdn.jsdelivr.net" and not path.startswith(prefix):
            fire("JSDELIVR_NON_NPM", f'jsDelivr path "{path}" is outside {prefix}', line)

    # ---- structural: runtime fetches to hosts an artifact cannot reach ------
    ctx = _det(rules, "fetch_context")
    seen: dict[str, int] = {}
    for m in re.finditer(r"https?://([a-z0-9.-]+)[^\s\"'`<>]*", html, re.I):
        around = html[max(0, m.start() - 120): m.start() + 40]
        if ctx.search(around):
            seen.setdefault(m.group(1).lower(), _line_of(html, m.start()))
    for host, line in seen.items():
        fire("RUNTIME_FETCH_BLOCKED", f"the page fetches from {host} at view time", line)

    # ---- structural: a verdict nothing in the page could have produced ------
    checks = bool(_det(rules, "verification_present").search(html))
    if _det(rules, "verdict_asserted", 0).search(html) and not checks:
        fire("UNEARNED_VERDICT")
    if checks and not _det(rules, "signed_bytes_present").search(html):
        fire("CHECK_WITHOUT_BYTES")

    # ---- structural: publishing an artifact publishes everything in it -----
    if _det(rules, "jwk_private_scalar").search(html) and _det(rules, "jwk_ed25519").search(html):
        fire("PRIVATE_SCALAR_IN_PAGE")

    # ---- structural: what the page is honest about -------------------------
    if checks and not _det(rules, "scope_stated").search(html):
        fire("SCOPE_NOT_STATED")
    if checks and not _det(rules, "independent_path").search(html):
        fire("NO_INDEPENDENT_PATH")

    # ---- regex rules from the table ----------------------------------------
    for r in rules["rules"]:
        if r.get("type") != "regex":
            continue
        m = re.search(r["pattern"], html)
        if m:
            # A redacting rule must never put the matched value in its own report.
            fire(r["code"], line=_line_of(html, m.start()))

    return out


def executable_digest(html: str) -> str:
    """Digest of everything on the page that can run or be verified.

    This is what makes a page's runtime signal expire. ``site_binding`` hashes
    a candidate's ``snippet``; for a call site that is the source line, so
    editing the call invalidates any claim made about it. A page needs the same
    property, and a canned phrase cannot provide it — a tamper signal would
    outlive the very bytes it was recorded against.

    So the snippet carries this instead: every inline <script> body and every
    script ``src``, concatenated. Change the signed bytes, the check, or where
    a script comes from and the signal expires. Change the prose or the CSS and
    it does not, because neither can alter what the check does.
    """
    parts: list[str] = []
    for m in re.finditer(r"<script\b([^>]*)>(.*?)</script\s*>", html, re.I | re.S):
        attrs, body = m.group(1), m.group(2)
        src = re.search(r"""\bsrc\s*=\s*["']([^"']+)["']""", attrs, re.I)
        if src:
            parts.append("src:" + src.group(1))
        parts.append(body.strip())
    # A page with no script at all still gets a stable, content-derived digest.
    if not parts:
        parts.append("no-script")
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def _is_page(p: Path) -> bool:
    if p.suffix.lower() not in _PAGE_EXTS:
        return False
    return not any(part in _SKIP_DIRS for part in p.parts)


def scan(root: Path, rules: dict | None = None) -> list:
    """Scan a tree for published pages and return lifecycle Candidates.

    Imported lazily so that ``_vendor`` stays the only importer of Candidate and
    this module can still be unit-tested on its own.
    """
    from action_scanner import Candidate  # noqa: PLC0415  (vendored, path-injected)

    rules = rules or load_rules()
    candidates = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or not _is_page(p):
            continue
        try:
            html = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        # A page that makes no proof claim at all is not an action point. We are
        # not here to lint every HTML file in the repo.
        if not _claims_proof(html, rules):
            continue
        found = scan_page(html, rules)
        blocking = [f for f in found if f.severity == "blocking"]
        governed = not blocking
        first = blocking[0] if blocking else (found[0] if found else None)
        candidates.append(Candidate(
            file=str(p.relative_to(root)),
            line=first.line if first else 1,
            # The digest is what expires a runtime signal when the page's
            # executable surface changes. See executable_digest().
            snippet=(", ".join(f.code for f in blocking) if blocking
                     else f"page check @ {executable_digest(html)[:16]}"),
            kind=KIND,
            category=CATEGORY,
            capability_id=CAPABILITY_ID,
            confidence="high",
            governed=governed,
            governance_status="GOVERNED" if governed else "OPEN",
            severity="error" if blocking else "note",
        ))
    return candidates


def _claims_proof(html: str, rules: dict) -> bool:
    """True if the page presents proof to a reader at all.

    Deliberately wider than "runs a check": a page that defers verification to
    an embed is still making a proof claim, and it is the likeliest to be
    broken. Gating on ``verification_present`` here hid exactly that page.
    """
    return bool(_det(rules, "proof_claim").search(html))


#: What the generic lifecycle words mean for a page. The vendored STATE_MEANING
#: legend describes call sites ("inside a governed_action() wrap"), which is not
#: true of an HTML document. Rather than loosen that wording for everything, a
#: run that contains page entries prints this alongside it.
KIND_LEGEND = {
    "kind": KIND,
    "what_it_is": (
        "a published page that presents proof to a reader. It is an action point "
        "because it makes a claim; it has no call site and no governed_action() wrap."
    ),
    "states": {
        "wrappable": (
            "the page claims proof that cannot be checked where it lands — a blocked "
            "script, a blocked fetch, or a verdict with no check behind it"
        ),
        "wrapped": (
            "the page carries a check that can actually run in its host, over bytes "
            "that travel with it. NOT a statement that any signature is valid"
        ),
        "tested": (
            "a tamper run was recorded in which the page's own check REJECTED altered "
            "bytes, in a browser, offline (recorded by scripts/strix_test_page.py via "
            "/strix-test). Expires when the page's executable surface changes"
        ),
    },
    "boundary": (
        "Static text analysis only. A page at `wrapped` has a check that can run; "
        "whether the records verify is answered by opening the page and reading the "
        "verdict it computes for itself."
    ),
}


def has_claims(candidates: list) -> bool:
    return any(getattr(c, "kind", None) == KIND for c in candidates)
