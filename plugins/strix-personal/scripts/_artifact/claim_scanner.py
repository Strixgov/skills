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
    # The text a detector matched, when the rule names one (UNEARNED_VERDICT,
    # REMOTE_VERIFICATION). Mirrors the matched field of artifact_scan.mjs.
    matched: str | None = None


def _det(rules: dict, name: str, flags: int = re.I) -> re.Pattern:
    return re.compile(rules["detectors"][name], flags)


def _line_of(html: str, index: int) -> int:
    return html.count("\n", 0, index) + 1


# --------------------------------------------------------------------------
# REGIONS  (rule table v2)
#
# Before v2 every detector matched the whole document, so a page that
# DOCUMENTED verification read as one that PERFORMED it. Text is now sorted by
# what the browser will do with it, and a detector names where it may match.
# The Node implementation is strix-proof-room/lib/regions.mjs; the two must
# agree, and tests/test_rules_parity.mjs fails the build if they do not.
# --------------------------------------------------------------------------

_SCRIPT_EL = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.I | re.S)
_STYLE_EL = re.compile(r"<style\b[^>]*>.*?</style\s*>", re.I | re.S)
_TAG = re.compile(r"<[^>]*>")
_HANDLER = re.compile(r"""\bon[a-z]+\s*=\s*(["'])(.*?)\1""", re.I | re.S)
_TYPE = re.compile(r"""\btype\s*=\s*["']?([^"'\s>]*)""", re.I)


def _script_type_of(attrs: str) -> str:
    """A missing or empty type means JavaScript."""
    m = _TYPE.search(attrs or "")
    return ((m.group(1) if m else "") or "").strip().lower()


def _script_region_of(attrs: str, exec_types: list[str], data_types: list[str]) -> str:
    """Which region a <script> body belongs to, by its type attribute."""
    t = _script_type_of(attrs)
    if t in exec_types:
        return "script_exec"
    if t in data_types:
        return "script_data"
    return "script_text"


def regions(html: str, exec_types: list[str], quoted_elements: list[str] | None = None,
            data_types: list[str] | None = None, inline_tags: list[str] | None = None) -> dict:
    """Split a page into the regions a detector may match in.

    Each region is a LIST OF (text, offset) segments, never one joined string:
    joining would let a line borrow context from a line it never touches, which
    is how a near-match detector invents findings.

    ``prose_runs`` is the one exception, and only for the lifecycle excuse: the
    prose a reader sees as one piece of text, joined across inline tags and
    broken by any block element or quoted material. A detector never matches
    in it.
    """
    # Segments are (text, offset) pairs; prose_runs holds plain strings (see below).
    out: dict[str, list] = {
        "script_exec": [], "script_data": [], "script_text": [],
        "markup": [], "prose": [], "code_sample": [], "prose_runs": [],
    }
    data_types = data_types or []
    inline = {t.lower() for t in (inline_tags or [])}
    run: list[str] | None = None

    def flush() -> None:
        nonlocal run
        if run:
            text = " ".join(run).strip()
            if text:
                out["prose_runs"].append(text)
        run = None

    def push_text(text: str, at: int) -> None:
        nonlocal run
        if in_quoted(at):
            flush()
            out["code_sample"].append((text, at))
        else:
            out["prose"].append((text, at))
            if run is None:
                run = []
            run.append(text)

    # Spans the page QUOTES rather than asserts.
    quoted: list[tuple[int, int]] = []
    for el in (quoted_elements or []):
        for m in re.finditer(rf"<{el}\b[^>]*>(.*?)</{el}\s*>", html, re.I | re.S):
            quoted.append((m.start(), m.end()))

    def in_quoted(i: int) -> bool:
        return any(a <= i < b for a, b in quoted)

    # Pass 1: carve out <script>/<style> as WHOLE elements. Scanning for open
    # tags alone would be wrong: a page documenting its own markup contains the
    # TEXT "<script ...>" inside a text/plain block, and that is content.
    carved: list[tuple[int, int]] = []
    for m in _SCRIPT_EL.finditer(html):
        attrs, body = m.group(1), m.group(2)
        body_offset = m.start() + m.group(0).index(body, len(attrs)) if body else m.end()
        kind = _script_region_of(attrs, exec_types, data_types)
        out[kind].append((body, body_offset))
        out["markup"].append((f"<script{attrs}>", m.start()))
        carved.append((m.start(), m.end()))
    for m in _STYLE_EL.finditer(html):
        carved.append((m.start(), m.end()))
    carved.sort()

    # Pass 2: everything outside splits into tags and text nodes.
    outside: list[tuple[str, int]] = []
    cursor = 0
    for a, b in carved:
        if a > cursor:
            outside.append((html[cursor:a], cursor))
        cursor = max(cursor, b)
    if cursor < len(html):
        outside.append((html[cursor:], cursor))

    for text, base in outside:
        flush()  # a carved <script>/<style>, or the page edge, always ends a run
        last = 0
        for m in _TAG.finditer(text):
            if m.start() > last:
                push_text(text[last:m.start()], base + last)
            out["markup"].append((m.group(0), base + m.start()))
            for h in _HANDLER.finditer(m.group(0)):
                out["script_exec"].append((h.group(2), base + m.start() + h.start()))
            name_m = re.match(r"<\/?([a-zA-Z][a-zA-Z0-9-]*)", m.group(0))
            name = name_m.group(1).lower() if name_m else ""
            if not name or name not in inline:
                flush()
            last = m.end()
        if last < len(text):
            push_text(text[last:], base + last)
        flush()
    return out


def _scope_of(rules: dict, name: str) -> list[str]:
    scope = (rules.get("detector_scopes") or {}).get(name)
    if not scope:
        raise KeyError(f'detector "{name}" has no entry in detector_scopes')
    return scope


_ALL_REGIONS = ("script_exec", "script_data", "script_text", "markup", "prose", "code_sample")


def _segments_for(reg: dict, scope: list[str]) -> list[tuple[str, list[tuple[str, int]]]]:
    """Segments a detector may match in, grouped BY REGION.

    Grouped rather than flattened because "prose_standalone" is a rule about
    prose only. Flattening let it be applied to every region in a mixed scope,
    which silently rejected any markup segment longer than the standalone
    limit - so a long <strix-verify ...> tag stopped counting as a proof claim.
    """
    if "document" in scope:
        names = list(_ALL_REGIONS)
    else:
        names, seen = [], set()
        for s in scope:
            n = "prose" if s == "prose_standalone" else s
            if n not in seen:
                seen.add(n)
                names.append(n)
    return [(n, reg.get(n, [])) for n in names]


def _matches_in(reg: dict, rules: dict, name: str, flags: int = re.I, excuse=None):
    """Does this detector match anywhere it is ALLOWED to match?

    "prose_standalone" additionally requires the match to be the POINT of the
    text node, not a word inside a sentence: either the node is nothing but the
    match, or it is short enough to read as a verdict band rather than prose
    about one.
    """
    scope = _scope_of(rules, name)
    pat = rules["detectors"][name]
    rx = re.compile(pat, flags)
    # The standalone rule is about PROSE. It must not be applied to markup or
    # script segments that happen to share a mixed scope.
    standalone_prose = "prose_standalone" in scope and "prose" not in scope
    whole = re.compile(rf"^(?:{pat})$", flags)
    limit = rules.get("prose_standalone_max_chars", 40)
    for region, segs in _segments_for(reg, scope):
        strict = standalone_prose and region == "prose"
        for text, base in segs:
            if not strict:
                m = rx.search(text)
                if m:
                    return (m.group(0), base + m.start())
                continue
            t = text.strip()
            if not t:
                continue
            # `excuse` names text that is vocabulary rather than a claim (see _lifecycle_excuse).
            if excuse is not None and excuse(t):
                continue
            at = base + text.index(t)
            if whole.match(t):
                return (t, at)
            if len(t) <= limit:
                m = rx.search(t)
                if m:
                    return (m.group(0), at + m.start())
    return None


def _lays_out_lifecycle(text: str, stages: list[str]) -> bool:
    """Does this run of prose name every stage, in order? Mirrors laysOutLifecycle()."""
    pos = 0
    for s in stages:
        m = re.compile(rf"(?<![A-Za-z]){s}(?![A-Za-z])").search(text, pos)
        if not m:
            return False
        pos = m.end()
    return True


def _lifecycle_excuse(reg: dict, rules: dict):
    """Excuse a standalone stage label, but only on a page that lays out the lifecycle.

    A status page's chips name stages in a vocabulary. The page lays the lifecycle
    out either as six standalone labels or as one run of prose naming all six in
    order. Two stage names are not a lifecycle, so they excuse nothing.
    Mirrors lifecycleExcuse() in artifact_scan.mjs.
    """
    label = _det(rules, "lifecycle_label", 0)
    seen = set()
    for text, _ in reg["prose"]:
        m = label.match(text.strip())
        if m:
            seen.add(m.group(1))
    stages = rules["lifecycle_stages"]
    complete = all(s in seen for s in stages) or any(
        _lays_out_lifecycle(r, stages) for r in reg.get("prose_runs", []))
    if complete:
        return lambda t: label.match(t) is not None
    return lambda t: False


def _beside_page(page_dir: Path | None, src: str) -> bool:
    """Is ``src`` a file inside ``page_dir``? Mirrors besidePage() in artifact_scan.mjs."""
    if page_dir is None or src.startswith("/"):
        return False
    try:
        base = Path(page_dir).resolve()
        target = (base / re.split(r"[?#]", src, maxsplit=1)[0]).resolve()
        return target.is_relative_to(base) and target.is_file()
    except (OSError, ValueError):
        return False


def scan_page(html: str, rules: dict | None = None, page_dir: Path | None = None) -> list[Finding]:
    """Run the shared rule table over one page's text. No network.

    The only IO is asking whether a relative script exists in ``page_dir``;
    without it, a relative script is treated as missing.
    """
    rules = rules or load_rules()
    by_code = {r["code"]: r for r in rules["rules"]}
    out: list[Finding] = []
    reg = regions(html, rules["script_exec_types"], rules.get("quoted_elements"),
                  rules.get("script_data_types"), rules.get("run_inline_tags"))

    def fire(code: str, detail: str | None = None, line: int = 1, matched: str | None = None) -> None:
        # A rule referenced but not defined is a bug in the table, not a clean page.
        r = by_code[code]
        out.append(Finding(code, r["severity"], r["lifecycle"], detail or r["detail"], r["remedy"],
                           line, matched))

    # ---- structural: script origins the artifact host refuses, silently -----
    allowed = set(rules["script_hosts_allowed"])
    prefix = rules["jsdelivr_required_prefix"]
    for m in re.finditer(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", html, re.I):
        src = m.group(1)
        line = _line_of(html, m.start())
        # Anything that is not an absolute URL (scheme:) or protocol-relative (//)
        # is a path: bare ("js/app.js"), "./", "../" or root-absolute ("/x.js").
        if not re.match(r"^(//|[a-z][a-z0-9+.\-]*:)", src, re.I):
            if _beside_page(page_dir, src):
                fire("SCRIPT_FILE_NOT_READ",
                     f'<script src="{src}"> loads a file beside the page, which this scan did not read', line)
            else:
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
    # Only code that RUNS can fetch. A URL in a paragraph, or in a text/plain
    # block quoting a page's source, is documentation; flagging it was the bug.
    ctx = _det(rules, "fetch_context")
    seen: dict[str, int] = {}
    for _region, _segs in _segments_for(reg, _scope_of(rules, "fetch_context")):
      for text, base in _segs:
        for m in re.finditer(r"https?://([a-z0-9.-]+)[^\s\"'`<>]*", text, re.I):
            # Context is read inside this segment only: text must not borrow
            # meaning from a line it never touches.
            around = text[max(0, m.start() - 120): m.start() + 40]
            if ctx.search(around):
                seen.setdefault(m.group(1).lower(), _line_of(html, base + m.start()))
    for host, line in seen.items():
        fire("RUNTIME_FETCH_BLOCKED", f"the page fetches from {host} at view time", line)

    # ---- structural: a verdict nothing in the page could have produced ------
    # "checks" means code that RUNS verifies something - not a page that
    # describes verification. That distinction is the whole point of regions.
    checks = _matches_in(reg, rules, "verification_present")
    verdict = _matches_in(reg, rules, "verdict_asserted", 0, _lifecycle_excuse(reg, rules))
    if verdict and not checks:
        # Name the word that fired and where, so the finding can be checked by eye.
        text, at = verdict
        line = _line_of(html, at)
        fire("UNEARNED_VERDICT",
             f'{by_code["UNEARNED_VERDICT"]["detail"]} — matched "{text}" on line {line}',
             line, text)
    if checks and not _matches_in(reg, rules, "signed_bytes_present"):
        fire("CHECK_WITHOUT_BYTES")

    # A <strix-verify> embed asks a proof host for its verdict at view time: the
    # same silent failure as RUNTIME_FETCH_BLOCKED, so it blocks governance.
    embed = _matches_in(reg, rules, "embed_remote")
    if embed:
        text, at = embed
        fire("REMOTE_VERIFICATION", line=_line_of(html, at), matched=text[:200])

    # ---- structural: publishing an artifact publishes everything in it -----
    # Scoped to the whole document ON PURPOSE. Publishing a page publishes every
    # byte of it, so a key pasted into a paragraph is just as leaked as one in a
    # script. For a security rule the safe error is firing too often.
    if _matches_in(reg, rules, "jwk_private_scalar") and _matches_in(reg, rules, "jwk_ed25519"):
        fire("PRIVATE_SCALAR_IN_PAGE")

    # ---- structural: what the page is honest about -------------------------
    # Negative checks: matching more widely means accusing less, so these read
    # the whole document. A scope note is honest whether prose or script paints it.
    if checks and not _matches_in(reg, rules, "scope_stated"):
        fire("SCOPE_NOT_STATED")
    if checks and not _matches_in(reg, rules, "independent_path"):
        fire("NO_INDEPENDENT_PATH")

    # ---- regex rules from the table ----------------------------------------
    for r in rules["rules"]:
        if r.get("type") != "regex":
            continue
        m = re.search(r["pattern"], html)
        if m:
            # A redacting rule must never put the matched value in its own report.
            fire(r["code"], line=_line_of(html, m.start()))

    # ---- a claim with nothing that checks it (rule table v5) -----------------
    # A page that presents proof but carries no check that runs in the reader's
    # browser is not WRAPPED. Raised only when nothing else already blocks, so one
    # absence never produces two findings.
    if _claims_in(reg, rules) and not checks and not any(f.severity == "blocking" for f in out):
        fire("NO_CHECK_PRESENT")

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
        found = scan_page(html, rules, p.parent)
        blocking = [f for f in found if f.severity == "blocking"]
        # WRAPPED = a claim, a check that runs in the page, and nothing blocking.
        # A claim with no check always raises NO_CHECK_PRESENT (blocking), and no
        # candidate exists for a page that makes no claim, so "not blocking" here
        # means exactly that. Rule table v5.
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


def _claims_in(reg: dict, rules: dict) -> bool:
    """Does a page present proof to a reader, by its identifiers or its verdict?

    Identifiers (proof_claim) match case-insensitively; verdict words do not. A
    verdict counts only as an uppercase prose assertion (verdict_asserted, the
    same detector UNEARNED_VERDICT uses), so ordinary wording containing
    "verified" is not a claim. Rule table v5.
    """
    # Rule table v6: a lifecycle legend is vocabulary, so its stage names are not a
    # claim (the same excuse UNEARNED_VERDICT uses). A bare band with no legend still is.
    return (_matches_in(reg, rules, "proof_claim") is not None
            or _matches_in(reg, rules, "verdict_asserted", 0, _lifecycle_excuse(reg, rules)) is not None)


def _claims_proof(html: str, rules: dict) -> bool:
    """True if the page presents proof to a reader at all.

    Deliberately wider than "runs a check": a page that defers verification to
    an embed is still making a proof claim, and it is the likeliest to be
    broken. Gating on ``verification_present`` here hid exactly that page.

    But wider is not unbounded. Scoped to markup, script and data regions, so a
    page that merely WRITES ABOUT proof — a runbook quoting ``<strix-verify>``,
    a doc naming ``recordCanonicalJson`` — is not dragged onto the lifecycle and
    then reported as an ungoverned action point it was never going to be.
    """
    reg = regions(html, rules["script_exec_types"], rules.get("quoted_elements"),
                  rules.get("script_data_types"), rules.get("run_inline_tags"))
    return _claims_in(reg, rules)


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
            "script, a blocked fetch, a verdict fetched at view time, or a verdict with no check behind it"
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
