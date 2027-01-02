"""Work out which SDK client a JavaScript/TypeScript name refers to.

The detection patterns look for a client by its usual name, ``sendgrid`` or ``prisma``.
Real code picks its own names, ``sgMail`` or ``db``. This module reads the imports and
assignments in a file and rewrites each line to the name the patterns expect, so there is one pattern
catalog and no second set of rules.

Resolved: renamed, default and namespace imports, ``require``, clients made with
``new`` or a factory, simple reassignment, destructuring, typed parameters, Prisma
transaction clients, functions that return a client, and clients exported from
another file in the same repository: through a relative import, a ``tsconfig.json``
path, or the name of another package of the same workspace.

``split_call`` puts a call that is written over several lines back on one line. It is
used for every language, not only JavaScript.

Not resolved: clients from a package that is not in the repository, and dependency
injection by untyped name. ``unidentified_calls`` lists the calls whose method name
gives them away but whose client could not be identified.

Standard library only: copied unchanged into the /strix-wire skill and the plugin by
``scripts/sync_strix_personal_plugin.py``. Nothing is executed; files are only read.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

JS_EXTS = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"})

# Files already read, by importer and import; also holds the workspace's packages.
Cache = dict[tuple[str, str], Any]

# Package -> the client name the pattern catalog uses.
PACKAGES = {
    "@sendgrid/mail": "sendgrid",
    "@prisma/client": "prisma",
    "@prisma/client/edge": "prisma",
    "stripe": "stripe",
    "twilio": "twilio",
    "nodemailer": "nodemailer",
    "fs": "fs",
    "node:fs": "fs",
    "fs/promises": "fs",
    "node:fs/promises": "fs",
    "fs-extra": "fs",
}
# Named exports that are the client's class. Everything else named keeps its own
# name after the client: ``import { unlink } from "fs"`` is ``fs.unlink``.
_CLASSES = {
    "PrismaClient": "prisma",
    "Stripe": "stripe",
    "Twilio": "twilio",
    "MailService": "sendgrid",
}
_TYPES = {**_CLASSES, "Prisma.TransactionClient": "prisma", "Transporter": "nodemailer"}

_ID = r"[A-Za-z_$][\w$]*"
# TypeORM repositories, looked for only in a file that imports TypeORM: other code has a Repository type too.
_TYPEORM_IMPORT = re.compile(r"""['"](?:typeorm|@nestjs/typeorm)['"]""")
_TYPEORM = re.compile(
    rf"(?<![\w$.])({_ID})\s*[?!]?\s*:\s*(?:Mongo|Tree)?Repository\s*<|({_ID})\s*=[^=;\n]*\.getRepository\s*\("
)
_IMPORT = re.compile(
    rf"\bimport\s+(?!type\b)(?:(?P<default>{_ID})\s*,?\s*)?"
    rf"(?:\*\s*as\s+(?P<ns>{_ID})\s*)?(?:\{{(?P<named>[^}}]*)\}}\s*)?from\s*['\"](?P<pkg>[^'\"\n]+)['\"]"
)
_REEXPORT = re.compile(r"\bexport\s*\{(?P<named>[^}]*)\}\s*from\s*['\"](?P<pkg>[^'\"\n]+)['\"]")
_ASSIGN = re.compile(
    rf"(?:\b(?:const|let|var)\s+|(?P<this>\bthis\.)|^[ \t]*(?:(?:private|public|protected|readonly|static)\s+)*)"
    rf"(?:(?P<name>{_ID})|\{{(?P<named>[^}}=]*)\}})\s*(?::[^=\n;]{{1,80}})?=(?![=>])\s*(?P<rhs>[^\n;]*(?:\n[ \t]+[^\n;]+)?)",
    re.M,
)
_TYPED = re.compile(rf"(?<![\w$.])({_ID})\s*\??\s*:\s*({'|'.join(map(re.escape, _TYPES))})\b(?!\s*\.)")
_TRANSACTION = re.compile(rf"(?<![\w$.])({_ID}(?:\.{_ID})*)\.\$transaction\s*\(\s*(?:async\s*)?\(?\s*({_ID})")
_MAKER = re.compile(
    rf"\bfunction\s+({_ID})\s*\([^)]*\)[^{{\n]*\{{(?:(?!\bfunction\b)[\s\S]){{0,400}}?\breturn\s+([^;\n}}]+)"
    rf"|\bconst\s+({_ID})\s*=\s*(?:async\s*)?\([^)]*\)[^=\n]{{0,60}}=>\s*(?!\{{)([^;\n]+)"
)
_REQUIRE = re.compile(
    r"^\(?\s*(?:await\s+)?(?:require|import)\s*\(\s*['\"]([^'\"]+)['\"]\s*\)\)?(\s*\.\s*[\w$]+)?"
)
_NEW = re.compile(rf"(?:^|\?\?=?|\|\|=?|[?:])\s*\(?\s*new\s+({_ID}(?:\.{_ID})?)\b")
_PATH = re.compile(
    rf"^(?:await\s+)?({_ID}(?:\s*\.\s*{_ID})*)\s*(\([^)]*\)?)?\s*!?\s*(?:as\b.*)?(?:[;,]|//.*|\.\$extends.*|$)"
)
_EXPORT_DEFAULT = re.compile(rf"\bexport\s+default\s+(new\s+{_ID}[^\n;]*|{_ID})")
_MAX_DEPTH = 8  # import hops
_STAR = re.compile(r"\bexport\s*\*\s*from\s*['\"]([^'\"\n]+)['\"]")
_BARREL = re.compile(r"\bexport\s*(?:\{[^}]*\}|\*)\s*from\b")
_NOT_SOURCE = frozenset({"node_modules", ".git", ".next", ".nuxt", "dist", "build", "out", "venv", ".venv"})


def _entries(named: str) -> list[tuple[str, str]]:
    """``a, b as c, d: e`` -> [(a, a), (b, c), (d, e)], leaving out type-only names."""
    out = []
    for part in named.split(","):
        part = part.split("//")[0].strip()
        m = re.match(rf"^({_ID})(?:\s*(?:\bas\b|:)\s*({_ID}))?", part)
        if m and not part.startswith("type "):
            out.append((m.group(1), m.group(2) or m.group(1)))
    return out


def _source_file(root: Path, base: Path) -> Path | None:
    """The source file ``base`` names, with or without an extension; never one outside ``root``."""
    real_root = root.resolve()
    name = re.sub(r"\.d$", "", base.stem) if base.suffix in JS_EXTS else base.name
    tails = [name + e for e in sorted(JS_EXTS)] + [
        f"{base.name}/index{e}" for e in (".ts", ".tsx", ".js", ".mjs")
    ]
    for tail in tails:
        found = base.parent / tail
        try:
            if found.is_file() and real_root in found.resolve().parents:
                return found
        except OSError:
            continue
    return None


def _read_json(root: Path, path: Path) -> dict[str, Any]:
    """A JSON file inside ``root``, or {}. Comments and trailing commas are allowed, as in tsconfig."""
    try:
        if root.resolve() not in path.resolve().parents:
            return {}
        text = path.read_text(encoding="utf-8", errors="replace")
        text = re.sub(
            r'("(?:[^"\\\n]|\\.)*")|//[^\n]*|/\*[\s\S]*?\*/', lambda m: m[1] or "", text.lstrip("\ufeff")
        )
        data = json.loads(re.sub(r'("(?:[^"\\\n]|\\.)*")|,(?=\s*[}\]])', lambda m: m[1] or "", text))
    except (OSError, ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _workspace(root: Path) -> dict[str, tuple[Path, dict[str, Any]]]:
    """Package name -> (folder, package.json) for every package kept in the repository."""
    found: dict[str, tuple[Path, dict[str, Any]]] = {}
    for folder, subfolders, files in os.walk(root):
        subfolders[:] = sorted(d for d in subfolders if d not in _NOT_SOURCE)
        if "package.json" in files:
            data = _read_json(root, Path(folder) / "package.json")
            if isinstance(data.get("name"), str):
                found.setdefault(data["name"], (Path(folder), data))
    return found


def _strings(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    return [value] if isinstance(value, str) else []


def _package_bases(packages: dict[str, tuple[Path, dict[str, Any]]], spec: str) -> list[Path]:
    """Where the source of ``spec`` can be, when it names a package kept in the repository."""
    parts = spec.split("/")
    size = 2 if spec.startswith("@") else 1
    folder, data = packages.get("/".join(parts[:size]), (None, {}))
    if folder is None:
        return []
    sub = "/".join(parts[size:])
    exports = data.get("exports")
    if isinstance(exports, dict) and any(k.startswith(".") for k in exports):
        exports = exports.get(f"./{sub}" if sub else ".")
    elif sub:
        exports = None
    paths = _strings(exports)
    if not sub:
        paths += [data[k] for k in ("source", "types", "module", "main") if isinstance(data.get(k), str)]
    # Published paths point at compiled files; the source sits in the matching folder of ``src``.
    built = [re.sub(r"^(?:\./)?(?:dist|build|lib|out)/(?:(?:esm|cjs|types)/)?", "src/", p) for p in paths]
    return [folder / p for p in [*paths, *built, f"src/{sub or 'index'}", sub or "index"]]


def _tsconfig_bases(root: Path, importer: Path, spec: str) -> list[Path]:
    """Where ``spec`` can be, by the nearest tsconfig's ``paths`` and ``baseUrl``."""
    for folder in (d for d in importer.parents if d == root or root in d.parents):
        for name in ("tsconfig.json", "jsconfig.json", "tsconfig.base.json"):
            config = folder / name
            for _ in range(4):  # `extends` hops
                data = _read_json(root, config)
                options = data.get("compilerOptions")
                options = options if isinstance(options, dict) else {}
                paths = options.get("paths")
                base_url = options.get("baseUrl")
                if isinstance(paths, dict) or isinstance(base_url, str):
                    start = config.parent / (base_url if isinstance(base_url, str) else ".")
                    out = []
                    for key, targets in (paths if isinstance(paths, dict) else {}).items():
                        before, star, after = key.partition("*")
                        if spec == key if not star else spec.startswith(before) and spec.endswith(after):
                            middle = spec[len(before) : len(spec) - len(after)] if star else ""
                            out += [start / t.replace("*", middle) for t in targets if isinstance(t, str)]
                    return [*out, *([start / spec] if isinstance(base_url, str) else [])]
                parent = data.get("extends")
                if not isinstance(parent, str) or not parent.startswith("."):
                    break
                config = config.parent / (parent if parent.endswith(".json") else parent + ".json")
    return []


def _module_file(root: Path, importer: Path, spec: str, cache: Cache) -> Path | None:
    """The repository file an import names; never one outside ``root``."""
    if spec.startswith("."):
        bases = [importer.parent / spec]
    else:
        if ("workspace", "") not in cache:
            cache["workspace", ""] = _workspace(root)
        bases = _package_bases(cache["workspace", ""], spec) + _tsconfig_bases(root, importer, spec)
        if spec.startswith(("@/", "~/")):
            up = [d for d in importer.parents if d == root or root in d.parents]
            bases += [d / sub / spec[2:] for d in up for sub in ("", "src")]
    return next((f for f in (_source_file(root, b) for b in bases) if f), None)


def _first(table: dict[str, list[str]], name: str) -> str | None:
    return next(iter(table.get(name, ())), None)


class _File:
    """Names in one file: ``values`` are clients, ``makers`` are functions returning one."""

    def __init__(self, text: str, path: Path | None, root: Path | None, depth: int, cache: Cache) -> None:
        self.values: dict[str, list[str]] = {}
        self.makers: dict[str, list[str]] = {}
        self.classes: dict[str, str] = {}
        self.known: set[str] = set()  # bound here under the name the catalog already uses
        self.exports: dict[str, tuple[str | None, str | None]] = {}
        self._text, self._path, self._root, self._depth, self._cache = text, path, root, depth, cache
        for m in _IMPORT.finditer(text):
            self._bind_package(m["pkg"], m["default"] or m["ns"], _entries(m["named"] or ""))
            if m["default"] and m["ns"]:
                self._bind_package(m["pkg"], m["ns"], [])
        for m in _TYPED.finditer(text):
            self._add(self.values, m[1], _TYPES[m[2]])
        # A client can be used in an assignment above the line that names it.
        for _ in range(4):
            before = sum(map(len, [*self.values.values(), *self.makers.values()]))
            self._pass()
            if before == sum(map(len, [*self.values.values(), *self.makers.values()])):
                break
        for m in _REEXPORT.finditer(text):
            for theirs, ours in _entries(m["named"]):
                self.exports[ours] = self._from_module(m["pkg"], theirs)
        default = _EXPORT_DEFAULT.search(text)
        if default:
            self.exports["default"] = (self._value(default[1]), _first(self.makers, default[1]))

    def _add(self, table: dict[str, list[str]], name: str, value: str | None) -> None:
        if not value:
            return
        value = re.sub(r"^fs\.promises(?![\w$])", "fs", value)
        if name == value:
            self.known.add(name)
        elif value not in table.setdefault(name, []):
            table[name].append(value)

    def _module(self, spec: str) -> _File | None:
        if self._root is None or self._path is None or self._depth >= _MAX_DEPTH:
            return None
        key = (str(self._path.parent), spec)
        if key not in self._cache:
            self._cache[key] = None  # files that import each other stop here
            found = _module_file(self._root, self._path, spec, self._cache)
            by_file = ("", str(found))
            if found and by_file not in self._cache:
                self._cache[by_file] = None
                try:
                    text = found.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    text = ""
                # Only a file that uses one of the packages, or passes names on, can matter.
                if (
                    "PrismaClient" in text
                    or any(f"'{p}'" in text or f'"{p}"' in text for p in PACKAGES)
                    or _BARREL.search(text)
                ):
                    self._cache[by_file] = _File(text, found, self._root, self._depth + 1, self._cache)
            self._cache[key] = self._cache[by_file] if found else None
        return self._cache[key]

    def _from_module(self, spec: str, name: str) -> tuple[str | None, str | None]:
        """(client, maker) that ``name`` is in another file, if that file exports it."""
        other = self._module(spec)
        if other is None:
            return None, None
        if name in other.exports:
            return other.exports[name]
        listed = [
            inner
            for m in re.finditer(r"\bexport\s*\{([^}]*)\}(?!\s*from)", other._text)
            for inner, outer in _entries(m[1])
            if outer == name
        ]
        declared = re.search(
            rf"\bexport\s+(?:async\s+)?(?:const|let|var|function)\s+{re.escape(name)}(?![\w$])", other._text
        )
        inner = listed[0] if listed else name if declared else None
        if inner is None:
            for spec in _STAR.findall(other._text):
                found = other._from_module(spec, name)
                if any(found):
                    return found
            return None, None
        # A client already called what the patterns expect has no alias recorded.
        value = _first(other.values, inner)
        return value or (inner if inner in other.known else None), _first(other.makers, inner)

    def _bind_package(self, spec: str, whole: str | None, named: list[tuple[str, str]]) -> None:
        client = PACKAGES.get(spec)
        if client is None:
            for theirs, ours in [*([("default", whole)] if whole else []), *named]:
                value, maker = self._from_module(spec, theirs)
                self._add(self.values, ours, value)
                self._add(self.makers, ours, maker)
                # Prisma writes its client into the project, so the import can name any path.
                if theirs == "PrismaClient":
                    self.classes[ours] = "prisma"
            return
        if whole:
            self._add(self.values, whole, client)
            self.classes[whole] = client
        for theirs, ours in named:
            if theirs in _CLASSES:
                self.classes[ours] = _CLASSES[theirs]
            else:
                self._add(self.values, ours, f"{client}.{theirs}")

    def _pass(self) -> None:
        for m in _ASSIGN.finditer(self._text):
            named = _entries(m["named"] or "")
            rhs, _, more = m["rhs"].partition("\n")
            if rhs.rstrip().endswith(("(", "?", "|", ":")) or more.lstrip().startswith(
                ("??", "||", "?", ":")
            ):
                rhs = f"{rhs.rstrip()} {more.strip()}"
            rhs = rhs.strip()
            loaded = _REQUIRE.match(rhs)
            if loaded and (loaded[2] or "").replace(" ", "") in ("", ".default"):
                self._bind_package(loaded[1], m["name"], named)
                continue
            value = self._value(rhs)
            if value is None:
                continue
            if m["name"]:
                self._add(self.values, m["name"], value)
            for theirs, ours in named:
                self._add(self.values, ours, f"{value}.{theirs}")
        for m in _TRANSACTION.finditer(self._text):
            if self._value(m[1]) == "prisma" or m[1].split(".")[-1] == "prisma":
                self._add(self.values, m[2], "prisma")
        for m in _MAKER.finditer(self._text):
            self._add(self.makers, m[1] or m[3], self._value((m[2] or m[4]).strip()))

    def _value(self, expr: str) -> str | None:
        """The client an expression is, or None."""
        made = _NEW.search(expr)
        if made:
            return self.classes.get(made[1].split(".")[-1]) or self.classes.get(made[1].split(".")[0])
        m = _PATH.match(expr)
        if not m:
            return None
        head, *rest = re.sub(r"\s", "", m[1]).removeprefix("this.").split(".")
        if m[2]:  # a call
            if rest:
                return "nodemailer" if rest == ["createTransport"] and self._is(head, "nodemailer") else None
            if self.classes.get(head) == "twilio":
                return "twilio"
            if "nodemailer.createTransport" in self.values.get(head, []):
                return "nodemailer"
            return _first(self.makers, head)
        base = head if head in _BASES else _first(self.values, head)
        return ".".join([base, *rest]) if base else None

    def _is(self, name: str, client: str) -> bool:
        return name == client or client in self.values.get(name, [])


_BASES = frozenset(PACKAGES.values())


def client_names(
    text: str, path: Path | None = None, root: Path | None = None, cache: Cache | None = None
) -> Callable[[str], list[tuple[str, Callable[[int], int]]]]:
    """A function giving, for one line, its rewritten forms.

    Each form is ``(line, position)``, where ``position`` maps an index in the
    rewritten line back to the original. An empty list means nothing to rewrite.
    Without ``path`` and ``root`` no other file is read. Pass one ``cache`` for a
    whole scan so that each imported file is read once.
    """
    found = _File(text, path, root, 0, {} if cache is None else cache)
    names: dict[str, list[str]] = {n: v for n, v in found.values.items() if n not in _BASES}
    if _TYPEORM_IMPORT.search(text):
        names.update({m[1] or m[2]: ["typeorm"] for m in _TYPEORM.finditer(text)})
    makers = {n: v for n, v in found.makers.items() if n not in names}
    wanted = sorted([*names, *makers], key=len, reverse=True)
    parts = [r"(?P<fs>(?<![\w$.])fs\.promises(?=\.))", r"(?P<index>(?<![\w$])prisma\[[^\]\n]*\](?=\s*\??\.))"]
    # `a?.b` and `a!.b` name the same call as `a.b`.
    parts.append(r"(?P<opt>\?\.(?=[A-Za-z_$])|(?<=[\w$\])])!\.(?=[A-Za-z_$]))")
    if wanted:
        # Not a property of something else, a string, or an object key.
        parts.append(
            rf"(?P<name>(?<![\w$.'\"`/@-])(?:this\.)?(?P<id>{'|'.join(map(re.escape, wanted))})(?![\w$'\"`-])(?!\s*:))"
            r"(?P<call>\s*\([^()]*\))?"
        )
    pattern = re.compile("|".join(parts))
    rounds = max([len(v) for v in [*names.values(), *makers.values()]], default=1)

    def rewrite(line: str) -> list[tuple[str, Callable[[int], int]]]:
        forms: list[tuple[str, Callable[[int], int]]] = []
        for i in range(rounds):
            out, moved, last, size = [], [(0, 0)], 0, 0
            for m in pattern.finditer(line):
                end = m.end()
                if m["fs"]:
                    new = "fs"
                elif m["index"]:
                    new = "prisma.model"
                elif m["opt"]:
                    new = "."
                else:
                    name = m["id"]
                    options = names.get(name) or makers[name]
                    if name in makers and not m["call"]:
                        continue
                    new = options[min(i, len(options) - 1)]
                    if name in names:
                        end = m.end("name")
                out += [line[last : m.start()], new]
                size += m.start() - last
                moved.append((size, m.start()))
                size += len(new)
                moved.append((size, end))
                last = end
            if not last:
                continue
            new_line = "".join([*out, line[last:]])
            # `db[model]` becomes `prisma[model]` first, then the model is unknown.
            new_line = re.sub(r"(?<![\w$])prisma\[[^\]\n]*\](?=\s*\.)", "prisma.model", new_line)

            def position(at: int, moved: list[tuple[int, int]] = moved) -> int:
                new_at, old_at = max((p for p in moved if p[0] <= at), key=lambda p: p)
                return min(old_at + at - new_at, len(line))

            forms.append((new_line, position))
        return forms

    return rewrite


_CHAINED = re.compile(r"\s*\??\.[A-Za-z_$]")
_UNFINISHED = re.compile(r"(?:[\w$\])!?]\s*\.|\(|\(\s*\{|`|[=(,]\s*[rfbRFB]{0,2}(?:\"\"\"|\'\'\'))$")
_CLOSES = re.compile(r"[)\]}]+\s*[?!]?\.[A-Za-z_$]")  # `).delete()`: the call began where the bracket opened
_HASH_COMMENTS = frozenset({".py", ".rb", ".sh"})
_MAX_SPLIT = 12  # lines of one call


class SplitCall:
    """A call written over several lines, joined into ``text``, ending on the line asked about."""

    def __init__(self, parts: list[tuple[int, int, str]]) -> None:
        self.text = "".join(code for _, _, code in parts)
        self.lines = [index for index, _, _ in parts]
        self._last = len(self.text) - len(parts[-1][2])
        self._starts = []
        at = 0
        for index, column, code in parts:
            self._starts.append((at, index, column))
            at += len(code)

    def where(self, start: int, end: int) -> tuple[int, int] | None:
        """(line index, column) where a match begins, if the match runs onto the last line."""
        if not start < self._last < end:
            return None
        at, index, column = max(s for s in self._starts if s[0] <= start)
        return index, column + start - at

    def begins(self, index: int) -> int:
        """The line index a chain containing ``index`` begins on: where a reader looks for the call."""
        chained = {i: bool(_CHAINED.match(self.text[at:])) for at, i, _ in self._starts}
        return max(i for i in self.lines if i <= index and not chained[i])


def _unopened(parts: list[tuple[int, int, str]]) -> bool:
    """Whether the lines so far close a bracket that none of them opens."""
    depth = 0
    for ch in "".join(code for _, _, code in parts):
        depth += (ch in "([{") - (ch in ")]}")
        if depth < 0:
            return True
    return False


def split_call(lines: list[str], index: int, ext: str) -> SplitCall | None:
    """The call that continues on ``lines[index]`` from the lines above it, or None.

    A line continues one above it when it starts with ``.name``, when it closes a bracket
    opened above and goes on with ``.name``, or when the line above ends in a dot, an
    opening bracket or an opening multi-line string.
    """
    hashes = ext in _HASH_COMMENTS
    skip = ("#",) if hashes else ("//", "/*", "*")
    trailing = r"\s#.*$" if hashes else r"\s//.*$"

    def code(at: int) -> str:
        line = lines[at].strip()
        return "" if line.startswith(skip) or len(line) > 2000 else line

    here = code(index)
    parts = [(index, len(lines[index]) - len(lines[index].lstrip()), here)]
    at = index
    closes = _CLOSES.match(here)
    while here and len(parts) < _MAX_SPLIT:
        at -= 1
        while at >= 0 and index - at < 40 and not code(at):
            at -= 1
        if at < 0 or index - at >= 40:
            break
        above = re.sub(trailing, "", lines[at]).rstrip()
        if not (_CHAINED.match(parts[0][2]) or _UNFINISHED.search(above) or (closes and _unopened(parts))):
            break
        parts.insert(0, (at, len(above) - len(above.lstrip()), above.lstrip()))
    return SplitCall(parts) if len(parts) > 1 else None


def statement(lines: list[str], index: int, column: int, ext: str) -> str:
    """The call that starts at ``lines[index][column]``, to its end, without comments.

    Whether a delete has a filter is read from this. It stops where the call stops, so a
    filter that belongs to the next call is never counted.
    """
    hashes = ext in _HASH_COMMENTS
    quotes = "\"'" if hashes else "\"'`"
    first = lines[index]
    while 0 < column < len(first) and first[column] in "\"'" and first[column - 1] == first[column]:
        column -= 1  # a match can begin at the last mark of an opening triple quote
    if first[column : column + 1] in (")", "]"):
        column += 1  # or at the end of the call before it in the chain
    out: list[str] = []
    depth, quote = 0, ""
    for at in range(index, min(index + 40, len(lines))):
        line = lines[at][column if at == index else 0 :][:2000]
        i = 0
        while i < len(line):
            ch = line[i]
            if quote:
                step = 2 if ch == "\\" else len(quote) if line.startswith(quote, i) else 1
                if ch != "\\" and line.startswith(quote, i):
                    quote = ""
            elif ch in quotes:
                quote = ch * 3 if ch != "`" and line.startswith(ch * 3, i) else ch
                step = len(quote)
            elif line.startswith("#" if hashes else "//", i):
                break
            else:
                step = 1
                depth += (ch in "([{") - (ch in ")]}")
                if depth < 0 or (ch == ";" and depth == 0):
                    return "".join(out)
            out.append(line[i : i + step])
            i += step
        out.append("\n")
        if quote in ('"', "'"):
            quote = ""  # an ordinary string ends with its line
        if depth or quote:
            continue
        after = next((x.strip() for x in lines[at + 1 : at + 6] if x.strip()), "")
        ends = "".join(out[-60:]).rstrip()
        # Two strings side by side are one; with a comma between them they are not.
        joined = ends.endswith(('"', "'")) and after.startswith(('"', "'"))
        goes_on = joined or ends.endswith(("+", "\\")) or after.startswith("+")
        if not goes_on and not _CHAINED.match(after):
            break
    return "".join(out)


def can_match(pattern: re.Pattern[str], text: str) -> bool:
    """False only if ``pattern`` matches no line of ``text``.

    A pattern that looks at the start of a line or at what is not there is always tried.
    """
    return (
        "^" in pattern.pattern
        or "(?!" in pattern.pattern
        or "$" in pattern.pattern
        or bool(pattern.search(text))
    )


# Method names specific enough to report without knowing the client. `.send(` is not:
# an HTTP response has one too.
_TELLTALE = (
    (re.compile(r"[\w$\])]\s*[?!]?\.\s*deleteMany\s*\("), "database.delete"),
    (re.compile(r"\.\s*sendMail\s*\("), "email.send"),
    (re.compile(r"\.\s*refunds\s*\??\.\s*create\s*\("), "payment.refund"),
    (re.compile(r"\.\s*(?:paymentIntents|charges)\s*\??\.\s*create\s*\("), "payment.charge"),
)


def unidentified_calls(text: str, reported_lines: set[int]) -> list[tuple[int, str, str]]:
    """(line, likely capability, code) for telltale calls that no pattern reported."""
    out = []
    lines = text.splitlines()
    for number, line in enumerate(lines, start=1):
        if number in reported_lines or line.lstrip().startswith(("//", "*", "/*")):
            continue
        split = split_call(lines, number - 1, ".js")
        if split and any(i + 1 in reported_lines for i in split.lines):
            continue  # reported on the line where the call starts
        for pattern, capability in _TELLTALE:
            whole = split and next((m for m in pattern.finditer(split.text) if split.where(*m.span())), None)
            if whole or pattern.search(line):
                out.append((number, capability, split.text if split and whole else line.strip()))
                break
    return out
