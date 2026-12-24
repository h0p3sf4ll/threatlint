"""Language-aware scanning, justified suppressions, and file discovery."""

from __future__ import annotations

import os
import re
import stat
from collections import deque
from collections.abc import Iterable, Sequence
from operator import itemgetter
from pathlib import Path

from .models import Finding, Rule, _rank
from .rules import ANY, _COMPILED_RULES


LANGUAGE_EXTENSIONS = {
    "python": {".py", ".pyw"},
    "javascript": {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte"},
    "go": {".go"},
    "java": {".java", ".kt", ".scala"},
    "csharp": {".cs"},
    "ruby": {".rb"},
    "php": {".php"},
}


TEXT_EXTENSIONS = set().union(*LANGUAGE_EXTENSIONS.values()) | {
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".env",
    ".properties",
    ".sh",
    ".bash",
    ".zsh",
    ".ps1",
    ".tf",
    ".tfvars",
    ".xml",
    ".html",
    ".md",
    ".txt",
}


SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    "release",
    "vendor",
    "target",
    ".next",
}


MAX_FILE_BYTES = 1_000_000
MAX_LINE_CHARS = 4000
SNIPPET_CHARS = 200
FILE_SUPPRESSION_LINES = 10
# Another item follows a rule ID only after a separator: "-TL-" also fits inside an ID, and a run of them
# that could be split anywhere would be tried in every combination.
SUPPRESS = re.compile(
    r"threatlint-ignore:\s*((?:TL-[A-Z0-9-]+[\s,]+|ALL(?![^\s,])[\s,]*)*"
    r"(?:TL-[A-Z0-9-]+|ALL(?![^\s,]))[\s,]*)(\S.*)?$"
)
SUPPRESS_FILE = re.compile(
    r"threatlint-ignore-file:\s*((?:TL-[A-Z0-9-]+[\s,]+|ALL[\s,]*)*"
    r"(?:TL-[A-Z0-9-]+|ALL)[\s,]*)(\S.*)$"
)


def _rule_ids(listing: str) -> set[str]:
    return {item.strip() for item in listing.replace(",", " ").split()}


def _language(path: Path) -> str | None:
    suffix = path.suffix.lower()
    for language, extensions in LANGUAGE_EXTENSIONS.items():
        if suffix in extensions:
            return language
    return None


def _scannable(path: Path) -> bool:
    return path.suffix.lower() in TEXT_EXTENSIONS or path.name.startswith(".env")


def _suppressed(lines: Sequence[str], index: int, rule_id: str) -> bool:
    for candidate in (lines[index], lines[index - 1] if index > 0 else ""):
        match = SUPPRESS.search(candidate)
        if match:
            ids = _rule_ids(match.group(1))
            # A suppression must name the rule and give a reason; blanket ignores are not honoured.
            if (rule_id in ids or "ALL" in ids) and match.group(2):
                return True
    return False


def _file_suppressions(lines: Sequence[str]) -> set[str]:
    ignored: set[str] = set()
    for line in lines[:FILE_SUPPRESSION_LINES]:
        match = SUPPRESS_FILE.search(line)
        if match:
            ignored |= _rule_ids(match.group(1)) - {"ALL"}
    return ignored


def _rule_findings(
    rule: Rule, regex: re.Pattern[str], lines: Sequence[str], path: str
) -> Iterable[Finding]:
    for index, line in enumerate(lines):
        if len(line) > MAX_LINE_CHARS:
            continue
        # A suppression hides code only from the rules it names; every other rule scans the whole line.
        window = (
            "\n".join(lines[index : index + 1 + rule.context_lines]) if rule.context_lines else line
        )
        match = regex.search(window)
        if not match or match.start() >= len(line) or _suppressed(lines, index, rule.id):
            continue
        # No snippet carries a secret value, whichever rule it belongs to: cut before the first one.
        secrets = [match.start()] if rule.id.startswith("TL-SECRET") else []
        secrets += [
            found.start()
            for secret, pattern in _COMPILED_RULES
            if secret.id.startswith("TL-SECRET")
            for found in [pattern.search(line)]
            if found
        ]
        snippet = line[: min(secrets)].strip() + " [redacted]" if secrets else line.strip()
        yield Finding(
            rule.id,
            rule.severity,
            path,
            index + 1,
            match.start() + 1,
            rule.message,
            rule.fix,
            rule.cwe,
            snippet[:SNIPPET_CHARS],
        )


def scan_text(text: str, path: str = "<memory>", language: str | None = None) -> list[Finding]:
    """Scan source text. ``language`` overrides detection from ``path``."""
    lang = language or _language(Path(path))
    lines = text.splitlines()
    file_ignored = _file_suppressions(lines)
    findings = [
        finding
        for rule, regex in _COMPILED_RULES
        if (ANY in rule.languages or lang in rule.languages) and rule.id not in file_ignored
        for finding in _rule_findings(rule, regex, lines, path)
    ]
    findings.sort(key=lambda f: (f.path, f.line, -_rank(f.severity)))
    return findings


# Windows' normcase folds case, so the prefix test alone already sees a root spelled in another case.
_NORMCASE_FOLDS_CASE = os.path.normcase("A") == os.path.normcase("a")


def _within(path: str, folder: str) -> bool:
    """Whether a normalised path is the folder itself or lies beneath it."""
    return path == folder or path.startswith(folder if folder.endswith(os.sep) else folder + os.sep)


class _RootBounds:
    """Whether a path's real location (symlinks and junctions resolved) lies inside a root's.

    During a walk it also remembers the real location of every folder walked, so no link leads into one twice.
    The root's real location is worked out on first use, so a walk that meets no link pays nothing for it.
    """

    def __init__(self, root: Path) -> None:
        self._root = root
        self._real = ""
        self._stat: os.stat_result | None = None
        self._entered: set[str] = set()

    def contains(self, path: str) -> bool:
        real = os.path.realpath(path)
        return self._inside(real, os.path.normcase(real))

    def enters(self, holder: str, path: str) -> str | None:
        """The normcased real location of the folder link at ``path``, a ledger key, if it may be walked.

        ``holder`` is the folder that lists the link.

        Its real location must lie inside the root's, must not have been walked before (through a link or as an
        ordinary folder), and must not be holder's own location or one above it: a link never leads the walk back
        up the tree. None means the link is not entered.
        """
        real = os.path.realpath(path)
        normal = os.path.normcase(real)
        if normal in self._entered or not self._inside(real, normal):
            return None
        if _within(os.path.normcase(os.path.realpath(holder)), normal):
            return None
        self._entered.add(normal)
        return normal

    def walked(self, folders: Iterable[str]) -> None:
        """Records folders the walk from the root reached through ordinary folders alone, so no link re-enters one.

        Each such folder's real location is the root's followed by the rest of its path, so only the root's real
        location is resolved.
        """
        self._resolve_root()
        top = os.fspath(self._root)
        separators = os.sep + (os.altsep or "")
        for folder in folders:
            rest = folder[len(top) :].lstrip(separators)
            self._entered.add(
                os.path.normcase(os.path.join(self._real, rest)) if rest else self._real
            )

    def claims(self, key: str) -> bool:
        """Whether an ordinary folder reached past a link, with ledger key ``key``, is walked for the first time."""
        if key in self._entered:
            return False
        self._entered.add(key)
        return True

    def _resolve_root(self) -> None:
        if not self._real:
            self._real = os.path.normcase(os.path.realpath(self._root))

    def _inside(self, real: str, normal: str) -> bool:
        self._resolve_root()
        if _within(normal, self._real):
            return True
        # A case-blind POSIX disk (macOS) can spell the root's folder in another case, which normcase does not
        # fold there, so compare folder identities before calling the path outside. It fails closed: a volume
        # that reports inode 0 has no usable identity, and samestat would match every folder on it.
        if _NORMCASE_FOLDS_CASE:
            return False
        if self._stat is None:
            try:
                self._stat = os.stat(self._root)
            except OSError:
                return False
        if not self._stat.st_ino:
            return False
        folder = os.path.dirname(real)
        while True:
            try:
                found = os.stat(folder)
                if found.st_ino and os.path.samestat(found, self._stat):
                    return True
            except OSError:
                pass
            parent = os.path.dirname(folder)
            if parent == folder:
                return False
            folder = parent


def _is_link(entry: os.DirEntry) -> bool:
    try:
        return entry.is_symlink()
    except OSError:
        return False


def _is_reparse_point(entry: os.DirEntry) -> bool:
    """Whether a folder entry that is not a symlink may still lead elsewhere: on Windows, any reparse point.

    That covers junctions, mount points and every other kind of directory reparse point, read from the attributes
    the listing already returned, so no system call is made. POSIX has none: a directory symlink is refused first.
    """
    if os.name != "nt":
        return False
    try:
        attributes = entry.stat(follow_symlinks=False).st_file_attributes
    except OSError:
        return True  # Unknown: let the root check decide, which fails closed.
    return bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _walk(root: Path) -> Iterable[Path]:
    """The scannable files under ``root``, in rglob's order: nothing outside it is read and no folder is walked twice.

    - Skipped folders are pruned before they are opened.
    - A directory symlink is never entered. A Windows junction (or any other directory reparse point, such as a
      mount point) is entered only when its real location lies inside the root's, is not above the folder that
      holds it and has not been walked already. A link to a file is read only when its target lies inside.
    - Folder links wait until every ordinary folder has been walked and are then entered in the order they were
      met, so a folder is reported under its own path rather than a link's.
    - Links are told apart from the entries scandir returns, and an ordinary folder's real location is its
      holder's followed by its name, so ordinary files and folders cost no extra system call.
    """
    bounds = _RootBounds(root)
    found: list[tuple[Path, bool]] = []  # Each file, and whether its entry is a symlink.
    top = os.fspath(root)
    # Folders reached from the root through ordinary folders alone. They are handed to walked() at most once, just
    # before the first link is entered (never when there is none): every later folder carries its key.
    plain: list[str] = []
    links: deque[tuple[str, str]] = deque()  # Each folder link met, and the folder that holds it.
    # Each folder still to list, and once the walk has passed a link, its normcased real location, a ledger key
    # (None before).
    pending: list[tuple[str, str | None]] = [(top, None)]
    while pending or links:
        if not pending:
            if plain:
                bounds.walked(plain)
                plain = []
            holder, link = links.popleft()
            entered = bounds.enters(holder, link)
            if entered is not None:
                pending.append((link, entered))
            continue
        directory, key = pending.pop()
        if key is None:
            plain.append(directory)
        try:
            with os.scandir(directory) as listing:
                entries = list(listing)
        except OSError:
            continue  # As os.walk did: an unreadable folder is left out whole.
        for entry in entries:
            try:
                is_dir = entry.is_dir()
            except OSError:
                is_dir = False
            if not is_dir:
                found.append((Path(directory, entry.name), _is_link(entry)))
            elif entry.name in SKIP_DIRS or _is_link(entry):
                continue
            elif _is_reparse_point(entry):
                links.append((directory, entry.path))
            elif key is None:
                pending.append((entry.path, None))
            else:
                inner_key = os.path.join(key, os.path.normcase(entry.name))
                if bounds.claims(inner_key):
                    pending.append((entry.path, inner_key))
    # Sorting the whole list keeps rglob's part-by-part Path order, and is_file() is still asked first.
    for path, linked in sorted(found, key=itemgetter(0)):
        if not path.is_file() or not _scannable(path):
            continue
        if linked and not bounds.contains(os.fspath(path)):
            continue  # A link to a file outside the root.
        yield path


def iter_files(paths: Iterable[str], *, root: str | None = None) -> Iterable[Path]:
    """The scannable files under each folder, and each scannable file, named in ``paths``.

    A name is followed wherever it points, as a file named on the command line is. Given ``root``, a name whose
    real location (links and junctions resolved) lies outside root's is skipped instead, so a link, or a name
    behind a linked folder, cannot carry the scan out of it.
    """
    bounds = _RootBounds(Path(root)) if root is not None else None
    for raw in paths:
        if bounds is not None and not bounds.contains(raw):
            continue
        named = Path(raw)
        if named.is_dir():
            yield from _walk(named)
        elif named.is_file() and _scannable(named):
            yield named


def scan_paths(paths: Iterable[str], *, root: str | None = None) -> list[Finding]:
    """Findings for the files iter_files lists, with ``root`` bounding the names as it does there."""
    findings: list[Finding] = []
    for path in iter_files(paths, root=root):
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        findings.extend(scan_text(text, str(path)))
    return findings
