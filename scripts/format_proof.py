#!/usr/bin/env python3
"""Prove that reformatted Python files are the same program as before.

Usage: py -3 scripts/format_proof.py --base <git revision> [path ...]

Every Python file that differs between the base revision and the working tree (limited to the
given paths, when there are any) is compared with its base text, read with "git show". Two texts
are the same program when:

  * their syntax trees are equal without position attributes. A docstring (the first statement
    of a module, class or function, when it is a string) may lose only the common indentation of
    its second and later lines, as the Python 3.13 compiler removes it; its first line, its blank
    lines and any tab must stay exactly as they were;
  * their comments are the same sequence, once trailing spaces are ignored and the words after
    the leading "#" signs start with one space ("#!" and "#:" comments must not change at all);
  * every pragma comment (noqa, nosec, type:, pyright:, pragma:, fmt:, threatlint-ignore and the
    like) still sits on the same code: the same syntax nodes start and end on its line, the same
    nodes follow it, threatlint-ignore keeps the same line below, and threatlint-ignore-file stays
    in the first 10 lines;
  * line 1 is byte-identical when it is a shebang, the encoding declaration stays in lines 1-2,
    and the git file mode (the executable bit) is unchanged; and
  * a file whose ruff target (pyproject.toml) is older than Python 3.9 gains no parenthesised
    with-items, and one older than 3.12 gains no f-string syntax that needs Python 3.12.

A file that no longer parses, a file that is new or deleted, and a file that differs are each
named with the first place where they differ. A docstring whose raw text changed is reported as a
NOTE, because Python 3.12 keeps the raw text in __doc__. The exit status is 0 when every file is
proven, 1 when any file fails and 2 when the command cannot run. Standard library only, 3.12+.
"""

from __future__ import annotations

import argparse
import ast
import bisect
import fnmatch
import io
import os
import re
import subprocess
import sys
import tokenize
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

# Windows: start programs from PATH only, never from the current folder (docs/development.md).
if os.name == "nt":
    os.environ.setdefault("NoDefaultCurrentDirectoryInExePath", "1")

MINIMUM_PYTHON = (3, 12)
DOCSTRING_OWNERS = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
DEFAULT_TARGET = (3, 12)
# guard.scanning.FILE_SUPPRESSION_LINES: a file suppression is honoured only in these lines.
FILE_SUPPRESSION_LINES = 10
ENCODING_LINES = 2
# Comments that a tool reads by their line. The encoding declaration is checked separately.
PRAGMA = re.compile(
    r"(?i)\bnoqa\b|\bnosec\b|\bnosemgrep\b|threatlint-ignore|\bnosonar\b"
    r"|\blgtm\s*\[|\bcodeql\s*\[|\btype:\s*ignore\b|^#+\s*type:"
    r"|^#+\s*(?:pyright|mypy|ruff|flake8|isort|pylint):|\bpylint:\s*(?:disable|enable)"
    r"|\bpragma[:\s]\s*no\s*(?:cover|branch)|\bfmt:\s*(?:off|on|skip)\b"
)
LINE_BELOW_PRAGMA = re.compile(r"threatlint-ignore(?!-file)")
FILE_PRAGMA = re.compile(r"threatlint-ignore-file")
ENCODING_COOKIE = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*[-\w.]+")
TARGET_VERSION = re.compile(r"py(\d)(\d+)")
WITH_ITEMS = "parenthesised with-items (Python 3.9+)"
NEW_FSTRINGS = "f-string syntax from Python 3.12 (same quotes, comments or new lines inside)"


class ProofError(Exception):
    """The proof cannot run, for example because git cannot read the base revision."""


@dataclass(frozen=True)
class Comment:
    """One comment token: where it is and its text once the ignorable spacing is removed."""

    line: int
    text: str
    original: str


@dataclass(frozen=True)
class FileResult:
    """The verdict for one file. An empty problem means the file is proven."""

    path: str
    problem: str = ""
    notes: tuple[str, ...] = field(default=())

    @property
    def proven(self) -> bool:
        return not self.problem


@dataclass(frozen=True)
class Change:
    """One changed file as git diff --raw reports it."""

    status: str
    path: str
    old_mode: str
    new_mode: str


def normalize_comment(text: str) -> str:
    """Drop trailing spaces and give the words after the leading "#" signs exactly one space.

    "#!" (a shebang) and "#:" (a documented attribute) comments are compared exactly, because a
    formatter leaves them alone and a space after the "#" would change what they mean.
    """
    stripped = text.rstrip()
    if stripped.startswith(("#!", "#:")):
        return stripped
    hashes = len(stripped) - len(stripped.lstrip("#"))
    words = stripped[hashes:].lstrip(" \t")
    return stripped[:hashes] + (" " + words if words else "")


def comments_of(source: bytes) -> list[Comment]:
    """Return every comment in the source, in order, normalized for comparison."""
    readline = io.BytesIO(source).readline
    comments = []
    for token in tokenize.tokenize(readline):
        if token.type == tokenize.COMMENT:
            text = normalize_comment(token.string)
            comments.append(Comment(token.start[0], text, token.string.rstrip()))
    return comments


def docstrings_of(tree: ast.AST) -> list[ast.Constant]:
    """Return each docstring constant in the tree, in ast.walk order."""
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, DOCSTRING_OWNERS) or not node.body:
            continue
        first = node.body[0]
        if not isinstance(first, ast.Expr) or not isinstance(first.value, ast.Constant):
            continue
        if isinstance(first.value.value, str):
            found.append(first.value)
    return found


def _leading_spaces(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def clean_docstring(text: str) -> str:
    """Remove the common indentation of the second and later lines, as Python 3.13 does.

    Unlike inspect.cleandoc and the 3.13 compiler, the first line keeps its leading spaces,
    leading and trailing blank lines stay, and a docstring with a tab is not changed at all.
    """
    if "\t" in text:
        return text
    lines = text.split("\n")
    margin = min((_leading_spaces(line) for line in lines[1:] if line.strip(" ")), default=0)
    cleaned = [line[min(margin, _leading_spaces(line)) :] for line in lines[1:]]
    return "\n".join([lines[0], *cleaned])


def normalize_docstrings(tree: ast.AST) -> ast.AST:
    """Replace each docstring's text with its clean_docstring form, in place."""
    for constant in docstrings_of(tree):
        constant.value = clean_docstring(constant.value)
    return tree


def parse(source: bytes, label: str) -> ast.AST:
    """Parse source into a tree with normalized docstrings."""
    return normalize_docstrings(ast.parse(source, filename=label))


def _line_of(node: object) -> int | None:
    return getattr(node, "lineno", None)


def _describe(node: object) -> str:
    if isinstance(node, ast.AST):
        return type(node).__name__
    return repr(node)


def _where(old_line: int | None, new_line: int | None) -> str:
    old_text = "?" if old_line is None else str(old_line)
    new_text = "?" if new_line is None else str(new_line)
    return f"line {old_text} (base) / line {new_text} (working tree)"


@dataclass(frozen=True)
class _TreeDifference:
    old_line: int | None
    new_line: int | None
    field: str
    change: str


def _tree_difference(old, new, old_line, new_line, field) -> _TreeDifference | None:
    old_line = _line_of(old) or old_line
    new_line = _line_of(new) or new_line
    if isinstance(old, ast.AST) or isinstance(new, ast.AST):
        if type(old) is not type(new):
            change = f"{_describe(old)} became {_describe(new)}"
            return _TreeDifference(old_line, new_line, field, change)
        for name in old._fields:
            old_value = getattr(old, name, None)
            new_value = getattr(new, name, None)
            found = _tree_difference(old_value, new_value, old_line, new_line, name)
            if found:
                return found
        return None
    if isinstance(old, list) and isinstance(new, list):
        for old_item, new_item in zip(old, new):
            found = _tree_difference(old_item, new_item, old_line, new_line, field)
            if found:
                return found
        if len(old) > len(new):
            change = f"{len(old)} items became {len(new)}"
            lost_line = _line_of(old[len(new)]) or old_line
            return _TreeDifference(lost_line, new_line, field, change)
        if len(new) > len(old):
            change = f"{len(old)} items became {len(new)}"
            added_line = _line_of(new[len(old)]) or new_line
            return _TreeDifference(old_line, added_line, field, change)
        return None
    if type(old) is not type(new) or repr(old) != repr(new):
        return _TreeDifference(old_line, new_line, field, f"{old!r} became {new!r}")
    return None


def first_tree_difference(old: ast.AST, new: ast.AST) -> str | None:
    """Walk two trees together and describe the first place where they differ."""
    found = _tree_difference(old, new, None, None, "")
    if found is None:
        return None
    where = _where(found.old_line, found.new_line)
    return f"{where}: {found.change} (field {found.field or 'root'})"


def first_comment_difference(old: list[Comment], new: list[Comment]) -> str | None:
    """Describe the first comment that was lost, added or changed."""
    for old_comment, new_comment in zip(old, new):
        if old_comment.text != new_comment.text:
            where = _where(old_comment.line, new_comment.line)
            return f"{where}: comment {old_comment.original!r} became {new_comment.original!r}"
    if len(old) > len(new):
        lost = old[len(new)]
        return f"line {lost.line} (base): comment {lost.original!r} is missing"
    if len(new) > len(old):
        added = new[len(old)]
        return f"line {added.line} (working tree): comment {added.original!r} was added"
    return None


class NodeLines:
    """Which syntax nodes start and end on each line, numbered in ast.walk order.

    Two trees that are equal without positions walk in the same order, so the same number names
    the same node in both, and the numbers on a line say which code a comment sits on.
    """

    def __init__(self, tree: ast.AST):
        self.names: list[str] = []
        self.starts: dict[int, set[int]] = {}
        self.ends: dict[int, set[int]] = {}
        start_lines = []
        for node in ast.walk(tree):
            line = getattr(node, "lineno", None)
            if line is None:
                continue
            number = len(self.names)
            self.names.append(type(node).__name__)
            self.starts.setdefault(line, set()).add(number)
            end = getattr(node, "end_lineno", None) or line
            self.ends.setdefault(end, set()).add(number)
            start_lines.append(line)
        self.sorted_starts = sorted(start_lines)

    def on(self, line: int) -> frozenset[int]:
        """The nodes that start or end on the line."""
        return frozenset(self.starts.get(line, set()) | self.ends.get(line, set()))

    def up_to(self, line: int) -> int:
        """How many nodes start on or before the line."""
        return bisect.bisect_right(self.sorted_starts, line)

    def describe(self, numbers: frozenset[int]) -> str:
        names = sorted({self.names[number] for number in numbers})
        if not names:
            return "no code"
        shown = ", ".join(names[:4])
        return shown + (", ..." if len(names) > 4 else "")


def _pragma_anchor_difference(old: Comment, new: Comment, old_nodes, new_nodes) -> str | None:
    where = _where(old.line, new.line)
    lead = f"{where}: pragma {old.original!r}"
    old_on = old_nodes.on(old.line)
    new_on = new_nodes.on(new.line)
    if old_on != new_on:
        old_code = old_nodes.describe(old_on)
        new_code = new_nodes.describe(new_on)
        return f"{lead} sat on {old_code} and now sits on {new_code}"
    if old_nodes.up_to(old.line) != new_nodes.up_to(new.line):
        old_count = old_nodes.up_to(old.line)
        new_count = new_nodes.up_to(new.line)
        return f"{lead} followed {old_count} syntax nodes and now follows {new_count}"
    if LINE_BELOW_PRAGMA.search(old.text):
        old_below = old_nodes.on(old.line + 1)
        new_below = new_nodes.on(new.line + 1)
        if old_below != new_below:
            old_code = old_nodes.describe(old_below)
            new_code = new_nodes.describe(new_below)
            return f"{lead} covered {old_code} on the line below and now covers {new_code}"
    if FILE_PRAGMA.search(old.text):
        old_in = old.line <= FILE_SUPPRESSION_LINES
        new_in = new.line <= FILE_SUPPRESSION_LINES
        if old_in != new_in:
            return f"{lead} moved across line {FILE_SUPPRESSION_LINES}, where it stops applying"
    return None


def first_pragma_difference(
    old: list[Comment], new: list[Comment], old_tree: ast.AST, new_tree: ast.AST
) -> str | None:
    """Describe the first pragma comment that no longer sits on the same code."""
    old_nodes = NodeLines(old_tree)
    new_nodes = NodeLines(new_tree)
    for old_comment, new_comment in zip(old, new):
        if not PRAGMA.search(old_comment.text):
            continue
        found = _pragma_anchor_difference(old_comment, new_comment, old_nodes, new_nodes)
        if found:
            return found
    return None


def first_header_difference(old: bytes, new: bytes) -> str | None:
    """Describe a changed shebang or a moved or changed encoding declaration."""
    old_lines = old.splitlines()[:ENCODING_LINES]
    new_lines = new.splitlines()[:ENCODING_LINES]
    old_first = old_lines[0] if old_lines else b""
    new_first = new_lines[0] if new_lines else b""
    if old_first.startswith(b"#!") or new_first.startswith(b"#!"):
        if old_first != new_first:
            old_text = old_first.decode("utf-8", "replace")
            new_text = new_first.decode("utf-8", "replace")
            return f"line 1: shebang {old_text!r} became {new_text!r}"
    old_cookies = [(n, line) for n, line in enumerate(old_lines, 1) if ENCODING_COOKIE.match(line)]
    new_cookies = [(n, line) for n, line in enumerate(new_lines, 1) if ENCODING_COOKIE.match(line)]
    if old_cookies != new_cookies:
        return f"the encoding declaration in lines 1-2 changed: {old_cookies} became {new_cookies}"
    return None


def _quote_of(token_text: str) -> str:
    body = token_text.lstrip("rRbBuUfF")
    return body[:3] if body[:3] in ('"""', "'''") else body[:1]


def _fstring_lines(tokens: list[tokenize.TokenInfo]) -> list[int]:
    """Lines where an f-string uses syntax that Python 3.11 and older cannot parse."""
    lines = []
    quotes: list[str] = []
    for token in tokens:
        inside = bool(quotes)
        if token.type == tokenize.FSTRING_END:
            quotes.pop()
            continue
        if inside and token.type in (tokenize.STRING, tokenize.FSTRING_START):
            quote = _quote_of(token.string)
            if any(outer in quote for outer in quotes) or "\\" in token.string:
                lines.append(token.start[0])
        elif inside and token.type == tokenize.COMMENT:
            lines.append(token.start[0])
        elif inside and token.type == tokenize.NL and len(quotes[-1]) == 1:
            lines.append(token.start[0])
        if token.type == tokenize.FSTRING_START:
            quotes.append(_quote_of(token.string))
    return lines


def _with_item_lines(tokens: list[tokenize.TokenInfo]) -> list[int]:
    """Lines of with statements whose items are in parentheses, which Python 3.8 cannot parse."""
    skipped = (tokenize.NL, tokenize.NEWLINE, tokenize.COMMENT, tokenize.INDENT, tokenize.DEDENT)
    code = [token for token in tokens if token.type not in skipped]
    lines = []
    for index, token in enumerate(code[:-1]):
        if token.type != tokenize.NAME or token.string != "with" or code[index + 1].string != "(":
            continue
        if _items_in_parentheses(code, index + 1):
            lines.append(token.start[0])
    return lines


def _items_in_parentheses(code: list[tokenize.TokenInfo], opening: int) -> bool:
    """True when the parenthesis at opening holds with-items ("as" or ",") and ends before ":"."""
    depth = 0
    separated = False
    for position in range(opening, len(code)):
        inner = code[position]
        if inner.type == tokenize.OP and inner.string in ("(", "[", "{"):
            depth += 1
        elif inner.type == tokenize.OP and inner.string in (")", "]", "}"):
            depth -= 1
            if depth == 0:
                after = code[position + 1] if position + 1 < len(code) else None
                return separated and after is not None and after.string == ":"
        elif depth == 1 and inner.string in (",", "as"):
            separated = True
    return False


def newer_grammar(source: bytes, target: tuple[int, int]) -> dict[str, list[int]]:
    """Return, for each grammar the target cannot parse, the lines that use it."""
    tokens = list(tokenize.tokenize(io.BytesIO(source).readline))
    found = {}
    if target < (3, 9):
        found[WITH_ITEMS] = _with_item_lines(tokens)
    if target < (3, 12):
        found[NEW_FSTRINGS] = _fstring_lines(tokens)
    return found


def first_grammar_difference(old: bytes, new: bytes, target: tuple[int, int]) -> str | None:
    """Describe grammar newer than the target that the working tree gained."""
    old_found = newer_grammar(old, target)
    new_found = newer_grammar(new, target)
    for feature, new_lines in new_found.items():
        if len(new_lines) > len(old_found.get(feature, [])):
            target_name = f"py{target[0]}{target[1]}"
            return (
                f"line {new_lines[0]} (working tree): {feature} appear {len(new_lines)} times "
                f"instead of {len(old_found.get(feature, []))}, "
                f"but the file's ruff target is {target_name}"
            )
    return None


def docstring_notes(old_tree: ast.AST, new_tree: ast.AST) -> list[str]:
    """Name each docstring whose raw text changed although its cleaned text did not."""
    notes = []
    for old_doc, new_doc in zip(docstrings_of(old_tree), docstrings_of(new_tree)):
        if old_doc.value != new_doc.value:
            notes.append(
                f"line {new_doc.lineno}: the docstring's raw text differs, "
                "so __doc__ differs on Python 3.12"
            )
    return notes


def examine_sources(
    old: bytes,
    new: bytes,
    label: str = "<source>",
    target: tuple[int, int] | None = None,
) -> tuple[str | None, list[str]]:
    """Return (the first difference or None, notes about raw docstring changes)."""
    try:
        old_raw = ast.parse(old, filename=label)
    except (SyntaxError, ValueError) as error:
        return f"the base text does not parse: {error}", []
    try:
        new_raw = ast.parse(new, filename=label)
    except (SyntaxError, ValueError) as error:
        return f"no longer parses: {error}", []
    notes = docstring_notes(old_raw, new_raw)
    old_tree = normalize_docstrings(old_raw)
    new_tree = normalize_docstrings(new_raw)
    if ast.dump(old_tree) != ast.dump(new_tree):
        found = first_tree_difference(old_tree, new_tree)
        return found or "the syntax trees differ", []
    try:
        old_comments = comments_of(old)
        new_comments = comments_of(new)
        problem = first_header_difference(old, new)
        problem = problem or first_comment_difference(old_comments, new_comments)
        problem = problem or first_pragma_difference(old_comments, new_comments, old_tree, new_tree)
        if target is not None:
            problem = problem or first_grammar_difference(old, new, target)
    except (SyntaxError, tokenize.TokenError) as error:
        return f"cannot read the tokens: {error}", []
    return problem, ([] if problem else notes)


def compare_sources(
    old: bytes,
    new: bytes,
    label: str = "<source>",
    target: tuple[int, int] | None = None,
) -> str | None:
    """Return None when old and new are the same program, else the first difference."""
    return examine_sources(old, new, label, target)[0]


def _git(repo: Path, *args: str) -> bytes:
    command = ["git", "-C", str(repo), "-c", "core.quotepath=off", *args]
    completed = subprocess.run(command, capture_output=True, check=False)
    if completed.returncode != 0:
        message = completed.stderr.decode("utf-8", "replace").strip()
        raise ProofError(f"git {' '.join(args)} failed: {message}")
    return completed.stdout


def repository_root(start: Path) -> Path:
    """Return the top folder of the git working tree that holds start."""
    output = _git(start, "rev-parse", "--show-toplevel")
    return Path(output.decode("utf-8").strip())


def _pathspecs(repo: Path, paths: list[str]) -> list[str]:
    specs = []
    for path in paths:
        absolute = Path(path).resolve()
        try:
            specs.append(absolute.relative_to(repo.resolve()).as_posix() or ".")
        except ValueError as error:
            raise ProofError(f"{path} is outside the repository {repo}") from error
    return specs


def changed_python_files(repo: Path, base: str, paths: list[str]) -> list[Change]:
    """Return each Python file that differs from base in the working tree, with its modes."""
    _git(repo, "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}")
    specs = _pathspecs(repo, paths) if paths else []
    args = ["diff", "--raw", "--no-renames", "-z", base, "--", *specs]
    fields = _git(repo, *args).decode("utf-8").split("\0")
    changed = []
    for header, path in zip(fields[0::2], fields[1::2]):
        if not path.endswith(".py"):
            continue
        old_mode, new_mode, _old_id, _new_id, status = header.lstrip(":").split(" ")
        changed.append(Change(status, path, old_mode, new_mode))
    return sorted(changed, key=lambda change: change.path)


def _target_version(text: str) -> tuple[int, int]:
    found = TARGET_VERSION.fullmatch(text)
    if not found:
        raise ProofError(f"unknown ruff target-version {text!r}")
    return int(found[1]), int(found[2])


def ruff_targets(repo: Path) -> tuple[tuple[int, int], list[tuple[str, tuple[int, int]]]]:
    """Return the default ruff target and the per-file targets from pyproject.toml."""
    pyproject = repo / "pyproject.toml"
    if not pyproject.is_file():
        return DEFAULT_TARGET, []
    try:
        settings = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as error:
        raise ProofError(f"pyproject.toml does not parse: {error}") from error
    ruff = settings.get("tool", {}).get("ruff", {})
    default = _target_version(ruff.get("target-version", "py312"))
    per_file = ruff.get("per-file-target-version", {})
    return default, [(pattern, _target_version(text)) for pattern, text in per_file.items()]


def target_for(path: str, targets) -> tuple[int, int]:
    """Return the ruff target for a repository-relative path."""
    default, per_file = targets
    for pattern, target in per_file:
        if fnmatch.fnmatchcase(path, pattern):
            return target
    return default


def prove_file(repo: Path, base: str, change: Change, target: tuple[int, int]) -> FileResult:
    """Prove one file against its text at base."""
    path = change.path
    if change.status.startswith("A"):
        return FileResult(path, "the file is new, so there is no base text to compare")
    if change.status.startswith("D"):
        return FileResult(path, "the file was deleted")
    if change.old_mode != change.new_mode:
        return FileResult(path, f"the file mode {change.old_mode} became {change.new_mode}")
    old = _git(repo, "show", f"{base}:{path}")
    new = (repo / path).read_bytes()
    problem, notes = examine_sources(old, new, path, target)
    return FileResult(path, problem or "", tuple(notes))


def prove(repo: Path, base: str, paths: list[str] | None = None) -> list[FileResult]:
    """Prove every changed Python file under repo against base."""
    changed = changed_python_files(repo, base, list(paths or []))
    targets = ruff_targets(repo)
    return [prove_file(repo, base, change, target_for(change.path, targets)) for change in changed]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="format_proof.py",
        description="Prove that reformatted Python files are the same program as at a revision.",
    )
    parser.add_argument("--base", required=True, help="the git revision to compare against")
    parser.add_argument("paths", nargs="*", help="limit the proof to these files or folders")
    options = parser.parse_args(argv)
    if sys.version_info < MINIMUM_PYTHON:
        print("format_proof.py needs Python 3.12 or newer", file=sys.stderr)
        return 2
    try:
        repo = repository_root(Path.cwd())
        results = prove(repo, options.base, options.paths)
    except (ProofError, OSError) as error:
        print(f"format_proof.py: {error}", file=sys.stderr)
        return 2
    failures = [result for result in results if not result.proven]
    # Comments may hold characters a Windows console code page cannot print.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    for result in failures:
        print(f"FAIL {result.path}: {result.problem}")
    for result in results:
        for note in result.notes:
            print(f"NOTE {result.path}: {note}")
    proven = len(results) - len(failures)
    print(f"{proven} of {len(results)} changed Python files proven the same program")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
