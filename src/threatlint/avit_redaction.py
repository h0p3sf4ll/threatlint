"""Credential redaction for headless AVIT review reports.

redact_secrets removes credential-like values found in the flagged file, its sibling files and the AVIT evidence
from a model-written report before it reaches a prompt, a PDF, ServiceNow or a fix PR.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path


_CREDENTIAL_ASSIGNMENT = re.compile(
    r"^\s*#?\s*[\"']?[\w.-]+[\"']?\s*[:=]\s*[\"']?([^\"'\s#,]{16,})"
)
_JS_SUFFIXES = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
_PYTHON_CALL_CHAIN = re.compile(
    r"\s*(?:[a-zA-Z_]\w*\.)*[a-zA-Z_]\w*\s*=\s*(?:[a-zA-Z_]\w*\.)*[a-zA-Z_]\w*\(\)"
    r"(?:\.[a-zA-Z_]\w*(?:\(\))?|\[(?:-?\d+|(?:-?\d+)?:(?:-?\d+)?)\])*\s*(?:#.*)?"
)
_PYTHON_SECRET_CALL = re.compile(
    r"\s*[\w.]*?(?:secret|password|passwd|credential|token|key)[\w.]*\s*=", re.I
)
_JS_TEMPLATE_ASSIGNMENT = re.compile(
    r"^\s*(?:(?:const|let|var)\s+)?[\"']?[\w.-]+[\"']?\s*[:=]\s*`([^`\\]*)`"
)
_JS_INTERPOLATION = re.compile(r"""\$\{(?:[^{}"']|"[^"]*"|'[^']*')*\}""")
_KNOWN_SECRET = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16})\b"
)


def _assignment_candidates(line: str, suffix: str) -> list[str]:
    match = _CREDENTIAL_ASSIGNMENT.match(line)
    ordinary = [match.group(1)] if match else []
    if suffix in (".py", ".pyi") and "(" in line and len(line) <= 4096:
        if _PYTHON_CALL_CHAIN.fullmatch(line):
            return []
        # Only inspect call arguments in credential-bearing assignments. Regex
        # patterns and other source literals can also contain letters and digits.
        if assignment := _PYTHON_SECRET_CALL.match(line):
            try:
                expr = ast.parse(line[assignment.end() :].strip(), mode="eval")
            except (SyntaxError, ValueError, RecursionError):
                return ordinary
            for call in (node for node in ast.walk(expr) if isinstance(node, ast.Call)):
                for arg in [*call.args, *(keyword.value for keyword in call.keywords)]:
                    if (
                        isinstance(arg, ast.Constant)
                        and isinstance(arg.value, str)
                        and len(arg.value) >= 16
                    ):
                        ordinary.append(arg.value)
            return ordinary
    if suffix in _JS_SUFFIXES and (template := _JS_TEMPLATE_ASSIGNMENT.match(line)):
        # In a signing expression the digest prefix is literal and the HMAC call is code.
        # Keep scanning the static parts of simple templates for credentials.
        body = template.group(1)
        parts = _JS_INTERPOLATION.split(body)
        if all("${" not in part for part in parts):
            for expression in _JS_INTERPOLATION.finditer(body):
                parts.extend(
                    literal[1:-1]
                    for literal in re.findall(r"\"[^\"]*\"|'[^']*'", expression.group())
                )
            return [value for part in parts for value in re.findall(r"[^\"'\s#,]{16,}", part)]
    return ordinary


def redact_secrets(
    markdown: str, repo: Path, file_path: str, evidence: str = ""
) -> tuple[str, int]:
    """Remove credential-like values found beside the flagged file from a report."""
    root = repo.resolve()
    target = (root / file_path.lstrip("/")).resolve() if file_path else root
    files = []
    if file_path and target.is_relative_to(root) and target.is_file():
        files.append(target)
        try:
            files += [
                item
                for item in target.parent.iterdir()
                if item.is_file() and item.stat().st_size < 1024 * 1024 and item != target
            ]
        except OSError:
            pass
    values: set[str] = set()
    sources = [(Path(file_path), evidence)]
    for item in files:
        try:
            sources.append((item, item.read_text(encoding="utf-8", errors="replace")))
        except OSError:
            continue
    for file, source in sources:
        values.update(_KNOWN_SECRET.findall(source))
        suffix = file.suffix.lower()
        for line in source.splitlines():
            for value in _assignment_candidates(line, suffix):
                if (
                    any(char.isdigit() for char in value)
                    and any(char.isalpha() for char in value)
                    and "/" not in value
                ):
                    values.add(value)
    count = 0
    for value in sorted(values, key=len, reverse=True):
        if value in markdown:
            markdown = markdown.replace(value, "[REDACTED]")
            count += 1
    return markdown, count
