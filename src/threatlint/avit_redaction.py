"""Credential redaction for headless AVIT review reports.

redact_secrets removes credential-like values found in the flagged file, its sibling files and the AVIT evidence
from a model-written report before it reaches a prompt, a PDF, ServiceNow or a fix PR. credential_values is the
value finder it uses; the evidence follow-up masks its source excerpts with it too. web/lib/checkout-redaction.cjs
is the Workbench's copy of these rules, and web/tests/fixtures/checkout-redaction-cases.json holds the cases both
must redact identically.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Iterator
from pathlib import Path


_CREDENTIAL_ASSIGNMENT = re.compile(
    r"^\s*(?:#\s*)?[\"']?[\w.-]+[\"']?\s*[:=]\s*[\"']?([^\"'\s#,]{16,})"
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
# Provider token shapes, wherever they appear: OpenAI, GitHub and AWS keys, an Okta API token (00 and 40 more
# characters) and a JWT, which is what an Okta OAuth access token is.
KNOWN_TOKENS = (
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16})\b"
    r"|\b00(?=[A-Za-z0-9_-]{0,39}[A-Za-z])[A-Za-z0-9_-]{40}(?![A-Za-z0-9_-])"
    r"|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
)
_KNOWN_SECRET = re.compile(KNOWN_TOKENS)
# A run of token characters that is not a JWT's first part, since the two dotted parts do not follow it.
_NO_JWT = re.compile(
    r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{11,}(?![A-Za-z0-9_-])(?!\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"
)
# Source in these languages names a variable with an unquoted value; elsewhere (XML, YAML, .properties, .env, shell)
# an unquoted value is the literal itself.
_CODE_SUFFIXES = _JS_SUFFIXES | {
    ".py",
    ".pyi",
    ".java",
    ".kt",
    ".kts",
    ".scala",
    ".groovy",
    ".cs",
    ".vb",
    ".go",
    ".rs",
    ".rb",
    ".php",
    ".swift",
    ".dart",
    ".c",
    ".cc",
    ".cpp",
    ".cxx",
    ".h",
    ".hpp",
    ".m",
    ".mm",
}
# A key, element or attribute name that holds a credential. (?<![a-z])pass(?![a-z]) is DB_PASS, not bypass.
_CREDENTIAL_NAME = (
    r"(?:password|passwd|passphrase|(?<![a-z])pass(?![a-z])|pwd|secret|token|api[_-]?key|access[_-]?key"
    r"|private[_-]?key|credential|authorization)"
)
_CREDENTIAL = re.compile(_CREDENTIAL_NAME, re.I | re.A)
# A credential-named key anywhere in a line, then its value: password: x, "client_secret": "x", ?password=x&,
# Password=x; in a connection string, password="x" as an XML attribute.
_NAMED_VALUE = re.compile(
    r"(?<![\w.-])[\w.-]{0,64}" + _CREDENTIAL_NAME + r"[\w.-]{0,64}[\"']?\s*(?::=|={1,3}|:)\s*"
    r"(?:\"([^\"\r\n]*)\"|'([^'\r\n]*)'|([^\s\"'#,;&<>]+))",
    re.I | re.A,
)
# The credential after an HTTP authorization scheme: Authorization: Bearer <token>, SSWS <Okta API token>.
_AUTH_SCHEME = re.compile(r"\b(?:bearer|basic|ssws)[ \t]+([A-Za-z0-9._~+/=-]{8,})", re.I | re.A)
# Attributes start with whitespace, so a tag name and its attributes never overlap, and an attribute name is
# tried once per word: a long word run after "<" cannot make a pattern backtrack quadratically.
_XML_ELEMENT = re.compile(r"<([A-Za-z_][\w.:-]*)((?:\s[^<>]*)?)>([^<]*)</\1\s*>", re.A)
_XML_TAG = re.compile(r"<[A-Za-z_][\w.:-]*((?:\s[^<>]*?)?)/?>", re.A)
_XML_ATTRIBUTE = re.compile(
    r"(?<![\w.:-])[\d.:-]*([A-Za-z_][\w.:-]*)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", re.A
)
_NAME_ATTRIBUTES = {"name", "key", "id", "property", "param"}
# A JMeter HTTP argument or header: the credential's name and its value are sibling properties of one elementProp.
_JMETER_BLOCK = re.compile(
    r"<elementProp\b([^<>]*)>((?:(?!<elementProp\b|</elementProp>).)*)</elementProp>", re.S | re.A
)
_JMETER_PROPERTY = re.compile(
    r"<stringProp\s+name=\"[^\"]*\.(name|value)\"\s*>([^<]*)</stringProp>", re.A
)
# A reference to a credential, not the credential: ${VAR}, {{ var }}, $(VAR), %(var)s, $VAR, %VAR%, a YAML tag.
_REFERENCE = re.compile(
    r"[\s/\\<>`]|\$\{|\{\{|\}\}|\$\(|%\(|%\{|\[REDACTED\]|^\$[A-Za-z_][A-Za-z0-9_]*$"
    r"|^%[A-Za-z_][A-Za-z0-9_]*%$|^!"
)


def token_matches(pattern: re.Pattern, text: str) -> Iterator[re.Match]:
    """The matches in text of a pattern that holds KNOWN_TOKENS; read them by their positions. The JWT part would
    try each "eyJ" of a long run up to the run's end, so one that cannot start a JWT is first made another letter."""
    return pattern.finditer(_NO_JWT.sub(lambda run: run[0].replace("eyJ", "eyK"), text))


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


def _unescape(text: str) -> str:
    """The XML entities a JMeter plan or other XML file writes around a value; the report may quote either form."""
    for entity, char in (
        ("&quot;", '"'),
        ("&apos;", "'"),
        ("&lt;", "<"),
        ("&gt;", ">"),
        ("&#34;", '"'),
        ("&#39;", "'"),
    ):
        text = text.replace(entity, char)
    return text.replace("&amp;", "&")


def _plausible(value: str) -> bool:
    """A named credential's value: six or more characters with a letter and a digit or symbol, not a reference."""
    return (
        len(value) >= 6
        and re.search(r"[A-Za-z]", value) is not None
        and re.search(r"[^A-Za-z_.-]", value) is not None
        and _REFERENCE.search(value) is None
    )


def _long(value: str) -> bool:
    """Any value of 16 or more characters with a letter and a digit and no path separator or space."""
    return (
        len(value) >= 16
        and re.search(r"[0-9]", value) is not None
        and re.search(r"[A-Za-z]", value) is not None
        and re.search(r"[\s/]", value) is None
    )


def _named(attributes: str) -> bool:
    """Whether a tag's name, key, id, property or param attribute names a credential."""
    return any(
        name.lower() in _NAME_ATTRIBUTES and _CREDENTIAL.search(double or single)
        for name, double, single in _XML_ATTRIBUTE.findall(attributes)
    )


def _string_test(line: str) -> Callable[[int], bool]:
    """Whether an index of line is inside a string; the indexes asked for ascend, so the line is read once."""
    counts, read = dict.fromkeys("\"'`", 0), 0

    def in_string(index: int) -> bool:
        nonlocal read
        for quote in counts:
            counts[quote] += line.count(quote, read, index)
        read = index
        return any(count % 2 for count in counts.values())

    return in_string


def _structured_candidates(line: str, code: bool) -> list[str]:
    """Credentials in authorization headers, credential-named keys, and XML elements and attributes."""
    found = [
        match[1]
        for match in _AUTH_SCHEME.finditer(line)
        if re.search(r"[A-Za-z]", match[1]) and re.search(r"[0-9+/=]", match[1])
    ]
    in_string = _string_test(line)
    for match in _NAMED_VALUE.finditer(line):
        if match[1] is not None or match[2] is not None:
            value = match[1] if match[1] is not None else match[2]
        elif not code or in_string(match.start()):
            value = match[3]
        else:
            continue  # an unquoted name in source code is a variable or an expression
        if _plausible(value):
            found.append(value)
    for match in _XML_ELEMENT.finditer(line):
        text = match[3].strip()
        if _CREDENTIAL.search(match[1]) or _named(match[2]):
            if _plausible(text):
                found.append(text)
        elif not code and _long(text):
            found.append(text)
    for match in _XML_TAG.finditer(line):
        named = _named(match[1])
        for name, double, single in _XML_ATTRIBUTE.findall(match[1]):
            value = double or single
            if named and name.lower() == "value" and _plausible(value):
                found.append(value)
            elif not code and _long(value):
                found.append(value)
    return found


def _jmeter_values(source: str) -> list[str]:
    """The values of JMeter arguments and headers whose elementProp or name property names a credential."""
    found = []
    for block in _JMETER_BLOCK.finditer(source):
        properties = _JMETER_PROPERTY.findall(block[2])
        if _named(block[1]) or any(
            kind == "name" and _CREDENTIAL.search(text) for kind, text in properties
        ):
            found += [
                text.strip()
                for kind, text in properties
                if kind == "value" and _plausible(text.strip())
            ]
    return found


def credential_values(source: str, suffix: str) -> set[str]:
    """Credential-like values in one file's text; suffix (".jmx", ".py") tells source code from data."""
    code = suffix in _CODE_SUFFIXES
    values = {source[slice(*match.span())] for match in token_matches(_KNOWN_SECRET, source)}
    for line in source.splitlines():
        for value in _assignment_candidates(line, suffix):
            if (
                any(char.isdigit() for char in value)
                and any(char.isalpha() for char in value)
                and "/" not in value
            ):
                values.add(value)
        for variant in {line, _unescape(line)}:
            values.update(_structured_candidates(variant, code))
    for variant in {source, _unescape(source)}:
        values.update(_jmeter_values(variant))
    return values


def mask_values(text: str, values: set[str]) -> tuple[str, int]:
    """Replace each value, longest first, with [REDACTED]: (text, how many distinct values were found)."""
    count = 0
    for value in sorted(values, key=len, reverse=True):
        if value in text:
            text = text.replace(value, "[REDACTED]")
            count += 1
    return text, count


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
        values |= credential_values(source, file.suffix.lower())
    return mask_values(markdown, values)
