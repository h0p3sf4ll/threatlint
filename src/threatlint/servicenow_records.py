"""Pure ServiceNow field normalization and AVIT context classification."""

from __future__ import annotations

import re
from collections.abc import Callable

MAX_FIELD_CHARS = 4000
SKIPPED_FIELDS = frozenset(
    {"sys_tags", "sys_mod_count", "sys_domain", "sys_domain_path", "sys_class_name"}
)
REDACTED_SNIPPET = re.compile(
    r"\s*Code snippet redacted because it contained a secret\.?\s*$", re.I
)
WORK_NOTE_LINES = re.compile(r"^\s*Lines?:\s*([0-9][0-9, ]*)\s*$", re.M)
CONTEXT_FIELDS = {
    "scm_tool": ("SCM Tool", ("scmtool", "scm", "sourcecontrol", "scmprovider")),
    "organization": (
        "Organization Name",
        ("organizationname", "organisationname", "orgname", "organization", "scmorganization"),
    ),
    "project": ("Project Name", ("projectname", "scmproject", "project")),
    "repository": ("Repository", ("repository", "repositoryname", "reponame", "repo")),
    "branch": ("Project Branch", ("projectbranch", "branch", "branchname", "scmbranch")),
    "file_path": ("File Path", ("filepath", "sourcefile", "filename", "file", "location")),
    "finding_source": (
        "Security Finding Source",
        ("securityfindingsource", "findingsource", "securitysource"),
    ),
    "rule": ("Rule", ("rule", "ruleid", "rulename", "checkid", "policy", "vulnerability")),
    "line": ("Line Number", ("linenumber", "line", "startline")),
}


def field_value(raw, limit: int = MAX_FIELD_CHARS) -> str:
    if isinstance(raw, dict):
        value = raw.get("display_value") or raw.get("value") or ""
    else:
        value = raw if raw is not None else ""
    return str(value).strip()[:limit]


def flatten(
    record: dict, value_of: Callable = field_value, skipped=SKIPPED_FIELDS
) -> dict[str, str]:
    fields = {
        name: value_of(raw)
        for name, raw in record.items()
        if name not in skipped
        and not (
            name.startswith("sys_") and name not in ("sys_id", "sys_created_on", "sys_updated_on")
        )
    }
    # Indentation can be the only difference between two scanner occurrences
    # in the same file. Preserve it before attempting checkout correlation.
    raw = record.get("u_code_snippet")
    snippet = (raw.get("display_value") or raw.get("value")) if isinstance(raw, dict) else raw
    if "u_code_snippet" in fields and isinstance(snippet, str) and snippet.strip():
        fields["u_code_snippet"] = snippet.rstrip("\r\n")[:MAX_FIELD_CHARS]
    # The scanner replaces Secrets excerpts with a placeholder; it is not source text.
    if REDACTED_SNIPPET.match(fields.get("u_code_snippet", "")):
        fields.pop("u_code_snippet")
    return {name: value for name, value in fields.items() if value}


# What a writer compares between its first read of an AVIT and the read it repeats, under the record lock,
# just before closing it: a difference means another writer changed the record in between.
FRESHNESS_FIELDS = ("state", "substate", "sys_updated_on")


def is_closed_state(state: str, closed_value: str = "3") -> bool:
    """Whether a stored AVIT state, as its value or its display value, means closed."""
    text = str(state or "").strip()
    return text == str(closed_value) or text.lower().startswith("closed")


def record_changes(
    before: dict[str, str], after: dict[str, str], fields: tuple[str, ...] = FRESHNESS_FIELDS
) -> list[tuple[str, str, str]]:
    """(field, earlier value, current value) for each freshness field that differs between two reads."""
    return [
        (name, before.get(name, ""), after.get(name, ""))
        for name in fields
        if before.get(name, "") != after.get(name, "")
    ]


def in_code_security_view(item: dict) -> bool:
    """Prefer the evaluated view rule; fall back to the SCM fields only when unknown."""
    if item.get("in_view") is not None:
        return bool(item["in_view"])
    context = item.get("context", {})
    return bool(context.get("scm_tool") and context.get("repository"))


_SCA_SOURCE = re.compile(r"\bsca\b|supply\s*chain|dependenc|open\s*source", re.I)
# Semgrep Supply Chain rule IDs: ssc-<uuid>. They identify an SCA finding even when its source is blank.
_SCA_RULE = re.compile(r"ssc-[0-9a-f][0-9a-f-]*", re.I)


def supply_chain_rule(rule: str) -> bool:
    """A Semgrep Supply Chain (SCA) rule ID. SCA findings have no code rule, so they are never tuned."""
    return bool(_SCA_RULE.fullmatch(str(rule or "").strip()))


def supply_chain(source: str, rule: str = "") -> bool:
    """An SCA finding, by its recorded source or its Supply Chain rule ID."""
    return bool(_SCA_SOURCE.search(str(source or ""))) or supply_chain_rule(rule)


def finding_kind(item: dict) -> str:
    """The Semgrep product selected by the Security Finding Source (or a Supply Chain rule ID)."""
    context = item.get("context", {})
    source = context.get("finding_source", "").lower()
    if supply_chain(source, context.get("rule", "")):
        return "sca"
    if re.search(r"\bsecrets?\b", source):
        return "secrets"
    return "sast"


def normalized(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", re.sub(r"^u_", "", name.lower()))


def avit_context(
    fields: dict[str, str],
    labels: dict[str, str] | None = None,
    *,
    context_fields: dict = CONTEXT_FIELDS,
    normalize: Callable = normalized,
) -> dict[str, str]:
    """Resolve form labels first, then normalized custom and standard column names."""
    by_name = {normalize(name): value for name, value in fields.items()}
    context = {}
    for key, (label, names) in context_fields.items():
        element = (labels or {}).get(label.lower())
        value = fields.get(element, "") if element else ""
        if not value:
            value = next((by_name[name] for name in names if by_name.get(name)), "")
        if value:
            context[key] = value.strip()
    if not context.get("line"):
        lines = work_note_lines(fields.get("work_notes", ""))
        if lines:
            context["line"], context["lines"] = lines[0], ",".join(lines)
            context["line_source"] = "work_notes"
    return context


def work_note_lines(notes: str) -> list[str]:
    """Scanner line numbers from the newest "Lines: 34, 70, ..." work note (Secrets AVITs carry no line field)."""
    match = WORK_NOTE_LINES.search(notes or "")
    if not match:
        return []
    return list(dict.fromkeys(n for n in re.findall(r"\d+", match.group(1)) if int(n) > 0))
