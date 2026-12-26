"""Compact PR summaries and native, commit-bound GitHub suggestion payloads."""

from __future__ import annotations

import html
import re

from .normalize import sort_findings, redacted


# Control characters and every character Markdown may read as a line ending: a name can hold them.
_BREAKS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _cell(value, limit=240):
    return (
        html.escape(_BREAKS.sub(" ", redacted(value)))
        .replace("@", "@\u200b")
        .replace("|", "\\|")
        .replace("`", "ˋ")[:limit]
    )


def code_cell(value, limit=300):
    """Repository text as a code span in a table cell; a long text loses its middle, not its end."""
    # A code span shows entities as they are written, so nothing is HTML-escaped. Without a
    # backtick, a pipe or a line ending, the text cannot leave the span.
    text = _BREAKS.sub(" ", redacted(value)).replace("`", "ˋ").replace("|", "¦")
    if len(text) > limit:
        text = text[: limit // 2] + "…" + text[-(limit // 2) :]
    return f"`{text}`"


def build_comment(scan: dict, action_url: str = "") -> str:
    lines = [
        "<!-- threatlint:security-scanner -->",
        "## Security scanner",
        "",
        f"Revision: `{_cell(scan.get('binding', {}).get('commit', 'unknown'))}`. Coverage: **partial**; scanner matches require review.",
        "",
        "| Severity | Issue | Impact | Vulnerable code | Proposed fix |",
        "| --- | --- | --- | --- | --- |",
    ]
    for item in sort_findings(scan.get("findings", []))[:20]:
        lines.append(
            "| "
            + " | ".join(
                (
                    _cell(item["severity"]),
                    _cell(item["title"]),
                    _cell(item["impact"]),
                    _cell(f"{item['path']}:{item['line']} — {item['snippet']}"),
                    _cell(item["recommendation"]),
                )
            )
            + " |"
        )
    if not scan.get("findings"):
        lines.append(
            "| — | No findings in evaluated checks | Coverage is limited | — | Review engine and coverage details |"
        )
    lines += [
        "",
        "Engines: "
        + "; ".join(
            f"{_cell(engine['id'])}: {_cell(engine['status'])}"
            for engine in scan.get("engines", [])
        )
        + ".",
    ]
    if len(scan.get("findings", [])) > 20:
        lines.append(
            f"Showing 20 of {len(scan['findings'])} findings; the scan artifact contains the rest."
        )
    if re.fullmatch(
        r"https://[A-Za-z0-9.-]+/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/actions/workflows/appsec-auto-fix\.yml",
        action_url,
    ):
        lines += [
            "",
            f"[Apply fix and rescan — open the reviewed workflow]({action_url})",
            "Provide this exact revision in the workflow; a blank finding ID covers every eligible finding. Eligible edits open a draft PR; human review is required.",
        ]
    return "\n".join(lines)


def suggestion_payload(plan: dict, commit: str) -> dict:
    if (
        not re.fullmatch(r"[a-f0-9]{40,64}", commit)
        or plan.get("binding", {}).get("commit") != commit
    ):
        raise ValueError("Suggestion must match the reviewed commit")
    from .fixes import protected
    from .source_edits import RULES, valid_line_change

    before = plan.get("before", "")
    if (
        not valid_line_change(plan.get("ruleId"), before, plan.get("after", ""))
        or redacted(before) != before
    ):
        raise ValueError("Suggestion replacement must be the exact safe transformation")
    path = plan.get("path", "")
    if (
        protected(path)
        or not path.endswith(".py")
        or "\\" in path
        or path.startswith("/")
        or any(part in {"", ".", ".."} for part in path.split("/"))
    ):
        raise ValueError("Protected or invalid suggestion path")
    if type(plan.get("line")) is not int or plan["line"] < 1:
        raise ValueError("Suggestion requires an exact positive line number")
    return {
        "commit_id": commit,
        "path": path,
        "line": plan["line"],
        "side": "RIGHT",
        "body": RULES[plan["ruleId"]]
        + " Commit this native suggestion to trigger the PR scan again.\n\n```suggestion\n"
        + plan["after"]
        + "\n```",
    }
