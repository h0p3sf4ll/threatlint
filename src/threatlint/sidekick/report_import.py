"""Pure workbook-table validation and normalization, separate from import storage."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence

from threatlint.sidekick.clients import SidekickError

ALIASES = {
    "repo": "repository",
    "org": "organization",
    "secrets": "open_secrets",
    "open_secrets": "open_secrets",
    "manager": "repo_manager",
    "repo_manager": "repo_manager",
}


# Characters of one stored name. The database keeps two copies of a repository, project and organization, as they
# are also its key, so a longer one is refused: cut, two of them could become the same row.
MAX_NAME = 500
MAX_METRIC = 999_999_999  # so that the totals of a report stay within what the database can add up


def normalize_header(header) -> str:
    return re.sub(r"[\s-]+", "_", str(header or "").strip().lower()).strip("_")


def import_columns(
    table: list[list], *, aliases: dict[str, str] = ALIASES, normalize: Callable = normalize_header
) -> list[str]:
    """Validate the workbook shape and map its human-readable headers to row fields."""
    if len(table) < 2:
        raise SidekickError("The workbook has a header but no rows")
    columns = [aliases.get(normalize(header), normalize(header)) for header in table[0]]
    if "repository" not in columns or "project" not in columns:
        raise SidekickError("The workbook needs repository and project columns")
    return columns


def import_rows(
    raw_rows: list[list], columns: list[str], default_org: str, metrics: Sequence[str]
) -> list[dict]:
    """Normalize ragged rows, skipping incomplete identities and retaining unknown metrics as None.
    SidekickError for a name over MAX_NAME characters."""
    rows = []
    for raw in raw_rows:
        record = {columns[i]: raw[i] for i in range(min(len(columns), len(raw)))}
        if not record.get("repository") or not record.get("project"):
            continue
        row = {
            "repository": str(record["repository"]),
            "project": str(record["project"]),
            "organization": str(record.get("organization") or default_org),
            "status": "complete",
            "repo_manager": str(record.get("repo_manager") or ""),
            "director": str(record.get("director") or ""),
        }
        for field, name in row.items():
            if len(name) > MAX_NAME:
                raise SidekickError(
                    f"The {field} {name[:40]!r}... in the workbook has more than {MAX_NAME} characters"
                )
        for metric in metrics:
            value = record.get(metric)
            try:
                count = int(float(value)) if value not in (None, "") else None
            except (TypeError, ValueError, OverflowError):
                count = None
            row[metric] = count if count is not None and abs(count) <= MAX_METRIC else None
        rows.append(row)
    if not rows:
        raise SidekickError("No rows with a repository and project")
    return rows
