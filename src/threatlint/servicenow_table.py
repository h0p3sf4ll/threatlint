"""The ServiceNow identity check and the URLs that carry an identifier.

is_sys_id is the sys_id check. record_url, attachment_url and attachments_query put an identifier into a
URL path or an encoded query, and each refuses an identifier that is not a sys_id, or a table that is not
a plain table name, with ValueError before it returns anything, so no request can be made with it.

These modules go through the guard: avit_resolve, isst and sctask build their record and attachment
URLs with the builders and check identifiers with is_sys_id first, reporting their own messages (the
builders are the backstop for a call site that forgets); sidekick.clients checks with is_sys_id at its
two record-path call sites, ServiceNow.batch_patch and ServiceNow.user_by_id, and builds those paths
itself. Code elsewhere that requests ServiceNow is not covered by this module.

Builders never sanitise query values: ServiceNow encoded queries cannot be escaped, so every caller keeps
its own allowlist for the numbers and names it puts into a query. Collection queries stay with urlencode
at their call sites; record URLs keep the literal commas of sysparm_fields.
"""

from __future__ import annotations

import re
import urllib.parse

SYS_ID = re.compile(r"[0-9a-f]{32}")
TABLE_NAME = re.compile(r"[a-z][a-z0-9_]{1,79}")


def is_sys_id(value) -> bool:
    """True for 32 lower-case hex characters; a 32-digit JSON integer passes, as str() of it does."""
    return SYS_ID.fullmatch(str(value)) is not None


def _require(sys_id, *tables) -> None:
    if not is_sys_id(sys_id) or not all(TABLE_NAME.fullmatch(str(table)) for table in tables):
        raise ValueError("unexpected ServiceNow identifier")


def record_url(instance: str, table: str, sys_id, params: dict[str, str]) -> str:
    """One record's Table API URL; commas in parameter values stay literal."""
    _require(sys_id, table)
    return f"{instance}/api/now/table/{table}/{sys_id}?{urllib.parse.urlencode(params, safe=',')}"


def attachment_url(instance: str, attachment_id, *, file: bool = False) -> str:
    """One attachment's URL, or its content's URL with file=True."""
    _require(attachment_id)
    return f"{instance}/api/now/attachment/{attachment_id}" + ("/file" if file else "")


def attachments_query(table: str, sys_id, *conditions: str) -> str:
    """The encoded query for one record's attachments, each further condition after a '^'."""
    _require(sys_id, table)
    return "^".join((f"table_name={table}", f"table_sys_id={sys_id}", *conditions))
