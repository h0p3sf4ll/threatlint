"""Drive threatlint.integrations through a fake module-level `request` seam. Mocked HTTP only.

Also `sealed_file`, which writes a saved-credentials file the way the Workbench saves one, so Python
readers are tested against the sealed shape both runtimes share.
"""

from __future__ import annotations

import json
import urllib.parse
from collections.abc import Sequence
from pathlib import Path

from threatlint.integrations import reviewable, verbs
from threatlint.integrations.common import IntegrationError
from threatlint.kernel import secret_box


def run(args) -> int:
    """Dispatch like the CLI: the parser stores the integration on the namespace."""
    args.integration = reviewable()[args.command]
    return verbs.cmd_integration(args)


class Fake:
    """Stands in for the module-level `request`; records every call and serves canned routes.

    `routes` maps (method, path-prefix) to a response or a callable; the longest matching prefix wins.
    """

    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def __call__(self, url, *, label, headers, method="GET", data=None, hints=None):
        parts = urllib.parse.urlsplit(url)
        self.calls.append(
            {
                "method": method,
                "path": parts.path,
                "query": dict(urllib.parse.parse_qsl(parts.query)),
                "data": data,
                "headers": headers,
                "url": url,
            }
        )
        for (route_method, prefix), response in sorted(
            self.routes.items(), key=lambda entry: -len(entry[0][1])
        ):
            if route_method == method and parts.path.startswith(prefix):
                return response(self.calls[-1]) if callable(response) else response
        raise AssertionError(f"unexpected {method} {url}")

    def writes(self):
        return [(call["method"], call["path"]) for call in self.calls if call["method"] != "GET"]


def http_error(status):
    error = IntegrationError(f"HTTP {status}")
    error.status = status
    return error


def sealed_file(
    path: Path,
    store: str,
    field: str,
    secret: str,
    context: Sequence[tuple[str, str]] = (),
    *,
    record_key: str = "",
) -> dict:
    """Write path as the Workbench saves it: the context fields, then encrypted<Field> sealed under
    the secrets.key beside it (created when missing), indent 2 and a final newline; returns the record."""
    record = secret_box.seal_into(
        dict(context),
        field,
        secret,
        store=store,
        record_key=record_key,
        context=context,
        directory=path.parent,
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return record
