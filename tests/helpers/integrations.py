"""Drive threatlint.integrations through a fake module-level `request` seam. Mocked HTTP only."""

from __future__ import annotations

import urllib.parse

from threatlint.integrations import reviewable, verbs
from threatlint.integrations.common import IntegrationError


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
