"""The Workbench's source-control hand-off (THREATLINT_SCM_CREDENTIALS) for one test, as cli.main() takes it."""

from __future__ import annotations

import json

from threatlint.scm import handoff


def handed(monkeypatch, *rows: dict, raw: str | None = None) -> None:
    """Make rows (none: an empty hand-off) or a raw variable value the active hand-off until the test ends."""
    monkeypatch.setattr(handoff, "_rows", None)
    monkeypatch.setattr(handoff, "_invalid", False)
    value = raw if raw is not None else json.dumps({"version": 1, "connections": list(rows)})
    handoff.take({handoff.ENV: value})


def ado(organization: str, token: str, **extra) -> dict:
    return {
        "id": f"ado-{organization}",
        "provider": "azure-devops",
        "organization": organization,
        "token": token,
        **extra,
    }


def github(token: str, api_base: str = handoff.GITHUB_API, organization: str = "", **extra) -> dict:
    row = {
        "id": f"github-{api_base}-{organization}",
        "provider": "github",
        "apiBase": api_base,
        "token": token,
    }
    return {**row, **({"organization": organization} if organization else {}), **extra}
