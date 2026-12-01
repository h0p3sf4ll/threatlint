"""The closed list of SCM adapters, in catalog order. Plugins cannot add one: an adapter receives Git credentials.

An unknown or misspelled id or SCM Tool finds nothing; it is never routed to a default adapter.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from types import MappingProxyType

from threatlint.scm import azure_devops, bitbucket, github, gitlab
from threatlint.scm.spec import ScmSpec


class UnknownScm(LookupError):
    """An scm id that no adapter owns."""


def _index(specs: Iterable[ScmSpec]) -> tuple[Mapping[str, ScmSpec], Mapping[str, ScmSpec]]:
    """(id -> spec, alias -> spec); raises ValueError naming a duplicate id or alias."""
    by_id: dict[str, ScmSpec] = {}
    by_alias: dict[str, ScmSpec] = {}
    for spec in specs:
        if spec.id in by_id:
            raise ValueError(f"Duplicate SCM id: {spec.id}")
        by_id[spec.id] = spec
        for alias in spec.aliases:
            if alias in by_alias:
                raise ValueError(
                    f"Duplicate SCM Tool alias {alias!r}: {by_alias[alias].id} and {spec.id}"
                )
            by_alias[alias] = spec
    return MappingProxyType(by_id), MappingProxyType(by_alias)


# Catalog order: src/threatlint/data/integrations.json sourceProviders.
SCMS, _TOOLS = _index(
    (github.SPEC, azure_devops.SPEC, bitbucket.CLOUD, bitbucket.SERVER, gitlab.SPEC)
)


def find(scm_id: object) -> ScmSpec | None:
    """The adapter for an scm id, or None for anything else (no case folding, no trimming)."""
    return SCMS.get(scm_id) if isinstance(scm_id, str) else None


def spec_for(scm_id: object) -> ScmSpec:
    spec = find(scm_id)
    if spec is None:
        raise UnknownScm(f"Unknown SCM: {str(scm_id)[:80]}")
    return spec


def for_tool(tool: object) -> ScmSpec | None:
    """The adapter a ServiceNow SCM Tool value names (case and surrounding space ignored), or None."""
    return _TOOLS.get(tool.strip().lower()) if isinstance(tool, str) else None
