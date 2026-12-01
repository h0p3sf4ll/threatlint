"""The closed list of SCM adapters, in catalog order. Plugins cannot add one: an adapter receives Git credentials.

An unknown or misspelled id or SCM Tool finds nothing: no adapter's credential, Git header host or fix-PR
publisher is ever chosen for it by default. The one default is for_hint, which hands out the GitHub adapter's
hint text (auth-failure, login and withheld hints) and never a credential.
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


def for_checkout(scm_id: object) -> ScmSpec | None:
    """The adapter whose credential and Git header host a checkout of this scm id uses, or None.

    dast gives scm 'git' to every https host that is not github.com (dast.repository_target), and a clone from a
    configured GitHub Enterprise Server host arrives that way. So 'git' takes the GitHub adapter: the credential
    is the configured GitHub host's, and its header stays scoped to that configured host (git_host), never to
    the host the clone URL names. Any other id is find(scm_id): an unknown id still finds nothing."""
    return find("github" if scm_id == "git" else scm_id)


def for_hint(scm_id: object) -> ScmSpec:
    """The adapter whose hint text a message for this scm id shows: its own, or the GitHub adapter's for any other
    value (dast's generic 'git' among them). Text only: read auth_failure_hint, login_hint and withheld_hint from
    it, never credential or git_host. Those come from for_checkout, which finds no adapter for an unknown id."""
    return find(scm_id) or SCMS["github"]


def get(scm_id: object) -> ScmSpec:
    """Raises UnknownScm for an id no adapter owns, whose message echoes at most 80 characters of the id; otherwise
    the adapter find(scm_id) returns. Unlike Mapping.get, it never returns None."""
    spec = find(scm_id)
    if spec is None:
        raise UnknownScm(f"Unknown SCM: {str(scm_id)[:80]}")
    return spec


def for_tool(tool: object) -> ScmSpec | None:
    """The adapter a ServiceNow SCM Tool value names (case and surrounding space ignored), or None."""
    return _TOOLS.get(tool.strip().lower()) if isinstance(tool, str) else None
