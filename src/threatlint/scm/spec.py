"""The contract every SCM adapter fills in, proven for each one by tests/test_scm_conformance.py.

An adapter owns its hosts: git_host(organization) is a prefix of every clone_url its build_target returns, and
its credential returns ("", "") rather than borrow another adapter's credential. It looks up login modules
inside function bodies, at call time, so they stay lazy and test patches apply, and does no I/O at import.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ScmSpec:
    """One SCM provider as an AVIT checkout sees it."""

    id: str
    """The scm id a target carries, as in src/threatlint/data/integrations.json sourceProviders."""
    aliases: tuple[str, ...]
    """Lowercase ServiceNow SCM Tool values that name this provider."""
    canonical_tool: str
    """The alias build_target is called with to rebuild a target from its own fields."""
    build_target: Callable[..., dict[str, str]]
    """(tool, organization, project, repository, branch, *, error_type) -> target dict."""
    credential: Callable[..., tuple[str, str]]
    """(organization, *, run_tool) -> (Authorization header value, source); ("", "") when none applies."""
    git_host: Callable[[str], str]
    """(organization) -> the https:// URL prefix, ending in "/", that the Git header is scoped to."""
    auth_failure_hint: str
    """What a rejected clone tells the user to check."""
    login_hint: Callable[[str], str]
    """(organization) -> the threatlint command that sets up a credential."""
