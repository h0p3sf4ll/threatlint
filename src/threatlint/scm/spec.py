"""The contract every SCM adapter fills in, proven for each one by tests/test_scm_conformance.py.

An adapter owns its hosts: git_host(organization) is a prefix of every clone_url its build_target returns, and
its credential returns ("", "") rather than borrow another adapter's credential. It looks up login modules
inside function bodies, at call time, so they stay lazy and test patches apply, and does no I/O at import.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass


UNCONFIGURED_SERVER_NOTE = (
    "The AVIT named this server: check that it is yours before you save a token for it"
)
"""Follows a login_hint whose server is a <placeholder>: the ticket named a server the operator has not configured."""


def setup_instruction(spec: ScmSpec, command: str, qualifier: str) -> str:
    """'run `<command>` <qualifier>', followed by UNCONFIGURED_SERVER_NOTE when the command ends with the
    server_placeholder that spec declares; other angle brackets in a command add nothing. command is the
    login_hint of that spec, and qualifier the words that follow it, such as 'first' or 'with write access'.

    Every message that offers a login_hint is built here, so a placeholder never appears without the note."""
    placeholder = bool(spec.server_placeholder) and command.endswith(spec.server_placeholder)
    return f"run `{command}` {qualifier}" + (f". {UNCONFIGURED_SERVER_NOTE}" if placeholder else "")


def no_withheld_hint(organization: str = "") -> str:
    """The default withheld_hint: this provider withholds no environment credential from a target."""
    return ""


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
    """(organization, *, run_tool) -> (Authorization header value, source); ("", "") when no credential of this
    adapter's own applies, never another adapter's. servicenow.git_credential, its caller, turns only
    ado_login.AdoLoginError and github_repository.GitHubAppError into ServiceNowError; any other exception escapes
    the caller's error handling as its own type (the GitLab and Bitbucket login errors do today, pinned in
    tests/test_scm_dispatch_invariants.py). A new adapter catches its own login errors here."""
    git_host: Callable[[str], str]
    """(organization) -> the https:// URL prefix, ending in "/", that the Git header is scoped to. It is asked only
    after credential returned a header for the same organization. servicenow._git_auth_env, its caller,
    turns only github_repository.GitHubAppError into ServiceNowError; a new adapter catches its own errors here."""
    auth_failure_hint: str
    """What a rejected clone tells the user to check."""
    login_hint: Callable[[str], str]
    """(organization) -> the threatlint command that sets up a credential. The organization comes from a ticket,
    which is untrusted, so a self-hosted adapter names its server only when the operator configured that server;
    for any other it gives a <placeholder>, never the ticket's URL. Messages show it through setup_instruction."""
    withheld_hint: Callable[[str], str] = no_withheld_hint
    """(organization) -> why an environment credential is withheld from this target and how to give it one; ''
    when none is withheld. It never repeats the token or a URL taken from the target."""
    server_placeholder: str = ""
    """The <placeholder> a self-hosted adapter's login_hint ends with when it may not name the server; '' for an
    adapter whose login_hint never needs one. setup_instruction follows it with UNCONFIGURED_SERVER_NOTE."""
