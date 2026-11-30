"""HTTPS openers that never follow a redirect.

urllib's redirect handler copies every request header, Authorization included, to the redirect target.
A request that carries a credential should go through an opener built here, so a 3xx surfaces as an
HTTPError for the caller to explain instead of resending the credential elsewhere.

Not every credential-carrying request does yet. Known exceptions:

- ado_login's validate (ado_login._urlopen) and sidekick.clients._http still use urllib's default
  redirect handling and resend Authorization to the redirect target. Both are defects, pinned as
  they are today in tests/test_credential_store_invariants.py.
- github_app keeps its own handler, which raises GitHubAppError on a redirect, deliberately.
- detect_xshell.fleet follows a redirect only to the same https host, for custom GitLab instances.
"""

from __future__ import annotations

import urllib.request
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import ssl


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuses every redirect; urllib then raises the 3xx as an HTTPError."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def no_redirect_opener(context: ssl.SSLContext | None = None) -> urllib.request.OpenerDirector:
    """A new opener that refuses redirects and, given a context, verifies HTTPS with it.

    Without a context the opener keeps urllib's default HTTPS handling. build_opener is looked up on
    every call, so tests that replace urllib.request.build_opener see each opener being built.
    """
    handlers: list[urllib.request.BaseHandler] = [NoRedirect()]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers)
