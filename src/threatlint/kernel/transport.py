"""HTTPS openers that never send a credential on to another origin.

urllib's redirect handler copies every request header, Authorization included, to the redirect target.
A request that carries a credential should go through an opener built here: no_redirect_opener, so a
3xx surfaces as an HTTPError for the caller to explain instead of resending the credential elsewhere,
or, for a download that a service may redirect to storage on another host,
same_origin_authorization_opener, which follows the redirect without Authorization.

Not every credential-carrying request does. Known exceptions:

- servicenow_checkout.ado_folder_download still uses urllib's default redirect handling and resends
  Authorization to the redirect target. It is a defect, pinned as it is today in
  tests/test_credentialed_redirect_invariants.py, left until it is known whether Azure DevOps answers
  an Items API download with a redirect to another host.
- The packaged CI scripts cannot import this module; _chat_api keeps its own _NoRedirect handler.
- github_app keeps its own handler, which raises GitHubAppError on a redirect, deliberately.
- detect_xshell.fleet follows a redirect only to the same https host, for custom GitLab instances.
"""

from __future__ import annotations

import urllib.parse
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


def _origin(url: str) -> tuple[str, str]:
    parts = urllib.parse.urlsplit(url)
    return parts.scheme.lower(), parts.netloc.lower()


class SameOriginAuthorization(urllib.request.HTTPRedirectHandler):
    """Follows redirects as urllib does, but sends Authorization on only to the same scheme and host.

    For downloads that a service may redirect to storage elsewhere, where the new URL carries its own
    signature. Another scheme (an https to http downgrade included), host, port or userinfo is another
    origin, and the redirected request goes there without Authorization.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        follow = super().redirect_request(req, fp, code, msg, headers, newurl)
        if follow is not None and _origin(follow.full_url) != _origin(req.full_url):
            follow.remove_header("Authorization")
        return follow


def same_origin_authorization_opener(
    context: ssl.SSLContext | None = None,
) -> urllib.request.OpenerDirector:
    """A new opener that follows redirects without carrying Authorization to another origin."""
    handlers: list[urllib.request.BaseHandler] = [SameOriginAuthorization()]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers)
