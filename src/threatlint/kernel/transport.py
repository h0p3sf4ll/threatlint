"""HTTPS openers that never follow a redirect.

urllib's redirect handler copies every request header, Authorization included, to the redirect target.
Any request that carries a credential goes through an opener built here, so a 3xx surfaces as an
HTTPError for the caller to explain instead of resending the credential elsewhere.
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
