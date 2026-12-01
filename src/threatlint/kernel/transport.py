"""HTTPS openers that keep the Authorization header from following a redirect to another origin.

urllib's redirect handler copies every request header, Authorization included, to the redirect target.
A request that carries a credential should go through an opener built here: no_redirect_opener, so a
3xx surfaces as an HTTPError for the caller to explain instead of resending the credential elsewhere,
or, for a download that a service may redirect to storage on another host,
same_origin_authorization_opener, which follows the redirect without Authorization. It removes only
Authorization; any other credential header (x-api-key, PRIVATE-TOKEN, Cookie) is copied as urllib
copies it, so such requests use no_redirect_opener.
servicenow_checkout.ado_folder_download uses both: its folder listing refuses a redirect, and a file
download follows one, carrying Authorization only within the same scheme and host.

Not every credential-carrying request in the package does. Known exceptions:

- github_app keeps its own handler, which raises GitHubAppError on a redirect, deliberately.
- detect_xshell.fleet follows a redirect only to the same https host, for custom GitLab instances.

Scripts that run standalone in CI cannot import this module, so each refuses redirects with a small
handler of its own: the packaged PR chat script's _chat_api (data/scripts, mirrored in .github/scripts),
ci/bitbucket_pr_comment.py, ci/gitlab_mr_comment.py and the pull-request comment step of
azure-pipelines/templates/threatlint-steps.yml.
"""

from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import ssl


# The 3xx statuses urllib's redirect handler acts on, so the ones a refused redirect raises as an HTTPError.
REDIRECT_STATUSES = (301, 302, 303, 307, 308)


def refused_redirect(exc: BaseException) -> int | None:
    """The status when exc is a urllib HTTPError for a redirect that was refused, otherwise None."""
    if isinstance(exc, urllib.error.HTTPError) and exc.code in REDIRECT_STATUSES:
        return exc.code
    return None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuses every redirect; urllib then raises the 3xx as an HTTPError."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener(
    redirect_handler: urllib.request.HTTPRedirectHandler, context: ssl.SSLContext | None
) -> urllib.request.OpenerDirector:
    """A new opener with this redirect handler and, given a context, HTTPS verified with it.

    Without a context the opener keeps urllib's default HTTPS handling. build_opener is looked up on
    every call, so tests that replace urllib.request.build_opener see each opener being built.
    """
    handlers: list[urllib.request.BaseHandler] = [redirect_handler]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers)


def no_redirect_opener(context: ssl.SSLContext | None = None) -> urllib.request.OpenerDirector:
    """A new opener that refuses redirects and, given a context, verifies HTTPS with it."""
    return _opener(NoRedirect(), context)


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
    return _opener(SameOriginAuthorization(), context)
