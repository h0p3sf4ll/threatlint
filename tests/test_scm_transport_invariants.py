"""Feature: the four SCM fix publishers keep their HTTP transport contracts exactly as they are.

Characterisation pins for Azure DevOps, GitHub, GitLab and Bitbucket `_request`: the exact message for
each failure, which failures carry an HTTP status, the 2 MiB cap, the shape each provider accepts,
Azure DevOps' single GET retry, Bitbucket's text mode and label, the request each one sends, and that
every opener refuses redirects with a handler instance. Every call goes through a fake
urllib.request.build_opener, so nothing reaches the network.
"""

from __future__ import annotations

import base64
import http.client
import json
import ssl
import urllib.error
import urllib.request

import pytest

from threatlint import avit_bitbucket_pr as bitbucket_pr
from threatlint import avit_github_pr as github_pr
from threatlint import avit_gitlab_mr as gitlab_mr
from threatlint import avit_pr as ado_pr
from threatlint.avit_report import ResolveError

TOKEN = "synthetic-scm-token-value"
LIMIT = 2 * 1024 * 1024
CONTEXT = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)


class _Response:
    def __init__(self, payload: bytes, reads: list):
        self._payload = payload
        self._reads = reads

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self, size=-1):
        self._reads.append(size)
        if isinstance(self._payload, BaseException):
            raise self._payload
        return self._payload if size < 0 else self._payload[:size]


class _Opener:
    """Answers each open() with the next outcome: bytes, or an exception raised by open or read."""

    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.requests: list[tuple[urllib.request.Request, float]] = []
        self.reads: list = []

    def open(self, request, timeout):
        self.requests.append((request, timeout))
        outcome = self.outcomes.pop(0) if len(self.outcomes) > 1 else self.outcomes[0]
        if isinstance(outcome, _ReadFailure):
            return _Response(outcome.error, self.reads)
        if isinstance(outcome, BaseException):
            raise outcome
        return _Response(outcome, self.reads)


class _ReadFailure:
    def __init__(self, error: BaseException):
        self.error = error


def _install(monkeypatch, module, outcomes) -> tuple[_Opener, list]:
    opener = _Opener(outcomes)
    built: list = []

    def build(*handlers):
        built.append(handlers)
        return opener

    monkeypatch.setattr(module.tls, "ssl_context", lambda: CONTEXT)
    monkeypatch.setattr(module.urllib.request, "build_opener", build)
    return opener, built


def _http_error(status: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(f"https://scm.example.test/{TOKEN}", status, TOKEN, {}, None)


ADO_URL = "https://dev.azure.com/contoso/Platform/_apis/git/repositories/api"
GITHUB_URL = "https://api.github.com/repos/contoso/api"
GITLAB_URL = "https://gitlab.example.test/api/v4/projects/7"
BITBUCKET_URL = "https://api.bitbucket.org/2.0/repositories/contoso/api"


def _call_ado(*, body=None, missing_ok=False):
    assert not missing_ok
    return ado_pr._request(ADO_URL, TOKEN, "/pullrequests", body=body)


def _call_github(*, body=None, missing_ok=False):
    return github_pr._request(GITHUB_URL, TOKEN, "/pulls", body=body, missing_ok=missing_ok)


def _call_gitlab(*, body=None, missing_ok=False):
    return gitlab_mr._request(
        GITLAB_URL + "/merge_requests", "Bearer " + TOKEN, body=body, missing_ok=missing_ok
    )


def _call_bitbucket(*, body=None, missing_ok=False):
    return bitbucket_pr._request(
        BITBUCKET_URL + "/pullrequests", "Bearer " + TOKEN, body=body, missing_ok=missing_ok
    )


# provider: (module, call, HTTP message, connectivity, oversized, unreadable, accepts list, has status)
PROVIDERS = {
    "ado": (
        ado_pr,
        _call_ado,
        "Azure DevOps PR operation failed (HTTP {status}); check the Azure DevOps connection's Code write and PR permissions",
        "Azure DevOps PR operation failed; check connectivity and the Azure DevOps connection's access",
        "Azure DevOps returned an oversized response",
        "Azure DevOps returned an unreadable PR response",
        False,
        False,
    ),
    "github": (
        github_pr,
        _call_github,
        "GitHub PR operation failed (HTTP {status}); check repository Contents and Pull requests write permissions",
        "GitHub PR operation failed; check connectivity and the configured GitHub account",
        "GitHub returned an oversized response",
        "GitHub returned an unreadable PR response",
        True,
        False,
    ),
    "gitlab": (
        gitlab_mr,
        _call_gitlab,
        "GitLab merge request operation failed (HTTP {status}); check the token's api and "
        "write_repository scopes and Developer access to the project",
        "GitLab merge request operation failed; check connectivity and the saved GitLab token",
        "GitLab returned an oversized response",
        "GitLab returned an unreadable merge request response",
        True,
        True,
    ),
    "bitbucket": (
        bitbucket_pr,
        _call_bitbucket,
        "Bitbucket PR operation failed (HTTP {status}); check the token's repository write "
        "and pull request permissions",
        "Bitbucket PR operation failed; check connectivity and the saved Bitbucket token",
        "Bitbucket returned an oversized response",
        "Bitbucket returned an unreadable PR response",
        False,
        True,
    ),
}
NAMES = sorted(PROVIDERS)


def _assert_quiet(error: BaseException, *, translated: bool) -> None:
    """No cause; a translated error suppresses its context, a direct raise has none."""
    assert TOKEN not in str(error)
    assert error.__cause__ is None
    if translated:
        assert error.__suppress_context__ is True
    else:
        assert error.__context__ is None and error.__suppress_context__ is False


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("status", [302, 401, 404, 500])
def test_given_an_http_error_when_a_provider_requests_then_it_names_only_the_status(
    monkeypatch, name, status
):
    module, call, http_message, *_rest, has_status = PROVIDERS[name]
    _install(monkeypatch, module, [_http_error(status)])
    with pytest.raises(ResolveError) as caught:
        call()
    assert str(caught.value) == http_message.format(status=status)
    assert (getattr(caught.value, "status", None) == status) is has_status
    _assert_quiet(caught.value, translated=True)


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize(
    "failure",
    [
        urllib.error.URLError("refused " + TOKEN),
        TimeoutError("timed out"),
        ValueError("bad " + TOKEN),
    ],
    ids=["url-error", "timeout", "value-error"],
)
def test_given_open_fails_without_a_status_when_a_provider_requests_then_it_reports_connectivity(
    monkeypatch, name, failure
):
    module, call, _http, connectivity, *_rest = PROVIDERS[name]
    _install(monkeypatch, module, [failure])
    with pytest.raises(ResolveError) as caught:
        call(body={"draft": True})
    assert str(caught.value) == connectivity
    assert not hasattr(caught.value, "status")
    _assert_quiet(caught.value, translated=True)


@pytest.mark.parametrize("name", NAMES)
def test_given_invalid_json_when_a_provider_requests_then_it_reports_connectivity(
    monkeypatch, name
):
    module, call, _http, connectivity, *_rest = PROVIDERS[name]
    _install(monkeypatch, module, [b"not-json " + TOKEN.encode()])
    with pytest.raises(ResolveError) as caught:
        call()
    assert str(caught.value) == connectivity
    _assert_quiet(caught.value, translated=True)


@pytest.mark.parametrize("name", NAMES)
def test_given_a_body_one_byte_over_two_mib_when_a_provider_reads_it_then_it_is_oversized(
    monkeypatch, name
):
    module, call, _http, _conn, oversized, *_rest = PROVIDERS[name]
    opener, _ = _install(monkeypatch, module, [b" " * (LIMIT + 1)])
    with pytest.raises(ResolveError) as caught:
        call()
    assert str(caught.value) == oversized
    assert opener.reads == [LIMIT + 1]
    _assert_quiet(caught.value, translated=False)


@pytest.mark.parametrize("name", NAMES)
def test_given_a_body_of_exactly_two_mib_when_a_provider_reads_it_then_it_is_parsed(
    monkeypatch, name
):
    module, call, *_rest = PROVIDERS[name]
    payload = b'{"ok": 1}'
    _install(monkeypatch, module, [payload + b" " * (LIMIT - len(payload))])
    assert call() == {"ok": 1}


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("payload", [b"null", b"7", b'"text"'], ids=["null", "number", "string"])
def test_given_json_that_is_not_an_object_when_a_provider_requests_then_it_is_unreadable(
    monkeypatch, name, payload
):
    module, call, _http, _conn, _over, unreadable, *_rest = PROVIDERS[name]
    _install(monkeypatch, module, [payload])
    with pytest.raises(ResolveError) as caught:
        call()
    assert str(caught.value) == unreadable
    _assert_quiet(caught.value, translated=False)


@pytest.mark.parametrize("name", NAMES)
def test_given_a_json_list_when_a_provider_requests_then_only_github_and_gitlab_accept_it(
    monkeypatch, name
):
    module, call, _http, _conn, _over, unreadable, accepts_list, _status = PROVIDERS[name]
    _install(monkeypatch, module, [b'[{"id": 1}]'])
    if accepts_list:
        assert call() == [{"id": 1}]
    else:
        with pytest.raises(ResolveError) as caught:
            call()
        assert str(caught.value) == unreadable


@pytest.mark.parametrize("name", ["github", "gitlab", "bitbucket"])
def test_given_missing_ok_when_a_get_or_a_post_meets_404_then_only_the_get_returns_none(
    monkeypatch, name
):
    module, call, http_message, *_rest = PROVIDERS[name]
    _install(monkeypatch, module, [_http_error(404)])
    assert call(missing_ok=True) is None
    with pytest.raises(ResolveError) as caught:
        call(body={"draft": True}, missing_ok=True)
    assert str(caught.value) == http_message.format(status=404)
    with pytest.raises(ResolveError):
        call()


@pytest.mark.parametrize("name", ["github", "gitlab", "bitbucket"])
def test_given_missing_ok_when_a_get_meets_another_status_then_it_still_raises(monkeypatch, name):
    module, call, http_message, *_rest = PROVIDERS[name]
    _install(monkeypatch, module, [_http_error(410)])
    with pytest.raises(ResolveError) as caught:
        call(missing_ok=True)
    assert str(caught.value) == http_message.format(status=410)


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize(
    "failure",
    [
        ConnectionResetError("reset"),
        http.client.RemoteDisconnected("gone"),
        http.client.IncompleteRead(b"partial"),
    ],
    ids=["reset", "remote-disconnected", "incomplete-read"],
)
def test_given_the_read_fails_with_a_socket_error_when_a_provider_requests_then_it_escapes_raw(
    monkeypatch, name, failure
):
    module, call, *_rest = PROVIDERS[name]
    opener, _ = _install(monkeypatch, module, [_ReadFailure(failure)])
    with pytest.raises(type(failure)):
        call()
    assert len(opener.requests) == 1


@pytest.mark.parametrize("name", NAMES)
def test_given_open_raises_invalid_url_when_a_provider_requests_then_it_escapes_raw(
    monkeypatch, name
):
    module, call, *_rest = PROVIDERS[name]
    _install(monkeypatch, module, [http.client.InvalidURL("bad url")])
    with pytest.raises(http.client.InvalidURL):
        call()


@pytest.mark.parametrize("name", NAMES)
def test_given_any_provider_when_it_builds_an_opener_then_it_passes_a_no_redirect_instance_and_the_tls_context(
    monkeypatch, name
):
    module, call, *_rest = PROVIDERS[name]
    _, built = _install(monkeypatch, module, [b"{}"])
    call()
    assert len(built) == 1
    handlers = built[0]
    assert len(handlers) == 2
    assert isinstance(handlers[0], module._NoRedirect)
    assert isinstance(handlers[1], urllib.request.HTTPSHandler)
    assert handlers[1]._context is CONTEXT
    assert (
        handlers[0].redirect_request(None, None, 302, "Found", {}, "https://elsewhere.test") is None
    )


@pytest.mark.parametrize("name", NAMES)
def test_given_two_requests_when_a_provider_sends_them_then_each_builds_its_own_opener(
    monkeypatch, name
):
    module, call, *_rest = PROVIDERS[name]
    _, built = _install(monkeypatch, module, [b"{}"])
    call()
    call()
    assert len(built) == 2


def test_given_an_ado_request_when_it_is_sent_then_it_carries_basic_auth_api_version_and_timeout(
    monkeypatch,
):
    opener, _ = _install(monkeypatch, ado_pr, [b'{"value": []}'])
    # The header comes from ado_login.authorization(); _request sends it verbatim.
    basic = "Basic " + base64.b64encode(f":{TOKEN}".encode()).decode()
    ado_pr._request(ADO_URL, basic, "/refs", params={"filter": "heads/main"})
    ado_pr._request(ADO_URL, basic, "/refs", body={"a": 1}, method="PATCH")
    (get, get_timeout), (patch, patch_timeout) = opener.requests
    assert get.full_url == ADO_URL + "/refs?api-version=7.1&filter=heads%2Fmain"
    assert get.get_method() == "GET" and get.data is None
    assert patch.full_url == ADO_URL + "/refs?api-version=7.1"
    assert patch.get_method() == "PATCH" and json.loads(patch.data) == {"a": 1}
    for request in (get, patch):
        assert request.get_header("Authorization") == basic
        assert request.get_header("Accept") == "application/json"
        assert request.get_header("Content-type") == "application/json"
    assert get_timeout == patch_timeout == 45


def test_given_a_github_request_when_it_is_sent_then_it_carries_the_api_headers_and_query(
    monkeypatch,
):
    opener, _ = _install(monkeypatch, github_pr, [b"[]"])
    github_pr._request(GITHUB_URL, TOKEN, "/pulls", params={"state": "open", "head": "a:b"})
    request, timeout = opener.requests[0]
    assert request.full_url == GITHUB_URL + "/pulls?state=open&head=a%3Ab"
    assert request.get_method() == "GET"
    assert request.get_header("Authorization") == "Bearer " + TOKEN
    assert request.get_header("Accept") == "application/vnd.github+json"
    assert request.get_header("X-github-api-version") == "2022-11-28"
    assert request.get_header("User-agent") == "threatlint"
    assert timeout == 45


@pytest.mark.parametrize("module", [gitlab_mr, bitbucket_pr], ids=["gitlab", "bitbucket"])
def test_given_a_gitlab_or_bitbucket_request_when_it_is_sent_then_the_method_is_explicit(
    monkeypatch, module
):
    opener, _ = _install(monkeypatch, module, [b"{}"])
    module._request("https://scm.example.test/api/x", "Bearer " + TOKEN)
    module._request("https://scm.example.test/api/x", "Bearer " + TOKEN, body={"b": 2})
    (get, get_timeout), (post, post_timeout) = opener.requests
    assert get.method == "GET" and get.data is None
    assert post.method == "POST" and json.loads(post.data) == {"b": 2}
    for request in (get, post):
        assert request.full_url == "https://scm.example.test/api/x"
        assert request.get_header("Authorization") == "Bearer " + TOKEN
        assert request.get_header("Accept") == "application/json"
        assert request.get_header("Content-type") == "application/json"
        assert request.get_header("User-agent") == "threatlint"
    assert get_timeout == post_timeout == 45


@pytest.mark.parametrize(
    "failure",
    [urllib.error.URLError("dropped"), TimeoutError("timed out")],
    ids=["url-error", "timeout"],
)
def test_given_an_ado_get_whose_first_open_fails_when_requested_then_it_retries_exactly_once(
    monkeypatch, failure
):
    opener, _ = _install(monkeypatch, ado_pr, [failure, b'{"ok": true}'])
    assert ado_pr._request(ADO_URL, TOKEN) == {"ok": True}
    assert len(opener.requests) == 2

    opener, _ = _install(monkeypatch, ado_pr, [failure, failure, b"{}"])
    with pytest.raises(ResolveError) as caught:
        ado_pr._request(ADO_URL, TOKEN)
    assert str(caught.value) == PROVIDERS["ado"][3]
    assert len(opener.requests) == 2


def test_given_an_ado_get_whose_first_read_times_out_when_requested_then_it_retries(monkeypatch):
    opener, _ = _install(monkeypatch, ado_pr, [_ReadFailure(TimeoutError("read")), b"{}"])
    assert ado_pr._request(ADO_URL, TOKEN) == {}
    assert len(opener.requests) == 2


def test_given_an_ado_post_or_an_http_error_when_requested_then_it_is_never_retried(monkeypatch):
    opener, _ = _install(monkeypatch, ado_pr, [urllib.error.URLError("dropped"), b"{}"])
    with pytest.raises(ResolveError, match="check connectivity"):
        ado_pr._request(ADO_URL, TOKEN, body={"a": 1})
    assert len(opener.requests) == 1

    opener, _ = _install(monkeypatch, ado_pr, [_http_error(503), b"{}"])
    with pytest.raises(ResolveError, match=r"HTTP 503"):
        ado_pr._request(ADO_URL, TOKEN)
    assert len(opener.requests) == 1


@pytest.mark.parametrize("name", ["github", "gitlab", "bitbucket"])
def test_given_a_transient_failure_when_github_gitlab_or_bitbucket_request_then_none_retries(
    monkeypatch, name
):
    module, call, *_rest = PROVIDERS[name]
    opener, _ = _install(monkeypatch, module, [urllib.error.URLError("dropped"), b"{}"])
    with pytest.raises(ResolveError):
        call()
    assert len(opener.requests) == 1


def test_given_bitbucket_text_mode_when_a_body_arrives_then_it_returns_stripped_replaced_text(
    monkeypatch,
):
    _install(monkeypatch, bitbucket_pr, [b"  diff \xff --git\n\n"])
    assert (
        bitbucket_pr._request(BITBUCKET_URL + "/diff", "Bearer " + TOKEN, text=True)
        == "diff � --git"
    )
    _install(monkeypatch, bitbucket_pr, [b"[not json"])
    assert bitbucket_pr._request(BITBUCKET_URL, "Bearer " + TOKEN, text=True) == "[not json"


def test_given_bitbucket_text_mode_when_the_body_is_oversized_then_it_is_still_refused(
    monkeypatch,
):
    _install(monkeypatch, bitbucket_pr, [b"x" * (LIMIT + 1)])
    with pytest.raises(ResolveError) as caught:
        bitbucket_pr._request(BITBUCKET_URL, "Bearer " + TOKEN, text=True)
    assert str(caught.value) == "Bitbucket returned an oversized response"


@pytest.mark.parametrize(
    ("outcome", "expected"),
    [
        (
            _http_error(401),
            "Bitbucket Data Center PR operation failed (HTTP 401); check the token's "
            "repository write and pull request permissions",
        ),
        (
            urllib.error.URLError("x"),
            "Bitbucket Data Center PR operation failed; check "
            "connectivity and the saved Bitbucket token",
        ),
        (b"x" * (LIMIT + 1), "Bitbucket Data Center returned an oversized response"),
        (b"[]", "Bitbucket Data Center returned an unreadable PR response"),
    ],
    ids=["http", "connectivity", "oversized", "unreadable"],
)
def test_given_a_label_when_bitbucket_fails_then_every_message_names_the_label(
    monkeypatch, outcome, expected
):
    _install(monkeypatch, bitbucket_pr, [outcome])
    with pytest.raises(ResolveError) as caught:
        bitbucket_pr._request(
            "https://bitbucket.example.test/rest/api/1.0/projects/P/repos/r",
            "Bearer " + TOKEN,
            label="Bitbucket Data Center",
        )
    assert str(caught.value) == expected
