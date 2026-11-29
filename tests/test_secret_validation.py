"""Feature: Credential-egress safety rails for secret validators.

A secret validator sends a candidate credential to a provider to learn whether it is live. These
scenarios pin where that credential may go (one declared HTTPS host), how it may be sent (three
methods, no redirects, a capped answer), and that its value never appears in anything the module
prints, returns, or raises.

Nothing here opens a socket. Most scenarios replace the urllib opener with a fake that records what
it is asked to send; the redirect scenarios keep urllib's real opener and replace only its
transport, so the real redirect machinery is what gets exercised.
"""

import dataclasses
import email.message
import http.client
import io
import json
import re
import socket
import ssl
import urllib.error
import urllib.request
import urllib.response

import pytest

from threatlint import integrations
from threatlint import tls
from threatlint.integrations import secret_validation
from threatlint.integrations.secret_validation import base
from threatlint.integrations.secret_validation.base import (
    INVALID,
    MAX_RESPONSE,
    STATUSES,
    TIMEOUT_S,
    UNVERIFIED,
    USER_AGENT,
    VALID,
    Candidate,
    HostNotAllowed,
    LockedHTTP,
    Response,
    Result,
    SecretValidator,
    fingerprint,
    mask,
)

ELLIPSIS = "…"
SECRET = "toy_A1b2C3d4E5f6G7h8J9k0L1m2N3p4Q5r6"
SECRET_MASK = f"toy_{ELLIPSIS}Q5r6 (36 chars)"
ALLOWED_HOST = "api.example.test"
ALLOWED_URL = f"https://{ALLOWED_HOST}/v1/whoami"
ELSEWHERE = "https://evil.test/collect"
AUTH = {"Authorization": f"Bearer {SECRET}"}


# -- Fakes -------------------------------------------------------------------------------------


class FakeResponse:
    """What urllib hands back for a 2xx answer, reduced to the parts LockedHTTP reads."""

    def __init__(self, status=200, headers=None, body=b"{}"):
        self.status = status
        self.headers = headers or {}
        self.read_sizes = []
        self._body = io.BytesIO(body)

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False

    def read(self, size=-1):
        self.read_sizes.append(size)
        return self._body.read(size)


class RecordingBody(io.BytesIO):
    """The body of an error answer, noting how much each read asks for."""

    def __init__(self, body=b""):
        super().__init__(body)
        self.read_sizes = []

    def read(self, size=-1):
        self.read_sizes.append(size)
        return super().read(size)


class FakeOpener:
    """Stands in for the urllib opener: records every request and never touches the network."""

    def __init__(self):
        self.requests = []
        self.timeouts = []
        self.built_with = ()
        self.outcome = FakeResponse()

    def open(self, request, timeout=None):
        self.requests.append(request)
        self.timeouts.append(timeout)
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome


class FakeTransport(urllib.request.BaseHandler):
    """Answers HTTPS requests from a script inside urllib's real opener, so no socket is opened."""

    # After urllib's ProxyHandler (100), so the route it picked is visible here; before the real
    # HTTPSHandler (500), because the first handler to answer wins.
    handler_order = 200

    def __init__(self, *answers):
        self.answers = list(answers)
        self.urls = []
        self.routes = []

    def https_open(self, request):
        self.urls.append(request.full_url)
        # `host` is where the connection would be opened: the provider, or a proxy in front of it.
        self.routes.append((request.type, request.host))
        status, headers = self.answers.pop(0)
        message = email.message.Message()
        for name, value in headers.items():
            message[name] = value
        response = urllib.response.addinfourl(io.BytesIO(b"{}"), message, request.full_url, status)
        response.msg = "scripted"
        return response


class ToyValidator(SecretValidator):
    """The smallest validator the contract allows: one host, one pattern, one identity call."""

    name = "toy"
    label = "Toy"
    hosts = (ALLOWED_HOST,)
    patterns = (re.compile(r"toy_[A-Za-z0-9]{32}"),)

    def __init__(self, url=ALLOWED_URL, method="GET", failure=None):
        self.url = url
        self.method = method
        self.failure = failure
        self.checked = []
        self.clients = []

    def check(self, candidate, http):
        self.checked.append(candidate)
        self.clients.append(http)
        if self.failure is not None:
            raise self.failure
        headers = {"Authorization": f"Bearer {candidate.secret}"}
        return self.by_status(http.request(self.method, self.url, headers=headers))


@dataclasses.dataclass
class UnmaskedCandidate:
    """Candidate without its own __repr__: the broken fixture the leak check must catch."""

    validator: str
    secret: str
    line: int = 0


# -- Fixtures and helpers ----------------------------------------------------------------------


@pytest.fixture(autouse=True)
def socket_attempts(monkeypatch):
    """Fail any scenario that reaches for the network, even where the module swallows the error."""
    attempts = []

    def refuse(address, *args, **kwargs):
        attempts.append(address)
        raise OSError("sockets are off limits in these scenarios")

    monkeypatch.setattr(socket, "create_connection", refuse)
    yield attempts
    assert attempts == []


@pytest.fixture(autouse=True)
def validation_switched_on(monkeypatch):
    """The developer's own shell must not switch validation off for these scenarios."""
    monkeypatch.delenv("THREATLINT_SECRET_VALIDATION", raising=False)


@pytest.fixture(autouse=True)
def tls_context(monkeypatch):
    """A verifying context built in memory: no OS trust store, CA bundle file or proxy lookup."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    monkeypatch.setattr(tls, "ssl_context", lambda: context)
    monkeypatch.setattr(urllib.request, "getproxies", dict)
    return context


@pytest.fixture
def opener(monkeypatch):
    """The fake opener every LockedHTTP built during the scenario will use."""
    fake = FakeOpener()

    def build(*handlers):
        fake.built_with = handlers
        return fake

    monkeypatch.setattr(base.urllib.request, "build_opener", build)
    return fake


@pytest.fixture
def transport(monkeypatch):
    """urllib's real opener, exactly as LockedHTTP builds it, with only the transport replaced."""
    fake = FakeTransport()
    build_real_opener = urllib.request.build_opener

    def build(*handlers):
        real = build_real_opener(*handlers)
        real.add_handler(fake)
        return real

    monkeypatch.setattr(base.urllib.request, "build_opener", build)
    return fake


def a_candidate(secret=SECRET):
    return Candidate("toy", secret, line=7)


def exposes(text, secret=SECRET):
    """True when `text` carries the secret, or the middle of it that masking is meant to hide."""
    return secret in text or secret[4:-4] in text


def sent(opener, url=ALLOWED_URL, method="GET", **kwargs):
    """Send one request through the locked client and return what reached the opener."""
    LockedHTTP((ALLOWED_HOST,)).request(method, url, headers=AUTH, **kwargs)
    assert len(opener.requests) == 1
    return opener.requests[0]


def refused(opener, url=ALLOWED_URL, method="GET"):
    """Ask for `url` directly and through `validate`: both must refuse before the opener is used."""
    with pytest.raises(HostNotAllowed) as refusal:
        LockedHTTP((ALLOWED_HOST,)).request(method, url, headers=AUTH)
    result = ToyValidator(url=url, method=method).validate(a_candidate())
    assert result.status == UNVERIFIED
    # A result keeps its detail on one line, so runs of whitespace arrive collapsed.
    assert result.detail == re.sub(r"\s+", " ", f"blocked: {refusal.value}")
    assert opener.requests == []
    return result


def http_error(status, headers=None, body=b""):
    return urllib.error.HTTPError(ALLOWED_URL, status, "scripted", headers, RecordingBody(body))


def openssl_error(reason):
    """An ssl.SSLError as OpenSSL raises it: `reason` is a short code, or None when it has none."""
    error = ssl.SSLError(1, f"[SSL: {reason}] handshake carrying {SECRET} failed")
    error.reason = reason
    return error


# -- The request that is allowed ---------------------------------------------------------------


def test_given_the_declared_host_over_https_when_validated_then_the_credential_is_sent_once(opener):
    validator = ToyValidator()

    result = validator.validate(a_candidate())

    assert result == Result(VALID, "accepted (HTTP 200)")
    assert [request.full_url for request in opener.requests] == [ALLOWED_URL]
    request = opener.requests[0]
    assert request.get_method() == "GET"
    assert request.get_header("Authorization") == f"Bearer {SECRET}"
    assert request.get_header("User-agent") == USER_AGENT == "threatlint-secret-validation"
    assert validator.clients[0].hosts == frozenset({ALLOWED_HOST})


def test_given_any_request_when_sent_then_it_carries_the_short_timeout(opener):
    sent(opener)

    assert opener.timeouts == [TIMEOUT_S]
    assert TIMEOUT_S == 15


@pytest.mark.parametrize(
    "url",
    [
        "https://API.Example.Test/v1/whoami",
        "HTTPS://api.example.test/v1/whoami",
        "https://api.example.test",
    ],
    ids=["upper-case-host", "upper-case-scheme", "no-path"],
)
def test_given_the_declared_host_in_another_spelling_when_requested_then_it_is_sent(opener, url):
    assert sent(opener, url).full_url == url


def test_given_hosts_declared_in_upper_case_when_requested_in_lower_case_then_it_is_sent(opener):
    LockedHTTP(("API.EXAMPLE.TEST",)).request("GET", ALLOWED_URL)

    assert [request.full_url for request in opener.requests] == [ALLOWED_URL]


def test_given_the_client_when_built_then_https_uses_threatlints_verifying_tls_context(
    opener, tls_context
):
    LockedHTTP((ALLOWED_HOST,))

    https = [h for h in opener.built_with if isinstance(h, urllib.request.HTTPSHandler)]
    assert len(https) == 1
    # `_context` is urllib's own attribute name (stable from 3.12 to 3.14); there is no public one.
    assert https[0]._context is tls_context


def test_given_a_validator_that_sends_no_headers_when_requested_then_only_the_tool_is_named(opener):
    LockedHTTP((ALLOWED_HOST,)).request("GET", ALLOWED_URL)

    assert opener.requests[0].header_items() == [("User-agent", USER_AGENT)]


@pytest.mark.parametrize("name", ["User-Agent", "user-agent"])
def test_given_a_validators_own_user_agent_when_requested_then_it_replaces_the_default(
    opener, name
):
    # Some providers require their own client string, so the validator's headers win the merge.
    LockedHTTP((ALLOWED_HOST,)).request("GET", ALLOWED_URL, headers={name: "toy-client/1.0"})

    assert opener.requests[0].header_items() == [("User-agent", "toy-client/1.0")]


@pytest.mark.parametrize(
    ("proxies", "route"),
    [
        ({}, ("https", ALLOWED_HOST)),
        ({"http": "http://proxy.test:3128"}, ("https", ALLOWED_HOST)),
        ({"https": "http://proxy.test:3128"}, ("https", "proxy.test:3128")),
    ],
    ids=["no-proxy", "http-proxy-only", "https-proxy"],
)
def test_given_the_machines_proxy_settings_when_requested_then_today_only_an_https_proxy_is_used(
    transport, monkeypatch, proxies, route
):
    # Pins the route out: LockedHTTP keeps urllib's default proxy handling, so an HTTPS proxy from
    # the environment carries the call as a tunnel (the request stays "https", so TLS still ends
    # at the provider). Dropping that breaks proxied networks; handing the proxy a plain request
    # would show it the credential. Either change must be a decision, not a side effect.
    monkeypatch.setattr(urllib.request, "getproxies", lambda: proxies)
    monkeypatch.setattr(urllib.request, "proxy_bypass", lambda host: False)
    transport.answers = [(200, {})]

    response = LockedHTTP((ALLOWED_HOST,)).request("GET", ALLOWED_URL, headers=AUTH)

    assert response.status == 200
    assert transport.urls == [ALLOWED_URL]
    assert transport.routes == [route]


# -- Host allow-list ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "named_host"),
    [
        ("https://api.example.test.evil.test/v1/whoami", "api.example.test.evil.test"),
        ("https://evilapi.example.test/v1/whoami", "evilapi.example.test"),
        ("https://v2.api.example.test/v1/whoami", "v2.api.example.test"),
        ("https://example.test/v1/whoami", "example.test"),
        ("https://api.example.test./v1/whoami", "api.example.test."),
        ("https://api.example.test%2eevil.test/v1/whoami", "api.example.test%2eevil.test"),
        ("https://evil.test/api.example.test/v1/whoami", "evil.test"),
        ("https://evil.test/?next=https://api.example.test/", "evil.test"),
        ("https://evil.test/#@api.example.test/", "evil.test"),
        ("https://api.example.test@evil.test/v1/whoami", "evil.test"),
        ("https://api.example.test\\@evil.test/v1/whoami", "evil.test"),
        ("https://localhost/v1/whoami", "localhost"),
        ("https://127.0.0.1/v1/whoami", "127.0.0.1"),
        ("https://[::1]/v1/whoami", "::1"),
    ],
    ids=[
        "allowed-host-as-prefix",
        "allowed-host-as-suffix",
        "subdomain",
        "parent-domain",
        "trailing-dot",
        "percent-encoded-dot",
        "allowed-host-in-path",
        "allowed-host-in-query",
        "allowed-host-in-fragment",
        "allowed-host-as-userinfo",
        "backslash-before-at",
        "localhost",
        "loopback-ipv4",
        "loopback-ipv6",
    ],
)
def test_given_a_host_that_is_not_exactly_the_declared_one_when_requested_then_it_is_refused(
    opener, url, named_host
):
    result = refused(opener, url)

    assert result.detail == f"blocked: '{named_host}' is not one of this validator's hosts"


@pytest.mark.parametrize(
    "url",
    [
        "https://user@api.example.test/v1/whoami",
        "https://user:password@api.example.test/v1/whoami",
        "https://:password@api.example.test/v1/whoami",
        f"https://{SECRET}@api.example.test/v1/whoami",
        "https://evil.test\\@api.example.test/v1/whoami",
    ],
    ids=["user", "user-and-password", "password-only", "secret-as-user", "host-as-user"],
)
def test_given_a_url_with_userinfo_when_requested_then_it_is_refused_even_for_the_declared_host(
    opener, url
):
    result = refused(opener, url)

    assert not exposes(result.detail)


@pytest.mark.parametrize(
    "url",
    ["https://@api.example.test/v1/whoami", "https://:@api.example.test/v1/whoami"],
    ids=["empty-user", "empty-user-and-password"],
)
def test_given_empty_userinfo_when_requested_then_it_is_refused(opener, url):
    # Any "@" in the authority is refused, even with nothing before it: urllib would otherwise
    # be handed a host name that begins with "@".
    result = refused(opener, url)

    assert result.detail == "blocked: a URL with user information is not allowed for validation"


def test_given_the_declared_host_on_its_default_port_when_requested_then_it_is_sent(opener):
    assert sent(opener, f"https://{ALLOWED_HOST}:443/v1/whoami").host == f"{ALLOWED_HOST}:443"


@pytest.mark.parametrize("port", ["8443", "80", "0", "65535"])
def test_given_the_declared_host_on_another_port_when_requested_then_it_is_refused(opener, port):
    # A declared host means its HTTPS port. Another service on the same machine is another host.
    result = refused(opener, f"https://{ALLOWED_HOST}:{port}/v1/whoami")

    assert result.detail == f"blocked: '{ALLOWED_HOST}:{port}' is not one of this validator's hosts"


def test_given_a_validator_that_declares_a_port_when_requested_then_only_that_port_is_reached(
    opener,
):
    client = LockedHTTP((f"{ALLOWED_HOST}:8443",))

    client.request("GET", f"https://{ALLOWED_HOST}:8443/v1/whoami")

    assert [request.host for request in opener.requests] == [f"{ALLOWED_HOST}:8443"]
    for elsewhere in (ALLOWED_URL, f"https://{ALLOWED_HOST}:443/v1", f"https://{ALLOWED_HOST}:9443/v1"):
        with pytest.raises(HostNotAllowed):
            client.request("GET", elsewhere)
    assert len(opener.requests) == 1


def test_given_a_host_declared_with_its_default_port_when_requested_then_both_spellings_reach_it(
    opener,
):
    client = LockedHTTP((f"{ALLOWED_HOST}:443",))

    client.request("GET", ALLOWED_URL)
    client.request("GET", f"https://{ALLOWED_HOST}:443/v1/whoami")

    assert len(opener.requests) == 2


@pytest.mark.parametrize(
    "url",
    [
        "https://api.example.test:%40evil.test:443/v1/whoami",
        "https://api.example.test:https/v1/whoami",
        "https://api.example.test:99999/v1/whoami",
        "https://api.example.test:-1/v1/whoami",
    ],
    ids=["port-hides-another-host", "port-name", "port-out-of-range", "negative-port"],
)
def test_given_a_port_that_is_not_a_port_number_when_requested_then_it_is_refused(opener, url):
    # The check reads the parsed host while urllib re-parses and unquotes the raw authority; a
    # port part that is not a number is where the two could disagree, so it never gets that far.
    result = refused(opener, url)

    assert result.detail == "blocked: the URL has an invalid port"


def test_given_a_validator_that_declares_no_hosts_when_validated_then_nothing_runs(opener):
    validator = ToyValidator()
    validator.hosts = ()

    result = validator.validate(a_candidate())

    assert result == Result(UNVERIFIED, "Toy validator declares no hosts")
    assert validator.checked == []
    assert opener.built_with == ()
    assert opener.requests == []


def test_given_a_validator_that_declares_nothing_when_used_then_it_finds_and_sends_nothing(opener):
    # The class defaults must fail closed: no patterns to match and no host to contact.
    class Bare(SecretValidator):
        name = "bare"
        label = "Bare"

        def check(self, candidate, http):
            return self.by_status(http.request("GET", ALLOWED_URL))

    assert Bare().find(f"key={SECRET}") == []
    assert Bare().validate(a_candidate()) == Result(UNVERIFIED, "Bare validator declares no hosts")
    assert opener.built_with == ()
    assert opener.requests == []


# -- Scheme rule -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "scheme",
    ["http", "ftp", "file", "ws", "wss", "gopher"],
)
def test_given_a_scheme_other_than_https_when_requested_then_it_is_refused(opener, scheme):
    result = refused(opener, f"{scheme}://{ALLOWED_HOST}/v1/whoami")

    assert result.detail == "blocked: only https URLs are allowed for validation"


@pytest.mark.parametrize(
    "url",
    [f"{ALLOWED_HOST}/v1/whoami", f"//{ALLOWED_HOST}/v1/whoami", f"https:{ALLOWED_HOST}/v1", ""],
    ids=["no-scheme", "scheme-relative", "no-authority", "empty"],
)
def test_given_a_url_that_is_not_absolute_https_when_requested_then_it_is_refused(opener, url):
    refused(opener, url)


# -- Method allow-list -------------------------------------------------------------------------


@pytest.mark.parametrize("method", ["GET", "POST", "HEAD"])
def test_given_a_read_only_method_when_requested_then_it_is_sent(opener, method):
    assert sent(opener, method=method).get_method() == method


def test_given_a_post_with_a_body_when_requested_then_the_body_is_sent_unchanged(opener):
    request = sent(opener, method="POST", data=b"grant=introspect")

    assert request.data == b"grant=introspect"


@pytest.mark.parametrize(
    "method",
    ["PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT", "get", "GET ", ""],
)
def test_given_any_other_method_when_requested_then_it_is_refused(opener, method):
    result = refused(opener, method=method)

    message = f"blocked: method {method} is not allowed for validation"
    # A result keeps its detail on one line, so the blank and padded methods arrive collapsed.
    assert result.detail == " ".join(message.split())


# -- Redirects ---------------------------------------------------------------------------------


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
@pytest.mark.parametrize("target", [ELSEWHERE, f"https://{ALLOWED_HOST}/v2/whoami"])
def test_given_the_provider_redirects_when_requested_then_the_redirect_is_not_followed(
    transport, status, target
):
    transport.answers = [(status, {"Location": target}), (200, {})]

    response = LockedHTTP((ALLOWED_HOST,)).request("GET", ALLOWED_URL, headers=AUTH)

    assert transport.urls == [ALLOWED_URL]
    assert response.status == status
    assert response.header("Location") == target


def test_given_the_provider_redirects_when_validated_then_the_credential_stays_unverified(
    transport,
):
    transport.answers = [(302, {"Location": ELSEWHERE}), (200, {})]

    result = ToyValidator().validate(a_candidate())

    assert result == Result(UNVERIFIED, "unexpected HTTP 302")
    assert transport.urls == [ALLOWED_URL]


def test_given_urllibs_stock_opener_when_the_provider_redirects_then_the_fake_sees_it_followed():
    # The control for the two scenarios above: without LockedHTTP's handler the same script is
    # followed to the second host, so "one URL seen" really does mean "redirect refused".
    scripted = FakeTransport((302, {"Location": ELSEWHERE}), (200, {}))

    urllib.request.build_opener(scripted).open(ALLOWED_URL)

    assert scripted.urls == [ALLOWED_URL, ELSEWHERE]


# -- Response handling -------------------------------------------------------------------------


def test_given_an_answer_larger_than_the_cap_when_read_then_only_the_cap_is_kept(opener):
    opener.outcome = FakeResponse(body=b"x" * (MAX_RESPONSE + 1))

    response = LockedHTTP((ALLOWED_HOST,)).request("GET", ALLOWED_URL)

    assert MAX_RESPONSE == 256 * 1024
    assert len(response.body) == MAX_RESPONSE
    assert opener.outcome.read_sizes == [MAX_RESPONSE]


def test_given_an_error_answer_larger_than_the_cap_when_read_then_only_the_cap_is_kept(opener):
    opener.outcome = http_error(500, body=b"x" * (MAX_RESPONSE + 1))

    response = LockedHTTP((ALLOWED_HOST,)).request("GET", ALLOWED_URL)

    assert response.status == 500
    assert len(response.body) == MAX_RESPONSE
    # The length alone would also pass if the whole body were read and then trimmed.
    assert opener.outcome.fp.read_sizes == [MAX_RESPONSE]


def test_given_an_answer_under_the_cap_when_read_then_it_is_kept_whole(opener):
    opener.outcome = FakeResponse(201, {"Content-Type": "application/json"}, b'{"login": "octo"}')

    response = LockedHTTP((ALLOWED_HOST,)).request("GET", ALLOWED_URL)

    assert response == Response(201, {"content-type": "application/json"}, b'{"login": "octo"}')
    assert response.json() == {"login": "octo"}


def test_given_an_http_error_status_when_requested_then_it_is_an_answer_not_an_exception(opener):
    opener.outcome = http_error(429, {"Retry-After": "30"}, b"slow down")

    response = LockedHTTP((ALLOWED_HOST,)).request("GET", ALLOWED_URL)

    assert response == Response(429, {"retry-after": "30"}, b"slow down")
    assert response.header("Retry-After") == "30"
    assert response.header("X-Missing") == ""


def test_given_an_http_error_without_headers_or_body_when_requested_then_the_answer_is_empty(
    opener,
):
    opener.outcome = urllib.error.HTTPError(ALLOWED_URL, 404, "scripted", None, None)

    response = LockedHTTP((ALLOWED_HOST,)).request("GET", ALLOWED_URL)

    assert response == Response(404, {}, b"")


@pytest.mark.parametrize("body", [b"not json", b"\xff\xfe", b""], ids=["text", "not-utf8", "empty"])
def test_given_a_body_that_is_not_json_when_parsed_then_it_is_none_rather_than_an_error(body):
    assert Response(200, {}, body).json() is None


@pytest.mark.parametrize(
    ("status", "verdict", "detail"),
    [
        (200, VALID, "accepted (HTTP 200)"),
        (401, INVALID, "rejected (HTTP 401)"),
        (403, UNVERIFIED, "unexpected HTTP 403"),
        (404, UNVERIFIED, "unexpected HTTP 404"),
        (429, UNVERIFIED, "rate limited (HTTP 429); retry later"),
        (500, UNVERIFIED, "unexpected HTTP 500"),
    ],
)
def test_given_a_provider_status_when_validated_then_only_200_and_401_are_evidence(
    opener, status, verdict, detail
):
    opener.outcome = FakeResponse(status) if status == 200 else http_error(status)

    assert ToyValidator().validate(a_candidate()) == Result(verdict, detail)


def test_given_a_validators_own_status_table_when_mapped_then_it_replaces_the_defaults():
    def verdict(status):
        response = Response(status, {}, b"")
        return SecretValidator.by_status(
            response, valid=(204,), invalid=(401, 403), identity={"user": "octo"}, valid_note="ok"
        )

    assert verdict(204) == Result(VALID, "ok", {"user": "octo"})
    assert verdict(403) == Result(INVALID, "rejected (HTTP 403)")
    assert verdict(200) == Result(UNVERIFIED, "unexpected HTTP 200")


# -- Failures become UNVERIFIED ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("failure", "detail"),
    [
        (ValueError(f"bad token {SECRET}"), "validator error: ValueError"),
        (KeyError(SECRET), "validator error: KeyError"),
        (RuntimeError(SECRET), "validator error: RuntimeError"),
        (json.JSONDecodeError(SECRET, SECRET, 0), "validator error: JSONDecodeError"),
        (http.client.InvalidURL(SECRET), "validator error: InvalidURL"),
        (AssertionError(SECRET), "validator error: AssertionError"),
    ],
    ids=lambda value: value if isinstance(value, str) else type(value).__name__,
)
def test_given_a_validator_bug_when_validated_then_the_result_names_only_the_exception_type(
    opener, failure, detail
):
    result = ToyValidator(failure=failure).validate(a_candidate())

    assert result == Result(UNVERIFIED, detail)
    assert not exposes(repr(result))
    assert opener.requests == []


@pytest.mark.parametrize(
    ("failure", "detail"),
    [
        (TimeoutError(SECRET), "network error: TimeoutError"),
        (ConnectionResetError(SECRET), "network error: ConnectionResetError"),
        (OSError(SECRET), "network error: OSError"),
        (ssl.SSLError(SECRET), "network error: SSLError"),
        (urllib.error.URLError(socket.gaierror(SECRET)), "network error: gaierror"),
        (urllib.error.URLError(TimeoutError(SECRET)), "network error: TimeoutError"),
        (
            urllib.error.URLError(ssl.SSLCertVerificationError(SECRET)),
            "network error: SSLCertVerificationError",
        ),
        # A reason given as text is reported by its type, never quoted.
        (urllib.error.URLError(f"no route for {SECRET}"), "network error: str"),
    ],
    ids=lambda value: value if isinstance(value, str) else repr(value).replace(SECRET, "..."),
)
def test_given_a_network_failure_when_validated_then_the_result_names_only_the_failure_type(
    opener, failure, detail
):
    opener.outcome = failure

    result = ToyValidator().validate(a_candidate())

    assert result == Result(UNVERIFIED, detail)
    assert not exposes(repr(result))
    assert len(opener.requests) == 1


@pytest.mark.parametrize(
    ("reason", "detail"),
    [("WRONG_VERSION_NUMBER", "network error: str"), (None, "network error: NoneType")],
    ids=["reason-code", "no-reason"],
)
def test_given_a_tls_failure_raised_by_openssl_when_validated_then_today_its_type_is_misnamed(
    opener, reason, detail
):
    # Pins a quirk: `validate` reads `.reason` to unwrap URLError, but an ssl.SSLError that
    # arrives unwrapped (while the answer is read) has a `reason` of its own, a code or None, so
    # the detail names that attribute's type. It should say "network error: SSLError".
    opener.outcome = openssl_error(reason)

    result = ToyValidator().validate(a_candidate())

    assert result == Result(UNVERIFIED, detail)
    assert not exposes(repr(result))


@pytest.mark.parametrize(
    ("failure", "detail"),
    [
        (ssl.SSLError(f"cannot load the CA bundle for {SECRET}"), "network error: SSLError"),
        (FileNotFoundError(SECRET), "network error: FileNotFoundError"),
        (RuntimeError(SECRET), "validator error: RuntimeError"),
    ],
    ids=["SSLError", "FileNotFoundError", "RuntimeError"],
)
def test_given_the_locked_client_cannot_be_built_when_validated_then_the_result_is_unverified(
    opener, monkeypatch, failure, detail
):
    def broken_context():
        raise failure

    monkeypatch.setattr(tls, "ssl_context", broken_context)
    validator = ToyValidator()

    result = validator.validate(a_candidate())

    assert result == Result(UNVERIFIED, detail)
    assert not exposes(repr(result))
    assert validator.checked == []
    assert opener.requests == []
    # The control: built outside `validate`, the same client lets the failure through.
    with pytest.raises(type(failure)):
        LockedHTTP((ALLOWED_HOST,))


def test_given_a_validator_without_a_check_when_validated_then_the_result_is_unverified(opener):
    class Unfinished(SecretValidator):
        name = "unfinished"
        label = "Unfinished"
        hosts = (ALLOWED_HOST,)

    result = Unfinished().validate(a_candidate())

    assert result == Result(UNVERIFIED, "validator error: NotImplementedError")
    assert opener.requests == []


def test_given_a_url_that_cannot_be_parsed_when_validated_then_nothing_is_sent(opener):
    # A full-width "#" normalises to a delimiter, so urlsplit rejects the authority outright.
    url = f"https://{ALLOWED_HOST}＃@evil.test/?token={SECRET}"

    result = ToyValidator(url=url).validate(a_candidate())

    assert result == Result(UNVERIFIED, "validator error: ValueError")
    assert opener.requests == []


def test_given_the_user_interrupts_when_validating_then_the_interrupt_is_not_swallowed(opener):
    validator = ToyValidator(failure=KeyboardInterrupt())

    with pytest.raises(KeyboardInterrupt):
        validator.validate(a_candidate())


@pytest.mark.parametrize("value", ["off", "OFF", " off ", "0", "false", "no", "disabled"])
def test_given_the_off_switch_when_validated_then_nothing_is_sent_and_the_result_is_unverified(
    opener, monkeypatch, value
):
    monkeypatch.setenv("THREATLINT_SECRET_VALIDATION", value)
    validator = ToyValidator()

    result = validator.validate(a_candidate())

    assert result == Result(UNVERIFIED, "validation is switched off (THREATLINT_SECRET_VALIDATION)")
    assert validator.checked == []
    assert opener.built_with == ()
    assert opener.requests == []


@pytest.mark.parametrize("value", ["on", "1", "true", "", "offline"])
def test_given_any_other_value_of_the_switch_when_validated_then_validation_runs(
    opener, monkeypatch, value
):
    # Only the documented spellings switch validation off; a typo must not look like "off".
    monkeypatch.setenv("THREATLINT_SECRET_VALIDATION", value)

    result = ToyValidator().validate(a_candidate())

    assert result.status == VALID
    assert len(opener.requests) == 1


# -- The value never appears in output ---------------------------------------------------------


def test_given_a_long_secret_when_masked_then_only_its_ends_and_length_remain():
    assert mask(SECRET) == SECRET_MASK
    assert not exposes(mask(SECRET))


def test_given_a_secret_of_exactly_24_characters_when_masked_then_its_ends_are_shown():
    assert mask("abcdefghijklmnopqrstuvwx") == f"abcd{ELLIPSIS}uvwx (24 chars)"


@pytest.mark.parametrize("length", [0, 1, 8, 23])
def test_given_a_secret_shorter_than_24_characters_when_masked_then_only_its_length_remains(length):
    secret = "abcdefghijklmnopqrstuvw"[:length]

    assert mask(secret) == f"{ELLIPSIS}({length} chars)"


@pytest.mark.parametrize(
    ("secret", "expected"),
    [
        ("", "sha256:e3b0c44298fc1c14"),
        (SECRET, "sha256:39705ce9cfa181e3"),
        ("pässwörd-€", "sha256:4f6ca3fba354c3d9"),
    ],
    ids=["empty", "ascii", "utf-8"],
)
def test_given_a_secret_when_fingerprinted_then_it_is_a_truncated_sha256_of_its_utf8_bytes(
    secret, expected
):
    assert fingerprint(secret) == expected


def test_given_two_different_secrets_when_fingerprinted_then_they_differ_and_show_no_value():
    assert fingerprint(SECRET) != fingerprint(SECRET + "x")
    assert not exposes(fingerprint(SECRET))


@pytest.mark.parametrize(
    "render",
    [
        repr,
        str,
        "{}".format,
        "{!r}".format,
        lambda candidate: repr([candidate]),
        lambda candidate: str(ValueError(candidate)),
        lambda candidate: repr({"candidate": candidate}),
    ],
    ids=["repr", "str", "format", "format-repr", "in-a-list", "in-an-exception", "in-a-dict"],
)
def test_given_a_candidate_when_printed_in_any_form_then_the_secret_is_masked(render):
    candidate = Candidate("toy", SECRET, line=7, extra={"paired": f"second-{SECRET}"})

    text = render(candidate)

    assert f"Candidate(validator='toy', secret='{SECRET_MASK}', line=7)" in text
    assert not exposes(text)


def test_given_a_short_candidate_when_printed_then_only_its_length_is_shown():
    printed = repr(Candidate("toy", "hunter2"))

    assert printed == f"Candidate(validator='toy', secret='{ELLIPSIS}(7 chars)', line=0)"


def test_given_a_candidate_without_masking_when_printed_then_the_leak_check_reports_it():
    # Proves `exposes` can fail: this is what Candidate would print without its own __repr__.
    assert exposes(repr(UnmaskedCandidate("toy", SECRET, 7)))


def test_given_a_secret_in_the_url_of_a_refused_host_when_blocked_then_only_the_host_is_named(
    opener,
):
    result = refused(opener, f"https://evil.test/v1/check?token={SECRET}")

    assert result.detail == "blocked: 'evil.test' is not one of this validator's hosts"


@pytest.mark.parametrize(
    ("url", "detail"),
    [
        (f"{ALLOWED_HOST}/v1/check?token={SECRET}", "blocked: only https URLs are allowed for validation"),
        (f"https:{ALLOWED_HOST}/v1/check?token={SECRET}", "blocked: the URL has no host"),
        (f"https:///v1/check?token={SECRET}", "blocked: the URL has no host"),
    ],
    ids=["no-scheme", "no-authority", "empty-authority"],
)
def test_given_a_secret_in_a_url_without_a_host_when_blocked_then_the_detail_never_quotes_the_url(
    opener, url, detail
):
    # A refusal names at most the host: the path and the query may carry the credential.
    result = refused(opener, url)

    assert result.detail == detail
    assert not exposes(result.detail)


def test_given_the_secret_as_a_host_name_when_blocked_then_the_detail_masks_it(opener):
    # The last rail: a refusal names the host, and host names are lower-cased, so the value must
    # be masked whatever its case.
    result = ToyValidator(url=f"https://{SECRET}.example.test/v1/whoami").validate(a_candidate())

    assert result.status == UNVERIFIED
    assert SECRET.lower() not in result.detail.lower()
    assert SECRET[4:-4].lower() not in result.detail.lower()
    assert "is not one of this validator's hosts" in result.detail
    assert opener.requests == []


# -- Result and Candidate shapes ---------------------------------------------------------------


def test_given_a_status_outside_the_three_verdicts_when_a_result_is_built_then_it_is_rejected():
    assert STATUSES == ("VALID", "INVALID", "UNVERIFIED")
    with pytest.raises(ValueError, match="status must be one of"):
        Result("LIVE")


@pytest.mark.parametrize(
    ("detail", "stored"),
    [
        ("line one\n\tline  two", "line one line two"),
        ("x" * 400, "x" * 300),
        (None, ""),
        (404, "404"),
    ],
    ids=["whitespace", "too-long", "none", "number"],
)
def test_given_a_detail_when_a_result_is_built_then_it_is_one_line_of_at_most_300_characters(
    detail, stored
):
    assert Result(UNVERIFIED, detail).detail == stored


def test_given_identity_fields_when_a_result_is_built_then_they_are_text_trimmed_and_non_empty():
    identity = {"user": "octo", "id": 7, "admin": False, "email": None, "team": ""}
    identity["k" * 50] = "v" * 200

    result = Result(VALID, "accepted", identity)

    assert result.identity == {
        "user": "octo",
        "id": "7",
        "admin": "False",
        "k" * 40: "v" * 120,
    }
    assert Result(VALID, "accepted", None).identity == {}


def test_given_text_with_credentials_when_searched_then_each_match_is_a_candidate_on_that_line():
    first = "toy_" + "a" * 32
    second = "toy_" + "b" * 32

    found = ToyValidator().find(f"key={first} other={second}", context="ignored", line=12)

    assert found == [Candidate("toy", first, 12), Candidate("toy", second, 12)]
    assert ToyValidator().find("nothing to see") == []


def test_given_a_pattern_with_a_group_when_searched_then_the_group_is_the_secret():
    validator = ToyValidator()
    validator.patterns = (re.compile(r"token=(\w+)"), re.compile(r"key:\w+"))

    found = validator.find("token=abc123 key:def456")

    assert [candidate.secret for candidate in found] == ["abc123", "key:def456"]


# -- Package surface ---------------------------------------------------------------------------


def test_given_the_package_when_imported_then_it_exports_the_contract_names_from_base():
    exported = {
        "INVALID",
        "KIND",
        "STATUSES",
        "UNVERIFIED",
        "VALID",
        "Candidate",
        "Result",
        "SecretValidator",
        "fingerprint",
        "mask",
    }

    assert set(secret_validation.__all__) == exported
    for name in exported:
        assert getattr(secret_validation, name) is getattr(base, name)


def test_given_a_validator_when_described_then_it_is_a_secret_validation_integration():
    described = ToyValidator().describe_integration()

    assert described["kind"] == base.KIND == "secret-validation"
    assert base.KIND in integrations.KINDS
    assert (described["name"], described["label"]) == ("toy", "Toy")
