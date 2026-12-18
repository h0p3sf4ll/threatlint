"""ServiceNow requests ride out a transient network failure, and say whether ServiceNow received the request when not.

Reproduces a Workbench write-back failure: after a completed TRUE POSITIVE review, `avit resolve` stopped with
"ServiceNow request failed: <urlopen error [Errno 60] Operation timed out>". macOS gave up on the TCP connection, so
ServiceNow never received the request, and resending it was safe.
"""

from __future__ import annotations

import errno
import http.client
import io
import socket
import ssl
import types
import urllib.error
from pathlib import Path

import pytest

from threatlint import servicenow as sn
from threatlint import tls

ROOT = Path(__file__).resolve().parents[1]

INSTANCE = "https://example.service-now.com"
URL = f"{INSTANCE}/api/now/table/{sn.AVIT_TABLE}?sysparm_limit=1"
SECRET = "synthetic-client-secret"
UNREACHABLE = (
    "Could not reach ServiceNow at example.service-now.com: the connection timed out (after 3 attempts). "
    "ServiceNow did not receive the request. Check the network or VPN connection, then retry."
)


class Response(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class CutOffResponse(Response):
    def read(self, *_args):
        raise http.client.IncompleteRead(b'{"res', 40)


def connect_timeout() -> urllib.error.URLError:
    """What urllib raises when macOS gives up on the TCP connection: Errno 60, ETIMEDOUT."""
    return urllib.error.URLError(OSError(errno.ETIMEDOUT, "Operation timed out"))


def http_error(code: int, headers: dict | None = None) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(URL, code, "Failure", headers or {}, io.BytesIO(b"{}"))


@pytest.fixture
def sleeps(monkeypatch):
    waited: list[float] = []
    monkeypatch.setattr(sn, "_sleep", waited.append)
    return waited


def serve(monkeypatch, *outcomes):
    """Each request takes the next outcome: an exception is raised, a Response is returned. Returns the methods used."""
    methods: list[str] = []
    queue = list(outcomes)

    def open_request(request, timeout):
        methods.append(request.get_method())
        outcome = queue.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(sn, "_OPENER", types.SimpleNamespace(open=open_request))
    return methods


def ok() -> Response:
    return Response(b'{"result": []}')


def request(method: str = "GET") -> dict:
    data = None if method in ("GET", "DELETE") else b"{}"
    return sn._request_json(URL, data=data, headers={}, method=method)


# ── Connection failures: ServiceNow never received the request ────────────────


@pytest.mark.parametrize("method", ["GET", "POST", "PATCH"])
def test_given_a_connection_that_times_out_once_when_requesting_then_the_retry_answers(
    monkeypatch, sleeps, capsys, method
):
    methods = serve(monkeypatch, connect_timeout(), ok())
    assert request(method) == {"result": []}
    assert methods == [method, method], "a request that never connected is resent, writes included"
    assert sleeps == [5]
    assert (
        "ServiceNow at example.service-now.com: the connection timed out; retrying in 5 s (attempt 2 of 3)"
        in capsys.readouterr().err
    )


def test_given_servicenow_unreachable_on_every_attempt_then_the_error_says_it_never_received_the_request(
    monkeypatch, sleeps
):
    methods = serve(monkeypatch, connect_timeout(), connect_timeout(), connect_timeout())
    with pytest.raises(sn.ServiceNowUnreachable) as error:
        request("PATCH")
    assert str(error.value) == UNREACHABLE
    assert error.value.received is False
    assert methods == ["PATCH"] * 3
    assert sleeps == [5, 15]


@pytest.mark.parametrize(
    ("reason", "words"),
    [
        (
            socket.gaierror(socket.EAI_NONAME, "nodename nor servname provided"),
            "the host name could not be resolved",
        ),
        (
            ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused"),
            "the connection was refused",
        ),
        (OSError(errno.ENETUNREACH, "Network is unreachable"), "the network is unreachable"),
        (TimeoutError("timed out"), "the connection timed out"),
    ],
)
def test_given_a_connection_failure_when_it_persists_then_the_reason_is_in_plain_words(
    monkeypatch, sleeps, reason, words
):
    serve(monkeypatch, *[urllib.error.URLError(reason)] * 3)
    with pytest.raises(sn.ServiceNowUnreachable) as error:
        request()
    assert str(error.value).startswith(
        f"Could not reach ServiceNow at example.service-now.com: {words} (after 3 attempts)."
    )


def test_given_an_untrusted_certificate_then_it_is_not_retried_and_the_tls_hint_is_given(
    monkeypatch, sleeps
):
    reason = ssl.SSLCertVerificationError(
        1, "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed"
    )
    methods = serve(monkeypatch, urllib.error.URLError(reason))
    with pytest.raises(sn.ServiceNowUnreachable) as error:
        request()
    assert methods == ["GET"] and sleeps == [], "a certificate problem does not clear up on its own"
    assert "TLS certificate is not trusted" in str(error.value)
    assert "CA certificate must be trusted by the system" in str(error.value)
    assert error.value.received is False


def test_given_the_token_request_cannot_connect_then_the_client_secret_is_not_echoed(
    monkeypatch, sleeps
):
    serve(monkeypatch, connect_timeout(), connect_timeout(), connect_timeout())
    with pytest.raises(sn.ServiceNowUnreachable) as error:
        sn.access_token(INSTANCE, "client-id", SECRET)
    assert str(error.value) == UNREACHABLE
    assert SECRET not in str(error.value)


# ── Local TLS setup: nothing was sent ─────────────────────────────────────────


def test_given_a_trust_store_that_cannot_be_loaded_then_no_request_is_sent_retried_or_called_a_lost_reply(
    monkeypatch, sleeps, tmp_path
):
    """SSL_CERT_FILE names a file that is not PEM, as when a TLS-inspecting proxy's CA is exported as DER. Building
    the TLS context fails before any connection; it was once retried and reported as a lost reply."""
    bad = tmp_path / "proxy-ca.pem"
    bad.write_text("not a certificate\n", encoding="utf-8")
    monkeypatch.setenv("SSL_CERT_FILE", str(bad))
    builds = []

    def build():
        builds.append(True)
        return sn._opener()

    monkeypatch.setattr(sn, "_OPENER", tls.LazyOpener(build))
    for method in ("GET", "POST", "PATCH"):
        with pytest.raises(sn.ServiceNowError) as error:
            request(method)
        message = str(error.value)
        assert type(error.value) is sn.ServiceNowError, (
            "not ServiceNowUnreachable: no reply was awaited"
        )
        assert message.startswith(
            "Could not set up TLS for ServiceNow at example.service-now.com: "
        )
        assert message.endswith(
            "ServiceNow did not receive the request. "
            "If a proxy inspects TLS, its CA certificate must be trusted by the system."
        )
        assert "was sent" not in message and "may or may not" not in message
    assert builds == [True] * 3, "one build per request: a failed build is never cached"
    assert sleeps == [], "a local setup failure does not clear up on its own"


def test_given_a_lazy_opener_then_it_is_built_once_before_the_first_attempt_and_reused(
    monkeypatch, sleeps
):
    builds, methods = [], []
    outcomes = [connect_timeout(), ok()]

    def open_request(request, timeout):
        methods.append(request.get_method())
        outcome = outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    def build():
        builds.append(True)
        return types.SimpleNamespace(open=open_request)

    monkeypatch.setattr(sn, "_OPENER", tls.LazyOpener(build))
    assert request() == {"result": []}
    assert builds == [True] and methods == ["GET", "GET"]


# ── Lost replies: the request went out, so a write may already be applied ────


LOST_REPLIES = [
    pytest.param(
        TimeoutError("timed out"),
        "the connection timed out before ServiceNow replied",
        id="read-timeout",
    ),
    pytest.param(
        http.client.RemoteDisconnected("Remote end closed connection without response"),
        "ServiceNow closed the connection without replying",
        id="remote-disconnected",
    ),
    pytest.param(
        ConnectionResetError(errno.ECONNRESET, "Connection reset by peer"),
        "the connection was dropped",
        id="reset",
    ),
    # urllib wraps only the sending of a request in URLError, so an OSError while the reply is awaited arrives bare.
    pytest.param(
        OSError(errno.EHOSTUNREACH, "No route to host"),
        "the network is unreachable",
        id="host-unreachable",
    ),
    pytest.param(
        OSError(errno.ENETDOWN, "Network is down"), "the network is unreachable", id="down"
    ),
    pytest.param(
        OSError(errno.ENETRESET, "Network dropped connection on reset"),
        "the connection was dropped",
        id="network-reset",
    ),
]


@pytest.mark.parametrize(("failure", "words"), LOST_REPLIES)
@pytest.mark.parametrize("method", ["POST", "PATCH"])
def test_given_a_lost_reply_to_a_write_then_it_is_not_resent_and_the_outcome_is_called_unknown(
    monkeypatch, sleeps, method, failure, words
):
    methods = serve(monkeypatch, failure, ok())
    with pytest.raises(sn.ServiceNowUnreachable) as error:
        request(method)
    assert methods == [method], "a write that may have been applied is never repeated"
    assert sleeps == []
    assert error.value.received is None
    assert str(error.value) == (
        f"The request to ServiceNow at example.service-now.com was sent, but no reply arrived: {words}. "
        f"ServiceNow may or may not have applied this {method}; check the record before retrying."
    )


@pytest.mark.parametrize(("failure", "_words"), LOST_REPLIES)
@pytest.mark.parametrize("method", ["GET", "DELETE"])
def test_given_a_lost_reply_to_an_idempotent_request_then_it_is_resent(
    monkeypatch, sleeps, method, failure, _words
):
    methods = serve(monkeypatch, failure, ok())
    assert request(method) == {"result": []}
    assert methods == [method, method]


def test_given_the_token_reply_is_lost_on_every_attempt_then_it_was_retried_and_no_record_check_is_asked(
    monkeypatch, sleeps
):
    """Requesting an OAuth token changes no record, so its POST is repeated like a GET, and the error does not send
    the user to check a record it never touched."""
    methods = serve(monkeypatch, *[TimeoutError("timed out")] * 3)
    with pytest.raises(sn.ServiceNowUnreachable) as error:
        sn.access_token(INSTANCE, "client-id", SECRET)
    assert methods == ["POST"] * 3 and sleeps == [5, 15]
    assert error.value.received is None
    assert str(error.value) == (
        "The request to ServiceNow at example.service-now.com was sent, but no reply arrived: the connection timed "
        "out before ServiceNow replied (after 3 attempts). Check the network or VPN connection, then retry."
    )
    assert SECRET not in str(error.value)


@pytest.mark.parametrize(
    "failure",
    [TimeoutError("timed out"), http_error(502), http_error(504)],
    ids=["reply-lost", "502", "504"],
)
def test_given_the_token_request_fails_once_after_it_was_sent_then_the_retry_issues_the_token(
    monkeypatch, sleeps, failure
):
    methods = serve(monkeypatch, failure, Response(b'{"access_token": "synthetic-token"}'))
    assert sn.access_token(INSTANCE, "client-id", SECRET) == "synthetic-token"
    assert methods == ["POST", "POST"]


def test_given_a_caller_that_says_whether_a_request_is_idempotent_then_that_overrides_the_method(
    monkeypatch, sleeps
):
    methods = serve(monkeypatch, TimeoutError("timed out"), ok())
    assert sn._request_json(URL, data=b"{}", headers={}, method="POST", idempotent=True) == {
        "result": []
    }
    assert methods == ["POST", "POST"]
    methods = serve(monkeypatch, TimeoutError("timed out"), ok())
    with pytest.raises(sn.ServiceNowUnreachable, match="may or may not have applied this GET"):
        sn._request_json(URL, headers={}, idempotent=False)
    assert methods == ["GET"]


def test_given_a_reply_cut_off_on_every_read_then_the_error_names_it(monkeypatch, sleeps):
    serve(monkeypatch, CutOffResponse(), CutOffResponse(), CutOffResponse())
    with pytest.raises(sn.ServiceNowUnreachable) as error:
        request()
    assert str(error.value) == (
        "The request to ServiceNow at example.service-now.com was sent, but no reply arrived: the reply was cut off "
        "(after 3 attempts). Check the network or VPN connection, then retry."
    )


# ── HTTP statuses ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("method", ["GET", "POST", "PATCH"])
@pytest.mark.parametrize("code", [429, 503])
def test_given_servicenow_turns_a_request_away_then_every_method_is_retried(
    monkeypatch, sleeps, method, code
):
    methods = serve(monkeypatch, http_error(code), ok())
    assert request(method) == {"result": []}
    assert methods == [method, method]


def test_given_a_retry_after_header_then_its_wait_is_used_and_capped(monkeypatch, sleeps):
    serve(
        monkeypatch,
        http_error(429, {"Retry-After": "2"}),
        http_error(429, {"Retry-After": "3600"}),
        ok(),
    )
    assert request() == {"result": []}
    assert sleeps == [2, sn._RETRY_AFTER_MAX_S]


@pytest.mark.parametrize("value", ["Wed, 21 Oct 2026 07:28:00 GMT", "-1", "nan", ""])
def test_given_an_unusable_retry_after_then_the_default_pause_is_used(monkeypatch, sleeps, value):
    serve(monkeypatch, http_error(503, {"Retry-After": value}), ok())
    request()
    assert sleeps == [5]


@pytest.mark.parametrize(
    ("code", "hint"),
    [
        (502, "A gateway in front of ServiceNow failed; retry later."),
        (504, "A gateway in front of ServiceNow timed out; retry later."),
    ],
)
@pytest.mark.parametrize("method", ["POST", "PATCH"])
def test_given_a_gateway_failure_on_a_write_then_it_is_not_repeated_and_the_outcome_is_called_unknown(
    monkeypatch, sleeps, method, code, hint
):
    """The gateway may have passed the write on before it failed, so a retry could add a second work note."""
    methods = serve(monkeypatch, http_error(code), ok())
    with pytest.raises(sn.ServiceNowUnreachable) as error:
        request(method)
    assert methods == [method] and sleeps == []
    assert error.value.received is None
    assert str(error.value) == (
        f"ServiceNow returned HTTP {code}. {hint} "
        f"ServiceNow may or may not have applied this {method}; check the record before retrying."
    )


def test_given_a_write_turned_away_and_then_failed_by_a_gateway_then_the_attempts_are_reported(
    monkeypatch, sleeps
):
    methods = serve(monkeypatch, http_error(429), http_error(504), ok())
    with pytest.raises(sn.ServiceNowUnreachable) as error:
        request("PATCH")
    assert methods == ["PATCH", "PATCH"]
    assert str(error.value).startswith("ServiceNow returned HTTP 504 (after 2 attempts). A gateway")


# web/lib/pending-writebacks.cjs marks a kept Workbench review outcomeUnknown when its error contains this phrase,
# and the Workbench then asks before retrying it. The phrase is a contract between the two: keep them in step.
OUTCOME_UNKNOWN = "may or may not have applied this PATCH"


@pytest.mark.parametrize(
    "failure",
    [
        TimeoutError("timed out"),
        OSError(errno.EHOSTUNREACH, "No route to host"),
        http_error(504),
        http_error(500),
    ],
    ids=["reply-lost", "network-error-after-send", "gateway-timeout", "server-error"],
)
def test_given_a_patch_whose_outcome_is_unknown_then_its_error_carries_the_phrase_the_workbench_reads(
    monkeypatch, sleeps, failure
):
    serve(monkeypatch, failure)
    with pytest.raises(sn.ServiceNowUnreachable) as error:
        request("PATCH")
    assert OUTCOME_UNKNOWN in str(error.value)
    source = (ROOT / "web" / "lib" / "pending-writebacks.cjs").read_text(encoding="utf-8")
    assert OUTCOME_UNKNOWN in source, (
        "web/lib/pending-writebacks.cjs no longer looks for this phrase; change both together"
    )


def test_given_a_gateway_timeout_on_every_read_then_the_attempts_are_reported(monkeypatch, sleeps):
    serve(monkeypatch, http_error(504), http_error(504), http_error(504))
    with pytest.raises(sn.ServiceNowError) as error:
        request()
    assert str(error.value) == (
        "ServiceNow returned HTTP 504 (after 3 attempts). A gateway in front of ServiceNow timed out; retry later."
    )


@pytest.mark.parametrize("code", [400, 401, 403, 404, 500])
def test_given_a_definite_http_error_then_it_is_not_retried(monkeypatch, sleeps, code):
    methods = serve(monkeypatch, http_error(code), ok())
    with pytest.raises(sn.ServiceNowError, match=rf"^ServiceNow returned HTTP {code}\.") as error:
        request()
    assert methods == ["GET"]
    assert not isinstance(error.value, sn.ServiceNowUnreachable)
    assert "may or may not have applied" not in str(error.value)


@pytest.mark.parametrize("code", [400, 401, 403, 404])
def test_given_a_client_error_on_a_write_then_it_was_not_applied_and_says_nothing_about_the_outcome(
    monkeypatch, sleeps, code
):
    methods = serve(monkeypatch, http_error(code), ok())
    with pytest.raises(sn.ServiceNowError) as error:
        request("PATCH")
    assert methods == ["PATCH"]
    assert not isinstance(error.value, sn.ServiceNowUnreachable)
    assert "may or may not have applied" not in str(error.value)


def test_given_a_server_error_on_a_write_then_it_is_not_repeated_and_the_outcome_is_unknown(
    monkeypatch, sleeps
):
    methods = serve(monkeypatch, http_error(500), ok())
    with pytest.raises(sn.ServiceNowUnreachable) as error:
        request("PATCH")
    assert methods == ["PATCH"]
    assert error.value.received is None
    assert str(error.value) == (
        "ServiceNow returned HTTP 500. ServiceNow may or may not have applied this PATCH; "
        "check the record before retrying."
    )


def test_given_a_reply_that_is_not_json_then_a_sign_in_page_is_suggested(monkeypatch, sleeps):
    serve(monkeypatch, Response(b"<html>Sign in</html>"))
    with pytest.raises(sn.ServiceNowError, match="not JSON, such as a sign-in or maintenance page"):
        request()
