"""Feature: threatlint.kernel.transport builds HTTPS openers that keep the Authorization header from
following a redirect to another origin.

Specification for the shared redirect refusal: one NoRedirect handler for every module that sends a
credential, and no_redirect_opener(context) to build an opener from it. urllib copies Authorization to
a redirect target, so a refused redirect surfaces as the 3xx HTTPError. For a download that may be
redirected to storage on another host, SameOriginAuthorization follows the redirect but sends
Authorization on only to the same scheme and host, and same_origin_authorization_opener(context)
builds an opener from it. The kernel imports nothing from threatlint; callers pass their TLS context in.
"""

from __future__ import annotations

import os
import ssl
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"


def test_given_a_redirect_when_no_redirect_is_asked_to_follow_it_then_it_declines():
    from threatlint.kernel import transport

    handler = transport.NoRedirect()
    assert isinstance(handler, urllib.request.HTTPRedirectHandler)
    assert handler.redirect_request(None, None, 302, "Found", {}, "https://elsewhere.test") is None


def test_given_a_context_when_an_opener_is_built_then_build_opener_gets_a_handler_instance_and_that_context(
    monkeypatch,
):
    from threatlint.kernel import transport

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    calls = []
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: calls.append(handlers))
    transport.no_redirect_opener(context)
    [handlers] = calls
    assert len(handlers) == 2
    assert type(handlers[0]) is transport.NoRedirect
    assert isinstance(handlers[1], urllib.request.HTTPSHandler)
    assert handlers[1]._context is context


def test_given_no_context_when_an_opener_is_built_then_it_has_only_the_redirect_refusal(
    monkeypatch,
):
    from threatlint.kernel import transport

    calls = []
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: calls.append(handlers))
    transport.no_redirect_opener()
    [handlers] = calls
    assert len(handlers) == 1 and type(handlers[0]) is transport.NoRedirect


def test_given_two_builds_when_openers_are_built_then_each_is_new():
    from threatlint.kernel import transport

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    first, second = transport.no_redirect_opener(context), transport.no_redirect_opener(context)
    assert first is not second
    assert [type(h) for h in first.handlers] == [type(h) for h in second.handlers]
    assert any(isinstance(h, transport.NoRedirect) for h in first.handlers)
    assert not any(type(h) is urllib.request.HTTPRedirectHandler for h in first.handlers)


@pytest.fixture
def redirecting(monkeypatch):
    """origin answers 302 to elsewhere; both record the Authorization they receive."""
    seen = {"origin": [], "elsewhere": []}
    servers = {}

    def handler(name):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):  # noqa: N802 - http.server naming
                seen[name].append(self.headers.get("Authorization"))
                status = 302 if name == "origin" else 200
                self.send_response(status)
                if name == "origin":
                    self.send_header("Location", servers["elsewhere"] + "/landed")
                self.send_header("Content-Length", "0")
                self.end_headers()

        return Handler

    running = []
    for name in ("elsewhere", "origin"):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler(name))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        servers[name] = f"http://127.0.0.1:{server.server_port}"
        running.append((server, thread))
    monkeypatch.setattr(urllib.request, "getproxies", dict)
    try:
        yield servers["origin"], seen
    finally:
        for server, thread in running:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


def test_given_a_server_redirecting_to_another_host_when_opened_then_the_credential_stays_put(
    redirecting,
):
    from threatlint.kernel import transport

    origin, seen = redirecting
    request = urllib.request.Request(origin + "/start", headers={"Authorization": "Bearer t-1"})
    opener = transport.no_redirect_opener(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    with pytest.raises(urllib.error.HTTPError) as caught:
        opener.open(request, timeout=5)
    caught.value.close()
    assert caught.value.code == 302
    assert seen == {"origin": ["Bearer t-1"], "elsewhere": []}


def _followed(url, newurl, code=302, headers=None):
    from threatlint.kernel import transport

    request = urllib.request.Request(
        url, headers=headers or {"Authorization": "Basic b-1", "Accept": "application/octet-stream"}
    )
    return transport.SameOriginAuthorization().redirect_request(
        request, None, code, "Found", {}, newurl
    )


def test_given_a_redirect_to_another_host_when_it_is_followed_then_authorization_is_dropped():
    follow = _followed("https://dev.azure.com/o/items", "https://blob.example.test/file?sig=s")
    assert follow.full_url == "https://blob.example.test/file?sig=s"
    assert not follow.has_header("Authorization")
    assert follow.get_header("Accept") == "application/octet-stream"


def test_given_a_redirect_to_the_same_scheme_and_host_when_it_is_followed_then_authorization_is_kept():
    follow = _followed("https://dev.azure.com/o/items", "https://DEV.azure.com/landed")
    assert follow.get_header("Authorization") == "Basic b-1"


def test_given_other_credential_headers_when_redirected_to_another_host_then_only_authorization_is_dropped_a_documented_limit():
    follow = _followed(
        "https://dev.azure.com/o/items",
        "https://blob.example.test/file?sig=s",
        headers={"Authorization": "Basic b-1", "x-api-key": "k-1", "Cookie": "c=1"},
    )
    assert not follow.has_header("Authorization")
    assert follow.get_header("X-api-key") == "k-1"
    assert follow.get_header("Cookie") == "c=1"


@pytest.mark.parametrize(
    "newurl",
    [
        "http://dev.azure.com/o/items",
        "https://dev.azure.com:8443/o/items",
        "https://u@dev.azure.com/",
    ],
    ids=["downgrade-to-http", "other-port", "userinfo"],
)
def test_given_a_redirect_to_another_scheme_port_or_userinfo_when_followed_then_authorization_is_dropped(
    newurl,
):
    assert not _followed("https://dev.azure.com/o/items", newurl).has_header("Authorization")


def test_given_a_redirect_urllib_refuses_when_asked_then_the_same_http_error_is_raised():
    request = urllib.request.Request(
        "https://dev.azure.com/o", data=b"x", headers={"Authorization": "Basic b-1"}
    )
    from threatlint.kernel import transport

    with pytest.raises(urllib.error.HTTPError) as caught:
        transport.SameOriginAuthorization().redirect_request(
            request, None, 307, "Temporary Redirect", {}, "https://elsewhere.test/"
        )
    assert caught.value.code == 307


def test_given_a_context_when_a_same_origin_opener_is_built_then_it_gets_the_handler_and_that_context(
    monkeypatch,
):
    from threatlint.kernel import transport

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    calls = []
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: calls.append(handlers))
    transport.same_origin_authorization_opener(context)
    [handlers] = calls
    assert [type(h) for h in handlers] == [
        transport.SameOriginAuthorization,
        urllib.request.HTTPSHandler,
    ]
    assert handlers[1]._context is context


def test_given_a_server_redirecting_to_another_host_when_opened_same_origin_then_it_follows_without_authorization(
    redirecting,
):
    from threatlint.kernel import transport

    origin, seen = redirecting
    request = urllib.request.Request(origin + "/start", headers={"Authorization": "Bearer t-1"})
    opener = transport.same_origin_authorization_opener(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    with opener.open(request, timeout=5) as response:
        assert response.status == 200
    assert seen == {"origin": ["Bearer t-1"], "elsewhere": [None]}


def test_given_a_fresh_interpreter_when_the_kernel_is_imported_then_no_other_threatlint_module_loads(
    tmp_path,
):
    code = (
        "import sys, threatlint.kernel.transport\n"
        "print(sorted(m for m in sys.modules if m.startswith('threatlint')))\n"
    )
    env = {**os.environ, "PYTHONPATH": str(SRC), "THREATLINT_HOME": str(tmp_path)}
    result = subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    assert result.stdout.strip() == str(
        [
            "threatlint",
            "threatlint.kernel",
            "threatlint.kernel.program_search",
            "threatlint.kernel.python_path",
            "threatlint.kernel.transport",
        ]
    )


def test_given_the_redirect_statuses_when_compared_with_urllib_then_they_are_the_codes_its_handler_follows():
    from threatlint.kernel import transport

    followed = tuple(
        code
        for code in range(300, 400)
        if hasattr(urllib.request.HTTPRedirectHandler, f"http_error_{code}")
    )

    assert transport.REDIRECT_STATUSES == followed == (301, 302, 303, 307, 308)


def _http_error(code):
    return urllib.error.HTTPError("https://dev.azure.com/o", code, "status", {}, None)


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_given_an_http_error_with_a_redirect_status_when_asked_whether_it_is_a_refused_redirect_then_its_status_is_returned(
    code,
):
    from threatlint.kernel import transport

    assert transport.refused_redirect(_http_error(code)) == code


@pytest.mark.parametrize("code", [300, 304, 305, 400, 404, 500])
def test_given_an_http_error_with_another_status_when_asked_whether_it_is_a_refused_redirect_then_none_is_returned(
    code,
):
    from threatlint.kernel import transport

    assert transport.refused_redirect(_http_error(code)) is None


class _CodedError(OSError):
    code = 302


@pytest.mark.parametrize(
    "exc",
    [
        urllib.error.URLError("unreachable"),
        OSError("reset"),
        ValueError("bad"),
        _CodedError("not an HTTPError"),
    ],
    ids=["url-error", "os-error", "value-error", "coded-non-http-error"],
)
def test_given_an_exception_that_is_not_an_http_error_when_asked_whether_it_is_a_refused_redirect_then_none_is_returned(
    exc,
):
    from threatlint.kernel import transport

    assert transport.refused_redirect(exc) is None


def test_given_the_package_sources_when_read_then_only_the_transport_spells_out_the_redirect_statuses():
    package = SRC / "threatlint"
    spelled = sorted(
        path.relative_to(package).as_posix()
        for path in package.rglob("*.py")
        if "data" not in path.relative_to(package).parts[:1]
        and "301, 302, 303, 307, 308" in path.read_text(encoding="utf-8")
    )

    assert spelled == ["kernel/transport.py"]
