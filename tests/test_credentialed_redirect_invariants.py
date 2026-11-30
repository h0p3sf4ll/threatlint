"""Feature: requests that carry a credential and what they do with a redirect.

Characterisation pins for credential-carrying requests outside the login validators: the
OpenAI-compatible chat transport, the Azure DevOps lookups behind AVIT rename and removal checks, the
Items API folder download, and the PR chat script's HTTP helper. Each runs against loopback servers;
fixed https hosts are routed to a loopback server below urllib's redirect handling, so what follows a
redirect is what urllib itself does. Nothing reaches a network, a model or a real credential.
"""

from __future__ import annotations

import base64
import http.client
import ssl
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from threatlint import agent_runner

ROOT = Path(__file__).resolve().parents[1]
PACKAGED_SCRIPTS = ROOT / "src" / "threatlint" / "data" / "scripts"
KEY = "synthetic-redirect-key-0123456789"
BASIC = "Basic " + base64.b64encode(b":synthetic-ado-pat").decode()
GUID = "b13a53cc-86f7-4d90-a055-b754186e580f"
STREAM = b'data: {"choices":[{"delta":{"content":"R"},"finish_reason":"stop"}]}\n'


@pytest.fixture
def servers(monkeypatch):
    """Loopback servers by name, each recording (method, path, Authorization) of every request.

    start(name, answer) runs a server whose answer(path) gives (status, location, body);
    route_https(name) sends every HTTPS connection to that server as plain HTTP.
    """
    seen: dict[str, list] = {}
    running = {}

    def handler(name, answer):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def _serve(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                seen[name].append((self.command, self.path, self.headers.get("Authorization")))
                status, location, body = answer(self.path)
                self.send_response(status)
                if location:
                    self.send_header("Location", location)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = _serve  # noqa: N815 - http.server naming

        return Handler

    def start(name, answer):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler(name, answer))
        seen[name] = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        running[name] = (server, thread)
        return f"http://127.0.0.1:{server.server_port}"

    def route_https(name):
        port = running[name][0].server_port

        class Loopback(http.client.HTTPConnection):
            def __init__(self, _host, *, timeout=None, **_tls):
                super().__init__("127.0.0.1", port, timeout=timeout)

        monkeypatch.setattr(http.client, "HTTPSConnection", Loopback)

    monkeypatch.setattr(urllib.request, "getproxies", dict)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setattr(
        "threatlint.tls.ssl_context", lambda: ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    )
    try:
        yield start, seen, route_https
    finally:
        for server, thread in running.values():
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


def _redirect_to(base: str):
    """An origin that redirects every path to the same path on another server."""
    return lambda path: (302, base + path, b"")


# ── OpenAI-compatible chat transport ──────────────────────────────────────────


CHAT_REDIRECTED = (
    "Model request failed: the model server answered with a redirect (HTTP {status}), "
    "which is not followed"
)


def test_given_a_redirect_when_the_chat_transport_streams_then_the_key_stays_put(
    servers, monkeypatch
):
    start, seen, _route = servers
    elsewhere = start("elsewhere", lambda _path: (200, None, STREAM))
    origin = start("origin", lambda _path: (302, elsewhere + "/landed", b"redirect-body-marker"))
    monkeypatch.setattr("builtins.print", lambda *a, **k: None)
    with pytest.raises(RuntimeError) as caught:
        agent_runner._stream_turn(origin + "/v1", "model", [{"role": "user", "content": "u"}], KEY)
    assert str(caught.value) == CHAT_REDIRECTED.format(status=302)
    assert "redirect-body-marker" not in str(caught.value)
    assert seen["origin"] == [("POST", "/v1/chat/completions", "Bearer " + KEY)]
    assert seen["elsewhere"] == []


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_given_a_redirect_status_when_the_chat_transport_streams_then_it_names_the_redirect(
    monkeypatch, status
):
    def refuse(request, timeout):
        raise urllib.error.HTTPError(request.full_url, status, "moved", {}, None)

    monkeypatch.setattr(agent_runner, "_open", refuse)
    with pytest.raises(RuntimeError) as caught:
        agent_runner._stream_turn("https://models.example.test/v1", "m", [], KEY)
    assert str(caught.value) == CHAT_REDIRECTED.format(status=status)
    assert KEY not in str(caught.value)


def test_given_an_http_error_when_the_chat_transport_streams_then_the_message_is_unchanged(
    monkeypatch,
):
    def refuse(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 500, "Server Error", {}, None)

    monkeypatch.setattr(agent_runner, "_open", refuse)
    with pytest.raises(RuntimeError) as caught:
        agent_runner._stream_turn("https://models.example.test/v1", "m", [], KEY)
    assert str(caught.value) == "Model request failed: HTTP Error 500: Server Error"


def test_given_the_chat_transport_when_it_opens_a_request_then_it_refuses_redirects(monkeypatch):
    built = []

    class Opener:
        def open(self, request, timeout):
            return ("opened", request.full_url, timeout)

    def build_opener(*handlers):
        built.append(handlers)
        return Opener()

    monkeypatch.setattr(urllib.request, "build_opener", build_opener)
    request = urllib.request.Request("https://models.example.test/v1/chat/completions")
    assert agent_runner._open(request, 600) == (
        "opened",
        "https://models.example.test/v1/chat/completions",
        600,
    )
    [handlers] = built
    assert any(isinstance(handler, urllib.request.HTTPRedirectHandler) for handler in handlers)
