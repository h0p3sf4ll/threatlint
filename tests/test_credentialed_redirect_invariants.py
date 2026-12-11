"""Feature: requests that carry a credential and what they do with a redirect.

Characterisation pins for credential-carrying requests outside the login validators: the
OpenAI-compatible chat transport, the Azure DevOps lookups behind AVIT rename and removal checks, the
Items API folder download, the PR chat script's HTTP helper, and the Bitbucket and Azure Pipelines
pull-request comment posters. Each runs against loopback servers;
fixed https hosts are routed to a loopback server below urllib's redirect handling, so what follows a
redirect is what urllib itself does. Nothing reaches a network, a model or a real credential.
"""

from __future__ import annotations

import base64
import http.client
import importlib
import ssl
import sys
import textwrap
import threading
import types
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from threatlint import agent_runner, avit_repositories, servicenow_checkout
from threatlint.kernel import transport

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


@pytest.mark.parametrize(
    "failure, message",
    [
        (urllib.error.URLError("offline"), "Model request failed: <urlopen error offline>"),
        (ConnectionResetError("connection reset"), "Model request failed: connection reset"),
        (http.client.IncompleteRead(b"par"), "Model request failed: IncompleteRead(3 bytes read)"),
    ],
    ids=["url-error", "os-error", "http-exception"],
)
def test_given_a_network_failure_when_the_chat_transport_streams_then_the_message_names_it(
    monkeypatch, failure, message
):
    def fail(request, timeout):
        raise failure

    monkeypatch.setattr(agent_runner, "_open", fail)
    with pytest.raises(RuntimeError) as caught:
        agent_runner._stream_turn("https://models.example.test/v1", "m", [], KEY)
    assert str(caught.value) == message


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
    [redirect] = [h for h in handlers if isinstance(h, urllib.request.HTTPRedirectHandler)]
    assert isinstance(redirect, transport.NoRedirect)


# ── Azure DevOps lookups for AVIT rename and removal ──────────────────────────


def _rename_lookup(monkeypatch):
    from threatlint import ado_login
    from threatlint import semgrep_platform as sp

    monkeypatch.setattr(sp, "resolve_token", lambda *_a: ("synthetic-semgrep", "x"))
    monkeypatch.setattr(sp, "deployment", lambda *_a: {"slug": "example_org"})
    monkeypatch.setattr(
        sp,
        "call",
        lambda *a, **k: {
            "project": {"url": f"https://dev.azure.com/contoso/p/_apis/git/repositories/{GUID}"}
        },
    )
    monkeypatch.setattr(
        ado_login, "load", lambda organization="", profile=None: ("synthetic-ado-pat", "x")
    )
    target = {"organization": "contoso", "project": "P", "name": "workflow-api"}
    return target, types.SimpleNamespace(aws_profile=None)


def test_given_a_redirect_when_a_rename_is_looked_up_then_the_pat_stays_put(servers, monkeypatch):
    start, seen, route_https = servers
    elsewhere = start("elsewhere", lambda _path: (200, None, b'{"name": "workflow-pro-api"}'))
    start("origin", _redirect_to(elsewhere))
    route_https("origin")
    target, args = _rename_lookup(monkeypatch)
    assert avit_repositories.renamed_ado_repository(target, args) is None
    path = f"/contoso/_apis/git/repositories/{GUID}?api-version=7.1"
    assert seen["origin"] == [("GET", path, BASIC)]
    assert seen["elsewhere"] == []


def test_given_a_redirect_when_removal_is_checked_then_the_credential_stays_put_and_nothing_is_confirmed(
    servers, monkeypatch
):
    start, seen, route_https = servers
    elsewhere = start("elsewhere", lambda _path: (200, None, b'{"value": [{"name": "other"}]}'))
    start("origin", _redirect_to(elsewhere))
    route_https("origin")
    monkeypatch.setattr(avit_repositories.sn, "git_credential", lambda *a: (BASIC, "store"))
    target = {"scm": "azure-devops", "organization": "contoso", "name": "workflow-api"}
    with pytest.raises(avit_repositories.ResolveError) as caught:
        avit_repositories.repository_removed(target)
    assert str(caught.value) == (
        "Azure DevOps redirected the repository listing for contoso (HTTP 302) and the "
        "credential was not sent on; cannot confirm removal"
    )
    path = "/contoso/_apis/git/repositories?api-version=7.1"
    assert seen["origin"] == [("GET", path, BASIC)]
    assert seen["elsewhere"] == []


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_given_a_redirect_status_when_removal_is_checked_then_it_names_the_redirect(
    monkeypatch, status
):
    def refuse(request, timeout):
        raise urllib.error.HTTPError(request.full_url, status, "moved", {}, None)

    monkeypatch.setattr(avit_repositories, "_open", refuse)
    monkeypatch.setattr(avit_repositories.sn, "git_credential", lambda *a: (BASIC, "store"))
    target = {"scm": "azure-devops", "organization": "contoso", "name": "workflow-api"}
    with pytest.raises(avit_repositories.ResolveError, match=rf"\(HTTP {status}\)"):
        avit_repositories.repository_removed(target)


def test_given_another_http_error_when_removal_is_checked_then_the_message_is_unchanged(
    monkeypatch,
):
    def refuse(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 500, "Server Error", {}, None)

    monkeypatch.setattr(avit_repositories, "_open", refuse)
    monkeypatch.setattr(avit_repositories.sn, "git_credential", lambda *a: (BASIC, "store"))
    target = {"scm": "azure-devops", "organization": "contoso", "name": "workflow-api"}
    with pytest.raises(avit_repositories.ResolveError) as caught:
        avit_repositories.repository_removed(target)
    assert str(caught.value) == "Could not list contoso repositories: HTTP Error 500: Server Error"


def test_given_a_network_failure_when_removal_is_checked_then_the_message_names_it(monkeypatch):
    def fail(request, timeout):
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(avit_repositories, "_open", fail)
    monkeypatch.setattr(avit_repositories.sn, "git_credential", lambda *a: (BASIC, "store"))
    target = {"scm": "azure-devops", "organization": "contoso", "name": "workflow-api"}
    with pytest.raises(avit_repositories.ResolveError) as caught:
        avit_repositories.repository_removed(target)
    assert str(caught.value) == "Could not list contoso repositories: <urlopen error offline>"


def test_given_an_os_error_that_is_not_a_url_error_when_removal_is_checked_then_it_is_not_wrapped(
    monkeypatch,
):
    def fail(request, timeout):
        raise ConnectionResetError("connection reset")

    monkeypatch.setattr(avit_repositories, "_open", fail)
    monkeypatch.setattr(avit_repositories.sn, "git_credential", lambda *a: (BASIC, "store"))
    target = {"scm": "azure-devops", "organization": "contoso", "name": "workflow-api"}
    with pytest.raises(ConnectionResetError):
        avit_repositories.repository_removed(target)


def test_given_the_ado_lookups_when_they_open_a_request_then_they_refuse_redirects_with_the_tls_context(
    monkeypatch,
):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    built = []

    class Opener:
        def open(self, request, timeout):
            return ("opened", request, timeout)

    def build_opener(*handlers):
        built.append(handlers)
        return Opener()

    monkeypatch.setattr("threatlint.tls.ssl_context", lambda: context)
    monkeypatch.setattr(urllib.request, "build_opener", build_opener)
    assert avit_repositories._open("request", 30) == ("opened", "request", 30)
    [handlers] = built
    [redirect] = [h for h in handlers if isinstance(h, urllib.request.HTTPRedirectHandler)]
    assert isinstance(redirect, transport.NoRedirect)
    assert [h._context for h in handlers if isinstance(h, urllib.request.HTTPSHandler)] == [context]


# ── Azure DevOps Items API folder download ────────────────────────────────────


def test_given_a_redirect_on_the_folder_listing_when_downloading_then_it_fails_and_the_credential_stays_put(
    servers, tmp_path
):
    start, seen, route_https = servers
    elsewhere = start(
        "elsewhere", lambda _path: (200, None, b'{"value": [{"path": "/src/A.cls"}]}')
    )
    start("origin", _redirect_to(elsewhere))
    route_https("origin")
    with pytest.raises(RuntimeError) as caught:
        _download(tmp_path)
    assert str(caught.value) == (
        "Folder download from https://dev.azure.com/o/p/_git/r failed: Azure DevOps redirected "
        "the folder listing (HTTP 302) and the credential was not sent on"
    )
    assert [auth for _m, _p, auth in seen["origin"]] == [BASIC]
    assert seen["elsewhere"] == []
    assert not (tmp_path / "co").exists()


def test_given_a_file_download_redirected_to_another_host_when_downloading_then_it_follows_without_the_credential(
    servers, tmp_path
):
    start, seen, route_https = servers
    elsewhere = start("elsewhere", lambda _path: (200, None, b"public class A {}"))

    def items(path):
        if "scopePath" in path:
            return 200, None, b'{"value": [{"path": "/src/A.cls"}]}'
        return 302, elsewhere + "/blob/A.cls?sig=synthetic", b""

    start("origin", items)
    route_https("origin")
    _download(tmp_path)
    assert (tmp_path / "co" / "src" / "A.cls").read_bytes() == b"public class A {}"
    assert [auth for _m, _p, auth in seen["origin"]] == [BASIC, BASIC]
    assert seen["elsewhere"] == [("GET", "/blob/A.cls?sig=synthetic", None)]


def test_given_the_tls_context_when_a_folder_is_downloaded_then_every_opener_uses_it_and_guards_redirects(
    monkeypatch, tmp_path
):
    import io

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    built = []

    class Opener:
        def __init__(self, handlers):
            self.handlers = handlers

        def open(self, request, timeout):
            built.append((self.handlers, request.full_url, timeout))
            if "scopePath" in request.full_url:
                return io.BytesIO(b'{"value": [{"path": "/src/A.cls"}]}')
            return io.BytesIO(b"public class A {}")

    monkeypatch.setattr("threatlint.tls.ssl_context", lambda: context)
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: Opener(handlers))
    _download(tmp_path)
    [(listing, listing_url, t1), (download, download_url, t2)] = built
    assert "scopePath" in listing_url and "download=true" in download_url
    assert (t1, t2) == (120, 120)
    from threatlint.kernel import transport

    assert [type(h) for h in listing] == [transport.NoRedirect, urllib.request.HTTPSHandler]
    assert [type(h) for h in download] == [
        transport.SameOriginAuthorization,
        urllib.request.HTTPSHandler,
    ]
    assert [h._context for h in (*listing, *download) if hasattr(h, "_context")] == [
        context,
        context,
    ]


ADO_TARGET = {
    "clone_url": "https://dev.azure.com/o/p/_git/r",
    "web_url": "https://dev.azure.com/o/p/_git/r",
    "branch": "",
    "organization": "o",
}


def _download(tmp_path):
    servicenow_checkout.ado_folder_download(
        dict(ADO_TARGET),
        str(tmp_path / "co"),
        "src/A.cls",
        git_credential=lambda *a: (BASIC, "store"),
        error_type=RuntimeError,
    )


def test_given_an_http_error_on_the_folder_listing_when_downloading_then_the_message_names_it(
    servers, tmp_path
):
    start, seen, route_https = servers
    start("origin", lambda _path: (500, None, b"server-body-marker"))
    route_https("origin")
    with pytest.raises(RuntimeError) as caught:
        _download(tmp_path)
    assert str(caught.value) == (
        "Folder download from https://dev.azure.com/o/p/_git/r failed: "
        "HTTP Error 500: Internal Server Error"
    )
    assert not (tmp_path / "co").exists()
    assert len(seen["origin"]) == 1


def test_given_no_tls_context_can_be_built_when_downloading_then_the_message_names_it_and_the_folder_is_gone(
    monkeypatch, tmp_path
):
    def missing_ca_file():
        raise OSError("synthetic CA file is missing")

    def no_opener(*_handlers):
        raise AssertionError("no opener is built without a TLS context")

    monkeypatch.setattr("threatlint.tls.ssl_context", missing_ca_file)
    monkeypatch.setattr(urllib.request, "build_opener", no_opener)
    (tmp_path / "co").mkdir()
    (tmp_path / "co" / "partial.txt").write_text("half-made checkout", encoding="utf-8")
    with pytest.raises(RuntimeError) as caught:
        _download(tmp_path)
    assert str(caught.value) == (
        "Folder download from https://dev.azure.com/o/p/_git/r failed: synthetic CA file is missing"
    )
    assert not (tmp_path / "co").exists()


def test_given_a_same_host_redirect_on_a_file_download_when_downloading_then_it_follows_with_the_credential(
    servers, tmp_path
):
    start, seen, route_https = servers

    def items(path):
        if "scopePath" in path:
            return 200, None, b'{"value": [{"path": "/src/A.cls"}]}'
        if path.startswith("/landed"):
            return 200, None, b"public class A {}"
        return 302, "https://dev.azure.com/landed/blob", b""

    start("origin", items)
    route_https("origin")
    _download(tmp_path)
    assert (tmp_path / "co" / "src" / "A.cls").read_bytes() == b"public class A {}"
    assert [(path.split("?")[0], auth) for _m, path, auth in seen["origin"]] == [
        ("/o/p/_apis/git/repositories/r/items", BASIC),
        ("/o/p/_apis/git/repositories/r/items", BASIC),
        ("/landed/blob", BASIC),
    ]


# ── PR chat script HTTP helper ────────────────────────────────────────────────


@pytest.fixture
def chat_api(monkeypatch):
    import sys

    monkeypatch.syspath_prepend(str(PACKAGED_SCRIPTS))
    saved = {
        name: sys.modules.pop(name) for name in ("_chat_api", "_chat_policy") if name in sys.modules
    }
    try:
        yield importlib.import_module("_chat_api")
    finally:
        for name in ("_chat_api", "_chat_policy"):
            sys.modules.pop(name, None)
        sys.modules.update(saved)


def _chat_call(chat_api, url, opener=None):
    return chat_api.http(
        "GET",
        url,
        {"Authorization": "Bearer " + KEY},
        None,
        False,
        30,
        opener,
        max_bytes=1 << 20,
        error=RuntimeError,
    )


def test_given_a_redirect_when_the_chat_script_calls_then_authorization_stays_put(
    servers, chat_api
):
    start, seen, _route = servers
    elsewhere = start("elsewhere", lambda _path: (200, None, b'{"values": []}'))
    origin = start("origin", lambda _path: (302, elsewhere + "/landed", b"redirect-body-marker"))
    with pytest.raises(RuntimeError) as caught:
        _chat_call(chat_api, origin + "/repos/acme/app/pulls/7")
    assert str(caught.value) == "GET /repos/acme/app/pulls/7 returned HTTP 302"
    assert seen["origin"] == [("GET", "/repos/acme/app/pulls/7", "Bearer " + KEY)]
    assert seen["elsewhere"] == []


def test_given_an_injected_opener_when_the_chat_script_calls_then_it_is_used_unchanged(chat_api):
    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, _limit):
            return b'{"ok": true}'

    seen = []
    result = _chat_call(
        chat_api,
        "https://api.github.example.test/x",
        opener=lambda request, timeout: seen.append((request.full_url, timeout)) or Response(),
    )
    assert result == {"ok": True}
    assert seen == [("https://api.github.example.test/x", 30)]


# ── CI comment posters outside the package ────────────────────────────────────

CI_SCRIPTS = ROOT / "ci"
AZURE_STEPS = ROOT / "azure-pipelines" / "templates" / "threatlint-steps.yml"
BITBUCKET_TOKEN = "synthetic-bb-token-0123456789"
ADO_JOB_TOKEN = "synthetic-ado-job-token-0123456789"


@pytest.fixture
def bitbucket_poster(monkeypatch, tmp_path):
    """ci/bitbucket_pr_comment.py imported fresh, with a pull-request build's variables and a report."""
    import sys

    monkeypatch.syspath_prepend(str(CI_SCRIPTS))
    saved = sys.modules.pop("bitbucket_pr_comment", None)
    for name in ("BITBUCKET_BUILD_NUMBER", "BITBUCKET_PR_DESTINATION_BRANCH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("BITBUCKET_PR_ID", "9")
    monkeypatch.setenv("BITBUCKET_WORKSPACE", "acme")
    monkeypatch.setenv("BITBUCKET_REPO_SLUG", "app")
    monkeypatch.setenv("BITBUCKET_ACCESS_TOKEN", BITBUCKET_TOKEN)
    report = tmp_path / "report.md"
    report.write_text("# Review\n\nExecutive summary\n", encoding="utf-8")
    try:
        module = importlib.import_module("bitbucket_pr_comment")
        yield module, ["--report", str(report), "--agent", "appsec-code-reviewer"]
    finally:
        sys.modules.pop("bitbucket_pr_comment", None)
        if saved is not None:
            sys.modules["bitbucket_pr_comment"] = saved


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_given_a_redirect_when_the_bitbucket_comment_is_posted_then_the_token_stays_put(
    servers, bitbucket_poster, capsys, status
):
    start, seen, route_https = servers
    module, argv = bitbucket_poster
    elsewhere = start("elsewhere", lambda _path: (200, None, b"{}"))
    start("origin", lambda path: (status, elsewhere + "/landed", b"redirect-body-marker"))
    route_https("origin")

    assert module.main(argv) == 0

    comments = "/2.0/repositories/acme/app/pullrequests/9/comments"
    assert seen["origin"] == [("POST", comments, "Bearer " + BITBUCKET_TOKEN)]
    assert seen["elsewhere"] == []
    out, err = capsys.readouterr()
    assert out == ""
    assert err == (
        f"Bitbucket refused the PR comment (HTTP {status}); "
        "check the token's Pull requests: Write permission.\n"
    )


def test_given_the_bitbucket_poster_when_it_opens_a_request_then_it_refuses_redirects(
    bitbucket_poster, monkeypatch
):
    module, _argv = bitbucket_poster
    built = []

    class Opener:
        def open(self, request, timeout):
            return (request, timeout)

    def build_opener(*handlers):
        built.append(handlers)
        return Opener()

    monkeypatch.setattr(module.urllib.request, "build_opener", build_opener)

    assert module._urlopen("request", timeout=30) == ("request", 30)
    ((handler,),) = built
    assert isinstance(handler, module._NoRedirect)
    assert handler.redirect_request(None, None, 302, "Found", {}, "https://elsewhere.test/") is None


GITLAB_TOKEN = "synthetic-gl-token-0123456789"


@pytest.fixture
def gitlab_poster(monkeypatch, tmp_path):
    """ci/gitlab_mr_comment.py imported fresh, with a merge-request pipeline's variables and a report."""
    import sys

    monkeypatch.syspath_prepend(str(CI_SCRIPTS))
    saved = sys.modules.pop("gitlab_mr_comment", None)
    for name in ("CI_JOB_URL", "CI_PIPELINE_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CI_MERGE_REQUEST_IID", "7")
    monkeypatch.setenv("CI_PROJECT_ID", "42")
    monkeypatch.setenv("CI_API_V4_URL", "https://gitlab.example.test/api/v4")
    monkeypatch.setenv("THREATLINT_GITLAB_TOKEN", GITLAB_TOKEN)
    report = tmp_path / "report.md"
    report.write_text("# Review\n\nExecutive summary\n", encoding="utf-8")
    try:
        module = importlib.import_module("gitlab_mr_comment")
        yield module, ["--report", str(report), "--agent", "appsec-code-reviewer"]
    finally:
        sys.modules.pop("gitlab_mr_comment", None)
        if saved is not None:
            sys.modules["gitlab_mr_comment"] = saved


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_given_a_redirect_when_the_gitlab_note_is_posted_then_the_token_stays_put(
    servers, gitlab_poster, capsys, status
):
    start, seen, route_https = servers
    module, argv = gitlab_poster
    elsewhere = start("elsewhere", lambda _path: (200, None, b"[]"))
    start("origin", lambda path: (status, elsewhere + "/landed", b"redirect-body-marker"))
    route_https("origin")

    assert module.main(argv) == 0

    notes = "/api/v4/projects/42/merge_requests/7/notes"
    query = "?sort=asc&order_by=created_at&per_page=100&page=1"
    # The token travels as PRIVATE-TOKEN, so the recorded Authorization header is empty.
    assert seen["origin"] == [("GET", "/api/v4/user", None), ("GET", notes + query, None)]
    assert seen["elsewhere"] == []
    out, err = capsys.readouterr()
    assert out == ""
    assert err == (
        f"GitLab refused the MR comment (HTTP {status}); "
        "check the token's api scope, Reporter role and expiry.\n"
    )


def test_given_the_gitlab_poster_when_imported_then_its_opener_follows_no_redirect(gitlab_poster):
    module, _argv = gitlab_poster

    redirecting = [
        handler
        for handler in module._OPENER.handlers
        if isinstance(handler, urllib.request.HTTPRedirectHandler)
    ]

    assert len(redirecting) == 1
    assert type(redirecting[0]) is module._NoRedirect
    assert redirecting[0].redirect_request(None, None, 302, "Found", {}, "https://x.test/") is None


def _azure_comment_python():
    """The inline Python of the Azure template's 'comment on pull request' step, dedented."""
    text = AZURE_STEPS.read_text(encoding="utf-8")
    start = text.index("python3 -I - <<'PY'\n", text.index("commentOnPr, true")) + len(
        "python3 -I - <<'PY'\n"
    )
    end = text.index("\n        PY\n", start) + 1
    return textwrap.dedent(text[start:end])


def _post_azure_comment(monkeypatch, tmp_path, collection):
    report = tmp_path / "report.md"
    report.write_text("# Review\n\nExecutive summary\n", encoding="utf-8")
    variables = {
        "TL_REPORT": str(report),
        "TL_AGENT": "appsec-code-reviewer",
        "SYSTEM_COLLECTIONURI": collection + "/acme/",
        "SYSTEM_TEAMPROJECT": "shop",
        "BUILD_BUILDID": "42",
        "BUILD_REPOSITORY_ID": "repo-1",
        "SYSTEM_PULLREQUEST_PULLREQUESTID": "7",
        "SYSTEM_ACCESSTOKEN": ADO_JOB_TOKEN,
    }
    for name, value in variables.items():
        monkeypatch.setenv(name, value)
    # The program's first line rewrites sys.path in place: give it a copy to rewrite.
    monkeypatch.setattr(sys, "path", list(sys.path))
    exec(
        compile(_azure_comment_python(), "threatlint-steps.yml:comment", "exec"),
        {"__name__": "__main__"},
    )


AZURE_THREADS = "/acme/shop/_apis/git/repositories/repo-1/pullRequests/7/threads?api-version=7.1"


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_given_a_redirect_when_the_azure_template_posts_its_comment_then_the_job_token_stays_put(
    servers, monkeypatch, tmp_path, capsys, status
):
    start, seen, _route = servers
    elsewhere = start("elsewhere", lambda _path: (200, None, b"{}"))
    origin = start("origin", lambda _path: (status, elsewhere + "/landed", b"redirect-body-marker"))

    with pytest.raises(urllib.error.HTTPError) as caught:
        _post_azure_comment(monkeypatch, tmp_path, origin)

    assert caught.value.code == status
    assert "redirect-body-marker" not in str(caught.value)
    assert seen["origin"] == [("POST", AZURE_THREADS, "Bearer " + ADO_JOB_TOKEN)]
    assert seen["elsewhere"] == []
    assert capsys.readouterr().out == ""


def test_given_an_http_error_when_the_azure_template_posts_its_comment_then_it_is_raised(
    servers, monkeypatch, tmp_path
):
    start, seen, _route = servers
    origin = start("origin", lambda _path: (403, None, b"server-body-marker"))

    with pytest.raises(urllib.error.HTTPError) as caught:
        _post_azure_comment(monkeypatch, tmp_path, origin)

    assert caught.value.code == 403
    assert "server-body-marker" not in str(caught.value)
    assert len(seen["origin"]) == 1
