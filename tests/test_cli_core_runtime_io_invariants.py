"""Feature: shared transports, credential stores and installed files keep their wire contracts.

The ServiceNow opener never follows a redirect, a DefectDojo or SonarQube request never reaches a
loopback server, the Semgrep token file keeps the keys the Workbench reads, and a local install
renders agents with platform newlines and points its commands at the project's own scripts while
copying every other file byte for byte.
Modules that build a TLS opener at import are imported inside tests so the CA bundle lands in the
isolated THREATLINT_HOME.
"""

import argparse
import json
import os
import sys
import threading
import types
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


@pytest.fixture
def redirecting_server(monkeypatch):
    """A loopback server whose /start and */file answer 302 to /landed; records the requests."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            seen.append((self.path, self.headers.get("Authorization")))
            if self.path == "/start" or self.path.endswith("/file"):
                self.send_response(302)
                self.send_header("Location", "/landed")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = b'{"result": "followed"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", seen
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_given_the_shared_servicenow_opener_when_a_server_redirects_then_it_is_not_followed(
    redirecting_server,
):
    from threatlint import servicenow as sn

    origin, seen = redirecting_server
    request = urllib.request.Request(
        f"{origin}/start", headers={"Authorization": "Bearer fixture-token"}
    )
    with pytest.raises(urllib.error.HTTPError) as error:
        sn._OPENER.open(request, timeout=5)
    error.value.close()
    assert error.value.code == 302
    assert seen == [("/start", "Bearer fixture-token")]


def test_given_a_redirecting_instance_when_servicenow_json_is_requested_then_it_names_sso(
    redirecting_server,
):
    from threatlint import servicenow as sn

    origin, seen = redirecting_server
    with pytest.raises(sn.ServiceNowError) as error:
        sn._request_json(f"{origin}/start", headers={"Authorization": "Bearer fixture-token"})
    message = str(error.value)
    assert message.startswith("ServiceNow returned HTTP 302. The instance redirected")
    assert "fixture-token" not in message
    assert [path for path, _ in seen] == ["/start"]


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_given_a_tool_on_loopback_when_an_integration_request_is_made_then_nothing_is_sent(
    redirecting_server, scheme
):
    from threatlint.integrations.common import IntegrationError, request

    origin, seen = redirecting_server
    with pytest.raises(IntegrationError) as error:
        request(
            f"{origin.replace('http', scheme, 1)}/start",
            label="Synthetic",
            headers={"Authorization": "Token fixture"},
        )
    assert "fixture" not in str(error.value)
    assert seen == []


def test_given_the_no_redirect_handler_when_asked_to_redirect_then_it_declines():
    from threatlint import servicenow as sn

    assert any(isinstance(handler, sn._NoRedirect) for handler in sn._OPENER.handlers)
    declined = sn._NoRedirect().redirect_request(
        None, None, 302, "Found", {}, "https://elsewhere.test/"
    )
    assert declined is None


def test_given_a_redirecting_attachment_when_sctask_downloads_it_then_the_token_stays_put(
    redirecting_server,
):
    from threatlint import sctask

    origin, seen = redirecting_server
    attachment = "a" * 32
    with pytest.raises(urllib.error.HTTPError) as error:
        sctask._download(origin, "fixture-token", attachment)
    error.value.close()
    assert error.value.code == 302
    assert seen == [(f"/api/now/attachment/{attachment}/file", "Bearer fixture-token")]


@pytest.fixture
def profile_worker(monkeypatch, tmp_path):
    from threatlint import semgrep_platform as sp

    home = tmp_path / "profile-home"
    monkeypatch.setenv("THREATLINT_HOME", str(home))
    monkeypatch.setenv("THREATLINT_PROFILE_WORKER", "1")
    # If the worker rule regressed, a real keyring would be touched; this one fails the test.
    host_keyring = types.SimpleNamespace(
        get_keyring=lambda: pytest.fail("a web profile must not inspect the host keyring")
    )
    monkeypatch.setitem(sys.modules, "keyring", host_keyring)
    return sp, home / "semgrep.json"


def test_given_a_profile_worker_when_a_semgrep_token_is_saved_then_the_file_has_workbench_keys(
    profile_worker,
):
    sp, store = profile_worker
    assert sp.save_token("t" * 40, "example-deployment") == str(store)
    saved = json.loads(store.read_text(encoding="utf-8"))
    assert list(saved) == ["deployment", "storage", "encryptedToken"]
    assert saved["deployment"] == "example-deployment" and saved["storage"] == "file"
    assert sp.saved_token() == ("t" * 40, str(store))


def test_given_a_workbench_written_semgrep_file_when_the_cli_reads_it_then_the_token_is_used(
    profile_worker,
):
    sp, store = profile_worker
    store.parent.mkdir(parents=True)
    written = {"token": "w" * 40, "deployment": "wb-deployment", "storage": "file"}
    store.write_text(json.dumps(written, indent=2) + "\n", encoding="utf-8")
    assert sp.saved_token() == ("w" * 40, str(store))


def test_given_a_local_claude_install_when_written_then_agents_and_commands_render_others_copy(
    tmp_path,
):
    from threatlint import installation
    from threatlint.skills import contract_context

    args = argparse.Namespace(
        local=True,
        directory=str(tmp_path),
        yes=True,
        quiet=True,
        lmstudio=False,
        copilot=False,
        codex=False,
    )
    assert installation.cmd_install(args) == 0
    base = tmp_path / ".claude"
    for source in sorted(installation._AGENTS_SRC.iterdir()):
        text = source.read_text(encoding="utf-8") + contract_context(source.stem) + "\n"
        # Path.write_text translates "\n" to os.linesep: CRLF on Windows, LF elsewhere.
        expected = text.replace("\n", os.linesep).encode("utf-8")
        assert (base / "agents" / source.name).read_bytes() == expected, source.name
    # A project install calls the scripts installed beside it: only that path differs from the
    # packaged command, and the bytes stay LF on every platform.
    for source in sorted(installation._COMMANDS_SRC.iterdir()):
        installed = (base / "commands" / source.name).read_bytes()
        expected = source.read_bytes().replace(b"~/.claude/scripts/", b".claude/scripts/")
        assert installed == expected, source.name
        assert b"\r" not in installed, source.name
        assert b"~/.claude/scripts/" not in installed, source.name
    copies = [
        (installation._SCRIPTS_SRC, base / "scripts"),
        (installation._SKILLS_SRC, base / "skills"),
    ]
    for source_dir, target_dir in copies:
        files = sorted(path for path in source_dir.rglob("*") if path.is_file())
        # A byte-code cache appears beside a script once something imports it; it is not installed.
        for source in (path for path in files if "__pycache__" not in path.parts):
            target = target_dir / source.relative_to(source_dir)
            assert target.read_bytes() == source.read_bytes(), str(target)
        assert not list(target_dir.rglob("__pycache__")), str(target_dir)
    for name in ("agent-skills.json", "agent-contracts.json"):
        assert (base / name).read_bytes() == (installation._DATA / name).read_bytes()


def test_given_a_user_wide_claude_install_when_written_then_commands_keep_their_packaged_bytes(
    tmp_path, monkeypatch
):
    from threatlint import installation

    # The user-wide destination is the home folder; the seam points it at a temporary one.
    base = tmp_path / "home" / ".claude"
    monkeypatch.setattr(installation, "_claude_base", lambda args: base)
    args = argparse.Namespace(
        local=False,
        directory=None,
        yes=True,
        quiet=True,
        lmstudio=False,
        copilot=False,
        codex=False,
    )
    assert installation.cmd_install(args) == 0
    sources = sorted(path for path in installation._COMMANDS_SRC.iterdir() if path.is_file())
    assert any(b"~/.claude/scripts/" in source.read_bytes() for source in sources)
    for source in sources:
        assert (base / "commands" / source.name).read_bytes() == source.read_bytes(), source.name
