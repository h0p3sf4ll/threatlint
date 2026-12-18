"""Feature: the shared ServiceNow and Semgrep HTTPS openers keep their trust and redirect contracts.

Characterisation pins for making the openers lazy: both openers verify with Threatlint's TLS context,
both refuse redirects with their own module's handler, both resolve trust the same way, and the CA
bundle keeps its cache-a-failure-once meaning. Child processes get a private THREATLINT_HOME and
home directory, so no test touches the developer's real state.
"""

from __future__ import annotations

import os
import ssl
import subprocess
import sys
import urllib.request
from pathlib import Path

import pytest

from threatlint import tls

SRC = Path(__file__).resolve().parents[1] / "src"


def _child_env(tmp_path: Path, **extra: str) -> dict[str, str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in ("SSL_CERT_FILE", "SSL_CERT_DIR", "AWS_CA_BUNDLE", "GIT_SSL_CAINFO")
    }
    env.update(
        PYTHONPATH=str(SRC),
        THREATLINT_HOME=str(tmp_path / "home"),
        HOME=str(tmp_path),
        USERPROFILE=str(tmp_path),
        THREATLINT_DISABLE_PLUGINS="1",
    )
    env.update(extra)
    return env


def _run_child(tmp_path: Path, args: list[str], **extra: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, *args],
        env=_child_env(tmp_path, **extra),
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def _https_contexts(opener) -> list:
    return [
        handler._context
        for handler in opener.handlers
        if isinstance(handler, urllib.request.HTTPSHandler)
    ]


_SENTINEL_CHILD = """
import urllib.request
from threatlint import tls
sentinel = object()
tls.ssl_context = lambda: sentinel
from threatlint import semgrep_platform as sp, servicenow as sn
for module in (sn, sp):
    handlers = module._OPENER.handlers
    assert any(isinstance(h, module._NoRedirect) for h in handlers), module.__name__
    contexts = [h._context for h in handlers if isinstance(h, urllib.request.HTTPSHandler)]
    assert contexts and all(c is sentinel for c in contexts), module.__name__
print("both-openers-use-the-patched-context", flush=True)
"""


def test_given_tls_ssl_context_patched_before_the_first_build_when_both_openers_build_then_both_use_it(
    tmp_path,
):
    result = _run_child(tmp_path, ["-c", _SENTINEL_CHILD])
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "both-openers-use-the-patched-context"


# Both modules are imported before the patch, so a builder that used a name bound at import (such as
# semgrep_platform's `ssl_context` re-export) would still see the real function and fail this scenario.
_PATCHED_AFTER_IMPORT_CHILD = """
import urllib.request
from threatlint import tls
from threatlint import semgrep_platform as sp, servicenow as sn
sentinel = object()
tls.ssl_context = lambda: sentinel
for module in (sn, sp):
    handlers = module._OPENER.handlers
    assert any(isinstance(h, module._NoRedirect) for h in handlers), module.__name__
    contexts = [h._context for h in handlers if isinstance(h, urllib.request.HTTPSHandler)]
    assert contexts and all(c is sentinel for c in contexts), module.__name__
print("both-openers-use-the-patched-context", flush=True)
"""


def test_given_tls_ssl_context_patched_after_import_but_before_the_first_build_when_both_openers_build_then_both_use_it(
    tmp_path,
):
    result = _run_child(tmp_path, ["-c", _PATCHED_AFTER_IMPORT_CHILD])
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "both-openers-use-the-patched-context"


def test_given_the_semgrep_opener_when_built_then_it_refuses_redirects_with_its_own_handler():
    from threatlint import semgrep_platform as sp

    assert any(isinstance(handler, sp._NoRedirect) for handler in sp._OPENER.handlers)


@pytest.mark.parametrize("module_name", ["threatlint.servicenow", "threatlint.semgrep_platform"])
def test_given_any_test_order_when_a_cached_opener_is_inspected_then_it_verifies_and_refuses_redirects(
    module_name,
):
    import importlib

    module = importlib.import_module(module_name)
    opener = module._OPENER
    assert any(isinstance(handler, module._NoRedirect) for handler in opener.handlers)
    contexts = _https_contexts(opener)
    assert contexts
    for context in contexts:
        assert isinstance(context, ssl.SSLContext)
        assert context.verify_mode == ssl.CERT_REQUIRED
        assert context.check_hostname is True


def test_given_os_roots_raise_when_the_bundle_is_first_requested_then_later_callers_get_none(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(tls, "_built", False)
    monkeypatch.setattr(tls, "_bundle", None)

    def broken_roots():
        raise RuntimeError("synthetic trust store failure")

    monkeypatch.setattr(tls, "_os_roots", broken_roots)
    with pytest.raises(RuntimeError, match="synthetic trust store failure"):
        tls.ca_bundle()
    assert tls.ca_bundle() is None
    assert tls._built is True
    assert not (tmp_path / "home").exists() or list((tmp_path / "home").iterdir()) == []


# The openers are built on first use, so a missing SSL_CERT_FILE no longer stops commands that make
# no HTTPS request; the error waits for the first request (see the scenarios below).
def test_given_a_missing_ssl_cert_file_when_the_version_is_requested_then_it_prints_the_version(
    tmp_path,
):
    from threatlint import __version__

    missing = tmp_path / "missing.pem"
    result = _run_child(tmp_path, ["-m", "threatlint", "--version"], SSL_CERT_FILE=str(missing))
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == f"threatlint {__version__}"


_IMPORT_CHILD = """
import os, sys
from pathlib import Path
from threatlint import tls
tls._os_roots = lambda: [Path(sys.argv[1]).read_text(encoding="utf-8")]
from threatlint import cli
cli.build_parser()
home = Path(os.environ["THREATLINT_HOME"])
print(repr((tls._built, sorted(p.name for p in home.glob("ca-bundle-*.pem")))), flush=True)
"""

_SYNTHETIC_ROOT = Path(__file__).resolve().parent / "fixtures" / "py-avit-servicenow" / "root.pem"


def test_given_a_fresh_process_when_the_cli_parser_is_built_then_no_trust_store_is_read(tmp_path):
    result = _run_child(tmp_path, ["-c", _IMPORT_CHILD, str(_SYNTHETIC_ROOT)])
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "(False, [])"


_FIRST_REQUEST_CHILD = """
import socket, sys
def refuse(*args, **kwargs):
    print("REQUEST-SENT", flush=True)
    raise OSError("synthetic: no network in tests")
socket.create_connection = refuse
family = sys.argv[1]
# Assembled at run time, so a traceback quoting this source can never contain the value.
secret = "-".join(("SYNTHETIC", "SECRET", "0123456789abcdef"))
if family == "servicenow":
    from threatlint import servicenow
    servicenow._request_json(
        "https://example.service-now.com/oauth_token.do",
        data=("client_secret=" + secret).encode(),
        headers={"Authorization": "Bearer " + secret},
        method="POST",
    )
elif family == "integration":
    from threatlint.integrations import common
    common.request(
        "https://dojo.example.test/api/v2/findings/",
        label="DefectDojo",
        headers={"Authorization": "Token " + secret},
    )
else:
    from threatlint import semgrep_platform
    semgrep_platform.call("/api/v1/deployments", secret)
print("RETURNED", flush=True)
"""


@pytest.mark.parametrize("family", ["integration", "semgrep"])
def test_given_a_missing_ssl_cert_file_when_the_first_request_is_made_then_it_fails_unwrapped_and_unsent(
    tmp_path, family
):
    missing = tmp_path / "missing.pem"
    result = _run_child(
        tmp_path,
        ["-c", _FIRST_REQUEST_CHILD, family],
        SSL_CERT_FILE=str(missing),
        THREATLINT_SEMGREP_API="https://127.0.0.1:9",
    )
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr.strip().splitlines()[-1].startswith("FileNotFoundError: ")
    assert "SYNTHETIC-SECRET-0123456789abcdef" not in result.stderr


def test_given_a_missing_ssl_cert_file_when_the_first_servicenow_request_is_made_then_it_names_the_tls_setup_unsent(
    tmp_path,
):
    """ServiceNow builds its opener before the first attempt, so a trust store that cannot be loaded is a plain
    ServiceNowError with the TLS hint: not retried, and not reported as a lost reply."""
    missing = tmp_path / "missing.pem"
    result = _run_child(
        tmp_path, ["-c", _FIRST_REQUEST_CHILD, "servicenow"], SSL_CERT_FILE=str(missing)
    )
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr.strip().splitlines()[-1] == (
        "threatlint.servicenow.ServiceNowError: Could not set up TLS for ServiceNow at example.service-now.com: "
        "[Errno 2] No such file or directory. ServiceNow did not receive the request. "
        "If a proxy inspects TLS, its CA certificate must be trusted by the system."
    )
    assert "retrying" not in result.stderr
    assert "SYNTHETIC-SECRET-0123456789abcdef" not in result.stderr


def _race(callers: int, target) -> list:
    import threading

    results: list = [None] * callers
    errors: list = []

    def call(index):
        try:
            results[index] = target()
        except Exception as error:  # noqa: BLE001 - reported below
            errors.append(error)

    threads = [threading.Thread(target=call, args=(index,)) for index in range(callers)]
    return results, errors, threads


def test_given_slow_os_roots_when_two_threads_first_request_the_bundle_then_both_share_one_path(
    monkeypatch, tmp_path
):
    import threading
    import time

    root = "-----BEGIN CERTIFICATE-----\nsynthetic-root\n-----END CERTIFICATE-----"
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(tls, "_built", False)
    monkeypatch.setattr(tls, "_bundle", None)
    entered = threading.Event()
    reads = []

    def slow_roots():
        reads.append(1)
        entered.set()
        time.sleep(0.3)
        return [root]

    monkeypatch.setattr(tls, "_os_roots", slow_roots)
    cleanup = []
    monkeypatch.setattr(tls.atexit, "register", lambda callback, path: cleanup.append(path))
    results, errors, threads = _race(2, tls.ca_bundle)
    threads[0].start()
    assert entered.wait(10)
    threads[1].start()
    for thread in threads:
        thread.join(10)
    assert errors == []
    assert results[0] is not None
    assert results == [results[0], results[0]]
    assert reads == [1]
    assert len(cleanup) == 1
    for path in cleanup:
        tls._remove_bundle(path)


def test_given_no_os_roots_when_callers_race_for_the_bundle_then_all_get_none_and_it_is_cached(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(tls, "_built", False)
    monkeypatch.setattr(tls, "_bundle", None)
    monkeypatch.setattr(tls, "_os_roots", list)
    results, errors, threads = _race(8, tls.ca_bundle)
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert errors == []
    assert results == [None] * 8
    assert tls._built is True
