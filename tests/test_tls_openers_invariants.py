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


# Defect, pinned as it is today: importing servicenow builds its opener, which reads SSL_CERT_FILE,
# so a missing file crashes even `threatlint --version` before argparse runs.
def test_given_a_missing_ssl_cert_file_when_the_version_is_requested_then_it_crashes(tmp_path):
    missing = tmp_path / "missing.pem"
    result = _run_child(tmp_path, ["-m", "threatlint", "--version"], SSL_CERT_FILE=str(missing))
    assert result.returncode != 0
    assert "FileNotFoundError" in result.stderr
    assert "threatlint " not in result.stdout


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
