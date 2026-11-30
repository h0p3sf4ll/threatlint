"""Feature: a shared HTTPS opener is built once, on first use, and never falls back to another opener.

LazyOpener stands in for a module-level urllib opener so that importing a module builds no TLS
context. A failed build is retried on the next use; when the OS roots failed to export, that retry
verifies with the default roots only. These scenarios use counting builders and fake openers;
nothing touches the network.
"""

from __future__ import annotations

import os
import ssl
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

import pytest

from threatlint import tls


class FakeOpener:
    def __init__(self):
        self.calls = []
        self.handlers = ["synthetic-handler"]

    def open(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        return "synthetic-response"


def counting(build=FakeOpener):
    built = []

    def builder():
        opener = build()
        built.append(opener)
        return opener

    return builder, built


def test_given_a_lazy_opener_with_a_counting_builder_when_it_is_constructed_then_nothing_is_built():
    builder, built = counting()
    tls.LazyOpener(builder)
    assert built == []


def test_given_a_lazy_opener_when_open_is_called_twice_then_one_build_serves_both_calls():
    builder, built = counting()
    proxy = tls.LazyOpener(builder)
    assert proxy.open("request-1", timeout=5) == "synthetic-response"
    assert proxy.open("request-2", timeout=5) == "synthetic-response"
    assert len(built) == 1
    assert built[0].calls == [(("request-1",), {"timeout": 5}), (("request-2",), {"timeout": 5})]


def test_given_a_lazy_opener_when_handlers_are_read_then_they_are_the_built_openers_handlers():
    builder, built = counting()
    proxy = tls.LazyOpener(builder)
    assert proxy.handlers == ["synthetic-handler"]
    assert proxy.handlers is built[0].handlers
    assert len(built) == 1


def test_given_eight_threads_opening_a_new_lazy_opener_at_once_then_the_builder_runs_once():
    def slow():
        time.sleep(0.05)
        return FakeOpener()

    builder, built = counting(slow)
    proxy = tls.LazyOpener(builder)
    start = threading.Barrier(8)
    results = []

    def call():
        start.wait(10)
        results.append(proxy.open("request"))

    threads = [threading.Thread(target=call) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert results == ["synthetic-response"] * 8
    assert len(built) == 1


def test_given_a_builder_that_raises_when_open_is_called_then_it_propagates_and_is_retried(
    monkeypatch,
):
    attempts = []

    def broken():
        attempts.append(1)
        raise OSError("synthetic trust failure")

    monkeypatch.setattr(
        urllib.request,
        "build_opener",
        lambda *args: pytest.fail("a failed build must never fall back to another opener"),
    )
    monkeypatch.setattr(
        urllib.request, "urlopen", lambda *args, **kwargs: pytest.fail("no default opener")
    )
    proxy = tls.LazyOpener(broken)
    with pytest.raises(OSError, match="synthetic trust failure"):
        proxy.open("request")
    with pytest.raises(OSError, match="synthetic trust failure"):
        proxy.handlers  # noqa: B018 - the property is what is under test
    assert attempts == [1, 1]


def test_given_open_replaced_with_monkeypatch_when_open_is_called_then_the_fake_receives_it(
    monkeypatch,
):
    builder, built = counting()
    proxy = tls.LazyOpener(builder)
    seen = []
    monkeypatch.setattr(proxy, "open", lambda *args, **kwargs: seen.append((args, kwargs)))
    proxy.open("request", timeout=3)
    assert seen == [(("request",), {"timeout": 3})]
    assert built == []


def test_given_tls_is_imported_in_a_fresh_interpreter_then_urllib_request_is_not_imported():
    src = Path(__file__).resolve().parents[1] / "src"
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; from threatlint import tls; print('urllib.request' in sys.modules)",
        ],
        env={**os.environ, "PYTHONPATH": str(src)},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "False"


def test_given_the_bundle_export_raised_once_when_the_opener_is_built_again_then_it_verifies_with_the_default_roots(
    monkeypatch,
):
    from threatlint import servicenow  # noqa: PLC0415 - its builder is the product's own

    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.setattr(tls, "_built", False)
    monkeypatch.setattr(tls, "_bundle", None)
    exports, loaded = [], []

    def broken_export():
        exports.append(1)
        raise OSError("synthetic trust store failure")

    real_load = ssl.SSLContext.load_verify_locations

    def load_verify_locations(context, cafile=None, *args, **kwargs):
        # Windows loads its default roots as cadata through here too; only a file is an exported bundle.
        if cafile is not None:
            loaded.append(cafile)
        return real_load(context, cafile, *args, **kwargs)

    monkeypatch.setattr(tls, "_export_bundle", broken_export)
    monkeypatch.setattr(ssl.SSLContext, "load_verify_locations", load_verify_locations)
    proxy = tls.LazyOpener(servicenow._opener)

    with pytest.raises(OSError, match="synthetic trust store failure"):
        proxy.handlers  # noqa: B018 - the property is what is under test
    handlers = proxy.handlers

    assert exports == [1]
    assert loaded == []
    contexts = [h._context for h in handlers if isinstance(h, urllib.request.HTTPSHandler)]
    assert len(contexts) == 1
    assert contexts[0].verify_mode == ssl.CERT_REQUIRED and contexts[0].check_hostname is True
