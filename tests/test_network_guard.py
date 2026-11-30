"""Feature: the test suite cannot reach the network.

An autouse fixture in conftest.py refuses every connection to, and every lookup of, a host that is not loopback, so a
test whose fake misses the seam the code really uses fails at once instead of sending a real request. Hosts here are
reserved names and documentation addresses: nothing below leaves the machine, with or without the guard.
"""

import contextlib
import os
import socket
import unittest.mock
import urllib.request

import pytest

PUBLIC_NAME = "threatlint-guard.example.com"
PUBLIC_ADDRESS = "192.0.2.10"


@contextlib.contextmanager
def _listener(family=socket.AF_INET, host="127.0.0.1"):
    server = socket.socket(family, socket.SOCK_STREAM)
    try:
        server.bind((host, 0))
        server.listen(4)
        yield server.getsockname()[:2]
    finally:
        server.close()


def _expect_refusal(network_guard, action, host):
    """The refusal is recorded, then cleared so the guard's end-of-test check passes."""
    assert network_guard.blocked == [(action, host)]
    network_guard.blocked.clear()


def test_given_the_guard_when_a_socket_connects_to_a_public_address_then_it_fails_naming_the_host(
    network_guard,
):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        with pytest.raises(network_guard.error) as error:
            sock.connect((PUBLIC_ADDRESS, 443))
    assert PUBLIC_ADDRESS in str(error.value)
    assert "tests must fake the transport" in str(error.value)
    _expect_refusal(network_guard, "connect to", PUBLIC_ADDRESS)


def test_given_the_guard_when_connect_ex_names_a_public_host_then_it_fails_naming_the_host(
    network_guard,
):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        with pytest.raises(network_guard.error, match=PUBLIC_NAME):
            sock.connect_ex((PUBLIC_NAME, 443))
    _expect_refusal(network_guard, "connect to", PUBLIC_NAME)


def test_given_the_guard_when_create_connection_names_a_public_host_then_it_fails_before_any_lookup(
    network_guard,
):
    with pytest.raises(network_guard.error, match="tests must fake the transport"):
        socket.create_connection((PUBLIC_NAME, 443), timeout=1)
    _expect_refusal(network_guard, "resolve", PUBLIC_NAME)


def test_given_the_guard_when_create_connection_names_a_public_address_then_it_fails(network_guard):
    with pytest.raises(network_guard.error, match=PUBLIC_ADDRESS):
        socket.create_connection((PUBLIC_ADDRESS, 443), timeout=1)
    _expect_refusal(network_guard, "connect to", PUBLIC_ADDRESS)


def test_given_the_guard_when_a_public_name_is_resolved_then_the_lookup_fails_naming_the_host(
    network_guard,
):
    with pytest.raises(network_guard.error) as error:
        socket.getaddrinfo(PUBLIC_NAME, 443)
    assert PUBLIC_NAME in str(error.value)
    assert "tests must fake the transport" in str(error.value)
    _expect_refusal(network_guard, "resolve", PUBLIC_NAME)


def test_given_the_guard_when_a_refusal_is_swallowed_then_it_is_still_recorded_for_the_end_of_test_check(
    network_guard,
):
    with contextlib.suppress(Exception):
        socket.getaddrinfo(PUBLIC_NAME, 443)
    _expect_refusal(network_guard, "resolve", PUBLIC_NAME)


def test_given_the_guard_when_the_refusal_is_raised_then_it_is_not_an_os_error(network_guard):
    assert not issubclass(network_guard.error, OSError)


def test_given_the_guard_when_connecting_to_loopback_then_every_seam_still_works(network_guard):
    with _listener() as (host, port):
        with socket.create_connection((host, port), timeout=5):
            pass
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(5)
            sock.connect((host, port))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(5)
            assert sock.connect_ex(("127.0.0.1", port)) == 0
    assert network_guard.blocked == []


def test_given_the_guard_when_loopback_names_are_resolved_then_the_lookups_succeed(network_guard):
    assert socket.getaddrinfo("localhost", 80)
    assert socket.getaddrinfo("127.0.0.1", 80)
    assert socket.getaddrinfo(None, 80)
    assert network_guard.blocked == []


def test_given_the_guard_when_an_ip_address_is_spelled_to_getaddrinfo_then_nothing_is_resolved_and_it_succeeds(
    network_guard,
):
    assert socket.getaddrinfo(PUBLIC_ADDRESS, 443)[0][4][0] == PUBLIC_ADDRESS
    assert network_guard.blocked == []


@pytest.mark.skipif(not socket.has_ipv6, reason="IPv6 is unavailable on this system")
def test_given_the_guard_when_connecting_to_ipv6_loopback_then_it_is_allowed(network_guard):
    with contextlib.ExitStack() as stack:
        try:
            address = stack.enter_context(_listener(socket.AF_INET6, "::1"))
        except OSError as error:
            pytest.skip(f"::1 cannot be bound here ({error.__class__.__name__})")
        with socket.create_connection(address, timeout=5):
            pass
    assert network_guard.blocked == []


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="no Unix domain sockets on this system")
def test_given_the_guard_when_a_unix_socket_connects_then_it_is_allowed(
    network_guard, tmp_path, monkeypatch
):
    # Bound by a relative name: a socket path may be about 100 bytes long, and macOS temp folders alone exceed that.
    monkeypatch.chdir(tmp_path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind("guard.sock")
        server.listen(1)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.connect("guard.sock")
    assert network_guard.blocked == []


def test_given_a_test_fakes_getaddrinfo_when_it_resolves_a_public_name_then_its_fake_answers(
    network_guard, monkeypatch
):
    answer = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: answer)

    assert socket.getaddrinfo(PUBLIC_NAME, 443) == answer
    assert network_guard.blocked == []


def test_given_a_test_pins_a_public_name_to_loopback_when_create_connection_runs_then_it_reaches_the_listener(
    network_guard, monkeypatch
):
    with _listener() as (host, port):
        answer = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (host, port))]
        monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: answer)
        with socket.create_connection((PUBLIC_NAME, port), timeout=5):
            pass
    assert network_guard.blocked == []


def test_given_a_test_fakes_create_connection_when_the_code_connects_then_its_fake_answers(
    network_guard,
):
    sentinel = object()
    with unittest.mock.patch.object(socket, "create_connection", return_value=sentinel):
        assert socket.create_connection((PUBLIC_NAME, 443)) is sentinel
    assert network_guard.blocked == []


def test_given_a_test_fakes_the_socket_class_when_create_connection_names_a_public_address_then_its_fake_answers(
    network_guard,
):
    # The real create_connection parses the address locally and connects the test's fake: nothing leaves the machine.
    with unittest.mock.patch.object(socket, "socket", unittest.mock.MagicMock()) as fake:
        connection = socket.create_connection((PUBLIC_ADDRESS, 443), timeout=1)
    assert connection is fake.return_value
    connection.connect.assert_called_once_with((PUBLIC_ADDRESS, 443))
    assert network_guard.blocked == []


def test_given_a_test_fakes_socket_connect_when_create_connection_names_a_public_address_then_its_fake_answers(
    network_guard, monkeypatch
):
    calls = []
    monkeypatch.setattr(socket.socket, "connect", lambda sock, address: calls.append(address))
    with socket.create_connection((PUBLIC_ADDRESS, 443), timeout=1):
        pass
    assert calls == [(PUBLIC_ADDRESS, 443)]
    assert network_guard.blocked == []


def test_given_a_test_fakes_the_socket_class_when_create_connection_names_a_public_host_then_the_lookup_is_still_refused(
    network_guard,
):
    # Without a getaddrinfo fake the name would really be resolved, so the guard still refuses it.
    with unittest.mock.patch.object(socket, "socket", unittest.mock.MagicMock()) as fake:
        with pytest.raises(network_guard.error, match=PUBLIC_NAME):
            socket.create_connection((PUBLIC_NAME, 443), timeout=1)
    fake.assert_not_called()
    _expect_refusal(network_guard, "resolve", PUBLIC_NAME)


def test_given_a_test_fakes_socket_connect_when_the_code_connects_then_its_fake_answers(
    network_guard, monkeypatch
):
    calls = []
    monkeypatch.setattr(socket.socket, "connect", lambda sock, address: calls.append(address))
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.connect((PUBLIC_ADDRESS, 443))
    assert calls == [(PUBLIC_ADDRESS, 443)]
    assert network_guard.blocked == []


PROXY_VARIABLES = (
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
)


def test_given_a_proxy_variable_points_at_a_loopback_listener_when_urllib_opens_a_public_https_url_then_it_is_refused_and_the_proxy_hears_nothing(
    network_guard, monkeypatch
):
    # A local proxy (px, cntlm, Fiddler, mitmproxy) is loopback, so only ignoring proxies keeps the target in view.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as proxy:
        proxy.bind(("127.0.0.1", 0))
        proxy.listen(4)
        host, port = proxy.getsockname()[:2]
        for name in PROXY_VARIABLES:
            monkeypatch.setenv(name, f"http://{host}:{port}")
        opener = urllib.request.build_opener()
        with pytest.raises(network_guard.error, match=PUBLIC_NAME):
            opener.open(f"https://{PUBLIC_NAME}/", timeout=1)
        proxy.setblocking(False)
        with pytest.raises(BlockingIOError):
            proxy.accept()
    _expect_refusal(network_guard, "resolve", PUBLIC_NAME)


def test_given_the_shell_sets_proxy_variables_when_the_guard_is_installed_then_none_remains_and_no_system_proxy_is_read(
    network_guard, monkeypatch
):
    for name in (*PROXY_VARIABLES, "SOCKS_PROXY"):
        monkeypatch.setenv(name, "http://127.0.0.1:3128")

    network_guard.install(monkeypatch)

    assert [name for name in os.environ if name.lower().endswith("_proxy")] == []
    # urllib's getproxies also reads the Windows registry and the macOS system proxy.
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:3128")
    assert urllib.request.getproxies() == {}


def test_given_the_guard_when_urllib_opens_a_public_https_url_then_it_is_refused_before_anything_is_sent(
    network_guard, monkeypatch
):
    # The incident this guard answers: a fake replaced urlopen while the code had moved to an opener.
    monkeypatch.setattr(urllib.request, "getproxies", dict)
    opener = urllib.request.build_opener()
    with pytest.raises(network_guard.error, match=PUBLIC_NAME):
        opener.open(f"https://{PUBLIC_NAME}/_apis/projects", timeout=1)
    _expect_refusal(network_guard, "resolve", PUBLIC_NAME)
