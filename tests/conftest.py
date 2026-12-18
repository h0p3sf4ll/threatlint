"""Keep every test away from the developer's real ~/.threatlint settings, GitHub credentials, OS keyring and the
network."""

import ipaddress
import os
import socket
import sys
import urllib.request

import pytest

_GITHUB_ENV = (
    "THREATLINT_GITHUB_APP_ID",
    "THREATLINT_GITHUB_APP_INSTALLATION_ID",
    "THREATLINT_GITHUB_APP_PRIVATE_KEY_FILE",
    "THREATLINT_GITHUB_API_URL",
    "THREATLINT_GITHUB_APP_PRIVATE_KEY_PARAMETER",
)


@pytest.fixture(autouse=True)
def _isolated_threatlint_home(monkeypatch, tmp_path_factory):
    """A private THREATLINT_HOME (tests that need their own set it again), a private folder for the files older
    builds kept in ~/.threatlint (read, and removed once moved, by keyed_store), no GitHub App env, and an empty
    token cache."""
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path_factory.mktemp("threatlint-home")))
    from threatlint.kernel import keyed_store

    older = tmp_path_factory.mktemp("older-build-home") / ".threatlint"
    monkeypatch.setattr(keyed_store, "legacy", lambda path: older / path.name)
    for name in _GITHUB_ENV:
        monkeypatch.delenv(name, raising=False)
    from threatlint import github_app

    github_app.clear_cache()
    yield
    github_app.clear_cache()


class NetworkAccessBlocked(RuntimeError):
    """A test tried to connect to, or resolve, a host that is not loopback.

    It is not an OSError, so code that turns connection failures into a friendly message cannot hide it.
    """


def _host_text(host):
    if isinstance(host, (bytes, bytearray)):
        host = bytes(host).decode("ascii", "replace")
    return str(host)


def _literal_address(host):
    """The IP address a host string spells, or None when it is a name."""
    try:
        address = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _is_loopback(host):
    text = _host_text(host)
    if text.rstrip(".").lower() == "localhost":
        return True
    address = _literal_address(text)
    return address is not None and address.is_loopback


class _NetworkGuard:
    """Socket seams that refuse every host but loopback, recording each refusal."""

    error = NetworkAccessBlocked

    def __init__(self):
        self.blocked = []
        self._socket_class = socket.socket
        self._connect = socket.socket.connect
        self._connect_ex = socket.socket.connect_ex
        self._create_connection = socket.create_connection
        self._getaddrinfo = socket.getaddrinfo

    def refuse(self, action, host):
        text = _host_text(host)
        self.blocked.append((action, text))
        raise NetworkAccessBlocked(
            f"a test tried to {action} {text!r}, which is not loopback: tests must fake the transport "
            "(the opener, urlopen, socket or getaddrinfo the code really uses), never reach the network"
        )

    def _check_socket_address(self, sock, address):
        if (
            sock.family in (socket.AF_INET, socket.AF_INET6)
            and isinstance(address, tuple)
            and address
        ):
            if not _is_loopback(address[0]):
                self.refuse("connect to", address[0])

    def install(self, monkeypatch):
        guard = self

        def connect(sock, address):
            guard._check_socket_address(sock, address)
            return guard._connect(sock, address)

        def connect_ex(sock, address):
            guard._check_socket_address(sock, address)
            return guard._connect_ex(sock, address)

        def getaddrinfo(host, *args, **kwargs):
            # Spelling out an IP address resolves nothing, and connect still checks where it leads.
            if (
                host is not None
                and not _is_loopback(host)
                and _literal_address(_host_text(host)) is None
            ):
                guard.refuse("resolve", host)
            return guard._getaddrinfo(host, *args, **kwargs)

        def create_connection(address, *args, **kwargs):
            host = address[0]
            literal = _literal_address(_host_text(host))
            # A literal is parsed locally and connected through socket.socket. Refuse it early only while the guarded
            # class and connect are in place; a test's own socket class or connect then answers instead.
            if (
                literal is not None
                and not literal.is_loopback
                and socket.socket is guard._socket_class
                and socket.socket.connect is connect
            ):
                guard.refuse("connect to", host)
            # A name is resolved through socket.getaddrinfo: this guard refuses it, or a test's own fake answers.
            if literal is None and not _is_loopback(host) and socket.getaddrinfo is getaddrinfo:
                guard.refuse("resolve", host)
            return guard._create_connection(address, *args, **kwargs)

        # A proxy on loopback would carry a request past these checks (urllib connects to the proxy and never
        # resolves the target), so no test inherits one: not from the environment, the Windows registry or the macOS
        # system settings. A test of proxy routing sets its own variables and getproxies again.
        for name in list(os.environ):
            if name.lower().endswith("_proxy"):
                monkeypatch.delenv(name, raising=False)
        monkeypatch.setattr(urllib.request, "getproxies", dict)
        monkeypatch.setattr(socket.socket, "connect", connect)
        monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
        monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
        monkeypatch.setattr(socket, "create_connection", create_connection)


@pytest.fixture(autouse=True)
def network_guard(monkeypatch):
    """No test reaches the network: connecting to, or resolving, any host but loopback fails at once.

    No proxy is inherited either: the *_proxy variables are removed and urllib.request.getproxies answers {}.

    A test that patches socket.getaddrinfo, socket.create_connection, the socket class or one of its methods itself
    replaces this guard for its own run. A refusal the code under test swallowed still fails the test when it ends,
    so one the test let through is reported twice: as its failure, and as an error at teardown.

    Not covered: UDP sends, the older resolver calls (socket.gethostbyname and its relatives), asyncio's proactor
    connects on Windows, and child processes, which only inherit the proxy-free environment.
    """
    guard = _NetworkGuard()
    guard.install(monkeypatch)
    yield guard
    if guard.blocked:
        pytest.fail(
            f"the test tried to reach the network and must fake the transport: {guard.blocked}"
        )


class _KeyringGuard:
    """Hides the real `keyring` package: `import keyring` raises ImportError, so every store takes its no-keyring path.

    A credential store reads the optional `keyring` package when its own kill switch is not set, and the switches
    differ by store (THREATLINT_NO_KEYRING, THREATLINT_PROFILE_WORKER). Where the package is installed with a working
    backend, a test that saved a synthetic credential would write it into the developer's Credential Manager,
    Keychain or Secret Service, overwriting a real entry of that name.
    """

    def install(self, monkeypatch):
        # A None entry in sys.modules makes the import fail without searching sys.path. A test that installs its own
        # fake with monkeypatch.setitem(sys.modules, "keyring", fake) replaces this entry for its own run.
        monkeypatch.setitem(sys.modules, "keyring", None)


@pytest.fixture(autouse=True)
def keyring_guard(monkeypatch):
    """No test reaches the OS keyring: the real `keyring` package cannot be imported while a test runs.

    A test that installs its own fake `keyring` module in sys.modules still reaches its fake, and sys.modules is
    restored when the test ends. Not covered: child processes, which import whatever their own sys.path offers.
    """
    guard = _KeyringGuard()
    guard.install(monkeypatch)
    return guard


@pytest.fixture
def symlink():
    """Create a symbolic link, or skip the test where the OS refuses one.

    Windows creates symlinks only with Developer Mode or administrator rights, so link-handling tests run wherever
    links can exist and are skipped, not failed, elsewhere.
    """

    def create(link, target, *, target_is_directory=False):
        try:
            link.symlink_to(target, target_is_directory=target_is_directory)
        except (OSError, NotImplementedError) as error:
            pytest.skip(
                f"symbolic links are unavailable on this system ({error.__class__.__name__})"
            )

    return create


@pytest.fixture(scope="session")
def _private_git_shadow_places(tmp_path_factory):
    """A made-up profile folder and a temporary folder inside it, both owner-only (mkdtemp makes
    them so on Windows from Python 3.12.4; an older Python gets the list from icacls), for the git
    builder's places on Windows (git_shadow.default_places): its base is made only in a private
    parent, so no test reads the developer's real profile folder or makes a folder in it."""
    import tempfile

    from threatlint import git_shadow

    home = tempfile.mkdtemp(prefix="profile-", dir=tmp_path_factory.mktemp("git-shadow-places"))
    temp = tempfile.mkdtemp(prefix="temp-", dir=home)
    if os.name == "nt" and sys.version_info < (3, 12, 4):
        for folder in (home, temp):
            git_shadow.protect_folder(folder)
    return temp, home


@pytest.fixture(autouse=True)
def _no_user_git_configuration(monkeypatch, _private_git_shadow_places):
    """The command line's Bash tool reads the user's own core.autocrlf and core.eol once per process
    on Windows (agent_tools._user_line_endings) when it makes the builder of its own git
    directories: no test reads the developer's real git configuration, and none inherits a builder
    (or what it read) from another test; a builder a test made is closed, its folder removed. The
    tests of that read call the reader with synthetic configuration files. A builder that names no
    parent takes the made-up private places (_private_git_shadow_places)."""
    from threatlint import agent_tools, git_shadow

    monkeypatch.setattr(agent_tools, "_read_user_line_endings", lambda environ: ())
    monkeypatch.setattr(agent_tools, "_shadow_builder", None)
    monkeypatch.setattr(git_shadow, "default_places", lambda: _private_git_shadow_places)
    yield
    if agent_tools._shadow_builder is not None:
        agent_tools._shadow_builder.close()


@pytest.fixture
def cli(monkeypatch):
    """threatlint.cli with plugin discovery off and the integration registry reloaded around the test.
    Not autouse; a file that needs a different cli fixture defines its own."""
    from threatlint import cli as module
    from threatlint import integrations as registry

    monkeypatch.setenv("THREATLINT_DISABLE_PLUGINS", "1")
    registry.reload()
    yield module
    registry.reload()
