"""OS-trusted certificate authorities for tools that ship their own CA list.

Corporate networks inspect TLS with a root installed in the OS store (macOS System keychain, Windows
certificate store). The AWS CLI v2, Python's urllib on macOS, and Homebrew git do not read that store,
so their requests fail with "unable to get local issuer certificate". This module exports the OS roots,
plus Python's default roots, to a private ~/.threatlint/ca-bundle-*.pem once per process and hands it to:
  - AWS CLI subprocesses (AWS_CA_BUNDLE), git (GIT_SSL_CAINFO), and urllib (ssl_context()).
An explicit AWS_CA_BUNDLE / GIT_SSL_CAINFO / SSL_CERT_FILE set by the user always wins.
"""

from __future__ import annotations

import atexit
import os
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Callable

if TYPE_CHECKING:
    from urllib.request import OpenerDirector

_MAC_KEYCHAINS = (
    "/System/Library/Keychains/SystemRootCertificates.keychain",
    "/Library/Keychains/System.keychain",
)
_bundle: str | None = None
_built = False
# Serializes the first build, so a caller racing it waits for the bundle instead of getting None.
_lock = threading.Lock()


def _remove_bundle(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass  # Best effort on exit; another tool may still have this process's file open.


def _os_roots() -> list[str]:
    """PEM certificates from the OS trust store; empty where OpenSSL already reads it (Linux)."""
    if sys.platform == "darwin":
        pems = []
        for keychain in _MAC_KEYCHAINS:
            try:
                result = subprocess.run(
                    ["/usr/bin/security", "find-certificate", "-a", "-p", keychain],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                continue
            pems.append(result.stdout)
        return pems
    if sys.platform == "win32":
        pems = []
        for store in ("ROOT", "CA"):
            try:
                for der, encoding, _trust in ssl.enum_certificates(store):  # type: ignore[attr-defined]
                    if encoding == "x509_asn":
                        pems.append(ssl.DER_cert_to_PEM_cert(der))
            except OSError:
                continue
        return pems
    return []


def ca_bundle() -> str | None:
    """Path to a PEM bundle of OS + default roots, or None when nothing extra is needed or available."""
    global _bundle, _built
    if _built:
        return _bundle
    with _lock:
        if _built:
            return _bundle
        try:
            _bundle = _export_bundle()
        finally:
            # A failed build is cached too: later callers get None rather than retrying.
            _built = True
        return _bundle


def _export_bundle() -> str | None:
    roots = [pem for pem in _os_roots() if "BEGIN CERTIFICATE" in pem]
    if not roots:
        return None
    default = ssl.get_default_verify_paths().cafile
    if default and os.path.exists(default):
        try:
            roots.append(Path(default).read_text(encoding="utf-8"))
        except OSError:
            pass
    directory = Path(os.environ.get("THREATLINT_HOME") or Path.home() / ".threatlint")
    path = None
    try:
        directory.mkdir(parents=True, exist_ok=True)
        # Each process owns an immutable bundle. Replacing one shared file races Windows
        # OpenSSL readers, even when publication uses an atomic rename.
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix=f"ca-bundle-{os.getpid()}-",
            suffix=".pem",
            dir=directory,
            delete=False,
        ) as temporary:
            path = Path(temporary.name)
            temporary.write("\n".join(roots))
    except OSError:
        if path is not None:
            _remove_bundle(path)
        return None
    atexit.register(_remove_bundle, path)
    return str(path)


def child_pythonpath(value: str) -> str:
    """The PYTHONPATH of a child process, without the entries that name a working folder.

    Python makes every entry absolute against the child's working folder at start-up, so an empty
    entry (a leading, doubled or trailing separator) or a relative one names a folder there: for a
    batch child the folder it inherits, usually the reviewed repository, and for a tool started by
    tool_env (a scanner engine, which runs in the scanned repository) that repository. -P cannot
    leave it out. An empty entry and a relative entry that resolves to this process's own working
    folder are left out; any other relative entry, such as src in a checkout, is made absolute
    against this process's working folder at the time of the call, and an absolute entry is kept
    as it is, in order. That is the folder this process read the value against only while it has
    not changed folder since it started: the package applies the rule at its first import, so a
    host that uses it as a library imports threatlint before it changes folder.
    On Windows an entry is absolute only with a drive letter and a separator or as a share: a
    rooted entry without a drive, such as /py, names a folder on the drive of the reader's
    working folder (os.path.isabs before Python 3.13 calls it absolute), so it counts as relative.
    The working folder is read only when a relative entry is met; when it cannot be read (it was
    deleted after this process started), the relative entries are left out and the absolute ones
    kept, so a value of absolute entries never depends on it.
    An empty result is read by Python as unset.
    """
    here = None
    kept = []
    for entry in value.split(os.pathsep):
        if not entry:
            continue
        if not os.path.isabs(entry) or (os.name == "nt" and not os.path.splitdrive(entry)[0]):
            try:
                here = os.path.normcase(os.getcwd()) if here is None else here
                entry = os.path.abspath(entry)
            except OSError:
                continue
            if os.path.normcase(entry) == here:
                continue
        kept.append(entry)
    return os.pathsep.join(kept)


def tool_env(base: dict[str, str] | None = None) -> dict[str, str]:
    """Environment for aws/git subprocesses with the OS roots, unless the user configured their own.

    Many of these tools are Python console scripts (Semgrep, the AWS CLI v1), and some run in a
    repository (the scanner engines), so PYTHONPATH keeps no entry that names a working folder.
    """
    env = dict(os.environ if base is None else base)
    if "PYTHONPATH" in env:
        env["PYTHONPATH"] = child_pythonpath(env["PYTHONPATH"])
    bundle = ca_bundle()
    if bundle:
        env.setdefault("AWS_CA_BUNDLE", bundle)
        env.setdefault("GIT_SSL_CAINFO", bundle)
    return env


def ssl_context() -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=os.environ.get("SSL_CERT_FILE") or None)
    bundle = None if os.environ.get("SSL_CERT_FILE") else ca_bundle()
    if bundle:
        context.load_verify_locations(cafile=bundle)
    return context


class LazyOpener:
    """A shared urllib opener built on first use, so importing its module builds no TLS context.

    The builder runs under a lock until one build succeeds, and that opener is kept. A failed build
    propagates and is not cached: the next use runs the builder again, and LazyOpener never
    substitutes another opener. A builder that calls ssl_context() can succeed the second time with
    less trust, though: ca_bundle() caches a failed export as None, so after one failed export the
    next build verifies with the default roots only (certificate verification stays on). No
    __slots__, so tests can replace `open`.
    """

    def __init__(self, build: Callable[[], OpenerDirector]) -> None:
        self._build = build
        self._opener: OpenerDirector | None = None
        self._lock = threading.Lock()

    def _get(self) -> OpenerDirector:
        opener = self._opener
        if opener is None:
            with self._lock:
                opener = self._opener
                if opener is None:
                    opener = self._opener = self._build()
        return opener

    def open(self, *args, **kwargs):
        return self._get().open(*args, **kwargs)

    @property
    def handlers(self) -> list:
        return self._get().handlers
