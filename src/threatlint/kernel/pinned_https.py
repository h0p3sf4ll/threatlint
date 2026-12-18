"""An HTTPS opener for a server a user typed: its address is checked, then the socket connects only there.

The Python side of the Workbench's web/lib/pinned-https.cjs (resolveHost, pinnedFetch, privateHostsAllowed),
used by the DefectDojo and SonarQube integrations (integrations.common.request). Before every request the
host is resolved once; a loopback, link-local (169.254.169.254, the cloud metadata address, among them) or
unspecified answer is refused always, in any spelling (IPv4 embedded in IPv6 included), and any other
non-public answer unless private_hosts_allowed(). The connection is then made to exactly the addresses
checked, so a name repointed between the check and the connect cannot move it, and TLS still verifies the
certificate for the name. The opener refuses plain http and proxies; its caller passes the redirect handler
(integrations.common passes transport.NoRedirect, so a 3xx is never followed). Standard library only, as
every kernel module is.

The private-network policy (private_hosts_allowed):
  - THREATLINT_INTEGRATIONS_ALLOW_PRIVATE_HOSTS, when set, is the decision: "1" allows private networks,
    any other value refuses them. The Workbench sets it on every DefectDojo and SonarQube CLI child
    (web/lib/scanner-batch.cjs) to its own privateHostsAllowed(), so both runtimes apply one rule.
  - Otherwise privateHostsAllowed()'s rule: a profile worker (THREATLINT_PROFILE_WORKER) allows them only
    with THREATLINT_SCM_ALLOW_PRIVATE_HOSTS=1; the CLI on a desktop or local install allows them.

scm.handoff shares the address rules (embedded_v4, reserved, public) for its own check of handed rows.
"""

from __future__ import annotations

import functools
import http.client
import ipaddress
import os
import socket
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import ssl

ALLOW_PRIVATE_ENV = "THREATLINT_INTEGRATIONS_ALLOW_PRIVATE_HOSTS"
SCM_ALLOW_PRIVATE_ENV = "THREATLINT_SCM_ALLOW_PRIVATE_HOSTS"
PROFILE_WORKER_ENV = "THREATLINT_PROFILE_WORKER"

PRIVATE = (
    "resolves to a private network address, which this deployment does not allow. "
    "Use a publicly reachable URL or the desktop app"
)
RESERVED = "resolves to a loopback, link-local or unspecified address, which is never allowed"
UNRESOLVED = "could not be resolved"

_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")


def _resolve(host: str, port: int, **kwargs):
    """The resolver the check asks; a seam for tests. socket.getaddrinfo is looked up on every call."""
    return socket.getaddrinfo(host, port, **kwargs)


Address = ipaddress.IPv4Address | ipaddress.IPv6Address


class RefusedAddress(ValueError):
    """The host resolved to an address the policy refuses, or not at all; the message names no credential."""


def embedded_v4(address: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """The IPv4 address an IPv6 spelling carries: mapped, compatible, translated, NAT64, 6to4 or Teredo."""
    if address.ipv4_mapped:
        return address.ipv4_mapped
    if address.sixtofour:
        return address.sixtofour
    if address.teredo:
        return address.teredo[1]
    value = int(address)
    # ::a.b.c.d (compatible), ::ffff:0:a.b.c.d (translated), 64:ff9b::/96 and 64:ff9b:1::/48 (NAT64).
    if value >> 32 in (0, 0xFFFF0000, 0x0064FF9B << 64) or address in _NAT64_LOCAL:
        return ipaddress.IPv4Address(value & 0xFFFFFFFF)
    return None


def reserved(address: Address) -> bool:
    """Loopback, link-local and unspecified, in any spelling: never a server a user typed."""
    if address.version == 6:
        embedded = embedded_v4(address)
        if embedded is not None and int(address) > 1:
            return reserved(embedded)
        return address.is_loopback or address.is_unspecified or address.is_link_local
    return address.is_loopback or address.is_link_local or int(address) >> 24 == 0


def public(address: Address) -> bool:
    """A globally routable address, and so is any IPv4 address it carries."""
    embedded = embedded_v4(address) if address.version == 6 else None
    return address.is_global and (embedded is None or embedded.is_global)


def private_hosts_allowed(environ: Mapping[str, str] = os.environ) -> bool:
    """Whether a server may resolve to a private network address (see the module docstring)."""
    handed = environ.get(ALLOW_PRIVATE_ENV)
    if handed is not None:
        return handed == "1"
    if environ.get(PROFILE_WORKER_ENV):
        return environ.get(SCM_ALLOW_PRIVATE_ENV) == "1"
    return True


def checked_addresses(host: str, port: int, *, allow_private: bool) -> list[str]:
    """The host's addresses, each one allowed; raises RefusedAddress otherwise. Resolved once, deduplicated."""
    try:
        answers = _resolve(host, port, type=socket.SOCK_STREAM) if host else []
    except (OSError, UnicodeError):
        answers = []
    addresses = list(dict.fromkeys(str(answer[4][0]).split("%", 1)[0] for answer in answers))
    if not addresses:
        raise RefusedAddress(UNRESOLVED)
    parsed = [ipaddress.ip_address(address) for address in addresses]
    if any(reserved(address) for address in parsed):
        raise RefusedAddress(RESERVED)
    if not allow_private and not all(public(address) for address in parsed):
        raise RefusedAddress(PRIVATE)
    return addresses


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """An HTTPS connection to the host's name (SNI and certificate) at addresses already checked."""

    def __init__(self, host: str, *, addresses: list[str], **kwargs) -> None:
        super().__init__(host, **kwargs)
        self._addresses = addresses
        self._create_connection = self._connect_pinned

    def _connect_pinned(self, address, timeout=None, source_address=None):
        error: OSError | None = None
        for candidate in self._addresses:
            try:
                return socket.create_connection((candidate, address[1]), timeout, source_address)
            except OSError as exc:
                error = exc
        raise error or OSError("No address to connect to")


class PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """Checks the request's host under the policy read at request time, then connects only there."""

    def https_open(self, req):
        url = urllib.parse.urlsplit(req.full_url)
        addresses = checked_addresses(
            url.hostname or "", url.port or 443, allow_private=private_hosts_allowed()
        )
        connection = functools.partial(PinnedHTTPSConnection, addresses=addresses)
        return self.do_open(connection, req, context=self._context)


class RefusePlainHTTP(urllib.request.HTTPHandler):
    def http_open(self, req):
        raise urllib.error.URLError("only https:// is allowed")


def opener(
    context: ssl.SSLContext | None, *, redirects: urllib.request.HTTPRedirectHandler
) -> urllib.request.OpenerDirector:
    """A new opener: pinned HTTPS verified with context, the given redirect handler (a redirect followed is
    checked and pinned again), no plain http, no proxy."""
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        redirects,
        RefusePlainHTTP(),
        PinnedHTTPSHandler(context=context),
    )
