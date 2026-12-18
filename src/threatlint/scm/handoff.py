"""The Workbench's source-control connections for this process (THREATLINT_SCM_CREDENTIALS).

The Workbench sets the variable, JSON {"version": 1, "connections": [...]}, in one CLI child's environment
only (web/lib/scm-handoff.cjs). cli.main() calls take() before anything else runs: the variable is popped,
so git, model CLIs and other helpers never inherit it, and the parsed rows stay in this module.

While a hand-off is active it is the only source-control credential source, even when it lists nothing:
no saved login, environment token, gh, az or Parameter Store fallback. A missing connection fails closed
with a message naming the organization or host. Each row holds a ready credential only (a PAT, or a
Microsoft Entra or GitHub App installation token the Workbench minted), never a password or private key.

parse() is also the *-Shell fleet's reader (THREATLINT_XSHELL_CREDENTIALS, detect_xshell/fleet.py): one
validation for both variables. A GitHub Enterprise id is read as github with its apiBase. Messages never
hold a value. Tokens are never printed or logged.

The Workbench's private-network policy travels with the rows ("allowPrivate", web/lib/pinned-https.cjs
privateHostsAllowed): when the hand-off carries it, a row on a server a user typed (GitHub Enterprise
Server, GitLab Self-Managed, Bitbucket Data Center) is used only after its host is resolved again: a
loopback, link-local or unspecified answer is refused always, and any other non-public answer unless
allowPrivate is true. So a hosted worker never sends an organization token to its own network, even when
the name was repointed after Connect tested it. A GitLab row is chosen for the project's group: the row
whose group is the project's or an ancestor of it, else an unscoped row, never another group's.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import socket
import time
import urllib.parse
from dataclasses import dataclass, field
from types import MappingProxyType

ENV = "THREATLINT_SCM_CREDENTIALS"
SOURCE = "Workbench connection"
PROVIDERS = ("github", "azure-devops", "bitbucket", "bitbucket-server", "gitlab")
# GitHub Enterprise sessions are the GitHub adapter with their own API base.
_GITHUB_FAMILY = frozenset({"github-enterprise-cloud", "github-enterprise-server"})
# The tokenType each provider may carry: an Entra access token (Bearer) or a GitHub App installation token.
_TOKEN_TYPES = {"azure-devops": ("bearer",), "github": ("installation",)}
GITHUB_API = "https://api.github.com"
BITBUCKET_API = "https://api.bitbucket.org"
GITLAB_URL = "https://gitlab.com"
# The API base a row without apiBase gets; Bitbucket Data Center has none (GitLab goes through gitlab_login).
DEFAULT_API = MappingProxyType(
    {
        "github": GITHUB_API,
        "azure-devops": "https://dev.azure.com/{organization}",
        "bitbucket": BITBUCKET_API,
        "bitbucket-server": "",
    }
)
SAFE_ORG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
EMAIL = re.compile(r"^[^\s@:]{1,64}@[A-Za-z0-9.-]{1,189}\.[A-Za-z]{2,24}$")
# CR, LF, NUL and the other controls: a header value must be one line.
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
INVALID = f"{ENV} is not valid; reopen the review set from the Workbench"
PRIVATE_HOST = (
    "A Workbench connection's server is on a private network this deployment does not allow"
)
RESERVED_HOST = (
    "A Workbench connection's server resolves to a loopback, link-local or unspecified address"
)
UNRESOLVED_HOST = "A Workbench connection's server could not be resolved"
# The hosts that are not typed by a user: their rows need no address check.
_FIXED_HOSTS = {"github": ("api.github.com",), "gitlab": ("gitlab.com",)}


class HandoffError(RuntimeError):
    """The hand-off cannot be read or names no single connection; the message holds no value."""


@dataclass(frozen=True)
class Handed:
    id: str
    provider: str
    token: str = field(repr=False)
    organization: str = ""
    api_base: str = ""
    email: str = field(default="", repr=False)
    token_type: str = ""
    kind: str = ""
    expires_at: float | None = None


def one_line(value) -> bool:
    return isinstance(value, str) and value == value.strip() and not CONTROL.search(value)


def https_base(value: str, default: str) -> str:
    base = (value or default).rstrip("/")
    parsed = urllib.parse.urlsplit(base)
    # Any "@", "?" or "#" counts, even with nothing around it: ":pw@host", "@host", "host?" and "host#".
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or "@" in parsed.netloc
        or "?" in base
        or "#" in base
    ):
        raise HandoffError("API base must be an https:// URL without credentials or query")
    return base


def _row(item: object, index: int) -> Handed:
    number = index + 1
    if not isinstance(item, dict):
        raise HandoffError(f"Credential {number} must be an object")
    provider = item.get("provider")
    if provider in _GITHUB_FAMILY:
        provider = "github"
    if provider not in PROVIDERS or not item.get("token"):
        raise HandoffError(
            f"Credential {number} needs a provider ({', '.join(PROVIDERS)}) and a token"
        )
    token = item["token"]
    if not one_line(token):
        raise HandoffError(
            f"Credential {number}: the token must be one line without surrounding spaces"
        )
    org = str(item.get("organization") or "")
    if provider == "azure-devops" and not SAFE_ORG.match(org):
        raise HandoffError(f"Credential {number}: Azure DevOps needs a valid organization")
    if provider == "bitbucket" and not SAFE_ORG.match(org):
        raise HandoffError(f"Credential {number}: Bitbucket Cloud needs a valid workspace")
    if provider == "bitbucket-server" and not item.get("apiBase"):
        raise HandoffError(
            f"Credential {number}: Bitbucket Data Center needs its https:// base URL"
        )
    email = str(item.get("email") or "")
    if email and (provider != "bitbucket" or not EMAIL.match(email)):
        raise HandoffError(
            f"Credential {number}: an email is only used with a Bitbucket Cloud API token"
        )
    token_type = item.get("tokenType") or ""
    if token_type and token_type not in _TOKEN_TYPES.get(provider, ()):
        raise HandoffError(f"Credential {number}: this provider does not take that token type")
    expires = item.get("expiresAt")
    if expires is not None and (isinstance(expires, bool) or not isinstance(expires, int | float)):
        raise HandoffError(f"Credential {number}: expiresAt must be a time in milliseconds")
    kind = item.get("kind") or ""
    if not isinstance(kind, str):
        raise HandoffError(f"Credential {number}: kind must be text")
    if provider == "gitlab":
        # The instance URL and group path rules are gitlab_login's; its readers normalize the base.
        api_base = str(item.get("apiBase") or GITLAB_URL)
        if not one_line(api_base) or not one_line(org):
            raise HandoffError(f"Credential {number}: GitLab needs one-line base URL and group")
    else:
        api_base = https_base(
            str(item.get("apiBase") or ""), DEFAULT_API[provider].format(organization=org)
        )
    return Handed(
        str(item.get("id") or f"{provider}-{number}"),
        provider,
        token,
        org,
        api_base,
        email,
        token_type,
        kind,
        expires,
    )


def parse(raw: str, *, env_name: str = ENV) -> tuple[Handed, ...]:
    """Every row of a credentials variable, validated; raises HandoffError naming the first bad one."""
    try:
        data = json.loads(raw)
        items = data.get("connections", [])
    except (ValueError, AttributeError):
        raise HandoffError(f"{env_name} is not valid JSON") from None
    if (
        data.get("version", 1) != 1
        or not isinstance(items, list)
        or not isinstance(data.get("allowPrivate", False), bool)
    ):
        raise HandoffError(f"{env_name} has an unsupported format")
    return tuple(_row(item, index) for index, item in enumerate(items))


# None: no hand-off. A tuple (maybe empty): the rows handed to this process.
_rows: tuple[Handed, ...] | None = None
_invalid = False
# None: the hand-off carries no policy, so no address is checked. A bool: its allowPrivate.
_allow_private: bool | None = None
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")
# The resolver a custom host's address check asks; a seam for tests.
_resolve = socket.getaddrinfo


def take(environ=os.environ) -> None:
    """Pop the variable from environ and keep its rows; a bad value fails closed on first use."""
    global _rows, _invalid, _allow_private
    raw = environ.pop(ENV, None)
    _rows, _invalid, _allow_private = None, False, None
    if raw is None:
        return
    try:
        _rows = parse(raw)
        _allow_private = json.loads(raw).get("allowPrivate")
    except HandoffError:
        _rows, _invalid = (), True


def _embedded_v4(address: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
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


def _reserved(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Loopback, link-local and unspecified, in any spelling: never a source server."""
    if address.version == 6:
        embedded = _embedded_v4(address)
        if embedded is not None and int(address) > 1:
            return _reserved(embedded)
        return address.is_loopback or address.is_unspecified or address.is_link_local
    return address.is_loopback or address.is_link_local or int(address) >> 24 == 0


def _custom(row: Handed) -> bool:
    """Whether the row's server is one a user typed (GHES, GitLab Self-Managed, Bitbucket Data Center)."""
    if row.provider == "bitbucket-server":
        return True
    if row.provider not in _FIXED_HOSTS:
        return False
    host = (urllib.parse.urlsplit(row.api_base).hostname or "").lower()
    return host not in _FIXED_HOSTS[row.provider] and not (
        row.provider == "github" and host.endswith(".ghe.com")
    )


def _checked(row: Handed | None) -> Handed | None:
    """The row, once its custom host resolves only to addresses the handed policy allows."""
    if row is None or _allow_private is None or not _custom(row):
        return row
    host = urllib.parse.urlsplit(row.api_base).hostname
    try:
        answers = _resolve(host, 443, type=socket.SOCK_STREAM) if host else []
    except (OSError, UnicodeError):
        answers = []
    if not answers:
        raise HandoffError(UNRESOLVED_HOST)
    for answer in answers:
        address = ipaddress.ip_address(str(answer[4][0]).split("%", 1)[0])
        if _reserved(address):
            raise HandoffError(RESERVED_HOST)
        embedded = _embedded_v4(address) if address.version == 6 else None
        public = address.is_global and (embedded is None or embedded.is_global)
        if not _allow_private and not public:
            raise HandoffError(PRIVATE_HOST)
    return row


def active() -> bool:
    return _rows is not None


def connections() -> tuple[Handed, ...]:
    """The live handed rows (an expired minted token is left out); () without a hand-off."""
    if _invalid:
        raise HandoffError(INVALID)
    now = time.time() * 1000
    return tuple(row for row in _rows or () if row.expires_at is None or row.expires_at > now)


def _covers(row_group: str, group: str) -> bool:
    """Whether a GitLab connection scoped to row_group covers a project in group (itself or a subgroup)."""
    row_group, group = row_group.strip("/").lower(), group.strip("/").lower()
    return group == row_group or group.startswith(row_group + "/")


def find(
    provider: str, *, organization: str = "", base_url: str = "", normalize=None, group: str = ""
) -> Handed | None:
    """The handed row for an Azure DevOps organization or Bitbucket workspace (case-insensitive), or for a
    Bitbucket Data Center or GitLab instance: normalize(base) equal for both sides (the login module's own
    rule; a base it refuses matches nothing). On a GitLab instance the row of the project's group (the
    deepest one covering it) wins, then the unscoped row; another group's row is never used. Without a
    group, the unscoped row, else the only row. None when there is none; a custom host is checked first."""
    rows = [row for row in connections() if row.provider == provider]
    if provider in ("azure-devops", "bitbucket"):
        wanted = organization.lower()
        return next((row for row in rows if row.organization.lower() == wanted), None)
    if provider not in ("bitbucket-server", "gitlab") or normalize is None:
        return None

    def same(row: Handed) -> bool:
        try:
            return normalize(row.api_base) == normalize(base_url)
        except ValueError:
            return False

    matching = [row for row in rows if same(row)]
    unscoped = next((row for row in matching if not row.organization), None)
    if provider == "bitbucket-server":
        return _checked(unscoped or next(iter(matching), None))
    if group:
        covering = [
            row for row in matching if row.organization and _covers(row.organization, group)
        ]
        deepest = max(covering, key=lambda row: len(row.organization.strip("/")), default=None)
        return _checked(deepest or unscoped)
    return _checked(unscoped or (matching[0] if len(matching) == 1 else None))


def _host(row: Handed) -> str:
    return row.api_base.rstrip("/").lower()


def github(owner: str = "") -> Handed | None:
    """The GitHub row for an owner: the rows naming it, else the unscoped rows, which must be on one host.

    An AVIT names only an owner and a repository, so the host comes from the connections and is never
    guessed between two hosts; raises HandoffError when they disagree, None when nothing covers the owner."""
    rows = [row for row in connections() if row.provider == "github"]
    named = [row for row in rows if owner and row.organization.lower() == owner.lower()]
    chosen = named or [row for row in rows if not row.organization]
    if len({_host(row) for row in chosen}) > 1:
        raise HandoffError(
            "Workbench GitHub connections on more than one host could serve this repository; "
            "give each one its organization in Integrations"
        )
    return _checked(next(iter(chosen), None))


def basic(pat: str) -> str:
    """An Azure DevOps PAT as Basic with an empty username."""
    return "Basic " + base64.b64encode(f":{pat}".encode()).decode()


def ado_authorization(row: Handed) -> str:
    """Bearer for a Microsoft Entra access token (tokenType bearer), else Basic with the PAT."""
    return f"Bearer {row.token}" if row.token_type == "bearer" else basic(row.token)


def missing(what: str) -> str:
    """The fail-closed message for a hand-off without the needed connection."""
    return f"No Workbench connection for {what}"
