"""Base class and safety rails for secret validators.

A secret validator answers one question for the FP reviewer: **is this detected credential live right now?**

Safety contract (enforced here, not left to each validator):
  - A validator may contact only the HTTPS hosts it declares in `hosts`. Hosts are fixed provider API endpoints;
    a credential is never sent to a host taken from the scanned content, the finding, or a configuration file
    (that would let a crafted repository exfiltrate it).
  - Redirects are refused, every request has a short timeout, and responses are capped in size.
  - Only read-only identity / introspection calls are allowed (e.g. GET /user, Slack auth.test, AWS STS
    GetCallerIdentity). Validators must never create, change, or delete anything with the credential.
  - The secret value never leaves this module in output: results carry a masked form and a SHA-256 fingerprint.
    Identity details are limited to the fields a validator explicitly whitelists, truncated.
  - Validation can be switched off with THREATLINT_SECRET_VALIDATION=off (also 0, false, no or disabled). Every
    candidate then reports UNVERIFIED and nothing is sent.

Statuses: VALID (the provider accepted the credential), INVALID (the provider rejected it: revoked, expired, or
never real), UNVERIFIED (no validator, validation disabled, network failure, rate limit, or an unexpected answer).
UNVERIFIED is never evidence either way.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping

from threatlint.integrations.common import Integration

KIND = "secret-validation"
VALID, INVALID, UNVERIFIED = "VALID", "INVALID", "UNVERIFIED"
STATUSES = (VALID, INVALID, UNVERIFIED)
TIMEOUT_S = 15
MAX_RESPONSE = 256 * 1024
_IDENTITY_MAX = 120
USER_AGENT = "threatlint-secret-validation"
OFF_SWITCH = "THREATLINT_SECRET_VALIDATION"
_OFF_VALUES = frozenset({"off", "0", "false", "no", "disabled"})


def switched_off(environ: Mapping[str, str] | None = None) -> bool:
    """True when the user has switched validation off; no credential is sent anywhere then."""
    value = (os.environ if environ is None else environ).get(OFF_SWITCH, "")
    return value.strip().lower() in _OFF_VALUES


def fingerprint(secret: str) -> str:
    """A non-reversible identifier for correlating the same credential across findings."""
    return "sha256:" + hashlib.sha256(secret.encode("utf-8")).hexdigest()[:16]


def mask(secret: str) -> str:
    """Enough to recognise the credential type and tell two apart; never enough to use it."""
    if len(secret) >= 24:
        return f"{secret[:4]}…{secret[-4:]} ({len(secret)} chars)"
    return f"…({len(secret)} chars)"


@dataclasses.dataclass
class Candidate:
    """One credential found in the scanned text. `secret` and `extra` stay in memory only."""

    validator: str
    secret: str
    line: int = 0
    extra: dict = dataclasses.field(default_factory=dict, repr=False)

    def __repr__(self) -> str:  # never print the value, even in a traceback
        return f"Candidate(validator={self.validator!r}, secret={mask(self.secret)!r}, line={self.line})"


@dataclasses.dataclass
class Result:
    status: str
    detail: str = ""
    identity: dict = dataclasses.field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        self.detail = re.sub(r"\s+", " ", str(self.detail or ""))[:300]
        self.identity = {
            str(key)[:40]: str(value)[:_IDENTITY_MAX]
            for key, value in (self.identity or {}).items()
            if value not in (None, "")
        }


@dataclasses.dataclass
class Response:
    status: int
    headers: dict
    body: bytes

    def json(self):
        try:
            return json.loads(self.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None

    def header(self, name: str) -> str:
        return str(self.headers.get(name.lower(), ""))


class HostNotAllowed(RuntimeError):
    pass


def _without_secret(text: str, candidate: Candidate) -> str:
    """The last rail for a refusal message: mask the credential if it got in, for example as a host name.

    Host names are lower-cased before they are reported, so the match ignores case."""
    paired = getattr(candidate, "extra", None) or {}
    for value in (candidate.secret, *(item for item in paired.values() if isinstance(item, str))):
        if value:
            text = re.sub(
                re.escape(value), lambda _match, value=value: mask(value), text, flags=re.IGNORECASE
            )
    return text


HTTPS_PORT = 443


def _authority(host: str, port: int | None) -> str:
    """How an allowed destination is written: the host alone on the HTTPS port, otherwise host:port."""
    return host if port in (None, HTTPS_PORT) else f"{host}:{port}"


def _declared(host: str) -> str:
    """A validator's declared host in that same form. "api.example.com" means its HTTPS port only."""
    name, colon, port = host.lower().rpartition(":")
    return _authority(name, int(port)) if colon and port.isdigit() else host.lower()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D102 - refuse every redirect
        return None


class LockedHTTP:
    """HTTPS client that can reach only the validator's declared hosts and never follows redirects."""

    def __init__(self, hosts: tuple[str, ...]):
        self.hosts = frozenset(_declared(host) for host in hosts)
        from threatlint.tls import ssl_context  # noqa: PLC0415

        self._opener = urllib.request.build_opener(
            _NoRedirect, urllib.request.HTTPSHandler(context=ssl_context())
        )

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        data: bytes | None = None,
    ) -> Response:
        parts = urllib.parse.urlsplit(url)
        # A refusal names at most the host. It never quotes the URL, whose path or query may carry the secret.
        if parts.scheme != "https":
            raise HostNotAllowed("only https URLs are allowed for validation")
        host = (parts.hostname or "").lower()
        if not host:
            raise HostNotAllowed("the URL has no host")
        try:
            port = parts.port
        except (
            ValueError
        ):  # not a number, or out of range: urllib would re-parse this authority differently
            raise HostNotAllowed("the URL has an invalid port") from None
        authority = _authority(host, port)
        if authority not in self.hosts:
            raise HostNotAllowed(f"{authority!r} is not one of this validator's hosts")
        if "@" in parts.netloc:  # any user information, even empty
            raise HostNotAllowed("a URL with user information is not allowed for validation")
        if method not in ("GET", "POST", "HEAD"):
            raise HostNotAllowed(f"method {method} is not allowed for validation")
        request = urllib.request.Request(
            url, data=data, method=method, headers={"User-Agent": USER_AGENT, **(headers or {})}
        )
        try:
            with self._opener.open(request, timeout=TIMEOUT_S) as response:  # noqa: S310 - host allow-listed above
                return Response(
                    response.status,
                    {k.lower(): v for k, v in response.headers.items()},
                    response.read(MAX_RESPONSE),
                )
        except urllib.error.HTTPError as exc:
            return Response(
                exc.code,
                {k.lower(): v for k, v in (exc.headers or {}).items()},
                exc.read(MAX_RESPONSE) if exc.fp else b"",
            )


class SecretValidator(Integration):
    """Detects one provider's credential format and checks it against that provider's identity endpoint.

    Subclasses set `name`, `label`, `hosts`, and `patterns` (group 1, else the whole match, is the secret) and
    implement `check`. Override `find` when a credential needs a second value (AWS key id + secret key)."""

    kind = KIND
    hosts: tuple[str, ...] = ()
    patterns: tuple[re.Pattern, ...] = ()
    endpoint = ""  # documentation only: the single call `check` makes

    def find(self, text: str, context: str = "", line: int = 0) -> list[Candidate]:
        """Credentials of this type in `text` (the flagged line). `context` holds nearby lines for paired values."""
        found = []
        for pattern in self.patterns:
            for match in pattern.finditer(text):
                found.append(
                    Candidate(self.name, match.group(1) if match.groups() else match.group(0), line)
                )
        return found

    def check(self, candidate: Candidate, http: LockedHTTP) -> Result:
        raise NotImplementedError

    def validate(self, candidate: Candidate) -> Result:
        """Run `check` inside the safety rails; any failure becomes UNVERIFIED with a value-free reason."""
        if switched_off():
            return Result(UNVERIFIED, f"validation is switched off ({OFF_SWITCH})")
        if not self.hosts:
            return Result(UNVERIFIED, f"{self.label} validator declares no hosts")
        try:
            return self.check(candidate, LockedHTTP(self.hosts))
        except HostNotAllowed as exc:
            return Result(UNVERIFIED, _without_secret(f"blocked: {exc}", candidate))
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            # URLError wraps the real failure in `reason`. Other errors (ssl.SSLError) have a `reason` of their own.
            cause = exc.reason if isinstance(exc, urllib.error.URLError) else exc
            return Result(UNVERIFIED, f"network error: {type(cause).__name__}")
        except Exception as exc:  # noqa: BLE001 - a validator bug must not leak the value or stop the run
            return Result(UNVERIFIED, f"validator error: {type(exc).__name__}")

    # Helpers for subclasses -----------------------------------------------------
    @staticmethod
    def by_status(
        response: Response,
        *,
        valid=(200,),
        invalid=(401,),
        identity: dict | None = None,
        valid_note: str = "",
    ) -> Result:
        if response.status in valid:
            return Result(VALID, valid_note or f"accepted (HTTP {response.status})", identity or {})
        if response.status in invalid:
            return Result(INVALID, f"rejected (HTTP {response.status})")
        if response.status == 429:
            return Result(UNVERIFIED, "rate limited (HTTP 429); retry later")
        return Result(UNVERIFIED, f"unexpected HTTP {response.status}")
