"""ServiceNow Application Vulnerable Item (AVIT) import for findings triage.

The ServiceNow OAuth client is stored in AWS Systems Manager Parameter Store. Access is granted
through your organization's single sign-on; this module reads the parameters with the caller's existing AWS CLI
credentials and never stores them. Retrieved AVITs become an untrusted findings artifact for the
findings reviewer, in the same form as an attached SARIF or Markdown file.
"""

from __future__ import annotations

import datetime
import errno
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from threatlint import servicenow_checkout, servicenow_cli, servicenow_markdown, servicenow_records
from threatlint import org_config, servicenow_credentials, tls
from threatlint.kernel import record_lock, secret_box, transport
from threatlint.servicenow_credentials import client_parameters, saved_config
from threatlint.servicenow_checkout import _ADO_NAME, _ADO_ORG, _BRANCH, _GH_NAME
from threatlint.servicenow_checkout import run_tool as _run_tool
from threatlint.servicenow_records import (
    finding_kind,
    in_code_security_view,
    normalized as _normalized,
)

PARAMETER_STORE_URL = "https://us-west-2.console.aws.amazon.com/systems-manager/parameters/?region=us-west-2&tab=Table"
AWS_REGION = "us-west-2"
INSTANCE_ENV = "THREATLINT_SNOW_INSTANCE"
CLIENT_ID_ENV = "THREATLINT_SNOW_CLIENT_ID"
CLIENT_SECRET_ENV = "THREATLINT_SNOW_CLIENT_SECRET"
ALLOWED_HOSTS_ENV = "THREATLINT_SNOW_ALLOWED_HOSTS"
SERVICENOW_DOMAINS = (".service-now.com", ".servicenowservices.com")

AVIT_TABLE = "sn_vul_app_vulnerable_item"
# AVIT numbers per ServiceNow numberIN query. Not a review limit: longer lists are fetched in several queries.
AVIT_QUERY_CHUNK = 50


def _chunks(values: list[str], size: int = AVIT_QUERY_CHUNK) -> list[list[str]]:
    return [values[index : index + size] for index in range(0, len(values), size)]


# AVIT numbers are "AVIT" plus 7 to 15 digits: AVIT000000095938462 (CodeSecurity) or AVIT0042599 (other tools/views).
_AVIT_PATTERN = re.compile(r"AVIT\d{7,15}")
AVIT_EXAMPLE = "AVIT000000095938462"
_HTTP_TIMEOUT_S = 120
_AWS_TIMEOUT_S = 60
_MAX_FIELD_CHARS = servicenow_records.MAX_FIELD_CHARS
_INLINE_LIMIT = servicenow_markdown.INLINE_LIMIT
# Reference fields worth following for finding context (the vulnerability definition and rule).
_FOLLOW_REFERENCES = ("vulnerability",)
_LEADING_FIELDS = servicenow_markdown.LEADING_FIELDS
# Only AVITs shown in AVR's CodeSecurity form view are triaged. Their Security Finding Source (SAST,
# SCA, or Secrets) does not affect scope; it only selects the Semgrep product to tune.
VIEW_ENV = "THREATLINT_SNOW_VIEW"
DEFAULT_VIEW = "CodeSecurity"
# AVIT form labels and the column names they commonly have (custom columns carry a u_ prefix).
_CONTEXT_FIELDS = servicenow_records.CONTEXT_FIELDS
_LABEL_TABLES = ("sn_vul_app_vulnerable_item", "sn_vul_app_vul_entry", "sn_vul_entry", "task")
_SKIPPED_FIELDS = servicenow_records.SKIPPED_FIELDS


def access_help() -> str:
    region = org_config.aws_region()
    return servicenow_credentials.access_help(
        client_parameters=client_parameters,
        region=region,
        console_url=f"https://{region}.console.aws.amazon.com/systems-manager/parameters/?region={region}&tab=Table",
    )


class ServiceNowError(RuntimeError):
    """A user-actionable failure; messages never contain credential values."""


class ServiceNowUnreachable(ServiceNowError):
    """The network failed, not the request: ServiceNow could not be reached, or stopped answering.

    `received` is False when the request never reached ServiceNow, so nothing it asked for was applied, and None
    when it was sent but no reply arrived, or a gateway in front of ServiceNow failed a write (HTTP 502 or 504), so
    a write may or may not have taken effect.
    """

    def __init__(self, message: str, *, received: bool | None) -> None:
        super().__init__(message)
        self.received = received


def parse_avit_numbers(values) -> list[str]:
    """Normalize comma/space/newline separated AVIT numbers, preserving order and removing duplicates."""
    text = " ".join(values) if isinstance(values, (list, tuple)) else str(values or "")
    tokens = [token for token in re.split(r"[\s,;]+", text.upper()) if token]
    invalid = [token for token in tokens if not _AVIT_PATTERN.fullmatch(token)]
    if invalid:
        raise ServiceNowError(
            f"Not an AVIT number: {', '.join(invalid[:5])} (expected AVIT followed by 7 to 15 digits, e.g. {AVIT_EXAMPLE} or AVIT0042599)"
        )
    numbers = list(dict.fromkeys(tokens))
    if not numbers:
        raise ServiceNowError("Enter at least one AVIT number")
    return numbers


def validate_instance_url(value: str) -> str:
    """HTTPS origin of the ServiceNow instance, without credentials, path, or query."""
    try:
        url = urllib.parse.urlsplit((value or "").strip())
    except ValueError as exc:
        raise ServiceNowError("Invalid ServiceNow instance URL") from exc
    if (
        url.scheme != "https"
        or not url.hostname
        or url.username
        or url.password
        or url.query
        or url.fragment
        or url.path not in ("", "/")
    ):
        raise ServiceNowError(
            "Use the HTTPS ServiceNow instance URL, e.g. https://<instance>.service-now.com"
        )
    # The OAuth client secret is sent to this host, so only ServiceNow-hosted or explicitly allowed hosts qualify.
    host = url.hostname.lower()
    extra = {
        item.strip().lower()
        for item in os.environ.get(ALLOWED_HOSTS_ENV, "").split(",")
        if item.strip()
    }
    if host not in extra and not host.endswith(SERVICENOW_DOMAINS):
        raise ServiceNowError(
            f"{host} is not a ServiceNow host. Add custom instance domains to {ALLOWED_HOSTS_ENV}."
        )
    return f"https://{host}" + (f":{url.port}" if url.port and url.port != 443 else "")


def read_parameter_store(profile: str | None = None) -> tuple[str, str]:
    """Client ID and secret from Parameter Store via the AWS CLI and the caller's own credentials."""
    return servicenow_credentials.read_parameter_store(
        profile,
        client_parameters=client_parameters,
        access_help=access_help,
        region=org_config.aws_region(),
        timeout=_AWS_TIMEOUT_S,
        error_type=ServiceNowError,
    )


# urllib forwards Authorization on redirect; credentials must reach only the validated instance.
_NoRedirect = transport.NoRedirect


def _opener():
    # Trust is resolved through the tls module when the opener is first used, not at import.
    return transport.no_redirect_opener(tls.ssl_context())


_OPENER = tls.LazyOpener(_opener)


# A transient network failure is retried after each of these pauses, so a request gets three attempts in all. A failed
# connection is retried for every method, because ServiceNow never received the request. A reply lost after the request
# was sent is retried only for idempotent methods: a POST or PATCH may already have been applied.
_RETRY_DELAYS_S = (5, 15)
_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "PUT", "DELETE"})
# Requesting an OAuth token changes no record, so its POST is as safe to repeat as a GET.
_TOKEN_PATH = "/oauth_token.do"
# 429 and 503 mean ServiceNow turned the request away unprocessed, so every method is retried. 502 and 504 come from a
# gateway that may already have passed the request on, so only idempotent methods are.
_REFUSED_STATUSES = frozenset({429, 503})
_GATEWAY_STATUSES = frozenset({502, 504})
_RETRY_AFTER_MAX_S = 60
_HTTP_HINTS = {
    401: " Check the client ID and secret.",
    403: " The OAuth client may not read the AVIT table.",
    302: " The instance redirected (likely an SSO page); use the instance's direct URL.",
    429: " ServiceNow is rate-limiting this client; wait a few minutes, then retry.",
    502: " A gateway in front of ServiceNow failed; retry later.",
    503: " ServiceNow is unavailable (maintenance or overload); retry later.",
    504: " A gateway in front of ServiceNow timed out; retry later.",
}
_NETWORK_HINT = "Check the network or VPN connection, then retry."
_TLS_HINT = "If a proxy inspects TLS, its CA certificate must be trusted by the system."
_sleep = time.sleep  # Replaced in tests.


def _failure_reason(error: BaseException, *, sent: bool) -> str:
    """Plain words for a connection or transfer failure; never any request content."""
    if isinstance(error, http.client.RemoteDisconnected):  # Before ConnectionError: it is one.
        return "ServiceNow closed the connection without replying"
    if isinstance(error, http.client.IncompleteRead):
        return "the reply was cut off"
    if isinstance(error, TimeoutError):
        return "the connection timed out" + (" before ServiceNow replied" if sent else "")
    if isinstance(error, ssl.SSLCertVerificationError):
        detail = getattr(error, "verify_message", None) or getattr(error, "reason", None)
        return f"its TLS certificate is not trusted ({detail or error})"
    if isinstance(error, socket.gaierror):
        return "the host name could not be resolved"
    if isinstance(error, ConnectionRefusedError):
        return "the connection was refused"
    if isinstance(error, ConnectionError) or (
        isinstance(error, OSError) and error.errno == errno.ENETRESET
    ):
        return "the connection was dropped"
    if isinstance(error, OSError) and error.errno in (
        errno.ENETUNREACH,
        errno.EHOSTUNREACH,
        errno.ENETDOWN,
        errno.EHOSTDOWN,
    ):
        return "the network is unreachable"
    return str(error) or type(error).__name__


def _outcome_unknown(verb: str) -> str:
    # web/lib/pending-writebacks.cjs reads "may or may not have applied this PATCH" in a kept review's error and
    # asks before retrying it (outcomeUnknown), so this sentence is a contract: keep its words.
    return f"ServiceNow may or may not have applied this {verb}; check the record before retrying."


def _repeatable(verb: str, url: str) -> bool:
    """Whether a request may be sent again after its reply was lost or a gateway failed it."""
    return verb in _IDEMPOTENT_METHODS or urllib.parse.urlsplit(url).path == _TOKEN_PATH


def _prepare_tls(host: str) -> None:
    """Build the shared opener, and with it the TLS context, before the first attempt.

    A trust store that cannot be loaded (such as a malformed SSL_CERT_FILE) is a local setup failure: it is not
    retried, and it is not reported as a lost reply. A stand-in opener (in tests) has nothing to build.
    """
    if not isinstance(_OPENER, tls.LazyOpener):
        return
    try:
        _OPENER._get()  # Builds once; later calls return the same opener.
    except (OSError, ValueError) as exc:  # ssl.SSLError is an OSError.
        raise ServiceNowError(
            f"Could not set up TLS for ServiceNow at {host}: {exc}. ServiceNow did not receive the request. "
            f"{_TLS_HINT}"
        ) from exc


def _retry_after(error: urllib.error.HTTPError, default: float) -> float:
    """The server's Retry-After in seconds, capped; the default when it is absent or a date."""
    try:
        seconds = float((error.headers or {}).get("Retry-After", ""))
    except (TypeError, ValueError):
        return default
    return min(seconds, _RETRY_AFTER_MAX_S) if seconds >= 0 else default


def _note_retry(host: str, reason: str, wait: float, attempt: int, attempts: int) -> None:
    # stderr, so a command whose stdout is JSON stays parseable.
    print(
        f"  ServiceNow at {host}: {reason}; retrying in {wait:g} s (attempt {attempt + 1} of {attempts})",
        file=sys.stderr,
        flush=True,
    )


def _request_json(
    url: str,
    *,
    data: bytes | None = None,
    headers: dict[str, str],
    method: str | None = None,
    idempotent: bool | None = None,
) -> dict:
    """The JSON reply to one ServiceNow request, retried through transient failures where that is safe.

    `idempotent` says whether the request may be sent again after its reply was lost or a gateway failed it; None
    decides by the method (the OAuth token request counts as safe, because it changes no record).
    """
    request = urllib.request.Request(
        url, data=data, headers={"Accept": "application/json", **headers}, method=method
    )
    verb = request.get_method()
    repeatable = _repeatable(verb, url) if idempotent is None else idempotent
    host = urllib.parse.urlsplit(url).hostname or "the instance"
    _prepare_tls(host)
    attempts = len(_RETRY_DELAYS_S) + 1
    for attempt in range(1, attempts + 1):
        last = attempt == attempts
        pause = 0 if last else _RETRY_DELAYS_S[attempt - 1]
        tries = f" (after {attempt} attempts)" if attempt > 1 else ""
        try:
            with _OPENER.open(request, timeout=_HTTP_TIMEOUT_S) as response:  # noqa: S310 - HTTPS origin validated
                if method == "DELETE" and response.status == 204:
                    return {}
                body = response.read()
        except urllib.error.HTTPError as exc:
            gateway = exc.code in _GATEWAY_STATUSES
            if not last and (exc.code in _REFUSED_STATUSES or (gateway and repeatable)):
                wait = _retry_after(exc, pause)
                exc.close()
                _note_retry(host, f"HTTP {exc.code}", wait, attempt, attempts)
                _sleep(wait)
                continue
            message = f"ServiceNow returned HTTP {exc.code}{tries}.{_HTTP_HINTS.get(exc.code, '')}"
            if (gateway or exc.code == 500) and not repeatable:
                # A gateway may have passed the write on before it failed, as when a reply is lost; a 500 may come
                # from a business rule that failed after the record was written.
                raise ServiceNowUnreachable(
                    f"{message} {_outcome_unknown(verb)}", received=None
                ) from exc
            raise ServiceNowError(message) from exc
        except urllib.error.URLError as exc:
            # urllib raises URLError only while connecting or sending, so ServiceNow never received the whole request.
            reason = exc.reason
            if not isinstance(reason, OSError):
                raise ServiceNowError(f"ServiceNow request failed: {exc}") from exc
            certificate = isinstance(reason, ssl.SSLCertVerificationError)
            if not last and not certificate:
                _note_retry(host, _failure_reason(reason, sent=False), pause, attempt, attempts)
                _sleep(pause)
                continue
            raise ServiceNowUnreachable(
                f"Could not reach ServiceNow at {host}: {_failure_reason(reason, sent=False)}{tries}. "
                f"ServiceNow did not receive the request. {_TLS_HINT if certificate else _NETWORK_HINT}",
                received=False,
            ) from exc
        except (OSError, http.client.IncompleteRead) as exc:
            # Not a URLError, so the request went out and the reply was lost: a timeout, a reset, a TLS failure, or a
            # network error such as EHOSTUNREACH while waiting for it. ServiceNow may have acted on it.
            reason = _failure_reason(exc, sent=True)
            if not repeatable:
                raise ServiceNowUnreachable(
                    f"The request to ServiceNow at {host} was sent, but no reply arrived: {reason}. "
                    f"{_outcome_unknown(verb)}",
                    received=None,
                ) from exc
            if not last:
                _note_retry(host, reason, pause, attempt, attempts)
                _sleep(pause)
                continue
            raise ServiceNowUnreachable(
                f"The request to ServiceNow at {host} was sent, but no reply arrived: {reason}{tries}. {_NETWORK_HINT}",
                received=None,
            ) from exc
        except (ValueError, http.client.HTTPException) as exc:
            raise ServiceNowError(f"ServiceNow request failed: {exc}") from exc
        try:
            return json.loads(body.decode("utf-8"))
        except ValueError as exc:
            raise ServiceNowError(
                "ServiceNow returned a reply that is not JSON, such as a sign-in or maintenance page. "
                "Use the instance's direct URL, or retry later."
            ) from exc
    # Unreachable: the last attempt returns or raises.
    raise ServiceNowError("ServiceNow request failed")


def access_token(instance: str, client_id: str, client_secret: str) -> str:
    """OAuth 2.0 client-credentials token for the instance."""
    body = urllib.parse.urlencode(
        {"grant_type": "client_credentials", "client_id": client_id, "client_secret": client_secret}
    ).encode()
    # A lost reply is retried like a GET's: _request_json treats this path (_TOKEN_PATH) as safe to repeat.
    payload = _request_json(
        f"{instance}{_TOKEN_PATH}",
        data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    token = payload.get("access_token")
    if not isinstance(token, str) or not token:
        raise ServiceNowError(
            "ServiceNow did not issue an access token (client-credentials grant may be disabled)"
        )
    return token


def _field_value(raw) -> str:
    return servicenow_records.field_value(raw, _MAX_FIELD_CHARS)


def _flatten(record: dict) -> dict[str, str]:
    return servicenow_records.flatten(record, _field_value, _SKIPPED_FIELDS)


def _reference_url(instance: str, raw) -> str | None:
    """A referenced record's Table API link, only when it points back to the same instance."""
    link = raw.get("link") if isinstance(raw, dict) else None
    if not isinstance(link, str):
        return None
    url = urllib.parse.urlsplit(link)
    origin = f"{url.scheme}://{(url.hostname or '').lower()}" + (
        f":{url.port}" if url.port and url.port != 443 else ""
    )
    if origin != instance or not url.path.startswith("/api/now/table/"):
        return None
    return f"{instance}{url.path}?sysparm_display_value=true&sysparm_exclude_reference_link=true"


def view_name() -> str:
    name = os.environ.get(VIEW_ENV, DEFAULT_VIEW).strip()
    if not re.fullmatch(r"[\w .-]{1,80}", name):
        raise ServiceNowError(f"{VIEW_ENV} is not a valid view name")
    return name


def view_members(instance: str, token: str, numbers: list[str]) -> set[str] | None:
    """AVIT numbers the CodeSecurity view rule selects, evaluated by ServiceNow; None when no rule is readable."""
    headers = {"Authorization": f"Bearer {token}"}
    query = urllib.parse.urlencode(
        {
            "sysparm_query": f"table={AVIT_TABLE}^view.name={view_name()}^active=true",
            "sysparm_fields": "condition",
            "sysparm_limit": "20",
        }
    )
    try:
        rules = _request_json(
            f"{instance}/api/now/table/sysrule_view?{query}", headers=headers
        ).get("result", [])
    except ServiceNowError:
        return None
    conditions = [
        str(rule.get("condition", "")).strip()
        for rule in rules
        if isinstance(rule, dict) and str(rule.get("condition", "")).strip()
    ]
    if not conditions:
        return None
    members: set[str] = set()
    for condition in conditions:
        for chunk in _chunks(numbers):
            query = urllib.parse.urlencode(
                {
                    "sysparm_query": f"numberIN{','.join(chunk)}^{condition}",
                    "sysparm_fields": "number",
                    "sysparm_limit": str(len(chunk)),
                }
            )
            rows = _request_json(
                f"{instance}/api/now/table/{AVIT_TABLE}?{query}", headers=headers
            ).get("result", [])
            members |= {_field_value(row.get("number")) for row in rows if isinstance(row, dict)}
    return members


# Kept for callers that ask whether an AVIT is in scope.
is_code_security = in_code_security_view


def avit_lock(number: str, error_type: type[Exception] = ServiceNowError):
    """Hold the advisory lock for writes to one AVIT, shared by every Threatlint process on this machine.

    Two Workbenches, or a Workbench and a terminal `avit resolve`, take turns on the same AVIT; a writer that waits
    longer than THREATLINT_LOCK_TIMEOUT stops with error_type and sends nothing (threatlint.kernel.record_lock)."""
    return record_lock.hold("avit", number, label=number, error_type=error_type)


def field_labels(instance: str, token: str) -> dict[str, str]:
    """Column name for each AVIT form label, from sys_documentation; empty when the client cannot read it."""
    labels = [label for label, _names in _CONTEXT_FIELDS.values()]
    query = urllib.parse.urlencode(
        {
            "sysparm_query": f"nameIN{','.join(_LABEL_TABLES)}^language=en^labelIN{','.join(labels)}",
            "sysparm_fields": "name,element,label",
            "sysparm_limit": "200",
        }
    )
    try:
        rows = _request_json(
            f"{instance}/api/now/table/sys_documentation?{query}",
            headers={"Authorization": f"Bearer {token}"},
        ).get("result", [])
    except ServiceNowError:
        return {}
    rows = sorted(
        (row for row in rows if isinstance(row, dict)),
        key=lambda row: (
            _LABEL_TABLES.index(row.get("name")) if row.get("name") in _LABEL_TABLES else 99
        ),
    )
    found: dict[str, str] = {}
    for row in rows:
        found.setdefault(str(row.get("label", "")).strip().lower(), str(row.get("element", "")))
    return found


def avit_context(fields: dict[str, str], labels: dict[str, str] | None = None) -> dict[str, str]:
    """SCM, repository, branch, file, rule, and finding source, by form label first and column name second."""
    return servicenow_records.avit_context(
        fields, labels, context_fields=_CONTEXT_FIELDS, normalize=_normalized
    )


def fetch_avits(
    instance: str, token: str, numbers: list[str]
) -> tuple[list[dict], list[str], list[str]]:
    """CodeSecurity-view AVIT records with references and repository context, numbers not found, and out-of-scope numbers."""
    headers = {"Authorization": f"Bearer {token}"}
    rows: list = []
    for chunk in _chunks(numbers):
        query = urllib.parse.urlencode(
            {
                "sysparm_query": f"numberIN{','.join(chunk)}",
                "sysparm_display_value": "all",
                "sysparm_limit": str(len(chunk)),
            }
        )
        result = _request_json(
            f"{instance}/api/now/table/{AVIT_TABLE}?{query}", headers=headers
        ).get("result", [])
        rows += result if isinstance(result, list) else []
    labels = field_labels(instance, token) if rows else {}
    items = []
    for row in rows if isinstance(rows, list) else []:
        item = {"fields": _flatten(row), "references": {}}
        item["context"] = avit_context(item["fields"], labels)
        for name in _FOLLOW_REFERENCES:
            url = _reference_url(instance, row.get(name))
            if url:
                result = _request_json(url, headers=headers).get("result")
                if isinstance(result, dict):
                    item["references"][name] = _flatten(result)
        items.append(item)
    order = {number: index for index, number in enumerate(numbers)}
    items.sort(key=lambda item: order.get(item["fields"].get("number", ""), len(order)))
    members = view_members(instance, token, numbers) if items else None
    for item in items:
        item["in_view"] = None if members is None else item["fields"].get("number") in members
    found = {item["fields"].get("number") for item in items}
    # Every AVIT is triaged. The CodeSecurity view only decides whether Semgrep is involved.
    for item in items:
        item["view"] = "CodeSecurity" if is_code_security(item) else "Other"
    return items, [number for number in numbers if number not in found], []


def _ordered(fields: dict[str, str]) -> list[tuple[str, str]]:
    return servicenow_markdown.ordered(fields, _LEADING_FIELDS)


def _field_lines(fields: dict[str, str]) -> list[str]:
    return servicenow_markdown.field_lines(fields, order=_ordered, inline_limit=_INLINE_LIMIT)


def avits_markdown(
    instance: str,
    items: list[dict],
    requested: list[str],
    missing: list[str],
    excluded: list[str] | None = None,
) -> str:
    """The AVITs as one findings artifact; each AVIT is one finding to triage."""
    retrieved = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return servicenow_markdown.avits_markdown(
        instance,
        items,
        requested,
        missing,
        excluded,
        retrieved=retrieved,
        table=AVIT_TABLE,
        render_context=_context_lines,
        render_fields=_field_lines,
    )


def _context_lines(item: dict) -> list[str]:
    """What to review: repository, branch, file, and rule from the AVIT, or its own evidence for other tools."""
    return servicenow_markdown.context_lines(
        item,
        finding_kind=finding_kind,
        repository_target=repository_target,
        error_type=ServiceNowError,
    )


# ── Repository targets ────────────────────────────────────────────────────────


def repository_target(context: dict[str, str]) -> dict[str, str]:
    """Clone/web URL and branch for the AVIT's SCM tool (the adapters in threatlint.scm.registry)."""
    return servicenow_checkout.repository_target(context, error_type=ServiceNowError)


credential_scope = servicenow_checkout.credential_scope


def git_credential(scm: str, organization: str = "", group: str = "") -> tuple[str, str]:
    """(Authorization header value, source) for one clone; ('', '') means fall back to git's own credential helper.

    Azure DevOps uses the PAT saved for the clone's organization; an organization with none uses the `az login`
    token (which spans every organization the user can reach) when one is available."""
    from threatlint.ado_login import AdoLoginError  # noqa: PLC0415
    from threatlint.github_repository import GitHubAppError  # noqa: PLC0415
    from threatlint.scm.handoff import HandoffError  # noqa: PLC0415

    try:
        return servicenow_checkout.git_credential(
            scm, organization, run_tool=_run_tool, group=group
        )
    except (AdoLoginError, GitHubAppError, HandoffError, secret_box.SecretBoxError) as exc:
        raise ServiceNowError(str(exc)) from exc


def _git_auth_env(scm: str, organization: str = "", group: str = "") -> dict[str, str]:
    """Credentials as GIT_CONFIG_* variables, kept out of argv and .git/config."""
    scope = {"group": group} if group else {}
    header, _source = git_credential(scm, organization, **scope)  # Read before the host.
    if not header:
        return {}
    from threatlint.github_repository import GitHubAppError  # noqa: PLC0415
    from threatlint.scm import registry  # noqa: PLC0415

    spec = registry.for_checkout(scm)  # The same adapter git_credential read the header from.
    if spec is None:
        return {}  # git_credential reads nothing for an unknown scm, so no header reaches here.
    try:
        host = spec.git_host(organization)  # The adapter owns the host its header may reach.
    except GitHubAppError as exc:
        raise ServiceNowError(str(exc)) from None
    return {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": f"http.{host}.extraHeader",
        "GIT_CONFIG_VALUE_0": f"Authorization: {header}",
        "GIT_TERMINAL_PROMPT": "0",
    }


_CLONE_TIMEOUT_S = int(os.environ.get("THREATLINT_CLONE_TIMEOUT", "600"))


def _sparse_clone(
    git: str, target: dict[str, str], directory: str, file_path: str, env: dict[str, str]
) -> subprocess.CompletedProcess:
    """Blobless, depth-1 clone that checks out only the flagged file's directory (for very large repositories)."""
    return servicenow_checkout.sparse_clone(
        git, target, directory, file_path, env, error_type=ServiceNowError
    )


def _ado_folder_download(target: dict[str, str], directory: str, file_path: str) -> None:
    """Fetch only the flagged file's folder (one level) through the Azure DevOps Items API, for repositories too
    large to clone. The result is a plain directory with no .git; only the files the review needs are present."""
    servicenow_checkout.ado_folder_download(
        target,
        directory,
        file_path,
        git_credential=git_credential,
        error_type=ServiceNowError,
    )


def checkout_repository(target: dict[str, str], directory: str, file_path: str = "") -> str:
    """Shallow, single-branch clone of the AVIT's repository and branch; returns the checkout path.

    When the clone exceeds THREATLINT_CLONE_TIMEOUT (default 600 s) and the AVIT names a file, Azure DevOps
    repositories fall back to downloading only that file's folder through the Items API (GitHub: a blobless
    sparse checkout), so very large repositories can still be reviewed."""
    return servicenow_checkout.checkout_repository(
        target,
        directory,
        file_path,
        auth_env=_git_auth_env,
        sparse_clone=_sparse_clone,
        folder_download=_ado_folder_download,
        timeout=_CLONE_TIMEOUT_S,
        error_type=ServiceNowError,
    )


def resolve_credentials(profile: str | None = None) -> tuple[str, str]:
    """Environment overrides first, then the saved Threatlint config, then Parameter Store."""
    client_id, client_secret = (
        os.environ.get(CLIENT_ID_ENV, ""),
        os.environ.get(CLIENT_SECRET_ENV, ""),
    )
    if client_id and client_secret:
        return client_id, client_secret
    try:
        saved = saved_config()
    except secret_box.SecretBoxError as exc:
        raise ServiceNowError(str(exc)) from None
    if saved.get("clientId") and saved.get("clientSecret"):
        return saved["clientId"], saved["clientSecret"]
    return read_parameter_store(profile)


def load_avits(
    instance: str, numbers: list[str], client_id: str, client_secret: str
) -> tuple[str, int, list[str], list[str]]:
    """(Markdown artifact, retrieved count, missing numbers, excluded numbers — always empty; kept for callers)."""
    instance = validate_instance_url(instance)
    items, missing, excluded = fetch_avits(
        instance, access_token(instance, client_id, client_secret), numbers
    )
    if not items:
        raise ServiceNowError(
            f"No AVITs were returned for {', '.join(numbers)}. Check the numbers and table access."
        )
    return (
        avits_markdown(instance, items, numbers, missing, excluded),
        len(items),
        missing,
        excluded,
    )


# ── CLI ───────────────────────────────────────────────────────────────────────


def add_avit_arguments(parser) -> None:
    """Options shared by `threatlint run fp-review` and `threatlint avit fetch`."""
    servicenow_cli.add_avit_arguments(parser, instance_env=INSTANCE_ENV, saved_config=saved_config)


def requested_avits(args) -> list[str]:
    """AVIT numbers from --avit and --avit-file; empty when neither was given."""
    return servicenow_cli.requested_avits(
        args, parse_numbers=parse_avit_numbers, error_type=ServiceNowError
    )


def _prompt_credentials(reason: ServiceNowError) -> tuple[str, str]:
    """Interactive fallback: values copied from the Parameter Store console after SSO sign-in."""
    return servicenow_cli.prompt_credentials(reason, error_type=ServiceNowError)


def collect_avits(args, numbers: list[str]) -> tuple[str, str]:
    """(label, Markdown artifact) for the requested AVITs, printing progress without secrets."""
    return servicenow_cli.collect_avits(
        args,
        numbers,
        instance_env=INSTANCE_ENV,
        validate_instance=validate_instance_url,
        resolve_credentials=resolve_credentials,
        prompt_credentials=_prompt_credentials,
        load_avits=load_avits,
        error_type=ServiceNowError,
    )


def add_avit_parser(sub) -> None:
    servicenow_cli.add_avit_parser(sub, add_arguments=add_avit_arguments)


def cmd_avit(args) -> int:
    return servicenow_cli.cmd_avit(
        args,
        requested_avits=requested_avits,
        collect_avits=collect_avits,
        error_type=ServiceNowError,
    )
