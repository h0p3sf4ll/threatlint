"""GitLab credentials for source browsing, *-Shell scans, AVIT checkouts and fix merge requests.

  threatlint gitlab login [--base-url https://gitlab.example.com] [--token-stdin]   GitLab.com when --base-url is omitted
  threatlint gitlab status [--json]                                                 saved instances, no secrets
  threatlint gitlab token [--base-url URL]                                          print a saved token to a pipe
  threatlint gitlab logout [--base-url URL]                                         remove one instance, or all

One provider covers GitLab.com and GitLab Self-Managed or Dedicated (REST API v4). Use a personal, group or project
access token: read_api and read_repository for source browsing, *-Shell scans and AVIT checkouts; api and
write_repository for fix merge requests. The API receives it as Bearer; Git over HTTPS as Basic oauth2:<token>.

A token is validated with GET /api/v4/user before it is saved, one per instance. It is kept in the OS credential
store when the optional `keyring` package is installed, otherwise sealed (encryptedToken) in
$THREATLINT_HOME/gitlab.json (~/.threatlint by default) readable only by the current user; a file an older build
left in ~/.threatlint is read until `threatlint setup --seal-secrets` or the next save moves it.
THREATLINT_GITLAB_TOKEN takes precedence for CI, for the instance THREATLINT_GITLAB_URL names (https://gitlab.com
when unset); it is never sent to another instance. While the Workbench hands this process its connections
(scm/handoff.py) they are the only source: no saved or environment token is read.
"""

from __future__ import annotations

import base64
import getpass
import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from threatlint import tls
from threatlint.kernel import keyed_store, secret_box, secret_store, transport
from threatlint.scm import handoff

KEYRING_SERVICE = "threatlint-gitlab"
STORE = "gitlab"
DEFAULT_BASE = "https://gitlab.com"
ENV_TOKEN, ENV_URL = "THREATLINT_GITLAB_TOKEN", "THREATLINT_GITLAB_URL"
_SEGMENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
_TOKEN = re.compile(r"^[\x21-\x7e]{8,4096}$")
_CONTROLS = re.compile(r"[\x00-\x20\x7f]")
_USERNAME = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,254}$")
TOKEN_HELP = (
    "Create a personal, group or project access token (GitLab > Edit profile > Access tokens, or the group or "
    "project's Settings > Access tokens) with read_api and read_repository, or api and write_repository for "
    "fix merge requests."
)


class GitLabLoginError(ValueError):
    pass


def store_path() -> Path:
    return Path(os.environ.get("THREATLINT_HOME") or Path.home() / ".threatlint") / "gitlab.json"


def normalize_base(value: str) -> str:
    """https://host[:port][/context] with nothing else; raises for anything that could carry a credential."""
    text = str(value or "").strip()
    try:
        url = urllib.parse.urlsplit(text)
        port = url.port
    except ValueError:
        raise GitLabLoginError(
            "Use the https:// base URL of your GitLab instance, without credentials, query or fragment"
        ) from None
    host = (url.hostname or "").lower()
    try:
        literal = bool(ipaddress.ip_address(host))
    except ValueError:
        literal = False
    path = url.path.rstrip("/")
    if (
        len(text) > 512
        or _CONTROLS.search(text)
        or url.scheme != "https"
        or not host
        or url.username
        or url.password
        or url.query
        or url.fragment
        or literal
        or not re.fullmatch(r"[a-z0-9.-]+", host)
        or host.endswith(".")
        or (path and not re.fullmatch(r"(?:/[A-Za-z0-9._~-]+){1,4}", path))
    ):
        raise GitLabLoginError(
            "Use the https:// base URL of your GitLab instance, without credentials, query or fragment"
        )
    if host == "gitlab.com" and (path or (port and port != 443)):
        raise GitLabLoginError(
            "GitLab.com is https://gitlab.com; put a group path in the group or organization field, not the URL"
        )
    if path.lower().endswith("/api/v4"):
        raise GitLabLoginError("Use the GitLab instance base URL without /api/v4")
    return f"https://{host}{f':{port}' if port and port != 443 else ''}{path}"


def instance(value: str = "") -> str:
    """The normalized instance a command or record names; GitLab.com when none is given."""
    return normalize_base(value) if str(value or "").strip() else DEFAULT_BASE


def valid_group(path: str) -> bool:
    """A group full path: acme or acme/platform/team (1-20 segments, at most 255 characters)."""
    text = path if isinstance(path, str) else ""
    parts = text.split("/")
    return (
        0 < len(text) <= 255
        and len(parts) <= 20
        and ".." not in text
        and all(_SEGMENT.fullmatch(part) for part in parts)
    )


def valid_project_path(path: str) -> bool:
    """A project path_with_namespace: a group full path plus the project path (2-21 segments)."""
    text = path if isinstance(path, str) else ""
    parts = text.split("/")
    return (
        2 <= len(parts) <= 21
        and len(text) <= 511
        and ".." not in text
        and valid_group("/".join(parts[:-1]))
        and bool(_SEGMENT.fullmatch(parts[-1]))
    )


def authorization(token: str, *, git: bool = False) -> str:
    """REST API: Bearer. Git over HTTPS: Basic with the fixed username oauth2."""
    if git:
        return "Basic " + base64.b64encode(f"oauth2:{token}".encode()).decode()
    return f"Bearer {token}"


# urllib forwards Authorization on redirect; the token must reach only the validated instance.
_NoRedirect = transport.NoRedirect


def _urlopen(request, timeout):
    return transport.no_redirect_opener(tls.ssl_context()).open(request, timeout=timeout)


def validate(token: str, *, base_url: str = "", opener=None) -> str:
    """The token signs in to the instance's API; returns the GitLab username it belongs to."""
    opener = opener or _urlopen
    if not _TOKEN.fullmatch(token or ""):
        raise GitLabLoginError("The token is empty or contains whitespace")
    url = f"{instance(base_url)}/api/v4/user"
    request = urllib.request.Request(
        url,
        headers={
            "Authorization": authorization(token),
            "Accept": "application/json",
            "User-Agent": "threatlint",
        },
    )
    try:
        with opener(request, timeout=30) as response:  # noqa: S310 - validated https URL
            body = response.read(1 << 20)
            if response.status != 200 or not body.lstrip().startswith(b"{"):
                raise GitLabLoginError(f"GitLab did not accept the token. {TOKEN_HELP}")
            user = json.loads(body)
    except urllib.error.HTTPError as exc:
        reason = {
            401: "the token is invalid, expired or revoked",
            403: "the token lacks the read_api scope",
            404: "no GitLab API was found at this base URL",
        }.get(exc.code, f"HTTP {exc.code}")
        raise GitLabLoginError(f"GitLab rejected the token: {reason}. {TOKEN_HELP}") from exc
    except urllib.error.URLError as exc:
        raise GitLabLoginError(f"Could not reach GitLab: {exc.reason}") from exc
    except ValueError as exc:
        raise GitLabLoginError("GitLab returned an unreadable user record") from exc
    username = user.get("username") if isinstance(user, dict) else None
    if not isinstance(username, str) or not _USERNAME.fullmatch(username):
        raise GitLabLoginError("GitLab returned an unreadable user record")
    return username


def _keyring():
    return secret_store.optional_keyring("THREATLINT_NO_KEYRING")


def _read_store() -> dict[str, dict]:
    try:
        data = json.loads(keyed_store.source(store_path()).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    records = data.get("targets") if isinstance(data, dict) else None
    return {
        key: value
        for key, value in (records or {}).items()
        if isinstance(value, dict) and value.get("baseUrl") == key
    }


def _sealing(key: str, record: dict, directory: Path) -> dict:
    return {
        "store": STORE,
        "record_key": key,
        "context": [(name, record.get(name)) for name in ("provider", "username")],
        "directory": directory,
    }


def _seal(key: str, record: dict, plain: str) -> dict:
    return secret_box.seal_into(
        record, "token", plain, **_sealing(key, record, store_path().parent)
    )


def _reopened(directory: Path, key: str, record: dict) -> str | None:
    """The token of a record sealed in directory, or None when it does not open there."""
    try:
        return secret_box.read_secret(record, "token", **_sealing(key, record, directory)) or None
    except secret_box.SecretBoxError:
        return None


def _write(sealed: dict[str, dict]) -> dict:
    payload = {"version": 1, "targets": sealed}
    secret_store.write_private_json(store_path(), payload)
    return payload


def _write_store(records: dict[str, dict], *, whole: bool = False) -> int:
    """Writers always seal, into store_path(), moving an older build's copy (keyed_store.save); the
    number sealed."""
    return keyed_store.save(
        store_path(),
        records,
        "token",
        secret_box.sealed_field("token"),
        seal=_seal,
        reopen=_reopened,
        write=_write,
        whole=whole,
    )


def seal_saved() -> int:
    """Seal the plaintext tokens an older build saved, moving its ~/.threatlint file here; the number sealed.

    A ~/.threatlint record that does not open with that directory's key stops the move: nothing is written."""
    records = _read_store()
    moved = keyed_store.source(store_path()) != store_path()
    if not moved and not keyed_store.has_plaintext(records, "token"):
        return 0
    return _write_store(records, whole=True)


def save(token: str, *, base_url: str = "", username: str = "") -> str:
    key = instance(base_url)
    record = {"provider": "gitlab", "baseUrl": key, **({"username": username} if username else {})}
    records, keyring = _read_store(), _keyring()
    if keyring:
        keyring.set_password(KEYRING_SERVICE, f"token:{key}", token)
        record.update(storage="keyring", keyring_user=f"token:{key}")
    else:
        record.update(storage="file", token=token)
    records[key] = record
    _write_store(records)
    return "the OS credential store" if keyring else str(store_path())


def _secret(record: dict) -> str:
    if record.get("storage") == "keyring":
        keyring = _keyring()
        return (
            keyring.get_password(KEYRING_SERVICE, record.get("keyring_user", "")) if keyring else ""
        ) or ""
    directory = keyed_store.source(store_path()).parent
    return secret_box.read_secret(record, "token", **_sealing(record["baseUrl"], record, directory))


def _source(record: dict) -> str:
    return "OS credential store" if record.get("storage") == "keyring" else str(store_path())


def targets() -> list[dict]:
    """Saved instances, without secrets: {"provider": "gitlab", "baseUrl": ..., "username": ...}."""
    return [
        {
            "provider": "gitlab",
            "baseUrl": record["baseUrl"],
            "username": str(record.get("username") or ""),
        }
        for record in _read_store().values()
    ]


def _environment_instance() -> str:
    """The instance THREATLINT_GITLAB_TOKEN belongs to; '' when no environment token is set or its URL is invalid."""
    if not os.environ.get(ENV_TOKEN):
        return ""
    try:
        return instance(os.environ.get(ENV_URL, ""))
    except GitLabLoginError:
        return ""


def _handed() -> list[str]:
    """The instances of the Workbench's GitLab connections (a base this module refuses is left out)."""
    found = []
    for row in handoff.connections():
        if row.provider == "gitlab":
            try:
                found.append(instance(row.api_base))
            except GitLabLoginError:
                pass
    return list(dict.fromkeys(found))


def instances() -> list[str]:
    """Every instance with a usable credential: the environment token's instance, then saved ones; with a
    Workbench hand-off, its connections' instances only."""
    if handoff.active():
        return _handed()
    found = [_environment_instance()] + list(_read_store())
    return [base for base in dict.fromkeys(found) if base]


def load(base_url: str = "", *, group: str = "") -> tuple[str, str]:
    """(token, source) for one instance (GitLab.com by default); ('', '') when none is configured. With a
    Workbench hand-off only its connection for the instance is used: for the project's group when given."""
    try:
        key = instance(base_url)
    except GitLabLoginError:
        return "", ""
    if handoff.active():
        row = handoff.find("gitlab", base_url=key, normalize=instance, group=group)
        return (row.token, handoff.SOURCE) if row else ("", "")
    if os.environ.get(ENV_TOKEN) and _environment_instance() == key:
        return os.environ[ENV_TOKEN], ENV_TOKEN
    record = _read_store().get(key)
    token = _secret(record) if record else ""
    return (token, _source(record)) if token else ("", "")


def _bases() -> list[str]:
    """The configured instances: the Workbench's connections while it hands them over, else the saved ones."""
    return _handed() if handoff.active() else list(_read_store())


def server_base() -> str:
    """The Self-Managed or Dedicated instance an AVIT means when it names only a group and project."""
    if os.environ.get(ENV_URL) and not handoff.active():
        return normalize_base(os.environ[ENV_URL])
    servers = [key for key in _bases() if key != DEFAULT_BASE]
    if len(servers) != 1:
        raise GitLabLoginError(
            "Set THREATLINT_GITLAB_URL, or save exactly one GitLab Self-Managed or Dedicated instance with "
            "`threatlint gitlab login --base-url`, so AVITs can name its projects"
        )
    return servers[0]


def default_base() -> str:
    """The instance a plain "GitLab" AVIT means: THREATLINT_GITLAB_URL, the only saved instance, or GitLab.com."""
    if os.environ.get(ENV_URL) and not handoff.active():
        return normalize_base(os.environ[ENV_URL])
    saved = _bases()
    return saved[0] if len(saved) == 1 else DEFAULT_BASE


def login_hint(base_url: str = "") -> str:
    """The setup command for an instance: `threatlint gitlab login` for GitLab.com (or no base), whose host is fixed.

    base_url usually comes from an AVIT, which is untrusted, and the token pasted into a command that named it would
    be sent there. So `--base-url` names an instance only when the operator configured it, which is server_base():
    THREATLINT_GITLAB_URL, or else the one saved Self-Managed or Dedicated instance. Only the operator sets either;
    default_base adds nothing but GitLab.com, and _environment_instance nothing but THREATLINT_GITLAB_URL. Any other
    instance, and every instance when none is configured, gets the adapter's SERVER_PLACEHOLDER, read from
    threatlint.scm.gitlab when needed so that loading this module loads no SCM adapter."""
    text = str(base_url or "").strip()
    try:
        key = normalize_base(text) if text else DEFAULT_BASE
    except GitLabLoginError:
        key = ""
    if key == DEFAULT_BASE:
        return "threatlint gitlab login"
    try:
        configured = server_base()
    except GitLabLoginError:
        configured = ""
    if key and key == configured:
        return f"threatlint gitlab login --base-url {key}"
    from threatlint.scm.gitlab import SERVER_PLACEHOLDER  # noqa: PLC0415 - loading gitlab_login loads no SCM adapter

    return f"threatlint gitlab login --base-url {SERVER_PLACEHOLDER}"


def logout(*, base_url: str = "") -> int:
    """Remove one instance's token, or every saved token; returns how many were removed."""
    records, keyring = _read_store(), _keyring()
    if str(base_url or "").strip():
        key = normalize_base(base_url)
        chosen = {key: records[key]} if key in records else {}
    else:
        chosen = dict(records)
    for record in chosen.values():
        if keyring and record.get("storage") == "keyring":
            try:
                keyring.delete_password(KEYRING_SERVICE, record.get("keyring_user", ""))
            except Exception:  # noqa: BLE001 - already gone
                pass
    if chosen:
        remaining = {key: value for key, value in records.items() if key not in chosen}
        if remaining or keyed_store.source(store_path()) != store_path():
            _write_store(remaining)
        else:
            store_path().unlink(missing_ok=True)
    return len(chosen)


# ── CLI ───────────────────────────────────────────────────────────────────────


def _base_argument(parser, help_text: str) -> None:
    parser.add_argument("--base-url", default="", help=help_text)


def add_gitlab_parser(sub) -> None:
    p = sub.add_parser(
        "gitlab", help="Set up GitLab.com or GitLab Self-Managed/Dedicated credentials"
    )
    actions = p.add_subparsers(dest="gitlab_command", required=True)
    login = actions.add_parser("login", help="Validate and save a token for one GitLab instance")
    _base_argument(
        login,
        "GitLab Self-Managed or Dedicated base URL, e.g. https://gitlab.example.com (default: https://gitlab.com)",
    )
    login.add_argument(
        "--token-stdin",
        action="store_true",
        help="Read the token from standard input instead of prompting",
    )
    status = actions.add_parser(
        "status", help="List saved GitLab instances without printing tokens"
    )
    status.add_argument("--json", action="store_true")
    # The Workbench reads a saved token over a pipe to open its source connection; not for interactive use.
    token = actions.add_parser(
        "token", help="Print a saved token to a pipe (for the Workbench; refuses a terminal)"
    )
    _base_argument(token, "GitLab instance base URL (default: https://gitlab.com)")
    logout_parser = actions.add_parser("logout", help="Remove a saved token (one instance, or all)")
    _base_argument(logout_parser, "GitLab instance base URL (default: every saved instance)")


def cmd_gitlab(args) -> int:
    try:
        if args.gitlab_command == "login":
            base = instance(args.base_url)
            if args.token_stdin:
                token = sys.stdin.readline().strip()
            else:
                if not sys.stdin.isatty():
                    raise GitLabLoginError(
                        "No terminal to prompt for the token; pipe it with --token-stdin"
                    )
                print(TOKEN_HELP)
                token = getpass.getpass("GitLab token (input hidden): ").strip()
            username = validate(token, base_url=base)
            where = save(token, base_url=base, username=username)
            print(f"✓ Token for @{username} validated and saved to {where} for {base}")
        elif args.gitlab_command == "status":
            if args.json:
                print(
                    json.dumps(
                        {"targets": targets(), "environment": bool(os.environ.get(ENV_TOKEN))}
                    )
                )
            else:
                lines = [
                    f"GitLab · {record['baseUrl']}{' · @' + record['username'] if record.get('username') else ''} · {_source(record)}"
                    for record in _read_store().values()
                ]
                if _environment_instance():
                    lines.append(f"GitLab · {_environment_instance()} · {ENV_TOKEN}")
                print(
                    "\n".join(lines)
                    if lines
                    else "No GitLab token saved. Run `threatlint gitlab login` or `--base-url <url>`."
                )
        elif args.gitlab_command == "token":
            if sys.stdout.isatty():
                raise GitLabLoginError("Refusing to print a token to a terminal")
            base = instance(args.base_url)
            token = load(base)[0]
            if not token:
                raise GitLabLoginError(f"No token saved for {base}")
            sys.stdout.write(token)
        else:
            removed = logout(base_url=args.base_url)
            print(
                f"✓ Removed {removed} saved token{'s' if removed != 1 else ''}"
                if removed
                else "No saved token"
            )
        return 0
    except (GitLabLoginError, OSError, secret_box.SecretBoxError, handoff.HandoffError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
