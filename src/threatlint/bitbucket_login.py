"""Bitbucket Cloud and Data Center credentials for source browsing, *-Shell scans, checkouts and fix PRs.

  threatlint bitbucket login --workspace WS [--email you@company.com] [--token-stdin]   Bitbucket Cloud
  threatlint bitbucket login --base-url https://bitbucket.example.com [--token-stdin]     Bitbucket Data Center
  threatlint bitbucket status [--json]                                                   saved targets, no secrets
  threatlint bitbucket logout [--workspace WS | --base-url URL]                          remove one target, or all

Bitbucket Cloud takes an API token (with scopes read:repository:bitbucket, plus write:repository:bitbucket and
write:pullrequest:bitbucket for fix PRs) used with the Atlassian account email, or a workspace, project or repository
access token used without one. App passwords were removed by Atlassian in July 2026 and are not supported.
Bitbucket Data Center takes an HTTP access token (Repository read; write for fix PRs), always sent as Bearer.

A token is validated before it is saved, one per workspace or server. It is kept in the OS credential store when
the optional `keyring` package is installed, otherwise sealed (encryptedToken) in $THREATLINT_HOME/bitbucket.json
(~/.threatlint by default) readable only by the current user; a file an older build left in ~/.threatlint is read
until `threatlint setup --seal-secrets` or the next save moves it. While the Workbench hands this process its
connections (scm/handoff.py) they are the only source: no saved or environment token is read.
THREATLINT_BITBUCKET_TOKEN (with THREATLINT_BITBUCKET_EMAIL for an API token) takes precedence,
for CI runs, for the one target it belongs to: the Data Center server THREATLINT_BITBUCKET_URL names, or
Bitbucket Cloud when that variable is not set. It is never sent to a server an AVIT names, which is untrusted.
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

KEYRING_SERVICE = "threatlint-bitbucket"
STORE = "bitbucket"
CLOUD_API = "https://api.bitbucket.org"
ENV_TOKEN, ENV_EMAIL = "THREATLINT_BITBUCKET_TOKEN", "THREATLINT_BITBUCKET_EMAIL"
ENV_URL = "THREATLINT_BITBUCKET_URL"  # Data Center base URL for AVITs that name only project and repository
_WORKSPACE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?$")
_EMAIL = re.compile(r"^[^\s@:]{1,64}@[A-Za-z0-9.-]{1,189}\.[A-Za-z]{2,24}$")
_TOKEN = re.compile(r"^[\x21-\x7e]{8,4096}$")
_INVALID_BASE = "Use the https:// base URL of your Bitbucket Data Center server, without credentials, query or fragment"
TOKEN_HELP = (
    "Bitbucket Cloud: create an API token with scopes (Atlassian account settings > Security) and enter your "
    "Atlassian account email, or use a workspace/project/repository access token. Bitbucket Data Center: create "
    "an HTTP access token (Manage account > HTTP access tokens) with Repository read, or write for fix PRs."
)


class BitbucketLoginError(ValueError):
    pass


def store_path() -> Path:
    return Path(os.environ.get("THREATLINT_HOME") or Path.home() / ".threatlint") / "bitbucket.json"


def normalize_base(value: str) -> str:
    """https://host[:port][/context] with nothing else; raises for anything that could carry a credential.

    Always BitbucketLoginError (a ValueError), also for a value urlsplit cannot parse, such as 'https://[x'."""
    try:
        url = urllib.parse.urlsplit(str(value or "").strip())
        host = url.hostname or ""
    except ValueError:
        raise BitbucketLoginError(_INVALID_BASE) from None
    try:
        literal = bool(ipaddress.ip_address(host))
    except ValueError:
        literal = False
    path = url.path.rstrip("/")
    if (
        url.scheme != "https"
        or not host
        or url.username
        or url.password
        or url.query
        or url.fragment
        or literal
        or not re.fullmatch(r"[A-Za-z0-9.-]+", host)
        or (path and not re.fullmatch(r"(?:/[A-Za-z0-9._~-]+){1,4}", path))
    ):
        raise BitbucketLoginError(_INVALID_BASE)
    return f"https://{url.netloc.lower()}{path}"


def _key(provider: str, workspace: str = "", base_url: str = "") -> str:
    return (
        f"bitbucket.org/{workspace.lower()}"
        if provider == "bitbucket"
        else normalize_base(base_url)
    )


def authorization(provider: str, token: str, email: str = "", *, git: bool = False) -> str:
    """REST: API token -> Basic email:token, access token -> Bearer. Git: static usernames; Data Center -> Bearer."""
    if provider == "bitbucket-server":
        return f"Bearer {token}"
    if git:
        user = "x-bitbucket-api-token-auth" if email else "x-token-auth"
        return "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode()
    return (
        ("Basic " + base64.b64encode(f"{email}:{token}".encode()).decode())
        if email
        else f"Bearer {token}"
    )


def _urlopen(request, timeout):
    # urllib forwards Authorization on redirect; the token must reach only the validated server.
    return transport.no_redirect_opener(tls.ssl_context()).open(request, timeout=timeout)


def validate(
    provider: str,
    token: str,
    *,
    workspace: str = "",
    base_url: str = "",
    email: str = "",
    opener=_urlopen,
) -> None:
    """The token can list repositories in the workspace (Cloud) or on the server (Data Center)."""
    if not _TOKEN.fullmatch(token or ""):
        raise BitbucketLoginError("The token is empty or contains whitespace")
    if provider == "bitbucket":
        if not _WORKSPACE.fullmatch(workspace or ""):
            raise BitbucketLoginError(
                "Use the Bitbucket workspace ID (the part after bitbucket.org/), not a URL"
            )
        if email and not _EMAIL.fullmatch(email):
            raise BitbucketLoginError(
                "Enter a valid Atlassian account email, or none for an access token"
            )
        url = f"{CLOUD_API}/2.0/repositories/{urllib.parse.quote(workspace, safe='')}?pagelen=1"
    else:
        url = f"{normalize_base(base_url)}/rest/api/1.0/repos?limit=1"
    request = urllib.request.Request(
        url,
        headers={
            "Authorization": authorization(provider, token, email),
            "Accept": "application/json",
            "User-Agent": "threatlint",
        },
    )
    try:
        with opener(request, timeout=30) as response:  # noqa: S310 - validated https URL
            if response.status != 200 or not response.read(1 << 20).lstrip().startswith(b"{"):
                raise BitbucketLoginError(f"Bitbucket did not accept the token. {TOKEN_HELP}")
    except urllib.error.HTTPError as exc:
        if transport.refused_redirect(exc):
            raise BitbucketLoginError(
                f"Bitbucket redirected the token check (HTTP {exc.code}) and the token was not "
                "sent on; use the server's direct base URL"
            ) from exc
        reason = {
            401: "the token is invalid, expired, or needs an email (API token)",
            403: "the token lacks repository read access",
            404: "the workspace or server path was not found",
        }.get(exc.code, f"HTTP {exc.code}")
        raise BitbucketLoginError(f"Bitbucket rejected the token: {reason}. {TOKEN_HELP}") from exc
    except urllib.error.URLError as exc:
        raise BitbucketLoginError(f"Could not reach Bitbucket: {exc.reason}") from exc


def _keyring():
    return secret_store.optional_keyring("THREATLINT_NO_KEYRING")


def _read_store() -> dict[str, dict]:
    try:
        data = json.loads(keyed_store.source(store_path()).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    records = data.get("targets") if isinstance(data, dict) else None
    return {key: value for key, value in (records or {}).items() if isinstance(value, dict)}


def _sealing(key: str, record: dict, directory: Path) -> dict:
    return {
        "store": STORE,
        "record_key": key,
        "context": [
            (name, record.get(name)) for name in ("provider", "workspace", "baseUrl", "email")
        ],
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


def save(
    provider: str, token: str, *, workspace: str = "", base_url: str = "", email: str = ""
) -> str:
    key = _key(provider, workspace, base_url)
    record = {
        "provider": provider,
        **({"workspace": workspace} if provider == "bitbucket" else {"baseUrl": key}),
        **({"email": email} if email else {}),
    }
    records, keyring = _read_store(), _keyring()
    if keyring:
        keyring.set_password(KEYRING_SERVICE, f"token:{key}", token)
        record.update(storage="keyring", keyring_user=f"token:{key}")
    else:
        record.update(storage="file", token=token)
    records[key] = record
    _write_store(records)
    return "the OS credential store" if keyring else str(store_path())


def _secret(record: dict, key: str) -> str:
    if record.get("storage") == "keyring":
        keyring = _keyring()
        return (
            keyring.get_password(KEYRING_SERVICE, record.get("keyring_user", "")) if keyring else ""
        ) or ""
    directory = keyed_store.source(store_path()).parent
    return secret_box.read_secret(record, "token", **_sealing(key, record, directory))


def targets() -> list[dict]:
    """Saved workspaces and servers, without secrets."""
    return [
        {
            key: value
            for key, value in record.items()
            if key in ("provider", "workspace", "baseUrl", "email")
        }
        | {
            "source": "OS credential store"
            if record.get("storage") == "keyring"
            else str(store_path())
        }
        for record in _read_store().values()
    ]


_CLOUD = "bitbucket.org"


def _environment_target() -> str:
    """The one target THREATLINT_BITBUCKET_TOKEN belongs to: the normalized THREATLINT_BITBUCKET_URL (Data Center),
    or Bitbucket Cloud when that is not set; '' when no token is set or the URL is invalid."""
    if not os.environ.get(ENV_TOKEN):
        return ""
    if not os.environ.get(ENV_URL):
        return _CLOUD
    try:
        return normalize_base(os.environ[ENV_URL])
    except BitbucketLoginError:
        return ""


def _environment_applies(provider: str, base_url: str = "") -> bool:
    owner = _environment_target()
    if not owner:
        return False
    if provider == "bitbucket":
        return owner == _CLOUD
    if provider != "bitbucket-server":
        return False
    try:
        return owner == normalize_base(base_url)
    except BitbucketLoginError:
        return False


def environment_hint(provider: str, *, base_url: str = "") -> str:
    """Why THREATLINT_BITBUCKET_TOKEN is withheld from this target and how to give it a token; '' otherwise.

    base_url usually comes from an AVIT, which is untrusted, so the hint never repeats it and never says to
    point THREATLINT_BITBUCKET_URL at it or to unset it: following either would send the token to that host.
    Any provider other than 'bitbucket' and 'bitbucket-server' gets '' (fail closed: it is not a Bitbucket target)."""
    if provider not in ("bitbucket", "bitbucket-server"):
        return ""
    if not os.environ.get(ENV_TOKEN) or _environment_applies(provider, base_url):
        return ""
    if provider == "bitbucket":
        return (
            f"{ENV_TOKEN} is withheld from Bitbucket Cloud because {ENV_URL} is set; "
            "save a Cloud token with `threatlint bitbucket login --workspace <id>`."
        )
    if not _environment_target():
        # THREATLINT_BITBUCKET_URL is set (a token with no URL belongs to Cloud) but is not a valid https base.
        return (
            f"{ENV_TOKEN} is withheld: {ENV_URL} is not a valid https:// base URL, so the token is sent to no "
            "server. If this server is yours, save its own token with "
            f"`threatlint bitbucket login --base-url <its URL>`; set {ENV_URL} to the https:// base URL of a "
            "server you control."
        )
    return (
        f"{ENV_TOKEN} is withheld: it is sent only to the Data Center server {ENV_URL} names "
        f"(or to Bitbucket Cloud when {ENV_URL} is not set), never to a server an AVIT names. "
        "If this server is yours, save its own token with `threatlint bitbucket login --base-url <its URL>`; "
        f"set {ENV_URL} only to a server you control."
    )


def load(provider: str, *, workspace: str = "", base_url: str = "") -> tuple[str, str, str]:
    """(token, email, source) for a workspace or server; ('', '', '') when none is configured.

    THREATLINT_BITBUCKET_TOKEN applies only to its own target (see _environment_target); every other
    workspace or server uses the token saved for it. With a Workbench hand-off only its connection is used."""
    if handoff.active():
        row = (
            handoff.find("bitbucket", organization=workspace)
            if provider == "bitbucket"
            else handoff.find("bitbucket-server", base_url=base_url, normalize=normalize_base)
            if provider == "bitbucket-server"
            else None
        )
        return (row.token, row.email, handoff.SOURCE) if row else ("", "", "")
    if _environment_applies(provider, base_url):
        return (
            os.environ[ENV_TOKEN],
            os.environ.get(ENV_EMAIL, "") if provider == "bitbucket" else "",
            ENV_TOKEN,
        )
    try:
        key = _key(provider, workspace, base_url)
    except BitbucketLoginError:
        return "", "", ""
    record = _read_store().get(key)
    token = _secret(record, key) if record else ""
    return (
        (
            token,
            record.get("email", ""),
            "OS credential store" if record.get("storage") == "keyring" else str(store_path()),
        )
        if token
        else ("", "", "")
    )


def server_base() -> str:
    """The Data Center server an AVIT means when it names only project and repository: with a Workbench
    hand-off, its one Data Center connection."""
    if handoff.active():
        servers = list(
            dict.fromkeys(
                normalize_base(row.api_base)
                for row in handoff.connections()
                if row.provider == "bitbucket-server"
            )
        )
    elif os.environ.get(ENV_URL):
        return normalize_base(os.environ[ENV_URL])
    else:
        servers = [
            record["baseUrl"]
            for record in _read_store().values()
            if record.get("provider") == "bitbucket-server" and record.get("baseUrl")
        ]
    if len(servers) != 1:
        raise BitbucketLoginError(
            "Set THREATLINT_BITBUCKET_URL, or save exactly one Bitbucket Data Center server with "
            "`threatlint bitbucket login --base-url`, so AVITs can name its repositories"
        )
    return servers[0]


def logout(*, workspace: str = "", base_url: str = "") -> bool:
    records, keyring = _read_store(), _keyring()
    if workspace or base_url:
        key = _key("bitbucket" if workspace else "bitbucket-server", workspace, base_url)
        chosen = {key: records[key]} if key in records else {}
    else:
        chosen = dict(records)
    if not chosen:
        return False
    for record in chosen.values():
        if keyring and record.get("storage") == "keyring":
            try:
                keyring.delete_password(KEYRING_SERVICE, record.get("keyring_user", ""))
            except Exception:  # noqa: BLE001 - already gone
                pass
    remaining = {key: value for key, value in records.items() if key not in chosen}
    if remaining or keyed_store.source(store_path()) != store_path():
        _write_store(remaining)
    else:
        store_path().unlink(missing_ok=True)
    return True


# ── CLI ───────────────────────────────────────────────────────────────────────


def _target_arguments(parser, required: bool) -> None:
    group = parser.add_mutually_exclusive_group(required=required)
    group.add_argument(
        "--workspace",
        default="",
        help="Bitbucket Cloud workspace ID (the part after bitbucket.org/)",
    )
    group.add_argument(
        "--base-url",
        default="",
        help="Bitbucket Data Center base URL, e.g. https://bitbucket.example.com",
    )


def add_bitbucket_parser(sub) -> None:
    p = sub.add_parser("bitbucket", help="Set up Bitbucket Cloud or Data Center credentials")
    actions = p.add_subparsers(dest="bitbucket_command", required=True)
    login = actions.add_parser(
        "login", help="Validate and save a token for one workspace or server"
    )
    _target_arguments(login, True)
    login.add_argument(
        "--email", default="", help="Atlassian account email (Bitbucket Cloud API tokens only)"
    )
    login.add_argument(
        "--token-stdin",
        action="store_true",
        help="Read the token from standard input instead of prompting",
    )
    status = actions.add_parser(
        "status", help="List saved workspaces and servers without printing tokens"
    )
    status.add_argument("--json", action="store_true")
    # The Workbench reads a saved token over a pipe to open its source connection; not for interactive use.
    token = actions.add_parser(
        "token", help="Print a saved token to a pipe (for the Workbench; refuses a terminal)"
    )
    _target_arguments(token, True)
    logout_parser = actions.add_parser(
        "logout", help="Remove a saved token (one workspace or server, or all)"
    )
    _target_arguments(logout_parser, False)


def cmd_bitbucket(args) -> int:
    try:
        if args.bitbucket_command == "login":
            provider = "bitbucket" if args.workspace else "bitbucket-server"
            email = args.email.strip()
            if email and provider != "bitbucket":
                raise BitbucketLoginError("--email is only used with a Bitbucket Cloud API token")
            if args.token_stdin:
                token = sys.stdin.readline().strip()
            else:
                if not sys.stdin.isatty():
                    raise BitbucketLoginError(
                        "No terminal to prompt for the token; pipe it with --token-stdin"
                    )
                print(TOKEN_HELP)
                token = getpass.getpass("Bitbucket token (input hidden): ").strip()
            validate(
                provider,
                token,
                workspace=args.workspace.strip(),
                base_url=args.base_url,
                email=email,
            )
            where = save(
                provider,
                token,
                workspace=args.workspace.strip(),
                base_url=args.base_url,
                email=email,
            )
            print(
                f"✓ Token validated and saved to {where} for {args.workspace.strip() or normalize_base(args.base_url)}"
            )
        elif args.bitbucket_command == "status":
            saved = targets()
            if args.json:
                print(
                    json.dumps({"targets": saved, "environment": bool(os.environ.get(ENV_TOKEN))})
                )
            else:
                lines = [
                    f"Bitbucket {'Cloud · ' + item['workspace'] if item['provider'] == 'bitbucket' else 'Data Center · ' + item['baseUrl']}"
                    f"{' · API token (' + item['email'] + ')' if item.get('email') else ''} · {item['source']}"
                    for item in saved
                ]
                print(
                    "\n".join(lines)
                    if lines
                    else "No Bitbucket token saved. Run `threatlint bitbucket login --workspace <id>` or `--base-url <url>`."
                )
        elif args.bitbucket_command == "token":
            if sys.stdout.isatty():
                raise BitbucketLoginError("Refusing to print a token to a terminal")
            provider = "bitbucket" if args.workspace else "bitbucket-server"
            token = load(provider, workspace=args.workspace.strip(), base_url=args.base_url)[0]
            if not token:
                hint = environment_hint(provider, base_url=args.base_url)
                raise BitbucketLoginError(
                    f"No token saved for {args.workspace or args.base_url}"
                    + (f". {hint}" if hint else "")
                )
            sys.stdout.write(token)
        else:
            removed = logout(workspace=args.workspace.strip(), base_url=args.base_url)
            print("✓ Saved token removed" if removed else "No saved token")
        return 0
    except (BitbucketLoginError, OSError, secret_box.SecretBoxError, handoff.HandoffError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
