"""ServiceNow client credentials from organization settings, saved config, and AWS SSM.

The saved config is servicenow.json in THREATLINT_HOME (or ~/.threatlint), shared with the Workbench.
Its client secret is sealed as encryptedClientSecret, bound to the instance and client ID
(kernel/secret_box.py, the same envelope web/lib/threatlint-config.cjs writes); a file an older build
saved in plaintext is still read, and seal_saved() seals it once. saved_config(secret=False) never
decrypts, so instance-only callers work without the key or the cryptography package.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from threatlint import parameter_store, tls
from threatlint.kernel import secret_box, secret_store
from threatlint.kernel.program_search import find_program

STORE = "servicenow"


def client_parameters() -> tuple[str, str]:
    from threatlint.org_config import value

    return value("snowClientIdParameter"), value("snowClientSecretParameter")


def access_help(*, client_parameters, region, console_url) -> str:
    from threatlint.org_config import ENV, value

    client_id, client_secret = client_parameters()
    sso = value("ssoUrl")
    return (
        f"The ServiceNow client ID and secret are in AWS Parameter Store ({region}):\n"
        f"  client ID     : {client_id}\n  client secret : {client_secret}\n"
        + (
            f"Sign in through single sign-on and request access if you do not have it:\n  {sso}\n"
            if sso
            else ""
        )
        + f"Then either view the values in the console:\n  {console_url}\n"
        "or obtain AWS CLI credentials for that account and rerun (use --aws-profile if needed)."
        if client_id and client_secret
        else f"No ServiceNow Parameter Store names are configured. Set {ENV['snowClientIdParameter']} and "
        f"{ENV['snowClientSecretParameter']} (or ~/.threatlint/org.json), or enter the client with `threatlint setup`."
    )


def read_parameter_store(profile, *, client_parameters, access_help, region, timeout, error_type):
    id_parameter, secret_parameter = client_parameters()
    if not id_parameter or not secret_parameter:
        raise error_type(access_help())
    try:
        for name in (id_parameter, secret_parameter):
            parameter_store.validate_reference(name, profile, region)
    except parameter_store.ParameterStoreError as exc:
        raise error_type(str(exc)) from None
    aws = find_program("aws", shutil.which)
    if not aws:
        raise error_type(
            "The AWS CLI v2 was not found on PATH, so Parameter Store cannot be read.\n"
            + access_help()
        )
    command = [
        aws,
        "ssm",
        "get-parameters",
        "--names",
        id_parameter,
        secret_parameter,
        "--with-decryption",
        "--region",
        region,
        "--output",
        "json",
    ]
    if profile:
        command += ["--profile", profile]
    try:
        # Pass arguments directly, without shell interpretation or shell quoting.
        result = subprocess.run(
            command,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=tls.tool_env(),
        )
    except subprocess.TimeoutExpired:
        raise error_type(
            "AWS CLI timed out while reading Parameter Store.\n" + access_help()
        ) from None
    except (OSError, subprocess.SubprocessError):
        raise error_type(
            "AWS CLI could not run while reading Parameter Store.\n" + access_help()
        ) from None
    if result.returncode != 0:
        reason = parameter_store.safe_error(result.stderr)
        raise error_type(f"Parameter Store access failed: {reason}\n{access_help()}")
    try:
        payload = json.loads(result.stdout)
        if not isinstance(payload, dict) or not isinstance(payload.get("Parameters"), list):
            raise TypeError
        values = {}
        for item in payload["Parameters"]:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("Name"), str)
                or not isinstance(item.get("Value"), str)
            ):
                raise TypeError
            values[item["Name"]] = item["Value"]
    except (ValueError, KeyError, TypeError):
        raise error_type("Unexpected AWS CLI response from Parameter Store") from None
    client_id, client_secret = values.get(id_parameter, ""), values.get(secret_parameter, "")
    if not client_id or not client_secret:
        raise error_type(
            "Your AWS identity cannot read both ServiceNow parameters.\n" + access_help()
        )
    return client_id, client_secret


def _path() -> Path:
    home = os.environ.get("THREATLINT_HOME") or os.path.join(os.path.expanduser("~"), ".threatlint")
    return Path(home) / "servicenow.json"


def _saved() -> dict | None:
    try:
        with open(_path(), encoding="utf-8") as handle:
            value = json.load(handle)
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _sealing(record: dict) -> dict:
    return {
        "store": STORE,
        "context": [
            ("instance", _text(record.get("instance"))),
            ("clientId", _text(record.get("clientId"))),
        ],
        "directory": _path().parent,
    }


def saved_config(*, secret: bool = True) -> dict[str, str]:
    """Workbench connection; THREATLINT_HOME overrides the default location.

    With secret=False the client secret is never decrypted and clientSecret is left out.
    """
    value = _saved()
    if value is None:
        return {}
    config = {key: str(value.get(key) or "") for key in ("instance", "clientId")}
    if secret:
        config["clientSecret"] = secret_box.read_secret(value, "clientSecret", **_sealing(value))
    return config


def has_saved_secret() -> bool:
    """Whether servicenow.json holds a client secret, sealed or in plaintext (never decrypts)."""
    value = _saved() or {}
    return any(
        isinstance(item, str) and item
        for item in (value.get(secret_box.sealed_field("clientSecret")), value.get("clientSecret"))
    )


def seal_saved() -> int:
    """Seal a plaintext client secret an older build saved; the number of secrets sealed (0 or 1)."""
    value = _saved()
    if value is None or "clientSecret" not in value:
        return 0
    plain = value.pop("clientSecret")
    sealed = int(isinstance(plain, str) and bool(plain))
    # A plaintext copy beside a sealed one is dropped; read_secret prefers the sealed one.
    if sealed and secret_box.sealed_field("clientSecret") not in value:
        value = secret_box.seal_into(value, "clientSecret", plain, **_sealing(value))
    secret_store.write_private_json(_path(), value, indent=2)
    return sealed
