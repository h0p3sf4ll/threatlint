"""Stdin-only Workbench bridge to the existing isolated Docker runtime provider."""

from __future__ import annotations

import base64
import json
import os
import shutil
import signal
import sys

from threatlint.runtime_env import DockerProvider, Limits, detect, scratch_dir


def basic_pair(auth: dict) -> str:
    """The Base64 of username:password that a Basic Authorization header carries after 'Basic '."""
    return base64.b64encode(f"{auth['username']}:{auth['password']}".encode()).decode()


def auth_headers(auth: dict) -> dict:
    kind = auth.get("type", "none")
    if kind == "none":
        return {}
    if kind == "bearer":
        return {"Authorization": f"Bearer {auth['token']}"}
    if kind == "basic":
        return {"Authorization": f"Basic {basic_pair(auth)}"}
    if kind == "cookie":
        return {"Cookie": auth["cookie"]}
    if kind == "api-key":
        return {auth["name"]: auth["value"]}
    if kind == "headers":
        return auth["headers"]
    raise ValueError(
        "Use bearer, basic, cookie, API key, or headers for isolated runtime authentication"
    )


REDACTED = "<redacted credential>"


def encoded_pairs(auth: dict) -> list[str]:
    """The Base64 pairs a profile's Basic Authorization carries, in every form an application may echo.

    A basic profile's pair is built from username and password. A headers profile's pairs come from every one of its
    Authorization values, whatever the letter case of the name: the value, trimmed, after a scheme that is 'basic' in
    any letter case and the first run of whitespace. Each pair is listed as given, without its '=' padding and in
    base64url ('+/' as '-_'), each form once; the padded form is the longest, so it is still replaced whole.
    web/lib/runtime-sandbox.cjs lists the same forms."""
    pairs = []
    if auth.get("type") == "basic":
        pairs.append(basic_pair(auth))
    elif auth.get("type") == "headers":
        pairs += _header_basic_pairs(auth)
    forms = []
    for pair in pairs:
        unpadded = pair.rstrip("=")
        forms += [pair, unpadded, unpadded.replace("+", "-").replace("/", "_")]
    return [form for form in dict.fromkeys(forms) if form]


def _header_basic_pairs(auth: dict) -> list[str]:
    """The pair after a 'basic' scheme in each Authorization value of a headers profile, as encoded_pairs reads it."""
    pairs = []
    for name, value in (auth.get("headers") or {}).items():
        if str(name).lower() != "authorization" or not isinstance(value, str):
            continue
        parts = value.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "basic":
            pairs.append(parts[1].strip())
    return pairs


def decoded_pairs(auth: dict) -> list[str]:
    """The decoded credentials of a headers profile's own Basic Authorization: 'user:password' and the password.

    A basic profile's password is already a secret, but a headers profile carries only the encoded pair, so an
    application that echoes the decoded pair ('dev:s3cret') or the password alone would leak it. Each Authorization
    value that encoded_pairs reads from a headers profile follows the rule web/lib/runtime-sandbox.cjs states in the
    same words: the text after the scheme is a pair when, with its trailing '=' removed, it uses only the standard
    Base64 alphabet and its length is not one more than a multiple of four; padding is optional and extra padding is
    ignored. It is decoded as UTF-8, and as ISO-8859-1 when the bytes are not valid UTF-8. The decoded
    'user:password' and the password (everything after the first ':') are secrets when the decoded text holds a ':'
    and the user and the password are not both empty. They are listed when nonempty, each once; any other value is
    skipped silently. Other profile types list nothing.

    Accepted gaps, the same on both sides: only one reading of the bytes is listed. A server that decodes UTF-8
    with replacement characters, or that reads valid UTF-8 bytes as ISO-8859-1, may echo a reading that is not
    listed; so may a server that accepts a pair written in the URL-safe alphabet."""
    if auth.get("type") != "headers":
        return []
    secrets = []
    for pair in _header_basic_pairs(auth):
        unpadded = pair.rstrip("=")
        # The pair without its own '=', padded back to a multiple of four with just the '=' it needs.
        padded = unpadded + "=" * (-len(unpadded) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
        except ValueError:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            # Servers such as Tomcat decode Basic credentials as ISO-8859-1, which reads every byte.
            text = raw.decode("latin-1")
        # ':' alone (empty user and password) would match every colon in every response string.
        if ":" in text and text != ":":
            secrets += [text, text.split(":", 1)[1]]
    return [secret for secret in dict.fromkeys(secrets) if secret]


def _spans(text, secrets):
    """(start, end) of every run of overlapping secret occurrences in text, in order.

    Every occurrence of every secret is found, overlapping ones included; occurrences that overlap are merged
    into one span, and occurrences that only touch stay separate spans, as two separate echoes do."""
    found = []
    for secret in secrets:
        at = text.find(secret)
        while at != -1:
            found.append((at, at + len(secret)))
            at = text.find(secret, at + 1)
    spans = []
    for start, end in sorted(found):
        if spans and start < spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], end)
        else:
            spans.append([start, end])
    return spans


def redact(value, secrets):
    """value with every secret replaced by REDACTED: every occurrence of every credential is replaced in one pass,
    overlapping occurrences as one marker, inside string values only.

    One pass: each string is scanned in its original form, never in a partly redacted one, so a marker is never
    rewritten by another secret. Overlapping occurrences as one marker: every occurrence of every secret is found,
    overlapping ones included, and each run of overlapping occurrences becomes one marker, so no secret keeps a
    visible head or tail when another one overlaps it; occurrences that only touch stay separate markers. Inside
    string values only: keys, numbers, booleans and None are never touched, so a short credential or one that
    equals a key ('1', 'status', 'body') cannot rewrite the structure the Workbench reads; web/lib/runtime-sandbox.cjs
    follows the same rule. A response's top-level 'id' is a value like any other here: redact_responses keeps it as
    the provider returned it only when it is one of the bridge's own request indexes."""
    # An empty secret would match everywhere, so only nonempty secrets are searched for.
    needles = {secret for secret in secrets if secret}

    def scrub(text):
        parts, written = [], 0
        for start, end in _spans(text, needles):
            parts += [text[written:start], REDACTED]
            written = end
        return "".join(parts) + text[written:]

    def walk(item):
        if isinstance(item, str):
            return scrub(item) if needles else item
        if isinstance(item, list):
            return [walk(element) for element in item]
        if isinstance(item, dict):
            return {key: walk(element) for key, element in item.items()}
        return item

    return walk(value)


def redact_responses(responses, secrets, identities):
    """redact(responses, secrets), with each response's own top-level 'id' kept as the provider returned it only when
    it is one of the bridge's own request indexes (a string key of identities).

    The Workbench joins a response to its identity by that raw id, so a credential that is a digit string ('1')
    must not rewrite it. Any other top-level id, of any type, stays as the redaction walk left it, so a credential
    inside a foreign id is redacted. An 'id' nested inside a body or a header is data and is redacted like any
    string."""
    redacted = redact(responses, secrets)
    if not isinstance(responses, list):
        return redacted
    return [
        {**clean, "id": raw["id"]}
        if isinstance(raw, dict) and isinstance(raw.get("id"), str) and raw["id"] in identities
        else clean
        for raw, clean in zip(responses, redacted)
    ]


def run(config: dict, *, provider=None, progress=lambda stage: None) -> dict:
    limits = Limits(
        max_requests=config["limits"]["maxRequests"],
        request_timeout=max(1, config["limits"]["timeoutMs"] // 1000),
    )
    env = provider or DockerProvider(limits)
    work = scratch_dir(prefix="threatlint-workbench-runtime-")
    state = {"run_id": DockerProvider.new_run_id(), "work": work}
    result = {}
    try:
        progress("Preparing isolated source checkout")
        checkout = os.path.join(work, "repo")
        shutil.copytree(
            config["repoPath"],
            checkout,
            symlinks=True,
            ignore=shutil.ignore_patterns(
                ".git",
                "node_modules",
                ".venv",
                "__pycache__",
                ".env",
                ".env.local",
                ".env.production",
            ),
        )
        plan = detect(checkout, work)
        progress("Building application and backing services")
        env.provision(state, plan)
        progress("Starting isolated application")
        env.deploy(state)
        progress("Running repository tests")
        tests = env.run_tests(state)
        primary = config.get("auth", {"type": "none"})
        profiles = [
            {"label": "anonymous" if primary.get("type") == "none" else "primary", "auth": primary},
            *config.get("roles", []),
        ]
        if (
            config.get("checks", {}).get("compareAnonymous")
            and config.get("auth", {}).get("type") != "none"
        ):
            profiles.append({"label": "anonymous", "auth": {"type": "none"}})
        requests = []
        identities = {}
        for profile in profiles:
            for path in config["paths"]:
                key = str(len(requests))
                requests.append(
                    {
                        "id": key,
                        "path": path,
                        "method": "GET",
                        "headers": auth_headers(profile["auth"]),
                    }
                )
                identities[key] = {"path": path, "identity": profile["label"]}
        if len(requests) > limits.max_requests:
            raise ValueError("Paths and roles exceed the shared sandbox request budget")
        progress("Scanning isolated application")
        responses = env.probe(state, requests)
        # Remove actual credential values even if the application echoes them.
        secrets = [value for request in requests for value in request["headers"].values() if value]
        secrets += [
            str(value)
            for profile in profiles
            for key, value in profile["auth"].items()
            if key in ("token", "password", "value", "cookie") and value
        ]
        # An application may echo only the encoded pair of a Basic Authorization, not the whole header value.
        secrets += [form for profile in profiles for form in encoded_pairs(profile["auth"])]
        # It may also echo the decoded pair, or the password alone, of a headers profile's own Basic value.
        secrets += [text for profile in profiles for text in decoded_pairs(profile["auth"])]
        result = {
            "responses": redact_responses(json.loads(json.dumps(responses)), secrets, identities),
            "identities": identities,
            "tests": {"status": (tests or {}).get("tests", {}).get("status", "not recorded")},
            "isolation": "Docker internal network; bounded resources; no host mounts",
        }
    finally:
        progress("Removing ephemeral environment")
        try:
            env.teardown(state)
            if state.get("teardown", {}).get("remaining"):
                raise RuntimeError(
                    "Sandbox cleanup left labelled resources; inspect Docker before retrying"
                )
            result["cleanup"] = "complete"
        finally:
            shutil.rmtree(work, ignore_errors=True)
    return result


def main() -> None:
    def interrupted(_signum, _frame):
        raise RuntimeError("Runtime scan cancelled")

    signal.signal(signal.SIGTERM, interrupted)
    config = json.load(sys.stdin)
    try:
        result = run(config, progress=lambda stage: print(json.dumps({"stage": stage}), flush=True))
        print(json.dumps({"result": result}), flush=True)
    except Exception:
        # Provider exceptions may contain build output or secret configuration.
        print(
            json.dumps(
                {
                    "error": "Isolated runtime scan could not complete. Verify Docker, application build/start configuration, test credentials, and cleanup of containers labelled threatlint.dast.run."
                }
            ),
            flush=True,
        )
        sys.exit(1)


if __name__ == "__main__":
    main()
