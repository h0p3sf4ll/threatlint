"""Stdin-only Workbench bridge to the existing isolated Docker runtime provider."""

from __future__ import annotations

import base64
import json
import os
import re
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
    """The Base64 pair a profile's Basic Authorization carries, padded and without its '=' padding.

    A basic profile's pair is built from username and password; a headers profile's is the text after 'Basic ' in
    its own Authorization value. An application may echo the pair alone, with or without its padding."""
    if auth.get("type") == "basic":
        pair = basic_pair(auth)
    elif auth.get("type") == "headers":
        values = [
            value
            for name, value in (auth.get("headers") or {}).items()
            if str(name).lower() == "authorization" and isinstance(value, str)
        ]
        scheme, _, pair = (values[0].strip() if values else "").partition(" ")
        pair = pair.strip() if scheme.lower() == "basic" else ""
    else:
        pair = ""
    return [form for form in dict.fromkeys((pair, pair.rstrip("="))) if form]


def redact(value, secrets):
    """value with every secret replaced by REDACTED: one pass, longest secret first, inside string values only.

    One pass: each string is scanned once from the start, and at each position the longest secret that occurs
    there is replaced and scanning resumes after it, so a marker is never rewritten by a later, shorter secret.
    Inside string values only: response ids are redacted like any string, but keys, numbers, booleans and None
    are never touched, so a short credential or one that equals a key ('1', 'status', 'body') cannot rewrite
    the structure the Workbench reads. web/lib/runtime-sandbox.cjs follows the same rule."""
    ordered = sorted({secret for secret in secrets if secret}, key=len, reverse=True)
    pattern = re.compile("|".join(re.escape(secret) for secret in ordered)) if ordered else None

    def walk(item):
        if isinstance(item, str):
            return pattern.sub(REDACTED, item) if pattern else item
        if isinstance(item, list):
            return [walk(element) for element in item]
        if isinstance(item, dict):
            return {key: walk(element) for key, element in item.items()}
        return item

    return walk(value)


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
        result = {
            "responses": redact(json.loads(json.dumps(responses)), secrets),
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
