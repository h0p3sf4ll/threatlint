#!/usr/bin/env python3
"""
Give a repository of the Threatlint organization its two branches and their rules.

Usage: python3 scripts/protect_repository.py OWNER/REPO [--check NAME ...]

- dev is created from main when it is missing.
- main takes a pull request with the approval of its code owner (.github/CODEOWNERS), and the check
  "Only dev merges into main" (.github/workflows/dev-to-main.yml). The repository needs both files
  first: without a valid code owner on main, this script changes nothing.
- dev takes a pull request. Nobody can push to, rewrite or delete either branch, administrators too.
- --check names a check that both branches require.
- GitHub deletes every other branch once its pull request is merged.

Running it again brings the rules up to date. It needs gh, signed in as an administrator. The rules
are set for each repository, because GitHub sells rules for a whole organization with a paid plan only.
"""

import argparse
import json
import os
import subprocess

# Windows: start programs from PATH only, never from the current folder (docs/development.md).
if os.name == "nt":
    os.environ.setdefault("NoDefaultCurrentDirectoryInExePath", "1")

FROM_DEV = "Only dev merges into main"
GITHUB_ACTIONS = 15368  # The app that reports the checks: no other app or person can.
# CodeQL's default setup analyzes protected branches, and does not count a branch that has rules only.
PROTECTED = {
    "required_status_checks": None,
    "enforce_admins": True,
    "required_pull_request_reviews": {"required_approving_review_count": 0},
    "restrictions": None,
    "allow_force_pushes": False,
    "allow_deletions": False,
}


def gh(endpoint, method="GET", body=None):
    command = ["gh", "api", "--method", method, endpoint]
    if body is not None:
        command += ["--input", "-"]
    result = subprocess.run(
        command,
        input=None if body is None else json.dumps(body),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if result.returncode:
        raise SystemExit(f"{method} {endpoint}: {result.stderr.strip()}")
    return json.loads(result.stdout) if result.stdout.strip() else None


def ruleset(branch, checks, *, approval):
    """The rules of one branch. Nobody is on the list of those who may go around them."""
    rules = [
        {"type": "deletion"},
        {"type": "non_fast_forward"},
        {
            "type": "pull_request",
            "parameters": {
                "allowed_merge_methods": ["merge"],
                "dismiss_stale_reviews_on_push": approval,
                "require_code_owner_review": approval,
                "require_last_push_approval": False,
                "required_approving_review_count": int(approval),
                "required_review_thread_resolution": False,
            },
        },
    ]
    if checks:
        required = [{"context": name, "integration_id": GITHUB_ACTIONS} for name in checks]
        parameters = {
            "required_status_checks": required,
            "strict_required_status_checks_policy": False,
        }
        rules.append({"type": "required_status_checks", "parameters": parameters})
    return {
        "name": f"Rules for {branch}",
        "target": "branch",
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": {"ref_name": {"include": [f"refs/heads/{branch}"], "exclude": []}},
        "rules": rules,
    }


def protect(repository, checks, api=gh):
    root = f"repos/{repository}"
    # Without a valid code owner, GitHub takes the approval of anyone with write access. It answers 404
    # when main has no CODEOWNERS file, and gh() stops there.
    errors = api(f"{root}/codeowners/errors?ref=main")["errors"]
    if errors:
        raise SystemExit(f"{repository}: main has a CODEOWNERS file with errors: {errors}")
    branches = {item["ref"] for item in api(f"{root}/git/matching-refs/heads/dev")}
    if "refs/heads/dev" not in branches:
        main = api(f"{root}/git/ref/heads/main")["object"]["sha"]
        api(f"{root}/git/refs", "POST", {"ref": "refs/heads/dev", "sha": main})
    api(f"{root}/branches/dev/protection", "PUT", PROTECTED)
    api(root, "PATCH", {"delete_branch_on_merge": True})
    present = {item["name"]: item["id"] for item in api(f"{root}/rulesets")}
    for rules in (
        ruleset("main", [FROM_DEV, *checks], approval=True),
        ruleset("dev", checks, approval=False),
    ):
        known = present.get(rules["name"])
        if known:
            api(f"{root}/rulesets/{known}", "PUT", rules)
        else:
            api(f"{root}/rulesets", "POST", rules)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Protect main and dev of a repository.")
    parser.add_argument("repository", metavar="OWNER/REPO")
    parser.add_argument("--check", action="append", default=[], metavar="NAME")
    options = parser.parse_args(argv)
    protect(options.repository, options.check)
    print(f"{options.repository}: main and dev are protected.")


if __name__ == "__main__":
    main()
