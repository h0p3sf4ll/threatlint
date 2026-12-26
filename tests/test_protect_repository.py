"""scripts/protect_repository.py: what it asks GitHub for, on a stand-in for its API."""

import re
from pathlib import Path

import pytest
from helpers.scripts import load

ROOT = Path(__file__).resolve().parents[1]
PROTECT = load("protect_repository", ROOT / "scripts" / "protect_repository.py")
REPOSITORY = "repos/fixture/repo"


class Api:
    def __init__(self, refs=(), rulesets=(), errors=()):
        self.answers = {
            f"{REPOSITORY}/codeowners/errors?ref=main": {"errors": list(errors)},
            f"{REPOSITORY}/git/matching-refs/heads/dev": [{"ref": ref} for ref in refs],
            f"{REPOSITORY}/git/ref/heads/main": {"object": {"sha": "a" * 40}},
            f"{REPOSITORY}/rulesets": list(rulesets),
        }
        self.changes = {}

    def __call__(self, endpoint, method="GET", body=None):
        if method == "GET":
            return self.answers[endpoint]
        self.changes[method, endpoint, (body or {}).get("name", "")] = body
        return None


def rules_of(api, method, endpoint, branch):
    body = api.changes[method, endpoint, f"Rules for {branch}"]
    assert body["enforcement"] == "active" and body["bypass_actors"] == []
    assert body["conditions"]["ref_name"]["include"] == [f"refs/heads/{branch}"]
    return {rule["type"]: rule.get("parameters") for rule in body["rules"]}


def test_given_a_new_repository_when_protected_then_main_takes_only_an_approved_pull_request_from_dev():
    # A branch that only starts with dev is not dev.
    api = Api(refs=["refs/heads/dev-old"])

    PROTECT.protect("fixture/repo", ["Tests"], api)

    created = api.changes["POST", f"{REPOSITORY}/git/refs", ""]
    assert created == {"ref": "refs/heads/dev", "sha": "a" * 40}
    assert api.changes["PATCH", REPOSITORY, ""] == {"delete_branch_on_merge": True}
    # The older protection only adds to the rules: CodeQL looks for it.
    protected = api.changes["PUT", f"{REPOSITORY}/branches/dev/protection", ""]
    assert protected["enforce_admins"] and not protected["allow_force_pushes"]
    checks = {}
    for branch, approvals in (("main", 1), ("dev", 0)):
        rules = rules_of(api, "POST", f"{REPOSITORY}/rulesets", branch)
        assert {"deletion", "non_fast_forward"} <= set(rules)
        review = rules["pull_request"]
        assert review["required_approving_review_count"] == approvals
        assert review["require_code_owner_review"] is bool(approvals)
        assert review["dismiss_stale_reviews_on_push"] is bool(approvals)
        required = rules["required_status_checks"]["required_status_checks"]
        checks[branch] = [item["context"] for item in required]
    assert checks == {"main": ["Only dev merges into main", "Tests"], "dev": ["Tests"]}


@pytest.mark.parametrize("known", ["main", "dev"])
def test_given_a_protected_repository_when_run_again_then_dev_stays_and_the_rules_are_replaced(
    known,
):
    api = Api(refs=["refs/heads/dev"], rulesets=[{"name": f"Rules for {known}", "id": 7}])

    PROTECT.protect("fixture/repo", [], api)

    assert ("POST", f"{REPOSITORY}/git/refs", "") not in api.changes
    assert rules_of(api, "PUT", f"{REPOSITORY}/rulesets/7", known)


def test_given_main_without_a_valid_code_owner_when_protected_then_nothing_is_changed():
    # GitHub would then take the approval of anyone with write access.
    api = Api(errors=[{"kind": "Unknown owner"}])

    with pytest.raises(SystemExit, match="CODEOWNERS file with errors"):
        PROTECT.protect("fixture/repo", [], api)

    assert api.changes == {}


def test_given_the_rules_when_read_then_the_check_and_the_code_owner_they_need_exist():
    workflow = (ROOT / ".github" / "workflows" / "dev-to-main.yml").read_text(encoding="utf-8")
    owners = (ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8")

    assert f"    name: {PROTECT.FROM_DEV}\n" in workflow
    assert re.search(r"(?m)^\* @\S+$", owners)
