"""Feature: Unified per-policy operations decide before any I/O and refuse what they cannot resolve.

These specify semgrep_unified.replace_original, disable_original and find_tuning directly, with a policy record
built from a bundle dict and a call double that refuses every request. A refusal or an empty result therefore
proves the operation decided without touching the API; when the operation does decide to write, the refused request
is its dry run, whose body shows which original it excludes and which tuning it includes for the project.

same_rule and tunes are the production functions from semgrep_policies, injected as semgrep_policies injects them.
"""

from __future__ import annotations

from copy import deepcopy

import pytest

from threatlint import semgrep_policies as policies
from threatlint import semgrep_unified as unified

PROJECT = "org/repo"
DEP = {"id": 7}
VERSION = "org.r.tl-" + "d" * 32 + ".tuned"


class PolicyError(RuntimeError):
    pass


class Refused(Exception):
    """Raised by the call double; not a PolicyError, so apply cannot catch it."""


def refuse(path, token, **kwargs):
    raise Refused((kwargs.get("method", "GET"), path, deepcopy(kwargs.get("body"))))


def bundle(rules=(), *, rulesets=(), disabled=(), exceptions=()):
    return {
        "product": "code",
        "rulesets": list(rulesets),
        "rules": list(rules),
        "disabled": list(disabled),
        "exceptions": deepcopy(list(exceptions)),
    }


def policy(content):
    return {
        "id": "code",
        "name": "Unified code detection",
        "productType": "PRODUCT_TYPE_SAST",
        "unified": True,
        "snapshot": {"bundle": content, "state_version": "v1"},
    }


def exception(rule, exception_type="exclude", *, project=PROJECT, tag=None, rule_type="rule"):
    owner = {"project_tag_name": tag} if tag else {"project": project}
    return {**owner, "rule": rule, "rule_type": rule_type, "exception_type": exception_type}


def replace(content, project=PROJECT, mode="include", original="r", tuned="org.r.tuned"):
    return unified.replace_original(
        "synthetic",
        DEP,
        policy(content),
        original,
        tuned,
        project,
        mode,
        call=refuse,
        same_rule=policies.same_rule,
        error_type=PolicyError,
    )


def disable(content, project=PROJECT, original="r"):
    return unified.disable_original(
        "synthetic",
        DEP,
        policy(content),
        original,
        project,
        call=refuse,
        same_rule=policies.same_rule,
        tunes=policies.tunes,
        error_type=PolicyError,
    )


def find(content, project=PROJECT, original="r"):
    return unified.find_tuning(
        policy(content),
        original,
        project,
        same_rule=policies.same_rule,
        tunes=policies.tunes,
        error_type=PolicyError,
    )


def dry_run_of(content, original, tuned):
    after = deepcopy(content)
    after["exceptions"] += [exception(original), exception(tuned, "include")]
    return (
        "POST",
        "/api/policies/v2/deployments/7/detection-policy/code:dryRun",
        {"bundle": after},
    )


# ── find_tuning ──────────────────────────────────────────────────────────────


def test_given_an_enabled_tuning_when_find_tuning_runs_without_a_project_then_it_returns_the_record():
    assert find(bundle(["r", "org.r.tuned"]), project=None) == [
        {
            "policy": "Unified code detection",
            "policy_id": "code",
            "tuned": "org.r.tuned",
            "mode": "include",
            "project": None,
            "unified": True,
            "state_version": "v1",
        }
    ]


def test_given_a_project_excludes_the_tuning_when_find_tuning_runs_then_only_other_projects_see_it():
    content = bundle(["org.r.tuned"], exceptions=[exception("org.r.tuned")])

    assert find(content) == []
    assert [item["project"] for item in find(content, project="another/repo")] == ["another/repo"]


def test_given_a_tag_exception_names_the_tuning_when_find_tuning_runs_then_only_a_project_read_refuses():
    content = bundle(["org.r.tuned"], exceptions=[exception("org.r.tuned", "include", tag="t")])

    with pytest.raises(PolicyError, match="precedence"):
        find(content)
    assert [item["tuned"] for item in find(content, project=None)] == ["org.r.tuned"]


def test_given_two_enabled_tunings_when_find_tuning_runs_then_records_are_sorted_by_rule_path():
    found = find(bundle(["org.r.tuned", VERSION]), project=None)

    assert [item["tuned"] for item in found] == [VERSION, "org.r.tuned"]


# ── replace_original ─────────────────────────────────────────────────────────


def test_given_no_project_and_a_legacy_mode_when_replace_original_runs_then_the_scope_check_refuses_first():
    with pytest.raises(PolicyError, match="explicit Semgrep project name"):
        replace(bundle(["r"]), project=None, mode="MODE_MONITOR")


def test_given_a_project_and_a_legacy_mode_when_replace_original_runs_then_the_mode_is_refused():
    with pytest.raises(PolicyError, match="do not support legacy MODE_MONITOR"):
        replace(bundle(["r"]), mode="MODE_MONITOR")


def test_given_the_original_is_directly_selected_when_replace_original_runs_then_it_dry_runs_the_switch():
    content = bundle(["r", "unrelated"])

    with pytest.raises(Refused) as refused:
        replace(content)

    assert refused.value.args[0] == dry_run_of(content, "r", "org.r.tuned")


def test_given_two_selected_rules_match_the_original_when_replace_original_runs_then_it_refuses_the_ambiguity():
    with pytest.raises(PolicyError, match="Several Unified rules match the original"):
        replace(bundle(["r", "org.r"]))


def test_given_the_project_already_excludes_the_original_when_replace_original_runs_then_nothing_happens():
    assert replace(bundle(["r"], exceptions=[exception("r")])) == []


@pytest.mark.parametrize(
    "item",
    [
        exception("p/pack", rule_type="pack"),
        exception("org.r.tuned", "include", tag="t"),
    ],
    ids=["project-pack-exception", "tag-exception-on-tuning"],
)
def test_given_unresolvable_precedence_when_replace_original_runs_then_it_refuses_without_a_request(
    item,
):
    with pytest.raises(PolicyError, match="precedence"):
        replace(bundle(["unrelated"], exceptions=[item]))


# ── disable_original ─────────────────────────────────────────────────────────


def test_given_no_enabled_tuning_when_disable_original_runs_then_nothing_happens():
    assert disable(bundle(["r", "org.r.tuned"], disabled=["org.r.tuned"])) == []


def test_given_the_original_beside_its_tuning_when_disable_original_runs_then_it_dry_runs_the_switch():
    content = bundle(["r", "org.r.tuned"])

    with pytest.raises(Refused) as refused:
        disable(content)

    assert refused.value.args[0] == dry_run_of(content, "r", "org.r.tuned")


def test_given_a_ruleset_supplies_the_original_when_disable_original_runs_then_it_dry_runs_the_exclusion():
    content = bundle(["org.r.tuned"], rulesets=["p/x"])

    with pytest.raises(Refused) as refused:
        disable(content)

    assert refused.value.args[0] == dry_run_of(content, "r", "org.r.tuned")


@pytest.mark.parametrize(
    "stopped",
    [
        {"disabled": ["r"]},
        {"disabled": ["org.r"]},
        {"exceptions": [exception("r")]},
        {"exceptions": [exception("org.r")]},
    ],
    ids=["disabled", "disabled-same-rule", "excluded", "excluded-same-rule"],
)
def test_given_the_ruleset_original_is_already_stopped_when_disable_original_runs_then_nothing_happens(
    stopped,
):
    assert disable(bundle(["org.r.tuned"], rulesets=["p/x"], **stopped)) == []


def test_given_two_enabled_tunings_when_disable_original_runs_then_it_refuses_the_ambiguity():
    with pytest.raises(PolicyError, match="Several Unified rules match this tuning"):
        disable(bundle(["r", "org.r.tuned", VERSION]))


def test_given_a_tag_exception_names_only_the_tuning_when_disable_original_runs_then_it_refuses():
    content = bundle(["org.r.tuned"], exceptions=[exception("org.r.tuned", "include", tag="t")])

    with pytest.raises(PolicyError, match="precedence"):
        disable(content)


def test_given_two_enabled_tunings_and_a_tag_exception_when_disable_original_runs_then_precedence_is_refused_first():
    tag = exception("org.r.tuned", "include", tag="t")

    with pytest.raises(PolicyError, match="precedence"):
        disable(bundle(["org.r.tuned", VERSION], exceptions=[tag]))


def test_given_no_project_when_disable_original_runs_then_it_refuses_before_looking_for_a_tuning():
    with pytest.raises(PolicyError, match="explicit Semgrep project name"):
        disable(bundle(["unrelated"]), project=None)
