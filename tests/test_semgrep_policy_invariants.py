"""Feature: Semgrep policy operations keep their records, messages, call order and fail-closed scope checks.

These are characterization scenarios for semgrep_policies.replace_in_policies, replace_in, disable_originals and
existing_tuning, reached through the semgrep_platform wrappers with a recording fake for sp.call. Each scenario pins
the ordered (method, path, body, headers) trace, the whole change record and its key order, or the exact error text.

The Unified scope checks are pinned with scenarios that never reach unified.apply, because apply runs check_scope
again on the original and the tuned rule. A scenario that reached apply would still fail closed after one of the
per-policy checks was deleted, so it could not prove that check exists. Each such scenario names the mutant it kills.

Nothing here opens a socket: the legacy v1 API and the Unified v2 API are synthetic fakes.
"""

from __future__ import annotations

from copy import deepcopy

import pytest

from threatlint import semgrep_platform as sp

TOKEN = "synthetic-semgrep-token-0123456789"
DEP = {"id": 7}
V1 = "/api/policies/v1/deployments/7"
CODE = "/api/policies/v2/deployments/7/detection-policy/code"
SECRETS = "/api/policies/v2/deployments/7/detection-policy/secrets"
PROJECT = "org/repo"
TAG = {
    "project_tag_name": "opaque tag",
    "rule": "org.r.tuned",
    "rule_type": "rule",
    "exception_type": "include",
}


def bundle(product, rules=(), *, rulesets=(), disabled=(), exceptions=()):
    return {
        "product": product,
        "rulesets": list(rulesets),
        "rules": list(rules),
        "disabled": list(disabled),
        "exceptions": deepcopy(list(exceptions)),
    }


def rule_exception(rule, exception_type, project=PROJECT):
    return {"project": project, "rule": rule, "rule_type": "rule", "exception_type": exception_type}


class FakeSemgrep:
    """Legacy v1 policies when `legacy` is given; otherwise v1 answers 410 and v2 serves `unified` snapshots."""

    def __init__(self, *, legacy=None, unified=None):
        self.legacy = legacy
        self.unified = unified or {}
        self.calls = []

    def call(self, path, token, *, method="GET", body=None, headers=None):
        assert token == TOKEN
        self.calls.append((method, path, deepcopy(body), deepcopy(headers)))
        if path.startswith("/api/policies/v1/"):
            if self.legacy is None:
                raise sp.SemgrepError("legacy retired", status=410)
            if method == "PUT":
                return {}
            if "/rules?" in path:
                return {"rules": deepcopy(self.legacy["rules"][path.split("/")[6]])}
            return {"policies": deepcopy(self.legacy["policies"])}
        product = path.rsplit("/", 1)[-1].removesuffix(":dryRun")
        state = self.unified[product]
        if path.endswith(":dryRun"):
            return {"state_version": state["state_version"], "validation_errors": []}
        if method == "PUT":
            version = state["state_version"] + "+1"
            self.unified[product] = {"bundle": deepcopy(body["bundle"]), "state_version": version}
            return {"state_version": version}
        return deepcopy(state)

    @property
    def methods(self):
        return [method for method, *_ in self.calls]


def legacy_platform(monkeypatch, policies, rules):
    fake = FakeSemgrep(legacy={"policies": policies, "rules": rules})
    monkeypatch.setattr(sp, "call", fake.call)
    return fake


def unified_platform(monkeypatch, code=None, secrets=None):
    fake = FakeSemgrep(
        unified={
            "code": {"bundle": code or bundle("code"), "state_version": "c1"},
            "secrets": {"bundle": secrets or bundle("secrets"), "state_version": "s1"},
        }
    )
    monkeypatch.setattr(sp, "call", fake.call)
    return fake


def reads(*paths):
    return [("GET", path, None, None) for path in paths]


def rules_read(policy_id):
    return ("GET", f"{V1}/{policy_id}/rules?limit=2000", None, None)


def legacy_put(policy_id, rule, mode):
    return ("PUT", f"{V1}/{policy_id}/rules/{rule}", {"policyMode": mode}, None)


def unified_write(endpoint, after, version):
    return [
        ("POST", endpoint + ":dryRun", {"bundle": after}, None),
        ("PUT", endpoint, {"bundle": after}, {"If-Match": version}),
        ("GET", endpoint, None, None),
    ]


def switched(before, original, tuned):
    after = deepcopy(before)
    after["exceptions"] += [
        rule_exception(original, "exclude"),
        rule_exception(tuned, "include"),
    ]
    return after


SAST = {"id": 5, "name": "Default SAST", "productType": "PRODUCT_TYPE_SAST"}
SECRET_POLICY = {"id": 6, "name": "Default secrets", "productType": "PRODUCT_TYPE_SECRETS"}

# ── Legacy v1 ────────────────────────────────────────────────────────────────


def test_given_a_legacy_policy_selecting_the_original_when_replaced_then_tuned_is_enabled_before_original_is_disabled(
    monkeypatch,
):
    fake = legacy_platform(
        monkeypatch,
        [SAST],
        {"5": [{"path": "r", "policyMode": "MODE_BLOCK"}, {"path": "unrelated"}]},
    )

    changes = sp.replace_in_policies(TOKEN, DEP, "sast", "r", "org.r.tuned")

    assert changes == [
        {
            "policy": "Default SAST",
            "policy_id": 5,
            "original": "r",
            "tuned": "org.r.tuned",
            "mode": "MODE_MONITOR",
            "original_mode": "MODE_BLOCK",
        }
    ]
    assert list(changes[0]) == ["policy", "policy_id", "original", "tuned", "mode", "original_mode"]
    assert fake.calls == [
        *reads(V1),
        rules_read(5),
        legacy_put(5, "org.r.tuned", "MODE_MONITOR"),
        legacy_put(5, "r", "MODE_DISABLED"),
    ]


def test_given_a_legacy_policy_when_replaced_with_the_unified_include_mode_then_it_refuses_before_reading_rules(
    monkeypatch,
):
    fake = legacy_platform(monkeypatch, [SAST], {"5": [{"path": "r", "policyMode": "MODE_BLOCK"}]})

    with pytest.raises(sp.SemgrepError) as raised:
        sp.replace_in_policies(TOKEN, DEP, "sast", "r", "org.r.tuned", mode="include")

    assert (
        str(raised.value)
        == "Legacy policy replacement requires a legacy policy mode, not a Unified include"
    )
    assert fake.calls == reads(V1)


def test_given_no_legacy_policy_selects_the_original_when_replaced_then_the_exact_nothing_to_replace_error_is_raised(
    monkeypatch,
):
    fake = legacy_platform(
        monkeypatch,
        [SAST, SECRET_POLICY],
        {"5": [{"path": "unrelated"}], "6": [{"path": "r", "policyMode": "MODE_DISABLED"}]},
    )

    with pytest.raises(sp.SemgrepError) as raised:
        sp.replace_in_policies(TOKEN, DEP, "sast", "r", "org.r.tuned")

    assert str(raised.value) == (
        "No directly selected policy rule runs r; nothing to replace "
        "(Unified ruleset membership cannot be inferred)"
    )
    assert fake.calls == [*reads(V1), rules_read(5), rules_read(6)]


def test_given_secrets_kind_and_two_legacy_policies_when_replaced_then_only_the_secrets_policy_is_changed(
    monkeypatch,
):
    fake = legacy_platform(
        monkeypatch,
        [SAST, SECRET_POLICY],
        {"5": [{"path": "r"}], "6": [{"path": "r", "policyMode": "MODE_COMMENT"}]},
    )

    changes = sp.replace_in_policies(TOKEN, DEP, "secrets", "r", "org.r.tuned")

    assert [(item["policy_id"], item["original_mode"]) for item in changes] == [(6, "MODE_COMMENT")]
    assert fake.calls == [
        *reads(V1),
        rules_read(6),
        legacy_put(6, "org.r.tuned", "MODE_MONITOR"),
        legacy_put(6, "r", "MODE_DISABLED"),
    ]


def test_given_a_live_legacy_tuning_when_originals_are_disabled_then_only_live_originals_are_written(
    monkeypatch,
):
    fake = legacy_platform(
        monkeypatch,
        [SAST],
        {
            "5": [
                {"path": "org.r.tuned", "policyMode": "MODE_MONITOR"},
                {"path": "r", "policyMode": "MODE_BLOCK"},
                {"path": "old.r", "policyMode": "MODE_DISABLED"},
                {"path": "deploy.r", "policyMode": "MODE_COMMENT"},
                {"path": "unrelated", "policyMode": "MODE_BLOCK"},
            ]
        },
    )

    changes = sp.disable_originals(TOKEN, DEP, "sast", "r")

    assert changes == [
        {"policy": "Default SAST", "original": "r", "mode": "MODE_BLOCK"},
        {"policy": "Default SAST", "original": "deploy.r", "mode": "MODE_COMMENT"},
    ]
    assert [list(item) for item in changes] == [["policy", "original", "mode"]] * 2
    assert fake.calls == [
        *reads(V1),
        rules_read(5),
        legacy_put(5, "r", "MODE_DISABLED"),
        legacy_put(5, "deploy.r", "MODE_DISABLED"),
    ]


def test_given_a_tuned_path_that_matches_the_original_when_originals_are_disabled_then_the_tuned_path_is_kept(
    monkeypatch,
):
    # A bare rule id "tuned" makes its own tuned version ("org.tuned.tuned") match it by same_rule, so this
    # scenario fails if the guard that never disables a *.tuned path is removed.
    fake = legacy_platform(
        monkeypatch,
        [SAST],
        {
            "5": [
                {"path": "org.tuned.tuned", "policyMode": "MODE_MONITOR"},
                {"path": "tuned", "policyMode": "MODE_BLOCK"},
            ]
        },
    )

    changes = sp.disable_originals(TOKEN, DEP, "sast", "tuned")

    assert changes == [{"policy": "Default SAST", "original": "tuned", "mode": "MODE_BLOCK"}]
    assert fake.calls == [*reads(V1), rules_read(5), legacy_put(5, "tuned", "MODE_DISABLED")]


def test_given_a_legacy_original_already_disabled_when_originals_are_disabled_then_nothing_is_written(
    monkeypatch,
):
    fake = legacy_platform(
        monkeypatch,
        [SAST],
        {
            "5": [
                {"path": "org.r.tuned", "policyMode": "MODE_MONITOR"},
                {"path": "r", "policyMode": "MODE_DISABLED"},
            ]
        },
    )

    assert sp.disable_originals(TOKEN, DEP, "sast", "r") == []
    assert fake.calls == [*reads(V1), rules_read(5)]


def test_given_secrets_kind_and_two_legacy_policies_when_originals_are_disabled_then_records_follow_server_order(
    monkeypatch,
):
    live = [
        {"path": "org.r.tuned", "policyMode": "MODE_MONITOR"},
        {"path": "r", "policyMode": "MODE_BLOCK"},
    ]
    fake = legacy_platform(monkeypatch, [SAST, SECRET_POLICY], {"5": live, "6": live})

    changes = sp.disable_originals(TOKEN, DEP, "secrets", "r")

    assert [item["policy"] for item in changes] == ["Default SAST", "Default secrets"]
    assert fake.calls == [
        *reads(V1),
        rules_read(5),
        legacy_put(5, "r", "MODE_DISABLED"),
        rules_read(6),
        legacy_put(6, "r", "MODE_DISABLED"),
    ]


def test_given_legacy_tunings_when_existing_tuning_is_read_then_live_ones_are_reported_without_a_policy_id(
    monkeypatch,
):
    fake = legacy_platform(
        monkeypatch,
        [SAST, SECRET_POLICY],
        {
            "5": [
                {"path": "org.r.tuned", "policyMode": "MODE_MONITOR"},
                {"path": "old.r.tuned", "policyMode": "MODE_DISABLED"},
                {"path": "r", "policyMode": "MODE_BLOCK"},
            ],
            "6": [{"path": "r.tl-" + "a" * 32 + ".tuned", "policyMode": "MODE_COMMENT"}],
        },
    )

    found = sp.existing_tuning(TOKEN, DEP, "secrets", "r", project=PROJECT)

    assert found == [
        {"policy": "Default SAST", "tuned": "org.r.tuned", "mode": "MODE_MONITOR"},
        {
            "policy": "Default secrets",
            "tuned": "r.tl-" + "a" * 32 + ".tuned",
            "mode": "MODE_COMMENT",
        },
    ], (
        "two legacy records with a project are returned; the cross-policy check needs a Unified record"
    )
    assert [list(item) for item in found] == [["policy", "tuned", "mode"]] * 2
    assert fake.calls == [*reads(V1), rules_read(5), rules_read(6)]


def test_given_a_legacy_policy_of_another_product_when_any_operation_runs_then_it_is_never_read_or_written(
    monkeypatch,
):
    other = {"id": 9, "name": "Supply chain", "productType": "PRODUCT_TYPE_SCA"}
    live = [
        {"path": "org.r.tuned", "policyMode": "MODE_MONITOR"},
        {"path": "r", "policyMode": "MODE_BLOCK"},
    ]
    fake = legacy_platform(monkeypatch, [other], {"9": live})

    with pytest.raises(sp.SemgrepError, match="nothing to replace"):
        sp.replace_in_policies(TOKEN, DEP, "sast", "r", "org.r.tuned")
    assert sp.disable_originals(TOKEN, DEP, "sast", "r") == []
    assert sp.existing_tuning(TOKEN, DEP, "sast", "r") == []

    assert fake.calls == reads(V1, V1, V1)


# ── Unified v2: replace ──────────────────────────────────────────────────────


def test_given_a_unified_code_policy_when_replaced_for_a_project_then_dry_run_write_and_read_back_follow(
    monkeypatch,
):
    before = bundle("code", ["r", "unrelated"])
    fake = unified_platform(monkeypatch, code=before)
    after = switched(before, "r", "org.r.tuned")

    changes = sp.replace_in_policies(
        TOKEN, DEP, "sast", "r", "org.r.tuned", project=PROJECT, mode="include"
    )

    assert changes == [
        {
            "policy": "Unified code detection",
            "policy_id": "code",
            "original": "r",
            "tuned": "org.r.tuned",
            "project": PROJECT,
            "mode": "include",
            "original_mode": "detection",
            "state_version": "c1+1",
            "rollback": {
                "path": CODE,
                "body": {"bundle": before},
                "before_state_version": "c1",
                "if_match": "c1+1",
            },
        }
    ]
    assert list(changes[0]) == [
        "policy",
        "policy_id",
        "original",
        "tuned",
        "project",
        "mode",
        "original_mode",
        "state_version",
        "rollback",
    ]
    assert fake.calls == [*reads(V1, CODE, SECRETS), *unified_write(CODE, after, "c1")]


def test_given_secrets_kind_and_both_unified_products_select_the_original_when_replaced_then_only_secrets_changes(
    monkeypatch,
):
    code, secrets = bundle("code", ["r"]), bundle("secrets", ["r"])
    fake = unified_platform(monkeypatch, code=code, secrets=secrets)

    changes = sp.replace_in_policies(
        TOKEN, DEP, "secrets", "r", "org.r.tuned", project=PROJECT, mode="include"
    )

    assert [item["policy_id"] for item in changes] == ["secrets"]
    assert fake.calls == [
        *reads(V1, CODE, SECRETS),
        *unified_write(SECRETS, switched(secrets, "r", "org.r.tuned"), "s1"),
    ]


def test_given_no_project_and_the_default_monitor_mode_when_unified_replace_runs_then_the_scope_check_refuses_first(
    monkeypatch,
):
    # Kills the mutant that moves the mode check above check_scope: it would raise "do not support legacy
    # MODE_MONITOR" instead.
    fake = unified_platform(monkeypatch, code=bundle("code", ["r"]))

    with pytest.raises(sp.SemgrepError, match="explicit Semgrep project name"):
        sp.replace_in_policies(TOKEN, DEP, "sast", "r", "org.r.tuned")

    assert fake.methods == ["GET", "GET", "GET"]


def test_given_no_project_and_an_original_not_directly_selected_when_unified_replace_runs_then_the_scope_check_refuses(
    monkeypatch,
):
    # Kills the mutant that deletes the per-policy check_scope in Unified replace: apply is never reached, so the
    # mutant would raise "No directly selected policy rule" instead.
    fake = unified_platform(monkeypatch, code=bundle("code", ["unrelated"]))

    with pytest.raises(sp.SemgrepError) as raised:
        sp.replace_in_policies(TOKEN, DEP, "sast", "r", "org.r.tuned", mode="include")

    assert (
        str(raised.value)
        == "Unified detection policy mutation requires an explicit Semgrep project name"
    )
    assert fake.methods == ["GET", "GET", "GET"]


def test_given_a_tag_exception_on_the_tuned_rule_and_no_selected_original_when_unified_replace_runs_then_it_refuses(
    monkeypatch,
):
    # Kills the mutant that deletes the per-policy check_scope in Unified replace for a project-scoped call: apply
    # is never reached, so the mutant would raise "No directly selected policy rule" instead.
    fake = unified_platform(monkeypatch, code=bundle("code", ["unrelated"], exceptions=[TAG]))

    with pytest.raises(sp.SemgrepError) as raised:
        sp.replace_in_policies(
            TOKEN, DEP, "sast", "r", "org.r.tuned", project=PROJECT, mode="include"
        )

    assert (
        str(raised.value)
        == "Cannot resolve project-tag or pack exception precedence for this Unified tuning"
    )
    assert fake.methods == ["GET", "GET", "GET"]


def test_given_two_active_unified_rules_match_the_original_when_replaced_then_it_refuses_before_any_dry_run(
    monkeypatch,
):
    fake = unified_platform(monkeypatch, code=bundle("code", ["r", "org.r"]))

    with pytest.raises(sp.SemgrepError) as raised:
        sp.replace_in_policies(
            TOKEN, DEP, "sast", "r", "org.r.tuned", project=PROJECT, mode="include"
        )

    assert (
        str(raised.value)
        == "Several Unified rules match the original; use its unambiguous full registry path"
    )
    assert fake.methods == ["GET", "GET", "GET"]


def test_given_no_unified_policy_selects_the_original_when_replaced_then_the_exact_nothing_to_replace_error_is_raised(
    monkeypatch,
):
    fake = unified_platform(monkeypatch, code=bundle("code", ["unrelated"]))

    with pytest.raises(sp.SemgrepError) as raised:
        sp.replace_in_policies(
            TOKEN, DEP, "sast", "r", "org.r.tuned", project=PROJECT, mode="include"
        )

    assert str(raised.value) == (
        "No directly selected policy rule runs r; nothing to replace "
        "(Unified ruleset membership cannot be inferred)"
    )
    assert fake.methods == ["GET", "GET", "GET"]


# ── Unified v2: disable ──────────────────────────────────────────────────────


def test_given_a_unified_tuning_in_both_products_when_originals_are_disabled_for_secrets_then_code_is_written_first(
    monkeypatch,
):
    code, secrets = bundle("code", ["r", "org.r.tuned"]), bundle("secrets", ["r", "org.r.tuned"])
    fake = unified_platform(monkeypatch, code=code, secrets=secrets)

    changes = sp.disable_originals(TOKEN, DEP, "secrets", "r", project=PROJECT)

    assert [(item["policy_id"], item["original"], item["tuned"]) for item in changes] == [
        ("code", "r", "org.r.tuned"),
        ("secrets", "r", "org.r.tuned"),
    ]
    assert fake.calls == [
        *reads(V1, CODE, SECRETS),
        *unified_write(CODE, switched(code, "r", "org.r.tuned"), "c1"),
        *unified_write(SECRETS, switched(secrets, "r", "org.r.tuned"), "s1"),
    ]


def test_given_a_tag_exception_on_the_tuned_rule_and_no_live_original_when_originals_are_disabled_then_it_refuses(
    monkeypatch,
):
    # Kills the mutant that deletes the second check_scope in Unified disable: the original is neither active
    # nor supplied by a ruleset, so apply is never reached and the mutant would return [].
    fake = unified_platform(monkeypatch, code=bundle("code", ["org.r.tuned"], exceptions=[TAG]))

    with pytest.raises(sp.SemgrepError) as raised:
        sp.disable_originals(TOKEN, DEP, "sast", "r", project=PROJECT)

    assert (
        str(raised.value)
        == "Cannot resolve project-tag or pack exception precedence for this Unified tuning"
    )
    assert fake.methods == ["GET", "GET", "GET"]


def test_given_two_live_tunings_and_a_tag_exception_when_originals_are_disabled_then_precedence_is_refused_first(
    monkeypatch,
):
    # Kills the mutants that delete the second check_scope or move it below the ambiguity check: either would raise
    # "Several Unified rules match this tuning" instead.
    tunings = ["org.r.tuned", "org.r.tl-" + "b" * 32 + ".tuned"]
    fake = unified_platform(monkeypatch, code=bundle("code", tunings, exceptions=[TAG]))

    with pytest.raises(sp.SemgrepError, match="precedence"):
        sp.disable_originals(TOKEN, DEP, "sast", "r", project=PROJECT)

    assert fake.methods == ["GET", "GET", "GET"]


def test_given_two_live_unified_tunings_when_originals_are_disabled_then_the_ambiguity_is_refused_without_a_write(
    monkeypatch,
):
    tunings = ["r", "org.r.tuned", "org.r.tl-" + "b" * 32 + ".tuned"]
    fake = unified_platform(monkeypatch, code=bundle("code", tunings))

    with pytest.raises(sp.SemgrepError) as raised:
        sp.disable_originals(TOKEN, DEP, "sast", "r", project=PROJECT)

    assert (
        str(raised.value)
        == "Several Unified rules match this tuning; resolve the ambiguity before mutation"
    )
    assert fake.methods == ["GET", "GET", "GET"]


def test_given_no_project_when_unified_originals_are_disabled_then_the_first_scope_check_refuses(
    monkeypatch,
):
    fake = unified_platform(monkeypatch, code=bundle("code", ["unrelated"]))

    with pytest.raises(sp.SemgrepError, match="explicit Semgrep project name"):
        sp.disable_originals(TOKEN, DEP, "sast", "r")

    assert fake.methods == ["GET", "GET", "GET"]


def test_given_a_ruleset_supplied_original_when_originals_are_disabled_then_it_is_excluded_for_the_project(
    monkeypatch,
):
    code = bundle("code", ["org.r.tuned"], rulesets=["p/x"], disabled=["other"])
    fake = unified_platform(monkeypatch, code=code)

    changes = sp.disable_originals(TOKEN, DEP, "sast", "r", project=PROJECT)

    assert [(item["original"], item["tuned"]) for item in changes] == [("r", "org.r.tuned")]
    assert fake.calls == [
        *reads(V1, CODE, SECRETS),
        *unified_write(CODE, switched(code, "r", "org.r.tuned"), "c1"),
    ]


@pytest.mark.parametrize(
    "where",
    [
        {"disabled": ["org.r"]},
        {"exceptions": [rule_exception("org.r", "exclude")]},
    ],
    ids=["disabled-entry", "project-exclude-exception"],
)
def test_given_a_same_rule_but_unequal_entry_already_stops_the_ruleset_original_when_disabled_then_nothing_is_written(
    monkeypatch, where
):
    # Pack eligibility here matches disabled entries and project exclude exceptions with same_rule ("org.r" is the
    # same rule as "r"), whereas semgrep_platform._unified_target matches them with plain equality. Sharing one
    # predicate between the two would flip this scenario, which is a [behaviour] change in a security decision.
    code = bundle("code", ["org.r.tuned"], rulesets=["p/x"], **where)
    fake = unified_platform(monkeypatch, code=code)

    assert sp.disable_originals(TOKEN, DEP, "sast", "r", project=PROJECT) == []
    assert fake.methods == ["GET", "GET", "GET"]


# ── Unified v2: existing tuning ──────────────────────────────────────────────


def test_given_a_live_unified_tuning_when_existing_tuning_is_read_then_the_whole_record_is_returned(
    monkeypatch,
):
    fake = unified_platform(monkeypatch, code=bundle("code", ["r", "org.r.tuned"]))

    found = sp.existing_tuning(TOKEN, DEP, "sast", "r", project=PROJECT)

    assert found == [
        {
            "policy": "Unified code detection",
            "policy_id": "code",
            "tuned": "org.r.tuned",
            "mode": "include",
            "project": PROJECT,
            "unified": True,
            "state_version": "c1",
        }
    ]
    assert list(found[0]) == [
        "policy",
        "policy_id",
        "tuned",
        "mode",
        "project",
        "unified",
        "state_version",
    ]
    assert fake.calls == reads(V1, CODE, SECRETS)


def test_given_a_tag_exception_on_the_unified_tuning_when_existing_tuning_is_read_then_only_a_project_read_refuses(
    monkeypatch,
):
    # With a project, kills the mutant that deletes the check_scope call; without one, kills the mutant that drops
    # its "if project:" guard (check_scope would then refuse for the missing project name).
    unified_platform(monkeypatch, code=bundle("code", ["org.r.tuned"], exceptions=[TAG]))

    with pytest.raises(sp.SemgrepError) as raised:
        sp.existing_tuning(TOKEN, DEP, "sast", "r", project=PROJECT)
    assert (
        str(raised.value)
        == "Cannot resolve project-tag or pack exception precedence for this Unified tuning"
    )

    found = sp.existing_tuning(TOKEN, DEP, "sast", "r")
    assert [(item["tuned"], item["project"]) for item in found] == [("org.r.tuned", None)]


def test_given_unified_tunings_in_both_products_when_existing_tuning_is_read_then_a_project_read_refuses_the_ambiguity(
    monkeypatch,
):
    unified_platform(
        monkeypatch,
        code=bundle("code", ["org.r.tuned"]),
        secrets=bundle("secrets", ["org.r.tuned"]),
    )

    with pytest.raises(sp.SemgrepError) as raised:
        sp.existing_tuning(TOKEN, DEP, "secrets", "r", project=PROJECT)
    assert (
        str(raised.value)
        == "Several active Unified rules or products match this tuning for the project"
    )

    found = sp.existing_tuning(TOKEN, DEP, "secrets", "r")
    assert [item["policy_id"] for item in found] == ["code", "secrets"]


def test_given_two_unified_tunings_in_one_product_when_existing_tuning_is_read_then_records_are_sorted_by_rule_path(
    monkeypatch,
):
    version = "org.r.tl-" + "c" * 32 + ".tuned"
    unified_platform(monkeypatch, code=bundle("code", [version, "org.r.tuned", "r"]))

    found = sp.existing_tuning(TOKEN, DEP, "sast", "r")

    assert [item["tuned"] for item in found] == [version, "org.r.tuned"]
