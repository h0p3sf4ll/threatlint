"""Semgrep policy pagination and conservative original/tuned rule replacement.

This module owns rule identity (same_rule, tunes, original_id), the legacy v1 per-rule policy API, backend
selection (policy_reads switches to Unified only on legacy HTTP 410) and the public operations, which send each
Unified policy to semgrep_unified (replace_original, disable_original, find_tuning).
"""

from __future__ import annotations

import re
import urllib.parse

from threatlint import semgrep_unified as unified

PRODUCT_POLICY = {"sast": "PRODUCT_TYPE_SAST", "secrets": "PRODUCT_TYPE_SECRETS"}
TUNED_MODE = "MODE_MONITOR"


def policy_rules(dep_id: str, policy_id: str, token: str, *, call) -> list[dict]:
    rules, cursor = [], ""
    for _ in range(20):
        query = urllib.parse.urlencode({"limit": 2000, **({"cursor": cursor} if cursor else {})})
        data = call(f"/api/policies/v1/deployments/{dep_id}/{policy_id}/rules?{query}", token)
        rules += data.get("rules", [])
        cursor = data.get("cursor") or ""
        if not cursor:
            break
    return rules


def same_rule(path: str, rule: str) -> bool:
    return path == rule or path.endswith("." + rule) or rule.endswith("." + path)


def products(kind: str) -> list[str]:
    return [PRODUCT_POLICY[kind], *(p for k, p in PRODUCT_POLICY.items() if k != kind)]


def tunes(path: str, original_rule: str) -> bool:
    """Compare the complete rule ID, never only its last segment."""
    path = path.lower()
    if not path.endswith(".tuned"):
        return False
    stem, rule = original_id(path), original_id(original_rule.lower())
    return stem == rule or stem.endswith("." + rule)


def original_id(rule: str) -> str:
    """Remove only a complete Threatlint tuning suffix, including a private publication's version."""
    return re.sub(r"(?:\.tl-[0-9a-f]{32})?\.tuned$", "", rule)


def policy_reads(token, dep, *, call, error_type):
    """Use legacy policies unless the server explicitly reports their retirement."""
    try:
        return call(f"/api/policies/v1/deployments/{dep['id']}", token).get("policies", [])
    except error_type as exc:
        if getattr(exc, "status", None) != 410:
            raise
    return unified.policies(dep, token, call=call, error_type=error_type)


def replace_in_policies(
    token,
    dep,
    kind,
    original_rule,
    tuned_path,
    *,
    call,
    replace_in,
    error_type,
    project=None,
    mode=TUNED_MODE,
):
    all_policies = policy_reads(token, dep, call=call, error_type=error_type)
    for product in products(kind):
        options = {
            **({"project": project} if project is not None else {}),
            **({"mode": mode} if mode != TUNED_MODE else {}),
        }
        changes = replace_in(
            token,
            dep,
            [p for p in all_policies if p.get("productType") == product],
            original_rule,
            tuned_path,
            **options,
        )
        if changes:
            return changes
    raise error_type(
        f"No directly selected policy rule runs {original_rule}; nothing to replace "
        "(Unified ruleset membership cannot be inferred)"
    )


def _legacy_replace(
    token, dep, policy, original_rule, tuned_path, mode, *, call, policy_rules, error_type
):
    changes = []
    if mode not in ("MODE_MONITOR", "MODE_BLOCK", "MODE_COMMENT", "MODE_DISABLED"):
        raise error_type(
            "Legacy policy replacement requires a legacy policy mode, not a Unified include"
        )
    rules = policy_rules(str(dep["id"]), str(policy["id"]), token)
    original = [
        rule
        for rule in rules
        if same_rule(str(rule.get("path", "")), original_rule)
        and rule.get("policyMode") != "MODE_DISABLED"
    ]
    for rule in original:
        base = f"/api/policies/v1/deployments/{dep['id']}/{policy['id']}/rules"
        call(
            f"{base}/{urllib.parse.quote(tuned_path, safe='.')}",
            token,
            method="PUT",
            body={"policyMode": mode},
        )
        call(
            f"{base}/{urllib.parse.quote(rule['path'], safe='.')}",
            token,
            method="PUT",
            body={"policyMode": "MODE_DISABLED"},
        )
        changes.append(
            {
                "policy": policy.get("name"),
                "policy_id": policy["id"],
                "original": rule["path"],
                "tuned": tuned_path,
                "mode": mode,
                "original_mode": rule.get("policyMode", "MODE_MONITOR"),
            }
        )
    return changes


def replace_in(
    token,
    dep,
    policies,
    original_rule,
    tuned_path,
    *,
    call,
    policy_rules,
    mode,
    project=None,
    error_type=RuntimeError,
):
    changes = []
    for policy in policies:
        if policy.get("unified"):
            changes += unified.replace_original(
                token,
                dep,
                policy,
                original_rule,
                tuned_path,
                project,
                mode,
                call=call,
                same_rule=same_rule,
                error_type=error_type,
            )
        else:
            changes += _legacy_replace(
                token,
                dep,
                policy,
                original_rule,
                tuned_path,
                mode,
                call=call,
                policy_rules=policy_rules,
                error_type=error_type,
            )
    return changes


def _legacy_disable(token, dep, policy, original_rule, *, call, policy_rules):
    changes = []
    rules = policy_rules(str(dep["id"]), str(policy["id"]), token)
    if not any(
        tunes(str(rule.get("path", "")), original_rule)
        and rule.get("policyMode") != "MODE_DISABLED"
        for rule in rules
    ):
        return []
    for rule in rules:
        path = str(rule.get("path", ""))
        if (
            not path.endswith(".tuned")
            and same_rule(path, original_rule)
            and rule.get("policyMode") != "MODE_DISABLED"
        ):
            call(
                f"/api/policies/v1/deployments/{dep['id']}/{policy['id']}/rules/{urllib.parse.quote(path, safe='.')}",
                token,
                method="PUT",
                body={"policyMode": "MODE_DISABLED"},
            )
            changes.append(
                {"policy": policy.get("name"), "original": path, "mode": rule.get("policyMode")}
            )
    return changes


def disable_originals(
    token, dep, kind, original_rule, *, call, policy_rules, project=None, error_type=RuntimeError
):
    changes = []
    for policy in policy_reads(token, dep, call=call, error_type=error_type):
        if policy.get("productType") not in products(kind):
            continue
        if policy.get("unified"):
            changes += unified.disable_original(
                token,
                dep,
                policy,
                original_rule,
                project,
                call=call,
                same_rule=same_rule,
                tunes=tunes,
                error_type=error_type,
            )
        else:
            changes += _legacy_disable(
                token, dep, policy, original_rule, call=call, policy_rules=policy_rules
            )
    return changes


def _legacy_find(token, dep, policy, original_rule, *, policy_rules):
    found = []
    for rule in policy_rules(str(dep["id"]), str(policy["id"]), token):
        path = str(rule.get("path", ""))
        if tunes(path, original_rule) and rule.get("policyMode") != "MODE_DISABLED":
            found.append(
                {"policy": policy.get("name"), "tuned": path, "mode": rule.get("policyMode")}
            )
    return found


def existing_tuning(
    token, dep, kind, original_rule, *, call, policy_rules, project=None, error_type=RuntimeError
):
    found = []
    for policy in policy_reads(token, dep, call=call, error_type=error_type):
        if policy.get("productType") not in products(kind):
            continue
        if policy.get("unified"):
            found += unified.find_tuning(
                policy,
                original_rule,
                project,
                same_rule=same_rule,
                tunes=tunes,
                error_type=error_type,
            )
        else:
            found += _legacy_find(token, dep, policy, original_rule, policy_rules=policy_rules)
    if project and len(found) > 1 and any(item.get("unified") for item in found):
        raise error_type(
            "Several active Unified rules or products match this tuning for the project"
        )
    return found
