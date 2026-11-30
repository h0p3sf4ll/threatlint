"""SonarQube rule tuning: evidence-based plans, guarded application, and rollback.

The Semgrep tuning path publishes a narrower rule. SonarQube rules are compiled into the analyzers, so tuning
uses the two controls SonarQube offers instead:

  exclude     an issue exclusion (sonar.issue.ignore.multicriteria) for one rule on the file pattern where its
              false positives concentrate, on one project. Narrow, reversible, and limited to that project.
  deactivate  deactivate the rule in the project's quality profile. Broad, so it is only proposed for
              non-security rules whose closed issues are almost all false positives.

  threatlint sonar tune plan     --project KEY [-o plan.json]          read-only: evidence and proposals
  threatlint sonar tune apply    --plan plan.json --approved-by NAME   preflight, then apply (asks first)
  threatlint sonar tune rollback --applied plan.applied.json           restore the recorded prior state

Evidence is SonarQube's own resolution history, which includes the False Positive transitions Threatlint's
`sonar resolve` writes after an FP review. Guardrails, mirroring Semgrep tuning:
  * plan never writes; apply needs a named approver and confirmation (or --yes from a caller that asked)
  * security rules (VULNERABILITY, SECURITY_HOTSPOT) are never deactivated; only path-scoped exclusions
  * built-in profiles are never edited; shared profiles need --allow-shared
  * every change records the prior state first, so rollback restores exactly what was there

Endpoints used:
  GET  /api/issues/search            facets=rules,files for open and FALSE-POSITIVE/WONTFIX issues
  GET  /api/rules/show               rule type, language and active profiles (actives=true)
  GET  /api/qualityprofiles/search   the project's profiles (isBuiltIn)
  GET  /api/qualityprofiles/projects how many projects share a profile
  POST /api/qualityprofiles/deactivate_rule / activate_rule
  GET  /api/settings/values          current sonar.issue.ignore.multicriteria for the project
  POST /api/settings/set / reset     write or restore the project's exclusions
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import posixpath
import re
from collections import Counter

from threatlint.integrations.common import IntegrationError

MULTICRITERIA = "sonar.issue.ignore.multicriteria"
SECURITY_TYPES = frozenset({"VULNERABILITY", "SECURITY_HOTSPOT"})
PLAN_SCHEMA = "threatlint.sonar-tuning/1"
_RULE = re.compile(r"^[\w.-]{1,100}:[\w.-]{1,200}$")
_PROJECT = re.compile(r"^[\w.:-]{1,400}$")
_GLOB = re.compile(r"^[\w./*?\-]{1,300}$")


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def _facet(payload: dict, name: str) -> dict[str, int]:
    for facet in payload.get("facets") or []:
        if facet.get("property") == name:
            return {
                str(v.get("val")): int(v.get("count", 0) or 0)
                for v in facet.get("values") or []
                if v.get("val")
            }
    return {}


def _issues(sonar, url, token, project, scope, **params) -> list[dict]:
    rows: list[dict] = []
    for page in range(
        1, 11
    ):  # 1,000 issues per rule is ample evidence and stays far below the 10,000 window
        payload = sonar._get(
            url,
            token,
            "/api/issues/search",
            {"componentKeys": project, "p": str(page), "ps": "100", **scope, **params},
        )
        batch = [row for row in payload.get("issues", []) if isinstance(row, dict)]
        rows += batch
        if len(batch) < 100:
            break
    return rows


def _path(issue: dict, project: str) -> str:
    component = str(issue.get("component", ""))
    return (
        component.split(":", 1)[1]
        if component.startswith(project + ":")
        else component.split(":", 1)[-1]
    )


def concentration(paths: list[str], minimum: float = 0.8) -> str:
    """The narrowest directory glob that covers at least `minimum` of the paths, or '' when none is narrower than everything."""
    if not paths:
        return ""
    counts: Counter = Counter()
    for path in paths:
        parts = [p for p in posixpath.dirname(path).split("/") if p]
        for depth in range(1, len(parts) + 1):
            counts["/".join(parts[:depth])] += 1
        # Conventional test and generated directories anywhere in the tree.
        for marker in {
            p
            for p in parts
            if p.lower()
            in (
                "test",
                "tests",
                "__tests__",
                "spec",
                "specs",
                "testdata",
                "fixtures",
                "mocks",
                "generated",
                "vendor",
                "node_modules",
                "migrations",
            )
        }:
            counts[f"**/{marker}"] += 1
    best = ""
    for prefix, count in counts.items():
        if count / len(paths) < minimum:
            continue
        depth = prefix.count("/") + (0 if prefix.startswith("**") else 1)
        if not best or depth > best[1] or (depth == best[1] and count > best[2]):
            best = (prefix, depth, count)
    if not best:
        return ""
    prefix = best[0]
    return f"{prefix}/**" if prefix.startswith("**") else f"{prefix}/**"


def _rule(sonar, url, token, rule: str, cache: dict) -> dict:
    if rule not in cache:
        payload = sonar._get(url, token, "/api/rules/show", {"key": rule, "actives": "true"})
        cache[rule] = {"rule": payload.get("rule") or {}, "actives": payload.get("actives") or []}
    return cache[rule]


def project_profiles(sonar, url, token, project: str, organization: str = "") -> list[dict]:
    payload = sonar._get(
        url,
        token,
        "/api/qualityprofiles/search",
        {"project": project, **({"organization": organization} if organization else {})},
    )
    return [p for p in payload.get("profiles") or [] if isinstance(p, dict) and p.get("key")]


def build_plan(
    sonar,
    url: str,
    token: str,
    project: str,
    *,
    branch: str = "",
    organization: str = "",
    min_false_positives: int = 3,
    exclude_ratio: float = 0.6,
    deactivate_ratio: float = 0.9,
    deactivate_minimum: int = 10,
) -> dict:
    """Read-only. Group closed issues by rule, then propose the narrowest control the evidence supports."""
    if not _PROJECT.fullmatch(project or ""):
        raise IntegrationError("Pass --project with the SonarQube project key")
    scope = {k: v for k, v in (("branch", branch), ("organization", organization)) if v}
    closed = _issues(
        sonar,
        url,
        token,
        project,
        scope,
        resolutions="FALSE-POSITIVE,WONTFIX",
        statuses="RESOLVED,CLOSED",
    )
    open_rows = sonar._get(
        url,
        token,
        "/api/issues/search",
        {
            "componentKeys": project,
            "ps": "1",
            "facets": "rules",
            "statuses": "OPEN,CONFIRMED,REOPENED",
            **scope,
        },
    )
    open_by_rule = _facet(open_rows, "rules")
    fixed = sonar._get(
        url,
        token,
        "/api/issues/search",
        {"componentKeys": project, "ps": "1", "facets": "rules", "resolutions": "FIXED", **scope},
    )
    fixed_by_rule = _facet(fixed, "rules")
    profiles = {p["key"]: p for p in project_profiles(sonar, url, token, project, organization)}
    by_rule: dict[str, list[dict]] = {}
    for issue in closed:
        if issue.get("rule"):
            by_rule.setdefault(str(issue["rule"]), []).append(issue)
    cache: dict = {}
    proposals, evidence = [], []
    for rule, issues in sorted(by_rule.items(), key=lambda kv: -len(kv[1])):
        false_positives = [i for i in issues if i.get("resolution") == "FALSE-POSITIVE"]
        accepted = len(issues) - len(false_positives)
        true_signal = fixed_by_rule.get(rule, 0)
        decided = len(false_positives) + true_signal
        ratio = len(false_positives) / decided if decided else 0.0
        info = _rule(sonar, url, token, rule, cache)
        kind = str(info["rule"].get("type") or issues[0].get("type") or "")
        paths = [_path(i, project) for i in false_positives]
        pattern = concentration(paths)
        row = {
            "rule": rule,
            "name": str(info["rule"].get("name", ""))[:200],
            "type": kind,
            "language": info["rule"].get("lang", ""),
            "false_positives": len(false_positives),
            "accepted": accepted,
            "fixed": true_signal,
            "open": open_by_rule.get(rule, 0),
            "false_positive_ratio": round(ratio, 3),
            "pattern": pattern,
            "sample_paths": sorted(set(paths))[:5],
        }
        evidence.append(row)
        if len(false_positives) < min_false_positives:
            continue
        active = [a for a in info["actives"] if a.get("qProfile") in profiles]
        if (
            kind not in SECURITY_TYPES
            and ratio >= deactivate_ratio
            and len(false_positives) >= deactivate_minimum
            and not pattern
            and active
        ):
            profile = profiles[active[0]["qProfile"]]
            proposals.append(
                {
                    "action": "deactivate",
                    "rule": rule,
                    "profile": profile["key"],
                    "profile_name": profile.get("name", ""),
                    "language": profile.get("language", ""),
                    "reason": (
                        f"{len(false_positives)} false positives vs {true_signal} fixed ({ratio:.0%}) spread across the "
                        "project; not a security rule"
                    ),
                    "evidence": row,
                }
            )
        elif pattern and ratio >= exclude_ratio:
            proposals.append(
                {
                    "action": "exclude",
                    "rule": rule,
                    "resource": pattern,
                    "reason": (
                        f"{len(false_positives)} false positives ({ratio:.0%} of decided issues) concentrate under {pattern}"
                        + (
                            "; security rule, so exclusion is scoped to that path only"
                            if kind in SECURITY_TYPES
                            else ""
                        )
                    ),
                    "evidence": row,
                }
            )
    return {
        "schema": PLAN_SCHEMA,
        "created": _now(),
        "server": url,
        "project": project,
        **scope,
        "thresholds": {
            "min_false_positives": min_false_positives,
            "exclude_ratio": exclude_ratio,
            "deactivate_ratio": deactivate_ratio,
            "deactivate_minimum": deactivate_minimum,
        },
        "proposals": proposals,
        "evidence": evidence,
    }


def plan_markdown(plan: dict) -> str:
    lines = [
        f"# SonarQube tuning plan · {plan['project']}",
        "",
        f"Server: {plan['server']} · created {plan['created']}",
        "",
        "Nothing has changed in SonarQube. Review, then apply with `threatlint sonar tune apply --plan … --approved-by NAME`.",
        "",
    ]
    if plan["proposals"]:
        lines += [
            "## Proposals",
            "",
            "| # | Action | Rule | Scope | Why |",
            "|---|---|---|---|---|",
        ]
        for n, p in enumerate(plan["proposals"], 1):
            where = p.get("resource") or f"profile {p.get('profile_name') or p.get('profile')}"
            lines.append(f"| {n} | {p['action']} | `{p['rule']}` | {where} | {p['reason']} |")
    else:
        lines += [
            "No rule has enough false-positive evidence to tune. Keep triaging; resolutions feed the next plan."
        ]
    lines += [
        "",
        "## Evidence by rule",
        "",
        "| Rule | Type | FP | Fixed | Open | FP ratio | Concentrated under |",
        "|---|---|---|---|---|---|---|",
    ]
    for e in plan["evidence"][:50]:
        lines.append(
            f"| `{e['rule']}` | {e['type']} | {e['false_positives']} | {e['fixed']} | {e['open']} | {e['false_positive_ratio']:.0%} | {e['pattern'] or '—'} |"
        )
    return "\n".join(lines) + "\n"


def load_plan(path: str) -> dict:
    with open(os.path.expanduser(path), encoding="utf-8") as handle:
        plan = json.load(handle)
    if (
        not isinstance(plan, dict)
        or plan.get("schema") != PLAN_SCHEMA
        or not _PROJECT.fullmatch(str(plan.get("project", "")))
    ):
        raise IntegrationError("Not a Threatlint SonarQube tuning plan")
    for p in plan.get("proposals") or []:
        if p.get("action") not in ("exclude", "deactivate") or not _RULE.fullmatch(
            str(p.get("rule", ""))
        ):
            raise IntegrationError("The plan contains an unsupported or malformed proposal")
        if p["action"] == "exclude" and not _GLOB.fullmatch(str(p.get("resource", ""))):
            raise IntegrationError(f"Unsafe exclusion pattern for {p['rule']}")
    return plan


def current_exclusions(sonar, url, token, project: str) -> list[dict]:
    payload = sonar._get(
        url, token, "/api/settings/values", {"component": project, "keys": MULTICRITERIA}
    )
    for setting in payload.get("settings") or []:
        if setting.get("key") == MULTICRITERIA and not setting.get("inherited"):
            return [
                {"ruleKey": str(v.get("ruleKey", "")), "resourceKey": str(v.get("resourceKey", ""))}
                for v in setting.get("fieldValues") or []
                if v.get("ruleKey") and v.get("resourceKey")
            ]
    return []


def _write_exclusions(sonar, url, token, project: str, values: list[dict]) -> None:
    if not values:
        sonar._post(
            url, token, "/api/settings/reset", {"keys": MULTICRITERIA, "component": project}
        )
        return
    # fieldValues repeats once per entry; urlencode with a list of pairs keeps the repetition.
    import urllib.parse  # noqa: PLC0415
    from threatlint.integrations.scanning import sonarqube  # noqa: PLC0415

    body = urllib.parse.urlencode(
        [
            ("key", MULTICRITERIA),
            ("component", project),
            *(("fieldValues", json.dumps(v, separators=(",", ":"))) for v in values),
        ]
    )
    sonarqube.request(
        f"{url}/api/settings/set",
        label=sonar.label,
        method="POST",
        data=body.encode(),
        headers={**sonar.auth_headers(token), "Content-Type": "application/x-www-form-urlencoded"},
        hints=sonarqube._HINTS,
    )


def preflight(sonar, url, token, plan: dict, *, allow_shared: bool = False) -> list[str]:
    """Problems that block apply. Read-only."""
    problems = []
    project = plan["project"]
    profiles = {
        p["key"]: p
        for p in project_profiles(sonar, url, token, project, plan.get("organization", ""))
    }
    cache: dict = {}
    for p in plan.get("proposals") or []:
        info = _rule(sonar, url, token, p["rule"], cache)
        kind = str(info["rule"].get("type", ""))
        if p["action"] != "deactivate":
            continue
        if kind in SECURITY_TYPES:
            problems.append(
                f"{p['rule']} is a {kind} rule; Threatlint never deactivates security rules (use a path exclusion)"
            )
            continue
        profile = profiles.get(p.get("profile", ""))
        if not profile:
            problems.append(
                f"{p['rule']}: profile {p.get('profile')} is no longer used by {project}"
            )
            continue
        if profile.get("isBuiltIn"):
            problems.append(
                f"{p['rule']}: {profile.get('name')} is a built-in profile; copy it, assign the copy to the project, and re-plan"
            )
            continue
        if not any(a.get("qProfile") == profile["key"] for a in info["actives"]):
            problems.append(
                f"{p['rule']} is not active in {profile.get('name')}; nothing to deactivate"
            )
            continue
        shared = sonar._get(
            url,
            token,
            "/api/qualityprofiles/projects",
            {"key": profile["key"], "ps": "1", "selected": "selected"},
        )
        total = int((shared.get("paging") or {}).get("total", 0) or 0)
        if (profile.get("isDefault") or total > 1) and not allow_shared:
            problems.append(
                f"{p['rule']}: {profile.get('name')} is {'the default profile' if profile.get('isDefault') else f'shared by {total} projects'}; "
                "pass --allow-shared to change it for all of them"
            )
    return problems


def apply_plan(
    sonar, url, token, plan: dict, *, approved_by: str, allow_shared: bool = False
) -> dict:
    if not approved_by.strip():
        raise IntegrationError(
            "--approved-by is required: name the person who approved this tuning"
        )
    problems = preflight(sonar, url, token, plan, allow_shared=allow_shared)
    if problems:
        raise IntegrationError(
            "Preflight failed; nothing was changed:\n  - " + "\n  - ".join(problems)
        )
    project = plan["project"]
    applied = {
        "schema": PLAN_SCHEMA + "/applied",
        "project": project,
        "server": url,
        "approved_by": approved_by.strip()[:200],
        "applied": _now(),
        "changes": [],
    }
    cache: dict = {}
    excludes = [p for p in plan.get("proposals") or [] if p["action"] == "exclude"]
    if excludes:
        before = current_exclusions(sonar, url, token, project)
        after = list(before)
        for p in excludes:
            entry = {"ruleKey": p["rule"], "resourceKey": p["resource"]}
            if entry not in after:
                after.append(entry)
        if after != before:
            _write_exclusions(sonar, url, token, project, after)
        applied["changes"].append({"action": "exclude", "before": before, "after": after})
        print(
            f"  ✓ {len(after) - len(before)} issue exclusion(s) added on {project}; they take effect at the next analysis"
        )
    for p in plan.get("proposals") or []:
        if p["action"] != "deactivate":
            continue
        active = next(
            a
            for a in _rule(sonar, url, token, p["rule"], cache)["actives"]
            if a.get("qProfile") == p["profile"]
        )
        sonar._post(
            url,
            token,
            "/api/qualityprofiles/deactivate_rule",
            {"key": p["profile"], "rule": p["rule"]},
        )
        applied["changes"].append(
            {
                "action": "deactivate",
                "rule": p["rule"],
                "profile": p["profile"],
                "before": {
                    "severity": active.get("severity", ""),
                    "params": active.get("params") or [],
                },
            }
        )
        print(f"  ✓ {p['rule']} deactivated in {p.get('profile_name') or p['profile']}")
    return applied


def rollback(sonar, url, token, applied: dict) -> None:
    if not isinstance(applied, dict) or applied.get("schema") != PLAN_SCHEMA + "/applied":
        raise IntegrationError("Not a Threatlint SonarQube applied-tuning record")
    project = applied["project"]
    for change in reversed(applied.get("changes") or []):
        if change["action"] == "exclude":
            _write_exclusions(sonar, url, token, project, change.get("before") or [])
            print(f"  ✓ Issue exclusions on {project} restored")
        elif change["action"] == "deactivate":
            before = change.get("before") or {}
            params = ";".join(
                f"{p.get('key')}={p.get('value')}"
                for p in before.get("params") or []
                if p.get("key")
            )
            sonar._post(
                url,
                token,
                "/api/qualityprofiles/activate_rule",
                {
                    "key": change["profile"],
                    "rule": change["rule"],
                    **({"severity": before["severity"]} if before.get("severity") else {}),
                    **({"params": params} if params else {}),
                },
            )
            print(f"  ✓ {change['rule']} reactivated with its previous severity and parameters")


# ── CLI ───────────────────────────────────────────────────────────────────────


def add_parsers(actions, common) -> None:
    tune = actions.add_parser(
        "tune", help="Plan, apply, or roll back SonarQube rule tuning from false-positive evidence"
    )
    steps = tune.add_subparsers(dest="tune_command", required=True)
    plan = steps.add_parser(
        "plan", help="Read-only: propose exclusions or deactivations from resolution history"
    )
    plan.add_argument("--project", required=True, help="Project key")
    plan.add_argument("--branch", help="Branch (default: main branch)")
    plan.add_argument("--organization", help="SonarCloud organization key")
    plan.add_argument(
        "--min-false-positives",
        type=int,
        default=3,
        help="Fewest false positives before a rule is tuned (default 3)",
    )
    plan.add_argument(
        "-o",
        "--output",
        default="sonar-tuning-plan.json",
        help="Plan file (a Markdown summary is written beside it)",
    )
    common(plan)
    apply = steps.add_parser("apply", help="Preflight and apply an approved plan (asks first)")
    apply.add_argument("--plan", required=True, help="Plan JSON from `sonar tune plan`")
    apply.add_argument(
        "--approved-by", required=True, help="Person who approved the change (recorded)"
    )
    apply.add_argument(
        "--allow-shared",
        action="store_true",
        help="Allow changing a default or shared quality profile",
    )
    apply.add_argument(
        "--yes", action="store_true", help="Apply without prompting (the caller has confirmed)"
    )
    common(apply)
    back = steps.add_parser("rollback", help="Restore what an applied plan changed (asks first)")
    back.add_argument("--applied", required=True, help="The .applied.json record written by apply")
    back.add_argument("--yes", action="store_true", help="Roll back without prompting")
    common(back)


def cmd_tune(integration, args, confirm) -> int:
    url, token = integration.session(args)
    if args.tune_command == "plan":
        plan = build_plan(
            integration,
            url,
            token,
            args.project,
            branch=args.branch or "",
            organization=args.organization or "",
            min_false_positives=max(1, args.min_false_positives),
        )
        output = os.path.expanduser(args.output)
        with open(output, "w", encoding="utf-8") as handle:
            json.dump(plan, handle, indent=2)
        summary = re.sub(r"\.json$", "", output) + ".md"
        with open(summary, "w", encoding="utf-8") as handle:
            handle.write(plan_markdown(plan))
        print(
            f"✓ {len(plan['proposals'])} proposal(s) from {len(plan['evidence'])} rule(s) with closed issues → {output} and {summary}"
        )
        return 0
    if args.tune_command == "apply":
        plan = load_plan(args.plan)
        if not plan.get("proposals"):
            print("Nothing to apply: the plan has no proposals.")
            return 0
        listing = "\n".join(
            f"  - {p['action']} {p['rule']} {p.get('resource') or p.get('profile_name') or p.get('profile')}"
            for p in plan["proposals"]
        )
        confirm(
            f"Apply {len(plan['proposals'])} tuning change(s) to {plan['project']} on {url}?\n{listing}\n",
            args.yes,
        )
        applied = apply_plan(
            integration,
            url,
            token,
            plan,
            approved_by=args.approved_by,
            allow_shared=args.allow_shared,
        )
        record = re.sub(r"\.json$", "", os.path.expanduser(args.plan)) + ".applied.json"
        with open(record, "w", encoding="utf-8") as handle:
            json.dump(applied, handle, indent=2)
        print(f"✓ Applied; rollback record saved to {record}")
        return 0
    with open(os.path.expanduser(args.applied), encoding="utf-8") as handle:
        applied = json.load(handle)
    confirm(
        f"Roll back {len(applied.get('changes') or [])} tuning change(s) on {applied.get('project')}?",
        args.yes,
    )
    rollback(integration, url, token, applied)
    print("✓ Rolled back")
    return 0
