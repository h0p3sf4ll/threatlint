"""Tune the MobSF (mobsfscan) ruleset Threatlint's security scanner uses, from reviewed false positives.

The ruleset (default ~/.threatlint/mobsf-ruleset.json, or THREATLINT_MOBSF_RULESET) becomes the `.mobsf` config
passed to mobsfscan with --config. A repository's own `.mobsf` is never used.

  threatlint mobsf ruleset show
  threatlint mobsf ruleset plan --scan scan.json --report FP-REVIEW.md [...] -o plan.json
  threatlint mobsf ruleset apply --plan plan.json --approved-by NAME [--allow-ignore-rule]
  threatlint mobsf ruleset rollback --applied plan.applied.json

`--scan` takes `threatlint security-scanner scan` output or mobsfscan's own --json output.

Proposals, narrowest first:
  inline       one reviewed false positive: add `// mobsf-ignore: RULE` on that line (listed, never applied:
               Threatlint does not edit source), or save a Workbench exception
  ignore-path  a non-shipping directory (tests, samples, mocks, fixtures, generated) where a rule's reviewed false
               positives concentrate and no true positive exists. mobsfscan skips the path for every rule
  ignore-rule  every decided finding of a rule was a false positive (at least 10); never for ERROR-severity rules,
               and only with --allow-ignore-rule
"""

from __future__ import annotations

import datetime as _dt
import json
import re
import sys
from pathlib import Path

from threatlint.security_scanner import mobile

PLAN_SCHEMA = "threatlint.mobsf-ruleset-plan/1"
NON_SHIPPING = re.compile(
    r"(?:^|/)(?:\*\*/)?(?:tests?|androidTest|testDebug|spec|specs|samples?|examples?|demo|mocks?|fixtures?|generated|build)(?:/|$)",
    re.I,
)


class RulesetError(Exception):
    pass


def _now():
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)


def scan_findings(document: dict) -> list[dict]:
    """MobSF findings as {check, path, line, severity, fingerprint} from either supported scan format."""
    findings = []
    if isinstance(document.get("findings"), list):  # threatlint security-scanner scan
        for item in document["findings"]:
            if item.get("source") == "mobsf":
                findings.append(
                    {
                        "check": item.get("ruleId", ""),
                        "path": item.get("path", ""),
                        "line": item.get("line", 0),
                        "severity": item.get("severity", ""),
                        "fingerprint": item.get("fingerprint", ""),
                    }
                )
    elif isinstance(document.get("results"), dict):  # mobsfscan --json
        for rule, item in document["results"].items():
            severity = mobile.SEVERITY.get(
                str((item.get("metadata") or {}).get("severity", "")).upper(), "MEDIUM"
            )
            for match in item.get("files") or []:
                lines = match.get("match_lines") or [0]
                findings.append(
                    {
                        "check": rule,
                        "path": str(match.get("file_path", "")).lstrip("./"),
                        "line": int(lines[0] or 0),
                        "severity": severity,
                        "fingerprint": "",
                    }
                )
    else:
        raise RulesetError(
            "--scan must be `threatlint security-scanner scan` output or mobsfscan --json output"
        )
    return findings


def build_plan(
    findings: list[dict],
    verdicts: list[tuple[str, str]],
    *,
    min_path: int = 3,
    min_ignore: int = 10,
) -> dict:
    from threatlint.abap_scanner import match_verdicts  # noqa: PLC0415 - generic verdict matching
    from threatlint.integrations.scanning.sonarqube_tuning import concentration  # noqa: PLC0415

    matched = match_verdicts(findings, verdicts)
    groups: dict[str, dict[str, list[dict]]] = {}
    for item, disposition in matched:
        groups.setdefault(item["check"], {"FALSE POSITIVE": [], "TRUE POSITIVE": []})[
            disposition
        ].append(item)
    proposals, evidence = [], []
    for rule, group in sorted(groups.items()):
        fps, tps = group["FALSE POSITIVE"], group["TRUE POSITIVE"]
        severity = (fps or tps)[0].get("severity", "")
        pattern = concentration([f["path"] for f in fps]) if len(fps) >= min_path else ""
        path = pattern[:-3] if pattern.endswith("/**") else pattern
        shipping = not path or not NON_SHIPPING.search(path)
        if path and any(
            t["path"].startswith(path.replace("**/", ""))
            or ("**/" in path and f"/{path[3:]}/" in f"/{t['path']}")
            for t in tps
        ):
            path = ""
        evidence.append(
            {
                "rule": rule,
                "severity": severity,
                "false_positives": len(fps),
                "true_positives": len(tps),
                "pattern": pattern,
            }
        )
        if fps and not tps and len(fps) >= min_ignore and severity != "HIGH":
            proposals.append(
                {
                    "action": "ignore-rule",
                    "rule": rule,
                    "reason": f"All {len(fps)} reviewed findings were false positives; no true positive",
                }
            )
            continue
        if path and not shipping:
            proposals.append(
                {
                    "action": "ignore-path",
                    "rule": rule,
                    "path": path.replace("**/", ""),
                    "reason": f"{len(fps)} reviewed false positives of {rule} under non-shipping {path}; no true positive there",
                }
            )
            fps = [f for f in fps if not f["path"].startswith(path.replace("**/", ""))]
        for item in fps:
            proposals.append(
                {
                    "action": "inline",
                    "rule": rule,
                    "path": item["path"],
                    "line": item["line"],
                    "reason": f"Reviewed false positive: add `// mobsf-ignore: {rule}` on this line, or save a Workbench exception",
                }
            )
    return {
        "schema": PLAN_SCHEMA,
        "created": _now().isoformat(),
        "matched": len(matched),
        "unmatched": len(verdicts) - len(matched),
        "proposals": proposals,
        "evidence": evidence,
    }


def plan_markdown(plan: dict) -> str:
    lines = [
        "# MobSF ruleset tuning plan",
        "",
        f"Created {plan['created']} · {plan['matched']} reviewed finding(s) matched",
        "",
        "Nothing has changed. Apply with `threatlint mobsf ruleset apply --plan … --approved-by NAME`. Inline items are listed for developers and are never applied by Threatlint.",
        "",
    ]
    if plan["proposals"]:
        lines += ["| # | Action | Rule | Scope | Why |", "|---|---|---|---|---|"]
        for n, p in enumerate(plan["proposals"], 1):
            scope = {
                "ignore-rule": "every file",
                "ignore-path": p.get("path", ""),
                "inline": f"{p.get('path')}:{p.get('line')}",
            }[p["action"]]
            lines.append(f"| {n} | {p['action']} | `{p['rule']}` | {scope} | {p['reason']} |")
    else:
        lines.append("No reviewed false positives to tune.")
    return "\n".join(lines) + "\n"


def apply_plan(
    plan: dict, *, approved_by: str, path: Path, allow_ignore_rule: bool = False
) -> dict:
    if not approved_by.strip():
        raise RulesetError("--approved-by is required: name the person who approved this tuning")
    rules = [p for p in plan["proposals"] if p["action"] == "ignore-rule"]
    if rules and not allow_ignore_rule:
        raise RulesetError(
            f"The plan ignores {', '.join(p['rule'] for p in rules)} everywhere; pass --allow-ignore-rule, or edit the plan"
        )
    before = path.read_text(encoding="utf-8") if path.is_file() else None
    ruleset = mobile.read_ruleset(path)
    who, when = approved_by.strip()[:200], _now().isoformat()
    changed = 0
    for p in plan["proposals"]:
        if not mobile._RULE.fullmatch(str(p.get("rule", ""))):
            raise RulesetError(f"Malformed rule {p.get('rule')!r}")
        if p["action"] == "ignore-rule" and not any(
            e["rule"] == p["rule"] for e in ruleset["ignore_rules"]
        ):
            ruleset["ignore_rules"].append(
                {"rule": p["rule"], "reason": p["reason"], "approved_by": who, "approved": when}
            )
            changed += 1
        elif p["action"] == "ignore-path":
            if (
                not mobile._PATH.fullmatch(p.get("path", ""))
                or ".." in p["path"].split("/")
                or not NON_SHIPPING.search(p["path"])
            ):
                raise RulesetError(
                    f"Refusing to ignore {p.get('path')!r}: only non-shipping directories can be ignored"
                )
            if not any(e["path"] == p["path"] for e in ruleset["ignore_paths"]):
                ruleset["ignore_paths"].append(
                    {"path": p["path"], "reason": p["reason"], "approved_by": who, "approved": when}
                )
                changed += 1
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(ruleset, indent=2) + "\n", encoding="utf-8")
    return {
        "schema": PLAN_SCHEMA + "/applied",
        "path": str(path.resolve()),
        "before": before,
        "approved_by": who,
        "applied": when,
        "changed": changed,
        "inline": [p for p in plan["proposals"] if p["action"] == "inline"],
    }


def rollback(applied: dict) -> None:
    if not isinstance(applied, dict) or applied.get("schema") != PLAN_SCHEMA + "/applied":
        raise RulesetError("Not a Threatlint MobSF applied-ruleset record")
    target = Path(applied["path"])
    target.write_text(
        applied["before"]
        if applied.get("before") is not None
        else json.dumps(mobile.empty_ruleset(), indent=2) + "\n",
        encoding="utf-8",
    )


def add_mobsf_parser(sub) -> None:
    parser = sub.add_parser(
        "mobsf", help="MobSF (mobsfscan) ruleset used by the security scanner for mobile apps"
    )
    parser.set_defaults(integration_handler=cmd_mobsf)
    actions = parser.add_subparsers(dest="mobsf_command", required=True)
    ruleset = actions.add_parser(
        "ruleset", help="Show, plan, apply, or roll back MobSF ruleset tuning"
    )
    steps = ruleset.add_subparsers(dest="ruleset_command", required=True)
    for name in ("show", "plan", "apply", "rollback"):
        step = steps.add_parser(
            name,
            help={
                "show": "Print the ruleset and the .mobsf config it produces",
                "plan": "Read-only: propose ruleset changes from reviewed findings",
                "apply": "Write an approved plan into the ruleset",
                "rollback": "Restore the ruleset from an applied record",
            }[name],
        )
        step.add_argument(
            "--ruleset",
            help="Ruleset file (default: THREATLINT_MOBSF_RULESET or ~/.threatlint/mobsf-ruleset.json)",
        )
        if name == "plan":
            step.add_argument(
                "--scan",
                required=True,
                help="`threatlint security-scanner scan` JSON or mobsfscan --json output",
            )
            step.add_argument(
                "--report",
                action="append",
                required=True,
                help="Threatlint FP-review report (Markdown); repeatable",
            )
            step.add_argument("-o", "--output", default="mobsf-ruleset-plan.json")
        if name == "apply":
            step.add_argument("--plan", required=True)
            step.add_argument("--approved-by", required=True)
            step.add_argument(
                "--allow-ignore-rule",
                action="store_true",
                help="Allow ignoring a rule in every file",
            )
            step.add_argument("--yes", action="store_true")
        if name == "rollback":
            step.add_argument("--applied", required=True)
            step.add_argument("--yes", action="store_true")


def cmd_mobsf(args) -> int:
    from threatlint.abap_scanner import _confirm, reviewed_verdicts, AbapError  # noqa: PLC0415

    path = (
        Path(args.ruleset).expanduser() if getattr(args, "ruleset", None) else mobile.ruleset_path()
    )
    try:
        if args.ruleset_command == "show":
            ruleset = mobile.read_ruleset(path)
            print(
                f"Ruleset: {path}{'' if path.is_file() else ' (not created yet; mobsfscan built-in rules run unchanged)'}"
            )
            print(json.dumps(ruleset, indent=2))
            print("\n.mobsf passed to mobsfscan:\n" + mobile.mobsf_config(ruleset))
            return 0
        if args.ruleset_command == "plan":
            findings = scan_findings(
                json.loads(Path(args.scan).expanduser().read_text(encoding="utf-8"))
            )
            plan = build_plan(findings, reviewed_verdicts(args.report))
            out = Path(args.output).expanduser()
            out.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
            out.with_suffix(".md").write_text(plan_markdown(plan), encoding="utf-8")
            print(
                f"✓ {len(plan['proposals'])} proposal(s) from {plan['matched']} matched review verdict(s) → {out} and {out.with_suffix('.md')}"
            )
            return 0
        if args.ruleset_command == "apply":
            plan = json.loads(Path(args.plan).expanduser().read_text(encoding="utf-8"))
            if plan.get("schema") != PLAN_SCHEMA:
                raise RulesetError("Not a Threatlint MobSF ruleset plan")
            changes = [
                p
                for p in plan.get("proposals") or []
                if p.get("action") in ("ignore-rule", "ignore-path")
            ]
            if not changes:
                print(
                    "Nothing to apply: the plan has no ruleset changes (inline items are for developers)."
                )
                return 0
            _confirm(
                "Apply to the MobSF ruleset?\n"
                + "\n".join(f"  - {p['action']} {p['rule']} {p.get('path', '')}" for p in changes)
                + "\n",
                args.yes,
            )
            applied = apply_plan(
                plan,
                approved_by=args.approved_by,
                path=path,
                allow_ignore_rule=args.allow_ignore_rule,
            )
            record = Path(
                re.sub(r"\.json$", "", str(Path(args.plan).expanduser())) + ".applied.json"
            )
            record.write_text(json.dumps(applied, indent=2) + "\n", encoding="utf-8")
            print(
                f"✓ {applied['changed']} ruleset change(s) written to {path}. Rollback record: {record}"
            )
            return 0
        applied = json.loads(Path(args.applied).expanduser().read_text(encoding="utf-8"))
        _confirm("Restore the MobSF ruleset to its state before this plan?", args.yes)
        rollback(applied)
        print("✓ Rolled back")
        return 0
    except (RulesetError, AbapError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
