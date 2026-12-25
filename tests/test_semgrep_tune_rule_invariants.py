"""Feature: tune_rule's progress output, gate order, return values and errors stay exactly as they are.

These are characterization scenarios for semgrep_platform.tune_rule. The Workbench reads the printed
lines into its history (resolveOutcome in web/lib/avit-review-policy.cjs picks out the lines that
start with a check mark or a "!" and treats "Rule tuning verified:" as success, and outcomeActions
there sorts them into history entries), so every branch pins its exact
output. Each scenario also records an ordered trace of the seams tune_rule reaches at its own level,
so the gate order (proof, legacy selection, deployment check, publish, fresh re-read of the live
rule, apply) is pinned, and every error pins the output already printed when it is raised.

Nothing here runs Semgrep or opens a socket: the API, the rule download, the proof and the publish
step are synthetic fakes, and the Unified fixtures use a bundle registry path ("javascript.app.r")
that differs from the finding's rule id ("r").
"""

from __future__ import annotations

import dataclasses
import errno
import io
import json
import os
import shutil
import tempfile
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint import semgrep_platform as sp
from threatlint import semgrep_unified
from threatlint.avit_tuning import repairable_rule_error

TOKEN = "synthetic-semgrep-token-0123456789"
VERSION = "r.tl-" + "a" * 32 + ".tuned"
BUNDLE_RULE = "javascript.app.r"

LEGACY_REPORT = """#### [FR-001] - safe
**Tuned rule**:

```yaml
rules:
  - id: js.rule.tuned
    languages: [javascript]
    severity: WARNING
    message: m
    pattern: eval($X)
```
**Tuned rule fixtures**:

```javascript
// ruleid: js.rule.tuned
eval(req.body.x)
// ok: js.rule.tuned
eval('1')
```
"""

UNIFIED_REPORT = """**Tuned rule**:

```yaml
rules:
  - id: r.tuned
    message: flag
    severity: WARNING
    languages: [python]
    pattern: check($X)
```
**Tuned rule fixtures**:

```python
# ruleid: r.tuned
check(x)
# ok: r.tuned
print("r.tuned")
```
"""

LIVE_LEGACY = "rules:\n  - id: org.js.rule.tuned\n    pattern: eval($X)\n"
LIVE_WITH_SANITIZER = LIVE_LEGACY + "    pattern-sanitizers:\n      - pattern: clean(...)\n"
LIVE_UNIFIED = "rules:\n  - id: synthetic.r.tuned\n"


class Trace:
    """Records the seams tune_rule reaches directly; work done inside a recorded seam is not repeated."""

    def __init__(self):
        self.steps = []
        self.depth = 0

    def note(self, step):
        if self.depth == 0:
            self.steps.append(step)

    def wrap(self, label, function):
        def recorded(*args, **kwargs):
            self.note(label)
            self.depth += 1
            try:
                return function(*args, **kwargs)
            finally:
                self.depth -= 1

        return recorded


class World:
    """One synthetic Semgrep deployment, legacy or Unified, with recorded seams."""

    def __init__(self, monkeypatch, tmp_path, *, unified=False):
        self.monkeypatch = monkeypatch
        self.trace = Trace()
        self.unified = unified
        self.writes = []
        self.published = []
        self.proofs = []
        self.proof_options = []
        self.downloads = {}
        self.live_matches = []
        self.proof = None
        self.publish_result = None
        self.fail_put = None
        self.current_deployment = 7 if unified else 1
        self.legacy_rules = [{"path": "js.rule", "policyMode": "MODE_BLOCK"}]
        self.flagged = tmp_path / "flagged.js"
        self.flagged.write_text("eval(x)\n", encoding="utf-8")
        self.tmp_path = tmp_path
        self.state = {
            "code": {
                "bundle": self._bundle("code", [BUNDLE_RULE, "unrelated"]),
                "state_version": "v1",
            },
            "secrets": {"bundle": self._bundle("secrets", []), "state_version": "s1"},
        }
        self.preview = None
        trace = self.trace
        monkeypatch.setattr(sp, "call", self.call)
        monkeypatch.setattr(sp, "original_rule_yaml", trace.wrap("download", self.download))
        monkeypatch.setattr(sp, "_matches", self.matches)
        monkeypatch.setattr(sp, "validate_tuned_rule", trace.wrap("validate", self.validate))
        monkeypatch.setattr(sp, "publish", trace.wrap("publish", self.publish))
        monkeypatch.setattr(
            sp, "uuid", SimpleNamespace(uuid4=lambda: SimpleNamespace(hex="a" * 32))
        )
        for name in (
            "existing_tuning",
            "policy_reads",
            "_policy_rules",
            "live_rule_matches",
            "disable_originals",
            "replace_in_policies",
        ):
            monkeypatch.setattr(sp, name, trace.wrap(name, getattr(sp, name)))
        monkeypatch.setattr(
            semgrep_unified, "apply", trace.wrap("unified.apply", semgrep_unified.apply)
        )

    @staticmethod
    def _bundle(product, rules):
        return {
            "deployment_slug": "synthetic",
            "product": product,
            "rulesets": [],
            "rules": list(rules),
            "disabled": [],
            "exceptions": [],
        }

    @property
    def code(self):
        return self.state["code"]["bundle"]

    def call(self, path, token, *, method="GET", body=None, headers=None):
        assert token == TOKEN
        self.trace.note(f"{method} {path}")
        if method != "GET":
            self.writes.append((method, path, deepcopy(body)))
        if path == "/api/agent/deployments/current":
            return {"deployment": {"id": self.current_deployment}}
        if self.unified:
            if "/v1/" in path:
                raise sp.SemgrepError("legacy retired", status=410)
            product = path.rsplit("/", 1)[-1].removesuffix(":dryRun")
            if path.endswith(":dryRun"):
                self.preview = deepcopy(body)
                return {
                    "state_version": self.state[product]["state_version"],
                    "validation_errors": [],
                }
            if method == "PUT":
                assert body == self.preview
                self.state[product] = {"bundle": deepcopy(body["bundle"]), "state_version": "v2"}
            return deepcopy(self.state[product])
        if method == "PUT":
            if self.fail_put and path.endswith("/" + self.fail_put):
                raise sp.SemgrepError("Semgrep returned HTTP 503 for a policy rule.", status=503)
            return {}
        if path.endswith("/deployments/1"):
            return {
                "policies": [
                    {"id": "5", "name": "Global Policy", "productType": "PRODUCT_TYPE_SAST"}
                ]
            }
        return {"rules": deepcopy(self.legacy_rules)}

    def download(self, rule, token):
        assert token == TOKEN
        source = self.downloads[rule]
        return source.pop(0) if isinstance(source, list) else source

    def matches(self, config, target, line, exact=False):
        return list(self.live_matches)

    def validate(self, *args, **kwargs):
        self.proofs.append(args)
        self.proof_options.append(kwargs)
        if isinstance(self.proof, Exception):
            raise self.proof
        rule_id = args[0].split("- id: ", 1)[1].split("\n", 1)[0].strip()
        result = {
            "id": rule_id,
            "path": str(self.tmp_path / f"{rule_id}.yaml"),
            "dropped": True,
            "original_checked": True,
        }
        result.update(self.proof or {})
        return result

    def publish(self, path, token):
        self.published.append(Path(path).name)
        if isinstance(self.publish_result, BaseException):
            raise self.publish_result
        return self.publish_result or "synthetic." + Path(path).stem

    def tune(self, report, kind="sast", rule=None, *, target=None, line=10, **kwargs):
        out = io.StringIO()
        rule = rule or ("r" if self.unified else "js.rule")
        target = str(self.flagged) if target is None else target
        dep = {"id": 7 if self.unified else 1}
        try:
            result = sp.tune_rule(report, kind, rule, target, line, TOKEN, dep, out, **kwargs)
        except sp.SemgrepError as error:
            return error, out.getvalue()
        return result, out.getvalue()


def legacy(monkeypatch, tmp_path, *, live=None, original_mode="MODE_DISABLED"):
    world = World(monkeypatch, tmp_path)
    world.downloads["js.rule"] = "rules:\n  - id: js.rule\n    pattern: eval($X)\n"
    if live:
        world.legacy_rules = [
            {"path": "org.js.rule.tuned", "policyMode": "MODE_COMMENT"},
            {"path": "js.rule", "policyMode": original_mode},
        ]
        world.downloads["org.js.rule.tuned"] = live
    return world


def unified_world(monkeypatch, tmp_path, *, live=False):
    world = World(monkeypatch, tmp_path, unified=True)
    if live:
        world.code["rules"].append("synthetic.r.tuned")
        world.downloads["synthetic.r.tuned"] = LIVE_UNIFIED
    return world


PROVEN_LEGACY = (
    "  ✓ Tuned rule js.rule.tuned is valid, keeps every true-positive fixture, drops the "
    "false-positive shape, matches the original rule, and no longer reports the flagged line\n"
)
PROVEN_UNIFIED = (
    f"  ✓ Tuned rule {VERSION} is valid, keeps every true-positive fixture, drops the "
    "false-positive shape, matches the original rule, and no longer reports the flagged line\n"
)
LEGACY_CHANGE = (
    "  ✓ Global Policy: org.js.rule.tuned enabled (MODE_MONITOR); js.rule disabled\n"
    "    Rollback: set js.rule back to MODE_BLOCK and disable the tuned rule in Global Policy.\n"
)
LEGACY_SELECTION = ["policy_reads", "_policy_rules"]
UNIFIED_START = ["existing_tuning", "policy_reads"]


# ── Successful branches ───────────────────────────────────────────────────────


def test_given_a_new_legacy_tuning_when_tuned_then_proof_selection_publish_and_replace_run_in_order(
    monkeypatch, tmp_path
):
    world = legacy(monkeypatch, tmp_path)
    world.publish_result = "org.js.rule.tuned"

    result, out = world.tune(LEGACY_REPORT)

    assert out == (
        PROVEN_LEGACY
        + "  ✓ Published org-private rule org.js.rule.tuned\n"
        + LEGACY_CHANGE
        + "  ✓ Rule tuning verified: org.js.rule.tuned selected in the detection policy\n"
    )
    assert world.trace.steps == [
        "existing_tuning",
        "validate",
        *LEGACY_SELECTION,
        "publish",
        "replace_in_policies",
    ]
    assert result == [
        {
            "policy": "Global Policy",
            "policy_id": "5",
            "original": "js.rule",
            "tuned": "org.js.rule.tuned",
            "mode": "MODE_MONITOR",
            "original_mode": "MODE_BLOCK",
        }
    ]
    assert [write[1].rsplit("/", 1)[-1] for write in world.writes] == [
        "org.js.rule.tuned",
        "js.rule",
    ]


def test_given_a_proof_that_needs_interfile_analysis_when_tuned_then_the_proof_line_says_so(
    monkeypatch, tmp_path
):
    world = legacy(monkeypatch, tmp_path)
    world.publish_result = "org.js.rule.tuned"
    world.proof = {"dropped": False, "original_checked": False}

    _, out = world.tune(LEGACY_REPORT)

    assert out.splitlines()[0] == (
        "  ✓ Tuned rule js.rule.tuned is valid, keeps every true-positive fixture, drops the "
        "false-positive shape (the flagged line needs interfile analysis, so the fixtures are the proof)"
    )


@pytest.mark.parametrize(
    ("original_mode", "repair_lines", "writes"),
    [
        ("MODE_DISABLED", "", []),
        (
            "MODE_MONITOR",
            "  ✓ Global Policy: js.rule was still enabled (MODE_MONITOR) beside its tuned rule; disabled\n",
            [
                (
                    "PUT",
                    "/api/policies/v1/deployments/1/5/rules/js.rule",
                    {"policyMode": "MODE_DISABLED"},
                )
            ],
        ),
    ],
)
def test_given_a_legacy_live_tuning_that_covers_the_line_when_tuned_then_nothing_is_proved_or_published(
    monkeypatch, tmp_path, original_mode, repair_lines, writes
):
    world = legacy(monkeypatch, tmp_path, live=LIVE_LEGACY, original_mode=original_mode)

    result, out = world.tune("no block")

    assert out == (
        "  ✓ Global Policy already runs org.js.rule.tuned (MODE_COMMENT), which covers the flagged line\n"
        + repair_lines
        + "  ✓ Rule tuning verified: org.js.rule.tuned covers the flagged line\n"
    )
    assert world.trace.steps == [
        "existing_tuning",
        "download",
        "live_rule_matches",
        "disable_originals",
    ]
    assert result == []
    assert world.writes == writes
    assert world.proofs == [] and world.published == []


def test_given_a_legacy_live_tuning_that_still_reports_the_line_when_tuned_then_it_is_extended(
    monkeypatch, tmp_path
):
    world = legacy(monkeypatch, tmp_path, live=LIVE_LEGACY)
    world.live_matches = [10]
    world.publish_result = "org.js.rule.tuned"

    result, out = world.tune(LEGACY_REPORT)

    assert out == (
        "  ! The live tuned rule org.js.rule.tuned still reports this line; extending it\n"
        + PROVEN_LEGACY
        + "  ✓ Published org-private rule org.js.rule.tuned (new version of the live tuned rule)\n"
        + "  ✓ Rule tuning verified: updated active rule org.js.rule.tuned\n"
    )
    assert world.trace.steps == [
        "existing_tuning",
        "download",
        "live_rule_matches",
        "validate",
        "publish",
        "disable_originals",
    ]
    assert result == [
        {
            "policy": "Global Policy",
            "tuned": "org.js.rule.tuned",
            "mode": "MODE_COMMENT",
            "original": "js.rule",
        }
    ]
    assert world.writes == []


@pytest.mark.parametrize("unchecked", ["shortcut disabled", "missing flagged file"])
def test_given_a_live_tuning_that_cannot_be_checked_when_tuned_then_its_exclusions_are_merged_and_proved(
    monkeypatch, tmp_path, unchecked
):
    world = legacy(monkeypatch, tmp_path, live=LIVE_WITH_SANITIZER)
    world.publish_result = "org.js.rule.tuned"
    world.live_matches = [10]
    merged = []

    def merge(proposed, live, base):
        merged.append((live, base))
        return proposed + "    pattern-sanitizers:\n      - pattern: clean(...)\n"

    monkeypatch.setattr(sp, "merge_exclusions", world.trace.wrap("merge_exclusions", merge))
    if unchecked == "shortcut disabled":
        result, out = world.tune(LEGACY_REPORT, allow_live_shortcut=False)
        checked = ["existing_tuning", "download"]
    else:
        result, out = world.tune(LEGACY_REPORT, target=str(tmp_path / "missing.js"))
        checked = ["existing_tuning", "download", "live_rule_matches"]

    assert out == (
        "  ! The live tuned rule org.js.rule.tuned cannot be checked against the flagged line; validating an extension\n"
        "  ! The live tuned rule gained 1 exclusion(s) since this proposal was written; merged them in (the proof gate still runs)\n"
        + PROVEN_LEGACY
        + "  ✓ Published org-private rule org.js.rule.tuned (new version of the live tuned rule)\n"
        + "  ✓ Rule tuning verified: updated active rule org.js.rule.tuned\n"
    )
    assert world.trace.steps == [
        *checked,
        "download",
        "merge_exclusions",
        "validate",
        "publish",
        "disable_originals",
    ]
    assert merged == [(LIVE_WITH_SANITIZER, world.downloads["js.rule"])]
    assert "pattern: clean(...)" in world.proofs[0][0]
    assert len(result) == 1


def test_given_a_new_unified_tuning_when_the_bundle_path_differs_from_the_rule_id_then_only_the_bundle_path_is_excluded(
    monkeypatch, tmp_path
):
    world = unified_world(monkeypatch, tmp_path)

    result, out = world.tune(UNIFIED_REPORT, project="org/repo")

    assert out == (
        PROVEN_UNIFIED
        + f"  ✓ Published org-private rule synthetic.{VERSION}\n"
        + f"  ✓ Unified code detection: synthetic.{VERSION} enabled (include); {BUNDLE_RULE} disabled\n"
        + "    Rollback: restore the returned policy bundle with If-Match v2.\n"
        + f"  ✓ Rule tuning verified: synthetic.{VERSION} selected in the detection policy\n"
    )
    assert world.trace.steps == [
        *UNIFIED_START,
        "validate",
        "GET /api/agent/deployments/current",
        "publish",
        "unified.apply",
    ]
    # The proof and the published identity use the finding's rule id; the policy uses the bundle path.
    assert world.proofs[0][1:] == ("r", str(world.flagged), 10, world.proofs[0][4], TOKEN)
    assert f"- id: {VERSION}\n" in world.proofs[0][0]
    assert world.published == [f"{VERSION}.yaml"]
    assert [(item["original"], item["tuned"]) for item in result] == [
        (BUNDLE_RULE, f"synthetic.{VERSION}")
    ]
    assert world.code["exceptions"] == [
        {
            "project": "org/repo",
            "rule": BUNDLE_RULE,
            "rule_type": "rule",
            "exception_type": "exclude",
        },
        {
            "project": "org/repo",
            "rule": f"synthetic.{VERSION}",
            "rule_type": "rule",
            "exception_type": "include",
        },
    ]


def test_given_a_unified_live_tuning_that_still_reports_the_line_when_tuned_then_a_new_version_replaces_it(
    monkeypatch, tmp_path
):
    world = unified_world(monkeypatch, tmp_path, live=True)
    world.live_matches = [10]

    result, out = world.tune(UNIFIED_REPORT, project="org/repo")

    assert out == (
        "  ! The live tuned rule synthetic.r.tuned still reports this line; extending it\n"
        + PROVEN_UNIFIED
        + f"  ✓ Published org-private rule synthetic.{VERSION} (new version of the live tuned rule)\n"
        + f"  ✓ Unified code detection: synthetic.{VERSION} enabled (include); {BUNDLE_RULE} disabled\n"
        + "    Rollback: restore the returned policy bundle with If-Match v2.\n"
        + f"  ✓ Rule tuning verified: synthetic.{VERSION} selected in the detection policy\n"
    )
    assert world.trace.steps == [
        *UNIFIED_START,
        "download",
        "live_rule_matches",
        "validate",
        "GET /api/agent/deployments/current",
        "publish",
        "download",
        "unified.apply",
    ]
    assert [(item["original"], item["previous"]) for item in result] == [
        (BUNDLE_RULE, "synthetic.r.tuned")
    ]


@pytest.mark.parametrize("needs_repair", [True, False])
def test_given_a_unified_live_tuning_that_covers_the_line_when_tuned_then_only_the_bundle_original_is_repaired(
    monkeypatch, tmp_path, needs_repair
):
    world = unified_world(monkeypatch, tmp_path, live=True)
    if not needs_repair:
        world.code["exceptions"].append(
            {
                "project": "org/repo",
                "rule": BUNDLE_RULE,
                "rule_type": "rule",
                "exception_type": "exclude",
            }
        )

    result, out = world.tune("unused", project="org/repo")

    repair = (
        f"  ✓ Unified code detection: {BUNDLE_RULE} was still enabled (include) beside its tuned rule; disabled\n"
        if needs_repair
        else ""
    )
    assert out == (
        "  ✓ Unified code detection already runs synthetic.r.tuned (include), which covers the flagged line\n"
        + repair
        + "  ✓ Rule tuning verified: synthetic.r.tuned covers the flagged line\n"
    )
    fresh = "GET /api/policies/v2/deployments/7/detection-policy/code"
    assert world.trace.steps == [
        *UNIFIED_START,
        "download",
        "live_rule_matches",
        "unified.apply" if needs_repair else fresh,
    ]
    assert world.proofs == [] and world.published == []
    if needs_repair:
        assert [(item["original"], item["tuned"]) for item in result] == [
            (BUNDLE_RULE, "synthetic.r.tuned")
        ]
        assert result[0]["rollback"]["if_match"] == "v2"
    else:
        assert result == [] and world.writes == []


def test_given_a_verified_ruleset_finding_when_tuned_then_the_finding_rule_id_is_excluded_for_the_project(
    monkeypatch, tmp_path
):
    world = unified_world(monkeypatch, tmp_path)
    world.code["rules"] = []
    world.code["rulesets"] = ["p/synthetic"]

    result, out = world.tune(UNIFIED_REPORT, project="org/repo", verified_finding=True)

    assert out == (
        PROVEN_UNIFIED
        + f"  ✓ Published org-private rule synthetic.{VERSION}\n"
        + f"  ✓ Unified code detection: synthetic.{VERSION} enabled (include); r disabled\n"
        + "    Rollback: restore the returned policy bundle with If-Match v2.\n"
        + f"  ✓ Rule tuning verified: synthetic.{VERSION} selected in the detection policy\n"
    )
    assert world.trace.steps == [
        *UNIFIED_START,
        "validate",
        "GET /api/agent/deployments/current",
        "publish",
        "unified.apply",
    ]
    assert [item["original"] for item in result] == ["r"]


# ── Errors: message, output already printed, flags, and what was written ─────


def _unified_snapshot_moves_after(world, seam):
    """Let a concurrent writer change the code policy right after the named seam returns."""
    real = getattr(sp, seam)

    def then_move(*args, **kwargs):
        result = real(*args, **kwargs)
        world.state["code"]["state_version"] = "concurrent"
        return result

    world.monkeypatch.setattr(sp, seam, then_move)


def _err_legacy_kind(monkeypatch, tmp_path):
    world = legacy(monkeypatch, tmp_path)
    monkeypatch.setattr(
        sp, "existing_tuning", world.trace.wrap("existing_tuning", lambda *a, **k: [])
    )
    return world, world.tune(LEGACY_REPORT, kind="sca")


def _err_legacy_unified_without_project(monkeypatch, tmp_path):
    world = unified_world(monkeypatch, tmp_path)
    return world, world.tune(UNIFIED_REPORT)


def _err_legacy_not_selected(monkeypatch, tmp_path):
    world = legacy(monkeypatch, tmp_path)
    world.legacy_rules = []
    return world, world.tune(LEGACY_REPORT)


def _err_unified_blank_project(monkeypatch, tmp_path):
    world = unified_world(monkeypatch, tmp_path)
    return world, world.tune(UNIFIED_REPORT, project="  ")


def _err_unified_tuning_changed(monkeypatch, tmp_path):
    world = unified_world(monkeypatch, tmp_path, live=True)
    _unified_snapshot_moves_after(world, "existing_tuning")
    return world, world.tune(UNIFIED_REPORT, project="org/repo")


def _err_unified_several_rules(monkeypatch, tmp_path):
    world = unified_world(monkeypatch, tmp_path)
    world.code["rules"].append("other.r")
    return world, world.tune(UNIFIED_REPORT, project="org/repo")


def _err_unified_several_products(monkeypatch, tmp_path):
    world = unified_world(monkeypatch, tmp_path)
    world.state["secrets"]["bundle"]["rules"] = [BUNDLE_RULE]
    return world, world.tune(UNIFIED_REPORT, project="org/repo")


def _err_unified_not_selected(monkeypatch, tmp_path):
    world = unified_world(monkeypatch, tmp_path)
    world.code["rules"] = ["unrelated"]
    return world, world.tune(UNIFIED_REPORT, project="org/repo")


def _err_unified_tag_precedence(monkeypatch, tmp_path):
    world = unified_world(monkeypatch, tmp_path)
    world.code["exceptions"].append(
        {
            "project_tag_name": "tag",
            "rule": BUNDLE_RULE,
            "rule_type": "rule",
            "exception_type": "exclude",
        }
    )
    return world, world.tune(UNIFIED_REPORT, project="org/repo")


def _err_unified_policies_vanished(monkeypatch, tmp_path):
    world = unified_world(monkeypatch, tmp_path, live=True)
    real = sp.existing_tuning

    def then_retire(*args, **kwargs):
        result = real(*args, **kwargs)
        world.unified = False
        return result

    monkeypatch.setattr(sp, "existing_tuning", then_retire)
    return world, world.tune(UNIFIED_REPORT, project="org/repo")


def _err_live_check_snapshot_changed(monkeypatch, tmp_path):
    world = unified_world(monkeypatch, tmp_path, live=True)
    world.code["exceptions"].append(
        {
            "project": "org/repo",
            "rule": BUNDLE_RULE,
            "rule_type": "rule",
            "exception_type": "exclude",
        }
    )
    _unified_snapshot_moves_after(world, "live_rule_matches")
    return world, world.tune("unused", project="org/repo")


def _err_no_tuned_rule_block(monkeypatch, tmp_path):
    world = legacy(monkeypatch, tmp_path)
    return world, world.tune("no block")


def _err_proposal_drops_exclusions(monkeypatch, tmp_path):
    world = legacy(monkeypatch, tmp_path, live=LIVE_WITH_SANITIZER)
    world.live_matches = [10]
    monkeypatch.setattr(sp, "merge_exclusions", lambda *a: None)
    return world, world.tune(LEGACY_REPORT)


def _err_unified_proposal_id(monkeypatch, tmp_path):
    world = unified_world(monkeypatch, tmp_path)
    return world, world.tune(LEGACY_REPORT, project="org/repo")


def _err_unified_no_slug(monkeypatch, tmp_path):
    world = unified_world(monkeypatch, tmp_path)
    world.code["deployment_slug"] = ""
    return world, world.tune(UNIFIED_REPORT, project="org/repo")


def _err_proof_fails(monkeypatch, tmp_path):
    world = legacy(monkeypatch, tmp_path)
    world.proof = sp.SemgrepError("Tuned rule fixtures did not pass: synthetic diagnostic")
    return world, world.tune(LEGACY_REPORT)


def _err_publishing_deployment(monkeypatch, tmp_path):
    world = unified_world(monkeypatch, tmp_path)
    world.current_deployment = 8
    return world, world.tune(UNIFIED_REPORT, project="org/repo")


def _err_publish_timeout(monkeypatch, tmp_path):
    world = unified_world(monkeypatch, tmp_path)
    world.publish_result = TimeoutError()
    return world, world.tune(UNIFIED_REPORT, project="org/repo")


def _err_publish_rejected(monkeypatch, tmp_path):
    world = legacy(monkeypatch, tmp_path)
    world.publish_result = sp.SemgrepError("semgrep publish failed (exit status 1)")
    return world, world.tune(LEGACY_REPORT)


def _err_publish_receipt_differs(monkeypatch, tmp_path):
    world = unified_world(monkeypatch, tmp_path)
    world.publish_result = "synthetic.r.tuned"
    return world, world.tune(UNIFIED_REPORT, project="org/repo")


def _err_publish_path_not_tuned(monkeypatch, tmp_path):
    world = legacy(monkeypatch, tmp_path)
    world.publish_result = "org.other.tuned"
    return world, world.tune(LEGACY_REPORT)


def _err_live_rule_changed_during_proof(monkeypatch, tmp_path):
    world = unified_world(monkeypatch, tmp_path, live=True)
    world.live_matches = [10]
    world.downloads["synthetic.r.tuned"] = [LIVE_UNIFIED, "revised live body"]
    return world, world.tune(UNIFIED_REPORT, project="org/repo")


def _err_legacy_replace_write(monkeypatch, tmp_path):
    world = legacy(monkeypatch, tmp_path)
    world.publish_result = "org.js.rule.tuned"
    world.fail_put = "js.rule"
    return world, world.tune(LEGACY_REPORT)


def _err_legacy_extension_disable_write(monkeypatch, tmp_path):
    world = legacy(monkeypatch, tmp_path, live=LIVE_LEGACY, original_mode="MODE_MONITOR")
    world.live_matches = [10]
    world.publish_result = "org.js.rule.tuned"
    world.fail_put = "js.rule"
    return world, world.tune(LEGACY_REPORT)


def _err_legacy_covered_disable_write(monkeypatch, tmp_path):
    world = legacy(monkeypatch, tmp_path, live=LIVE_LEGACY, original_mode="MODE_MONITOR")
    world.fail_put = "js.rule"
    return world, world.tune("no block")


EXTENDING_LEGACY = (
    "  ! The live tuned rule org.js.rule.tuned still reports this line; extending it\n"
)
EXTENDING_UNIFIED = (
    "  ! The live tuned rule synthetic.r.tuned still reports this line; extending it\n"
)
COVERS_LEGACY = "  ✓ Global Policy already runs org.js.rule.tuned (MODE_COMMENT), which covers the flagged line\n"
COVERS_UNIFIED = "  ✓ Unified code detection already runs synthetic.r.tuned (include), which covers the flagged line\n"
PUBLISHED_LEGACY = "  ✓ Published org-private rule org.js.rule.tuned\n"
NEW_VERSION = " (new version of the live tuned rule)\n"
NOT_ROUTED, ROUTED = False, True

# case: (setup, message, output printed before the raise, tuning_write_uncertain,
#        repairable_rule_error routing, publish attempts, policy writes)
ERRORS = {
    "legacy kind without a Code or Secrets rule": (
        _err_legacy_kind,
        "Semgrep sca findings do not have a tunable Code or Secrets rule",
        "",
        False,
        NOT_ROUTED,
        0,
        0,
    ),
    "legacy selection meets a Unified policy": (
        _err_legacy_unified_without_project,
        "Unified rule tuning requires a current policy snapshot and an exact project name",
        "",
        False,
        NOT_ROUTED,
        0,
        0,
    ),
    "legacy original not selected": (
        _err_legacy_not_selected,
        "No directly selected rule runs js.rule; the rule was not published",
        "",
        False,
        NOT_ROUTED,
        0,
        0,
    ),
    "Unified blank project": (
        _err_unified_blank_project,
        "Unified rule tuning requires a Code or Secrets finding and an exact project name",
        "",
        False,
        NOT_ROUTED,
        0,
        0,
    ),
    "Unified tuning changed during review": (
        _err_unified_tuning_changed,
        "The active Unified tuning changed during review; prepare a new proposal",
        "",
        False,
        NOT_ROUTED,
        0,
        0,
    ),
    "Unified several matching rules": (
        _err_unified_several_rules,
        "Several Unified rules match the original; use its unambiguous registry path",
        "",
        False,
        NOT_ROUTED,
        0,
        0,
    ),
    "Unified several products": (
        _err_unified_several_products,
        "Several Unified products select this rule; resolve its product before publication",
        "",
        False,
        NOT_ROUTED,
        0,
        0,
    ),
    "Unified original not selected": (
        _err_unified_not_selected,
        "No directly selected Unified rule runs r for org/repo; the rule was not published",
        "",
        False,
        NOT_ROUTED,
        0,
        0,
    ),
    "Unified project-tag precedence": (
        _err_unified_tag_precedence,
        "Cannot resolve project-tag or pack exception precedence for this Unified tuning",
        "",
        False,
        NOT_ROUTED,
        0,
        0,
    ),
    "Unified policies vanished": (
        _err_unified_policies_vanished,
        "Unified policies changed during tuning; prepare a new proposal",
        "",
        False,
        NOT_ROUTED,
        0,
        0,
    ),
    "Unified policy changed during the live check": (
        _err_live_check_snapshot_changed,
        "The active detection policy changed during the live rule check",
        COVERS_UNIFIED,
        False,
        NOT_ROUTED,
        0,
        0,
    ),
    "report without a tuned rule": (
        _err_no_tuned_rule_block,
        "The report has no `**Tuned rule**:` block, so the rule was not changed. Re-run the review: "
        "a false positive on a SAST or Secrets rule must come with a proven tuned rule",
        "",
        False,
        ROUTED,
        0,
        0,
    ),
    "proposal drops live exclusions": (
        _err_proposal_drops_exclusions,
        "The proposed rule drops 1 exclusion(s) the live tuned rule has; "
        "it must extend the live tuned rule, not replace it",
        EXTENDING_LEGACY,
        False,
        NOT_ROUTED,
        0,
        0,
    ),
    "Unified proposal id": (
        _err_unified_proposal_id,
        "The tuned rule ID must equal the original rule ID plus .tuned",
        "",
        False,
        NOT_ROUTED,
        0,
        0,
    ),
    "Unified deployment slug missing": (
        _err_unified_no_slug,
        "The Unified policy does not identify a deployment slug for private publication",
        "",
        False,
        NOT_ROUTED,
        0,
        0,
    ),
    "proof fails": (
        _err_proof_fails,
        "Tuned rule fixtures did not pass: synthetic diagnostic",
        "",
        False,
        ROUTED,
        0,
        0,
    ),
    "publishing token selects another deployment": (
        _err_publishing_deployment,
        "The publishing token selects a different Semgrep deployment from the project's policy",
        PROVEN_UNIFIED,
        False,
        NOT_ROUTED,
        0,
        0,
    ),
    "publish returns no receipt": (
        _err_publish_timeout,
        "Semgrep private publication did not return a receipt; verify the registry before retrying",
        PROVEN_UNIFIED,
        True,
        NOT_ROUTED,
        1,
        0,
    ),
    "publish is rejected": (
        _err_publish_rejected,
        "semgrep publish failed (exit status 1)",
        PROVEN_LEGACY,
        True,
        NOT_ROUTED,
        1,
        0,
    ),
    "publish receipt names another rule": (
        _err_publish_receipt_differs,
        "Semgrep returned a different private rule or deployment; no detection policy was changed",
        PROVEN_UNIFIED,
        True,
        NOT_ROUTED,
        1,
        0,
    ),
    "published path is not the tuned rule": (
        _err_publish_path_not_tuned,
        "Semgrep published a rule path that does not identify the expected tuned rule; no policy was changed",
        PROVEN_LEGACY,
        True,
        NOT_ROUTED,
        1,
        0,
    ),
    "live rule changed during proof": (
        _err_live_rule_changed_during_proof,
        "The live tuned rule changed during proof; the new version was not selected",
        EXTENDING_UNIFIED
        + PROVEN_UNIFIED
        + f"  ✓ Published org-private rule synthetic.{VERSION}{NEW_VERSION}",
        False,
        NOT_ROUTED,
        1,
        0,
    ),
    "legacy replacement write fails": (
        _err_legacy_replace_write,
        "Semgrep returned HTTP 503 for a policy rule.",
        PROVEN_LEGACY + PUBLISHED_LEGACY,
        True,
        NOT_ROUTED,
        1,
        2,
    ),
    "legacy extension disable write fails": (
        _err_legacy_extension_disable_write,
        "Semgrep returned HTTP 503 for a policy rule.",
        EXTENDING_LEGACY
        + PROVEN_LEGACY
        + f"  ✓ Published org-private rule org.js.rule.tuned{NEW_VERSION}",
        True,
        NOT_ROUTED,
        1,
        1,
    ),
    "legacy covered disable write fails": (
        _err_legacy_covered_disable_write,
        "Semgrep returned HTTP 503 for a policy rule.",
        COVERS_LEGACY,
        True,
        NOT_ROUTED,
        0,
        1,
    ),
}


@pytest.mark.parametrize("case", list(ERRORS))
def test_given_a_failing_gate_when_tuned_then_the_message_output_flags_and_writes_are_unchanged(
    monkeypatch, tmp_path, case
):
    setup, message, printed, uncertain, repairable, published, writes = ERRORS[case]

    world, (error, out) = setup(monkeypatch, tmp_path)

    assert isinstance(error, sp.SemgrepError), error
    assert str(error) == message
    assert out == printed
    assert error.tuning_write_uncertain is uncertain
    assert repairable_rule_error(error) is repairable
    assert len(world.published) == published
    assert len(world.writes) == writes
    assert TOKEN not in str(error)


def test_given_a_failing_proof_when_tuned_then_the_legacy_selection_is_never_read(
    monkeypatch, tmp_path
):
    world, _ = _err_proof_fails(monkeypatch, tmp_path)

    assert world.trace.steps == ["existing_tuning", "validate"]


# ── _unified_target: the exact Unified policy and original path to switch ────


def _policy(product="code", rules=(BUNDLE_RULE, "unrelated"), *, rulesets=(), exceptions=()):
    legacy_product = {"code": "PRODUCT_TYPE_SAST", "secrets": "PRODUCT_TYPE_SECRETS"}[product]
    bundle = World._bundle(product, rules)
    bundle["rulesets"] = list(rulesets)
    bundle["exceptions"] = [dict(item) for item in exceptions]
    return {
        "id": product,
        "name": f"Unified {product} detection",
        "productType": legacy_product,
        "unified": True,
        "snapshot": {"bundle": bundle, "state_version": "v1"},
    }


def test_given_a_directly_selected_original_when_targeted_then_the_policy_bundle_path_and_enabled_are_named():
    policy = _policy()

    target = sp._unified_target([policy], "sast", "r", "org/repo", [], False)

    assert (target.policy, target.original, target.enabled) == (policy, BUNDLE_RULE, True)
    unpacked_policy, original, enabled = target
    assert (unpacked_policy, original, enabled) == (policy, BUNDLE_RULE, True)


def test_given_two_bundle_rules_matching_the_original_when_targeted_then_the_path_is_ambiguous():
    with pytest.raises(sp.SemgrepError) as error:
        sp._unified_target(
            [_policy(rules=(BUNDLE_RULE, "other.r"))], "sast", "r", "org/repo", [], False
        )

    assert str(error.value) == (
        "Several Unified rules match the original; use its unambiguous registry path"
    )


def test_given_the_code_and_secrets_policies_both_selecting_the_original_when_targeted_then_the_product_is_ambiguous():
    with pytest.raises(sp.SemgrepError) as error:
        sp._unified_target(
            [_policy(), _policy("secrets", rules=(BUNDLE_RULE,))],
            "sast",
            "r",
            "org/repo",
            [],
            False,
        )

    assert str(error.value) == (
        "Several Unified products select this rule; resolve its product before publication"
    )


def test_given_an_original_supplied_only_by_a_ruleset_when_targeted_then_only_a_verified_finding_selects_it():
    policy = _policy(rules=(), rulesets=("p/synthetic",))

    with pytest.raises(sp.SemgrepError) as error:
        sp._unified_target([policy], "sast", "r", "org/repo", [], False)
    target = sp._unified_target([policy], "sast", "r", "org/repo", [], True)

    assert str(error.value) == (
        "No directly selected Unified rule runs r for org/repo; the rule was not published"
    )
    assert target == (policy, "r", True)
    assert (target.policy, target.original, target.enabled) == (policy, "r", True)


def test_given_existing_tuning_that_differs_from_the_snapshot_when_targeted_then_the_proposal_is_stale():
    policy = _policy(rules=(BUNDLE_RULE, "synthetic.r.tuned"))
    known = {"policy_id": "code", "tuned": "synthetic.r.tuned", "state_version": "v0"}

    with pytest.raises(sp.SemgrepError) as error:
        sp._unified_target([policy], "sast", "r", "org/repo", [known], False)

    assert str(error.value) == (
        "The active Unified tuning changed during review; prepare a new proposal"
    )


@pytest.mark.parametrize(("kind", "project"), [("sca", "org/repo"), ("sast", "  "), ("sast", None)])
def test_given_no_code_or_secrets_kind_or_no_exact_project_when_targeted_then_no_bundle_is_read(
    kind, project
):
    class Unread:
        def __iter__(self):
            raise AssertionError("no policy bundle may be read")

    with pytest.raises(sp.SemgrepError) as error:
        sp._unified_target(Unread(), kind, "r", project, [], False)

    assert str(error.value) == (
        "Unified rule tuning requires a Code or Secrets finding and an exact project name"
    )


def test_given_a_live_tuned_rule_and_an_excluded_original_when_targeted_then_the_original_no_longer_runs():
    exclude = {
        "project": "org/repo",
        "rule": BUNDLE_RULE,
        "rule_type": "rule",
        "exception_type": "exclude",
    }
    policy = _policy(rules=(BUNDLE_RULE, "synthetic.r.tuned"), exceptions=(exclude,))
    known = {"policy_id": "code", "tuned": "synthetic.r.tuned", "state_version": "v1"}

    target = sp._unified_target([policy], "sast", "r", "org/repo", [known], False)

    assert (target.original, target.enabled) == (BUNDLE_RULE, False)


# ── _Tuning: the state the tuning phases share ───────────────────────────────


def _state(project=None, already=(), unified=None):
    return sp._Tuning(
        kind="sast",
        original_rule="js.rule",
        token=TOKEN,
        dep={"id": 1},
        project=project,
        out=io.StringIO(),
        already=list(already),
        unified=unified,
    )


@pytest.mark.parametrize(
    ("project", "scope"),
    [(None, {}), ("", {"project": ""}), ("org/repo", {"project": "org/repo"})],
)
def test_given_a_project_when_the_state_gives_its_scope_then_none_means_no_project_keyword(
    project, scope
):
    assert _state(project).scope == scope


def test_given_a_tuning_state_when_it_is_printed_then_repr_and_str_hold_no_token():
    state = _state("org/repo", [{"tuned": "org.js.rule.tuned"}])

    assert state.token == TOKEN
    assert TOKEN not in repr(state)
    assert TOKEN not in str(state)
    assert "token" not in repr(state)


def test_given_two_tuning_states_that_differ_only_in_token_when_compared_then_they_are_equal():
    first = _state("org/repo")

    assert dataclasses.replace(first, token="another-synthetic-token") == first
    assert "token" not in [f.name for f in dataclasses.fields(first) if f.compare]


def test_given_tuning_inputs_when_tuning_starts_then_the_reads_and_policy_choice_are_recorded(
    monkeypatch, tmp_path
):
    world = unified_world(monkeypatch, tmp_path, live=True)
    out = io.StringIO()

    state = sp._start_tuning(
        "sast", "r", TOKEN, {"id": 7}, out, project="org/repo", verified_finding=False
    )

    assert world.trace.steps == UNIFIED_START
    assert (state.kind, state.original_rule) == ("sast", "r")
    assert (state.token, state.dep, state.project, state.out) == (TOKEN, {"id": 7}, "org/repo", out)
    assert [item["tuned"] for item in state.already] == ["synthetic.r.tuned"]
    assert (state.unified.original, state.unified.enabled) == (BUNDLE_RULE, True)
    assert out.getvalue() == ""


# ── The proof workspace: the real proof steps behind a fake Semgrep process ──

REAL_VALIDATE = sp.validate_tuned_rule


def _semgrep_process(args, **_kwargs):
    """A passing `semgrep --validate` / `semgrep --test` for js.rule.tuned; no process is started."""
    payload = {}
    if "--test" in args:
        root = Path(args[-1])
        rule, fixture = root / "js.rule.tuned.yaml", root / "js.rule.tuned.js"
        checks = {"expected_lines": [2], "reported_lines": [2]}
        payload["results"] = {
            str(rule): {"checks": {rule.stem: {"passed": True, "matches": {str(fixture): checks}}}}
        }
    return SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")


def _proved_by_the_engine(monkeypatch, tmp_path):
    """A legacy tuning whose proof runs semgrep_engine.validate_tuned_rule; temp folders land in one place."""
    world = legacy(monkeypatch, tmp_path)
    world.publish_result = "org.js.rule.tuned"
    temp = tmp_path / "system-temp"
    temp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp))
    monkeypatch.setattr(sp, "validate_tuned_rule", world.trace.wrap("validate", REAL_VALIDATE))
    monkeypatch.setattr(sp, "_semgrep", _semgrep_process)
    monkeypatch.setattr(sp, "engine_status", lambda: {"cli_version": "1.0", "pro_ready": True})
    monkeypatch.setattr(
        sp,
        "_matches",
        lambda config, target, line, exact=False: (
            [2, 4]
            if target.endswith("tuned.js")
            else ([] if config.endswith("tuned.yaml") else [10])
        ),
    )
    seen = []
    publish = sp.publish

    def publish_while_present(path, token):
        seen.append((Path(path).name, Path(path).is_file()))
        return publish(path, token)

    monkeypatch.setattr(sp, "publish", publish_while_present)
    return world, temp, seen


def test_given_a_proved_tuning_when_tune_rule_returns_then_its_rule_work_directory_is_removed(
    monkeypatch, tmp_path
):
    world, temp, seen = _proved_by_the_engine(monkeypatch, tmp_path)
    real = tempfile.TemporaryDirectory
    created = []

    def temporary_directory(*args, **options):
        directory = real(*args, **options)
        created.append(options)
        return directory

    monkeypatch.setattr(tempfile, "TemporaryDirectory", temporary_directory)

    _, out = world.tune(LEGACY_REPORT)

    assert out.endswith("selected in the detection policy\n")
    # The proved rule file is still there when publish copies it.
    assert seen == [("js.rule.tuned.yaml", True)]
    # It held the tuned rule and the original rule source; nothing of it is left.
    assert list(temp.glob("threatlint-rule-*")) == []
    # Semgrep can still hold handles on Windows; a failed cleanup must not fail the tuning.
    assert {"prefix": "threatlint-rule-", "ignore_cleanup_errors": True} in created


@pytest.mark.parametrize("gate", ["proof", "legacy selection", "publication"])
def test_given_a_gate_that_fails_inside_the_workspace_when_tuned_then_the_directory_is_removed_and_the_error_is_unchanged(
    monkeypatch, tmp_path, gate
):
    world = legacy(monkeypatch, tmp_path)
    temp = tmp_path / "system-temp"
    temp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp))
    if gate == "proof":
        world.proof = sp.SemgrepError("Tuned rule fixtures did not pass: synthetic diagnostic")
    elif gate == "legacy selection":
        world.legacy_rules = []
    else:
        world.publish_result = sp.SemgrepError("semgrep publish failed (exit status 1)")

    error, _ = world.tune(LEGACY_REPORT)

    expected = {
        "proof": ("Tuned rule fixtures did not pass: synthetic diagnostic", False),
        "legacy selection": (
            "No directly selected rule runs js.rule; the rule was not published",
            False,
        ),
        "publication": ("semgrep publish failed (exit status 1)", True),
    }[gate]
    assert (str(error), error.tuning_write_uncertain) == expected
    work = world.proof_options[0]["work"]
    assert isinstance(work, Path) and work.parent == temp
    assert work.name.startswith("threatlint-rule-")
    assert not work.exists()
    assert list(temp.iterdir()) == []


def _workspace_held_open(real_rmtree):
    """shutil.rmtree as it behaves while Semgrep still holds a handle on the proof workspace (Windows)."""

    def rmtree(path, *args, **options):
        if not Path(path).name.startswith("threatlint-rule-"):
            return real_rmtree(path, *args, **options)
        busy = OSError(errno.EBUSY, "synthetic: the proof workspace is in use", str(path))
        if options.get("onexc"):
            return options["onexc"](os.rmdir, path, busy)
        if options.get("ignore_errors"):
            return None
        raise busy

    return rmtree


@pytest.mark.parametrize("cleanup", ["succeeds", "fails"])
def test_given_a_proof_workspace_cleanup_that_fails_when_tuned_then_the_output_and_return_are_unchanged(
    monkeypatch, tmp_path, cleanup
):
    world = legacy(monkeypatch, tmp_path)
    world.publish_result = "org.js.rule.tuned"
    temp = tmp_path / "system-temp"
    temp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp))
    if cleanup == "fails":
        monkeypatch.setattr(shutil, "rmtree", _workspace_held_open(shutil.rmtree))

    result, out = world.tune(LEGACY_REPORT)

    assert out == (
        PROVEN_LEGACY
        + "  ✓ Published org-private rule org.js.rule.tuned\n"
        + LEGACY_CHANGE
        + "  ✓ Rule tuning verified: org.js.rule.tuned selected in the detection policy\n"
    )
    assert result == [
        {
            "policy": "Global Policy",
            "policy_id": "5",
            "original": "js.rule",
            "tuned": "org.js.rule.tuned",
            "mode": "MODE_MONITOR",
            "original_mode": "MODE_BLOCK",
        }
    ]
    # A failed cleanup leaves the workspace behind rather than failing the tuning.
    left = [entry.name.startswith("threatlint-rule-") for entry in temp.iterdir()]
    assert left == ([True] if cleanup == "fails" else [])


def test_given_positional_seam_doubles_when_proved_then_only_the_workspace_is_a_keyword(
    monkeypatch, tmp_path
):
    world = legacy(monkeypatch, tmp_path)
    world.publish_result = "org.js.rule.tuned"

    world.tune(LEGACY_REPORT)

    assert len(world.proofs[0]) == 6
    assert list(world.proof_options[0]) == ["work"]
