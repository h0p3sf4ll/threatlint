"""Feature: Semgrep family invariants the refactoring programme must preserve.

These scenarios pin the Semgrep transport (no redirects, no response caching), the token store
(precedence and owner-only file), the proof diagnostics (which carry no raw Semgrep output into
logs or the model repair prompt), the uncertainty flag on legacy
policy writes, the positional seams that tune_rule calls, and the Windows-specific details.

Nothing here opens a socket or runs Semgrep: the redirect scenarios keep urllib's real openers
and replace only the HTTPS socket step, and every scanner call goes through an injected fake.
"""

from __future__ import annotations

import email.message
import io
import json
import os
import stat
import subprocess
import tempfile
import urllib.error
import urllib.request
import urllib.response
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint import avit_headless, avit_resolve, avit_semgrep, cli, dast
from threatlint import semgrep_engine as engine
from threatlint import semgrep_platform as sp
from threatlint import servicenow as sn
from threatlint.avit_report import ResolveError
from threatlint.avit_tuning import repairable_rule_error
from threatlint.kernel import secret_store

TOKEN = "synthetic-semgrep-token-0123456789"
API = "https://semgrep.example"
ELSEWHERE = "https://elsewhere.example/landing"
AVIT = "AVIT000000095938462"
REPORT = """#### [FR-001] — safe
**Original finding**: AVIT000000041277488; js.rule; Semgrep Code; a.js:10
**Disposition**: FALSE POSITIVE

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
eval(user);
// ok: js.rule.tuned
eval("literal");
```
"""
LIVE_YAML = "rules:\n  - id: org.js.rule.tuned\n    pattern: eval($X)\n"
VALIDATED = {
    "id": "js.rule.tuned",
    "path": "validated.yaml",
    "dropped": True,
    "original_checked": True,
}


class ScriptedHttps:
    """Answers HTTPS requests from a script inside urllib's real openers; no socket is opened."""

    def __init__(self):
        self.answers = []
        self.requests = []

    def open(self, request):
        self.requests.append((request.full_url, dict(request.header_items())))
        status, headers, body = self.answers.pop(0)
        message = email.message.Message()
        for name, value in headers.items():
            message[name] = value
        response = urllib.response.addinfourl(io.BytesIO(body), message, request.full_url, status)
        response.msg = "scripted"
        return response

    @property
    def urls(self):
        return [url for url, _headers in self.requests]


@pytest.fixture
def https(monkeypatch):
    script = ScriptedHttps()
    # Patched on the class, so the module-level openers built at import time use it too.
    monkeypatch.setattr(
        urllib.request.HTTPSHandler, "https_open", lambda _handler, request: script.open(request)
    )
    monkeypatch.setattr(sp, "API", API)
    return script


class OsView:
    """The os module as a module under test sees it, with a chosen os.name and recorded writes."""

    def __init__(self, name):
        self.name = name
        self.opened = []
        self.chmods = []

    def __getattr__(self, attribute):
        return getattr(os, attribute)

    def open(self, path, flags, mode=0o777):
        self.opened.append((Path(path), flags, mode))
        return os.open(path, flags, mode)

    def chmod(self, path, mode):
        self.chmods.append((Path(path), mode))


@pytest.fixture
def token_home(monkeypatch, tmp_path):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("SEMGREP_SETTINGS_FILE", str(tmp_path / "no-native-settings.yml"))
    monkeypatch.delenv("SEMGREP_APP_TOKEN", raising=False)
    monkeypatch.setattr(sp, "_keyring", lambda: None)
    return tmp_path / "home"


def _quiet():
    return io.StringIO()


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_given_the_semgrep_api_redirects_when_called_then_the_bearer_request_is_not_followed(
    https, status
):
    https.answers = [(status, {"Location": ELSEWHERE}, b"{}"), (200, {}, b"{}")]

    with pytest.raises(sp.SemgrepError, match=f"HTTP {status} for /api/v1/deployments") as error:
        sp.call("/api/v1/deployments", TOKEN)

    assert https.urls == [f"{API}/api/v1/deployments"]
    assert error.value.status == status
    assert https.requests[0][1]["Authorization"] == f"Bearer {TOKEN}"


def test_given_the_rule_download_redirects_when_fetched_then_it_fails_without_following(https):
    https.answers = [(302, {"Location": ELSEWHERE}, b""), (200, {}, b"rules:\n  - id: r\n")]

    with pytest.raises(sp.SemgrepError, match="Could not download js.rule"):
        sp.original_rule_yaml("js.rule", TOKEN)

    assert https.urls == [f"{API}/c/r/js.rule"]


def test_given_a_login_check_with_a_token_when_redirected_then_it_is_not_followed(
    https, monkeypatch
):
    monkeypatch.setenv("THREATLINT_SEMGREP_API", "https://override.example")
    https.answers = [(302, {"Location": ELSEWHERE}, b""), (200, {}, b'{"deployment": {"id": 1}}')]

    with pytest.raises(urllib.error.HTTPError) as error:
        engine._login_verified("semgrep", {"SEMGREP_APP_TOKEN": TOKEN})

    assert error.value.code == 302
    # The login check always asks semgrep.dev; it does not follow THREATLINT_SEMGREP_API.
    assert https.urls == ["https://semgrep.dev/api/agent/deployments/current"]
    assert https.requests[0][1]["Authorization"] == f"Bearer {TOKEN}"


def test_given_avit_matching_requests_when_redirected_then_they_are_not_followed(https):
    https.answers = [(302, {"Location": ELSEWHERE}, b""), (200, {}, b"{}")]

    with pytest.raises(ResolveError, match=r"Semgrep returned HTTP 302\."):
        avit_semgrep.request("/deployments/1/findings", TOKEN, api=API)

    assert https.urls == [f"{API}/deployments/1/findings"]
    assert any(isinstance(item, sn._NoRedirect) for item in sn._OPENER.handlers)


def test_given_urllibs_stock_opener_when_redirected_then_the_script_sees_it_followed(https):
    # The control: without the no-redirect handler the same script reaches the second host,
    # so "one URL seen" above really means "redirect refused".
    https.answers = [(302, {"Location": ELSEWHERE}, b""), (200, {}, b"{}")]

    urllib.request.build_opener().open(f"{API}/api/v1/deployments")

    assert https.urls == [f"{API}/api/v1/deployments", ELSEWHERE]


def test_given_the_live_rule_changed_when_downloaded_again_then_no_cached_copy_is_served(https):
    https.answers = [(200, {}, LIVE_YAML.encode()), (200, {}, b"rules:\n  - id: revised\n")]

    first = sp.original_rule_yaml("org.js.rule.tuned", TOKEN)
    second = sp.original_rule_yaml("org.js.rule.tuned", TOKEN)

    assert first == LIVE_YAML
    assert second == "rules:\n  - id: revised\n"
    assert len(https.requests) == 2


def test_given_policy_state_changed_when_read_again_then_each_read_reaches_the_api(https):
    https.answers = [(200, {}, b'{"policies": [1]}'), (200, {}, b'{"policies": [2]}')]

    first = sp.call("/api/policies/v1/deployments/1", TOKEN)
    second = sp.call("/api/policies/v1/deployments/1", TOKEN)

    assert (first, second) == ({"policies": [1]}, {"policies": [2]})
    assert len(https.requests) == 2


def test_given_a_saved_token_when_resolved_then_parameter_store_is_never_consulted(
    token_home, monkeypatch
):
    sp.save_token("synthetic-saved-token-123456")
    monkeypatch.setattr(
        sp, "parameter_store_token", lambda *_a: pytest.fail("the saved token precedes SSM")
    )

    assert sp.resolve_token("appsec") == ("synthetic-saved-token-123456", str(sp.store_path()))


def test_given_no_token_anywhere_when_resolved_then_an_actionable_error_names_every_source(
    token_home, monkeypatch
):
    profiles = []
    monkeypatch.setattr(sp, "parameter_store_token", lambda profile: profiles.append(profile) or "")

    with pytest.raises(sp.SemgrepError, match="No Semgrep API token") as error:
        sp.resolve_token("appsec")

    assert profiles == ["appsec"]
    assert "SEMGREP_APP_TOKEN" in str(error.value)
    assert "threatlint aws login" in str(error.value)


def test_given_a_keyring_when_the_token_is_saved_then_the_file_records_no_token(
    token_home, monkeypatch
):
    stored = []
    keyring = SimpleNamespace(set_password=lambda *values: stored.append(values))
    monkeypatch.setattr(sp, "_keyring", lambda: keyring)

    assert sp.save_token(TOKEN, "example_org") == "the OS credential store"

    assert stored == [(sp.KEYRING_SERVICE, "token", TOKEN)]
    assert TOKEN not in sp.store_path().read_text(encoding="utf-8")


@pytest.mark.parametrize(("name", "chmods"), [("posix", 1), ("nt", 0)])
def test_given_an_os_when_the_token_file_is_written_then_it_is_created_owner_only(
    token_home, monkeypatch, name, chmods
):
    view = OsView(name)
    monkeypatch.setattr(sp, "os", view)
    monkeypatch.setattr(secret_store, "os", view)  # the shared writer save_token may use

    sp.save_token(TOKEN)

    path = token_home / "semgrep.json"
    assert view.opened == [(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)]
    # Windows has no owner-only mode bits, so the explicit chmod is POSIX-only.
    assert view.chmods == [(path, stat.S_IRUSR | stat.S_IWUSR)] * chmods


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes do not exist on Windows")
def test_given_a_world_readable_token_file_when_saved_again_then_it_becomes_owner_only(
    token_home,
):
    token_home.mkdir(parents=True)
    path = token_home / "semgrep.json"
    path.write_text("{}", encoding="utf-8")
    path.chmod(0o644)

    sp.save_token(TOKEN)

    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def _raw_output(literal):
    return f"HEAD-MARKER {'x' * 400} {literal}\n"


SECRET_TAIL = "query = 'SELECT synthetic_secret_literal'"


@pytest.mark.parametrize(
    ("stdout", "stderr"),
    [
        ("not json", _raw_output(SECRET_TAIL)),
        (_raw_output(SECRET_TAIL), ""),
        ("[]", _raw_output(SECRET_TAIL)),
        ('{"results": [{"line": 1}]}', _raw_output(SECRET_TAIL)),
        ('{"results": ["SELECT synthetic_secret_literal"]}', ""),
    ],
)
def test_given_unreadable_scan_output_when_matched_then_the_error_names_no_path_or_raw_output(
    monkeypatch, tmp_path, stdout, stderr
):
    monkeypatch.setattr(sp, "_pro_flags", lambda: ["--pro"])
    monkeypatch.setattr(
        sp, "_semgrep", lambda _args: SimpleNamespace(returncode=0, stdout=stdout, stderr=stderr)
    )
    config = str(tmp_path / "threatlint-live-x" / "live.yaml")

    with pytest.raises(sp.SemgrepError) as error:
        sp._matches(config, "source.py", 1)

    message = str(error.value)
    assert message == (
        "Semgrep returned unreadable scan output (exit status 0); "
        "tuning coverage is not established"
    )
    for leaked in (config, "threatlint-live-x", "synthetic_secret_literal", "HEAD-MARKER", "xxx"):
        assert leaked not in message


def _validation_failures():
    """Unrecognised validation failures whose raw text quotes the rule or scanned source."""
    raw = _raw_output(SECRET_TAIL)
    quoted = f"Rule {SECRET_TAIL} is invalid at /tmp/threatlint-rule-x/js.rule.tuned.yaml"
    return [
        pytest.param(SimpleNamespace(returncode=2, stdout="", stderr=raw), "", id="stderr"),
        pytest.param(SimpleNamespace(returncode=2, stdout=raw, stderr=""), "", id="stdout"),
        pytest.param(
            SimpleNamespace(
                returncode=7,
                stdout=json.dumps(
                    {"errors": [{"type": "InvalidRuleSchemaError", "short_msg": quoted}]}
                ),
                stderr=raw,
            ),
            "InvalidRuleSchemaError, ",
            id="short-msg",
        ),
        pytest.param(
            SimpleNamespace(
                returncode=2,
                stdout=json.dumps({"errors": [{"type": [SECRET_TAIL], "message": quoted}]}),
                stderr="",
            ),
            "",
            id="unsafe-type",
        ),
    ]


def _assert_no_raw_output(text):
    for leaked in ("synthetic_secret_literal", "HEAD-MARKER", "xxx", "threatlint-rule-x"):
        assert leaked not in text


@pytest.mark.parametrize(("failure", "category"), _validation_failures())
def test_given_an_unrecognised_validation_failure_when_proven_then_it_is_repairable_without_raw_output(
    monkeypatch, tmp_path, failure, category
):
    monkeypatch.setattr(sp, "_semgrep", lambda _args: failure)

    with pytest.raises(sp.SemgrepError) as error:
        sp.validate_tuned_rule(
            "rules:\n  - id: js.rule.tuned\n", "js.rule", "", None, work=tmp_path
        )

    assert str(error.value) == (
        f"Tuned rule is not valid: Semgrep rejected the rule ({category}exit status "
        f"{failure.returncode}). Compare its keys and nesting with the base rule around the edit."
    )
    _assert_no_raw_output(str(error.value))
    assert repairable_rule_error(error.value)


@pytest.fixture
def publish_dir(monkeypatch, tmp_path):
    directory = tmp_path / "publish"
    directory.mkdir()
    monkeypatch.setattr(engine.tempfile, "mkdtemp", lambda prefix: str(directory))
    rule = tmp_path / "js.rule.tuned.yaml"
    rule.write_text("rules:\n  - id: js.rule.tuned\n", encoding="utf-8")
    return rule


PUBLISH_FAILED = "semgrep publish failed (exit status {})"
PUBLISH_DETAIL = "synthetic publish detail in {}"


@pytest.mark.parametrize(
    ("returncode", "stdout", "stderr", "expected"),
    [
        (1, PUBLISH_DETAIL, "", PUBLISH_FAILED.format(1)),
        (
            2,
            "",
            "HTTP 401 Unauthorized for token " + TOKEN,
            PUBLISH_FAILED.format(2) + "; Semgrep did not accept the login for publishing",
        ),
        (
            1,
            PUBLISH_DETAIL,
            "403 Forbidden",
            PUBLISH_FAILED.format(1) + "; Semgrep did not accept the login for publishing",
        ),
        (0, PUBLISH_DETAIL, "", "semgrep publish did not report the rule path (exit status 0)"),
        (0, "", PUBLISH_DETAIL, "semgrep publish did not report the rule path (exit status 0)"),
    ],
)
def test_given_publish_output_when_it_fails_then_the_error_names_only_the_step_and_status(
    monkeypatch, publish_dir, returncode, stdout, stderr, expected
):
    directory = str(publish_dir.parent / "publish")
    streams = {
        "stdout": _raw_output(stdout.format(directory)) if stdout else "",
        "stderr": _raw_output(stderr.format(directory)) if stderr else "",
    }
    calls = []

    def semgrep(args, cwd=None, token=None):
        calls.append((args, token))
        return SimpleNamespace(returncode=returncode, **streams)

    monkeypatch.setattr(sp, "_semgrep", semgrep)

    with pytest.raises(sp.SemgrepError) as error:
        sp.publish(str(publish_dir), TOKEN)

    message = str(error.value)
    assert message == expected
    for leaked in ("synthetic publish detail", "HEAD-MARKER", "xxx", directory, TOKEN):
        assert leaked not in message
    args, token = calls[0]
    assert token == TOKEN
    assert TOKEN not in " ".join(args)


# ── publish: the staging directory `semgrep publish` reads ──────────────────────────────────────

PUBLISH_OUTCOMES = {
    "published": SimpleNamespace(
        returncode=0, stdout="Published https://semgrep.dev/r/org.js.rule.tuned", stderr=""
    ),
    "refused": SimpleNamespace(returncode=1, stdout="", stderr="synthetic refusal"),
    "no receipt": SimpleNamespace(returncode=0, stdout="done", stderr=""),
    "raised": subprocess.TimeoutExpired(["semgrep", "publish"], 180),
}


def _publish_in_private_temp(monkeypatch, tmp_path, outcome):
    """sp.publish with the real staging step under a private temp folder and a fake Semgrep process."""
    temp = tmp_path / "system-temp"
    temp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp))
    rule = tmp_path / "proof" / "js.rule.tuned.yaml"
    rule.parent.mkdir()
    rule.write_text("rules:\n  - id: js.rule.tuned\n    pattern: eval($X)\n", encoding="utf-8")
    staged = []

    def semgrep(args, cwd=None, token=None):
        directory = Path(args[-1])
        staged.append((directory.name[:19], sorted(p.name for p in directory.iterdir())))
        answer = PUBLISH_OUTCOMES[outcome]
        if isinstance(answer, BaseException):
            raise answer
        return answer

    monkeypatch.setattr(sp, "_semgrep", semgrep)
    try:
        result = sp.publish(str(rule), TOKEN)
    except (sp.SemgrepError, subprocess.TimeoutExpired) as error:
        result = error
    return result, staged, temp


@pytest.mark.parametrize("outcome", list(PUBLISH_OUTCOMES))
def test_given_a_publish_when_it_returns_or_raises_then_its_staging_directory_is_removed(
    monkeypatch, tmp_path, outcome
):
    # The staged rule can carry exclusions merged from the live rule and patterns taken from a Pro rule,
    # so nothing of it may stay in the temp folder, whether Semgrep publishes it, refuses it, gives no
    # receipt or the process fails.
    result, staged, temp = _publish_in_private_temp(monkeypatch, tmp_path, outcome)

    if outcome == "published":
        assert result == "org.js.rule.tuned"
    else:
        assert isinstance(result, (sp.SemgrepError, subprocess.TimeoutExpired))
    # The rule file is staged while semgrep publish runs.
    assert staged == [("threatlint-publish-", ["js.rule.tuned.yaml"])]
    assert list(temp.iterdir()) == []


@pytest.mark.parametrize("outcome", list(PUBLISH_OUTCOMES))
def test_given_a_staging_directory_that_cannot_be_removed_when_published_then_the_outcome_is_unchanged(
    monkeypatch, tmp_path, outcome
):
    real_rmtree = engine.shutil.rmtree

    def held_open(path, *args, **options):
        if not Path(path).name.startswith("threatlint-publish-"):
            return real_rmtree(path, *args, **options)
        # As when Semgrep still holds a handle on Windows: the directory stays.
        if options.get("ignore_errors"):
            return None
        raise PermissionError(13, "synthetic: the staging directory is in use", str(path))

    monkeypatch.setattr(engine.shutil, "rmtree", held_open)

    result, staged, temp = _publish_in_private_temp(monkeypatch, tmp_path, outcome)

    expected = {
        "published": "org.js.rule.tuned",
        "refused": "semgrep publish failed (exit status 1)",
        "no receipt": "semgrep publish did not report the rule path (exit status 0)",
        "raised": "Command '['semgrep', 'publish']' timed out after 180 seconds",
    }[outcome]
    assert (result if isinstance(result, str) else str(result)) == expected
    assert staged == [("threatlint-publish-", ["js.rule.tuned.yaml"])]
    assert [p.name.startswith("threatlint-publish-") for p in temp.iterdir()] == [True]


def _repair_setup(monkeypatch, failure):
    """A FALSE POSITIVE whose proof fails with `failure`; a repair returns a TRUE POSITIVE."""
    args = cli.build_parser().parse_args(
        [
            "run",
            "fp-review",
            "--provider",
            "codex",
            "--avit",
            AVIT,
            "--resolve-avits",
            "--yes",
            "--snow-instance",
            "https://test.service-now.com",
        ]
    )
    args.no_fix_pr = True
    item = {
        "fields": {"number": AVIT},
        "context": {"file_path": "src/flagged.js", "line": "2", "rule": "js.rule"},
    }
    monkeypatch.setattr(avit_resolve, "_session", lambda *_: ("https://test.service-now.com", "t"))
    monkeypatch.setattr(sn, "fetch_avits", lambda *_: ([item], [], []))
    monkeypatch.setattr(sn, "avits_markdown", lambda *_: "AVIT evidence")
    monkeypatch.setattr(sn, "finding_kind", lambda *_: "sast")
    monkeypatch.setattr(avit_headless, "_rule_base", lambda *_: "original rule")
    monkeypatch.setattr(
        avit_headless, "_checkout", lambda _item, _args, repo: repo.mkdir() or {"scm": "github"}
    )
    prompts = []

    def model(_provider, _system, prompt, *_rest):
        prompts.append(prompt)
        disposition = "FALSE POSITIVE" if len(prompts) == 1 else "TRUE POSITIVE"
        return (
            f"#### [FR-001] — Finding\n**Original finding**: {AVIT}; js.rule; Semgrep; "
            f"src/flagged.js:2\n**Disposition**: {disposition}\n**Confidence**: CONFIRMED\n"
            "**Evidence**: `src/flagged.js:2` passes caller input.\n"
            "**Verified Safe Behavior**: Synthetic.\n"
        )

    def prove(*_args):
        raise failure

    monkeypatch.setattr(avit_headless, "_run_review_model", model)
    monkeypatch.setattr(avit_headless, "_prove_tuned_rule", prove)
    monkeypatch.setattr(dast, "to_pdf", lambda _md, pdf: Path(pdf).write_bytes(b"%PDF-word"))
    monkeypatch.setattr(avit_resolve, "cmd_resolve", lambda _call: 0)
    return args, prompts


@pytest.mark.parametrize(("failure", "_category"), _validation_failures())
def test_given_a_repairable_proof_failure_when_repaired_then_the_prompt_carries_no_raw_output(
    monkeypatch, failure, _category
):
    message = engine._rule_validation_error(failure)
    args, prompts = _repair_setup(monkeypatch, sp.SemgrepError(message))

    avit_headless.run(args, "reviewer", "", "1.99")

    assert len(prompts) == 2
    expected = f"did not pass a required proof: {message}. Keep all true-positive shapes"
    assert expected in prompts[1]
    _assert_no_raw_output(prompts[1])


def test_given_a_non_repairable_proof_failure_when_reviewed_then_no_repair_prompt_is_sent(
    monkeypatch,
):
    failure = sp.SemgrepError(
        "Semgrep scan failed; no tuning coverage or engine fallback was assumed"
    )
    args, prompts = _repair_setup(monkeypatch, failure)

    avit_headless.run(args, "reviewer", "", "1.99")

    assert len(prompts) == 1


def _legacy_platform(monkeypatch, fail_on=None):
    """One SAST policy runs js.rule in block mode; the PUT whose path ends with fail_on fails."""
    puts = []

    def call(path, token, *, method="GET", body=None):
        if method == "PUT":
            puts.append((path.rsplit("/", 1)[-1], body["policyMode"]))
            if fail_on and path.endswith(f"/{fail_on}"):
                raise sp.SemgrepError("Semgrep returned HTTP 503 for a policy rule.", status=503)
            return {}
        if path.endswith("/deployments/1"):
            return {
                "policies": [
                    {"id": "5", "name": "Global Policy", "productType": "PRODUCT_TYPE_SAST"}
                ]
            }
        return {"rules": [{"path": "js.rule", "policyMode": "MODE_BLOCK"}]}

    monkeypatch.setattr(sp, "call", call)
    monkeypatch.setattr(sp, "existing_tuning", lambda *_a, **_k: [])
    monkeypatch.setattr(sp, "validate_tuned_rule", lambda *_args, **_kwargs: dict(VALIDATED))
    monkeypatch.setattr(sp, "publish", lambda *_args: "org.js.rule.tuned")
    return puts


@pytest.mark.parametrize(
    ("fail_on", "sent"),
    [
        ("org.js.rule.tuned", [("org.js.rule.tuned", "MODE_MONITOR")]),
        ("js.rule", [("org.js.rule.tuned", "MODE_MONITOR"), ("js.rule", "MODE_DISABLED")]),
    ],
)
def test_given_a_legacy_policy_write_fails_when_tuning_then_the_write_is_flagged_uncertain(
    monkeypatch, tmp_path, fail_on, sent
):
    puts = _legacy_platform(monkeypatch, fail_on)

    with pytest.raises(sp.SemgrepError, match="HTTP 503") as error:
        sp.tune_rule(
            REPORT, "sast", "js.rule", str(tmp_path / "a.js"), 10, TOKEN, {"id": 1}, out=_quiet()
        )

    assert error.value.tuning_write_uncertain is True
    # The tuned rule is enabled before the original is disabled, so coverage never drops.
    assert puts == sent


@pytest.mark.parametrize(("live_matches", "validates"), [([], False), ([10], True)])
def test_given_a_live_tuning_when_disabling_the_original_fails_then_the_write_is_uncertain(
    monkeypatch, tmp_path, live_matches, validates
):
    flagged = tmp_path / "a.js"
    flagged.write_text("eval(x)\n", encoding="utf-8")
    live = [{"policy": "Global", "tuned": "org.js.rule.tuned", "mode": "MODE_MONITOR"}]
    monkeypatch.setattr(sp, "existing_tuning", lambda *_a, **_k: live)
    monkeypatch.setattr(sp, "original_rule_yaml", lambda *_args: LIVE_YAML)
    monkeypatch.setattr(sp, "_matches", lambda *_a, **_k: list(live_matches))
    proofs = []
    monkeypatch.setattr(
        sp, "validate_tuned_rule", lambda *args, **_kwargs: proofs.append(args) or dict(VALIDATED)
    )
    monkeypatch.setattr(sp, "publish", lambda *_args: "org.js.rule.tuned")

    def disable(*_args, **_kwargs):
        raise sp.SemgrepError("Semgrep returned HTTP 500 for a policy rule.", status=500)

    monkeypatch.setattr(sp, "disable_originals", disable)

    with pytest.raises(sp.SemgrepError, match="HTTP 500") as error:
        sp.tune_rule(REPORT, "sast", "js.rule", str(flagged), 10, TOKEN, {"id": 1}, out=_quiet())

    assert error.value.tuning_write_uncertain is True
    assert bool(proofs) is validates


def test_given_strictly_positional_doubles_when_a_live_rule_is_extended_then_tuning_completes(
    monkeypatch, tmp_path
):
    # Test doubles across the suite accept only positional arguments for these three seams.
    flagged = tmp_path / "a.js"
    flagged.write_text("eval(x)\n", encoding="utf-8")
    live = [{"policy": "Global", "tuned": "org.js.rule.tuned", "mode": "MODE_MONITOR"}]
    seen = {"download": [], "proof": [], "options": [], "publish": []}
    monkeypatch.setattr(sp, "existing_tuning", lambda *_a, **_k: live)
    monkeypatch.setattr(sp, "_matches", lambda *_a, **_k: [10])
    monkeypatch.setattr(
        sp, "original_rule_yaml", lambda *args: seen["download"].append(args) or LIVE_YAML
    )
    monkeypatch.setattr(
        sp,
        "validate_tuned_rule",
        lambda *args, **kwargs: (
            seen["proof"].append(args) or seen["options"].append(kwargs) or dict(VALIDATED)
        ),
    )
    monkeypatch.setattr(
        sp, "publish", lambda *args: seen["publish"].append(args) or "org.js.rule.tuned"
    )
    monkeypatch.setattr(sp, "disable_originals", lambda *_args: [])

    changes = sp.tune_rule(
        REPORT, "sast", "js.rule", str(flagged), 10, TOKEN, {"id": 1}, out=_quiet()
    )

    assert changes == [
        {
            "policy": "Global",
            "tuned": "org.js.rule.tuned",
            "mode": "MODE_MONITOR",
            "original": "js.rule",
        }
    ]
    assert seen["download"] == [("org.js.rule.tuned", TOKEN)]
    proof = seen["proof"][0]
    assert len(proof) == 6
    assert proof[1:4] == ("js.rule", str(flagged), 10)
    assert proof[5] == TOKEN
    # Only the proof workspace is passed by keyword (as avit_tuning does); tune_rule owns it.
    assert list(seen["options"][0]) == ["work"]
    assert seen["publish"] == [("validated.yaml", TOKEN)]


def test_given_a_live_rule_check_when_scanned_then_cleanup_errors_are_ignored(
    monkeypatch, tmp_path
):
    flagged = tmp_path / "a.js"
    flagged.write_text("eval(x)\n", encoding="utf-8")
    real = tempfile.TemporaryDirectory
    created = []

    def temporary_directory(**options):
        directory = real(**options)
        created.append((options, Path(directory.name)))
        return directory

    monkeypatch.setattr(tempfile, "TemporaryDirectory", temporary_directory)
    scans = []
    monkeypatch.setattr(
        sp,
        "_matches",
        lambda config, target, line, exact=False: scans.append(
            (Path(config).read_text(encoding="utf-8"), line, exact)
        )
        or [],
    )

    assert sp.live_rule_matches(LIVE_YAML, str(flagged), 10) == []

    options, directory = created[0]
    # Semgrep can still hold handles on Windows; a failed cleanup must not fail the check.
    assert options["ignore_cleanup_errors"] is True
    assert scans == [(LIVE_YAML, 10, True)]
    assert not directory.exists()


@pytest.mark.parametrize(("name", "suffix"), [("nt", ".exe"), ("posix", "")])
def test_given_an_os_when_pro_binaries_are_located_then_the_name_carries_its_suffix(
    monkeypatch, tmp_path, name, suffix
):
    # The Windows layout sits under the entry's own folder and the POSIX one under its parent, so
    # "Lib" and "lib" never share a folder: on a case-insensitive file system (macOS, Windows) they
    # would be one directory, and the POSIX glob, which matches case-sensitively, would miss it.
    root = tmp_path / "venv"
    windows = root / "bin" / "Lib" / "site-packages" / "semgrep" / "bin"
    windows = windows / "semgrep-core-proprietary.exe"
    posix = root / "lib" / "python3.12" / "site-packages" / "semgrep" / "bin"
    posix = posix / "semgrep-core-proprietary"
    for binary in (windows, posix):
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_text("synthetic", encoding="utf-8")
    looked_up = []
    monkeypatch.setattr(engine, "os", OsView(name))
    monkeypatch.setattr(engine.shutil, "which", lambda program: looked_up.append(program))

    candidates = engine._pro_candidates(str(root / "bin" / "semgrep"))

    expected = "semgrep-core-proprietary" + suffix
    assert looked_up == [expected]
    assert {candidate.name for candidate in candidates} == {expected}
    found = windows if suffix else posix
    assert found.resolve() in {candidate.resolve() for candidate in candidates}


def test_given_an_aws_ca_bundle_when_engines_are_probed_then_only_run_bridges_it(monkeypatch):
    environment = {"AWS_CA_BUNDLE": "synthetic-ca"}
    monkeypatch.setattr(
        engine, "engine_status", lambda **_: {"cli_version": "1.2", "pro_ready": True}
    )
    monkeypatch.setattr(engine.shutil, "which", lambda _program: "/synthetic/semgrep")
    seen = []

    def execute(argv, **kwargs):
        seen.append((argv, kwargs["env"]))
        if "deployment" in argv:
            return SimpleNamespace(returncode=0, stdout='{"id": 1}', stderr="")
        return SimpleNamespace(returncode=0, stdout='{"results": [{"check_id": "x"}]}', stderr="")

    monkeypatch.setattr(engine.subprocess, "run", execute)
    monkeypatch.setattr(sp, "tool_env", lambda: dict(environment))

    status = engine.scanner_status(environment=lambda: dict(environment))
    sp._semgrep(["--validate"], token=TOKEN)

    assert status["engine"] == "pro"
    probes, (_command, run_env) = seen[:-1], seen[-1]
    assert [argv[1] for argv, _env in probes] == ["show", "scan"]
    # Unifying env building would change OSS/Pro selection behind TLS-inspecting proxies.
    assert all("REQUESTS_CA_BUNDLE" not in env for _argv, env in probes)
    assert run_env["REQUESTS_CA_BUNDLE"] == "synthetic-ca"


def test_given_an_aws_ca_bundle_when_the_engine_version_is_read_then_it_is_not_bridged(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(engine.shutil, "which", lambda _program: str(tmp_path / "bin" / "semgrep"))
    seen = []

    def execute(argv, **kwargs):
        seen.append(kwargs["env"])
        return subprocess.CompletedProcess(argv, 0, "1.2.3\n", "")

    monkeypatch.setattr(engine.subprocess, "run", execute)

    status = engine.engine_status(environment=lambda: {"AWS_CA_BUNDLE": "synthetic-ca"})

    assert status == {"cli_version": "1.2.3", "pro_ready": False}
    assert seen[0]["SEMGREP_SEND_METRICS"] == "off"
    assert "REQUESTS_CA_BUNDLE" not in seen[0]


def test_given_endless_rule_pages_when_policy_rules_are_read_then_reading_stops_at_twenty(
    monkeypatch,
):
    calls = []

    def call(path, token):
        calls.append(path)
        return {"rules": [{"path": f"rule-{len(calls)}"}], "cursor": "more"}

    monkeypatch.setattr(sp, "call", call)

    rules = sp._policy_rules("7", "8", TOKEN)

    # Unlike avit_semgrep's finding pagination, this stops silently instead of failing closed.
    assert len(calls) == 20
    assert [rule["path"] for rule in rules] == [f"rule-{n}" for n in range(1, 21)]
