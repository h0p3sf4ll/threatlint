"""Feature: report redaction removes Secrets-finding credentials from XML, headers, config and short passwords.

web/tests/fixtures/checkout-redaction-cases.json holds the cases; web/tests/checkout-redaction-cases.test.cjs runs
the same cases through the Workbench's redactSecrets, so the headless runner and the Workbench redact identically.
Every credential in it is synthetic and assembled from parts here, so no credential-shaped literal is stored.
"""

from __future__ import annotations

import base64
import json
import re
from pathlib import Path

import pytest

from threatlint import avit_evidence, avit_pr
from threatlint.avit_redaction import credential_values, redact_secrets

ROOT = Path(__file__).resolve().parents[1]
CASES = json.loads(
    (ROOT / "web" / "tests" / "fixtures" / "checkout-redaction-cases.json").read_text(
        encoding="utf-8"
    )
)
VALUES = {name: "".join(parts) for name, parts in CASES["parts"].items()}


def fill(text: str) -> str:
    return re.sub(r"\{\{([A-Z_]+)\}\}", lambda match: VALUES[match[1]], text)


def checkout(tmp_path: Path, case: dict) -> Path:
    for name, lines in case["files"].items():
        file = tmp_path / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(fill("\n".join(lines)) + "\n", encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize("case", CASES["cases"], ids=[case["name"] for case in CASES["cases"]])
def test_given_a_shared_case_when_the_report_is_redacted_then_each_credential_is_masked_and_the_rest_kept(
    tmp_path, case
):
    repo = checkout(tmp_path, case)
    redacted = [fill(value) for value in case["redacted"]]
    kept = [fill(value) for value in case["kept"]]
    report = "\n".join(redacted + kept)
    assert redact_secrets(report, repo, case["flagged"], fill(case["evidence"])) == (
        "\n".join(["[REDACTED]"] * len(redacted) + kept),
        len(redacted),
    )


@pytest.mark.parametrize("case", CASES["cases"], ids=[case["name"] for case in CASES["cases"]])
def test_given_a_shared_case_when_values_are_collected_then_each_file_yields_exactly_the_listed_ones(
    case,
):
    for name, expected in case["found"].items():
        source = fill("\n".join(case["files"][name])) + "\n"
        assert credential_values(source, Path(name).suffix.lower()) == {
            fill(value) for value in expected
        }, name


# Each line is long enough that a pattern which backtracks over it does not finish.
@pytest.mark.parametrize(
    ("suffix", "line"),
    [
        (".txt", " " * 1_000_000 + "!"),
        (".xml", "<a " + "b" * 1_000_000 + ">"),
        (".txt", "eyJaaaaaaaa-" * 80_000),
        (".js", "token=aa " * 110_000),
    ],
    ids=["spaces", "attribute name", "JWT prefix", "values outside a string"],
)
def test_given_a_long_hostile_line_when_values_are_collected_then_the_credential_after_it_is_found(
    suffix, line
):
    secret = VALUES["EVIDENCE_SECRET"]
    assert credential_values(f'{line}\npassword: "{secret}"', suffix) == {secret}


@pytest.mark.parametrize("piece", ["eyJaaaaaaaa-", "token", 'key="token"'])
def test_given_a_long_hostile_line_when_secrets_are_masked_then_the_credential_after_it_is_hidden(
    piece,
):
    line = piece * (1_000_000 // len(piece))
    masked = avit_pr.mask_secrets(f'{line}\npassword: "{VALUES["CLIENT_SECRET"]}"')
    assert masked == f"{line}\n[REDACTED]"


LONG = ".client" * 200


@pytest.mark.parametrize(
    ("text", "masked"),
    [
        (f'call(db.token{LONG}="{{{{CLIENT_SECRET}}}}")', "call(db.[REDACTED])"),
        (
            f'<entry key="password" comment="{LONG}">{{{{CLIENT_SECRET}}}}</entry>',
            f'<entry key="password" comment="{LONG}">[REDACTED]</entry>',
        ),
        ('-----BEGIN PRIVATE KEY-----token="{{CLIENT_SECRET}}"', "[REDACTED][REDACTED]"),
        (
            '<a token="{{CLIENT_SECRET}}" name="token">{{CLIENT_SECRET}}</a>',
            '<a [REDACTED] name="token">[REDACTED]</a>',
        ),
    ],
    ids=["long name", "long tag", "name after a key header", "attribute and text"],
)
def test_given_a_name_or_tag_of_any_length_when_secrets_are_masked_then_only_the_credential_is_hidden(
    text, masked
):
    assert avit_pr._has_secret(fill(text))
    assert avit_pr.mask_secrets(fill(text)) == masked


def test_given_a_long_name_when_the_follow_up_evidence_is_redacted_then_a_short_value_is_hidden():
    assert avit_evidence._redact(f"db.token{LONG}: hunter2") == f"db.token{LONG}: [REDACTED]"


def test_given_the_fixture_values_when_built_then_each_is_visibly_synthetic():
    # A real credential must never be pasted into the shared fixture.
    for name, value in VALUES.items():
        readable = value
        if value.startswith("eyJ"):
            payload = value.split(".")[1]
            readable = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)).decode()
        assert "fake" in readable.lower(), name
    assert len(VALUES["OKTA_TOKEN"]) == 42 and VALUES["OKTA_TOKEN"].startswith("00")


def test_given_okta_xml_when_the_follow_up_prompt_quotes_it_then_no_credential_remains():
    case = CASES["cases"][0]
    lines = fill("\n".join(case["files"]["perf/okta-login.jmx"])).splitlines()
    evidence = avit_evidence._EvidenceReview(
        ["Confirm the exposure"],
        True,
        {"perf/okta-login.jmx": lines},
        [("perf/okta-login.jmx", 8, 8)],
    )
    prompt = avit_evidence._refinement_prompt(
        "AVIT0000001", "main", "0" * 40, "prior report", evidence, evidence.issues, secrets=True
    )
    for value in case["found"]["perf/okta-login.jmx"]:
        assert fill(value) not in prompt, value
    assert '<stringProp name="Header.name">Authorization</stringProp>' in prompt
    assert "Bearer [REDACTED]" in prompt
    assert avit_pr.SECRETS_REMEDIATION in prompt
    assert "unified diff" not in prompt and "before/after code blocks" not in prompt


def test_given_the_workbench_guidance_when_compared_then_it_carries_the_secrets_texts_word_for_word():
    policy = (ROOT / "web" / "lib" / "avit-review-policy.cjs").read_text(encoding="utf-8")
    for name in ("SECRETS_EVIDENCE", "SECRETS_REMEDIATION"):
        declaration = re.search(rf"const {name} =\n(.*?);\n", policy, re.S)
        assert declaration, name
        literals = re.findall(r"'((?:[^'\\]|\\.)*)'|\"((?:[^\"\\]|\\.)*)\"", declaration[1])
        assert "".join(single or double for single, double in literals) == getattr(avit_pr, name)


@pytest.mark.parametrize(
    "text",
    [
        "Authorization: Bearer " + "".join(["Fake", "BearerToken", "0123456789"]),
        "SSWS " + "".join(["00", "fake_okta_token_for_threatlint_tests_000"]),
        '<stringProp name="password">' + "".join(["Fake-", "pw1"]) + "</stringProp>",
        "<con:password>" + "".join(["Fake-", "pw1x"]) + "</con:password>",
        ".".join(["eyJhbGciOiJub25lIn0", "eyJzdWIiOiJmYWtlIn0", "ZmFrZS1zaWduYXR1cmU"]),
    ],
)
def test_given_a_credential_shape_when_a_patch_or_title_is_checked_then_it_is_refused_and_masked(
    text,
):
    assert avit_pr._has_secret(text)
    assert avit_pr._summary(text) == "Remediate the reviewed security finding"
    assert "[REDACTED]" in avit_pr.mask_secrets(text)


@pytest.mark.parametrize(
    "text",
    [
        'headers["Authorization"] = "Bearer " + token',
        '<stringProp name="password">${password}</stringProp>',
        "Bearer authentication is required",
        "00 items remain",
    ],
)
def test_given_a_reference_or_prose_when_checked_then_it_is_not_a_credential(text):
    assert not avit_pr._has_secret(text)
