"""Feature: Parameter Store references are validated the same way in the CLI and the Workbench.

This test reads no JavaScript file, only the shared corpus (CORPUS below). The JavaScript side, the
reference rules in web/lib/parameter-store.cjs (re-exported by web/lib/servicenow.cjs and used by
web/lib/secret-source.cjs), is checked against the same corpus in
web/tests/servicenow-trackers-invariants.test.cjs.
"""

import json
from pathlib import Path

import pytest

from threatlint import parameter_store

CORPUS = json.loads(
    (
        Path(__file__).resolve().parents[1]
        / "web"
        / "tests"
        / "fixtures"
        / "js-servicenow-trackers"
        / "aws-reference-corpus.json"
    ).read_text(encoding="utf-8")
)


def _accepted(check, *args):
    try:
        check(*args)
    except parameter_store.ParameterStoreError:
        return False
    return True


@pytest.mark.parametrize(
    ("name", "accepted"),
    [(name, True) for name in CORPUS["names"]["accept"]]
    + [(name, False) for name in CORPUS["names"]["reject"]],
)
def test_given_a_corpus_name_when_the_cli_validates_it_then_it_matches_the_workbench(
    name, accepted
):
    assert _accepted(parameter_store.validate_reference, name, None, "us-west-2") is accepted


@pytest.mark.parametrize(
    ("profile", "accepted"),
    [(profile, True) for profile in CORPUS["profiles"]["accept"]]
    + [(profile, False) for profile in CORPUS["profiles"]["reject"]],
)
def test_given_a_corpus_profile_when_the_cli_validates_it_then_it_matches_the_workbench(
    profile, accepted
):
    assert _accepted(parameter_store.validate_profile, profile) is accepted


@pytest.mark.parametrize(
    ("region", "accepted"),
    [(region, True) for region in CORPUS["regions"]["accept"]]
    + [(region, False) for region in CORPUS["regions"]["reject"]],
)
def test_given_a_corpus_region_when_the_cli_validates_it_then_it_matches_the_workbench(
    region, accepted
):
    assert _accepted(parameter_store.validate_region, region) is accepted


@pytest.mark.parametrize("profile", CORPUS["nonAscii"]["profiles"])
def test_given_a_non_ascii_profile_when_the_cli_validates_it_then_it_is_refused(profile):
    assert _accepted(parameter_store.validate_profile, profile) is False


@pytest.mark.parametrize("region", CORPUS["nonAscii"]["regions"])
def test_given_a_non_ascii_digit_region_when_the_cli_validates_it_then_it_is_refused(region):
    assert _accepted(parameter_store.validate_region, region) is False


@pytest.mark.parametrize("name", CORPUS["nonAscii"]["names"])
def test_given_a_non_ascii_digit_arn_when_the_cli_validates_it_then_it_is_refused(name):
    assert _accepted(parameter_store.validate_reference, name, None, "us-west-2") is False
