"""Feature: every security scanner engine is a registered, frozen EngineSpec that fails closed.

Specifications for the engine registry in security_scanner.engines: its ids and order, that it
cannot be changed at run time, that an unknown or misspelled name is refused rather than routed to a
default engine, and the shared conformance every adapter must pass. No scanner is ever started.
"""

import dataclasses
import json

import pytest

from threatlint.security_scanner import engines
from threatlint.security_scanner.snapshot import ScannerError

IDS = ("semgrep", "trivy", "mobsf")
CATEGORIES = {"sast", "sca", "secrets", "iac"}
UNKNOWN_NAMES = ["bogus", "trivyy", "Semgrep", " trivy", "trivy ", "", "MOBSF", "mobsfscan"]


def test_given_the_registry_when_read_then_its_ids_are_fixed_ordered_and_unique():
    assert tuple(engines.ENGINES) == IDS
    assert engines.ENGINE_IDS == IDS
    assert [spec.id for spec in engines.ENGINES.values()] == list(IDS)


def test_given_the_registry_when_code_tries_to_change_it_then_it_is_refused():
    spec = engines.ENGINES["trivy"]
    with pytest.raises(TypeError):
        engines.ENGINES["extra"] = spec
    with pytest.raises(TypeError):
        del engines.ENGINES["trivy"]
    with pytest.raises(dataclasses.FrozenInstanceError):
        spec.executable = "semgrep"
    assert not hasattr(engines, "register")
    assert not hasattr(engines.ENGINES, "setdefault")


@pytest.mark.parametrize("name", IDS)
def test_given_a_registered_name_when_looked_up_then_its_own_spec_is_returned(name):
    assert engines.engine_spec(name) is engines.ENGINES[name]


@pytest.mark.parametrize("name", UNKNOWN_NAMES)
def test_given_an_unknown_name_when_looked_up_then_it_is_refused_not_defaulted(name):
    with pytest.raises(ScannerError) as raised:
        engines.engine_spec(name)
    assert str(raised.value) == "Unknown scanner engine"


@pytest.mark.parametrize("name", IDS)
def test_given_each_spec_when_checked_then_its_categories_are_a_known_non_empty_tuple(name):
    spec = engines.ENGINES[name]
    assert isinstance(spec.categories, tuple) and spec.categories
    assert set(spec.categories) <= CATEGORIES
    assert spec.executable and isinstance(spec.install_hint, str)


@pytest.mark.parametrize("name", IDS)
def test_given_each_spec_when_provenance_is_read_then_its_own_rule_pack_and_version_key_apply(
    name,
):
    spec = engines.ENGINES[name]
    output = json.dumps({spec.version_key: "1.2.3", "other": "4.5.6", "token": "never-display"})
    provenance = engines.engine_provenance(name, output)
    assert provenance["engineVersion"] == "1.2.3"
    assert provenance["rulePack"] == {
        "source": spec.rule_pack,
        "revision": "unrecorded",
        "pinned": False,
    }
    assert ("databases" in provenance) is bool(spec.databases)
    assert "never-display" not in json.dumps(provenance)
