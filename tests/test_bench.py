"""Feature: Python benchmark baselines that prove an optimization."""

import importlib.util
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def bench():
    spec = importlib.util.spec_from_file_location("threatlint_bench", ROOT / "scripts" / "bench.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    yield module
    sys.modules.pop(spec.name, None)


def test_given_timing_samples_when_summarized_then_median_and_spread_are_reported(bench):
    assert bench.summarize("cli-help", "ms", [12, 10, 50, 11, 13], {"note": "x"}) == {
        "name": "cli-help",
        "unit": "ms",
        "samples": [12, 10, 50, 11, 13],
        "median": 12,
        "min": 10,
        "max": 50,
        "extra": {"note": "x"},
    }
    assert bench.summarize("pair", "ms", [4, 2])["median"] == 3
    with pytest.raises(ValueError, match="at least one sample"):
        bench.summarize("empty", "ms", [])


def test_given_a_baseline_when_a_later_run_is_slower_than_the_tolerance_then_the_regression_is_named(
    bench,
):
    baseline = {
        "schema": bench.SCHEMA,
        "results": [
            {"name": "a", "unit": "ms", "median": 100},
            {"name": "b", "unit": "ms", "median": 50},
            {"name": "gone", "unit": "ms", "median": 5},
        ],
    }
    current = {
        "schema": bench.SCHEMA,
        "results": [
            {"name": "a", "unit": "ms", "median": 124},
            {"name": "b", "unit": "ms", "median": 80},
            {"name": "new", "unit": "ms", "median": 1},
        ],
    }
    outcome = bench.compare(baseline, current, tolerance=0.25)
    assert outcome["regressions"] == [
        {"name": "b", "unit": "ms", "baseline": 50, "current": 80, "change": 0.6}
    ]
    assert [item["name"] for item in outcome["unchanged"]] == ["a"]
    assert outcome["missing"] == ["gone"]
    assert outcome["added"] == ["new"]


def test_given_a_faster_run_when_compared_then_the_improvement_is_reported_with_its_size(bench):
    baseline = {"schema": bench.SCHEMA, "results": [{"name": "help", "unit": "ms", "median": 1400}]}
    current = {"schema": bench.SCHEMA, "results": [{"name": "help", "unit": "ms", "median": 280}]}
    assert bench.compare(baseline, current)["improvements"] == [
        {"name": "help", "unit": "ms", "baseline": 1400, "current": 280, "change": -0.8}
    ]


@pytest.mark.parametrize(
    "broken", [{"schema": "other", "results": []}, {"schema": "threatlint.bench/v1"}, None]
)
def test_given_a_report_in_another_format_when_compared_then_it_is_refused(bench, broken):
    good = {"schema": bench.SCHEMA, "results": []}
    with pytest.raises(ValueError, match="not a Threatlint benchmark report"):
        bench.compare(broken, good)
    with pytest.raises(ValueError, match="not a Threatlint benchmark report"):
        bench.compare(good, broken)


def test_given_the_benchmark_table_then_every_entry_has_a_unique_name_a_unit_and_a_runner(bench):
    names = [entry.name for entry in bench.BENCHES]
    assert len(set(names)) == len(names)
    assert {"interpreter-start", "cli-help", "cli-import"} <= set(names)
    for entry in bench.BENCHES:
        assert entry.unit and entry.about and callable(entry.run)


def test_given_a_private_home_when_the_command_line_benchmarks_run_once_then_real_timings_are_recorded(
    bench, tmp_path
):
    results = bench.run_benches(
        only=["interpreter-start", "cli-help", "cli-import"], runs=1, home=str(tmp_path)
    )
    assert [item["name"] for item in results] == ["interpreter-start", "cli-help", "cli-import"]
    assert all(len(item["samples"]) == 1 and item["median"] > 0 for item in results)
    slowest = results[2]["extra"]["slowest"]
    assert slowest and all(
        name.startswith("threatlint") and cost >= 0 for name, cost in slowest.items()
    )


def test_given_an_unknown_benchmark_name_then_the_run_is_refused(bench, tmp_path):
    with pytest.raises(ValueError, match="Unknown benchmark: nope"):
        bench.run_benches(only=["nope"], runs=1, home=str(tmp_path))


def test_given_results_when_a_report_is_built_then_it_names_the_format_and_the_machine(bench):
    report = bench.report(
        [bench.summarize("a", "ms", [1])], datetime(2026, 11, 29, tzinfo=timezone.utc)
    )
    assert report["schema"] == bench.SCHEMA
    assert report["recordedAt"] == "2026-11-29T00:00:00+00:00"
    assert sorted(report["machine"]) == ["arch", "cpus", "platform", "python"]
    assert report["results"][0]["name"] == "a"
