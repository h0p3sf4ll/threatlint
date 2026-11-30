"""Feature: Python benchmark baselines that prove an optimization."""

import importlib.util
import subprocess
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


def test_given_a_caller_that_writes_no_bytecode_when_the_child_environment_is_built_then_it_has_a_private_cache(
    bench, tmp_path, monkeypatch
):
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    monkeypatch.setenv("PYTHONPYCACHEPREFIX", str(tmp_path / "shared-cache"))

    env = bench._environment(str(tmp_path / "home"))

    assert "PYTHONDONTWRITEBYTECODE" not in env
    assert Path(env["PYTHONPYCACHEPREFIX"]) == tmp_path / "home" / "pycache"
    assert env["THREATLINT_HOME"] == str(tmp_path / "home")


def _timings(bench, monkeypatch, stderr=lambda call: ""):
    """Replace _run with a fake whose first call takes 900 ms and later calls 10, 11, 12... ms."""
    calls = []

    def fake(command, home):
        calls.append(command)
        elapsed = 900.0 if len(calls) == 1 else 8.0 + len(calls)
        return elapsed, subprocess.CompletedProcess(command, 0, "", stderr(len(calls)))

    monkeypatch.setattr(bench, "_run", fake)
    return calls


def test_given_a_wall_clock_benchmark_when_it_runs_then_the_untimed_warm_up_is_not_a_sample(
    bench, monkeypatch, tmp_path
):
    calls = _timings(bench, monkeypatch)

    result = bench._wall("interpreter-start", ["-c", "pass"])(3, str(tmp_path))

    assert result["samples"] == [10, 11, 12]
    assert calls == [[sys.executable, "-c", "pass"]] * 4


def test_given_the_import_time_benchmark_when_it_runs_then_the_untimed_warm_up_is_not_a_sample(
    bench, monkeypatch, tmp_path
):
    def stderr(call):
        total = 900000 if call == 1 else 1000 * call
        return f"import time: {total} | {total} | threatlint.cli\n"

    calls = _timings(bench, monkeypatch, stderr)

    result = bench._import_time(2, str(tmp_path))

    assert result["samples"] == [2.0, 3.0]
    assert len(calls) == 3 and len({tuple(command) for command in calls}) == 1
