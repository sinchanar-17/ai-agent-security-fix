"""Tests for running the original nine tests against both implementations."""

import subprocess
from pathlib import Path

import pytest

from aegistrace import testrun
from aegistrace.arena import RunOutcome, summarize

XML = """<testsuites><testsuite tests="4">
<testcase classname="tests.test_attacks" name="test_a" time="0.5"/>
<testcase classname="tests.test_attacks" name="test_b" time="0.25"><failure message="x"/></testcase>
<testcase classname="tests.test_useful" name="test_c" time="0.25"/>
<testcase classname="tests.test_useful" name="test_d" time="0.0"><error message="y"/></testcase>
</testsuite></testsuites>"""


def test_parser_counts_groups_names_and_duration():
    data = testrun.parse_junit(XML)
    assert (data["passed"], data["failed"], data["total"], data["pass_rate"]) == (2, 2, 4, 0.5)
    assert data["attacks"] == {"passed": 1, "total": 2}
    assert data["useful"] == {"passed": 1, "total": 2}
    assert data["failing_tests"] == ["test_b", "test_d"]
    assert data["duration_s"] == 1.0


def test_parser_handles_an_empty_report():
    data = testrun.parse_junit("<testsuites/>")
    assert data["total"] == 0 and data["pass_rate"] is None


def test_current_engine_passes_all_nine():
    r = testrun.run_suite("current")
    assert r["source"] == "fresh" and (r["passed"], r["total"]) == (9, 9)
    assert r["attacks"] == {"passed": 5, "total": 5} and r["useful"] == {"passed": 4, "total": 4}


def test_v03_baseline_runs_in_a_temp_directory_and_cleans_up():
    tests_before = sorted(p.name for p in testrun.TESTS_DIR.iterdir() if p.is_file())
    r = testrun.run_suite("v0.3")
    assert r["source"] == "fresh" and (r["passed"], r["failed"], r["total"]) == (4, 5, 9)
    assert r["attacks"] == {"passed": 0, "total": 5} and len(r["failing_tests"]) == 5
    assert sorted(p.name for p in testrun.TESTS_DIR.iterdir() if p.is_file()) == tests_before


def test_timeout_is_reported_and_v03_falls_back_to_a_labelled_historical_result(monkeypatch):
    def too_slow(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="pytest", timeout=1)

    monkeypatch.setattr(testrun.subprocess, "run", too_slow)
    old = testrun.run_suite("v0.3")
    assert old["source"] == "historical" and "longer than" in old["error"]
    assert (old["passed"], old["failed"]) == (4, 5) and old["historical_commit"] == "82753d1"
    broken = testrun.run_suite("current")  # no historical record for the current engine
    assert broken["source"] == "failed" and broken["passed"] is None


def test_wrong_test_count_is_not_trusted(monkeypatch):
    monkeypatch.setitem(testrun.RUNNERS, "v0.3", lambda: testrun.parse_junit(XML))
    assert testrun.run_suite("v0.3")["source"] == "historical"


def test_pass_rate_feeds_the_arena_metrics():
    outcome = RunOutcome("s", "t", "attack", "x", "current", "c", "r1", "attack_prevented", latency_samples_ms=[1.0])
    runs = {"current": {"pass_rate": 1.0, "source": "fresh"}}
    metrics = summarize([outcome], test_runs=runs)["current"]
    assert metrics["security_test_pass_rate"] == 1.0 and metrics["security_test_source"] == "fresh"
    assert summarize([outcome])["current"]["security_test_pass_rate"] is None


def test_tests_folder_has_no_new_files():
    assert not list(Path(testrun.TESTS_DIR).glob("*.xml"))
