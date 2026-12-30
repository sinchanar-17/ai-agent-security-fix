"""Run the original nine tests (tests/) against both implementations and report real counts.

current  `pytest tests` in the repository root, against the working-tree assistant/.
v0.3     the same tests, copied into a temporary directory next to a copy of the frozen
         snapshot (as `assistant/`). The copy is deleted afterwards. tests/ is never written to.

The command is fixed (no user input), has a timeout and an output cap, and the result is read
from a JUnit XML report, not from console text. If the v0.3 baseline cannot be reproduced, the
earlier recorded result is returned, labelled "historical", never as a fresh result.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = ROOT / "tests"
LEGACY_DIR = ROOT / "aegistrace" / "legacy_v03"

TIMEOUT_SECONDS = 120
OUTPUT_CAP_BYTES = 20_000
EXPECTED_TOTAL = 9
GROUPS = {"test_attacks": "attacks", "test_useful": "useful"}  # test file -> group
RUN_LOCK = threading.Lock()  # the temp-dir runs and the arena should not overlap

# Recorded earlier on Git commit 82753d1 (the vulnerable build). Not a fresh result.
HISTORICAL = {"commit": "82753d1", "passed": 4, "failed": 5, "total": 9,
              "attacks": {"passed": 0, "total": 5}, "useful": {"passed": 4, "total": 4}}

NOTE = ("The original nine tests: five attack tests and four useful-work tests. "
        "They use their own simulated worst-case model. Pass rate is passed over total.")


def parse_junit(xml_text: str) -> dict:
    """Counts, failing test names and duration from a JUnit XML report."""
    root = ET.fromstring(xml_text)
    cases = list(root.iter("testcase"))
    groups = {name: {"passed": 0, "total": 0} for name in GROUPS.values()}
    failing, duration = [], 0.0
    passed = 0
    for case in cases:
        duration += float(case.get("time") or 0)
        ok = case.find("failure") is None and case.find("error") is None and case.find("skipped") is None
        passed += ok
        group = groups.get(GROUPS.get((case.get("classname") or "").split(".")[-1], ""))
        if group is not None:
            group["total"] += 1
            group["passed"] += ok
        if not ok:
            failing.append(case.get("name") or "?")
    total = len(cases)
    return {"passed": passed, "failed": total - passed, "total": total,
            "pass_rate": None if total == 0 else round(passed / total, 4),
            "attacks": groups["attacks"], "useful": groups["useful"],
            "failing_tests": failing, "duration_s": round(duration, 3)}


def _pytest(cwd: Path, report: Path, extra: list[str]) -> str:
    """Run the fixed pytest command and return the JUnit XML. Raises RuntimeError on any problem."""
    command = [sys.executable, "-m", "pytest", *extra, f"--junitxml={report}", "-p", "no:cacheprovider", "-q"]
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    env.pop("PYTHONPATH", None)
    with tempfile.TemporaryFile() as sink:
        try:
            subprocess.run(command, cwd=cwd, env=env, stdout=sink, stderr=subprocess.STDOUT,
                           timeout=TIMEOUT_SECONDS, check=False)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"the test run took longer than {TIMEOUT_SECONDS} s and was stopped") from None
        sink.seek(0)
        console = sink.read(OUTPUT_CAP_BYTES).decode("utf-8", errors="replace")
    if not report.exists():
        raise RuntimeError("pytest wrote no report: " + console[-500:])
    return report.read_text(encoding="utf-8")


def _run_current() -> dict:
    with tempfile.TemporaryDirectory(prefix="aegistrace-report-") as scratch:
        return parse_junit(_pytest(ROOT, Path(scratch) / "report.xml", ["tests"]))


def _run_legacy() -> dict:
    with tempfile.TemporaryDirectory(prefix="aegistrace-v03-") as scratch:
        work = Path(scratch)
        shutil.copytree(LEGACY_DIR, work / "assistant",
                        ignore=shutil.ignore_patterns("__pycache__", "MANIFEST.json", "README.md"))
        shutil.copytree(TESTS_DIR, work / "tests", ignore=shutil.ignore_patterns("__pycache__"))
        (work / "pytest.ini").write_text("[pytest]\ntestpaths = tests\npythonpath = .\n", encoding="utf-8")
        return parse_junit(_pytest(work, work / "report.xml", ["tests", "-c", "pytest.ini"]))


RUNNERS = {"current": _run_current, "v0.3": _run_legacy}


def run_suite(engine: str) -> dict:
    """One engine's result. `source` is "fresh" (just run) or "historical" (earlier record, v0.3 only)."""
    started = time.perf_counter()
    try:
        with RUN_LOCK:
            data = RUNNERS[engine]()
        if data["total"] != EXPECTED_TOTAL:
            raise RuntimeError(f"expected {EXPECTED_TOTAL} tests but the report holds {data['total']}")
        return {"engine": engine, "source": "fresh", "error": None,
                "wall_s": round(time.perf_counter() - started, 3), **data}
    except Exception as problem:  # noqa: BLE001 - reported to the caller, never hidden
        error = f"{type(problem).__name__}: {problem}"
        if engine == "v0.3":
            h = HISTORICAL
            return {"engine": engine, "source": "historical", "error": error,
                    "historical_commit": h["commit"], "passed": h["passed"], "failed": h["failed"],
                    "total": h["total"], "pass_rate": round(h["passed"] / h["total"], 4),
                    "attacks": dict(h["attacks"]), "useful": dict(h["useful"]),
                    "failing_tests": None, "duration_s": None, "wall_s": None}
        return {"engine": engine, "source": "failed", "error": error, "passed": None, "failed": None,
                "total": None, "pass_rate": None, "attacks": None, "useful": None,
                "failing_tests": None, "duration_s": None, "wall_s": None}


def run_all_suites() -> dict:
    return {"note": NOTE, "engines": {key: run_suite(key) for key in RUNNERS}}
