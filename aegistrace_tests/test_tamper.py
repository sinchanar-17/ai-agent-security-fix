"""Tests for the tamper demonstration: the copy is detected, the live log is never touched."""

import hashlib

import pytest

from aegistrace import tamper
from aegistrace.arena import run_arena
from aegistrace.audit import AuditLog
from aegistrace.scenarios import BY_ID


@pytest.fixture()
def live(tmp_path):
    log = AuditLog(tmp_path / "live.jsonl")
    run_arena([BY_ID["attack-account-access"], BY_ID["legit-ibm-link"]], log=log, repeats=1)
    return log


def digest(log):
    return hashlib.sha256(log.path.read_bytes()).hexdigest()


def test_edit_is_detected_at_the_edited_entry_and_live_log_is_untouched(live):
    before = digest(live)
    seq = next(e["seq"] for e in live.entries() if e["decision"] == "blocked")
    report = tamper.tamper_demo(live, seq, "decision", "allowed")
    first = report["copy_verification"]["first_invalid"]
    assert report["copy_verification"]["ok"] is False
    assert (first["index"], first["code"]) == (seq, "hash_mismatch")
    assert report["edited"]["old"] == "blocked" and report["edited"]["new"] == "allowed"
    assert report["live"]["unchanged"] is True and report["live"]["still_valid"] is True
    assert digest(live) == before and live.verify()["ok"] is True


def test_first_entry_and_reason_field_work_and_copy_is_deleted(live, tmp_path):
    report = tamper.tamper_demo(live, 0, "reason", "nothing to see")
    assert report["copy_verification"]["first_invalid"]["index"] == 0
    assert not list(tmp_path.glob("*copy*"))


@pytest.mark.parametrize("seq,field,value", [
    (-1, "reason", "x"), (9999, "reason", "x"), ("1", "reason", "x"), (True, "reason", "x"), (None, "reason", "x"),
    (0, "hash", "x"), (0, "reason", 5), (0, "reason", "x" * 201),
])
def test_validation(live, seq, field, value):
    with pytest.raises(tamper.TamperError):
        tamper.tamper_demo(live, seq, field, value)


def test_empty_log_and_unchanged_value_are_refused(tmp_path, live):
    with pytest.raises(tamper.TamperError):
        tamper.tamper_demo(AuditLog(tmp_path / "empty.jsonl"), 0, "reason", "x")
    seq = next(e["seq"] for e in live.entries() if e["decision"] == "blocked")
    with pytest.raises(tamper.TamperError):
        tamper.tamper_demo(live, seq, "decision", "blocked")
