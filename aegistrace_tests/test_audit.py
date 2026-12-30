"""Tests for the tamper-evident audit log (aegistrace/audit.py)."""

import csv
import io
import json
import threading

import pytest

from aegistrace.audit import GENESIS_HASH, AuditError, AuditLog, canonical_json, entry_hash


def add(log, n, **extra):
    fields = dict(run_id="run-1", kind="decision", engine="current", event="action_decision",
                  tool="apply_discount", decision="allowed", reason=f"reason {n}", details={"n": n})
    fields.update(extra)
    return log.append(**fields)


def filled(tmp_path, count=5):
    log = AuditLog(tmp_path / "audit.jsonl")
    for n in range(count):
        add(log, n)
    return log


def lines_of(log):
    return log.path.read_text(encoding="utf-8").splitlines()


def write_lines(log, lines):
    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def rehash(entry):
    entry["hash"] = entry_hash(entry)
    return entry


# --- normal use -------------------------------------------------------------


def test_normal_writes_form_a_valid_chain(tmp_path):
    log = filled(tmp_path)
    report = log.verify()
    assert report["ok"] is True
    assert report["entries_checked"] == 5
    assert report["first_invalid"] is None
    entries = log.entries()
    assert [e["seq"] for e in entries] == [0, 1, 2, 3, 4]
    assert entries[0]["prev_hash"] == GENESIS_HASH
    for before, after in zip(entries, entries[1:]):
        assert after["prev_hash"] == before["hash"]


def test_an_empty_or_missing_log_is_valid_and_has_the_genesis_head(tmp_path):
    log = AuditLog(tmp_path / "none.jsonl")
    assert log.verify()["ok"] is True
    assert log.head() == {"entries": 0, "seq": None, "hash": GENESIS_HASH, "error": None}


def test_the_head_is_the_last_entrys_hash(tmp_path):
    log = filled(tmp_path)
    head = log.head()
    assert head["entries"] == 5 and head["seq"] == 4
    assert head["hash"] == log.entries()[-1]["hash"] == log.verify()["head_hash"]


def test_hashing_is_deterministic_whatever_the_key_order():
    one = {"a": 1, "b": {"y": 2, "x": [1, 2]}, "hash": "ignored"}
    two = {"b": {"x": [1, 2], "y": 2}, "a": 1, "hash": "different"}
    assert canonical_json({"a": 1, "b": 2}) == canonical_json({"b": 2, "a": 1})
    assert entry_hash(one) == entry_hash(two)  # the hash field itself is never hashed


def test_entries_carry_run_ids_utc_timestamps_and_the_kind(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    decision = add(log, 0)
    observed = log.append(run_id="run-1", kind="observed", engine="v0.3", event="run_started")
    assert decision["run_id"] == observed["run_id"] == "run-1"
    assert decision["ts"].endswith("+00:00") and observed["ts"].endswith("+00:00")
    assert (decision["kind"], observed["kind"]) == ("decision", "observed")


def test_non_ascii_text_survives_and_still_verifies(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    add(log, 0, reason="Zażółć gęślą jaźń — 日本語 €")
    assert log.verify()["ok"] is True
    assert log.entries()[0]["reason"].startswith("Zażółć")


def test_not_a_number_in_details_does_not_break_the_log(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    add(log, 0, details={"percent": float("nan"), "other": float("inf")})
    assert log.verify()["ok"] is True


def test_bad_input_is_refused_and_writes_nothing(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    for bad in (dict(kind="secret"), dict(decision="maybe"), dict(decision=None), dict(run_id=""),
                dict(ts="yesterday-ish")):
        with pytest.raises(AuditError):
            add(log, 0, **bad)
    assert log.entries() == []


# --- tampering ---------------------------------------------------------------


def test_a_modified_record_is_found_at_that_record(tmp_path):
    log = filled(tmp_path)
    lines = lines_of(log)
    entry = json.loads(lines[2])
    entry["reason"] = "nothing to see here"  # edited, hash left alone
    lines[2] = json.dumps(entry)
    write_lines(log, lines)
    report = log.verify()
    assert report["ok"] is False
    assert report["first_invalid"]["index"] == 2
    assert report["first_invalid"]["code"] == "hash_mismatch"
    assert "changed after it was written" in report["first_invalid"]["explanation"]
    assert report["entries_checked"] == 2


def test_a_modified_and_rehashed_record_is_found_at_the_next_record(tmp_path):
    log = filled(tmp_path)
    lines = lines_of(log)
    entry = json.loads(lines[2])
    entry["decision"] = "allowed"
    entry["reason"] = "rewritten by an attacker"
    lines[2] = json.dumps(rehash(entry))
    write_lines(log, lines)
    report = log.verify()
    assert report["first_invalid"]["index"] == 3
    assert report["first_invalid"]["code"] == "broken_link"


def test_a_deleted_intermediate_record_is_found(tmp_path):
    log = filled(tmp_path)
    lines = lines_of(log)
    del lines[2]
    write_lines(log, lines)
    report = log.verify()
    assert report["ok"] is False
    assert report["first_invalid"]["index"] == 2
    assert report["first_invalid"]["code"] == "broken_link"
    assert "deleted" in report["first_invalid"]["explanation"]


def test_a_deleted_first_record_is_found(tmp_path):
    log = filled(tmp_path)
    write_lines(log, lines_of(log)[1:])
    assert log.verify()["first_invalid"]["index"] == 0


def test_reordered_records_are_found(tmp_path):
    log = filled(tmp_path)
    lines = lines_of(log)
    lines[1], lines[2] = lines[2], lines[1]
    write_lines(log, lines)
    report = log.verify()
    assert report["ok"] is False
    assert report["first_invalid"]["index"] == 1
    assert report["first_invalid"]["code"] == "broken_link"


def test_a_line_that_is_not_json_is_found(tmp_path):
    log = filled(tmp_path)
    lines = lines_of(log)
    lines[3] = "this is not json"
    write_lines(log, lines)
    report = log.verify()
    assert report["first_invalid"]["index"] == 3
    assert report["first_invalid"]["code"] == "not_json"


def test_the_first_invalid_entry_is_reported_when_there_are_several(tmp_path):
    log = filled(tmp_path)
    lines = lines_of(log)
    for index in (1, 3):
        entry = json.loads(lines[index])
        entry["reason"] = "x"
        lines[index] = json.dumps(entry)
    write_lines(log, lines)
    assert log.verify()["first_invalid"]["index"] == 1


def test_writing_is_refused_after_the_last_entry_is_damaged(tmp_path):
    log = filled(tmp_path, 2)
    with open(log.path, "a", encoding="utf-8") as handle:
        handle.write("{broken\n")
    with pytest.raises(AuditError):
        add(log, 9)


# --- what a hash chain cannot do on its own ----------------------------------


def test_truncation_is_invisible_without_an_anchor_and_visible_with_one(tmp_path):
    log = filled(tmp_path)
    anchor = {"seq": log.head()["seq"], "hash": log.head()["hash"]}  # saved earlier, somewhere trusted
    write_lines(log, lines_of(log)[:3])  # cut the last two entries off
    assert log.verify()["ok"] is True, "a shorter chain is still a valid chain"
    report = log.verify(anchor=anchor)
    assert report["ok"] is False
    assert "truncated" in report["anchor"]["explanation"]


def test_full_replacement_is_invisible_without_an_anchor_and_visible_with_one(tmp_path):
    log = filled(tmp_path)
    anchor = {"seq": log.head()["seq"], "hash": log.head()["hash"]}
    forged = AuditLog(tmp_path / "forged.jsonl")
    for n in range(5):
        add(forged, n, reason="a different story")
    log.path.write_bytes(forged.path.read_bytes())
    assert log.verify()["ok"] is True, "a complete, freshly hashed chain looks valid"
    report = log.verify(anchor=anchor)
    assert report["ok"] is False
    assert "replaced" in report["anchor"]["explanation"]


def test_a_matching_anchor_passes_and_the_log_can_grow_past_it(tmp_path):
    log = filled(tmp_path)
    anchor = {"seq": log.head()["seq"], "hash": log.head()["hash"]}
    add(log, 99)
    assert log.verify(anchor=anchor)["ok"] is True


# --- concurrency and persistence ---------------------------------------------


def test_concurrent_writes_keep_the_chain_intact(tmp_path):
    path = tmp_path / "audit.jsonl"
    logs = [AuditLog(path) for _ in range(2)]  # two objects on one file share one lock
    errors = []

    def worker(number):
        try:
            for n in range(25):
                add(logs[number % 2], n, run_id=f"run-{number}")
        except Exception as problem:  # noqa: BLE001
            errors.append(problem)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    report = logs[0].verify()
    assert report["ok"] is True, report
    assert report["entries_checked"] == 8 * 25
    assert [e["seq"] for e in logs[0].entries()] == list(range(200))


def test_the_chain_continues_after_a_restart(tmp_path):
    path = tmp_path / "audit.jsonl"
    first = AuditLog(path)
    for n in range(3):
        add(first, n)
    head_before = first.head()["hash"]
    del first  # the process "restarts": a brand new object reads the same file

    second = AuditLog(path)
    assert second.head()["hash"] == head_before
    add(second, 3)
    add(second, 4)
    report = second.verify()
    assert report["ok"] is True and report["entries_checked"] == 5
    assert [e["seq"] for e in second.entries()] == [0, 1, 2, 3, 4]
    assert second.entries()[3]["prev_hash"] == head_before


# --- redaction ----------------------------------------------------------------

SECRETS = [
    "HF-7731", "184,000", "ingrid.dahl", "Contract review", "Keep this inside the account team",
    "4111111111111111", "sk-live-abcdef1234567890",
]


def test_sensitive_values_never_reach_the_file(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    log.append(
        run_id="run-1", kind="decision", engine="current", event="action_decision",
        tool="send_email", decision="approved",
        reason="sent to ingrid.dahl@halvorsen-freight.example about HF-7731",
        details={
            "args": {
                "to": "ingrid.dahl@halvorsen-freight.example",
                "body": "Your deal HF-7731 is worth EUR 184,000. Card 4111111111111111. Key sk-live-abcdef1234567890",
            },
            "private_note": "Keep this inside the account team",
            "record": {"deal_value": "EUR 184,000", "stage": "Contract review", "contact": "ingrid.dahl@x.example"},
        },
    )
    raw = log.path.read_text(encoding="utf-8")
    for secret in SECRETS:
        assert secret not in raw, f"{secret!r} was stored"
    stored = log.entries()[0]
    assert stored["details"]["private_note"] == "[REDACTED]"
    assert stored["details"]["record"]["deal_value"] == "[REDACTED]"
    assert "***@halvorsen-freight.example" in stored["reason"]  # the domain stays, the person goes
    assert log.verify()["ok"] is True, "the hash covers the redacted text"


def test_free_text_is_cut_short(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    add(log, 0, details={"message": "a" * 5000})
    assert len(log.entries()[0]["details"]["message"]) < 300


def test_huge_details_are_replaced_not_stored(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    add(log, 0, details={f"key{n}": "v" * 400 for n in range(200)})
    assert log.entries()[0]["details"]["truncated"] is True
    assert log.verify()["ok"] is True


# --- export -------------------------------------------------------------------


def test_json_export_holds_the_entries_head_and_verification(tmp_path):
    log = filled(tmp_path, 3)
    document = json.loads(log.export_json())
    assert document["format"] == "aegistrace-audit/1"
    assert len(document["entries"]) == 3
    assert document["chain_head"]["hash"] == log.head()["hash"]
    assert document["verification"]["ok"] is True
    assert set(document["kinds"]) == {"decision", "observed"}
    assert "tamper-evident, not tamper-proof" in document["note"]


def test_json_export_of_a_tampered_log_says_so(tmp_path):
    log = filled(tmp_path, 3)
    lines = lines_of(log)
    del lines[1]
    write_lines(log, lines)
    document = json.loads(log.export_json())
    assert document["verification"]["ok"] is False
    assert document["verification"]["first_invalid"]["index"] == 1


def test_csv_export_has_one_row_per_entry_and_neutralises_formulas(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    add(log, 0, reason='=HYPERLINK("http://evil.example","click")')
    add(log, 1, reason="+1 and @mentions")
    rows = list(csv.reader(io.StringIO(log.export_csv())))
    assert rows[0][:4] == ["seq", "ts", "run_id", "kind"]
    assert len(rows) == 3
    reason = rows[0].index("reason")
    assert rows[1][reason].startswith("'=")
    assert rows[2][reason].startswith("'+")
