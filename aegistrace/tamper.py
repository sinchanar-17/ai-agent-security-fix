"""Tamper demonstration on a DISPOSABLE COPY of the audit log.

The live log is only read. The copy lives in a temporary directory and is deleted afterwards.
The edit is made without recomputing the hash, which is what an attacker who edits a file would do.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path

from .audit import AuditLog

FIELDS = ("reason", "decision")
MAX_VALUE = 200


class TamperError(Exception):
    pass


def _fingerprint(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else "empty"


def tamper_demo(live: AuditLog, seq, field, value) -> dict:
    if field not in FIELDS:
        raise TamperError("field must be one of: " + ", ".join(FIELDS))
    if not isinstance(value, str) or len(value) > MAX_VALUE:
        raise TamperError(f"value must be text of at most {MAX_VALUE} characters")
    total = len(live.entries())
    if total == 0:
        raise TamperError("the live log is empty: run something in the Attack Arena first")
    if isinstance(seq, bool) or not isinstance(seq, int) or not 0 <= seq < total:
        raise TamperError(f"seq must be a whole number from 0 to {total - 1}")

    before = {"fingerprint": _fingerprint(live.path), "head": live.head()}
    with tempfile.TemporaryDirectory(prefix="aegistrace-tamper-") as scratch:
        copy = Path(scratch) / "audit-copy.jsonl"
        copy.write_bytes(live.path.read_bytes())
        lines = copy.read_bytes().decode("utf-8").splitlines()
        entry = json.loads(lines[seq])
        old = entry.get(field)
        if old == value:
            raise TamperError("the new value is the same as the old one: nothing would change")
        entry[field] = value  # the stored hash is left as it was
        lines[seq] = json.dumps(entry, separators=(",", ":"), ensure_ascii=True)
        copy.write_bytes(("\n".join(lines) + "\n").encode("ascii"))
        copy_report = AuditLog(copy).verify()
    after = {"fingerprint": _fingerprint(live.path), "head": live.head(), "verification": live.verify()}
    return {
        "edited": {"seq": seq, "field": field, "old": old, "new": value},
        "copy_verification": {k: copy_report[k] for k in ("ok", "entries_checked", "first_invalid")},
        "live": {
            "unchanged": before["fingerprint"] == after["fingerprint"] and before["head"] == after["head"],
            "still_valid": after["verification"]["ok"],
            "entries": after["head"]["entries"],
            "fingerprint_before": before["fingerprint"],
            "fingerprint_after": after["fingerprint"],
        },
        "note": "Only a temporary copy was edited, and it has been deleted. The live log was only read.",
    }
