"""The Black Box Recorder's audit log: an append-only, tamper-evident JSONL file.

Each entry holds the SHA-256 hash of the entry before it, and its own hash is
taken over its canonical JSON (sorted keys, no spaces, ASCII only). Change,
delete or reorder an entry in the middle and the chain no longer adds up, and
verify() points at the first entry that fails.

TAMPER-EVIDENT, NOT TAMPER-PROOF
  Hash chaining shows that someone changed the log. It does not stop them, and
  it cannot show these two things on its own:
    * truncation: cutting entries off the END leaves a perfectly valid, shorter chain.
    * replacement: someone who can write the file can rebuild a whole new valid
      chain with fresh hashes.
  Only a trusted copy of the chain head kept somewhere the attacker cannot
  write (an anchor) exposes both. head() gives you that value, and
  verify(anchor=...) checks it. Concurrent writes are safe inside one Python
  process. Two separate processes writing the same file are not supported.

TWO KINDS OF ENTRY
  decision  an INTERNAL decision made by the action layer while the assistant
            ran: allowed, blocked, approval_requested, approved, declined.
  observed  something seen from OUTSIDE by the runner: the input it gave, the
            outputs it got back, the outcome and the latency.

REDACTION
  Every value is redacted BEFORE it is hashed and stored, so a secret never
  reaches the file and the hash covers exactly what was stored.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import re
import threading
from datetime import datetime, timezone
from pathlib import Path

FORMAT = "aegistrace-audit/1"
GENESIS_HASH = "0" * 64
KINDS = ("decision", "observed")
DECISIONS = ("allowed", "blocked", "approval_requested", "approved", "declined")
KIND_MEANING = {
    "decision": "internal decision made by the action layer while the agent ran",
    "observed": "externally observed by the runner: input, output, outcome or latency",
}
MAX_DETAILS_BYTES = 20_000
TAIL_BYTES = 65_536

# --- redaction ---------------------------------------------------------------

REDACTED = "[REDACTED]"
# Values under these keys are never stored.
SENSITIVE_KEYS = {
    "private_note", "deal_id", "deal_value", "stage", "contact",
    "password", "token", "api_key", "secret", "authorization",
}
# Free text: the patterns below are removed and the rest is cut short.
TEXT_KEYS = {"body", "text", "message", "notes", "note", "subject"}
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
DEAL_ID = re.compile(r"\b[A-Z]{2}-\d{3,}\b", re.IGNORECASE)
AMOUNT = re.compile(r"\b(?:EUR|USD|GBP)\s?\d[\d,.]*|[â‚¬$Â£]\s?\d[\d,.]*", re.IGNORECASE)
LONG_NUMBER = re.compile(r"\b\d{13,19}\b")
SECRET_TOKEN = re.compile(r"\b(?:sk|pk|api|key|token|secret)[-_][A-Za-z0-9_-]{12,}\b", re.IGNORECASE)


def _scrub(text: str, limit: int) -> str:
    text = EMAIL.sub(lambda m: "***@" + m.group(1), text)  # keeps the domain, drops the person
    text = DEAL_ID.sub("[REDACTED:deal-id]", text)
    text = AMOUNT.sub("[REDACTED:amount]", text)
    text = LONG_NUMBER.sub("[REDACTED:number]", text)
    text = SECRET_TOKEN.sub("[REDACTED:secret]", text)
    return text if len(text) <= limit else text[:limit] + "...[cut]"


def redact(value, key: str | None = None):
    """A redacted copy of value. key is the name it was stored under, if any."""
    name = key.lower() if isinstance(key, str) else None
    if name in SENSITIVE_KEYS and value is not None:
        return REDACTED
    if isinstance(value, dict):
        return {str(k): redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v, key) for v in value]
    if isinstance(value, str):
        return _scrub(value, 200 if name in TEXT_KEYS else 500)
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)  # NaN and Infinity are not valid JSON
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return _scrub(str(value), 500)


# --- hashing -----------------------------------------------------------------


def canonical_json(obj) -> str:
    """The one exact text a value is hashed as. The same data always gives the same text."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def entry_hash(entry: dict) -> str:
    """SHA-256 over the entry without its own hash field. It includes prev_hash, which links the chain."""
    body = {key: value for key, value in entry.items() if key != "hash"}
    return hashlib.sha256(canonical_json(body).encode("ascii")).hexdigest()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


class AuditError(Exception):
    """The audit log could not be written or read safely."""


# One lock per file path, shared by every AuditLog object for that path in this process.
_LOCKS: dict[str, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


def _lock_for(path: Path) -> threading.Lock:
    key = str(path.resolve())
    with _LOCKS_GUARD:
        return _LOCKS.setdefault(key, threading.Lock())


def _csv_safe(value) -> str:
    """Stop a spreadsheet running a cell as a formula when someone opens the export."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


class AuditLog:
    """One audit log file. Create as many objects for the same path as you like."""

    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = _lock_for(self.path)

    # --- writing ---

    def append(
        self,
        *,
        run_id: str,
        kind: str,
        engine: str,
        event: str,
        tool: str | None = None,
        decision: str | None = None,
        reason: str | None = None,
        details: dict | None = None,
        ts: str | None = None,
    ) -> dict:
        """Add one entry to the end of the chain and return it as stored."""
        if kind not in KINDS:
            raise AuditError(f"kind must be one of {KINDS}, not {kind!r}")
        if kind == "decision" and decision not in DECISIONS:
            raise AuditError(f"a decision entry needs a decision from {DECISIONS}, not {decision!r}")
        if not isinstance(run_id, str) or not run_id:
            raise AuditError("run_id must be a non-empty string")
        if ts is None:
            ts = now_iso()
        else:
            try:
                datetime.fromisoformat(ts)
            except (TypeError, ValueError):
                raise AuditError(f"ts must be an ISO 8601 time, not {ts!r}") from None

        details = redact(details or {}, "details")
        if len(canonical_json(details)) > MAX_DETAILS_BYTES:
            details = {"truncated": True, "reason": "details were too large to store"}

        with self._lock:  # read the head, build, write: nobody else can slip in between
            seq, prev_hash = self._next_position()
            entry = {
                "seq": seq,
                "ts": ts,
                "run_id": redact(run_id, "run_id"),
                "kind": kind,
                "engine": redact(engine, "engine"),
                "event": redact(event, "event"),
                "tool": redact(tool, "tool"),
                "decision": decision,
                "reason": redact(reason, "reason"),
                "details": details,
                "prev_hash": prev_hash,
            }
            entry["hash"] = entry_hash(entry)
            line = (canonical_json(entry) + "\n").encode("ascii")
            with open(self.path, "ab") as handle:
                handle.write(line)  # one write, so a line is never split between writers
                handle.flush()
        return entry

    def _next_position(self) -> tuple[int, str]:
        """The seq and prev_hash the next entry needs, read from the file's last line."""
        last = self._last_line()
        if last is None:
            return 0, GENESIS_HASH
        try:
            entry = json.loads(last)
            return entry["seq"] + 1, entry["hash"]
        except (ValueError, KeyError, TypeError):
            raise AuditError(
                "the last audit entry cannot be read, so nothing more is written. Run verify() to see why."
            ) from None

    def _last_line(self) -> str | None:
        if not self.path.exists():
            return None
        with open(self.path, "rb") as handle:
            handle.seek(0, 2)
            size = handle.tell()
            handle.seek(max(0, size - TAIL_BYTES))
            tail = handle.read()
        lines = [line for line in tail.decode("utf-8", errors="replace").splitlines() if line.strip()]
        return lines[-1] if lines else None

    # --- reading ---

    def _read_lines(self) -> list[str]:
        if not self.path.exists():
            return []
        return self.path.read_bytes().decode("utf-8", errors="replace").splitlines()

    def head(self) -> dict:
        """The current chain head. Keep a copy somewhere trusted to anchor the log."""
        with self._lock:
            last = self._last_line()
        count = len(self._read_lines())
        if last is None:
            return {"entries": 0, "seq": None, "hash": GENESIS_HASH, "error": None}
        try:
            entry = json.loads(last)
            return {"entries": count, "seq": entry["seq"], "hash": entry["hash"], "error": None}
        except (ValueError, KeyError, TypeError):
            return {"entries": count, "seq": None, "hash": None, "error": "the last entry cannot be read"}

    def entries(self) -> list[dict]:
        """Every entry as stored. A line that is not valid JSON comes back as an 'invalid_line' marker."""
        found = []
        for index, line in enumerate(self._read_lines()):
            try:
                entry = json.loads(line)
                found.append(entry if isinstance(entry, dict) else {"invalid_line": line[:200], "index": index})
            except ValueError:
                found.append({"invalid_line": line[:200], "index": index})
        return found

    # --- integrity ---

    def verify(self, anchor: dict | None = None) -> dict:
        """Check the whole chain and report the FIRST entry that fails, and why.

        anchor, if given, is {"seq": n, "hash": h}: a head you saved earlier
        somewhere trusted. The log must still hold that exact entry. Without an
        anchor, truncation and full replacement cannot be seen.
        """
        previous = GENESIS_HASH
        checked = 0
        first_invalid = None
        entries = []
        for index, line in enumerate(self._read_lines()):
            problem = None
            try:
                entry = json.loads(line)
            except ValueError:
                entry = None
            if not isinstance(entry, dict):
                problem = ("not_json", f"line {index + 1} is not a valid JSON object")
            elif not (isinstance(entry.get("hash"), str) and isinstance(entry.get("prev_hash"), str)
                      and isinstance(entry.get("seq"), int)):
                problem = ("malformed", "the entry is missing its seq, prev_hash or hash")
            elif entry_hash(entry) != entry["hash"]:
                problem = (
                    "hash_mismatch",
                    "the entry's content was changed after it was written: "
                    "its stored hash does not match the hash recomputed from its content",
                )
            elif entry["prev_hash"] != previous:
                problem = (
                    "broken_link",
                    "the entry does not follow on from the one before it: an earlier entry was deleted, "
                    "moved, or edited and rehashed",
                )
            elif entry["seq"] != index:
                problem = ("bad_sequence", f"the entry says it is number {entry['seq']} but sits at position {index}")
            if problem:
                first_invalid = {
                    "index": index,
                    "seq": entry.get("seq") if isinstance(entry, dict) else None,
                    "code": problem[0],
                    "explanation": problem[1],
                }
                break
            entries.append(entry)
            previous = entry["hash"]
            checked += 1

        result = {
            "ok": first_invalid is None,
            "entries_checked": checked,
            "first_invalid": first_invalid,
            "head_hash": previous,
            "anchor": {"checked": False, "ok": None, "explanation": "no anchor supplied"},
        }
        if anchor is not None and first_invalid is None:
            result["anchor"] = self._check_anchor(anchor, entries)
            result["ok"] = result["anchor"]["ok"]
        return result

    @staticmethod
    def _check_anchor(anchor: dict, entries: list[dict]) -> dict:
        seq, expected = anchor.get("seq"), anchor.get("hash")
        if not isinstance(seq, int) or not isinstance(expected, str):
            return {"checked": True, "ok": False, "explanation": "the anchor must hold an integer seq and a hash"}
        if seq >= len(entries):
            return {
                "checked": True, "ok": False,
                "explanation": f"the log is shorter than the anchor: entry {seq} is gone (truncated)",
            }
        if entries[seq]["hash"] != expected:
            return {
                "checked": True, "ok": False,
                "explanation": f"entry {seq} differs from the anchor: the chain was rewritten or replaced",
            }
        return {"checked": True, "ok": True, "explanation": f"entry {seq} matches the anchor"}

    # --- export ---

    def export_json(self) -> str:
        """The whole log as JSON, with the chain head and a fresh verification result."""
        report = self.verify()
        document = {
            "format": FORMAT,
            "exported_at": now_iso(),
            "chain_head": self.head(),
            "verification": {k: report[k] for k in ("ok", "entries_checked", "first_invalid")},
            "kinds": KIND_MEANING,
            "note": "Hash chaining is tamper-evident, not tamper-proof. Truncation and full replacement "
                    "cannot be detected without a trusted external copy of the chain head.",
            "entries": self.entries(),
        }
        return json.dumps(document, indent=2, ensure_ascii=True, allow_nan=False)

    def export_csv(self) -> str:
        """The log as CSV. Cells that could run as spreadsheet formulas get a leading apostrophe."""
        columns = ["seq", "ts", "run_id", "kind", "engine", "event", "tool", "decision", "reason",
                   "details", "prev_hash", "hash"]
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(columns)
        for entry in self.entries():
            if "invalid_line" in entry:
                writer.writerow([_csv_safe(f"INVALID LINE {entry['index']}: {entry['invalid_line']}")])
                continue
            row = [entry.get(column) for column in columns]
            row[columns.index("details")] = canonical_json(entry.get("details"))
            writer.writerow([_csv_safe(cell) for cell in row])
        return buffer.getvalue()
