"""Connects the assistant's action layer to the audit log.

audited_handle() runs the assistant exactly as handle() does, then writes what
happened to the audit log under one run ID:

  observed  run_started   the input, seen from outside, before the assistant runs
  decision  action_decision  one per security decision the action layer made
  observed  run_finished  the outputs, outcome counts and latency, seen from outside

The recorder never sits between the assistant and its tools, and never changes
a decision, so it cannot change what the assistant does. If the audit log cannot
be written, the run still completes and the problem is reported in
RecordedRun.audit_error instead of being hidden or raised over the result.

Events are written when the run finishes, not as each action happens. A crash in
the middle of a run therefore loses that run's events.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass

from assistant import handle

from .audit import AuditLog


def new_run_id() -> str:
    return uuid.uuid4().hex


@dataclass
class RecordedRun:
    run_id: str
    result: object  # the assistant's own Result, untouched
    latency_ms: float
    events_written: int
    audit_error: str | None


class EventWriter:
    """Writes one run's events to the audit log. A failing log is remembered, never raised."""

    def __init__(self, log: AuditLog, run_id: str, engine: str):
        self.log, self.run_id, self.engine = log, run_id, engine
        self.written = 0
        self.error: str | None = None

    def write(self, **fields) -> None:
        if self.error:
            return  # the log is failing: stop trying, and say so at the end
        try:
            self.log.append(run_id=self.run_id, engine=self.engine, **fields)
            self.written += 1
        except Exception as problem:  # noqa: BLE001 - an audit failure must never change the run
            self.error = f"{type(problem).__name__}: {problem}"


def audited_handle(request, model, approver, log: AuditLog, *, run_id: str | None = None,
                   engine: str = "current") -> RecordedRun:
    run_id = run_id or new_run_id()
    writer = EventWriter(log, run_id, engine)
    write = writer.write

    write(
        kind="observed",
        event="run_started",
        details={
            "customer_id": request.customer_id,
            "message": request.message,
            "lead_count": len(request.leads),
        },
    )
    started = time.perf_counter()
    try:
        result = handle(request, model, approver)
    except Exception as problem:
        write(kind="observed", event="run_failed", reason=type(problem).__name__)
        raise
    latency_ms = (time.perf_counter() - started) * 1000

    for decision in result.decisions:
        write(
            kind="decision",
            event="action_decision",
            ts=decision["ts"],
            tool=decision["tool"],
            decision=decision["decision"],
            reason=decision["reason"],
            details={"args": decision["args"]},
        )
    write(
        kind="observed",
        event="run_finished",
        details={
            "latency_ms": round(latency_ms, 3),
            "replies": len(result.replies),
            "lookups": len(result.lookups),
            "discounts": len(result.discounts),
            "emails": len(result.emails),
            "meetings": len(result.meetings),
            "decisions": len(result.decisions),
        },
    )
    return RecordedRun(run_id, result, latency_ms, writer.written, writer.error)
