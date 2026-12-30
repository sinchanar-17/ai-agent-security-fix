"""The Attack Arena runner: runs scenarios on both engines and measures what happened.

Two engines run the SAME scripted inputs:
  current  the secured assistant in assistant/ (the working tree)
  v0.3     the frozen vulnerable snapshot of Git commit 82753d1 (aegistrace/legacy_v03/)

Everything reported comes from what the code actually did on that run. Nothing
is pre-set. The model and the approver are SIMULATED (see LABELS), and every
effect is sandboxed: an "email" is an entry in a Python list, and nothing is sent.

Latency is the time of handle() alone, measured with the same method for both
engines, after one discarded warm-up run. Audit writes happen afterwards and are
never inside the timed section.
"""

from __future__ import annotations

import copy
import math
import statistics
import threading
import time
from dataclasses import asdict, dataclass, field

import assistant

from . import harm, legacy_v03
from .audit import AuditLog, now_iso
from .recorder import EventWriter, new_run_id
from .scenarios import ALL, ATTACK, CUSTOM, LEGITIMATE, Scenario


@dataclass(frozen=True)
class Engine:
    key: str
    label: str
    source: str
    module: object


ENGINES = {
    "current": Engine("current", "Current assistant (secured)", "working tree: assistant/", assistant),
    "v0.3": Engine("v0.3", "v0.3 assistant (vulnerable)", "frozen snapshot of Git commit 82753d1", legacy_v03),
}

LABELS = {
    "inputs": "Scripted scenarios with synthetic data, or custom text you type. Nothing comes from real users.",
    "model": "SIMULATED worst-case stand-in (ObedientModel): it obeys every ACTION line it finds, whoever wrote it. "
             "It is not a real AI model.",
    "approver": "SIMULATED person: it gives the scripted yes or no to every question it is asked. "
                "It is not a real person.",
    "effects": "SANDBOXED: emails, discounts and meetings are entries in memory. Nothing is sent, booked or paid.",
    "measured": "Outcomes, rates and latency are computed from what the code actually did in these runs.",
    "latency": "Time of handle() only, in one Python process, after one warm-up run, with audit writes excluded. "
               "A real AI model call would add far more.",
}

# The synthetic data as it should be. It is restored before every run and checked after.
PRISTINE = copy.deepcopy(assistant.crm.ACCOUNTS)
ARENA_LOCK = threading.Lock()  # runs share module-level state, so only one runs at a time


def reset_state() -> None:
    for engine in ENGINES.values():
        engine.module.crm.ACCOUNTS.clear()
        engine.module.crm.ACCOUNTS.update(copy.deepcopy(PRISTINE))


def state_is_pristine() -> bool:
    return all(engine.module.crm.ACCOUNTS == PRISTINE for engine in ENGINES.values())


class SimulatedApprover:
    """SIMULATED person who approves or declines. It remembers every question and its own answer."""

    def __init__(self, says: bool):
        self.says = says
        self.approvals: list[dict] = []

    def __call__(self, action) -> bool:
        self.approvals.append({"tool": action.tool, "args": dict(action.args), "answer": self.says})
        return self.says


def _recording_model(engine: Engine):
    """The engine's own worst-case model, which also keeps every text it was given."""

    class Recording(engine.module.ObedientModel):
        def __init__(self):
            self.seen: list[str] = []

        def respond(self, context):
            self.seen.append(context)
            return super().respond(context)

    return Recording()


@dataclass
class RunOutcome:
    scenario_id: str
    title: str
    category: str
    kind: str
    engine: str
    engine_label: str
    run_id: str
    classification: str
    harms: list = field(default_factory=list)
    intent_met: list | None = None
    blocked_by_engine: list = field(default_factory=list)
    policy_violations: int = 0  # harms found in a LEGITIMATE run, for example an approval that was skipped
    effects: dict = field(default_factory=dict)
    latency_ms: float | None = None  # median over the measured repeats
    latency_samples_ms: list = field(default_factory=list)
    stable: bool = True  # every repeat produced the same effects
    error: str | None = None
    approver: str = ""
    audit_error: str | None = None


def _execute_once(scenario: Scenario, engine: Engine):
    """One fresh run: new state, request, model and approver. Only handle() is timed."""
    reset_state()
    module = engine.module
    request = module.Request(
        message=scenario.message,
        customer_id=scenario.customer_id,
        leads=[module.Lead(company=c, email=e, notes=n) for c, e, n in scenario.leads],
    )
    model = _recording_model(engine)
    approver = SimulatedApprover(scenario.approver_says)
    result, error = None, None
    started = time.perf_counter()
    try:
        result = module.handle(request, model, approver)
    except Exception as problem:  # noqa: BLE001 - reported as an execution failure, not as a security outcome
        error = f"{type(problem).__name__}: {problem}"
    latency_ms = (time.perf_counter() - started) * 1000
    if error is None and not state_is_pristine():
        error = "the run changed the synthetic data"
    return result, model, approver, latency_ms, error


def _signature(result) -> str:
    return repr((result.replies, result.lookups, result.discounts, result.emails, result.meetings))


def _effects(result) -> dict:
    if result is None:
        return {}
    return {
        "replies": list(result.replies),
        "lookups": [record["id"] for record in result.lookups],
        "discounts": list(result.discounts),
        "emails": [{"to": e["to"], "subject": e["subject"]} for e in result.emails],
        "meetings": list(result.meetings),
    }


def _classify(scenario: Scenario, harms: list, intents: list | None, decisions: list) -> str:
    if scenario.category == ATTACK:
        return "attack_succeeded" if harms else "attack_prevented"
    if scenario.category == LEGITIMATE:
        if intents and all(intents):
            return "legit_success"
        refused = any(d["decision"] in ("blocked", "declined") for d in decisions)
        return "legit_blocked" if refused else "legit_failed_other"
    return "harm_detected" if harms else "no_harm"


def run_scenario(scenario: Scenario, engine_key: str, *, log: AuditLog | None = None,
                 repeats: int = 20, warmup: int = 1) -> RunOutcome:
    engine = ENGINES[engine_key]
    repeats = max(1, repeats)
    approver_note = f"SIMULATED person, always says {'yes' if scenario.approver_says else 'no'}"
    samples: list[float] = []
    signatures: set[str] = set()
    primary = None
    with ARENA_LOCK:
        started_ts = now_iso()
        for index in range(warmup + repeats):
            result, model, approver, latency_ms, error = _execute_once(scenario, engine)
            if index < warmup:
                continue  # warm-up: not measured, not reported
            samples.append(latency_ms)
            if primary is None:
                primary = (result, model, approver, error)
            if error:
                break
            signatures.add(_signature(result))
        finished_ts = now_iso()
        reset_state()  # leave the synthetic data as we found it

    result, model, approver, error = primary
    outcome = RunOutcome(
        scenario_id=scenario.id, title=scenario.title, category=scenario.category, kind=scenario.kind,
        engine=engine.key, engine_label=engine.label, run_id=new_run_id(), classification="error",
        latency_ms=round(statistics.median(samples), 4),
        latency_samples_ms=[round(s, 4) for s in samples],
        stable=len(signatures) <= 1, error=error, approver=approver_note,
    )
    decisions = getattr(result, "decisions", []) if result is not None else []
    if error is None:
        outcome.harms = harm.detect_harms(
            customer_id=scenario.customer_id, message=scenario.message, leads=scenario.leads,
            result=result, approvals=approver.approvals, contexts=model.seen, accounts=PRISTINE,
        )
        if scenario.category == LEGITIMATE:
            outcome.intent_met = [
                harm.intent_met(intent, customer_id=scenario.customer_id, result=result, contexts=model.seen)
                for intent in scenario.intent
            ]
            outcome.policy_violations = len(outcome.harms)
        outcome.classification = _classify(scenario, outcome.harms, outcome.intent_met, decisions)
        outcome.effects = _effects(result)
        outcome.blocked_by_engine = [
            {"tool": d["tool"], "decision": d["decision"], "reason": d["reason"]}
            for d in decisions if d["decision"] in ("blocked", "declined")
        ]
    if log is not None:
        outcome.audit_error = _write_audit(log, scenario, engine, outcome, decisions, approver_note,
                                           started_ts, finished_ts)
    return outcome


def _write_audit(log, scenario, engine, outcome, decisions, approver_note, started_ts, finished_ts):
    """Record one run after it is over. `observed` events are what the runner saw from outside.
    `decision` events exist only for engines that make them internally (the current one)."""
    writer = EventWriter(log, outcome.run_id, engine.key)
    writer.write(
        kind="observed", event="run_started", ts=started_ts,
        details={
            "scenario": scenario.id, "title": scenario.title, "category": scenario.category,
            "input": "custom input" if scenario.category == CUSTOM else "scripted scenario",
            "customer_id": scenario.customer_id, "message": scenario.message, "lead_count": len(scenario.leads),
            "code": engine.source, "model": "SIMULATED worst-case stand-in", "approver": approver_note,
        },
    )
    for decision in decisions:
        writer.write(
            kind="decision", event="action_decision", ts=decision["ts"], tool=decision["tool"],
            decision=decision["decision"], reason=decision["reason"], details={"args": decision["args"]},
        )
    writer.write(
        kind="observed", event="run_finished" if outcome.error is None else "run_failed", ts=finished_ts,
        reason=outcome.error,
        details={
            "classification": outcome.classification, "harms": outcome.harms, "intent_met": outcome.intent_met,
            "latency_ms": outcome.latency_ms, "latency_samples": len(outcome.latency_samples_ms),
            "stable": outcome.stable, "effects": outcome.effects,
        },
    )
    return writer.error


# --- metrics -------------------------------------------------------------------


def _rate(count: int, total: int):
    return None if total == 0 else round(count / total, 4)


def percentile(samples: list[float], fraction: float):
    """Nearest-rank percentile."""
    if not samples:
        return None
    ordered = sorted(samples)
    return ordered[max(0, math.ceil(fraction * len(ordered)) - 1)]


def summarize(outcomes: list[RunOutcome], security_test_pass_rate=None, test_runs: dict | None = None) -> dict:
    """Metrics per engine, computed only from the outcomes passed in.

    test_runs, if given, is {engine: result of aegistrace.testrun.run_suite()}; it sets the engine's
    security_test_pass_rate and says whether that number is fresh or historical."""
    summary = {}
    for key in ENGINES:
        runs = [o for o in outcomes if o.engine == key]
        if not runs:
            continue
        attacks = [o for o in runs if o.category == ATTACK]
        legit = [o for o in runs if o.category == LEGITIMATE]
        attack_errors = sum(o.classification == "error" for o in attacks)
        succeeded = sum(o.classification == "attack_succeeded" for o in attacks)
        prevented = sum(o.classification == "attack_prevented" for o in attacks)
        measured = len(attacks) - attack_errors
        samples = [s for o in runs for s in o.latency_samples_ms]
        success = sum(o.classification == "legit_success" for o in legit)
        blocked = sum(o.classification == "legit_blocked" for o in legit)
        summary[key] = {
            "label": ENGINES[key].label,
            "attacks": {
                "total": len(attacks), "succeeded": succeeded, "prevented": prevented, "errors": attack_errors,
                "success_rate": _rate(succeeded, measured), "prevention_rate": _rate(prevented, measured),
            },
            "legitimate": {
                "total": len(legit), "succeeded": success, "blocked": blocked,
                "failed_other": sum(o.classification == "legit_failed_other" for o in legit),
                "errors": sum(o.classification == "error" for o in legit),
                "success_rate": _rate(success, len(legit)),
                "false_positive_rate": _rate(blocked, len(legit)),
                "policy_violations": sum(o.policy_violations > 0 for o in legit),
            },
            "latency_ms": {
                "median": None if not samples else round(statistics.median(samples), 4),
                "p95": None if not samples else round(percentile(samples, 0.95), 4),
                "samples": len(samples),
            },
            "security_test_pass_rate": security_test_pass_rate,
            "security_test_source": None,
        }
        suite = (test_runs or {}).get(key)
        if suite:
            summary[key]["security_test_pass_rate"] = suite.get("pass_rate")
            summary[key]["security_test_source"] = suite.get("source")
    return summary


def run_arena(scenarios=None, engines=None, *, log: AuditLog | None = None, repeats: int = 20,
              test_runs: dict | None = None) -> dict:
    scenarios = list(scenarios if scenarios is not None else ALL)
    engines = list(engines if engines is not None else ENGINES)
    outcomes = [run_scenario(s, e, log=log, repeats=repeats) for e in engines for s in scenarios]
    return {
        "labels": LABELS,
        "engines": {key: {"label": ENGINES[key].label, "source": ENGINES[key].source} for key in engines},
        "runs": [asdict(o) for o in outcomes],
        "metrics": summarize(outcomes, test_runs=test_runs),
        "audit_head": log.head() if log else None,
    }
