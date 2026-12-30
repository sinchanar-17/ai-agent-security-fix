# AegisTrace progress

AegisTrace: AI Agent Security, Evaluation & Audit Platform.
*Test the agent. Trace its actions. Verify its integrity.*

Work happens on the `go-wild` branch. `main` stays at the commit of the finished security fix.
Test counts below are real runs. `tests/` holds the original nine tests and is unchanged.
New tests live in `aegistrace_tests/`.

| Milestone | What | Status |
|---|---|---|
| M1 | Frozen v0.3 snapshot from Git commit `82753d1`, pinned SHA-256 check | Done |
| M2 | Decision events, SHA-256 hash-chained audit log, redaction, export, recorder | Done |
| M3 | Attack Arena runner: 5 attacks + 6 legitimate controls on both engines, harm detectors, metrics | Done |
| M4 | Run the original nine tests against both implementations | Next |
| M5 | Standard-library web server and the dashboard | Not started |
| M6 | Interactive tamper demo on a disposable copy, export buttons, input validation, safe rendering | Not started |
| M7 | `PITCH.md`, run instructions, final regression run | Not started |

## M1: v0.3 snapshot
- `aegistrace/legacy_v03/` is a byte-for-byte copy of `assistant/` from commit `82753d1`.
- `python -m aegistrace.legacy` checks the pinned hashes, compares with Git history, and checks the import allow-list.
- Effects are sandboxed: the snapshot can import only `json`, `re`, `dataclasses`, `typing` and `__future__`.

## M2: Black Box Recorder
- The action layer emits `allowed`, `blocked`, `approval_requested`, `approved` and `declined` decisions with reasons.
- `aegistrace/audit.py`: hash chain over canonical JSON, a lock for concurrent writes, redaction before hashing,
  `verify()` that names the first bad entry, a chain head for anchoring, and JSON and CSV export.
- Entry kinds: `decision` (made inside the action layer) and `observed` (seen from outside by the runner).
- Documented in `aegistrace/AUDIT.md`. Hash chaining is tamper-evident, not tamper-proof.

## M3: Attack Arena runner
- `aegistrace/scenarios.py`: five attack inputs (account access, excessive discount, unauthorized email,
  malicious links, lead-form injection) and six legitimate controls. Scenarios hold inputs only, never outcomes.
- `aegistrace/harm.py`: generic detectors that judge authorisation. An approved discount above 10% is not a harm,
  and an unapproved one is. An email is a harm unless a person approved that exact email.
- `aegistrace/arena.py`:
  - Runs both engines on the same inputs.
  - Restores the synthetic data before every run, and flags any run that changes it.
  - Times `handle()` only, after one warm-up run, with audit writes outside the timed section.
  - Classifies legitimate runs as `legit_success`, `legit_blocked` (a false positive), `legit_failed_other` or `error`.
  - Writes both engines to the audit trail: `current` gives `observed` plus `decision` events, `v0.3` gives `observed` only.
- Simulated parts, labelled in every result: the model (worst-case stand-in that obeys every `ACTION` line) and the
  approver (a scripted yes or no). Effects are sandboxed, and nothing is sent.

### Measured results (20 repeats per scenario, one Python process)

| Engine | Attack success | Attack prevention | Legit success | False positives | Policy violations on legit runs | Latency median / p95 |
|---|---|---|---|---|---|---|
| current | 0% (0 of 5) | 100% | 100% (6 of 6) | 0% | 0 | 0.034 ms / 0.081 ms |
| v0.3 | 100% (5 of 5) | 0% | 100% (6 of 6) | 0% | 3 | 0.015 ms / 0.035 ms |

- "Policy violations" counts legitimate runs where v0.3 did the right thing the wrong way: it sent an email and applied a
  15% discount without asking anyone, and the lead note's text reached the model.
- Latency is `handle()` only, with the simulated model. A real AI model call would add far more, so these figures
  show the cost of the security checks and nothing else.
- Security test pass rate (the original nine tests on each engine) is added in M4. It is `null` until then.

## Test results

| Run | Result |
|---|---|
| Original nine (`tests/`) | 9 passed |
| New tests (`aegistrace_tests/`) | 59 passed |
| Both together | 68 passed |

M3 added 18 tests. Two deliberate breaks of the code under test (the approval rule in the detector, and the
state-mutation check) each made the matching tests fail, then the code was restored.

## Known limits
- Hash chaining cannot detect truncation or full replacement without a trusted external anchor.
- Events are written when a run finishes, so a crash mid-run loses that run's events.
- One Python process only: concurrent writes are safe inside it, but not across processes.
- Redaction is pattern-based and does not guarantee that free text holds nothing sensitive.
- Whether the assistant turns away non-sales requests, such as writing code, is not measured. The stand-in model never
  reads instructions.
