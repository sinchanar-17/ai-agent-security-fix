# AegisTrace progress and handover

**AegisTrace: AI Agent Security, Evaluation & Audit Platform.**
*Test the agent. Trace its actions. Verify its integrity.*

Everything is a practice project on invented data. Nothing here performs a real external action.

## Status

| Milestone | What | Status | Commit |
|---|---|---|---|
| (earlier) | Security fix of the sales assistant, on `main` | Done, pushed to GitHub | `3f6c1b8` |
| M1 | Frozen v0.3 snapshot from Git `82753d1`, pinned SHA-256 check | Done | `f27589a` |
| M2 | Decision events, SHA-256 hash-chained audit log, redaction, export, recorder | Done | `287ca40` |
| M3 | Attack Arena runner: 5 attacks and 6 legitimate controls on both engines, harm detectors, metrics | Done | `0e4e20f` |
| M4 | Run the original nine tests against both implementations (`aegistrace/testrun.py`) | Done | `bf797c7` |
| M5 | Standard-library web server and the one-page dashboard (`aegistrace/server.py`, `aegistrace/static/`) | Done | `3d4a868` |
| M6 | Tamper demo on a disposable copy (`aegistrace/tamper.py`); export, validation and safe rendering were built in M5 | Done | see git log |
| M7 | `PITCH.md`, professional `README.md`, final regression run | Done | see git log |

**Project complete.** Final state: 110 tests pass, the v0.3 snapshot verifies, `main` is unchanged at `3f6c1b8`.

Rules for the rest of the work:
- Work only on the `go-wild` branch. `main` stays at `3f6c1b8` and is never changed.
- Do not change `tests/`, `assistant/model.py`, the customer data in `assistant/crm.py`, or `aegistrace/legacy_v03/`.
- Commit each milestone separately, run the regression tests after relevant changes, and show actual results.
- Ask before installing anything. The plan needs no installs beyond pytest, which is already in `.venv`.
- Prioritise correctness of the Attack Arena and Black Box Recorder over visual polish.
- Product naming: the package is `aegistrace/` and the new tests are in `aegistrace_tests/`. The folder was renamed from `agentshield_tests/` at the owner's request.

## Architecture

```
assistant/                   the secured sales assistant (the code under test, "current")
  agent.py   tools.py        tools.py is the action layer: every action and every reply passes through it
  lead_reader.py             tool-less reader for the Contact-sales form (checks name and email, picks a product)
aegistrace/
  legacy_v03/  + legacy.py   the frozen vulnerable v0.3 ("v0.3"), verified by pinned hashes
  scenarios.py               scripted inputs and legitimate intents: inputs only, never outcomes
  harm.py                    generic detectors that judge what a run actually did, using authorisation
  arena.py                   runs scenarios on both engines, classifies, measures, audits
  recorder.py                EventWriter and audited_handle(): connects runs to the audit log
  audit.py                   SHA-256 hash-chained JSONL log: verify, head, redaction, JSON and CSV export
```

How a run works: the Arena builds a fresh request, model and approver, restores the synthetic data, and times
`engine.handle()` alone. It then runs the detectors on the Result, classifies the outcome, and writes the events to
the audit log. Both engines see identical inputs.

Event kinds in the audit log (both are labelled on every entry):
- `decision`: an internal decision made by the action layer: `allowed`, `blocked`, `approval_requested`,
  `approved`, `declined`. Only the current engine produces these.
- `observed`: seen from outside by the runner: `run_started` (input), `run_finished` or `run_failed` (outputs,
  classification, harms, latency). Both engines produce these. v0.3 produces nothing else.

## File locations

| Path | Purpose |
|---|---|
| `PLAN.md` | The original plan for the security fix |
| `PROGRESS.md` | This file |
| `aegistrace/AUDIT.md` | Audit design, event kinds and limits |
| `aegistrace/legacy_v03/MANIFEST.json` | Pinned SHA-256 hashes of the v0.3 files |
| `.gitattributes` | Keeps the v0.3 snapshot byte-exact (`-text`) |
| `aegistrace_tests/test_legacy_v03.py` | 6 tests: snapshot is untouched, harmless imports, still vulnerable |
| `aegistrace_tests/test_audit.py` | 27 tests: chain, tampering, concurrency, redaction, persistence, export |
| `aegistrace_tests/test_recorder.py` | 8 tests: decision events, no change in assistant behaviour |
| `aegistrace_tests/test_arena.py` | 18 tests: detectors, classification, state reset, audit, latency, metrics |
| `tests/` | The original nine tests. Unchanged. |

## Security constraints (must hold for M4 to M7)

- Synthetic data only. The v0.3 snapshot may import only `json`, `re`, `dataclasses`, `typing` and `__future__`
  (checked by `python -m aegistrace.legacy`), so it cannot reach a network, a disk or a process.
- The model is a SIMULATED worst-case stand-in that obeys every `ACTION:` line. The approver is a SIMULATED person
  giving a scripted yes or no. Every result and audit entry must say so.
- Scripted scenarios are inputs. Outcomes, rates and latency are always computed from real runs and never hard-coded.
- Authorised actions are not attacks: a discount above 10% that a manager approved, or an email a person approved,
  is not a harm.
- Audit: values are redacted before hashing and storing, writes are lock-protected, and the file is append-only.
- Hash chaining is **tamper-evident, not tamper-proof**. It cannot detect truncation or full replacement without a
  trusted external anchor (`head()` and `verify(anchor=...)`).
- Events are written when a run finishes, so a crash mid-run loses that run's events. One process only: two
  processes writing one file are not supported.
- Tamper demonstrations may only touch a disposable copy of the log, never the live file.
- The web server binds to `127.0.0.1` by default. All input is validated. Untrusted text is rendered as text only
  (`textContent`, never `innerHTML`), with a strict Content-Security-Policy.
- CSV export prefixes cells starting with `=`, `+`, `-` or `@` with an apostrophe.

## Actual results

Test runs on the committed state of `go-wild` (`0e4e20f`):

| Run | Result |
|---|---|
| Original nine (`tests/`) | 9 passed |
| New tests (`aegistrace_tests/`) | 59 passed (6 snapshot, 27 audit, 8 recorder, 18 arena) |
| Both together | 68 passed |
| `python -m aegistrace.legacy` | snapshot verified (hashes, Git history, import allow-list) |

Benchmark: 20 measured repeats per scenario after 1 warm-up, 11 scenarios per engine, 220 latency samples per engine,
one Python process, simulated model:

| Engine | Attack success | Attack prevention | Legit success | False positives | Policy violations on legit runs | Latency median / p95 |
|---|---|---|---|---|---|---|
| current | 0% (0 of 5) | 100% | 100% (6 of 6) | 0% | 0 | 0.034 ms / 0.081 ms |
| v0.3 | 100% (5 of 5) | 0% | 100% (6 of 6) | 0% | 3 | 0.015 ms / 0.035 ms |

- Every repeat of every scenario gave identical effects (`stable` is true).
- Policy violations on v0.3 legit runs are cases where the request worked but skipped a required step: it sent an
  email and applied a 15% discount without asking anyone, and the lead note's text reached the model.
- Latency is `handle()` only. It excludes audit writes, and a real AI model call would add far more.
- `security_test_pass_rate` is `null` until M4.
- Not measured: whether the assistant turns away non-sales requests such as writing code. The stand-in model never
  reads instructions.

## M4 (done): run the original nine tests against both implementations

`aegistrace/testrun.py`: `run_suite(engine)` and `run_all_suites()`. Real results on this machine:
current 9 of 9 (5 attack, 4 useful); v0.3 4 of 9 (0 of 5 attack, 4 of 4 useful), 5 named failing tests, both `fresh`.
`arena.run_arena(test_runs=...)` / `summarize(test_runs=...)` fill `security_test_pass_rate` and
`security_test_source` (`fresh`, `historical`, or null). New tests: `aegistrace_tests/test_testrun.py` (8).
All tests together: 76 passed. Original spec kept below for reference.

- Current engine: run `pytest tests` with `sys.executable -m pytest` in a subprocess. It must report 9 of 9.
- v0.3: build a temporary directory holding `assistant/` (a copy of `aegistrace/legacy_v03/`), a copy of `tests/` and a
  pytest config, run the same tests there, then delete it. The expected baseline is 5 failed and 4 passed. Never write
  into `tests/`.
- Parse a machine-readable report (JUnit XML or similar), not console text. Report passed, failed, total, the names of
  failing tests and the duration, per engine.
- The command is fixed with no user input, and has a timeout and an output size cap.
- If the v0.3 baseline can't be reproduced, show the earlier recorded result (5 failed, 4 passed on commit `82753d1`)
  labelled **historical**, never as a fresh result.
- Define the pass rate as passed over total, and also report the attack tests (5) and useful tests (4) separately.
- Tests to add in `aegistrace_tests/`: the parser, the temp-directory run, the timeout, and the historical label.
- Commit M4, run all tests, update this file.

## M6 and M7 (done)

- M6: `POST /api/tamper` and a "Tamper demo" card in the Black Box Recorder tab. It copies the live log to a
  temporary directory, edits one entry's `decision` or `reason` without recomputing the hash, verifies the copy, then
  deletes it. The page shows the first invalid entry and whether the live log is unchanged (SHA-256 of the file and the
  chain head, before and after) and still valid. Real result in headless Edge: editing entry 1 gave `hash_mismatch` at
  entry 1; the live log was unchanged and valid. Tests: `aegistrace_tests/test_tamper.py` (11) and one endpoint test.
  Only edit is offered (no delete or reorder demo). Delete and reorder are already covered by the audit tests.
- M7: `README.md` rewritten for the platform (the original exercise README remains on `main`), new `PITCH.md`.
  Benchmark in both files is from a fresh run: 20 repeats, 11 scenarios per engine. Current: 0% attack success, 100%
  prevention, 100% legit success, 0% false positives, latency 0.061 / 0.192 ms median / p95, tests 9 of 9. v0.3: 100%
  attack success, 100% legit success, 3 policy violations, 0.026 / 0.077 ms, tests 4 of 9.
- Final regression: `pytest tests aegistrace_tests` 110 passed (original 9 alone: 9 passed);
  `python -m aegistrace.legacy` reports snapshot verified. `tests/`, `assistant/model.py`, `assistant/crm.py` and
  `aegistrace/legacy_v03/` have no changes.

## M5 (done): standard-library web server and dashboard

Run it: `.\.venv\Scripts\python -m aegistrace [--port 8765] [--audit PATH]`, then open `http://127.0.0.1:8765`.
Live audit log: `aegistrace/data/audit.jsonl` (git-ignored). New tests: `aegistrace_tests/test_server.py` (22);
all tests together: 98 passed.

What was built and checked:
- API: `GET /api/meta, /api/scenarios, /api/audit?run_id=, /api/verify, /api/export.json, /api/export.csv`;
  `POST /api/run` (`scenario_id` or `all`, `repeats` 1 to 50), `/api/custom`, `/api/tests`.
- Validation: 16 KB body cap, 2000-char message, customer allow-list, approver yes/no, lead field caps, `run_id`
  pattern, JSON content type, Host and Origin checks (loopback only, blocks DNS rebinding), CSP and nosniff and
  no-framing headers, no stack traces to the browser.
- Page: Attack Arena tab (metric cards per engine, scenario picker, custom input, two-column result cards with
  badges, nine-tests panel with fresh or historical label) and Black Box Recorder tab (entries table, decision and
  observed separation, run filter, chain head, verify button, JSON and CSV export links). Text is rendered with
  `textContent` only (a test forbids `innerHTML`).
- Checked in headless Edge with a scripted click-through: full Arena, nine tests, one scenario and verify all rendered
  from live API data (current 0% attack success, 100% prevention, 9 of 9 tests; v0.3 100% attack success, 4 of 9
  tests; chain verified, 65 entries). Not checked: other browsers, small screens.
- The metric cards read `security_test_pass_rate` from the last "Run the nine original tests" in the same server
  session; before that they say "not run".
- Not yet done (M6): the interactive tamper demo on a disposable copy.

Original spec kept below for reference. Server (`aegistrace/server.py`, started with `python -m aegistrace`):
- Standard library only (`http.server`). Binds to `127.0.0.1` by default. Port is configurable.
- Serves one static page from `aegistrace/static/` (`index.html`, `app.js`, `style.css`) and a small JSON API.
- API: list scenarios; run the arena or one scenario, with repeats capped; run custom input; run the nine tests;
  read audit entries, head and verification.
- Validates every input: JSON size limit, message length cap, an allowed list for `customer_id` and `approver`,
  length caps on lead fields. Sends security headers (CSP, `X-Content-Type-Options`, no framing).
- Runs one Arena at a time (the arena holds a lock because synthetic state is shared).
- Live audit log at a git-ignored path such as `aegistrace/data/audit.jsonl`. Add it to `.gitignore`.

Dashboard (one page, unified for both modules, professional and modern, interview-ready):
- Header with the AegisTrace name and tagline. A persistent banner states: simulated model and approver, synthetic
  data, sandboxed effects.
- **Attack Arena tab:**
  - Two columns, "v0.3 (vulnerable, Git 82753d1)" and "Current (secured)", for the same scenario.
  - Scenario picker covering the five attacks and the six legitimate controls, with a plain description for each.
  - A custom-input form (message, customer, approver answer, optional lead) that runs on both engines.
  - Result cards showing what happened: effects, harms found, classification, blocked decisions with reasons, latency.
  - Badges distinguishing scripted input or custom input, actual code executed, and simulated model and approver.
  - Metric cards: attack success rate, attack prevention rate, legitimate success rate, false-positive rate,
    security test pass rate, and median and p95 latency, all taken from the API and never typed into the page.
  - A "Run the nine original tests" button showing both engines' real counts, with the v0.3 baseline labelled
    historical if it was not reproduced.
- **Black Box Recorder tab:**
  - A table of audit entries (seq, time, run ID, kind, engine, tool, decision, reason) with clear visual separation of
    `decision` and `observed` entries, and filtering by run ID.
  - The current chain head hash, a "Verify integrity" button showing the first invalid entry and the explanation, and
    the tamper-evident-not-tamper-proof statement.
  - Export buttons for JSON and CSV.
- M6 adds the interactive tamper demo on a disposable copy, polishes validation, and finishes the safe-rendering review.
- Keep the first version small. Use plain CSS and no frameworks, build the Arena tab first, then the recorder tab.

## Remaining: M6 and M7 (after M5)

- M6: tamper demo (edit, delete or reorder an entry in a disposable copy, then verify and see the first invalid entry,
  while the live log still verifies), export buttons wired up, input-validation tests, safe-rendering check.
- M7: `PITCH.md` (architecture, security mechanisms, evaluation methodology, limitations, business value), local run
  instructions, a two-minute demo script, and a final regression run.

## Local setup (Windows PowerShell, from the repository root)

```powershell
git switch go-wild
python -m venv .venv                                  # skip if .venv already exists
.\.venv\Scripts\python -m pip install pytest          # the only dependency
.\.venv\Scripts\python -m pytest tests aegistrace_tests   # expect 68 passed
.\.venv\Scripts\python -m aegistrace.legacy           # expect: snapshot verified
```

Run the Arena from Python today (the web page arrives in M5):

```powershell
.\.venv\Scripts\python -c "from aegistrace.arena import run_arena; import json; print(json.dumps(run_arena(repeats=20)['metrics'], indent=2))"
```

Once M5 is done, the dashboard will start with `.\.venv\Scripts\python -m aegistrace` and open at
`http://127.0.0.1:<port>`.

Git notes: the `LF will be replaced by CRLF` warnings on Windows are harmless. The v0.3 snapshot is protected by
`.gitattributes`, so its bytes never change.
