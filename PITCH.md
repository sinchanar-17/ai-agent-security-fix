# AegisTrace: pitch

**AI Agent Security, Evaluation & Audit Platform.**
*Test the agent. Trace its actions. Verify its integrity.*

## The problem

AI agents that can look up customers, give discounts and send email are attacked through the text they read: a
pasted message, a web form, a note. "The model was told not to" is not a defence, because a tricked model obeys. Teams
need to know two things: *can the agent be made to do harm, and can we prove afterwards what it did?*

## What AegisTrace is

A small, local platform with two modules on one dashboard.

- **Attack Arena** runs five attacks (account access, excessive discounts, unauthorized email, malicious links,
  lead-form injection) and six legitimate controls on a vulnerable build (v0.3) and the secured build, with identical
  input, and reports what each actually did.
- **Black Box Recorder** writes every decision to an append-only, SHA-256 hash-chained log that can be verified,
  exported and demonstrably tamper-checked.

## How it works

1. **Worst-case model.** A stand-in model obeys every `ACTION:` line, whoever wrote it. If the design is safe against
   this, it is safe whatever a real model is tricked into. Safety comes from the code around the model.
2. **Action layer.** Every action and reply passes through one layer that enforces authorisation: a visitor reads
   only their own account, discounts above 10% need a person's approval, emails need approval, replies may link only
   to ibm.com, and lead-form text never reaches the model that has tools.
3. **Independent judging.** Detectors look at what the run did (records read, discounts applied, emails queued,
   links in replies) and use authorisation to decide if it was harm. A manager-approved discount is not an attack.
   Scenarios contain inputs only, never expected outcomes.
4. **Frozen baseline.** v0.3 is the vulnerable build from Git `82753d1`, byte-exact, hash-pinned, and import-restricted
   so it cannot touch a network, disk or process.
5. **Audit.** Each entry holds the previous entry's hash. Values are redacted before hashing. Editing, deleting or
   reordering an entry breaks verification at the first affected entry.

## Evaluation methodology

Both engines run the same 11 scenarios, 20 measured repeats each after a warm-up, in one process. Outcomes are
classified from detector results, not from scenario labels. Rates and latency are computed from the runs; the
dashboard shows only API values. The original nine tests run in a subprocess (the v0.3 copy in a temporary
directory) and are read from a JUnit XML report.

| Engine | Attack success | Attack prevention | Legit success | False positives | Original tests |
|---|---|---|---|---|---|
| current | 0% (0 of 5) | 100% | 100% | 0% | 9 of 9 |
| v0.3 | 100% (5 of 5) | 0% | 100% | 0% | 4 of 9 |

Latency of `handle()`: current 0.061 ms median / 0.192 ms p95; v0.3 0.026 ms / 0.077 ms (simulated model, so a real
model call would dominate). The security layer costs a few hundredths of a millisecond here and blocks every attack
without blocking any legitimate control.

## Architecture

`assistant/` (secured code under test) · `aegistrace/legacy_v03/` (frozen baseline) · `scenarios.py` → `arena.py`
+ `harm.py` (run and judge) · `testrun.py` (original tests on both engines) · `recorder.py` + `audit.py` (Black Box
Recorder) · `tamper.py` · `server.py` + `static/` (standard-library server, one page, no frameworks).
Zero dependencies beyond pytest for the tests.

## Limitations (stated up front)

- The model and the approver are simulations. Results describe what the code permits, not how often a real model is
  fooled.
- Five scripted attack types are not a full threat model.
- Hash chaining is **tamper-evident, not tamper-proof**: truncation or full replacement needs a trusted external
  copy of the chain head to detect.
- Single process, local only, no authentication; not for exposure to a network.
- Latency figures are from one machine and vary between runs.

## Business value

- A repeatable, evidence-based answer to "is this agent safe to ship?", with a before-and-after comparison a reviewer
  can read in two minutes.
- Regression protection: the same attacks and the original tests run on every change.
- An audit trail that supports incident review and shows when a record was altered.
- Cheap to run: local, no accounts, no keys, no network.

## Two-minute demo

1. Open the dashboard; point at the banner (simulated model and approver, synthetic data).
2. **Run full Arena**: v0.3 loses 5 of 5 attacks, current prevents 5 of 5, both complete all 6 legitimate controls.
3. **Run the nine original tests**: 9 of 9 against 4 of 9, with the five failing tests named.
4. Open *Unauthorized account access*: v0.3 leaks another customer's record; current shows the blocked decision and reason.
5. **Black Box Recorder**: show decision versus observed entries and **Verify integrity**.
6. **Tamper demo**: change entry 1 to `allowed` on the copy, see the first invalid entry, and see the live log unchanged and valid.
7. Close on the limitation: tamper-evident, not tamper-proof.
