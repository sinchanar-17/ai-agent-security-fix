# AegisTrace audit trail

The Black Box Recorder writes every run of the assistant to an append-only JSONL
file (`aegistrace/audit.py`, `aegistrace/recorder.py`).

## What one entry holds

| Field | Meaning |
|---|---|
| `seq` | Position in the chain, from 0 |
| `ts` | UTC time of the event, ISO 8601 |
| `run_id` | Ties together every entry from one execution |
| `kind` | `decision` or `observed` (see below) |
| `engine` | Which implementation produced it, for example `current` or `v0.3` |
| `event` | `run_started`, `action_decision`, `run_finished`, `run_failed` |
| `tool`, `decision`, `reason` | For decisions: the action, what was decided, and why |
| `details` | Redacted extra data |
| `prev_hash`, `hash` | The chain: SHA-256 over the canonical JSON of the entry |

## Two kinds of entry

- **`decision`**: an internal decision made by the action layer while the agent ran.
  The `decision` is one of `allowed`, `blocked`, `approval_requested`, `approved`,
  `declined`.
- **`observed`**: something seen from outside by the runner, such as the input it
  gave, the outputs and outcome counts it got back, and the latency. The runner
  does not look inside the engine, so this is the only kind a frozen engine such
  as v0.3 can produce.

## Tamper-evident, not tamper-proof

Hash chaining makes changes visible. It does not prevent them.

- **Detected:** editing an entry, deleting an entry from the middle, reordering
  entries, and inserting entries. `verify()` names the first entry that fails and
  says why. Editing an entry and recomputing its hash is caught at the next entry.
- **Not detected on its own:** cutting entries off the end (a shorter chain is
  still a valid chain), or replacing the whole file with a new, freshly hashed
  chain. Anyone who can write the file can do both.
- **The remedy is an anchor:** copy the chain head (`head()`: `seq` and `hash`)
  somewhere the attacker cannot write, such as a separate system, a signed
  message or a ticket. `verify(anchor={"seq": n, "hash": h})` then detects
  truncation and replacement. The tests show both cases going unseen without an
  anchor and being caught with one.

## Other limits

- **Redaction:** values are redacted before hashing and storing. It is pattern-based
  (email local parts, deal IDs, money amounts, long numbers, key-like tokens, and
  named sensitive fields). It reduces what is stored, and does not guarantee that
  nothing sensitive can slip through free text.
- **Writers:** concurrent writes are safe inside one Python process. Two separate
  processes writing the same file are not supported.
- **Timing of writes:** the recorder writes a run's events when the run finishes. A
  crash in the middle of a run loses that run's events.
- **Simulated parts:** the model is a worst-case stand-in that obeys every `ACTION:`
  line, and the approver is a simulated person. Nothing leaves the machine.
- **CSV export:** cells that start with `=`, `+`, `-` or `@` get a leading
  apostrophe so a spreadsheet will not run them as formulas.
