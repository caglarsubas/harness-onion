# One pytest diagnostics record for each passed test (MET-PERF-051)

Evidence class `SOURCE_DELTA_ONLY`. Owner decision: "Yes, one line per passed test". The packet's slot and the
accepted main that it stands on are in `limits.json`.

## Why

`ci/pytest_diagnostics.py` may write 140,000 records in one session. Version 2 (MET-PERF-043) writes one END for each
phase, so a passing suite fits at most 46,666 tests. The suite grows with every packet.

## The change

One module, every cap of MET-PERF-043 unchanged. Records become version 3:

- **PASSED:** a test whose setup, call and teardown all passed, none as an expected failure, writes one record at the
  end of its teardown: `node`, and `durationUs` and `tUs` as lists of three.
- **END:** every other phase keeps its own record, as in version 2. A setup or call that was held back and then written
  late carries `held: true` and its own times.
- **Held tests:** the writer holds at most 64 open tests (`MAX_HELD_TESTS`). A 65th is written phase by phase; nothing
  is lost.
- **Phase limit:** one session has at most twice `event_limit` phases (280,000), because the reader accepts no
  larger count. One more is `EVENT_LIMIT`.
- **Errors:** an error that does not come from writing first writes the held phases. An error from writing drops them,
  and `dropped` counts each.
- **SESSION_END** writes its five counts as at most 280,000, so a run that hit the phase limit still has a readable end.
- **The reader** (`summarize_nested`, summary `planeon.pytest-diagnostic-summary/v3`) accepts version 3 only. It counts
  a PASSED as three phases and has one new member, `passedTests`.

## Limits

By the rules: 93,333 tests if all pass, 46,666 if every test writes three records. `limits.json` holds the counts of
one run of the real module with a counting sink and a set clock; they are the same.

In MET-PERF-043's worst case (call failed, teardown error, labels of 70 characters) the byte cap binds. There the held
setup adds 12 bytes for each test, so 38,930 tests fit, 584 fewer than the 39,514 of version 2. The suite already
has more tests than either number. A run of that kind has failed anyway; what the cap costs there is the rest of its
log.

## Consumers

- `conftest.py` and `ci/parallel_suite.py` are unchanged: same calls, same order, same sink.
- `ci/chain_checkpoint.py`'s `dry-run-compare` still reads END records only. It would show a test with only a PASSED
  record as "not run in this session". The command is not in use: the ledger's `shadowIn` is `verify`, where the reader
  gets pytest's own reports. **Whoever sets `shadowIn` back must teach it PASSED first.**
- Tools outside the repository that add up END records must read PASSED as three passed phases.

The records of MET-PERF-041 (`architecture/diagnostic-caps/`) and MET-PERF-043 (`architecture/diagnostic-end-only/`)
stay byte for byte; their pins of the older module are read through this packet's history layer.

## Residual

A hard kill (no `finish`) loses the finished phases of the tests that were open, two at most for each. The log then has
no SESSION_END and reads as INCOMPLETE. A test without a record was open or had not begun; the log does not say which.

Phases that are held back are written when a test is no longer plain, or at the end of the session, after the nodes
that the parent runs. After a kill, and the verify's own cap is one, up to two finished phases of each open test are
missing; for a node that the parent runs, all its finished phases are.

## Non-claims

No cap, verifier, argv or acceptance change; no speed-up claimed; nothing installed.
