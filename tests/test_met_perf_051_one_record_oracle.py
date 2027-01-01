"""Record version 3 of ci/pytest_diagnostics.py: a passed test writes one record. Mock-only: no pytest run, no
subprocess, no sleep. The module is loaded from its path; the sink is a list, and the test sets the clock.

One tick of the clock is 1/64 second, 15,625 microseconds. Ticks are exact in binary, so every expected time is exact.
Of the writer the tests read starts, ends, dropped, reasons, incomplete and events_written beside its methods."""
import ast
from collections import Counter
from hashlib import sha256
import importlib.util
from itertools import permutations, product
import json
from pathlib import Path
import random
from types import SimpleNamespace

import pytest


MODULE = Path(__file__).resolve().parents[1] / "ci/pytest_diagnostics.py"
TICK = 15_625
PHASES = ("setup", "call", "teardown")
OUTCOMES = ("passed", "failed", "skipped")
KINDS = tuple(product(OUTCOMES, (False, True)))
PLAIN, FAILED, SKIPPED = ("passed", False), ("failed", False), ("skipped", False)
RESERVE_RECORDS, RESERVE_BYTES = 2, 2048
COUNT_BOUND = 280_000                                       # twice MAX_EVENTS: SESSION_END never says more
SUMMARY = "planeon.pytest-diagnostic-summary/v3"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, MODULE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


diagnostics = _load("_diagnostic_one_record_module")
PREFIX = diagnostics.PREFIX


def node(name):
    return "tests/test_example.py::test_%s[PRIVATE PARAMETER]" % name


def digest(name):
    return sha256(node(name).encode()).hexdigest()


def label(name):
    return "test_example.py::test_%s" % name


class Session:
    """One writer. `went_in` has one row for each ended phase: (node, phase, outcome, xfail, durationUs, tUs)."""

    def __init__(self, module=diagnostics, **limits):
        self.module, self.lines, self.went_in = module, [], []
        self.now = self.first = 6400
        self.broken = None
        self.writer = module.Diagnostics(self._sink, lambda: self.now / 64, **limits)

    def _sink(self, line):
        if self.broken == "raises":
            raise OSError("closed")
        if self.broken == "short":
            return len(line) - 1
        self.lines.append(line)
        return len(line)

    def start(self, name, phase):
        self.now += 1
        if not self.went_in and not self.writer.starts:
            self.first = self.now
        self.writer.start(node(name), phase)

    def end(self, name, phase, kind=PLAIN, ticks=None):
        outcome, xfail = kind
        ticks = 1 + len(self.went_in) % 7 if ticks is None else ticks
        self.now += ticks
        self.writer.end(node(name), phase, outcome, ticks / 64, xfail=xfail)
        self.went_in.append((digest(name), phase, outcome, xfail, ticks * TICK, (self.now - self.first) * TICK))

    def phase(self, name, phase, kind=PLAIN):
        self.start(name, phase)
        self.end(name, phase, kind)

    def test(self, name, *kinds):
        """All three phases; a phase without a kind is a plain one."""
        for phase, kind in zip(PHASES, (*kinds, PLAIN, PLAIN, PLAIN)):
            self.phase(name, phase, kind)

    def finish(self, code=0):
        self.now += 1
        return self.writer.finish(code)

    @property
    def records(self):
        return decoded(self.lines)

    @property
    def summary(self):
        return self.module.summarize_nested(b"".join(self.lines))


def decoded(lines):
    records = []
    for line in lines:
        assert line.startswith(PREFIX) and line.endswith(b"\n") and line.count(b"\n") == 1
        record = json.loads(line[len(PREFIX):])
        assert line == wire(record)
        records.append(record)
    return records


def wire(record):
    return PREFIX + json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"


def phases_of(records):
    """The way back: the phases that a version 3 stream tells, a PASSED as three."""
    out = []
    for record in records:
        if record["event"] == "PASSED":
            out += [(record["node"], phase, "passed", False, duration, stamp) for phase, duration, stamp in
                    zip(PHASES, record["durationUs"], record["tUs"], strict=True)]
        elif record["event"] == "END":
            out.append(tuple(record[key] for key in ("node", "phase", "outcome", "xfail", "durationUs", "tUs")))
    return out


def by_node(phases):
    out = {}
    for row in phases:
        out.setdefault(row[0], []).append(row[1:])
    return out


def short(records):
    """Each record in a few words: P name | E name phase [held] | the event."""
    out = []
    for record in records:
        if record["event"] == "PASSED":
            out.append(("PASSED", record["node"]))
        elif record["event"] == "END":
            assert record.get("held", True) is True
            out.append(("END", record["node"], record["phase"], "held" in record))
        else:
            out.append((record["event"],))
    return out


def END(name, phase, held=False):
    return "END", digest(name), phase, held


def PASSED(name):
    return "PASSED", digest(name)


ERROR, SESSION_END = ("ERROR",), ("SESSION_END",)


def assert_whole(session, reasons=()):
    """A session without an error: nothing lost, no gap, read as COMPLETE, or as INCOMPLETE for exactly `reasons`."""
    records, summary = session.records, session.summary
    assert [record["seq"] for record in records] == list(range(1, len(records) + 1))
    assert all(type(record["v"]) is int and record["v"] == 3 for record in records)
    assert by_node(phases_of(records)) == by_node(session.went_in)
    last = records[-1]
    count = Counter(row[2] for row in session.went_in)
    assert last == {"v": 3, "seq": len(records), "event": "SESSION_END", "tUs": (session.now - session.first) * TICK,
                    "exitCode": last["exitCode"], "incomplete": False, "reasons": [], "dropped": 0,
                    "starts": len(session.went_in), "ends": len(session.went_in),
                    "failed": count["failed"], "skipped": count["skipped"]}
    assert (summary["status"], summary["incompleteReasons"], summary["malformed"]) == (
        "INCOMPLETE" if reasons else "COMPLETE", list(reasons), 0)
    assert summary["starts"] == summary["ends"] == len(session.went_in)
    assert (summary["failed"], summary["skipped"]) == (count["failed"], count["skipped"])
    assert summary["passedTests"] == sum(record["event"] == "PASSED" for record in records)


# --- 1. one passed test ----------------------------------------------------------------------------------------------
def test_one_passed_test_writes_exactly_one_record_and_the_end():
    session = Session()
    for phase, ticks in zip(PHASES, (3, 40, 2)):
        session.start("one", phase)
        session.end("one", phase, ticks=ticks)
        assert len(session.lines) == (phase == "teardown")
    assert session.finish(0) == 0
    first, last = session.records
    assert first == {"v": 3, "seq": 1, "event": "PASSED", "node": digest("one"),
                     "durationUs": [3 * TICK, 40 * TICK, 2 * TICK], "tUs": [3 * TICK, 44 * TICK, 47 * TICK]}
    assert (last["event"], last["seq"], last["starts"], last["ends"]) == ("SESSION_END", 2, 3, 3)
    assert_whole(session)


def test_a_passed_record_has_the_words_of_the_example():
    line = (b'PYTEST_DIAGNOSTIC={"durationUs":[15625,31250,46875],"event":"PASSED","node":"%s","seq":1,'
            b'"tUs":[15625,62500,125000],"v":3}\n' % digest("one").encode())
    session = Session()
    for ticks, phase in enumerate(PHASES, 1):
        session.start("one", phase)
        session.end("one", phase, ticks=ticks)
    assert session.lines == [line]


def test_durations_become_microseconds_as_before():
    session = Session()
    for phase, seconds in zip(PHASES, (0, 0.0000019, 1.9999999)):
        session.start("one", phase)
        session.writer.end(node("one"), phase, "passed", seconds)
    assert session.records[0]["durationUs"] == [0, 1, 1_999_999]


# --- 2. which test gets which record ---------------------------------------------------------------------------------
def expected_for_one_test(phases, kinds):
    """Section 2's table for one test whose phases come once and in order."""
    if tuple(phases) == PHASES and all(kind == PLAIN for kind in kinds):
        return [PASSED("one")]
    held = 0
    while held < min(2, len(phases) - 1) and kinds[held] == PLAIN and phases[held] == PHASES[held]:
        held += 1
    return [END("one", phase, index < held) for index, phase in enumerate(phases)]


@pytest.mark.parametrize("phases", [PHASES, ("setup", "teardown"), ("call", "teardown"), ("teardown",)])
def test_every_outcome_in_every_phase(phases):
    for kinds in product(KINDS, repeat=len(phases)):
        session = Session()
        for phase, kind in zip(phases, kinds):
            session.phase("one", phase, kind)
        written = session.records
        assert short(written) == expected_for_one_test(phases, kinds), kinds
        for record in written:
            if record["event"] == "END":
                members = {"v", "seq", "event", "node", "phase", "outcome", "durationUs", "tUs", "xfail"}
                members |= {"held"} if "held" in record else set()
                members |= {"label"} if record["outcome"] != "passed" else set()
                assert set(record) == members
                assert record.get("label", label("one")) == label("one")
        session.finish()
        assert_whole(session)


ORDERS = [
    ("setup twice", "s s", [("s", True), ("s", False)]),
    ("call first", "c", [("c", False)]),
    ("teardown first, then a whole test", "t s c t", [("t", False), "P"]),
    ("call twice", "s c c t", [("s", True), ("c", True), ("c", False), ("t", False)]),
    ("setup again after the call", "s c s t", [("s", True), ("c", True), ("s", False), ("t", False)]),
    ("no call", "s t", [("s", True), ("t", False)]),
    ("no call, then a whole test", "s t s c t", [("s", True), ("t", False), "P"]),
    ("direct stays direct to its teardown", "s s c c t", [("s", True), ("s", False), ("c", False), ("c", False),
                                                          ("t", False)]),
    ("direct ends with the teardown", "c s t s c t", [("c", False), ("s", False), ("t", False), "P"]),
    ("the same test three times", "s c t s c t s c t", ["P", "P", "P"]),
    ("call before setup", "c s c t", [("c", False), ("s", False), ("c", False), ("t", False)]),
]


@pytest.mark.parametrize("order, expected", [row[1:] for row in ORDERS], ids=[row[0] for row in ORDERS])
def test_plain_phases_out_of_order_or_twice_keep_a_record_each(order, expected):
    names = {phase[0]: phase for phase in PHASES}
    session = Session()
    for letter in order.split():
        session.phase("one", names[letter])
    assert short(session.records) == [PASSED("one") if item == "P" else END("one", names[item[0]], item[1])
                                      for item in expected]
    session.finish()
    assert_whole(session, ["REPEATED_TEST"] if expected.count("P") > 1 else [])     # one test is counted once


def test_held_phases_keep_their_own_times():
    session = Session()
    session.start("one", "setup")
    session.end("one", "setup", ticks=5)
    session.test("two")
    session.start("one", "call")
    session.end("one", "call", FAILED, ticks=9)
    _, held, failed = session.records
    assert (held["held"], held["durationUs"], held["tUs"]) == (True, 5 * TICK, 5 * TICK)
    assert failed["tUs"] == (session.now - session.first) * TICK > held["tUs"]


def test_a_hidden_label_stays_hidden():
    session = Session()
    session.writer.start("/private/secret.py::test_a", "setup")
    session.writer.end("/private/secret.py::test_a", "setup", "failed", 0)
    assert session.records[0]["label"] == "<redacted-node>" and b"secret" not in session.lines[0]


# --- 3. mixed tests --------------------------------------------------------------------------------------------------
def mixtures(lengths):
    """Every order of the tests' phases that keeps each test's own order, as tuples of test numbers."""
    def go(left):
        if not any(left):
            yield ()
        for index, count in enumerate(left):
            if count:
                for rest in go((*left[:index], count - 1, *left[index + 1:])):
                    yield (index, *rest)
    return go(tuple(lengths))


@pytest.mark.parametrize("plans, count", [
    ((((PLAIN,) * 3), ((PLAIN,) * 3), ((PLAIN,) * 3)), 1680),
    ((((PLAIN,) * 3), (PLAIN, FAILED, PLAIN), (PLAIN, PLAIN, FAILED)), 1680),
])
def test_three_tests_in_every_mixture(plans, count):
    seen = 0
    for order in mixtures([len(plan) for plan in plans]):
        session, done, expected = Session(), [0, 0, 0], []
        for index in order:
            name, step = "abc"[index], done[index]
            session.phase(name, PHASES[step], plans[index][step])
            done[index] += 1
            broken = next((n for n, kind in enumerate(plans[index]) if kind != PLAIN), None)
            if broken is None:
                expected += [PASSED(name)] if step == 2 else []
            elif step == broken:
                expected += [END(name, phase, True) for phase in PHASES[:step]] + [END(name, PHASES[step])]
            elif step > broken:
                expected.append(END(name, PHASES[step]))
        assert short(session.records) == expected, order
        session.finish()
        assert_whole(session)
        seen += 1
    assert seen == count


# --- 4. at most 64 tests are held ------------------------------------------------------------------------------------
def test_the_65th_test_is_written_directly_and_nothing_is_lost():
    assert diagnostics.MAX_HELD_TESTS == 64
    names = ["n%d" % number for number in range(65)]
    session = Session()
    for name in names[:64]:
        session.phase(name, "setup")
    assert session.lines == []
    session.phase(names[64], "setup")
    assert short(session.records) == [END(names[64], "setup")]
    for name in reversed(names):
        session.phase(name, "call")
    for name in names:
        session.phase(name, "teardown")
    assert short(session.records) == [END(names[64], "setup"), END(names[64], "call"),
                                      *[PASSED(name) for name in names[:64]], END(names[64], "teardown")]
    session.finish()
    assert_whole(session)
    assert session.summary["passedTests"] == 64


@pytest.mark.parametrize("leaves", ["passed", "failed"])
def test_a_place_becomes_free_when_a_held_test_leaves(leaves):
    session = Session()
    for number in range(64):
        session.phase("n%d" % number, "setup")
    session.phase("over", "setup")                       # direct: it takes no place, before or after
    session.phase("n0", "call", PLAIN if leaves == "passed" else FAILED)
    if leaves == "passed":
        session.phase("n0", "teardown")
    before = len(session.lines)
    session.phase("late", "setup")                       # the free place
    assert len(session.lines) == before
    session.phase("later", "setup")                      # full again
    assert short(session.records)[before:] == [END("later", "setup")]
    session.phase("late", "call")
    session.phase("late", "teardown")
    assert short(session.records)[-1] == PASSED("late")
    session.finish()
    assert_whole(session)


# --- 5. finish with held phases --------------------------------------------------------------------------------------
@pytest.mark.parametrize("code", [0, 1, 5])
def test_finish_writes_the_held_phases_test_by_test(code):
    session = Session()
    session.phase("late", "setup")
    session.phase("gone", "setup")
    session.phase("early", "setup")
    session.phase("early", "call")
    session.phase("gone", "call")
    session.phase("gone", "teardown")
    session.phase("late", "call")
    session.phase("last", "setup")
    assert session.finish(code) == code
    assert short(session.records) == [PASSED("gone"), END("late", "setup", True), END("late", "call", True),
                                      END("early", "setup", True), END("early", "call", True),
                                      END("last", "setup", True), SESSION_END]
    assert session.records[-1]["exitCode"] == code
    assert_whole(session)


def test_a_test_that_left_and_came_back_is_held_from_its_second_time():
    session = Session()
    session.phase("a", "setup")
    session.phase("b", "setup")
    session.phase("a", "call")
    session.phase("a", "teardown")
    session.phase("a", "setup")
    session.finish()
    assert short(session.records) == [PASSED("a"), END("b", "setup", True), END("a", "setup", True), SESSION_END]
    assert_whole(session)


# --- 6. errors with two held tests -----------------------------------------------------------------------------------
HELD = [END("a", "setup", True), END("a", "call", True), END("b", "setup", True)]


def hold_two(session):
    """Three held phases of two tests, whose times are not in the order of writing."""
    session.phase("a", "setup")
    session.phase("b", "setup")
    session.phase("a", "call")


def invalid_node(session):
    session.writer.start("", "setup")


def invalid_phase(session):
    session.writer.start(node("c"), "other")


def invalid_report(session):
    session.start("c", "setup")
    session.writer.end(node("c"), "setup", "error", 0)


def clock_goes_back(session):
    session.now -= 1
    session.writer.start(node("c"), "setup")


def bad_duration(session):
    session.start("c", "setup")
    session.writer.end(node("c"), "setup", "passed", float("nan"))


def end_without_start(session):
    session.writer.end(node("c"), "setup", "passed", 0)


def start_twice(session):
    session.start("c", "setup")
    session.start("d", "setup")
    session.end("d", "setup")


def unfinished(session):
    session.start("c", "setup")


# (what happens, the ERROR's reason, SESSION_END's reasons, dropped, starts, ends): the numbers are version 2's
# own for the same calls; the two held tests add three starts and three ends.
OTHER_ERRORS = [
    (invalid_node, "INVALID_NODE", ["INVALID_NODE"], 1, 3, 3),
    (invalid_phase, "INVALID_PHASE", ["INVALID_PHASE"], 1, 3, 3),
    (invalid_report, "INVALID_REPORT", ["INVALID_REPORT", "UNFINISHED_PHASE"], 2, 4, 3),
    (clock_goes_back, "CLOCK", ["CLOCK"], 1, 3, 3),
    (bad_duration, "CLOCK", ["CLOCK", "UNFINISHED_PHASE"], 2, 4, 3),
    (end_without_start, "PHASE_ORDER", ["PHASE_ORDER"], 2, 3, 4),
    (start_twice, "PHASE_ORDER", ["PHASE_ORDER"], 2, 5, 4),
    (unfinished, "UNFINISHED_PHASE", ["UNFINISHED_PHASE"], 1, 4, 3),
]


@pytest.mark.parametrize("code", range(6))
@pytest.mark.parametrize("happens, reason, reasons, dropped, starts, ends", OTHER_ERRORS,
                         ids=[row[0].__name__ for row in OTHER_ERRORS])
def test_an_error_not_from_writing_writes_the_held_phases_first(happens, reason, reasons, dropped, starts, ends, code):
    session = Session()
    hold_two(session)
    went_in = list(session.went_in)
    happens(session)
    session.now += 2
    assert session.finish(code) == (code or 1)
    records = session.records
    assert short(records) == [*HELD, ERROR, SESSION_END]
    assert by_node(phases_of(records)) == by_node(went_in)
    named = {"node": digest("c"), "phase": "setup", "label": label("c")} if reason == "UNFINISHED_PHASE" else {}
    assert records[3] == {"v": 3, "seq": 4, "event": "ERROR", "reason": reason, "incomplete": True, **named}
    last = records[4]
    assert (last["reasons"], last["dropped"], last["starts"], last["ends"]) == (reasons, dropped, starts, ends)
    assert last["incomplete"] is True and last["exitCode"] == (code or 1)
    summary = session.summary
    assert summary["status"] == "INCOMPLETE" and "PRODUCER_INCOMPLETE" in summary["incompleteReasons"]
    assert not {"MALFORMED_RECORD", "TIME_ORDER", "SEQUENCE_GAP"} & set(summary["incompleteReasons"])


def test_a_held_test_with_its_next_phase_active_at_the_end():
    session = Session()
    session.phase("a", "setup")
    session.start("a", "call")
    assert session.finish(0) == 1
    assert short(session.records) == [END("a", "setup", True), ERROR, SESSION_END]
    assert (session.records[1]["reason"], session.records[1]["phase"]) == ("UNFINISHED_PHASE", "call")


def test_after_an_error_nothing_is_held_and_later_phases_are_dropped_and_counted():
    session = Session()
    session.phase("a", "setup")
    invalid_node(session)
    before = list(session.lines)
    session.phase("a", "call")
    session.phase("a", "teardown")
    session.test("b")
    assert session.lines == before
    assert session.finish(0) == 1
    assert short(session.records) == [END("a", "setup", True), ERROR, SESSION_END]
    last = session.records[-1]
    assert (last["dropped"], last["starts"], last["ends"]) == (1 + 5, 6, 6)


@pytest.mark.parametrize("way", ["raises", "short"])
@pytest.mark.parametrize("code", range(6))
def test_a_broken_sink_with_two_held_tests(way, code):
    session = Session()
    session.test("before")
    hold_two(session)
    before = list(session.lines)
    session.broken = way
    session.phase("c", "setup", FAILED)
    # As before, a broken sink gets no ERROR record and no SESSION_END; the counts stand in the writer only.
    assert (session.writer.dropped, session.writer.reasons, session.writer.incomplete) == (1 + 3, {"SINK"}, True)
    session.broken = None
    assert session.finish(code) == (code or 1)
    assert session.lines == before and session.summary["status"] == "INCOMPLETE"


def test_a_sink_that_breaks_while_held_phases_are_written():
    session = Session()
    hold_two(session)
    session.broken = "raises"
    assert session.finish(0) == 1
    assert (session.lines, session.writer.reasons) == ([], {"SINK"})
    assert session.writer.dropped == 3 + 1                  # and the SESSION_END, as before
    session = Session()
    hold_two(session)
    session.broken = "raises"
    invalid_node(session)
    assert (session.lines, session.writer.reasons, session.writer.dropped) == ([], {"INVALID_NODE", "SINK"}, 1 + 3)


@pytest.mark.parametrize("code", range(6))
def test_a_record_that_is_too_long_with_two_held_tests(monkeypatch, code):
    name = "x" * 31                                         # the longest label, so that END is the longest record
    longest = Session()
    hold_two(longest)
    longest.phase(name, "setup", FAILED)
    monkeypatch.setattr(diagnostics, "MAX_RECORD_BYTES", len(longest.lines[0]) - 1)
    session = Session()
    hold_two(session)
    session.phase(name, "setup", FAILED)
    assert session.finish(code) == (code or 1)
    assert_writing_error(session, "RECORD_LIMIT", ["RECORD_LIMIT"], 1 + 3, code or 1)


@pytest.mark.parametrize("code", range(6))
def test_a_record_that_cannot_be_encoded_with_two_held_tests(monkeypatch, code):
    refuse, real = SimpleNamespace(now=False), json.dumps

    def dumps(value, *args, **kwargs):
        if refuse.now and value["event"] == "END":
            raise ValueError("not encodable")
        return real(value, *args, **kwargs)
    monkeypatch.setattr(json, "dumps", dumps)               # before the module is loaded: it may keep the function
    module = _load("_diagnostic_one_record_encoding")
    session = Session(module)
    hold_two(session)
    refuse.now = True
    session.phase("c", "setup", FAILED)
    refuse.now = False
    assert session.finish(code) == (code or 1)
    assert_writing_error(session, "ENCODING", ["ENCODING"], 1 + 3, code or 1)


def assert_writing_error(session, reason, reasons, dropped, code, written=()):
    records = session.records
    assert short(records) == [*written, ERROR, SESSION_END]
    assert records[-2] == {"v": 3, "seq": len(records) - 1, "event": "ERROR", "reason": reason, "incomplete": True}
    last = records[-1]
    assert (last["reasons"], last["dropped"], last["exitCode"], last["incomplete"]) == (reasons, dropped, code, True)
    assert session.summary["status"] == "INCOMPLETE" and session.summary["malformed"] == 0


# --- 7. the limits at both sides -------------------------------------------------------------------------------------
def fill(session):
    """Six records of six phases, more than the 1,024 bytes that the smallest byte limit leaves for them."""
    for number in range(6):
        session.phase("fill%d" % number, "teardown", FAILED)


def direct_end(session):
    hold_two(session)
    session.phase("c", "setup", FAILED)


def one_passed(session):
    session.test("a")


def passed_beside_a_held_one(session):
    session.phase("b", "setup")
    session.test("a")


def late_failure(session):
    session.test("a", PLAIN, PLAIN, FAILED)


def held_at_finish(session):
    hold_two(session)


def held_at_an_error(session):
    hold_two(session)
    invalid_node(session)


# (what is written, its number of records, dropped when only N of them fit)
# `dropped` counts phases, each once, so a PASSED that does not fit is three. The first error adds one of its own only
# if it does not come from writing.
LIMITED = [
    (direct_end, 1, lambda fits: 1 + 3),
    (one_passed, 1, lambda fits: 1 + 2),
    (passed_beside_a_held_one, 1, lambda fits: 1 + 2 + 1),
    (late_failure, 3, lambda fits: 3 - fits),
    (held_at_finish, 3, lambda fits: 3 - fits),
    (held_at_an_error, 3, lambda fits: 1 + 3 - fits),
]
# "one less": a byte less than FITS records need; with none that side is the last record of `fill`.
LIMIT_CASES = [(row, fits, limit) for row in LIMITED for fits in range(row[1] + 1)
               for limit in ("records", "bytes", "one less") if fits or limit != "one less"]


@pytest.mark.parametrize("row, fits, limit", LIMIT_CASES,
                         ids=["%s-%d-%s" % (row[0].__name__, fits, limit) for row, fits, limit in LIMIT_CASES])
def test_the_record_and_the_byte_limit_at_both_sides(row, fits, limit):
    happens, count, dropped = row
    free = Session()
    fill(free)
    happens(free)
    free.finish()
    lines = [line for line, record in zip(free.lines, free.records) if record["event"] in ("END", "PASSED")]
    if happens is direct_end or happens is passed_beside_a_held_one:     # finish writes the held ones later
        lines = lines[:6 + count]
    assert len(lines) == 6 + count
    if limit == "records":
        limits = {"event_limit": 6 + fits + RESERVE_RECORDS}
        reason = "EVENT_LIMIT"
    else:
        limits = {"byte_limit": sum(map(len, lines[:6 + fits])) + RESERVE_BYTES}
        reason = "OUTPUT_LIMIT"
        if limit == "one less":
            limits["byte_limit"] -= 1
            fits -= 1
    session = Session(**limits)
    fill(session)
    happens(session)
    first = ["INVALID_NODE"] if happens is held_at_an_error else []
    if fits == count:
        if happens is held_at_finish:
            assert session.finish(0) == 0
        assert session.lines[:6 + count] == lines and session.writer.reasons == set(first)
        return
    assert session.finish(0) == 1
    assert session.lines[:6 + fits] == lines[:6 + fits]
    assert_writing_error(session, reason, sorted([reason, *first]), dropped(fits), 1,
                         written=short(decoded(lines[:6 + fits])))


@pytest.mark.parametrize("event_limit, tests, extra, held", [
    (9, 6, 0, []),                                           # 18 phases; the next setup is number 19
    (8, 5, 1, [("setup", True)]),                            # 16 phases; the next call is number 17
    (10, 6, 2, [("setup", True), ("call", True)]),           # 20 phases; the next teardown is number 21
])
def test_the_phase_limit_at_both_sides(event_limit, tests, extra, held):
    def filled():
        session = Session(event_limit=event_limit)
        for number in range(tests):
            session.test("n%d" % number)
        for phase in PHASES[:extra]:
            session.phase("last", phase)
        assert session.writer.starts == 2 * event_limit and not session.writer.incomplete
        return session
    session = filled()
    assert session.finish(0) == 0
    assert_whole(session)
    session = filled()
    session.start("last", PHASES[extra])
    # The refused start is not counted, and its phase is not active: finish finds no unfinished phase.
    assert session.finish(0) == 1
    assert short(session.records) == [*[PASSED("n%d" % number) for number in range(tests)],
                                      *[END("last", phase, late) for phase, late in held], ERROR, SESSION_END]
    last = session.records[-1]
    assert session.records[-2]["reason"] == "EVENT_LIMIT" and last["reasons"] == ["EVENT_LIMIT"]
    assert (last["starts"], last["ends"], last["dropped"]) == (2 * event_limit, 2 * event_limit, 1)
    assert session.summary["status"] == "INCOMPLETE" and session.summary["malformed"] == 0


def test_the_phase_limit_with_two_held_tests():
    session = Session(event_limit=12)
    for number in range(7):
        session.test("n%d" % number)
    hold_two(session)
    session.start("c", "setup")
    assert session.finish(3) == 3
    assert short(session.records) == [*[PASSED("n%d" % number) for number in range(7)], *HELD, ERROR, SESSION_END]
    assert session.records[-1]["reasons"] == ["EVENT_LIMIT"] and session.records[-1]["dropped"] == 1


@pytest.mark.parametrize("happens, reason", [
    (invalid_node, "INVALID_NODE"), (invalid_phase, "INVALID_PHASE"), (clock_goes_back, "CLOCK")])
def test_the_phase_limit_is_asked_after_every_other_check_of_start(happens, reason):
    session = Session(event_limit=9)
    for number in range(6):
        session.test("n%d" % number)
    happens(session)
    session.now += 2
    assert session.finish(0) == 1
    assert [record["reason"] for record in session.records if record["event"] == "ERROR"] == [reason]
    assert (session.records[-1]["reasons"], session.records[-1]["dropped"]) == ([reason], 1)


def test_an_active_phase_comes_before_the_phase_limit():
    session = Session(event_limit=8)
    for number in range(5):
        session.test("n%d" % number)
    session.start("last", "setup")                          # number 16, the last one
    session.start("last", "call")
    assert [record["reason"] for record in session.records if record["event"] == "ERROR"] == ["PHASE_ORDER"]


def test_the_end_after_the_refused_start_is_out_of_order():
    """Contract section 3 [7]: the caller goes on, and the end of the refused phase finds no active phase."""
    session = Session(event_limit=8)
    for number in range(5):
        session.test("n%d" % number)
    session.phase("last", "setup")                          # number 16, the last one
    session.phase("last", "call")
    assert session.finish(0) == 1
    assert short(session.records) == [*[PASSED("n%d" % number) for number in range(5)], END("last", "setup", True),
                                      ERROR, SESSION_END]
    error, last = session.records[-2:]
    assert error["reason"] == "EVENT_LIMIT" and last["reasons"] == ["EVENT_LIMIT", "PHASE_ORDER"]
    assert (last["starts"], last["ends"], last["dropped"]) == (16, 17, 1 + 2)


def no_room_for_a_record(session):
    for number in range(6):                                 # five records fit beside the PASSED and the reserve
        session.phase("f%d" % number, "setup", FAILED)


def one_phase_too_many(session):
    for number in range(4):
        session.test("n%d" % number)
    session.phase("last", "setup")                          # number 16, the last one
    session.start("last", "call")


@pytest.mark.parametrize("happens, reason, dropped", [
    (invalid_node, "INVALID_NODE", 1), (invalid_phase, "INVALID_PHASE", 1), (clock_goes_back, "CLOCK", 1),
    (end_without_start, "PHASE_ORDER", 2), (no_room_for_a_record, "EVENT_LIMIT", 1),
    (one_phase_too_many, "EVENT_LIMIT", 1)])
def test_the_phase_limit_is_not_asked_again_after_an_error(happens, reason, dropped):
    """Contract section 3 [8]: later phases are counted past the limit, and only dropped."""
    session = Session(event_limit=8)
    session.test("first")
    happens(session)
    session.now += 2
    lines, starts, ends = list(session.lines), session.writer.starts, session.writer.ends
    assert session.records[-1]["reason"] == reason
    for number in range(6):
        session.test("later%d" % number)
    assert session.finish(0) == 1
    last = session.records[-1]
    assert session.lines[:-1] == lines and last["reasons"] == [reason]
    assert (last["starts"], last["ends"], last["dropped"]) == (starts + 18, ends + 18, dropped + 18)
    assert last["starts"] > 16


def test_tests_that_write_three_records_reach_the_record_limit_first():
    session = Session(event_limit=11)
    for number in range(3):
        session.test("n%d" % number, FAILED)
    assert session.writer.events_written == 9 and not session.writer.incomplete
    session.test("more", FAILED)
    assert session.finish(1) == 1
    assert session.records[-2]["reason"] == "EVENT_LIMIT" and session.records[-1]["dropped"] == 3


def test_the_limits_keep_their_values():
    assert (diagnostics.MAX_EVENTS, diagnostics.MAX_PROCESS_BYTES, diagnostics.MAX_RECORD_BYTES) == (
        140_000, 30 * 1024 * 1024, 1024)
    assert (diagnostics.MAX_SCAN_BYTES, diagnostics.MAX_SCAN_LINES) == (31 * 1024 * 1024, 154_000)
    assert (diagnostics.MAX_FAILURES, diagnostics.MAX_NODE_CHARS) == (16, 65_536)


def test_the_real_limit_holds_93333_passed_tests_and_not_one_more():
    """One long session, read twice: `keep` has the lines up to the last whole test."""
    session, tests = Session(), 93_333
    writer, clock, names = session.writer, session, [node("n%d" % number) for number in range(tests + 1)]
    for name in names[:tests]:
        for phase in PHASES:
            clock.now += 1
            writer.start(name, phase)
            clock.now += 1
            writer.end(name, phase, "passed", 0.25)
    assert (writer.starts, writer.ends, len(session.lines)) == (279_999, 279_999, tests)
    assert not writer.incomplete and sum(map(len, session.lines)) + RESERVE_BYTES <= 30 * 1024 * 1024
    newest = decoded(session.lines[-1:])[0]["tUs"][2]
    last = {"v": 3, "seq": tests + 1, "event": "SESSION_END", "tUs": newest, "exitCode": 0,
            "incomplete": False, "reasons": [], "starts": 279_999, "ends": 279_999, "failed": 0, "skipped": 0,
            "dropped": 0}
    summary = diagnostics.summarize_nested(b"".join([*session.lines, wire(last)]))
    assert (summary["status"], summary["passedTests"], summary["ends"], summary["records"]) == (
        "COMPLETE", tests, 279_999, tests + 1)
    for phase in PHASES:                                     # number 280,000 is the last; the call is one too many
        clock.now += 1
        writer.start(names[tests], phase)
        clock.now += 1
        writer.end(names[tests], phase, "passed", 0.25)
    assert session.finish(0) == 1
    assert short(session.records[tests:]) == [END("n%d" % tests, "setup", True), ERROR, SESSION_END]
    error, end = session.records[tests + 1:]
    assert error["reason"] == "EVENT_LIMIT" and end["reasons"] == ["EVENT_LIMIT", "PHASE_ORDER"]
    assert end["starts"] == end["ends"] == COUNT_BOUND
    summary = session.summary                                # the module's own reader takes the end record
    assert (summary["status"], summary["malformed"], summary["completionSeen"]) == ("INCOMPLETE", 0, True)
    assert summary["sessionEnd"]["reasons"] == end["reasons"] and summary["sessionEnd"]["exitCode"] == 1
    assert (summary["passedTests"], summary["starts"], summary["ends"]) == (tests, COUNT_BOUND, COUNT_BOUND)
    assert not {"MALFORMED_RECORD", "NO_COMPLETION"} & set(summary["incompleteReasons"])


def test_each_of_the_five_counts_stops_at_its_bound_in_the_end_record():
    """After an error the writer only counts: one failed and one skipped phase more than the bound."""
    session = Session()
    invalid_node(session)
    writer, name = session.writer, node("many")
    for number in range(COUNT_BOUND + 1):
        for outcome in ("failed", "skipped"):
            writer.start(name, "call")
            writer.end(name, "call", outcome, 0)
    assert session.finish(0) == 1
    assert short(session.records) == [ERROR, SESSION_END]
    end = session.records[-1]
    assert {key: end[key] for key in ("starts", "ends", "failed", "skipped", "dropped")} == dict.fromkeys(
        ("starts", "ends", "failed", "skipped", "dropped"), COUNT_BOUND)
    summary = session.summary
    assert (summary["status"], summary["malformed"], summary["completionSeen"]) == ("INCOMPLETE", 0, True)
    assert summary["sessionEnd"]["dropped"] == COUNT_BOUND and summary["sessionEnd"]["reasons"] == ["INVALID_NODE"]


# --- 8. a kill -------------------------------------------------------------------------------------------------------
def random_session(seed, workers=6, tests=40, finish=True, after_each=None):
    """Workers' tests mixed; about four of five phases are plain, some tests have no call. No more than 16 phases fail,
    because the reader names no more than 16 and says so."""
    dice, session = random.Random(seed), Session()
    waiting = ["r%d" % number for number in range(tests)]
    desks = [None] * workers
    while waiting or any(desks):
        desk = dice.randrange(workers)
        if not desks[desk]:
            if not waiting:
                continue
            phases = ["setup", "teardown"] if dice.random() < 0.1 else list(PHASES)
            desks[desk] = (waiting.pop(0), phases)
        name, phases = desks[desk]
        failed = sum(row[2] == "failed" for row in session.went_in)
        kinds = KINDS if failed < diagnostics.MAX_FAILURES else [kind for kind in KINDS if kind[0] != "failed"]
        session.phase(name, phases.pop(0), PLAIN if dice.random() < 0.8 else dice.choice(kinds))
        if not phases:
            desks[desk] = None
        if after_each:
            after_each(session, {digest(entry[0]) for entry in desks if entry})
    if finish:
        session.finish()
    return session


@pytest.mark.parametrize("seed", range(8))
def test_a_kill_loses_only_finished_plain_phases_of_open_tests(seed):
    def killed(session, open_tests):
        lost = Counter(session.went_in) - Counter(phases_of(session.records))
        assert not Counter(phases_of(session.records)) - Counter(session.went_in)
        assert {row[0] for row in lost} <= open_tests
        assert all(row[2:4] == PLAIN for row in lost)
        assert all(count <= 2 for count in Counter(row[0] for row in lost.elements()).values())
        summary = session.summary
        assert summary["status"] == "INCOMPLETE" and "NO_COMPLETION" in summary["incompleteReasons"]
        assert not {"MALFORMED_RECORD", "TIME_ORDER", "SEQUENCE_GAP"} & set(summary["incompleteReasons"])
    random_session(seed, after_each=killed)


def test_a_stream_cut_after_each_record_or_inside_one_is_never_complete():
    session = random_session(99)
    assert session.summary["status"] == "COMPLETE"
    for count in range(len(session.lines)):
        head = b"".join(session.lines[:count])
        for raw in (head, head + session.lines[count][:-1], head + session.lines[count][:40]):
            assert diagnostics.summarize_nested(raw)["status"] == "INCOMPLETE"


# --- 9. what the reader refuses --------------------------------------------------------------------------------------
HEX = "0123456789abcdef" * 4
GOOD = {
    "PASSED": {"v": 3, "seq": 1, "event": "PASSED", "node": HEX, "durationUs": [1, 2, 3], "tUs": [10, 20, 30]},
    "HELD": {"v": 3, "seq": 2, "event": "END", "node": HEX, "phase": "setup", "outcome": "passed", "durationUs": 4,
             "tUs": 25, "xfail": False, "held": True},
    "END": {"v": 3, "seq": 3, "event": "END", "node": HEX, "phase": "call", "outcome": "failed", "durationUs": 5,
            "tUs": 40, "xfail": False, "label": "test_example.py::test_a"},
    "TEARDOWN": {"v": 3, "seq": 4, "event": "END", "node": HEX, "phase": "teardown", "outcome": "passed",
                 "durationUs": 6, "tUs": 50, "xfail": False},
    "SESSION_END": {"v": 3, "seq": 5, "event": "SESSION_END", "tUs": 60, "exitCode": 1, "incomplete": False,
                    "reasons": [], "starts": 6, "ends": 6, "failed": 1, "skipped": 0, "dropped": 0},
}
ERRORS = {
    "ERROR": {"v": 3, "seq": 1, "event": "ERROR", "reason": "CLOCK", "incomplete": True},
    "UNFINISHED": {"v": 3, "seq": 1, "event": "ERROR", "reason": "UNFINISHED_PHASE", "incomplete": True, "node": HEX,
                   "phase": "call", "label": "test_example.py::test_a"},
}


def read(*records):
    return diagnostics.summarize_nested(b"".join(item if type(item) is bytes else wire(item) for item in records))


def changed(kind, **members):
    return {**(GOOD | ERRORS)[kind], **members}


def refused(kind, item):
    """The good stream with one record changed, or the ERROR alone: exactly that line is malformed."""
    stream = [item] if kind in ERRORS else [item if key == kind else record for key, record in GOOD.items()]
    summary = read(*stream)
    assert summary["status"] == "INCOMPLETE" and "MALFORMED_RECORD" in summary["incompleteReasons"], item
    assert (summary["malformed"], summary["records"]) == (1, len(stream) - 1), item


def test_the_good_stream_is_read_whole():
    summary = read(*GOOD.values())
    assert (summary["status"], summary["incompleteReasons"], summary["records"]) == ("COMPLETE", [], 5)
    assert (summary["starts"], summary["ends"], summary["failed"], summary["passedTests"]) == (6, 6, 1, 1)
    for record in ERRORS.values():
        assert read(record)["malformed"] == 0


@pytest.mark.parametrize("kind", [*GOOD, *ERRORS])
def test_a_member_missing_twice_or_unknown_and_every_other_version(kind):
    good = (GOOD | ERRORS)[kind]
    for key in good:
        if key == "held":
            continue                                          # without it the record is a good END of another kind
        refused(kind, {name: value for name, value in good.items() if name != key})
    for key, value in good.items():
        twice = "{%s:%s," % (json.dumps(key), json.dumps(value))
        refused(kind, wire(good).replace(b"{", twice.encode(), 1))
    refused(kind, changed(kind, extra=1))
    for version in (2, 1, 4, 0, -3, True, False, 3.0, "3", None, [3]):
        refused(kind, changed(kind, v=version))
    for seq in (0, -1, True, 1.0, "1", None, 140_001):
        refused(kind, changed(kind, seq=seq))


BAD_TRIPLES = [[], [1], [1, 2], [1, 2, 3, 4], [-1, 2, 3], [1, 2, 10 ** 15 + 1], [True, 2, 3], [1, 2.0, 3], [1, 2, "3"],
               [1, None, 3], [[1], 2, 3], [[1, 2, 3]], 1, "123", None, {"0": 1, "1": 2, "2": 3}, True]


def test_malformed_passed_records():
    for triple in BAD_TRIPLES:
        refused("PASSED", changed("PASSED", durationUs=triple))
        refused("PASSED", changed("PASSED", tUs=triple))
    for times in ([2, 1, 3], [1, 3, 2], [3, 2, 1], [1, 0, 1]):
        refused("PASSED", changed("PASSED", tUs=times))
    for bad in (HEX.upper(), HEX[1:], HEX + "0", "g" + HEX[1:], HEX + "\n", "", None, 7, [HEX]):
        refused("PASSED", changed("PASSED", node=bad))
    for extra in ({"label": "test_example.py::test_a"}, {"outcome": "passed"}, {"phase": "teardown"}, {"xfail": False},
                  {"held": True}):
        refused("PASSED", changed("PASSED", **extra))


def test_the_edges_of_a_good_passed_record():
    for members in ({"durationUs": [0, 0, 0]}, {"durationUs": [10 ** 15] * 3}, {"durationUs": [3, 2, 1]},
                    {"tUs": [0, 0, 0]}, {"tUs": [7, 7, 9]}, {"tUs": [7, 9, 9]}, {"tUs": [10 ** 15] * 3}):
        summary = read(changed("PASSED", **members))
        assert (summary["malformed"], summary["passedTests"]) == (0, 1), members


def test_malformed_held_ends():
    for value in (False, None, 1, 0, "true", [True], {}):
        refused("HELD", changed("HELD", held=value))
    refused("HELD", changed("HELD", phase="teardown"))
    refused("HELD", changed("HELD", xfail=True))
    for outcome in ("failed", "skipped"):
        refused("HELD", changed("HELD", outcome=outcome))
        refused("HELD", changed("HELD", outcome=outcome, label="test_example.py::test_a"))
    refused("HELD", changed("HELD", label="test_example.py::test_a"))
    summary = read(changed("HELD", seq=1, phase="call"))
    assert (summary["malformed"], summary["ends"]) == (0, 1)
    for kind in ("ERROR", "UNFINISHED", "SESSION_END"):
        refused(kind, changed(kind, held=True))


def test_what_was_malformed_before_still_is():
    for kind, members in (
            ("END", {"outcome": "error"}), ("END", {"phase": "other"}), ("END", {"xfail": 0}), ("END", {"tUs": -1}),
            ("END", {"durationUs": 1.0}), ("END", {"durationUs": [1, 2, 3]}), ("END", {"node": HEX.upper()}),
            ("END", {"label": "/private/secret.py::test_a"}), ("END", {"event": "START"}), ("END", {"event": "passed"}),
            ("TEARDOWN", {"label": "test_example.py::test_a"}), ("ERROR", {"reason": "OTHER"}),
            ("ERROR", {"incomplete": 1}), ("ERROR", {"node": HEX}), ("UNFINISHED", {"phase": "other"}),
            ("SESSION_END", {"exitCode": 256}), ("SESSION_END", {"reasons": ["OTHER"]}),
            ("SESSION_END", {"starts": 280_001}), ("SESSION_END", {"ends": 280_001}),
            ("SESSION_END", {"passedTests": 1})):
        refused(kind, changed(kind, **members))
    summary = read(*[record for key, record in GOOD.items() if key != "SESSION_END"],
                   changed("SESSION_END", starts=280_000, ends=280_000))
    assert summary["malformed"] == 0 and summary["incompleteReasons"] == ["COUNT_MISMATCH"]


def version_2(kind, seq):
    return {key: value for key, value in changed(kind, v=2, seq=seq).items() if key != "held"}


def test_a_version_2_stream_is_refused_whole():
    stream = [version_2("HELD", 1), version_2("END", 2), version_2("TEARDOWN", 3), version_2("SESSION_END", 4)]
    summary = read(*stream)
    assert (summary["status"], summary["records"], summary["malformed"]) == ("INCOMPLETE", 0, 4)
    assert summary["incompleteReasons"] == ["MALFORMED_RECORD", "NO_COMPLETION", "NO_DIAGNOSTICS"]


def test_mixed_versions_are_never_complete():
    good = list(GOOD.values())
    for place in range(len(good) + 1):
        summary = read(*good[:place], version_2("TEARDOWN", place + 1), *good[place:])
        assert (summary["status"], summary["malformed"], summary["records"]) == ("INCOMPLETE", 1, 5)


def test_passed_counts_three_ends_against_the_session_end():
    assert "COUNT_MISMATCH" not in read(*GOOD.values())["incompleteReasons"]
    for count in (4, 5, 7):
        summary = read(*list(GOOD.values())[:4], changed("SESSION_END", starts=count, ends=count))
        assert summary["incompleteReasons"] == ["COUNT_MISMATCH"]


def test_the_summary_after_each_kind_of_record():
    keys = {"schemaVersion", "buffered", "acceptance", "available", "status", "inputBytes", "scannedBytes",
            "inputTruncatedBytes", "records", "malformed", "nonDiagnosticLines", "completionSeen", "latestActive",
            "lastPhase", "failures", "failuresOmitted", "starts", "ends", "failed", "skipped", "sessionEnd",
            "incompleteReasons", "passedTests"}
    for nothing in (None, b"", "", 7, b"other output\n"):
        summary = diagnostics.summarize_nested(nothing)
        assert set(summary) == keys and summary["schemaVersion"] == SUMMARY and summary["passedTests"] == 0
    summary = read(GOOD["PASSED"])
    assert set(summary) == keys
    assert summary["lastPhase"] == {"node": HEX, "phase": "teardown", "tUs": 30, "outcome": "passed", "durationUs": 3,
                                    "xfail": False, "event": "PASSED"}
    assert summary["lastPhase"]["xfail"] is False
    summary = read(GOOD["PASSED"], GOOD["HELD"])
    assert summary["lastPhase"] == {"node": HEX, "phase": "setup", "tUs": 25, "outcome": "passed", "durationUs": 4,
                                    "xfail": False, "event": "END"}
    summary = read(GOOD["PASSED"], GOOD["HELD"], GOOD["END"])
    item = {key: value for key, value in GOOD["END"].items() if key not in ("v", "seq", "event")}
    assert summary["lastPhase"] == {**item, "event": "END"} and summary["failures"] == [item]


# --- 10. times -------------------------------------------------------------------------------------------------------
def times(*items):
    """A stream of (kind, time); True if the reader finds the times out of order."""
    records = []
    for seq, (kind, stamp) in enumerate(items, 1):
        members = {"tUs": stamp} if kind != "PASSED" else {"tUs": stamp if type(stamp) is list else [0, 0, stamp]}
        records.append(changed(kind, seq=seq, **members))
    summary = read(*records)
    assert summary["malformed"] == 0
    return "TIME_ORDER" in summary["incompleteReasons"]


@pytest.mark.parametrize("wrong, stream", [
    (False, [("TEARDOWN", 50), ("HELD", 10), ("TEARDOWN", 50)]),
    (True, [("TEARDOWN", 50), ("TEARDOWN", 10), ("TEARDOWN", 50)]),
    (True, [("HELD", 51), ("TEARDOWN", 50)]),
    (False, [("HELD", 50), ("TEARDOWN", 50)]),
    (True, [("TEARDOWN", 50), ("HELD", 10), ("TEARDOWN", 49)]),            # the highest time, not the last one
    (True, [("TEARDOWN", 50), ("HELD", 60), ("HELD", 10), ("SESSION_END", 59)]),
    (False, [("TEARDOWN", 50), ("HELD", 60), ("HELD", 10), ("SESSION_END", 60)]),
    (False, [("TEARDOWN", 50), ("PASSED", [1, 2, 50])]),                  # a PASSED has its third time
    (True, [("TEARDOWN", 50), ("PASSED", [1, 2, 49])]),
    (True, [("PASSED", [1, 2, 50]), ("TEARDOWN", 49)]),
    (False, [("PASSED", [10, 40, 50]), ("PASSED", [5, 6, 50])]),
    (True, [("PASSED", [1, 2, 50]), ("HELD", 3), ("PASSED", [4, 5, 49])]),
])
def test_time_order(wrong, stream):
    assert times(*stream) is wrong


# --- 11. the way back ------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("workers", [1, 13, 90])
@pytest.mark.parametrize("seed", range(5))
def test_the_phases_come_back_out_of_a_mixed_session(seed, workers):
    session = random_session(1000 + seed, workers=workers, tests=300)
    assert_whole(session)
    assert sorted(phases_of(session.records)) == sorted(session.went_in)
    passed = [rows for rows in by_node(session.went_in).values()
              if [row[0] for row in rows] == list(PHASES) and all(row[1:3] == PLAIN for row in rows)]
    if workers <= 64:                                        # nobody was the 65th
        assert session.summary["passedTests"] == len(passed) > 100


def test_the_module_reads_no_file_and_starts_nothing():
    tree = ast.parse(MODULE.read_text(encoding="utf-8"))
    imported = {name.name for item in ast.walk(tree) if isinstance(item, ast.Import) for name in item.names}
    imported |= {item.module for item in ast.walk(tree) if isinstance(item, ast.ImportFrom)}
    assert not {name.split(".")[0] for name in imported} & {
        "asyncio", "ctypes", "importlib", "io", "multiprocessing", "os", "pathlib", "runpy", "shutil", "signal",
        "socket", "subprocess", "sys", "tempfile", "threading", "time"}
    called = {item.func.id for item in ast.walk(tree) if isinstance(item, ast.Call) and isinstance(item.func, ast.Name)}
    assert not called & {"open", "exec", "eval", "__import__", "print", "input"}
