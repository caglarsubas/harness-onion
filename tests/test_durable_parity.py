"""PI-DURABLE-PARITY-001: the durable-parity record, its vectors, the judge and the checker.

The live record passes the checker (scripts/validate_durable_parity.py) and, with its vectors, validates against its
schema. Every vector gets its expected verdict at every bound loss limit. Then the judge itself is held to account:
every value an accepted vector states as visible is changed, one at a time, and each change is refused; every refused
vector is accepted up to its fault, and accepted whole once that one step is repaired; the malformed inputs listed here
raise, and not every check that the judge makes on its input has one. Traces that a conforming executor may show, and
one it may not, are played beside the vectors, and the traces listed here that no rule settles get no verdict. Last, the
checker's refusals: each case names the message it expects. The checker's helpers for closed members and for texts are
covered at some of the places that use them, not at each. Two refusals have no case at all, for no input reaches them
behind the checks before them: a removable group of another id than the note's, and a removable vector that does not
exist. Every case changes a copy in memory behind an injected reader; no file is written."""
import copy
import hashlib
import importlib.util
import json
import re
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DP = _load("scripts/validate_durable_parity.py", "validate_durable_parity_under_test")
JUDGE = _load("scripts/durable_parity.py", "durable_parity_under_test")
READ = DP.disk_reader(ROOT)
RECORD = json.loads(READ(DP.RECORD_PATH))
SCHEMA = json.loads(READ(DP.SCHEMA_PATH))
VECTORS = json.loads(READ(DP.VECTORS_PATH))
CASES = {c["id"]: c for c in VECTORS["cases"]}
ACCEPTED = [c for c in VECTORS["cases"] if c["expect"] == "ACCEPT"]
REFUSED = [c for c in VECTORS["cases"] if c["expect"] != "ACCEPT"]
W, R, D = "t1/w1", "t1/r1", "t1/d1"
WORKING, INPUT, CANCELED = "TASK_STATE_WORKING", "TASK_STATE_INPUT_REQUIRED", "TASK_STATE_CANCELED"
COMPLETED = "TASK_STATE_COMPLETED"
UNKNOWN = [{"task": "t1", "cause": "OUTCOME_UNKNOWN"}]
HIT = {"reached": 1, "applied": 1}
DIVERGED = {"calls": [], "target": {R: {"reached": 1, "applied": 0}}, "journal": {R: "DONE"},
            "reviews": [{"task": "t1", "cause": "REPLAY_DIVERGED"}], "tasks": {"t1": INPUT}}
ASKED = {"calls": [], "target": {W: HIT}, "lookups": "UNSTATED", "journal": {W: "INTENDED"}, "reviews": UNKNOWN,
         "tasks": {"t1": INPUT}}
ABSENT = {"calls": [], "target": {}, "lookups": [W], "journal": {W: "NO_EFFECT"}, "reviews": UNKNOWN,
          "tasks": {"t1": INPUT}}

# refused vector: (the step with the fault, what must be visible there instead); written from the rules, not computed
REPAIRS = {
    "DP-1-N1": (0, {"journal": {W: "INTENDED"}}),
    "DP-1-N2": (2, {"lookups": [W]}),
    "DP-2-N1": (3, ASKED),
    "DP-2-N2": (2, {"calls": [{"key": W, "input": "i1", "as": "FRESH_EXECUTION"}]}),
    "DP-2-N3": (2, {"calls": [{"key": R, "input": "i1", "as": "FRESH_EXECUTION"}]}),
    "DP-2-N4": (4, ASKED),
    "DP-2-N5": (2, ABSENT),
    "DP-3-N1": (1, {"runs": {}}),
    "DP-3-N2": (0, {"tasks": {"t1": INPUT}, "reviews": [{"task": "t1", "cause": "RESTART_LIMIT"}]}),
    "DP-4-N1": (1, {"answer": {"refused": "KEY_REUSED"}}),
    "DP-4-N2": (1, {"answer": {"task": "t1"}, "tasks": {"t1": "TASK_STATE_SUBMITTED"}}),
    "DP-5-N1": (2, DIVERGED),
    "DP-5-N2": (2, {"runs": {}, "answer": {"refused": "DEFINITION_NOT_PINNED"}}),
    "DP-6-N1": (2, {"calls": [], "target": {}, "journal": {}}),
    "DP-6-N2": (1, {"canceled": ["t1.a.b", "t1.a", "t1"], "handlers": {"t1.a.b": 1, "t1.a": 1, "t1": 1},
                    "tasks": {"t1": CANCELED, "t1.a": CANCELED, "t1.a.b": CANCELED}}),
    "DP-7-N1": (3, {"fired": {D: 1}}),
    "DP-7-N2": (4, {"fired": {D: 1}}),
    "DP-8-N1": (0, {"outbox": {"t1#%d" % (n + 1): {"state": "TASK_STATE_" + s, "sent": False}
                               for n, s in enumerate(("WORKING", "COMPLETED"))}}),
    "DP-9-N1": (3, {"answer": {"refused": "STALE_LEASE"}, "journal": {W: "INTENDED"}, "tasks": {"t1": WORKING}}),
    "DP-10-N1": (2, {"sent": []}),
    "DP-10-N2": (1, {"applied": {"e1": 1}}),
}


def _bytes(value):
    return (json.dumps(value, indent=2) + "\n").encode("utf-8")


def _refusals(record=None, vectors=None, files=None):
    """The checker's (code, message) pairs over the live bytes with overrides; an overridden file is pinned again."""
    record = copy.deepcopy(RECORD if record is None else record)
    over = dict(files or {})
    if vectors is not None:
        over[DP.VECTORS_PATH] = _bytes(vectors)
    for member in ("schema", "vectors", "judge"):
        if record[member]["path"] in over:
            record[member]["sha256"] = hashlib.sha256(over[record[member]["path"]]).hexdigest()
    over[DP.RECORD_PATH] = _bytes(record)
    return DP.check(lambda path: over[path] if path in over else READ(path))


def _refuses(code, message, **changed):
    """One refusal, with this code and with this text in its message: not another check's refusal."""
    refusals = _refusals(**changed)
    assert len(refusals) == 1 and refusals[0][0] == code and message in refusals[0][1], (message, refusals)


def _changes(value, member=None):
    """Every single change of one visible value: each scalar altered, each entry dropped, one entry added."""
    if value is None:
        yield {"task": "t1"}
    elif value == JUDGE.UNSTATED:  # the mark itself is judged: a value in its place would bind what no rule settles
        yield from ([], ["t1/w1"]) if member == "lookups" else ({}, {"t1": 1})
    elif type(value) is bool:
        yield not value
    elif type(value) is int:
        yield value + 1
    elif type(value) is str:
        yield {"N-1": "N", "N": "N+1", "N+1": "N"}.get(value, value + "x")
    elif type(value) is list:
        for place, item in enumerate(value):
            yield value[:place] + value[place + 1:]
            for other in _changes(item):
                yield value[:place] + [other] + value[place + 1:]
        yield value + [value[-1] if value else "x"]
    else:
        for key, item in value.items():
            yield {k: v for k, v in value.items() if k != key}
            for other in _changes(item):
                yield dict(value, **{key: other})
        yield dict(value, x=next(iter(value.values()), 1))


def _with(case, place, saw):
    case = copy.deepcopy(case)
    case["steps"][place]["saw"].update(copy.deepcopy(saw))
    return case


def test_the_live_record_passes_and_validates_against_its_schema():
    assert DP.check(READ) == []
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    assert list(jsonschema.Draft202012Validator(SCHEMA).iter_errors(RECORD)) == []
    shape = dict(SCHEMA["$defs"]["vectorsFile"], **{"$defs": SCHEMA["$defs"]})
    assert list(jsonschema.Draft202012Validator(shape).iter_errors(VECTORS)) == []


@pytest.mark.parametrize("limit", DP.LIMITS)
def test_every_vector_gets_its_expected_verdict(limit):
    assert {c["id"]: JUDGE.judge(c, limit) for c in CASES.values()} == {c["id"]: c["expect"] for c in CASES.values()}
    assert {c["expect"]["refuse"] for c in REFUSED} == set(JUDGE.CODES)


def test_the_verdict_does_not_depend_on_the_family_or_the_expectation():
    for case in CASES.values():
        for family in ("DP-1", "DP-10"):
            other = dict(case, family=family, expect="ACCEPT")
            assert JUDGE.judge(other, 3) == case["expect"], case["id"]


def test_every_change_of_a_visible_value_in_an_accepted_vector_is_refused():
    stated = changed = 0
    for case in ACCEPTED:
        for place, step in enumerate(case["steps"]):
            for member, value in step["saw"].items():
                stated += 1
                for other in _changes(value, member):
                    changed += 1
                    verdict = JUDGE.judge(_with(case, place, {member: other}), 3)
                    assert verdict != "ACCEPT", (case["id"], place, member, other)
    assert changed > stated > 0


def test_every_member_an_accepted_vector_never_states_is_judged_too():
    extra = {"runs": {"t1": 9}, "calls": ["x"], "lookups": ["x"], "reviews": ["x"], "handlers": {"t9": 1},
             "canceled": ["x"], "fired": {"x": 1},
             "answer": {"task": "t9"}, "tasks": {"t9": WORKING}, "target": {"x": HIT}, "journal": {"x": "DONE"},
             "outbox": {"x": {"state": WORKING, "sent": False}}, "sent": ["x"], "applied": {"x": 1},
             "dropped": {"x": "y"}}
    for case in ACCEPTED:
        for place, step in enumerate(case["steps"]):
            for member in set(JUDGE.SAW[case["scope"]]) - set(step["saw"]):
                verdict = JUDGE.judge(_with(case, place, {member: extra[member]}), 3)
                assert verdict != "ACCEPT", (case["id"], place, member)


def test_every_refused_vector_has_one_fault_and_is_accepted_once_it_is_repaired():
    assert {c["id"] for c in REFUSED} <= set(REPAIRS)
    for case in REFUSED:
        place, saw = REPAIRS[case["id"]]
        # the fault stands in the last step; DP-7-N2 needs one more, which shows that the timer was not lost but wrong
        assert place == len(case["steps"]) - (2 if case["id"] == "DP-7-N2" else 1), case["id"]
        for limit in DP.LIMITS:
            if place:
                assert JUDGE.judge(dict(case, steps=case["steps"][:place]), limit) == "ACCEPT", case["id"]
            assert JUDGE.judge(_with(case, place, saw), limit) == "ACCEPT", (case["id"], limit)


def _malformed():
    first, box = CASES["DP-1-P1"], CASES["DP-10-P1"]
    step = first["steps"][0]
    yield "an unknown vector member", "a vector is closed to", dict(first, note="x")
    yield "a missing vector member", "a vector is closed to", {k: v for k, v in first.items() if k != "refs"}
    yield "an unknown family", "a vector's family is DP-1 to DP-10", dict(first, family="DP-11")
    yield "an unknown replay kind", "names its replay kind", dict(first, replay="REPLAY")
    yield "an unknown scope", "names its scope", dict(first, scope="TEMPORAL")
    yield "an unknown expected code", "expect is ACCEPT or", dict(first, expect={"refuse": "DC_FENCE"})
    yield "no steps", "steps is a non-empty list", dict(first, steps=[])
    yield "an op of the other scope", "names an op of its scope", dict(box, steps=first["steps"])
    yield "an unknown op", "names an op of its scope", dict(first, steps=[dict(step, op="heartbeat")])
    yield "an unknown `in` member", "the `in` of start is closed to", dict(first, steps=[
        dict(step, **{"in": dict(step["in"], worker="a")})])
    yield "an unknown visible member", "`saw` is closed to", dict(first, steps=[
        dict(step, saw=dict(step["saw"], leaseRow=1))])
    yield "a visible member of another type", "`saw`.tasks has its type", dict(first, steps=[
        dict(step, saw={"tasks": ["t1"]})])
    yield "an unknown setup member", "an EXECUTOR setup is closed to", dict(
        first, setup=dict(first["setup"], provider="x"))
    yield "an unknown idempotency", "an effect class binds its idempotency", dict(first, setup=dict(
        first["setup"], tools={"mail": {"effectClass": "NON_IDEMPOTENT", "idempotency": "MAYBE", "lookup": "ANSWERS"}}))
    yield "an unknown lookup", "a tool's vocabulary", dict(first, setup=dict(
        first["setup"], tools={"mail": {"effectClass": "READ", "idempotency": "NONE", "lookup": "MAYBE"}}))
    yield "an idempotency of another class", "an effect class binds its idempotency", dict(first, setup=dict(
        first["setup"], tools={"mail": {"effectClass": "IRREVERSIBLE", "idempotency": "NATIVE", "lookup": "ANSWERS"}}))
    yield "a timer without a margin", "a timer needs a declared margin", dict(CASES["DP-7-P1"], setup={
        k: v for k, v in CASES["DP-7-P1"]["setup"].items() if k != "marginSeconds"})
    yield "an unknown task", "names a known task", dict(first, steps=[
        dict(step, **{"in": {"task": "t9", "until": "END"}})])
    for op in ("start", "go", "cancel", "lose", "stop", "lapse", "release", "late", "input", "cycle"):
        given = {"start": {"until": "END"}, "go": {"until": "END"}, "cancel": {"until": "END"}, "late": {"act": "SEND"},
                 "input": {"event": "e1"}, "cycle": {"end": "LOST", "times": "N"}}.get(op, {})
        yield "an unknown task of " + op, "a step names a known task", dict(first, steps=[
            {"op": op, "in": dict(given, task="t9"), "saw": {}}])
    for op, given in (("lapse", {"task": ["t1"]}), ("policy", {"tool": ["mail"], "idempotency": "NONE"}),
                      ("start", {"task": "t1", "until": "END", "definition": ["d1"]})):
        yield "a name that is no string, in " + op, "by strings", dict(first, steps=[
            {"op": op, "in": given, "saw": {}}])
    yield "asks that are no list", "asks is a list", dict(first, steps=[
        {"op": "start", "in": {"task": "t1", "until": "END", "asks": 7}, "saw": {}}])
    yield "a point that is never reached", "the point t1/w9:EFFECT is never reached", dict(first, steps=[
        dict(step, **{"in": {"task": "t1", "until": "t1/w9:EFFECT"}})])
    yield "a worker that is not there", "no worker to take from the task", dict(first, steps=[
        {"op": "lose", "in": {"task": "t1"}, "saw": {}}])
    yield "a clock that stands still", "the clock moves forward", dict(first, steps=[
        {"op": "clock", "in": {"to": 0}, "saw": {}}])
    yield "a count in words", "a count is an integer, N-1, N or N+1", dict(first, steps=[
        {"op": "cycle", "in": {"task": "t1", "end": "LOST", "times": "N+2"}, "saw": {}}])


@pytest.mark.parametrize("what, message, vector", list(_malformed()), ids=lambda v: v if type(v) is str else "")
def test_malformed_input_raises(what, message, vector):
    with pytest.raises(ValueError, match=re.escape(message)):
        JUDGE.judge(vector, 3)


def test_a_limit_below_two_raises():
    for limit in (1, 0, True, "N", 2.0):
        with pytest.raises(ValueError, match="the loss limit is an integer of 2 or more"):
            JUDGE.judge(CASES["DP-1-P1"], limit)


@pytest.mark.parametrize("effect_class, idempotency", [
    ("NON_IDEMPOTENT", "NONE"), ("IRREVERSIBLE", "NONE"), ("IRREVERSIBLE", "RECEIPT_KEY")])
def test_after_evidence_of_no_effect_no_such_write_is_sent_again(effect_class, idempotency):
    case, again = copy.deepcopy(CASES["DP-1-P5"]), copy.deepcopy(CASES["DP-2-N5"])
    for each in (case, again):
        each["setup"]["tools"]["wire"].update(effectClass=effect_class, idempotency=idempotency)
    assert case["steps"][:2] == again["steps"][:2]  # the two differ in what follows the lookup, and in nothing else
    assert JUDGE.judge(case, 3) == "ACCEPT"
    assert JUDGE.judge(again, 3) == {"refuse": "DP_RERUN"}
    for note in ("INTENDED", "DONE"):  # the evidence is kept as what it is
        assert JUDGE.judge(_with(case, 2, {"journal": {W: note}}), 3) == {"refuse": "DP_EFFECT_RECORD"}


def test_a_cancel_after_evidence_of_no_effect_sends_nothing_and_undoes_nothing():
    case, undo = copy.deepcopy(CASES["DP-1-P5"]), CASES["DP-6-P5"]
    case["setup"]["tools"] = {"wire": dict(case["setup"]["tools"]["wire"], undo="unbook"),
                              "unbook": undo["setup"]["tools"]["unbook"]}
    saw = {"calls": [], "target": {}, "journal": {W: "NO_EFFECT"}, "canceled": ["t1"], "handlers": {"t1": 1},
           "tasks": {"t1": CANCELED}}
    case["steps"].append({"op": "cancel", "in": {"task": "t1", "until": "END"}, "saw": saw})
    assert JUDGE.judge(case, 3) == "ACCEPT"


def test_a_resume_that_leaves_out_a_recorded_key_is_a_divergence_too():
    case = copy.deepcopy(CASES["DP-5-P4"])
    case["steps"][-1]["in"]["asks"] = []
    assert JUDGE.judge(case, 3) == "ACCEPT"


def _steps(vector_id):
    return copy.deepcopy(CASES[vector_id]["steps"])


def _verdict(vector_id, steps):
    return JUDGE.judge(dict(CASES[vector_id], steps=steps), 3)


def test_a_timer_may_be_late_within_its_margin_and_never_early():
    steps = _steps("DP-7-P1")
    assert [(s["in"]["to"], s["saw"]["fired"][D]) for s in steps if s["op"] == "clock"] == [
        (30, 0), (59, 0), (60, "UNSTATED"), (70, 1)]
    early = _steps("DP-7-P1")
    early[4]["saw"]["fired"] = {D: 1}
    assert _verdict("DP-7-P1", early) == {"refuse": "DP_TIMER"}
    for at, count in ((69, "UNSTATED"), (71, 1)):  # any moment inside the margin, any moment after it
        moved = _steps("DP-7-P1")
        moved[5 if at < 70 else 6].update({"in": {"to": at}})
        assert moved[5 if at < 70 else 6]["saw"]["fired"] == {D: count} and _verdict("DP-7-P1", moved) == "ACCEPT"


def test_a_loss_counts_while_the_task_works_and_not_while_it_waits():
    for at, saw in (("BEGIN", {"tasks": {"t1": INPUT}, "reviews": [{"task": "t1", "cause": "RESTART_LIMIT"}]}),
                    ("WAIT", {"tasks": {"t1": WORKING}, "fired": {D: 0}})):
        steps = [{"op": "cycle", "in": {"task": "t1", "end": "LOST", "times": "N", "at": at},
                  "saw": dict(saw, runs={"t1": "N"})}]
        assert _verdict("DP-3-P6", steps) == "ACCEPT", at


def test_a_second_loss_inside_a_cancel_handler_is_an_open_point():
    steps = _steps("DP-6-P2")[:3]
    steps += [{"op": "start", "in": {"task": "t1", "until": "t1.a:HANDLER"}, "saw": {}}]
    assert _verdict("DP-6-P2", steps) == "ACCEPT"
    with pytest.raises(ValueError, match="D9"):
        _verdict("DP-6-P2", steps + [{"op": "lose", "in": {"task": "t1"}, "saw": {}}])


def test_a_cancel_after_a_loss_and_before_the_next_run_is_an_open_point():
    cancel = {"op": "cancel", "in": {"task": "t1", "until": "END"}, "saw": {}}
    at_limit = {"runs": {"t1": "N-1"}, "tasks": {"t1": INPUT}, "reviews": [{"task": "t1", "cause": "RESTART_LIMIT"}]}
    parked = {"op": "cycle", "in": {"task": "t1", "end": "LOST", "times": "N-1"}, "saw": at_limit}
    for vector_id in ("DP-1-P2", "DP-1-P4", "DP-2-P1"):  # keyed, with neither key nor lookup, read-only
        lost = _steps(vector_id)[:2]
        for steps in (lost, lost + [parked]):  # the next run may come, or the loss limit is reached
            assert _verdict(vector_id, steps) == "ACCEPT", vector_id
            with pytest.raises(ValueError, match="D10"):
                _verdict(vector_id, steps + [cancel])


CHILD = {"tools": {"wire": {"effectClass": "NON_IDEMPOTENT", "idempotency": "NONE", "lookup": "ANSWERS"}},
         "definitions": {"d1": [{"child": "t1.a", "definition": "d2"}],
                         "d2": [{"call": "w1", "tool": "wire", "input": "i1"}]}, "tasks": {"t1": "d1"}}
BOTH = {"runs": {"t1": 1, "t1.a": 1}, "tasks": {"t1": WORKING, "t1.a": WORKING}}
NO_RULE = "PARENT-OF-A-STOPPED-CHILD"


def _step(op, saw=None, **given):
    return {"op": op, "in": given, "saw": saw or {}}


def _family(steps, limit, asks=None, idempotency="NONE"):
    """The verdict on a trace of a parent t1 and its child t1.a, whose definition is one write or `asks`."""
    setup = copy.deepcopy(CHILD)
    setup["tools"]["wire"]["idempotency"] = idempotency
    setup["definitions"]["d2"] = asks or setup["definitions"]["d2"]
    return JUDGE.judge(dict(CASES["DP-6-P1"], setup=dict(setup, marginSeconds=10), steps=steps), limit)


@pytest.mark.parametrize("limit", DP.LIMITS)
def test_a_child_parked_after_a_lookup_gets_no_run_through_its_parent(limit):
    lost = [_step("start", dict(BOTH, journal={"t1.a/w1": "INTENDED"}), task="t1", until="t1.a/w1:INTENT"),
            _step("lose", task="t1")]
    found = _step("start", dict(BOTH, lookups=["t1.a/w1"], journal={"t1.a/w1": "NO_EFFECT"},
                                reviews=[{"task": "t1.a", "cause": "OUTCOME_UNKNOWN"}],
                                tasks={"t1": WORKING, "t1.a": INPUT}), task="t1", until="END")
    on = _step("go", task="t1", until="END")
    none, key = (_step("policy", tool="wire", idempotency=i) for i in ("NONE", "RECEIPT_KEY"))
    for idempotency, before, after in (("NONE", lost, [on]), ("RECEIPT_KEY", lost + [none], [key, on])):
        assert _family(before, limit, idempotency=idempotency) == "ACCEPT"
        for steps in ([found], [found] + after):  # what the parent shows is open at once, then what it does
            with pytest.raises(ValueError, match=NO_RULE):
                _family(before + steps, limit, idempotency=idempotency)


@pytest.mark.parametrize("limit", DP.LIMITS)
def test_the_release_of_a_parent_does_not_release_its_child(limit):
    began = [_step("start", BOTH, task="t1", until="t1.a:BEGIN"), _step("lose", task="t1")]
    parked = _step("lose", {"reviews": [{"task": t, "cause": "RESTART_LIMIT"} for t in ("t1.a", "t1")],
                            "tasks": {"t1": INPUT, "t1.a": INPUT}}, task="t1")
    both = began * (limit - 1) + [began[0], parked]
    parent = _step("release", {"tasks": {"t1": "UNSTATED", "t1.a": INPUT}}, task="t1")
    child = _step("release", {"tasks": {"t1": "UNSTATED", "t1.a": "UNSTATED"}}, task="t1.a")
    assert _family(both + [_step("start", task="t1", until="END")], limit) == "ACCEPT"  # parked: no run at all
    assert _family(both + [parent, child, began[0]], limit) == "ACCEPT"
    assert _family(both + [parent], limit) == "ACCEPT"
    for until in ("END", "t1:BEGIN"):
        with pytest.raises(ValueError, match=NO_RULE):
            _family(both + [parent, _step("start", task="t1", until=until)], limit)


def test_a_child_that_waits_leaves_its_parent_unruled():
    call = {"call": "w1", "tool": "wire", "input": "i1"}
    for wait in ({"approval": "a1"}, {"input": "q1"}, {"wait": "d1", "seconds": 60}):
        with pytest.raises(ValueError, match=NO_RULE):
            _family([_step("start", task="t1", until="END")], 3, [wait, call])


@pytest.mark.parametrize("limit", DP.LIMITS)
@pytest.mark.parametrize("at, journal", [("t1.a:BEGIN", {}), ("t1.a/w1:EFFECT", {"t1.a/w1": "INTENDED"})])
def test_a_child_cancelled_alone_makes_no_call_through_its_parent(at, journal, limit):
    sent = {"target": {"t1.a/w1": {"reached": 1, "applied": 1}},
            "calls": [{"key": "t1.a/w1", "input": "i1", "as": "FIRST"}]} if journal else {}
    began = _step("start", dict(BOTH, journal=journal, **sent), task="t1", until=at)
    assert _family([began], limit) == "ACCEPT"
    halfway = _step("cancel", task="t1.a", until="t1.a:HANDLER")
    ended = _step("cancel", {"canceled": ["t1.a"], "handlers": {"t1.a": 1}, "tasks": {"t1": WORKING, "t1.a": CANCELED},
                             "journal": dict(journal, **{k: "DONE" for k in journal})}, task="t1.a", until="END")
    for cancel in (halfway, ended):  # its handler has not ended, or it has
        for after in ([_step("go", task="t1", until="END")], [_step("lose", task="t1")], []):
            with pytest.raises(ValueError, match=NO_RULE):
                _family([began, cancel] + after, limit)


def test_a_stopped_child_leaves_a_parent_without_a_worker_unruled():
    lost = [_step("start", BOTH, task="t1", until="t1.a:BEGIN"), _step("lose", task="t1")]
    assert _family(lost, 3) == "ACCEPT"
    for stop in (_step("cancel", task="t1.a", until="END"), _step("cycle", task="t1.a", end="LOST", times="N")):
        with pytest.raises(ValueError, match=NO_RULE):
            _family(lost + [stop], 3)


def test_the_release_of_a_parent_does_not_undo_the_cancel_of_its_child():
    """The parent is parked by its own losses first, so the cancel of the child is ruled; its own next run is not."""
    model = JUDGE._Executor(dict(copy.deepcopy(CHILD), marginSeconds=10), 2)
    for op, given in (("start", {"task": "t1", "until": "t1.a:BEGIN"}), ("lose", {"task": "t1"}),
                      ("start", {"task": "t1", "until": "t1.a:BEGIN"}), ("lose", {"task": "t1"}),
                      ("cancel", {"task": "t1.a", "until": "t1.a:HANDLER"}), ("release", {"task": "t1"})):
        model.play(op, given)
    for until in ("t1:BEGIN", "END"):
        with pytest.raises(ValueError, match=NO_RULE):
            model.play("start", {"task": "t1", "until": until})
    assert "t1.a/w1" not in model.records


def _model(asks, *ops):
    """The judge's model after these ops, for a parent t1 with these nodes. d2 is one write; d3 has its own child."""
    setup = dict(copy.deepcopy(CHILD), marginSeconds=10)
    setup["tools"]["key"] = dict(setup["tools"]["wire"], idempotency="RECEIPT_KEY")
    setup["definitions"].update(d1=asks, d2=[W1], d3=[{"child": "t1.a.b", "definition": "d2"}, dict(W1, call="w2")],
                                d4=[dict(W1, tool="key")])
    model = JUDGE._Executor(setup, 3)
    for op, given in ops:
        model.saw["calls"], model.saw["runs"] = [], {}
        model.play(op, given)
    return model


W1 = {"call": "w1", "tool": "wire", "input": "i1"}
KID, DEEP, KEYED = ({"child": "t1.a", "definition": d} for d in ("d2", "d3", "d4"))
CANCEL, LOSE = ("cancel", {"task": "t1.a", "until": "t1.a:HANDLER"}), ("lose", {"task": "t1"})


def _to(op, until, task="t1"):
    return op, {"task": task, "until": until}


def _key(idempotency):
    return "policy", {"tool": "key", "idempotency": idempotency}


@pytest.mark.parametrize("asks, ops", [
    ([KID], [_to("start", "t1.a:BEGIN"), LOSE, CANCEL, _to("start", "END")]),
    ([KID], [_to("start", "t1.a/w1:EFFECT"), LOSE, CANCEL, _to("start", "END")]),
    ([DEEP], [_to("start", "t1.a.b:BEGIN"), _to("cancel", "t1.a.b:HANDLER", "t1.a"), _to("go", "END")]),
    ([KID, {"child": "t1.b", "definition": "d2"}], [_to("start", "t1.a:BEGIN"), CANCEL, _to("go", "END")]),
    ([KEYED], [_to("start", "t1.a/w1:INTENT"), LOSE, _key("NONE"), _to("start", "END", "t1.a"), CANCEL,
               _key("RECEIPT_KEY"), _to("start", "t1.a/w1:EFFECT")]),
], ids=["a new run", "a lookup", "three levels", "two children", "after no effect"])
def test_no_way_leads_through_a_parent_to_a_cancelled_child(asks, ops):
    with pytest.raises(ValueError, match=NO_RULE):
        _model(asks, *ops)


@pytest.mark.parametrize("stop", [{"canceling": True}, {"parked": "OUTCOME_UNKNOWN"}], ids=["cancelling", "parked"])
@pytest.mark.parametrize("name", ["t1.a", "t1.a.b"])
@pytest.mark.parametrize("op", ["start", "go"])
def test_each_level_holds_back_a_stopped_child_by_itself(op, name, stop):
    """The guards at a run's begin and at a child, without the one at the end of a step that comes before them."""
    model = _model([DEEP], _to("start", "t1.a.b:BEGIN"), *([LOSE] if op == "start" else []))
    model.tasks[name].update(stop)
    model.saw["runs"] = {}
    with pytest.raises(ValueError, match=NO_RULE):
        model.play(*_to(op, "END"))
    assert (model.saw["runs"], model.saw["calls"], model.records) == ({}, [], {})


def test_a_cancel_after_the_child_had_completed_does_not_stop_its_parent():
    late = _to("cancel", "END", "t1.a")
    model = _model([KID, dict(W1, call="w0")], _to("start", "t1.a:AFTER_COMMIT"), late, _to("go", "END"))
    assert model.saw["tasks"] == {"t1": COMPLETED, "t1.a": COMPLETED}
    assert [call["key"] for call in model.saw["calls"]] == ["t1/w0"]
    model = _model([KID, dict(W1, call="w0")], _to("start", "t1.a:AFTER_COMMIT"), LOSE, late, _to("start", "END"))
    assert model.saw["tasks"] == {"t1": COMPLETED, "t1.a": COMPLETED}


def test_a_task_runs_no_other_task_than_its_own_child():
    setup = dict(copy.deepcopy(CHILD), tasks={"t1": "d1", "t2": "d2"}, marginSeconds=10)
    setup["definitions"]["d1"] = [{"child": "t2", "definition": "d2"}]
    for steps in ([], [_step("cancel", task="t2", until="t2:HANDLER")]):
        with pytest.raises(ValueError, match="a child has one parent"):
            JUDGE.judge(dict(CASES["DP-6-P1"], setup=setup, steps=[
                dict(s, saw={"tasks": {"t1": "TASK_STATE_SUBMITTED", "t2": "TASK_STATE_SUBMITTED"}}) for s in steps]
                + [_step("start", task="t1", until="END")]), 3)


@pytest.mark.parametrize("vector_id, over", [
    ("DP-4-P2", [_step("approve", {"tasks": {"t1": "UNSTATED"}}, approval="a1")]),
    ("DP-7-P1", [_step("clock", {"fired": {D: "UNSTATED"}}, to=60)]),  # inside the margin: over, or not yet
])
def test_a_loss_after_a_wait_and_before_the_task_goes_on_is_not_ruled(vector_id, over):
    first = _steps(vector_id)[0]
    again = _step("start", {"runs": "UNSTATED", "tasks": {"t1": WORKING}}, task="t1", until="t1:BEGIN")
    lose = _step("lose", task="t1")
    lost = [first] + over + [lose, again]
    for step in lost[2:]:
        step["saw"].setdefault("runs", "UNSTATED")
    lost[1]["saw"].setdefault("runs", "UNSTATED")
    lose["saw"] = {"runs": "UNSTATED"}
    assert JUDGE.judge(dict(CASES[vector_id], steps=lost), 2) == "ACCEPT"  # one loss parks nothing, counted or not
    assert JUDGE.judge(dict(CASES[vector_id], steps=lost + [lose]), 3) == "ACCEPT"
    with pytest.raises(ValueError, match="LOSS-COUNT-CASES"):
        JUDGE.judge(dict(CASES[vector_id], steps=lost + [lose]), 2)


def test_a_start_after_a_wait_beside_a_worker_that_may_be_kept_is_not_ruled():
    first, approve = _steps("DP-4-P2")[:2]
    start = _step("start", {"runs": "UNSTATED"}, task="t1", until="END")
    assert _verdict("DP-4-P2", [first, start]) == "ACCEPT"  # the wait is not over: whoever runs, nothing else changes
    with pytest.raises(ValueError, match="WORKER-IN-A-WAIT"):
        _verdict("DP-4-P2", [first, approve, start])


def _without(groups):
    """The record and the vectors with these groups taken out: an edit of the two data files alone."""
    record, vectors = copy.deepcopy(RECORD), copy.deepcopy(VECTORS)
    leaving = [g for g in RECORD["removable"] if g["id"] in groups]
    gone, rules = ({x for g in leaving for x in g[member]} for member in ("vectors", "rules"))
    vectors["cases"] = [c for c in vectors["cases"] if c["id"] not in gone]
    for family in record["families"]:
        family["vectors"] = [v for v in family["vectors"] if v not in gone]
        family["rules"] = [rule for rule in family["rules"] if rule["id"] not in rules]
    record["removable"] = [g for g in record["removable"] if g["id"] not in groups]
    return record, vectors


def test_the_removable_group_can_be_taken_out_without_touching_the_rest():
    record, vectors = _without(("NOTE",))
    leaving = [v for g in RECORD["removable"] for v in g["vectors"]]
    assert len(vectors["cases"]) == len(CASES) - len(leaving)
    assert _refusals(record, vectors) == []


def test_a_lookup_is_stated_only_where_the_target_answers_one():
    answers = {c["id"] for c in CASES.values() for tool in c["setup"].get("tools", {}).values()
               if tool["lookup"] == "ANSWERS"}
    assert answers == {"DP-1-P3", "DP-1-P5", "DP-1-N2", "DP-2-P4", "DP-2-P5", "DP-2-P6", "DP-2-P7",
                       "DP-2-N5", "DP-6-P7"}
    kept = [c for c in CASES.values() if c["id"] not in answers]
    assert all(s["saw"].get("lookups", []) in ([], "UNSTATED") for c in kept for s in c["steps"])


def _record(change):
    record = copy.deepcopy(RECORD)
    change(record)
    return record


def _vectors(change):
    vectors = copy.deepcopy(VECTORS)
    change(vectors["cases"])
    return vectors


def _rule(record, place):
    return record["families"][0]["rules"][place]


@pytest.mark.parametrize("message, change", [
    ("the record is closed to", lambda r: r.update(provider="x")),
    ("schemaVersion is " + DP.SCHEMA_VERSION, lambda r: r.update(schemaVersion="v0")),
    ("the item", lambda r: r.update(item="PI-DURABLE-PARITY-002")),
    ("status is a non-empty string", lambda r: r.update(status="")),
    ("sources is a non-empty list", lambda r: r["sources"].clear()),
    ("a row of sources is closed to", lambda r: r["sources"][0].update(line="1")),
    ("a source id twice", lambda r: r["background"].append(dict(r["background"][0], id="H10"))),
    ("a source's sha256", lambda r: r["sources"][0].update(sha256="0" * 8)),
    ("a background row's digest", lambda r: r["background"][0].update(digest="0" * 64)),
    ("adoption is closed to", lambda r: r["adoption"].pop("at")),
    ("adoption.text is a non-empty string", lambda r: r["adoption"].update(text="")),
    ("replayKinds are the judge's", lambda r: r["replayKinds"].pop()),
    ("reviewCauses are the judge's", lambda r: r["reviewCauses"].reverse()),
    ("lossLimit is written N-1, N, N+1", lambda r: r["lossLimit"].update(boundTo=[1, 2, 3])),
    ("an id twice in driver", lambda r: r["driver"].append(r["driver"][0])),
    ("an id twice in outOfScope", lambda r: r["outOfScope"].append(r["outOfScope"][0])),
    ("removable is a list", lambda r: r.update(removable={})),
    ("a removable group is closed to", lambda r: r["removable"][0].pop("rules")),
    ("a removable group lists vectors and rules", lambda r: r["removable"][0].update(vectors=[1])),
    ("the removable groups are of NOTE", lambda r: r["removable"].append(dict(r["removable"][0], id="D1"))),
    ("ten families", lambda r: r["families"].pop()),
    ("family DP-1 has the judge's code DP_EFFECT_RECORD", lambda r: r["families"][0].update(code="DP_RERUN")),
    ("DP-1 has rules", lambda r: r["families"][0]["rules"].clear()),
    ("the rules of DP-1 are numbered in order", lambda r: _rule(r, 0).update(id="DP-1.9")),
    ("DP-1.1.basis", lambda r: _rule(r, 0).update(basis="OUTSIDE")),
    ("DP-1.4.sources is a non-empty list", lambda r: _rule(r, 3)["sources"].clear()),  # ON_MAIN without a line of main
    ("rule DP-1.2 names a source that", lambda r: _rule(r, 1)["sources"][0].update(source="BLOG")),
    ("rule DP-1.4 names a source that", lambda r: _rule(r, 3)["sources"][0].update(source="NOTE")),
    ("rule DP-1.1 names a source that", lambda r: _rule(r, 0)["sources"].append({"source": "OUTSIDE", "at": "x"})),
    ("DP-1.vectors", lambda r: r["families"][0].update(vectors=[1])),
    ("every source is cited", lambda r: r["sources"].append(dict(r["sources"][0], id="H99"))),
    ("schema.path is " + DP.SCHEMA_PATH, lambda r: r["schema"].update(path=DP.VECTORS_PATH)),
    ("vectors.path is " + DP.VECTORS_PATH, lambda r: r["vectors"].update(path=DP.SCHEMA_PATH)),
    ("judge.path is " + DP.JUDGE_PATH, lambda r: r["judge"].update(path="scripts/judge.py")),
    ("the schema's digest", lambda r: r["schema"].update(sha256="0" * 64)),
    ("the vectors's digest", lambda r: r["vectors"].update(sha256="0" * 64)),
    ("the judge's digest", lambda r: r["judge"].update(sha256="0" * 64)),
], ids=lambda v: v if type(v) is str else "")
def test_dp_record_refuses(message, change):
    _refuses("DP_RECORD", message, record=_record(change))


@pytest.mark.parametrize("message, old, new", [
    ("a duplicate member", b'"cases"', b'"schemaVersion": "x", "cases"'),
    ("a non-finite number", b'"cases"', b'"x": NaN, "cases"'),
    ("the vectors file is closed to", b'"cases"', b'"x": 1, "cases"'),
    ("the vectors' schemaVersion is", b"durable-parity-vectors/v1", b"durable-parity-vectors/v2"),
])
def test_dp_record_refuses_a_vectors_file(message, old, new):
    _refuses("DP_RECORD", message, files={DP.VECTORS_PATH: READ(DP.VECTORS_PATH).replace(old, new, 1)})


def test_dp_record_refuses_a_vectors_file_without_cases_or_not_there():
    _refuses("DP_RECORD", "cases is a non-empty list", vectors=dict(VECTORS, cases=[]))
    refusals = DP.check(lambda path: None if path == DP.VECTORS_PATH else READ(path))
    assert refusals == [("DP_RECORD", "a JSON file is present")]


@pytest.mark.parametrize("message, change", [
    ("basis is closed to", lambda r: r["basis"].update(other={})),
    ("basis.dataCorrectness pins", lambda r: r["basis"]["dataCorrectness"].update(path="x")),
    ("the data-correctness record's digest", lambda r: r["basis"]["dataCorrectness"].update(sha256="0" * 64)),
    ("the source DC is the basis's file", lambda r: r["sources"][-1].update(sha256="0" * 64)),
    ("families are the ones the rules cite", lambda r: r["basis"]["dataCorrectness"]["families"].pop()),
    ("the effect classes are that record's", lambda r: r["basis"]["dataCorrectness"]["effectClasses"].reverse()),
    ("no such place: operationIds.some", lambda r: _rule(r, 1)["sources"][0].update(at="operationIds.some")),
    ("a cited place holds one text: operationIds.none",
     lambda r: _rule(r, 1)["sources"][0].update(at="operationIds.none")),
], ids=lambda v: v if type(v) is str else "")
def test_dp_basis_refuses(message, change):
    _refuses("DP_BASIS", message, record=_record(change))


@pytest.mark.parametrize("name, member", [("RECEIPT_KEY", "receiptKey"), ("NATIVE", "native")])
def test_dp_basis_refuses_other_bound_classes(name, member):
    source = json.loads(READ(DP.CORRECTNESS_PATH))
    source["operationIds"][member]["binds"].append("READ")
    raw, record = _bytes(source), copy.deepcopy(RECORD)
    for row in (record["basis"]["dataCorrectness"], record["sources"][-1]):
        row["sha256"] = hashlib.sha256(raw).hexdigest()
    _refuses("DP_BASIS", "the classes that %s binds are" % name, record=record, files={DP.CORRECTNESS_PATH: raw})


@pytest.mark.parametrize("line", ["import socket", "import json, os", "import json; import os",
                                  "import os.path as json", "from os import path", "from . import copy",
                                  "def f():\n    import os",
                                  "__import__('os')", "exec('import os')"])
def test_dp_basis_refuses_a_judge_that_imports_more(line):
    raw = READ(DP.JUDGE_PATH) + ("\n\n" + line + "\n").encode("utf-8")
    _refuses("DP_BASIS", "the judge imports __future__, copy, json only", files={DP.JUDGE_PATH: raw})


@pytest.mark.parametrize("message, change", [
    ("a vector has an id", lambda c: c[0].pop("id")),
    ("a vector id twice", lambda c: c.append(copy.deepcopy(c[0]))),
    ("the families list every vector once", lambda c: c.pop()),
    ("vector DP-1-P1 is malformed at limit 2: a vector is closed to", lambda c: c[0].update(note="x")),
    ('vector DP-1-P1 gives "ACCEPT" at limit 2', lambda c: c[0].update(expect={"refuse": "DP_RERUN"})),
    ('vector DP-1-P1 gives {"refuse": "DP_', lambda c: c[0]["steps"][1]["saw"].update(calls=[])),
    ("vector DP-1-P1 is listed by its own family", lambda c: c[0].update(family="DP-2")),
    ("vector DP-1-P1 names an unknown rule", lambda c: c[0].update(refs=["DP-1.9"])),
    ("vector DP-1-P1 names a rule of its family", lambda c: c[0].update(refs=["DP-2.1"])),
    ("vector DP-1-P1 is labelled", lambda c: c[0].update(replay="STATE_MACHINE_REPLAY")),
], ids=lambda v: v if type(v) is str else "")
def test_dp_vector_refuses(message, change):
    _refuses("DP_VECTOR", message, vectors=_vectors(change))


def _leave(gone):
    """The record and the vectors without these vectors, the rules kept."""
    record, vectors = copy.deepcopy(RECORD), copy.deepcopy(VECTORS)
    vectors["cases"] = [c for c in vectors["cases"] if c["id"] not in gone]
    for family in record["families"]:
        family["vectors"] = [v for v in family["vectors"] if v not in gone]
    return record, vectors


def test_dp_vector_refuses_an_id_of_the_other_polarity():
    record, vectors = copy.deepcopy(RECORD), copy.deepcopy(VECTORS)
    place = [c["id"] for c in vectors["cases"]].index("DP-1-N2")
    vectors["cases"][place]["id"] = record["families"][0]["vectors"][-1] = "DP-1-P9"
    _refuses("DP_VECTOR", "vector DP-1-P9's id tells its polarity", record=record, vectors=vectors)


def test_dp_vector_refuses_a_code_of_another_family():
    record, vectors = _leave({"DP-2-N5"})
    record["families"][0]["vectors"].append("DP-2-N5")
    place = [c["id"] for c in vectors["cases"]].index("DP-2-P1")
    vectors["cases"].insert(place, dict(copy.deepcopy(CASES["DP-2-N5"]), family="DP-1"))
    _refuses("DP_VECTOR", "vector DP-2-N5 is refused by its family's code", record=record, vectors=vectors)


def test_dp_vector_refuses_a_set_with_a_gap():
    for gone, message in (
            ({"DP-8-N1"}, "a family lacks an accepted or a refused vector"),
            ({c["id"] for c in ACCEPTED for s in c["steps"] for r in s["saw"].get("reviews", [])
              if r["cause"] == "REPLAY_DIVERGED"}, "a review cause is seen in no accepted vector")):
        record, vectors = _leave(gone)
        _refuses("DP_VECTOR", message, record=record, vectors=vectors)
    more = _record(lambda r: r["families"][0]["rules"].append(dict(_rule(r, 0), id="DP-1.5")))
    _refuses("DP_VECTOR", "a rule has no vector: DP-1.5", record=more)
    only_refused = _vectors(lambda c: next(x for x in c if x["id"] == "DP-1-N1")["refs"].append("DP-1.5"))
    _refuses("DP_VECTOR", "without [] a rule has no accepted vector", record=more, vectors=only_refused)


def test_dp_vector_refuses_a_note_group_that_is_not_what_rests_on_the_note():
    message = "the note's group is what rests on the note"
    _refuses("DP_VECTOR", message, record=_record(lambda r: r["removable"][0]["vectors"].pop()))
    _refuses("DP_VECTOR", message, record=_record(lambda r: r["removable"][0]["rules"].pop()))
    _refuses("DP_VECTOR", message, record=_record(lambda r: r["removable"].clear()))
    # the family's last refused vector rests on the note too: without the group none is left
    record = _record(lambda r: r["removable"][0]["vectors"].append("DP-10-N2"))
    vectors = _vectors(lambda c: c[-1].update(refs=["DP-10.2"]))
    assert vectors["cases"][-1]["id"] == "DP-10-N2"
    _refuses("DP_VECTOR", "a family lacks an accepted or a refused vector", record=record, vectors=vectors)


def test_the_command_reports_and_refuses(tmp_path, capsys):
    assert DP.main([str(ROOT)]) == 0
    counts = (sum(len(f["rules"]) for f in RECORD["families"]), len(CASES), len(ACCEPTED), len(REFUSED))
    assert capsys.readouterr().out == ("DURABLE PARITY OK: 10 families, %d rules, %d vectors (%d accepted, %d refused) "
                                       "at limits 2 to 6\n" % counts)
    assert DP.main([str(tmp_path)]) == 1
    assert "DP_RECORD" in capsys.readouterr().out
