import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
_spec = importlib.util.spec_from_file_location("_fd3_met_034_head", ROOT / "scripts/validate_met_034.py")
head = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(head)

def reader(changes=None):
    """The repository of this step, byte by byte; changes maps a path to the bytes that stand there instead."""
    changes = dict(changes or {})
    return lambda path: changes[path] if path in changes else head._verified(path)


import base64
import hashlib

# MET-034, FD3: tests by an author who saw neither the model, the checker, their test nor the recorded runs.
# operator-stated: the two loaded parts, the paths and the two data files
model =head._era_part(head.EDGE_MODULES[:3])
checker = head._era_part(head.EDGE_MODULES)
CHANNEL = "architecture/broker-worker-channel/"
EDGES = "architecture/artifact-edges/operator-harness-engineering-"
HANDOFF = "architecture/broker-handoff-inputs-v2/channel.schema.json"
MODEL = "scripts/broker_worker_transcript.py"
SCHEMA = json.loads(head._verified(CHANNEL + "channel.schema.json"))
VECTORS = json.loads(head._verified(CHANNEL + "vectors.json"))

# README section 2
KINDS = ("RESOURCE_ACTION", "RESOURCE_RESULT", "RECEIPT_CHUNK", "RECEIPT_END")
WORKER, BROKER = "WORKER", "BROKER"
SENDER_OF = {"RESOURCE_ACTION": WORKER, "RESOURCE_RESULT": BROKER, "RECEIPT_CHUNK": WORKER, "RECEIPT_END": WORKER}
DIRECTION_OF = {WORKER: "WORKER_TO_BROKER", BROKER: "BROKER_TO_WORKER"}
# HANDOFF
CASES = ("HOST_ISOLATION_NEGATIVES", "LINUX_TARGET_BUILD", "FULL_PREDECESSOR_REGRESSION", "CONTROL_CONTAINER_STARTUP",
         "POSTGRES_MIGRATION_AND_RLS", "DURABLE_RESTART", "ARBITRARY_NON_ROOT_UID", "READ_ONLY_ROOT_FILESYSTEM",
         "KUBERNETES_SMOKE", "DEFAULT_DENY_NETWORK")
CASE = "KUBERNETES_SMOKE"
# README section 8
ACCEPTED = ("ACCEPTED", None, None)
OPEN = ("OPEN", None, None)
DROP = object()


def canon(value):
    """Canonical JSON: sorted keys, no spaces (README section 2)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(value):
    raw = value.encode("utf-8") if isinstance(value, str) else value
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def base64_of(raw):
    return base64.b64encode(raw).decode("ascii")


EXECUTION = hashlib.sha256(b"fd3 execution").hexdigest()
OTHER_EXECUTION = hashlib.sha256(b"fd3 another execution").hexdigest()
SHARED = {case: [digest(case + " one"), digest(case + " two")] for case in CASES}
SHARED[CASES[1]] = []
SHARED[CASES[2]] = [digest("manifest %d" % number) for number in range(32)]
MANIFEST = SHARED[CASE][1]
ELSEWHERE = SHARED[CASES[0]][0]
FOREIGN = digest("a manifest that no case has")
WRONG = digest("a wrong digest")
OBJECT = canon({"kind": "ConfigMap", "name": "one"}).encode("utf-8")
FULL = b"\x05" * 24576


def start_text(**changes):
    made = {
        "schemaVersion": "planeon.internal.broker-worker/v1",
        "operation": "START",
        "executionId": EXECUTION,
        "bindingDigest": digest("binding"),
        "caseId": CASE,
        "requestDigest": digest("request"),
        "generation": hashlib.sha256(b"generation").hexdigest(),
    }
    return canon(edited(made, **changes))


def edited(value, **changes):
    made = copy.deepcopy(value)
    for name, new in changes.items():
        if new is DROP:
            made.pop(name)
        else:
            made[name] = new
    return made


class Run:
    """One recorded run, built message by message from README sections 2 to 4."""

    def __init__(self, start=None):
        self.start = start_text() if start is None else start
        self.last = {WORKER: digest(self.start), BROKER: digest(self.start)}
        self.sent = {WORKER: 0, BROKER: 0}
        self.data = []
        self.messages = []

    def message(self, what, payload, **fields):
        sender = SENDER_OF[what]
        made = {
            "schemaVersion": "planeon.internal.broker-worker/v1",
            "executionId": EXECUTION,
            "direction": DIRECTION_OF[sender],
            "sequence": self.sent[sender] + 1,
            "previousDigest": self.last[sender],
            "kind": what,
            "payload": payload,
        }
        made.update(fields)
        return made

    def send(self, text, sender):
        self.messages.append({"sender": sender, "text": text})
        self.sent[sender] += 1
        self.last[sender] = digest(text)
        return self

    def put(self, what, payload, edit=None, sender=None, **fields):
        text = canon(self.message(what, payload, **fields))
        return self.send(edit(text) if edit else text, sender or SENDER_OF[what])

    def action(self, number, verb="CREATE", manifest=MANIFEST, **fields):
        return self.put("RESOURCE_ACTION", {"actionId": number, "verb": verb, "manifestDigest": manifest}, **fields)

    def result(self, number, outcome="CREATED", thing=OBJECT, spelled=None, **fields):
        held = spelled if spelled else (None if thing is None else base64_of(thing))
        return self.put("RESOURCE_RESULT", {"actionId": number, "outcome": outcome, "objectBase64": held}, **fields)

    def chunk(self, data, index=None, spelled=None, **fields):
        payload = {"index": len(self.data) if index is None else index, "dataBase64": spelled or base64_of(data)}
        self.data.append(data)
        return self.put("RECEIPT_CHUNK", payload, **fields)

    def end(self, **claims):
        whole = b"".join(self.data)
        payload = {"chunkCount": len(self.data), "receiptSize": len(whole), "receiptDigest": digest(whole)}
        payload.update(claims)
        return self.put("RECEIPT_END", payload)

    def vector(self, ends=True, **more):
        made = {"start": self.start, "messages": copy.deepcopy(self.messages), "ends": ends}
        made.update(more)
        return made


def answer(vector, shared=None):
    return tuple(model.replay(copy.deepcopy(vector), copy.deepcopy(SHARED if shared is None else shared), SCHEMA))


def tail(run):
    return run.chunk(b"tail").end()


def spaced(text):
    return text.replace(":", ": ", 1)


def given(flag, **fields):
    return fields if flag else {}


# ---- 1. START ----
def _start_order():
    members = list(json.loads(start_text()).items())
    return json.dumps(dict(reversed(members)), separators=(",", ":"))


def _start_twice():
    text = start_text()
    return '{"bindingDigest":' + json.dumps(digest("binding")) + "," + text[1:]


STARTS = {
    "space": lambda: spaced(start_text()),
    "order": _start_order,
    "member_twice": _start_twice,
    "member_more": lambda: start_text(note="x"),
    "member_less": lambda: start_text(generation=DROP),
    "case_outside": lambda: start_text(caseId="ANOTHER_CASE"),
    "no_json": lambda: "START",
}


@pytest.mark.parametrize("name", list(STARTS))
def test_01_start_fails_check_1_at_place_0(name):
    good, bad = tail(Run()), tail(Run(STARTS[name]()))
    assert good.start != bad.start  # README section 1
    assert answer(good.vector()) == ACCEPTED  # README section 4
    assert answer(bad.vector()) == ("REFUSED", 1, 0)  # README section 6, section 8


# ---- 2. good runs ----
# README section 4: the outcomes that fit a verb; an object comes with CREATED and PRESENT only
FITTING = [
    ("CREATE", "CREATED", OBJECT), ("CREATE", "DENIED", None), ("CREATE", "AMBIGUOUS", None),
    ("GET", "PRESENT", OBJECT), ("GET", "ABSENT", None), ("GET", "DENIED", None), ("GET", "AMBIGUOUS", None),
    ("DELETE", "DELETED", None), ("DELETE", "DENIED", None), ("DELETE", "AMBIGUOUS", None),
]


def test_02_the_smallest_run():
    assert answer(Run().chunk(b"x").end().vector()) == ACCEPTED  # README section 4


@pytest.mark.parametrize("verb, outcome, thing", FITTING, ids=["%s_%s" % row[:2] for row in FITTING])
def test_02_every_verb_with_every_fitting_outcome(verb, outcome, thing):
    run = tail(Run().action(1, verb).result(1, outcome, thing))
    assert answer(run.vector()) == ACCEPTED  # README section 4


def test_02_action_ids_need_not_rise():
    run = tail(Run().action(7).result(7).action(3, "GET").result(3, "ABSENT", None))
    assert answer(run.vector()) == ACCEPTED  # README section 4


def test_02_three_chunks_of_different_size():
    run = Run().chunk(b"a" * 1000).chunk(b"b").chunk(b"c" * 77).end()
    assert answer(run.vector()) == ACCEPTED  # README section 4


def pairs_256():
    run = Run()
    for number in range(1, 257):
        run.action(number).result(number)
    return run


def test_02_256_actions_with_their_results():
    run = tail(pairs_256())
    assert len(run.messages) == 514  # README section 3
    assert answer(run.vector()) == ACCEPTED  # README section 3


# ---- 3. each check from 2 to 17 ----
FAULTS = []


def fault(check, place):
    """Keeps a run that is good without its fault, and fails `check` at `place` with it."""
    def keep(build):
        FAULTS.append(pytest.param(check, place, build, id="%02d_%s" % (check, build.__name__)))
        return build
    return keep


def sized(size, filler="A"):
    """A canonical RECEIPT_CHUNK of exactly `size` bytes; its base64 text is longer than the schema allows."""
    made = Run().message("RECEIPT_CHUNK", {"index": 0, "dataBase64": ""})
    room = size - len(canon(made).encode("utf-8"))
    step = len(filler.encode("utf-8"))
    made["payload"]["dataBase64"] = filler * (room // step) + "A" * (room % step)
    return canon(made)


def as_i02(text):
    """The same action as a message of I02 (HANDOFF, $defs.frame)."""
    made = edited(json.loads(text), direction=DROP, schemaVersion="planeon.internal.broker-frame/v1")
    made.update(bindingDigest=digest("binding"), reservationDigest=digest("reservation"), runNonce="run-1", caseId=CASE,
                requestDigest=digest("request"), observationDigest=digest("observation"),
                generation=hashlib.sha256(b"generation").hexdigest(), challenge=hashlib.sha256(b"challenge").hexdigest())
    return canon(made)


def thing_of(size):
    """An object whose canonical JSON has exactly `size` bytes."""
    return canon({"a": "x" * (size - len(canon({"a": ""})))}).encode("utf-8")


ONE = {"chunkCount": 1, "receiptSize": 1, "receiptDigest": digest(b"x")}


@fault(2, 1)
def size(run, bad):
    if bad:
        run.send(sized(65537), WORKER)
    tail(run)


@fault(3, 1)
def space(run, bad):
    tail(run.chunk(b"a", edit=spaced if bad else None))


@fault(3, 1)
def key_twice(run, bad):
    tail(run.chunk(b"a", edit=(lambda text: '{"direction":"WORKER_TO_BROKER",' + text[1:]) if bad else None))


@fault(4, 1)
def extra_field(run, bad):
    tail(run.chunk(b"a", **given(bad, note="x")))


@fault(4, 1)
def unknown_kind(run, bad):
    tail(run.chunk(b"a", **given(bad, kind="ABORT")))


@fault(4, 1)
def kind_with_the_other_direction(run, bad):
    tail(run.chunk(b"a", **given(bad, direction="BROKER_TO_WORKER")))


@fault(4, 1)
def i02_message(run, bad):
    tail(run.action(1, edit=as_i02 if bad else None).result(1))


@fault(4, 1)
def empty_chunk(run, bad):
    tail(run.chunk(b"" if bad else b"a"))


@fault(4, 1)
def sequence_429_from_the_worker(run, bad):
    tail(run.chunk(b"a", **given(bad, sequence=429)))


@fault(4, 2)
def sequence_257_from_the_broker(run, bad):
    tail(run.action(1).result(1, **given(bad, sequence=257)))


@fault(5, 1)
def number_with_a_point(run, bad):
    tail(run.chunk(b"a", **given(bad, sequence=1.0)))


@fault(6, 1)
def chunk_in_another_spelling(run, bad):
    tail(run.chunk(b"\x00", spelled="AB==" if bad else "AA=="))


@fault(6, 2)
def object_in_another_spelling(run, bad):
    tail(run.action(1).result(1, spelled="e31=" if bad else "e30="))


@fault(6, 2)
def object_not_canonical(run, bad):
    tail(run.action(1).result(1, thing=b'{"a": 1}' if bad else b'{"a":1}'))


@fault(6, 2)
def object_of_16385_bytes(run, bad):
    tail(run.action(1).result(1, thing=thing_of(16385 if bad else 16384)))


@fault(7, 1)
def first_chunk_sent_back(run, bad):
    tail(run.chunk(b"a", sender=BROKER if bad else WORKER))


@fault(7, 1)
def first_action_sent_back(run, bad):
    tail(run.action(1, sender=BROKER if bad else WORKER).result(1))


@fault(7, 2)
def later_action_sent_back(run, bad):
    run.action(1)
    if bad:
        run.send(run.messages[-1]["text"], BROKER)
    tail(run.result(1))


@fault(7, 3)
def later_result_sent_back(run, bad):
    run.action(1).result(1)
    if bad:
        run.send(run.messages[-1]["text"], WORKER)
    tail(run)


@fault(8, 1)
def another_execution(run, bad):
    tail(run.chunk(b"a", **given(bad, executionId=OTHER_EXECUTION)))


@fault(9, 1)
def first_sequence_skipped(run, bad):
    tail(run.chunk(b"a", **given(bad, sequence=2)))


@fault(9, 2)
def first_sequence_of_the_broker_skipped(run, bad):
    tail(run.action(1).result(1, **given(bad, sequence=2)))


@fault(9, 2)
def later_sequence_skipped(run, bad):
    tail(run.chunk(b"a").chunk(b"b", **given(bad, sequence=3)))


@fault(9, 2)
def later_sequence_repeated(run, bad):
    tail(run.chunk(b"a").chunk(b"b", **given(bad, sequence=1)))


@fault(10, 1)
def first_not_tied_to_start(run, bad):
    tail(run.chunk(b"a", **given(bad, previousDigest=WRONG)))


@fault(10, 2)
def first_of_the_broker_tied_to_the_worker(run, bad):
    run.action(1)
    tail(run.result(1, **given(bad, previousDigest=run.last[WORKER])))


@fault(10, 2)
def later_tied_to_start_again(run, bad):
    tail(run.chunk(b"a").chunk(b"b", **given(bad, previousDigest=digest(run.start))))


@fault(10, 3)
def later_wrong_digest(run, bad):
    run.chunk(b"a").chunk(b"b")
    tail(run.chunk(b"c", **given(bad, previousDigest=WRONG)))


@fault(11, 2)
def second_action_while_one_is_open(run, bad):
    run.action(1)
    if not bad:
        run.result(1)
    tail(run.action(2).result(2))


@fault(11, 2)
def chunk_while_one_is_open(run, bad):
    run.action(1)
    if not bad:
        run.result(1)
    tail(run)


@fault(11, 2)
def end_while_one_is_open(run, bad):
    run.action(1)
    if bad:
        run.end(**ONE)
    tail(run.result(1))


@fault(11, 2)
def action_after_a_chunk(run, bad):
    run.chunk(b"a")
    if bad:
        run.action(1).result(1)
    tail(run)


@fault(11, 1)
def result_with_no_action(run, bad):
    if bad:
        run.result(1)
    tail(run)


@fault(11, 1)
def end_with_no_chunk(run, bad):
    if bad:
        run.end(**ONE)
    tail(run)


@fault(11, 3)
def chunk_after_the_end(run, bad):
    tail(run)
    if bad:
        run.chunk(b"more")


@fault(11, 3)
def end_twice(run, bad):
    tail(run)
    if bad:
        run.end()


@fault(12, 3)
def action_id_twice(run, bad):
    number = 5 if bad else 6
    tail(run.action(5).result(5).action(number).result(number))


@fault(12, 5)
def action_id_twice_later(run, bad):
    number = 5 if bad else 7
    tail(run.action(5).result(5).action(6).result(6).action(number).result(number))


@fault(12, 2)
def result_with_another_id(run, bad):
    tail(run.action(5).result(6 if bad else 5))


@fault(12, 4)
def later_result_with_an_earlier_id(run, bad):
    tail(run.action(5).result(5).action(6).result(5 if bad else 6))


@fault(13, 1)
def manifest_outside_the_case(run, bad):
    tail(run.action(1, manifest=FOREIGN if bad else MANIFEST).result(1))


@fault(14, 2)
def absent_after_create(run, bad):
    run.action(1, "CREATE")
    tail(run.result(1, "ABSENT", None) if bad else run.result(1, "CREATED", OBJECT))


@fault(14, 2)
def object_with_deleted(run, bad):
    tail(run.action(1, "DELETE").result(1, "DELETED", OBJECT if bad else None))


@fault(14, 2)
def object_with_ambiguous(run, bad):
    tail(run.action(1, "GET").result(1, "AMBIGUOUS", OBJECT if bad else None))


@fault(14, 2)
def created_with_no_object(run, bad):
    tail(run.action(1, "CREATE").result(1, "CREATED", None if bad else OBJECT))


@fault(15, 1)
def first_index_skipped(run, bad):
    tail(run.chunk(b"a", index=1 if bad else 0))


@fault(15, 2)
def later_index_skipped(run, bad):
    tail(run.chunk(b"a").chunk(b"b", index=2 if bad else 1))


@fault(15, 2)
def first_index_repeated(run, bad):
    tail(run.chunk(b"a").chunk(b"b", index=0 if bad else 1))


@fault(15, 3)
def later_index_repeated(run, bad):
    tail(run.chunk(b"a").chunk(b"b").chunk(b"c", index=1 if bad else 2))


@fault(16, 171)
def chunks_171_full(run, bad):
    for _ in range(170):
        run.chunk(FULL)
    if bad:
        run.chunk(FULL)
    else:
        run.chunk(FULL[:16384]).end()


@fault(17, 3)
def wrong_count(run, bad):
    run.chunk(b"abc").chunk(b"de").end(**given(bad, chunkCount=3))


@fault(17, 3)
def wrong_size(run, bad):
    run.chunk(b"abc").chunk(b"de").end(**given(bad, receiptSize=6))


@fault(17, 3)
def wrong_receipt_digest(run, bad):
    run.chunk(b"abc").chunk(b"de").end(**given(bad, receiptDigest=digest(b"de")))


@pytest.mark.parametrize("check, place, build", FAULTS)
def test_03_each_check_fails_first_at_its_place(check, place, build):
    good, bad = Run(), Run()
    build(good, False)
    build(bad, True)
    assert good.messages != bad.messages  # README section 6
    assert answer(good.vector()) == ACCEPTED  # README section 4
    assert answer(bad.vector()) == ("REFUSED", check, place)  # README section 6, section 8


def test_03_the_i02_message_has_the_fields_of_i02():
    frames = json.loads(head.reviewed_bytes(HANDOFF))["$defs"]["frame"]["oneOf"]
    form = [one for one in frames if one["properties"]["kind"]["const"] == "RESOURCE_ACTION"][0]
    made = json.loads(as_i02(Run().action(1).messages[0]["text"]))
    assert sorted(made) == sorted(form["required"])  # HANDOFF


# ---- 4. the first failure counts ----
# README section 6: the checks run in the order 2 to 17, and the first failure counts
TWO_FAULTS = [
    (3, 4, 1, lambda run, low, high: tail(run.chunk(b"a", edit=spaced if low else None, **given(high, note="x")))),
    (4, 9, 1, lambda run, low, high: tail(run.chunk(b"a", **given(low, note="x"), **given(high, sequence=2)))),
    (7, 10, 1, lambda run, low, high: tail(run.chunk(b"a", sender=BROKER if low else WORKER,
                                                     **given(high, previousDigest=WRONG)))),
    (9, 10, 1, lambda run, low, high: tail(run.chunk(b"a", **given(low, sequence=2), **given(high, previousDigest=WRONG)))),
    (12, 13, 3, lambda run, low, high: tail(run.action(5).result(5).action(
        5 if low else 6, manifest=FOREIGN if high else MANIFEST).result(5 if low else 6))),
]


@pytest.mark.parametrize("lower, higher, place, build", TWO_FAULTS, ids=["%d_with_%d" % row[:2] for row in TWO_FAULTS])
def test_04_two_faults_in_one_message(lower, higher, place, build):
    good, low, high, both = Run(), Run(), Run(), Run()
    build(good, False, False)
    build(low, True, False)
    build(high, False, True)
    build(both, True, True)
    assert both.messages not in (good.messages, low.messages, high.messages)  # README section 6
    assert answer(good.vector()) == ACCEPTED  # README section 4
    assert answer(low.vector()) == ("REFUSED", lower, place)  # README section 6
    assert answer(high.vector()) == ("REFUSED", higher, place)  # README section 6
    assert answer(both.vector()) == ("REFUSED", lower, place)  # README section 6


# README section 8: message n fails; the first failure counts
TWO_MESSAGES = [
    (15, 1, 3, 2, lambda run, one, two: tail(run.chunk(b"a", index=1 if one else 0).chunk(
        b"b", index=1, edit=spaced if two else None))),
    (13, 1, 4, 2, lambda run, one, two: tail(run.action(1, manifest=FOREIGN if one else MANIFEST).result(
        1, **given(two, note="x")))),
    (3, 1, 15, 2, lambda run, one, two: tail(run.chunk(b"a", edit=spaced if one else None).chunk(
        b"b", index=2 if two else 1))),
]


@pytest.mark.parametrize("check, place, next_check, next_place, build", TWO_MESSAGES,
                         ids=["%d_before_%d" % (row[0], row[2]) for row in TWO_MESSAGES])
def test_04_one_fault_in_each_of_two_messages(check, place, next_check, next_place, build):
    good, first, second, both = Run(), Run(), Run(), Run()
    build(good, False, False)
    build(first, True, False)
    build(second, False, True)
    build(both, True, True)
    assert both.messages not in (good.messages, first.messages, second.messages)  # README section 8
    assert answer(good.vector()) == ACCEPTED  # README section 4
    assert answer(first.vector()) == ("REFUSED", check, place)  # README section 6
    assert answer(second.vector()) == ("REFUSED", next_check, next_place)  # README section 6
    assert answer(both.vector()) == ("REFUSED", check, place)  # README section 8


# ---- 5. what comes after the first failure is not read ----
STOPPED = [
    (1, 0, lambda: Run(start_text(caseId="ANOTHER_CASE"))),
    (4, 1, lambda: Run().chunk(b"a", note="x")),
    (11, 2, lambda: Run().action(1).chunk(b"a")),
    (17, 2, lambda: Run().chunk(b"a").end(receiptSize=2)),
]


@pytest.mark.parametrize("check, place, make", STOPPED, ids=["%02d" % row[0] for row in STOPPED])
def test_05_nothing_after_the_first_failure_is_read(check, place, make):
    base = make().vector()
    longer = make().chunk(b"b").end().vector()
    broken = make().chunk(b"b", edit=spaced).vector()
    not_ended = make().vector(ends=False)
    longer_not_ended = make().chunk(b"b").end().vector(ends=False)
    assert answer(base) == ("REFUSED", check, place)  # README section 6
    for other in (longer, broken, not_ended, longer_not_ended):
        assert other != base  # README section 8
        assert answer(other) == ("REFUSED", check, place)  # README section 8


# ---- 6. the end of the channel ----
STATES = {
    "no_message": lambda: Run(),
    "after_a_result": lambda: Run().action(1).result(1),
    "an_action_is_open": lambda: Run().action(1),
    "after_a_chunk": lambda: Run().chunk(b"a"),
}


@pytest.mark.parametrize("name, messages", [("no_message", 0), ("after_a_result", 2), ("an_action_is_open", 1),
                                            ("after_a_chunk", 1)])
def test_06_the_channel_ends_too_early(name, messages):
    run = STATES[name]()
    assert len(run.messages) == messages  # README section 4
    assert answer(run.vector()) == ("REFUSED", 18, messages + 1)  # README section 8


@pytest.mark.parametrize("name", list(STATES) + ["after_the_end"])
def test_06_open_while_the_channel_has_not_ended(name):
    run = tail(Run()) if name == "after_the_end" else STATES[name]()
    assert run.vector(ends=False) != run.vector()  # README section 7
    assert answer(run.vector()) != OPEN  # README section 8
    assert answer(run.vector(ends=False)) == OPEN  # README section 8


# ---- 7. limits ----
def test_07_the_size_of_a_message():
    fits, over = sized(65536), sized(65537)
    assert (len(fits.encode("utf-8")), len(over.encode("utf-8"))) == (65536, 65537)  # README section 6
    assert answer(Run().send(fits, WORKER).vector()) == ("REFUSED", 4, 1)  # README section 6, SCHEMA
    assert answer(Run().send(over, WORKER).vector()) == ("REFUSED", 2, 1)  # README section 6


def test_07_the_size_counts_bytes_and_not_letters():
    wide = sized(65537, "\u00e9")
    assert len(wide) < 65536 < len(wide.encode("utf-8"))  # README section 6
    assert answer(Run().send(wide, WORKER).vector()) == ("REFUSED", 2, 1)  # README section 6


def test_07_the_largest_chunk():
    assert len(FULL) == 24576  # README section 5
    assert answer(Run().chunk(FULL).end().vector()) == ACCEPTED  # README section 5


def test_07_the_largest_object():
    fits, over = thing_of(16384), thing_of(16385)
    assert (len(fits), len(over)) == (16384, 16385)  # README section 5
    assert answer(tail(Run().action(1).result(1, thing=fits)).vector()) == ACCEPTED  # README section 5
    assert answer(tail(Run().action(1).result(1, thing=over)).vector()) == ("REFUSED", 6, 2)  # README section 6


def test_07_message_429_from_the_worker():
    run = pairs_256()
    for _ in range(171):
        run.chunk(b"a")
    run.end()
    assert run.sent == {WORKER: 428, BROKER: 256}  # README section 3
    assert answer(run.vector()) == ACCEPTED  # README section 5
    run.chunk(b"a", index=170)
    assert json.loads(run.messages[-1]["text"])["sequence"] == 429  # README section 6
    assert answer(run.vector()) == ("REFUSED", 4, 685)  # README section 6


def test_07_message_257_from_the_broker():
    run = pairs_256()
    assert answer(run.vector(ends=False)) == OPEN  # README section 5
    run.result(256)
    assert json.loads(run.messages[-1]["text"])["sequence"] == 257  # README section 6
    assert answer(run.vector()) == ("REFUSED", 4, 513)  # README section 6


# ---- 8. whole numbers ----
# each builder gives a good run for the value 1
NUMBERS = {
    "sequence": (1, lambda value: tail(Run().chunk(b"a", sequence=value))),
    "sequence_of_the_broker": (2, lambda value: tail(Run().action(1).result(1, sequence=value))),
    "actionId": (1, lambda value: tail(Run().action(value).result(1))),
    "actionId_of_a_result": (2, lambda value: tail(Run().action(1).result(value))),
    "index": (2, lambda value: tail(Run().chunk(b"a").chunk(b"b", index=value))),
    "chunkCount": (2, lambda value: Run().chunk(b"a").end(chunkCount=value)),
    "receiptSize": (2, lambda value: Run().chunk(b"a").end(receiptSize=value)),
}


@pytest.mark.parametrize("value, check", [(1.0, 5), (True, 4)], ids=["one_with_a_point", "true"])
@pytest.mark.parametrize("name", list(NUMBERS))
def test_08_whole_numbers_only(name, value, check):
    place, build = NUMBERS[name]
    good, bad = build(1), build(value)
    assert good.messages != bad.messages  # README section 5
    assert answer(good.vector()) == ACCEPTED  # README section 4
    assert answer(bad.vector()) == ("REFUSED", check, place)  # README section 6, operator-stated


# ---- 9. the case's manifests ----
def test_09_a_manifest_of_another_case():
    good = tail(Run().action(1).result(1))
    bad = tail(Run().action(1, manifest=ELSEWHERE).result(1))
    assert ELSEWHERE in SHARED[CASES[0]] and ELSEWHERE not in SHARED[CASE]  # README section 7
    assert answer(good.vector()) == ACCEPTED  # README section 4
    assert answer(bad.vector()) == ("REFUSED", 13, 1)  # README section 6
    moved = tail(Run(start_text(caseId=CASES[0])).action(1, manifest=ELSEWHERE).result(1))
    assert answer(moved.vector()) == ACCEPTED  # README section 7


def test_09_the_vectors_own_list_takes_a_manifest_away():
    run = tail(Run().action(1).result(1))
    own = edited(SHARED, **{CASE: [SHARED[CASE][0]], CASES[0]: [MANIFEST]})
    assert own != SHARED  # README section 7
    assert answer(run.vector()) == ACCEPTED  # README section 7
    assert answer(run.vector(caseResourceDigests=own)) == ("REFUSED", 13, 1)  # README section 7


def test_09_the_vectors_own_list_brings_a_manifest():
    run = tail(Run().action(1, manifest=FOREIGN).result(1))
    own = edited(SHARED, **{CASE: [FOREIGN]})
    assert own != SHARED  # README section 7
    assert answer(run.vector()) == ("REFUSED", 13, 1)  # README section 7
    assert answer(run.vector(caseResourceDigests=own)) == ACCEPTED  # README section 7


# ---- 10. a recipe ----
def recipe_run(byte, full, last, end):
    """README section 7: the messages that a recipe stands for."""
    run = Run()
    for _ in range(full):
        run.chunk(bytes([byte]) * 24576)
    if last:
        run.chunk(bytes([byte]) * last)
    return run.end() if end else run


def recipe(byte=7, full=1, last=5, close=True, **changes):
    run = recipe_run(byte, full, last, close)
    made = {"fill": byte, "fullChunks": full, "lastSize": last, "end": close,
            "receiptDigest": digest(b"".join(run.data)), "lastMessageDigest": run.last[WORKER]}
    return {"start": run.start, "recipe": edited(made, **changes), "ends": True}


def test_10_a_recipe_equals_its_messages():
    written_out = recipe_run(7, 1, 5, True)
    assert [len(data) for data in written_out.data] == [24576, 5]  # README section 7
    assert len(written_out.messages) == 3  # README section 7
    assert answer(recipe()) == ACCEPTED  # README section 7
    assert answer(recipe()) == answer(written_out.vector())  # README section 7


def test_10_a_recipe_without_the_end():
    written_out = recipe_run(7, 1, 5, False)
    assert canon(recipe(close=False)) != canon(recipe())  # README section 7
    assert answer(recipe(close=False)) == ("REFUSED", 18, 3)  # README section 8
    assert answer(written_out.vector()) == ("REFUSED", 18, 3)  # README section 8


# ---- 11. what is no vector ----
def whole(**changes):
    return edited(tail(Run().action(1).result(1)).vector(), **changes)


def first_message(**changes):
    made = whole()
    made["messages"][0] = edited(made["messages"][0], **changes)
    return made


def both_forms():
    made = recipe()
    made["messages"] = recipe_run(7, 1, 5, True).messages
    return made


# name: (the good vector, the one that is no vector); README section 8, operator-stated
NO_VECTOR = {
    "another_field": (whole, lambda: whole(note="x")),
    "start_missing": (whole, lambda: whole(start=DROP)),
    "ends_missing": (whole, lambda: whole(ends=DROP)),
    "start_empty": (whole, lambda: tail(Run("")).vector()),
    "start_a_number": (whole, lambda: whole(start=5)),
    "start_null": (whole, lambda: whole(start=None)),
    "ends_a_number": (whole, lambda: whole(ends=1)),
    "ends_a_text": (whole, lambda: whole(ends="true")),
    "messages_an_object": (whole, lambda: whole(messages={"0": whole()["messages"][0]})),
    "message_a_text": (whole, lambda: whole(messages=[whole()["messages"][0]["text"]])),
    "message_with_another_field": (whole, lambda: first_message(note="x")),
    "message_without_sender": (whole, lambda: first_message(sender=DROP)),
    "message_without_text": (whole, lambda: first_message(text=DROP)),
    "message_from_another_sender": (whole, lambda: first_message(sender="SERVER")),
    "text_empty": (whole, lambda: first_message(text="")),
    "text_a_number": (whole, lambda: first_message(text=5)),
    "messages_and_recipe": (recipe, both_forms),
    "neither": (whole, lambda: whole(messages=DROP)),
    "recipe_a_list": (recipe, lambda: edited(recipe(), recipe=[recipe()["recipe"]])),
    "recipe_with_another_field": (recipe, lambda: recipe(note="x")),
    "recipe_without_fill": (recipe, lambda: recipe(fill=DROP)),
    "recipe_end_a_number": (recipe, lambda: recipe(end=1)),
    "recipe_digest_a_number": (recipe, lambda: recipe(receiptDigest=5)),
    "wrong_receipt_digest": (recipe, lambda: recipe(receiptDigest=WRONG)),
    "wrong_last_message_digest": (recipe, lambda: recipe(lastMessageDigest=WRONG)),
    "fill_true": (lambda: recipe(1), lambda: recipe(1, fill=True)),
    "fill_with_a_point": (lambda: recipe(1), lambda: recipe(1, fill=1.0)),
    "full_true": (recipe, lambda: recipe(fullChunks=True)),
    "full_with_a_point": (recipe, lambda: recipe(fullChunks=1.0)),
    "last_true": (lambda: recipe(7, 1, 1), lambda: recipe(7, 1, 1, lastSize=True)),
    "last_with_a_point": (lambda: recipe(7, 1, 1), lambda: recipe(7, 1, 1, lastSize=1.0)),
    "fill_below": (lambda: recipe(255), lambda: recipe(255, fill=-1)),
    "fill_above": (lambda: recipe(0), lambda: recipe(0, fill=256)),
    "full_below": (lambda: recipe(7, 0, 5), lambda: recipe(7, 0, 5, fullChunks=-1)),
    "full_above": (recipe, lambda: recipe(7, 429, 0, False)),
    "last_below": (lambda: recipe(7, 1, 0), lambda: recipe(7, 1, 0, lastSize=-1)),
    "last_above": (lambda: recipe(7, 1, 24576), lambda: recipe(7, 1, 24577)),
    "no_chunk_at_all": (recipe, lambda: recipe(7, 0, 0)),
}


@pytest.mark.parametrize("name", list(NO_VECTOR))
def test_11_no_vector_raises(name):
    good, bad = (make() for make in NO_VECTOR[name])
    differs = canon(good) != canon(bad)
    assert differs  # README section 8
    assert answer(good) == ACCEPTED  # README section 7
    with pytest.raises(ValueError):  # README section 8, operator-stated
        answer(bad)


# operator-stated: the ten cases with 0 to 32 manifest digests each
FORMS = {
    "a_case_less": lambda: edited(SHARED, **{CASES[0]: DROP}),
    "a_case_more": lambda: edited(SHARED, ANOTHER_CASE=[]),
    "33_digests": lambda: edited(SHARED, **{CASES[0]: [digest("many %d" % number) for number in range(33)]}),
    "no_digest": lambda: edited(SHARED, **{CASES[0]: ["sha256:" + "g" * 64]}),
    "no_list": lambda: edited(SHARED, **{CASES[0]: digest("alone")}),
    "no_object": lambda: [SHARED],
}


@pytest.mark.parametrize("own", [False, True], ids=["of_the_file", "of_the_vector"])
@pytest.mark.parametrize("name", list(FORMS))
def test_11_manifest_lists_of_another_form_raise(name, own):
    bad = FORMS[name]()
    assert bad != SHARED  # README section 7
    assert answer(whole(caseResourceDigests=SHARED) if own else whole()) == ACCEPTED  # README section 7
    with pytest.raises(ValueError):  # operator-stated
        answer(whole(caseResourceDigests=bad) if own else whole(), None if own else bad)


# ---- 12. the file with the runs ----
def refused_runs():
    return [one for one in VECTORS["vectors"] if one["verdict"] == "REFUSED"]


def test_12_the_counts():
    runs = VECTORS["vectors"]
    accepted = [one for one in runs if one["verdict"] == "ACCEPTED"]
    assert (len(runs), len(accepted), len(refused_runs())) == (54, 4, 50)  # README-v14
    assert len({one["id"] for one in runs}) == 54  # README section 7
    assert [one["ends"] for one in accepted] == [True] * 4  # README section 8
    assert [(one["check"], one["place"]) for one in accepted] == [(None, None)] * 4  # README section 7


def test_12_every_answer_is_the_models():
    shared = VECTORS["caseResourceDigests"]
    wrong = [number for number, one in enumerate(VECTORS["vectors"])
             if answer(one, shared) != (one["verdict"], one["check"], one["place"])]
    assert wrong == []  # README section 8


def test_12_the_numbers_1_to_18():
    refused = refused_runs()
    assert {one["check"] for one in refused} == set(range(1, 19))  # README section 6
    assert {type(one[name]) for one in refused for name in ("check", "place")} == {int}  # README section 7


def test_12_the_two_recipes():
    recipes = [one for one in VECTORS["vectors"] if "recipe" in one]
    found = sorted((one["recipe"]["fullChunks"], one["recipe"]["lastSize"], one["recipe"]["end"], one["verdict"],
                    one["check"], one["place"]) for one in recipes)
    assert found == [(170, 16384, True, "ACCEPTED", None, None), (171, 0, False, "REFUSED", 16, 171)]  # README section 7


def test_12_the_class_members():
    assert VECTORS["evidenceClass"] == "DATA_CHECK_ONLY"  # README section 7
    assert VECTORS["nativeAcceptance"] is False  # README section 7
    assert VECTORS["tenantAcceptance"] is False  # README section 7


# ---- 13. the checker and the file with the runs ----
def written(value, indent):
    return (json.dumps(value, indent=indent, ensure_ascii=False) + "\n").encode("utf-8")


def codes(changes=None):
    return [code for code, _ in checker.check(reader(changes))]


def spare(runs):
    """A refused run, no recipe, whose number another run has too."""
    numbers = [one["check"] for one in runs]
    return [one for one in runs if one["verdict"] == "REFUSED" and "recipe" not in one and numbers.count(one["check"]) > 1][0]


def _another_check(runs):
    run = spare(runs)
    run["check"] = run["check"] % 18 + 1


def _another_place(runs):
    spare(runs)["place"] += 1


def _another_verdict(runs):
    spare(runs)["verdict"] = "ACCEPTED"


def _place_true(runs):
    [one for one in runs if one["place"] == 1][0]["place"] = True


def _one_less(runs):
    runs.remove(spare(runs))


@pytest.mark.parametrize("change", [_another_check, _another_place, _another_verdict, _place_true, _one_less],
                         ids=["check", "place", "verdict", "place_true", "one_less"])
def test_13_the_checker_refuses_changed_runs(change):
    good = head._verified(CHANNEL + "vectors.json")
    made = copy.deepcopy(VECTORS)
    change(made["vectors"])
    bad = written(made, 2)
    untouched, differs = written(VECTORS, 2) == good, bad != good
    assert untouched  # operator-stated
    assert differs  # README section 7
    assert "EW_VECTORS" in codes({CHANNEL + "vectors.json": bad})  # operator-stated


# ---- 14. the schema ----
def handoff():
    return json.loads(head.reviewed_bytes(HANDOFF))


def test_14_four_kinds_and_no_start():
    assert sorted(SCHEMA["$defs"]) == sorted(KINDS)  # README section 2
    assert sorted(one["$ref"] for one in SCHEMA["oneOf"]) == sorted("#/$defs/" + kind for kind in KINDS)  # SCHEMA
    assert '"START"' not in json.dumps(SCHEMA)  # README section 1


@pytest.mark.parametrize("kind", KINDS[:3])
def test_14_the_payload_equals_its_original(kind):
    frames = handoff()["$defs"]["frame"]["oneOf"]
    originals = [one["properties"]["payload"] for one in frames if one["properties"]["kind"]["const"] == kind]
    assert len(originals) == 1  # HANDOFF
    assert canon(SCHEMA["$defs"][kind]["properties"]["payload"]) == canon(originals[0])  # README section 2


def schema_codes(made):
    good, bad = head._verified(CHANNEL + "channel.schema.json"), written(made, 2)
    untouched, differs = written(SCHEMA, 2) == good, bad != good
    assert untouched  # operator-stated
    assert differs  # README section 2
    return codes({CHANNEL + "channel.schema.json": bad})


@pytest.mark.parametrize("kind, member, limit, value", [
    ("RESOURCE_ACTION", "actionId", "maximum", 255),
    ("RESOURCE_RESULT", "actionId", "minimum", 0),
    ("RECEIPT_CHUNK", "index", "maximum", 171),
], ids=KINDS[:3])
def test_14_the_checker_refuses_a_changed_payload(kind, member, limit, value):
    made = copy.deepcopy(SCHEMA)
    made["$defs"][kind]["properties"]["payload"]["properties"][member][limit] = value
    assert "EW_SCHEMA" in schema_codes(made)  # README section 2, operator-stated


@pytest.mark.parametrize("name", ["START", "workerStart"])
def test_14_the_checker_refuses_a_start_in_the_schema(name):
    made = copy.deepcopy(SCHEMA)
    made["$defs"][name] = handoff()["$defs"]["workerStart"]
    assert "EW_SCHEMA" in schema_codes(made)  # README section 1, operator-stated


# ---- 15. the edge record ----
# The rows are compared to a plain true or false first, so that no path of a row is ever printed.
def edge(version):
    path = EDGES + version + ".json"
    return json.loads(head._verified(path) if version == "v14" else head.reviewed_bytes(path))


def test_15_the_carried_rows():
    before, now = edge("v13")["artifacts"], edge("v14")["artifacts"]
    assert (len(before), len(now)) == (83, 85)  # README-v14
    same = now[:83] == before
    assert same  # README-v14


@pytest.mark.parametrize("position, name", [(83, "channel.schema.json"), (84, "vectors.json")], ids=["schema", "vectors"])
def test_15_the_new_rows(position, name):
    expected = {  # README-v14
        "providerPath": CHANNEL + name,
        "providerCommit": None,
        "sha256": hashlib.sha256(head._verified(CHANNEL + name)).hexdigest(),
        "mode": "100644",
        "consumerPath": "host-enforcement/contracts/broker-worker-v1/" + name,
        "consumerPacket": "HE-005D",
        "relation": "BYTE_IDENTICAL",
        "status": "REGISTERED_BEFORE_USE",
        "providerPacket": "MET-034",
    }
    row = edge("v14")["artifacts"][position]
    wrong = sorted(member for member in set(expected) | set(row) if member not in row or member not in expected
                   or row[member] != expected[member])
    assert wrong == []  # README-v14


def test_15_supersedes_names_v13():
    expected = {"path": EDGES + "v13.json", "sha256": digest(head.reviewed_bytes(EDGES + "v13.json")), "packet": "MET-014"}
    found = edge("v14")["supersedes"]
    assert found == expected  # README-v14


def edge_codes(made):
    good, bad = head._verified(EDGES + "v14.json"), written(made, 1)
    untouched, differs = written(edge("v14"), 1) == good, bad != good
    assert untouched  # operator-stated
    assert differs  # README-v14
    return codes({EDGES + "v14.json": bad})


@pytest.mark.parametrize("position, member", [
    (0, "status"), (82, "consumerPath"), (83, "sha256"), (83, "consumerPath"), (84, "sha256"), (84, "status")])
def test_15_the_checker_refuses_a_changed_member(position, member):
    made = edge("v14")
    row = made["artifacts"][position]
    row[member] = hashlib.sha256(b"other bytes").hexdigest() if member == "sha256" else row[member] + "X"
    assert "EW_ROWS" in edge_codes(made)  # README-v14, operator-stated


def _exchanged(rows):
    rows[10], rows[11] = rows[11], rows[10]


def _row_less(rows):
    rows.pop()


def _row_more(rows):
    rows.append(edited(rows[-1], providerPath=CHANNEL + "README.md",
                       consumerPath="host-enforcement/contracts/broker-worker-v1/README.md"))


@pytest.mark.parametrize("change", [_exchanged, _row_less, _row_more], ids=["exchanged", "one_less", "one_more"])
def test_15_the_checker_refuses_other_rows(change):
    made = edge("v14")
    change(made["artifacts"])
    assert "EW_ROWS" in edge_codes(made)  # README-v14, operator-stated


def test_15_the_checker_refuses_another_digest_in_supersedes():
    made = edge("v14")
    made["supersedes"]["sha256"] = digest(b"other bytes")
    assert "EW_ROWS" in edge_codes(made)  # README-v14, operator-stated


def test_15_the_checker_refuses_a_byte_more_in_v13():
    good = head.reviewed_bytes(EDGES + "v13.json")
    bad = good + b"\n"
    assert len(bad) == len(good) + 1  # README-v14
    assert "EW_FILES" in codes({EDGES + "v13.json": bad})  # operator-stated


# ---- 16. the model's imports ----
def test_16_the_checker_refuses_another_import():
    good = head._verified(MODEL)
    bad = good + (b"" if good.endswith(b"\n") else b"\n") + b"import os\n"
    differs = bad != good and bad.startswith(good)
    assert differs  # operator-stated
    assert "EW_MODEL" in codes({MODEL: bad})  # operator-stated


# ---- 17. the states ----
def test_17_the_checker_finds_nothing_on_the_step():
    assert checker.check(reader()) == []  # operator-stated


@pytest.mark.parametrize("member", ["enforcement", "liveResult", "fd3Use"])
def test_17_the_checker_refuses_a_state_that_passes(member):
    status = json.loads(head._verified(CHANNEL + "status.json"))
    assert status[member] == "NOT_RUN"  # README section 9, operator-stated
    bad = written(edited(status, **{member: "PASS"}), 2)
    differs = bad != head._verified(CHANNEL + "status.json")
    assert differs  # operator-stated
    assert "EW_CLAIMS" in codes({CHANNEL + "status.json": bad})  # operator-stated
