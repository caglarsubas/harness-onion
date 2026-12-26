import copy
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
_spec = importlib.util.spec_from_file_location("_i05v5_met_035_head", ROOT / "scripts/validate_met_035.py")
head = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(head)
model = head._era_part(head.I05_MODULES[:1])
SCHEMA = json.loads(head._verified("architecture/i05-gate-channel-v3/channel.schema.json"))


def reader(changes=None):
    """The repository of this step, byte by byte; changes maps a path to the bytes that stand there instead."""
    changes = dict(changes or {})
    return lambda path: changes[path] if path in changes else head._verified(path)




# ---------------------------------------------------------------------------------------------------------------------
# Part 1, cases 1 to 18: written from README sections 2, 4, 5.2, 5.3 and 6 before anything was run against the model.
# "README n" in a comment is architecture/i05-gate-channel-v5/README.md, section n.
# ---------------------------------------------------------------------------------------------------------------------

TEXT_RUNS_NO_OBJECT = "configuration field runs is not an object"
TEXT_RUN = "a run is not a closed v5 run"
TEXT_CASE = "a case is not a closed v5 case"
TEXT_REQUEST_TWICE = "a request digest belongs to more than one case"
TEXT_EMPTY_CASE = "a run with several cases has a case without a manifest"
TEXT_MANIFEST_TWO_CASES = "a manifest digest belongs to more than one case"
TEXT_MISFIT = "a journal record does not fit the signed configuration"

REFUSED = "refused"
STATE = "state"

PROBE_WORKERS = "/planeon.slice/planeon-capacity-broker.service/probe-worker"
WORKER_PID = 6143
WORKER_TICKS = 77120934
ENDPOINT = "192.0.2.77:6443"

LONG_NONCE = "night-run.k4"
OTHER_NONCE = "noon-run.k5"
CASE_A = "DURABLE_RESTART"
CASE_B = "KUBERNETES_SMOKE"
CASE_C = "LINUX_TARGET_BUILD"


def sealed_hex(label):
    return hashlib.sha256(("sealed 317 " + label).encode("ascii")).hexdigest()


def sealed_digest(label):
    return "sha256:" + sealed_hex(label)


GENERATION = sealed_hex("generation")
FIRST_EXECUTION = sealed_hex("execution one")
SECOND_EXECUTION = sealed_hex("execution two")
RESERVATION = sealed_digest("reservation")
TEMPLATE = sealed_digest("some template")
RESULT = sealed_digest("some result")

# Two manifests of case A. The digest that sorts first has the identity that sorts last.
PAIR = sorted([sealed_digest("manifest a-one"), sealed_digest("manifest a-two")])
MANIFEST_B = sealed_digest("manifest b")
MANIFEST_C = sealed_digest("manifest c")
MANIFEST_OTHER = sealed_digest("manifest of the other nonce")

NAMES = {
    PAIR[0]: ("Service", "lab-seal", "zeta"),
    PAIR[1]: ("ConfigMap", "lab-seal", "alef"),
    MANIFEST_B: ("Pod", "lab-seal", "beth"),
    MANIFEST_C: ("Pod", "lab-seal", "gimel"),
    MANIFEST_OTHER: ("ConfigMap", "lab-noon", "daleth"),
}


def profile_entry(digest, names):
    kind, namespace, name = names
    return {"apiVersion": "v1", "kind": kind, "namespace": namespace, "name": name, "digest": digest, "size": 412}


def a_case(label, manifests):
    return {"requestDigest": sealed_digest("request " + label), "manifests": list(manifests)}


def a_run(label, cases):
    return {
        "bindingDigest": sealed_digest("binding " + label),
        "serverCertificateDigest": sealed_digest("certificate " + label),
        "cases": cases,
    }


def configuration(runs=None, profile=None):
    """A configuration that no step of README 2 refuses, if the runs that are given have no fault."""
    if runs is None:
        runs = {
            LONG_NONCE: a_run("long", {
                CASE_A: a_case("a", [PAIR[1], PAIR[0]]),
                CASE_B: a_case("b", [MANIFEST_B]),
                CASE_C: a_case("c", [MANIFEST_C]),
            }),
            OTHER_NONCE: a_run("other", {CASE_A: a_case("other a", [MANIFEST_OTHER])}),
        }
    names = NAMES if profile is None else profile
    return {
        "generation": GENERATION,
        "brokerChallenge": sealed_hex("challenge"),
        "state": "ACTIVE",
        "peerQualificationDigest": sealed_digest("peer"),
        "endpoint": ENDPOINT,
        "manifests": {digest: profile_entry(digest, names[digest]) for digest in names},
        "runs": runs,
        "priorBindings": {"executionIds": [], "runNonces": [], "manifestDigests": [], "manifestIdentities": []},
        "kernel": {"processes": [{"pid": WORKER_PID, "startTicks": WORKER_TICKS, "cgroup": PROBE_WORKERS}]},
    }


def called(call, *arguments):
    """(REFUSED, text) for a ValueError, otherwise (None, what the call gave). Another exception fails the test."""
    try:
        given = call(*arguments)
    except ValueError as error:
        return REFUSED, str(error)
    except Exception as error:
        return pytest.fail("a refusal is a ValueError and nothing else; the model ended with " + type(error).__name__)
    return None, given


def looked_at(config):
    """What a transcript without events says to a configuration: the refusal's text, or None."""
    kind, given = called(model.replay, config, [], SCHEMA)
    return given if kind == REFUSED else None


def started(config, journal, marker=False):
    """What a start on a journal gives: (REFUSED, text) or (STATE, the state)."""
    kind, given = called(model.start_on_journal, config, journal, marker)
    return (REFUSED, given) if kind == REFUSED else (STATE, given["state"])


def exact(value):
    """A text in which true, 1 and 1.0 are three things."""
    return json.dumps(value, sort_keys=False)


def compact(value):
    """README 6: sorted object keys, no blanks, UTF-8."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def identity(digest):
    return "/".join(NAMES[digest])


def bind_record(execution, nonce, digests):
    """The BIND record of README 6 and of step 10 in README 3: each list sorted on its own."""
    return ["BIND", execution, nonce, RESERVATION, sorted(digests), sorted(identity(digest) for digest in digests)]


# --- cases 1 and 2: README 2, "The nonces come in the order of their bytes, and so do the cases inside a nonce. -------
# ---                 The first fault in this order gives the text." ---------------------------------------------------

def order_profile():
    names = {}
    for number in range(12):
        names[sealed_digest("order manifest " + str(number))] = ("Pod", "lab-order", "pod-" + str(number))
    return names


ORDER_MANIFESTS = [sealed_digest("order manifest " + str(number)) for number in range(12)]


def good_run(label, first):
    """A run of two cases that has no fault; it takes the manifests first and first + 1."""
    return a_run(label, {
        "READ_ONLY_ROOT_FILESYSTEM": a_case(label + " r", [ORDER_MANIFESTS[first]]),
        "DEFAULT_DENY_NETWORK": a_case(label + " d", [ORDER_MANIFESTS[first + 1]]),
    })


def run_with_open_member(label, first):
    run = good_run(label, first)
    del run["bindingDigest"]
    return run


def run_with_open_case(label, first):
    run = good_run(label, first)
    run["cases"]["READ_ONLY_ROOT_FILESYSTEM"]["caseId"] = "READ_ONLY_ROOT_FILESYSTEM"
    return run


def run_with_one_request_twice(label, first):
    run = good_run(label, first)
    run["cases"]["DEFAULT_DENY_NETWORK"]["requestDigest"] = run["cases"]["READ_ONLY_ROOT_FILESYSTEM"]["requestDigest"]
    return run


def run_with_empty_case(label, first):
    run = good_run(label, first)
    run["cases"]["DEFAULT_DENY_NETWORK"]["manifests"] = []
    return run


def run_with_one_manifest_in_two_cases(label, first):
    run = good_run(label, first)
    run["cases"]["DEFAULT_DENY_NETWORK"]["manifests"].append(ORDER_MANIFESTS[first])
    return run


def order_text(pairs):
    """The refusal's text for the runs in this order of insertion; both calls that look at a configuration agree."""
    config = configuration(dict(pairs), order_profile())
    text = looked_at(config)
    start = started(config, [])
    # README 5.1: "The order: the configuration; then the index and the files"; the same step gives the same text
    assert text is None or start == (REFUSED, text), "a start on a journal looks at the configuration first, same text"
    return text


def test_sealed_01_the_nonce_whose_bytes_come_first_gives_the_text():
    # By their bytes run-10 comes before run-9: at the fifth place "1" is less than "9".
    good = [("run-9", good_run("nine", 0)), ("run-10", good_run("ten", 2))]
    # README 2: no step applies
    assert order_text(good) is None, "two runs without a fault are not refused"

    late_row_first = [("run-9", run_with_open_member("nine", 0)), ("run-10", run_with_one_request_twice("ten", 2))]
    # README 2: "The nonces come in the order of their bytes"; step 5: "from top to bottom for one nonce, then for the next"
    assert order_text(late_row_first) == TEXT_REQUEST_TWICE, (
        "run-10 comes before run-9 in the order of the bytes, so its third row gives the text, not run-9's first row")
    # README 2: the order is that of the bytes, not that of the file
    assert order_text(late_row_first[::-1]) == TEXT_REQUEST_TWICE, "the order of the members in the file changes nothing"

    exchanged = [("run-9", run_with_one_request_twice("nine", 0)), ("run-10", run_with_open_member("ten", 2))]
    # README 2: "The first fault in this order gives the text"
    assert order_text(exchanged) == TEXT_RUN, "with the two faults exchanged run-10's fault is the first one again"
    # README 2: the same
    assert order_text(exchanged[::-1]) == TEXT_RUN, "the order of the members in the file changes nothing here either"

    empty_first = [("run-9", run_with_open_case("nine", 0)), ("run-10", run_with_empty_case("ten", 2))]
    # README 2: the same
    assert order_text(empty_first) == TEXT_EMPTY_CASE, "run-10's fourth row comes before run-9's second row"


def test_sealed_02_hyphen_point_digit_and_the_cases_inside_a_nonce():
    # By their bytes: the hyphen is 2d, the point 2e, the digit zero 30. So job-z, job.k, job0.
    first, second, third = "job-z", "job.k", "job0"
    runs = [
        (third, run_with_open_member("third", 4)),
        (second, run_with_open_case("second", 2)),
        (first, run_with_one_manifest_in_two_cases("first", 0)),
    ]
    # README 2: "The nonces come in the order of their bytes"
    assert order_text(runs) == TEXT_MANIFEST_TWO_CASES, "job-z comes first; its fifth row gives the text"
    # README 2: the order of the file has no meaning
    assert order_text(runs[::-1]) == TEXT_MANIFEST_TWO_CASES, "job-z comes first in every order of the file"
    runs[2] = (first, good_run("first", 0))
    # README 2: "The first fault in this order gives the text"
    assert order_text(runs) == TEXT_CASE, "without job-z's fault job.k is the first one; its second row gives the text"
    runs[1] = (second, good_run("second", 2))
    # README 2: the same
    assert order_text(runs) == TEXT_RUN, "without the faults before it job0's first row gives the text"

    # Inside one nonce DEFAULT_DENY_NETWORK comes before READ_ONLY_ROOT_FILESYSTEM. The first one has no manifest, which is
    # the fourth row; the second one has a member too many, which is the second row.
    both = run_with_empty_case("inside", 6)
    both["cases"]["READ_ONLY_ROOT_FILESYSTEM"]["caseId"] = "READ_ONLY_ROOT_FILESYSTEM"
    # README 2, step 5: "one of the five rows of the next table: from top to bottom for one nonce, then for the next"
    assert order_text([(first, both)]) == TEXT_CASE, "for one nonce the rows go from top to bottom, each over all its cases"
    both["cases"] = dict(reversed(list(both["cases"].items())))
    # README 2: the same, with the cases in another order in the file
    assert order_text([(first, both)]) == TEXT_CASE, "the order of the cases in the file changes nothing"


# --- cases 3 and 4: README 2, "`runs` itself that is no object gets the gate program's text of today, the one of -----
# ---                 step 4." --------------------------------------------------------------------------------------

def test_sealed_03_runs_of_every_other_type_gets_the_text_of_step_4():
    good = configuration()
    # README 2: no step applies
    assert looked_at(good) is None, "the configuration that this case spoils is not refused"
    others = {
        "null": None,
        "an empty list": [],
        "a list of runs": [good["runs"][LONG_NONCE]],
        "a list of pairs": [[LONG_NONCE, good["runs"][LONG_NONCE]]],
        "an empty text": "",
        "a text": LONG_NONCE,
        "a number": 3,
        "zero": 0,
        "false": False,
        "true": True,
    }
    for what, value in others.items():
        config = configuration()
        config["runs"] = value
        # README 2: "`runs` itself that is no object gets the gate program's text of today, the one of step 4"
        assert looked_at(config) == TEXT_RUNS_NO_OBJECT, "runs is " + what + ", so the text of step 4 is expected"
        # README 5.1: a start looks at the configuration first
        assert started(config, []) == (REFUSED, TEXT_RUNS_NO_OBJECT), "a start with runs as " + what + ": step 4's text"


def test_sealed_04_absent_runs_and_the_place_of_step_4():
    absent = configuration()
    del absent["runs"]
    # README 2: "An absent `runs` is no object either"
    assert looked_at(absent) == TEXT_RUNS_NO_OBJECT, "an absent runs gets the text of step 4"
    # README 5.1: a start looks at the configuration first
    assert started(absent, []) == (REFUSED, TEXT_RUNS_NO_OBJECT), "a start without runs gets the text of step 4"

    del absent["priorBindings"]
    # README 2: step 4 comes before step 9
    assert looked_at(absent) == TEXT_RUNS_NO_OBJECT, "without runs and without priorBindings step 4 comes first"

    listed = configuration()
    listed["runs"] = [LONG_NONCE]
    listed["priorBindings"] = {}
    # README 2: the same
    assert looked_at(listed) == TEXT_RUNS_NO_OBJECT, "runs as a list, priorBindings incomplete: step 4 comes first"

    inner = configuration()
    inner["runs"][LONG_NONCE] = []
    # README 2: "The run's text: a run that is no object"
    assert looked_at(inner) == TEXT_RUN, "a run that is no object has the run's text; only runs itself has step 4's"


# --- cases 5 and 6: README 4, "Once EXPIRED is recorded for one case, every further case of the nonce gets -----------
# ---                 UNKNOWN_BINDING." ------------------------------------------------------------------------------

def frame(operation, payload):
    return {"type": "FRAME", "operation": operation, "payload": payload}


def bind_frame(config, nonce, case, execution):
    """A BIND_EXECUTION in which every value is the right one."""
    run = config["runs"][nonce]
    return frame("BIND_EXECUTION", {
        "executionId": sealed_hex(execution),
        "bindingDigest": run["bindingDigest"],
        "reservationDigest": sealed_digest("reservation " + execution),
        "runNonce": nonce,
        "caseId": case,
        "requestDigest": run["cases"][case]["requestDigest"],
        "dispatchGeneration": config["generation"],
        "serverCertificateDigest": run["serverCertificateDigest"],
        "workerPid": WORKER_PID,
        "workerStartTicks": WORKER_TICKS,
        "peerQualificationDigest": config["peerQualificationDigest"],
    })


def replayed(config, events):
    """The short answers and the end state: "OK", the reason of a refusal, or None for an answer without a response."""
    kind, given = called(model.replay, config, events, SCHEMA)
    if kind == REFUSED:
        return pytest.fail("a configuration without a fault is not refused, but the model says: " + given)
    answers, end = given
    if len(answers) != len(events):
        return pytest.fail("a transcript has one answer for each event")
    short = []
    for answer in answers:
        response = answer.get("response")
        if response is None:
            short.append(None)
        elif response["result"] == "OK":
            short.append("OK")
        else:
            short.append(response["reason"])
    return short, end


def records_of(end, kind):
    return [record for record in end["journal"] if isinstance(record, list) and record[:1] == [kind]]


def test_sealed_05_after_the_end_every_further_case_of_the_nonce_is_unknown():
    config = configuration()
    events = [
        frame("GENERATION_STATUS", {}),
        bind_frame(config, LONG_NONCE, CASE_A, "five one"),
        {"type": "EXPIRE"},
        bind_frame(config, LONG_NONCE, CASE_B, "five two"),
        bind_frame(config, LONG_NONCE, CASE_C, "five three"),
        bind_frame(config, OTHER_NONCE, CASE_A, "five four"),
        bind_frame(config, LONG_NONCE, CASE_B, "five five"),
    ]
    short, end = replayed(config, events)
    # README 3: no step before the tenth applies
    assert short[1] == "OK", "the first case of the nonce binds"
    # README 4: "every further case of the nonce gets UNKNOWN_BINDING"; README 3, 6e
    assert short[3] == "UNKNOWN_BINDING", "EXPIRED is recorded for the first case, so the second one gets UNKNOWN_BINDING"
    # README 4: every further case, not only the next one
    assert short[4] == "UNKNOWN_BINDING", "the third case of the nonce gets UNKNOWN_BINDING too"
    # README 3, 6e: "EXPIRED is recorded for one of the nonce's cases"; the other nonce has none
    assert short[5] == "OK", "the end of one nonce does not touch the case of another nonce"
    # README 4: the rule follows from the journal, not from what is bound now
    assert short[6] == "UNKNOWN_BINDING", "the ended nonce stays ended while another nonce is bound"
    # README 6 and 4: EXPIRED holds the executionId of the case that was bound
    assert records_of(end, "EXPIRED") == [["EXPIRED", sealed_hex("five one")]], "one EXPIRED record, for the first case"
    bound = [record[1:3] for record in records_of(end, "BIND")]
    # README 4: "A refused BIND leaves no record"
    assert bound == [[sealed_hex("five one"), LONG_NONCE], [sealed_hex("five four"), OTHER_NONCE]], (
        "only the two BINDs that were answered with OK have a record")


def test_sealed_06_the_end_during_a_later_case_ends_the_nonce_too():
    config = configuration()
    before = [
        frame("GENERATION_STATUS", {}),
        bind_frame(config, LONG_NONCE, CASE_B, "six one"),
        bind_frame(config, LONG_NONCE, CASE_A, "six two"),
    ]
    after = [
        bind_frame(config, LONG_NONCE, CASE_C, "six three"),
        bind_frame(config, LONG_NONCE, CASE_B, "six four"),
    ]
    short, end = replayed(config, before + after)
    # README 1: "A pair of run nonce and case binds once, ever"; README 3, no step applies to the first three, 4b to the last
    assert short[1:] == ["OK", "OK", "OK", "EXECUTION_REPLAY"], (
        "without an end the three cases of one nonce bind one after the other, and none of them twice")
    # README 4: nobody has recorded an end
    assert records_of(end, "EXPIRED") == [], "without an end there is no EXPIRED record"

    short, end = replayed(config, before + [{"type": "EXPIRE"}] + after)
    # README 3: the two cases before the end
    assert short[1:3] == ["OK", "OK"], "the two cases before the end bind"
    # README 4: "Once EXPIRED is recorded for one case, every further case of the nonce gets UNKNOWN_BINDING"
    assert short[4] == "UNKNOWN_BINDING", "EXPIRED is recorded for the second case, so the third one gets UNKNOWN_BINDING"
    # README 3: "The first step that applies gives the answer"; 4b comes before 6e
    assert short[5] == "EXECUTION_REPLAY", "a pair that was bound is a replay after the end too, step 4 comes before step 6"
    # README 6 and 4: EXPIRED holds the executionId of the case that was bound
    assert records_of(end, "EXPIRED") == [["EXPIRED", sealed_hex("six two")]], "one EXPIRED record, for the second case"
    # README 4: "A refused BIND leaves no record"
    assert len(records_of(end, "BIND")) == 2, "the refused BINDs have no record"


# --- cases 7 and 8: README 5.2, "a record of the present generation that does not fit the signed configuration -------
# ---                 refuses the start", with the row BIND ---------------------------------------------------------

def test_sealed_07_a_bind_whose_nonce_and_lists_are_not_those_of_one_case():
    config = configuration()
    fit = bind_record(FIRST_EXECUTION, LONG_NONCE, PAIR)
    # README 5.2, Ba holds; README 5.5: no state is recorded, so the start is HELD and not refused
    assert started(config, [fit]) == (STATE, "HELD"), "a BIND with one case's nonce and its two sorted lists fits"
    # README 3, step 10: "place n of one says nothing about place n of the other"
    assert fit[5] == [identity(PAIR[1]), identity(PAIR[0])], "in this case the two sorted lists have another order"

    misfits = {
        "the nonce of another run": bind_record(FIRST_EXECUTION, OTHER_NONCE, PAIR),
        "a nonce that the configuration does not have": bind_record(FIRST_EXECUTION, "dusk-run.k6", PAIR),
        "the manifests of two cases, v4's whole run": bind_record(FIRST_EXECUTION, LONG_NONCE, PAIR + [MANIFEST_B]),
        "one manifest of the case is not there": bind_record(FIRST_EXECUTION, LONG_NONCE, PAIR[:1]),
        "no manifest at all": bind_record(FIRST_EXECUTION, LONG_NONCE, []),
        "the digests are not sorted": fit[:4] + [fit[4][::-1], fit[5]],
        "the identities are not sorted": fit[:4] + [fit[4], fit[5][::-1]],
        "a digest stands twice": fit[:4] + [[PAIR[0], PAIR[0], PAIR[1]], fit[5]],
        "an identity stands twice": fit[:4] + [fit[4], [fit[5][0], fit[5][0], fit[5][1]]],
        "the digests of one case, the identities of another": fit[:4] + [fit[4], [identity(MANIFEST_B)]],
    }
    for what, record in misfits.items():
        # operator-stated: the broken input differs from the good one
        assert exact(record) != exact(fit), "the broken record differs from the one that fits: " + what
        # README 5.2, Ba: "its nonce and its two lists are those of exactly one case"
        assert started(config, [record]) == (REFUSED, TEXT_MISFIT), "a BIND does not fit and refuses the start: " + what
        # README 5.2: "The failure marker does not change the comparison"
        assert started(config, [record], True) == (REFUSED, TEXT_MISFIT), "the marker does not change it: " + what


def test_sealed_08_a_second_bind_of_one_case_or_of_one_execution():
    config = configuration()
    first = bind_record(FIRST_EXECUTION, LONG_NONCE, PAIR)
    closed = ["CLOSED", "NORMAL_DRAIN", "CLOSED"]
    other_case = bind_record(SECOND_EXECUTION, LONG_NONCE, [MANIFEST_B])
    # README 5.2, Ba to Bc hold; README 5.5: the last recorded state
    assert started(config, [first, other_case, closed]) == (STATE, "CLOSED"), "two cases of one nonce, two executions: fits"

    same_case = bind_record(SECOND_EXECUTION, LONG_NONCE, PAIR)
    # README 5.2, Bb: "No other BIND of this journal has the same case"
    assert started(config, [first, same_case, closed]) == (REFUSED, TEXT_MISFIT), "a second BIND of the same case"
    # README 5.2, Bb: the journal, not the neighbour
    assert started(config, [first, bind_record(sealed_hex("three"), LONG_NONCE, [MANIFEST_C]), same_case, closed]) == (
        REFUSED, TEXT_MISFIT), "a second BIND of the same case with another case between them"

    same_execution = bind_record(FIRST_EXECUTION, LONG_NONCE, [MANIFEST_B])
    # README 5.2, Bc: "No other BIND of this journal has the same executionId"
    assert started(config, [first, same_execution, closed]) == (REFUSED, TEXT_MISFIT), "one executionId for two cases"
    other_nonce = bind_record(FIRST_EXECUTION, OTHER_NONCE, [MANIFEST_OTHER])
    # README 5.2, Bc: the nonce is no part of it
    assert started(config, [first, other_nonce, closed]) == (REFUSED, TEXT_MISFIT), "one executionId for two nonces"
    # README 5.2, Bb and Bc
    assert started(config, [first, list(first), closed]) == (REFUSED, TEXT_MISFIT), "the same BIND record twice"
    # README 5.2: every record of the journal is compared, one after a recorded state too
    assert started(config, [closed, first, same_case]) == (REFUSED, TEXT_MISFIT), "a misfit after the recorded state"


# --- cases 9 to 18: README 5.3, "A malformed record counts as torn", two cases for each of its five examples --------

def as_text(text):
    """A record given as text: the bytes that would stand in the journal."""
    return {"text": text}


def check_torn(whole, broken, what):
    """whole and broken are lists of records that stand between a BIND and a CLOSED; broken has one malformed record.

    Two starts tell a torn record from a whole one. On a journal that fits and ends CLOSED, a torn record makes HELD of
    CLOSED. On a journal with a BIND that does not fit, a torn record makes HELD of the refusal, because a journal with a
    torn record is not compared.
    """
    config = configuration()
    fit = bind_record(FIRST_EXECUTION, LONG_NONCE, PAIR)
    misfit = fit[:4] + [fit[4][::-1], fit[5]]
    closed = ["CLOSED", "NORMAL_DRAIN", "CLOSED"]
    # operator-stated: the broken input differs from the good one
    assert exact(whole) != exact(broken), "the malformed record differs from the whole one: " + what
    # README 5.5: none of the reasons for HELD holds, so the state is the last recorded one
    assert started(config, [fit] + whole + [closed]) == (STATE, "CLOSED"), "the whole neighbour restarts CLOSED: " + what
    # README 5.3 "A malformed record counts as torn", README 5.5 "a record is torn"
    assert started(config, [fit] + broken + [closed]) == (STATE, "HELD"), "a malformed record makes the start HELD: " + what
    # README 5.2: a record that does not fit refuses the start; README 5.3: a BIND whose list is not sorted is whole
    assert started(config, [misfit] + whole + [closed]) == (REFUSED, TEXT_MISFIT), "all whole, the BIND does not fit: " + what
    # README 5.2: "A journal with a torn record is not compared. It restarts HELD."
    assert started(config, [misfit] + broken + [closed]) == (STATE, "HELD"), "with a torn record nothing is compared: " + what


LATE = ["LATE_UPSTREAM", 1]
ENDED = ["CHANNEL_ENDED", "ORDERLY"]
EXPIRED = ["EXPIRED", FIRST_EXECUTION]
ARM_GET = ["ARM", 1, "GET", PAIR[0], None, TEMPLATE]
CONSUMED = ["CONSUMED", 1]
DETAILS = {"httpStatus": 200, "observedResourceVersion": "90817", "observedUid": "uid-0a1B", "resultDigest": RESULT}
TERMINAL = ["TERMINAL", 1, "DELIVERED_RESULT", False, DETAILS]
SEALED = ["SEALED", 1, "DELIVERED_RESULT", False]
ACTION = [ARM_GET, CONSUMED, TERMINAL, SEALED]


def action_with(place, record):
    return [record if number == place else one for number, one in enumerate(ACTION)]


def test_sealed_09_an_unknown_kind_with_a_name_of_its_own():
    # README 5.3, "an unknown kind"; README 6, "There are 22 kinds and no other"
    check_torn([["DRAIN_STARTED"]], [["PAUSED"]], "a kind PAUSED without members")
    # README 6: "By this table it counts as torn": the sign of v3's and v4's models is no kind
    check_torn([["DRAIN_STARTED"]], [["TORN"]], "v3's and v4's sign for a torn record")
    # README 6: "The failure marker is no journal record"
    check_torn([LATE], [["FAILURE_MARKER", GENERATION, "STORAGE_FAILURE"]], "a failure marker as a record")


def test_sealed_10_an_unknown_kind_that_looks_like_a_known_one():
    # README 5.3, "an unknown kind"
    check_torn([ENDED], [["channel_ended", "ORDERLY"]], "a known kind in small letters")
    # README 5.3, the same
    check_torn([ENDED], [["CHANNEL_ENDED ", "ORDERLY"]], "a known kind with a blank at its end")
    # README 5.3, the same
    check_torn([ENDED], [["CHANNEL_END", "ORDERLY"]], "a known kind cut short")
    # README 5.3, the same: the wire's name of the operation is no kind of record
    check_torn(ACTION, action_with(0, ["ARM_ACTION"] + ARM_GET[1:]), "ARM_ACTION instead of ARM")


def test_sealed_11_too_few_members():
    second_bind = bind_record(SECOND_EXECUTION, LONG_NONCE, [MANIFEST_B])
    # README 5.3, "too few or too many members"; README 6, the members of each kind
    check_torn([ENDED], [["CHANNEL_ENDED"]], "CHANNEL_ENDED without how")
    # README 5.3 and 6
    check_torn([LATE], [["LATE_UPSTREAM"]], "LATE_UPSTREAM without its action number")
    # README 5.3 and 6
    check_torn([EXPIRED], [["EXPIRED"]], "EXPIRED without its executionId")
    # README 5.3 and 6
    check_torn([second_bind], [second_bind[:5]], "BIND without its identities")
    # README 5.3 and 6
    check_torn(ACTION, action_with(3, SEALED[:3]), "SEALED without its last member")
    # README 6: "the name of its kind first"
    check_torn([LATE], [[]], "a list without a name")


def test_sealed_12_too_many_members():
    second_bind = bind_record(SECOND_EXECUTION, LONG_NONCE, [MANIFEST_B])
    # README 5.3, "too few or too many members"; README 6: DRAIN_STARTED has none
    check_torn([["DRAIN_STARTED"]], [["DRAIN_STARTED", None]], "DRAIN_STARTED with a null")
    # README 5.3 and 6
    check_torn([LATE], [["LATE_UPSTREAM", 1, 1]], "LATE_UPSTREAM with two numbers")
    # README 5.3 and 6
    check_torn([EXPIRED], [EXPIRED + [LONG_NONCE]], "EXPIRED with its nonce")
    # README 3, step 10: the record "does not name the case"
    check_torn([second_bind], [second_bind + [CASE_B]], "BIND with its caseId")
    # README 6: a CONSUMED has one member
    check_torn(ACTION, action_with(1, ["CONSUMED", 1, False]), "CONSUMED with a second member")


def test_sealed_13_a_wrong_type_where_a_number_stands():
    # README 5.3, "a wrong type"; README 6: "A number is a whole number and nothing else"
    check_torn([LATE], [["LATE_UPSTREAM", "1"]], "the action number as a text")
    # README 6: "`true` and `1.0` are none"
    check_torn([LATE], [["LATE_UPSTREAM", True]], "the action number as true")
    # README 6: the same
    check_torn([LATE], [["LATE_UPSTREAM", 1.0]], "the action number as 1.0")
    # README 5.3, "a wrong type"
    check_torn([LATE], [["LATE_UPSTREAM", None]], "the action number as null")
    # README 5.3, "a wrong type"
    check_torn([LATE], [["LATE_UPSTREAM", [1]]], "the action number in a list")
    status_text = dict(DETAILS, httpStatus="200")
    # README 6: httpStatus is a number, 100 to 599
    check_torn(ACTION, action_with(2, TERMINAL[:4] + [status_text]), "the HTTP status as a text")


def test_sealed_14_a_wrong_type_where_no_number_stands():
    second_bind = bind_record(SECOND_EXECUTION, LONG_NONCE, [MANIFEST_B])
    # README 5.3, "a wrong type"; README 6: "`1` is not true, and `0` is not false"
    check_torn(ACTION, action_with(3, SEALED[:3] + [0]), "admittedBeforeInvalidation as 0")
    # README 5.3, "a wrong type"
    check_torn(ACTION, action_with(3, SEALED[:3] + ["false"]), "admittedBeforeInvalidation as a text")
    # README 6: a list of digests
    check_torn([second_bind], [second_bind[:4] + [MANIFEST_B, second_bind[5]]], "a digest instead of a list of digests")
    # README 6: a list of identities; it may be empty, but it is a list
    check_torn([second_bind], [second_bind[:5] + [None]], "null instead of a list of identities")
    # README 6: an execution ID is a text
    check_torn([EXPIRED], [["EXPIRED", 17]], "the executionId as a number")
    # README 6: the details are an object
    check_torn(ACTION, action_with(2, TERMINAL[:4] + [None]), "the details of a TERMINAL as null")
    # README 6: "A record is one list"
    check_torn([as_text('["DRAIN_STARTED"]')], [as_text('"DRAIN_STARTED"')], "a text instead of a list")
    # README 6: the same
    check_torn([as_text('["DRAIN_STARTED"]')], [as_text('{"DRAIN_STARTED":[]}')], "an object instead of a list")


def test_sealed_15_a_state_or_a_classification_that_does_not_exist():
    # README 5.3, "a name of a state, classification, reason or verb that does not exist"
    check_torn([["INVALIDATED", "EXPIRY", "INVALIDATED"]], [["INVALIDATED", "EXPIRY", "STOPPED"]], "a state STOPPED")
    # README 5.3, the same
    check_torn([["DRAINED", "CLOSED"]], [["DRAINED", "FINISHED"]], "a state FINISHED in DRAINED")
    # README 5.3, the same
    check_torn([["RESTARTED", "CLOSED"]], [["RESTARTED", "closed"]], "a state in small letters in RESTARTED")
    # README 5.3, the same
    check_torn(ACTION, action_with(3, ["SEALED", 1, "DELIVERED", False]), "a classification DELIVERED in SEALED")
    # README 5.3, the same
    check_torn(ACTION, action_with(2, ["TERMINAL", 1, "SETTLED", False, DETAILS]), "a classification SETTLED in TERMINAL")


def test_sealed_16_a_reason_or_a_verb_that_does_not_exist():
    # README 5.3, "a name of a state, classification, reason or verb that does not exist"
    check_torn([["INVALIDATED", "REVOCATION", "INVALIDATED"]], [["INVALIDATED", "REVOKED", "INVALIDATED"]], "a reason REVOKED")
    # README 5.3, the same
    check_torn([["CLOSED", "NORMAL_DRAIN", "CLOSED"]], [["CLOSED", "LATE_DRAIN", "CLOSED"]], "a reason LATE_DRAIN in CLOSED")
    # README 5.3, the same
    check_torn(ACTION, action_with(0, ["ARM", 1, "PATCH"] + ARM_GET[3:]), "a verb PATCH")
    # README 5.3, the same
    check_torn(ACTION, action_with(0, ["ARM", 1, "get"] + ARM_GET[3:]), "a verb in small letters")


def check_spelling(whole, texts):
    """Each text has the content of the whole record, but other bytes; it stands alone between the BIND and the CLOSED."""
    canonical = compact(whole)
    for what, text in texts.items():
        # README 5.3: "another spelling of the same content"
        assert json.loads(text) == json.loads(canonical), "the other spelling has the same content: " + what
        # README 6: "one list in canonical JSON"
        check_torn([as_text(canonical)], [as_text(text)], what)


def test_sealed_17_another_spelling_with_blanks_and_escapes():
    # README 5.3, "another spelling of the same content"; README 6: "no blanks, UTF-8"
    check_spelling(ENDED, {
        "a blank after the comma": '["CHANNEL_ENDED", "ORDERLY"]',
        "a blank before the first member": '[ "CHANNEL_ENDED","ORDERLY"]',
        "a blank after the last member": '["CHANNEL_ENDED","ORDERLY" ]',
        "a line end between two members": '["CHANNEL_ENDED",\n"ORDERLY"]',
        "a letter as an escape": '["CHANNEL_ENDED","ORDERL\\u0059"]',
        "a letter of the kind as an escape": '["\\u0043HANNEL_ENDED","ORDERLY"]',
    })


def test_sealed_18_another_spelling_of_a_number_and_of_an_object():
    # README 5.3, "another spelling of the same content"; README 6: "a whole number without a point or an exponent"
    check_spelling(LATE, {
        "a number with a point": '["LATE_UPSTREAM",1.0]',
        "a number with an exponent": '["LATE_UPSTREAM",1e0]',
    })
    canonical = compact(TERMINAL)
    backwards = compact(TERMINAL[:4])[:-1] + "," + json.dumps(
        {name: DETAILS[name] for name in sorted(DETAILS, reverse=True)}, separators=(",", ":")) + "]"
    twice = canonical.replace('{"httpStatus":200,', '{"httpStatus":200,"httpStatus":200,')
    spellings = {"the members of the details in another order": backwards, "a member of the details twice": twice}
    for what, text in spellings.items():
        # README 5.3: "another spelling of the same content"
        assert json.loads(text) == TERMINAL and text != canonical, "the same content in other bytes: " + what
        # README 6: "sorted object keys"
        check_torn(action_with(2, as_text(canonical)), action_with(2, as_text(text)), what)


# ---------------------------------------------------------------------------------------------------------------------
# Part 1, cases 19 to 35: the rest of the README, sections 2 to 6.
# ---------------------------------------------------------------------------------------------------------------------

TEXT_WORKERS = "v4 observes the kernel; a static observedWorkers list is refused (convert_v3_config)"
TEXT_TABLE = "a closed kernel process table"
TEXT_PROCESS = "a closed kernel process"
TEXT_PROFILE = "a run manifest is not in the signed profile"
TEXT_TWO_RUNS = "a manifest digest resolves to more than one run"
TEXT_IDENTITY = "a manifest identity resolves to more than one manifest"
TEXT_PRIOR = "an incomplete priorBindings record"
STRANGER = sealed_digest("a manifest that no profile has")
CASE_UNLISTED = "READ_ONLY_ROOT_FILESYSTEM"


def fault_1(config):
    config["observedWorkers"] = [[WORKER_PID, WORKER_TICKS]]


def fault_2(config):
    config["kernel"]["note"] = "one member too many"


def fault_3(config):
    config["kernel"]["processes"][0]["note"] = "one member too many"


def fault_4(config):
    config["runs"] = [config["runs"][LONG_NONCE]]


def fault_4_absent(config):
    del config["runs"]


def fault_5(config):
    runs = config["runs"]
    del (runs[0] if isinstance(runs, list) else runs[LONG_NONCE])["bindingDigest"]


def fault_6(config):
    config["runs"][LONG_NONCE]["cases"][CASE_C]["manifests"].append(STRANGER)


def fault_7a(config):
    config["runs"][OTHER_NONCE]["cases"][CASE_A]["manifests"].append(MANIFEST_B)


def fault_7b(config):
    config["runs"][OTHER_NONCE]["cases"][CASE_A]["manifests"].append(MANIFEST_OTHER)


def fault_8_two_nonces(config):
    for name in ("kind", "namespace", "name"):
        config["manifests"][MANIFEST_OTHER][name] = config["manifests"][MANIFEST_C][name]


def fault_8_one_case(config):
    for name in ("kind", "namespace", "name"):
        config["manifests"][PAIR[0]][name] = config["manifests"][PAIR[1]][name]


def fault_8_two_cases(config):
    for name in ("kind", "namespace", "name"):
        config["manifests"][MANIFEST_B][name] = config["manifests"][MANIFEST_C][name]


def fault_9_absent(config):
    del config["priorBindings"]


def fault_9_member(config):
    del config["priorBindings"]["manifestIdentities"]


STEP_FAULTS = [
    ("1", fault_1, TEXT_WORKERS),
    ("2", fault_2, TEXT_TABLE),
    ("3", fault_3, TEXT_PROCESS),
    ("4", fault_4, TEXT_RUNS_NO_OBJECT),
    ("4 absent", fault_4_absent, TEXT_RUNS_NO_OBJECT),
    ("5", fault_5, TEXT_RUN),
    ("6", fault_6, TEXT_PROFILE),
    ("7a", fault_7a, TEXT_TWO_RUNS),
    ("7b", fault_7b, TEXT_TWO_RUNS),
    ("8 in two nonces", fault_8_two_nonces, TEXT_IDENTITY),
    ("8 in one case", fault_8_one_case, TEXT_IDENTITY),
    ("8 in two cases", fault_8_two_cases, TEXT_IDENTITY),
    ("9 absent", fault_9_absent, TEXT_PRIOR),
    ("9 a member less", fault_9_member, TEXT_PRIOR),
]


def spoiled(*faults):
    config = configuration()
    for fault in faults:
        fault(config)
    return config


def refused_text(config):
    """The text of both calls that look at a configuration; they agree."""
    text = looked_at(config)
    start = started(config, [])
    # README 5.1: "The order: the configuration; then the index and the files; then the comparison"
    assert (start == (REFUSED, text)) if text is not None else (start[0] == STATE), "a start and a transcript look alike"
    return text


@pytest.mark.parametrize("step, fault, text", STEP_FAULTS, ids=[row[0] for row in STEP_FAULTS])
def test_19_each_step_alone(step, fault, text):
    # operator-stated: the broken input differs from the good one
    assert exact(spoiled(fault)) != exact(configuration()), "the configuration is spoiled at step " + step
    # README 2, the table of the steps
    assert refused_text(spoiled(fault)) == text, "the text of step " + step + " is expected"


def test_19_more_ways_into_steps_2_3_and_9():
    tables = {
        "absent": None, "null": {"kernel": None}, "a list": {"kernel": []}, "without processes": {"kernel": {}},
        "processes no list": {"kernel": {"processes": {}}},
    }
    for what, change in tables.items():
        config = configuration()
        if change is None:
            del config["kernel"]
        else:
            config.update(change)
        # README 2, step 2; SECTION-1.md 1.2: exactly `processes`, a list
        assert refused_text(config) == TEXT_TABLE, "the kernel table is not closed: " + what
    good = {"pid": 4200, "startTicks": 5, "cgroup": PROBE_WORKERS}
    entries = {
        "no object": [4200, 5, PROBE_WORKERS],
        "without pid": {"startTicks": 5, "cgroup": PROBE_WORKERS},
        "without startTicks": {"pid": 4200, "cgroup": PROBE_WORKERS},
        "without cgroup": {"pid": 4200, "startTicks": 5},
        "a pid as a text": dict(good, pid="4200"),
        "ticks as null": dict(good, startTicks=None),
        "a relative cgroup": dict(good, cgroup=PROBE_WORKERS[1:]),
        "a negative start time": dict(good, startTicks=-1),
        "a pid that is there already": dict(good, pid=WORKER_PID),
    }
    config = configuration()
    config["kernel"]["processes"].append(good)
    # README 2: no step applies
    assert refused_text(config) is None, "a second closed process is not refused"
    for what, entry in entries.items():
        config = configuration()
        config["kernel"]["processes"].append(entry)
        # README 2, step 3; V4: "a process with another field; a duplicate PID, a boolean PID, a relative cgroup path"
        assert refused_text(config) == TEXT_PROCESS, "a process in the table is not closed: " + what
    for name in ("executionIds", "runNonces", "manifestDigests", "manifestIdentities"):
        config = configuration()
        del config["priorBindings"][name]
        # README 2, step 9: "the priorBindings record is incomplete or absent"
        assert refused_text(config) == TEXT_PRIOR, "priorBindings without " + name


def v4_run(run):
    """The form of a run before v5: one case, its values in the run itself."""
    (case, held), = run["cases"].items()
    return {"bindingDigest": run["bindingDigest"], "caseId": case, "manifests": list(held["manifests"]),
            "requestDigest": held["requestDigest"], "serverCertificateDigest": run["serverCertificateDigest"]}


def changed_run(change):
    config = configuration()
    change(config["runs"][LONG_NONCE])
    return config


def test_20_the_five_rows_of_step_5():
    def drop(name):
        return lambda run: run.pop(name)

    def case_drop(name):
        return lambda run: run["cases"][CASE_B].pop(name)

    rows = [
        ("a run without bindingDigest", drop("bindingDigest"), TEXT_RUN),
        ("a run without serverCertificateDigest", drop("serverCertificateDigest"), TEXT_RUN),
        ("a run without cases", drop("cases"), TEXT_RUN),
        ("a run with an end time", lambda run: run.update(notAfter="2027-01-05T00:00:00Z"), TEXT_RUN),
        ("a run with no case", lambda run: run.update(cases={}), TEXT_RUN),
        ("a case without requestDigest", case_drop("requestDigest"), TEXT_CASE),
        ("a case without manifests", case_drop("manifests"), TEXT_CASE),
        ("a case with a member too many", lambda run: run["cases"][CASE_B].update(caseId=CASE_B), TEXT_CASE),
        ("one request digest in two cases",
         lambda run: run["cases"][CASE_B].update(requestDigest=run["cases"][CASE_A]["requestDigest"]), TEXT_REQUEST_TWICE),
        ("one of three cases without a manifest", lambda run: run["cases"][CASE_B].update(manifests=[]), TEXT_EMPTY_CASE),
        ("one manifest in two cases", lambda run: run["cases"][CASE_B]["manifests"].append(PAIR[0]),
         TEXT_MANIFEST_TWO_CASES),
    ]
    for what, change, text in rows:
        # README 2, step 5, the five rows
        assert refused_text(changed_run(change)) == text, "the row's text is expected: " + what
    config = configuration()
    config["runs"][OTHER_NONCE] = v4_run(config["runs"][OTHER_NONCE])
    # README 2: "so a v4 file is refused, never guessed"
    assert refused_text(config) == TEXT_RUN, "a run in v4's form is no closed v5 run"


def test_21_a_wrong_type_counts_as_not_closed():
    for value in (None, [], "a text", 4, True):
        config = configuration()
        config["runs"][LONG_NONCE] = value
        # README 2: "The run's text: a run that is no object"
        assert refused_text(config) == TEXT_RUN, "a run that is no object: " + exact(value)
    for value in (None, [], "a text", 4, [CASE_A]):
        # README 2: "`cases` that is no object"
        assert refused_text(changed_run(lambda run: run.update(cases=value))) == TEXT_RUN, "cases as " + exact(value)
    for name in ("bindingDigest", "serverCertificateDigest"):
        for value in (None, 4, True, [], {}, [sealed_digest("in a list")]):
            # README 2: "`bindingDigest` or `serverCertificateDigest` that is no text"
            assert refused_text(changed_run(lambda run: run.update({name: value}))) == TEXT_RUN, name + " no text"
    for value in (None, [], "a text", 4, True):
        # README 2: "The case's text: a case that is no object"
        assert refused_text(changed_run(lambda run: run["cases"].update({CASE_B: value}))) == TEXT_CASE, (
            "a case that is no object: " + exact(value))
    for value in (None, 4, True, [], {}):
        # README 2: "`requestDigest` that is no text"
        assert refused_text(changed_run(lambda run: run["cases"][CASE_B].update(requestDigest=value))) == TEXT_CASE, (
            "a requestDigest that is no text: " + exact(value))
    for value in (None, "a text", MANIFEST_B, {}, {MANIFEST_B: 1}, 4, [4], [None], [[MANIFEST_B]], [MANIFEST_B, {}], [True]):
        # README 2: "`manifests` that is no list of texts"
        assert refused_text(changed_run(lambda run: run["cases"][CASE_B].update(manifests=value))) == TEXT_CASE, (
            "manifests that is no list of texts: " + exact(value)[:12])


def test_22_two_faults_the_earlier_step_gives_the_text():
    pairs = [
        ("1 and 2", fault_1, fault_2, TEXT_WORKERS),
        ("2 and 3", fault_2, fault_3, TEXT_TABLE),
        ("3 and 4", fault_3, fault_4, TEXT_PROCESS),
        ("4 and 5", fault_4, fault_5, TEXT_RUNS_NO_OBJECT),
        ("5 and 6", fault_5, fault_6, TEXT_RUN),
        ("6 and 7a", fault_6, fault_7a, TEXT_PROFILE),
        ("6 and 7b", fault_6, fault_7b, TEXT_PROFILE),
        ("7a and 8", fault_7a, fault_8_one_case, TEXT_TWO_RUNS),
        ("7b and 8", fault_7b, fault_8_two_cases, TEXT_TWO_RUNS),
        ("8 and 9", fault_8_two_cases, fault_9_absent, TEXT_IDENTITY),
        ("1 and 9", fault_1, fault_9_absent, TEXT_WORKERS),
        ("5 and 9", fault_5, fault_9_member, TEXT_RUN),
    ]
    for what, one, two, text in pairs:
        # README 2: "The first fault in this order gives the text"
        assert refused_text(spoiled(one, two)) == text, "of the faults of steps " + what + " the earlier one gives the text"


def test_22_a_step_looks_at_the_whole_configuration_and_the_rows_at_one_nonce():
    config = configuration()
    # night-run.k4 comes before noon-run.k5 by its bytes
    config["runs"][LONG_NONCE]["cases"][CASE_A]["manifests"].append(STRANGER)
    del config["runs"][OTHER_NONCE]["cases"][CASE_A]["requestDigest"]
    # README 2: "Each step looks at the whole configuration before the next one begins"
    assert refused_text(config) == TEXT_CASE, "step 5 at the second nonce comes before step 6 at the first one"

    def row_1(run):
        run["notAfter"] = "never"

    def row_2(run):
        run["cases"][CASE_C]["note"] = "x"

    def row_3(run):
        run["cases"][CASE_A]["requestDigest"] = run["cases"][CASE_B]["requestDigest"]

    def row_4(run):
        run["cases"][CASE_C]["manifests"] = []

    def row_5(run):
        run["cases"][CASE_A]["manifests"].append(MANIFEST_B)

    rows = [(row_1, TEXT_RUN), (row_2, TEXT_CASE), (row_3, TEXT_REQUEST_TWICE), (row_4, TEXT_EMPTY_CASE),
            (row_5, TEXT_MANIFEST_TWO_CASES)]
    for place in range(5):
        config = configuration()
        for row, _ in rows[place:]:
            row(config["runs"][LONG_NONCE])
        # README 2, step 5: "from top to bottom for one nonce"
        assert refused_text(config) == rows[place][1], "the first of the remaining rows gives the text: row " + str(place + 1)


def test_23_not_refused_here():
    def set_run(name, value):
        return lambda config: config["runs"][LONG_NONCE].update({name: value})

    def no_request_digest(config):
        config["runs"][LONG_NONCE]["cases"][CASE_B]["requestDigest"] = "no digest"

    def unknown_case(config):
        cases = config["runs"][LONG_NONCE]["cases"]
        cases["SOME_CASE_OF_NOBODY"] = cases.pop(CASE_B)

    def no_nonce(config):
        config["runs"]["Not A Nonce"] = config["runs"].pop(OTHER_NONCE)

    def one_binding(config):
        config["runs"][OTHER_NONCE]["bindingDigest"] = config["runs"][LONG_NONCE]["bindingDigest"]

    def one_request_in_two_nonces(config):
        cases = config["runs"][LONG_NONCE]["cases"]
        config["runs"][OTHER_NONCE]["cases"][CASE_A]["requestDigest"] = cases[CASE_A]["requestDigest"]

    def one_empty_case(config):
        config["runs"][OTHER_NONCE]["cases"][CASE_A]["manifests"] = []

    def identity_twice_in_the_profile(config):
        config["manifests"][STRANGER] = profile_entry(STRANGER, NAMES[MANIFEST_B])

    def empty_name(config):
        config["manifests"][MANIFEST_B]["name"] = ""

    changes = {
        "a requestDigest that is no digest": no_request_digest,
        "a bindingDigest that is no digest": set_run("bindingDigest", "no digest"),
        "a serverCertificateDigest that is no digest": set_run("serverCertificateDigest", ""),
        "an unknown caseId": unknown_case,
        "a member of runs whose name is no nonce": no_nonce,
        "two nonces with one binding digest": one_binding,
        "one request digest in two nonces": one_request_in_two_nonces,
        "a nonce with one case and no manifest": one_empty_case,
        "an identity twice in the profile, one of them in a case": identity_twice_in_the_profile,
        "an identity with an empty name": empty_name,
    }
    for what, change in changes.items():
        # README 2: "Not refused here", "Step 8 looks only at manifests that stand in a case", "may have an empty one"
        assert refused_text(spoiled(change)) is None, "this is not refused: " + what
    # README 2: "Their manifests still count in the steps above"
    assert refused_text(spoiled(unknown_case, fault_7a)) == TEXT_TWO_RUNS, "the unknown case's manifest counts in step 7"
    config = spoiled(no_nonce)
    config["runs"]["Not A Nonce"]["cases"][CASE_A]["manifests"].append(STRANGER)
    # README 2: the same
    assert refused_text(config) == TEXT_PROFILE, "the manifests below a name that is no nonce count in step 6"
    config = spoiled(no_nonce, fault_8_two_nonces)
    # README 2: the same
    assert refused_text(config) == TEXT_IDENTITY, "the manifests below a name that is no nonce count in step 8"


def test_23_an_identity_or_a_name_of_another_form_is_torn_at_the_next_start():
    config = configuration()
    config["manifests"][MANIFEST_B]["name"] = ""
    record = ["BIND", FIRST_EXECUTION, LONG_NONCE, RESERVATION, [MANIFEST_B], ["Pod/lab-seal/"]]
    # README 2: "A BIND record with one of them counts as torn at the next start"; README 5.2: not compared, HELD
    assert started(config, [record]) == (STATE, "HELD"), "an identity with an empty name makes the BIND torn, not refused"
    misfit = bind_record(SECOND_EXECUTION, LONG_NONCE, PAIR[:1])
    # README 5.2: "A journal with a torn record is not compared. It restarts HELD."
    assert started(config, [misfit, record]) == (STATE, "HELD"), "the torn BIND keeps the journal from being compared"
    # README 5.2: without the torn record the misfit refuses
    assert started(config, [misfit]) == (REFUSED, TEXT_MISFIT), "the same journal without the torn BIND is refused"

    config = configuration()
    named = dict(profile_entry("manifest-seven", ("Pod", "lab-seal", "seven")))
    config["manifests"]["manifest-seven"] = named
    config["runs"][LONG_NONCE]["cases"][CASE_B]["manifests"] = ["manifest-seven"]
    # README 2: "a name in the signed profile that is no digest"
    assert refused_text(config) is None, "a name in the signed profile that is no digest is not refused here"
    record = ["BIND", FIRST_EXECUTION, LONG_NONCE, RESERVATION, ["manifest-seven"], ["Pod/lab-seal/seven"]]
    # README 2: "A BIND record with one of them counts as torn at the next start"
    assert started(config, [misfit, record]) == (STATE, "HELD"), "a name that is no digest makes the BIND torn"


def older_configuration():
    """A configuration of v4: two nonces with one case each."""
    config = configuration()
    config["runs"][LONG_NONCE]["cases"] = {CASE_A: config["runs"][LONG_NONCE]["cases"][CASE_A]}
    wanted = copy.deepcopy(config)
    for nonce in config["runs"]:
        config["runs"][nonce] = v4_run(config["runs"][nonce])
    return config, wanted


def converted_text(config):
    """What becomes of an older configuration: the refusal's text, from the converter or from the look at its result."""
    kind, given = called(model.convert_v4_config, config)
    return given if kind == REFUSED else refused_text(given)


def test_24_the_converter():
    older, wanted = older_configuration()
    kind, given = called(model.convert_v4_config, older)
    # README 2: "one case with the run's caseId, request digest and list of manifests. Nothing else changes."
    assert kind is None and given == wanted, "each nonce of a v4 configuration gets one case, and nothing else changes"
    # README 2: "It sorts, drops and repairs nothing"
    assert given["runs"][LONG_NONCE]["cases"][CASE_A]["manifests"] == [PAIR[1], PAIR[0]], "the list keeps its order"
    # README 2: the result has v5's form
    assert refused_text(given) is None, "the converted configuration is not refused"
    # README 2: "so a v4 file is refused, never guessed"
    assert refused_text(older) == TEXT_RUN, "the v4 configuration itself is refused"

    oldest = copy.deepcopy(older)
    del oldest["kernel"]
    oldest["observedWorkers"] = [[WORKER_PID, WORKER_TICKS]]
    kind, middle = called(model.convert_v3_config, oldest)
    # V4: "each v3 observedWorkers pair becomes a live process in the probe-worker leaf"
    assert kind is None and middle == older, "v4's converter gives the same configuration in v4's form"
    kind, last = called(model.convert_v4_config, middle)
    # README 2: "A v3 configuration goes through v4's `convert_v3_config` first"
    assert kind is None and last == wanted, "through both converters a v3 configuration has v5's form"


def test_24_what_v4_refuses_keeps_its_text():
    def in_run(config, nonce):
        return config["runs"][nonce]["manifests"]

    older, _ = older_configuration()
    in_run(older, OTHER_NONCE).append(STRANGER)
    # README 2: "what v4 refuses is refused with the same text"
    assert converted_text(older) == TEXT_PROFILE, "a manifest outside the profile keeps its text"
    older, _ = older_configuration()
    in_run(older, OTHER_NONCE).append(PAIR[0])
    # README 2: the same
    assert converted_text(older) == TEXT_TWO_RUNS, "a manifest in two runs keeps its text"
    older, _ = older_configuration()
    in_run(older, OTHER_NONCE).append(MANIFEST_OTHER)
    # README 2: the same; the converter drops nothing
    assert converted_text(older) == TEXT_TWO_RUNS, "a manifest twice in one run keeps its text"
    older, _ = older_configuration()
    fault_8_one_case(older)
    # README 2: the same
    assert converted_text(older) == TEXT_IDENTITY, "two manifests with one identity keep their text"
    older, _ = older_configuration()
    fault_2(older)
    # README 2: the same
    assert converted_text(older) == TEXT_TABLE, "an open kernel table keeps its text"
    older, _ = older_configuration()
    fault_1(older)
    # README 2: the same
    assert converted_text(older) == TEXT_WORKERS, "a static worker list keeps its text"


# --- cases 25 to 28: README 3 and 4 ---------------------------------------------------------------------------------

STATUS = {"type": "FRAME", "operation": "GENERATION_STATUS", "payload": {}}
EXPIRE = {"type": "EXPIRE"}


def bind_changed(config, nonce, case, execution, **changes):
    event = bind_frame(config, nonce, case, execution)
    event["payload"].update(changes)
    return event


def last_answer(config, *events):
    short, end = replayed(config, [STATUS] + list(events))
    return short[-1], end


def prior(**lists):
    config = configuration()
    config["priorBindings"].update(lists)
    return config


def letter_cases():
    """The letter, the configuration, the events and the answer to the last one; also the number of BIND records."""
    c = configuration()
    right = bind_frame(c, LONG_NONCE, CASE_A, "l one")
    other_digest = sealed_digest("nobody's digest")
    b_request = c["runs"][LONG_NONCE]["cases"][CASE_B]["requestDigest"]
    o_binding = c["runs"][OTHER_NONCE]["bindingDigest"]
    o_certificate = c["runs"][OTHER_NONCE]["serverCertificateDigest"]
    return [
        ("10", c, [right], "OK", 1),
        ("4a in this generation", c, [right, bind_changed(c, LONG_NONCE, CASE_B, "l one")], "EXECUTION_REPLAY", 1),
        ("4a in this generation, another nonce", c, [right, bind_frame(c, OTHER_NONCE, CASE_A, "l one")],
         "EXECUTION_REPLAY", 1),
        ("4a in an earlier generation", prior(executionIds=[sealed_hex("l one")]), [right], "EXECUTION_REPLAY", 0),
        ("4b", c, [right, bind_frame(c, LONG_NONCE, CASE_A, "l two")], "EXECUTION_REPLAY", 1),
        ("4b with another case between", c, [right, bind_frame(c, LONG_NONCE, CASE_B, "l two"),
                                             bind_frame(c, LONG_NONCE, CASE_A, "l three")], "EXECUTION_REPLAY", 2),
        ("4c", prior(runNonces=[LONG_NONCE]), [right], "EXECUTION_REPLAY", 0),
        ("4c for a nonce that was not bound", prior(runNonces=[OTHER_NONCE]), [right], "OK", 1),
        ("5", c, [bind_changed(c, LONG_NONCE, CASE_A, "l one", dispatchGeneration=sealed_hex("no generation"))],
         "GENERATION_MISMATCH", 0),
        ("6a", c, [bind_changed(c, LONG_NONCE, CASE_A, "l one", runNonce="dusk-run.k6")], "UNKNOWN_BINDING", 0),
        ("6b", c, [bind_changed(c, LONG_NONCE, CASE_A, "l one", bindingDigest=o_binding)], "UNKNOWN_BINDING", 0),
        ("6c", c, [bind_changed(c, LONG_NONCE, CASE_A, "l one", caseId=CASE_UNLISTED)], "UNKNOWN_BINDING", 0),
        ("6d another case's", c, [bind_changed(c, LONG_NONCE, CASE_A, "l one", requestDigest=b_request)],
         "UNKNOWN_BINDING", 0),
        ("6d nobody's", c, [bind_changed(c, LONG_NONCE, CASE_A, "l one", requestDigest=other_digest)], "UNKNOWN_BINDING", 0),
        ("6e", c, [right, EXPIRE, bind_frame(c, LONG_NONCE, CASE_B, "l two")], "UNKNOWN_BINDING", 1),
        ("7", c, [bind_changed(c, LONG_NONCE, CASE_A, "l one", serverCertificateDigest=o_certificate)],
         "CERTIFICATE_MISMATCH", 0),
        ("8a", prior(manifestDigests=[PAIR[1]]), [right], "MANIFEST_REUSED", 0),
        ("8b", prior(manifestIdentities=[identity(PAIR[0])]), [right], "MANIFEST_REUSED", 0),
        ("8c", prior(manifestDigests=[MANIFEST_B]), [right], "MANIFEST_REUSED", 0),
        ("8d", prior(manifestIdentities=[identity(MANIFEST_C)]), [right], "MANIFEST_REUSED", 0),
        ("8 for a manifest of another nonce",
         prior(manifestDigests=[MANIFEST_OTHER], manifestIdentities=[identity(MANIFEST_OTHER)]), [right], "OK", 1),
        ("8 not for a manifest of this generation", c, [right, bind_frame(c, LONG_NONCE, CASE_C, "l two")], "OK", 2),
        ("9 another pid", c, [bind_changed(c, LONG_NONCE, CASE_A, "l one", workerPid=WORKER_PID + 1)],
         "WORKER_NOT_OBSERVED", 0),
        ("9 other start ticks", c, [bind_changed(c, LONG_NONCE, CASE_A, "l one", workerStartTicks=WORKER_TICKS + 1)],
         "WORKER_NOT_OBSERVED", 0),
        ("9 another cgroup", c, [{"type": "KERNEL_MOVE", "pid": WORKER_PID, "cgroup": "/planeon.slice/other.service"}, right],
         "WORKER_NOT_OBSERVED", 0),
    ]


@pytest.mark.parametrize("number", range(25))
def test_25_each_letter_alone(number):
    letter, config, events, wanted, binds = letter_cases()[number]
    answer, end = last_answer(config, *events)
    # README 3, the table
    assert answer == wanted, "BIND_EXECUTION, letter " + letter + ": expected " + wanted
    # README 4: "A refused BIND leaves no record"; README 3, step 10: the BIND record
    assert len(records_of(end, "BIND")) == binds, "BIND records only for the BINDs with OK, letter " + letter


def test_26_the_first_step_that_applies():
    c = configuration()
    wrong = sealed_digest("nobody's digest")
    no_generation = sealed_hex("no generation")
    b_certificate = c["runs"][OTHER_NONCE]["serverCertificateDigest"]

    def one(config, **changes):
        return last_answer(config, bind_changed(config, LONG_NONCE, CASE_A, "o one", **changes))[0]

    # README 3: "The first step that applies gives the answer"
    assert one(prior(runNonces=[LONG_NONCE]), bindingDigest=wrong) == "EXECUTION_REPLAY", "4c and 6b: step 4 is first"
    # README 3: the same
    assert one(prior(runNonces=["dusk-run.k6"]), runNonce="dusk-run.k6") == "EXECUTION_REPLAY", "4c and 6a: step 4 is first"
    # README 3: the same
    assert one(prior(runNonces=[LONG_NONCE]), dispatchGeneration=no_generation) == "EXECUTION_REPLAY", "4 and 5: 4 first"
    # README 3: the same
    assert one(c, dispatchGeneration=no_generation, bindingDigest=wrong) == "GENERATION_MISMATCH", "5 and 6: 5 is first"
    # README 3: the same
    assert one(prior(manifestDigests=[PAIR[0]]), requestDigest=wrong) == "UNKNOWN_BINDING", "6d and 8a: step 6 is first"
    # README 3: the same
    assert one(prior(manifestIdentities=[identity(MANIFEST_B)]), caseId=CASE_UNLISTED) == "UNKNOWN_BINDING", (
        "6c and 8d: step 6 is first")
    # README 3: the same
    assert one(c, requestDigest=wrong, serverCertificateDigest=b_certificate) == "UNKNOWN_BINDING", "6 and 7: 6 is first"
    # README 3: the same
    assert one(prior(manifestDigests=[MANIFEST_C]), serverCertificateDigest=b_certificate) == "CERTIFICATE_MISMATCH", (
        "7 and 8c: step 7 is first")
    # README 3: the same
    assert one(prior(manifestDigests=[MANIFEST_C]), workerPid=WORKER_PID + 1) == "MANIFEST_REUSED", "8c and 9: 8 is first"
    config = prior(manifestDigests=[MANIFEST_OTHER])
    answer, _ = last_answer(config, bind_frame(config, LONG_NONCE, CASE_A, "o one"), EXPIRE,
                            bind_changed(config, LONG_NONCE, CASE_B, "o two", workerPid=WORKER_PID + 1))
    # README 3: the same
    assert answer == "UNKNOWN_BINDING", "6e and 9: step 6 is first"
    inspecting = dict(prior(runNonces=[LONG_NONCE]), state="INSPECTING")
    # README 3, steps 1 to 3 as in v3; V3: "NOT_ACTIVE" is the first refusal
    assert one(inspecting) == "NOT_ACTIVE", "2 and 4: a gate that is not ACTIVE says so first"


def arm_frame(config, execution, number, verb, manifest, uid=None):
    entry = config["manifests"][manifest]
    return frame("ARM_ACTION", {
        "executionId": sealed_hex(execution), "actionId": number, "verb": verb, "manifestDigest": manifest,
        "requestTemplateDigest": model.template_digest(
            verb, entry["apiVersion"], entry["kind"], entry["namespace"], entry["name"], uid, manifest),
        "recordedUid": uid,
    })


def exchange(config, nonce, conn, verb, manifest, uid=None):
    """The connection of one request, up to the gate's decision."""
    right = model.render_request(verb, config["manifests"][manifest], uid, config["endpoint"])
    return [
        {"type": "BACKLOG", "conn": conn},
        {"type": "ACCEPT", "conn": conn},
        {"type": "REQUEST", "conn": conn, "certificateDigest": config["runs"][nonce]["serverCertificateDigest"],
         "head": right["head"], "bodyDigest": right["bodyDigest"]},
    ]


def answered(conn, status, uid="uid-7Q", version="5150"):
    return {"type": "UPSTREAM_RESPONSE", "conn": conn, "httpStatus": status, "bodyDigest": RESULT, "uid": uid,
            "resourceVersion": version}


def outcome_frame(execution, number):
    return frame("ACTION_OUTCOME", {"executionId": sealed_hex(execution), "actionId": number})


def whole_action(config, nonce, execution, number, verb, manifest, status, uid=None, seen="uid-7Q"):
    """ARM, the exchange, the answer and the seal; the short answers are OK, None, None, None, None, OK."""
    conn = "c-" + execution.replace(" ", "-") + "-" + str(number)
    return ([arm_frame(config, execution, number, verb, manifest, uid)] + exchange(config, nonce, conn, verb, manifest, uid)
            + [answered(conn, status, seen), outcome_frame(execution, number)])


def test_27_the_record_and_the_answer_hold_the_bound_case_only():
    config = configuration()
    kind, given = called(model.replay, config, [
        STATUS, bind_frame(config, LONG_NONCE, CASE_A, "r one"), bind_frame(config, LONG_NONCE, CASE_B, "r two"),
    ], SCHEMA)
    # README 2: no step applies
    assert kind is None, "the transcript is replayed"
    answers, end = given
    wanted = []
    for place, execution, digests in ((1, "r one", PAIR), (2, "r two", [MANIFEST_B])):
        set_digest = "sha256:" + hashlib.sha256(compact(sorted(digests)).encode("utf-8")).hexdigest()
        # README 3, step 10: "taken over the same list of digests"; SECTION-1.md 1.5
        assert answers[place]["response"] == {
            "result": "OK", "executionId": sealed_hex(execution), "caseManifestSetDigest": set_digest,
        }, "the OK answer names the execution and the digest over the bound case's sorted list: " + execution
        wanted.append(["BIND", sealed_hex(execution), LONG_NONCE, sealed_digest("reservation " + execution),
                       sorted(digests), sorted(identity(digest) for digest in digests)])
    # README 3, step 10: "the digests and the identities of the bound case, and nothing of the nonce's other cases"
    assert records_of(end, "BIND") == wanted, "each BIND record has its own case's two lists, each sorted on its own"
    # README 5.6: the bound executionId
    assert end["boundExecutionId"] == sealed_hex("r two"), "the second case is bound now"


def test_27_after_a_bind_only_its_case_and_the_actions_from_1():
    config = configuration()
    events = [STATUS, bind_frame(config, LONG_NONCE, CASE_A, "a one"),
              arm_frame(config, "a one", 1, "GET", MANIFEST_B)]
    events += whole_action(config, LONG_NONCE, "a one", 1, "CREATE", PAIR[0], 201)
    events += whole_action(config, LONG_NONCE, "a one", 2, "GET", PAIR[1], 200)
    events += [
        bind_frame(config, LONG_NONCE, CASE_B, "a two"),
        arm_frame(config, "a two", 3, "GET", MANIFEST_B),
        arm_frame(config, "a two", 1, "GET", PAIR[0]),
        arm_frame(config, "a two", 1, "DELETE", MANIFEST_B, "uid-7Q"),
    ]
    events += whole_action(config, LONG_NONCE, "a two", 1, "CREATE", MANIFEST_B, 201, None, "uid-8R")
    events += whole_action(config, LONG_NONCE, "a two", 2, "DELETE", MANIFEST_B, 200, "uid-8R", None)
    short, end = replayed(config, events)
    done = ["OK", None, None, None, None, "OK"]
    # README 3: "After a BIND only that case's manifests can be armed"; V3: MANIFEST_OUTSIDE_CASE
    assert short[2] == "MANIFEST_OUTSIDE_CASE", "a manifest of another case of the nonce cannot be armed"
    # V3: ARM_ACTION and ACTION_OUTCOME are answered with OK
    assert short[3:9] == done and short[9:15] == done, "two whole actions of the first case"
    # README 3: the second case of the nonce
    assert short[15] == "OK", "the second case binds after the first one's actions are sealed"
    # README 3: "Actions count from 1 again"
    assert short[16] == "ACTION_ID_OUT_OF_ORDER", "action 3 does not go on with the first case's numbers"
    # README 3: "only that case's manifests can be armed"
    assert short[17] == "MANIFEST_OUTSIDE_CASE", "a manifest of the case before cannot be armed any more"
    # README 3: "a DELETE takes only UIDs that this case created"
    assert short[18] == "UID_NOT_CREATED", "a UID of the case before is none of this case"
    # README 3: the same three rules, now kept
    assert short[19:25] == done and short[25:31] == done, "action 1 and 2 of the second case, with its own UID"
    # README 5.6: the actions since the last BIND
    assert sorted(end["actions"]) == ["1", "2"], "the end state shows the second case's two actions"


def test_27_a_refused_bind_uses_up_nothing():
    config = configuration()
    wrong = sealed_digest("nobody's digest")
    short, end = replayed(config, [
        STATUS,
        bind_changed(config, LONG_NONCE, CASE_A, "u one", requestDigest=wrong),
        bind_changed(config, LONG_NONCE, CASE_A, "u one", workerPid=WORKER_PID + 1),
        bind_frame(config, LONG_NONCE, CASE_A, "u one"),
    ])
    # README 3: "A refused BIND uses up nothing"
    assert short[1:] == ["UNKNOWN_BINDING", "WORKER_NOT_OBSERVED", "OK"], "after two refusals the same BIND succeeds"
    # README 4: "A refused BIND leaves no record"
    assert len(end["journal"]) == 1, "the journal holds the one BIND record and nothing else"


def test_28_an_end_that_nobody_recorded():
    config = configuration()
    short, end = replayed(config, [
        STATUS, EXPIRE,
        bind_frame(config, LONG_NONCE, CASE_A, "e one"), EXPIRE, arm_frame(config, "e one", 1, "GET", PAIR[0]),
    ])
    # README 4: "Then the BIND succeeds and expires before the next frame, so nothing can be armed"
    assert short[2] == "OK", "the end before the nonce's first BIND is recorded by nobody, so the BIND succeeds"
    # README 4: "nothing can be armed"; V3: EXECUTION_EXPIRED
    assert short[4] == "EXECUTION_EXPIRED", "after the end nothing can be armed"
    # README 4: "nobody has recorded it"
    assert records_of(end, "EXPIRED") == [["EXPIRED", sealed_hex("e one")]], "only the end while the case is bound is recorded"

    short, end = replayed(config, [
        STATUS, bind_frame(config, OTHER_NONCE, CASE_A, "e two"), EXPIRE,
        bind_frame(config, LONG_NONCE, CASE_A, "e three"), EXPIRE, arm_frame(config, "e three", 1, "GET", PAIR[0]),
        bind_frame(config, LONG_NONCE, CASE_B, "e four"),
    ])
    # README 4: "or while another nonce is bound, nobody has recorded it"
    assert short[3] == "OK", "an end while another nonce is bound is not recorded for this one"
    # README 4: "nothing can be armed"
    assert short[5] == "EXECUTION_EXPIRED", "the case expires before the next frame"
    # README 4: "every further case of the nonce gets UNKNOWN_BINDING"
    assert short[6] == "UNKNOWN_BINDING", "now EXPIRED is recorded for this nonce"
    # README 6: EXPIRED holds the bound executionId
    assert records_of(end, "EXPIRED") == [["EXPIRED", sealed_hex("e two")], ["EXPIRED", sealed_hex("e three")]], (
        "each EXPIRED record names the execution that was bound")


# --- case 29: README 5.2 --------------------------------------------------------------------------------------------

DONE = ["CLOSED", "NORMAL_DRAIN", "CLOSED"]
BIND_A = bind_record(FIRST_EXECUTION, LONG_NONCE, PAIR)
BIND_B = bind_record(SECOND_EXECUTION, LONG_NONCE, [MANIFEST_B])


def arm_record(number, manifest, verb="GET", uid=None):
    return ["ARM", number, verb, manifest, uid, TEMPLATE]


def test_29_an_arm_or_an_expired_that_does_not_fit():
    config = configuration()
    unsent = ["SEALED", 1, "NOT_FORWARDED", False]
    # README 5.2, the rows ARM and EXPIRED; README 5.5: the last recorded state
    assert started(config, [BIND_A, arm_record(1, PAIR[1]), unsent, EXPIRED, DONE]) == (STATE, "CLOSED"), "both fit"
    misfits = {
        "an ARM of another case's manifest": [BIND_A, arm_record(1, MANIFEST_B)],
        "an ARM of a manifest that nobody has": [BIND_A, arm_record(1, STRANGER)],
        "an ARM of the case before the last BIND": [BIND_A, BIND_B, arm_record(1, PAIR[0])],
        "an ARM of a case that is bound later": [BIND_A, arm_record(1, MANIFEST_B), BIND_B],
        "an ARM without a BIND": [arm_record(1, PAIR[0])],
        "an ARM before the BIND": [arm_record(1, PAIR[0]), BIND_A],
        "an EXPIRED of another execution": [BIND_A, ["EXPIRED", sealed_hex("nobody")]],
        "an EXPIRED of the BIND before the last one": [BIND_A, BIND_B, EXPIRED],
        "an EXPIRED without a BIND": [EXPIRED],
        "an EXPIRED before its BIND": [EXPIRED, BIND_A],
    }
    for what, journal in misfits.items():
        # README 5.2, the rows ARM and EXPIRED
        assert started(config, journal) == (REFUSED, TEXT_MISFIT), "the start is refused: " + what
        # README 5.2: "With a marker and a record that does not fit, the start is refused"
        assert started(config, journal, True) == (REFUSED, TEXT_MISFIT), "the marker does not change it: " + what
        # README 5.2: "A journal with a torn record is not compared. It restarts HELD."
        assert started(config, journal + [["TORN"]]) == (STATE, "HELD"), "with a torn record after it nothing is compared"
        # README 5.2: the same, wherever the torn record stands
        assert started(config, [["TORN"]] + journal) == (STATE, "HELD"), "with a torn record before it nothing is compared"


def test_29_what_fits_although_the_gate_broke_its_own_steps():
    config = configuration()
    unsent = ["SEALED", 1, "NOT_FORWARDED", False]
    fits = {
        "a BIND after an EXPIRED of its nonce": [BIND_A, EXPIRED, BIND_B],
        "a second EXPIRED": [BIND_A, EXPIRED, EXPIRED],
        "an ARM after an EXPIRED": [BIND_A, EXPIRED, arm_record(1, PAIR[0]), unsent],
        "a BIND after a recorded state": [DONE, BIND_A],
        "an action number out of its turn": [BIND_A, arm_record(9, PAIR[0]), ["SEALED", 9, "NOT_FORWARDED", False]],
        "records that are not compared": [["LATE_UPSTREAM", 12], ["WRITE_LATE_UPSTREAM", 12], ["DRAIN_STARTED"]],
    }
    for what, journal in fits.items():
        # README 5.2: "It does not ask whether the gate kept its own steps"; "every other record is not compared"
        assert started(config, journal + [DONE]) == (STATE, "CLOSED"), "this fits, the state is the last recorded: " + what
    blocked = prior(executionIds=[FIRST_EXECUTION], runNonces=[LONG_NONCE], manifestDigests=list(PAIR),
                    manifestIdentities=[identity(digest) for digest in PAIR])
    # README 5.2: "a BIND that an earlier generation had blocked"
    assert started(blocked, [BIND_A, DONE]) == (STATE, "CLOSED"), "a BIND that an earlier generation had blocked fits"
    empty = configuration()
    empty["runs"][OTHER_NONCE]["cases"][CASE_A]["manifests"] = []
    # README 5.2, Ba; README 2: "A nonce with one case may have an empty one"
    assert started(empty, [bind_record(FIRST_EXECUTION, OTHER_NONCE, []), DONE]) == (STATE, "CLOSED"), "the empty case fits"


# --- case 30: README 5.3 and 6, the 22 kinds -------------------------------------------------------------------------

BIND_MISFIT = BIND_A[:4] + [BIND_A[4][::-1], BIND_A[5]]


def whole_or_torn(record):
    """Behind a BIND that does not fit: a whole record leaves the refusal, a torn one makes HELD of it (README 5.2)."""
    answer = started(configuration(), [BIND_MISFIT, record])
    return {(REFUSED, TEXT_MISFIT): "whole", (STATE, "HELD"): "torn"}.get(answer, "neither")


def numbered(kind):
    """The kinds whose one member is an action number or a write number."""
    return ([[kind, 1], [kind, 256]],
            [[kind, 0], [kind, 257], [kind, -1], [kind, "1"], [kind, None], [kind], [kind, 1, 1], [kind, [1]]])


def delivered(**changes):
    return dict(DETAILS, **changes)


UNKNOWN = {"httpStatus": 500, "resultDigest": RESULT}
UPPER = "sha256:" + sealed_hex("upper").upper().replace("0", "A")
FORWARDED = ["WRITE_FORWARDED", 1, "CREATE", "v1", "Namespace", None, "lab-seal", RESULT, None]
PRIOR = {"projectionDigest": RESULT, "resourceVersion": "31", "uid": "uid-3C"}
INVALIDATED_PAIRS = (
    [(reason, "INVALIDATED") for reason in ("REVOCATION", "EXPIRY", "PEER_FAILURE", "OBSERVATION_FAILURE", "STORAGE_FAILURE")]
    + [(reason, "HELD") for reason in (
        "STORAGE_FAILURE", "RECONCILIATION_REQUIRED", "PEER_LOST", "PEER_CHANGED", "PEER_QUALIFICATION_MISMATCH",
        "WRITER_PEER_DEVIATION", "RESPONSE_OUT_OF_BOUNDS", "ANSWER_LATE", "DIRECTION", "CHAIN_BROKEN", "GENERATION_MISMATCH",
        "OPENING_FRAME_REQUIRED", "CHALLENGE_MISMATCH")]
    + [("F0" + str(number) + "_INVALID_FRAME", "HELD") for number in range(8)])


def changed(record, place, value):
    return record[:place] + [value] + record[place + 1:]


def kind_table():
    """README 6: each kind with whole records and with malformed ones."""
    arm = arm_record(1, PAIR[0])
    delete = arm_record(1, PAIR[0], "DELETE", "uid-7Q")
    table = {
        "BIND": (
            [BIND_B, changed(changed(BIND_B, 4, []), 5, []), changed(BIND_B, 2, "0"), changed(BIND_B, 2, "a" * 63),
             changed(BIND_B, 2, "a.-"), changed(BIND_B, 5, ["ConfigMap/a/b"]), changed(BIND_B, 5, ["Service/a/b"]),
             changed(BIND_B, 4, [MANIFEST_B, MANIFEST_B]), changed(BIND_B, 4, PAIR[::-1])],
            [changed(BIND_B, 1, SECOND_EXECUTION[1:]), changed(BIND_B, 1, SECOND_EXECUTION + "0"),
             changed(BIND_B, 1, "A" * 64), changed(BIND_B, 1, None), changed(BIND_B, 2, ""), changed(BIND_B, 2, "a" * 64),
             changed(BIND_B, 2, "-a"), changed(BIND_B, 2, ".a"), changed(BIND_B, 2, "Night"), changed(BIND_B, 2, "a_b"),
             changed(BIND_B, 2, "night\n"), changed(BIND_B, 3, RESERVATION[7:]), changed(BIND_B, 3, UPPER),
             changed(BIND_B, 3, None), changed(BIND_B, 4, [None]), changed(BIND_B, 4, [MANIFEST_B[:-1]]),
             changed(BIND_B, 4, {}), changed(BIND_B, 5, ["Secret/a/b"]), changed(BIND_B, 5, ["pod/a/b"]),
             changed(BIND_B, 5, ["Pod/a"]), changed(BIND_B, 5, ["Pod/a/b/c"]), changed(BIND_B, 5, ["Pod//b"]),
             changed(BIND_B, 5, ["Pod/a/"]), changed(BIND_B, 5, [["Pod", "a", "b"]]), BIND_B[:5], BIND_B + [None]]),
        "ARM": (
            [arm, arm_record(256, PAIR[0], "CREATE"), delete, changed(delete, 4, "Z" * 128), changed(delete, 4, "-")],
            [changed(arm, 1, 0), changed(arm, 1, 257), changed(arm, 2, "PUT"), changed(arm, 3, "manifest"),
             changed(arm, 3, None), changed(arm, 4, "uid-7Q"), arm_record(1, PAIR[0], "CREATE", "uid-7Q"),
             changed(delete, 4, None), changed(delete, 4, ""), changed(delete, 4, "Z" * 129), changed(delete, 4, "uid_7"),
             changed(arm, 5, None), changed(arm, 5, TEMPLATE + "0"), arm[:5], arm + [None]]),
        "CONSUMED": numbered("CONSUMED"),
        "TERMINAL": (
            [TERMINAL, changed(TERMINAL, 3, True), changed(TERMINAL, 4, delivered(httpStatus=100)),
             changed(TERMINAL, 4, delivered(httpStatus=599)), changed(TERMINAL, 4, delivered(httpStatus=404)),
             changed(TERMINAL, 4, delivered(observedUid=None, observedResourceVersion=None)),
             changed(TERMINAL, 4, delivered(observedResourceVersion="v" * 64)),
             ["TERMINAL", 1, "IO_AMBIGUOUS", True, {}], ["TERMINAL", 1, "IO_AMBIGUOUS", False, UNKNOWN],
             ["TERMINAL", 1, "IO_AMBIGUOUS", False, dict(UNKNOWN, httpStatus=408)],
             ["TERMINAL", 1, "IO_AMBIGUOUS", False, dict(UNKNOWN, httpStatus=100)],
             ["TERMINAL", 1, "IO_AMBIGUOUS", False, dict(UNKNOWN, httpStatus=399)],
             ["TERMINAL", 256, "IO_AMBIGUOUS", True, {"aborted": "UPSTREAM_TIMEOUT"}]],
            [changed(TERMINAL, 4, delivered(httpStatus=99)), changed(TERMINAL, 4, delivered(httpStatus=600)),
             changed(TERMINAL, 4, delivered(resultDigest=None)), changed(TERMINAL, 4, delivered(observedUid="")),
             changed(TERMINAL, 4, delivered(observedResourceVersion="v" * 65)),
             changed(TERMINAL, 4, delivered(observedResourceVersion="5-1")),
             changed(TERMINAL, 4, delivered(observedResourceVersion=51)), changed(TERMINAL, 4, delivered(more=1)),
             changed(TERMINAL, 4, {}), changed(TERMINAL, 4, UNKNOWN), changed(TERMINAL, 1, 257), changed(TERMINAL, 3, None),
             changed(TERMINAL, 2, "NOT_FORWARDED"), changed(TERMINAL, 2, "IO_AMBIGUOUS"),
             ["TERMINAL", 1, "IO_AMBIGUOUS", True, dict(UNKNOWN, httpStatus=400)],
             ["TERMINAL", 1, "IO_AMBIGUOUS", True, dict(UNKNOWN, httpStatus=407)],
             ["TERMINAL", 1, "IO_AMBIGUOUS", True, dict(UNKNOWN, httpStatus=409)],
             ["TERMINAL", 1, "IO_AMBIGUOUS", True, dict(UNKNOWN, httpStatus=499)],
             ["TERMINAL", 1, "IO_AMBIGUOUS", True, dict(UNKNOWN, httpStatus=600)],
             ["TERMINAL", 1, "IO_AMBIGUOUS", True, {"httpStatus": 500}],
             ["TERMINAL", 1, "IO_AMBIGUOUS", True, {"aborted": "WRITER_CHANNEL_LOST"}],
             ["TERMINAL", 1, "IO_AMBIGUOUS", True, dict(UNKNOWN, aborted="UPSTREAM_TIMEOUT")],
             ["TERMINAL", 1, "DELIVERED_RESULT", True, {"aborted": "UPSTREAM_TIMEOUT"}],
             TERMINAL[:4], TERMINAL + [None]]),
        "SEALED": (
            [["SEALED", 256, name, flag] for name in ("NOT_FORWARDED", "DELIVERED_RESULT", "IO_AMBIGUOUS")
             for flag in (True, False)],
            [changed(SEALED, 1, 0), changed(SEALED, 1, 257), changed(SEALED, 2, None), changed(SEALED, 2, "ARMED"),
             changed(SEALED, 3, 1), changed(SEALED, 3, None), SEALED[:3], SEALED + [{}]]),
        "DENIED": numbered("DENIED"),
        "INVALIDATED": (
            [["INVALIDATED", reason, state] for reason, state in INVALIDATED_PAIRS],
            [["INVALIDATED", reason, "HELD" if state == "INVALIDATED" else "INVALIDATED"]
             for reason, state in INVALIDATED_PAIRS if reason != "STORAGE_FAILURE"]
            + [["INVALIDATED", "NORMAL_DRAIN", "HELD"], ["INVALIDATED", "NORMAL_DRAIN", "INVALIDATED"],
               ["INVALIDATED", "REVOCATION", "CLOSED"], ["INVALIDATED", "STORAGE_FAILURE", "CLOSED"],
               ["INVALIDATED", "F08_INVALID_FRAME", "HELD"], ["INVALIDATED", None, "HELD"], ["INVALIDATED", "EXPIRY"]]),
        "CLOSED": (
            [["CLOSED", "NORMAL_DRAIN", "CLOSED"], ["CLOSED", "NORMAL_DRAIN", "HELD"]],
            [["CLOSED", "NORMAL_DRAIN", "INVALIDATED"], ["CLOSED", "REVOCATION", "CLOSED"], ["CLOSED", "EXPIRY", "HELD"],
             ["CLOSED", "CLOSED"], ["CLOSED"]]),
        "DRAIN_STARTED": ([["DRAIN_STARTED"]], [["DRAIN_STARTED", []], ["DRAIN_STARTED", "NORMAL_DRAIN"]]),
        "DRAINED": (
            [["DRAINED", "CLOSED"], ["DRAINED", "INVALIDATED"], ["DRAINED", "HELD"]],
            [["DRAINED", "ACTIVE"], ["DRAINED", "DRAINING"], ["DRAINED", "INSPECTING"], ["DRAINED", None], ["DRAINED"]]),
        "CHANNEL_ENDED": (
            [["CHANNEL_ENDED", "BEFORE_FIRST_FRAME"], ["CHANNEL_ENDED", "ORDERLY"]],
            [["CHANNEL_ENDED", "PEER_LOST"], ["CHANNEL_ENDED", "CLOSED"], ["CHANNEL_ENDED", True]]),
        "EXPIRED": (
            [["EXPIRED", FIRST_EXECUTION], ["EXPIRED", "0" * 64]],
            [["EXPIRED", FIRST_EXECUTION[:-1]], ["EXPIRED", FIRST_EXECUTION + "a"], ["EXPIRED", "F" * 64],
             ["EXPIRED", "g" * 64], ["EXPIRED", "sha256:" + FIRST_EXECUTION], ["EXPIRED", LONG_NONCE],
             ["EXPIRED", "0" * 64 + "\n"]]),
        "LATE_UPSTREAM": numbered("LATE_UPSTREAM"),
        "RESTARTED": (
            [["RESTARTED", "CLOSED"], ["RESTARTED", "INVALIDATED"], ["RESTARTED", "HELD"]],
            [["RESTARTED", "ACTIVE"], ["RESTARTED", "DRAINING"], ["RESTARTED", None], ["RESTARTED", "HELD", "HELD"]]),
        "MAINT_REQUESTED": (
            [["MAINT_REQUESTED", GENERATION]],
            [["MAINT_REQUESTED"], ["MAINT_REQUESTED", GENERATION[1:]], ["MAINT_REQUESTED", "sha256:" + GENERATION],
             ["MAINT_REQUESTED", 1]]),
        "MAINT_OPEN": (
            [["MAINT_OPEN", "CLOSED"], ["MAINT_OPEN", "INVALIDATED"]],
            [["MAINT_OPEN", "HELD"], ["MAINT_OPEN", "ACTIVE"], ["MAINT_OPEN"]]),
        "MAINT_HELD": (
            [["MAINT_HELD", "HELD"]], [["MAINT_HELD", "CLOSED"], ["MAINT_HELD", "INVALIDATED"], ["MAINT_HELD"]]),
        "WRITE_FORWARDED": (
            [FORWARDED, changed(FORWARDED, 2, "UPDATE"), changed(FORWARDED, 2, "DELETE"), changed(FORWARDED, 1, 256),
             changed(FORWARDED, 5, "lab-seal"), changed(FORWARDED, 8, PRIOR)],
            [changed(FORWARDED, 1, 0), changed(FORWARDED, 1, 257), changed(FORWARDED, 2, "GET"), changed(FORWARDED, 3, None),
             changed(FORWARDED, 4, None), changed(FORWARDED, 5, 4), changed(FORWARDED, 6, None), changed(FORWARDED, 7, None),
             changed(FORWARDED, 7, "digest"), changed(FORWARDED, 8, {}), changed(FORWARDED, 8, dict(PRIOR, name="x")),
             changed(FORWARDED, 8, dict(PRIOR, uid=None)), changed(FORWARDED, 8, dict(PRIOR, resourceVersion="3.1")),
             changed(FORWARDED, 8, dict(PRIOR, projectionDigest="31")), FORWARDED[:8], FORWARDED + [None]]),
        "WRITE_TERMINAL": (
            [["WRITE_TERMINAL", 1, "DELIVERED_RESULT", DETAILS], ["WRITE_TERMINAL", 256, "IO_AMBIGUOUS", {}],
             ["WRITE_TERMINAL", 1, "IO_AMBIGUOUS", UNKNOWN]]
            + [["WRITE_TERMINAL", 1, "IO_AMBIGUOUS", {"aborted": name}] for name in (
                "WRITER_CHANNEL_LOST", "WRITER_PEER_DEVIATION", "WRITER_PROTOCOL_FAILURE", "UPSTREAM_TIMEOUT")],
            [["WRITE_TERMINAL", 0, "IO_AMBIGUOUS", {}], ["WRITE_TERMINAL", 257, "IO_AMBIGUOUS", {}],
             ["WRITE_TERMINAL", 1, "NOT_FORWARDED", {}], ["WRITE_TERMINAL", 1, "DELIVERED_RESULT", {}],
             ["WRITE_TERMINAL", 1, "DELIVERED_RESULT", False, DETAILS], ["WRITE_TERMINAL", 1, "IO_AMBIGUOUS", DETAILS],
             ["WRITE_TERMINAL", 1, "IO_AMBIGUOUS", {"aborted": "PEER_LOST"}],
             ["WRITE_TERMINAL", 1, "IO_AMBIGUOUS", dict(UNKNOWN, httpStatus=404)],
             ["WRITE_TERMINAL", 1, "DELIVERED_RESULT", delivered(httpStatus=600)], ["WRITE_TERMINAL", 1, "IO_AMBIGUOUS"]]),
        "MAINT_ENDED": (
            [["MAINT_ENDED", "WRITE_END", 0, []], ["MAINT_ENDED", "SESSION_ENDED", 256, [1, 2, 256]],
             ["MAINT_ENDED", "SESSION_FATAL", 3, [3]]],
            [["MAINT_ENDED", "GATE_RESTART", 0, []], ["MAINT_ENDED", "WRITE_END", -1, []], ["MAINT_ENDED", "WRITE_END", 257, []],
             ["MAINT_ENDED", "WRITE_END", 3, [2, 1]], ["MAINT_ENDED", "WRITE_END", 3, [2, 2]],
             ["MAINT_ENDED", "WRITE_END", 3, [0]], ["MAINT_ENDED", "WRITE_END", 3, [257]],
             ["MAINT_ENDED", "WRITE_END", 3, ["1"]], ["MAINT_ENDED", "WRITE_END", 3, None],
             ["MAINT_ENDED", "WRITE_END", None, []], ["MAINT_ENDED", "WRITE_END", 3]]),
        "WRITER_SESSION_ENDED": (
            [["WRITER_SESSION_ENDED", "ENDED"], ["WRITER_SESSION_ENDED", "FATAL"]],
            [["WRITER_SESSION_ENDED", "HELD"], ["WRITER_SESSION_ENDED", "ORDERLY"], ["WRITER_SESSION_ENDED"]]),
        "WRITE_LATE_UPSTREAM": numbered("WRITE_LATE_UPSTREAM"),
    }
    return table


KINDS = (
    "BIND", "ARM", "CONSUMED", "TERMINAL", "SEALED", "DENIED", "INVALIDATED", "CLOSED", "DRAIN_STARTED", "DRAINED",
    "CHANNEL_ENDED", "EXPIRED", "LATE_UPSTREAM", "RESTARTED", "MAINT_REQUESTED", "MAINT_OPEN", "MAINT_HELD",
    "WRITE_FORWARDED", "WRITE_TERMINAL", "MAINT_ENDED", "WRITER_SESSION_ENDED", "WRITE_LATE_UPSTREAM")


@pytest.mark.parametrize("kind", KINDS)
def test_30_each_kind_whole_and_malformed(kind):
    whole, torn = kind_table()[kind]
    for place, record in enumerate(whole):
        # README 6, the table of the kinds and the table of the values
        assert whole_or_torn(record) == "whole", kind + ": whole record number " + str(place) + " counts as whole"
        # README 6: the same record as the text of its canonical JSON
        assert whole_or_torn(as_text(compact(record))) == "whole", kind + ": the same as text, number " + str(place)
    for place, record in enumerate(torn):
        # README 5.3: "what differs from it in any way is malformed, a value out of its range too"
        assert whole_or_torn(record) == "torn", kind + ": malformed record number " + str(place) + " counts as torn"


def test_30_text_in_another_script_is_canonical_as_utf_8():
    record = changed(FORWARDED, 6, "caf\u00e9")
    # README 6: "UTF-8"; a name of WRITE_FORWARDED is a text
    assert whole_or_torn(as_text(compact(record))) == "whole", "a sign outside ASCII stands as itself"
    escaped = json.dumps(record, separators=(",", ":"))
    # operator-stated: the broken input differs from the good one
    assert escaped != compact(record), "the escaped text has other bytes"
    # README 5.3: "another spelling of the same content"
    assert whole_or_torn(as_text(escaped)) == "torn", "the same sign as an escape is another spelling"
    # README 5.3: what is no JSON at all has no form of the table
    assert whole_or_torn(as_text('["DRAIN_STARTED"')) == "torn", "a text that breaks off is torn"
    # README 5.3: the same
    assert whole_or_torn(as_text("")) == "torn", "an empty text is torn"


# --- case 31: README 5.4 --------------------------------------------------------------------------------------------

def sealed_record(number, classification="NOT_FORWARDED", admitted=False):
    return ["SEALED", number, classification, admitted]


def terminal_record(number, admitted=False, ambiguous=False):
    if ambiguous:
        return ["TERMINAL", number, "IO_AMBIGUOUS", admitted, {}]
    return ["TERMINAL", number, "DELIVERED_RESULT", admitted, DETAILS]


def closing_state(*records):
    """The state of a start on these records with a CLOSED after them."""
    kind, given = started(configuration(), list(records) + [DONE])
    return given if kind == STATE else "refused: " + given


ARM_A = arm_record(1, PAIR[0])
ARM_B = arm_record(1, MANIFEST_B)


def test_31_all_actions_of_the_generation_count():
    # README 5.4: "An action is known by its BIND and its number"
    assert closing_state(BIND_A, ARM_A, sealed_record(1), BIND_B, ARM_B, sealed_record(1)) == "CLOSED", "both are sealed"
    # README 5.4: "All actions of the present generation's journal count, not only those since the last BIND"
    assert closing_state(BIND_A, ARM_A, BIND_B) == "HELD", "an armed action before the last BIND counts"
    # README 5.4: the same
    assert closing_state(BIND_A, ARM_A, terminal_record(1), BIND_B) == "HELD", "a terminal one that is not sealed counts"
    # README 5.4: the same
    assert closing_state(BIND_A, ARM_A, CONSUMED, terminal_record(1, True, True), sealed_record(1, "IO_AMBIGUOUS", True),
                         BIND_B) == "HELD", "an ambiguous action before the last BIND counts"
    # README 5.4: "because the numbers begin again at each BIND"
    assert closing_state(BIND_A, ARM_A, BIND_B, ARM_B, sealed_record(1)) == "HELD", (
        "the SEALED after the second BIND does not seal action 1 of the first one")
    # README 5.4: the same
    assert closing_state(BIND_A, ARM_A, sealed_record(1), BIND_B, ARM_B) == "HELD", "nor the other way round"
    # README 5.4: an action is known by its number
    assert closing_state(BIND_A, ARM_A, arm_record(2, PAIR[1]), sealed_record(2)) == "HELD", "action 1 is not sealed"
    # README 5.4: "A second ARM with the same number after the same BIND begins the action anew"
    assert closing_state(BIND_A, ARM_A, sealed_record(1), ARM_A) == "HELD", "the second ARM is not sealed"
    # README 5.4: the same
    assert closing_state(BIND_A, ARM_A, CONSUMED, terminal_record(1, True, True), ARM_A, sealed_record(1)) == "CLOSED", (
        "the second ARM begins anew, so what was before it does not count")


def test_31_terminal_sealed_and_ambiguous():
    delivered_seal = sealed_record(1, "DELIVERED_RESULT")
    ambiguous_seal = sealed_record(1, "IO_AMBIGUOUS", True)
    rows = [
        # README 5.4: "a SEALED alone makes an armed or a consumed action both terminal and sealed"
        ("a SEALED alone after ARM", [sealed_record(1)], "CLOSED"),
        ("a SEALED alone after CONSUMED", [CONSUMED, delivered_seal], "CLOSED"),
        # README 5.4: "terminal when the last of its records is TERMINAL, DENIED or SEALED"
        ("only armed", [], "HELD"),
        ("only consumed", [CONSUMED], "HELD"),
        ("a CONSUMED after the SEALED", [delivered_seal, CONSUMED], "HELD"),
        ("a TERMINAL after the SEALED", [delivered_seal, terminal_record(1)], "CLOSED"),
        ("a DENIED after the SEALED", [sealed_record(1), ["DENIED", 1]], "CLOSED"),
        # README 5.4: "sealed when one of them is SEALED"
        ("denied, not sealed", [["DENIED", 1]], "HELD"),
        ("denied and sealed", [["DENIED", 1], sealed_record(1)], "CLOSED"),
        ("terminal, not sealed", [CONSUMED, terminal_record(1)], "HELD"),
        # README 5.4: "ambiguous when the last of them gives IO_AMBIGUOUS"
        ("ambiguous twice", [CONSUMED, terminal_record(1, True, True), ambiguous_seal], "HELD"),
        ("ambiguous at last", [CONSUMED, terminal_record(1), ambiguous_seal], "HELD"),
        ("ambiguous TERMINAL after the SEALED", [CONSUMED, delivered_seal, terminal_record(1, True, True)], "HELD"),
        ("ambiguous before the last one", [CONSUMED, terminal_record(1, True, True), delivered_seal], "CLOSED"),
        ("a DENIED after an ambiguous SEALED", [CONSUMED, ambiguous_seal, ["DENIED", 1]], "CLOSED"),
        # README 5.4: "a LATE_UPSTREAM changes nothing"
        ("a LATE_UPSTREAM after the SEALED", [CONSUMED, delivered_seal, LATE], "CLOSED"),
        ("a LATE_UPSTREAM after an ARM", [LATE], "HELD"),
        ("a LATE_UPSTREAM after an ambiguous SEALED", [CONSUMED, ambiguous_seal, LATE], "HELD"),
    ]
    for what, records, wanted in rows:
        # README 5.4, the sentence above the row; README 5.5
        assert closing_state(BIND_A, ARM_A, *records) == wanted, "an action with these records: " + what


def test_31_a_record_without_an_arm():
    for record in (CONSUMED, terminal_record(1), ["DENIED", 1], sealed_record(1), sealed_record(1, "DELIVERED_RESULT")):
        # README 5.4: "A record of an action that no ARM introduced since the last BIND ... makes the restart HELD"
        assert closing_state(BIND_A, record) == "HELD", record[0] + " without an ARM"
        # README 5.4: the same, without any BIND
        assert closing_state(record) == "HELD", record[0] + " without a BIND and an ARM"
        # README 5.4: "since the last BIND"
        assert closing_state(BIND_A, ARM_A, sealed_record(1), BIND_B, record) == "HELD", record[0] + ": ARM of the BIND before"
        # README 5.4: an ARM that comes later introduced nothing before it
        assert closing_state(BIND_A, record, ARM_A, sealed_record(1)) == "HELD", record[0] + " before its ARM"
        # README 5.4: an action is known by its number
        assert closing_state(BIND_A, arm_record(2, PAIR[0]), sealed_record(2), record) == "HELD", record[0] + ": other number"
    # README 5.4: "A LATE_UPSTREAM without an ARM is no reason for HELD"
    assert closing_state(BIND_A, LATE) == "CLOSED", "a LATE_UPSTREAM without an ARM"
    # README 5.4: the same
    assert closing_state(LATE) == "CLOSED", "a LATE_UPSTREAM without a BIND"


def test_31_an_ambiguous_write_of_the_policy_writer():
    good = ["WRITE_TERMINAL", 1, "DELIVERED_RESULT", DETAILS]
    bad = ["WRITE_TERMINAL", 1, "IO_AMBIGUOUS", {"aborted": "UPSTREAM_TIMEOUT"}]
    late = ["WRITE_LATE_UPSTREAM", 1]
    rows = [
        # README 5.4: "Of the records WRITE_FORWARDED and WRITE_TERMINAL with one write number the last one decides"
        ("forwarded only", [FORWARDED], "HELD"),
        ("forwarded and delivered", [FORWARDED, good], "CLOSED"),
        ("forwarded and ambiguous", [FORWARDED, bad], "HELD"),
        ("ambiguous without a WRITE_FORWARDED", [bad], "HELD"),
        ("delivered without a WRITE_FORWARDED", [good], "CLOSED"),
        ("forwarded again", [FORWARDED, good, FORWARDED], "HELD"),
        ("ambiguous, then delivered", [FORWARDED, bad, good], "CLOSED"),
        ("delivered, then ambiguous", [FORWARDED, good, bad], "HELD"),
        ("the answer of another write", [FORWARDED, changed(good, 1, 2)], "HELD"),
        ("two writes, the first one ambiguous", [FORWARDED, bad, changed(FORWARDED, 1, 2), changed(good, 1, 2)], "HELD"),
        # README 5.4: "A WRITE_LATE_UPSTREAM changes nothing"
        ("a late answer after an ambiguous one", [FORWARDED, bad, late], "HELD"),
        ("a late answer after a forwarded one", [FORWARDED, late], "HELD"),
        ("a late answer after a delivered one", [FORWARDED, good, late], "CLOSED"),
        # README 5.4: "a later BIND does not clear an ambiguous write"
        ("a BIND after a forwarded one", [FORWARDED, BIND_A], "HELD"),
        ("a BIND after an ambiguous one", [FORWARDED, bad, BIND_A], "HELD"),
        ("the end of the maintenance after an ambiguous one", [FORWARDED, bad, ["MAINT_ENDED", "WRITE_END", 1, [1]]], "HELD"),
        # README 5.4: "An open maintenance alone is no reason"
        ("an open maintenance", [["MAINT_REQUESTED", GENERATION], ["MAINT_OPEN", "CLOSED"]], "CLOSED"),
        ("a requested maintenance", [["MAINT_REQUESTED", GENERATION]], "CLOSED"),
    ]
    for what, records, wanted in rows:
        # README 5.4, the sentence above the row
        assert closing_state(*records) == wanted, "the policy writer's records: " + what


# --- case 32: README 5.5 --------------------------------------------------------------------------------------------

def test_32_each_reason_for_held_alone():
    config = configuration()
    good = [BIND_A, ARM_A, sealed_record(1), DONE]
    # README 5.5: "Otherwise it is the last recorded state"
    assert started(config, good) == (STATE, "CLOSED"), "none of the reasons holds"
    # README 5.5: "the failure marker is there"
    assert started(config, good, True) == (STATE, "HELD"), "the marker alone makes HELD"
    # README 5.5: "a record is torn"
    assert started(config, good + [["TORN"]]) == (STATE, "HELD"), "a torn record alone makes HELD"
    # README 5.5: "an action is not terminal, not sealed, or ambiguous"
    assert started(config, [BIND_A, ARM_A, sealed_record(1), CONSUMED, DONE]) == (STATE, "HELD"), "sealed, not terminal"
    # README 5.5: the same
    assert started(config, [BIND_A, ARM_A, terminal_record(1), DONE]) == (STATE, "HELD"), "terminal, not sealed"
    # README 5.5: the same
    assert started(config, [BIND_A, ARM_A, sealed_record(1, "IO_AMBIGUOUS"), DONE]) == (STATE, "HELD"), "ambiguous only"
    # README 5.5: "a record of an action has no ARM (5.4)"
    assert started(config, [BIND_A, sealed_record(1), DONE]) == (STATE, "HELD"), "a record without an ARM alone"
    # README 5.5: "a policy write is ambiguous"
    assert started(config, good[:-1] + [FORWARDED, DONE]) == (STATE, "HELD"), "an ambiguous policy write alone"
    # README 5.5: "the last recorded state is not CLOSED or INVALIDATED"
    assert started(config, good[:-1]) == (STATE, "HELD"), "no recorded state at all"
    # README 5.1: "The model's start on a journal is always a restart, also on an empty one. Then it is HELD"
    assert started(config, []) == (STATE, "HELD"), "an empty journal"
    # README 5.5: an action that is armed after the recorded state counts too
    assert started(config, good + [arm_record(2, PAIR[1])]) == (STATE, "HELD"), "an armed action after the recorded state"


def test_32_the_last_recorded_state():
    config = configuration()
    rows = [
        (["INVALIDATED", "REVOCATION", "INVALIDATED"], "INVALIDATED"),
        (["INVALIDATED", "STORAGE_FAILURE", "INVALIDATED"], "INVALIDATED"),
        (["INVALIDATED", "STORAGE_FAILURE", "HELD"], "HELD"),
        (["INVALIDATED", "RECONCILIATION_REQUIRED", "HELD"], "HELD"),
        (["CLOSED", "NORMAL_DRAIN", "CLOSED"], "CLOSED"), (["CLOSED", "NORMAL_DRAIN", "HELD"], "HELD"),
        (["DRAINED", "CLOSED"], "CLOSED"), (["DRAINED", "INVALIDATED"], "INVALIDATED"), (["DRAINED", "HELD"], "HELD"),
        (["RESTARTED", "CLOSED"], "CLOSED"), (["RESTARTED", "INVALIDATED"], "INVALIDATED"), (["RESTARTED", "HELD"], "HELD"),
    ]
    for record, wanted in rows:
        before = ["DRAINED", "INVALIDATED"] if wanted != "INVALIDATED" else ["DRAINED", "CLOSED"]
        for journal in ([record], [before, record], [["RESTARTED", "HELD"], record]):
            # README 5.5: "INVALIDATED, CLOSED, DRAINED and RESTARTED record a state", the last one decides
            assert started(config, journal) == (STATE, wanted), record[0] + " as the last recorded state gives " + wanted
        for carried in (["MAINT_OPEN", "CLOSED"], ["MAINT_OPEN", "INVALIDATED"], ["MAINT_HELD", "HELD"]):
            # README 5.5: "MAINT_OPEN and MAINT_HELD carry one that does not count"
            assert started(config, [record, carried]) == (STATE, wanted), carried[0] + " after " + record[0] + " does not count"
    # README 5.5: the same
    assert started(config, [["MAINT_OPEN", "CLOSED"]]) == (STATE, "HELD"), "MAINT_OPEN records no state"


CLOSE = {"type": "FRAME", "operation": "CLOSE_GENERATION", "payload": {"reason": "NORMAL_DRAIN"}}
RESTART = {"type": "GATE_RESTART"}


def transcript(config, events):
    kind, given = called(model.replay, config, events, SCHEMA)
    if kind == REFUSED:
        return pytest.fail("a configuration without a fault is not refused, but the model says: " + given)
    return given


def test_32_the_restarted_record_cannot_be_written():
    config = configuration()
    answers, end = transcript(config, [STATUS, CLOSE, RESTART])
    # README 5.5: the last recorded state
    assert answers[2] == {"restartState": "CLOSED"} and end["state"] == "CLOSED", "a restart after a normal close is CLOSED"
    answers, end = transcript(config, [STATUS, CLOSE, {"type": "STORAGE_FAIL_NEXT"}, RESTART])
    # README 5.5: "the RESTARTED record cannot be written"
    assert answers[3] == {"restartState": "HELD"}, "the restart whose record cannot be written is HELD"
    # README 5.5: the same
    assert end["state"] == "HELD", "the end state after it is HELD too"
    # README 5.5: the record is not there
    assert ["RESTARTED", "CLOSED"] not in end["journal"], "no RESTARTED CLOSED stands in the journal"


# --- case 33: README 5.6 --------------------------------------------------------------------------------------------

MEMBERS = ["actions", "boundExecutionId", "channel", "connections", "counters", "drainPending", "failureMarker", "journal",
           "state"]


def end_of(journal, marker=False, config=None):
    kind, given = called(model.start_on_journal, config or configuration(), journal, marker)
    if kind == REFUSED:
        return pytest.fail("the journal fits, but the model says: " + given)
    return given


def test_33_the_nine_members_after_a_start():
    journals = {
        "an empty journal": ([], None, "HELD"),
        "one BIND": ([BIND_A, DONE], FIRST_EXECUTION, "CLOSED"),
        "two BINDs": ([BIND_A, EXPIRED, BIND_B, ["EXPIRED", SECOND_EXECUTION], DONE], SECOND_EXECUTION, "CLOSED"),
        "a torn record": ([BIND_A, ["TORN"], DONE], FIRST_EXECUTION, "HELD"),
        "a torn record as text": ([BIND_A, as_text('["DRAIN_STARTED" ]'), DONE], FIRST_EXECUTION, "HELD"),
        "a pending drain of before": ([["DRAIN_STARTED"], ["CLOSED", "NORMAL_DRAIN", "CLOSED"]], None, "CLOSED"),
    }
    for what, (journal, bound, state) in journals.items():
        for marker in (False, True):
            end = end_of(journal, marker)
            wanted = "HELD" if marker else state
            # README 5.6: "It has v4's nine members"
            assert sorted(end) == MEMBERS, "exactly the nine members: " + what
            # README 5.5
            assert end["state"] == wanted, "the state after a start: " + what
            # README 5.6: "come from the last BIND"
            assert end["boundExecutionId"] == bound, "the bound executionId is the last BIND's: " + what
            # README 5.6: "the counters are zero"
            assert exact(sorted(end["counters"].items())) == exact(
                [["consumptions", 0], ["correlationRefusals", 0], ["flushClosures", 0], ["stampsIssued", 0]]), "zero: " + what
            # README 5.6: "the channel is closed, and there is no pending drain and no connection"
            assert (end["channel"], end["drainPending"], end["connections"]) == ("CLOSED", False, {}), "all closed: " + what
            # README 5.6: "one pair, the generation and STORAGE_FAILURE; without one it is empty"
            assert [list(pair) for pair in end["failureMarker"]] == ([[GENERATION, "STORAGE_FAILURE"]] if marker else []), (
                "failureMarker holds the marker's pair or nothing: " + what)
            # README 5.6: "the journal as it was given, a torn record too, with the RESTARTED record after it"
            assert exact(end["journal"]) == exact(journal + [["RESTARTED", wanted]]), "the journal and RESTARTED: " + what


def test_33_the_tables_of_the_actions():
    seal = sealed_record(1, "DELIVERED_RESULT", True)
    rows = [
        # README 5.6, the second table, row TERMINAL, SEALED
        ("TERMINAL, admitted", [CONSUMED, terminal_record(1, True)], "DELIVERED_RESULT", True, False),
        ("TERMINAL, not admitted", [CONSUMED, terminal_record(1)], "DELIVERED_RESULT", False, False),
        ("TERMINAL, ambiguous", [CONSUMED, terminal_record(1, True, True)], "IO_AMBIGUOUS", True, False),
        ("TERMINAL, ambiguous, not admitted", [CONSUMED, terminal_record(1, False, True)], "IO_AMBIGUOUS", False, False),
        ("SEALED, admitted", [CONSUMED, terminal_record(1), seal], "DELIVERED_RESULT", True, True),
        ("SEALED, ambiguous", [CONSUMED, sealed_record(1, "IO_AMBIGUOUS", False)], "IO_AMBIGUOUS", False, True),
        ("SEALED, not forwarded", [sealed_record(1)], "NOT_FORWARDED", False, True),
        # README 5.6: "with NOT_FORWARDED never"
        ("SEALED, not forwarded, with true", [sealed_record(1, "NOT_FORWARDED", True)], "NOT_FORWARDED", False, True),
        ("TERMINAL after SEALED", [CONSUMED, seal, terminal_record(1)], "DELIVERED_RESULT", False, True),
        # README 5.6, row DENIED
        ("DENIED", [["DENIED", 1]], "NOT_FORWARDED", False, False),
        ("DENIED after an admitted TERMINAL", [CONSUMED, terminal_record(1, True), ["DENIED", 1]], "NOT_FORWARDED", False, False),
        ("DENIED after an admitted SEALED", [CONSUMED, seal, ["DENIED", 1]], "NOT_FORWARDED", False, True),
        # README 5.6, row CONSUMED
        ("CONSUMED", [CONSUMED], "IO_AMBIGUOUS", True, False),
        ("CONSUMED after SEALED", [sealed_record(1), CONSUMED], "IO_AMBIGUOUS", True, True),
        # README 5.6, row ARM
        ("ARM", [], "NOT_FORWARDED", False, False),
        ("a second ARM after SEALED", [CONSUMED, seal, ARM_A], "NOT_FORWARDED", False, False),
        # README 5.4: "a LATE_UPSTREAM changes nothing"
        ("LATE_UPSTREAM after TERMINAL", [CONSUMED, terminal_record(1, True), LATE], "DELIVERED_RESULT", True, False),
    ]
    for what, records, classification, admitted, sealed in rows:
        end = end_of([BIND_A, ARM_A] + records + [DONE])
        # README 5.6: "status: TERMINAL in every entry"; the two tables
        assert exact(sorted(end["actions"].items())) == exact([["1", end["actions"].get("1")]]), "one entry: " + what
        # README 5.6: the four members and their values
        assert exact(dict(sorted(end["actions"]["1"].items()))) == exact({
            "admittedBeforeInvalidation": admitted, "classification": classification, "sealed": sealed, "status": "TERMINAL",
        }), "the entry of an action whose last record is " + what


def test_33_which_actions_the_list_shows():
    end = end_of([BIND_A, ARM_A, BIND_B, DONE])
    # README 5.6: "It has the actions since the last BIND that an ARM began"
    assert end["actions"] == {}, "the action of the BIND before is not shown"
    # README 5.5: "so a start can be HELD for an action that the list of actions no longer shows"
    assert end["state"] == "HELD", "but the state counts it"
    end = end_of([BIND_A, ARM_A, sealed_record(1), sealed_record(7), arm_record(3, PAIR[1]), DONE])
    # README 5.6: "that an ARM began", "the number is the key"
    assert sorted(end["actions"]) == ["1", "3"], "actions 1 and 3 have an ARM, action 7 has none"
    end = end_of([BIND_A, ARM_A, sealed_record(1), BIND_B, ARM_B, CONSUMED, DONE])
    # README 5.6: action 1 of the last BIND
    assert end["actions"]["1"]["classification"] == "IO_AMBIGUOUS", "action 1 is the one of the last BIND"
    # README 5.6: its own records only
    assert end["actions"]["1"]["sealed"] is False, "the SEALED belongs to the action of the BIND before"


def test_33_a_restart_inside_a_transcript():
    config = configuration()
    before = [STATUS, bind_frame(config, LONG_NONCE, CASE_A, "g one")]
    before += whole_action(config, LONG_NONCE, "g one", 1, "CREATE", PAIR[0], 201)
    before += [bind_frame(config, LONG_NONCE, CASE_B, "g two")]
    before += whole_action(config, LONG_NONCE, "g two", 1, "GET", MANIFEST_B, 200)
    before += [CLOSE]
    _, there = transcript(config, before)
    answers, end = transcript(config, before + [RESTART])
    # README 5.5: all actions are sealed and terminal, none is ambiguous
    assert answers[-1] == {"restartState": "CLOSED"}, "the restart gives the last recorded state"
    # README 5.6: "There the counters and the connections of before, all closed, stay in the end state"
    assert end["counters"] == there["counters"] and end["counters"]["consumptions"] == 2, "the counters of before stay"
    # README 5.6: the same
    assert sorted(end["connections"].items()) == [("c-g-one-1", "CLOSED"), ("c-g-two-1", "CLOSED")], "the connections stay"
    # README 5.6: the journal with the RESTARTED record after it
    assert exact(end["journal"]) == exact(there["journal"] + [["RESTARTED", "CLOSED"]]), "one RESTARTED record is added"
    alone = end_of([list(record) for record in there["journal"]])
    for name in ("state", "drainPending", "channel", "boundExecutionId", "actions", "journal", "failureMarker"):
        # README 5.6: "The model's event GATE_RESTART inside a transcript is the same restart"
        assert exact(end[name]) == exact(alone[name]), "a start on the same journal gives the same " + name
    opened = before[:-1] + [{"type": "BACKLOG", "conn": "late"}, {"type": "ACCEPT", "conn": "late"}, RESTART]
    answers, end = transcript(config, opened)
    # README 5.5: no state is recorded
    assert answers[-1] == {"restartState": "HELD"}, "a restart without a recorded state is HELD"
    # README 5.6: "the connections of before, all closed"
    assert set(end["connections"].values()) == {"CLOSED"}, "a connection that was open is closed after the restart"


# --- case 34: README 6, "A number is a whole number and nothing else" -----------------------------------------------

def mutated(event, path, value):
    return dict(event, mutate=[{"op": "set", "path": path, "value": value}])


def test_34_true_and_a_point_in_a_frame():
    config = configuration()
    bind = bind_frame(config, LONG_NONCE, CASE_A, "n one")
    arm = arm_frame(config, "n one", 1, "GET", PAIR[0])
    rows = [
        ("sequence", [], STATUS, ["sequence"], 1.0),
        ("workerPid", [STATUS], bind, ["payload", "workerPid"], float(WORKER_PID)),
        ("workerStartTicks", [STATUS], bind, ["payload", "workerStartTicks"], float(WORKER_TICKS)),
        ("actionId", [STATUS, bind], arm, ["payload", "actionId"], 1.0),
    ]
    for what, before, event, path, pointed in rows:
        answers, _ = transcript(config, before + [event])
        # README 3 and V3: the frame without the change is answered with OK
        assert answers[-1]["response"]["result"] == "OK", "the frame that this case spoils is a good one: " + what
        for value, wanted in ((True, "F00_INVALID_FRAME"), (1.0, "F03_INVALID_FRAME"), (pointed, "F03_INVALID_FRAME")):
            answers, end = transcript(config, before + [mutated(event, path, value)])
            # operator-stated: the table for 34, the first row
            assert answers[-1].get("fatal") == wanted, what + " as " + exact(value) + " ends the generation: " + wanted
            # README 6: the reasons F00_INVALID_FRAME to F07_INVALID_FRAME have the state HELD
            assert end["state"] == "HELD", what + " as " + exact(value) + ": the state is HELD"


def test_34_true_and_a_point_in_the_kernel_table():
    for name in ("pid", "startTicks"):
        for value in (True, 1.0, float(WORKER_PID)):
            config = configuration()
            config["kernel"]["processes"][0][name] = value
            # operator-stated: the table for 34, the second row
            assert refused_text(config) == TEXT_PROCESS, name + " as " + exact(value) + " is no closed process"


def test_34_true_and_a_point_in_a_journal():
    ended = ["MAINT_ENDED", "WRITE_END", 1, [1]]
    delete = arm_record(1, PAIR[0], "DELETE", "uid-7Q")
    records = {
        "ARM": (ARM_A, 1), "ARM of a DELETE": (delete, 1), "CONSUMED": (CONSUMED, 1), "TERMINAL": (TERMINAL, 1),
        "SEALED": (SEALED, 1), "DENIED": (["DENIED", 1], 1), "LATE_UPSTREAM": (LATE, 1), "WRITE_FORWARDED": (FORWARDED, 1),
        "WRITE_TERMINAL": (["WRITE_TERMINAL", 1, "IO_AMBIGUOUS", {}], 1), "WRITE_LATE_UPSTREAM": (["WRITE_LATE_UPSTREAM", 1], 1),
        "the count of MAINT_ENDED": (ended, 2),
    }
    for what, (record, place) in records.items():
        # README 6: the record with a whole number
        assert whole_or_torn(record) == "whole", "with a whole number the record is whole: " + what
        for value in (True, 1.0):
            # operator-stated: the table for 34, the third row; README 6: "`true` and `1.0` are none"
            assert whole_or_torn(changed(record, place, value)) == "torn", what + " with " + exact(value)
            # README 6: the same as text
            assert whole_or_torn(as_text(compact(changed(record, place, value)))) == "torn", what + " as text"
    for value in (False, 0.0):
        # README 6: "`0` is not false"
        assert whole_or_torn(["MAINT_ENDED", "WRITE_END", value, []]) == "torn", "the count as " + exact(value)
    for numbers in ([True], [1.0], [True, 2], [1, 2.0], [1, 2, 3.0]):
        # operator-stated: "each number of the list"
        assert whole_or_torn(["MAINT_ENDED", "WRITE_END", 3, numbers]) == "torn", "the list as " + exact(numbers)
    for value in (True, 1.0, 200.0, 500.0):
        # operator-stated: httpStatus
        assert whole_or_torn(changed(TERMINAL, 4, delivered(httpStatus=value))) == "torn", "TERMINAL, delivered: httpStatus"
        # operator-stated: httpStatus
        assert whole_or_torn(["TERMINAL", 1, "IO_AMBIGUOUS", True, dict(UNKNOWN, httpStatus=value)]) == "torn", (
            "TERMINAL, unknown: httpStatus")
        # operator-stated: "for I07's kinds also"
        assert whole_or_torn(["WRITE_TERMINAL", 1, "DELIVERED_RESULT", delivered(httpStatus=value)]) == "torn", (
            "WRITE_TERMINAL, delivered: httpStatus")
        # operator-stated: "for I07's kinds also"
        assert whole_or_torn(["WRITE_TERMINAL", 1, "IO_AMBIGUOUS", dict(UNKNOWN, httpStatus=value)]) == "torn", (
            "WRITE_TERMINAL, unknown: httpStatus")


# --- case 35: SECTION-1.md, 1.5 -------------------------------------------------------------------------------------

def long_transcript(config):
    events = [STATUS, bind_frame(config, LONG_NONCE, CASE_A, "p one")]
    events += whole_action(config, LONG_NONCE, "p one", 1, "CREATE", PAIR[0], 201)
    events += [arm_frame(config, "p one", 2, "GET", PAIR[1]), EXPIRE, outcome_frame("p one", 2),
               bind_frame(config, LONG_NONCE, CASE_B, "p two"), mutated(STATUS, ["payload"], {}), CLOSE,
               {"type": "DRAIN_REQUEST"}, RESTART]
    return events


def test_35_no_call_changes_what_it_is_given():
    config = configuration()
    older, _ = older_configuration()
    oldest = copy.deepcopy(older)
    del oldest["kernel"]
    oldest["observedWorkers"] = [[WORKER_PID, WORKER_TICKS]]
    journal = [BIND_A, ARM_A, CONSUMED, TERMINAL, as_text('["DRAIN_STARTED" ]'), ["TORN"], DONE]
    entry = config["manifests"][PAIR[0]]
    calls = {
        "replay": (model.replay, [config, long_transcript(config), SCHEMA]),
        "start_on_journal": (model.start_on_journal, [config, copy.deepcopy(journal), True]),
        "start_on_journal, refused": (model.start_on_journal, [config, [copy.deepcopy(BIND_MISFIT)], False]),
        "convert_v4_config": (model.convert_v4_config, [older]),
        "convert_v3_config": (model.convert_v3_config, [oldest]),
        "template_digest": (model.template_digest, ["GET", "v1", "Pod", "lab-seal", "beth", None, MANIFEST_B]),
        "render_request": (model.render_request, ["DELETE", entry, "uid-7Q", ENDPOINT]),
    }
    for what, (call, arguments) in calls.items():
        before = exact(arguments)
        _, first = called(call, *arguments)
        # operator-stated: "No call changes what it is given"
        assert exact(arguments) == before, what + " leaves its arguments as they are"
        _, second = called(call, *arguments)
        # operator-stated: the same arguments, the same answer
        assert exact(first) == exact(second), what + " gives the same answer a second time"


def turned(value):
    """The same value with the members of every object in the opposite order."""
    if isinstance(value, dict):
        return {name: turned(value[name]) for name in reversed(list(value))}
    if isinstance(value, list):
        return [turned(one) for one in value]
    return value


def test_35_the_order_of_the_members_has_no_meaning():
    config = configuration()
    events = long_transcript(config)
    straight = transcript(config, events)
    # operator-stated: the two inputs differ in their text only
    assert exact(turned(config)) != exact(config) and turned(config) == config, "the same configuration, another order"
    other = transcript(turned(config), events)
    # operator-stated: SECTION-1.md 1.5, the configuration
    assert list(other) == list(straight), "a configuration with its members in another order gives the same answers"
    # operator-stated: the two inputs differ in their text only
    assert exact(turned(events)) != exact(events), "the payloads have another order"
    other = transcript(config, turned(events))
    # operator-stated: SECTION-1.md 1.5, the payload
    assert list(other) == list(straight), "payloads with their members in another order give the same answers"


def numbers_of(value):
    """Every number of an answer; true and false are none."""
    if isinstance(value, dict):
        return [one for member in value.values() for one in numbers_of(member)]
    if isinstance(value, (list, tuple)):
        return [one for member in value for one in numbers_of(member)]
    return [value] if isinstance(value, (int, float)) and not isinstance(value, bool) else []


def test_35_each_number_in_an_answer_is_a_whole_number():
    config = configuration()
    answers, end = transcript(config, long_transcript(config))
    numbers = numbers_of(answers) + numbers_of(end)
    # operator-stated: SECTION-1.md 1.5 and README 6: "a whole number and nothing else"
    assert numbers and all(type(one) is int for one in numbers), "each number is a whole number by its type"
    # README 6 and SECTION-1.md 1.5: an action number is no truth value
    assert [type(one) for one in answers[8 + 1]["denied"]] == [int], "the denied action's number is a whole number"
    # operator-stated: SECTION-1.md 1.6, the four counters
    assert [type(end["counters"][name]) for name in sorted(end["counters"])] == [int] * 4, "the counters are whole numbers"
    for record in end["journal"]:
        if record[0] in ("ARM", "CONSUMED", "TERMINAL", "SEALED", "DENIED"):
            # README 6: an action number
            assert type(record[1]) is int, "the action number of " + record[0] + " is a whole number"


# ---------------------------------------------------------------------------------------------------------------------
# Part 2, cases 36 to 40: the two rows of edge record v15.
# ---------------------------------------------------------------------------------------------------------------------

edge = head._era_part(head.EDGE_MODULES)
EDGES = "architecture/artifact-edges/"
RECORD_14 = EDGES + "operator-harness-engineering-v14.json"
RECORD_15 = EDGES + "operator-harness-engineering-v15.json"
EDGE_README = EDGES + "README-v15.md"
FOLDER = "architecture/i05-gate-channel-v5/"
EDGE_FILES = (RECORD_14, RECORD_15, EDGE_README, FOLDER + "README.md", FOLDER + "vectors.json")
OWN_MEMBERS = ("artifact", "artifacts", "supersedes", "notes")


def plain_sha(raw):
    return hashlib.sha256(raw).hexdigest()


def record_15():
    return json.loads(head._verified(RECORD_15))


def written(value):
    """operator-stated: the form of the record."""
    return (json.dumps(value, indent=1, ensure_ascii=False) + "\n").encode("utf-8")


def edge_codes(changes):
    for path in changes:
        if changes[path] == head._verified(path):
            pytest.fail("the broken file differs from the good one: " + path)
    return [code for code, _ in edge.check(reader(changes))]


def record_codes(change):
    """The codes for the record after one change of its value."""
    value = record_15()
    change(value)
    return edge_codes({RECORD_15: written(value)})


def test_36_the_edge_record_as_published():
    # operator-stated: "`[]` when all holds"
    assert edge.check(reader()) == [], "the published record passes its checker"
    rows = record_15()["artifacts"]
    # README-v15: "87 rows in all"
    assert len(rows) == 87, "the record has 87 rows"
    carried = json.loads(head._verified(RECORD_14))["artifacts"]
    # README-v15: "edge record v14's 85 artefacts, unchanged and in order, statuses included"
    assert len(carried) == 85 and exact(rows[:85]) == exact(carried), "the first 85 rows are v14's, unchanged and in order"
    # operator-stated: the form of the record; README-v15 names v14's digest
    assert written(record_15()) == head._verified(RECORD_15), "the record stands in the stated JSON form"


def test_37_the_two_new_rows_member_for_member():
    rows = record_15()["artifacts"][85:]
    wanted = [{
        "providerPath": FOLDER + name, "providerCommit": None, "sha256": plain_sha(head._verified(FOLDER + name)),
        "mode": "100644", "consumerPath": "host-enforcement/contracts/i05-v5/" + name, "consumerPacket": "HE-003A4",
        "relation": "BYTE_IDENTICAL", "status": "REGISTERED_BEFORE_USE", "providerPacket": "MET-035",
    } for name in ("README.md", "vectors.json")]
    # README-v15, the table, "each BYTE_IDENTICAL, REGISTERED_BEFORE_USE, mode 100644", "providerCommit null"
    assert exact(rows) == exact(wanted), "the two new rows have the nine members of README-v15.md's table, in v14's order"
    text = head._verified(EDGE_README).decode("utf-8")
    for row in wanted:
        # README-v15, the table: path and digest
        assert "| `" + row["providerPath"] + "` | `" + row["sha256"][:12] in text, "README-v15.md names " + row["providerPath"]
    # README-v15, the table: the bytes
    assert ["{:,}".format(len(head._verified(row["providerPath"]))) in text for row in wanted] == [True, True], (
        "README-v15.md states the number of bytes of each of the two files")


@pytest.mark.parametrize("place", (85, 86))
def test_38_each_member_of_a_new_row(place):
    row = record_15()["artifacts"][place]
    # operator-stated: "A row has nine members"
    assert len(row) == 9, "a new row has nine members"
    for name in row:
        other = "0" * 40 if row[name] is None else row[name][:-1] + ("5" if row[name][-1:] != "5" else "6")
        # README-v15, the table; operator-stated: EX_ROWS
        assert "EX_ROWS" in record_codes(lambda value: value["artifacts"][place].update({name: other})), (
            "another " + name + " in a new row")
        # operator-stated: the nine members of a new row
        assert "EX_ROWS" in record_codes(lambda value: value["artifacts"][place].pop(name)), "a new row without " + name
    for what, change in (("the mode as a number", {"mode": 100644}), ("the mode 100755", {"mode": "100755"}),
                         ("status IN_USE", {"status": "IN_USE"}), ("a tenth member", {"bytes": 27538}),
                         ("the digest with its prefix", {"sha256": "sha256:" + row["sha256"]})):
        # README-v15: "each BYTE_IDENTICAL, REGISTERED_BEFORE_USE, mode 100644"
        assert "EX_ROWS" in record_codes(lambda value: value["artifacts"][place].update(change)), "a new row with " + what


def test_38_the_rows_as_a_list():
    def exchange_new(value):
        value["artifacts"][85:] = value["artifacts"][85:][::-1]

    def exchange_carried(value):
        value["artifacts"][3], value["artifacts"][4] = value["artifacts"][4], value["artifacts"][3]

    def carried_member(value):
        value["artifacts"][10]["status"] = "PUBLISHED_UNREGISTERED"

    def carried_mode(value):
        value["artifacts"][0]["mode"] = "100644"

    def carried_first(value):
        value["artifacts"].insert(0, value["artifacts"].pop(85))

    changes = {
        "the two new rows exchanged": exchange_new,
        "the last row less": lambda value: value["artifacts"].pop(),
        "the first new row less": lambda value: value["artifacts"].pop(85),
        "a carried row less": lambda value: value["artifacts"].pop(40),
        "the last row twice": lambda value: value["artifacts"].append(dict(value["artifacts"][86])),
        "a row for status.json": lambda value: value["artifacts"].append(
            dict(value["artifacts"][86], providerPath=FOLDER + "status.json")),
        "two carried rows exchanged": exchange_carried,
        "a carried row's status": carried_member,
        "a carried row's mode": carried_mode,
        "a new row before the carried ones": carried_first,
    }
    for what, change in changes.items():
        # README-v15: "v14's 85 artefacts, unchanged and in order, statuses included, plus 2 new rows"
        assert "EX_ROWS" in record_codes(change), "EX_ROWS is expected: " + what


def test_39_the_members_at_the_top_of_the_record():
    value, before = record_15(), json.loads(head._verified(RECORD_14))
    carried = [name for name in before if name not in OWN_MEMBERS]
    # operator-stated: "the nine members that v15 carries from v14"
    assert len(carried) == 9 and set(value) == set(before), "nine carried members and four of the record's own"
    # README-v15: "are carried from v14 unchanged"
    assert all(exact(value[name]) == exact(before[name]) for name in carried), "the nine carried members are equal"
    # README-v15: "`supersedes` binds v14 (path, MET-034) by SHA-256"
    assert value["supersedes"] == {
        "path": RECORD_14, "sha256": "sha256:" + plain_sha(head._verified(RECORD_14)), "packet": "MET-034",
    }, "supersedes binds v14 by its path, its digest and its packet"
    for name in value:
        def another(changed_value):
            held = changed_value[name]
            if isinstance(held, str):
                changed_value[name] = held + "x"
            elif isinstance(held, dict):
                held["more"] = "x"
            else:
                held.append("x")
        # operator-stated: EX_ROWS, "the members at the top of the record"
        assert "EX_ROWS" in record_codes(another), "another value of the member " + name
        if name != "artifacts":
            # operator-stated: the same
            assert "EX_ROWS" in record_codes(lambda one: one.pop(name)), "the record without the member " + name
    # operator-stated: the same
    assert "EX_ROWS" in record_codes(lambda one: one.update(more="x")), "a member too many at the top"
    for name, other in (("path", EDGES + "operator-harness-engineering-v13.json"), ("sha256", sealed_digest("no record")),
                        ("sha256", plain_sha(head._verified(RECORD_14))), ("packet", "MET-033")):
        # README-v15: "`supersedes` binds v14"
        assert "EX_ROWS" in record_codes(lambda one: one["supersedes"].update({name: other})), "supersedes, another " + name


def test_40_the_readme_of_the_record():
    raw = head._verified(EDGE_README)
    shas = {path: plain_sha(head._verified(path)) for path in (FOLDER + "README.md", FOLDER + "vectors.json", RECORD_14)}
    for path, sha in shas.items():
        start = sha[:12].encode("ascii")
        other = (("0" if sha[0] != "0" else "1") + sha[1:12]).encode("ascii")
        # README-v15: it names this digest
        assert start in raw, "README-v15.md names the digest of " + path
        # operator-stated: EX_README, "or their digests"
        assert set(edge_codes({EDGE_README: raw.replace(start, other)})) == {"EX_README"}, "another digest of " + path
    for path in (FOLDER + "README.md", FOLDER + "vectors.json", RECORD_14, RECORD_15):
        name = path.rsplit("/", 1)[1].encode("ascii")
        # operator-stated: EX_README, "does not name the two files, the two records"
        assert "EX_README" in edge_codes({EDGE_README: raw.replace(name, b"another-file")}), "README-v15.md without " + path


def test_40_a_file_that_is_not_the_published_one():
    good = head._verified(RECORD_15)
    # operator-stated: EX_FILES, "v14 is not the published one"; "It then stands alone"
    assert edge_codes({RECORD_14: head._verified(RECORD_14) + b"\n"}) == ["EX_FILES"], "one byte more in v14"
    # operator-stated: the same, with a v14 that is still the same JSON value
    assert edge_codes({RECORD_14: json.dumps(json.loads(head._verified(RECORD_14))).encode("ascii")}) == ["EX_FILES"], (
        "v14 in another JSON form")
    forms = {
        "two blanks": (json.dumps(record_15(), indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
        "one line": (json.dumps(record_15(), ensure_ascii=False) + "\n").encode("utf-8"),
        "escapes": (json.dumps(record_15(), indent=1) + "\n").encode("utf-8"),
        "no line end": good[:-1],
        "two line ends": good + b"\n",
        "no JSON": good[:-3],
    }
    for what, raw in forms.items():
        # operator-stated: EX_FILES, "the record is not in the form above"
        assert edge_codes({RECORD_15: raw}) == ["EX_FILES"], "the record in another form: " + what
    for path in EDGE_FILES:
        # operator-stated: EX_FILES, "one of the five files is missing or no bytes"
        assert edge_codes({path: None}) == ["EX_FILES"], "no bytes for " + path
    for name in ("README.md", "vectors.json"):
        raw = head._verified(FOLDER + name) + b"\n"
        # operator-stated: "A byte more in v5's README, and in vectors.json: EX_ROWS and EX_README"
        assert set(edge_codes({FOLDER + name: raw})) == {"EX_ROWS", "EX_README"}, "one byte more in v5's " + name


# ---------------------------------------------------------------------------------------------------------------------
# Part 3, cases 41 to 49: the chain layer. No path of the authority is printed: some may be closed ones.
# ---------------------------------------------------------------------------------------------------------------------

BASE_COMMIT = "db3c19ee7165c75bcb4badc66c9fa9949877d9c2"
AUTHORITY_PATH = "architecture/i05v5-edge15-authority.json"
YAML_PATH = "task-packets/MET-035.yaml"
HEAD_PATH = "scripts/validate_met_035.py"
NAMED_FILES = ("tests/test_ci_performance.py", "tests/test_credential_lifecycle.py")

V1_ELEVEN = "MET-035 V1 the packet files are exactly the eleven"
V1_BYTES = "MET-035 V1 a packet file's bytes equal its pinned digest: "
E1_GATE = "MET-035 E1 the gate channel I05 v5 passes its checker (GC_FILES to GC_STATUS)"
E1_EDGE = "MET-035 E1 the edge record v15 passes its checker (EX_FILES to EX_README)"
E2_BYTES = "MET-035 E2 the base files equal their base bytes"
E2_CHANGE = "MET-035 E2 this step changes no base file"
E3_OTHER = "MET-035 E3 class-other hunks fall only on the named files"
E3_NAMED = "MET-035 E3 the named file carries its authored hunk: "
V4_RIDER = "the registry differs from the base by exactly the MET-035 packet rider, pinning the generic packet brief"
V6_CLOSED = "MET-035 V6 the hunk-class record is closed and names this layer's authority"
V6_WORDS = "MET-035 V6 the hunk-class record's vocabulary and rule digest are v2.5's"
V6_CONTEXT = "MET-035 V6 the hunk-class record's context is this step's names"
V6_LISTS = "MET-035 V6 the hunk-class record lists one class per hunk for exactly the changed files"


def says(call, *arguments):
    """The text of the refusal, or None if the check passes and returns None."""
    kind, given = called(call, *arguments)
    if kind is None and given is not None:
        return pytest.fail("a check returns None or raises a ValueError")
    return given


def test_41_the_authority():
    record = head.authority()
    # operator-stated: "a dict with exactly these members"
    assert sorted(record) == ["acceptedBase", "authorityPacket", "baselinePackets", "changedFiles", "newFiles", "packetSha256",
                              "schemaVersion", "validatorNormalizedSha256"], "the authority has exactly its eight members"
    # MET-035 YAML: id
    assert record["authorityPacket"] == "MET-035", "the authority names its packet"
    # MET-035 YAML: "Accepted base is main db3c19ee..."
    assert BASE_COMMIT in json.dumps(record["acceptedBase"]), "the authority names the base commit"
    packets = record["baselinePackets"]
    # MET-035 YAML: "holding 350 immutable packets including MET-034"
    assert len(packets) == 350, "350 packets stand before the step"
    # MET-035 YAML: the same
    assert "MET-034" in packets and "MET-035" not in packets, "MET-034 is among them and MET-035 is not"
    # operator-stated: packet name to digest
    assert packets["MET-034"] == plain_sha(head.reviewed_bytes("task-packets/MET-034.yaml")), "MET-034's digest is its YAML's"
    both = len(set(record["changedFiles"]) & set(record["newFiles"]))
    # operator-stated: 41, "no path in both changedFiles and newFiles"
    assert both == 0, "no path stands in both lists"
    own = [path in record["changedFiles"] or path in record["newFiles"] for path in (AUTHORITY_PATH, YAML_PATH, HEAD_PATH)]
    # MET-035 YAML: "the head's new files, except the authority, this YAML and the head's own validator"
    assert own == [False, False, False], "the authority, the YAML and the head stand in neither list"


def test_41_each_changed_file_undone_and_each_new_file():
    record = head.authority()
    right = wrong = same = 0
    for path, entry in record["changedFiles"].items():
        after = head._bound_read(path, entry["afterSha256"])
        before = head._undo_this_layer(path, after)
        same += before == after
        if plain_sha(after) == entry["afterSha256"] and plain_sha(before) == entry["beforeSha256"]:
            right += 1
        else:
            wrong += 1
    # operator-stated: 41, "each changed file, undone, has its beforeSha256"
    assert (right, wrong) == (len(record["changedFiles"]), 0), "each changed file has its two digests, before and after"
    # operator-stated: a changed file is changed
    assert right > 0 and same == 0, "no changed file is the same before and after"
    good = [plain_sha(head._bound_read(path, digest)) == digest for path, digest in record["newFiles"].items()]
    # operator-stated: newFiles, path to digest
    assert good and all(good), "each new file has the digest that the authority names"


def test_42_the_yaml_of_the_packet():
    raw = head.reviewed_bytes(YAML_PATH)
    record = head.authority()
    # operator-stated: 42, "its digest is packetSha256"
    assert plain_sha(raw) == record["packetSha256"], "the YAML's digest is the authority's packetSha256"
    packet = head.safe_load(raw)
    # MET-035 YAML
    assert packet["id"] == "MET-035" and packet["repository"] == "Harness-Engineering", "id and repository"
    # MET-035 YAML
    assert packet["branch"] == "codex/met-035-i05v5-edge15", "the branch"
    # MET-035 YAML
    assert packet["predecessors"] == ["MET-034"], "the one predecessor is MET-034"
    # MET-035 YAML
    assert packet["prefetchCommands"] == [], "there is no prefetch command"
    earlier = head.safe_load(head.reviewed_bytes("task-packets/MET-034.yaml"))
    commands = packet["offlineAcceptanceCommands"]
    # operator-stated: 42, "its 64 commands"
    assert len(commands) == 64, "there are 64 commands"
    equal = commands == earlier["offlineAcceptanceCommands"]
    # operator-stated: 42, "equal those of MET-034"
    assert equal, "the commands equal those of MET-034, in their order"
    allowed = packet["allowedPaths"]
    wanted = set(record["changedFiles"]) | set(record["newFiles"]) | {AUTHORITY_PATH, HEAD_PATH, YAML_PATH}
    missing, extra = len(wanted - set(allowed)), len(set(allowed) - wanted)
    # operator-stated: 42, allowedPaths
    assert (missing, extra) == (0, 0), "allowedPaths are the changed files, the new files, the authority, the head and the YAML"
    # operator-stated: 42, "each once"
    assert len(allowed) == len(set(allowed)), "each allowed path stands once"


def test_43_the_eleven_packet_files():
    # operator-stated: 43
    assert says(head.validate_packet_files) is None, "V1 passes on the step's own files"
    files = {path: head._verified(path) for path in head.PACKET_FILES}
    # MET-035 YAML: "the eleven of the two parts"
    assert len(files) == 11, "the step has eleven packet files"
    # operator-stated: 43
    assert says(head.check_packet_files, files) is None, "V1 passes on the eleven files as plain data"
    for path in files:
        # operator-stated: the table of the refusals, V1
        assert says(head.check_packet_files, dict(files, **{path: files[path] + b"\n"})) == V1_BYTES + path, (
            "one byte more in a packet file is refused with its path")
        less = {other: files[other] for other in files if other != path}
        # operator-stated: the table of the refusals, V1
        assert says(head.check_packet_files, less) == V1_ELEVEN, "a packet file less is refused"
    # operator-stated: the table of the refusals, V1, "exactly the eleven"
    assert says(head.check_packet_files, dict(files, **{"README.md": b"x"})) == V1_ELEVEN, "a twelfth file is refused"
    # operator-stated: the same
    assert says(head.check_packet_files, {}) == V1_ELEVEN, "no file at all is refused"


def test_44_the_two_checkers_of_the_parts():
    for check, text in ((head.check_i05_v5, E1_GATE), (head.check_edge_v15, E1_EDGE)):
        # operator-stated: 44, "passes on []"
        assert says(check, []) is None, "an empty list of refusals passes"
        # operator-stated: 44, the table of the refusals
        assert says(check, [("EX_ROWS", "one refusal")]) == text, "a list with one entry is refused"
        # operator-stated: 44, "and an empty tuple"
        assert says(check, ()) == text, "an empty tuple is no empty list"
    # operator-stated: 44
    assert says(head.validate_edge_v15) is None, "the edge record's validator passes on the step's own files"


def test_44_the_validator_of_the_gate_channel():
    # operator-stated: 44
    assert says(head.validate_i05_v5) is None, "the gate channel's validator passes on the step's own files"


def test_45_the_base_files():
    record = head.authority()
    changed_files, new_files = record["changedFiles"], record["newFiles"]
    # operator-stated: 45
    assert says(head.validate_base_files) is None, "E2 passes on the step's own files"
    files = {path: head.reviewed_bytes(path) for path in head.BASE_FILES}
    # operator-stated: "31 files of the three steps before"
    assert len(files) == 31, "there are 31 base files"
    # operator-stated: 45
    assert says(head.check_base_files, files, changed_files, new_files) is None, "E2 passes on plain data"
    for path in files:
        longer = dict(files, **{path: files[path] + b"\n"})
        # operator-stated: the table of the refusals, E2
        assert says(head.check_base_files, longer, changed_files, new_files) == E2_BYTES, "one byte more in a base file"
        more = dict(changed_files, **{path: {"afterSha256": "0" * 64, "beforeSha256": "1" * 64, "reverseHunks": []}})
        # operator-stated: the table of the refusals, E2
        assert says(head.check_base_files, files, more, new_files) == E2_CHANGE, "a base file among the changed files"
        more = dict(new_files, **{path: "0" * 64})
        # operator-stated: the table of the refusals, E2
        assert says(head.check_base_files, files, changed_files, more) == E2_CHANGE, "a base file among the new files"


def hunk_parts():
    """The arguments of the V6 call, as the operator states them."""
    record = head.authority()
    raw = head._bound_read(head.HUNK_RECORD_PATH, record["newFiles"][head.HUNK_RECORD_PATH])
    side = json.loads(raw)
    afters = {path: head._bound_read(path, entry["afterSha256"])
              for path, entry in record["changedFiles"].items() if "reverseHunks" in entry}
    rule = head._era_rule(head.READER_PATH, head.READER_NAME)
    context = head._v24_context(record, side["hunkClassContext"])
    return raw, side, record["changedFiles"], afters, rule.classify, context, side["hunkClassRuleSha256"]


def test_46_the_class_other_and_the_two_named_files():
    # operator-stated: 46
    assert says(head.validate_errata) is None, "E3 passes on the step's own files"
    _, side, changed_files, afters, _, _, _ = hunk_parts()
    classes = side["classes"]
    befores = {path: head._undo_this_layer(path, afters[path]) for path in NAMED_FILES}
    # operator-stated: 46
    assert says(head.check_errata, classes, changed_files, befores) is None, "E3 passes on plain data"
    tried = 0
    for path in classes:
        if path in NAMED_FILES or not classes[path]:
            continue
        broken = copy.deepcopy(classes)
        broken[path][-1] = "other"
        tried += 1
        # operator-stated: the table of the refusals, E3
        assert says(head.check_errata, broken, changed_files, befores) == E3_OTHER, "the class other on another changed file"
    # operator-stated: 46
    assert tried > 0, "there is a changed file that is not one of the two"
    for path in NAMED_FILES:
        # operator-stated: 46, the named file has the class other
        assert "other" in classes[path], "the named file has a hunk of the class other: " + path
        broken = copy.deepcopy(classes)
        broken[path] = ["record" if one == "other" else one for one in broken[path]]
        # operator-stated: the table of the refusals, E3
        assert says(head.check_errata, broken, changed_files, befores) == E3_NAMED + path, "other became record: " + path


def in_form_of(raw):
    """A writer that gives these very bytes back for their own value, so that a change of the value is the only one."""
    value = json.loads(raw)
    for indent in (1, 2, None, 4):
        for ascii_only in (False, True):
            for ordered in (False, True):
                for end in ("\n", ""):
                    for marks in (None, (",", ":")):
                        def write(one, form=(indent, ascii_only, ordered, end, marks)):
                            return (json.dumps(one, indent=form[0], ensure_ascii=form[1], sort_keys=form[2],
                                               separators=form[4]) + form[3]).encode("utf-8")
                        if write(value) == raw:
                            return write
    return pytest.fail("the record has a JSON form that this test does not know")


def test_47_the_rider_of_the_registry():
    # operator-stated: 47
    assert says(head.validate_registry) is None, "V4 passes on the step's own files"
    raw = head._verified(head.REGISTRY_PATH)
    briefs = {head.PACKET_BRIEF: head._verified(head.PACKET_BRIEF)}
    # operator-stated: 47
    assert says(head.check_registry, raw, briefs) is None, "V4 passes on plain data"
    write = in_form_of(raw)
    registry = json.loads(raw)
    rider = registry["briefs"][-1]
    # operator-stated: "kind PACKET, series MET-035/packet, version 1"
    assert (rider["kind"], rider["series"], exact(rider["version"])) == ("PACKET", "MET-035/packet", "1"), "the rider"

    def with_rows(rows):
        return write(dict(registry, briefs=rows))

    rows = registry["briefs"]
    broken = {
        "a second rider": rows + [dict(rider)],
        "a second rider with version 2": rows + [dict(rider, version=2)],
        "no rider": rows[:-1],
        "the version as true": rows[:-1] + [dict(rider, version=True)],
        "the version as 1.0": rows[:-1] + [dict(rider, version=1.0)],
        "the version 2": rows[:-1] + [dict(rider, version=2)],
        "another series": rows[:-1] + [dict(rider, series="MET-036/packet")],
        "another kind": rows[:-1] + [dict(rider, kind="REVIEW")],
        "the rider before the last row": rows[:-2] + [rider, rows[-2]],
        "a row of the base less": rows[1:],
    }
    for what, changed_rows in broken.items():
        # operator-stated: the broken input differs from the good one
        assert with_rows(changed_rows) != raw, "the registry differs: " + what
        # operator-stated: the table of the refusals, "by exactly the MET-035 packet rider"
        assert says(head.check_registry, with_rows(changed_rows), briefs) == V4_RIDER, "V4 refuses: " + what
    # operator-stated: "pinning the generic packet brief"
    assert says(head.check_registry, raw, {head.PACKET_BRIEF: briefs[head.PACKET_BRIEF] + b"\n"}) == V4_RIDER, (
        "the rider pins the brief's bytes")


def test_48_the_hunk_class_record():
    # operator-stated: 48
    assert says(head.validate_hunk_record) is None, "V6 passes on the step's own files"
    raw, side, *others = hunk_parts()
    # operator-stated: "The class record as it is passes this call"
    assert says(head.check_hunk_record, raw, *others) is None, "V6 passes on plain data"
    # operator-stated: the six members of the class record
    assert sorted(side) == ["authorityPath", "classes", "hunkClassContext", "hunkClassRuleSha256", "hunkClassVocabulary",
                            "outcomeStatements"], "the class record has exactly its six members"
    # operator-stated: the authority's path, an empty list, the steps, five words
    assert (side["authorityPath"], side["outcomeStatements"], exact(side["hunkClassContext"]["steps"]),
            len(side["hunkClassVocabulary"])) == (AUTHORITY_PATH, [], "[1, 1]", 5), "the class record's stated values"
    write = in_form_of(raw)

    def answer(**members):
        broken = write(dict(side, **members))
        if broken == raw:
            return pytest.fail("the broken class record differs from the good one")
        return says(head.check_hunk_record, broken, *others)

    # operator-stated: 48 and the table of the refusals, V6
    assert answer(note="x") == V6_CLOSED, "another member"
    # operator-stated: the same
    assert answer(authorityPath="architecture/another-authority.json") == V6_CLOSED, "another authorityPath"
    # operator-stated: the same
    assert answer(hunkClassVocabulary=side["hunkClassVocabulary"] + ["else"]) == V6_WORDS, "a word more in the vocabulary"
    # operator-stated: the same, "and rule digest"
    assert answer(hunkClassRuleSha256="0" * 64) == V6_WORDS, "another digest of the rule"
    for steps in ([True, 1], [1, 1.0], [1, 2]):
        # operator-stated: the same
        assert answer(hunkClassContext=dict(side["hunkClassContext"], steps=steps)) == V6_CONTEXT, "steps " + exact(steps)
    classes = side["classes"]
    first = next(iter(classes))
    # operator-stated: the same
    assert answer(classes={path: classes[path] for path in classes if path != first}) == V6_LISTS, "a file less in classes"
    # operator-stated: "for exactly the changed files"
    assert answer(classes=dict(classes, **{"docs/no-such-file.md": ["record"]})) == V6_LISTS, "a file more in classes"
    # operator-stated: "one class per hunk"
    assert answer(classes=dict(classes, **{first: classes[first] + ["record"]})) == V6_LISTS, "a class more than hunks"


def test_49_the_readers():
    # operator-stated: 49, "a path that does not exist"
    assert called(head._verified, "architecture/no-such-folder/no-such-file.json")[0] == REFUSED, "a path that does not exist"
    # operator-stated: 49, "a real file outside the step, README.md"
    assert called(head._verified, "README.md")[0] == REFUSED, "a real file that is not one of the step's"
    path = FOLDER + "README.md"
    raw = head._verified(path)
    # operator-stated: `_bound_read(path, digest)` returns the bytes of a file that a record binds
    assert head._bound_read(path, plain_sha(raw)) == raw, "with its own digest a file is read"
    for what, digest in (("no digest", "digest"), ("an empty text", ""), ("a digest cut short", plain_sha(raw)[:-1]),
                         ("null", None)):
        # operator-stated: 49, "refuses a digest that is none"
        assert called(head._bound_read, path, digest)[0] == REFUSED, "a digest that is none is refused: " + what
    # operator-stated: 49, "and other bytes"
    assert called(head._bound_read, path, plain_sha(raw + b"\n"))[0] == REFUSED, "the digest of other bytes is refused"


# ---------------------------------------------------------------------------------------------------------------------
# More for the cases 22, 26 to 30, 33 and 48.
# ---------------------------------------------------------------------------------------------------------------------

def test_22_the_bytes_of_a_name_that_is_no_nonce():
    # By their bytes in UTF-8: capital letters before small ones, U+FF21 before U+1F600, a name before a longer one.
    for first, second in (("Zulu", "alfa"), ("\uff21", "\U0001f600"), ("run-1", "run-10"), ("run-1", "run-1.a"), ("", "a")):
        for pairs in (
            [(first, run_with_one_request_twice("x", 0)), (second, run_with_open_member("y", 2))],
            [(second, run_with_open_member("y", 2)), (first, run_with_one_request_twice("x", 0))],
        ):
            # README 2: "The nonces come in the order of their bytes"; "a member of `runs` whose name is no nonce" counts too
            assert order_text(pairs) == TEXT_REQUEST_TWICE, "the order of the bytes: " + exact([first, second])


def test_26_the_steps_before_the_fourth():
    config = prior(runNonces=[LONG_NONCE])
    event = bind_changed(config, LONG_NONCE, CASE_A, "s one", peerQualificationDigest=sealed_digest("another peer"))
    answers, _ = transcript(config, [STATUS, event])
    # README 3, steps 1 to 3 as in v3; V3: "Must equal it (fatal)"
    assert answers[-1] == {"fatal": "PEER_QUALIFICATION_MISMATCH"}, "1 and 4: another peer ends the generation"
    config = configuration()
    right = bind_frame(config, LONG_NONCE, CASE_A, "s one")
    armed = [STATUS, right, arm_frame(config, "s one", 1, "GET", PAIR[0])]
    answers, _ = transcript(config, armed + [bind_frame(config, LONG_NONCE, CASE_A, "s one")])
    # README 3, step 3 as in v3; V3: refused "until every action of the bound execution is terminal and sealed"
    assert answers[-1]["response"] == {"result": "REFUSED", "reason": "ACTION_OUTSTANDING"}, "3 and 4: an open action is first"
    answers, _ = transcript(config, armed + [EXPIRE, bind_frame(config, LONG_NONCE, CASE_B, "s two"),
                                             outcome_frame("s one", 1), bind_frame(config, LONG_NONCE, CASE_B, "s two")])
    # V3, decision 9: "the gate records the expiry, denies an armed action"
    assert answers[3] == {"denied": [1]}, "the end denies the armed action"
    # README 3: "The first step that applies gives the answer"
    assert answers[4]["response"]["reason"] == "ACTION_OUTSTANDING", "3 and 6e: the denied action is not sealed yet"
    # README 3, 6e
    assert answers[6]["response"]["reason"] == "UNKNOWN_BINDING", "with the action sealed step 6 is the first one"
    answers, _ = transcript(config, [STATUS, CLOSE, right])
    # README 3, step 2 as in v3
    assert answers[-1]["response"] == {"result": "REFUSED", "reason": "NOT_ACTIVE"}, "a closed gate binds nothing"


def test_27_a_case_of_another_nonce_an_empty_case_and_a_failed_record():
    config = configuration()
    b_request = config["runs"][LONG_NONCE]["cases"][CASE_B]["requestDigest"]
    answer, _ = last_answer(config, bind_changed(config, OTHER_NONCE, CASE_A, "t one", caseId=CASE_B, requestDigest=b_request))
    # README 3, 6c: "a case that the nonce does not list"
    assert answer == "UNKNOWN_BINDING", "a case that only another nonce lists is unknown for this one"
    config["runs"][OTHER_NONCE]["cases"][CASE_A]["manifests"] = []
    answers, end = transcript(config, [STATUS, bind_frame(config, OTHER_NONCE, CASE_A, "t two")])
    # README 2: "A nonce with one case may have an empty one"; README 3, step 10
    assert answers[1]["response"].get("caseManifestSetDigest") == "sha256:" + plain_sha(b"[]"), "the digest over no manifest"
    # README 3, step 10
    assert records_of(end, "BIND")[0][4:] == [[], []], "the BIND record of an empty case has two empty lists"
    config = configuration()
    answers, end = transcript(config, [STATUS, {"type": "STORAGE_FAIL_NEXT"}, bind_frame(config, LONG_NONCE, CASE_A, "t three"),
                                       RESTART])
    # README 3, step 10; V3: STORAGE_FAILURE
    assert answers[2]["response"] == {"result": "REFUSED", "reason": "STORAGE_FAILURE"}, "a BIND whose record fails is refused"
    # README 3, step 10; README 5.6: no BIND record, nothing bound
    assert records_of(end, "BIND") == [] and end["boundExecutionId"] is None, "without its record nothing is bound"
    # README 5.5: "the failure marker is there"
    assert answers[3] == {"restartState": "HELD"}, "after a failed record the restart is HELD"
    # README 5.6: "one pair, the generation and STORAGE_FAILURE"
    assert [list(pair) for pair in end["failureMarker"]] == [[GENERATION, "STORAGE_FAILURE"]], "the marker holds one pair"


def test_29_the_order_of_a_start_and_a_case_of_an_unknown_name():
    broken = spoiled(fault_9_absent)
    # README 5.1: "The order: the configuration; then the index and the files; then the comparison of the records"
    assert started(broken, [BIND_MISFIT], True) == (REFUSED, TEXT_PRIOR), "the configuration's fault comes before the misfit"
    # README 5.1: the same
    assert started(broken, [["TORN"]]) == (REFUSED, TEXT_PRIOR), "the configuration's fault comes before a torn record"
    config = configuration()
    cases = config["runs"][LONG_NONCE]["cases"]
    cases["SOME_CASE_OF_NOBODY"] = cases.pop(CASE_B)
    # README 2: an unknown caseId is not refused; README 5.2, Ba: "its nonce and its two lists are those of exactly one case"
    assert started(config, [BIND_B, DONE]) == (STATE, "CLOSED"), "the comparison looks at the lists, not at the case's name"
    moved = configuration()
    moved["manifests"][MANIFEST_B]["name"] = "another-name"
    # README 5.2, Ba: "and their identities, sorted"
    assert started(moved, [BIND_B, DONE]) == (REFUSED, TEXT_MISFIT), "the identities come from the signed profile"


def test_30_values_that_no_record_may_have():
    records = {
        "null": None, "a number": 5, "a text": "DRAIN_STARTED", "an empty object": {}, "a list in a list": [["DRAIN_STARTED"]],
        "an object as the kind": [{}], "null as the kind": [None], "true as the kind": [True],
        "a list as a state": ["DRAINED", ["CLOSED"]], "an object as a state": ["MAINT_OPEN", {}],
        "a list as a reason": ["INVALIDATED", ["EXPIRY"], "INVALIDATED"], "an object as a reason": ["CLOSED", {}, "CLOSED"],
        "a list as a classification": ["SEALED", 1, [], True], "an object as a classification": ["TERMINAL", 1, {}, True, {}],
        "a list as a verb": ["ARM", 1, [], PAIR[0], None, TEMPLATE], "a list as aborted": ["TERMINAL", 1, "IO_AMBIGUOUS", True,
                                                                                          {"aborted": []}],
        "a list as a prior": changed(FORWARDED, 8, []), "a list as an operation": changed(FORWARDED, 2, ["CREATE"]),
        "an empty version": changed(TERMINAL, 4, delivered(observedResourceVersion="")),
        "a prior with a version of 65 signs": changed(FORWARDED, 8, dict(PRIOR, resourceVersion="3" * 65)),
        "a prior with a UID of 129 signs": changed(FORWARDED, 8, dict(PRIOR, uid="u" * 129)),
        "a digest in capital letters": changed(FORWARDED, 7, UPPER),
    }
    for what, record in records.items():
        # README 5.3: "a wrong type"; README 5.5: "No journal ends the model in a program error"
        assert whole_or_torn(record) == "torn", "a malformed record counts as torn: " + what
    texts = {
        "a zero with a sign": '["MAINT_ENDED","WRITE_END",-0,[]]', "a leading zero": '["LATE_UPSTREAM",01]',
        "NaN": '["MAINT_ENDED","WRITE_END",NaN,[]]', "Infinity": '["LATE_UPSTREAM",Infinity]',
        "two records in one": '["DRAIN_STARTED"]["DRAIN_STARTED"]', "a line end behind it": '["DRAIN_STARTED"]\n',
        "a byte order mark": '\ufeff["DRAIN_STARTED"]', "single quotes": "['DRAIN_STARTED']",
        "a comma too many": '["DRAIN_STARTED",]',
    }
    for what, text in texts.items():
        # README 6: "one list in canonical JSON", "no blanks"
        assert whole_or_torn(as_text(text)) == "torn", "a text that is not canonical counts as torn: " + what


HARD_TEXTS = {
    "a number of 5000 signs": '["LATE_UPSTREAM",1' + "0" * 5000 + "]",
    "100000 open brackets": "[" * 100000,
    "half a pair as an escape": '["WRITE_FORWARDED",1,"CREATE","v1","\\ud800",null,"n","' + RESULT + '",null]',
    "half a pair as a sign": '["WRITE_FORWARDED",1,"CREATE","v1","\ud800",null,"n","' + RESULT + '",null]',
}


@pytest.mark.parametrize("what", sorted(HARD_TEXTS))
def test_30_texts_that_are_hard_to_read(what):
    # README 5.5: "No journal ends the model in a program error"; README 5.3: "A malformed record counts as torn"
    assert whole_or_torn(as_text(HARD_TEXTS[what])) == "torn", "such a text counts as torn, the start is HELD: " + what


def test_30_every_http_status_near_a_border():
    for status in (99, 100, 101, 199, 200, 399, 400, 401, 404, 407, 408, 409, 450, 498, 499, 500, 503, 598, 599, 600):
        in_range = 100 <= status <= 599
        unknown = in_range and (status == 408 or not 400 <= status <= 499)
        for record, wanted in (
            (changed(TERMINAL, 4, delivered(httpStatus=status)), in_range),
            (["WRITE_TERMINAL", 1, "DELIVERED_RESULT", delivered(httpStatus=status)], in_range),
            (["TERMINAL", 1, "IO_AMBIGUOUS", False, dict(UNKNOWN, httpStatus=status)], unknown),
            (["WRITE_TERMINAL", 1, "IO_AMBIGUOUS", dict(UNKNOWN, httpStatus=status)], unknown),
        ):
            # README 6, the details of TERMINAL: "100 to 599", "but no 4xx other than 408"
            assert whole_or_torn(record) == ("whole" if wanted else "torn"), record[0] + " " + record[2] + " " + str(status)


def test_33_a_restart_with_an_open_action_and_a_second_restart():
    config = configuration()
    armed = [STATUS, bind_frame(config, LONG_NONCE, CASE_A, "v one"), arm_frame(config, "v one", 1, "GET", PAIR[0])]
    _, end = transcript(config, armed + [RESTART])
    entry = {"status": "TERMINAL", "classification": "NOT_FORWARDED", "admittedBeforeInvalidation": False, "sealed": False}
    # README 5.6, row ARM
    assert end["state"] == "HELD" and end["actions"] == {"1": entry}, "an armed action after a restart"
    sent = armed + exchange(config, LONG_NONCE, "v-conn", "GET", PAIR[0])
    answers, _ = transcript(config, sent)
    # operator-stated: SECTION-1.md 1.5, the answer of a REQUEST; V3, decision 6: A1
    assert answers[-1] == {"decision": "FORWARD", "actionId": 1}, "the right request is forwarded"
    _, end = transcript(config, sent + [RESTART])
    entry = dict(entry, classification="IO_AMBIGUOUS", admittedBeforeInvalidation=True)
    # README 5.6, row CONSUMED
    assert end["state"] == "HELD" and end["actions"] == {"1": entry}, "a consumed action after a restart"
    answers, end = transcript(config, [STATUS, CLOSE, RESTART, RESTART])
    # README 5.5: RESTARTED records a state
    assert answers[2:] == [{"restartState": "CLOSED"}] * 2, "a second restart gives the state of the first one"
    # README 5: "the journal gets one RESTARTED record"
    assert records_of(end, "RESTARTED") == [["RESTARTED", "CLOSED"]] * 2, "each restart writes one record"


def test_48_the_names_and_the_words_of_the_class_record():
    raw, side, *others = hunk_parts()
    write = in_form_of(raw)
    words, context = side["hunkClassVocabulary"], side["hunkClassContext"]
    # operator-stated: "there are five words in the vocabulary, `other` and `record` among them"
    assert "other" in words and "record" in words, "the two stated words stand in the vocabulary"
    # operator-stated: the table of the refusals, V6
    assert says(head.check_hunk_record, write(dict(side, hunkClassVocabulary=words[:-1])), *others) == V6_WORDS, "a word less"
    for name in context:
        held = context[name]
        other = held + "x" if isinstance(held, str) else (held + ["x"] if isinstance(held, list) else "x")
        broken = write(dict(side, hunkClassContext=dict(context, **{name: other})))
        # operator-stated: V6, "the hunk-class record's context is this step's names"
        assert says(head.check_hunk_record, broken, *others) == V6_CONTEXT, "another value in the context"
    broken = write(dict(side, hunkClassContext=dict(context, more="x")))
    # operator-stated: the same
    assert says(head.check_hunk_record, broken, *others) == V6_CONTEXT, "a member too many in the context"
