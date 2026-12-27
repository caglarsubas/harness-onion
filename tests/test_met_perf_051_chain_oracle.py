"""MET-PERF-051, the chain layer: an outside author's tests of what the step's head binds and what it refuses.

Written from the step's facts alone. The head validator is the only live file here; every other byte comes through it,
as the step had it. No message, name or parameter shows a path of the records: a row is named by its number in the
list sorted by name. No refusal's text leaves a test.
"""
from __future__ import annotations

import base64
import copy
import functools
import hashlib
import importlib.util
import itertools
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
_spec = importlib.util.spec_from_file_location("_na319_head", ROOT / "scripts/validate_met_perf_051.py")
head = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(head)

STEP = "MET-PERF-051"
BASE_COMMIT = "e3c23c533823de3dea7981d4617a1d7fd2484874"
AUTHORITY = "architecture/one-record-authority.json"
CLASS_RECORD = "architecture/chain-checkpoint/hunk-classes/319.json"
LEDGER = "architecture/chain-checkpoint/record.json"
PACKET = "task-packets/MET-PERF-051.yaml"
OLDER_PACKET = "task-packets/MET-036.yaml"
HEAD_NAME = "scripts/validate_met_perf_051.py"
MODULE = "ci/pytest_diagnostics.py"
DIGEST_TEST = "tests/test_diagnostic_repair.py"
COMMANDS_SHA256 = "023acc114d43d3211f11ab42adf17bef58642da22877293d7df6f10c5a158466"

CHANGED_ROWS = {
    MODULE: (
        "289591d27e0b0e9d4918dc0c6989147d60b400dfd682d64a228031d278b19576",
        "d7b7c9a4c89a9b7286d96fedb42d6c75fac1aabed63cb2e432191a7340f73cec",
    ),
    "tests/test_pytest_diagnostics.py": (
        "e9fb71a91f3b7ba1a8d8ddd9c311605fe9304f7b3d7b58dccf2ba758a34fddc7",
        "2881b5e7487c88f7ca58da1774dcc6805948348d17c752db76fbdf4c2e7684ac",
    ),
    DIGEST_TEST: (
        "a9a8f405fdfc2f6c937b93a4bacdd6edca7e57c5b5125cb00d5ce0ab4f00d93c",
        "81520a2c2dc0529fc7668a0215da509c3c86ba6213d846496df54106b7dae5b8",
    ),
}
CLOSED_ROW = (
    "83c6cd5a989c2ccd7fd293b73e75feea37232dfa91565fd2268ead20f25fb90f",
    "9703f10c45485419a6a55c94953995c93bdbcbaeb3cbe9f680e29fd4d1e30b63",
)
NEW_ROWS = {
    "architecture/diagnostic-one-record/README.md": "28be5c9add259c3090b979b779aa8404b41a6860356f40447306382b262adebf",
    "architecture/diagnostic-one-record/limits.json": (
        "5880909cba821af22022e353f28ce8627cd9e0155188f8feb746a5324f21d424"
    ),
}
OUTSIDE_TEST_SHA256 = "8474074343052b2336198a058781f995b0104b917eef150265dd009af8e28416"
NEIGHBOURS = {
    "conftest.py": "ca9230511c1c4c14aed3099fb82733900491893c70538b644a3f4d33aa304fad",
    "ci/chain_checkpoint.py": "8c8789073698f4e7441b6fda6e7fae8675ad9e8cdd3b30c1a4471809fdc874a0",
    "ci/parallel_suite.py": "3781c13371a31363cecc13dd381c80f8532a78488b2c412ebc4e85c38bf99cd3",
    "architecture/diagnostic-caps/README.md": "8216ec1b3e12bbce15fead83884517251db77d3034ee63e7a92c24591f4af4bf",
    "architecture/diagnostic-caps/limits.json": "5b95b1a42bc15a4de3a8f74e7520ee09da94a15ddd00ef2e8da2c738ca4f0a2c",
    "architecture/diagnostic-end-only/README.md": "8cfcf561f55bea00b7ac970ef4baa1e48798dfde731aadc88c39456e49e10965",
    "architecture/diagnostic-end-only/boundaries.json": (
        "973dd3b6f843d8a83e2fcc0cc600aa1013a4d23c6363aa5636437594c525b792"
    ),
}

V1_SEVEN = "MET-PERF-051 V1 the packet files are exactly the seven"
V1_BYTES = "MET-PERF-051 V1 a packet file's bytes equal its pinned digest:"
E2_BYTES = "MET-PERF-051 E2 the base files equal their base bytes"
E2_NAMES = "MET-PERF-051 E2 this step changes no base file"
V2_FOUR = "MET-PERF-051 V2 the changed packet files are exactly the four"
V2_BYTES = "MET-PERF-051 V2 a changed packet file gives its older bytes back:"
E3_ONLY = "MET-PERF-051 E3 class-other hunks fall only on the named files"
E3_CARRIES = "MET-PERF-051 E3 the named file carries its authored hunk:"
E3_LINES = "MET-PERF-051 E3 an authored hunk lies at its named lines:"
E3_SPANS = "MET-PERF-051 E3 every named span has its authored hunk:"
E3_FORM = "MET-PERF-051 E3 the named file's reverse hunks are well formed:"
V6_CLOSED ="MET-PERF-051 V6 the hunk-class record is closed and names this layer's authority"
V6_WORDS = "MET-PERF-051 V6 the hunk-class record's vocabulary and rule digest are v2.5's"
V6_CONTEXT = "MET-PERF-051 V6 the hunk-class record's context is this step's names"
V6_FILES = "MET-PERF-051 V6 the hunk-class record lists one class per hunk for exactly the changed files"
V6_CLASS = "MET-PERF-051 V6 a recorded class re-checks by position:"
RIDER = "the registry differs from the base by exactly the MET-PERF-051 packet rider"
COMMANDS = "acceptance commands:"
BOUND = "MET-PERF-051 reviewed bytes are bound:"
NO_DIGEST = "MET-PERF-051 bound read:"
DRIFT = "MET-PERF-051 bound file drift:"
UNREVIEWED = "unreviewed current source:"
SMALLEST = "canonical byte-minimal inverse hunks:"


# Helpers. None of them that asserts takes data as an argument, because a failing call would print it.

def refused(call, start):
    try:
        call()
    except ValueError as err:
        return str(err).startswith(start)
    except Exception:
        return False
    return False


def passes(call):
    try:
        return call() is None
    except Exception:
        return False


def quiet(call):
    """The call's value, or None if it raises; what it raised goes nowhere."""
    try:
        return call()
    except Exception:
        return None


def sha256(raw):
    return hashlib.sha256(raw).hexdigest() if isinstance(raw, bytes) else None


def is_digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def decoded(row):
    """A changed row's hunks as (at, removed bytes, inserted bytes); none at all if one of them is malformed."""
    return quiet(lambda: [
        (
            hunk["at"],
            base64.b64decode(hunk["removeBase64"], validate=True),
            base64.b64decode(hunk["insertBase64"], validate=True),
        )
        for hunk in row["reverseHunks"]
    ]) or []


def own_undo(after, hunks):
    """The bytes before the step, from the step's bytes and the hunks alone."""
    pieces, end = [], 0
    for at, gone, back in hunks:
        pieces += [after[end:at], back]
        end = at + len(gone)
    return b"".join([*pieces, after[end:]])


def rise(hunks, size):
    """True if the hunks stand in rising order, touch no byte twice and end inside the file."""
    end, last = 0, -1
    for at, gone, _ in hunks:
        if type(at) is not int or at < end or at <= last:
            return False
        end, last = at + len(gone), at
    return end <= size


def older_places(hunks):
    """Where each hunk stands in the bytes before the step."""
    shift, places = 0, []
    for at, gone, back in hunks:
        places.append(at + shift)
        shift += len(back) - len(gone)
    return places


def line_of(raw, place):
    return raw.count(b"\n", 0, place) + 1


def whole_numbers(node):
    """Every whole number in a nest of plain containers."""
    if type(node) is int:
        return [node]
    if isinstance(node, dict):
        return whole_numbers(list(node.values()))
    if isinstance(node, (list, tuple, set, frozenset, range)):
        return [number for part in node for number in whole_numbers(part)]
    return []


def exchanged(files, one, other):
    swapped = dict(files)
    swapped[one], swapped[other] = files[other], files[one]
    return swapped


def without(files, name):
    return {key: value for key, value in files.items() if key != name}


def renamed(files, name):
    return {(key + ".other" if key == name else key): value for key, value in files.items()}


def written(node, indent, marks, plain, end):
    return (json.dumps(node, indent=indent, separators=marks, ensure_ascii=plain) + end).encode("utf-8")


def writer_for(raw):
    """The JSON form in which plain data gives these very bytes, else the usual one."""
    node = json.loads(raw)
    for indent, marks, plain, end in itertools.product(
        (2, None, 1, 4), (None, (",", ":")), (True, False), ("\n", "")
    ):
        write = functools.partial(written, indent=indent, marks=marks, plain=plain, end=end)
        if write(node) == raw:
            return write
    return functools.partial(written, indent=2, marks=None, plain=True, end="\n")


def three_of(names):
    """The first, the middle and the last of some names, sorted."""
    ordered = sorted(names)
    return sorted({ordered[0], ordered[len(ordered) // 2], ordered[-1]})


# The records, each read once; every reader below hands out a copy.

@functools.lru_cache(maxsize=None)
def _authority_once():
    return quiet(head.authority)


def authority():
    data = _authority_once()
    ok = isinstance(data, dict)
    assert ok, "The authority comes back from the head as a dict."
    return copy.deepcopy(data)


@functools.lru_cache(maxsize=None)
def _afters_once():
    rows = _authority_once()["changedFiles"]
    return {name: quiet(lambda: head._bound_read(name, rows[name]["afterSha256"])) for name in rows}


def afters():
    data = quiet(_afters_once)
    ok = isinstance(data, dict) and all(isinstance(raw, bytes) for raw in data.values())
    assert ok, "The bytes of every changed file come back under the digest of after."
    return dict(data)


@functools.lru_cache(maxsize=None)
def _side_raw_once():
    return quiet(lambda: head._bound_read(CLASS_RECORD, _authority_once()["newFiles"][CLASS_RECORD]))


def side_raw():
    raw = _side_raw_once()
    ok = isinstance(raw, bytes)
    assert ok, "The class record comes back under the digest that the authority gives it."
    return raw


def side():
    data = quiet(lambda: json.loads(_side_raw_once()))
    ok = isinstance(data, dict) and isinstance(data.get("classes"), dict)
    assert ok, "The class record is JSON with the hunks' classes in it."
    return data


@functools.lru_cache(maxsize=None)
def _side_rule_once():
    record = _authority_once()
    good = json.loads(_side_raw_once())
    rule = head._era_rule(head.READER_PATH, head.READER_NAME)
    context = head._v24_context(copy.deepcopy(record), copy.deepcopy(good["hunkClassContext"]))
    return rule.classify, context, good["hunkClassRuleSha256"]


def class_record_check():
    """The check of the class record, with everything but the record's own bytes as the step has it."""
    parts = quiet(_side_rule_once)
    ok = parts is not None
    assert ok, "The class record's rule and context come back from the head."
    classify, context, rule_digest = parts
    changed, step_bytes = authority()["changedFiles"], afters()
    return lambda raw: head.check_hunk_record(raw, changed, step_bytes, classify, context, rule_digest)


@functools.lru_cache(maxsize=None)
def _errata_befores_once():
    step_bytes = _afters_once()
    return {name: head._undo_this_layer(name, step_bytes[name]) for name in head.ERRATA_LINES}


def errata_befores():
    data = quiet(_errata_befores_once)
    ok = isinstance(data, dict)
    assert ok, "The named files' bytes before the step come back from the head."
    return dict(data)


@functools.lru_cache(maxsize=None)
def _packets_once():
    return tuple(quiet(lambda: head.safe_load(head.reviewed_bytes(name))) for name in (PACKET, OLDER_PACKET))


def packet():
    data = _packets_once()[0]
    ok = isinstance(data, dict)
    assert ok, "The step's packet comes back as plain data."
    return copy.deepcopy(data)


def older_packet():
    data = _packets_once()[1]
    ok = isinstance(data, dict)
    assert ok, "The predecessor's packet comes back as plain data."
    return copy.deepcopy(data)


@functools.lru_cache(maxsize=None)
def _packet_files_once():
    return {name: head._verified(name) for name in head.PACKET_FILES}


def packet_files():
    data = quiet(_packet_files_once)
    ok = isinstance(data, dict)
    assert ok, "The packet files come back from the head's reader."
    return dict(data)


@functools.lru_cache(maxsize=None)
def _base_files_once():
    return {name: head.reviewed_bytes(name) for name in head.BASE_FILES}


def base_files():
    data = quiet(_base_files_once)
    ok = isinstance(data, dict)
    assert ok, "The base files come back from the head's reader."
    return dict(data)


@functools.lru_cache(maxsize=None)
def _older_files_once():
    return {name: head._undo_this_layer(name, head._verified(name)) for name in head.OLDER_SHA256}


def older_files():
    data = quiet(_older_files_once)
    ok = isinstance(data, dict)
    assert ok, "The four changed packet files' older bytes come back from the head."
    return dict(data)


@functools.lru_cache(maxsize=None)
def _registry_once():
    return head._verified(head.REGISTRY_PATH), {head.PACKET_BRIEF: head._verified(head.PACKET_BRIEF)}


def registry():
    data = quiet(_registry_once)
    ok = data is not None
    assert ok, "The registry and the packet's brief come back from the head's reader."
    return data[0], dict(data[1])


# 1. The authority.

def test_the_authority_has_exactly_its_members():
    ok = set(authority()) == {
        "schemaVersion", "authorityPacket", "acceptedBase", "baselinePackets", "packetSha256", "changedFiles",
        "newFiles", "validatorNormalizedSha256",
    }
    assert ok, "The authority has the eight members of a step without products and no other."


def test_the_authority_names_its_packet_and_its_base():
    record = authority()
    ok = record["authorityPacket"] == STEP
    assert ok, "The authority is the authority of MET-PERF-051."
    ok = record["acceptedBase"] == BASE_COMMIT
    assert ok, "The authority's accepted base is the base commit of the step."


def test_the_baseline_is_the_354_packets_before_the_step():
    baseline = authority()["baselinePackets"]
    ok = len(baseline) == 354
    assert ok, "354 packets stand before the step."
    ok = "MET-036" in baseline
    assert ok, "The predecessor MET-036 is one of the packets before the step."
    ok = STEP not in baseline
    assert ok, "The step's own packet is not one of the packets before it."
    ok = all(is_digest(value) for value in baseline.values())
    assert ok, "Every packet before the step stands with a SHA-256."


def test_the_predecessor_has_its_baseline_digest():
    ok = sha256(quiet(lambda: head.reviewed_bytes(OLDER_PACKET))) == authority()["baselinePackets"]["MET-036"]
    assert ok, "The predecessor's YAML has the digest that the baseline gives it."


def test_the_authority_binds_the_packet_and_the_head_binds_the_authority():
    record = authority()
    ok = sha256(quiet(lambda: head._bound_read(PACKET, record["packetSha256"]))) == record["packetSha256"]
    assert ok, "The packet's YAML has the digest that the authority gives it."
    ok = is_digest(record["validatorNormalizedSha256"])
    assert ok, "The head stands in the authority with a SHA-256."
    raw = quiet(lambda: head.reviewed_bytes(AUTHORITY))
    ok = sha256(raw) == head.AUTHORITY_SHA256
    assert ok, "The authority's bytes have the digest that the head gives them."
    ok = quiet(lambda: json.loads(raw)) == record
    assert ok, "The authority is what its own bytes say."


def test_the_packet_has_its_facts():
    data = packet()
    ok = data["id"] == STEP and data["repository"] == "Harness-Engineering"
    assert ok, "The packet is MET-PERF-051 of Harness-Engineering."
    ok = data["predecessors"] == ["MET-036"]
    assert ok, "The packet's one predecessor is MET-036."
    ok = data["prefetchCommands"] == []
    assert ok, "The packet has no prefetch command."


def test_no_path_is_both_changed_and_new():
    record = authority()
    ok = not set(record["changedFiles"]) & set(record["newFiles"])
    assert ok, "No path is both a changed and a new file."


def test_the_steps_own_three_files_are_in_neither_list():
    record = authority()
    for own in (AUTHORITY, HEAD_NAME, PACKET):
        ok = own not in record["changedFiles"] and own not in record["newFiles"]
        assert ok, "The authority, the head and the packet's YAML are bound elsewhere and stand in neither list."


def test_each_new_file_has_its_digest():
    new = authority()["newFiles"]
    bad = [
        number for number, name in enumerate(sorted(new))
        if not is_digest(new[name]) or sha256(quiet(lambda: head._bound_read(name, new[name]))) != new[name]
    ]
    ok = bool(new) and not bad
    assert ok, f"Each new file has its digest; not so in rows {bad} of newFiles, sorted by name."


def test_each_changed_row_has_exactly_its_members():
    changed = authority()["changedFiles"]
    bad = []
    for number, name in enumerate(sorted(changed)):
        row = changed[name]
        good = set(row) == {"afterSha256", "beforeSha256", "reverseHunks"}
        good = good and is_digest(row["afterSha256"]) and is_digest(row["beforeSha256"])
        good = good and row["afterSha256"] != row["beforeSha256"] and bool(row["reverseHunks"])
        good = good and all(set(hunk) == {"at", "removeBase64", "insertBase64"} for hunk in row["reverseHunks"])
        if not good:
            bad.append(number)
    ok = bool(changed) and not bad
    assert ok, f"A changed file has two digests that differ and its hunks; not so in rows {bad} of changedFiles."


def test_the_class_record_is_a_new_file_of_the_step():
    ok = CLASS_RECORD in authority()["newFiles"]
    assert ok, "The step's class record is one of its new files."
    ok = head.HUNK_RECORD_PATH == CLASS_RECORD
    assert ok, "The head reads the class record of slot 319."


# 2. The pins.

@pytest.mark.parametrize("number", range(1, len(CHANGED_ROWS) + 1))
def test_a_changed_file_of_the_step_has_its_digests(number):
    name, digests = [*CHANGED_ROWS.items()][number - 1]
    row = authority()["changedFiles"].get(name, {})
    ok = (row.get("beforeSha256"), row.get("afterSha256")) == digests
    assert ok, "The authority gives this changed file its digests before and after the step."
    ok = sha256(quiet(lambda: head._verified(name))) == digests[1]
    assert ok, "The head pins this changed file at its digest after the step."
    ok = sha256(quiet(lambda: head.reviewed_bytes(name))) == digests[1]
    assert ok, "The reviewed bytes of this changed file are the step's."


@pytest.mark.parametrize("number", range(1, len(NEW_ROWS) + 1))
def test_a_new_file_of_the_step_has_its_digest(number):
    name, digest = [*NEW_ROWS.items()][number - 1]
    ok = authority()["newFiles"].get(name) == digest
    assert ok, "The authority gives this new file its digest."
    ok = sha256(quiet(lambda: head._verified(name))) == digest
    assert ok, "The head pins this new file at its digest."
    ok = sha256(quiet(lambda: head.reviewed_bytes(name))) == digest
    assert ok, "The reviewed bytes of this new file are the step's."


def test_exactly_one_changed_row_is_the_closed_file():
    changed = authority()["changedFiles"]
    rows = [name for name, row in changed.items() if (row["beforeSha256"], row["afterSha256"]) == CLOSED_ROW]
    ok = len(rows) == 1
    assert ok, "Exactly one changed row has the closed file's two digests."
    ok = sha256(quiet(lambda: head._verified(rows[0]))) == CLOSED_ROW[1]
    assert ok, "The head pins the closed file at its digest after the step."


def test_exactly_one_new_row_is_the_outside_test_file():
    new = authority()["newFiles"]
    rows = [name for name, digest in new.items() if digest == OUTSIDE_TEST_SHA256]
    ok = len(rows) == 1
    assert ok, "Exactly one new row has the digest of the outside author's new test file."
    ok = sha256(quiet(lambda: head._verified(rows[0]))) == OUTSIDE_TEST_SHA256
    assert ok, "The head pins the outside author's new test file at its digest."


def test_the_neighbours_stay():
    record = authority()
    for number, name in enumerate(NEIGHBOURS, 1):
        ok = sha256(quiet(lambda: head._verified(name))) == NEIGHBOURS[name]
        assert ok, f"The head pins neighbour {number} of the table at the digest that it had before the step."
        ok = name not in record["changedFiles"] and name not in record["newFiles"]
        assert ok, f"Neighbour {number} of the table is neither a changed nor a new file."


# 3. The pins refuse.

def test_the_packet_files_are_the_seven_of_the_step():
    files = packet_files()
    wanted = [after for _, after in CHANGED_ROWS.values()] + [CLOSED_ROW[1], *NEW_ROWS.values(), OUTSIDE_TEST_SHA256]
    ok = sorted(sha256(raw) for raw in files.values()) == sorted(wanted)
    assert ok, "The packet files are the four changed and the three new files of the step, by their digests."
    ok = passes(lambda: head.check_packet_files(files))
    assert ok, "The seven packet files pass as the step has them."


def test_a_packet_file_with_one_byte_more_is_refused():
    files = packet_files()
    for name in sorted(files):
        broken = dict(files, **{name: files[name] + b"\n"})
        ok = broken != files
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: head.check_packet_files(broken), V1_BYTES)
        assert ok, "One byte more in any one of the seven packet files is refused."


def test_another_set_of_packet_files_is_refused():
    files = packet_files()
    faults = [without(files, name) for name in sorted(files)] + [renamed(files, name) for name in sorted(files)]
    faults.append(dict(files, **{"architecture/diagnostic-one-record/one-more.json": b"{}\n"}))
    for broken in faults:
        ok = set(broken) != set(files)
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: head.check_packet_files(broken), V1_SEVEN)
        assert ok, "A packet file less, one more, or one under another name is refused."


def test_two_packet_files_with_exchanged_bytes_are_refused():
    files = packet_files()
    for one, other in itertools.combinations(sorted(files), 2):
        broken = exchanged(files, one, other)
        ok = broken != files
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: head.check_packet_files(broken), V1_BYTES)
        assert ok, "Two packet files with each other's bytes are refused."


def test_the_base_files_hold_the_neighbours_and_pass():
    files, record = base_files(), authority()
    ok = all(sha256(files.get(name)) == digest for name, digest in NEIGHBOURS.items())
    assert ok, "Each neighbour is a base file and has its digest."
    ok = passes(lambda: head.check_base_files(files, record["changedFiles"], record["newFiles"]))
    assert ok, "The base files pass as the step has them."


def test_a_base_file_with_one_byte_more_is_refused():
    files, record = base_files(), authority()
    for name in sorted(files):
        broken = dict(files, **{name: files[name] + b"\n"})
        ok = broken != files
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: head.check_base_files(broken, record["changedFiles"], record["newFiles"]), E2_BYTES)
        assert ok, "One byte more in any one of the base files is refused."


def test_another_set_of_base_files_is_refused():
    files, record = base_files(), authority()
    faults = [without(files, name) for name in sorted(files)] + [renamed(files, name) for name in sorted(files)]
    faults.append(dict(files, **{"architecture/diagnostic-caps/one-more.json": b"{}\n"}))
    for broken in faults:
        ok = set(broken) != set(files)
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: head.check_base_files(broken, record["changedFiles"], record["newFiles"]), E2_BYTES)
        assert ok, "A base file less, one more, or one under another name is refused."


def test_two_base_files_with_exchanged_bytes_are_refused():
    files, record = base_files(), authority()
    for one, other in itertools.combinations(sorted(files), 2):
        broken = exchanged(files, one, other)
        ok = broken != files
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: head.check_base_files(broken, record["changedFiles"], record["newFiles"]), E2_BYTES)
        assert ok, "Two base files with each other's bytes are refused."


def test_a_base_file_named_as_changed_is_refused():
    files, record = base_files(), authority()
    changed, new = record["changedFiles"], record["newFiles"]
    for name in sorted(files):
        broken = dict(changed, **{name: copy.deepcopy(changed[MODULE])})
        ok = set(broken) != set(changed)
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: head.check_base_files(files, broken, new), E2_NAMES)
        assert ok, "A base file that is named as a changed file is refused."


def test_a_base_file_named_as_new_is_refused():
    files, record = base_files(), authority()
    changed, new = record["changedFiles"], record["newFiles"]
    for name in sorted(files):
        broken = dict(new, **{name: sha256(files[name])})
        ok = set(broken) != set(new)
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: head.check_base_files(files, changed, broken), E2_NAMES)
        assert ok, "A base file that is named as a new file is refused."


# 4. The reverse hunks.

def test_the_hunks_rise_and_the_removed_bytes_stand_at_their_place():
    changed, step_bytes = authority()["changedFiles"], afters()
    bad = []
    for number, name in enumerate(sorted(changed)):
        after, hunks = step_bytes[name], decoded(changed[name])
        good = len(hunks) == len(changed[name]["reverseHunks"]) and rise(hunks, len(after))
        good = good and all(after[at:at + len(gone)] == gone and gone != back for at, gone, back in hunks)
        if not good:
            bad.append(number)
    ok = not bad
    assert ok, f"Hunks rise, touch no byte twice and stand on their removed bytes; not so in rows {bad}."


def test_the_hunks_alone_give_the_older_bytes():
    changed, step_bytes = authority()["changedFiles"], afters()
    bad = [
        number for number, name in enumerate(sorted(changed))
        if sha256(own_undo(step_bytes[name], decoded(changed[name]))) != changed[name]["beforeSha256"]
    ]
    ok = not bad
    assert ok, f"The hunks alone lead from after to before; not so in rows {bad} of changedFiles, sorted by name."


def test_the_head_gives_the_older_bytes():
    changed, step_bytes = authority()["changedFiles"], afters()
    bad = [
        number for number, name in enumerate(sorted(changed))
        if sha256(quiet(lambda: head._undo_this_layer(name, step_bytes[name]))) != changed[name]["beforeSha256"]
    ]
    ok = not bad
    assert ok, f"The head leads from after to before; not so in rows {bad} of changedFiles, sorted by name."


def test_older_bytes_come_back_as_they_are():
    changed, step_bytes = authority()["changedFiles"], afters()
    bad = []
    for number, name in enumerate(sorted(changed)):
        before = own_undo(step_bytes[name], decoded(changed[name]))
        if quiet(lambda: head._undo_this_layer(name, before)) != before:
            bad.append(number)
    ok = not bad
    assert ok, f"A changed file's older bytes come back as they are; not so in rows {bad} of changedFiles."


def test_other_bytes_of_a_changed_file_are_refused():
    changed, step_bytes = authority()["changedFiles"], afters()
    bad = []
    for number, name in enumerate(sorted(changed)):
        after = step_bytes[name]
        before = own_undo(after, decoded(changed[name]))
        for broken in (after + b"\n", before + b"\n"):
            if broken in (after, before) or not refused(lambda: head._undo_this_layer(name, broken), UNREVIEWED):
                bad.append(number)
    ok = not bad
    assert ok, f"One byte more than after or before is refused; not so in rows {bad} of changedFiles."


def test_a_path_that_did_not_change_comes_back_as_it_is():
    files = base_files()
    for name in NEIGHBOURS:
        ok = quiet(lambda: head._undo_this_layer(name, files[name])) == files[name]
        assert ok, "The bytes of a path that the step did not change come back as they are."


# 5. The list of allowed paths.

def test_the_allowed_paths_are_the_steps_files_each_once():
    allowed, record = packet()["allowedPaths"], authority()
    ok = len(allowed) == len(set(allowed))
    assert ok, "Each allowed path stands once."
    ok = set(allowed) == {*record["changedFiles"], *record["newFiles"], AUTHORITY, HEAD_NAME, PACKET}
    assert ok, "The allowed paths are the changed and the new files, the authority, the head and the packet's YAML."


def test_below_ci_only_the_module_is_allowed():
    ok = [name for name in packet()["allowedPaths"] if name.startswith("ci/")] == [MODULE]
    assert ok, "Below ci/ the step changes the diagnostics module alone."


def test_nothing_is_allowed_below_a_guarded_folder():
    allowed = packet()["allowedPaths"]
    for folder in (".github/", "schemas/", "policies/", "legal/"):
        ok = not any(name.startswith(folder) for name in allowed)
        assert ok, f"The step has no path below {folder}."


def test_the_ledger_is_not_allowed():
    ok = LEDGER not in packet()["allowedPaths"]
    assert ok, "The chain checkpoint's ledger is not a file of the step."


# 6. The class record.

def test_the_class_record_passes_as_it_is():
    check, raw = class_record_check(), side_raw()
    ok = passes(lambda: check(raw))
    assert ok, "The class record passes as the step has it."
    ok = passes(lambda: check(writer_for(raw)(side())))
    assert ok, "The class record passes when its plain data is written again, so a fault below is the only change."


def test_the_class_record_has_one_word_for_each_hunk():
    data, changed = side(), authority()["changedFiles"]
    classes = data["classes"]
    ok = set(classes) == set(changed)
    assert ok, "The class record lists exactly the changed files."
    bad = [
        number for number, name in enumerate(sorted(changed))
        if len(classes[name]) != len(changed[name]["reverseHunks"])
    ]
    ok = not bad
    assert ok, f"The class record has one word for each hunk; not so in rows {bad} of changedFiles, sorted by name."


def test_a_class_record_with_another_member_is_refused():
    check, write, data = class_record_check(), writer_for(side_raw()), side()
    data["note"] = "one more"
    broken = write(data)
    ok = broken != side_raw()
    assert ok, "The broken input differs from the good one."
    ok = refused(lambda: check(broken), V6_CLOSED)
    assert ok, "A class record with another member is refused."


def test_a_class_record_of_another_authority_is_refused():
    check, write, data = class_record_check(), writer_for(side_raw()), side()
    members = [member for member, value in data.items() if value == AUTHORITY]
    ok = len(members) == 1
    assert ok, "One member of the class record names the step's authority."
    data[members[0]] = "architecture/another-authority.json"
    broken = write(data)
    ok = broken != side_raw()
    assert ok, "The broken input differs from the good one."
    ok = refused(lambda: check(broken), V6_CLOSED)
    assert ok, "A class record that names another authority is refused."


def test_a_class_record_with_a_word_more_in_its_vocabulary_is_refused():
    check, write, data = class_record_check(), writer_for(side_raw()), side()
    members = [
        member for member, value in data.items()
        if member != "classes" and isinstance(value, list) and "other" in value
    ]
    ok = len(members) == 1
    assert ok, "One member of the class record is its vocabulary, a list with the word other."
    data[members[0]].append("one-more")
    broken = write(data)
    ok = broken != side_raw()
    assert ok, "The broken input differs from the good one."
    ok = refused(lambda: check(broken), V6_WORDS)
    assert ok, "A class record with a word more in its vocabulary is refused."


def test_a_class_record_of_another_rule_is_refused():
    check, write, data = class_record_check(), writer_for(side_raw()), side()
    data["hunkClassRuleSha256"] = "0" * 64
    broken = write(data)
    ok = broken != side_raw()
    assert ok, "The broken input differs from the good one."
    ok = refused(lambda: check(broken), V6_WORDS)
    assert ok, "A class record with another digest of the rule is refused."


@pytest.mark.parametrize("steps", [[True, 1], [1, 1.0], [1, 2]], ids=["true", "float", "two"])
def test_a_class_record_with_other_steps_is_refused(steps):
    check, write, data = class_record_check(), writer_for(side_raw()), side()
    context = data["hunkClassContext"]
    ok = "steps" in context and [(type(value), value) for value in context["steps"]] == [(int, 1), (int, 1)]
    assert ok, "The class record's steps are the whole numbers 1 and 1."
    context["steps"] = list(steps)
    broken = write(data)
    ok = broken != side_raw()
    assert ok, "The broken input differs from the good one."
    ok = refused(lambda: check(broken), V6_CONTEXT)
    assert ok, "Steps that are not the whole numbers 1 and 1 are refused, also where they count as equal."


def altered(value):
    """Another value of the same kind."""
    if isinstance(value, str):
        return value + "x"
    if isinstance(value, dict):
        return {**value, "x": "x"}
    if isinstance(value, list):
        return [*value, "x"]
    return [value]


def test_a_class_record_with_another_context_is_refused():
    check, write, good = class_record_check(), writer_for(side_raw()), side_raw()
    faults = []
    for member, value in side()["hunkClassContext"].items():
        data = side()
        data["hunkClassContext"][member] = altered(value)
        faults.append(write(data))
        data = side()
        del data["hunkClassContext"][member]
        faults.append(write(data))
    ok = bool(faults)
    assert ok, "The class record's context has members."
    for broken in faults:
        ok = broken != good
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: check(broken), V6_CONTEXT)
        assert ok, "A context with a member that is lost or that holds another value is refused."


def test_a_class_record_with_other_files_is_refused():
    check, write, good = class_record_check(), writer_for(side_raw()), side_raw()
    faults = []
    for name in three_of(side()["classes"]):
        data = side()
        del data["classes"][name]
        faults.append(write(data))
    data = side()
    data["classes"]["conftest.py"] = ["record"]
    faults.append(write(data))
    for broken in faults:
        ok = broken != good
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: check(broken), V6_FILES)
        assert ok, "A class record that leaves out a changed file, or has one that did not change, is refused."


def test_a_class_record_with_a_word_less_or_more_is_refused():
    check, write, good = class_record_check(), writer_for(side_raw()), side_raw()
    faults = []
    for name in three_of(side()["classes"]):
        data = side()
        data["classes"][name].pop()
        faults.append(write(data))
        data = side()
        data["classes"][name].append(data["classes"][name][-1])
        faults.append(write(data))
    for broken in faults:
        ok = broken != good
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: check(broken), V6_FILES)
        assert ok, "A class record with a word less or a word more than the file has hunks is refused."


def test_a_class_record_with_a_word_replaced_is_refused():
    check, write, good = class_record_check(), writer_for(side_raw()), side_raw()
    classes = side()["classes"]
    words = ["other", *sorted({word for row in classes.values() for word in row} - {"other"})]
    ok = len(words) > 1
    assert ok, "The class record uses more than one word."
    faults = []
    for name in three_of(set(classes) - set(head.ERRATA_LINES)):
        for place in sorted({0, len(classes[name]) - 1}):
            others = [word for word in words if word != classes[name][place]]
            data = side()
            data["classes"][name][place] = others[len(faults) % len(others)]
            faults.append(write(data))
    for broken in faults:
        ok = broken != good
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: check(broken), V6_CLASS)
        assert ok, "A recorded word that is not the hunk's class is refused, at a file's first and at its last hunk."


# 7. The authored hunks.

def test_the_authored_hunks_pass_and_stand_at_the_named_files_alone():
    classes, changed, befores = side()["classes"], authority()["changedFiles"], errata_befores()
    ok = {name for name, row in classes.items() if "other" in row} == set(befores)
    assert ok, "The word other stands at the named files and nowhere else."
    ok = passes(lambda: head.check_errata(classes, changed, befores))
    assert ok, "The authored hunks pass as the step has them."


def test_the_word_other_at_a_file_that_is_not_named_is_refused():
    changed, befores, good = authority()["changedFiles"], errata_befores(), side()["classes"]
    for name in three_of(set(good) - set(befores)):
        classes = copy.deepcopy(good)
        classes[name][0] = "other"
        ok = classes != good
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: head.check_errata(classes, changed, befores), E3_ONLY)
        assert ok, "The word other at a file that is not named is refused."


def test_a_named_file_without_its_authored_hunk_is_refused():
    changed, befores, good = authority()["changedFiles"], errata_befores(), side()["classes"]
    for name in sorted(befores):
        classes = copy.deepcopy(good)
        classes[name] = ["record" if word == "other" else word for word in good.get(name, [])]
        ok = classes != good
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: head.check_errata(classes, changed, befores), E3_CARRIES)
        assert ok, "A named file whose word other became record is refused."


def test_a_named_span_without_its_authored_hunk_is_refused():
    changed, befores, good = authority()["changedFiles"], errata_befores(), side()["classes"]
    tried = 0
    for name in sorted(befores):
        spans = [(min(span), max(span)) for span in head.ERRATA_LINES[name]]
        lines = [line_of(befores[name], place) for place in older_places(decoded(changed.get(name, {})))]
        rows = list(zip(good.get(name, []), lines))
        ok = all(any(first <= line <= last for first, last in spans) for word, line in rows if word == "other")
        assert ok, "Every authored hunk lies within the lines that are named for its file."
        for first, last in three_of(spans) if len(spans) > 1 else ():
            classes = copy.deepcopy(good)
            classes[name] = ["record" if word == "other" and first <= line <= last else word for word, line in rows]
            ok = classes != good
            assert ok, "The broken input differs from the good one."
            ok = refused(lambda: head.check_errata(classes, changed, befores), E3_SPANS)
            assert ok, "A named span whose word other became record is refused, also when the file has others."
            tried += 1
    ok = tried > 0
    assert ok, "A named file has more than one named span."


def test_a_malformed_hunk_of_a_named_file_is_refused():
    classes, changed, befores = side()["classes"], authority()["changedFiles"], errata_befores()
    place = classes[DIGEST_TEST].index("other")
    for member in ("at", "removeBase64", "insertBase64"):
        broken = copy.deepcopy(changed)
        del broken[DIGEST_TEST]["reverseHunks"][place][member]
        ok = broken != changed
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: head.check_errata(classes, broken, befores), E3_FORM)
        assert ok, "A named file's hunk without one of its members is refused."


@pytest.mark.parametrize("way", [-1, 1], ids=["above", "below"])
def test_an_authored_hunk_off_its_line_is_refused(way):
    classes, changed, befores = side()["classes"], authority()["changedFiles"], errata_befores()
    ok = DIGEST_TEST in befores
    assert ok, "The test file whose one line names the module's digest is a named file."
    before, hunks = befores[DIGEST_TEST], decoded(changed[DIGEST_TEST])
    old_digest = CHANGED_ROWS[MODULE][0].encode()
    lines = [number for number, text in enumerate(before.split(b"\n"), 1) if old_digest in text]
    ok = len(lines) == 1
    assert ok, "One line of the older test file names the module's older digest."
    line = lines[0]
    places = older_places(hunks)
    authored = [number for number, word in enumerate(classes[DIGEST_TEST]) if word == "other"]
    ok = bool(authored) and all(line_of(before, places[number]) == line for number in authored)
    assert ok, "The authored hunk lies on the line that names the module's older digest."
    ok = set(whole_numbers(head.ERRATA_LINES[DIGEST_TEST])) == {line}
    assert ok, "The head names this line and no other for the file."
    starts = [0, *(spot + 1 for spot, byte in enumerate(before) if byte == 10)]
    target = starts[line - 1 + way]
    ok = line_of(before, target) == line + way
    assert ok, "The new place lies on the next line, above or below."
    chosen = authored[0] if way < 0 else authored[-1]
    broken = copy.deepcopy(changed)
    broken[DIGEST_TEST]["reverseHunks"][chosen]["at"] += target - places[chosen]
    ok = broken != changed
    assert ok, "The broken input differs from the good one."
    ok = rise(decoded(broken[DIGEST_TEST]), len(afters()[DIGEST_TEST]))
    assert ok, "The moved hunk still stands in rising order and touches no other hunk."
    ok = refused(lambda: head.check_errata(classes, broken, befores), E3_LINES)
    assert ok, "An authored hunk one line off its named line is refused."


# 8. The registry.

def test_the_registry_ends_with_the_packets_rider_and_passes():
    raw, briefs = registry()
    data = json.loads(raw)
    row = data["briefs"][-1]
    ok = (row["kind"], row["series"], row["path"]) == ("PACKET", "MET-PERF-051/packet", head.PACKET_BRIEF)
    assert ok, "The registry's last row is the rider of this packet."
    ok = type(row["version"]) is int and row["version"] == 1
    assert ok, "The rider's version is the whole number 1."
    ok = sha256(briefs[head.PACKET_BRIEF]) in row.values()
    assert ok, "The rider holds the digest of the brief's bytes."
    ok = passes(lambda: head.check_registry(raw, briefs))
    assert ok, "The registry passes as the step has it."
    ok = passes(lambda: head.check_registry(writer_for(raw)(data), briefs))
    assert ok, "The registry passes when its plain data is written again, so a fault below is the only change."


def _no_rider(rows):
    rows.pop()


def _two_riders(rows):
    rows.append(copy.deepcopy(rows[-1]))


def _version_true(rows):
    rows[-1]["version"] = True


def _version_float(rows):
    rows[-1]["version"] = 1.0


def _older_row_changed(rows):
    rows[0]["version"] += 1


def _older_row_lost(rows):
    del rows[0]


@pytest.mark.parametrize(
    "fault", [_no_rider, _two_riders, _version_true, _version_float, _older_row_changed, _older_row_lost]
)
def test_a_registry_with_another_difference_is_refused(fault):
    raw, briefs = registry()
    data = json.loads(raw)
    fault(data["briefs"])
    broken = writer_for(raw)(data)
    ok = broken != raw
    assert ok, "The broken input differs from the good one."
    ok = refused(lambda: head.check_registry(broken, briefs), RIDER)
    assert ok, "The registry differs from the base by this packet's one rider, version 1, and by nothing else."


def test_a_registry_with_one_member_changed_is_refused():
    raw, briefs = registry()
    good, write = json.loads(raw), writer_for(raw)
    faults = []
    for place in (0, len(good["briefs"]) // 2, -2, -1):
        for member, value in good["briefs"][place].items():
            if isinstance(value, str):
                data = json.loads(raw)
                data["briefs"][place][member] = value + "x"
                faults.append(write(data))
    data = json.loads(raw)
    data["note"] = "one more"
    faults.append(write(data))
    for broken in faults:
        ok = broken != raw
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: head.check_registry(broken, briefs), RIDER)
        assert ok, "A member of an older row, of the rider or of the registry itself that differs is refused."


def test_a_rider_of_another_brief_is_refused():
    raw, briefs = registry()
    broken = {name: text + b"\n" for name, text in briefs.items()}
    ok = broken != briefs
    assert ok, "The broken input differs from the good one."
    ok = refused(lambda: head.check_registry(raw, broken), RIDER)
    assert ok, "A rider whose digest is not the digest of the brief's bytes is refused."


# 9. The acceptance commands.

def test_the_packets_commands_are_the_predecessors():
    commands, older = packet()["offlineAcceptanceCommands"], older_packet()["offlineAcceptanceCommands"]
    ok = isinstance(commands, list) and len(commands) == 64
    assert ok, "The packet has 64 acceptance commands."
    ok = commands == older
    assert ok, "The packet's commands are the predecessor's, word for word and in order."
    text = json.dumps(commands, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    ok = sha256(text.encode("utf-8")) == COMMANDS_SHA256
    assert ok, "The list of commands has its digest."
    ok = passes(lambda: head.check_commands(commands, older))
    assert ok, "The commands pass as the step has them."


def _one_lost(rows):
    del rows[len(rows) // 2]


def _last_lost(rows):
    rows.pop()


def _one_more(rows):
    rows.append(list(rows[-1]))


def _two_exchanged(rows):
    rows[1], rows[2] = rows[2], rows[1]


def _word_changed(rows):
    rows[-2][-1] += "x"


@pytest.mark.parametrize("fault", [_one_lost, _last_lost, _one_more, _two_exchanged, _word_changed])
def test_other_commands_are_refused(fault):
    good = older_packet()["offlineAcceptanceCommands"]
    broken = copy.deepcopy(good)
    fault(broken)
    ok = broken != good
    assert ok, "The broken input differs from the good one."
    ok = refused(lambda: head.check_commands(broken, good), COMMANDS)
    assert ok, "A packet with other commands than its predecessor is refused."
    ok = refused(lambda: head.check_commands(good, broken), COMMANDS)
    assert ok, "A predecessor with other commands than the packet is refused."
    ok = refused(lambda: head.check_commands(broken, copy.deepcopy(broken)), COMMANDS)
    assert ok, "The same fault in both lists is refused."


def test_commands_that_are_no_list_are_refused():
    good = older_packet()["offlineAcceptanceCommands"]
    for broken in (None, 64, json.dumps(good), dict(enumerate(good)), tuple(good)):
        ok = not isinstance(broken, list)
        assert ok, "The broken input is no list."
        ok = refused(lambda: head.check_commands(broken, good), COMMANDS)
        assert ok, "A value that is no list is refused as the packet's commands."
        ok = refused(lambda: head.check_commands(good, broken), COMMANDS)
        assert ok, "A value that is no list is refused as the predecessor's commands."
        ok = refused(lambda: head.check_commands(broken, copy.deepcopy(broken)), COMMANDS)
        assert ok, "A value that is no list is refused in both places at once."


# 10. The readers.

def test_the_reader_of_pinned_files_refuses_any_other_path():
    for name in ("README.md", "architecture/no-such-folder/no-such-file.json", "./conftest.py"):
        ok = refused(lambda: head._verified(name), BOUND)
        assert ok, "A path that the head does not pin is refused, whether the file exists or not."


def test_the_bound_reader_gives_the_bytes_of_the_right_digest():
    digest = CHANGED_ROWS[MODULE][1]
    ok = sha256(quiet(lambda: head._bound_read(MODULE, digest))) == digest
    assert ok, "The bound reader gives the bytes that have the digest."


def test_the_bound_reader_refuses_a_wrong_digest():
    for wrong in ("0" * 64, CHANGED_ROWS[MODULE][0], CHANGED_ROWS[DIGEST_TEST][1]):
        ok = wrong != CHANGED_ROWS[MODULE][1]
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: head._bound_read(MODULE, wrong), DRIFT)
        assert ok, "The bound reader refuses bytes that do not have the digest."


def test_the_bound_reader_refuses_a_value_that_is_no_digest():
    for value in (None, "", CHANGED_ROWS[MODULE][1][:-1]):
        ok = refused(lambda: head._bound_read(MODULE, value), NO_DIGEST)
        assert ok, "The bound reader refuses to read without a digest."


# 11. The older bytes.

def test_the_older_bytes_are_the_four_files_before_the_step():
    files = older_files()
    wanted = [before for before, _ in CHANGED_ROWS.values()] + [CLOSED_ROW[0]]
    ok = sorted(sha256(raw) for raw in files.values()) == sorted(wanted)
    assert ok, "The four changed packet files give back the bytes that they had before the step."
    ok = passes(lambda: head.check_older_bytes(files))
    assert ok, "The older bytes of the four files pass."


def test_an_older_file_with_one_byte_more_is_refused():
    files = older_files()
    for name in sorted(files):
        broken = dict(files, **{name: files[name] + b"\n"})
        ok = broken != files
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: head.check_older_bytes(broken), V2_BYTES)
        assert ok, "One byte more in any one of the four older files is refused."


def test_the_steps_own_bytes_are_no_older_bytes():
    files, now = older_files(), packet_files()
    for name in sorted(files):
        broken = dict(files, **{name: now.get(name)})
        ok = broken != files
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: head.check_older_bytes(broken), V2_BYTES)
        assert ok, "The step's own bytes in the place of the older ones are refused, for each of the four files."


def test_another_set_of_older_files_is_refused():
    files = older_files()
    faults = [without(files, name) for name in sorted(files)] + [renamed(files, name) for name in sorted(files)]
    faults.append(dict(files, **{"conftest.py": base_files()["conftest.py"]}))
    for broken in faults:
        ok = set(broken) != set(files)
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: head.check_older_bytes(broken), V2_FOUR)
        assert ok, "An older file less, one more, or one under another name is refused."


def test_older_bytes_that_are_no_dict_are_refused():
    files = older_files()
    for broken in (None, 4, "older", list(files.items()), sorted(files), set(files)):
        ok = not isinstance(broken, dict)
        assert ok, "The broken input is no dict."
        ok = refused(lambda: head.check_older_bytes(broken), V2_FOUR)
        assert ok, "A value that is no dict is refused as the older bytes."


# 12. The hunks are the smallest.

def test_the_heads_rules_are_the_authoritys_hunks():
    changed, rules = authority()["changedFiles"], head._PROJECTION_RULES
    ok = set(rules) == set(changed)
    assert ok, "The head has one rule for each changed file and no other."
    bad = []
    for number, name in enumerate(sorted(changed)):
        rule, row = rules[name], changed[name]
        good = (rule["beforeSha256"], rule["afterSha256"]) == (row["beforeSha256"], row["afterSha256"])
        if not good or [tuple(hunk) for hunk in rule["reverseHunks"]] != decoded(row):
            bad.append(number)
    ok = not bad
    assert ok, f"A rule holds the authority's digests and hunks; not so in rows {bad} of changedFiles."


def test_each_changed_file_has_the_smallest_hunks():
    step_bytes = afters()
    bad = [
        number for number, name in enumerate(sorted(step_bytes))
        if not passes(lambda: head.check_canonical_hunks(name, head._PROJECTION_RULES[name], step_bytes[name]))
    ]
    ok = not bad
    assert ok, f"Each changed file passes with its own hunks; not so in rows {bad} of changedFiles, sorted by name."


def test_no_hunk_gives_back_the_byte_that_it_took_at_an_end():
    changed = authority()["changedFiles"]
    bad = []
    for number, name in enumerate(sorted(changed)):
        pairs = [(gone, back) for _, gone, back in decoded(changed[name]) if gone and back]
        if any(gone[0] == back[0] or gone[-1] == back[-1] for gone, back in pairs):
            bad.append(number)
    ok = not bad
    assert ok, f"A smallest hunk begins and ends with a byte that differs; not so in rows {bad} of changedFiles."


def _roomy_hunk(hunks, size):
    """The number of the longest hunk with a free byte on both sides, two bytes or more to take and to give."""
    ends = [0, *(at + len(gone) for at, gone, _ in hunks)]
    begins = [*(at for at, _, _ in hunks[1:]), size]
    fit = [
        number for number, (at, gone, back) in enumerate(hunks)
        if at > ends[number] and at + len(gone) < begins[number] and min(len(gone), len(back)) > 1
    ]
    return max(fit, key=lambda number: len(hunks[number][1]), default=None)


def _wider(after, hunk, left, right):
    at, gone, back = hunk
    end = at + len(gone)
    return at - left, after[at - left:end + right], after[at - left:at] + back + after[end:end + right]


TWO_FILES = {"module": MODULE, "digest-line": DIGEST_TEST}


@pytest.mark.parametrize("which", [*TWO_FILES])
def test_wider_or_divided_hunks_are_refused(which):
    name = TWO_FILES[which]
    after, hunks = afters()[name], decoded(authority()["changedFiles"][name])
    rule, before = head._PROJECTION_RULES[name], own_undo(after, hunks)
    chosen = _roomy_hunk(hunks, len(after))
    ok = chosen is not None
    assert ok, "The file has a hunk with room on both sides."
    at, gone, back = hunks[chosen]
    others = [[_wider(after, hunks[chosen], left, right)] for left, right in ((1, 1), (1, 0), (0, 1))]
    others.append([(at, gone[:1], back[:1]), (at + 1, gone[1:], back[1:])])
    for other in others:
        broken = [*hunks[:chosen], *other, *hunks[chosen + 1:]]
        ok = broken != hunks and rise(broken, len(after)) and own_undo(after, broken) == before
        assert ok, "The other hunks differ from the good ones and still lead to the same older bytes."
        ok = refused(
            lambda: head.check_canonical_hunks(name, dict(rule, reverseHunks=tuple(broken)), after), SMALLEST
        )
        assert ok, "A hunk that is wider than it must be, or one that is written as two, is refused."


@pytest.mark.parametrize("which", [*TWO_FILES])
def test_a_hunk_with_one_inserted_byte_more_is_refused(which):
    name = TWO_FILES[which]
    after, hunks = afters()[name], decoded(authority()["changedFiles"][name])
    rule = head._PROJECTION_RULES[name]
    for chosen in sorted({0, len(hunks) - 1}):
        at, gone, back = hunks[chosen]
        broken = [*hunks[:chosen], (at, gone, back + b"x"), *hunks[chosen + 1:]]
        ok = broken != hunks
        assert ok, "The broken input differs from the good one."
        ok = refused(
            lambda: head.check_canonical_hunks(name, dict(rule, reverseHunks=tuple(broken)), after), SMALLEST
        )
        assert ok, "A hunk that gives back one byte more is refused."


@pytest.mark.parametrize("which", [*TWO_FILES])
def test_smallest_hunks_are_judged_on_the_steps_bytes_only(which):
    name = TWO_FILES[which]
    after = afters()[name]
    rule, before = head._PROJECTION_RULES[name], own_undo(after, decoded(authority()["changedFiles"][name]))
    for broken in (before, after.decode("utf-8"), None):
        ok = broken != after
        assert ok, "The broken input differs from the good one."
        ok = refused(lambda: head.check_canonical_hunks(name, rule, broken), UNREVIEWED)
        assert ok, "The older bytes, a text or nothing in the place of the step's bytes is refused."


# The head's own checks of 3, 6 to 8, 11 and 12 on the step.

@pytest.mark.parametrize(
    "subject",
    ["packet_files", "base_files", "hunk_record", "errata", "registry", "older_bytes", "canonical_hunks"],
)
def test_the_heads_own_check_passes_on_the_step(subject):
    check = getattr(head, "validate_" + subject, None)
    ok = callable(check)
    assert ok, "The head has its own run of this check."
    ok = passes(check)
    assert ok, "The head's own run of this check passes on the step."
