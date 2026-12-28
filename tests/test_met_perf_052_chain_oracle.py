"""The chain layer of MET-PERF-052 and its checks of the two guests, tested from the rules by an outside author."""

from __future__ import annotations

import base64
import copy
import functools
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

_spec = importlib.util.spec_from_file_location("_na320_head", ROOT / "scripts/validate_met_perf_052.py")
head = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(head)

# ---- the facts of the page ----

PACKET = "MET-PERF-052"
OLD_PACKET = "MET-PERF-051"
BASE_COMMIT = "cf4f3aeb9b6bcccc2b3faeb5ea7cc23424e20ca2"
BASE_PACKET_COUNT = 355
AUTHORITY_FILE = "architecture/runner-lanes-authority.json"
CLASS_RECORD_FILE = "architecture/chain-checkpoint/hunk-classes/320.json"
LEDGER_FILE = "architecture/chain-checkpoint/record.json"
OWN_SCRIPT = "scripts/validate_met_perf_052.py"
OWN_YAML = "task-packets/MET-PERF-052.yaml"

RUNNER = "ci/run_packet_argv.py"
SUITE = "ci/parallel_suite.py"
RUNNER_DOC = "docs/TRUSTED_RUNNER_CONTRACT.md"
SUITE_DOC = "docs/alpha-2/PARALLEL_SUITE_PERF035.md"
SUITE_TEST = "tests/test_parallel_suite.py"
PLAN_01 = "docs/repositories/01-mas-harness-contracts.md"
PLAN_04 = "docs/repositories/04-mas-harness-control-plane.md"
OWN_PLAN = "docs/repositories/00-harness-engineering.md"

# path: (digest before the step, digest after it)
CHANGED = {
    RUNNER: (
        "915413fe551afdde7f97a4e7fe2c6c32ee65b4ba6f7c6d13ed72dd7e4afe65c9",
        "445cf3595c17d352baa655f6ffd7b692bca98dd6be59f18f1415a94c24ae6437",
    ),
    SUITE: (
        "3781c13371a31363cecc13dd381c80f8532a78488b2c412ebc4e85c38bf99cd3",
        "87161bd09b796b36ef7e205f5ec1d52cbb1e88f521c212c5b26bd5735f0350b7",
    ),
    RUNNER_DOC: (
        "80baf65b67c0fcd245e46e217ad4b37b28518392409b69f701bd56f1686421a5",
        "3eee94797d8eef8aba3f109eb43cc7436258d3599abb429567b7c5b8383faab1",
    ),
    SUITE_DOC: (
        "2bbaf6640057580497db7121838578138280e0d1b1d983da06e1251f8d5a4a45",
        "ccab4b8ec2ec6885057046e1032c71a0a7c57ba08e2cb26dedfabefe9cd65da7",
    ),
    SUITE_TEST: (
        "2eb1b2a09d77479252d41f6038e872737399259e10ccf3fdfdd03169f2a4926a",
        "b4da9be01187d3600475e9e18d98f8472f0a39da7638a76a3a3b61ac9972037a",
    ),
    PLAN_01: (
        "f6b1c5b1ce040e8648558184769a92ba758381b297578ad7a090d6a1a3817822",
        "ab5365e88869f01c5d1f5304d6e8bf75b59e5e07399718b8989dee1c6aaf98c3",
    ),
    PLAN_04: (
        "4c2ce005ae944d8aad7a5091d423c4a8aec5c2999fd63971869c07cba7c21c92",
        "d56bd40a0ea74559b6bae3f0a2b6eb15fd4344c7e835023ef75fc3e69cefe3e0",
    ),
    OWN_PLAN: (
        "56692c53c6ed1e7d8e93c24318d7947c6e7df2a1b39b7bb82691fa2f74fb5ba3",
        "15de3aad67a037280a13ff867a76d9ac4dac27bea3f0366853714faac8a75f3e",
    ),
}
FIRST_FIVE = (RUNNER, SUITE, RUNNER_DOC, SUITE_DOC, SUITE_TEST)
OTHER_AUTHOR_DIGEST = "c133e7a26c003428353b2a0f8395a9fce61499a33073f3839fbab892917cedfc"

GUEST_A = "CON-PROTOCOL-001"
GUEST_B = "CTRL-SETUP-LATER-001"
BASE_A = "CON-TRANSPORT-001"
BASE_B = "CTRL-CONSOLE-HONEST-001"
CLOSURE = "CTRL-CLOSURE-001"
CLOSURE_DIGEST = "af5e87199e964d6063bec1dc97c121fb5b6fc32249debc3e2fd08b21981e2776"
CLOSURE_COMMAND_COUNT = 22
WARM = "PROHIBITED_DURING_IMPLEMENTATION"
GUESTS = {
    GUEST_A: {
        "yaml": "1cdd19a7c1cfc23d03706b99f522795d1f89e3610acb36645cd0df4c4ed51d25",
        "repository": "mas-harness-contracts",
        "branch": "codex/con-protocol-001-gateway-contracts",
        "predecessors": ["CON-TRANSPORT-001"],
        "comparator": BASE_A,
        "comparatorDigest": "96d3a53bc70d9bfc61ca818c5359dce087f2cf4e66d6d079c6d3abde2ff23b8d",
        "commit": "b039ff9a532682a9adf6016f44d2762a9351fab4",
        "pathsDigest": "880a949003d55aa96f6bfa93825cc5fd5a21044fe9da3e934486918c47e2d49f",
        "commandsDigest": "1346ca2b2ed62b54c872249d97b0cae291dd1c6288acc96e975bb0fa0d95a562",
        "commandCounts": (3, 3),
        "plan": PLAN_01,
        "itemLine": 183,
        "itemDigest": "b59c2b68a90ee0bae26b7ffb41e13e464e6e4d2b52b6037fada77ff330885a08",
    },
    GUEST_B: {
        "yaml": "f0b8940b89f95cba4446a4c32541d6228daf12ac550fb8b5385e052c8368f9ca",
        "repository": "mas-harness-control-plane",
        "branch": "codex/ctrl-setup-later-001-closed-setup",
        "predecessors": ["CTRL-TRANSPORT-002A", "CTRL-CLOSURE-001", "CTRL-CONSOLE-HONEST-001"],
        "comparator": BASE_B,
        "comparatorDigest": "bfa8a4f61dad2b85d4219551d927de01233470db374bd86b0b0e7dd0521a47a0",
        "commit": "7de9fc92d556d6a8e84bd958c866b11472d1cb6c",
        "pathsDigest": "7cda9e9d97195684906251dd4b59c8150fa305e5fbd7fed382e36d1db338c562",
        "commandsDigest": "239bc8da12d5f1bc3d8ee2594786a44c46a75d3536df8f5ed8fc0220863b46c6",
        "commandCounts": (26, 25),
        "plan": PLAN_04,
        "itemLine": 206,
        "itemDigest": "df0fc8a3745db8af91af9707097db3a4c53c90e061a7dab5d3f628ac4d27f578",
    },
}
GUEST_NAMES = (GUEST_A, GUEST_B)
GUEST_YAMLS = tuple("task-packets/" + guest + ".yaml" for guest in GUEST_NAMES)
OTHER_GUEST = {GUEST_A: GUEST_B, GUEST_B: GUEST_A}

OWN_ITEM_START = b"194. `MET-PERF-052`: "
OWN_ITEM_DIGEST = "ee9195af2c7fba6120cbcd9b9ae1fcc2095dee5ee334e24cde6134ee2ddaa89c"

COMMAND_COUNT = 64
COMMANDS_DIGEST = "023acc114d43d3211f11ab42adf17bef58642da22877293d7df6f10c5a158466"

NEIGHBOURS = {
    "ci/chain_checkpoint.py": "8c8789073698f4e7441b6fda6e7fae8675ad9e8cdd3b30c1a4471809fdc874a0",
    "ci/pytest_diagnostics.py": "d7b7c9a4c89a9b7286d96fedb42d6c75fac1aabed63cb2e432191a7340f73cec",
    "ci/test_offline_runner.py": "a1b8f6fcf76da3cd5077c4eb9708e16358f64b5669c338bdc271ef431cc4b53c",
    "ci/parallel_suite_weights.json": "8edb9776a4364a9fe8f2fb99677b96e41debc9cfdf8cc60fb3171547f036b07c",
    "scripts/run_validator.py": "5ec78da2a8d3b6cc0e59aa9059c0f91d219840d58b9366e7e2685f794fef0651",
    "architecture/chain-product-packets/rule.json": "5e6e6821eace0e50e416c21ab2e605a165b2e69e455cf3fa6b051f7db99fb4d4",
    "architecture/chain-inheritance/rule.json": "ed2a4d41df9a3624ee4c0d835bd1586b075dfe32feffd7eb0d09cce9731a9b10",
    "task-packets/CON-TRANSPORT-001.yaml": "96d3a53bc70d9bfc61ca818c5359dce087f2cf4e66d6d079c6d3abde2ff23b8d",
    "task-packets/CTRL-CONSOLE-HONEST-001.yaml": "bfa8a4f61dad2b85d4219551d927de01233470db374bd86b0b0e7dd0521a47a0",
}

VALIDATES = (
    "validate_packet_files",
    "validate_older_bytes",
    "validate_limit",
    "validate_products",
    "validate_plans",
    "validate_registry",
    "validate_comparators",
    "validate_records",
    "validate_base_files",
    "validate_errata",
    "validate_hunk_record",
    "validate_canonical_hunks",
)

# ---- how each refusal begins ----

PACKET_FILES_SET = "MET-PERF-052 V1 the packet files are exactly these"
PACKET_FILES_PIN = "MET-PERF-052 V1 a packet file's bytes equal its pinned digest:"
BASE_FILES_PIN = "MET-PERF-052 E2 the base files equal their base bytes"
BASE_FILES_STAY = "MET-PERF-052 E2 this step changes no base file"
OLDER_SET = "MET-PERF-052 V2 the changed files of the runner and the limit are exactly the five"
OLDER_PIN = "MET-PERF-052 V2 a changed file of the runner or the limit gives its older bytes back:"
LIMIT = "MET-PERF-052 L the suite's default limit is 2,400 s, in the module and on its page"
ERRATA_ONLY = "MET-PERF-052 E3 class-other hunks fall only on the named files"
ERRATA_CARRIES = "MET-PERF-052 E3 the named file carries its authored hunk:"
ERRATA_LIES = "MET-PERF-052 E3 an authored hunk lies at its named lines:"
ERRATA_EVERY = "MET-PERF-052 E3 every named span has its authored hunk:"
ERRATA_FORM = "MET-PERF-052 E3 the named file's reverse hunks are well formed:"
ERRATA_ANY = "MET-PERF-052 E3 "
RECORD_CLOSED = "MET-PERF-052 V6 the hunk-class record is closed and names this layer's authority"
RECORD_WORDS = "MET-PERF-052 V6 the hunk-class record's vocabulary and rule digest are v2.5's"
RECORD_CONTEXT = "MET-PERF-052 V6 the hunk-class record's context is this step's names"
RECORD_LISTS = "MET-PERF-052 V6 the hunk-class record lists one class per hunk for exactly the changed files"
RECORD_POSITION = "MET-PERF-052 V6 a recorded class re-checks by position:"
REGISTRY = "the registry differs from the base by exactly the MET-PERF-052 packet rider"
COMMANDS = "acceptance commands:"
PRODUCT_BYTES = "the product's bytes equal its pinned digest: "
PRODUCT_FACTS = "the product's facts are the frozen ones: "
KEY_ORDER = "a product keeps its predecessor's key order"
OWN_PATHS = "the meta packet's allowedPaths names every product"
PLAN = "the plan differs from the base by exactly its one new item: "
OWN_ITEM = "this repository's plan holds the MET-PERF-052 item once, naming every product"
OWNERSHIP = "the products add no ownership diagnostic:"
DISPATCH = "the dispatch chain closes every ownership diagnostic"
ONE_EACH = "one added YAML per repository"
BRANCHES = "exactly one YAML carries each product's branch"
COMPARATORS = "productComparators pins each product's comparator"
INHERITANCE = "the product keeps every command of its comparator, its last predecessor, in order: "
RULE_RECORDS = "R6 stays listed and the chain-inheritance records are at their pins"
VERIFIED = "MET-PERF-052 reviewed bytes are bound:"
BOUND_NONE = "MET-PERF-052 bound read:"
BOUND_DRIFT = "MET-PERF-052 bound file drift:"
UNREVIEWED = "unreviewed current source:"
CANONICAL = "canonical byte-minimal inverse hunks:"


# ---- helpers: none of them raises, so no closed text can reach a report ----


def refused(call, start):
    """True if the call is refused with a ValueError whose text begins with start; the text itself stays here."""
    try:
        call()
    except ValueError as err:
        return str(err).startswith(start)
    except Exception:
        return False
    return False


def accepted(call):
    """True if the check lets its input pass, that is, gives None."""
    try:
        return call() is None
    except Exception:
        return False


def quiet(call):
    """What the call gives, or None if it raises."""
    try:
        return call()
    except Exception:
        return None


def judge(good, cases, call, start):
    """The labels of the cases that equal the good input, and of those that are not refused as they must be."""
    same = [label for label, broken in cases if type(broken) is type(good) and repr(broken) == repr(good)]
    same += [] if cases else ["there is no case at all"]
    missed = [label for label, broken in cases if not refused(lambda: call(broken), start)]
    return same, missed


def settle(verdict, rule):
    """Both steps of a refusal: the input is broken, and the call refuses it."""
    same, missed = verdict
    differs = not same
    assert differs, f"{rule}: each broken input differs from the good one, but not: {same}"
    held = not missed
    assert held, f"{rule}: each broken input is refused with its own text, but not: {missed}"


def sha(data):
    return hashlib.sha256(data).hexdigest() if isinstance(data, bytes) else "no bytes"


def list_digest(value):
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_digest(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def other_hex(text, index):
    """The text with one hexadecimal sign changed."""
    index %= len(text)
    return text[:index] + ("0" if text[index] != "0" else "1") + text[index + 1 :]


def other_sign(line, start):
    """The bytes with one ASCII letter or digit changed, the first one at or behind start; else as they are."""
    for index in range(start, len(line)):
        if line[index : index + 1].isalnum():
            sign = b"x" if line[index : index + 1] != b"x" else b"y"
            return line[:index] + sign + line[index + 1 :]
    return line


def without(mapping, key):
    return {name: value for name, value in mapping.items() if name != key}


def exchanged(values, one, two):
    result = list(values)
    result[one], result[two] = result[two], result[one]
    return result


def in_order(part, whole):
    """True if every entry of part stands in whole, in the same order."""
    rest = iter(whole)
    return all(any(entry == other for other in rest) for entry in part)


def writer_of(raw):
    """A function that writes data in the form of raw, proven by writing raw's own data; None if there is none."""
    data = quiet(lambda: json.loads(raw))
    for indent, separators in ((2, None), (1, None), (4, None), (None, None), (None, (",", ":"))):
        for ascii_only in (False, True):
            for end in ("\n", ""):

                def write(value, indent=indent, separators=separators, ascii_only=ascii_only, end=end):
                    text = json.dumps(value, indent=indent, separators=separators, ensure_ascii=ascii_only)
                    return (text + end).encode("utf-8")

                if write(data) == raw:
                    return write
    return None


def edited(raw, change):
    """raw with one change of its data, all the rest byte for byte as it is; raw itself if that cannot be done."""

    def build():
        data = json.loads(raw)
        change(data)
        return writer_of(raw)(data)

    return quiet(build) or raw


@functools.lru_cache(maxsize=None)
def _authority_text():
    return json.dumps(quiet(head.authority))


def authority():
    return json.loads(_authority_text())


@functools.lru_cache(maxsize=None)
def reviewed(name):
    return quiet(lambda: head.reviewed_bytes(name))


@functools.lru_cache(maxsize=None)
def verified(name):
    return quiet(lambda: head._verified(name))


@functools.lru_cache(maxsize=None)
def older(name):
    return quiet(lambda: head._undo_this_layer(name, head.reviewed_bytes(name)))


@functools.lru_cache(maxsize=None)
def _packet(name):
    yaml_name = "task-packets/" + name + ".yaml"
    if name == CLOSURE:
        raw = quiet(lambda: head._bound_read(yaml_name, CLOSURE_DIGEST))
    elif name in (PACKET, OLD_PACKET):
        raw = reviewed(yaml_name)
    else:
        raw = verified(yaml_name)
    return quiet(lambda: head.safe_load(raw))


def packet_of(name):
    return copy.deepcopy(_packet(name))


def three_packets():
    return {name: packet_of(name) for name in (PACKET, GUEST_A, GUEST_B)}


def with_member(packet, member, value):
    """A copy of the packet with another value in one member, the order of its keys kept."""
    result = copy.deepcopy(packet)
    result[member] = value
    return result


def hunks_of(entry):
    """The hunks of one changed file as (at, removed bytes, inserted bytes); None if they are not of that form."""
    return quiet(
        lambda: [
            (
                hunk["at"],
                base64.b64decode(hunk["removeBase64"], validate=True),
                base64.b64decode(hunk["insertBase64"], validate=True),
            )
            for hunk in entry["reverseHunks"]
        ]
    )


def own_undo(after, hunks):
    """The older bytes from the hunks alone; None if the hunks do not rise, overlap, or do not fit the bytes."""
    if not isinstance(after, bytes) or hunks is None:
        return None
    pieces, end, last = [], 0, -1
    for at, removed, inserted in hunks:
        if type(at) is not int or at <= last or at < end or at + len(removed) > len(after):
            return None
        if after[at : at + len(removed)] != removed:
            return None
        pieces += [after[end:at], inserted]
        end, last = at + len(removed), at
    return b"".join([*pieces, after[end:]])


def places(hunks, before):
    """For each hunk its offset and its first line in the bytes of before, lines counted from 1; else nothing."""
    result, shift = [], 0
    if hunks is None or not isinstance(before, bytes):
        return result
    for at, removed, inserted in hunks:
        offset = at + shift
        result.append((offset, before.count(b"\n", 0, offset) + 1))
        shift += len(inserted) - len(removed)
    return result


def spans_of(name):
    return [tuple(span) for span in head.ERRATA_LINES[name]]


def in_span(line, span):
    first, last = span
    return first <= line <= max(first, last)


def rows(names):
    """Each name with its row, sorted by name; a report shows the row and never the name."""
    return list(enumerate(sorted(names), 1))


# ---- 1: the authority ----


def test_authority_has_its_members_and_facts():
    got = authority()
    members = {
        "schemaVersion",
        "authorityPacket",
        "acceptedBase",
        "baselinePackets",
        "packetSha256",
        "changedFiles",
        "newFiles",
        "validatorNormalizedSha256",
        "productPackets",
        "productComparators",
    }
    closed = set(got) == members
    assert closed, "The authority has exactly the ten members of the page."
    baseline = got["baselinePackets"]
    facts = {
        "authorityPacket": got["authorityPacket"] == PACKET,
        "acceptedBase": got["acceptedBase"] == BASE_COMMIT,
        "packetSha256": got["packetSha256"] == sha(reviewed(OWN_YAML)),
        "validatorNormalizedSha256": is_digest(got["validatorNormalizedSha256"]),
        "355 base packets": len(baseline) == BASE_PACKET_COUNT,
        "base digests": all(is_digest(value) for value in baseline.values()),
        "MET-PERF-051 on the base": OLD_PACKET in baseline,
        "the three new packets not on the base": not {PACKET, *GUEST_NAMES} & set(baseline),
        "CON-TRANSPORT-001 on the base": baseline.get(BASE_A) == GUESTS[GUEST_A]["comparatorDigest"],
        "CTRL-CONSOLE-HONEST-001 on the base": baseline.get(BASE_B) == GUESTS[GUEST_B]["comparatorDigest"],
        "CTRL-CLOSURE-001 on the base": baseline.get(CLOSURE) == CLOSURE_DIGEST,
    }
    wrong = [label for label, right in facts.items() if not right]
    right = not wrong
    assert right, f"The authority states the facts of the page, but not: {wrong}"


def test_authority_pins_both_guests_in_order():
    got = authority()
    packets = {name: facts["yaml"] for name, facts in GUESTS.items()}
    same_packets = got["productPackets"] == packets and list(got["productPackets"]) == list(GUEST_NAMES)
    assert same_packets, "productPackets holds guest A and guest B, in this order, with the digests of their YAML."
    pins = {
        name: {"packet": facts["comparator"], "sha256": facts["comparatorDigest"]} for name, facts in GUESTS.items()
    }
    same_pins = got["productComparators"] == pins and list(got["productComparators"]) == list(GUEST_NAMES)
    assert same_pins, "productComparators holds each guest's last predecessor with its base digest, in the order A, B."


def test_authority_lists_do_not_meet():
    got = authority()
    changed, new = set(got["changedFiles"]), set(got["newFiles"])
    apart = not changed & new
    assert apart, "No path is both a changed and a new file."
    own = {AUTHORITY_FILE, OWN_SCRIPT, OWN_YAML, *GUEST_YAMLS}
    outside = not own & (changed | new)
    assert outside, "The authority, the head and the three packets' YAML stand in neither list."
    listed = set(CHANGED) <= changed and CLASS_RECORD_FILE in new
    assert listed, "The changed files of the table are changed files, and the class record is a new file."


def test_each_new_file_has_its_digest():
    new = authority()["newFiles"]
    wrong = [
        row for row, name in rows(new) if sha(quiet(lambda: head._bound_read(name, new[name]))) != new[name]
    ]
    right = bool(new) and not wrong
    assert right, f"Each new file has the digest of the authority; not so the rows of newFiles, sorted by name: {wrong}"


# ---- 2: pins ----


@pytest.mark.parametrize("name", list(CHANGED))
def test_table_file_has_its_digests(name):
    before, after = CHANGED[name]
    entry = authority()["changedFiles"][name]
    pinned = sha(verified(name)) == after
    assert pinned, "A changed file of the table has the digest that the page gives for the step."
    stated = entry["beforeSha256"] == before and entry["afterSha256"] == after
    assert stated, "The authority gives a changed file of the table both digests of the page."
    back = sha(older(name)) == before
    assert back, "A changed file of the table gives its older bytes back."


@pytest.mark.parametrize("guest", GUEST_NAMES)
def test_guest_yaml_has_its_digest(guest):
    pinned = sha(verified("task-packets/" + guest + ".yaml")) == GUESTS[guest]["yaml"]
    assert pinned, "A guest's YAML has the digest of the page."


def test_other_authors_file_is_one_new_file():
    new = authority()["newFiles"]
    found = [name for name, digest in new.items() if digest == OTHER_AUTHOR_DIGEST]
    one = len(found) == 1
    assert one, "Exactly one new file has the digest of the other outside author's test file."
    pinned = sha(verified(found[0])) == OTHER_AUTHOR_DIGEST
    assert pinned, "The other outside author's test file has its digest, by the head's own reader."


@pytest.mark.parametrize("name", list(NEIGHBOURS))
def test_neighbour_stays(name):
    got = authority()
    pinned = sha(verified(name)) == NEIGHBOURS[name]
    assert pinned, "A neighbour has the digest of the page."
    stays = name not in got["changedFiles"] and name not in got["newFiles"]
    assert stays, "A neighbour is neither a changed nor a new file."


# ---- 3: pins refuse ----


def one_byte_more(files):
    longer = {name: data + b"\n" if isinstance(data, bytes) else data for name, data in files.items()}
    return [(f"row {row} with a byte more", {**files, name: longer[name]}) for row, name in rows(files)]


def one_file_less(files):
    return [(f"without row {row}", without(files, name)) for row, name in rows(files)]


def one_file_more(files):
    return [("one file more", {**files, "docs/na320-one-more.md": b"one more\n"})]


def two_exchanged(files):
    names = sorted(files)
    return [
        (f"rows {row} and {row + 1} exchanged", {**files, one: files[two], two: files[one]})
        for row, (one, two) in enumerate(zip(names, names[1:]), 1)
    ]


def packet_files():
    return {name: verified(name) for name in head.PACKET_FILES}


def base_files():
    return {name: verified(name) for name in head.BASE_FILES}


def test_packet_files_are_the_ten_of_the_page():
    files = packet_files()
    found = [name for name, digest in authority()["newFiles"].items() if digest == OTHER_AUTHOR_DIGEST]
    expected = {*FIRST_FIVE, PLAN_01, PLAN_04, *GUEST_YAMLS, *found}
    ten = set(files) == expected and len(list(head.PACKET_FILES)) == 10
    assert ten, "The packet files are the runner's five, plan 01, plan 04, the two guests and the new test file."
    passes = accepted(lambda: head.check_packet_files(files))
    assert passes, "The packet files of the step pass their check."


def test_packet_files_refuse_other_bytes():
    files = packet_files()
    cases = one_byte_more(files) + two_exchanged(files)
    settle(judge(files, cases, head.check_packet_files, PACKET_FILES_PIN), "Each packet file has its pinned digest")


def test_packet_files_refuse_another_set():
    files = packet_files()
    cases = one_file_less(files) + one_file_more(files)
    settle(judge(files, cases, head.check_packet_files, PACKET_FILES_SET), "The packet files are exactly the ten")


def test_base_files_pass():
    got = authority()
    files = base_files()
    passes = bool(files) and accepted(lambda: head.check_base_files(files, got["changedFiles"], got["newFiles"]))
    assert passes, "The base files of the step pass their check."


def test_base_files_refuse_other_bytes_and_another_set():
    got = authority()
    files = base_files()
    cases = one_byte_more(files) + two_exchanged(files) + one_file_less(files) + one_file_more(files)

    def call(broken):
        return head.check_base_files(broken, got["changedFiles"], got["newFiles"])

    settle(judge(files, cases, call, BASE_FILES_PIN), "The base files are exactly these, each with its base bytes")


def test_base_file_is_neither_changed_nor_new():
    got = authority()
    files = base_files()
    changed, new = got["changedFiles"], got["newFiles"]
    as_changed = [(f"row {row} as changed", {**changed, name: changed[RUNNER]}) for row, name in rows(files)]
    as_new = [(f"row {row} as new", {**new, name: sha(files[name])}) for row, name in rows(files)]
    settle(
        judge(changed, as_changed, lambda broken: head.check_base_files(files, broken, new), BASE_FILES_STAY),
        "No base file is a changed file",
    )
    settle(
        judge(new, as_new, lambda broken: head.check_base_files(files, changed, broken), BASE_FILES_STAY),
        "No base file is a new file",
    )


# ---- 4: reverse hunks ----


def test_hunks_alone_give_the_older_bytes():
    changed = authority()["changedFiles"]
    form, bytes_after, bytes_before = [], [], []
    for row, name in rows(changed):
        entry, after = changed[name], reviewed(name)
        if set(entry) != {"afterSha256", "beforeSha256", "reverseHunks"} or not hunks_of(entry):
            form.append(row)
        if sha(after) != entry["afterSha256"]:
            bytes_after.append(row)
        if sha(own_undo(after, hunks_of(entry))) != entry["beforeSha256"]:
            bytes_before.append(row)
    formed = not form
    assert formed, f"A changed file has two digests and its hunks; not so the rows of changedFiles, by name: {form}"
    current = not bytes_after
    assert current, f"A changed file has its digest after the step; not so the rows, by name: {bytes_after}"
    back = not bytes_before
    assert back, (
        "Hunks rise, do not overlap, find their removed bytes at their place and give the older bytes; "
        f"not so the rows of changedFiles, by name: {bytes_before}"
    )


def test_head_gives_the_older_bytes():
    changed = authority()["changedFiles"]
    wrong = [row for row, name in rows(changed) if sha(older(name)) != changed[name]["beforeSha256"]]
    right = bool(changed) and not wrong
    assert right, f"The head gives each changed file's older bytes back; not so the rows, by name: {wrong}"


def test_head_undoes_no_other_bytes():
    changed = authority()["changedFiles"]
    missed = []
    for row, name in rows(changed):
        for good in (reviewed(name), older(name)):
            broken = quiet(lambda: good + b"\n")
            known = broken is None or sha(broken) in (changed[name]["beforeSha256"], changed[name]["afterSha256"])
            if known or not refused(lambda: head._undo_this_layer(name, broken), UNREVIEWED):
                missed.append(row)
    held = not missed
    assert held, f"A changed file's bytes with one byte more are refused; not so the rows, by name: {missed}"


def test_head_leaves_older_and_unchanged_bytes_alone():
    changed = authority()["changedFiles"]
    moved = [
        row
        for row, name in rows(changed)
        if older(name) is None or quiet(lambda: head._undo_this_layer(name, older(name))) != older(name)
    ]
    kept = not moved
    assert kept, f"The bytes of before come back as they are; not so the rows of changedFiles, by name: {moved}"
    touched = [
        name
        for name in NEIGHBOURS
        if verified(name) is None or quiet(lambda: head._undo_this_layer(name, verified(name))) != verified(name)
    ]
    same = not touched
    assert same, f"The bytes of a path that did not change come back as they are; not so: {touched}"


# ---- 5: the list ----


def test_allowed_paths_are_exactly_the_steps_files():
    got, allowed = authority(), packet_of(PACKET)["allowedPaths"]
    expected = [*got["changedFiles"], *got["newFiles"], AUTHORITY_FILE, OWN_SCRIPT, OWN_YAML, *GUEST_YAMLS]
    once = len(allowed) == len(set(allowed))
    assert once, "Each path stands once in allowedPaths."
    exact = sorted(allowed) == sorted(expected)
    assert exact, "allowedPaths is the changed files, the new files, the authority, the head and the three YAML files."


def test_allowed_paths_keep_out_of_closed_areas():
    allowed = packet_of(PACKET)["allowedPaths"]
    transport = sorted(name for name in allowed if name.startswith("ci/")) == sorted([RUNNER, SUITE])
    assert transport, "Below ci/ the runner and the parallel suite alone are allowed."
    closed_areas = (".github/", "schemas/", "policies/", "legal/")
    areas = [area for area in closed_areas if any(name.startswith(area) for name in allowed)]
    clear = not areas
    assert clear, f"Nothing is allowed below the four closed areas, but there is below: {areas}"
    ledger = LEDGER_FILE not in allowed
    assert ledger, "The checkpoint's ledger is not in allowedPaths."


def test_own_packet_has_its_facts():
    own = packet_of(PACKET)
    facts = {
        "id": own["id"] == PACKET,
        "repository": own["repository"] == "Harness-Engineering",
        "predecessors": own["predecessors"] == [OLD_PACKET],
        "prefetchCommands": own["prefetchCommands"] == [],
    }
    wrong = [label for label, right in facts.items() if not right]
    right = not wrong
    assert right, f"This packet's YAML states the facts of the page, but not: {wrong}"


# ---- 6: the class record ----


@functools.lru_cache(maxsize=None)
def class_record():
    new = authority()["newFiles"]
    return quiet(lambda: head._bound_read(CLASS_RECORD_FILE, new[CLASS_RECORD_FILE]))


def _record_call():
    got = authority()
    changed = got["changedFiles"]
    side = json.loads(class_record())
    afters = {name: head._bound_read(name, entry["afterSha256"]) for name, entry in changed.items()}
    rule = head._era_rule(head.READER_PATH, head.READER_NAME)
    context = head._v24_context(got, side["hunkClassContext"])
    digest = side["hunkClassRuleSha256"]
    return lambda raw: head.check_hunk_record(raw, changed, afters, rule.classify, context, digest)


@functools.lru_cache(maxsize=None)
def record_call():
    return quiet(_record_call)


def record_cases(changes):
    return [(label, edited(class_record(), change)) for label, change in changes]


def test_class_record_passes_and_has_its_facts():
    raw = class_record()
    side, changed = json.loads(raw), authority()["changedFiles"]
    context = side["hunkClassContext"]
    facts = {
        "its path": head.HUNK_RECORD_PATH == CLASS_RECORD_FILE,
        "six members": set(side)
        == {
            "authorityPath",
            "hunkClassVocabulary",
            "hunkClassRuleSha256",
            "hunkClassContext",
            "classes",
            "outcomeStatements",
        },
        "authorityPath": side["authorityPath"] == AUTHORITY_FILE,
        "context members": set(context) == {"newPacket", "prevValidator", "prevTest", "steps", "countPairs"},
        "steps": repr(context["steps"]) == "[1, 3]",
        "countPairs": context["countPairs"] == [],
        "outcomeStatements": side["outcomeStatements"] == [],
        "files": set(side["classes"]) == set(changed),
        "one class per hunk": all(
            len(words) == len(changed.get(name, {"reverseHunks": ()})["reverseHunks"])
            for name, words in side["classes"].items()
        ),
        "words of the vocabulary": {word for words in side["classes"].values() for word in words}
        <= set(side["hunkClassVocabulary"]),
    }
    wrong = [label for label, right in facts.items() if not right]
    right = not wrong
    assert right, f"The class record states the facts of the page, but not: {wrong}"
    passes = accepted(lambda: record_call()(raw))
    assert passes, "The class record of the step passes its check."
    written = writer_of(raw) is not None
    assert written, "The class record can be written again byte for byte, so that a case changes one thing only."


def test_class_record_is_closed():
    changes = [
        ("another member", lambda side: side.update(note="one more")),
        ("another authority path", lambda side: side.update(authorityPath="architecture/another-authority.json")),
        ("an outcome statement", lambda side: side["outcomeStatements"].append("made-up statement")),
    ]
    verdict = judge(class_record(), record_cases(changes), record_call(), RECORD_CLOSED)
    settle(verdict, "The class record is closed and names this step's authority")


def test_class_record_keeps_its_vocabulary():
    changes = [
        ("a word more", lambda side: side["hunkClassVocabulary"].append("na320word")),
        ("a word less", lambda side: side["hunkClassVocabulary"].pop()),
        ("another digest", lambda side: side.update(hunkClassRuleSha256=other_hex(side["hunkClassRuleSha256"], 7))),
    ]
    verdict = judge(class_record(), record_cases(changes), record_call(), RECORD_WORDS)
    settle(verdict, "The vocabulary and the rule digest of the class record are the rule's own")


def test_class_record_keeps_its_context():
    def steps(value):
        return lambda side: side["hunkClassContext"].update(steps=value)

    changes = [
        ("steps [true, 3]", steps([True, 3])),
        ("steps [1, 3.0]", steps([1, 3.0])),
        ("steps [1, 2]", steps([1, 2])),
        ("an entry in countPairs", lambda side: side["hunkClassContext"]["countPairs"].append([355, 358])),
        ("another newPacket", lambda side: side["hunkClassContext"].update(newPacket=GUEST_A)),
        ("another prevValidator", lambda side: side["hunkClassContext"].update(prevValidator="made-up")),
        ("another prevTest", lambda side: side["hunkClassContext"].update(prevTest="made-up")),
    ]
    verdict = judge(class_record(), record_cases(changes), record_call(), RECORD_CONTEXT)
    settle(verdict, "The context of the class record is this step's own, by value and by type")


def test_class_record_lists_every_hunk():
    names = sorted(json.loads(class_record())["classes"])
    changes = []
    for row in (1, len(names) // 2, len(names)):
        name = names[row - 1]
        changes.append((f"without row {row}", lambda side, name=name: side["classes"].pop(name)))
        changes.append((f"row {row} with a word less", lambda side, name=name: side["classes"][name].pop()))
        changes.append((f"row {row} with a word more", lambda side, name=name: side["classes"][name].append("record")))
    changes.append(("a file more", lambda side: side["classes"].update({"docs/na320-one-more.md": ["record"]})))
    verdict = judge(class_record(), record_cases(changes), record_call(), RECORD_LISTS)
    settle(verdict, "The class record has one word for each hunk of exactly the changed files")


def test_class_record_words_are_checked_by_position():
    side = json.loads(class_record())
    vocabulary = list(side["hunkClassVocabulary"])
    first_place = {}
    for name in sorted(side["classes"]):
        for index, word in enumerate(side["classes"][name]):
            first_place.setdefault(word, (name, index))
    changes = []
    for word, (name, index) in sorted(first_place.items()):
        other = vocabulary[(vocabulary.index(word) + 1) % len(vocabulary)]

        def replace(data, name=name, index=index, other=other):
            data["classes"][name][index] = other

        changes.append((f"{word} replaced by {other}", replace))
    verdict = judge(class_record(), record_cases(changes), record_call(), RECORD_POSITION)
    settle(verdict, "Each recorded word is the class that the rule finds at that hunk")


# ---- 7: authored hunks ----


def errata_input():
    """The classes, the changed files and the older bytes of the named files, each a copy."""
    classes = json.loads(class_record())["classes"]
    befores = {name: older(name) for name in head.ERRATA_LINES}
    return classes, authority()["changedFiles"], befores


def test_authored_hunks_pass_and_lie_at_their_lines():
    classes, changed, befores = errata_input()
    named = set(head.ERRATA_LINES)
    strangers = [row for row, name in rows(classes) if name not in named and "other" in classes[name]]
    alone = not strangers
    assert alone, f"The word other stands only at the named files, but also at the rows, by name: {strangers}"
    astray = []
    for row, name in rows(named):
        lines = [
            line
            for word, (_, line) in zip(classes.get(name, []), places(hunks_of(changed.get(name)), befores[name]))
            if word == "other"
        ]
        spans = spans_of(name)
        fits = all(any(in_span(line, span) for span in spans) for line in lines)
        covered = all(any(in_span(line, span) for line in lines) for span in spans)
        if not (lines and fits and covered):
            astray.append(row)
    placed = not astray
    assert placed, f"Each authored hunk lies at a named span and each span has one; not so the named rows: {astray}"
    passes = accepted(lambda: head.check_errata(classes, changed, befores))
    assert passes, "The authored hunks of the step pass their check."


def test_other_at_a_file_that_is_not_named():
    classes, changed, befores = errata_input()
    free = [(row, name) for row, name in rows(classes) if name not in head.ERRATA_LINES]
    cases = [
        (f"row {row} with other", {**classes, name: ["other", *classes[name][1:]]})
        for row, name in (free[0], free[len(free) // 2], free[-1])
    ]
    verdict = judge(classes, cases, lambda broken: head.check_errata(broken, changed, befores), ERRATA_ONLY)
    settle(verdict, "An authored hunk stands only at a named file")


def test_named_file_keeps_its_authored_hunk():
    classes, changed, befores = errata_input()
    cases = [
        (f"named row {row}", {**classes, name: ["record" if w == "other" else w for w in classes.get(name, [])]})
        for row, name in rows(head.ERRATA_LINES)
    ]
    verdict = judge(classes, cases, lambda broken: head.check_errata(broken, changed, befores), ERRATA_CARRIES)
    settle(verdict, "A named file whose other became record is refused")


def test_each_named_span_keeps_its_authored_hunk():
    classes, changed, befores = errata_input()
    cases = []
    for row, name in rows(head.ERRATA_LINES):
        spans = spans_of(name)
        if len(spans) < 2:
            continue
        lines = [line for _, line in places(hunks_of(changed.get(name)), befores[name])]
        for number, span in enumerate(spans, 1):
            words = [
                "record" if word == "other" and in_span(line, span) else word
                for word, line in zip(classes.get(name, []), lines)
            ]
            cases.append((f"named row {row}, span {number}", {**classes, name: words}))
    verdict = judge(classes, cases, lambda broken: head.check_errata(broken, changed, befores), ERRATA_EVERY)
    settle(verdict, "A named span whose other became record is refused")


def moved(entry, index, offset, before):
    """The entry with one hunk moved to another offset of the older bytes, with the bytes that stand there."""
    hunks = hunks_of(entry)
    at, _, inserted = hunks[index]
    result = copy.deepcopy(entry)
    result["reverseHunks"][index]["at"] = at + offset - places(hunks, before)[index][0]
    old = before[offset : offset + len(inserted)]
    result["reverseHunks"][index]["insertBase64"] = base64.b64encode(old).decode("ascii")
    return result


def rising(hunks):
    ends = [at + len(removed) for at, removed, _ in hunks]
    return all(end < hunk[0] for end, hunk in zip(ends, hunks[1:]))


def test_authored_hunk_stays_at_its_line():
    classes, changed, befores = errata_input()
    before = befores[SUITE]
    offset = before.index(b"\nDEADLINE_SECONDS = 2100\n") + len(b"\nDEADLINE_SECONDS = 2")
    line = before.count(b"\n", 0, offset) + 1
    found = places(hunks_of(changed[SUITE]), before)
    named = (offset, line) in found and (line, line) in spans_of(SUITE)
    assert named, "The hunk of the limit lies at the line of DEADLINE_SECONDS, and that line is a named span."
    index = found.index((offset, line))
    authored = classes[SUITE][index] == "other"
    assert authored, "The hunk of the limit is an authored one."
    start = before.rindex(b"\n", 0, offset) + 1
    size = len(hunks_of(changed[SUITE])[index][2])
    above = start - 1 - size if b"\n" not in before[start - 1 - size : start - 1] else start - size
    below = before.index(b"\n", offset) + 1
    cases = []
    for label, target, wanted in (("the line above", above, line - 1), ("the line below", below, line + 1)):
        entry = moved(changed[SUITE], index, target, before)
        placed = places(hunks_of(entry), before)[index][1] == wanted and rising(hunks_of(entry))
        assert placed, "The moved hunk lies one line beside its own, and the hunks still rise."
        cases.append((label, {**changed, SUITE: entry}))
    verdict = judge(changed, cases, lambda broken: head.check_errata(classes, broken, befores), ERRATA_LIES)
    settle(verdict, "An authored hunk that is moved by one line is refused")


def test_named_files_hunks_are_well_formed():
    classes, changed, befores = errata_input()

    def with_first_hunk(**members):
        entry = copy.deepcopy(changed[SUITE])
        entry["reverseHunks"][0].update(members)
        return {**changed, SUITE: entry}

    def call(broken):
        return head.check_errata(classes, broken, befores)

    place = changed[SUITE]["reverseHunks"][0]["at"]
    cases = [
        ("a place that is a text", with_first_hunk(at=str(place))),
        ("old bytes that are no base64", with_first_hunk(insertBase64="*")),
    ]
    settle(judge(changed, cases, call, ERRATA_FORM), "The reverse hunks of a named file are well formed")
    # The page does not say which of the check's texts this one gets, so any text of the check will do.
    below = [("a place below zero", with_first_hunk(at=-1))]
    settle(judge(changed, below, call, ERRATA_ANY), "A named file's hunk has a place in the file")


@pytest.mark.parametrize("guest", GUEST_NAMES)
def test_authored_hunk_that_adds_a_line_stays_at_its_place(guest):
    classes, changed, befores = errata_input()
    plan, line = GUESTS[guest]["plan"], GUESTS[guest]["itemLine"]
    before = befores[plan]
    found = [number for _, number in places(hunks_of(changed[plan]), before)]
    named = found == [line] and (line, line - 1) in spans_of(plan) and classes[plan] == ["other"]
    assert named, "The plan's one hunk adds the item before the line of the page, and that place is a named span."
    lines = before.splitlines(keepends=True)
    cases = []
    for label, wanted in (("the line above", line - 1), ("the line below", line + 1)):
        entry = moved(changed[plan], 0, len(b"".join(lines[: wanted - 1])), before)
        placed = [number for _, number in places(hunks_of(entry), before)] == [wanted]
        assert placed, "The moved hunk adds its line one line beside its own place."
        cases.append((label, {**changed, plan: entry}))
    verdict = judge(changed, cases, lambda broken: head.check_errata(classes, broken, befores), ERRATA_LIES)
    settle(verdict, "An authored hunk that adds a line and is moved by one line is refused")


# ---- 8: the registry ----


def registry_input():
    return verified(head.REGISTRY_PATH), {head.PACKET_BRIEF: verified(head.PACKET_BRIEF)}


def test_registry_passes_with_its_one_rider():
    raw, briefs = registry_input()
    listed = json.loads(raw)["briefs"]
    rider = {
        "kind": "PACKET",
        "series": "MET-PERF-052/packet",
        "path": head.PACKET_BRIEF,
        "sha256": sha(briefs[head.PACKET_BRIEF]),
        "version": 1,
    }
    last = {member: listed[-1].get(member) for member in rider} == rider and type(listed[-1]["version"]) is int
    assert last, "The registry's last row is this packet's rider, version 1, with the digest of the brief."
    one = sum(row.get("series") == "MET-PERF-052/packet" for row in listed) == 1
    assert one, "The registry has one rider of this packet."
    passes = accepted(lambda: head.check_registry(raw, briefs))
    assert passes, "The registry of the step passes its check."
    written = writer_of(raw) is not None
    assert written, "The registry can be written again byte for byte, so that a case changes one thing only."


def test_registry_refuses_another_rider_or_row():
    raw, briefs = registry_input()

    def version(value):
        return lambda data: data["briefs"][-1].update(version=value)

    def digest(index):
        def change(data):
            row = data["briefs"][index]
            row["sha256"] = other_hex(row["sha256"], 5)

        return change

    changes = [
        ("no rider", lambda data: data["briefs"].pop()),
        ("two riders", lambda data: data["briefs"].append(dict(data["briefs"][-1]))),
        ("version true", version(True)),
        ("version 1.0", version(1.0)),
        ("the first row changed", digest(0)),
        ("the row before the rider changed", digest(-2)),
        ("an older row lost", lambda data: data["briefs"].pop(0)),
        ("the rider with another digest", digest(-1)),
        ("the rider of another kind", lambda data: data["briefs"][-1].update(kind="made-up")),
        ("the rider of another series", lambda data: data["briefs"][-1].update(series="MET-PERF-052/made-up")),
    ]
    cases = [(label, edited(raw, change)) for label, change in changes]
    verdict = judge(raw, cases, lambda broken: head.check_registry(broken, briefs), REGISTRY)
    settle(verdict, "The registry differs from the base by this packet's one rider alone")
    other = [("the brief with a byte more", {name: data + b"\n" for name, data in briefs.items()})]
    verdict = judge(briefs, other, lambda broken: head.check_registry(raw, broken), REGISTRY)
    settle(verdict, "The rider has the digest of the brief's bytes")


# ---- 9: the commands ----


def both_command_lists():
    return packet_of(PACKET)["offlineAcceptanceCommands"], packet_of(OLD_PACKET)["offlineAcceptanceCommands"]


def broken_commands(good):
    """One fault at a time, at the first, a middle and the last command."""
    cases = []
    for place in (0, len(good) // 2, len(good) - 1):
        beside = place - 1 if place else 1
        word = [*good[place][:-1], good[place][-1] + "x"]
        cases += [
            (f"command {place + 1} lost", good[:place] + good[place + 1 :]),
            (f"one more at {place + 1}", [*good[:place], ["uv", "run", "made-up"], *good[place:]]),
            (f"commands {place + 1} and {beside + 1} exchanged", exchanged(good, place, beside)),
            (f"a word of command {place + 1} changed", [*good[:place], word, *good[place + 1 :]]),
        ]
    cases.append(("one more behind the last", [*good, list(good[-1])]))
    return cases


def test_commands_are_the_older_packets():
    commands, expected = both_command_lists()
    same = type(commands) is list and commands == expected
    assert same, "The packet's commands are MET-PERF-051's, word for word and in order."
    count = len(commands) == COMMAND_COUNT
    assert count, "The packet has 64 commands."
    pinned = list_digest(commands) == COMMANDS_DIGEST
    assert pinned, "The list of commands has the digest of the page."
    passes = accepted(lambda: head.check_commands(commands, expected))
    assert passes, "The commands of the step pass their check."


def test_commands_refuse_a_fault_in_either_list():
    good, expected = both_command_lists()
    cases = broken_commands(good)
    settle(
        judge(good, cases, lambda broken: head.check_commands(broken, expected), COMMANDS),
        "The packet's commands with one fault are refused",
    )
    settle(
        judge(good, cases, lambda broken: head.check_commands(good, broken), COMMANDS),
        "The expected commands with one fault are refused",
    )


def test_commands_refuse_the_same_fault_in_both_lists():
    good, _ = both_command_lists()
    verdict = judge(
        good, broken_commands(good), lambda broken: head.check_commands(broken, copy.deepcopy(broken)), COMMANDS
    )
    settle(verdict, "The same fault in both lists is refused, for the digest of the list is frozen")


def test_commands_refuse_what_is_no_list():
    good, expected = both_command_lists()
    cases = [
        ("None", None),
        ("a text", json.dumps(good)),
        ("a dict", dict(enumerate(good))),
        ("a tuple", tuple(good)),
        ("a number", COMMAND_COUNT),
    ]
    settle(
        judge(good, cases, lambda broken: head.check_commands(broken, expected), COMMANDS),
        "A first argument that is no list is refused",
    )
    settle(
        judge(good, cases, lambda broken: head.check_commands(good, broken), COMMANDS),
        "A second argument that is no list is refused",
    )


# ---- 10: the readers ----


def test_readers_give_no_unbound_bytes():
    outside = [
        label
        for label, name in (("README.md", "README.md"), ("a path that does not exist", "docs/na320-not-there.md"))
        if not refused(lambda: head._verified(name), VERIFIED)
    ]
    bound = not outside
    assert bound, f"The head's reader refuses a path outside its list, but not: {outside}"


def test_bound_reader_wants_the_right_digest():
    before, after = CHANGED[RUNNER]
    good = sha(quiet(lambda: head._bound_read(RUNNER, after))) == after
    assert good, "The bound reader gives the bytes that have the digest."
    other = other_hex(after, -1)
    differs = after not in (other, before)
    assert differs, "The wrong digests differ from the right one."
    drift = refused(lambda: head._bound_read(RUNNER, other), BOUND_DRIFT)
    assert drift, "A digest with one sign changed is refused."
    stale = refused(lambda: head._bound_read(RUNNER, before), BOUND_DRIFT)
    assert stale, "The digest of the bytes before the step is refused."
    none = refused(lambda: head._bound_read(RUNNER, None), BOUND_NONE)
    assert none, "A read with no digest is refused."
    empty = refused(lambda: head._bound_read(RUNNER, ""), BOUND_NONE)
    assert empty, "A read with an empty text as its digest is refused."


# ---- 11: older bytes ----


def older_files():
    return {name: older(name) for name in FIRST_FIVE}


def test_older_bytes_pass():
    files = older_files()
    five = {name: CHANGED[name][0] for name in FIRST_FIVE}
    listed = set(head.OLDER_SHA256) == set(five)
    assert listed, "The head's older bytes are those of the first five files of the table."
    pinned = all(sha(files[name]) == digest for name, digest in five.items())
    assert pinned, "The five files give the older bytes of the page."
    passes = accepted(lambda: head.check_older_bytes(files))
    assert passes, "The older bytes of the five files pass their check."


def test_older_bytes_refuse_other_bytes():
    files = older_files()
    cases = one_byte_more(files)
    cases += [(f"row {row} as the step has it", {**files, name: reviewed(name)}) for row, name in rows(files)]
    settle(judge(files, cases, head.check_older_bytes, OLDER_PIN), "Each of the five gives its older bytes back")


def test_older_bytes_refuse_another_set():
    files = older_files()
    cases = one_file_less(files) + one_file_more(files)
    cases += [("None", None), ("a list of pairs", list(files.items())), ("a list of paths", list(files))]
    cases += [("an empty text", ""), ("an empty dict", {})]
    settle(judge(files, cases, head.check_older_bytes, OLDER_SET), "The older bytes are a dict of exactly the five")


# ---- 12: the hunks are the smallest ----


def widened(after, hunks):
    """The hunks with one of them a byte wider on both sides; None if no hunk has room."""
    floor = 0
    for index, (at, removed, inserted) in enumerate(hunks):
        end = at + len(removed)
        ceiling = hunks[index + 1][0] if index + 1 < len(hunks) else len(after)
        if at > floor and end < ceiling:
            left, right = after[at - 1 : at], after[end : end + 1]
            wide = (at - 1, left + removed + right, left + inserted + right)
            return [*hunks[:index], wide, *hunks[index + 1 :]]
        floor = end
    return None


def parted(hunks):
    """The hunks with one of them written as two; None if no hunk removes two bytes."""
    for index, (at, removed, inserted) in enumerate(hunks):
        if len(removed) >= 2:
            two = [(at, removed[:1], inserted[:1]), (at + 1, removed[1:], inserted[1:])]
            return [*hunks[:index], *two, *hunks[index + 1 :]]
    return None


def rule_of(name):
    return quiet(lambda: head._PROJECTION_RULES[name])


def rule_hunks(name):
    return quiet(lambda: [tuple(hunk) for hunk in rule_of(name)["reverseHunks"]])


def test_each_changed_file_has_the_smallest_hunks():
    changed = authority()["changedFiles"]
    same_files = set(head._PROJECTION_RULES) == set(changed)
    assert same_files, "The head has a rule for exactly the changed files."
    other = [row for row, name in rows(changed) if rule_hunks(name) != hunks_of(changed[name])]
    decoded = not other
    assert decoded, f"The head's hunks are the authority's own, decoded; not so the rows, by name: {other}"
    wrong = [
        row
        for row, name in rows(changed)
        if not accepted(lambda: head.check_canonical_hunks(name, rule_of(name), reviewed(name)))
    ]
    smallest = not wrong
    assert smallest, f"Each changed file passes with its own hunks; not so the rows, by name: {wrong}"


@pytest.mark.parametrize("name", FIRST_FIVE)
def test_a_wider_hunk_is_refused(name):
    after, hunks = reviewed(name), rule_hunks(name)
    wide = widened(after, hunks)
    undoes = wide is not None and wide != hunks and own_undo(after, wide) == older(name)
    assert undoes, "The wider hunk differs from the head's own and still gives the older bytes."
    broken = dict(rule_of(name), reverseHunks=tuple(wide))
    held = refused(lambda: head.check_canonical_hunks(name, broken, after), CANONICAL)
    assert held, "A hunk that is one byte wider on both sides is refused, though it undoes rightly."


def test_a_hunk_in_two_parts_is_refused():
    after, hunks = reviewed(RUNNER), rule_hunks(RUNNER)
    two = parted(hunks)
    undoes = two is not None and two != hunks and own_undo(after, two) == older(RUNNER)
    assert undoes, "The two parts differ from the one hunk and still give the older bytes."
    broken = dict(rule_of(RUNNER), reverseHunks=tuple(two))
    held = refused(lambda: head.check_canonical_hunks(RUNNER, broken, after), CANONICAL)
    assert held, "One hunk written as two is refused, though the two do the same together."


def test_a_hunk_with_an_inserted_byte_more_is_refused():
    after, hunks = reviewed(RUNNER), rule_hunks(RUNNER)
    at, removed, inserted = hunks[0]
    more = [(at, removed, inserted + b"x"), *hunks[1:]]
    differs = more != hunks and own_undo(after, more) not in (None, older(RUNNER))
    assert differs, "One inserted byte more gives other bytes than the older ones."
    broken = dict(rule_of(RUNNER), reverseHunks=tuple(more))
    held = refused(lambda: head.check_canonical_hunks(RUNNER, broken, after), CANONICAL)
    assert held, "A hunk with one inserted byte more is refused."


def test_canonical_hunks_want_the_steps_bytes():
    after = reviewed(RUNNER)
    cases = [("the bytes of before", older(RUNNER)), ("a text", after.decode("utf-8"))]
    verdict = judge(
        after, cases, lambda broken: head.check_canonical_hunks(RUNNER, rule_of(RUNNER), broken), UNREVIEWED
    )
    settle(verdict, "The hunks are held against the step's own bytes alone")


# ---- 13: the limit ----


def limit_files():
    return {name: verified(name) for name in (SUITE, SUITE_DOC)}


def test_limit_is_in_the_module_and_on_its_page():
    files = limit_files()
    named = (head.SUITE_PATH, head.SUITE_PAGE) == (SUITE, SUITE_DOC)
    assert named, "The head reads the limit in the suite's module and on its page."
    module = files[SUITE].splitlines().count(b"DEADLINE_SECONDS = 2400") == 1
    assert module, "The line of the limit stands once in the module."
    page = files[SUITE_DOC].count(b"2,400 s") == 2
    assert page, "The limit stands twice on the page."
    before = older(SUITE).splitlines().count(b"DEADLINE_SECONDS = 2100") == 1
    assert before, "Before the step the module's limit was 2,100 s."
    passes = accepted(lambda: head.check_limit(files))
    assert passes, "The limit of the step passes its check."


def test_limit_refuses_any_other_form():
    files = limit_files()
    module, page = files[SUITE], files[SUITE_DOC]
    line = b"DEADLINE_SECONDS = 2400\n"
    first = page.index(b"2,400 s")
    second = page.index(b"2,400 s", first + 1)

    def back(place):
        return page[:place] + b"2,100 s" + page[place + len(b"2,100 s") :]

    cases = [
        ("the module with 2100", {**files, SUITE: module.replace(line, b"DEADLINE_SECONDS = 2100\n")}),
        ("the line twice", {**files, SUITE: module.replace(line, line + line)}),
        ("without the line", {**files, SUITE: module.replace(line, b"")}),
        ("the page's first place back", {**files, SUITE_DOC: back(first)}),
        ("the page's second place back", {**files, SUITE_DOC: back(second)}),
        ("a third place on the page", {**files, SUITE_DOC: page + b"The limit is 2,400 s.\n"}),
        ("without the page", without(files, SUITE_DOC)),
        ("without the module", without(files, SUITE)),
        *one_file_more(files),
    ]
    settle(judge(files, cases, head.check_limit, LIMIT), "The limit stands once in the module and twice on its page")


# ---- 14: a guest's bytes and facts ----


@pytest.mark.parametrize("guest", GUEST_NAMES)
def test_guest_bytes_are_frozen(guest):
    raw = verified("task-packets/" + guest + ".yaml")
    passes = accepted(lambda: head.check_product_bytes(guest, raw))
    assert passes, "A guest's own bytes pass their check."
    cases = [
        ("one byte more", raw + b"\n"),
        ("the other guest's bytes", verified("task-packets/" + OTHER_GUEST[guest] + ".yaml")),
        ("a text", raw.decode("utf-8")),
    ]
    verdict = judge(raw, cases, lambda broken: head.check_product_bytes(guest, broken), PRODUCT_BYTES + guest)
    settle(verdict, "A guest's bytes have their pinned digest")


@pytest.mark.parametrize("guest", GUEST_NAMES)
def test_guest_states_the_facts_of_the_page(guest):
    packet, facts = packet_of(guest), GUESTS[guest]
    commands = packet["offlineAcceptanceCommands"]
    compared = packet_of(facts["comparator"])["offlineAcceptanceCommands"]
    checks = {
        "id": packet["id"] == guest,
        "repository": packet["repository"] == facts["repository"],
        "branch": packet["branch"] == facts["branch"],
        "predecessors": packet["predecessors"] == facts["predecessors"],
        "allowedPaths": list_digest(packet["allowedPaths"]) == facts["pathsDigest"],
        "commands": list_digest(commands) == facts["commandsDigest"],
        "counts of commands": (len(commands), len(compared)) == facts["commandCounts"],
        "prefetchCommands": packet["prefetchCommands"] == [],
        "sourceReuse": packet["sourceReuse"] == [],
        "warmSourceAccess": packet["warmSourceAccess"] == WARM,
        "contracts": all(type(text) is str for text in packet["contracts"]),
        "commit": any(facts["commit"] in text for text in packet["contracts"]),
    }
    wrong = [label for label, right in checks.items() if not right]
    right = not wrong
    assert right, f"A guest states the facts of the page, but not: {wrong}"
    passes = accepted(lambda: head.check_product_facts(guest, packet))
    assert passes, "A guest's own facts pass their check."


@pytest.mark.parametrize("guest", GUEST_NAMES)
def test_guest_facts_are_frozen(guest):
    packet, facts = packet_of(guest), GUESTS[guest]
    allowed, commands = packet["allowedPaths"], packet["offlineAcceptanceCommands"]
    commit = facts["commit"]
    contracts = [text.replace(commit, other_hex(commit, 20)) for text in packet["contracts"]]
    changes = [
        ("another id", "id", guest + "X"),
        ("another repository", "repository", "Harness-Engineering"),
        ("another branch", "branch", facts["branch"] + "-x"),
        ("another predecessor", "predecessors", [*facts["predecessors"][:-1], CLOSURE + "X"]),
        ("the first path less", "allowedPaths", allowed[1:]),
        ("the last path less", "allowedPaths", allowed[:-1]),
        ("two paths exchanged", "allowedPaths", exchanged(allowed, 0, 1)),
        ("the first command less", "offlineAcceptanceCommands", commands[1:]),
        ("the last command less", "offlineAcceptanceCommands", commands[:-1]),
        ("two commands exchanged", "offlineAcceptanceCommands", exchanged(commands, 0, 1)),
        ("a prefetch command", "prefetchCommands", [["uv", "sync"]]),
        ("another warmSourceAccess", "warmSourceAccess", "ALLOWED"),
        ("an entry in sourceReuse", "sourceReuse", ["made-up"]),
        ("the commit with one sign changed", "contracts", contracts),
    ]
    cases = [(label, with_member(packet, member, value)) for label, member, value in changes]
    cases.append(("the other guest's packet", packet_of(OTHER_GUEST[guest])))
    verdict = judge(packet, cases, lambda broken: head.check_product_facts(guest, broken), PRODUCT_FACTS + guest)
    settle(verdict, "A guest's facts are the frozen ones")


# ---- 15: key order ----


@pytest.mark.parametrize("guest", GUEST_NAMES)
def test_guest_keeps_the_key_order(guest):
    packet, comparator = packet_of(guest), packet_of(GUESTS[guest]["comparator"])
    same = list(packet) == list(comparator)
    assert same, "A guest has its comparator's keys in the same order."
    passes = accepted(lambda: head.check_key_order(packet, comparator))
    assert passes, "A guest's own key order passes its check."
    keys = list(packet)
    cases = [
        (f"keys {place + 1} and {place + 2} exchanged", {key: packet[key] for key in exchanged(keys, place, place + 1)})
        for place in range(len(keys) - 1)
    ]
    cases += [(f"without key {place + 1}", without(packet, key)) for place, key in enumerate(keys)]
    cases.append(("one key more", {**packet, "note": "one more"}))
    verdict = judge(packet, cases, lambda broken: head.check_key_order(broken, comparator), KEY_ORDER)
    settle(verdict, "A guest keeps its comparator's key order")


# ---- 16: paths and plans ----


def test_own_packet_allows_both_guests():
    own = packet_of(PACKET)
    passes = accepted(lambda: head.check_own_paths(own))
    assert passes, "This packet's allowedPaths pass their check."
    cases = [
        (name, with_member(own, "allowedPaths", [entry for entry in own["allowedPaths"] if entry != name]))
        for name in GUEST_YAMLS
    ]
    settle(judge(own, cases, head.check_own_paths, OWN_PATHS), "This packet's allowedPaths name both guests")


def sign_cases(line):
    """The line with one sign changed, at three places of it."""
    size = len(line)
    return [(f"a sign changed near {part} of 4", other_sign(line, size * part // 4)) for part in (1, 2, 3)]


@pytest.mark.parametrize("guest", GUEST_NAMES)
def test_plan_differs_by_its_one_item(guest):
    facts = GUESTS[guest]
    plan, item = facts["plan"], facts["itemLine"] - 1
    raw = verified(plan)
    lines = raw.splitlines(keepends=True)
    placed = sha(lines[item]) == facts["itemDigest"]
    assert placed, "The guest's item stands at the line of the page, with the digest of the page."
    rest = [*lines[:item], *lines[item + 1 :]]
    only = sha(b"".join(rest)) == CHANGED[plan][0]
    assert only, "The plan without the item is the plan of the base."
    passes = accepted(lambda: head.check_plan(plan, raw))
    assert passes, "The plan of the step passes its check."
    signs = [index for index, line in enumerate(lines) if index != item and other_sign(line, 0) != line]
    others = {signs[0], max(i for i in signs if i < item), min([i for i in signs if i > item] or signs), signs[-1]}
    broken = [
        ("without the item", rest),
        ("the item twice", [*lines[:item], lines[item], *lines[item:]]),
        ("one line higher", exchanged(lines, item, item - 1)),
        ("one line lower", exchanged(lines, item, item + 1)),
    ]
    broken += [(label, [*lines[:item], line, *lines[item + 1 :]]) for label, line in sign_cases(lines[item])]
    broken += [
        (f"line {index + 1} changed", [*lines[:index], other_sign(lines[index], 0), *lines[index + 1 :]])
        for index in sorted(others)
    ]
    cases = [(label, b"".join(value)) for label, value in broken]
    verdict = judge(raw, cases, lambda value: head.check_plan(plan, value), PLAN + plan)
    settle(verdict, "A plan differs from the base by its one item alone")


def test_own_plan_has_its_item_once():
    raw = verified(OWN_PLAN)
    lines = raw.splitlines(keepends=True)
    found = [index for index, line in enumerate(lines) if line.startswith(OWN_ITEM_START)]
    one = len(found) == 1 and sha(lines[found[0]]) == OWN_ITEM_DIGEST
    assert one, "This repository's plan has the item 194 once, with the digest of the page."
    item = found[0]
    line = lines[item]
    names = all(guest.encode("ascii") in line for guest in GUEST_NAMES)
    assert names, "The item 194 names both guests."
    passes = accepted(lambda: head.check_own_plan_item(raw))
    assert passes, "This repository's plan passes its check."
    broken = [("without the item", []), ("the item twice", [line, line])]
    broken += [(label, [value]) for label, value in sign_cases(line)]
    broken += [
        (f"{guest} with a sign changed", [line.replace(guest.encode("ascii"), guest[:-1].encode("ascii") + b"9")])
        for guest in GUEST_NAMES
    ]
    cases = [(label, b"".join([*lines[:item], *value, *lines[item + 1 :]])) for label, value in broken]
    settle(judge(raw, cases, head.check_own_plan_item, OWN_ITEM), "This repository's plan holds its frozen item once")


# ---- 17: ownership ----


def test_guests_add_no_ownership_diagnostic():
    good = [f"made-up diagnostic {number}" for number in range(151)]
    passes = accepted(lambda: head.check_ownership(list(good)))
    assert passes, "A list of 151 texts that name no guest passes."
    cases = [
        ("150 texts", good[:-1]),
        ("152 texts", [*good, "made-up diagnostic 151"]),
        ("an entry that is None", [*good[:-1], None]),
        ("an entry that is a number", [7, *good[1:]]),
        ("a tuple", tuple(good)),
    ]
    for guest in GUEST_NAMES:
        cases.append((f"the first text names {guest}", [f"task-packets/{guest}.yaml: made-up", *good[1:]]))
        cases.append((f"the last text names {guest}", [*good[:-1], f"made-up diagnostic on {guest}"]))
    settle(judge(good, cases, head.check_ownership, OWNERSHIP), "The ownership rule gives 151 texts, none on a guest")


def test_dispatch_closes_every_diagnostic():
    passes = accepted(lambda: head.check_dispatch([]))
    assert passes, "The empty list passes."
    cases = [("a list with one text", ["made-up diagnostic"]), ("None", None)]
    settle(judge([], cases, head.check_dispatch, DISPATCH), "No ownership diagnostic stays open")


# ---- 18: one of each ----


def test_one_new_packet_for_each_repository():
    good = three_packets()
    passes = accepted(lambda: head.check_one_per_repository(good))
    assert passes, "The three packets, each of its own repository, pass."
    cases = []
    for name in good:
        cases.append((f"without {name}", without(good, name)))
        cases.append((f"{name} of a made-up one", {**good, name: with_member(good[name], "repository", "made-up")}))
        for other in good:
            if other != name:
                taken = with_member(good[name], "repository", good[other]["repository"])
                cases.append((f"{name} of the repository of {other}", {**good, name: taken}))
    settle(judge(good, cases, head.check_one_per_repository, ONE_EACH), "Each repository gets one packet, its own")


def test_each_guest_branch_stands_once():
    good = three_packets()
    third = {**good, CLOSURE: packet_of(CLOSURE)}
    passes = accepted(lambda: head.check_branch_unique(good)) and accepted(lambda: head.check_branch_unique(third))
    assert passes, "The three packets pass, also beside a packet of the base with its own branch."
    cases = []
    for guest in GUEST_NAMES:
        branch = GUESTS[guest]["branch"]
        cases.append((f"a third on {guest}'s", {**third, CLOSURE: with_member(third[CLOSURE], "branch", branch)}))
        cases.append((f"this packet on {guest}'s", {**third, PACKET: with_member(third[PACKET], "branch", branch)}))
        cases.append((f"{guest} on another", {**third, guest: with_member(third[guest], "branch", branch + "-x")}))
    settle(judge(third, cases, head.check_branch_unique, BRANCHES), "Each guest's branch stands in one packet, its own")


# ---- 19: the comparator is the last predecessor ----


def test_comparators_are_pinned():
    good = authority()["productComparators"]
    passes = accepted(lambda: head.check_comparators(good))
    assert passes, "The authority's comparators pass."
    closure = {"packet": CLOSURE, "sha256": CLOSURE_DIGEST}
    true_digest = authority()["baselinePackets"][CLOSURE] == CLOSURE_DIGEST and _packet(CLOSURE) is not None
    assert true_digest, "The digest of CTRL-CLOSURE-001 is its true one on the base."
    cases = [
        ("the other order", {name: good[name] for name in reversed(GUEST_NAMES)}),
        ("B with CTRL-CLOSURE-001", {**good, GUEST_B: closure}),
    ]
    for guest in GUEST_NAMES:
        pin = good[guest]
        cases += [
            (f"without {guest}", without(good, guest)),
            (f"{guest} with another digest", {**good, guest: {**pin, "sha256": other_hex(pin["sha256"], 9)}}),
            (f"{guest} with a member more", {**good, guest: {**pin, "note": "one more"}}),
        ]
    settle(judge(good, cases, head.check_comparators, COMPARATORS), "Each guest's comparator is its last predecessor")


@pytest.mark.parametrize("guest", GUEST_NAMES)
def test_guest_inherits_from_its_last_predecessor(guest):
    packet, comparator = packet_of(guest), packet_of(GUESTS[guest]["comparator"])
    last = packet["predecessors"][-1] == comparator["id"] and comparator["repository"] == packet["repository"]
    assert last, "The comparator is the guest's last predecessor and names the guest's repository."
    kept = in_order(comparator["offlineAcceptanceCommands"], packet["offlineAcceptanceCommands"])
    assert kept, "The guest has every command of its comparator, in order."
    passes = accepted(lambda: head.check_inheritance(guest, packet, comparator))
    assert passes, "A guest as it is passes against its last predecessor."


def test_guest_b_does_not_inherit_from_an_earlier_predecessor():
    packet, comparator, closure = packet_of(GUEST_B), packet_of(BASE_B), packet_of(CLOSURE)
    commands = closure["offlineAcceptanceCommands"]
    all_there = len(commands) == CLOSURE_COMMAND_COUNT and in_order(commands, packet["offlineAcceptanceCommands"])
    assert all_there, "Guest B has the 22 commands of CTRL-CLOSURE-001, in order."
    beside = closure["repository"] == packet["repository"] and CLOSURE in packet["predecessors"][:-1]
    assert beside, "CTRL-CLOSURE-001 is of guest B's repository and is a predecessor, but not the last one."
    verdict = judge(
        comparator,
        [("B against CTRL-CLOSURE-001", closure)],
        lambda broken: head.check_inheritance(GUEST_B, packet, broken),
        INHERITANCE + GUEST_B,
    )
    settle(verdict, "The comparator is the last predecessor and no earlier one, though its commands are all there")


@pytest.mark.parametrize("guest", GUEST_NAMES)
def test_guest_predecessors_are_frozen(guest):
    packet, comparator = packet_of(guest), packet_of(GUESTS[guest]["comparator"])
    names = GUESTS[guest]["predecessors"]
    lists = [
        ("the last one missing", names[:-1]),
        ("one more behind the last", [*names, OLD_PACKET]),
        ("one more before the first", [OLD_PACKET, *names]),
    ]
    if len(names) > 2:
        lists.append(("the last two exchanged", exchanged(names, -1, -2)))
        lists.append(("the first two exchanged", exchanged(names, 0, 1)))
        lists.append(("the first one missing", names[1:]))
    cases = [(label, with_member(packet, "predecessors", value)) for label, value in lists]
    settle(
        judge(packet, cases, lambda broken: head.check_inheritance(guest, broken, comparator), INHERITANCE + guest),
        "A guest's predecessors are exactly the frozen ones, in order",
    )


def test_guest_b_with_ctrl_closure_as_its_last():
    packet, closure = packet_of(GUEST_B), packet_of(CLOSURE)
    names = GUESTS[GUEST_B]["predecessors"]
    cases = [
        ("the last two exchanged", with_member(packet, "predecessors", exchanged(names, -1, -2))),
        ("the last one missing", with_member(packet, "predecessors", names[:-1])),
    ]
    last = all(broken["predecessors"][-1] == CLOSURE for _, broken in cases)
    assert last, "In both cases CTRL-CLOSURE-001 is the last predecessor."
    settle(
        judge(packet, cases, lambda broken: head.check_inheritance(GUEST_B, broken, closure), INHERITANCE + GUEST_B),
        "Other predecessors do not make CTRL-CLOSURE-001 the comparator",
    )


@pytest.mark.parametrize("guest", GUEST_NAMES)
def test_guest_keeps_every_command_of_its_comparator(guest):
    packet, comparator = packet_of(guest), packet_of(GUESTS[guest]["comparator"])
    commands, wanted = packet["offlineAcceptanceCommands"], comparator["offlineAcceptanceCommands"]
    spots = [commands.index(command) for command in wanted]
    lists = []
    for number, spot in enumerate(spots, 1):
        longer = [*commands[spot][:-1], commands[spot][-1] + "x"]
        lists.append((f"command {number} missing", commands[:spot] + commands[spot + 1 :]))
        lists.append((f"command {number} with a sign more", [*commands[:spot], longer, *commands[spot + 1 :]]))
    for number, (one, two) in enumerate(zip(spots, spots[1:]), 1):
        lists.append((f"commands {number} and {number + 1} exchanged", exchanged(commands, one, two)))
    still = [label for label, value in lists if in_order(wanted, value)]
    lost = not still
    assert lost, f"Each broken list lacks a command of the comparator or its order, but not: {still}"
    cases = [(label, with_member(packet, "offlineAcceptanceCommands", value)) for label, value in lists]
    settle(
        judge(packet, cases, lambda broken: head.check_inheritance(guest, broken, comparator), INHERITANCE + guest),
        "A guest keeps every command of its comparator, byte for byte and in order",
    )


@pytest.mark.parametrize("guest", GUEST_NAMES)
def test_comparator_is_of_the_guests_repository(guest):
    packet, comparator = packet_of(guest), packet_of(GUESTS[guest]["comparator"])
    cases = [
        ("this repository", with_member(comparator, "repository", "Harness-Engineering")),
        ("the other guest's", with_member(comparator, "repository", GUESTS[OTHER_GUEST[guest]]["repository"])),
        ("the same packet under another id", with_member(comparator, "id", CLOSURE)),
    ]
    settle(
        judge(comparator, cases, lambda broken: head.check_inheritance(guest, packet, broken), INHERITANCE + guest),
        "The comparator is the last predecessor by its id and names the guest's repository",
    )


# ---- 20: records ----


def rule_input():
    return verified(head.V2_RULE_PATH), {name: verified(name) for name in head.V3_RECORDS}


def test_rule_records_pass():
    rule_raw, records = rule_input()
    three = len(records) == 3
    assert three, "The chain-inheritance records are three."
    listed = json.loads(rule_raw)["refusals"].count("R6") == 1
    assert listed, "The rule lists R6 once among its refusals."
    written = writer_of(rule_raw) is not None
    assert written, "The rule can be written again byte for byte, so that a case changes one thing only."
    passes = accepted(lambda: head.check_rule_records(rule_raw, records))
    assert passes, "The rule and the three records of the step pass their check."


def test_rule_keeps_r6():
    rule_raw, records = rule_input()
    cases = [("without R6", edited(rule_raw, lambda data: data["refusals"].remove("R6")))]
    verdict = judge(rule_raw, cases, lambda broken: head.check_rule_records(broken, records), RULE_RECORDS)
    settle(verdict, "R6 stays among the rule's refusals")


def test_inheritance_records_are_at_their_pins():
    rule_raw, records = rule_input()
    cases = one_byte_more(records) + one_file_less(records) + one_file_more(records)
    verdict = judge(records, cases, lambda broken: head.check_rule_records(rule_raw, broken), RULE_RECORDS)
    settle(verdict, "The three chain-inheritance records are exactly these, each at its pin")


# ---- the checks without an argument ----


@pytest.mark.parametrize("name", VALIDATES)
def test_validate_passes_on_the_step(name):
    passes = accepted(lambda: getattr(head, name)())
    assert passes, "A check of the head without an argument passes on the step."
