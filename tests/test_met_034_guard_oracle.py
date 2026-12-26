import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
_spec = importlib.util.spec_from_file_location("_guard_met_034_head", ROOT / "scripts/validate_met_034.py")
head = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(head)

def reader(changes=None):
    """The repository of this step, byte by byte; changes maps a path to the bytes that stand there instead."""
    changes = dict(changes or {})
    return lambda path: changes[path] if path in changes else head._verified(path)


import threading  # noqa: E402

NAMES = sorted({head.NEW_PACKET} | set(head.authority()["baselinePackets"]))
PACKETS = {name: head.safe_load(head.reviewed_bytes("task-packets/" + name + ".yaml")) for name in NAMES}
POLICY = json.loads(head._verified("architecture/linux-readiness.json"))
refusals = head._era_part(head.GATE_MODULES).validate_linux_readiness

# The rule's own words, typed from SECTION-3C, REPOSITORIES and section 7 of the brief.
GATE = "CONF-LINUX-001"
RUNTIME = "mas-harness-runtime-plane"
MODEL = "mas-harness-model-plane"
EXECUTION = "mas-harness-execution-plane"
CONTROL = "mas-harness-control-plane"
SDKS = "mas-harness-sdks"
THREE = (RUNTIME, MODEL, EXECUTION)
FROM_REPOSITORIES = ("mas-harness-research-lab", "mas-harness-reference-lab", "mas-harness-frontend")
OUTSIDE = (
    "Harness-Engineering",
    "mas-harness-contracts",
    SDKS,
    "mas-harness-industry-packs",
    CONTROL,
    "mas-harness-knowledge-plane",
    "mas-harness-trust-plane",
    "mas-harness-operator",
    "mas-harness-distribution",
    "mas-harness-conformance-labs",
) + FROM_REPOSITORIES
LIST_1 = ("MODEL-ADOPT-PINS-001", "EXEC-TEMPORAL-PINS-001", "EXEC-ML-ADOPT-PINS-001", "RUN-UI-ADOPT-PINS-001")
LIST_2 = ("PLANE-BOOTSTRAP-R05", "PLANE-BOOTSTRAP-R06", "PLANE-BOOTSTRAP-R08")
SEVEN = LIST_1 + LIST_2
SINGLE = ("EXEC-002", "EXEC-ML-001", "MODEL-004", "RUN-002", "RUN-GW-002")
NEW = "MODEL-GUARD-ORACLE-FIRST"
OTHER = "EXEC-GUARD-ORACLE-SECOND"
GOOD_PATH = "adoption/guard_oracle/record.json"


# The texts, typed from the table in section 7 of the brief.
def gate_missing(name):
    return name + " has no CONF-LINUX-001 among its predecessors, direct or inherited"


def elsewhere(name, repository):
    return name + " has a row without the Linux gate, but is no packet of " + repository


def has_gate(name):
    return name + " has the Linux gate by now; its row must go"


def unsafe(name):
    return name + " has a row without the Linux gate and an empty or unsafe list of allowed paths"


def not_data_only(name):
    return name + " is listed as data only and may write more than adoption records and their tests"


def not_as_published(name):
    return name + " is a published shell; its allowed paths differ from its row"


def no_full_name(name):
    return name + " does not name its repository by one of the 16 full names"


# Asserts below take a plain bool, so that a failure prints no packet and no path of the catalog.
def texts(packets):
    """The complaints about a catalog. The call never raises (operator-stated); if it does, only the kind is shown."""
    try:
        return refusals(packets, POLICY)
    except Exception as error:
        kind = type(error).__name__
    return pytest.fail("the call raised " + kind, pytrace=False)


def with_packets(changes):
    """A new outer dict; the good catalog stays as it is."""
    return {**PACKETS, **changes}


def changed(name, **members):
    """The catalog with a changed copy of one packet."""
    packet = copy.deepcopy(PACKETS[name])
    packet.update(members)
    return with_packets({name: packet})


def new_packet(name, repository, predecessors):
    """A packet in the shape of a good one, under its own name."""
    model = copy.deepcopy(PACKETS["MODEL-004"])
    packet = {key: name if value == "MODEL-004" else value for key, value in model.items()}
    packet.update(repository=repository, predecessors=list(predecessors), allowedPaths=["src/guard_oracle_new/x"])
    return packet


def reaches_gate(packets, start):
    """The oracle's own walk over predecessors, with a set of visited names."""
    visited = set()
    waiting = list(packets[start]["predecessors"])
    while waiting:
        name = waiting.pop()
        if name == GATE:
            return True
        if name in visited:
            continue
        visited.add(name)
        if name in packets:
            waiting.extend(packets[name]["predecessors"])
    return False


# Case 1
def test_case_01_catalog_of_the_step_passes():
    passes = texts(PACKETS) == []
    assert passes  # SECTION-3C


# Case 2
def test_case_02_own_walk_finds_exactly_the_two_lists():
    members = {repository: [n for n in NAMES if PACKETS[n]["repository"] == repository] for repository in THREE}
    counts = [len(members[repository]) for repository in THREE]
    assert counts == [7, 9, 11]  # operator-stated
    without = {name for names in members.values() for name in names if not reaches_gate(PACKETS, name)}
    exactly = without == set(SEVEN)
    assert exactly  # SECTION-3C


# Case 3
@pytest.mark.parametrize("predecessors", [[], ["SDK-001"]], ids=["none", "sdk"])
@pytest.mark.parametrize("name", SINGLE)
def test_case_03_missing_gate_is_refused(name, predecessors):
    packets = changed(name, predecessors=list(predecessors))
    is_change = packets != PACKETS
    assert is_change  # operator-stated
    alone = texts(packets) == [gate_missing(name)]
    assert alone  # SECTION-3C; the text is operator-stated


# Case 4
@pytest.mark.parametrize("way", ["direct", "one-step", "two-steps"])
def test_case_04_gate_direct_or_inherited_is_enough(way):
    if way == "direct":
        added = {NEW: new_packet(NEW, MODEL, [GATE])}
    elif way == "one-step":
        added = {NEW: new_packet(NEW, MODEL, ["MODEL-001"])}
    else:
        added = {NEW: new_packet(NEW, MODEL, [OTHER]), OTHER: new_packet(OTHER, EXECUTION, ["MODEL-001"])}
    packets = with_packets(added)
    is_change = packets != PACKETS and not set(added) & set(PACKETS)
    assert is_change  # operator-stated
    unnamed = not [text for text in texts(packets) for name in added if name in text]
    assert unnamed  # SECTION-3C


def test_case_04_same_new_packet_without_predecessors_is_refused():
    packets = with_packets({NEW: new_packet(NEW, MODEL, [])})
    is_change = packets != PACKETS and NEW not in PACKETS
    assert is_change  # operator-stated
    listed = gate_missing(NEW) in texts(packets)
    assert listed  # SECTION-3C; the text is operator-stated


# Case 5
def test_case_05_two_packets_that_name_each_other():
    packets = with_packets({NEW: new_packet(NEW, MODEL, [OTHER]), OTHER: new_packet(OTHER, EXECUTION, [NEW])})
    is_change = packets != PACKETS and NEW not in PACKETS and OTHER not in PACKETS
    assert is_change  # operator-stated
    found = []

    def call():
        try:
            found.append(refusals(packets, POLICY))
        except Exception:
            found.append(None)

    worker = threading.Thread(target=call, daemon=True)
    worker.start()
    worker.join(60)
    ended = len(found) == 1 and found[0] is not None
    assert ended  # operator-stated
    first = gate_missing(NEW) in found[0]
    second = gate_missing(OTHER) in found[0]
    assert first  # SECTION-3C; the text is operator-stated
    assert second  # SECTION-3C; the text is operator-stated


# Case 6
@pytest.mark.parametrize(
    "path",
    [GOOD_PATH, "tests/adoption/test_guard_oracle.py", "scripts/adoption_check.py"],
    ids=["adoption", "tests-adoption", "check-script"],
)
@pytest.mark.parametrize("name", LIST_1)
def test_case_06_data_only_paths_are_accepted(name, path):
    packets = changed(name, allowedPaths=[path])
    is_change = packets != PACKETS
    assert is_change  # operator-stated
    accepted = texts(packets) == []
    assert accepted  # SECTION-3C


@pytest.mark.parametrize(
    "paths",
    [
        ["src/x"],
        ["adoption"],
        ["adoptions/x"],
        ["tests/x"],
        ["scripts/adoption_check.pyc"],
        [GOOD_PATH, "src/x"],
        ["src/x", GOOD_PATH],
    ],
    ids=["src", "no-slash", "longer-folder", "tests", "longer-script", "good-then-bad", "bad-then-good"],
)
@pytest.mark.parametrize("name", LIST_1)
def test_case_06_other_paths_are_refused(name, paths):
    packets = changed(name, allowedPaths=list(paths))
    is_change = packets != PACKETS
    assert is_change  # operator-stated
    alone = texts(packets) == [not_data_only(name)]
    assert alone  # SECTION-3C; the text is operator-stated


# Case 7
@pytest.mark.parametrize("paths", [[], ["adoption/../src/x"], [".."]], ids=["empty", "climbs-inside", "climbs"])
@pytest.mark.parametrize("name", [LIST_1[0], LIST_2[0]])
def test_case_07_empty_or_climbing_paths_are_refused(name, paths):
    packets = changed(name, allowedPaths=list(paths))
    is_change = packets != PACKETS
    assert is_change  # operator-stated
    alone = texts(packets) == [unsafe(name)]
    assert alone  # SECTION-3C; the text is operator-stated


# Case 8
@pytest.mark.parametrize("way", ["more", "less", "changed"])
@pytest.mark.parametrize("name", LIST_2)
def test_case_08_shell_paths_stay_as_published(name, way):
    published = list(PACKETS[name]["allowedPaths"])
    if way == "more":
        paths = published + ["src/guard_oracle_more"]
    elif way == "less":
        paths = published[:-1]
    else:
        paths = ["src/guard_oracle_changed"] + published[1:]
    packets = changed(name, allowedPaths=paths)
    is_change = packets != PACKETS and set(paths) != set(published)
    assert is_change  # operator-stated
    alone = texts(packets) == [not_as_published(name)]
    assert alone  # SECTION-3C; the text is operator-stated


# Case 9; the repository of a row is the one in which the good catalog holds the packet
@pytest.mark.parametrize("name", SEVEN)
def test_case_09_listed_packet_is_gone(name):
    packets = {key: packet for key, packet in PACKETS.items() if key != name}
    is_change = packets != PACKETS and name in PACKETS
    assert is_change  # operator-stated
    listed = elsewhere(name, PACKETS[name]["repository"]) in texts(packets)
    assert listed  # SECTION-3C; the text is operator-stated


@pytest.mark.parametrize("name", SEVEN)
def test_case_09_listed_packet_sits_in_sdks(name):
    packets = changed(name, repository=SDKS)
    is_change = packets != PACKETS
    assert is_change  # operator-stated
    alone = texts(packets) == [elsewhere(name, PACKETS[name]["repository"])]
    assert alone  # SECTION-3C; the text is operator-stated


@pytest.mark.parametrize("name", SEVEN)
def test_case_09_listed_packet_sits_in_another_of_the_three(name):
    home = PACKETS[name]["repository"]
    target = THREE[(THREE.index(home) + 1) % len(THREE)]
    packets = changed(name, repository=target)
    is_change = packets != PACKETS and target != home
    assert is_change  # operator-stated
    alone = texts(packets) == [elsewhere(name, home)]
    assert alone  # SECTION-3C; the text is operator-stated


@pytest.mark.parametrize("name", SEVEN)
def test_case_09_listed_packet_has_the_gate(name):
    packets = changed(name, predecessors=[GATE])
    is_change = packets != PACKETS
    assert is_change  # operator-stated
    listed = has_gate(name) in texts(packets)
    assert listed  # SECTION-3C; the text is operator-stated


# Case 10; under its own name SDK-001 is the good packet, every other name is a change
@pytest.mark.parametrize("repository", OUTSIDE)
def test_case_10_full_names_outside_the_three_are_accepted(repository):
    packets = changed("SDK-001", repository=repository)
    is_change = packets != PACKETS
    assert is_change == (repository != SDKS)  # operator-stated
    accepted = texts(packets) == []
    assert accepted  # SECTION-3C; ten names are operator-stated, three are from REPOSITORIES


@pytest.mark.parametrize("repository", THREE)
def test_case_10_full_names_of_the_three_ask_for_the_gate(repository):
    packets = changed("SDK-001", repository=repository)
    is_change = packets != PACKETS
    assert is_change  # operator-stated
    alone = texts(packets) == [gate_missing("SDK-001")]
    assert alone  # SECTION-3C; the text is operator-stated


# Case 11
@pytest.mark.parametrize(
    "value",
    ["sdks", "mas-harness-sdk", "MAS-HARNESS-SDKS", "mas-harness-sdks ", "", None, 5, ["mas-harness-sdks"]],
    ids=["short-id", "mistyped", "upper-case", "space-at-end", "empty", "none", "number", "list"],
)
def test_case_11_other_names_are_refused(value):
    packets = changed("SDK-001", repository=value)
    is_change = packets != PACKETS
    assert is_change  # operator-stated
    alone = texts(packets) == [no_full_name("SDK-001")]
    assert alone  # SECTION-3C; the text is operator-stated


def test_case_11_missing_name_is_refused():
    packet = copy.deepcopy(PACKETS["SDK-001"])
    del packet["repository"]
    packets = with_packets({"SDK-001": packet})
    is_change = packets != PACKETS
    assert is_change  # operator-stated
    alone = texts(packets) == [no_full_name("SDK-001")]
    assert alone  # SECTION-3C; the text is operator-stated


# Case 12
def test_case_12_other_repositories_stay_free():
    name = "CTRL-GUARD-ORACLE-FREE"
    packets = with_packets({name: new_packet(name, CONTROL, [])})
    is_change = packets != PACKETS and name not in PACKETS
    assert is_change  # operator-stated
    unnamed = not [text for text in texts(packets) if name in text]
    assert unnamed  # SECTION-3C
