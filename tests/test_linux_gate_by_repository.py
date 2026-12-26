"""The Linux gate by repository (MET-034): the rule's broken forms, its closed lists and what stays free."""
from __future__ import annotations

import ast
from copy import deepcopy
import json
from pathlib import Path

import pytest
from scripts.safe_yaml import safe_load as safe_yaml_load

from scripts import validate_linux_readiness as guard
from scripts.validate_linux_readiness import validate_linux_readiness

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def inputs():
    packets = {
        path.stem: safe_yaml_load(path.read_text())
        for path in (ROOT / "task-packets").glob("*.yaml")
    }
    policy = json.loads((ROOT / "architecture/linux-readiness.json").read_text())
    return packets, policy


# ---- the Linux gate by repository (MET-034): every packet of the runtime, model and execution planes has
# CONF-LINUX-001 among its predecessors, direct or inherited, or stands on one of two closed lists

RUNTIME, MODEL, EXECUTION = "mas-harness-runtime-plane", "mas-harness-model-plane", "mas-harness-execution-plane"
NO_GATE = "%s has no CONF-LINUX-001 among its predecessors, direct or inherited"
NO_NAME = "%s does not name its repository by one of the 16 full names"
NO_ROW = "%s has a row without the Linux gate, but is no packet of %s"
GATE_BY_NOW = "%s has the Linux gate by now; its row must go"
UNSAFE = "%s has a row without the Linux gate and an empty or unsafe list of allowed paths"
WRITES_MORE = "%s is listed as data only and may write more than adoption records and their tests"
OTHER_SHELL = "%s is a published shell; its allowed paths differ from its row"
ROWS = {**guard.DATA_ONLY_PACKETS, **{name: row[0] for name, row in guard.SHELL_PACKETS.items()}}
# The listed packets that inherit the gate when this one gets it, in the order of the rows.
HEIRS = {
    "EXEC-TEMPORAL-PINS-001": ["EXEC-TEMPORAL-PINS-001", "EXEC-ML-ADOPT-PINS-001"],
    "PLANE-BOOTSTRAP-R05": ["RUN-UI-ADOPT-PINS-001", "PLANE-BOOTSTRAP-R05"],
    "PLANE-BOOTSTRAP-R06": ["MODEL-ADOPT-PINS-001", "PLANE-BOOTSTRAP-R06"],
    "PLANE-BOOTSTRAP-R08": ["EXEC-TEMPORAL-PINS-001", "EXEC-ML-ADOPT-PINS-001", "PLANE-BOOTSTRAP-R08"],
}


def _said(packets, policy):
    """The messages, but not the one on the number of packets, which every added or removed packet causes."""
    return [error for error in validate_linux_readiness(packets, policy)
            if not error.startswith("Current catalog requires")]


def _like(packets, source, before, **more):
    """A new packet: a copy of another one with these predecessors; a field given as None is left out."""
    packet = {**deepcopy(packets[source]), "predecessors": before, **more}
    return {key: value for key, value in packet.items() if value is not None}


def _changed(packets, name, **more):
    """The catalog with one packet changed; a field given as None is left out."""
    packet = {key: value for key, value in {**deepcopy(packets[name]), **more}.items() if value is not None}
    return {**packets, name: packet}


def _plus(packets, name, path):
    return _changed(packets, name, allowedPaths=[*packets[name]["allowedPaths"], path])


def _without_gate(packets, name):
    return _changed(packets, name, predecessors=[p for p in packets[name]["predecessors"] if p != "CONF-LINUX-001"])


NEW = "RUN-OTHER-001"
BROKEN = {
    "a new packet with no predecessor": (lambda p: {**p, NEW: _like(p, "RUN-001", [])}, [NO_GATE % NEW]),
    "a new packet behind a pins packet": (
        lambda p: {**p, NEW: _like(p, "RUN-001", ["RUN-UI-ADOPT-PINS-001"])}, [NO_GATE % NEW]),
    "a new packet behind a shell": (
        lambda p: {**p, "MODEL-OTHER-001": _like(p, "MODEL-001", ["PLANE-BOOTSTRAP-R06"])},
        [NO_GATE % "MODEL-OTHER-001"]),
    "the gate only in the text": (
        lambda p: {**p, "EXEC-OTHER-001": _like(p, "EXEC-001", ["SDK-004"])}, [NO_GATE % "EXEC-OTHER-001"]),
    "the gate's name mistyped": (
        lambda p: {**p, "EXEC-OTHER-001": _like(p, "EXEC-001", ["CONF-LINUX-01"])}, [NO_GATE % "EXEC-OTHER-001"]),
    "two gateless packets that name each other": (
        lambda p: {**p, "RUN-A": _like(p, "RUN-001", ["RUN-B"]), "RUN-B": _like(p, "RUN-001", ["RUN-A"])},
        [NO_GATE % "RUN-A", NO_GATE % "RUN-B"]),
    "a pins packet that is not listed": (
        lambda p: {**p, "MODEL-ADOPT-PINS-002": _like(p, "MODEL-ADOPT-PINS-001", ["PLANE-BOOTSTRAP-R06"])},
        [NO_GATE % "MODEL-ADOPT-PINS-002"]),
    "a listed packet that may write source": (
        lambda p: _plus(p, "MODEL-ADOPT-PINS-001", "src/"), [WRITES_MORE % "MODEL-ADOPT-PINS-001"]),
    "a listed packet that leaves its folder": (
        lambda p: _plus(p, "MODEL-ADOPT-PINS-001", "adoption/../src/"), [UNSAFE % "MODEL-ADOPT-PINS-001"]),
    "a listed packet that has gone": (
        lambda p: {name: packet for name, packet in p.items() if name != "EXEC-TEMPORAL-PINS-001"},
        [NO_ROW % ("EXEC-TEMPORAL-PINS-001", EXECUTION)]),
    "a listed packet in another repository": (
        lambda p: _changed(p, "EXEC-TEMPORAL-PINS-001", repository=RUNTIME),
        [NO_ROW % ("EXEC-TEMPORAL-PINS-001", EXECUTION)]),
    "a mistyped repository": (
        lambda p: {**p, NEW: _like(p, "RUN-001", [], repository=RUNTIME + " ")}, [NO_NAME % NEW]),
    "no repository": (lambda p: {**p, NEW: _like(p, "RUN-001", [], repository=None)}, [NO_NAME % NEW]),
    "a list as repository": (lambda p: {**p, NEW: _like(p, "RUN-001", [], repository=[RUNTIME])}, [NO_NAME % NEW]),
}


@pytest.mark.parametrize("name", BROKEN)
def test_gate_by_repository_refuses_each_broken_form(inputs, name):
    packets, policy = inputs
    change, messages = BROKEN[name]
    before = _other_rules(packets, policy, change)
    assert [error for error in _said(change(packets), policy) if error not in before] == messages


def _other_rules(packets, policy, change):
    """What the module said before this rule existed, on the same catalog."""
    held, guard._linux_gate_errors = guard._linux_gate_errors, lambda _packets: []
    try:
        return _said(change(packets), policy)
    finally:
        guard._linux_gate_errors = held


@pytest.mark.parametrize("packet_id", ["RUN-001", "EXEC-001", "MODEL-001"])
def test_a_first_packet_that_loses_the_gate_is_refused_by_both_rules(inputs, packet_id):
    packets, policy = inputs
    said = _said(_without_gate(packets, packet_id), policy)
    assert "%s Linux predecessors changed" % packet_id in said and NO_GATE % packet_id in said


def test_each_broken_form_has_its_own_message_and_there_are_seventeen():
    assert len(BROKEN) + 3 == 17
    assert len({NO_GATE, NO_NAME, NO_ROW, GATE_BY_NOW, UNSAFE, WRITES_MORE, OTHER_SHELL}) == 7


@pytest.mark.parametrize("packet_id", ROWS)
def test_a_row_that_no_longer_holds_is_refused(inputs, packet_id):
    packets, policy = inputs
    home = ROWS[packet_id]
    away = MODEL if home != MODEL else RUNTIME
    gone = {name: packet for name, packet in packets.items() if name != packet_id}
    by_now = [GATE_BY_NOW % name for name in HEIRS.get(packet_id, [packet_id])]
    for catalog, messages in (
        (gone, [NO_ROW % (packet_id, home)]),
        (_changed(packets, packet_id, repository=away), [NO_ROW % (packet_id, home)]),
        (_changed(packets, packet_id, repository="mas-harness-sdks"), [NO_ROW % (packet_id, home)]),
        (_changed(packets, packet_id, predecessors=["CONF-LINUX-001"]), by_now),
        (_changed(packets, packet_id, predecessors=["RUN-001"]), by_now),
        (_changed(packets, packet_id, allowedPaths=[]), [UNSAFE % packet_id]),
        (_changed(packets, packet_id, allowedPaths=None), [UNSAFE % packet_id]),
        (_changed(packets, packet_id, allowedPaths="adoption/"), [UNSAFE % packet_id]),
        (_plus(packets, packet_id, ["adoption/"]), [UNSAFE % packet_id]),
        (_plus(packets, packet_id, "tests/adoption/.."), [UNSAFE % packet_id]),
        (_plus(packets, packet_id, ""), [UNSAFE % packet_id]),
    ):
        assert [error for error in _said(catalog, policy) if error in _gate_errors(catalog)] == messages


def _gate_errors(packets):
    return guard._linux_gate_errors(packets)


@pytest.mark.parametrize("packet_id", guard.SHELL_PACKETS)
def test_a_shell_whose_paths_changed_is_refused(inputs, packet_id):
    packets, policy = inputs
    paths = packets[packet_id]["allowedPaths"]
    for changed in (paths[:-1], paths[::-1], [*paths, "src/x.py"], [*paths, "adoption/x.json"]):
        assert OTHER_SHELL % packet_id in _said(_changed(packets, packet_id, allowedPaths=changed), policy)


@pytest.mark.parametrize("path", [
    "adoption", "adoption-x/a", "scripts/", "scripts/adoption_check.py/x", "scripts/adoption_check2.py", "tests/",
    "tests/adoption", "/adoption/x", "./adoption/x", "Adoption/x", "src/planeon_runtime/x.py",
])
def test_a_data_only_packet_writes_adoption_records_only(inputs, path):
    packets, policy = inputs
    assert _said(_plus(packets, "RUN-UI-ADOPT-PINS-001", path), policy) == [WRITES_MORE % "RUN-UI-ADOPT-PINS-001"]
    assert _said(_plus(packets, "RUN-UI-ADOPT-PINS-001", "adoption/one-more.json"), policy) == []


@pytest.mark.parametrize("value", [
    "runtime-plane", "R05", "", "mas-harness-Runtime-plane", "planeon/" + RUNTIME, True, 5, {RUNTIME: 1},
])
def test_only_a_full_repository_name_counts(inputs, value):
    packets, policy = inputs
    added = {**packets, NEW: _like(packets, "RUN-001", ["CONF-LINUX-001"], repository=value)}
    assert _said(added, policy) == [NO_NAME % NEW]


@pytest.mark.parametrize("before", [
    "CONF-LINUX-001", {"CONF-LINUX-001": 1}, [["CONF-LINUX-001"]], [{"id": "CONF-LINUX-001"}], [5, None],
    ["NOT-THERE-001"], [NEW], ["conf-linux-001"], ["CONF-LINUX-001 "],
])
def test_only_a_predecessor_by_its_exact_name_counts(inputs, before):
    packets, policy = inputs
    assert _said({**packets, NEW: _like(packets, "RUN-001", before)}, policy) == [NO_GATE % NEW]


def test_the_gate_may_be_inherited_and_other_repositories_are_free(inputs):
    packets, policy = inputs
    for added in (
        {NEW: _like(packets, "RUN-001", ["CONF-LINUX-001"])},
        {NEW: _like(packets, "RUN-001", ["RUN-001"])},
        {NEW: _like(packets, "RUN-001", ["PLANE-BOOTSTRAP-R05", "CONF-LINUX-001"])},
        {"RUN-A": _like(packets, "RUN-001", ["RUN-B"]),
         "RUN-B": _like(packets, "RUN-001", ["RUN-A", "SDK-004", "EXEC-001"])},
        {"CTRL-OTHER-001": _like(packets, "CTRL-FIX-003", [])},
    ):
        assert _said({**packets, **added}, policy) == []


def test_the_closed_list_of_names_equals_its_two_sources_and_covers_the_catalog(inputs):
    packets, _ = inputs
    tree = ast.parse((ROOT / "scripts/validate_readiness.py").read_text())
    thirteen = next(ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
                    and getattr(node.targets[0], "id", "") == "EXPECTED_REPOSITORIES")
    register = json.loads((ROOT / "architecture/repository-registration/repositories.json").read_text())
    three = {row["name"] for row in register["repositories"]}
    assert (len(thirteen), len(three), len(guard.REPOSITORY_NAMES)) == (13, 3, 16)
    assert set(thirteen) | three == guard.REPOSITORY_NAMES
    assert {packet["repository"] for packet in packets.values()} <= guard.REPOSITORY_NAMES
    assert guard.GATED_REPOSITORIES == {RUNTIME, MODEL, EXECUTION}
    assert guard.GATED_REPOSITORIES <= guard.REPOSITORY_NAMES
    assert guard.check is validate_linux_readiness
