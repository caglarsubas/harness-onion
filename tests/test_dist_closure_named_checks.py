"""MET-031 (slot 313; harness-onion #301): DIST-CLOSURE-001's named checks in scripts/validate_packet_ownership.py run
whenever the catalog id is DIST-CLOSURE-001, even when the generic conformance consumer clauses also hold
(tests/test_ctrl_closure_named_checks.py's form, #277).

An overlapping catalog moves DIST-CLOSURE-001 into mas-harness-conformance-labs with only generic conformance Make
targets, so every clause of the generic predicate but the packet's own id holds. The dedicated diagnostics then fire
(the repository and the Make targets) and no generic conformance message names the packet; under overlap the
predecessor field, the path field and the closed re-run packets each give their own diagnostic. The live catalog gives
no DIST-CLOSURE-001 error and the live generic consumers keep passing. In memory only; no file is written."""

from __future__ import annotations

import copy
import functools
import importlib.util
from pathlib import Path

from scripts.safe_yaml import safe_load

ROOT = Path(__file__).resolve().parents[1]
OWNERSHIP_PATH = ROOT / "scripts/validate_packet_ownership.py"
SPEC = importlib.util.spec_from_file_location("dist_closure_named_checks", OWNERSHIP_PATH)
assert SPEC and SPEC.loader
OWNERSHIP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(OWNERSHIP)
PACKET = "DIST-CLOSURE-001"
CONFORMANCE = "mas-harness-conformance-labs"
DISTRIBUTION = "mas-harness-distribution"
REPOSITORY = "DIST-CLOSURE-001 must target mas-harness-distribution"
PREDECESSORS = "DIST-CLOSURE-001 must depend only on DIST-005B"
PATHS = "DIST-CLOSURE-001 path authority is not the closed re-run declaration"
SOURCES = "DIST-CLOSURE-001 closed re-run packets are not in the catalog for mas-harness-distribution"
TARGETS = "DIST-CLOSURE-001 Make targets are not the closed verified re-run set"


@functools.lru_cache(maxsize=1)
def _catalog():
    paths = sorted((ROOT / "task-packets").glob("*.yaml"))
    return {p["id"]: p for p in (safe_load(path.read_bytes()) for path in paths)}


def _errors(packets):
    return OWNERSHIP.validate_packet_ownership(packets)


def _mine(packets):
    return [e for e in _errors(packets) if PACKET in e]


def _targets(packet):
    commands = [*packet.get("prefetchCommands", []), *packet.get("offlineAcceptanceCommands", [])]
    return {OWNERSHIP.parse_make_command(packet["id"], c)[0] for c in commands} - {None}


def _generic_clauses(packet):
    """The generic predicate's clauses other than the packet's own id."""
    targets = _targets(packet)
    generic = OWNERSHIP.CONFORMANCE_GENERIC_MAKE_TARGETS
    return packet.get("repository") == CONFORMANCE and bool(targets) and targets <= generic


def _overlap(**changes):
    packets = copy.deepcopy(_catalog())
    packets[PACKET].update(repository=CONFORMANCE, prefetchCommands=[],
                           offlineAcceptanceCommands=[["make", "campaign"]])
    packets[PACKET].update(copy.deepcopy(changes))
    assert _generic_clauses(packets[PACKET])
    return packets


def _generic_messages(errors, packet_id):
    return [e for e in errors if e.startswith("generic conformance packet %s " % packet_id)]


def test_an_overlapping_catalog_gives_the_dedicated_diagnostics_and_no_generic_message():
    errors = _errors(_overlap())
    assert REPOSITORY in errors
    assert TARGETS in errors
    assert _generic_messages(errors, PACKET) == []


def test_under_overlap_other_predecessors_give_their_own_diagnostic():
    mine = _mine(_overlap(predecessors=["DIST-004"]))
    assert PREDECESSORS in mine
    assert _generic_messages(mine, PACKET) == []


def test_under_overlap_a_widened_path_authority_gives_its_own_diagnostic():
    widened = [*_catalog()[PACKET]["allowedPaths"], "evidence/closure/another.json"]
    mine = _mine(_overlap(allowedPaths=widened))
    assert PATHS in mine
    assert _generic_messages(mine, PACKET) == []


def test_under_overlap_a_missing_or_moved_closed_packet_gives_its_own_diagnostic():
    missing = _overlap()
    del missing["DIST-004"]
    moved = _overlap()
    moved["DIST-005B"]["repository"] = CONFORMANCE
    for packets in (missing, moved):
        mine = _mine(packets)
        assert SOURCES in mine
        assert _generic_messages(mine, PACKET) == []


def test_the_live_catalog_gives_no_closure_error():
    packets = _catalog()
    assert packets[PACKET]["repository"] == DISTRIBUTION
    assert _mine(copy.deepcopy(packets)) == []


def test_the_live_generic_consumers_keep_passing():
    packets = copy.deepcopy(_catalog())
    consumers = sorted(i for i, p in packets.items() if i != "CONF-001" and _generic_clauses(p))
    assert consumers and PACKET not in consumers
    errors = _errors(packets)
    for packet_id in consumers:
        assert _generic_messages(errors, packet_id) == [], packet_id
