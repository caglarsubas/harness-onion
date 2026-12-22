"""MET-029 (slot 311, CONTRACT_311 section 4c): DIST-CLOSURE-001's closed exact exemption in
scripts/validate_packet_ownership.py, CTRL-CLOSURE-001's form (tests/test_ctrl_closure_ownership.py).

The live catalog with DIST-CLOSURE-001 gives no ownership error that the catalog without it lacks. Each closed value
refuses when it differs: the repository, the predecessors, the path authority, the closed re-run packets' presence
and repository, and the Make targets (one added, one missing); the target set is read from the whole catalog
(transport-bootstrap plus the union of DIST-001, DIST-FIX-001, DIST-OCI-001, DIST-002, DIST-003, DIST-AIR-001,
DIST-004 and DIST-005B's acceptance targets; their prefetch targets are out). Any other product packet that runs
Make targets without its exact descriptor is still refused by the rule the exemption sits before.
In memory only; no file is written."""

from __future__ import annotations

import copy
import functools
import importlib.util
from pathlib import Path

from scripts.safe_yaml import safe_load

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("dist_closure_ownership", ROOT / "scripts/validate_packet_ownership.py")
assert SPEC and SPEC.loader
OWNERSHIP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(OWNERSHIP)
PACKET = "DIST-CLOSURE-001"
SOURCES = ("DIST-001", "DIST-FIX-001", "DIST-OCI-001", "DIST-002", "DIST-003", "DIST-AIR-001", "DIST-004",
           "DIST-005B")


@functools.lru_cache(maxsize=1)
def _catalog():
    paths = sorted((ROOT / "task-packets").glob("*.yaml"))
    return {p["id"]: p for p in (safe_load(path.read_bytes()) for path in paths)}


def _errors(packets):
    return OWNERSHIP.validate_packet_ownership(packets)


def _mine(packets):
    return [e for e in _errors(packets) if PACKET in e]


def _with(**changes):
    packets = copy.deepcopy(_catalog())
    packets[PACKET].update(changes)
    return packets


def _acceptance_targets(packet):
    return {OWNERSHIP.parse_make_command(packet["id"], c)[0] for c in packet["offlineAcceptanceCommands"]} - {None}


def test_the_live_catalog_gains_no_ownership_error_from_the_closure():
    packets = copy.deepcopy(_catalog())
    without = {k: v for k, v in packets.items() if k != PACKET}
    assert PACKET in packets
    assert _errors(packets) == _errors(without)
    assert _mine(packets) == []


def test_the_closed_target_set_is_the_union_of_the_closed_packets_acceptance_targets():
    packets = _catalog()
    union = set().union(*(_acceptance_targets(packets[s]) for s in SOURCES)) | {"transport-bootstrap"}
    assert _acceptance_targets(packets[PACKET]) == union
    prefetch = {OWNERSHIP.parse_make_command(s, c)[0] for s in SOURCES for c in packets[s]["prefetchCommands"]}
    assert prefetch and not prefetch & _acceptance_targets(packets[PACKET])


def test_another_repository_is_refused():
    refused = _mine(_with(repository="mas-harness-runtime-plane"))
    assert "DIST-CLOSURE-001 must target mas-harness-distribution" in refused


def test_other_predecessors_are_refused():
    assert "DIST-CLOSURE-001 must depend only on DIST-005B" in _mine(_with(predecessors=["DIST-004"]))


def test_a_widened_path_authority_is_refused():
    paths = ["evidence/closure/dist-closure-001.json", "ci/targets/dist-closure-001.json"]
    assert "DIST-CLOSURE-001 path authority is not the closed re-run declaration" in _mine(_with(allowedPaths=paths))


def test_an_added_target_is_refused():
    commands = copy.deepcopy(_catalog()[PACKET]["offlineAcceptanceCommands"]) + [["make", "dist-closure-001-extra"]]
    assert "DIST-CLOSURE-001 Make targets are not the closed verified re-run set" in _mine(
        _with(offlineAcceptanceCommands=commands))


def test_a_missing_target_is_refused():
    commands = copy.deepcopy(_catalog()[PACKET]["offlineAcceptanceCommands"])[:-1]
    assert "DIST-CLOSURE-001 Make targets are not the closed verified re-run set" in _mine(
        _with(offlineAcceptanceCommands=commands))


def test_a_missing_or_moved_closed_packet_is_refused():
    message = "DIST-CLOSURE-001 closed re-run packets are not in the catalog for mas-harness-distribution"
    missing = copy.deepcopy(_catalog())
    del missing["DIST-004"]
    assert message in _mine(missing)
    moved = copy.deepcopy(_catalog())
    moved["DIST-005B"]["repository"] = "mas-harness-runtime-plane"
    assert message in _mine(moved)


def test_another_product_packet_without_its_descriptor_is_still_refused():
    packets = copy.deepcopy(_catalog())
    other = copy.deepcopy(packets[PACKET])
    other.update(id="DIST-CLOSURE-002", branch="codex/dist-closure-002-other",
                 allowedPaths=["evidence/closure/dist-closure-002.json"])
    packets[other["id"]] = other
    assert ("packet DIST-CLOSURE-002 make targets require exact descriptor ci/targets/dist-closure-002.json"
            in _errors(packets))
