"""MET-PERF-054 (slot 322, CONTRACT_322 section 3e): CTRL-EXIT-001's closed exact exemption in
scripts/validate_packet_ownership.py, the third of its kind (tests/test_ctrl_closure_ownership.py and
tests/test_dist_closure_ownership.py hold the first two).

The live catalog with CTRL-EXIT-001 gives the ownership errors that the catalog without it gives, in the same order. Each
closed value refuses when it differs: the repository, the five predecessors and their order, the two paths and their
order, the presence and the repository of each of the five sources, and the Make targets (each of the 27 gone in turn, one
more); the target set is read from the whole catalog: transport-bootstrap plus the union of the five sources' acceptance
targets, and no source has a prefetch command. Another packet of this repository that runs the same targets without its
exact descriptor is still refused by the rule that the exemption sits before.
The same commands in another order are not refused, as with the two sisters; no case here says otherwise.
In memory only; no file is written, and no packet of the catalog is changed: each case replaces it by a changed copy."""

from __future__ import annotations

import functools
import importlib.util
from pathlib import Path

import pytest

from scripts.safe_yaml import safe_load

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("ctrl_exit_ownership", ROOT / "scripts/validate_packet_ownership.py")
assert SPEC and SPEC.loader
OWNERSHIP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(OWNERSHIP)
PACKET = "CTRL-EXIT-001"
SOURCES = ["CTRL-TRANSPORT-002A", "CTRL-CLOSURE-001", "CTRL-CONSOLE-HONEST-001", "CTRL-SETUP-LATER-001",
           "CTRL-STATUS-HONEST-001"]
PATHS = ["evidence/exit/control-web.json", "evidence/exit/profile-compiler-worker.json"]
TARGETS = 27
WRONG_TARGETS = "CTRL-EXIT-001 Make targets are not the closed verified re-run set"


@functools.lru_cache(maxsize=1)
def _catalog():
    paths = sorted((ROOT / "task-packets").glob("*.yaml"))
    return {p["id"]: p for p in (safe_load(path.read_bytes()) for path in paths)}


def _errors(packets):
    return OWNERSHIP.validate_packet_ownership(packets)


def _with(name=PACKET, **changes):
    """The errors of the live catalog with one packet replaced by a changed copy."""
    packets = _catalog()
    return _errors({**packets, name: {**packets[name], **changes}})


def _acceptance_targets(packet):
    return {OWNERSHIP.parse_make_command(packet["id"], c)[0] for c in packet["offlineAcceptanceCommands"]} - {None}


def test_the_live_catalog_gains_no_ownership_error_from_the_exit_packet():
    # the era bridge, generic: a later packet that names this one as a predecessor is on neither side of the comparison
    packets = {k: v for k, v in _catalog().items() if PACKET not in v["predecessors"]}
    assert PACKET in packets
    assert _errors(packets) == _errors({k: v for k, v in packets.items() if k != PACKET})
    assert not any(PACKET in error for error in _errors(_catalog()))


def test_the_closed_target_set_is_the_union_of_the_five_sources_acceptance_targets():
    packets = _catalog()
    union = set().union(*(_acceptance_targets(packets[s]) for s in SOURCES)) | {"transport-bootstrap"}
    assert _acceptance_targets(packets[PACKET]) == union and len(union) == TARGETS
    assert [packets[s]["prefetchCommands"] for s in SOURCES] == [[]] * len(SOURCES)


@pytest.mark.parametrize("repository", ["mas-harness-runtime-plane", "mas-harness-conformance-labs"])
def test_another_repository_is_refused(repository):
    assert "CTRL-EXIT-001 must target mas-harness-control-plane" in _with(repository=repository)


@pytest.mark.parametrize("predecessors", [
    [*SOURCES[:-1], "CTRL-INTEGRATE-001"], SOURCES[:-1], [*SOURCES, "CTRL-INTEGRATE-001"], SOURCES[::-1], []],
    ids=["another", "one-less", "one-more", "another-order", "none"])
def test_other_predecessors_are_refused(predecessors):
    assert "CTRL-EXIT-001 must depend only on its five closed predecessors" in _with(predecessors=predecessors)


@pytest.mark.parametrize("paths", [
    [*PATHS, "evidence/exit/another.json"], [*PATHS, "ci/targets/ctrl-exit-001.json"], PATHS[:1],
    [PATHS[0], "evidence/exit/another.json"], PATHS[::-1]],
    ids=["one-more", "its-own-descriptor", "one-less", "another", "another-order"])
def test_another_path_authority_is_refused(paths):
    assert "CTRL-EXIT-001 path authority is not the two closed exit records" in _with(allowedPaths=paths)


@pytest.mark.parametrize("place", range(TARGETS))
def test_each_missing_target_is_refused(place):
    packet = _catalog()[PACKET]
    gone = sorted(_acceptance_targets(packet))[place]
    commands = [c for c in packet["offlineAcceptanceCommands"] if OWNERSHIP.parse_make_command(PACKET, c)[0] != gone]
    assert len(commands) < len(packet["offlineAcceptanceCommands"])
    assert WRONG_TARGETS in _with(offlineAcceptanceCommands=commands)


def test_an_added_target_is_refused():
    commands = [*_catalog()[PACKET]["offlineAcceptanceCommands"], ["make", "ctrl-exit-001-extra"]]
    assert WRONG_TARGETS in _with(offlineAcceptanceCommands=commands)


@pytest.mark.parametrize("source", SOURCES)
def test_a_missing_or_moved_source_is_refused(source):
    message = "CTRL-EXIT-001 closed predecessors are not in the catalog for mas-harness-control-plane"
    assert message in _errors({k: v for k, v in _catalog().items() if k != source})
    assert message in _with(source, repository="mas-harness-runtime-plane")


def test_another_packet_without_its_descriptor_is_still_refused():
    packets = _catalog()
    other = {**packets[PACKET], "id": "CTRL-EXIT-002", "branch": "codex/ctrl-exit-002-other",
             "allowedPaths": ["evidence/exit/another.json"]}
    assert ("packet CTRL-EXIT-002 make targets require exact descriptor ci/targets/ctrl-exit-002.json"
            in _errors({**packets, other["id"]: other}))
