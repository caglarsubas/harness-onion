"""MET-020 (GR-REDTEAM-FIXTURES-001; harness-onion #277): CTRL-CLOSURE-001's named checks in
scripts/validate_packet_ownership.py run whenever the catalog id is CTRL-CLOSURE-001, even when the generic
conformance consumer clauses also hold.

An overlapping catalog moves CTRL-CLOSURE-001 into mas-harness-conformance-labs with only generic conformance Make
targets, so every clause of the generic predicate but the packet's own id holds. The dedicated diagnostics then fire
(the repository and the Make targets) and no generic conformance message names the packet; under overlap the
predecessor and path fields each give their own diagnostic. The live catalog gives no CTRL-CLOSURE-001 error, the
live generic consumers keep passing, a generic consumer that owns a local descriptor is still refused, and another
control-plane packet that runs Make targets keeps the exact-descriptor rule. In memory only; no file is written."""

from __future__ import annotations

import copy
import functools
import importlib.util
import re
from pathlib import Path

from scripts.safe_yaml import safe_load

ROOT = Path(__file__).resolve().parents[1]
OWNERSHIP_PATH = ROOT / "scripts/validate_packet_ownership.py"
SPEC = importlib.util.spec_from_file_location("ctrl_closure_named_checks", OWNERSHIP_PATH)
assert SPEC and SPEC.loader
OWNERSHIP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(OWNERSHIP)
PACKET = "CTRL-CLOSURE-001"
CONFORMANCE = "mas-harness-conformance-labs"
CONTROL = "mas-harness-control-plane"
REPOSITORY = "CTRL-CLOSURE-001 must target mas-harness-control-plane"
PREDECESSORS = "CTRL-CLOSURE-001 must depend only on CTRL-TRANSPORT-002A"
PATHS = "CTRL-CLOSURE-001 path authority is not the closed re-run declaration"
TARGETS = "CTRL-CLOSURE-001 Make targets are not the closed verified re-run set"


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
    """The generic predicate's clauses other than the packet's own id (CONF-001's and CTRL-CLOSURE-001's)."""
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


def _consumers(packets):
    return sorted(i for i, p in packets.items() if i not in ("CONF-001", PACKET) and _generic_clauses(p))


def test_an_overlapping_catalog_gives_the_dedicated_diagnostics_and_no_generic_message():
    errors = _errors(_overlap())
    assert REPOSITORY in errors
    assert TARGETS in errors
    assert _generic_messages(errors, PACKET) == []


def test_under_overlap_other_predecessors_give_their_own_diagnostic():
    mine = _mine(_overlap(predecessors=["CTRL-007"]))
    assert PREDECESSORS in mine
    assert _generic_messages(mine, PACKET) == []


def test_under_overlap_a_widened_path_authority_gives_its_own_diagnostic():
    widened = [*_catalog()[PACKET]["allowedPaths"], "evidence/closure/another.json"]
    mine = _mine(_overlap(allowedPaths=widened))
    assert PATHS in mine
    assert _generic_messages(mine, PACKET) == []


def test_the_live_catalog_gives_no_closure_error():
    packets = _catalog()
    assert packets[PACKET]["repository"] == CONTROL
    assert _mine(copy.deepcopy(packets)) == []


def test_the_live_generic_consumers_keep_passing():
    packets = copy.deepcopy(_catalog())
    consumers = _consumers(packets)
    assert consumers
    errors = _errors(packets)
    for packet_id in consumers:
        assert _generic_messages(errors, packet_id) == [], packet_id


def test_a_generic_consumer_with_a_local_descriptor_is_still_refused():
    packets = copy.deepcopy(_catalog())
    plain = [i for i in _consumers(packets) if re.fullmatch(r"(.*[0-9])([A-Z])", i) is None]
    assert plain
    packet_id = plain[0]
    descriptor = "ci/targets/%s.json" % packet_id.casefold()
    packets[packet_id]["allowedPaths"] = [*packets[packet_id]["allowedPaths"], descriptor]
    message = "generic conformance packet %s must use CONF-001 targets without a local descriptor" % packet_id
    assert message in _errors(packets)


def test_another_control_plane_packet_keeps_the_exact_descriptor_rule():
    packets = copy.deepcopy(_catalog())
    bootstrap = OWNERSHIP.PRODUCT_BOOTSTRAP_PACKETS[CONTROL]
    owners = sorted(i for i, p in packets.items()
                    if p.get("repository") == CONTROL and i not in (PACKET, bootstrap)
                    and _targets(p) and re.fullmatch(r"(.*[0-9])([A-Z])", i) is None
                    and "ci/targets/%s.json" % i.casefold() in p.get("allowedPaths", []))
    assert owners
    packet_id = owners[0]
    descriptor = "ci/targets/%s.json" % packet_id.casefold()
    packets[packet_id]["allowedPaths"] = [p for p in packets[packet_id]["allowedPaths"] if p != descriptor]
    assert "packet %s make targets require exact descriptor %s" % (packet_id, descriptor) in _errors(packets)
