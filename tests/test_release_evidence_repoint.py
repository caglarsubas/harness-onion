"""MET-019 (RELEASE-EVIDENCE-002): the capability evidence matrix, revision 2 (CONTRACT_301 r2 section 3a).

The exclusion rows' BLOCKED cells take a producer, owner and next action per column or domain from the projection's
EXCLUSION_CELLS table, every producer a STATUS_KEY key; on R11's rows the two lock cells name the unrun closure proof
first (EXCLUSION_ACTIONS). No old CLOSURE_PROOF form survives as a whole value; no state moves. The control plane's
source pin is the verified R04 merge, its note citing the harness-onion merge record by name and sha256. A pin of
another form is refused by RE_EXCLUSIONS; a record whose exclusion producer is not a STATUS_KEY key, or whose note
lacks the digest, differs from the projection and is refused by RE_PROJECTION. Every case works on in-memory copies
behind an injected reader; no file is written."""
import copy
import importlib.util
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RE = _load("scripts/validate_release_evidence.py", "validate_release_evidence_repoint_under_test")
PROJ = RE.projection
READ = RE.disk_reader(ROOT)
RAW = READ(PROJ.RECORD_PATH)
RECORD = json.loads(RAW)
# The five whole values the re-point retires: MET-008's CLOSURE_PROOF producers and next actions, and the control
# plane's unpinned source note (CONTRACT_301 r2 3a, CREAD_301 F2).
OLD_FORMS = (
    "Build-R11's closure-proof packet (Q-R11-FIRST)",
    "the closure-proof packet, after bundle v9 and R11's adoption of v9's hosted-runner digest",
    "Build-R04's closure-proof packet (F-R04-2)",
    "the closure-proof packet",
    "no verified pin: no record names R04's artifacts at a pin; Build-R04's closure-proof packet records it",
)
MAIN_PIN = "cf1b9f07c35236656923d3207d798ab61bd3d58e"
RECORD_NAME = "handoff/merge-decisions/2026-12-02-mas-harness-control-plane-PR16.json"


def _strings(value):
    if isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)
    elif isinstance(value, str):
        yield value


def _selected(registry=None):
    return [r for r in RECORD["exclusionRows"] if r["id"] not in PROJ.NOT_SELECTED_ROWS
            and (registry is None or r["repository"]["id"] == registry)]


def _named(row):
    return [(n, row["cells"][n]) for n in PROJ.COLUMNS if n in PROJ.EXCLUSION_CELLS] + [
        (n, row["claimDomains"][n]) for n in PROJ.DOMAINS if n in PROJ.EXCLUSION_CELLS]


def _codes(record, monkeypatch, replace=True):
    monkeypatch.setattr(RE.validate_release_profile, "validate_release_profile", lambda: None)
    if replace:
        monkeypatch.setattr(RE.projection, "project", lambda _read: copy.deepcopy(record))
    return RE.validate(record, READ)


def test_the_live_record_is_its_projection_and_passes():
    assert RAW == PROJ.serialize(PROJ.project(READ))
    assert RE.validate(RECORD, READ) == []


def test_no_old_form_survives_and_the_ruled_words_are_counted():
    rows = RECORD["exclusionRows"]
    assert sum(1 for row in rows for s in _strings(row) if s in OLD_FORMS) == 0
    r11_lock_cells = len(_selected("distribution")) * len(PROJ.LOCK_COLUMNS)
    assert sum(1 for row in rows for s in _strings(row) if "closure-proof" in s) == r11_lock_cells
    assert not hasattr(PROJ, "CLOSURE_PROOF")


def test_every_producer_is_a_status_key_and_every_key_is_named():
    assert all(producer in PROJ.STATUS_KEY for producer, _, _ in PROJ.EXCLUSION_CELLS.values())
    named = {c["producer"] for row in RECORD["rows"] + RECORD["exclusionRows"]
             for c in list(row["cells"].values()) + list(row["claimDomains"].values()) if c["producer"]}
    assert set(PROJ.STATUS_KEY) <= named


def test_each_exclusion_cell_takes_the_table():
    # seven cells per row: the columns that are not NOT_SELECTED on an artifact row, and the artifact's domain
    assert len(_named(_selected()[0])) == len(PROJ.EXCLUSION_CELLS) == (
        len(PROJ.COLUMNS) - len(PROJ.ARTIFACT_NOT_SELECTED_COLUMNS) + 1)
    for row in _selected():
        registry = row["repository"]["id"]
        for name, cell in _named(row):
            producer, owner, action = PROJ.EXCLUSION_CELLS[name]
            assert (cell["state"], cell["reference"], cell["producer"], cell["owner"]) == (
                "BLOCKED", PROJ.LOCK_PATH, producer, owner)
            assert cell["nextAction"] == PROJ.EXCLUSION_ACTIONS.get((registry, name), action)
            assert cell["requiredSource"] == ("an artifact record for repositoryId %s in a non-inert release-set lock"
                                              % registry)
    for row in _selected("distribution"):
        for name in PROJ.LOCK_COLUMNS:
            assert row["cells"][name]["nextAction"] == (
                "the closure-proof packet (DIST-CLOSURE-001), then publish the first product release")
    for row in _selected("control-plane"):
        for name in PROJ.LOCK_COLUMNS:
            assert row["cells"][name]["nextAction"] == "publish the first product release"


def test_no_state_moves():
    for row in RECORD["exclusionRows"]:
        states = {c["state"] for c in list(row["cells"].values()) + list(row["claimDomains"].values())}
        if row["id"] in PROJ.NOT_SELECTED_ROWS:
            assert states == {"NOT_SELECTED"}
        else:
            assert states == {"BLOCKED", "NOT_SELECTED"}


def test_the_control_plane_pin_and_its_note():
    plane = [r for r in RECORD["exclusionRows"] if r["repository"]["id"] == "control-plane"]
    assert len(plane) == 2 and PROJ.SOURCE["control-plane"]["mainPin"] == MAIN_PIN
    for row in plane:
        source = row["source"]
        assert source["mainPin"] == MAIN_PIN and re.fullmatch(r"[0-9a-f]{40}", source["mainPin"])
        assert re.search(re.escape(RECORD_NAME) + r" sha256 [0-9a-f]{64} ", source["note"])
        assert "evidence/closure/ctrl-closure-001.json (sha256 " in source["note"]
        assert "control-web" in source["note"] and "profile-compiler-worker" in source["note"]
    assert {r["source"]["mainPin"] for r in RECORD["exclusionRows"] if r["repository"]["id"] == "distribution"} == {
        PROJ.SOURCE["distribution"]["mainPin"]}


@pytest.mark.parametrize("pin", [MAIN_PIN[:7], MAIN_PIN + "0", MAIN_PIN.upper()])
def test_a_main_pin_of_another_form_is_refused(pin, monkeypatch):
    bad = copy.deepcopy(RECORD)
    row = next(r for r in bad["exclusionRows"] if r["repository"]["id"] == "control-plane")
    row["source"]["mainPin"] = pin
    assert _codes(bad, monkeypatch) == ["RE_EXCLUSIONS"]


def _first_plane_row(record):
    return next(r for r in record["exclusionRows"] if r["repository"]["id"] == "control-plane")


@pytest.mark.parametrize("mutate", [
    lambda row: row["cells"]["deploymentProfile"].__setitem__("producer", "a producer that is not a status key"),
    lambda row: row["source"].__setitem__("note", "R04 main cf1b9f07 (CTRL-CLOSURE-001, PR 16)"),
])
def test_a_record_that_differs_from_its_projection_is_refused(mutate, monkeypatch):
    bad = copy.deepcopy(RECORD)
    mutate(_first_plane_row(bad))
    assert _codes(bad, monkeypatch, replace=False) == ["RE_PROJECTION"]
