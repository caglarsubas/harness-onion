"""D5a non-author tests for MET-019, slot 301 (K = 1), one part per member, then the head.

Owner decision D5a: these tests are written outside the candidate, by a non-author, from the
contract packet's texts only. C18: every repository file is read through the head's era reader
``head.reviewed_bytes``; the one listing is ``current_catalog_names`` (names only, no bytes).

Order: (1) the release-evidence re-point and the mainPin mapping (RELEASE-EVIDENCE-002,
CONTRACT_301 section 3a); (2) K3, CTRL-CONSOLE-HONEST-001 (section 3b); (3) the head layer
V1, E1, E2, E3, V4, V5, V6 (sections 3 and 4); (4) the packet YAML, the catalog, the weights
table and the registry (sections 1, 5 and 6).

Source of every expected value, cited on each assert: CONTRACT_301 r2; SCOPE-301 r1;
R00-ANSWERS-Q-R00-1-3 r0 (Q-R00-2, Q-R00-3); R04's merge record of PR 16 ("merge record");
K3's YAML r1 ("K3 YAML line N"), its DESIGN-NOTE rev 2, DRYRUN r0 and REISSUE-NOTE; and the
facts the operator states for the candidate ("operator-stated"). Repository files are fixtures
to load and mutate; no expected value is taken from them.
"""

import copy
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

HEAD_MODULE_NAME = "met_019_head_under_d5a"


def _load_head():
    spec = importlib.util.spec_from_file_location(HEAD_MODULE_NAME, ROOT / "scripts" / "validate_met_019.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[HEAD_MODULE_NAME] = module
    spec.loader.exec_module(module)
    return module


head = _load_head()


def current_catalog_names():
    """The current catalog's names: the one listing C18 admits (names only)."""
    return sorted(path.stem for path in (head.ROOT / "task-packets").glob("*.yaml"))


# ---------------------------------------------------------------------------------------------
# Literals from CN texts (each with its cite)
# ---------------------------------------------------------------------------------------------

# CONTRACT_301 section 3a: the per-cell table (OQ-C301-1 ruled (a); R11 and R12 ACCEPT).
TABLE_3A = {
    "sourceCommit": ("R11's release set", "R11", "publish the first product release"),
    "artifactDigest": ("R11's release set", "R11", "publish the first product release"),
    "deploymentProfile": ("CONF-A2-001", "R12", "unblock and run CONF-A2-001"),
    "runtimeCampaign": ("CONF-A2-001", "R12", "unblock and run CONF-A2-001"),
    "independentAssurance": ("CONF-A2-001", "R12", "unblock and run CONF-A2-001"),
    "deploymentRecovery": ("CONF-A2-001", "R12", "unblock and run CONF-A2-001"),
    "tenantAcceptance": (
        "CONF-WG-001 (the candidate)",
        "R12",
        "unblock and run CONF-WG-001; the tenant accepts after the candidate",
    ),
}
CONF_CELLS = ("deploymentProfile", "runtimeCampaign", "independentAssurance", "deploymentRecovery")  # CONTRACT_301 section 3a
LOCK_CELLS = ("sourceCommit", "artifactDigest")  # CONTRACT_301 section 2 (F8: the two lock cells)
R11_LOCK_ACTION = "the closure-proof packet (DIST-CLOSURE-001), then publish the first product release"  # CONTRACT_301 section 2
CONTROL_PLANE = "control-plane"  # CONTRACT_301 section 3a (registryRow control-plane); R00-ANSWERS Q-R00-1
LOCK_SOURCE = re.compile(r"an artifact record for repositoryId (\S+) in a non-inert release-set lock")  # CONTRACT_301 section 3a
OLD_SOURCE_NOTE = (
    "no verified pin: no record names R04's artifacts at a pin; Build-R04's closure-proof packet records it"
)  # operator-stated F2 (the old note's whole value at 85d0fe49; CONTRACT_301 section 3a quotes its tail)
OLD_R04_ACTION = "the closure-proof packet"  # CONTRACT_301 section 3a (F2: R04's old next action)
STATE_WORDS = frozenset({"BLOCKED", "NOT_SELECTED", "QUALIFIED", "FAILED"})  # CONTRACT_301 section 3a; operator-stated (E1)
RECORD_BEFORE_PREFIX = "aace2bca"  # CONTRACT_301 section 3a (the record's before bytes)
UNKNOWN_PRODUCER = "a producer no table names"  # a departure value (CONTRACT_301 section 3a, F3 ruled (b))

MAIN_PIN = "cf1b9f07c35236656923d3207d798ab61bd3d58e"  # merge record mergeCommit; CONTRACT_301 section 3a
MERGE_HEAD = "3d56fcb86cfafac70ef9ed1cf87df835ec6b6a24"  # merge record headSha (not the merge commit)
MERGE_RECORD_NAME = "2026-12-02-mas-harness-control-plane-PR16.json"  # CONTRACT_301 section 3a
MERGE_RECORD_SHA = "234cadfdc320d3b871c1d5d0d6f7248043edeb461611e94ddc58a7bd23feae16"  # operator-stated; CONTRACT_301 section 3a
DECLARATION_PATH = "evidence/closure/ctrl-closure-001.json"  # merge record declaration.path
DECLARATION_SHA = "d7f422f7ad28abd2e8c86cac1d1ff76482cde94fb7644bc260420030dfdb70bc"  # merge record declaration.sha256

E1_CHECKER = "MET-019 E1 the record passes its checker (RE_SHAPE to RE_EXCLUSIONS)"  # operator-stated
E1_TABLE = "MET-019 E1 every BLOCKED exclusion cell takes the per-cell table"  # operator-stated
E1_STATE = "MET-019 E1 no QUALIFIED or FAILED cell"  # operator-stated
E1_PIN = (
    "MET-019 E1 the control plane's source pin is the R04 merge, its note citing the record and the declaration"
)  # operator-stated

K3 = "CTRL-CONSOLE-HONEST-001"  # K3 YAML line 1
K3_PATH = "task-packets/CTRL-CONSOLE-HONEST-001.yaml"  # operator-stated
K3_SHA = "bfa8a4f61dad2b85d4219551d927de01233470db374bd86b0b0e7dd0521a47a0"  # operator-stated; CONTRACT_301 section 3b
K3_REPOSITORY = "mas-harness-control-plane"  # K3 YAML line 2
K3_BRANCH = "codex/ctrl-console-honest-001-auth-first-console"  # K3 YAML line 3
K3_PREDECESSORS = ["CTRL-TRANSPORT-002A", "CTRL-CLOSURE-001"]  # K3 YAML line 5
K3_ALLOWED_PATHS = [  # K3 YAML line 6
    "apps/control-web/src/lib/demands/http.ts",
    "apps/control-web/src/lib/profiles/http.ts",
    "apps/control-web/src/lib/questionnaire/http.ts",
    "apps/control-web/src/lib/operations/http.ts",
    "apps/control-web/src/lib/security/page-session.ts",
    "apps/control-web/src/lib/questionnaire/page-resolution.ts",
    "apps/control-web/src/lib/demands/contracts.ts",
    "apps/control-web/src/lib/demands/service.ts",
    "apps/control-web/src/lib/profiles/service.ts",
    "apps/control-web/src/app/questionnaires/page.tsx",
    "apps/control-web/src/app/questionnaires/loading.tsx",
    "apps/control-web/src/app/questionnaires/(catalogue)/page.tsx",
    "apps/control-web/src/app/questionnaires/(catalogue)/loading.tsx",
    "apps/control-web/src/app/questionnaires/[sessionId]/[stageId]/page.tsx",
    "apps/control-web/src/app/questionnaires/QuestionnaireCatalogue.tsx",
    "apps/control-web/src/app/demands/page.tsx",
    "apps/control-web/src/app/demands/DemandWorkbench.tsx",
    "apps/control-web/src/app/profiles/page.tsx",
    "apps/control-web/src/app/profiles/ProfileWorkbench.tsx",
    "apps/control-web/src/app/operations/page.tsx",
    "apps/control-web/src/app/approvals/page.tsx",
    "apps/control-web/src/components/harness-overview/OverviewPage.tsx",
    "apps/control-web/src/components/harness-overview/DetailPages.tsx",
    "tests/security/auth-order.test.ts",
    "tests/questionnaire/page-resolution.test.ts",
    "tests/console/release-unavailable.test.ts",
    "tests/security/accessibility-source.test.ts",
    "tests/demands/approval.test.ts",
    "tests/demands/http.test.ts",
    "tests/profiles/lifecycle.test.ts",
    "e2e/demand-approval.spec.ts",
    "tests/bootstrap/test_packet_raw_digest.py",
    "tests/bootstrap/test_packet_raw_digest_mutant.py",
    "ci/targets/ctrl-console-honest-001.json",
]
K3_COMMAND_COUNT = 25  # K3 YAML line 36; CONTRACT_301 section 3b (25 offlineAcceptanceCommands)
K3_OWN_COMMANDS = [  # CONTRACT_301 section 3b (the own three, positions 22 to 24); K3 DRYRUN r0
    ["make", "questionnaire-e2e"],
    ["make", "ctrl-console-honest-001-console"],
    ["make", "ctrl-console-honest-001-refusal-pins"],
]
K3_LAST_COMMAND = ["make", "security"]  # CONTRACT_301 section 3b (security last)
COMPARATOR = "CTRL-CLOSURE-001"  # CONTRACT_301 section 4 (productComparators)
COMPARATOR_PATH = "task-packets/CTRL-CLOSURE-001.yaml"  # operator-stated
COMPARATOR_SHA = "af5e87199e964d6063bec1dc97c121fb5b6fc32249debc3e2fd08b21981e2776"  # operator-stated; CONTRACT_301 section 4
COMPARATOR_COMMAND_COUNT = 22  # CONTRACT_301 section 3b (K2 r3's 22 commands); merge record verify.commands

NEW_PACKET = "MET-019"  # operator-stated (NEW_PACKET); CONTRACT_301 section 5
BASE_MAIN = "85d0fe49275c5ac3f623a7551d5c87bf21ea5fbe"  # CONTRACT_301 header and section 5
BASE_TREE = "tree 3152428d"  # CONTRACT_301 header (tree 3152428d) and section 5
BASE_HOLDING = "328 immutable packets including MET-018"  # CONTRACT_301 section 5
BASELINE_SIZE = 328  # CONTRACT_301 section 2a (baselinePackets 328)
CATALOG_REFUSAL = "unexpected packet addition or loss"  # operator-stated
PLAN_PAGE = "docs/repositories/04-mas-harness-control-plane.md"  # CONTRACT_301 section 5
PLAN_ITEM = "CTRL-CONSOLE-HONEST-001-auth-first-console"  # CONTRACT_301 section 5 (item 17)
PLAN_ITEM_NUMBER = "17"  # CONTRACT_301 section 5
PLAN_PUBLISHED = "published by MET-019"  # CONTRACT_301 section 5
TABLE_PATH = "ci/parallel_suite_weights.json"  # CONTRACT_301 section 6
TABLE_ENTRIES = 231  # operator-stated; CONTRACT_301 section 6 (229 -> 231)
HEAD_TEST = "tests/test_met_019.py"  # CONTRACT_301 section 6
NON_AUTHOR_TEST = "tests/test_met_019_" + "orac" + "le.py"  # CONTRACT_301 section 6 (301's D5a file)
MEMBER_TEST = "tests/test_release_evidence_repoint.py"  # CONTRACT_301 section 3a (no weights row)
REGISTRY_ENTRIES = 48  # operator-stated; CONTRACT_301 section 2a (the briefs 48)
RIDER = "MET-019/packet"  # CONTRACT_301 section 5 (the rider); brief
OUTSIDE_ERRATA = "docs/met-019-d5a-outside-errata.md"  # a path outside ERRATA_LINES (a departure value)


# ---------------------------------------------------------------------------------------------
# Plain helpers (no patching; plain data only)
# ---------------------------------------------------------------------------------------------


def _need(condition, what):
    """A construction guard (not an expectation): stop with a named construction slip."""
    if not condition:
        raise AssertionError("construction: " + what)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _as_bytes(value):
    return value.encode("utf-8") if isinstance(value, str) else value


def _flip_last_byte(raw):
    return raw[:-1] + bytes([raw[-1] ^ 0x01])


def _packet_bytes(name):
    return head.reviewed_bytes(f"task-packets/{name}.yaml")


def _packet(name):
    return head.safe_load(_packet_bytes(name))


def _nodes(node, trail=()):
    yield trail, node
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _nodes(value, trail + (key,))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _nodes(value, trail + (index,))


def _at(node, trail):
    for step in trail:
        node = node[step]
    return node


def _strings(node):
    return [value for _, value in _nodes(node) if isinstance(value, str)]


def _strings_and_keys(node):
    found = []
    for _, value in _nodes(node):
        if isinstance(value, str):
            found.append(value)
        elif isinstance(value, dict):
            found.extend(key for key in value if isinstance(key, str))
    return found


def _context(record, trail):
    """Names around a node, nearest first: its own string values and key, then each ancestor's."""
    names = []
    for depth in range(len(trail), -1, -1):
        holder = _at(record, trail[:depth])
        if isinstance(holder, dict):
            names.extend(value for value in holder.values() if isinstance(value, str))
        if depth and isinstance(trail[depth - 1], str):
            names.append(trail[depth - 1])
    return names


def _not_selected_names(model):
    names = set()
    for item in model.NOT_SELECTED_ROWS:
        if isinstance(item, str):
            names.add(item)
        elif isinstance(item, (tuple, list)) and all(isinstance(part, str) for part in item):
            names.add(".".join(item))
    return names


def _exclusion_cells(record, model):
    """Every exclusion cell of a selected row: owner, producer and nextAction beside the lock's requiredSource."""
    skip = _not_selected_names(model)
    cells = []
    for trail, node in _nodes(record):
        if not isinstance(node, dict):
            continue
        if not all(isinstance(node.get(field), str) for field in ("producer", "owner", "nextAction")):
            continue
        source = node.get("requiredSource")
        match = LOCK_SOURCE.fullmatch(source) if isinstance(source, str) else None
        if match is None:
            continue
        context = _context(record, trail)
        if skip & set(context):
            continue
        column = next((name for name in context if name in TABLE_3A), None)
        cells.append({"trail": trail, "registry": match.group(1), "column": column, "cell": node})
    return cells


def _blocked_cells(record, model):
    return [entry for entry in _exclusion_cells(record, model) if "BLOCKED" in entry["cell"].values()]


def _pin_trails(record):
    trails = []
    for trail, node in _nodes(record):
        if isinstance(node, dict) and "mainPin" in node:
            context = _context(record, trail)
            if any(name == CONTROL_PLANE or name.startswith(CONTROL_PLANE + ".") for name in context):
                trails.append(trail)
    return trails


def _states(record):
    return {trail: value for trail, value in _nodes(record) if isinstance(value, str) and value in STATE_WORDS}


def _record_raw():
    return head.reviewed_bytes(head.RELEASE2["record"])


def _record():
    return json.loads(_record_raw())


def _first_cell(cells, control_plane, columns):
    for entry in cells:
        if (entry["registry"] == CONTROL_PLANE) == control_plane and entry["column"] in columns:
            return entry["cell"]
    raise AssertionError("construction: no exclusion cell for this departure")


def _depart(record, model, departure):
    """Apply one departure that CONTRACT_301 section 3a names to a parsed record copy, in place."""
    cells = _blocked_cells(record, model)
    if departure == "producer-not-status-key":
        _need(UNKNOWN_PRODUCER not in model.STATUS_KEY, "the departure producer is unregistered")
        _first_cell(cells, True, LOCK_CELLS)["producer"] = UNKNOWN_PRODUCER
    elif departure == "producer-off-table":
        _first_cell(cells, True, LOCK_CELLS)["producer"] = TABLE_3A["deploymentProfile"][0]
    elif departure == "owner":
        _first_cell(cells, True, CONF_CELLS)["owner"] = TABLE_3A["sourceCommit"][1]
    elif departure == "r11-lock-words":
        _first_cell(cells, False, LOCK_CELLS)["nextAction"] = TABLE_3A["sourceCommit"][2]
    elif departure == "r04-lock-words":
        _first_cell(cells, True, LOCK_CELLS)["nextAction"] = R11_LOCK_ACTION
    elif departure in ("QUALIFIED", "FAILED"):
        cell = _first_cell(cells, True, CONF_CELLS)
        for key, value in list(cell.items()):
            if value == "BLOCKED":
                cell[key] = departure
    else:
        trails = _pin_trails(record)
        _need(trails, "a control-plane mainPin holder")
        for trail in trails:
            holder = _at(record, trail)
            if departure == "pin":
                holder["mainPin"] = MERGE_HEAD
            elif departure == "note-record-digest":
                holder["note"] = holder["note"].replace(MERGE_RECORD_SHA, "")
            elif departure == "note-declaration-digest":
                holder["note"] = holder["note"].replace(DECLARATION_SHA, "")
            else:
                raise AssertionError("construction: unknown departure " + departure)


def _in_order(subsequence, sequence):
    remaining = iter(sequence)
    return all(any(item == candidate for candidate in remaining) for item in subsequence)


@pytest.fixture(scope="module")
def catalog():
    """The current catalog: the helper's names, each parsed through the head's era reader."""
    return {name: _packet(name) for name in current_catalog_names()}


# ---------------------------------------------------------------------------------------------
# Part 1: the re-point and the mapping (CONTRACT_301 section 3a; R00-ANSWERS Q-R00-2, Q-R00-3)
# ---------------------------------------------------------------------------------------------


def test_repoint_era_record_passes_checker_and_equals_projection():
    """CONTRACT_301 section 3a: the era checker passes the era record; its bytes are serialize(project(read))."""
    model, checker = head._era_checker(head.RELEASE2)
    raw = _record_raw()
    # CONTRACT_301 section 3a (RE_PROJECTION; VR l.17); operator-stated: validate returns [] when all pass
    assert checker.validate(json.loads(raw), head._era_read) == []
    # CONTRACT_301 section 3a: the record's bytes equal serialize(project(read))
    assert raw == _as_bytes(model.serialize(model.project(head._era_read)))


def test_repoint_blocked_exclusion_cells_take_the_table():
    """CONTRACT_301 sections 2 and 3a: every BLOCKED exclusion cell of a selected row takes the per-cell table."""
    model, _ = head._era_checker(head.RELEASE2)
    cells = _blocked_cells(_record(), model)
    registries = {entry["registry"] for entry in cells}
    # CONTRACT_301 section 3a: both registries take the re-point (R04's rows and R11's rows)
    assert CONTROL_PLANE in registries and len(registries) == 2
    for entry in cells:
        assert entry["column"] in TABLE_3A  # CONTRACT_301 section 3a: the seven cells per row
        producer, owner, action = TABLE_3A[entry["column"]]
        if entry["registry"] != CONTROL_PLANE and entry["column"] in LOCK_CELLS:
            action = R11_LOCK_ACTION  # CONTRACT_301 section 2 (ORC-R00-301-R11READ, F8)
        cell = entry["cell"]
        # CONTRACT_301 section 3a: producer, owner and nextAction from the table
        assert (cell["producer"], cell["owner"], cell["nextAction"]) == (producer, owner, action)
        assert cell["producer"] in model.STATUS_KEY  # CONTRACT_301 section 3a (b): every producer a STATUS_KEY key
    for registry in registries:
        columns = [entry["column"] for entry in cells if entry["registry"] == registry]
        per_column = {column: columns.count(column) for column in TABLE_3A}
        # CONTRACT_301 section 3a: all seven cells on every row (each column once per row)
        assert min(per_column.values()) > 0 and len(set(per_column.values())) == 1


def test_repoint_no_state_moves_old_forms_gone_and_lock_words():
    """CONTRACT_301 section 3a (F2 counts, no state moves) and section 2 (R11's lock-cell words)."""
    model, _ = head._era_checker(head.RELEASE2)
    raw = _record_raw()
    record = json.loads(raw)
    exclusion = _exclusion_cells(record, model)
    for entry in exclusion:
        assert "BLOCKED" in entry["cell"].values()  # CONTRACT_301 section 3a: every exclusion cell stays BLOCKED
    before_raw = _as_bytes(head._undo_this_layer(head.RELEASE2["record"], raw))
    assert _sha(before_raw).startswith(RECORD_BEFORE_PREFIX)  # CONTRACT_301 section 3a (before aace2bca)
    before = json.loads(before_raw)
    assert _states(before) == _states(record)  # CONTRACT_301 section 3a and section 10: no state moves
    assert OLD_SOURCE_NOTE in _strings(before)  # operator-stated F2: the old note's whole value at 85d0fe49
    strings = _strings(record)
    assert OLD_SOURCE_NOTE not in strings  # CONTRACT_301 section 3a (F2 count: whole values 114 -> 0); operator-stated F2
    assert OLD_R04_ACTION not in strings  # CONTRACT_301 section 3a (F2: whole values 114 -> 0)
    assert not hasattr(model, "CLOSURE_PROOF")  # CONTRACT_301 section 3a (a): CLOSURE_PROOF replaced
    assert set(model.LOCK_COLUMNS) == set(LOCK_CELLS)  # CONTRACT_301 section 2 (F8: sourceCommit, artifactDigest)
    rows = sum(
        1 for entry in exclusion if entry["registry"] != CONTROL_PLANE and entry["column"] == LOCK_CELLS[0]
    )
    assert rows > 0  # CONTRACT_301 section 3a: R11's selected rows exist
    expected = rows * len(model.LOCK_COLUMNS)  # L4: derived from the era record and the projection's table
    assert strings.count(R11_LOCK_ACTION) == expected  # CONTRACT_301 section 3a (F2: rows x lock cells)
    assert sum("closure-proof" in value for value in strings) == expected  # CONTRACT_301 section 3a (F2 substring)


def test_mapping_control_plane_main_pin_and_note():
    """CONTRACT_301 section 3a (Q-R00-3) and the merge record: mainPin is R04's merge; the note cites both files."""
    record = _record()
    trails = _pin_trails(record)
    assert trails  # CONTRACT_301 section 3a: SOURCE["control-plane"]["mainPin"]
    for trail in trails:
        holder = _at(record, trail)
        assert holder["mainPin"] == MAIN_PIN  # merge record mergeCommit; CONTRACT_301 section 3a
        note = holder["note"]
        assert MERGE_RECORD_NAME in note  # CONTRACT_301 section 3a: the record by name
        assert MERGE_RECORD_SHA in note  # operator-stated full sha256; CONTRACT_301 section 3a
        assert DECLARATION_PATH in note  # merge record declaration.path; R00-ANSWERS Q-R00-3 (2)
        assert DECLARATION_SHA in note  # merge record declaration.sha256; R00-ANSWERS Q-R00-3 (2)


@pytest.mark.parametrize(
    "departure, code",
    [
        ("producer-not-status-key", "RE_PROJECTION"),  # CONTRACT_301 section 3a (F3 ruled (b))
        ("owner", None),  # CONTRACT_301 section 4b (F3/N2): no code fixed, refusal only
        ("r11-lock-words", None),  # CONTRACT_301 section 4b (F3/N2): no code fixed, refusal only
        ("note-record-digest", "RE_PROJECTION"),  # CONTRACT_301 section 3a (F3 ruled (b))
    ],
)
def test_repoint_checker_refuses_projection_departures(departure, code):
    """CONTRACT_301 section 3a (F3 ruled (b)) and 4b (F3/N2): the checker refuses each departure from the table."""
    model, checker = head._era_checker(head.RELEASE2)
    mutated = copy.deepcopy(_record())
    _depart(mutated, model, departure)
    codes = list(checker.validate(mutated, head._era_read))  # operator-stated F1: a list of code strings
    assert codes != []  # CONTRACT_301 sections 3a and 4b (F3/N2): a refusal
    if code is not None:
        assert code in codes  # CONTRACT_301 section 3a (F3 ruled (b)); operator-stated F1


@pytest.mark.parametrize(
    "pin",
    [
        MAIN_PIN[:7],
        MAIN_PIN + "0",
        MAIN_PIN.upper(),
    ],
    ids=["7-hex", "41-hex", "upper-case"],
)
def test_repoint_checker_refuses_main_pin_forms(pin):
    """CONTRACT_301 section 3a (VR l.55, l.286): a mainPin of 7 or 41 hex or upper case is refused."""
    _, checker = head._era_checker(head.RELEASE2)
    mutated = copy.deepcopy(_record())
    trails = _pin_trails(mutated)
    _need(trails, "a control-plane mainPin holder")
    for trail in trails:
        _at(mutated, trail)["mainPin"] = pin
    # CONTRACT_301 section 3a; R00-ANSWERS Q-R00-3 (3): 8-40 lowercase hex only (refusal only, F3/N2)
    assert checker.validate(mutated, head._era_read) != []


@pytest.mark.parametrize(
    "departure, message",
    [
        ("checker-refusals", E1_CHECKER),
        ("producer-off-table", E1_TABLE),
        ("owner", E1_TABLE),
        ("r11-lock-words", E1_TABLE),
        ("r04-lock-words", E1_TABLE),
        ("QUALIFIED", E1_STATE),
        ("FAILED", E1_STATE),
        ("pin", E1_PIN),
        ("note-record-digest", E1_PIN),
        ("note-declaration-digest", E1_PIN),
    ],
)
def test_e1_refuses_each_departure_with_its_message(departure, message):
    """CONTRACT_301 section 3a and the operator-stated E1 messages: the head's E1 refuses each departure."""
    model, _ = head._era_checker(head.RELEASE2)
    record = copy.deepcopy(_record())
    refusals = []
    if departure == "checker-refusals":
        refusals = ["RE_SHAPE"]  # operator-stated F1 (code strings; RE_SHAPE alone)
    else:
        _depart(record, model, departure)
    with pytest.raises(ValueError, match=re.escape(message)):  # operator-stated (E1's four messages)
        head.check_release_evidence_v2(record, refusals)


# ---------------------------------------------------------------------------------------------
# Part 2: K3, CTRL-CONSOLE-HONEST-001 r1 (CONTRACT_301 section 3b)
# ---------------------------------------------------------------------------------------------


def test_k3_bytes_and_product_pin():
    """CONTRACT_301 sections 3b and 4: K3's bytes hash to bfa8a4f6..., the authority's productPackets value."""
    raw = head.reviewed_bytes(K3_PATH)
    assert _sha(raw) == K3_SHA  # operator-stated; CONTRACT_301 section 3b
    assert head.authority()["productPackets"] == {K3: K3_SHA}  # CONTRACT_301 sections 1 and 4 (one K packet)
    products = [head.PRODUCT_PACKETS] if isinstance(head.PRODUCT_PACKETS, str) else list(head.PRODUCT_PACKETS)
    assert products == [K3]  # operator-stated (PRODUCT_PACKETS, the one product id)


def test_k3_fields_as_filed():
    """K3 YAML lines 1-6 and 36; CONTRACT_301 section 3b: id, repository, branch, predecessors, paths, commands."""
    packet = head.safe_load(head.reviewed_bytes(K3_PATH))
    assert packet["id"] == K3  # K3 YAML line 1
    assert packet["repository"] == K3_REPOSITORY  # K3 YAML line 2; CONTRACT_301 section 3b
    assert packet["branch"] == K3_BRANCH  # K3 YAML line 3; CONTRACT_301 section 3b
    assert packet["predecessors"] == K3_PREDECESSORS  # K3 YAML line 5; CONTRACT_301 section 3b
    assert packet["allowedPaths"] == K3_ALLOWED_PATHS  # K3 YAML line 6
    assert len(packet["offlineAcceptanceCommands"]) == K3_COMMAND_COUNT  # K3 YAML line 36; CONTRACT_301 section 3b


def test_k3_comparator_pin_and_kept_commands():
    """CONTRACT_301 sections 3b and 4 (R13): the comparator is CTRL-CLOSURE-001 at its baseline digest, kept in order."""
    authority = head.authority()
    # CONTRACT_301 section 4; operator-stated
    assert authority["productComparators"] == {K3: {"packet": COMPARATOR, "sha256": COMPARATOR_SHA}}
    assert authority["baselinePackets"][COMPARATOR] == COMPARATOR_SHA  # operator-stated
    comparator_raw = head.reviewed_bytes(COMPARATOR_PATH)
    assert _sha(comparator_raw) == COMPARATOR_SHA  # operator-stated
    ours = head.safe_load(head.reviewed_bytes(K3_PATH))
    theirs = head.safe_load(comparator_raw)["offlineAcceptanceCommands"]
    assert ours["predecessors"][-1] == COMPARATOR  # CONTRACT_301 section 4 (K3's last predecessor)
    commands = ours["offlineAcceptanceCommands"]
    assert len(theirs) == COMPARATOR_COMMAND_COUNT  # CONTRACT_301 section 3b (K2 r3's 22)
    assert _in_order(theirs, commands)  # CONTRACT_301 section 3b (R13: kept byte-exact and in order)
    assert [command for command in commands if command not in K3_OWN_COMMANDS] == theirs  # CONTRACT_301 section 3b
    assert commands[21:24] == K3_OWN_COMMANDS  # CONTRACT_301 section 3b (positions 22 to 24); K3 DRYRUN r0
    assert commands[-1] == K3_LAST_COMMAND  # CONTRACT_301 section 3b (security last); K3 YAML line 36


def test_k3_allowed_names_hold_its_repository():
    """CONTRACT_301 section 3b (v10 P2; R8 clause 2 at slot 301): the allowed names hold K3's repository."""
    allowed = head._allowed_names()
    assert allowed is not None  # operator-stated (None only when a module refuses)
    assert K3_REPOSITORY in allowed  # CONTRACT_301 section 3b


def _product_inputs():
    raws = {K3: head.reviewed_bytes(K3_PATH)}
    comparators = {K3: head.reviewed_bytes(COMPARATOR_PATH)}
    record = copy.deepcopy(head.authority())
    allowed = list(head._allowed_names())
    return raws, comparators, record, allowed


def _reordered_comparator(raw):
    lines = raw.split(b"\n")
    marker = b"offlineAcceptanceCommands: "
    indexes = [index for index, line in enumerate(lines) if line.startswith(marker)]
    _need(len(indexes) == 1, "one offlineAcceptanceCommands line in the comparator")
    commands = head.safe_load(raw)["offlineAcceptanceCommands"]
    swapped = [commands[1], commands[0]] + list(commands[2:])
    lines[indexes[0]] = marker + json.dumps(swapped, separators=(",", ":")).encode("utf-8")
    return b"\n".join(lines)


@pytest.mark.parametrize(
    "departure", ["allowed-without-repository", "product-byte", "comparator-digest", "comparator-order"]
)
def test_k3_check_products_refuses(departure):
    """CONTRACT_301 sections 3b and 4 (V5, R13): check_products refuses each departure, naming MET-019."""
    raws, comparators, record, allowed = _product_inputs()
    if departure == "allowed-without-repository":
        allowed = [name for name in allowed if name != K3_REPOSITORY]
    elif departure == "product-byte":
        raws[K3] = _flip_last_byte(raws[K3])
    elif departure == "comparator-digest":
        record["productComparators"][K3]["sha256"] = "0" * 64
    else:
        reordered = _reordered_comparator(comparators[K3])
        comparators[K3] = reordered
        record["productComparators"][K3]["sha256"] = _sha(reordered)
        record["baselinePackets"][COMPARATOR] = _sha(reordered)
    with pytest.raises(ValueError, match="MET-019"):  # operator-stated (each check_* refusal names MET-019)
        head.check_products(raws, comparators, record, allowed)


# ---------------------------------------------------------------------------------------------
# Part 3: the head layer V1, E1, E2, E3, V4, V5, V6 (CONTRACT_301 sections 3 and 4)
# ---------------------------------------------------------------------------------------------


def _packet_files():
    return {path: head.reviewed_bytes(path) for path in head.PACKET_FILES}


def test_v1_packet_files_pass():
    """CONTRACT_301 section 4 (V1): the packet files pass on the live inputs."""
    assert head.validate_packet_files() is None  # operator-stated (validate_* returns None on a pass)
    files = _packet_files()
    assert K3_PATH in files  # operator-stated (K3's YAML among PACKET_FILES)
    assert head.check_packet_files(files) is None  # operator-stated


@pytest.mark.parametrize("departure", ["byte-changed", "file-missing"])
def test_v1_packet_files_refuse(departure):
    """CONTRACT_301 section 4 (V1): a packet file's byte changed, or a file missing, is refused."""
    files = _packet_files()
    if departure == "byte-changed":
        files[K3_PATH] = _flip_last_byte(files[K3_PATH])
    else:
        del files[K3_PATH]
    with pytest.raises(ValueError, match="MET-019"):  # operator-stated
        head.check_packet_files(files)


def test_e1_passes_on_the_era_record(catalog):
    """CONTRACT_301 section 3a (E1): the release evidence v2 check passes on the era record."""
    assert head.validate_release_evidence_v2(catalog) is None  # operator-stated
    _, checker = head._era_checker(head.RELEASE2)
    record = _record()
    refusals = checker.validate(record, head._era_read)
    assert head.check_release_evidence_v2(record, refusals) is None  # operator-stated


def _base_inputs():
    authority = head.authority()
    files = {path: head.reviewed_bytes(path) for path in head.BASE_FILES}
    return files, copy.deepcopy(authority["changedFiles"]), copy.deepcopy(authority["newFiles"])


def test_e2_base_files_pass():
    """CONTRACT_301 section 4 (E2): the base files pass, named by neither list."""
    assert head.validate_base_files() is None  # operator-stated
    files, changed, new = _base_inputs()
    assert head.check_base_files(files, changed, new) is None  # operator-stated


@pytest.mark.parametrize("departure", ["byte-changed", "named-in-changed"])
def test_e2_base_files_refuse(departure):
    """CONTRACT_301 section 4 (E2): a base file's byte changed, or a base file named in changed, is refused."""
    files, changed, new = _base_inputs()
    path = sorted(files)[0]
    if departure == "byte-changed":
        files[path] = _flip_last_byte(files[path])
    else:
        changed[path] = copy.deepcopy(next(iter(changed.values())))
    with pytest.raises(ValueError, match="MET-019"):  # operator-stated
        head.check_base_files(files, changed, new)


def _errata_inputs():
    classes = json.loads(head.reviewed_bytes(head.HUNK_RECORD_PATH))["classes"]
    changed = copy.deepcopy(head.authority()["changedFiles"])
    befores = {path: head._undo_this_layer(path, head.reviewed_bytes(path)) for path in head.ERRATA_LINES}
    return classes, changed, befores


def _other_outside(classes, errata, outside):
    """A copy of the classes with an 'other' class on a file outside ERRATA_LINES."""
    mutated = copy.deepcopy(classes)
    if isinstance(mutated, dict) and isinstance(mutated.get("other"), list):
        mutated["other"].append(outside)
        return mutated
    if isinstance(mutated, dict):
        for key, value in classes.items():
            if "other" in _strings(value):
                mutated[outside] = copy.deepcopy(value)
                return mutated
    if isinstance(mutated, list):
        for entry in classes:
            if "other" in _strings(entry):
                added = copy.deepcopy(entry)
                for trail, value in list(_nodes(added)):
                    if trail and isinstance(value, str) and value in errata:
                        _at(added, trail[:-1])[trail[-1]] = outside
                mutated.append(added)
                return mutated
    raise AssertionError("construction: no 'other' class in the hunk-class record")


def test_e3_errata_pass():
    """CONTRACT_301 sections 3a and 4 (E3): the errata check passes on the live inputs."""
    assert head.validate_errata() is None  # operator-stated
    classes, changed, befores = _errata_inputs()
    assert head.check_errata(classes, changed, befores) is None  # operator-stated


def test_e3_refuses_other_class_outside_errata_lines():
    """CONTRACT_301 section 3a (hunk class "other" on RE, VR and the record only): an 'other' class elsewhere is refused."""
    classes, changed, befores = _errata_inputs()
    errata = set(head.ERRATA_LINES)
    _need(OUTSIDE_ERRATA not in errata, "the outside path is outside ERRATA_LINES")
    mutated = _other_outside(classes, errata, OUTSIDE_ERRATA)
    with pytest.raises(ValueError, match="MET-019"):  # operator-stated
        head.check_errata(mutated, changed, befores)


def _registry_entries(parsed):
    if isinstance(parsed, list):
        return parsed
    lists = [value for value in parsed.values() if isinstance(value, list)]
    _need(len(lists) == 1, "one entry list in the registry")
    return lists[0]


def _names_rider(entry):
    names = _strings_and_keys(entry)
    return any(RIDER in name for name in names) or {NEW_PACKET, "packet"} <= set(names)


def _briefs():
    return {head.PACKET_BRIEF: head.reviewed_bytes(head.PACKET_BRIEF)}


def test_v4_registry_passes():
    """CONTRACT_301 section 5 (V4, the rider): the registry passes on the live inputs."""
    assert head.validate_registry() is None  # operator-stated
    assert head.check_registry(head.reviewed_bytes(head.REGISTRY_PATH), _briefs()) is None  # operator-stated


@pytest.mark.parametrize("departure", ["rider-missing", "rider-twice"])
def test_v4_registry_refuses_other_than_base_plus_rider(departure):
    """CONTRACT_301 section 5 (V4): a registry that is not the base plus the one MET-019/packet rider is refused."""
    parsed = json.loads(head.reviewed_bytes(head.REGISTRY_PATH))
    entries = _registry_entries(parsed)
    if departure == "rider-missing":
        entries.pop()
    else:
        entries.append(copy.deepcopy(entries[-1]))
    raw = (json.dumps(parsed, indent=2) + "\n").encode("utf-8")
    with pytest.raises(ValueError, match="MET-019"):  # operator-stated
        head.check_registry(raw, _briefs())


def test_v5_products_pass_and_empty_set_refused():
    """CONTRACT_301 section 4 (V5): the products pass; an empty product set is refused."""
    assert head.validate_products() is None  # operator-stated
    raws, comparators, record, allowed = _product_inputs()
    assert head.check_products(raws, comparators, record, allowed) is None  # operator-stated
    with pytest.raises(ValueError, match="MET-019"):  # operator-stated
        head.check_products({}, comparators, record, allowed)


def _hunk_inputs():
    raw = head.reviewed_bytes(head.HUNK_RECORD_PATH)
    authority = head.authority()
    changed = authority["changedFiles"]
    afters = {path: head.reviewed_bytes(path) for path in changed}
    classify = head._era_rule(head.READER_PATH, head.READER_NAME).classify
    context = head._v24_context(authority, json.loads(raw)["hunkClassContext"])
    return raw, changed, afters, classify, context, head.HUNK_RULE_SHA256


def _replace_other(node, new):
    """A copy of node with its first 'other' class (a value or a key) renamed to new."""
    mutated = copy.deepcopy(node)
    for trail, value in _nodes(mutated):
        if isinstance(value, dict) and "other" in value:
            value[new] = value.pop("other")
            return mutated
        if trail and value == "other":
            _at(mutated, trail[:-1])[trail[-1]] = new
            return mutated
    raise AssertionError("construction: no 'other' class in the hunk-class record")


def test_v6_hunk_record_passes_at_k1():
    """CONTRACT_301 section 4 (V6): the hunk-class record passes; its context holds steps [1, 2] and countPairs []."""
    assert head.validate_hunk_record() is None  # operator-stated
    inputs = _hunk_inputs()
    assert head.check_hunk_record(*inputs) is None  # operator-stated
    context = json.loads(inputs[0])["hunkClassContext"]
    assert context["steps"] == [1, 2]  # operator-stated (K = 1)
    assert context["countPairs"] == []  # operator-stated (K = 1)


@pytest.mark.parametrize(
    "departure", ["extra-member", "class-vocabulary", "rule-digest", "steps", "count-pairs"]
)
def test_v6_hunk_record_refuses(departure):
    """CONTRACT_301 section 4 (V6): closed members, vocabulary, v2.5's rule digest, steps [1, 2], countPairs []."""
    raw, changed, afters, classify, context, rule_sha = _hunk_inputs()
    record = json.loads(raw)
    if departure == "extra-member":
        record["d5aExtraMember"] = True
    elif departure == "class-vocabulary":
        record["classes"] = _replace_other(record["classes"], "a-class-no-rule-names")
    elif departure == "rule-digest":
        rule_sha = "0" * 64
    elif departure == "steps":
        record["hunkClassContext"]["steps"] = [1, 2, 3]
    else:
        record["hunkClassContext"]["countPairs"] = [[1, 2]]
    mutated = raw if departure == "rule-digest" else (json.dumps(record, indent=2) + "\n").encode("utf-8")
    with pytest.raises(ValueError, match="MET-019"):  # operator-stated
        head.check_hunk_record(mutated, changed, afters, classify, context, rule_sha)


# ---------------------------------------------------------------------------------------------
# Part 4: the packet YAML, the catalog, the table and the registry (CONTRACT_301 sections 1, 5, 6)
# ---------------------------------------------------------------------------------------------


def test_met_019_yaml_id_predecessor_and_contracts_line():
    """CONTRACT_301 section 5: MET-019.yaml's id, its predecessor MET-018, its contracts line on the base."""
    packet = _packet(NEW_PACKET)
    assert head.NEW_PACKET == NEW_PACKET  # operator-stated
    assert packet["id"] == NEW_PACKET  # CONTRACT_301 section 5
    assert packet["predecessors"] == ["MET-018"]  # CONTRACT_301 section 5
    # CONTRACT_301 header and section 5: base main, its tree, 328 immutable packets including MET-018
    assert any(
        BASE_MAIN in line and BASE_TREE in line and BASE_HOLDING in line for line in packet["contracts"]
    )


def test_historical_catalog_peels_to_the_baseline(catalog):
    """CONTRACT_301 sections 1, 2a and 4: the current catalog peels to the authority's baselinePackets ids."""
    baseline = set(head.authority()["baselinePackets"])
    era = set(head.historical_catalog(catalog))
    assert era == baseline  # operator-stated (the era catalog is the baselinePackets ids)
    assert len(era) == BASELINE_SIZE  # CONTRACT_301 section 2a (baselinePackets 328)
    assert NEW_PACKET not in era and K3 not in era  # operator-stated; CONTRACT_301 section 1


def test_historical_catalog_refuses_a_lost_packet(catalog):
    """CONTRACT_301 section 4 (the bridge): the current catalog less one id is refused with its message."""
    reduced = dict(catalog)
    del reduced[sorted(head.authority()["baselinePackets"])[0]]
    with pytest.raises(ValueError, match=re.escape(CATALOG_REFUSAL)):  # operator-stated
        head.historical_catalog(reduced)


def test_r04_plan_page_item_17():
    """CONTRACT_301 section 5: R04's plan page carries item 17 for K3 after item 16, published by MET-019."""
    text = head.reviewed_bytes(PLAN_PAGE).decode("utf-8")
    assert PLAN_ITEM in text  # CONTRACT_301 section 5
    line = next(line for line in text.splitlines() if PLAN_ITEM in line)
    assert PLAN_ITEM_NUMBER in line  # CONTRACT_301 section 5 (item 17)
    assert text.index(COMPARATOR) < text.index(PLAN_ITEM)  # CONTRACT_301 section 5 (after item 16, CTRL-CLOSURE-001)
    assert PLAN_PUBLISHED in text  # CONTRACT_301 section 5


def test_weights_table_rows():
    """CONTRACT_301 section 6 (GATE_CI): raw keys equal effective keys, 231 rows, each a regular file."""
    objects = []

    def keep_pairs(pairs):
        objects.append(pairs)
        return dict(pairs)

    table = json.loads(head.reviewed_bytes(TABLE_PATH), object_pairs_hook=keep_pairs)
    raw_keys = [key for key, _ in objects[-1]]
    assert raw_keys == list(table)  # CONTRACT_301 section 6 (one row per key; raw keys = effective keys)
    assert len(table) == TABLE_ENTRIES  # operator-stated; CONTRACT_301 section 6 (229 -> 231)
    for key in table:
        assert isinstance(head.reviewed_bytes(key), bytes)  # CONTRACT_301 section 6 (each key a regular file)
    assert HEAD_TEST in table  # CONTRACT_301 section 6 (the head test's row)
    assert NON_AUTHOR_TEST in table  # CONTRACT_301 section 6 (301's D5a file's row)
    assert MEMBER_TEST not in table  # CONTRACT_301 sections 3a and 6 (no member test holds a row)


def test_registry_ends_with_the_one_rider():
    """CONTRACT_301 sections 2a and 5: the registry's last entry is the one MET-019/packet rider, 48 entries."""
    entries = _registry_entries(json.loads(head.reviewed_bytes(head.REGISTRY_PATH)))
    assert len(entries) == REGISTRY_ENTRIES  # operator-stated; CONTRACT_301 section 2a (47 -> 48)
    assert _names_rider(entries[-1])  # CONTRACT_301 section 5 (the rider MET-019/packet)
    assert sum(1 for entry in entries if _names_rider(entry)) == 1  # CONTRACT_301 section 5 (the one rider)
