"""Non-author tests for MET-032, the 314th step of the chain (owner decision D5a).

The author is not the builder and saw no text, build, test or result of the step. Every expected value is a literal
taken from one of these sources, all of the accepted base commit:
  CN 1  the form of a K = 0 step (twelve fields of MET-030's published YAML);
  CN 2  the predecessor (the same fields of MET-031);
  CN 3  lines of three index documents and three count lines, as they stand at the base;
  CN 4  the review registry's last rows, the authorities' members, the class records' contexts and classes;
  and the operator's facts on the interface that the chain's heads share, cited as operator-stated.
C18, the era-read rule: every repository file is read through the head's era readers only. The one exception is
current_catalog_names, which lists names and reads no bytes. The head is the only repository module that is loaded.
What the head, its authority, its class record and the documents hold is the subject of an assert, never its source.
Paths of the head's own lists are never printed and never used as the id of a case.
"""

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
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_spec = importlib.util.spec_from_file_location("met_032_head_under_d5a", ROOT / "scripts" / "validate_met_032.py")
head = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = head
_spec.loader.exec_module(head)

PACKET = "MET-032"
BASE = "3b92b405dad68765429257a3437cbbccb6da7972"
PACKET_YAML = "task-packets/MET-032.yaml"
HEAD_FILE = "scripts/validate_met_032.py"
HEAD_TEST = "tests/test_met_032.py"
CLASS_RECORD = "architecture/chain-checkpoint/hunk-classes/314.json"
PRIOR_HEAD = "scripts/validate_met_031.py"
PRIOR_TEST = "tests/test_met_031.py"
PRIOR_PRODUCT = "TRUST-SAFE-ADOPT-PINS-001"
CI_COUNT_TEST = "tests/test_ci_performance.py"
CREDENTIAL_TEST = "tests/test_credential_lifecycle.py"
READINESS = "scripts/validate_readiness.py"
REGISTRY = "architecture/review-record/briefs.json"
BRIEF = "architecture/review-briefs/REVIEW_BRIEF_PACKET.md"
README = "task-packets/README.md"
PLAN_00 = "docs/repositories/00-harness-engineering.md"
MASTER = "docs/MASTER_DEVELOPMENT_PLAN.md"
STEP_COUNT = "(K = 0, 347 packets at slot 314)"

# CN 2: the 64 offline commands of MET-031, in order; each starts with the same six words.
UV = ["uv", "run", "--offline", "--frozen", "--no-sync", "python"]
VALIDATORS = """
validate_readiness validate_reuse validate_alpha2_readiness validate_readiness_repairs validate_linux_readiness
validate_linux_repair validate_linux_test_ownership validate_model_fixture_scope validate_model_api_inventory
validate_live_backend_readiness validate_packet_scalar_repair validate_successor_inventory validate_proxy_contract
validate_policy_observation validate_custody_handoff validate_ci_performance validate_credential_lifecycle
validate_credential_ordering validate_broker_handoff validate_native_qualification validate_conformance_performance
validate_conformance_performance_followup validate_conformance_consumer_closure
validate_conformance_reference_measurement validate_conformance_successor_checkpoint validate_provider_adoption
validate_proxy_diagnostics validate_canonical_repair_plan validate_backend_timing validate_local_acceptance
validate_conformance_publication validate_conformance_completion validate_research_adoption
validate_validation_performance validate_completion_profiling validate_document_repair_plan
validate_document_repair_execution validate_benchmark_transport validate_completion_integration
validate_factory_diagnostics validate_guard_cost_repair validate_accounting_scope validate_guard_traversal
validate_observation_enforcement validate_enforcement_integration validate_catalog_traversal validate_host_interface
validate_unified_roadmap validate_ci_runner_admission validate_packet_schema_performance
validate_linux_runner_contract validate_owner_verifier validate_linear_history_rechecks
validate_in_session_predecessor_proof validate_portable_warm_snapshot_temp validate_isolated_offline_runner
validate_isolated_network_canary validate_dedicated_verifier_account validate_host_interface_resolution
validate_native_profile_v2 validate_i06_backend_profile
""".split()
COMMANDS = (
    [UV + ["ci/measure_yaml_parsing.py"]]
    + [UV + ["scripts/" + name + ".py"] for name in VALIDATORS]
    + [UV + ["-m", "pytest", "tests", "ci/test_offline_runner.py", "ci/test_warm_snapshot.py"]]
    + [UV + ["scripts/zero_bill_scan.py", "."]]
)

# CN 2: five fields that a step takes over from its predecessor.
CARRIED_FIELDS = [
    ("prefetchCommands", []),
    ("warmSourceAccess", "PROHIBITED_DURING_IMPLEMENTATION"),
    ("sourceReuse", []),
    (
        "offlineExecution",
        {
            "wrapperArgv": ["./ci/verify-offline.sh"],
            "packetPathEnvironment": "HARNESS_TASK_PACKET",
            "packetPathMode": "HASH_PINNED_READ_ONCE_NO_CHILD_PATH",
            "commandTransport": "ARGV_ARRAY_V1",
            "isolation": "OS_ENFORCED_DENY_ALL_OUTBOUND",
            "sessionScope": "SINGLE_PROCESS_TREE",
            "prefetchOutsideSession": False,
            "offlineEnvironment": {"UV_OFFLINE": "1", "UV_FROZEN": "1", "UV_NO_SYNC": "1"},
        },
    ),
    (
        "rollback",
        "Revert this unconsumed source candidate within its own scoped PR; after consumption use a successor retaining "
        "the exact inverse and source records.",
    ),
]

# CN 3 and CN 4: the bridged pair, the two count tests and the readiness validator.
FIVE_FILES = [PRIOR_HEAD, PRIOR_TEST, CI_COUNT_TEST, CREDENTIAL_TEST, READINESS]

# CN 3: the three count lines at the base, and the same lines counted on by one YAML.
COUNT_LINES = [
    (READINESS, "EXPECTED_PACKET_COUNT = 346", "EXPECTED_PACKET_COUNT = 347"),
    (CI_COUNT_TEST, "    assert len(paths) == 363", "    assert len(paths) == 364"),
    (
        CREDENTIAL_TEST,
        '        target = b"assert len(paths) == 363"',
        '        target = b"assert len(paths) == 364"',
    ),
]

# CN 3: the start of the next row and of the next item.
NEXT_LINES = [
    (README, "| 347 | `MET-032` | `Harness-Engineering` | "),
    (PLAN_00, "188. `MET-032`: "),
]

# CN 3: the last rows of README and the last items of plan 00 at the base.
BASE_LINES = [
    (
        README,
        "| 344 | `MET-030` | `Harness-Engineering` | The ADR amendments, ADR-AMEND-0001-0002 step 3 (K = 0, 344 packets at slot 312): one appended section in each of ADR 0001 and ADR 0002; no contract graduates; gate material (the registry rider in architecture/review-record/briefs.json (GATE_REVIEW_PROCESS) and the non-author test file (the non-author test gate); no ci/ path) |",
    ),
    (
        README,
        "| 345 | `MET-031` | `Harness-Engineering` | The H13 safety dossiers, TRUST-SAFE-ADOPT-PINS-001, and the closure check's repair (#301) (K = 1, 346 packets at slot 313): publishes TRUST-SAFE-ADOPT-PINS-001 and keeps DIST-CLOSURE-001's named checks reachable, with a regression file; gate material (the registry rider in architecture/review-record/briefs.json (GATE_REVIEW_PROCESS) and the non-author test file (the non-author test gate); no ci/ path) |",
    ),
    (
        README,
        "| 346 | `TRUST-SAFE-ADOPT-PINS-001` | `mas-harness-trust-plane` | R09's dossiers for Open Policy Agent and the Presidio analyzer: G1, and G2 without its signature part; after TRUST-FIX-002 (product, published by MET-031) |",
    ),
    (
        PLAN_00,
        "185. `MET-029`: the distribution closure proof, DIST-CLOSURE-001 (K = 1, 343 packets at slot 311): publishes DIST-CLOSURE-001 and adds its closed exact ownership exemption with its test file; no guard byte; no weights row; no product repository code.",
    ),
    (
        PLAN_00,
        "186. `MET-030`: the ADR amendments, ADR-AMEND-0001-0002 step 3 (K = 0, 344 packets at slot 312): one appended section in each of ADR 0001 (management-plane is a label; evolution is a cross-plane loop) and ADR 0002 (the internal-contract authority and the graduation rule); no contract graduates; no guard byte; no weights row; no product repository code.",
    ),
    (
        PLAN_00,
        "187. `MET-031`: the H13 safety dossiers and the closure check's repair (K = 1, 346 packets at slot 313): publishes TRUST-SAFE-ADOPT-PINS-001 and repairs #301 with a regression file; no guard byte; no weights row; no product repository code.",
    ),
]

# CN 3: the current heading of each document, at the base and with this step's name.
HEADINGS = [
    (README, "## Current source preparation — MET-031", "## Current source preparation — MET-032"),
    (PLAN_00, "## Current source preparation — MET-031", "## Current source preparation — MET-032"),
    (
        MASTER,
        "## Current checkpoint — MET-031 source preparation, ",
        "## Current checkpoint — MET-032 source preparation, ",
    ),
]

# CN 3: MET-031's line in the master plan's checklist, after its box.
PRIOR_CHECKLIST_TEXT = "Alpha 2A · the H13 safety dossiers (TRUST-SAFE-ADOPT-PINS-001) / MET-031 · Publish TRUST-SAFE-ADOPT-PINS-001 and repair #301 with its regression file (K = 1, 346 packets at slot 313); gate material (the registry rider in architecture/review-record/briefs.json (GATE_REVIEW_PROCESS), the non-author test file); pass the C13 rule at the final head, then required verify through the owner's App and the owner's per-PR approval of the exact head."

# operator-stated messages
REGISTRY_MESSAGE = (
    "the registry differs from the base by exactly the MET-032 packet rider, pinning the generic packet brief"
)
CONTEXT_MESSAGE = "MET-032 V6 the hunk-class record's context is this step's names"

# CN 4: the context of a K = 0 step (slot 312), with this step's names.
CONTEXT = {
    "countPairs": [],
    "newPacket": "MET-032",
    "prevTest": "tests/test_met_031.py",
    "prevValidator": "scripts/validate_met_031.py",
    "steps": [1, 1],
}


# ---- helpers -------------------------------------------------------------------------------------------------------


def current_catalog_names():
    return sorted(path.stem for path in (head.ROOT / "task-packets").glob("*.yaml"))


@functools.lru_cache(maxsize=None)
def _current_packets():
    return {name: head.safe_load(head.reviewed_bytes("task-packets/" + name + ".yaml")) for name in current_catalog_names()}


def current_packets():
    return dict(_current_packets())


@functools.lru_cache(maxsize=None)
def step_yaml():
    return head.safe_load(head.reviewed_bytes(PACKET_YAML))


@functools.lru_cache(maxsize=None)
def authority():
    return head.authority()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def after_bytes(path):
    return head._bound_read(path, authority()["changedFiles"][path]["afterSha256"])


def before_bytes(path):
    return head._undo_this_layer(path, after_bytes(path))


def after_lines(path):
    return after_bytes(path).decode("utf-8").split("\n")


def before_lines(path):
    return before_bytes(path).decode("utf-8").split("\n")


def starting(lines, prefix):
    return [line for line in lines if line.startswith(prefix)]


def own_inverse(data, hunks):
    """Put the before bytes back, last hunk first, since every position counts in the after bytes."""
    for hunk in reversed(hunks):
        removed = base64.b64decode(hunk["removeBase64"], validate=True)
        inserted = base64.b64decode(hunk["insertBase64"], validate=True)
        start = hunk["at"]
        if data[start : start + len(removed)] != removed:
            return None
        data = data[:start] + inserted + data[start + len(removed) :]
    return data


_CLOSED_TOKEN = re.compile("(?:^|[^0-9a-z])w0" + "[" + "3" + "4" + "](?:$|[^0-9a-z])", re.IGNORECASE)
_CLOSED_WORDS = ("ora" + "cle", "iden" + "tity")


def is_skipped(path):
    """The list-driven read rule: such a key is never opened alone, printed or asserted on."""
    lowered = path.lower()
    return bool(_CLOSED_TOKEN.search(path)) or any(word in lowered for word in _CLOSED_WORDS)


def files_of(kind):
    """All files that one check of the head needs, through the head's readers; prints nothing."""
    if kind == "packet":
        return {path: head._verified(path) for path in head.PACKET_FILES}
    if kind == "base":
        return {path: head._verified(path) for path in head.BASE_FILES}
    return {path: before_bytes(path) for path in head.ERRATA_LINES}


def changed_byte(data):
    return bytes([data[0] ^ 1]) + data[1:] if data else b"x"


def refusal(call):
    """The text of the head's refusal, or None when it accepts. Only a ValueError is a refusal."""
    try:
        call()
    except ValueError as error:
        return str(error)
    return None


def accepts(call):
    return refusal(call) is None


def refuses(call, text=""):
    message = refusal(call)
    return message is not None and text in message


def names_value(member, value):
    """A member names a value when it is the value or, as a mapping, holds it."""
    return member == value or (isinstance(member, dict) and value in member.values())


@functools.lru_cache(maxsize=None)
def class_record():
    return json.loads(head._bound_read(CLASS_RECORD, authority()["newFiles"][CLASS_RECORD]))


def registry_bytes():
    return head._verified(REGISTRY)


def check_registry(raw):
    return head.check_registry(raw, {BRIEF: head._verified(BRIEF)})


def registry_row_spans(text):
    """The first and last character of each row of the registry's list, so that a case changes only what it names."""
    decoder = json.JSONDecoder()
    position = re.search(r'"briefs"\s*:\s*\[', text).end()
    spans = []
    while True:
        while text[position] in " \t\r\n,":
            position += 1
        if text[position] == "]":
            return spans
        _, end = decoder.raw_decode(text, position)
        spans.append((position, end))
        position = end


def changed_registry(case):
    text = registry_bytes().decode("utf-8")
    (prior_start, prior_end), (start, end) = registry_row_spans(text)[-2:]
    prior, gap, rider = text[prior_start:prior_end], text[prior_end:start], text[start:end]
    if case == "second":
        rows = prior + gap + rider + gap + rider
    elif case == "not last":
        rows = rider + gap + prior
    else:
        rows = prior + gap + re.sub(r'("version"\s*:\s*)1(?![0-9.])', r"\g<1>" + case, rider)
    return (text[:prior_start] + rows + text[end:]).encode("utf-8")


def check_record_context(context):
    record = copy.deepcopy(class_record())
    record["hunkClassContext"] = context
    raw = json.dumps(record).encode("utf-8")
    return head.check_hunk_record(raw, {}, {}, None, copy.deepcopy(CONTEXT), head.HUNK_RULE_SHA256)


# ---- 1. the YAML ---------------------------------------------------------------------------------------------------


def test_yaml_names_the_step():
    """CN 1 and CN 2: the id, the repository, the one predecessor and the start of the branch."""
    packet = step_yaml()
    assert packet["id"] == "MET-032"  # operator-stated
    assert packet["repository"] == "Harness-Engineering"  # CN 1
    assert packet["predecessors"] == ["MET-031"]  # CN 2
    assert packet["branch"].startswith("codex/met-032-")  # CN 1


def test_yaml_keeps_the_predecessors_commands():
    """CN 2: the offline commands of MET-031, the same ones in the same order."""
    commands = step_yaml()["offlineAcceptanceCommands"]
    assert len(commands) == 64  # CN 2
    assert commands == COMMANDS  # CN 2


@pytest.mark.parametrize("case", range(len(CARRIED_FIELDS)))
def test_yaml_keeps_the_predecessors_execution_fields(case):
    """CN 2: prefetch, source access, source reuse, offline execution and rollback are MET-031's."""
    field, expected = CARRIED_FIELDS[case]
    assert step_yaml()[field] == expected  # CN 2


def test_yaml_first_contract_states_base_and_counts():
    """CN 1 for the form; CN 2 for the size after slot 313, which is the size before this step."""
    first = step_yaml()["contracts"][0]
    assert BASE in first  # operator-stated
    assert "346 immutable packets including MET-031" in first  # CN 2
    assert "K = 0 step (347 packets at slot 314)" in first  # CN 1


def test_yaml_allowed_paths_are_the_steps_files():
    """The facts: the authority's two lists, and the three files of a head that stand in none of them."""
    allowed = step_yaml()["allowedPaths"]
    lists = authority()
    three = {head.AUTHORITY_PATH, HEAD_FILE, PACKET_YAML}
    no_repeat = len(allowed) == len(set(allowed))
    assert no_repeat  # operator-stated
    in_no_list = three.isdisjoint(lists["changedFiles"]) and three.isdisjoint(lists["newFiles"])
    assert in_no_list  # operator-stated
    exact = set(allowed) == set(lists["changedFiles"]) | set(lists["newFiles"]) | three
    assert exact  # operator-stated


# ---- 2. the authority and the chain --------------------------------------------------------------------------------


def test_authority_has_the_form_of_a_k0_step():
    """CN 4: the members of MET-030's authority; the facts: this step's id and base commit."""
    lists = authority()
    # CN 4
    assert sorted(lists) == [
        "acceptedBase",
        "authorityPacket",
        "baselinePackets",
        "changedFiles",
        "newFiles",
        "packetSha256",
        "schemaVersion",
        "validatorNormalizedSha256",
    ]
    assert names_value(lists["authorityPacket"], PACKET)  # operator-stated
    assert names_value(lists["acceptedBase"], BASE)  # operator-stated
    assert head.BASE_COMMIT == BASE  # operator-stated


def test_authority_baseline_is_the_catalog_at_slot_313():
    """CN 2: 346 packets at slot 313, with MET-030, MET-031 and the product that MET-031 published."""
    baseline = authority()["baselinePackets"]
    assert len(baseline) == 346  # CN 2
    holds = {"MET-030", "MET-031", PRIOR_PRODUCT} <= set(baseline)
    assert holds  # CN 2
    absent = PACKET not in baseline
    assert absent  # operator-stated


@pytest.mark.parametrize("case", range(3))
def test_authority_baseline_digests_match_the_era_bytes(case):
    """CN 2 names the three packets; the facts say that the baseline holds the sha256 of each YAML's bytes."""
    name = ["MET-030", "MET-031", PRIOR_PRODUCT][case]
    raw = head.reviewed_bytes("task-packets/" + name + ".yaml")
    assert sha(raw) == authority()["baselinePackets"][name]  # operator-stated


def test_authority_lists_no_packet_change_and_the_steps_new_files():
    """CN 1: every predecessor YAML is preserved, and the head's new files are listed."""
    changed = authority()["changedFiles"]
    new = authority()["newFiles"]
    packets_kept = not any(path.startswith("task-packets/") and path.endswith(".yaml") for path in changed)
    assert packets_kept  # CN 1
    record_listed = CLASS_RECORD in new
    assert record_listed  # operator-stated
    test_listed = HEAD_TEST in new
    assert test_listed  # operator-stated


@pytest.mark.parametrize("case", range(len(FIVE_FILES)))
def test_reverse_hunks_give_the_before_bytes(case):
    """CN 3 and CN 4 name the five files; the facts give the meaning of a reverse hunk."""
    path = FIVE_FILES[case]
    entry = authority()["changedFiles"][path]
    after = after_bytes(path)
    before = own_inverse(after, entry["reverseHunks"])
    inverse_applies = before is not None
    assert inverse_applies  # operator-stated
    assert sha(before) == entry["beforeSha256"]  # operator-stated
    same_as_head = before == head._undo_this_layer(path, after)
    assert same_as_head  # operator-stated
    differs = before != after
    assert differs  # operator-stated


def test_prior_head_is_bridged_to_this_head():
    """CN 4: the two lines by which a head imports its successor, with this step's name."""
    before, after = before_lines(PRIOR_HEAD), after_lines(PRIOR_HEAD)
    for line in (
        "    import validate_met_032 as successor",
        "    from scripts import validate_met_032 as successor",
    ):
        assert after.count(line) >= 1  # CN 4
        assert before.count(line) == 0  # CN 4


def test_historical_catalog_is_the_baseline():
    """The facts: the whole current catalog in, the catalog before this step out; any other ids are refused."""
    historical = head.historical_catalog(current_packets())
    exact = set(historical) == set(authority()["baselinePackets"])
    assert exact  # operator-stated
    less_one = current_packets()
    del less_one["MET-030"]
    refused = refuses(lambda: head.historical_catalog(less_one), "unexpected packet addition or loss")
    assert refused  # operator-stated


def test_verified_reader_is_bound_to_the_era_files():
    """The facts: any path outside the era's own files is refused with its message."""
    outside = "docs/no-file-of-this-era.md"
    refused = refuses(lambda: head._verified(outside), "MET-032 reviewed bytes are bound: " + outside)
    assert refused  # operator-stated


@pytest.mark.parametrize("case", range(3))
def test_bound_reader_refuses(case):
    """The facts: a digest that is not the file's, and two values that are no sha256."""
    expected, message = [
        ("0" * 64, "MET-032 bound file drift: "),
        ("0" * 63, "MET-032 bound read: "),
        ("no digest", "MET-032 bound read: "),
    ][case]
    refused = refuses(lambda: head._bound_read(READINESS, expected), message + READINESS)
    assert refused  # operator-stated


# ---- 3. the counts and the index documents -------------------------------------------------------------------------


@pytest.mark.parametrize("case", range(len(COUNT_LINES)))
def test_count_lines_are_counted_on_by_one(case):
    """CN 3: the three count lines at the base; a K = 0 step adds one YAML."""
    path, old, new = COUNT_LINES[case]
    before, after = before_lines(path), after_lines(path)
    assert (before.count(old), before.count(new)) == (1, 0)  # CN 3
    assert (after.count(old), after.count(new)) == (0, 1)  # CN 3


@pytest.mark.parametrize("case", range(len(NEXT_LINES)))
def test_next_row_and_next_item(case):
    """CN 3: README's row after 346 and plan 00's item after 187, in the form of the K = 0 lines."""
    path, prefix = NEXT_LINES[case]
    added = starting(after_lines(path), prefix)
    assert len(added) == 1  # CN 3
    assert STEP_COUNT in added[0]  # CN 3
    assert len(starting(before_lines(path), prefix)) == 0  # CN 3


@pytest.mark.parametrize("case", range(len(BASE_LINES)))
def test_last_rows_and_items_of_the_base_stand(case):
    """CN 3: each of the base's last rows and items, whole, once before and once after."""
    path, line = BASE_LINES[case]
    assert before_lines(path).count(line) == 1  # CN 3
    assert after_lines(path).count(line) == 1  # CN 3


@pytest.mark.parametrize("case", range(len(HEADINGS)))
def test_current_and_historical_headings(case):
    """CN 3: the current heading moves on to this step, and the predecessor's becomes a historical one."""
    path, old, new = HEADINGS[case]
    before, after = before_lines(path), after_lines(path)
    assert (len(starting(before, old)), len(starting(before, new))) == (1, 0)  # CN 3
    assert (len(starting(after, old)), len(starting(after, new))) == (0, 1)  # CN 3
    historical = [line for line in starting(after, "## Historical ") if " — MET-031" in line]
    assert len(historical) == 1  # CN 3
    assert not [line for line in starting(before, "## Historical ") if " — MET-031" in line]  # CN 3


def test_master_plan_checklist():
    """CN 3: MET-031's line is ticked and else unchanged; this step has one open line, and had none."""
    before, after = before_lines(MASTER), after_lines(MASTER)
    still_open, ticked = "- [ ] " + PRIOR_CHECKLIST_TEXT, "- [x] " + PRIOR_CHECKLIST_TEXT
    assert (before.count(still_open), before.count(ticked)) == (1, 0)  # CN 3
    assert (after.count(still_open), after.count(ticked)) == (0, 1)  # CN 3
    own = [line for line in starting(after, "- [ ] ") if " / MET-032 · " in line]
    assert len(own) == 1  # CN 3
    assert STEP_COUNT in own[0]  # CN 3
    assert not [line for line in starting(before, "- [ ] ") if " / MET-032 · " in line]  # CN 3


# ---- 4. the registry and the packet's files ------------------------------------------------------------------------


def test_registry_gains_one_rider_at_its_end():
    """CN 4: 60 rows at the base and the form of a packet rider."""
    before = json.loads(before_bytes(REGISTRY))["briefs"]
    after = json.loads(registry_bytes())["briefs"]
    assert (len(before), len(after)) == (60, 61)  # CN 4
    # CN 4
    assert after[-1] == {
        "kind": "PACKET",
        "series": "MET-032/packet",
        "path": "architecture/review-briefs/REVIEW_BRIEF_PACKET.md",
        "sha256": sha(head._verified(BRIEF)),
        "version": 1,
    }
    assert type(after[-1]["version"]) is int  # CN 4
    earlier_kept = json.dumps(after[:-1]) == json.dumps(before)
    assert earlier_kept  # CN 4


def test_registry_check_passes():
    """The facts: V4 over the era's registry and brief."""
    passed = accepts(lambda: check_registry(registry_bytes()))
    assert passed  # operator-stated


@pytest.mark.parametrize("case", range(4))
def test_registry_check_refuses(case):
    """The facts: V4 refuses a second rider, a rider that is not last, and a version of another number type."""
    change, message = [("second", REGISTRY_MESSAGE), ("not last", REGISTRY_MESSAGE), ("true", ""), ("1.0", "")][case]
    raw = changed_registry(change)
    refused = refuses(lambda: check_registry(raw), message)
    assert refused  # operator-stated


def test_packet_files_check_passes():
    """The facts: V1 over the era's bytes."""
    passed = accepts(lambda: head.check_packet_files(files_of("packet")))
    assert passed  # operator-stated


def test_packet_files_check_refuses_a_changed_byte_in_each():
    """The facts: V1 names the file whose byte changed; keys of the list-driven rule are passed on, not tested."""
    files = files_of("packet")
    tested = [path for path in files if not is_skipped(path)]
    misses = 0
    for path in tested:
        changed = {**files, path: changed_byte(files[path])}
        message = "MET-032 V1 a packet file's bytes equal its pinned digest: " + path
        misses += not refuses(lambda: head.check_packet_files(changed), message)
    assert len(tested) > 0  # operator-stated
    assert misses == 0  # operator-stated


def test_packet_files_check_refuses_a_missing_file():
    """The facts: V1 refuses a missing file."""
    files = files_of("packet")
    del files[next(path for path in files if not is_skipped(path))]
    refused = refuses(lambda: head.check_packet_files(files))
    assert refused  # operator-stated


def test_base_files_check_passes():
    """The facts: E2 over the era's bytes and the authority's two lists."""
    lists = authority()
    passed = accepts(lambda: head.check_base_files(files_of("base"), lists["changedFiles"], lists["newFiles"]))
    assert passed  # operator-stated


@pytest.mark.parametrize("case", range(3))
def test_base_files_check_refuses(case):
    """The facts: E2 refuses a changed byte in a base file, and a base file named in either list."""
    files = files_of("base")
    changed, new = dict(authority()["changedFiles"]), dict(authority()["newFiles"])
    path = next(path for path in files if not is_skipped(path))
    message = "MET-032 E2 this step changes no base file"
    if case == 0:
        files[path] = changed_byte(files[path])
        message = "MET-032 E2 the base files equal their base bytes"
    elif case == 1:
        changed[path] = copy.deepcopy(changed[READINESS])
    else:
        new[path] = sha(files[path])
    refused = refuses(lambda: head.check_base_files(files, changed, new), message)
    assert refused  # operator-stated


# ---- 5. the class record and the whole -----------------------------------------------------------------------------


def test_class_record_context_and_classes():
    """CN 4: the K = 0 context with this step's names, and the classes of the bridged pair and the count tests."""
    context = class_record()["hunkClassContext"]
    classes = class_record()["classes"]
    changed = authority()["changedFiles"]
    assert context == CONTEXT  # CN 4
    assert [type(step) for step in context["steps"]] == [int, int]  # operator-stated
    same_files = set(classes) == set(changed)
    assert same_files  # operator-stated
    one_class_each = all(len(classes[path]) == len(changed[path]["reverseHunks"]) for path in changed)
    assert one_class_each  # operator-stated
    assert set(classes[PRIOR_HEAD]) == {"bridge"}  # CN 4
    assert set(classes[PRIOR_TEST]) == {"bridge"}  # CN 4
    assert classes[CI_COUNT_TEST] == ["cascade", "cascade", "other"]  # CN 4
    assert classes[CREDENTIAL_TEST] == ["cascade", "other"]  # CN 4


def test_class_record_check_passes():
    """The facts: V6 in its live form; and the context cases below start from a context that is not refused."""
    passed = accepts(head.validate_hunk_record)
    assert passed  # operator-stated
    context_refused = refuses(lambda: check_record_context(copy.deepcopy(CONTEXT)), CONTEXT_MESSAGE)
    assert not context_refused  # operator-stated


@pytest.mark.parametrize("case", range(6))
def test_class_record_check_refuses_another_context(case):
    """The facts: V6 refuses other steps, a step of another number type and another packet's id."""
    member, value = [
        ("steps", [1, 2]),
        ("steps", [True, 1]),
        ("steps", [1, True]),
        ("steps", [1.0, 1]),
        ("steps", [1, 1.0]),
        ("newPacket", "MET-031"),
    ][case]
    context = {**copy.deepcopy(CONTEXT), member: value}
    refused = refuses(lambda: check_record_context(context), CONTEXT_MESSAGE)
    assert refused  # operator-stated


def test_errata_check_passes():
    """The facts: E3 in its live form."""
    passed = accepts(head.validate_errata)
    assert passed  # operator-stated


@pytest.mark.parametrize("case", range(3))
def test_errata_check_refuses(case):
    """The facts: E3's three messages. CN 4: a bridged file holds no authored hunk; the credential test's is hunk 1."""
    classes = copy.deepcopy(class_record()["classes"])
    changed = copy.deepcopy(authority()["changedFiles"])
    if case == 0:
        classes[PRIOR_HEAD][0] = "other"
        message = "MET-032 E3 class-other hunks fall only on the named files"
    elif case == 1:
        classes[CREDENTIAL_TEST] = ["cascade", "cascade"]
        message = "MET-032 E3 the named file carries its authored hunk: tests/test_credential_lifecycle.py"
    else:
        changed[CREDENTIAL_TEST]["reverseHunks"][1]["at"] = 0
        message = "MET-032 E3 an authored hunk lies at its named lines: tests/test_credential_lifecycle.py hunk 1"
    refused = refuses(lambda: head.check_errata(classes, changed, files_of("errata")), message)
    assert refused  # operator-stated


def test_the_whole_step_passes():
    """The facts: every check of the head over the current catalog."""
    passed = accepts(lambda: head.validate_met_032(current_packets()))
    assert passed  # operator-stated
