"""Non-author tests of MET-033, the 315th step of the chain (owner decision D5a).

Written from the accepted base alone, by someone who did not build the step and has not seen it.
C18, the era-read rule: every repository file is read through the head's era readers, never from
the live tree. One helper lists the names of the current catalog and reads no bytes.

Sources of the expected values, cited at each assert:
CN 1 = STEP-FORM-K1.MET-031.json, the published form of a K = 1 step
CN 2 = PREDECESSOR.MET-032.json, the packet before this one
CN 3 = INDEX-FORMS.md, lines of the index documents and the count lines at the base
CN 4 = RECORD-FORMS.json, the registry, the authorities, the class records, the bridge
CN 5 = PRODUCT-FORMS.json, the last product, its comparator and this product's comparator
operator-stated = the facts that the operator read from the heads at the base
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

_SPEC = importlib.util.spec_from_file_location(
    "met_033_head_for_d5a", ROOT / "scripts" / "validate_met_033.py"
)
head = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = head
_SPEC.loader.exec_module(head)


# ---------------------------------------------------------------- expected values, all literals

PACKET = "MET-033"  # operator-stated
PREVIOUS = "MET-032"  # operator-stated
LAST_K1 = "MET-031"  # operator-stated
BASE = "b8827089102efc59fa47f11e317093954dd38220"  # operator-stated
PRODUCT = "RUN-UI-ADOPT-PINS-001"  # operator-stated
PRODUCT_REPOSITORY = "mas-harness-runtime-plane"  # operator-stated
PRODUCT_BRANCH = "codex/run-ui-adopt-pins-001-ag-ui-dossier"  # operator-stated
COMPARATOR = "PLANE-BOOTSTRAP-R05"  # operator-stated
OWN_REPOSITORY = "Harness-Engineering"  # CN 1

PACKET_YAML = "task-packets/MET-033.yaml"  # operator-stated
PRODUCT_YAML = "task-packets/RUN-UI-ADOPT-PINS-001.yaml"  # operator-stated
COMPARATOR_YAML = "task-packets/PLANE-BOOTSTRAP-R05.yaml"  # CN 5
HEAD_FILE = "scripts/validate_met_033.py"  # operator-stated
HEAD_TEST = "tests/test_met_033.py"  # operator-stated
CLASS_RECORD = "architecture/chain-checkpoint/hunk-classes/315.json"  # operator-stated

PREVIOUS_HEAD = "scripts/validate_met_032.py"  # CN 4, counted on
PREVIOUS_TEST = "tests/test_met_032.py"  # CN 4, counted on
CI_COUNT_TEST = "tests/test_ci_performance.py"  # CN 3
CREDENTIAL_COUNT_TEST = "tests/test_credential_lifecycle.py"  # CN 3
READINESS = "scripts/validate_readiness.py"  # CN 3
MOVED_FILES = (PREVIOUS_HEAD, PREVIOUS_TEST, CI_COUNT_TEST, CREDENTIAL_COUNT_TEST, READINESS)

README = "task-packets/README.md"  # CN 3
PLAN_00 = "docs/repositories/00-harness-engineering.md"  # CN 3
MASTER = "docs/MASTER_DEVELOPMENT_PLAN.md"  # CN 3
REGISTRY = "architecture/review-record/briefs.json"  # CN 4
BRIEF = "architecture/review-briefs/REVIEW_BRIEF_PACKET.md"  # CN 4

WARM_ACCESS = "PROHIBITED_DURING_IMPLEMENTATION"  # CN 2, CN 5
ROLLBACK = (  # CN 2
    "Revert this unconsumed source candidate within its own scoped PR; after consumption use a "
    "successor retaining the exact inverse and source records."
)
OFFLINE_EXECUTION = {  # CN 2
    "wrapperArgv": ["./ci/verify-offline.sh"],
    "packetPathEnvironment": "HARNESS_TASK_PACKET",
    "packetPathMode": "HASH_PINNED_READ_ONCE_NO_CHILD_PATH",
    "commandTransport": "ARGV_ARRAY_V1",
    "isolation": "OS_ENFORCED_DENY_ALL_OUTBOUND",
    "sessionScope": "SINGLE_PROCESS_TREE",
    "prefetchOutsideSession": False,
    "offlineEnvironment": {"UV_OFFLINE": "1", "UV_FROZEN": "1", "UV_NO_SYNC": "1"},
}
COMMAND_START = ["uv", "run", "--offline", "--frozen", "--no-sync", "python"]  # CN 2
VALIDATOR_NAMES = (  # CN 2, in order
    "readiness",
    "reuse",
    "alpha2_readiness",
    "readiness_repairs",
    "linux_readiness",
    "linux_repair",
    "linux_test_ownership",
    "model_fixture_scope",
    "model_api_inventory",
    "live_backend_readiness",
    "packet_scalar_repair",
    "successor_inventory",
    "proxy_contract",
    "policy_observation",
    "custody_handoff",
    "ci_performance",
    "credential_lifecycle",
    "credential_ordering",
    "broker_handoff",
    "native_qualification",
    "conformance_performance",
    "conformance_performance_followup",
    "conformance_consumer_closure",
    "conformance_reference_measurement",
    "conformance_successor_checkpoint",
    "provider_adoption",
    "proxy_diagnostics",
    "canonical_repair_plan",
    "backend_timing",
    "local_acceptance",
    "conformance_publication",
    "conformance_completion",
    "research_adoption",
    "validation_performance",
    "completion_profiling",
    "document_repair_plan",
    "document_repair_execution",
    "benchmark_transport",
    "completion_integration",
    "factory_diagnostics",
    "guard_cost_repair",
    "accounting_scope",
    "guard_traversal",
    "observation_enforcement",
    "enforcement_integration",
    "catalog_traversal",
    "host_interface",
    "unified_roadmap",
    "ci_runner_admission",
    "packet_schema_performance",
    "linux_runner_contract",
    "owner_verifier",
    "linear_history_rechecks",
    "in_session_predecessor_proof",
    "portable_warm_snapshot_temp",
    "isolated_offline_runner",
    "isolated_network_canary",
    "dedicated_verifier_account",
    "host_interface_resolution",
    "native_profile_v2",
    "i06_backend_profile",
)
COMMANDS = (  # CN 2
    [COMMAND_START + ["ci/measure_yaml_parsing.py"]]
    + [COMMAND_START + ["scripts/validate_" + name + ".py"] for name in VALIDATOR_NAMES]
    + [
        COMMAND_START
        + ["-m", "pytest", "tests", "ci/test_offline_runner.py", "ci/test_warm_snapshot.py"]
    ]
    + [COMMAND_START + ["scripts/zero_bill_scan.py", "."]]
)
AUTHORITY_MEMBERS = [  # CN 4, the K = 1 form
    "acceptedBase",
    "authorityPacket",
    "baselinePackets",
    "changedFiles",
    "newFiles",
    "packetSha256",
    "productComparators",
    "productPackets",
    "schemaVersion",
    "validatorNormalizedSha256",
]
PRODUCT_KEYS = [  # CN 5
    "id",
    "repository",
    "branch",
    "objective",
    "predecessors",
    "allowedPaths",
    "warmSourceAccess",
    "sourceReuse",
    "contracts",
    "deliverables",
    "excluded",
    "prefetchCommands",
    "offlineAcceptanceCommands",
    "offlineExecution",
    "expectedEvidence",
    "rollback",
]
COMPARATOR_COMMAND = [  # CN 5
    "python3",
    "-I",
    "-B",
    "-m",
    "unittest",
    "discover",
    "-s",
    "tests/health",
]
CONTEXT = {  # CN 4, the K = 1 form with this step's names
    "countPairs": [],
    "newPacket": "MET-033",
    "prevTest": "tests/test_met_032.py",
    "prevValidator": "scripts/validate_met_032.py",
    "steps": [1, 2],
}

# The messages of the head, all operator-stated.
PRODUCT_BYTES = "the product's bytes equal its pinned digest: RUN-UI-ADOPT-PINS-001"
PRODUCT_FACTS = "the product's facts are the frozen ones: RUN-UI-ADOPT-PINS-001"
KEY_ORDER = "a product keeps its predecessor's key order"
OWN_PATHS = "the meta packet's allowedPaths names its product"
OWN_ITEM = "this repository's plan holds the MET-033 item once, naming the product"
RIDER = (
    "the registry differs from the base by exactly the MET-033 packet rider, "
    "pinning the generic packet brief"
)
OWNERSHIP = "the product adds no ownership diagnostic: 151, none naming it"
DISPATCH = "the dispatch chain closes every ownership diagnostic"
ONE_PER_REPOSITORY = "one added YAML per repository"
BRANCH_UNIQUE = "exactly one YAML carries each product's branch"
COMPARATORS = "productComparators pins each product's comparator"
INHERITANCE = (
    "the product keeps every command of its comparator in order: RUN-UI-ADOPT-PINS-001"
)
RULE_RECORDS = "R6 stays listed and the chain-inheritance records are at their pins"
PACKET_FILE = "MET-033 V1 a packet file's bytes equal its pinned digest: "
BASE_BYTES = "MET-033 E2 the base files equal their base bytes"
BASE_UNCHANGED = "MET-033 E2 this step changes no base file"
OTHER_ONLY = "MET-033 E3 class-other hunks fall only on the named files"
OTHER_CARRIED = (
    "MET-033 E3 the named file carries its authored hunk: tests/test_credential_lifecycle.py"
)
OTHER_LINES = (
    "MET-033 E3 an authored hunk lies at its named lines: "
    "tests/test_credential_lifecycle.py hunk 1"
)
CONTEXT_NAMES = "MET-033 V6 the hunk-class record's context is this step's names"
CATALOG_IDS = "unexpected packet addition or loss"


# ---------------------------------------------------------------- helpers

_CLOSED_TOKEN = re.compile(
    "(?:^|[^a-z0-9])" + "w" + "0" + "[34]" + "(?:$|[^a-z0-9])", re.IGNORECASE
)
_CLOSED_WORDS = ("ora" + "cle", "iden" + "tity")


def skipped(path):
    """The list-driven read rule: whether a path that comes from a list stays unopened."""
    lowered = path.lower()
    return bool(_CLOSED_TOKEN.search(lowered)) or any(word in lowered for word in _CLOSED_WORDS)


def first_open(paths):
    """The first path of a list, in sorted order, that the rule does not skip."""
    return next(path for path in sorted(paths) if not skipped(path))


def refused(message):
    return pytest.raises(ValueError, match=re.escape(message))


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def flipped(raw):
    """The same bytes with the last one changed."""
    return raw[:-1] + bytes([raw[-1] ^ 1])


def text_lines(raw):
    return raw.decode("utf-8").split("\n")


def starting(lines, prefix):
    return [line for line in lines if line.startswith(prefix)]


def current_catalog_names():
    return sorted(path.stem for path in (head.ROOT / "task-packets").glob("*.yaml"))


@functools.lru_cache(maxsize=None)
def _catalog():
    return {
        name: head.safe_load(head.reviewed_bytes("task-packets/" + name + ".yaml"))
        for name in current_catalog_names()
    }


def catalog():
    return dict(_catalog())


@functools.lru_cache(maxsize=None)
def _authority():
    return head.authority()


def authority():
    return copy.deepcopy(_authority())


@functools.lru_cache(maxsize=None)
def after_bytes(path):
    return head._bound_read(path, _authority()["changedFiles"][path]["afterSha256"])


@functools.lru_cache(maxsize=None)
def before_bytes(path):
    return head._undo_this_layer(path, after_bytes(path))


def files_of(paths):
    """All files of one of the head's lists, through the head's reader; prints nothing."""
    return {path: head._verified(path) for path in paths}


def befores_of(paths):
    """The before bytes of all changed files of a list, through the head; prints nothing."""
    return {path: before_bytes(path) for path in paths}


def packet_yaml(path):
    return head.safe_load(head.reviewed_bytes(path))


def verified_yaml(path):
    return head.safe_load(head._verified(path))


def class_record():
    raw = head._bound_read(head.HUNK_RECORD_PATH, _authority()["newFiles"][CLASS_RECORD])
    return json.loads(raw)


def own_inverse(after, hunks):
    """This file's own inverse: every hunk's `at` counts in the after bytes, in rising order."""
    pieces = []
    position = 0
    for hunk in hunks:
        at = hunk["at"]
        removed = base64.b64decode(hunk["removeBase64"], validate=True)
        inserted = base64.b64decode(hunk["insertBase64"], validate=True)
        if at < position or after[at : at + len(removed)] != removed:
            raise AssertionError("a reverse hunk does not lie on the after bytes")
        pieces.append(after[position:at])
        pieces.append(inserted)
        position = at + len(removed)
    pieces.append(after[position:])
    return b"".join(pieces)


def rider_span(raw, series):
    """Where the one flat row of this series stands in the registry's bytes."""
    (span,) = [
        match.span()
        for match in re.finditer(rb"\{[^{}]*\}", raw)
        if json.loads(match.group()).get("series") == series
    ]
    return span


# ---------------------------------------------------------------- 1. the YAML


def test_yaml_names_the_step_and_its_place():
    """CN 1, CN 2 and the facts: id, repository, predecessor and the start of the branch."""
    packet = packet_yaml(PACKET_YAML)
    assert packet["id"] == PACKET  # operator-stated
    assert packet["repository"] == OWN_REPOSITORY  # CN 1
    assert packet["predecessors"] == [PREVIOUS]  # operator-stated
    assert packet["branch"].startswith("codex/met-033-")  # CN 1


def test_yaml_keeps_the_predecessors_commands():
    """CN 2: the same commands in the same order, and as many."""
    commands = packet_yaml(PACKET_YAML)["offlineAcceptanceCommands"]
    previous = packet_yaml("task-packets/MET-032.yaml")["offlineAcceptanceCommands"]
    assert len(commands) == 64  # CN 2
    assert commands == COMMANDS  # CN 2
    assert commands == previous  # CN 2


@pytest.mark.parametrize("case", range(5))
def test_yaml_keeps_the_predecessors_fixed_fields(case):
    """CN 2: prefetch, source access, source reuse, offline execution and rollback."""
    field, expected = (
        ("prefetchCommands", []),
        ("warmSourceAccess", WARM_ACCESS),
        ("sourceReuse", []),
        ("offlineExecution", OFFLINE_EXECUTION),
        ("rollback", ROLLBACK),
    )[case]
    assert packet_yaml(PACKET_YAML)[field] == expected  # CN 2
    assert packet_yaml("task-packets/MET-032.yaml")[field] == expected  # CN 2


def test_yaml_first_contract_counts_on():
    """CN 1 and CN 2: the base, the size before, the K = 1 count after, the product."""
    first = packet_yaml(PACKET_YAML)["contracts"][0]
    assert BASE in first  # operator-stated
    assert "347 immutable packets" in first  # CN 2, the size at slot 314
    assert "K = 1 step" in first  # CN 1
    assert "349 packets at slot 315" in first  # CN 1 and CN 2, counted on
    assert PRODUCT in first  # CN 1 for the form


def test_yaml_allowed_paths_are_the_step():
    """The facts: the authority's two lists and the four files that stand in none."""
    paths = packet_yaml(PACKET_YAML)["allowedPaths"]
    value = authority()
    four = {head.AUTHORITY_PATH, HEAD_FILE, PACKET_YAML, PRODUCT_YAML}
    without_repeat = len(paths) == len(set(paths))
    assert without_repeat  # operator-stated
    exact = set(paths) == set(value["changedFiles"]) | set(value["newFiles"]) | four
    assert exact  # operator-stated


# ---------------------------------------------------------------- 2. the authority and the chain


def test_authority_has_the_k1_members_and_names():
    """CN 4: the members of a K = 1 authority; it names this packet and the base."""
    value = authority()
    assert sorted(value) == AUTHORITY_MEMBERS  # CN 4
    assert '"MET-033"' in json.dumps(value["authorityPacket"])  # operator-stated
    assert BASE in json.dumps(value["acceptedBase"])  # operator-stated


def test_baseline_is_the_catalog_of_slot_314():
    """CN 2: 347 packets, with the two last steps and the comparator, without this step's two."""
    baseline = authority()["baselinePackets"]
    assert len(baseline) == 347  # CN 2
    assert LAST_K1 in baseline  # CN 1
    assert PREVIOUS in baseline  # CN 2
    assert COMPARATOR in baseline  # CN 5
    assert PACKET not in baseline  # operator-stated
    assert PRODUCT not in baseline  # operator-stated


@pytest.mark.parametrize("case", range(3))
def test_baseline_digests_are_of_the_era_bytes(case):
    """The facts: a baseline packet is pinned by the sha256 of its YAML bytes."""
    name = (LAST_K1, PREVIOUS, COMPARATOR)[case]
    raw = head.reviewed_bytes("task-packets/" + name + ".yaml")
    assert authority()["baselinePackets"][name] == digest(raw)  # operator-stated


def test_product_members_hold_the_one_product():
    """CN 4 for the form, and the facts for the names."""
    value = authority()
    raw = head._verified(PRODUCT_YAML)
    assert value["productPackets"] == {PRODUCT: digest(raw)}  # CN 4, operator-stated
    pinned = {"packet": COMPARATOR, "sha256": value["baselinePackets"][COMPARATOR]}
    assert value["productComparators"] == {PRODUCT: pinned}  # CN 4, operator-stated


def test_the_two_lists_hold_what_they_may():
    """CN 1 and the facts: no packet YAML changes; the four files stand in no list."""
    value = authority()
    yaml_changed = any(
        path.startswith("task-packets/") and path.endswith(".yaml")
        for path in value["changedFiles"]
    )
    assert not yaml_changed  # CN 1
    new = set(value["newFiles"])
    record_is_new = CLASS_RECORD in new
    assert record_is_new  # operator-stated
    head_test_is_new = HEAD_TEST in new
    assert head_test_is_new  # operator-stated
    four_apart = new.isdisjoint({head.AUTHORITY_PATH, HEAD_FILE, PACKET_YAML, PRODUCT_YAML})
    assert four_apart  # CN 1


@pytest.mark.parametrize("case", range(5))
def test_reverse_hunks_give_the_before_bytes(case):
    """The facts: this file's own inverse and the head's agree, on the five files of CN 3 and 4."""
    path = MOVED_FILES[case]
    entry = authority()["changedFiles"][path]
    after = after_bytes(path)
    before = own_inverse(after, entry["reverseHunks"])
    assert digest(before) == entry["beforeSha256"]  # operator-stated
    same = before == before_bytes(path)
    assert same  # operator-stated
    moved = before != after
    assert moved  # operator-stated


@pytest.mark.parametrize("case", range(2))
def test_previous_head_imports_this_head(case):
    """CN 4: the lines by which a head imports its successor, counted on by one step."""
    line = (
        "    import validate_met_033 as successor",
        "    from scripts import validate_met_033 as successor",
    )[case]
    present_after = line in text_lines(after_bytes(PREVIOUS_HEAD))
    present_before = line in text_lines(before_bytes(PREVIOUS_HEAD))
    assert present_after  # CN 4
    assert not present_before  # CN 4


def test_historical_catalog_is_the_baseline():
    """The facts: the current catalog comes back as the ids of the baseline."""
    same = set(head.historical_catalog(catalog())) == set(authority()["baselinePackets"])
    assert same  # operator-stated


def test_historical_catalog_refuses_a_lost_packet():
    """The facts: the current catalog less one id is refused."""
    packets = catalog()
    del packets[LAST_K1]
    with refused(CATALOG_IDS):  # operator-stated
        head.historical_catalog(packets)


def test_era_reader_refuses_a_path_outside_the_era():
    """The facts: `_verified` serves the era's own files only."""
    path = "docs/no-such-file-of-met-033.md"
    with refused("MET-033 reviewed bytes are bound: " + path):  # operator-stated
        head._verified(path)


@pytest.mark.parametrize("case", range(2))
def test_bound_read_refuses(case):
    """The facts: a wrong digest is a drift; a value that is no digest is refused as such."""
    expected, message = (
        ("0" * 64, "MET-033 bound file drift: " + READINESS),
        ("no digest", "MET-033 bound read: " + READINESS),
    )[case]
    with refused(message):  # operator-stated
        head._bound_read(READINESS, expected)


# ---------------------------------------------------------------- 3. the product


def test_product_names_its_place():
    """The facts: id, repository, branch and the one predecessor."""
    product = verified_yaml(PRODUCT_YAML)
    assert product["id"] == PRODUCT  # operator-stated
    assert product["repository"] == PRODUCT_REPOSITORY  # operator-stated
    assert product["branch"] == PRODUCT_BRANCH  # operator-stated
    assert product["predecessors"] == [COMPARATOR]  # operator-stated


def test_product_has_the_form_of_the_last_product():
    """CN 5: no prefetch, the source fields, the inherited command first, the key order."""
    product = verified_yaml(PRODUCT_YAML)
    comparator = verified_yaml(COMPARATOR_YAML)
    assert product["prefetchCommands"] == []  # CN 5
    assert product["warmSourceAccess"] == WARM_ACCESS  # CN 5
    assert product["sourceReuse"] == []  # CN 5
    assert comparator["offlineAcceptanceCommands"] == [COMPARATOR_COMMAND]  # CN 5
    assert product["offlineAcceptanceCommands"][0] == COMPARATOR_COMMAND  # CN 5
    assert list(comparator) == PRODUCT_KEYS  # CN 5
    assert list(product) == PRODUCT_KEYS  # CN 5


def test_product_checks_pass():
    """The facts: P1 with P2, P7 and P8 in their live forms."""
    head.validate_products()
    head.validate_comparators()
    head.validate_records()


def test_product_bytes_refuse_one_byte_more():
    """The facts, P1."""
    raw = head._verified(PRODUCT_YAML)
    head.check_product_bytes(PRODUCT, raw)
    with refused(PRODUCT_BYTES):  # operator-stated
        head.check_product_bytes(PRODUCT, raw + b"\n")


@pytest.mark.parametrize("case", range(4))
def test_product_facts_refuse_another_fact(case):
    """The facts, P1: branch, predecessor, a prefetch command, the commands less the last."""
    product = verified_yaml(PRODUCT_YAML)
    head.check_product_facts(PRODUCT, copy.deepcopy(product))
    field, value = (
        ("branch", PRODUCT_BRANCH + "-2"),
        ("predecessors", ["TRUST-FIX-002"]),
        ("prefetchCommands", [["make", "prefetch"]]),
        ("offlineAcceptanceCommands", product["offlineAcceptanceCommands"][:-1]),
    )[case]
    changed = copy.deepcopy(product)
    changed[field] = value
    with refused(PRODUCT_FACTS):  # operator-stated
        head.check_product_facts(PRODUCT, changed)


def test_product_key_order_refuses_an_exchange():
    """The facts, P2."""
    product = verified_yaml(PRODUCT_YAML)
    comparator = verified_yaml(COMPARATOR_YAML)
    head.check_key_order(product, comparator)
    members = list(product.items())
    members[0], members[1] = members[1], members[0]
    with refused(KEY_ORDER):  # operator-stated
        head.check_key_order(dict(members), comparator)


@pytest.mark.parametrize("case", range(2))
def test_product_inheritance_refuses(case):
    """The facts, P7: the comparator's command dropped; another repository."""
    product = verified_yaml(PRODUCT_YAML)
    comparator = verified_yaml(COMPARATOR_YAML)
    head.check_inheritance(PRODUCT, copy.deepcopy(product), comparator)
    field, value = (
        ("offlineAcceptanceCommands", product["offlineAcceptanceCommands"][1:]),
        ("repository", "mas-harness-trust-plane"),
    )[case]
    changed = copy.deepcopy(product)
    changed[field] = value
    with refused(INHERITANCE):  # operator-stated
        head.check_inheritance(PRODUCT, changed, comparator)


@pytest.mark.parametrize("case", range(2))
def test_product_comparators_refuse(case):
    """The facts, P7: a changed digest; a second product."""
    value = authority()["productComparators"]
    head.check_comparators(copy.deepcopy(value))
    if case == 0:
        value[PRODUCT]["sha256"] = "0" * 64
    else:
        value["TRUST-SAFE-ADOPT-PINS-001"] = copy.deepcopy(value[PRODUCT])
    with refused(COMPARATORS):  # operator-stated
        head.check_comparators(value)


def test_rule_records_refuse_one_byte_more():
    """The facts, P8."""
    rule = head._verified(head.V2_RULE_PATH)
    records = files_of(head.V3_RECORDS)
    head.check_rule_records(rule, dict(records))
    chosen = first_open(records)
    records[chosen] = records[chosen] + b"\n"
    with refused(RULE_RECORDS):  # operator-stated
        head.check_rule_records(rule, records)


def test_catalog_places_pass():
    """The facts, P6, on the current catalog."""
    head.check_one_per_repository(catalog())
    head.check_branch_unique(catalog())


def test_catalog_refuses_two_added_in_one_repository():
    """The facts, P6: the product under this step's own repository."""
    packets = catalog()
    packets[PRODUCT] = copy.deepcopy(packets[PRODUCT])
    packets[PRODUCT]["repository"] = OWN_REPOSITORY
    with refused(ONE_PER_REPOSITORY):  # operator-stated
        head.check_one_per_repository(packets)


def test_catalog_refuses_a_second_yaml_on_the_branch():
    """The facts, P6: another packet on the product's branch."""
    packets = catalog()
    packets[COMPARATOR] = copy.deepcopy(packets[COMPARATOR])
    packets[COMPARATOR]["branch"] = PRODUCT_BRANCH
    with refused(BRANCH_UNIQUE):  # operator-stated
        head.check_branch_unique(packets)


def test_ownership_diagnostics():
    """The facts, P5, on plain data: 151 lines pass; one less and one naming the product do not."""
    harmless = ["diagnostic " + str(number) for number in range(151)]
    head.check_ownership(list(harmless))
    with refused(OWNERSHIP):  # operator-stated
        head.check_ownership(harmless[:-1])
    with refused(OWNERSHIP):  # operator-stated
        head.check_ownership(harmless[:-1] + ["diagnostic of " + PRODUCT])


def test_dispatch_closure():
    """The facts, P5, on plain data: nothing left open passes, one string does not."""
    head.check_dispatch([])
    with refused(DISPATCH):  # operator-stated
        head.check_dispatch(["diagnostic 0"])


# ---------------------------------------------------------------- 4. counts and index documents


@pytest.mark.parametrize("case", range(3))
def test_count_lines_count_on(case):
    """CN 3: the three count lines; two packets more and two YAML files more."""
    path, line_before, line_after = (
        (READINESS, "EXPECTED_PACKET_COUNT = 347", "EXPECTED_PACKET_COUNT = 349"),
        (CI_COUNT_TEST, "    assert len(paths) == 364", "    assert len(paths) == 366"),
        (
            CREDENTIAL_COUNT_TEST,
            '        target = b"assert len(paths) == 364"',
            '        target = b"assert len(paths) == 366"',
        ),
    )[case]
    assert text_lines(before_bytes(path)).count(line_before) == 1  # CN 3
    assert text_lines(after_bytes(path)).count(line_after) == 1  # CN 3, counted on


def test_readme_gains_the_two_next_rows():
    """CN 3: the step's row, then the product's, each with its repository."""
    before = text_lines(before_bytes(README))
    after = text_lines(after_bytes(README))
    step = "| 348 | `MET-033` | `Harness-Engineering` | "
    product = "| 349 | `RUN-UI-ADOPT-PINS-001` | `mas-harness-runtime-plane` | "
    assert len(starting(before, step)) == 0  # CN 3
    assert len(starting(before, product)) == 0  # CN 3
    assert len(starting(after, step)) == 1  # CN 3, counted on
    assert len(starting(after, product)) == 1  # CN 3, counted on
    place = after.index(starting(after, step)[0])
    assert after[place + 1].startswith(product)  # CN 3, the order of rows 345 and 346


def test_plan_00_gains_the_next_item():
    """CN 3: item 189 is this step's and names the product."""
    before = starting(text_lines(before_bytes(PLAN_00)), "189. `MET-033`: ")
    after = starting(text_lines(after_bytes(PLAN_00)), "189. `MET-033`: ")
    assert len(before) == 0  # CN 3
    assert len(after) == 1  # CN 3, counted on
    assert PRODUCT in after[0]  # CN 3, the form of item 187


@pytest.mark.parametrize("case", range(6))
def test_last_rows_and_items_of_the_base_stay(case):
    """CN 3: the last three rows and the last three items stand unchanged, once."""
    path, start = (
        (
            README,
            "| 345 | `MET-031` | `Harness-Engineering` | The H13 safety dossiers, "
            "TRUST-SAFE-ADOPT-PINS-001, and the closure check's repair (#301) "
            "(K = 1, 346 packets at slot 313): ",
        ),
        (
            README,
            "| 346 | `TRUST-SAFE-ADOPT-PINS-001` | `mas-harness-trust-plane` | R09's dossiers "
            "for Open Policy Agent and the Presidio analyzer: ",
        ),
        (
            README,
            "| 347 | `MET-032` | `Harness-Engineering` | The language of the four request-path "
            "services, LANG-HOTPATH-DECISION-001 (K = 0, 347 packets at slot 314): ",
        ),
        (
            PLAN_00,
            "186. `MET-030`: the ADR amendments, ADR-AMEND-0001-0002 step 3 "
            "(K = 0, 344 packets at slot 312): ",
        ),
        (
            PLAN_00,
            "187. `MET-031`: the H13 safety dossiers and the closure check's repair "
            "(K = 1, 346 packets at slot 313): ",
        ),
        (
            PLAN_00,
            "188. `MET-032`: the language of the four request-path services, "
            "LANG-HOTPATH-DECISION-001 (K = 0, 347 packets at slot 314): ",
        ),
    )[case]
    at_base = starting(text_lines(before_bytes(path)), start)
    assert len(at_base) == 1  # CN 3
    assert text_lines(after_bytes(path)).count(at_base[0]) == 1  # CN 3


@pytest.mark.parametrize("case", range(3))
def test_current_headings_move_on(case):
    """CN 3: the current heading names MET-032 before and this step after."""
    path, start, at_base = (
        (README, "## Current source preparation \u2014 ", "MET-032"),
        (PLAN_00, "## Current source preparation \u2014 ", "MET-032"),
        (
            MASTER,
            "## Current checkpoint \u2014 ",
            "MET-032 source preparation, December 24, 2026",
        ),
    )[case]
    before = text_lines(before_bytes(path))
    after = text_lines(after_bytes(path))
    assert before.count(start + at_base) == 1  # CN 3
    assert len(starting(before, start + PACKET)) == 0  # CN 3
    assert len(starting(after, start + PACKET)) == 1  # CN 3, counted on
    assert len(starting(after, start + PREVIOUS)) == 0  # CN 3, counted on


@pytest.mark.parametrize("case", range(3))
def test_previous_step_becomes_historical(case):
    """CN 3: the form of MET-031's historical heading, counted on to MET-032."""
    path, part = (
        (README, " source preparation \u2014 MET-032"),
        (PLAN_00, " source preparation \u2014 MET-032"),
        (MASTER, " source checkpoint \u2014 MET-032 source preparation, "),
    )[case]
    headings = starting(text_lines(after_bytes(path)), "## Historical ")
    named = [line for line in headings if part in line]
    assert len(named) == 1  # CN 3, counted on


def test_checklist_ticks_the_previous_step():
    """CN 3: MET-032's line is open before and ticked after, else unchanged."""
    before = text_lines(before_bytes(MASTER))
    after = text_lines(after_bytes(MASTER))
    start = (
        "- [ ] Alpha 2A \u00b7 the language of the four request-path services "
        "(LANG-HOTPATH-DECISION-001) / MET-032 \u00b7 "
    )
    opened = starting(before, start)
    assert len(opened) == 1  # CN 3
    ticked = "- [x] " + opened[0][len("- [ ] ") :]
    assert after.count(ticked) == 1  # CN 3, the form of MET-031's line
    assert after.count(opened[0]) == 0  # CN 3, the form of MET-031's line


def test_checklist_opens_this_step():
    """CN 3: one open line for this step after, none before."""
    mark = " / MET-033 \u00b7 "
    before = [line for line in starting(text_lines(before_bytes(MASTER)), "- [ ] ") if mark in line]
    after = [line for line in starting(text_lines(after_bytes(MASTER)), "- [ ] ") if mark in line]
    assert len(before) == 0  # CN 3
    assert len(after) == 1  # CN 3, counted on


def test_plans_pass():
    """The facts, P3, in its live form."""
    head.validate_plans()


def test_own_paths_refuse_a_missing_product():
    """The facts, P3."""
    packet = packet_yaml(PACKET_YAML)
    head.check_own_paths(copy.deepcopy(packet))
    packet["allowedPaths"] = [path for path in packet["allowedPaths"] if path != PRODUCT_YAML]
    with refused(OWN_PATHS):  # operator-stated
        head.check_own_paths(packet)


@pytest.mark.parametrize("case", range(2))
def test_own_plan_refuses_the_item_twice_or_never(case):
    """The facts, P3: the item twice, and the plan without it."""
    raw = head._verified(head.OWN_PLAN_PATH)
    head.check_own_plan_item(raw)
    rows = raw.split(b"\n")
    (place,) = [n for n, row in enumerate(rows) if row.startswith(b"189. `MET-033`: ")]
    if case == 0:
        rows.insert(place, rows[place])
    else:
        del rows[place]
    with refused(OWN_ITEM):  # operator-stated
        head.check_own_plan_item(b"\n".join(rows))


# ---------------------------------------------------------------- 5. registry and packet files


def test_registry_gains_the_rider():
    """CN 4: one row more, the last one, in the form of the last riders."""
    before = json.loads(before_bytes(REGISTRY))["briefs"]
    after = json.loads(after_bytes(REGISTRY))["briefs"]
    assert len(before) == 61  # CN 4
    assert len(after) == 62  # CN 4, counted on
    rider = {
        "kind": "PACKET",
        "series": "MET-033/packet",
        "path": BRIEF,
        "sha256": digest(head._verified(BRIEF)),
        "version": 1,
    }
    assert after[-1] == rider  # CN 4, counted on
    assert type(after[-1]["version"]) is int  # CN 4
    earlier_kept = after[:-1] == before
    assert earlier_kept  # CN 4


def test_registry_passes():
    """The facts, P4, in its live form and on the same bytes."""
    head.validate_registry()
    head.check_registry(after_bytes(REGISTRY), {head.PACKET_BRIEF: head._verified(BRIEF)})


@pytest.mark.parametrize("case", range(2))
def test_registry_refuses_a_second_or_misplaced_rider(case):
    """The facts, P4: the rider twice; the rider before the last row."""
    raw = after_bytes(REGISTRY)
    start, end = rider_span(raw, "MET-033/packet")
    last_start, last_end = rider_span(raw, "MET-032/packet")
    between = raw[last_end:start]
    if case == 0:
        changed = raw[:end] + between + raw[start:end] + raw[end:]
    else:
        changed = raw[:last_start] + raw[start:end] + between + raw[last_start:last_end] + raw[end:]
    json.loads(changed)
    with refused(RIDER):  # operator-stated
        head.check_registry(changed, {head.PACKET_BRIEF: head._verified(BRIEF)})


@pytest.mark.parametrize("case", range(2))
def test_registry_refuses_another_number_type(case):
    """The facts: `true` and `1.0` equal 1 in Python and are refused as the rider's version."""
    raw = after_bytes(REGISTRY)
    start, end = rider_span(raw, "MET-033/packet")
    row = raw[start:end]
    (found,) = re.finditer(rb'("version"\s*:\s*)1(?![0-9.])', row)
    number = (b"true", b"1.0")[case]
    changed_row = row[: found.start()] + found.group(1) + number + row[found.end() :]
    changed = raw[:start] + changed_row + raw[end:]
    json.loads(changed)
    with pytest.raises(ValueError):  # operator-stated
        head.check_registry(changed, {head.PACKET_BRIEF: head._verified(BRIEF)})


def test_packet_files_pass():
    """The facts, V1, in its live form and on the same files."""
    head.validate_packet_files()
    head.check_packet_files(files_of(head.PACKET_FILES))


def test_packet_files_refuse_a_changed_byte():
    """The facts, V1: each packet file that the list-driven rule leaves open."""
    files = files_of(head.PACKET_FILES)
    tried = 0
    for path in sorted(files):
        if skipped(path):
            continue
        changed = dict(files)
        changed[path] = flipped(files[path])
        with refused(PACKET_FILE + path):  # operator-stated
            head.check_packet_files(changed)
        tried += 1
    assert tried > 0  # operator-stated


def test_packet_files_refuse_a_missing_file():
    """The facts, V1: a missing file is refused; its message is not asserted."""
    files = files_of(head.PACKET_FILES)
    del files[first_open(files)]
    with pytest.raises(ValueError):  # operator-stated
        head.check_packet_files(files)


def test_base_files_pass():
    """The facts, E2, in its live form and on the same files."""
    value = authority()
    head.validate_base_files()
    head.check_base_files(files_of(head.BASE_FILES), value["changedFiles"], value["newFiles"])


def test_base_files_refuse_a_changed_byte():
    """The facts, E2."""
    value = authority()
    files = files_of(head.BASE_FILES)
    chosen = first_open(files)
    files[chosen] = flipped(files[chosen])
    with refused(BASE_BYTES):  # operator-stated
        head.check_base_files(files, value["changedFiles"], value["newFiles"])


@pytest.mark.parametrize("case", range(2))
def test_base_files_refuse_a_base_file_in_a_list(case):
    """The facts, E2: a base file named as changed; one named as new."""
    value = authority()
    files = files_of(head.BASE_FILES)
    chosen = first_open(files)
    if case == 0:
        value["changedFiles"][chosen] = copy.deepcopy(value["changedFiles"][READINESS])
    else:
        value["newFiles"][chosen] = digest(files[chosen])
    with refused(BASE_UNCHANGED):  # operator-stated
        head.check_base_files(files, value["changedFiles"], value["newFiles"])


# ---------------------------------------------------------------- 6. the class record, the whole


def test_class_record_context_is_this_step():
    """CN 4: the K = 1 context, with this step's names and whole numbers."""
    context = class_record()["hunkClassContext"]
    assert context == CONTEXT  # CN 4, counted on
    assert [type(step) for step in context["steps"]] == [int, int]  # CN 4


def test_class_record_names_every_changed_hunk():
    """CN 4 and the facts: exactly the changed files, one class for each reverse hunk."""
    classes = class_record()["classes"]
    changed = authority()["changedFiles"]
    same_files = set(classes) == set(changed)
    assert same_files  # operator-stated
    same_numbers = all(
        len(classes[path]) == len(changed[path]["reverseHunks"]) for path in changed
    )
    assert same_numbers  # operator-stated


@pytest.mark.parametrize("case", range(4))
def test_class_record_classes_of_the_moved_files(case):
    """CN 4: a bridged pair is all bridge; the two count tests keep their classes."""
    classes = class_record()["classes"]
    if case < 2:
        assert set(classes[(PREVIOUS_HEAD, PREVIOUS_TEST)[case]]) == {"bridge"}  # CN 4
    elif case == 2:
        assert classes[CI_COUNT_TEST] == ["cascade", "cascade", "other"]  # CN 4
    else:
        assert classes[CREDENTIAL_COUNT_TEST] == ["cascade", "other"]  # CN 4


def test_class_record_passes():
    """The facts, V6, in its live form."""
    head.validate_hunk_record()


@pytest.mark.parametrize("case", range(5))
def test_class_record_refuses_another_context(case):
    """The facts, V6: other steps, a step of another number type, another packet's id."""
    member, value = (
        ("steps", [1, 1]),
        ("steps", [True, 2]),
        ("steps", [1.0, 2]),
        ("steps", [1, 2.0]),
        ("newPacket", LAST_K1),
    )[case]
    record = class_record()
    record["hunkClassContext"][member] = value
    raw = json.dumps(record).encode("utf-8")
    with refused(CONTEXT_NAMES):  # operator-stated
        head.check_hunk_record(
            raw, {}, {}, None, copy.deepcopy(CONTEXT), head.HUNK_RULE_SHA256
        )


def test_errata_pass():
    """The facts, E3, in its live form and on the same data."""
    head.validate_errata()
    head.check_errata(
        class_record()["classes"], authority()["changedFiles"], befores_of(head.ERRATA_LINES)
    )


@pytest.mark.parametrize("case", range(3))
def test_errata_refuse(case):
    """The facts, E3, with CN 4's classes: an authored hunk elsewhere, missing, or moved."""
    classes = class_record()["classes"]
    changed = authority()["changedFiles"]
    if case == 0:
        classes[PREVIOUS_HEAD][0] = "other"
        message = OTHER_ONLY
    elif case == 1:
        classes[CREDENTIAL_COUNT_TEST] = ["cascade", "cascade"]
        message = OTHER_CARRIED
    else:
        changed[CREDENTIAL_COUNT_TEST]["reverseHunks"][1]["at"] = 0
        message = OTHER_LINES
    with refused(message):  # operator-stated
        head.check_errata(classes, changed, befores_of(head.ERRATA_LINES))


def test_the_whole_step_passes():
    """The facts: every check of the head but P5, over the current catalog."""
    head.validate_met_033(catalog())
