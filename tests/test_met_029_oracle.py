"""D5a non-author oracle tests for MET-029 (slot 311): DIST-CLOSURE-001 and its ownership exemption.

D5a: these tests were written outside the candidate, by a non-author, from era inputs only. Every expected value
comes from CONTRACT_311 r1e1 (sections 1, 3, 4a to 4f and 5), SCOPE-311 r0, the MET-029 YAML as exported, or a fact
the operator stated from the head (cited "operator-stated"); each assert cites its source on its own line or the
line above. The repository files these tests read are fixtures, never expectations.

C18: every repository file is read only through the head's era readers (head._verified, head.reviewed_bytes and
head._bound_read); the one listing is current_catalog_names(), which lists names and reads no bytes. One repository
module is loaded, the head, by its file path. No digest of the head, the authority, the hunk-class record, the
product, a plan, a base file, the ownership validator or the registry is pinned, and no catalog size.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_HEAD_SPEC = importlib.util.spec_from_file_location("met_029_head_under_test", ROOT / "scripts" / "validate_met_029.py")
head = importlib.util.module_from_spec(_HEAD_SPEC)
_HEAD_SPEC.loader.exec_module(head)

# Literals taken from CN's texts; each assert below cites its source again.
PRODUCT = "DIST-CLOSURE-001"  # CONTRACT_311 section 1
PRODUCT_YAML = "task-packets/DIST-CLOSURE-001.yaml"  # CONTRACT_311 section 3
COMPARATOR = "DIST-005B"  # CONTRACT_311 section 4a
COMPARATOR_YAML = "task-packets/DIST-005B.yaml"  # CONTRACT_311 section 4a
R11_PLAN = "docs/repositories/11-mas-harness-distribution.md"  # CONTRACT_311 section 3
OWN_PLAN = "docs/repositories/00-harness-engineering.md"  # CONTRACT_311 section 5
META_YAML = "task-packets/MET-029.yaml"  # CONTRACT_311 section 4a
PREVIOUS_META_YAML = "task-packets/MET-028.yaml"  # CONTRACT_311 section 4a
REGISTRY = "architecture/review-record/briefs.json"  # CONTRACT_311 section 4a
RIDER = "MET-029/packet"  # CONTRACT_311 section 4a
OWNERSHIP_VALIDATOR = "scripts/validate_packet_ownership.py"  # CONTRACT_311 section 4b
OWNERSHIP_TEST = "tests/test_dist_closure_ownership.py"  # CONTRACT_311 section 4c
ERA_BRIDGE_TEST = "tests/test_met_verify_006.py"  # CONTRACT_311 section 4f
HUNK_RECORD = "architecture/chain-checkpoint/hunk-classes/311.json"  # CONTRACT_311 section 4a
TREE_LINE = "\u251c\u2500\u2500 evidence/closure/"  # CONTRACT_311 section 3
TREE_LAST_START = "\u2514\u2500\u2500 tests/{"  # CONTRACT_311 section 3
ITEM_14 = (  # CONTRACT_311 section 3
    "14. `DIST-CLOSURE-001-verified-reruns`: verified re-runs over DIST-005B (published by MET-029): re-run, under the "
    "owner-operated verifier on R11's route and at one head, the published readiness commands of the seven "
    "pre-verifier packets DIST-001, DIST-FIX-001, DIST-OCI-001, DIST-002, DIST-003, DIST-AIR-001 and DIST-004, and "
    "commit, before the run, a declaration that names each original handler once, without changing any product "
    "source, test, descriptor, make target, handler, transport file, dependency, dispatch rule or public contract."
)
DIST_BRANCH_LINE = 'elif packet_id == "DIST-CLOSURE-001":'  # CONTRACT_311 section 4b
CTRL_BRANCH_LINES = ('elif packet_id == "CTRL-CLOSURE-001":', 'if packet_id == "CTRL-CLOSURE-001":')  # section 4b
OTHER_CLASS = "other"  # CONTRACT_311 section 4f
DIAGNOSTIC_COUNT = 151  # operator-stated (the count inside the P5 message)

# The head's messages, operator-stated, whole.
MSG_V1_TWO = "MET-029 V1 the packet files are exactly the two"
MSG_V1_PIN = "MET-029 V1 a packet file's bytes equal its pinned digest: "
MSG_P1_BYTES = "the product's bytes equal its pinned digest: "
MSG_P1_FACTS = "the product's facts are the frozen ones: "
MSG_P2 = "a product keeps its predecessor's key order"
MSG_P3_PATHS = "the meta packet's allowedPaths names its product"
MSG_P3_PLAN = "the plan differs from the base by exactly its yes'd texts: "
MSG_P3_ITEM = "this repository's plan holds the MET-029 item once, naming the product"
MSG_V4 = "the registry differs from the base by exactly the MET-029 packet rider, pinning the generic packet brief"
MSG_P5_OWNERSHIP = "the product adds no ownership diagnostic: 151, none naming it"
MSG_P5_DISPATCH = "the dispatch chain closes every ownership diagnostic"
MSG_P6_REPOSITORY = "one added YAML per repository"
MSG_P6_BRANCH = "exactly one YAML carries each product's branch"
MSG_P7_COMPARATORS = "productComparators pins each product's comparator"
MSG_P7_INHERITANCE = "the product keeps every command of its comparator in order: "
MSG_P8_OWNERSHIP = "validate_packet_ownership holds DIST-CLOSURE-001's named branch once, after CTRL-CLOSURE-001's"
MSG_E2_BYTES = "MET-029 E2 the base files equal their base bytes"
MSG_E2_CHANGED = "MET-029 E2 this step changes no base file"
MSG_E3_OTHER = "MET-029 E3 class-other hunks fall only on the named files"
MSG_E3_NAMED = "MET-029 E3 the named file carries its authored hunk: "
MSG_V6_CONTEXT = "MET-029 V6 the hunk-class record's context is this step's names"
MSG_CATALOG = "unexpected packet addition or loss"

# The closed-token form, built from parts: a closed token between separators or an end, in any case.
_CLOSED = re.compile("(?:^|[_./-])" + "w" + "0" + "[34]" + "(?=$|[_./-])", re.IGNORECASE)


def current_catalog_names():
    """The current catalog's names: the sorted stems of the YAML names in task-packets/ (names only, no bytes)."""
    return sorted(path.stem for path in (head.ROOT / "task-packets").glob("*.yaml"))


def _open_path(path):
    """True when a path taken from a file's content passes the closed-token check (a hit is skipped, never named)."""
    return _CLOSED.search(path) is None


def _refusal(call, *args):
    """Run a head check that must refuse; return its ValueError's message."""
    with pytest.raises(ValueError) as caught:
        call(*args)
    return str(caught.value)


def _flip(raw):
    """The same bytes with their first byte changed."""
    if not raw:
        return b"\n"
    return bytes([raw[0] ^ 0x20]) + raw[1:]


def _is_other(entry):
    return entry == OTHER_CLASS or (isinstance(entry, dict) and entry.get("class") == OTHER_CLASS)


def _as_other(entry):
    if isinstance(entry, dict):
        changed = dict(entry)
        changed["class"] = OTHER_CLASS
        return changed
    return OTHER_CLASS


def _carries_rider(node):
    return node == RIDER or (isinstance(node, dict) and RIDER in node.values())


def _add_rider(node):
    """Insert a copy of the first list element that carries the rider, right after it; True when done."""
    if isinstance(node, list):
        for index, item in enumerate(node):
            if _carries_rider(item):
                node.insert(index + 1, copy.deepcopy(item))
                return True
        return any(_add_rider(item) for item in node)
    if isinstance(node, dict):
        return any(_add_rider(value) for value in node.values())
    return False


def _dump_like(raw, original, mutated):
    """Serialize mutated in the JSON form that reproduces raw from original (indent 2 when none does)."""
    for indent in (2, 4, 1, None):
        for ensure_ascii in (False, True):
            for sort_keys in (False, True):
                text = json.dumps(original, indent=indent, ensure_ascii=ensure_ascii, sort_keys=sort_keys)
                for tail in ("\n", ""):
                    if (text + tail).encode("utf-8") == raw:
                        out = json.dumps(mutated, indent=indent, ensure_ascii=ensure_ascii, sort_keys=sort_keys)
                        return (out + tail).encode("utf-8")
    return (json.dumps(mutated, indent=2) + "\n").encode("utf-8")


def _registry_with_one_more_rider(raw):
    data = json.loads(raw)
    mutated = copy.deepcopy(data)
    if _add_rider(mutated):
        return _dump_like(raw, data, mutated)
    lines = raw.split(b"\n")
    marker = json.dumps(RIDER).encode("utf-8")
    at = [index for index, line in enumerate(lines) if marker in line and line.rstrip().endswith((b",", b'"'))]
    if len(at) != 1:
        pytest.fail("construction: the registry's rider was not located")
    twin = lines[at[0]].rstrip().rstrip(b",") + b","
    return b"\n".join(lines[: at[0]] + [twin] + lines[at[0] :])


@pytest.fixture(scope="module")
def authority():
    return head.authority()


@pytest.fixture(scope="module")
def catalog():
    return {name: head.safe_load(head.reviewed_bytes(f"task-packets/{name}.yaml")) for name in current_catalog_names()}


@pytest.fixture(scope="module")
def product_raw():
    return head._verified(PRODUCT_YAML)


@pytest.fixture(scope="module")
def product(product_raw):
    return head.safe_load(product_raw)


@pytest.fixture(scope="module")
def comparator():
    return head.safe_load(head._verified(COMPARATOR_YAML))


@pytest.fixture(scope="module")
def meta_raw():
    return head.reviewed_bytes(META_YAML)


@pytest.fixture(scope="module")
def meta(meta_raw):
    return head.safe_load(meta_raw)


@pytest.fixture(scope="module")
def hunk_record(authority):
    return json.loads(head._bound_read(head.HUNK_RECORD_PATH, authority["newFiles"][head.HUNK_RECORD_PATH]))


@pytest.fixture(scope="module")
def errata_inputs(authority, hunk_record):
    changed = authority["changedFiles"]
    befores = {
        path: head._undo_this_layer(path, head._bound_read(path, changed[path]["afterSha256"]))
        for path in head.ERRATA_LINES
        if path in changed
    }
    return hunk_record["classes"], changed, befores


# Part 1: the product (CONTRACT_311 section 3, with 4b and 4e).


def test_part1_product_values(product):
    """CONTRACT_311 sections 3, 4b and 4e: the product's repository, predecessors, allowed path and prefetch list."""
    # CONTRACT_311 section 4b: repository must be mas-harness-distribution
    assert product["repository"] == "mas-harness-distribution"
    # CONTRACT_311 section 4b: predecessors must be exactly ["DIST-005B"]
    assert product["predecessors"] == ["DIST-005B"]
    # CONTRACT_311 section 4b: allowed paths must be exactly ["evidence/closure/dist-closure-001.json"]
    assert product["allowedPaths"] == ["evidence/closure/dist-closure-001.json"]
    # CONTRACT_311 section 4e: DIST-CLOSURE-001's prefetchCommands is []
    assert product["prefetchCommands"] == []


def test_part1_product_writes_r11_base_commit(product_raw):
    """CONTRACT_311 section 3: N4 at r7 l.31, the base 948783b9 (N4's wording quoted in SCOPE-311 section 2)."""
    held = "(19 at 33923b92 and at 948783b9)" in product_raw.decode("utf-8")
    # SCOPE-311 section 2 (N4's wording); CONTRACT_311 section 3 (N4 at r7 l.31, R11's base 948783b9)
    assert held


def test_part1_product_keeps_predecessor_key_order(product, comparator):
    """CONTRACT_311 section 3 (every other byte R11's) with P2: the product keeps DIST-005B's key order."""
    ours = [key for key in product if key in comparator]
    theirs = [key for key in comparator if key in product]
    # operator-stated (P2: a product keeps its predecessor's key order); CONTRACT_311 section 4b (DIST-005B)
    assert ours == theirs


def test_part1_r11_plan_holds_the_tree_line_once():
    """CONTRACT_311 section 3: R11's plan holds the tree line once, right before the tree's last line."""
    lines = head._verified(R11_PLAN).decode("utf-8").split("\n")
    at = [index for index, line in enumerate(lines) if line.strip() == TREE_LINE]
    # CONTRACT_311 section 3: the tree line "<branch> evidence/closure/", once
    assert len(at) == 1
    # CONTRACT_311 section 3: right before the tree's last line "<last> tests/{...}"
    assert lines[at[0] + 1].strip().startswith(TREE_LAST_START)


def test_part1_r11_plan_holds_item_14_once():
    """CONTRACT_311 section 3: R11's plan holds item 14 once, one line after item 13."""
    lines = head._verified(R11_PLAN).decode("utf-8").split("\n")
    at = [index for index, line in enumerate(lines) if line.rstrip() == ITEM_14]
    # CONTRACT_311 section 3: item 14's text, once
    assert len(at) == 1
    # CONTRACT_311 section 3: one line after item 13
    assert lines[at[0] - 1].lstrip().startswith("13. ")


def test_part1_what_does_not_change_is_not_in_the_authority(authority):
    """CONTRACT_311 section 3, what does not change: the release evidence files, every predecessor YAML and ci/."""
    changed = authority["changedFiles"]
    new = authority["newFiles"]
    release_hits = sum(1 for path in ("architecture/release-evidence.json", "scripts/release_evidence.py") if path in changed or path in new)
    # CONTRACT_311 section 3: architecture/release-evidence.json and scripts/release_evidence.py do not change
    assert release_hits == 0
    yaml_hits = sum(1 for packet in authority["baselinePackets"] if f"task-packets/{packet}.yaml" in changed or f"task-packets/{packet}.yaml" in new)
    # CONTRACT_311 section 3: every predecessor YAML does not change
    assert yaml_hits == 0
    ci_hits = sum(1 for path in list(changed) + list(new) if path.startswith("ci/"))
    # CONTRACT_311 section 3: ci/ does not change
    assert ci_hits == 0


def test_part1_validate_products_passes():
    """CONTRACT_311 section 3: P1 and P2 hold on the live inputs (a refusal raises the head's ValueError)."""
    head.validate_products()


def test_part1_p1_refuses_changed_product_bytes(product_raw):
    """CONTRACT_311 section 3: the product's bytes are fixed; P1 refuses a changed byte."""
    # operator-stated: a check returns None when it holds
    assert head.check_product_bytes(PRODUCT, product_raw) is None
    message = _refusal(head.check_product_bytes, PRODUCT, _flip(product_raw))
    # operator-stated (P1's message)
    assert message == MSG_P1_BYTES + PRODUCT


@pytest.mark.parametrize(
    "key, value",
    [
        ("repository", "mas-harness-control-plane"),
        ("predecessors", ["DIST-004"]),
        ("allowedPaths", ["evidence/closure/dist-closure-001.json", "evidence/closure/widened.json"]),
        ("prefetchCommands", [["uv", "sync"]]),
    ],
    ids=["repository", "predecessors", "allowed-paths", "prefetch"],
)
def test_part1_p1_refuses_a_changed_fact(product, key, value):
    """CONTRACT_311 sections 3, 4b and 4e: P1 refuses the product with a changed fact."""
    # operator-stated: a check returns None when it holds
    assert head.check_product_facts(PRODUCT, product) is None
    mutated = copy.deepcopy(product)
    mutated[key] = value
    message = _refusal(head.check_product_facts, PRODUCT, mutated)
    # operator-stated (P1's facts message)
    assert message == MSG_P1_FACTS + PRODUCT


def test_part1_p2_refuses_a_changed_key_order(product, comparator):
    """CONTRACT_311 section 3: P2 refuses the product with its first key moved last."""
    # operator-stated: a check returns None when it holds
    assert head.check_key_order(product, comparator) is None
    keys = list(product)
    mutated = {key: product[key] for key in keys[1:] + keys[:1]}
    message = _refusal(head.check_key_order, mutated, comparator)
    # operator-stated (P2's message)
    assert message == MSG_P2


def test_part1_check_plan_passes_on_r11_plan():
    """CONTRACT_311 section 3: R11's plan differs from its base by the two added lines."""
    raw = head._verified(R11_PLAN)
    # operator-stated: a check returns None when it holds
    assert head.check_plan(R11_PLAN, raw, head.plan_inserts(R11_PLAN, raw)) is None


def test_part1_check_plan_refuses_without_item_14():
    """CONTRACT_311 section 3: R11's plan without its item 14 line is refused."""
    raw = head._verified(R11_PLAN)
    lines = raw.split(b"\n")
    kept = [line for line in lines if line.rstrip() != ITEM_14.encode("utf-8")]
    # CONTRACT_311 section 3: item 14 is one line, once
    assert len(lines) - len(kept) == 1
    mutated = b"\n".join(kept)
    with pytest.raises(ValueError) as caught:
        head.check_plan(R11_PLAN, mutated, head.plan_inserts(R11_PLAN, mutated))
    message = str(caught.value)
    # operator-stated (P3's plan message)
    assert message == MSG_P3_PLAN + R11_PLAN


# Part 2: the step, the chain and the cascade (CONTRACT_311 sections 1, 4a and 4d).


def test_part2_authority_is_the_k1_form(authority):
    """CONTRACT_311 sections 1 and 4a: the authority's K = 1 form and its base count."""
    members = {
        "schemaVersion",
        "authorityPacket",
        "acceptedBase",
        "baselinePackets",
        "packetSha256",
        "changedFiles",
        "newFiles",
        "validatorNormalizedSha256",
        "productPackets",
        "productComparators",
    }
    # operator-stated: the authority's members are exactly these
    assert set(authority) == members
    # CONTRACT_311 section 4a: productPackets [DIST-CLOSURE-001]
    assert list(authority["productPackets"]) == ["DIST-CLOSURE-001"]
    # CONTRACT_311 section 4a: productComparators [DIST-005B], keyed by the product
    assert list(authority["productComparators"]) == ["DIST-CLOSURE-001"]
    # operator-stated: productComparators maps the product id to {packet, sha256}
    assert set(authority["productComparators"]["DIST-CLOSURE-001"]) == {"packet", "sha256"}
    # operator-stated and CONTRACT_311 section 1: authorityPacket MET-029
    assert authority["authorityPacket"] == "MET-029"
    # CONTRACT_311 section 1 (341 -> 343) and SCOPE-311 section 1: 341 base packets
    assert len(authority["baselinePackets"]) == 341


@pytest.mark.parametrize(
    "path, member",
    [
        # CONTRACT_311.E2-4a.md l.5-6 and l.8-9: MET-029.yaml is pinned by .authorityPacket with .packetSha256
        ("task-packets/MET-029.yaml", False),
        # CONTRACT_311.E2-4a.md l.5-6: every file the head adds over ee7d2d75, each with its digest
        ("architecture/chain-checkpoint/hunk-classes/311.json", True),
        ("tests/test_met_029.py", True),
    ],
    ids=["meta-yaml", "hunk-record", "head-test"],
)
def test_part2_new_files_hold(authority, path, member):
    """CONTRACT_311 section 4a as amended by E2 (CONTRACT_311.E2-4a.md): newFiles' members among 4a's files."""
    held = path in authority["newFiles"]
    # CONTRACT_311.E2-4a.md l.5-9 (E2: newFiles' members; the task-packet YAMLs pinned by keys of their own)
    assert held == member


@pytest.mark.parametrize(
    "path",
    ["architecture/review-record/briefs.json", "scripts/validate_met_028.py", "tests/test_met_028.py", "tests/test_met_verify_006.py"],
    ids=["registry", "bridged-310-layer", "bridged-310-test", "era-bridge"],
)
def test_part2_changed_files_hold(authority, path):
    """CONTRACT_311 section 4a: changedFiles holds the rider's registry, the bridged 310 layer and its test, and t."""
    held = path in authority["changedFiles"]
    # CONTRACT_311 section 4a (changedFiles with before and after bytes); MET-029 YAML contracts[0]
    assert held


@pytest.mark.parametrize(
    "key",
    ["repository", "warmSourceAccess", "sourceReuse", "prefetchCommands", "offlineExecution", "offlineAcceptanceCommands", "rollback"],
)
def test_part2_meta_line_equals_met_028(meta_raw, key):
    """CONTRACT_311 section 4a: MET-029.yaml's 7 lines byte-equal to MET-028's."""
    previous = head.reviewed_bytes(PREVIOUS_META_YAML)
    start = key.encode("utf-8") + b": "
    ours = [line for line in meta_raw.split(b"\n") if line.startswith(start)]
    theirs = [line for line in previous.split(b"\n") if line.startswith(start)]
    # operator-stated: MET-029.yaml holds each key on one line; CONTRACT_311 section 4a: MET-028's line form
    assert len(ours) == 1 and len(theirs) == 1
    equal = ours == theirs
    # CONTRACT_311 section 4a: 7 lines byte-equal to MET-028
    assert equal


def test_part2_meta_inherits_64_commands(meta):
    """CONTRACT_311 section 4a: the 64 inherited offlineAcceptanceCommands."""
    # CONTRACT_311 section 4a: the 64 inherited offlineAcceptanceCommands
    assert len(meta["offlineAcceptanceCommands"]) == 64


def test_part2_current_catalog_peels_to_the_era_catalog(catalog, authority):
    """CONTRACT_311 section 1: the current catalog peels to the authority's baselinePackets ids."""
    era = head.historical_catalog(catalog)
    same = set(era) == set(authority["baselinePackets"])
    # operator-stated: historical_catalog returns the era catalog, the authority's baselinePackets ids
    assert same


def test_part2_historical_catalog_refuses_one_id_less(catalog, authority):
    """CONTRACT_311 section 1: a catalog less one id is refused."""
    dropped = sorted(authority["baselinePackets"])[0]
    less = {name: packet for name, packet in catalog.items() if name != dropped}
    message = _refusal(head.historical_catalog, less)
    # operator-stated (historical_catalog's message)
    assert message == MSG_CATALOG


def test_part2_v1_refuses_a_missing_packet_file():
    """CONTRACT_311 section 3: the packet files are R11's plan and the product; V1 refuses one missing."""
    same = set(head.PACKET_FILES) == {PRODUCT_YAML, R11_PLAN}
    # operator-stated (R11's plan and the product); CONTRACT_311 section 3 (their paths)
    assert same
    files = {path: head._verified(path) for path in head.PACKET_FILES}
    # operator-stated: a check returns None when it holds
    assert head.check_packet_files(files) is None
    less = {path: raw for path, raw in files.items() if path != R11_PLAN}
    message = _refusal(head.check_packet_files, less)
    # operator-stated (V1's message)
    assert message == MSG_V1_TWO


@pytest.mark.parametrize("path", [PRODUCT_YAML, R11_PLAN], ids=["product", "r11-plan"])
def test_part2_v1_refuses_a_changed_packet_file_byte(path):
    """CONTRACT_311 section 3: V1 refuses a packet file with a changed byte."""
    files = {name: head._verified(name) for name in head.PACKET_FILES}
    files[path] = _flip(files[path])
    message = _refusal(head.check_packet_files, files)
    # operator-stated (V1's pin message)
    assert message == MSG_V1_PIN + path


def test_part2_p3_refuses_the_own_plan_item_twice():
    """CONTRACT_311 section 5 (item 185): P3 refuses this repository's plan with the MET-029 item twice."""
    raw = head._verified(head.OWN_PLAN_PATH)
    lines = raw.split(b"\n")
    at = [index for index, line in enumerate(lines) if line.lstrip().startswith(b"185. ")]
    # CONTRACT_311 section 5: item 185, once
    assert len(at) == 1
    twice = lines[: at[0] + 1] + [lines[at[0]]] + lines[at[0] + 1 :]
    message = _refusal(head.check_own_plan_item, b"\n".join(twice))
    # operator-stated (P3's own item message)
    assert message == MSG_P3_ITEM


def test_part2_p3_refuses_meta_paths_without_the_product(meta):
    """CONTRACT_311 section 4a: P3 refuses the meta packet's allowedPaths without the product."""
    # operator-stated: a check returns None when it holds
    assert head.check_own_paths(meta) is None
    mutated = copy.deepcopy(meta)
    mutated["allowedPaths"] = [path for path in meta["allowedPaths"] if path != PRODUCT_YAML]
    # MET-029 YAML: allowedPaths names task-packets/DIST-CLOSURE-001.yaml once
    assert len(meta["allowedPaths"]) - len(mutated["allowedPaths"]) == 1
    message = _refusal(head.check_own_paths, mutated)
    # operator-stated (P3's paths message)
    assert message == MSG_P3_PATHS


def test_part2_p6_refuses_a_second_yaml_on_the_product_branch(catalog):
    """CONTRACT_311 section 1 (K = 1): P6 refuses a catalog with a second YAML on the product's branch."""
    # operator-stated: a check returns None when it holds
    assert head.check_branch_unique(catalog) is None
    mutated = dict(catalog)
    twin = copy.deepcopy(catalog[COMPARATOR])
    twin["branch"] = catalog[PRODUCT]["branch"]
    mutated[COMPARATOR] = twin
    message = _refusal(head.check_branch_unique, mutated)
    # operator-stated (P6's branch message)
    assert message == MSG_P6_BRANCH


def test_part2_p6_refuses_an_added_yaml_with_another_repository(catalog):
    """CONTRACT_311 section 1 (K = 1, mas-harness-distribution): P6 refuses the added YAML with another repository."""
    # operator-stated: a check returns None when it holds
    assert head.check_one_per_repository(catalog) is None
    mutated = dict(catalog)
    moved = copy.deepcopy(catalog[PRODUCT])
    moved["repository"] = "mas-harness-control-plane"
    mutated[PRODUCT] = moved
    message = _refusal(head.check_one_per_repository, mutated)
    # operator-stated (P6's repository message)
    assert message == MSG_P6_REPOSITORY


# Part 3: the exemption and its test file (CONTRACT_311 sections 4b and 4c).


def _ownership_lines():
    return head._verified(head.OWNERSHIP_PATH).split(b"\n")


def test_part3_ownership_validator_holds_the_named_branch():
    """CONTRACT_311 section 4b: the ownership validator holds DIST-CLOSURE-001's named branch after CTRL's."""
    # CONTRACT_311 section 4b: scripts/validate_packet_ownership.py
    assert head.OWNERSHIP_PATH == OWNERSHIP_VALIDATOR
    # operator-stated: a check returns None when it holds
    assert head.check_ownership_validator(head._verified(head.OWNERSHIP_PATH)) is None


@pytest.mark.parametrize("case", ["removed", "moved-before-ctrl"])
def test_part3_ownership_validator_refuses(case):
    """CONTRACT_311 section 4b: the named branch removed, or moved before CTRL-CLOSURE-001's, is refused."""
    lines = _ownership_lines()
    dist = [index for index, line in enumerate(lines) if line.strip() == DIST_BRANCH_LINE.encode("utf-8")]
    ctrl = [index for index, line in enumerate(lines) if line.strip().decode("utf-8", "replace") in CTRL_BRANCH_LINES]
    # CONTRACT_311 section 4b: one DIST-CLOSURE-001 branch, directly after CTRL-CLOSURE-001's one branch
    assert len(dist) == 1 and len(ctrl) == 1 and ctrl[0] < dist[0]
    d, c = dist[0], ctrl[0]
    if case == "removed":
        mutated = lines[:d] + lines[d + 1 :]
    else:
        mutated = lines[:c] + [lines[d]] + lines[c:d] + lines[d + 1 :]
    message = _refusal(head.check_ownership_validator, b"\n".join(mutated))
    # operator-stated (P8's ownership validator message)
    assert message == MSG_P8_OWNERSHIP


def _diagnostics(count):
    return [f"ownership diagnostic {index}" for index in range(count)]


def test_part3_check_ownership_passes_on_the_message_count():
    """CONTRACT_311 section 4b: the product adds no ownership diagnostic (151 strings, none naming it)."""
    # operator-stated (151, the P5 message's count); a check returns None when it holds
    assert head.check_ownership(_diagnostics(DIAGNOSTIC_COUNT)) is None


@pytest.mark.parametrize("case", ["names-product", "one-less"])
def test_part3_check_ownership_refuses(case):
    """CONTRACT_311 section 4b: a diagnostic naming the product, or one diagnostic less, is refused."""
    if case == "names-product":
        diagnostics = _diagnostics(DIAGNOSTIC_COUNT)
        diagnostics[0] = f"ownership diagnostic {PRODUCT}"
    else:
        diagnostics = _diagnostics(DIAGNOSTIC_COUNT - 1)
    message = _refusal(head.check_ownership, diagnostics)
    # operator-stated (P5's ownership message)
    assert message == MSG_P5_OWNERSHIP


def test_part3_check_dispatch_passes_on_an_empty_remainder():
    """CONTRACT_311 section 4b: the dispatch chain closes every ownership diagnostic."""
    # operator-stated: a check returns None when it holds
    assert head.check_dispatch([]) is None


def test_part3_check_dispatch_refuses_a_remainder():
    """CONTRACT_311 section 4b: a dispatch remainder of one string is refused."""
    message = _refusal(head.check_dispatch, ["ownership diagnostic left open"])
    # operator-stated (P5's dispatch message)
    assert message == MSG_P5_DISPATCH


def test_part3_authority_holds_the_validator_and_its_test(authority):
    """CONTRACT_311 sections 4b and 4c: the validator is a changed file and its test file a new one."""
    validator_changed = OWNERSHIP_VALIDATOR in authority["changedFiles"]
    test_new = OWNERSHIP_TEST in authority["newFiles"]
    # CONTRACT_311 section 4b: a second named branch in scripts/validate_packet_ownership.py
    assert validator_changed
    # CONTRACT_311 section 4c: tests/test_dist_closure_ownership.py
    assert test_new


# Part 4: the prefetch list and the era bridge (CONTRACT_311 sections 4e and 4f).


def test_part4_prefetch_list(product, comparator):
    """CONTRACT_311 section 4e: DIST-CLOSURE-001's prefetchCommands is [], as DIST-005B's."""
    # CONTRACT_311 section 4e: [] (r0 l.20)
    assert product["prefetchCommands"] == []
    # CONTRACT_311 section 4e: as DIST-005B's
    assert comparator["prefetchCommands"] == []


def test_part4_p7_comparators(authority):
    """CONTRACT_311 section 4a: productComparators names DIST-005B; P7 refuses a changed digest."""
    value = authority["productComparators"]
    # CONTRACT_311 section 4a: productComparators [DIST-005B]
    assert value[PRODUCT]["packet"] == "DIST-005B"
    # operator-stated: a check returns None when it holds
    assert head.check_comparators(copy.deepcopy(value)) is None
    mutated = copy.deepcopy(value)
    digest = mutated[PRODUCT]["sha256"]
    mutated[PRODUCT]["sha256"] = ("0" if digest[:1] != "0" else "1") + digest[1:]
    message = _refusal(head.check_comparators, mutated)
    # operator-stated (P7's comparators message)
    assert message == MSG_P7_COMPARATORS


def test_part4_p7_inheritance(product, comparator):
    """CONTRACT_311 section 4b: the product keeps DIST-005B's commands; P7 refuses one dropped."""
    # operator-stated: a check returns None when it holds
    assert head.check_inheritance(PRODUCT, product, comparator) is None
    dropped = comparator["offlineAcceptanceCommands"][0]
    mutated = copy.deepcopy(product)
    mutated["offlineAcceptanceCommands"] = [command for command in product["offlineAcceptanceCommands"] if command != dropped]
    # CONTRACT_311 section 4b: DIST-CLOSURE-001's command list keeps DIST-005B's byte for byte
    assert len(mutated["offlineAcceptanceCommands"]) < len(product["offlineAcceptanceCommands"])
    message = _refusal(head.check_inheritance, PRODUCT, mutated, comparator)
    # operator-stated (P7's inheritance message)
    assert message == MSG_P7_INHERITANCE + PRODUCT


def test_part4_era_bridge_file_is_changed_and_named(authority):
    """CONTRACT_311 section 4f: tests/test_met_verify_006.py is a changed file and an ERRATA_LINES key."""
    in_changed = ERA_BRIDGE_TEST in authority["changedFiles"]
    in_errata = ERA_BRIDGE_TEST in head.ERRATA_LINES
    # CONTRACT_311 section 4f: the authority's t entry
    assert in_changed
    # CONTRACT_311 sections 4a and 4f: ERRATA_LINES gain t and its span
    assert in_errata


def test_part4_validate_errata_passes():
    """CONTRACT_311 section 4f: E3 holds on the live inputs (a refusal raises the head's ValueError)."""
    head.validate_errata()


def test_part4_e3_refuses_other_outside_the_named_files(errata_inputs):
    """CONTRACT_311 section 4f: a class-other hunk on a changed file outside ERRATA_LINES is refused."""
    classes, changed, befores = errata_inputs
    # operator-stated: a check returns None when it holds
    assert head.check_errata(classes, changed, befores) is None
    outside = [
        path
        for path in sorted(classes)
        if path in changed and path not in head.ERRATA_LINES and _open_path(path) and classes[path]
    ]
    if not outside:
        pytest.fail("construction: no open changed file outside ERRATA_LINES carries a class")
    mutated = copy.deepcopy(classes)
    mutated[outside[0]][0] = _as_other(mutated[outside[0]][0])
    message = _refusal(head.check_errata, mutated, changed, befores)
    # operator-stated (E3's first message)
    assert message == MSG_E3_OTHER


def test_part4_e3_refuses_the_named_file_without_its_other_class(errata_inputs):
    """CONTRACT_311 section 4f: t without its class-other (authored) hunk is refused."""
    classes, changed, befores = errata_inputs
    entries = classes[ERA_BRIDGE_TEST]
    keep = next((entry for entry in entries if not _is_other(entry)), None)
    mutated = copy.deepcopy(classes)
    if keep is None:
        mutated[ERA_BRIDGE_TEST] = [entry for entry in entries if not _is_other(entry)]
    else:
        mutated[ERA_BRIDGE_TEST] = [copy.deepcopy(keep) if _is_other(entry) else entry for entry in entries]
    message = _refusal(head.check_errata, mutated, changed, befores)
    # operator-stated (E3's named-file message); CONTRACT_311 section 4f (t carries the authored hunk)
    assert message == MSG_E3_NAMED + ERA_BRIDGE_TEST


# Part 5: the YAML, the docs and the rider (CONTRACT_311 section 5).


@pytest.mark.parametrize(
    "path",
    [
        "task-packets/README.md",
        "docs/repositories/00-harness-engineering.md",
        "docs/MASTER_DEVELOPMENT_PLAN.md",
        "docs/repositories/11-mas-harness-distribution.md",
        "architecture/review-record/briefs.json",
    ],
    ids=["readme", "own-plan", "master-plan", "r11-plan", "registry"],
)
def test_part5_meta_allows_the_index_docs_and_the_rider(meta, path):
    """CONTRACT_311 section 5: MET-029.yaml's allowedPaths name the index docs and the rider's registry."""
    held = path in meta["allowedPaths"]
    # CONTRACT_311 section 5 (the index rows, the rider); MET-029 YAML allowedPaths
    assert held


def test_part5_meta_names_its_index_rows(meta):
    """CONTRACT_311 section 5: MET-029.yaml names rows 342-343, item 185 and R11's plan item 14."""
    text = json.dumps(meta["contracts"])
    # CONTRACT_311 section 5: task-packets/README.md rows 342 and 343; MET-029 YAML contracts[2]
    assert "rows 342-343" in text
    # CONTRACT_311 section 5: docs/repositories/00-harness-engineering.md item 185; MET-029 YAML contracts[2]
    assert "item 185" in text
    # CONTRACT_311 section 5: R11's plan item 14; MET-029 YAML contracts[2]
    assert "item 14" in text


def test_part5_own_plan_item():
    """CONTRACT_311 section 5: this repository's plan holds item 185 (MET-029) after item 184 (MET-028)."""
    # CONTRACT_311 section 5: docs/repositories/00-harness-engineering.md
    assert head.OWN_PLAN_PATH == OWN_PLAN
    raw = head._verified(head.OWN_PLAN_PATH)
    # operator-stated: a check returns None when it holds
    assert head.check_own_plan_item(raw) is None
    lines = raw.split(b"\n")
    item_185 = [index for index, line in enumerate(lines) if line.lstrip().startswith(b"185. ")]
    item_184 = [index for index, line in enumerate(lines) if line.lstrip().startswith(b"184. ")]
    # CONTRACT_311 section 5: item 185 after item 184, each once
    assert len(item_185) == 1 and len(item_184) == 1 and item_184[0] < item_185[0]
    # CONTRACT_311 section 5: item 185 is MET-029's, item 184 MET-028's
    assert b"MET-029" in lines[item_185[0]] and b"MET-028" in lines[item_184[0]]


def test_part5_v4_refuses_one_more_rider():
    """CONTRACT_311 sections 4a and 5: V4 refuses the registry with one more MET-029/packet rider."""
    # CONTRACT_311 section 4a: architecture/review-record/briefs.json
    assert head.REGISTRY_PATH == REGISTRY
    raw = head._verified(head.REGISTRY_PATH)
    briefs = {head.PACKET_BRIEF: head._verified(head.PACKET_BRIEF)}
    # operator-stated: a check returns None when it holds
    assert head.check_registry(raw, briefs) is None
    message = _refusal(head.check_registry, _registry_with_one_more_rider(raw), briefs)
    # operator-stated (V4's message)
    assert message == MSG_V4


def _base_files():
    return {path: head._verified(path) for path in head.BASE_FILES}


def _open_base_file():
    for path in head.BASE_FILES:
        if _open_path(path):
            return path
    pytest.fail("construction: no open base file")


def test_part5_e2_refuses_a_changed_base_byte(authority):
    """CONTRACT_311 section 3 (what does not change): E2 refuses a base file with a changed byte."""
    files = _base_files()
    # operator-stated: a check returns None when it holds
    assert head.check_base_files(files, authority["changedFiles"], authority["newFiles"]) is None
    target = _open_base_file()
    mutated = dict(files)
    mutated[target] = _flip(files[target])
    message = _refusal(head.check_base_files, mutated, authority["changedFiles"], authority["newFiles"])
    # operator-stated (E2's bytes message)
    assert message == MSG_E2_BYTES


def test_part5_e2_refuses_a_base_file_in_changed(authority):
    """CONTRACT_311 section 3 (what does not change): E2 refuses a base file named in changedFiles."""
    files = _base_files()
    target = _open_base_file()
    changed = dict(authority["changedFiles"])
    changed[target] = copy.deepcopy(next(iter(authority["changedFiles"].values())))
    message = _refusal(head.check_base_files, files, changed, authority["newFiles"])
    # operator-stated (E2's changed message)
    assert message == MSG_E2_CHANGED


def test_part5_v6_context_is_this_step(authority, hunk_record):
    """CONTRACT_311 section 4a (311.json) with the operator-stated K = 1 context: steps [1, 2], countPairs []."""
    # CONTRACT_311 section 4a: architecture/chain-checkpoint/hunk-classes/311.json
    assert head.HUNK_RECORD_PATH == HUNK_RECORD
    context = hunk_record["hunkClassContext"]
    # operator-stated: at K = 1 the record's hunkClassContext holds steps [1, 2]
    assert context["steps"] == [1, 2]
    # operator-stated: at K = 1 the record's hunkClassContext holds countPairs []
    assert context["countPairs"] == []


def test_part5_v6_refuses_changed_context_steps(authority, hunk_record):
    """Operator-stated V6 context check: the record's hunkClassContext with its steps changed is refused."""
    mutated = copy.deepcopy(hunk_record)
    mutated["hunkClassContext"]["steps"] = [1]
    raw = json.dumps(mutated, indent=2).encode("utf-8")
    message = _refusal(
        head.check_hunk_record,
        raw,
        authority["changedFiles"],
        {},
        None,
        copy.deepcopy(hunk_record["hunkClassContext"]),
        head.HUNK_RULE_SHA256,
    )
    # operator-stated (V6's context message)
    assert message == MSG_V6_CONTEXT


@pytest.mark.parametrize(
    "name",
    [
        "validate_packet_files",
        "validate_products",
        "validate_plans",
        "validate_registry",
        "validate_comparators",
        "validate_records",
        "validate_base_files",
        "validate_errata",
        "validate_hunk_record",
    ],
)
def test_part5_each_validate_passes(name):
    """CONTRACT_311 sections 3 to 5: each of the head's validate_* checks holds on the live inputs."""
    getattr(head, name)()


def test_part5_validate_met_029_passes_on_the_current_catalog(catalog):
    """CONTRACT_311 sections 1 to 5: validate_met_029 holds given the current catalog."""
    head.validate_met_029(copy.deepcopy(catalog))
