"""The non-author tests of MET-031, slot 313, a K = 1 step (owner decision D5a).

Black-box tests, written outside the candidate by someone who is not its builder.

C18, the era-read rule: every repository file is read through the head's era readers (`_verified`, `reviewed_bytes`,
`_bound_read`), never from the live tree. One helper, `current_catalog_names`, lists names and reads no bytes. No
catalog size of a later slot and no digest is pinned here.

The source of every expected value stands beside its assert:
- CONTRACT_313, sections 1, 3, 4a, 4b and 4c;
- ERRATUM E1 (the four files that are bound elsewhere) and ERRATUM E2 (the type of three numbers);
- ERRATUM E4 (the plan's join, its three hunks and the five files of table 4b);
- TEXT-313 (the text of record, r7), sections 2 and 3;
- MET-031 YAML (the packet's own YAML, masked);
- operator-stated: the head's messages and call shapes, the join's whole lines, allowedPaths and the headings.
The head's constants, the authority, the records and the files are fixtures, never the source of an expectation.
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


def load_head():
    """Load the head by its file path into a fresh module object."""
    spec = importlib.util.spec_from_file_location("met_031_head_under_test", ROOT / "scripts" / "validate_met_031.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


head = load_head()


def current_catalog_names():
    return sorted(path.stem for path in (head.ROOT / "task-packets").glob("*.yaml"))


META = "MET-031"
PREVIOUS = "MET-030"
PRODUCT = "TRUST-SAFE-ADOPT-PINS-001"
COMPARATOR = "TRUST-FIX-002"

META_YAML = "task-packets/MET-031.yaml"
PREVIOUS_YAML = "task-packets/MET-030.yaml"
PRODUCT_YAML = "task-packets/TRUST-SAFE-ADOPT-PINS-001.yaml"
COMPARATOR_YAML = "task-packets/TRUST-FIX-002.yaml"
TRUST_PLAN = "docs/repositories/09-mas-harness-trust-plane.md"
OWN_PLAN = "docs/repositories/00-harness-engineering.md"
MASTER_PLAN = "docs/MASTER_DEVELOPMENT_PLAN.md"
README = "task-packets/README.md"
OWNERSHIP = "scripts/validate_packet_ownership.py"
CI_PERFORMANCE = "tests/test_ci_performance.py"
CREDENTIAL_LIFECYCLE = "tests/test_credential_lifecycle.py"
LANGUAGE_PLACEMENT = "tests/test_language_placement.py"

# ERRATUM E1, section 1: the four files that newFiles leaves out.
BOUND_ELSEWHERE = (
    "architecture/trust-safe-adopt-pins-001-authority.json",
    META_YAML,
    PRODUCT_YAML,
    "scripts/validate_met_031.py",
)

# CONTRACT_313 section 3: the product's commands, in their order.
PRODUCT_COMMANDS = [
    ["make", "trust-fix-002-regression"],
    ["make", "zero-bill"],
    ["make", "trust-safe-adopt-dossiers"],
]

# operator-stated: the signs that start a middle line and the last line of the plan's tree.
MIDDLE_SIGN = "\u251c\u2500\u2500 "
END_SIGN = "\u2514\u2500\u2500 "

# TEXT-313 section 3: the plan's tree line and its item 10.
TREE_LINE = (
    MIDDLE_SIGN + "adoption/{opa,presidio-analyzer}/{PROVIDER.json,SBOM.cdx.json,NOTICE.md}"
).encode("utf-8")
ITEM_10 = (
    "10. `TRUST-SAFE-ADOPT-PINS-001-provider-dossiers`: G1, and G2 without its signature part, for H13's baseline "
    "upstreams: upstream dossiers (provider records, CycloneDX SBOMs, licence and notice reviews) for "
    "Open Policy Agent v1.23.3 (external.opa-engine; the image "
    "index by digest, linux/amd64) and presidio-analyzer 2.2.366 (planeon.presidio; its CPython 3.12 Linux x86_64 "
    "closure), with a stdlib consistency test. Digests only: the files enter the owner's mirror with the packet that "
    "installs them. The analyzer's default model stays outside, with G2 not claimed for it. No signature was verified, "
    "and the records say so. No runtime code, no dependency in pyproject.toml, nothing selectable. It also replaces "
    "R09's older transport files with harness-onion's exact copies and removes the GitHub workflow, so that the "
    "owner-operated verifier can run this packet. Published by MET-031 at slot 313 (K = 1); it follows TRUST-FIX-002, "
    "its predecessor. TRUST-SAFE-ADOPT-001 stays open: the adapter and gates G3 to G8 are later packets."
).encode("utf-8")

# ERRATUM E4 (3a) and operator-stated: the join's one line, and the base's two lines that it replaces.
JOIN_LINE = "\u2502   \u2514\u2500\u2500 {assurance-worker,usage-ledger}/".encode("utf-8")
JOINED_LINES = [
    "\u2502   \u251c\u2500\u2500 assurance-worker/".encode("utf-8"),
    "\u2502   \u2514\u2500\u2500 usage-ledger/".encode("utf-8"),
]

# TEXT-313 section 2: the index rows.
ROW_345 = (
    "| 345 | `MET-031` | `Harness-Engineering` | The H13 safety dossiers, TRUST-SAFE-ADOPT-PINS-001, and the closure "
    "check's repair (#301) (K = 1, 346 packets at slot 313): publishes TRUST-SAFE-ADOPT-PINS-001 and keeps "
    "DIST-CLOSURE-001's named checks reachable, with a regression file; gate material (the registry rider in "
    "architecture/review-record/briefs.json (GATE_REVIEW_PROCESS) and the non-author test file (the non-author test "
    "gate); no ci/ path) |"
).encode("utf-8")
ROW_346 = (
    "| 346 | `TRUST-SAFE-ADOPT-PINS-001` | `mas-harness-trust-plane` | R09's dossiers for Open Policy Agent and the "
    "Presidio analyzer: G1, and G2 without its signature part; after TRUST-FIX-002 (product, published by "
    "MET-031) |"
).encode("utf-8")
ITEM_187 = (
    "187. `MET-031`: the H13 safety dossiers and the closure check's repair (K = 1, 346 packets at slot 313): "
    "publishes TRUST-SAFE-ADOPT-PINS-001 and repairs #301 with a regression file; no guard byte; no weights row; no "
    "product repository code."
).encode("utf-8")

# operator-stated: the forms that stand once each in the ownership validator.
CTRL_BRANCH = b'elif packet_id == "CTRL-CLOSURE-001":'
DIST_BRANCH = b'elif packet_id == "DIST-CLOSURE-001":'
CONF_PREDICATE = b'and packet_id != "CONF-001"'
CTRL_PREDICATE = b'and packet_id != "CTRL-CLOSURE-001"'
DIST_PREDICATE = b'and packet_id != "DIST-CLOSURE-001"'

# CONTRACT_313 section 4b with ERRATUM E4: five files, eight authored hunks.
AUTHORED_HUNKS = {
    TRUST_PLAN: 3,
    OWNERSHIP: 2,
    README: 1,
    CI_PERFORMANCE: 1,
    CREDENTIAL_LIFECYCLE: 1,
}

# ERRATUM E4 (3c): the plan's three hunks, each a first and a last line of the base.
PLAN_SPANS = [(77, 78), (85, 85), (176, 176)]

# operator-stated: the head's messages, each whole.
CATALOG_MESSAGE = "unexpected packet addition or loss"
V1_FILES_MESSAGE = "MET-031 V1 the packet files are exactly the two"
V1_BYTES_MESSAGE = "MET-031 V1 a packet file's bytes equal its pinned digest: "
PRODUCT_BYTES_MESSAGE = "the product's bytes equal its pinned digest: TRUST-SAFE-ADOPT-PINS-001"
PRODUCT_FACTS_MESSAGE = "the product's facts are the frozen ones: TRUST-SAFE-ADOPT-PINS-001"
KEY_ORDER_MESSAGE = "a product keeps its predecessor's key order"
OWN_PATHS_MESSAGE = "the meta packet's allowedPaths names its product"
PLAN_MESSAGE = (
    "the plan differs from the base by exactly its yes'd texts: docs/repositories/09-mas-harness-trust-plane.md"
)
OWN_ITEM_MESSAGE = "this repository's plan holds the MET-031 item once, naming the product"
REGISTRY_MESSAGE = (
    "the registry differs from the base by exactly the MET-031 packet rider, pinning the generic packet brief"
)
OWNERSHIP_COUNT_MESSAGE = "the product adds no ownership diagnostic: 151, none naming it"
DISPATCH_MESSAGE = "the dispatch chain closes every ownership diagnostic"
ONE_PER_REPOSITORY_MESSAGE = "one added YAML per repository"
BRANCH_MESSAGE = "exactly one YAML carries each product's branch"
COMPARATORS_MESSAGE = "productComparators pins each product's comparator"
INHERITANCE_MESSAGE = "the product keeps every command of its comparator in order: TRUST-SAFE-ADOPT-PINS-001"
RULE_RECORDS_MESSAGE = "R6 stays listed and the chain-inheritance records are at their pins"
NAMED_BRANCH_MESSAGE = (
    "validate_packet_ownership holds DIST-CLOSURE-001's named branch once, after CTRL-CLOSURE-001's"
)
PREDICATE_MESSAGE = "validate_packet_ownership keeps DIST-CLOSURE-001 out of the generic conformance consumers"
REVIEWED_BYTES_MESSAGE = "validate_packet_ownership is its reviewed bytes"
BASE_BYTES_MESSAGE = "MET-031 E2 the base files equal their base bytes"
BASE_CHANGED_MESSAGE = "MET-031 E2 this step changes no base file"
OTHER_FILES_MESSAGE = "MET-031 E3 class-other hunks fall only on the named files"
NAMED_FILE_MESSAGE = "MET-031 E3 the named file carries its authored hunk: "
NAMED_LINES_MESSAGE = "MET-031 E3 an authored hunk lies at its named lines: "
CONTEXT_MESSAGE = "MET-031 V6 the hunk-class record's context is this step's names"


def refused(message, call):
    """The call ends in the head's ValueError, with exactly this message."""
    with pytest.raises(ValueError) as caught:
        call()
    # operator-stated
    assert str(caught.value) == message


@functools.lru_cache(maxsize=None)
def current_catalog():
    """The whole current catalog, each name to its parsed YAML; a test changes only its own copy."""
    return {
        name: head.safe_load(head.reviewed_bytes(f"task-packets/{name}.yaml")) for name in current_catalog_names()
    }


def product():
    return head.safe_load(head._verified(PRODUCT_YAML))


def comparator():
    return head.safe_load(head._verified(COMPARATOR_YAML))


def after_bytes(path):
    return head._bound_read(path, head.authority()["changedFiles"][path]["afterSha256"])


def before_bytes(path):
    return head._undo_this_layer(path, after_bytes(path))


def hunk_places(path):
    """A changed file's hunks in byte order: each one's first and last base line, and the whole lines it puts back."""
    before = before_bytes(path)
    lines = before.split(b"\n")
    hunks = sorted(head.authority()["changedFiles"][path]["reverseHunks"], key=lambda hunk: hunk["at"])
    places, shift = [], 0
    for hunk in hunks:
        removed, inserted = head._base64(hunk["removeBase64"]), head._base64(hunk["insertBase64"])
        start = hunk["at"] + shift
        end = start + max(len(inserted) - 1, 0)
        first, last = before.count(b"\n", 0, start) + 1, before.count(b"\n", 0, end) + 1
        places.append(((first, last), lines[first - 1:last] if inserted else []))
        shift += len(inserted) - len(removed)
    return places


def hunk_record():
    path = head.HUNK_RECORD_PATH
    return json.loads(head._bound_read(path, head.authority()["newFiles"][path]))


def without_line(raw, text):
    return b"\n".join(line for line in raw.split(b"\n") if text not in line)


def line_index(lines, text):
    return next(number for number, line in enumerate(lines) if text in line)


# Part 1: the product and the plan.


def test_product_fields():
    """CONTRACT_313 sections 1 and 3: the product's repository, predecessor, commands, paths and prefetch list."""
    packet = product()
    # CONTRACT_313 section 1
    assert packet["repository"] == "mas-harness-trust-plane"
    # MET-031 YAML (its second contract)
    assert packet["predecessors"] == ["TRUST-FIX-002"]
    # CONTRACT_313 section 3
    assert packet["offlineAcceptanceCommands"] == PRODUCT_COMMANDS
    # CONTRACT_313 section 3
    assert len(packet["allowedPaths"]) == 15
    # CONTRACT_313 section 3
    assert "tests/foundation/test_dispatch_porting.py" in packet["allowedPaths"]
    # CONTRACT_313 section 3
    assert packet["prefetchCommands"] == []


def test_product_contracts_name_the_repository_main_in_full():
    """CONTRACT_313 section 3: the contracts name the trust plane's main commit with its 40 digits."""
    contracts = json.dumps(product()["contracts"])
    found = re.search(r"(?<![0-9a-f])ac5184fe[0-9a-f]{32}(?![0-9a-f])", contracts)
    # CONTRACT_313 section 3
    assert found is not None


def test_product_key_order():
    """CONTRACT_313 section 3: offlineExecution stands after the commands, and the order is the predecessor's."""
    keys = list(product())
    # CONTRACT_313 section 3
    assert keys.index("offlineExecution") == keys.index("offlineAcceptanceCommands") + 1
    # CONTRACT_313 section 3
    assert keys == list(comparator())


def test_products_pass():
    """CONTRACT_313 section 3: the head's product checks hold on the era bytes."""
    head.validate_products()


def test_product_bytes_with_one_byte_added_are_refused():
    """CONTRACT_313 section 3: the product is committed byte-equal to its sealed file."""
    raw = head._verified(PRODUCT_YAML)
    refused(PRODUCT_BYTES_MESSAGE, lambda: head.check_product_bytes(PRODUCT, raw + b"\n"))


@pytest.mark.parametrize(
    "key, value",
    [
        ("repository", "Harness-Engineering"),
        ("predecessors", ["TRUST-FIX-002", "MET-030"]),
        ("offlineAcceptanceCommands", [PRODUCT_COMMANDS[2], PRODUCT_COMMANDS[0], PRODUCT_COMMANDS[1]]),
        ("prefetchCommands", [["make", "zero-bill"]]),
    ],
    ids=["repository", "predecessors", "commands", "prefetch"],
)
def test_changed_product_fact_is_refused(key, value):
    """CONTRACT_313 section 3: each stated fact of the product is held by the head."""
    packet = product()
    packet[key] = copy.deepcopy(value)
    refused(PRODUCT_FACTS_MESSAGE, lambda: head.check_product_facts(PRODUCT, packet))


def test_product_with_two_keys_exchanged_is_refused():
    """CONTRACT_313 section 3: the head checks the product's key order."""
    packet = product()
    keys = list(packet)
    first, second = keys.index("offlineAcceptanceCommands"), keys.index("offlineExecution")
    keys[first], keys[second] = keys[second], keys[first]
    changed = {key: packet[key] for key in keys}
    refused(KEY_ORDER_MESSAGE, lambda: head.check_key_order(changed, comparator()))


def test_trust_plan_gains_its_two_lines_and_the_join():
    """CONTRACT_313 section 3 with ERRATUM E4, and TEXT-313 section 3: the tree line, item 10 and one join."""
    after = head._verified(TRUST_PLAN)
    before = head._undo_this_layer(TRUST_PLAN, after)
    after_lines, before_lines = after.split(b"\n"), before.split(b"\n")
    # TEXT-313 section 3
    assert after_lines.count(TREE_LINE) == 1
    # TEXT-313 section 3
    assert after_lines.count(ITEM_10) == 1
    # CONTRACT_313 section 3
    assert before_lines.count(TREE_LINE) == 0
    # CONTRACT_313 section 3
    assert before_lines.count(ITEM_10) == 0
    # CONTRACT_313 section 3 (the tree's last line, l.85)
    assert before_lines[84].startswith(END_SIGN.encode("utf-8"))
    # CONTRACT_313 section 3 (directly before the tree's last line)
    assert after_lines[after_lines.index(TREE_LINE) + 1] == before_lines[84]
    # CONTRACT_313 section 3 (item 9, l.175)
    assert before_lines[174].startswith(b"9. ")
    # CONTRACT_313 section 3 (item 10 after item 9)
    assert after_lines[after_lines.index(ITEM_10) - 1] == before_lines[174]
    # ERRATUM E4 (3a, the join's one line)
    assert (after_lines.count(JOIN_LINE), before_lines.count(JOIN_LINE)) == (1, 0)
    # ERRATUM E4 (3a, the base's two lines)
    assert [before_lines.count(line) for line in JOINED_LINES] == [1, 1]
    # ERRATUM E4 (3a, the two lines become one)
    assert [after_lines.count(line) for line in JOINED_LINES] == [0, 0]
    rest = []
    for line in after_lines:
        if line == JOIN_LINE:
            rest.extend(JOINED_LINES)
        elif line not in (TREE_LINE, ITEM_10):
            rest.append(line)
    # ERRATUM E4 (section 3: less the two lines, with the join undone, the base's bytes)
    assert b"\n".join(rest) == before
    # ERRATUM E4 (3c: l.85 to l.175 of the base stand at their numbers)
    assert after_lines[84:175] == before_lines[84:175]


def test_plans_pass():
    """CONTRACT_313 section 3: the head's plan checks hold on the era bytes."""
    head.validate_plans()


def test_trust_plan_without_item_10_is_refused():
    """CONTRACT_313 section 3: the plan carries item 10."""
    raw = without_line(head._verified(TRUST_PLAN), ITEM_10)
    refused(PLAN_MESSAGE, lambda: head.check_plan(TRUST_PLAN, raw, head.plan_inserts(TRUST_PLAN, raw)))


def test_trust_plan_with_its_tree_line_twice_is_refused():
    """CONTRACT_313 section 3: the plan carries the tree line once."""
    lines = head._verified(TRUST_PLAN).split(b"\n")
    lines.insert(lines.index(TREE_LINE), TREE_LINE)
    raw = b"\n".join(lines)
    refused(PLAN_MESSAGE, lambda: head.check_plan(TRUST_PLAN, raw, head.plan_inserts(TRUST_PLAN, raw)))


def plan_in_another_form(case):
    """The live plan without its tree line, with the base's two lines back, or with another pair joined instead."""
    lines = head._verified(TRUST_PLAN).split(b"\n")
    if case == "no-tree-line":
        lines.remove(TREE_LINE)
        return b"\n".join(lines)
    place = lines.index(JOIN_LINE)
    lines[place:place + 1] = JOINED_LINES
    if case == "another-pair":
        branch = re.compile("(\u2502   [\u251c\u2514]\u2500\u2500 )(\\S+)/")
        rows = [branch.fullmatch(line.decode("utf-8")) for line in lines]
        upper = next(
            number for number, (one, two) in enumerate(zip(rows, rows[1:])) if one and two and number != place
        )
        sign, lower_name = rows[upper + 1].groups()
        lines[upper:upper + 2] = [f"{sign}{{{rows[upper].group(2)},{lower_name}}}/".encode("utf-8")]
    return b"\n".join(lines)


@pytest.mark.parametrize("case", ["no-join", "another-pair", "no-tree-line"])
def test_trust_plan_in_another_form_is_refused(case):
    """ERRATUM E4, section 3: no join, the join in another place, or one of the two approved lines missing."""
    raw = plan_in_another_form(case)
    # ERRATUM E4 (section 3)
    refused(PLAN_MESSAGE, lambda: head.check_plan(TRUST_PLAN, raw, head.plan_inserts(TRUST_PLAN, raw)))


# Part 2: the step and the chain.


def test_authority_is_the_step_form():
    """CONTRACT_313 sections 1 and 4a: the authority's members, its packet, its base catalog and its product."""
    authority = head.authority()
    # operator-stated
    assert sorted(authority) == [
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
    # CONTRACT_313 section 1
    assert authority["authorityPacket"] == "MET-031"
    baseline = set(authority["baselinePackets"])
    size, grown = len(baseline), len(baseline | {META, PRODUCT})
    missing = [name for name in (PREVIOUS, COMPARATOR) if name not in baseline]
    # CONTRACT_313 section 1 (C 344)
    assert size == 344
    # CONTRACT_313 sections 1 and 4a (the predecessor and the comparator)
    assert missing == []
    # CONTRACT_313 section 1 (C 344 -> 346)
    assert grown == 346
    # CONTRACT_313 section 1 (one product packet)
    assert list(authority["productPackets"]) == ["TRUST-SAFE-ADOPT-PINS-001"]
    # CONTRACT_313 section 4a
    assert list(authority["productComparators"]) == ["TRUST-SAFE-ADOPT-PINS-001"]
    pinned = authority["productComparators"][PRODUCT]
    # CONTRACT_313 section 4a
    assert pinned["packet"] == "TRUST-FIX-002"
    # operator-stated (the sha256 of the comparator's bytes)
    assert pinned["sha256"] == hashlib.sha256(head._verified(COMPARATOR_YAML)).hexdigest()


def test_new_files_hold_the_record_and_the_two_tests():
    """CONTRACT_313 section 4a and ERRATUM E1: what newFiles lists and what is bound elsewhere."""
    new = head.authority()["newFiles"]
    listed = (
        "architecture/chain-checkpoint/hunk-classes/313.json",
        "tests/test_met_031.py",
        "tests/test_dist_closure_named_checks.py",
    )
    missing = [path for path in listed if path not in new]
    # CONTRACT_313 section 4a (the record) and MET-031 YAML (its deliverables: the two tests)
    assert missing == []
    extra = [path for path in BOUND_ELSEWHERE if path in new]
    # ERRATUM E1
    assert extra == []


def test_inherited_commands_and_predecessor():
    """CONTRACT_313 sections 1 and 4a: the inherited commands, their number and the predecessor."""
    meta = head.safe_load(head.reviewed_bytes(META_YAML))
    previous = head.safe_load(head.reviewed_bytes(PREVIOUS_YAML))
    same = meta["offlineAcceptanceCommands"] == previous["offlineAcceptanceCommands"]
    number = len(meta["offlineAcceptanceCommands"])
    # CONTRACT_313 section 4a
    assert same
    # CONTRACT_313 section 4a
    assert number == 64
    # CONTRACT_313 section 1
    assert meta["predecessors"] == ["MET-030"]


def test_current_catalog_peels_to_the_era_catalog():
    """CONTRACT_313 section 1: less this step, the catalog is the authority's base catalog."""
    era = head.historical_catalog(dict(current_catalog()))
    same = set(era) == set(head.authority()["baselinePackets"])
    # operator-stated
    assert same


def test_catalog_less_one_packet_is_refused():
    """CONTRACT_313 section 1: the step loses no packet of the catalog."""
    packets = dict(current_catalog())
    del packets[PREVIOUS]
    refused(CATALOG_MESSAGE, lambda: head.historical_catalog(packets))


def test_packet_files_pass():
    """CONTRACT_313 section 4c (V1): the step's packet files are at their pins."""
    head.validate_packet_files()


@pytest.mark.parametrize("path", [TRUST_PLAN, PRODUCT_YAML], ids=["plan", "product"])
def test_changed_packet_file_is_refused(path):
    """CONTRACT_313 section 4c (V1): one changed byte in either packet file is refused."""
    files = {name: head._verified(name) for name in head.PACKET_FILES}
    files[path] = files[path][:-1] + bytes([files[path][-1] ^ 1])
    refused(V1_BYTES_MESSAGE + path, lambda: head.check_packet_files(files))


def test_missing_packet_file_is_refused():
    """CONTRACT_313 section 4c (V1): the packet files are the plan and the product."""
    files = {name: head._verified(name) for name in head.PACKET_FILES}
    del files[PRODUCT_YAML]
    refused(V1_FILES_MESSAGE, lambda: head.check_packet_files(files))


def test_catalog_checks_pass():
    """CONTRACT_313 section 4c (P6): one added YAML per repository, and one YAML on the product's branch."""
    head.check_one_per_repository(dict(current_catalog()))
    head.check_branch_unique(dict(current_catalog()))


def test_second_yaml_on_the_product_branch_is_refused():
    """CONTRACT_313 section 4c (P6): no other YAML carries the product's branch."""
    packets = dict(current_catalog())
    packets[COMPARATOR] = copy.deepcopy(packets[COMPARATOR])
    packets[COMPARATOR]["branch"] = "codex/trust-safe-adopt-pins-001-provider-dossiers"
    refused(BRANCH_MESSAGE, lambda: head.check_branch_unique(packets))


def test_product_under_another_repository_is_refused():
    """CONTRACT_313 sections 1 and 4c (P6): the product belongs to the trust plane."""
    packets = dict(current_catalog())
    packets[PRODUCT] = copy.deepcopy(packets[PRODUCT])
    packets[PRODUCT]["repository"] = "Harness-Engineering"
    refused(ONE_PER_REPOSITORY_MESSAGE, lambda: head.check_one_per_repository(packets))


# Part 3: the ownership validator.


def test_ownership_validator_gains_the_predicate_line():
    """CONTRACT_313 section 4c and the YAML's third contract: the new predicate beside the two older ones."""
    after = head._verified(head.OWNERSHIP_PATH)
    before = head._undo_this_layer(head.OWNERSHIP_PATH, after)
    # CONTRACT_313 section 4c
    assert after.count(DIST_PREDICATE) == 1
    # MET-031 YAML (its third contract: one line is added)
    assert before.count(DIST_PREDICATE) == 0
    # CONTRACT_313 section 4c
    assert (after.count(CONF_PREDICATE), after.count(CTRL_PREDICATE)) == (1, 1)
    # MET-031 YAML (its third contract)
    assert (before.count(CONF_PREDICATE), before.count(CTRL_PREDICATE)) == (1, 1)


def test_ownership_validator_passes():
    """CONTRACT_313 section 4c (P8): the reviewed bytes of the ownership validator pass."""
    head.check_ownership_validator(head._verified(head.OWNERSHIP_PATH))


def test_ownership_validator_without_the_named_branch_is_refused():
    """CONTRACT_313 section 4c (P8): DIST-CLOSURE-001's branch stands once."""
    raw = without_line(head._verified(head.OWNERSHIP_PATH), DIST_BRANCH)
    refused(NAMED_BRANCH_MESSAGE, lambda: head.check_ownership_validator(raw))


def test_ownership_validator_with_the_named_branch_moved_is_refused():
    """CONTRACT_313 section 4c (P8): DIST-CLOSURE-001's branch stands after CTRL-CLOSURE-001's."""
    lines = head._verified(head.OWNERSHIP_PATH).split(b"\n")
    moved = lines.pop(line_index(lines, DIST_BRANCH))
    lines.insert(line_index(lines, CTRL_BRANCH), moved)
    refused(NAMED_BRANCH_MESSAGE, lambda: head.check_ownership_validator(b"\n".join(lines)))


def test_ownership_validator_without_the_new_predicate_is_refused():
    """CONTRACT_313 section 4c (P8): DIST-CLOSURE-001 is excluded from the generic consumers."""
    raw = without_line(head._verified(head.OWNERSHIP_PATH), DIST_PREDICATE)
    refused(PREDICATE_MESSAGE, lambda: head.check_ownership_validator(raw))


def test_ownership_validator_with_one_more_comment_is_refused():
    """CONTRACT_313 section 4c (P8): the bytes are the reviewed ones."""
    raw = head._verified(head.OWNERSHIP_PATH) + b"# one more comment line\n"
    refused(REVIEWED_BYTES_MESSAGE, lambda: head.check_ownership_validator(raw))


def test_ownership_diagnostics_of_the_stated_count_pass():
    """CONTRACT_313 section 4c: 151 ownership messages, none naming the product."""
    head.check_ownership([f"plain diagnostic {number}" for number in range(151)])


@pytest.mark.parametrize("case", ["names-the-product", "one-less"])
def test_other_ownership_diagnostics_are_refused(case):
    """CONTRACT_313 section 4c: a message that names the product, or another count, is refused."""
    diagnostics = [f"plain diagnostic {number}" for number in range(151)]
    if case == "names-the-product":
        diagnostics[-1] = "TRUST-SAFE-ADOPT-PINS-001: plain diagnostic"
    else:
        diagnostics.pop()
    refused(OWNERSHIP_COUNT_MESSAGE, lambda: head.check_ownership(diagnostics))


def test_dispatch_remainder():
    """CONTRACT_313 section 4c (P5): the dispatch chain leaves nothing open."""
    head.check_dispatch([])
    refused(DISPATCH_MESSAGE, lambda: head.check_dispatch(["plain diagnostic"]))


def test_rule_records_pass():
    """CONTRACT_313 section 4c (P8): the rule records are at their pins."""
    head.validate_records()


def test_changed_rule_record_is_refused():
    """CONTRACT_313 section 4c (P8): one byte added to one record is refused."""
    records = {path: head._verified(path) for path in head.V3_RECORDS}
    first = sorted(records)[0]
    records[first] = records[first] + b"\n"
    rule = head._verified(head.V2_RULE_PATH)
    refused(RULE_RECORDS_MESSAGE, lambda: head.check_rule_records(rule, records))


# Part 4: the authored hunks and the comparator.


def errata_inputs():
    """The record's classes and the authority's changed files, as copies, with the named files' before bytes."""
    classes = hunk_record()["classes"]
    changed = copy.deepcopy(head.authority()["changedFiles"])
    befores = {path: before_bytes(path) for path in head.ERRATA_LINES}
    return classes, changed, befores


def test_errata_pass():
    """CONTRACT_313 section 4b: the authored hunks lie on their named files and lines."""
    head.validate_errata()


def test_other_hunks_fall_on_the_five_files():
    """CONTRACT_313 section 4b with ERRATUM E4: the five files and the number of authored hunks in each."""
    classes = hunk_record()["classes"]
    counts = {path: kinds.count("other") for path, kinds in classes.items() if "other" in kinds}
    same = counts == AUTHORED_HUNKS
    # CONTRACT_313 section 4b and ERRATUM E4 (five files, eight hunks)
    assert same


def test_plan_hunks_stand_and_put_back_as_stated():
    """ERRATUM E4, 3c: the plan's three hunks, where each stands in the base and what each puts back."""
    places = hunk_places(TRUST_PLAN)
    # ERRATUM E4 (3c: the base's l.77-78, l.85 and l.176)
    assert [span for span, _ in places] == PLAN_SPANS
    # ERRATUM E4 (3c: the first puts back the base's two lines, each other one nothing)
    assert [lines for _, lines in places] == [JOINED_LINES, [], []]


def test_errata_lines_name_the_stated_files_and_lines():
    """CONTRACT_313 section 4b with ERRATUM E4: the files, their number of spans and the lines that the texts name."""
    spans = {path: sorted(tuple(span) for span in held) for path, held in head.ERRATA_LINES.items()}
    # CONTRACT_313 section 4b and ERRATUM E4 (five files, eight hunks)
    assert {path: len(held) for path, held in spans.items()} == AUTHORED_HUNKS
    # ERRATUM E4 (3c)
    assert spans[TRUST_PLAN] == PLAN_SPANS
    # CONTRACT_313 section 4b (l.169)
    assert spans[CI_PERFORMANCE] == [(169, 169)]
    # CONTRACT_313 section 4b (l.362)
    assert spans[CREDENTIAL_LIFECYCLE] == [(362, 362)]


def test_language_placement_test_stays_as_the_base_has_it():
    """ERRATUM E4, section 2: the row of tests/test_language_placement.py is out of table 4b."""
    authority = head.authority()
    listed = {
        "changedFiles": LANGUAGE_PLACEMENT in authority["changedFiles"],
        "newFiles": LANGUAGE_PLACEMENT in authority["newFiles"],
        "classes": LANGUAGE_PLACEMENT in hunk_record()["classes"],
    }
    # ERRATUM E4
    assert listed == {"changedFiles": False, "newFiles": False, "classes": False}


@pytest.mark.parametrize(
    "path, number, old, new",
    [
        (CI_PERFORMANCE, 169, b"361", b"363"),
        (CREDENTIAL_LIFECYCLE, 362, b"361", b"363"),
    ],
    ids=["ci-performance", "credential-lifecycle"],
)
def test_named_test_line_changes_as_the_table_says(path, number, old, new):
    """CONTRACT_313 section 4b: the old text on the named line before, the new one in its place after."""
    line = before_bytes(path).split(b"\n")[number - 1]
    # CONTRACT_313 section 4b
    assert old in line
    begun = line.replace(old, new)
    found = [row for row in after_bytes(path).split(b"\n") if row.startswith(begun)]
    # CONTRACT_313 section 4b
    assert len(found) == 1


def test_other_hunk_on_an_unnamed_file_is_refused():
    """CONTRACT_313 section 4b: any other class-other hunk stops the step."""
    classes, changed, befores = errata_inputs()
    classes["scripts/validate_readiness.py"][0] = "other"
    refused(OTHER_FILES_MESSAGE, lambda: head.check_errata(classes, changed, befores))


def test_named_file_without_its_authored_hunk_is_refused():
    """CONTRACT_313 section 4b: the table and the class record agree."""
    classes, changed, befores = errata_inputs()
    chain_class = next(kind for kinds in classes.values() for kind in kinds if kind != "other")
    classes[README] = [chain_class if kind == "other" else kind for kind in classes[README]]
    refused(NAMED_FILE_MESSAGE + README, lambda: head.check_errata(classes, changed, befores))


def test_plan_hunk_moved_to_byte_0_is_refused():
    """CONTRACT_313 section 4b with ERRATUM E4: the plan's first hunk, the join, lies at its named lines."""
    classes, changed, befores = errata_inputs()
    changed[TRUST_PLAN]["reverseHunks"][0]["at"] = 0
    refused(f"{NAMED_LINES_MESSAGE}{TRUST_PLAN} hunk 0", lambda: head.check_errata(classes, changed, befores))


def test_tree_line_hunk_that_ends_outside_its_line_is_refused():
    """CONTRACT_313 section 4b with ERRATUM E4: the tree line's hunk, the second of three, stays on l.85."""
    classes, changed, befores = errata_inputs()
    two_lines = b"".join(befores[TRUST_PLAN].splitlines(keepends=True)[84:86])
    # The same hunk over whole lines: the tree line leaves, and the base's l.85 and l.86 stand in its place.
    changed[TRUST_PLAN]["reverseHunks"][1] = {
        "at": after_bytes(TRUST_PLAN).index(TREE_LINE + b"\n"),
        "removeBase64": base64.b64encode(TREE_LINE + b"\n").decode("ascii"),
        "insertBase64": base64.b64encode(two_lines).decode("ascii"),
    }
    refused(f"{NAMED_LINES_MESSAGE}{TRUST_PLAN} hunk 1", lambda: head.check_errata(classes, changed, befores))


def test_credential_lifecycle_hunk_with_another_before_text_is_refused():
    """CONTRACT_313 section 4b: the hunk puts back the text that stood on its named line."""
    classes, changed, befores = errata_inputs()
    position = classes[CREDENTIAL_LIFECYCLE].index("other")
    hunk = changed[CREDENTIAL_LIFECYCLE]["reverseHunks"][position]
    text = head._base64(hunk["insertBase64"])
    other = bytes([text[0] ^ 1]) + text[1:]
    hunk["insertBase64"] = base64.b64encode(other).decode("ascii")
    message = f"{NAMED_LINES_MESSAGE}{CREDENTIAL_LIFECYCLE} hunk {position}"
    refused(message, lambda: head.check_errata(classes, changed, befores))


def test_comparators_pass():
    """CONTRACT_313 section 4a and the YAML's second contract: the product's comparator holds."""
    head.validate_comparators()


def test_changed_comparator_digest_is_refused():
    """CONTRACT_313 section 4a: productComparators pins the comparator's digest."""
    value = copy.deepcopy(head.authority()["productComparators"])
    digest = value[PRODUCT]["sha256"]
    value[PRODUCT]["sha256"] = digest[:-1] + ("1" if digest[-1] == "0" else "0")
    refused(COMPARATORS_MESSAGE, lambda: head.check_comparators(value))


@pytest.mark.parametrize(
    "commands",
    [
        [PRODUCT_COMMANDS[0], PRODUCT_COMMANDS[2]],
        [PRODUCT_COMMANDS[1], PRODUCT_COMMANDS[0], PRODUCT_COMMANDS[2]],
    ],
    ids=["one-dropped", "two-exchanged"],
)
def test_product_that_breaks_the_inherited_commands_is_refused(commands):
    """The YAML's second contract: the product keeps its predecessor's two commands, in order."""
    packet = product()
    packet["offlineAcceptanceCommands"] = copy.deepcopy(commands)
    refused(INHERITANCE_MESSAGE, lambda: head.check_inheritance(PRODUCT, packet, comparator()))


# Part 5: the YAML, the docs, the rider and the number types.


def test_meta_packet_fields():
    """MET-031 YAML: the packet's id, repository, branch, predecessor and prefetch list."""
    meta = head.safe_load(head.reviewed_bytes(META_YAML))
    # MET-031 YAML
    assert meta["id"] == "MET-031"
    # MET-031 YAML
    assert meta["repository"] == "Harness-Engineering"
    # MET-031 YAML
    assert meta["branch"] == "codex/met-031-trust-safe-adopt-pins-001"
    # MET-031 YAML
    assert meta["predecessors"] == ["MET-030"]
    # MET-031 YAML
    assert meta["prefetchCommands"] == []


def test_meta_packet_allowed_paths():
    """MET-031 YAML and ERRATUM E1: allowedPaths is the authority's changed and new files with the four others."""
    allowed = head.safe_load(head.reviewed_bytes(META_YAML))["allowedPaths"]
    authority = head.authority()
    without_repeat = len(allowed) == len(set(allowed))
    same = set(allowed) == set(authority["changedFiles"]) | set(authority["newFiles"]) | set(BOUND_ELSEWHERE)
    # operator-stated
    assert without_repeat
    # operator-stated
    assert same


def test_meta_packet_without_the_product_path_is_refused():
    """MET-031 YAML: allowedPaths names the product's YAML."""
    meta = head.safe_load(head.reviewed_bytes(META_YAML))
    meta["allowedPaths"] = [path for path in meta["allowedPaths"] if path != PRODUCT_YAML]
    refused(OWN_PATHS_MESSAGE, lambda: head.check_own_paths(meta))


@pytest.mark.parametrize(
    "path, start, text",
    [
        (README, b"| 345 | `MET-031` |", ROW_345),
        (README, b"| 346 | `TRUST-SAFE-ADOPT-PINS-001` |", ROW_346),
        (OWN_PLAN, b"187. `MET-031`", ITEM_187),
    ],
    ids=["row-345", "row-346", "item-187"],
)
def test_index_line_stands_once(path, start, text):
    """TEXT-313 section 2: the README's two rows and the plan's item 187."""
    lines = after_bytes(path).split(b"\n")
    # TEXT-313 section 2
    assert [line for line in lines if line.startswith(start)] == [text]


@pytest.mark.parametrize("path", [OWN_PLAN, README], ids=["own-plan", "readme"])
def test_current_section_names_the_packet(path):
    """TEXT-313 section 2: the current section of plan 00 and of the README is this packet's."""
    lines = after_bytes(path).split(b"\n")
    held = [line for line in lines if line.startswith(b"## Current source preparation") and line.endswith(b"MET-031")]
    # operator-stated
    assert len(held) == 1


def test_current_checkpoint_names_the_packet():
    """TEXT-313 section 2: the master plan's current checkpoint is this packet's source preparation."""
    lines = after_bytes(MASTER_PLAN).split(b"\n")
    first = next(line for line in lines if line.startswith(b"## Current checkpoint"))
    # operator-stated
    assert b"MET-031 source preparation" in first


def test_own_plan_item_passes():
    """TEXT-313 section 2: this repository's plan holds item 187."""
    head.check_own_plan_item(head._verified(head.OWN_PLAN_PATH))


@pytest.mark.parametrize("case", ["twice", "without"])
def test_own_plan_item_twice_or_missing_is_refused(case):
    """TEXT-313 section 2: this repository's plan holds item 187 once."""
    lines = head._verified(head.OWN_PLAN_PATH).split(b"\n")
    place = lines.index(ITEM_187)
    if case == "twice":
        lines.insert(place, ITEM_187)
    else:
        lines.pop(place)
    refused(OWN_ITEM_MESSAGE, lambda: head.check_own_plan_item(b"\n".join(lines)))


def registry():
    return json.loads(head._verified(head.REGISTRY_PATH))


def check_changed_registry(value):
    briefs = {head.PACKET_BRIEF: head._verified(head.PACKET_BRIEF)}
    head.check_registry(json.dumps(value).encode("utf-8"), briefs)


def test_registry_passes_with_its_rows():
    """CONTRACT_313 section 4a: the registry with the rider of MET-031."""
    head.validate_registry()
    # CONTRACT_313 section 4a (59 -> 60 rows)
    assert len(registry()["briefs"]) == 60


def test_second_rider_is_refused():
    """CONTRACT_313 section 4a: the step adds one rider."""
    value = registry()
    value["briefs"].append(copy.deepcopy(value["briefs"][-1]))
    refused(REGISTRY_MESSAGE, lambda: check_changed_registry(value))


@pytest.mark.parametrize("version", [True, 1.0], ids=["true", "float"])
def test_rider_version_of_another_type_is_refused(version):
    """ERRATUM E2: the rider's version is an integer by type, not only by value."""
    value = registry()
    # ERRATUM E2 (the integer 1 is meant)
    assert value["briefs"][-1]["version"] == 1
    value["briefs"][-1]["version"] = version
    refused(REGISTRY_MESSAGE, lambda: check_changed_registry(value))


def test_base_files_pass():
    """CONTRACT_313 section 4c (E2): the base files keep their base bytes."""
    head.validate_base_files()


@pytest.mark.parametrize("case", ["changed-byte", "named-as-changed"])
def test_changed_base_file_is_refused(case):
    """CONTRACT_313 section 4c (E2): this step changes no base file."""
    authority = head.authority()
    files = {path: head._verified(path) for path in head.BASE_FILES}
    changed = dict(authority["changedFiles"])
    first = sorted(files)[0]
    if case == "changed-byte":
        files[first] = files[first] + b"\n"
        message = BASE_BYTES_MESSAGE
    else:
        changed[first] = copy.deepcopy(changed[README])
        message = BASE_CHANGED_MESSAGE
    refused(message, lambda: head.check_base_files(files, changed, authority["newFiles"]))


def test_hunk_record_passes_with_its_context():
    """CONTRACT_313 section 4c (V6) and ERRATUM E2: the record's steps and count pairs at K = 1."""
    head.validate_hunk_record()
    context = hunk_record()["hunkClassContext"]
    # operator-stated
    assert context["steps"] == [1, 2]
    # ERRATUM E2
    assert [type(step) for step in context["steps"]] == [int, int]
    # operator-stated
    assert context["countPairs"] == []


@pytest.mark.parametrize(
    "steps",
    [[2, 3], [True, 2], [1.0, 2], [1, 2.0]],
    ids=["other-steps", "first-true", "first-float", "second-float"],
)
def test_hunk_record_with_other_steps_is_refused(steps):
    """CONTRACT_313 section 4c (V6) and ERRATUM E2: other steps, or equal numbers of another type, are refused."""
    record = hunk_record()
    context = copy.deepcopy(record["hunkClassContext"])
    record["hunkClassContext"]["steps"] = list(steps)
    raw = json.dumps(record).encode("utf-8")
    changed = head.authority()["changedFiles"]
    refused(
        CONTEXT_MESSAGE,
        lambda: head.check_hunk_record(raw, changed, {}, None, context, head.HUNK_RULE_SHA256),
    )


def test_the_step_passes():
    """CONTRACT_313 section 4c: every era check of the head holds on the current catalog."""
    head.validate_met_031(dict(current_catalog()))
