"""D5a non-author oracle tests for MET-028, slot 310: the signature bundle v03 publishing step (K = 2).

Owner decision D5a: a contract packet carries tests written outside the candidate, by someone who is not
its builder. This file was written from three texts only; every expected value below cites one of them,
or the operator's stated facts about the head's interface, on its assert line or the line directly above:

- ``CONTRACT_310 section <n>``: CONTRACT_310 r7 with erratum E1 folded in;
- ``SCOPE-310``: SCOPE-310 r0;
- ``MET-028 YAML``: the packet's YAML at the candidate, as exported (masked);
- ``operator-stated``: the head's names, signatures and refusal messages as the operator stated them.

Parts: 1, the products (sections 3a, 3b, 3c and 3e); 2, the head, the chain and the authority (sections 1,
4a, 4b and 4e); 3, the closer, the pairs and the ownership counts (sections 4c and 4g); 4, R13 and the
records (sections 4d and 4f); 5, the YAML, the docs, the rider and the mechanics (sections 5 and 4h).

C18, the era-read rule: every repository file is read only through the head's era readers
(``head._verified``, ``head.reviewed_bytes``, ``head._bound_read``); the one listing is
``current_catalog_names()``, which lists names and reads no bytes. The head is the one repository module
loaded; every other repository file reaches the head as bytes only. The files read at run time, and the
head's constants, are fixtures: a constant or a value is the subject of an assert, never its source.
A path taken from a record's content is checked against the closed-token form before it is read; a hit
is skipped and counted, never named. No digest of the head, the authority, a record, a product, a plan,
a base file or the registry is pinned, and no catalog size.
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

_HEAD_SPEC = importlib.util.spec_from_file_location(
    "met_028_non_author_head", ROOT / "scripts" / "validate_met_028.py"
)
head = importlib.util.module_from_spec(_HEAD_SPEC)
_HEAD_SPEC.loader.exec_module(head)

# The closed-token form, built from parts: the token between separators or ends, in any case.
_CLOSED_FORM = re.compile("(?:^|[-_./])" + "w" + "0" + "[34]" + "(?=$|[-_./])", re.IGNORECASE)
_SKIPPED_CLOSED = []

# CONTRACT_310 section 1: the two products, in install order
PRODUCTS = ("OP-002A", "DIST-005B")

# CONTRACT_310 section 4c: the validator's overlap form
_OVERLAP_FORM = re.compile(r"unordered same-repository packets (\S+) and (\S+) overlap at '(.+)' and '(.+)'")

# operator-stated: V6's context message
_V6_CONTEXT_MESSAGE = "MET-028 V6 the hunk-class record's context is this step's names"


def current_catalog_names():
    """The current catalog's names: the sorted stems of the YAML names in task-packets/ (names only)."""
    return sorted(path.stem for path in (head.ROOT / "task-packets").glob("*.yaml"))


def _open_path(path):
    """True when a path taken from a record's content may be read; a closed-token hit is counted, never named."""
    if _CLOSED_FORM.search(path):
        _SKIPPED_CLOSED.append(1)
        return False
    return True


def _verified_yaml(path):
    return head.safe_load(head._verified(path))


def _flip(raw):
    """The same bytes with the first byte changed."""
    return bytes([raw[0] ^ 0x01]) + raw[1:]


def _refuses(message):
    return pytest.raises(ValueError, match=re.escape(message))


def _joined(command):
    return " ".join(str(part) for part in command)


def _names_op_pair_only(node):
    text = json.dumps(node)
    return "OP-007" in text and "DIST-005" not in text


def _drop_op_pair(node):
    """The pair record with every member that names the OP-002A and OP-007 pair alone dropped."""
    if isinstance(node, list):
        return [_drop_op_pair(item) for item in node if not _names_op_pair_only(item)]
    if isinstance(node, dict):
        return {
            key: _drop_op_pair(value)
            for key, value in node.items()
            if not _names_op_pair_only({key: value})
        }
    return node


def _rider_lists(node):
    """Each list (outermost first) holding an element that names the MET-028/packet rider, with those indexes."""
    found = []
    if isinstance(node, list):
        hits = [index for index, item in enumerate(node) if "MET-028/packet" in json.dumps(item)]
        if hits:
            found.append((node, hits))
        for item in node:
            found.extend(_rider_lists(item))
    elif isinstance(node, dict):
        for value in node.values():
            found.extend(_rider_lists(value))
    return found


def _diagnostics(messages):
    # CONTRACT_310 section 4b (the base's ownership count is 139); synthetic diagnostics naming no product
    base = [f"synthetic base diagnostic {index:03d}" for index in range(139)]
    return base + list(messages)


@pytest.fixture(scope="module")
def catalog_raw():
    return {name: head.reviewed_bytes(f"task-packets/{name}.yaml") for name in current_catalog_names()}


@pytest.fixture(scope="module")
def catalog(catalog_raw):
    return {name: head.safe_load(raw) for name, raw in catalog_raw.items()}


@pytest.fixture
def auth():
    return copy.deepcopy(head.authority())


# ---------------------------------------------------------------------------------------------------------
# Part 1: the products (CONTRACT_310 sections 3a, 3b, 3c and 3e)
# ---------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name, repository, branch, predecessors, allowed_count, command_count",
    [
        # CONTRACT_310 section 3a
        ("OP-002A", "mas-harness-operator", "codex/op-002a-signature-bundle-v03", ["OP-002"], 8, 10),
        # CONTRACT_310 section 3b
        ("DIST-005B", "mas-harness-distribution", "codex/dist-005b-revocation-reach", ["DIST-TRANSPORT-002A"], 23, 23),
    ],
    ids=list(PRODUCTS),
)
def test_part1_product_yaml_facts(name, repository, branch, predecessors, allowed_count, command_count):
    """CONTRACT_310 sections 3a and 3b: id, repository, branch, predecessors, counts, prefetch, warm source, reuse."""
    packet = _verified_yaml(f"task-packets/{name}.yaml")
    # CONTRACT_310 section 1 (the products' ids)
    assert packet["id"] == name
    # CONTRACT_310 sections 3a and 3b (repository)
    assert packet["repository"] == repository
    # CONTRACT_310 sections 3a and 3b (branch)
    assert packet["branch"] == branch
    # CONTRACT_310 sections 3a and 3b (predecessors)
    assert packet["predecessors"] == predecessors
    # CONTRACT_310 sections 3a and 3b (allowedPaths 8 and 23)
    assert len(packet["allowedPaths"]) == allowed_count
    # CONTRACT_310 sections 3a and 3b (commands 10 and 23)
    assert len(packet["offlineAcceptanceCommands"]) == command_count
    # CONTRACT_310 sections 3a and 3b (prefetch empty)
    assert packet["prefetchCommands"] == []
    # CONTRACT_310 sections 3a and 3b (warm source access prohibited)
    assert str(packet["warmSourceAccess"]).upper().startswith("PROHIBITED")
    # CONTRACT_310 sections 3a and 3b (no source reuse)
    assert packet.get("sourceReuse", []) == []


def test_part1_op002a_text_paths_and_commands():
    """CONTRACT_310 section 3a: OP-002A r6's form, its allowed paths, its ten commands, contracts[0] and evidence."""
    raw = head._verified("task-packets/OP-002A.yaml")
    text = raw.decode("utf-8")
    final_line_end = raw.endswith(b"\n") and b"\r" not in raw
    # CONTRACT_310 section 3a (LF, a final line end)
    assert final_line_end
    # CONTRACT_310 section 3a (37 lines)
    assert len(text.splitlines()) == 37
    comment_lines = sum(1 for line in text.splitlines() if line.lstrip().startswith("#"))
    # CONTRACT_310 section 3a (no comment line)
    assert comment_lines == 0
    packet = head.safe_load(raw)
    paths = packet["allowedPaths"]
    # CONTRACT_310 section 3a (r5's 9 are unique; r6 keeps 8 of them)
    assert len(set(paths)) == len(paths)
    # CONTRACT_310 section 3a (r5's 8th path is dropped)
    assert "task-packets/OP-002A.yaml" not in paths
    # CONTRACT_310 section 3a (the path added last at r5; the other 8 keep r5's order)
    assert paths[-1] == "ci/targets/op-002.json"
    commands = packet["offlineAcceptanceCommands"]
    inherited = _verified_yaml("task-packets/OP-002.yaml")["offlineAcceptanceCommands"]
    # CONTRACT_310 section 3a (OP-002's four)
    assert len(inherited) == 4
    # CONTRACT_310 section 3a (then OP-002's four, unchanged and consecutive)
    assert commands[2:6] == inherited
    # CONTRACT_310 section 3a (the network canary and go vet first)
    assert "go vet ./..." in _joined(commands[1])
    for command, target in zip(commands[2:5], ("preflight-fixtures", "bundle-verifier-test", "security")):
        # CONTRACT_310 section 3a (three ci/run_make_target.py targets, in this order)
        assert "ci/run_make_target.py" in _joined(command) and target in _joined(command)
    # CONTRACT_310 section 3a (then make zero-bill)
    assert "make zero-bill" in _joined(commands[5])
    for command in commands[6:8]:
        # CONTRACT_310 section 3a (the two cargo builds)
        assert "cargo" in _joined(command) and "build" in _joined(command)
    # CONTRACT_310 section 3a (cargo test)
    assert "cargo" in _joined(commands[8]) and "test" in _joined(commands[8])
    # CONTRACT_310 section 3a (gate.py)
    assert "gate.py" in _joined(commands[9])
    first = packet["contracts"][0]
    for prefix in ("126c3a46", "f5f30111"):
        named = re.findall(r"(?<![0-9a-f])" + prefix + r"[0-9a-f]{32}(?![0-9a-f])", first)
        # CONTRACT_310 section 3a (R10 main and the base's tree in full, l.10, each once)
        assert len(named) == 1, prefix
    # CONTRACT_310 section 3a (contracts[0] now also names the blob 99fd7c7a)
    assert "99fd7c7a" in first
    # CONTRACT_310 section 3a (expectedEvidence[0], l.32)
    assert "2 M and 5 A" in packet["expectedEvidence"][0]


def test_part1_dist005b_published_form():
    """CONTRACT_310 sections 3b and 3c: DIST-005B r10 without its comment lines, and what the comments held."""
    raw = head._verified("task-packets/DIST-005B.yaml")
    text = raw.decode("utf-8")
    # CONTRACT_310 section 3b (37 lines)
    assert len(text.splitlines()) == 37
    comment_lines = sum(1 for line in text.splitlines() if line.lstrip().startswith("#"))
    # CONTRACT_310 section 3b (published without its comment lines)
    assert comment_lines == 0
    packet = head.safe_load(raw)
    contracts = packet["contracts"]
    named = re.findall(r"(?<![0-9a-f])33923b92[0-9a-f]{32}(?![0-9a-f])", "\n".join(contracts))
    # CONTRACT_310 section 3b (its contracts name 33923b92 in full)
    assert len(named) >= 1
    # CONTRACT_310 section 3b (contracts[6], the one-link rule)
    assert "st_nlink == 1" in contracts[6] and "SIGNATURE_INPUT_INVALID" in contracts[6]
    # CONTRACT_310 section 3b (deliverables[3] adds case F28)
    assert "F28" in packet["deliverables"][3]
    # CONTRACT_310 section 3b (expectedEvidence[2] counts twenty-eight bundle format cases)
    assert "twenty-eight" in packet["expectedEvidence"][2]
    # CONTRACT_310 section 3c (the published contracts[7] keeps the open point)
    assert "Who signs the revocation manifest: NOT RECORDED" in contracts[7]
    hold_kept = "holds it as a point to define before the first signing" in text
    # CONTRACT_310 section 3c (the hub's hold lived only in the comment lines)
    assert not hold_kept
    tier_kept = "ORC-R11-005B-R3-RULED" in text
    # CONTRACT_310 sections 1 and 3c (the tier lived only in the comment lines)
    assert not tier_kept


@pytest.mark.parametrize(
    "name, predecessor",
    [
        # CONTRACT_310 section 3a (its keys are OP-002's, in OP-002's order)
        ("OP-002A", "OP-002"),
        # CONTRACT_310 section 3b (its keys are DIST-TRANSPORT-002A's, in order)
        ("DIST-005B", "DIST-TRANSPORT-002A"),
    ],
    ids=list(PRODUCTS),
)
def test_part1_key_order_kept(name, predecessor):
    """CONTRACT_310 sections 3a and 3b: each product's keys are its predecessor's, in its order."""
    keys = list(_verified_yaml(f"task-packets/{name}.yaml"))
    base_keys = list(_verified_yaml(f"task-packets/{predecessor}.yaml"))
    # CONTRACT_310 sections 3a and 3b (the predecessor's keys, in order)
    assert keys == base_keys


def test_part1_existing_packet_yamls_keep_their_bytes(catalog_raw, auth):
    """CONTRACT_310 section 3e: no byte of any existing packet YAML moves (each at its baselinePackets digest)."""
    base = auth["baselinePackets"]
    missing = sum(1 for name in base if name not in catalog_raw)
    moved = sum(
        1
        for name in base
        if name in catalog_raw and hashlib.sha256(catalog_raw[name]).hexdigest() != base[name]
    )
    # CONTRACT_310 section 3e (no existing packet YAML is lost)
    assert missing == 0
    # CONTRACT_310 section 3e (no byte of any existing packet YAML)
    assert moved == 0


@pytest.mark.parametrize(
    "name, predecessor",
    [
        # CONTRACT_310 section 3a
        ("OP-002A", "OP-002"),
        # CONTRACT_310 section 3b
        ("DIST-005B", "DIST-TRANSPORT-002A"),
    ],
    ids=list(PRODUCTS),
)
def test_part1_p1_p2_pass_and_refuse(name, predecessor):
    """CONTRACT_310 sections 3a, 3b and 4b (P1, P2): bytes, facts and key order hold; one mutation each refuses."""
    # CONTRACT_310 sections 3a and 3b (P1 and P2 hold on the live inputs)
    head.validate_products()
    raw = head._verified(f"task-packets/{name}.yaml")
    packet = head.safe_load(raw)
    base_packet = _verified_yaml(f"task-packets/{predecessor}.yaml")
    # CONTRACT_310 sections 3a and 3b (the product at its bytes, facts and key order)
    head.check_product_bytes(name, raw)
    head.check_product_facts(name, copy.deepcopy(packet))
    head.check_key_order(copy.deepcopy(packet), base_packet)
    # operator-stated (P1's message for a changed byte)
    with _refuses(f"the product's bytes equal its pinned digest: {name}"):
        head.check_product_bytes(name, _flip(raw))
    moved = copy.deepcopy(packet)
    moved["branch"] = packet["branch"] + "-moved"
    # operator-stated (P1's message for a changed fact)
    with _refuses(f"the product's facts are the frozen ones: {name}"):
        head.check_product_facts(name, moved)
    reordered = dict(reversed(list(copy.deepcopy(packet).items())))
    # operator-stated (P2's message)
    with _refuses("a product keeps its predecessor's key order"):
        head.check_key_order(reordered, base_packet)


# ---------------------------------------------------------------------------------------------------------
# Part 2: the head, the chain and the authority (CONTRACT_310 sections 1, 4a, 4b and 4e)
# ---------------------------------------------------------------------------------------------------------


def test_part2_authority_members(auth):
    """CONTRACT_310 sections 1, 4b and 4e: the authority's members, packet, base, products and comparators."""
    keys = list(auth)
    # operator-stated (the authority's members, exactly)
    assert set(keys) == {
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
    # CONTRACT_310 section 4e (the closed key set ends with productPackets and productComparators)
    assert keys[-2:] == ["productPackets", "productComparators"]
    # CONTRACT_310 section 1 (the head MET-028)
    assert auth["authorityPacket"] == "MET-028"
    # MET-028 YAML (contracts[0], the accepted base)
    assert auth["acceptedBase"] == "a0941840ab0b96d1e668c9413faee6e63717f568"
    # CONTRACT_310 sections 1 and 4e (the base's 338)
    assert len(auth["baselinePackets"]) == 338
    outside = sum(1 for name in ("MET-028", "OP-002A", "DIST-005B") if name in auth["baselinePackets"])
    # CONTRACT_310 section 1 (C = 338 + 1 + 2: the head and its products are not base packets)
    assert outside == 0
    # CONTRACT_310 sections 1 and 4e (the two products, in install order)
    assert list(auth["productPackets"]) == ["OP-002A", "DIST-005B"]
    # CONTRACT_310 section 4b (P7: productComparators in PRODUCT_PACKETS order)
    assert list(auth["productComparators"]) == ["OP-002A", "DIST-005B"]
    # CONTRACT_310 section 1 (the head's id)
    assert head.NEW_PACKET == "MET-028"
    # CONTRACT_310 section 1 (the products in install order)
    assert tuple(head.PRODUCT_PACKETS) == ("OP-002A", "DIST-005B")


def test_part2_changed_and_new_files_hold_section_4s_paths(auth):
    """CONTRACT_310 sections 4a, 4c, 4d, 4e and 4h: what changedFiles and newFiles hold among their keys at c2."""
    changed = auth["changedFiles"]
    new = auth["newFiles"]
    for path in (
        "scripts/validate_met_027.py",
        "scripts/validate_conformance_reference_measurement.py",
        "tests/test_chain_compaction.py",
    ):
        held = path in changed
        # CONTRACT_310 sections 4a (the bridge; the chain file's reverse hunks) and 4d (the scoped item's test)
        assert held, path
    for path in (
        "tests/test_conformance_consumer_closure.py",
        "tests/test_conformance_performance_followup.py",
        "tests/test_conformance_reference_measurement.py",
        "tests/test_conformance_successor_checkpoint.py",
        "tests/test_met_verify_006.py",
    ):
        held = path in changed
        # CONTRACT_310 section 4h (F-B3-1: the five reader test files move)
        assert held, path
    for path in (
        "architecture/signature-bundle-v03-pairs.json",
        "architecture/signature-bundle-v03-decisions.md",
        "architecture/chain-inheritance/base-tie.json",
    ):
        held = path in new
        # CONTRACT_310 sections 4c (the pair list, the decisions record) and 4d (a fifth file)
        assert held, path
    malformed = sum(
        1
        for value in changed.values()
        if not {"beforeSha256", "afterSha256", "reverseHunks"} <= set(value)
    )
    # CONTRACT_310 section 4e (changedFiles with before and after digests and reverse hunks)
    assert malformed == 0


def test_part2_historical_catalog_peels_to_the_era(catalog, auth):
    """CONTRACT_310 sections 1 and 4e: the current catalog peels to baselinePackets; less one id refuses."""
    era = head.historical_catalog(dict(catalog))
    same = set(era) == set(auth["baselinePackets"])
    # CONTRACT_310 section 4e (the era catalog is the authority's baselinePackets, the 338)
    assert same
    dropped = dict(catalog)
    del dropped[sorted(auth["baselinePackets"])[0]]
    # operator-stated (historical_catalog's message for a lost id)
    with _refuses("unexpected packet addition or loss"):
        head.historical_catalog(dropped)


def test_part2_v1_packet_files():
    """CONTRACT_310 section 4b (V1): the four packet files by digest; a changed byte and a missing file refuse."""
    # operator-stated (PACKET_FILES: the two plans and the two products) and CONTRACT_310 section 5 (their paths)
    assert set(head.PACKET_FILES) == {
        "docs/repositories/10-mas-harness-operator.md",
        "docs/repositories/11-mas-harness-distribution.md",
        "task-packets/OP-002A.yaml",
        "task-packets/DIST-005B.yaml",
    }
    files = {path: head._verified(path) for path in head.PACKET_FILES}
    # CONTRACT_310 section 4b (V1 holds on the live bytes)
    head.check_packet_files(dict(files))
    flipped = dict(files)
    flipped["task-packets/OP-002A.yaml"] = _flip(files["task-packets/OP-002A.yaml"])
    # operator-stated (V1's message for a changed byte)
    with _refuses("MET-028 V1 a packet file's bytes equal its pinned digest: task-packets/OP-002A.yaml"):
        head.check_packet_files(flipped)
    missing = dict(files)
    del missing["docs/repositories/11-mas-harness-distribution.md"]
    # operator-stated (V1's message for a missing file)
    with _refuses("MET-028 V1 the packet files are exactly the four"):
        head.check_packet_files(missing)


def test_part2_p3_meta_packet_names_both_products():
    """CONTRACT_310 sections 4b (P3) and 5: the meta packet's allowedPaths names both products; one dropped refuses."""
    packet = head.safe_load(head.reviewed_bytes("task-packets/MET-028.yaml"))
    # CONTRACT_310 section 5 (allowedPaths holds both products)
    head.check_own_paths(copy.deepcopy(packet))
    dropped = copy.deepcopy(packet)
    dropped["allowedPaths"] = [path for path in packet["allowedPaths"] if path != "task-packets/OP-002A.yaml"]
    # operator-stated (P3's message for the meta packet)
    with _refuses("the meta packet's allowedPaths names both products"):
        head.check_own_paths(dropped)


@pytest.mark.parametrize(
    "path, slug",
    [
        # CONTRACT_310 section 5 (10-mas-harness-operator.md item 8)
        ("docs/repositories/10-mas-harness-operator.md", "OP-002A-signature-bundle-v03"),
        # CONTRACT_310 section 5 (11-mas-harness-distribution.md item 13)
        ("docs/repositories/11-mas-harness-distribution.md", "DIST-005B-revocation-reach"),
    ],
    ids=["operator-plan", "distribution-plan"],
)
def test_part2_p3_plan_insert_removed(path, slug):
    """CONTRACT_310 sections 4b (P3) and 5: each plan is its base plus its one item; the item removed refuses."""
    raw = head._verified(path)
    text = raw.decode("utf-8")
    # CONTRACT_310 section 5 (the new item puts only its own id in backticks, once)
    assert text.count(f"`{slug}`") == 1
    inserts = head.plan_inserts(path, raw)
    # CONTRACT_310 section 4b (P3 holds on the live plan)
    head.check_plan(path, raw, inserts)
    removed = "".join(line for line in text.splitlines(keepends=True) if slug not in line)
    # operator-stated (P3's message for a plan without its insert)
    with _refuses(f"the plan differs from the base by exactly its yes'd texts: {path}"):
        head.check_plan(path, removed.encode("utf-8"), inserts)


def test_part2_p3_own_plan_item_twice():
    """CONTRACT_310 sections 4b (P3) and 5: 00-harness-engineering.md holds MET-028's item once; twice refuses."""
    # CONTRACT_310 sections 4b and 5 (00-harness-engineering.md carries MET-028's item)
    assert head.OWN_PLAN_PATH == "docs/repositories/00-harness-engineering.md"
    raw = head._verified(head.OWN_PLAN_PATH)
    text = raw.decode("utf-8")
    item_named = "`MET-028`" in text
    # CONTRACT_310 section 5 (item 184 `MET-028`)
    assert item_named
    # CONTRACT_310 section 4b (P3 holds on the live plan)
    head.check_own_plan_item(raw)
    doubled = "".join(
        line + line if "`MET-028`" in line else line for line in text.splitlines(keepends=True)
    )
    # operator-stated (P3's message for the own plan item)
    with _refuses("this repository's plan holds the MET-028 item once, naming both products"):
        head.check_own_plan_item(doubled.encode("utf-8"))


def test_part2_p6_second_yaml_on_a_product_branch(catalog, auth):
    """CONTRACT_310 section 4b (P6): one added YAML per repository and per product branch; a second refuses."""
    # CONTRACT_310 section 4b (P6 holds on the current catalog)
    head.check_one_per_repository(dict(catalog))
    head.check_branch_unique(dict(catalog))
    other = sorted(auth["baselinePackets"])[0]
    clone = copy.deepcopy(catalog[other])
    clone["branch"] = catalog["OP-002A"]["branch"]
    second = dict(catalog)
    second[other] = clone
    # operator-stated (P6's branch message)
    with _refuses("exactly one YAML carries each product's branch"):
        head.check_branch_unique(second)


# ---------------------------------------------------------------------------------------------------------
# Part 3: the closer, the pairs and the ownership counts (CONTRACT_310 sections 4c and 4g)
# ---------------------------------------------------------------------------------------------------------


def test_part3_pair_record_and_messages():
    """CONTRACT_310 sections 4c and 4g: the 12 messages, the four packets, the two strings' 11 and 1; a pair dropped refuses."""
    # CONTRACT_310 section 4c (the pair list's ruled name)
    assert head.PAIRS_PATH == "architecture/signature-bundle-v03-pairs.json"
    messages = tuple(head.pair_messages())
    # CONTRACT_310 sections 4c and 4g (the 12 messages; no thirteenth)
    assert len(messages) == 12
    # CONTRACT_310 section 4c (each once)
    assert len(set(messages)) == 12
    matches = [_OVERLAP_FORM.fullmatch(message) for message in messages]
    # CONTRACT_310 section 4c (the validator's form)
    assert all(matches)
    pairs = {frozenset(match.group(1, 2)) for match in matches}
    # CONTRACT_310 section 4c (2 pairs of the four listed packets)
    assert pairs == {frozenset(("OP-002A", "OP-007")), frozenset(("DIST-005", "DIST-005B"))}
    # CONTRACT_310 sections 4b and 4c (DIST-005 and DIST-005B covers 11)
    assert sum("DIST-005 and DIST-005B" in message for message in messages) == 11
    # CONTRACT_310 sections 4b and 4c (OP-002A and OP-007 covers 1)
    assert sum("OP-002A and OP-007" in message for message in messages) == 1
    operator_message = next(message for message in messages if "OP-007" in message)
    # CONTRACT_310 section 4c (at deploy/helm/bundle-verifier/templates/resources.yaml and deploy/helm/)
    assert "'deploy/helm/bundle-verifier/templates/resources.yaml'" in operator_message
    # CONTRACT_310 section 4c (and deploy/helm/)
    assert "'deploy/helm/'" in operator_message
    record = json.loads(head._verified(head.PAIRS_PATH))
    # CONTRACT_310 section 4b (P5: the pair list at its pin)
    head.check_pairs(copy.deepcopy(record))
    dropped = _drop_op_pair(record)
    differs = dropped != record
    # CONTRACT_310 section 4c (two pairs: the case drops the OP-002A and OP-007 pair)
    assert differs
    # operator-stated (P5's pair-list message)
    with _refuses("the pair list keys 12 exact messages by the four listed packets"):
        head.check_pairs(dropped)


def test_part3_ownership_count_on_plain_data():
    """CONTRACT_310 sections 4b, 4c and 4g: the base's 139 plus exactly the 12 is 151; one fewer refuses."""
    messages = tuple(head.pair_messages())
    diagnostics = _diagnostics(messages)
    # CONTRACT_310 sections 4b and 4h (151 = 139 + the 12)
    assert len(diagnostics) == 151
    # CONTRACT_310 sections 4b and 4g (the base's diagnostics plus exactly the 12, none other naming a product)
    head.check_ownership(list(diagnostics), messages)
    # operator-stated (P5's ownership message; one changed count, 150)
    with _refuses("the products add exactly the 12 listed ownership diagnostics: 151, none other naming them"):
        head.check_ownership(list(diagnostics[1:]), messages)


def test_part3_pair_coverage_on_plain_data():
    """CONTRACT_310 sections 4b and 4c: the two allowed-list strings cover exactly 11 and 1; a twelfth refuses."""
    messages = tuple(head.pair_messages())
    diagnostics = _diagnostics(messages)
    # CONTRACT_310 section 4b (the two strings cover exactly their messages)
    head.check_pair_coverage(list(diagnostics), messages)
    extra = list(diagnostics) + [
        "unordered same-repository packets DIST-005 and DIST-005B overlap at 'synthetic/a' and 'synthetic/b'"
    ]
    # operator-stated (P5's coverage message; one changed count, 12 under DIST-005 and DIST-005B)
    with _refuses("the two allowed-list strings cover exactly the 11 and 1 listed messages"):
        head.check_pair_coverage(extra, messages)


def test_part3_dispatch_on_plain_data():
    """CONTRACT_310 section 4b (P5) and MET-028 YAML: the dispatch chain closes every diagnostic; one left refuses."""
    messages = tuple(head.pair_messages())
    # MET-028 YAML (expectedEvidence: the dispatch chain reports 0)
    head.check_dispatch([])
    # operator-stated (P5's dispatch message; one changed count, 1)
    with _refuses("the dispatch chain closes every ownership diagnostic"):
        head.check_dispatch([messages[0]])


def test_part3_closer_position():
    """CONTRACT_310 sections 4b (P5) and 4c: the closer is validate_dispatch_ownership's outermost call; removed refuses."""
    # CONTRACT_310 section 4c (the closer's import and wrap are in the chain file)
    assert head.CHAIN_PATH == "scripts/validate_conformance_reference_measurement.py"
    raw = head._verified(head.CHAIN_PATH)
    closer_named = b"close_signature_bundle_v03_overlaps" in raw
    # CONTRACT_310 section 4c (the closer's ruled name)
    assert closer_named
    inner_named = b"close_superseded_successor_overlaps" in raw
    # CONTRACT_310 section 4b (the new closer wraps close_superseded_successor_overlaps)
    assert inner_named
    # CONTRACT_310 section 4b (P5 holds on the chain file's bytes)
    head.check_closer_position(raw)
    removed = raw.replace(b"close_signature_bundle_v03_overlaps", b"close_signature_bundle_v03_removed")
    # operator-stated (P5's closer-position message)
    with _refuses("close_signature_bundle_v03_overlaps is the outermost closer of validate_dispatch_ownership"):
        head.check_closer_position(removed)


def test_part3_closer_on_plain_data(catalog):
    """CONTRACT_310 section 4c: the closer removes exactly the 12 messages, each present once; one twice refuses."""
    messages = list(head.pair_messages())
    errors = ["synthetic diagnostic before"] + messages + ["synthetic diagnostic after"]
    closed = list(head.close_signature_bundle_v03_overlaps(dict(catalog), list(errors)))
    # CONTRACT_310 section 4c (removes exactly the 12 messages)
    assert closed == ["synthetic diagnostic before", "synthetic diagnostic after"]
    twice = messages + [messages[0]]
    refused = list(head.close_signature_bundle_v03_overlaps(dict(catalog), list(twice)))
    # CONTRACT_310 section 4c (each only when present once; on any failure a refusal) and operator-stated (its line)
    assert refused == twice + ["missing or changed closed signature-bundle-v03 dispatch"]


# ---------------------------------------------------------------------------------------------------------
# Part 4: R13 and the records (CONTRACT_310 sections 4d and 4f)
# ---------------------------------------------------------------------------------------------------------


def test_part4_product_comparators_as_4d_states(auth):
    """CONTRACT_310 section 4d: OP-002A's comparator is OP-002 (pin caeea13c); DIST-005B's is DIST-TRANSPORT-002A."""
    value = auth["productComparators"]
    # CONTRACT_310 section 4d (OP-002A's comparator is its one named predecessor, OP-002)
    assert value["OP-002A"]["packet"] == "OP-002"
    # CONTRACT_310 section 4d (pin caeea13c)
    assert str(value["OP-002A"]["sha256"]).startswith("caeea13c")
    # CONTRACT_310 section 4d (DIST-005B's comparator under the unchanged rule)
    assert value["DIST-005B"]["packet"] == "DIST-TRANSPORT-002A"


@pytest.mark.parametrize(
    "name, comparator_name",
    [
        # CONTRACT_310 section 4d (OP-002A passes with OP-002)
        ("OP-002A", "OP-002"),
        # CONTRACT_310 section 4d (DIST-005B passes with DIST-TRANSPORT-002A)
        ("DIST-005B", "DIST-TRANSPORT-002A"),
    ],
    ids=list(PRODUCTS),
)
def test_part4_inheritance_pass_and_dropped_command(name, comparator_name):
    """CONTRACT_310 section 4d: each product keeps its comparator's commands in order; one dropped refuses."""
    packet = _verified_yaml(f"task-packets/{name}.yaml")
    comparator = _verified_yaml(f"task-packets/{comparator_name}.yaml")
    # CONTRACT_310 section 4d (both products pass R13)
    head.check_inheritance(name, copy.deepcopy(packet), comparator)
    kept = comparator["offlineAcceptanceCommands"]
    commands = list(packet["offlineAcceptanceCommands"])
    del commands[next(index for index, command in enumerate(commands) if command in kept)]
    dropped = copy.deepcopy(packet)
    dropped["offlineAcceptanceCommands"] = commands
    # operator-stated (P7's inheritance message)
    with _refuses(f"the product keeps every command of its comparator in order: {name}"):
        head.check_inheritance(name, dropped, comparator)


def test_part4_prefetch_list():
    """CONTRACT_310 section 4f: OP-002A's prefetch list stays empty; OP-002 has make prefetch."""
    # CONTRACT_310 section 4f (r6 keeps prefetchCommands empty)
    assert _verified_yaml("task-packets/OP-002A.yaml")["prefetchCommands"] == []
    # CONTRACT_310 section 4f (OP-002 has ["make","prefetch"])
    assert _verified_yaml("task-packets/OP-002.yaml")["prefetchCommands"] == [["make", "prefetch"]]


def test_part4_p8_overlap_partners():
    """CONTRACT_310 section 4b (P8): OP-007 and DIST-005 at their published bytes; one changed byte refuses."""
    raws = {
        "OP-007": head._verified("task-packets/OP-007.yaml"),
        "DIST-005": head._verified("task-packets/DIST-005.yaml"),
    }
    rule_raw = head._verified(head.V2_RULE_PATH)
    # CONTRACT_310 section 4b (P8 holds on the live bytes)
    head.check_superseded(dict(raws), rule_raw)
    flipped = dict(raws)
    flipped["OP-007"] = _flip(raws["OP-007"])
    # operator-stated (P8's overlap-partner message)
    with _refuses("OP-007 and DIST-005 stay at their published bytes and R6 stays listed"):
        head.check_superseded(flipped, rule_raw)


def test_part4_p8_decisions_and_chain_inheritance_records():
    """CONTRACT_310 sections 4c and 4d: 310's decisions record and the chain-inheritance records; one byte refuses."""
    # CONTRACT_310 section 4c (the decisions record's ruled name)
    assert head.DECISIONS_PATH == "architecture/signature-bundle-v03-decisions.md"
    raw = head._verified(head.DECISIONS_PATH)
    records = {path: head._verified(path) for path in head.V3_RECORDS}
    # CONTRACT_310 section 4d (the chain-inheritance records stay at their pins)
    head.check_decisions(raw, dict(records))
    target = sorted(records)[0]
    flipped = dict(records)
    flipped[target] = _flip(records[target])
    # operator-stated (P8's records message)
    with _refuses("310's decisions record holds its sections once, and the chain-inheritance records are at their pins"):
        head.check_decisions(raw, flipped)


def test_part4_p8_ownership_validator_byte_identical():
    """CONTRACT_310 section 4b (P8): scripts/validate_packet_ownership.py is byte-identical; a changed byte refuses."""
    # CONTRACT_310 section 4b (P8's file)
    assert head.OWNERSHIP_PATH == "scripts/validate_packet_ownership.py"
    raw = head._verified(head.OWNERSHIP_PATH)
    # CONTRACT_310 section 4b (P8 holds on the live bytes)
    head.check_ownership_validator(raw)
    # operator-stated (P8's ownership-validator message)
    with _refuses("validate_packet_ownership is byte-identical to the base"):
        head.check_ownership_validator(_flip(raw))


# ---------------------------------------------------------------------------------------------------------
# Part 5: the YAML, the docs, the rider and the mechanics (CONTRACT_310 sections 5 and 4h)
# ---------------------------------------------------------------------------------------------------------


def test_part5_met028_yaml():
    """CONTRACT_310 section 5: task-packets/MET-028.yaml in MET-027's form, its commands, objective and clauses."""
    raw = head.reviewed_bytes("task-packets/MET-028.yaml")
    text = raw.decode("utf-8")
    # CONTRACT_310 section 5 (16 lines) and operator-stated (16 keys, each on one line)
    assert len(text.splitlines()) == 16
    packet = head.safe_load(raw)
    # operator-stated (16 keys)
    assert len(packet) == 16
    # CONTRACT_310 section 1 and MET-028 YAML (the id)
    assert packet["id"] == "MET-028"
    # CONTRACT_310 section 5 (repository Harness-Engineering)
    assert packet["repository"] == "Harness-Engineering"
    # CONTRACT_310 section 5 (predecessors ["MET-027"])
    assert packet["predecessors"] == ["MET-027"]
    commands = packet["offlineAcceptanceCommands"]
    # CONTRACT_310 section 5 (its 64 acceptance commands)
    assert len(commands) == 64
    previous = head.safe_load(head.reviewed_bytes("task-packets/MET-027.yaml"))
    # CONTRACT_310 section 5 (MET-027's, unchanged)
    assert commands == previous["offlineAcceptanceCommands"]
    own_validator = sum(1 for command in commands if "validate_met_028" in _joined(command))
    # CONTRACT_310 section 5 (none naming its own validator)
    assert own_validator == 0
    objective = packet["objective"]
    for phrase in ("OP-002A", "DIST-005B", "b5d638b5", "f1f9b3d1", "K = 2", "341 packets at slot 310"):
        # CONTRACT_310 section 5 and MET-028 YAML (the objective names the products, their sources, K and 341)
        assert phrase in objective, phrase
    # CONTRACT_310 section 5 and MET-028 YAML (its contracts name a0941840)
    assert "a0941840ab0b96d1e668c9413faee6e63717f568" in packet["contracts"][0]
    # CONTRACT_310 section 5 and MET-028 YAML (its contracts name the rulings: CONTRACT_310 section 2)
    assert "CONTRACT_310 section 2" in packet["contracts"][-1]
    excluded = " ".join(packet["excluded"])
    for phrase in (
        "the push",
        "the merge",
        "any product repository change",
        "transport",
        "install",
        "fetch",
        "TRUST-SAFE-ADOPT-001",
    ):
        # CONTRACT_310 section 5 and MET-028 YAML (the excluded clause names these, and the member)
        assert phrase in excluded, phrase


def test_part5_met028_allowed_paths(auth):
    """CONTRACT_310 section 5: allowedPaths lies within changedFiles | newFiles | the head's three | the products."""
    packet = head.safe_load(head.reviewed_bytes("task-packets/MET-028.yaml"))
    allowed = set(packet["allowedPaths"])
    # CONTRACT_310 section 5 (the authority, the validator, MET-028.yaml and the two products)
    own = {
        "architecture/signature-bundle-v03-authority.json",
        "scripts/validate_met_028.py",
        "task-packets/MET-028.yaml",
        "task-packets/OP-002A.yaml",
        "task-packets/DIST-005B.yaml",
    }
    union = set(auth["changedFiles"]) | set(auth["newFiles"]) | own
    outside = len(allowed - union)
    # CONTRACT_310 section 5 (allowedPaths: changedFiles | newFiles | the head's three | the products)
    assert outside == 0
    named = (
        "architecture/signature-bundle-v03-authority.json",
        "scripts/validate_met_028.py",
        "task-packets/MET-028.yaml",
        "task-packets/OP-002A.yaml",
        "task-packets/DIST-005B.yaml",
        "architecture/signature-bundle-v03-pairs.json",
        "architecture/signature-bundle-v03-decisions.md",
        "architecture/chain-inheritance/base-tie.json",
        "architecture/review-record/briefs.json",
        "architecture/chain-checkpoint/hunk-classes/310.json",
        "docs/MASTER_DEVELOPMENT_PLAN.md",
        "docs/repositories/00-harness-engineering.md",
        "docs/repositories/10-mas-harness-operator.md",
        "docs/repositories/11-mas-harness-distribution.md",
        "task-packets/README.md",
    )
    missing = [path for path in named if path not in allowed]
    # CONTRACT_310 sections 4c, 4d and 5, and MET-028 YAML (the records, the docs, the rider and the products)
    assert missing == []


def test_part5_v4_registry_rider():
    """CONTRACT_310 sections 4b (P4) and 5: the registry's one MET-028/packet rider; one more rider refuses."""
    # CONTRACT_310 section 5 (the rider's file)
    assert head.REGISTRY_PATH == "architecture/review-record/briefs.json"
    raw = head._verified(head.REGISTRY_PATH)
    briefs = {head.PACKET_BRIEF: head._verified(head.PACKET_BRIEF)}
    # CONTRACT_310 section 4b (P4 holds on the live registry)
    head.check_registry(raw, dict(briefs))
    data = json.loads(raw)
    found = _rider_lists(data)
    one_rider = bool(found) and len(found[0][1]) == 1
    # CONTRACT_310 sections 4b and 5 (the one MET-028/packet rider)
    assert one_rider
    rider_list, hits = found[0]
    rider_list.append(copy.deepcopy(rider_list[hits[0]]))
    more = (json.dumps(data, indent=2) + "\n").encode("utf-8")
    # operator-stated (P4's message)
    with _refuses(
        "the registry differs from the base by exactly the MET-028 packet rider, pinning the generic packet brief"
    ):
        head.check_registry(more, dict(briefs))


def test_part5_e2_base_files(auth):
    """CONTRACT_310 section 4b (E2): the base files equal their base bytes and none changes; two cases refuse."""
    files = {path: head._verified(path) for path in head.BASE_FILES}
    changed = auth["changedFiles"]
    new = auth["newFiles"]
    # CONTRACT_310 section 4b (E2 holds on the live bytes)
    head.check_base_files(dict(files), changed, new)
    target = next(path for path in sorted(files) if _open_path(path))
    flipped = dict(files)
    flipped[target] = _flip(files[target])
    # operator-stated (E2's message for a changed byte)
    with _refuses("MET-028 E2 the base files equal their base bytes"):
        head.check_base_files(flipped, changed, new)
    digest = hashlib.sha256(files[target]).hexdigest()
    named = copy.deepcopy(changed)
    named[target] = {"beforeSha256": digest, "afterSha256": digest, "reverseHunks": []}
    # operator-stated (E2's message for a base file named in changedFiles)
    with _refuses("MET-028 E2 this step changes no base file"):
        head.check_base_files(dict(files), named, new)


def test_part5_e3_other_class_outside_the_named_files(auth):
    """CONTRACT_310 sections 4b (E3) and 4h: class-other hunks fall only on the named files; one elsewhere refuses."""
    changed = auth["changedFiles"]
    new = auth["newFiles"]
    record = json.loads(head._bound_read(head.HUNK_RECORD_PATH, new[head.HUNK_RECORD_PATH]))
    classes = record["classes"]
    befores = {}
    for path in head.ERRATA_LINES:
        if path in changed and _open_path(path):
            after = head._bound_read(path, changed[path]["afterSha256"])
            befores[path] = head._undo_this_layer(path, after)
    # CONTRACT_310 section 4h (the authored hunks hold E3 on the live record)
    head.check_errata(copy.deepcopy(classes), changed, befores)
    source = next(
        path for path in head.ERRATA_LINES if path in classes and '"other"' in json.dumps(classes[path])
    )
    target = next(
        path
        for path in sorted(classes)
        if path in changed and path not in head.ERRATA_LINES and _open_path(path)
    )
    marked = copy.deepcopy(classes)
    marked[target] = copy.deepcopy(classes[source])
    # operator-stated (E3's first check's message)
    with _refuses("MET-028 E3 class-other hunks fall only on the named files"):
        head.check_errata(marked, changed, befores)


def test_part5_v6_context(auth):
    """CONTRACT_310 sections 4h and 5 with the operator-stated context (V6): steps [1, 3], countPairs []; steps changed refuse."""
    # CONTRACT_310 section 5 (the rider's hunk-class record)
    assert head.HUNK_RECORD_PATH == "architecture/chain-checkpoint/hunk-classes/310.json"
    changed = auth["changedFiles"]
    new = auth["newFiles"]
    raw = head._bound_read(head.HUNK_RECORD_PATH, new[head.HUNK_RECORD_PATH])
    record = json.loads(raw)
    context = copy.deepcopy(record["hunkClassContext"])
    # Argument shape (operator-stated, MET-027's form): the rule digest passed is the record's own
    # hunkClassRuleSha256, and the context check reads the record's own hunkClassContext.
    rule_sha = record["hunkClassRuleSha256"]
    # operator-stated (at K = 2 the record's steps are [1, 3])
    assert context["steps"] == [1, 3]
    # operator-stated (at K = 2 the record's countPairs is [])
    assert context["countPairs"] == []
    try:
        head.check_hunk_record(raw, changed, {}, None, copy.deepcopy(context), rule_sha)
    except Exception as exc:  # a later step may refuse the empty plain data; the context check must not
        context_refused = _V6_CONTEXT_MESSAGE in str(exc)
    else:
        context_refused = False
    # operator-stated (the context check passes on the record's own context)
    assert not context_refused
    moved = copy.deepcopy(record)
    moved["hunkClassContext"]["steps"] = [1]
    moved_raw = (json.dumps(moved, indent=2) + "\n").encode("utf-8")
    # operator-stated (V6's context message when the record's steps change, before any after is read)
    with _refuses(_V6_CONTEXT_MESSAGE):
        head.check_hunk_record(moved_raw, changed, {}, None, copy.deepcopy(context), rule_sha)


@pytest.mark.parametrize(
    "name",
    [
        "validate_packet_files",
        "validate_products",
        "validate_plans",
        "validate_registry",
        "validate_ownership",
        "validate_comparators",
        "validate_records",
        "validate_base_files",
        "validate_errata",
        "validate_hunk_record",
    ],
)
def test_part5_each_validate_passes_on_the_live_inputs(name):
    """CONTRACT_310 sections 4b and 5, MET-028 YAML (expectedEvidence): each validate_* holds on the live inputs."""
    # MET-028 YAML (expectedEvidence: V1, P1 to P8 and V6 hold) and operator-stated (each validate_* runs its check)
    getattr(head, name)()


def test_part5_validate_met_028_on_the_current_catalog(catalog):
    """CONTRACT_310 sections 4 and 5, MET-028 YAML (expectedEvidence): validate_met_028 holds on the current catalog."""
    # MET-028 YAML (expectedEvidence) and operator-stated (validate_met_028 runs every check, in order)
    head.validate_met_028(dict(catalog))
