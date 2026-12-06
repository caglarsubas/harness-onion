"""D5a oracle tests for MET-021 (slot 303), written outside the candidate by a non-author.

Owner decision D5a: a contract packet carries tests written by someone who is not its builder.
C18: every repository file is read only through the head's era reader (head.reviewed_bytes or,
for the registry, its brief and the base files, head._verified); the parallel suite is reached only
as the era module the head executes (head._era_model); the current catalog's names come only from
current_catalog_names().

Sources of every expected value: CONTRACT_303 r3 (sections 1, 3a-3f, 4 and 5 and its Inputs),
SCOPE-303 r0, the MET-021 YAML at the candidate, and the operator-stated facts of the D5a brief
(the head's messages, the suite's names, the authority's form). Each assert cites its source.
Repository files, the authority, the hunk-class record, the registry and the head's own constants
are fixtures to load and mutate, never expectations. No digest of the head, the authority, the
record, the suite, the page, the test file or the registry is pinned, and no catalog size.

Part 1: CONTRACT_303 section 3f, A303-1 to A303-5, through the era suite only.
Part 2: CONTRACT_303 section 4, the head and its authority.
"""

import copy
import importlib.util
import itertools
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _load_head():
    spec = importlib.util.spec_from_file_location(
        "met_021_oracle_head", ROOT / "scripts" / "validate_met_021.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


head = _load_head()

# CONTRACT_303 sections 3a, 3b and 3c: the three files of the step.
SUITE = "ci/parallel_suite.py"
TEST = "tests/test_parallel_suite.py"
PAGE = "docs/alpha-2/PARALLEL_SUITE_PERF035.md"
THREE = (SUITE, TEST, PAGE)
THREE_IDS = ("suite", "test", "page")

# CONTRACT_303 Inputs (facts at b21ef289) and section 4 ("before as above").
BASE_SHA256 = {
    SUITE: "33f6b82dbd5d4eefd1110e89da5e7dd2697028657d4539c157c30126b8ed44c8",
    TEST: "71c299f5ba34294f810aba436a9478b2c25da8dbec84f546667ed495818e6c1e",
    PAGE: "f491de8aa5609e7e41a4df1ef610038bd090eea815fd48686a6fa98c22f8ceb2",
}

# CONTRACT_303 Inputs (302.json's vocabulary, carried to 303.json in section 4).
CLASS_VOCABULARY = ("bridge", "cascade", "other", "record", "register")

# The closed-token form, built from parts; a hit is skipped, never named.
_CLOSED = re.compile(
    "(?:^|[_./-])" + "w" + "0" + "[" + "3" + "4" + "]" + "(?:[_./-]|$)", re.IGNORECASE
)

_ERA_SEQ = itertools.count()


def current_catalog_names():
    """The current catalog's names: the sorted stems of task-packets/*.yaml under the head's ROOT."""
    return sorted(path.stem for path in (head.ROOT / "task-packets").glob("*.yaml"))


def _era_suite():
    return head._era_model(head.SUITE_PATH, f"met_021_oracle_era_suite_{next(_ERA_SEQ)}")


@pytest.fixture
def suite():
    return _era_suite()


@pytest.fixture(scope="module")
def current_packets():
    return {
        name: head.safe_load(head.reviewed_bytes(f"task-packets/{name}.yaml"))
        for name in current_catalog_names()
    }


def _refusal(call, *args):
    with pytest.raises(ValueError) as caught:
        call(*args)
    return str(caught.value)


def _flip_first(data):
    return bytes([data[0] ^ 0x01]) + data[1:]


def _open_path(path):
    return _CLOSED.search(path) is None


def _redump(original, value):
    """Serialise value in the JSON form that reproduces original's bytes, when one does."""
    text = original.decode("utf-8")
    parsed = json.loads(text)
    for indent in (2, None, 4):
        for sort_keys in (False, True):
            for separators in (None, (",", ":")):
                for ensure_ascii in (False, True):
                    form = {
                        "indent": indent,
                        "sort_keys": sort_keys,
                        "separators": separators,
                        "ensure_ascii": ensure_ascii,
                    }
                    body = json.dumps(parsed, **form)
                    for tail in ("\n", ""):
                        if body + tail == text:
                            return (json.dumps(value, **form) + tail).encode("utf-8")
    return (json.dumps(value, indent=2) + "\n").encode("utf-8")


def _as_other(value):
    if isinstance(value, str):
        return "other" if value in CLASS_VOCABULARY else value
    if isinstance(value, list):
        return [_as_other(item) for item in value]
    if isinstance(value, dict):
        return {key: _as_other(item) for key, item in value.items()}
    return value


def _non_other_classes(value):
    if isinstance(value, str):
        return int(value in CLASS_VOCABULARY and value != "other")
    if isinstance(value, list):
        return sum(_non_other_classes(item) for item in value)
    if isinstance(value, dict):
        return sum(_non_other_classes(item) for item in value.values())
    return 0


def _with_extra_rider(document, series):
    doc = copy.deepcopy(document)
    stack = [doc]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            for item in node:
                if isinstance(item, dict) and any(
                    isinstance(field, str) and series in field for field in item.values()
                ):
                    node.append(copy.deepcopy(item))
                    return doc, 1
            stack.extend(node)
        elif isinstance(node, dict):
            stack.extend(node.values())
    return doc, 0


# ---------------------------------------------------------------------------
# Part 1: CONTRACT_303 section 3f, A303-1 to A303-5, through the era suite only.
# ---------------------------------------------------------------------------


def test_a303_1_default_worker_deadline_is_1800(suite):
    """CONTRACT_303 section 3f A303-1 (section 3a, l.64): the default worker deadline."""
    # CONTRACT_303 section 3a (l.64 DEADLINE_SECONDS = 1800)
    assert suite.DEADLINE_SECONDS == 1800


def test_a303_2_default_with_setup_fits_the_cap(suite):
    """CONTRACT_303 section 3f A303-2 (section 3b, l.1016): the default plus the setup fits 3,000 s."""
    total = suite.configured({})[1] + 60 + 120 + 90
    # CONTRACT_303 section 3b (l.1016 <= 3000)
    assert total <= 3000
    # CONTRACT_303 section 3b (1,800 + 270 = 2,070)
    assert total == 2070


def test_a303_3_bounds_and_override_name(suite):
    """CONTRACT_303 section 3f A303-3 (section 3a, l.73 kept): the bounds and the override's name."""
    # CONTRACT_303 section 3a (l.73 DEADLINE_BOUNDS = (900, 3600) kept)
    assert tuple(suite.DEADLINE_BOUNDS) == (900, 3600)
    # operator-stated (DEADLINE_ENV)
    assert suite.DEADLINE_ENV == "PLANEON_PARALLEL_SUITE_DEADLINE"


@pytest.mark.parametrize("end", [900, 3600], ids=["low-end", "high-end"])
def test_a303_3_override_accepts_each_end(suite, end):
    """CONTRACT_303 section 3f A303-3 (section 3a): each end of the bounds is accepted as set."""
    deadline = suite.configured({suite.DEADLINE_ENV: str(end)})[1]
    # CONTRACT_303 section 3a (bounds (900, 3600)); operator-stated (the ends included)
    assert deadline == end


@pytest.mark.parametrize(
    "raw",
    ["899", "3601", "1800.5", "soon"],
    ids=["below-low-end", "above-high-end", "non-integer", "non-number"],
)
def test_a303_3_override_refuses_outside_values(suite, raw):
    """CONTRACT_303 section 3f A303-3 (section 3a): out-of-bounds and malformed overrides are refused."""
    with pytest.raises(pytest.UsageError) as caught:
        suite.configured({suite.DEADLINE_ENV: raw})
    # operator-stated (pytest.UsageError naming the deadline variable)
    assert "PLANEON_PARALLEL_SUITE_DEADLINE" in str(caught.value)


@pytest.mark.parametrize("workers", ["1", "64"], ids=["workers-1", "workers-64"])
def test_a303_3_worker_override_alone_keeps_default_deadline(suite, workers):
    """CONTRACT_303 section 3f A303-3 (sections 3a and 3b, l.1131): the worker name alone leaves the deadline."""
    deadline = suite.configured({suite.WORKERS_ENV: workers})[1]
    # CONTRACT_303 section 3a (l.64 default 1800)
    assert deadline == 1800


def test_a303_4_unset_defaults(suite):
    """CONTRACT_303 section 3f A303-4 (section 3b, l.1141): with no name set the defaults are (12, 1,800)."""
    # CONTRACT_303 section 3b (l.1141 (12, 1800))
    assert tuple(suite.configured({})) == (12, 1800)
    # CONTRACT_303 section 3b (l.1141 (12, 1800)); SCOPE-303 r0 section 1
    assert suite.WORKERS == 12


def test_a303_5_configured_deadline_replaces_default(suite):
    """CONTRACT_303 section 3f A303-5 (section 3b, l.1199-1213): a configured 2,345 s replaces the default."""
    deadline = suite.configured({suite.DEADLINE_ENV: "2345"})[1]
    # CONTRACT_303 section 3b (OQ-C303-1 (a): configured 2,345 s)
    assert deadline == 2345


# ---------------------------------------------------------------------------
# Part 2: CONTRACT_303 section 4, the head and its authority.
# ---------------------------------------------------------------------------


def test_authority_is_the_k0_form():
    """CONTRACT_303 sections 1 and 4: no product members (K = 0), the head packet and the 331 base ids."""
    authority = head.authority()
    has_products = "productPackets" in authority
    # CONTRACT_303 section 4 (no productPackets, K 0)
    assert has_products is False
    has_comparators = "productComparators" in authority
    # CONTRACT_303 section 4 (no productComparators, K 0)
    assert has_comparators is False
    # MET-021 YAML (id); CONTRACT_303 section 1
    assert authority["authorityPacket"] == "MET-021"
    baseline_size = len(authority["baselinePackets"])
    # CONTRACT_303 section 1 (the 331 YAMLs at b21ef289)
    assert baseline_size == 331
    holds_predecessor = "MET-020" in authority["baselinePackets"]
    # MET-021 YAML contracts (331 immutable packets including MET-020)
    assert holds_predecessor is True
    holds_head = "MET-021" in authority["baselinePackets"]
    # CONTRACT_303 section 1 (331 base YAMLs and the head)
    assert holds_head is False


@pytest.mark.parametrize("path", THREE, ids=THREE_IDS)
def test_authority_changed_files_hold_the_three(path):
    """CONTRACT_303 sections 3 and 4: changedFiles holds the three files, before as the base's."""
    changed = head.authority()["changedFiles"]
    present = path in changed
    # CONTRACT_303 section 4 (changedFiles holds the three files)
    assert present is True
    # CONTRACT_303 Inputs and section 4 (before as the base digests)
    assert changed[path]["beforeSha256"] == BASE_SHA256[path]


def test_catalog_peels_to_the_authority_baseline(current_packets):
    """CONTRACT_303 sections 1 and 4: historical_catalog over the current catalog is the era catalog."""
    era_ids = set(head.historical_catalog(copy.deepcopy(current_packets)))
    baseline = set(head.authority()["baselinePackets"])
    differences = (len(baseline - era_ids), len(era_ids - baseline))
    # operator-stated (the era catalog is the authority's baselinePackets ids)
    assert differences == (0, 0)
    era_size = len(era_ids)
    # CONTRACT_303 section 1 (331 at b21ef289, K 0)
    assert era_size == 331
    peeled = "MET-021" not in era_ids
    # operator-stated (NEW_PACKET MET-021 peeled)
    assert peeled is True


def test_catalog_refuses_one_id_less(current_packets):
    """CONTRACT_303 section 4 (4b): the current catalog less one id is refused."""
    packets = copy.deepcopy(current_packets)
    packets.pop("MET-020")
    message = _refusal(head.historical_catalog, packets)
    # operator-stated
    assert "unexpected packet addition or loss" in message


def test_validate_met_021_passes_on_the_current_catalog(current_packets):
    """CONTRACT_303 section 4: the head's whole run passes on the live inputs and the current catalog."""
    head.validate_met_021(copy.deepcopy(current_packets))


@pytest.mark.parametrize(
    "name",
    [
        "validate_packet_files",
        "validate_worker_deadline",
        "validate_base_files",
        "validate_errata",
        "validate_registry",
        "validate_hunk_record",
    ],
)
def test_each_check_passes_on_the_live_inputs(name):
    """CONTRACT_303 section 4: each of V1, E1, E2, E3, V4 and V6 passes over the era inputs."""
    getattr(head, name)()


# V1


def _packet_files():
    return {path: head.reviewed_bytes(path) for path in head.PACKET_FILES}


def test_v1_packet_files_are_the_three():
    """CONTRACT_303 sections 3 and 4 (V1): the packet files are the three and hold."""
    names = set(head.PACKET_FILES)
    # operator-stated (the suite, the page and the test); CONTRACT_303 section 3
    assert names == set(THREE)
    head.check_packet_files(_packet_files())


@pytest.mark.parametrize("path", THREE, ids=THREE_IDS)
def test_v1_refuses_a_changed_byte(path):
    """CONTRACT_303 section 4 (V1): a packet file's changed byte is refused."""
    files = _packet_files()
    files[path] = _flip_first(files[path])
    message = _refusal(head.check_packet_files, files)
    # operator-stated
    assert "MET-021 V1 a packet file's bytes equal its pinned digest: " + path in message


@pytest.mark.parametrize("path", THREE, ids=THREE_IDS)
def test_v1_refuses_a_missing_file(path):
    """CONTRACT_303 section 4 (V1): a missing packet file is refused."""
    files = _packet_files()
    del files[path]
    message = _refusal(head.check_packet_files, files)
    # operator-stated
    assert "MET-021 V1 the packet files are exactly the three" in message


# E1


def _deadline_sides():
    after = {path: head.reviewed_bytes(path) for path in head.PACKET_FILES}
    before = {path: head._undo_this_layer(path, after[path]) for path in head.PACKET_FILES}
    return before, after


def test_e1_live_pair_holds():
    """CONTRACT_303 sections 3a-3c and 4 (E1): the live before and after bytes hold."""
    before, after = _deadline_sides()
    head.check_worker_deadline(before, after)


# Quoted texts: CONTRACT_303 sections 3a, 3b and 3c; messages: operator-stated.
E1_TEXT_CASES = [
    pytest.param(
        SUITE,
        b"DEADLINE_SECONDS = 1800",
        b"DEADLINE_SECONDS = 900",
        False,
        "MET-021 E1 the default worker deadline is 1,800 s (900 s before)",
        id="suite-default-back-to-900",
    ),
    pytest.param(
        SUITE,
        b"DEADLINE_SECONDS = 1800",
        b"DEADLINE_SECONDS = 2700",
        False,
        "MET-021 E1 the default worker deadline is 1,800 s (900 s before)",
        id="suite-default-other-value",
    ),
    pytest.param(
        SUITE,
        b"DEADLINE_BOUNDS = (900, 3600)",
        b"DEADLINE_BOUNDS = (900, 3700)",
        False,
        "MET-021 E1 the bounds are unchanged",
        id="suite-bounds-edit",
    ),
    pytest.param(
        PAGE,
        b"(12 workers, 1,800 s)",
        b"(12 workers, 2,700 s)",
        False,
        "MET-021 E1 each authored edit holds once on each side: " + PAGE,
        id="page-l24-sentence",
    ),
    pytest.param(
        TEST,
        b"(12, 1800)",
        b"(12, 900)",
        False,
        "MET-021 E1 each authored edit holds once on each side: " + TEST,
        id="test-l1141-pin-back",
    ),
    pytest.param(
        TEST,
        b"2345",
        b"1234",
        True,
        "MET-021 E1 each authored edit holds once on each side: " + TEST,
        id="test-configured-2345-back",
    ),
]


@pytest.mark.parametrize("path, old, new, every, expected", E1_TEXT_CASES)
def test_e1_refuses_an_after_text_edit(path, old, new, every, expected):
    """CONTRACT_303 sections 3a-3c and 4 (E1): an edit of an authored after text is refused."""
    before, after = _deadline_sides()
    found = after[path].count(old)
    # CONTRACT_303 sections 3a-3c (the quoted after text is in the after bytes)
    assert found >= 1
    after[path] = after[path].replace(old, new) if every else after[path].replace(old, new, 1)
    message = _refusal(head.check_worker_deadline, before, after)
    # operator-stated (E1 messages), per E1_TEXT_CASES
    assert expected in message


@pytest.mark.parametrize("path", [SUITE, PAGE], ids=["suite", "page"])
def test_e1_refuses_one_more_byte(path):
    """CONTRACT_303 sections 3a, 3c and 4 (E1): one more byte in the suite or the page is refused."""
    before, after = _deadline_sides()
    after[path] = after[path] + b"#"
    message = _refusal(head.check_worker_deadline, before, after)
    # operator-stated
    assert "MET-021 E1 no other byte moves: " + path in message


@pytest.mark.parametrize("path", THREE, ids=THREE_IDS)
def test_e1_refuses_a_before_that_is_not_the_base(path):
    """CONTRACT_303 sections 3 and 4 (E1): a before file that is not the base's is refused."""
    before, after = _deadline_sides()
    before[path] = before[path] + b"#"
    message = _refusal(head.check_worker_deadline, before, after)
    # operator-stated
    assert "MET-021 E1 the before bytes are the base's" in message


@pytest.mark.parametrize("path", THREE, ids=THREE_IDS)
def test_e1_refuses_a_missing_file(path):
    """CONTRACT_303 section 4 (E1): a missing file is refused."""
    before, after = _deadline_sides()
    del after[path]
    message = _refusal(head.check_worker_deadline, before, after)
    # operator-stated
    assert "MET-021 E1 the three files" in message


# E2


def _base_inputs():
    authority = head.authority()
    files = {path: head._verified(path) for path in head.BASE_FILES}
    return files, authority["changedFiles"], authority["newFiles"]


def _one_open_base_path():
    eligible = sorted(path for path in head.BASE_FILES if _open_path(path))
    count = len(eligible)
    # CONTRACT_303 section 4 (E2 checks the base files)
    assert count >= 1
    return eligible[0]


def test_e2_live_base_files_hold():
    """CONTRACT_303 section 4 (E2): the base files hold their base bytes and none is changed."""
    files, changed, new = _base_inputs()
    head.check_base_files(files, changed, new)


def test_e2_refuses_a_changed_base_byte():
    """CONTRACT_303 section 4 (E2): a base file's changed byte is refused."""
    files, changed, new = _base_inputs()
    path = _one_open_base_path()
    files[path] = _flip_first(files[path])
    message = _refusal(head.check_base_files, files, changed, new)
    # operator-stated
    assert "MET-021 E2 the base files equal their base bytes" in message


def test_e2_refuses_a_base_file_in_changed():
    """CONTRACT_303 section 4 (E2): a base file named in changedFiles is refused."""
    files, changed, new = _base_inputs()
    path = _one_open_base_path()
    widened = dict(changed)
    widened[path] = {"beforeSha256": "0" * 64, "afterSha256": "1" * 64, "reverseHunks": []}
    message = _refusal(head.check_base_files, files, widened, new)
    # operator-stated
    assert "MET-021 E2 this step changes no base file" in message


# E3


def _errata_inputs():
    record = json.loads(head.reviewed_bytes(head.HUNK_RECORD_PATH))
    changed = head.authority()["changedFiles"]
    befores = {
        path: head._undo_this_layer(path, head.reviewed_bytes(path))
        for path in head.ERRATA_LINES
        if path in changed
    }
    return record["classes"], changed, befores


def test_e3_live_classes_hold():
    """CONTRACT_303 section 4 (E3): the hunk classes hold on the live inputs."""
    classes, changed, befores = _errata_inputs()
    head.check_errata(classes, changed, befores)


def test_e3_refuses_other_outside_the_named_files():
    """CONTRACT_303 section 4 (E3): an `other` class on a changed file outside ERRATA_LINES is refused."""
    classes, changed, befores = _errata_inputs()
    named = set(head.ERRATA_LINES)
    eligible = sorted(
        path
        for path in classes
        if path in changed
        and path not in named
        and _open_path(path)
        and _non_other_classes(classes[path]) >= 1
    )
    count = len(eligible)
    # CONTRACT_303 section 4 (planned classes record, register, bridge and cascade outside the three)
    assert count >= 1
    mutated = copy.deepcopy(classes)
    mutated[eligible[0]] = _as_other(mutated[eligible[0]])
    message = _refusal(head.check_errata, mutated, changed, befores)
    # operator-stated
    assert "MET-021 E3 class-other hunks fall only on the named files" in message


# V4


def _registry_inputs():
    raw = head._verified(head.REGISTRY_PATH)
    briefs = {head.PACKET_BRIEF: head._verified(head.PACKET_BRIEF)}
    return raw, briefs


def test_v4_live_registry_holds():
    """CONTRACT_303 section 5 (V4): the registry differs from the base by the rider alone."""
    raw, briefs = _registry_inputs()
    head.check_registry(raw, briefs)


def test_v4_refuses_one_more_rider():
    """CONTRACT_303 section 5 (V4): a registry with one more MET-021/packet rider is refused."""
    raw, briefs = _registry_inputs()
    # CONTRACT_303 section 5 (the rider's series MET-021/packet)
    mutated, added = _with_extra_rider(json.loads(raw), "MET-021/packet")
    # CONTRACT_303 section 5 (one rider entry to copy)
    assert added == 1
    message = _refusal(head.check_registry, _redump(raw, mutated), briefs)
    # operator-stated
    assert (
        "the registry differs from the base by exactly the MET-021 packet rider, "
        "pinning the generic packet brief" in message
    )


# V6


def _hunk_inputs():
    raw = head.reviewed_bytes(head.HUNK_RECORD_PATH)
    record = json.loads(raw)
    authority = head.authority()
    changed = authority["changedFiles"]
    afters = {
        path: head.reviewed_bytes(path)
        for path, row in changed.items()
        if row.get("reverseHunks")
    }
    classify = head._era_rule(head.READER_PATH, head.READER_NAME).classify
    context = head._v24_context(authority, record["hunkClassContext"])
    return raw, record, changed, afters, classify, context


def test_v6_record_context_is_k0_and_holds():
    """CONTRACT_303 sections 1 and 4 (V6): the record's steps [1, 1] and countPairs [] (K = 0); it holds."""
    raw, record, changed, afters, classify, context = _hunk_inputs()
    steps = record["hunkClassContext"]["steps"]
    # operator-stated (K = 0: steps [1, 1]); CONTRACT_303 section 1 (K 0)
    assert steps == [1, 1]
    count_pairs = record["hunkClassContext"]["countPairs"]
    # operator-stated (K = 0: countPairs []); CONTRACT_303 section 1 (K 0)
    assert count_pairs == []
    head.check_hunk_record(raw, changed, afters, classify, context, head.HUNK_RULE_SHA256)


def test_v6_refuses_changed_steps():
    """CONTRACT_303 section 4 (V6): the record refused when its steps change."""
    raw, record, changed, afters, classify, context = _hunk_inputs()
    mutated = copy.deepcopy(record)
    mutated["hunkClassContext"]["steps"] = [1, 2]
    message = _refusal(
        head.check_hunk_record,
        _redump(raw, mutated),
        changed,
        afters,
        classify,
        context,
        head.HUNK_RULE_SHA256,
    )
    # operator-stated
    assert "MET-021 V6 the hunk-class record's context is this step's names" in message
