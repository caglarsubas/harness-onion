"""D5a non-author oracle tests for MET-022 (RUN-CHANGE-RECORD-001), slot 304, K = 0.

Owner decision D5a: these tests were written outside the candidate by a non-author, from CN's
texts only (CONTRACT_304 r3, SCOPE-304 r0 and the masked MET-022 YAML) and the facts the operator
stated in the D5a brief. Every expected value is a literal from those texts, cited on its assert's
line or the line directly above it (# CONTRACT_304 section ..., # SCOPE-304 r0, # MET-022 YAML,
# operator-stated). Repository files are fixtures, never expectations.

C18, the era-read rule: every repository file is read only through the head's readers
(head.reviewed_bytes, head._verified, head._bound_read); the run-event model is reached only as the
era module the head executes (head._era_model); the evolution surface only through head._bound_read
with head.KEPT_SHA256's own digests. The one listing is current_catalog_names(), names only.

Three parts: 1, CONTRACT_304 section 3b's rules, codes and end configuration (with 3c's vectors);
2, section 3f's amendment record in the two status records; 3, section 4's head and its authority.
"""

import copy
import hashlib
import importlib.util
import itertools
import json
import re
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _load_head():
    spec = importlib.util.spec_from_file_location(
        "met022_oracle_head", ROOT / "scripts" / "validate_met_022.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


head = _load_head()

_NAMES = itertools.count()

MODEL_PATH = "scripts/run_events.py"
SURFACE_MODEL = "scripts/evolution_surface.py"
SURFACE_RECORD = "architecture/evolution-surface/evolution-surface.json"
VECTORS_PATH = "architecture/run-events/vectors.json"
EVENTS_README = "architecture/run-events/README.md"
EVENTS_STATUS = "architecture/run-events/status.json"
MANIFEST_README = "architecture/run-manifest/README.md"
MANIFEST_STATUS = "architecture/run-manifest/status.json"
RIDER = "MET-022/packet"  # CONTRACT_304 sections 3f and 5: the review series MET-022/packet

# CONTRACT_304 section 3 (3a to 3h); MET-022 YAML contracts: the twelve files.
TWELVE = (
    "architecture/run-events/run-event-log.schema.json",
    "scripts/run_events.py",
    "architecture/run-events/vectors.json",
    "architecture/run-events/README.md",
    "architecture/run-events/status.json",
    "architecture/run-manifest/README.md",
    "architecture/run-manifest/status.json",
    "tests/test_run_events.py",
    "scripts/validate_replay_fixtures.py",
    "scripts/validate_redteam_fixtures.py",
    "tests/test_replay_fixtures.py",
    "tests/test_redteam_fixtures.py",
)

# CONTRACT_304 section 3b: the five change codes, in this order, before DERIVATION.
FIVE_CODES = [
    "CHANGE_CHAIN",
    "CHANGE_AUTHORITY",
    "CHANGE_APPROVAL",
    "CHANGE_ORDER",
    "CHANGE_REVERSAL",
]

# CONTRACT_304 section 3b (F5): the closed list of changed.element, thirteen values.
ELEMENTS = (
    "configuration.model",
    "configuration.harness",
    "configuration.budget",
    "locks.evaluator",
    "configuration.agentCount",
    "locks.specsDigest",
    "locks.fixtureDigest",
    "locks.datasetDigest",
    "locks.environmentDigest",
    "locks.promptDigests",
    "locks.toolSchemaDigests",
    "locks.imageDigests",
    "locks.dependencyLockDigests",
)

# CONTRACT_304 section 3b: the product roles at 40f88d55.
PRODUCT_ROLES = (
    "EVOLUTION_AGENT",
    "TASK_AGENT",
    "KNOWLEDGE_CURATOR",
    "TRUST_EVALUATOR",
    "TRUST_APPROVER",
    "RUNTIME_ACTIVATOR",
    "HUMAN_APPROVER",
)

# operator-stated: each change log's id and its 3c label; CONTRACT_304 section 3c: each label's
# result (None = valid, with its end configuration; otherwise the refusal code).
CHANGE_LOGS = [
    ("R053", "V-1", None),  # CONTRACT_304 section 3c
    ("R054", "V-2", None),  # CONTRACT_304 section 3c
    ("R055", "V-3", None),  # CONTRACT_304 section 3c
    ("R056", "V-4", None),  # CONTRACT_304 section 3c
    ("R057", "N-1", "CHANGE_APPROVAL"),  # CONTRACT_304 section 3c
    ("R058", "N-2a", "CHANGE_REVERSAL"),  # CONTRACT_304 section 3c
    ("R059", "N-2b", "CHANGE_REVERSAL"),  # CONTRACT_304 section 3c
    ("R060", "N-3", "CHANGE_AUTHORITY"),  # CONTRACT_304 section 3c
    ("R061", "M-1", "CHANGE_REVERSAL"),  # CONTRACT_304 section 3c
    ("R062", "M-1n", "CHANGE_REVERSAL"),  # CONTRACT_304 section 3c
    ("R063", "M-2", "CHANGE_REVERSAL"),  # CONTRACT_304 section 3c
    ("R064", "M-3", "CHANGE_ORDER"),  # CONTRACT_304 section 3c
    ("R065", "C-1", "CHANGE_CHAIN"),  # CONTRACT_304 section 3c
]

# The closed-token form, built from parts: a token between separators or an end, any case.
_CLOSED_FORM = re.compile("(?:^|[_./-])" + "w" + "0" + "[34](?:[_./-]|$)", re.IGNORECASE)


def _passes_closed_check(name):
    return _CLOSED_FORM.search(name) is None


def current_catalog_names():
    """The sorted stems of the current catalog's YAML names (names only, no bytes)."""
    return sorted(path.stem for path in (head.ROOT / "task-packets").glob("*.yaml"))


def _current_catalog():
    return {
        name: head.safe_load(head.reviewed_bytes(f"task-packets/{name}.yaml"))
        for name in current_catalog_names()
    }


def _era_model():
    return head._era_model(MODEL_PATH, f"met022_oracle_era_{next(_NAMES)}")


def _surface():
    raw = head._bound_read(SURFACE_MODEL, head.KEPT_SHA256[SURFACE_MODEL])
    module = types.ModuleType(f"met022_oracle_surface_{next(_NAMES)}")
    exec(compile(raw, SURFACE_MODEL, "exec", dont_inherit=True), module.__dict__)
    record = json.loads(head._bound_read(SURFACE_RECORD, head.KEPT_SHA256[SURFACE_RECORD]))
    return (module, record)


def _flip_last(raw):
    return raw[:-1] + bytes([raw[-1] ^ 0x01])


def _dump_like(raw, original, changed):
    """Serialise `changed` in the form that reproduces `raw` from `original`, when one does."""
    text = raw.decode("utf-8")
    for indent in (2, 4, 1, None):
        for separators in (None, (",", ":"), (",", ": ")):
            for sort_keys in (False, True):
                for ensure_ascii in (True, False):
                    options = {
                        "indent": indent,
                        "separators": separators,
                        "sort_keys": sort_keys,
                        "ensure_ascii": ensure_ascii,
                    }
                    form = json.dumps(original, **options)
                    for tail in ("\n", ""):
                        if form + tail == text:
                            return (json.dumps(changed, **options) + tail).encode("utf-8")
    return (json.dumps(changed, indent=2) + "\n").encode("utf-8")


@pytest.fixture(scope="module")
def vectors():
    return json.loads(head._verified(VECTORS_PATH))


@pytest.fixture(scope="module")
def catalog():
    return _current_catalog()


def _case(vectors, case_id):
    matches = [case for case in vectors["cases"] if case["id"] == case_id]
    assert len(matches) == 1  # operator-stated: the change logs are the log cases R053 to R065
    return matches[0]


def _first_change(document):
    for event in document["events"]:
        if event.get("operation") == "CONFIGURATION_CHANGE":
            return event
    # operator-stated: R053's first change event
    pytest.fail("the log holds no CONFIGURATION_CHANGE event")


# ---------------------------------------------------------------------------------------------
# Part 1: CONTRACT_304 section 3b (rules, codes, end configuration) and 3c (the change logs)
# ---------------------------------------------------------------------------------------------


def test_points_and_log_codes():
    """CONTRACT_304 section 3b: POINTS gains CONFIGURATION_CHANGE; LOG_CODES gains five codes."""
    model = _era_model()
    points = list(model.POINTS)
    assert len(points) == 7  # CONTRACT_304 section 3b: POINTS (6) gains CONFIGURATION_CHANGE
    assert points[-1] == "CONFIGURATION_CHANGE"  # CONTRACT_304 sections 3a and 3c: after MERGE
    codes = list(model.LOG_CODES)
    assert len(codes) == 18  # CONTRACT_304 section 3b: 18 codes
    assert codes[0] == "SHAPE"  # CONTRACT_304 section 3b: SHAPE ... DERIVATION
    assert codes[-1] == "DERIVATION"  # CONTRACT_304 section 3b: the codes go before DERIVATION
    assert codes[-7] == "SOURCE_BINDING"  # CONTRACT_304 section 3b: existing codes keep their places
    assert codes[-6:-1] == FIVE_CODES  # CONTRACT_304 section 3b: five codes in this order


def test_configuration_elements_closed_list():
    """CONTRACT_304 section 3b (F5): CONFIGURATION_ELEMENTS is the closed list of thirteen."""
    model = _era_model()
    elements = list(model.CONFIGURATION_ELEMENTS)
    assert len(elements) == 13  # CONTRACT_304 section 3b: thirteen values
    assert sorted(elements) == sorted(ELEMENTS)  # CONTRACT_304 section 3b: the closed list


def test_otel_point_event_name():
    """CONTRACT_304 section 3b (OTel) and 3c: CONFIGURATION_CHANGE is planeon.configuration_change."""
    model = _era_model()
    events = model.OTEL_POINT_EVENTS
    # CONTRACT_304 section 3b, OTel: the span event planeon.configuration_change
    assert events["CONFIGURATION_CHANGE"] == "planeon.configuration_change"
    assert len(events) == 7  # CONTRACT_304 section 3c: otelPointEvents 6 -> 7


def test_change_log_without_surface_is_refused(vectors):
    """CONTRACT_304 section 3b: a log with a change event and no surface record is refused."""
    model = _era_model()
    case = _case(vectors, "R053")
    with pytest.raises(model.Refused) as info:
        model.check_log(copy.deepcopy(case["document"]), copy.deepcopy(vectors["stores"]), None)
    assert info.value.code == "UNKNOWN_REFERENCE"  # CONTRACT_304 section 3b; operator-stated


@pytest.mark.parametrize(
    "case_id,label,code", CHANGE_LOGS, ids=[label for _, label, _ in CHANGE_LOGS]
)
def test_change_log_result_with_surface(vectors, case_id, label, code):
    """CONTRACT_304 section 3c (rules of 3b): each change log's result, through the era model."""
    model = _era_model()
    case = _case(vectors, case_id)
    document = copy.deepcopy(case["document"])
    stores = copy.deepcopy(vectors["stores"])
    if code is None:
        facts = model.check_log(document, stores, None, evolution=_surface())
        end = model.end_configuration(
            copy.deepcopy(case["document"]), copy.deepcopy(vectors["stores"])
        )
        # CONTRACT_304 section 3c: each valid log with its end configuration; operator-stated
        assert facts["endConfiguration"] == end
        # CONTRACT_304 section 3b: one entry per element of the thirteen; operator-stated
        assert len(end) == len(model.CONFIGURATION_ELEMENTS) == 13
        if isinstance(end, dict):
            assert sorted(end) == sorted(ELEMENTS)  # CONTRACT_304 section 3b: the closed list
    else:
        with pytest.raises(model.Refused) as info:
            model.check_log(document, stores, None, evolution=_surface())
        assert info.value.code == code  # CONTRACT_304 section 3c: the label's code


@pytest.mark.parametrize("field", ["requestingRole", "changed.element"])
def test_unknown_reference_one_field_change(vectors, field):
    """CONTRACT_304 section 3b, the six fields: an unknown role or element is UNKNOWN_REFERENCE."""
    model = _era_model()
    case = _case(vectors, "R053")
    document = copy.deepcopy(case["document"])
    attributes = _first_change(document)["attributes"]
    if field == "requestingRole":
        value = "ORACLE_UNKNOWN_ROLE"
        assert value not in PRODUCT_ROLES  # CONTRACT_304 section 3b: the product roles
        attributes["requestingRole"] = value
    else:
        value = "locks.oracleUnknownElement"
        assert value not in ELEMENTS  # CONTRACT_304 section 3b: outside the closed list
        assert value not in model.CONFIGURATION_ELEMENTS  # CONTRACT_304 section 3b
        attributes["changed"]["element"] = value
    with pytest.raises(model.Refused) as info:
        model.check_log(document, copy.deepcopy(vectors["stores"]), None, evolution=_surface())
    assert info.value.code == "UNKNOWN_REFERENCE"  # CONTRACT_304 section 3b; operator-stated


# ---------------------------------------------------------------------------------------------
# Part 2: CONTRACT_304 section 3f, the amendment record in the two status records
# ---------------------------------------------------------------------------------------------

# CONTRACT_304 section 3f: each status record, its README and the README's base digest prefix.
STATUS_RECORDS = [
    (EVENTS_STATUS, EVENTS_README, "b970b144"),  # CONTRACT_304 section 3f
    (MANIFEST_STATUS, MANIFEST_README, "279d374e"),  # CONTRACT_304 section 3f
]


def _digest_matches(value, hexdigest):
    return value in (hexdigest, "sha256:" + hexdigest)


@pytest.mark.parametrize(
    "status_path,readme_path,base_prefix", STATUS_RECORDS, ids=["run-events", "run-manifest"]
)
def test_status_record_amendment(status_path, readme_path, base_prefix):
    """CONTRACT_304 section 3f (F7): the base keys plus exactly `amendments`, one MET-022 record."""
    current_raw = head._verified(status_path)
    current = json.loads(current_raw)
    base = json.loads(head._undo_this_layer(status_path, current_raw))
    assert "amendments" not in base  # CONTRACT_304 section 3f: one new top-level key
    assert set(current) == set(base) | {"amendments"}  # CONTRACT_304 section 3f
    for key in base:
        assert current[key] == base[key], key  # CONTRACT_304 section 3f: base keys keep values
    assert "adoptionEdit" in current  # CONTRACT_304 section 3f: adoptionEdit stays as history
    amendments = current["amendments"]
    assert isinstance(amendments, list)  # CONTRACT_304 section 3f: a list of records
    assert len(amendments) == 1  # CONTRACT_304 section 3f: the record of this amendment
    record = amendments[0]
    # CONTRACT_304 section 3f: {workItem, readmeBeforeSha256, readmeAfterSha256, reviewSeries}
    assert set(record) == {"workItem", "readmeBeforeSha256", "readmeAfterSha256", "reviewSeries"}
    assert record["workItem"] == "MET-022"  # CONTRACT_304 section 3f
    assert record["reviewSeries"] == "MET-022/packet"  # CONTRACT_304 section 3f
    readme_current = head.reviewed_bytes(readme_path)
    readme_base = head._undo_this_layer(readme_path, readme_current)
    base_hex = hashlib.sha256(readme_base).hexdigest()
    current_hex = hashlib.sha256(readme_current).hexdigest()
    assert base_hex.startswith(base_prefix)  # CONTRACT_304 section 3f: b970b144, 279d374e
    # CONTRACT_304 section 3f: the README's before digest
    assert _digest_matches(record["readmeBeforeSha256"], base_hex)
    # CONTRACT_304 section 3f: the README's after digest
    assert _digest_matches(record["readmeAfterSha256"], current_hex)


# ---------------------------------------------------------------------------------------------
# Part 3: CONTRACT_304 sections 1 and 4, the head and its authority
# ---------------------------------------------------------------------------------------------


def test_authority_k0_form():
    """CONTRACT_304 sections 1 and 4: the authority's K = 0 form, its packet and its files."""
    auth = head.authority()
    assert "productPackets" not in auth  # CONTRACT_304 section 4: no productPackets (K 0)
    # CONTRACT_304 section 1: no product packet, no comparator walk; operator-stated
    assert "productComparators" not in auth
    assert auth["authorityPacket"] == "MET-022"  # operator-stated; MET-022 YAML id
    assert len(auth["baselinePackets"]) == 332  # CONTRACT_304 section 1: the 332 YAMLs
    assert "MET-022" not in auth["baselinePackets"]  # CONTRACT_304 section 1: 332 + the head
    assert "MET-021" in auth["baselinePackets"]  # MET-022 YAML: 332 packets including MET-021
    assert set(TWELVE) <= set(auth["changedFiles"])  # CONTRACT_304 sections 3 and 4


def test_historical_catalog_peels_to_baseline(catalog):
    """CONTRACT_304 section 1 (K = 0): the current catalog peels to the baselinePackets ids."""
    era = head.historical_catalog(copy.deepcopy(catalog))
    auth = head.authority()
    # operator-stated: the era catalog is the authority's baselinePackets ids
    assert sorted(era) == sorted(auth["baselinePackets"])
    assert "MET-022" not in era  # operator-stated: returned without NEW_PACKET
    assert len(era) == 332  # CONTRACT_304 section 1: C(303) = 332


def test_historical_catalog_refuses_one_less(catalog):
    """CONTRACT_304 section 1: a catalog less one id is refused."""
    packets = copy.deepcopy(catalog)
    victim = next(name for name in sorted(packets) if name != "MET-022")
    del packets[victim]
    # operator-stated: unexpected packet addition or loss
    with pytest.raises(ValueError, match=re.escape("unexpected packet addition or loss")):
        head.historical_catalog(packets)


def test_validate_met_022_passes_on_current_catalog(catalog):
    """CONTRACT_304 section 4: the head passes on the live inputs and the current catalog."""
    head.validate_met_022(copy.deepcopy(catalog))  # CONTRACT_304 section 4; operator-stated


def test_v1_passes_live():
    """CONTRACT_304 section 4: V1 passes on the live packet files."""
    head.validate_packet_files()  # CONTRACT_304 section 4; operator-stated


@pytest.mark.parametrize("mutation", ["byte", "missing"])
def test_v1_refuses(mutation):
    """CONTRACT_304 sections 3 and 4: V1 refuses a changed byte and a missing file."""
    files = {name: head.reviewed_bytes(name) for name in head.PACKET_FILES}
    head.check_packet_files(dict(files))
    if mutation == "byte":
        files[MODEL_PATH] = _flip_last(files[MODEL_PATH])
        # operator-stated: the V1 digest message, with its path
        message = f"MET-022 V1 a packet file's bytes equal its pinned digest: {MODEL_PATH}"
    else:
        del files[EVENTS_README]
        message = "MET-022 V1 the packet files are exactly the twelve"  # operator-stated
    with pytest.raises(ValueError) as info:
        head.check_packet_files(files)
    assert str(info.value) == message  # operator-stated


def _e1_inputs():
    after = {name: head.reviewed_bytes(name) for name in head.PACKET_FILES}
    before = {name: head._undo_this_layer(name, after[name]) for name in head.PACKET_FILES}
    kept = {name: head._bound_read(name, head.KEPT_SHA256[name]) for name in head.KEPT_SHA256}
    return before, after, kept


def test_e1_passes_live():
    """CONTRACT_304 section 4: E1, the run change record, passes on the live inputs."""
    head.validate_run_change_record()  # CONTRACT_304 section 4; operator-stated


@pytest.mark.parametrize(
    "mutation", ["missing", "before-not-base", "kept-changed", "points-line", "readme-extra-line"]
)
def test_e1_refuses(mutation):
    """CONTRACT_304 sections 3 and 4: E1 refuses a one-sided mutation of its inputs."""
    before, after, kept = _e1_inputs()
    head.check_run_change_record(dict(before), dict(after), dict(kept))
    if mutation == "missing":
        del after[EVENTS_README]
        message = "MET-022 E1 the twelve files"  # operator-stated
    elif mutation == "before-not-base":
        before[EVENTS_README] = _flip_last(before[EVENTS_README])
        message = "MET-022 E1 the before bytes are the base's"  # operator-stated
    elif mutation == "kept-changed":
        kept[SURFACE_MODEL] = _flip_last(kept[SURFACE_MODEL])
        # operator-stated: the kept message
        message = "MET-022 E1 the run-manifest model and the evolution surface are unchanged"
    elif mutation == "points-line":
        old = b'"MERGE", "CONFIGURATION_CHANGE")'
        lines = after[MODEL_PATH].splitlines(keepends=True)
        hits = [i for i, line in enumerate(lines) if line.rstrip(b"\r\n").endswith(old)]
        assert len(hits) == 1  # operator-stated: the line occurs once, in a changed run
        lines[hits[0]] = lines[hits[0]].replace(old, b'"MERGE",  "CONFIGURATION_CHANGE")')
        after[MODEL_PATH] = b"".join(lines)
        # operator-stated: the changed-run message, with its path
        message = f"MET-022 E1 each changed line run holds at its lines on each side: {MODEL_PATH}"
    else:
        raw = after[EVENTS_README]
        tail = b"" if raw.endswith(b"\n") else b"\n"
        after[EVENTS_README] = raw + tail + b"One more line.\n"
        message = f"MET-022 E1 no other line moves: {EVENTS_README}"  # operator-stated
    with pytest.raises(ValueError) as info:
        head.check_run_change_record(before, after, kept)
    assert str(info.value) == message  # operator-stated


def _e2_inputs():
    files = {name: head._verified(name) for name in head.BASE_FILES}
    auth = head.authority()
    return files, copy.deepcopy(auth["changedFiles"]), copy.deepcopy(auth["newFiles"])


def test_e2_passes_live():
    """CONTRACT_304 section 4: E2, the base files, passes on the live inputs."""
    head.validate_base_files()  # CONTRACT_304 section 4; operator-stated


@pytest.mark.parametrize("mutation", ["base-byte", "base-in-changed"])
def test_e2_refuses(mutation):
    """CONTRACT_304 section 4: E2 refuses a changed base file and a base file named in changed."""
    files, changed, new = _e2_inputs()
    head.check_base_files(dict(files), copy.deepcopy(changed), copy.deepcopy(new))
    victims = [name for name in sorted(files) if _passes_closed_check(name)]
    if not victims:
        pytest.fail("no base file passes the closed-token check")  # operator-stated
    victim = victims[0]
    if mutation == "base-byte":
        files[victim] = _flip_last(files[victim])
        message = "MET-022 E2 the base files equal their base bytes"  # operator-stated
    else:
        changed[victim] = copy.deepcopy(changed[EVENTS_README])
        message = "MET-022 E2 this step changes no base file"  # operator-stated
    with pytest.raises(ValueError) as info:
        head.check_base_files(files, changed, new)
    assert str(info.value) == message  # operator-stated


def _with_other(value):
    if isinstance(value, str):
        return "other"
    if isinstance(value, list) and value:
        out = list(value)
        out[0] = _with_other(out[0])
        return out
    if isinstance(value, dict) and value:
        out = dict(value)
        if "class" in out:
            out["class"] = "other"
            return out
        for key, item in out.items():
            if isinstance(item, (list, dict)):
                out[key] = _with_other(item)
                return out
        first = next(iter(out))
        out[first] = _with_other(out[first])
        return out
    pytest.fail("unexpected hunk-class shape")  # operator-stated: the record's classes


def _e3_inputs():
    record = json.loads(head.reviewed_bytes(head.HUNK_RECORD_PATH))
    changed = copy.deepcopy(head.authority()["changedFiles"])
    befores = {
        name: head._undo_this_layer(name, head.reviewed_bytes(name))
        for name in head.ERRATA_LINES
        if name in changed
    }
    return copy.deepcopy(record["classes"]), changed, befores


def test_e3_passes_live():
    """CONTRACT_304 section 4: E3, the errata classes, passes on the live inputs."""
    head.validate_errata()  # CONTRACT_304 section 4; operator-stated


def test_e3_refuses_other_class_outside_errata_lines():
    """CONTRACT_304 section 4: an `other` class on a changed file outside ERRATA_LINES is refused."""
    classes, changed, befores = _e3_inputs()
    head.check_errata(copy.deepcopy(classes), changed, befores)
    victims = [
        name
        for name in sorted(classes)
        if name in changed and name not in head.ERRATA_LINES and _passes_closed_check(name)
    ]
    if not victims:
        pytest.fail("no changed file outside ERRATA_LINES in the classes")  # operator-stated
    classes[victims[0]] = _with_other(classes[victims[0]])
    with pytest.raises(ValueError) as info:
        head.check_errata(classes, changed, befores)
    # operator-stated: E3's first check message
    assert str(info.value) == "MET-022 E3 class-other hunks fall only on the named files"


def _names_rider(item):
    if isinstance(item, str):
        return item == RIDER
    if isinstance(item, dict):
        return RIDER in item.values() or RIDER in item
    return False


def _duplicate_rider(node):
    if isinstance(node, list):
        for index, item in enumerate(node):
            if _names_rider(item):
                node.insert(index + 1, copy.deepcopy(item))
                return True
        return any(_duplicate_rider(item) for item in node)
    if isinstance(node, dict):
        return any(_duplicate_rider(value) for value in node.values())
    return False


def test_v4_passes_live():
    """CONTRACT_304 sections 4 and 5: V4, the registry rider, passes on the live inputs."""
    head.validate_registry()  # CONTRACT_304 section 4; operator-stated


def test_v4_refuses_one_more_rider():
    """CONTRACT_304 section 5: a registry with one more MET-022/packet rider is refused."""
    raw = head._verified(head.REGISTRY_PATH)
    briefs = {head.PACKET_BRIEF: head._verified(head.PACKET_BRIEF)}
    head.check_registry(raw, dict(briefs))
    original = json.loads(raw)
    changed = copy.deepcopy(original)
    if not _duplicate_rider(changed):
        pytest.fail("the registry names no MET-022/packet rider")  # CONTRACT_304 section 5
    mutated = _dump_like(raw, original, changed)
    with pytest.raises(ValueError) as info:
        head.check_registry(mutated, briefs)
    # operator-stated: the V4 message
    assert str(info.value) == (
        "the registry differs from the base by exactly the MET-022 packet rider, "
        "pinning the generic packet brief"
    )


def _v6_inputs():
    raw = head.reviewed_bytes(head.HUNK_RECORD_PATH)
    record = json.loads(raw)
    auth = head.authority()
    changed = auth["changedFiles"]
    afters = {
        name: head.reviewed_bytes(name) for name, row in changed.items() if row.get("reverseHunks")
    }
    classify = head._era_rule(head.READER_PATH, head.READER_NAME).classify
    context = head._v24_context(auth, record["hunkClassContext"])
    return raw, record, copy.deepcopy(changed), afters, classify, context


def test_v6_passes_live_with_k0_context():
    """CONTRACT_304 section 4 (K = 0): the record's steps [1, 1] and countPairs []; V6 passes."""
    record = json.loads(head.reviewed_bytes(head.HUNK_RECORD_PATH))
    context = record["hunkClassContext"]
    assert context["steps"] == [1, 1]  # operator-stated: steps [1, 1] at K = 0
    assert context["countPairs"] == []  # operator-stated: countPairs [] at K = 0
    head.validate_hunk_record()  # CONTRACT_304 section 4; operator-stated


def test_v6_refuses_changed_steps():
    """CONTRACT_304 section 4 (K = 0): the record refused when its steps change."""
    raw, record, changed, afters, classify, context = _v6_inputs()
    head.check_hunk_record(raw, changed, afters, classify, context, head.HUNK_RULE_SHA256)
    mutated = copy.deepcopy(record)
    mutated["hunkClassContext"]["steps"] = [1, 2]
    mutated_raw = _dump_like(raw, record, mutated)
    with pytest.raises(ValueError) as info:
        head.check_hunk_record(
            mutated_raw, changed, afters, classify, context, head.HUNK_RULE_SHA256
        )
    # operator-stated: the V6 context message
    assert str(info.value) == "MET-022 V6 the hunk-class record's context is this step's names"
