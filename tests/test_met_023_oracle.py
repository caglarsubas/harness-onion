"""MET-023 (PLATFORM-HEALTH-READ-001) non-author oracle tests: D5a, slot 305.

Owner decision D5a: a contract packet carries tests written outside the candidate by
someone who is not its builder. These tests are black-box: every expected value is a
literal taken from CONTRACT_305 r2 (sha256 36894d80...), SCOPE-305 r0 (62e070e3...), the
MET-023 packet YAML, or a fact the operator stated, and each such assert cites its source
on its own line or the line directly above it.

C18 (the era-read rule): every repository file is read only through the head's readers
(`reviewed_bytes`, `_verified`, `_bound_read`); the model and the checker reach this file
only as era modules the head executes (`_era_model`); the read's two sources reach it only
as bytes. The one rooted listing is `current_catalog_names()`, which lists names only.
Repository files are fixtures, never expectations; constants are subjects of asserts.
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

_HEAD_SPEC = importlib.util.spec_from_file_location(
    "met_023_oracle_head", ROOT / "scripts" / "validate_met_023.py"
)
head = importlib.util.module_from_spec(_HEAD_SPEC)
_HEAD_SPEC.loader.exec_module(head)


def current_catalog_names():
    """The current catalog's names (C18): sorted stems of the packet YAML names."""
    return sorted(path.stem for path in (head.ROOT / "task-packets").glob("*.yaml"))


# ---------------------------------------------------------------- literals from CN

# CONTRACT_305 section 3a / OQ-C305-4 (section 11): the read's id.
READ_ID = "harness.planeon.ai/platform-health/v1"
# CONTRACT_305 section 3d: the vectors file's schemaVersion.
VECTORS_ID = "harness.planeon.ai/platform-health-vectors/v1"

# CONTRACT_305 section 3 (3a-3g): the six new member files.
SCHEMA_PATH = "architecture/platform-health/schema.json"
VECTORS_PATH = "architecture/platform-health/vectors.json"
RECORD_PATH = "architecture/platform-health/record.json"
MODEL_PATH = "scripts/platform_health.py"
CHECKER_PATH = "scripts/validate_platform_health.py"
MEMBER_TEST_PATH = "tests/test_platform_health.py"
SIX_MEMBERS = [SCHEMA_PATH, VECTORS_PATH, RECORD_PATH, MODEL_PATH, CHECKER_PATH, MEMBER_TEST_PATH]

# CONTRACT_305 section 4 (newFiles): the head test and the slot's hunk-class record.
HEAD_TEST_PATH = "tests/test_met_023.py"
HUNK_CLASSES_305 = "architecture/chain-checkpoint/hunk-classes/305.json"

# CONTRACT_305 section 5: the three index docs.
INDEX_DOCS = [
    "docs/MASTER_DEVELOPMENT_PLAN.md",
    "docs/repositories/00-harness-engineering.md",
    "task-packets/README.md",
]

# CONTRACT_305 section 3a: VERSION_PATTERN's three parts, joined with nothing between.
VERSION_PART_1 = r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
VERSION_PART_2 = (
    r"(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?"
)
VERSION_PART_3 = r"(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$"
VERSION_PATTERN = VERSION_PART_1 + VERSION_PART_2 + VERSION_PART_3

# CONTRACT_305 section 3a, settled by 3b: the organisation id pattern.
ORGANIZATION_ID = r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$"

# CONTRACT_305 section 3b / OQ-C305-2 (section 11): the seven classes, in order.
ERROR_CLASSES = ["NONE", "DEPENDENCY", "ARTIFACT", "CONFIGURATION", "RESOURCE", "TIMEOUT", "INTERNAL"]

# CONTRACT_305 section 3a: the nine observed states, in order.
STATES = ["UNKNOWN", "ABSENT", "PENDING", "STARTING", "READY", "DEGRADED", "BLOCKED", "STOPPING", "FAILED"]

# CONTRACT_305 section 3c: the six codes, in order.
CODES = ["SHAPE", "UNKNOWN_SERVICE", "DUPLICATE_SERVICE", "RELEASE_PAIR", "CONFIRMATION_TIME", "ERROR_COUNT"]

# CONTRACT_305 section 3f: the checker's three codes, in order.
CHECKER_CODES = ["PH_RECORD", "PH_BASIS", "PH_VECTOR"]

# CONTRACT_305 section 3a: the digest form.
DIGEST_FORM = r"^sha256:[0-9a-f]{64}$"

# CONTRACT_305 section 3d: the 21 labels and the result 3d's text gives each (None = valid).
VECTOR_RESULTS = {
    "PH-V-1": None,
    "PH-V-2": None,
    "PH-V-3": None,
    "PH-N-1": "SHAPE",
    "PH-N-2a": "SHAPE",
    "PH-N-2b": "SHAPE",
    "PH-N-3": "SHAPE",
    "PH-N-4a": "SHAPE",
    "PH-N-4b": "SHAPE",
    "PH-N-5": "SHAPE",
    "PH-N-6": "UNKNOWN_SERVICE",
    "PH-N-7": "DUPLICATE_SERVICE",
    "PH-N-8a": "RELEASE_PAIR",
    "PH-N-8b": "RELEASE_PAIR",
    "PH-N-8c": "RELEASE_PAIR",
    "PH-N-9": "SHAPE",
    "PH-N-10a": "CONFIRMATION_TIME",
    "PH-N-10b": "CONFIRMATION_TIME",
    "PH-N-11a": "ERROR_COUNT",
    "PH-N-11b": "ERROR_COUNT",
    "PH-N-12": "SHAPE",
}
VALID_LABELS = ["PH-V-1", "PH-V-2", "PH-V-3"]
REFUSAL_LABELS = [label for label in VECTOR_RESULTS if label not in VALID_LABELS]

# operator-stated: the head's messages, quoted whole.
MSG_CATALOG = "unexpected packet addition or loss"
MSG_V1_SIX = "MET-023 V1 the packet files are exactly the six"
MSG_V1_BYTES = "MET-023 V1 a packet file's bytes equal its pinned digest: "
MSG_E1_SIX = "MET-023 E1 the six new files"
MSG_E1_NEW_BYTES = "MET-023 E1 the new files' bytes are the reviewed ones"
MSG_E1_BEFORE = "MET-023 E1 the index docs' before bytes are the base's"
MSG_E1_AFTER = "MET-023 E1 the index docs' after bytes are the reviewed ones"
MSG_E1_KEPT = "MET-023 E1 " + "services" + "." + "yaml and the overview are unchanged"
MSG_E2_BYTES = "MET-023 E2 the base files equal their base bytes"
MSG_E2_CHANGED = "MET-023 E2 this step changes no base file"
MSG_E3 = "MET-023 E3 class-other hunks fall only on the named files"
MSG_V4 = (
    "the registry differs from the base by exactly the MET-023 packet rider, "
    "pinning the generic packet brief"
)
MSG_V6 = "MET-023 V6 the hunk-class record's context is this step's names"

# ---------------------------------------------------------------- helpers

_W0 = "w" + "0"
_CLOSED = re.compile(r"(?:^|[_./-])" + _W0 + "[34]" + r"(?:[_./-]|$)", re.IGNORECASE)
_NAMES = itertools.count()


def _closed(path):
    """The closed-token form, built from parts; a hit is skipped, never named."""
    return _CLOSED.search(str(path)) is not None


def _model():
    """A fresh era module of the model (no imports passed)."""
    return head._era_model(MODEL_PATH, "met023_oracle_model_%d" % next(_NAMES))


def _checker(model):
    """A fresh era module of the checker, given the same test's model only."""
    return head._era_model(
        CHECKER_PATH, "met023_oracle_checker_%d" % next(_NAMES), {"platform_health": model}
    )


def _schema():
    return json.loads(head._verified(SCHEMA_PATH))


def _vectors():
    return json.loads(head._verified(VECTORS_PATH))


def _pointer(*parts):
    return "".join("/" + str(part).replace("~", "~0").replace("/", "~1") for part in parts)


def _entry(service):
    """One valid service entry in 3a's field order (CONTRACT_305 section 3a forms)."""
    return {
        "service": service,
        "state": "READY",
        "version": "1.0.0",
        "digest": "sha256:" + "0" * 64,
        "lastConfirmed": "2026-12-08T11:00:00Z",
        "errors": {"class": "NONE", "count": 0},
    }


def _valid_read(model, count=1):
    """A valid read built from plain data (CONTRACT_305 section 3a)."""
    return {
        "schemaVersion": READ_ID,
        "organization": None,
        "projectedAt": "2026-12-08T12:00:00Z",
        "services": [_entry(model.SERVICES[index]) for index in range(count)],
    }


def _reader(overrides=None):
    """The checker's reader: era bytes, bound source bytes, or one served mutation."""
    served = dict(overrides or {})

    def read(path):
        key = str(path)
        if key in served:
            return served[key]
        if key in head.ERA_SHA256:
            return head._verified(key)
        if key in head.KEPT_SHA256:
            return head._bound_read(key, head.KEPT_SHA256[key])
        raise ValueError("oracle reader: a path outside the era and the sources")

    return read


def _codes(result):
    return [code for code, _message in result]


def _case(vectors, label):
    found = [case for case in vectors["cases"] if case["id"] == label]
    # CONTRACT_305 section 3d: one case per label
    assert len(found) == 1
    return found[0]


def _service_index(read, predicate):
    found = [index for index, entry in enumerate(read["services"]) if predicate(entry)]
    # CONTRACT_305 section 3d: one service entry carries the case's deviation
    assert len(found) == 1
    return found[0]


def _field_pointer(label, read):
    """The JSON pointer of the field 3d's text says the case adds or breaks, from its input."""
    if label == "PH-N-1":
        return _pointer("services", _service_index(read, lambda e: "message" in e), "message")
    if label == "PH-N-2a":
        # CONTRACT_305 section 3d: the envelope carries lastOutput
        assert "lastOutput" in read
        return _pointer("lastOutput")
    if label == "PH-N-2b":
        # CONTRACT_305 section 3d: the envelope carries document
        assert "document" in read
        return _pointer("document")
    if label == "PH-N-3":
        return _pointer("services", _service_index(read, lambda e: "customerId" in e), "customerId")
    if label == "PH-N-4a":
        # CONTRACT_305 section 3d: organization has a third field billingContact
        assert "billingContact" in read["organization"]
        return _pointer("organization", "billingContact")
    if label == "PH-N-4b":
        # CONTRACT_305 section 3d: organization as a bare string
        assert isinstance(read["organization"], str)
        return _pointer("organization")
    if label == "PH-N-5":
        index = _service_index(
            read,
            lambda e: isinstance(e.get("errors"), dict) and e["errors"].get("class") not in ERROR_CLASSES,
        )
        return _pointer("services", index, "errors", "class")
    if label == "PH-N-9":
        index = _service_index(
            read,
            lambda e: isinstance(e.get("digest"), str) and re.fullmatch(DIGEST_FORM, e["digest"]) is None,
        )
        return _pointer("services", index, "digest")
    if label == "PH-N-12":
        index = _service_index(
            read, lambda e: isinstance(e.get("version"), str) and e["version"].endswith("\n")
        )
        return _pointer("services", index, "version")
    return None


_CLOSED_DEFS = {"organization", "serviceHealth", "errors"}


def _string_nodes(node, schema):
    """Every subschema under node that admits a string; refs to the walked defs are skipped."""
    if not isinstance(node, dict):
        return
    ref = node.get("$ref")
    if ref is not None:
        name = ref.rsplit("/", 1)[-1]
        if name not in _CLOSED_DEFS:
            yield from _string_nodes(schema["$defs"][name], schema)
        return
    kind = node.get("type")
    kinds = kind if isinstance(kind, list) else [kind]
    if (
        "string" in kinds
        or isinstance(node.get("const"), str)
        or any(isinstance(item, str) for item in node.get("enum", []))
    ):
        yield node
    for key in ("oneOf", "anyOf", "allOf"):
        for sub in node.get(key, []):
            yield from _string_nodes(sub, schema)
    if "items" in node:
        yield from _string_nodes(node["items"], schema)


def _closed_objects(schema):
    return {
        "read": schema,
        "organization": schema["$defs"]["organization"],
        "serviceHealth": schema["$defs"]["serviceHealth"],
        "errors": schema["$defs"]["errors"],
    }


def _as_other(value):
    """Every string leaf of one class entry set to the class `other`."""
    if isinstance(value, str):
        return "other"
    if isinstance(value, list):
        return [_as_other(item) for item in value]
    if isinstance(value, dict):
        return {key: _as_other(item) for key, item in value.items()}
    return value


def _add_rider(node, marker):
    """Append a copy of the deepest list element that names marker; True when done."""
    if isinstance(node, dict):
        return any(_add_rider(item, marker) for item in node.values())
    if isinstance(node, list):
        for item in node:
            if _add_rider(item, marker):
                return True
        for item in node:
            if marker in json.dumps(item):
                node.append(copy.deepcopy(item))
                return True
    return False


@pytest.fixture(scope="module")
def catalog():
    names = current_catalog_names()
    return {
        name: head.safe_load(head.reviewed_bytes("task-packets/%s.yaml" % name)) for name in names
    }


# ================================================================ part 1: 3a


def test_part1_schema_id_and_read_schema_version():
    """CONTRACT_305 section 3a, OQ-C305-4: the schema's $id and the read's schemaVersion const."""
    schema = _schema()
    # CONTRACT_305 section 3a
    assert schema["$id"] == READ_ID
    # CONTRACT_305 section 3a
    assert schema["properties"]["schemaVersion"]["const"] == READ_ID


@pytest.mark.parametrize("name", ["read", "organization", "serviceHealth", "errors"])
def test_part1_objects_closed(name):
    """CONTRACT_305 section 3a (content-free rule; SCOPE-305 r0 2c): every object closed."""
    obj = _closed_objects(_schema())[name]
    # CONTRACT_305 section 3a: additionalProperties false
    assert obj["additionalProperties"] is False
    # CONTRACT_305 section 3a: every field required
    assert set(obj["properties"]) <= set(obj["required"])
    # CONTRACT_305 section 3a: no patternProperties
    assert "patternProperties" not in obj


def test_part1_services_one_array_of_service_health():
    """CONTRACT_305 section 3a: the read's one array, services, 1 to 28 serviceHealth items."""
    schema = _schema()
    services = schema["properties"]["services"]
    # CONTRACT_305 section 3a
    assert services["items"] == {"$ref": "#/$defs/serviceHealth"}
    # CONTRACT_305 section 3a: 1 to 28 items
    assert services["minItems"] == 1
    # CONTRACT_305 section 3a: 1 to 28 items
    assert services["maxItems"] == 28
    arrays = []
    for name, obj in _closed_objects(schema).items():
        for field, sub in obj["properties"].items():
            kind = sub.get("type")
            kinds = kind if isinstance(kind, list) else [kind]
            if "array" in kinds or "items" in sub:
                arrays.append((name, field))
    # CONTRACT_305 section 3a: the one array
    assert arrays == [("read", "services")]


def test_part1_no_free_string_but_organization_name():
    """CONTRACT_305 section 3a: every string but organization.name is a const, an enum or a pattern."""
    schema = _schema()
    free = []
    strings = []
    for name, obj in _closed_objects(schema).items():
        for field, sub in obj["properties"].items():
            for node in _string_nodes(sub, schema):
                strings.append((name, field))
                if (name, field) == ("organization", "name"):
                    continue
                if not any(key in node for key in ("const", "enum", "pattern")):
                    free.append((name, field))
    # CONTRACT_305 section 3a: every other string is a const, an enum or a pattern
    assert free == []
    # CONTRACT_305 section 3a: organization.name is a string field of the read
    assert ("organization", "name") in strings
    organization = schema["properties"]["organization"]
    # operator-stated: organization is oneOf its def and null
    assert len(organization["oneOf"]) == 2
    # CONTRACT_305 section 3a: an organization or null
    assert {"$ref": "#/$defs/organization"} in organization["oneOf"]
    # CONTRACT_305 section 3a: an organization or null
    assert {"type": "null"} in organization["oneOf"]
    name = schema["$defs"]["organization"]["properties"]["name"]
    # CONTRACT_305 section 3a: 1 to 128 characters
    assert name["minLength"] == 1
    # CONTRACT_305 section 3a: 1 to 128 characters
    assert name["maxLength"] == 128


def test_part1_version_pattern_is_three_parts_joined():
    """CONTRACT_305 section 3a, OQ-C305-3 with F1: one VERSION_PATTERN string, maxLength 64."""
    version = _schema()["$defs"]["serviceHealth"]["properties"]["version"]
    # CONTRACT_305 section 3a: 3a's three parts joined
    assert version["pattern"] == VERSION_PART_1 + VERSION_PART_2 + VERSION_PART_3
    # CONTRACT_305 section 3a: at most 64 characters
    assert version["maxLength"] == 64
    model = _model()
    # CONTRACT_305 section 3a and 3c: the model holds 3a's string itself
    assert model.VERSION_PATTERN == VERSION_PATTERN


@pytest.mark.parametrize(
    "value, accepted",
    [
        ("1.0.0-01", False),
        ("1.0.0-rc.01", False),
        ("1.0.0-0", True),
        ("1.0.0-0a", True),
        ("1.0.0-rc.1", True),
        ("1.0.0+001", True),
    ],
)
def test_part1_version_cases_through_the_model(value, accepted):
    """CONTRACT_305 section 3a (OQ-C305-3, F1) and 3c: one version changed in a valid read."""
    model = _model()
    read = _valid_read(model)
    read["services"][0]["version"] = value
    result = model.check_read(read)
    if accepted:
        # CONTRACT_305 section 3a: passes
        assert result == {"accept": True}
    else:
        # CONTRACT_305 section 3a (refused) and 3c (a pattern is SHAPE, the pointer named)
        assert result == {"refuse": "SHAPE", "pointer": "/services/0/version"}


# ================================================================ part 2: 3b


def test_part2_error_classes_in_order():
    """CONTRACT_305 section 3b, OQ-C305-2: the seven classes, in 3b's order."""
    model = _model()
    # CONTRACT_305 section 3b
    assert list(model.ERROR_CLASSES) == ERROR_CLASSES
    # CONTRACT_305 section 3a and 3b
    assert _schema()["$defs"]["errors"]["properties"]["class"]["enum"] == ERROR_CLASSES


def test_part2_error_pair_tie_and_none():
    """CONTRACT_305 section 3b (SCOPE-305 r0 2b): a tie goes to the earlier class; NONE with 0."""
    model = _model()
    # CONTRACT_305 section 3b: a tie goes to the earlier class
    assert model.error_pair({"TIMEOUT": 4, "DEPENDENCY": 4}) == {"class": "DEPENDENCY", "count": 4}
    # CONTRACT_305 section 3b: a tie goes to the earlier class
    assert model.error_pair({"INTERNAL": 2, "RESOURCE": 2, "CONFIGURATION": 1}) == {
        "class": "RESOURCE",
        "count": 2,
    }
    # CONTRACT_305 section 2 (the owner's S2): NONE with 0 when there were none
    assert model.error_pair({}) == {"class": "NONE", "count": 0}


def test_part2_organization_id_pattern():
    """CONTRACT_305 section 3a and 3b: the id pattern, settled; a dot is refused."""
    model = _model()
    # CONTRACT_305 section 3a and 3b
    assert model.ORGANIZATION_ID == ORGANIZATION_ID
    # CONTRACT_305 section 3a and 3b
    assert _schema()["$defs"]["organization"]["properties"]["id"]["pattern"] == ORGANIZATION_ID
    read = _valid_read(model)
    read["organization"] = {"id": "org-one_1", "name": "Org One"}
    # CONTRACT_305 section 3a: an organisation id of 2a's pattern passes
    assert model.check_read(copy.deepcopy(read)) == {"accept": True}
    read["organization"]["id"] = "org.one"
    # CONTRACT_305 section 3b (no dot) and 3c (SHAPE, the pointer named)
    assert model.check_read(read) == {"refuse": "SHAPE", "pointer": "/organization/id"}


# ================================================================ part 3: 3c


def test_part3_codes_services_states():
    """CONTRACT_305 section 3c: CODES, SERVICES and STATES against 3c, 3a and the schema."""
    model = _model()
    schema = _schema()
    service_health = schema["$defs"]["serviceHealth"]["properties"]
    # CONTRACT_305 section 3c: the six codes in order
    assert list(model.CODES) == CODES
    # CONTRACT_305 section 3a and 3c: 28 ids
    assert len(model.SERVICES) == 28
    # CONTRACT_305 section 3a and 3c: 28 distinct ids
    assert len(set(model.SERVICES)) == 28
    # CONTRACT_305 section 3a and 3c: the schema's service enum
    assert list(model.SERVICES) == service_health["service"]["enum"]
    # CONTRACT_305 section 3a and 3c: the nine states in order
    assert list(model.STATES) == STATES
    # CONTRACT_305 section 3a: the schema's state enum
    assert service_health["state"]["enum"] == STATES


def test_part3_valid_read_accepted():
    """CONTRACT_305 section 3c: check_read accepts a valid read with {"accept": True}."""
    model = _model()
    # CONTRACT_305 section 3c
    assert model.check_read(_valid_read(model)) == {"accept": True}
    # CONTRACT_305 section 3c
    assert model.check_read(_valid_read(model, 2)) == {"accept": True}


def test_part3_two_codes_earlier_code_wins():
    """CONTRACT_305 section 3c: the first refusal in CODES order."""
    model = _model()
    read = _valid_read(model, 2)
    read["services"][0]["errors"] = {"class": "NONE", "count": 2}
    read["services"][1]["digest"] = None
    result = model.check_read(read)
    # CONTRACT_305 section 3c: RELEASE_PAIR comes before ERROR_COUNT in CODES
    assert result.get("refuse") == "RELEASE_PAIR"
    # CONTRACT_305 section 3c: a refusal is not an accept
    assert "accept" not in result


@pytest.mark.parametrize(
    "faults, pointer",
    [
        ([("projectedAt",), ("services", 0, "digest")], "/projectedAt"),
        ([("services", 0, "version"), ("services", 0, "digest")], "/services/0/version"),
        ([("services", 0, "errors", "count"), ("services", 1, "state")], "/services/0/errors/count"),
    ],
)
def test_part3_two_shape_faults_first_in_document_order(faults, pointer):
    """CONTRACT_305 section 3c (CREAD F7): two SHAPE faults, the first pointer in document order."""
    model = _model()
    read = _valid_read(model, 2)
    broken = {
        "projectedAt": "2026-12-08 12:00",
        "digest": "md5:0",
        "version": "1.0",
        "count": -1,
        "state": "RUNNING",
    }
    for fault in reversed(faults):
        node = read
        for part in fault[:-1]:
            node = node[part]
        node[fault[-1]] = broken[fault[-1]]
    # CONTRACT_305 section 3c: SHAPE at the first pointer in document order
    assert model.check_read(read) == {"refuse": "SHAPE", "pointer": pointer}


# ================================================================ part 4: 3d


def test_part4_vectors_file_and_labels():
    """CONTRACT_305 section 3d: schemaVersion, 21 cases one per label, the polarity."""
    vectors = _vectors()
    # CONTRACT_305 section 3d
    assert vectors["schemaVersion"] == VECTORS_ID
    # CONTRACT_305 section 3d: 3 + 7 + 10 + 1 = 21 cases
    assert len(vectors["cases"]) == 21
    # CONTRACT_305 section 3d: one per label
    assert sorted(case["id"] for case in vectors["cases"]) == sorted(VECTOR_RESULTS)
    for case in vectors["cases"]:
        # CONTRACT_305 section 3d: POSITIVE exactly for the valid reads
        assert case["polarity"] == ("POSITIVE" if case["id"] in VALID_LABELS else "NEGATIVE")


@pytest.mark.parametrize("label", sorted(VECTOR_RESULTS))
def test_part4_vector_result_through_the_model(label):
    """CONTRACT_305 section 3d: each case's result from 3d's text for its label."""
    model = _model()
    case = _case(_vectors(), label)
    read = copy.deepcopy(case["input"])
    result = model.check_read(copy.deepcopy(read))
    code = VECTOR_RESULTS[label]
    if code is None:
        # CONTRACT_305 section 3d: a valid read is accepted
        assert result == {"accept": True}
        return
    pointer = _field_pointer(label, read)
    if pointer is None:
        # CONTRACT_305 section 3d: refused with its code
        assert result.get("refuse") == code
        # CONTRACT_305 section 3d: a refusal is not an accept
        assert "accept" not in result
    else:
        # CONTRACT_305 section 3d: SHAPE at the named field's pointer
        assert result == {"refuse": code, "pointer": pointer}


@pytest.mark.parametrize("label", REFUSAL_LABELS)
def test_part4_refusal_case_is_a_minimal_deviation(label):
    """CONTRACT_305 section 3d: with its rule disabled, each refusal case passes."""
    model = _model()
    case = _case(_vectors(), label)
    result = model.check_read(copy.deepcopy(case["input"]), disabled=(VECTOR_RESULTS[label],))
    # CONTRACT_305 section 3d: with its rule disabled it passes
    assert result == {"accept": True}


# ================================================================ part 5: 3f


def test_part5_checker_codes_and_live_pass():
    """CONTRACT_305 section 3f: the three codes in order; the live record passes."""
    model = _model()
    checker = _checker(model)
    # CONTRACT_305 section 3f
    assert list(checker.CODES) == CHECKER_CODES
    # CONTRACT_305 section 3g: the live record passes
    assert checker.check(_reader()) == []


def _record_extra_member():
    record = json.loads(head._verified(RECORD_PATH))
    record["oracleExtraMember"] = True
    return {RECORD_PATH: json.dumps(record, indent=2).encode() + b"\n"}


def _broken_pin():
    return {SCHEMA_PATH: head._verified(SCHEMA_PATH) + b"\n"}


def _model_imports_json():
    lines = head._verified(MODEL_PATH).split(b"\n")
    future = [i for i, line in enumerate(lines) if line.startswith(b"from __future__ import")]
    # CONTRACT_305 section 3c: the model imports __future__
    assert future
    lines.insert(future[0] + 1, b"import json")
    return {MODEL_PATH: b"\n".join(lines)}


def _catalogue_id_missing_from_enum():
    schema = _schema()
    enum = schema["$defs"]["serviceHealth"]["properties"]["service"]["enum"]
    del enum[-1]
    return {SCHEMA_PATH: json.dumps(schema, indent=2).encode() + b"\n"}


def _vector_expect_wrong():
    vectors = _vectors()
    _case(vectors, "PH-N-7")["expect"] = {"accept": True}
    return {VECTORS_PATH: json.dumps(vectors, indent=2).encode() + b"\n"}


@pytest.mark.parametrize(
    "build, code",
    [
        (_record_extra_member, "PH_RECORD"),
        (_broken_pin, "PH_BASIS"),
        (_model_imports_json, "PH_BASIS"),
        (_catalogue_id_missing_from_enum, "PH_BASIS"),
        (_vector_expect_wrong, "PH_VECTOR"),
    ],
)
def test_part5_checker_failing_cases(build, code):
    """CONTRACT_305 section 3f and 3g: each failing case gives its code."""
    model = _model()
    checker = _checker(model)
    result = checker.check(_reader(build()))
    # CONTRACT_305 section 3f and 3g
    assert code in _codes(result)


# ================================================================ part 6: section 4


@pytest.mark.parametrize(
    "name",
    [
        "validate_packet_files",
        "validate_platform_health_read",
        "validate_base_files",
        "validate_errata",
        "validate_registry",
        "validate_hunk_record",
    ],
)
def test_part6_validators_pass_live(name):
    """CONTRACT_305 section 4: each check passes on the era inputs."""
    getattr(head, name)()


def test_part6_validate_met_023_passes_on_current_catalog(catalog):
    """CONTRACT_305 sections 1 and 4: the head passes given the current catalog."""
    head.validate_met_023(dict(catalog))


def test_part6_authority_k0():
    """CONTRACT_305 sections 1, 4 and 5: the authority record's members."""
    authority = head.authority()
    # CONTRACT_305 sections 1 and 4: K = 0, no productPackets
    assert "productPackets" not in authority
    # CONTRACT_305 sections 1 and 4: K = 0, no comparator walk
    assert "productComparators" not in authority
    # CONTRACT_305 section 1
    assert authority["authorityPacket"] == "MET-023"
    # CONTRACT_305 section 1: the 333 YAMLs at aef52653
    assert len(authority["baselinePackets"]) == 333
    new_files = set(authority["newFiles"])
    # CONTRACT_305 section 4: the six members, the head test and hunk-classes/305.json
    assert set(SIX_MEMBERS + [HEAD_TEST_PATH, HUNK_CLASSES_305]) <= new_files
    # CONTRACT_305 section 5: the three index docs
    assert set(INDEX_DOCS) <= set(authority["changedFiles"])


def test_part6_catalog_peel(catalog):
    """CONTRACT_305 sections 1 and 4: the current catalog peels to the authority's era catalog."""
    era = head.historical_catalog(dict(catalog))
    # CONTRACT_305 section 1 (K = 0): the era catalog is the baseline packets
    assert sorted(era) == sorted(head.authority()["baselinePackets"])
    less = dict(catalog)
    del less[sorted(less)[0]]
    with pytest.raises(ValueError) as caught:
        head.historical_catalog(less)
    # operator-stated
    assert MSG_CATALOG in str(caught.value)


def _packet_files():
    return {path: head._verified(path) for path in head.PACKET_FILES}


def test_part6_v1_packet_files():
    """CONTRACT_305 sections 3 and 4: V1 refuses a changed byte and a missing file."""
    head.check_packet_files(_packet_files())
    files = _packet_files()
    changed = bytearray(files[RECORD_PATH])
    changed[0] ^= 1
    files[RECORD_PATH] = bytes(changed)
    with pytest.raises(ValueError) as caught:
        head.check_packet_files(files)
    # operator-stated
    assert str(caught.value) == MSG_V1_BYTES + RECORD_PATH
    files = _packet_files()
    del files[RECORD_PATH]
    with pytest.raises(ValueError) as caught:
        head.check_packet_files(files)
    # operator-stated
    assert str(caught.value) == MSG_V1_SIX


def _e1_inputs():
    members = {path: head._verified(path) for path in head.PACKET_FILES}
    after = {path: head.reviewed_bytes(path) for path in head.INDEX_BEFORE_SHA256}
    before = {path: head._undo_this_layer(path, after[path]) for path in after}
    kept = {path: head._bound_read(path, head.KEPT_SHA256[path]) for path in head.KEPT_SHA256}
    return members, before, after, kept


def _flip_first(raw):
    changed = bytearray(raw)
    changed[0] ^= 1
    return bytes(changed)


def _e1_missing_member(members, before, after, kept):
    del members[SCHEMA_PATH]


def _e1_member_byte(members, before, after, kept):
    members[SCHEMA_PATH] = _flip_first(members[SCHEMA_PATH])


def _e1_before(members, before, after, kept):
    path = sorted(before)[0]
    before[path] = before[path] + b"\n"


def _e1_after(members, before, after, kept):
    path = sorted(after)[0]
    after[path] = after[path] + b"\n"


def _e1_kept(members, before, after, kept):
    path = sorted(kept)[0]
    kept[path] = kept[path] + b"\n"


def test_part6_e1_live():
    """CONTRACT_305 sections 4 and 5: E1 passes on the live inputs."""
    head.check_platform_health_read(*_e1_inputs())


@pytest.mark.parametrize(
    "mutate, message",
    [
        (_e1_missing_member, MSG_E1_SIX),
        (_e1_member_byte, MSG_E1_NEW_BYTES),
        (_e1_before, MSG_E1_BEFORE),
        (_e1_after, MSG_E1_AFTER),
        (_e1_kept, MSG_E1_KEPT),
    ],
)
def test_part6_e1_refusals(mutate, message):
    """CONTRACT_305 sections 3, 4 and 5: E1 refuses each one-sided mutation."""
    members, before, after, kept = _e1_inputs()
    mutate(members, before, after, kept)
    with pytest.raises(ValueError) as caught:
        head.check_platform_health_read(members, before, after, kept)
    # operator-stated
    assert str(caught.value) == message


def test_part6_e2_base_files():
    """CONTRACT_305 section 4: E2 refuses a changed base byte and a base file in changed."""
    authority = head.authority()

    def inputs():
        files = {path: head._verified(path) for path in head.BASE_FILES}
        return files, copy.deepcopy(authority["changedFiles"]), copy.deepcopy(authority["newFiles"])

    head.check_base_files(*inputs())
    target = [path for path in sorted(head.BASE_FILES) if not _closed(path)][0]
    files, changed, new = inputs()
    files[target] = _flip_first(files[target])
    with pytest.raises(ValueError) as caught:
        head.check_base_files(files, changed, new)
    # operator-stated
    assert str(caught.value) == MSG_E2_BYTES
    files, changed, new = inputs()
    changed[target] = copy.deepcopy(changed[sorted(changed)[0]])
    with pytest.raises(ValueError) as caught:
        head.check_base_files(files, changed, new)
    # operator-stated
    assert str(caught.value) == MSG_E2_CHANGED


def test_part6_e3_errata():
    """CONTRACT_305 section 4: E3 refuses an other class on a changed file outside ERRATA_LINES."""
    record = json.loads(head.reviewed_bytes(head.HUNK_RECORD_PATH))
    changed = copy.deepcopy(head.authority()["changedFiles"])
    befores = {
        path: head._undo_this_layer(path, head.reviewed_bytes(path))
        for path in head.ERRATA_LINES
        if path in changed
    }
    head.check_errata(copy.deepcopy(record["classes"]), changed, befores)
    classes = copy.deepcopy(record["classes"])
    target = [
        path
        for path in sorted(classes)
        if path in changed and path not in head.ERRATA_LINES and not _closed(path)
    ][0]
    classes[target] = _as_other(classes[target])
    with pytest.raises(ValueError) as caught:
        head.check_errata(classes, changed, befores)
    # operator-stated
    assert str(caught.value) == MSG_E3


def test_part6_v4_registry():
    """CONTRACT_305 sections 4 and 5: V4 refuses a registry with one more MET-023/packet rider."""
    raw = head._verified(head.REGISTRY_PATH)
    briefs = {head.PACKET_BRIEF: head._verified(head.PACKET_BRIEF)}
    head.check_registry(raw, briefs)
    registry = json.loads(raw)
    # CONTRACT_305 section 5: the rider's series MET-023/packet
    assert _add_rider(registry, "MET-023/packet")
    mutated = json.dumps(registry, indent=2).encode() + b"\n"
    with pytest.raises(ValueError) as caught:
        head.check_registry(mutated, briefs)
    # operator-stated
    assert str(caught.value) == MSG_V4


def test_part6_v6_hunk_record():
    """CONTRACT_305 sections 1 and 4: V6's context at K = 0, refused when steps change."""
    raw = head.reviewed_bytes(head.HUNK_RECORD_PATH)
    record = json.loads(raw)
    context_record = record["hunkClassContext"]
    # operator-stated (K = 0, CONTRACT_305 section 1)
    assert context_record["steps"] == [1, 1]
    # operator-stated (K = 0, CONTRACT_305 section 1)
    assert context_record["countPairs"] == []
    authority = head.authority()
    changed = copy.deepcopy(authority["changedFiles"])
    afters = {path: head.reviewed_bytes(path) for path in changed}
    classify = head._era_rule(head.READER_PATH, head.READER_NAME).classify
    context = head._v24_context(authority, copy.deepcopy(context_record))
    head.check_hunk_record(raw, changed, afters, classify, context, head.HUNK_RULE_SHA256)
    mutated = copy.deepcopy(record)
    mutated["hunkClassContext"]["steps"] = [1, 2]
    with pytest.raises(ValueError) as caught:
        head.check_hunk_record(
            json.dumps(mutated).encode(), changed, afters, classify, context, head.HUNK_RULE_SHA256
        )
    # operator-stated
    assert str(caught.value) == MSG_V6
