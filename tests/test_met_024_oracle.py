"""D5a non-author oracle tests for MET-024 (DISCLOSURE-DATA-001), slot 306.

Owner decision D5a: a contract packet carries tests written outside the candidate by someone who is not its
builder. These tests are black-box tests. Every expected value is a literal taken from CONTRACT_306 r2 (sections
1, 3a, 3b, 3c, 3d, 3f, 4 and 5), SCOPE-306 r0, the MET-024 YAML (masked copy) or the operator-stated facts of the
D5a brief, each cited in a comment on the assert's line or the line above it. Repository files are fixtures only.

C18, the era-read rule: every repository file is read only through the head's era readers
(`head.reviewed_bytes`, `head._verified`, `head._bound_read`); the one listing is `current_catalog_names()`,
which lists names and reads no bytes. The head `scripts/validate_met_024.py` is the one module loaded by path;
the model and the validator reach this file only as era modules the head executes (`head._era_model`).
"""

from __future__ import annotations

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

_HEAD_NAME = "met_024_head_d5a_oracle_306"
_HEAD_SPEC = importlib.util.spec_from_file_location(_HEAD_NAME, ROOT / "scripts" / "validate_met_024.py")
head = importlib.util.module_from_spec(_HEAD_SPEC)
sys.modules[_HEAD_NAME] = head
_HEAD_SPEC.loader.exec_module(head)


def current_catalog_names():
    """The sorted stems of the current catalog's packet YAML names (names only, no bytes)."""
    return sorted(path.stem for path in (head.ROOT / "task-packets").glob("*.yaml"))


# ---------------------------------------------------------------------------------------------------------------
# Literals from CN (each cited where it is asserted)
# ---------------------------------------------------------------------------------------------------------------

MODEL_PATH = "scripts/disclosure_data.py"  # CONTRACT_306 section 3c
VALIDATOR_PATH = "scripts/validate_disclosure_data.py"  # CONTRACT_306 section 3f
SCHEMA_PATH = "architecture/disclosure-data/schema.json"  # CONTRACT_306 section 3a
VECTORS_PATH = "architecture/disclosure-data/vectors.json"  # CONTRACT_306 section 3d
RECORD_PATH = "architecture/disclosure-data/record.json"  # CONTRACT_306 section 3e

SCHEMA_ID = "harness.planeon.ai/disclosure-data/v1"  # CONTRACT_306 section 3a
VECTORS_VERSION = "harness.planeon.ai/disclosure-data-vectors/v1"  # CONTRACT_306 section 3d
ORIGINS = ["PERSON", "AGENT", "SYSTEM"]  # CONTRACT_306 section 3a
NOTICE_STATES = ["NOT_DELIVERED", "DELIVERED"]  # CONTRACT_306 section 3a
DATE_TIME = "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"  # CONTRACT_306 section 3a
ID_PATTERN = "^[a-z0-9][a-z0-9-]{0,31}/[1-9][0-9]{0,5}$"  # CONTRACT_306 section 3a
DIGEST_PATTERN = "^sha256:[0-9a-f]{64}$"  # CONTRACT_306 section 3a
CODES = ["SHAPE", "ORIGIN_CLIENT_SET", "NOTICE_CLIENT_SET", "ORIGIN_MISSING", "NOTICE_PAIR", "NOTICE_MOVE"]  # CONTRACT_306 section 3c
FLAG = "AGENT_BEFORE_NOTICE"  # CONTRACT_306 section 3b
VALIDATOR_CODES = ["DD_RECORD", "DD_BASIS", "DD_VECTOR"]  # CONTRACT_306 section 3f
ACCEPT = {"accept": True, "flags": []}  # CONTRACT_306 section 3b

SIX_MEMBERS = [  # CONTRACT_306 section 3 (3a-3g); MET-024 YAML
    "architecture/disclosure-data/schema.json",
    "architecture/disclosure-data/vectors.json",
    "architecture/disclosure-data/record.json",
    "scripts/disclosure_data.py",
    "scripts/validate_disclosure_data.py",
    "tests/test_disclosure_data.py",
]
INDEX_DOCS = [  # CONTRACT_306 section 4 and 5; MET-024 YAML
    "docs/MASTER_DEVELOPMENT_PLAN.md",
    "docs/repositories/00-harness-engineering.md",
    "task-packets/README.md",
]
HEAD_TEST = "tests/test_met_024.py"  # CONTRACT_306 section 4; MET-024 YAML
HUNK_CLASSES_306 = "architecture/chain-checkpoint/hunk-classes/306.json"  # CONTRACT_306 section 4
RIDER = "MET-024/packet"  # CONTRACT_306 section 5; operator-stated

# The vectors' labels and what 3d's text gives each: (check, polarity, code or flag)
VECTOR_TABLE = {  # CONTRACT_306 section 3d
    "V-1": ("SESSION", "POSITIVE", None),
    "V-2": ("SESSION", "POSITIVE", None),
    "V-3": ("SESSION", "POSITIVE", None),
    "V-4": ("CLIENT_BODY", "POSITIVE", None),
    "N-1": ("CLIENT_BODY", "NEGATIVE", "ORIGIN_CLIENT_SET"),
    "N-2": ("SESSION", "NEGATIVE", "ORIGIN_MISSING"),
    "N-3a": ("SESSION", "FLAGGED", "AGENT_BEFORE_NOTICE"),
    "N-3b": ("SESSION", "FLAGGED", "AGENT_BEFORE_NOTICE"),
    "N-4": ("SESSION", "NEGATIVE", "SHAPE"),
    "N-5a": ("SESSION", "NEGATIVE", "NOTICE_PAIR"),
    "N-5b": ("SESSION", "NEGATIVE", "NOTICE_PAIR"),
    "N-5c": ("SESSION", "NEGATIVE", "NOTICE_PAIR"),
    "N-5d": ("SESSION", "NEGATIVE", "NOTICE_PAIR"),
    "N-6a": ("SESSION", "NEGATIVE", "NOTICE_MOVE"),
    "N-6b": ("SESSION", "NEGATIVE", "NOTICE_MOVE"),
    "N-6c": ("SESSION", "NEGATIVE", "NOTICE_MOVE"),
    "N-7": ("CLIENT_BODY", "NEGATIVE", "NOTICE_CLIENT_SET"),
    "N-8a": ("SESSION", "NEGATIVE", "SHAPE"),
    "N-8b": ("SESSION", "NEGATIVE", "SHAPE"),
    "N-9": ("SESSION", "NEGATIVE", "SHAPE"),
    "N-10": ("SESSION", "NEGATIVE", "SHAPE"),
}
LABELS = list(VECTOR_TABLE)
RULED_LABELS = [label for label in LABELS if VECTOR_TABLE[label][2] is not None]

_NAMES = itertools.count(1)


def _fresh_name(kind):
    return f"d5a306_{kind}_{next(_NAMES)}"


def _closed_form():
    token = "w" + "0"
    return re.compile(r"(?:^|[_./\-])" + token + r"[34](?:[_./\-]|$)", re.IGNORECASE)


_CLOSED = _closed_form()


def _open_path(path):
    """True when a path taken from content passes the closed-token check."""
    return _CLOSED.search(str(path)) is None


def _pointer_token(key):
    return str(key).replace("~", "~0").replace("/", "~1")


def _ts(offset):
    """A fixed UTC instant: t0 is 2026-12-11T10:00:30Z; offset in whole seconds."""
    return f"2026-12-11T10:00:{30 + offset:02d}Z"


T0 = _ts(0)
DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64


def _line(seq, offset, origin):
    return {"seq": seq, "at": _ts(offset), "lineOrigin": origin}


def _not_delivered():
    return {"state": "NOT_DELIVERED", "deliveredAt": None, "wordingVersion": None}


def _delivered(at=T0, wid="ai-notice/1", digest=DIGEST_A):
    return {"state": "DELIVERED", "deliveredAt": at, "wordingVersion": {"id": wid, "digest": digest}}


def _session_v1():
    """3d's V-1 shape: NOT_DELIVERED then DELIVERED at t0, SYSTEM, AGENT and PERSON lines after t0."""
    return {
        "notices": [_not_delivered(), _delivered()],
        "lines": [_line(1, 1, "SYSTEM"), _line(2, 2, "AGENT"), _line(3, 3, "PERSON")],
    }


def _flag(index):
    return {"flag": FLAG, "pointer": f"/lines/{index}"}


# ---------------------------------------------------------------------------------------------------------------
# Fixtures (repository bytes through the head's era readers only)
# ---------------------------------------------------------------------------------------------------------------


@pytest.fixture
def model():
    return head._era_model(MODEL_PATH, _fresh_name("model"))


@pytest.fixture
def validator(model):
    return head._era_model(VALIDATOR_PATH, _fresh_name("validator"), imports={"disclosure_data": model})


@pytest.fixture
def schema():
    return json.loads(head._verified(SCHEMA_PATH))


@pytest.fixture
def vectors():
    return json.loads(head._verified(VECTORS_PATH))


@pytest.fixture(scope="module")
def authority():
    return head.authority()


@pytest.fixture(scope="module")
def catalog():
    return {
        name: head.safe_load(head.reviewed_bytes(f"task-packets/{name}.yaml"))
        for name in current_catalog_names()
    }


def _case(vectors, label):
    found = [case for case in vectors["cases"] if case["id"] == "DD-" + label]
    # CONTRACT_306 section 3d: one case per label
    assert len(found) == 1
    return found[0]


def _run(model, check, payload, disabled=()):
    if check == "SESSION":
        return model.check_session(copy.deepcopy(payload), disabled=disabled)
    return model.check_client_body(copy.deepcopy(payload), disabled=disabled)


def _reader(overrides=None):
    served = dict(overrides or {})

    def read(path):
        key = str(path)
        if key in served:
            return served[key]
        if key in head.ERA_SHA256:
            return head._verified(key)
        if key in head.KEPT_SHA256:
            return head._bound_read(key, head.KEPT_SHA256[key])
        raise ValueError("outside the reader's bound")

    return read


def _json_bytes(value):
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _flip(raw):
    changed = bytearray(raw)
    changed[0] ^= 0x01
    return bytes(changed)


# ---------------------------------------------------------------------------------------------------------------
# Part 1: section 3a, the two values and the client-body constraint
# ---------------------------------------------------------------------------------------------------------------


def test_schema_id_and_top_level(schema, model):
    """CONTRACT_306 section 3a: the schema's $id and SCHEMA_ID; the top level is the session check unit."""
    # CONTRACT_306 section 3a
    assert schema["$id"] == SCHEMA_ID
    # CONTRACT_306 section 3a
    assert model.SCHEMA_ID == SCHEMA_ID
    # CONTRACT_306 section 3a (the top level is session); operator-stated ($ref form)
    assert schema["$ref"] == "#/$defs/session"


def test_line_origin_enum(schema, model):
    """CONTRACT_306 section 3a: lineOrigin is an enum of the three origins, in order, equal to ORIGINS."""
    definition = schema["$defs"]["lineOrigin"]
    # operator-stated (an enum alone); CONTRACT_306 section 3a
    assert set(definition) == {"enum"}
    # CONTRACT_306 section 3a
    assert definition["enum"] == ORIGINS
    # CONTRACT_306 section 3a and 3c
    assert list(model.ORIGINS) == ORIGINS


def test_notice_state_enum(schema, model):
    """CONTRACT_306 section 3a: notice.state is an enum of the two states, in order, equal to NOTICE_STATES."""
    state = schema["$defs"]["notice"]["properties"]["state"]
    # CONTRACT_306 section 3a
    assert state["enum"] == NOTICE_STATES
    # CONTRACT_306 section 3a and 3c
    assert list(model.NOTICE_STATES) == NOTICE_STATES


CLOSED_DEFS = {  # CONTRACT_306 section 3a
    "line": {"seq", "at", "lineOrigin"},
    "wordingVersion": {"id", "digest"},
    "notice": {"state", "deliveredAt", "wordingVersion"},
    "session": {"notices", "lines"},
}


@pytest.mark.parametrize("name", sorted(CLOSED_DEFS))
def test_two_values_defs_closed(schema, name):
    """CONTRACT_306 section 3a: each of the two values' object defs is closed, every field required."""
    definition = schema["$defs"][name]
    # CONTRACT_306 section 3a; operator-stated (closed object form)
    assert definition["type"] == "object"
    # CONTRACT_306 section 3a
    assert definition["additionalProperties"] is False
    # CONTRACT_306 section 3a
    assert set(definition["properties"]) == CLOSED_DEFS[name]
    # CONTRACT_306 section 3a (every field required)
    assert set(definition["required"]) == set(definition["properties"])
    # CONTRACT_306 section 3a (no patternProperties)
    assert "patternProperties" not in definition


def _bounded(prop):
    if "$ref" in prop or "enum" in prop:
        return True
    if "oneOf" in prop:
        return all(_bounded(branch) for branch in prop["oneOf"])
    kind = prop.get("type")
    kinds = [kind] if isinstance(kind, str) else list(kind or [])
    if not kinds:
        return False
    if "string" in kinds and "pattern" not in prop:
        return False
    if "array" in kinds:
        return _bounded(prop.get("items", {}))
    return True


@pytest.mark.parametrize("name", sorted(CLOSED_DEFS))
def test_two_values_no_free_string(schema, name):
    """CONTRACT_306 section 3a: no free string; every string field is an enum or a pattern."""
    for field, prop in schema["$defs"][name]["properties"].items():
        # CONTRACT_306 section 3a (the content-free constraint)
        assert _bounded(prop), field


def test_patterns_are_contract_strings(schema, model):
    """CONTRACT_306 section 3a: the schema's and the model's patterns are 3a's strings."""
    defs = schema["$defs"]
    # CONTRACT_306 section 3a
    assert defs["line"]["properties"]["at"]["pattern"] == DATE_TIME
    # CONTRACT_306 section 3a; operator-stated (nullable string form)
    assert defs["notice"]["properties"]["deliveredAt"]["type"] == ["string", "null"]
    # CONTRACT_306 section 3a
    assert defs["notice"]["properties"]["deliveredAt"]["pattern"] == DATE_TIME
    # CONTRACT_306 section 3a and 3c
    assert model.DATE_TIME == DATE_TIME
    # CONTRACT_306 section 3a
    assert defs["wordingVersion"]["properties"]["id"]["pattern"] == ID_PATTERN
    # CONTRACT_306 section 3a and 3c
    assert model.ID_PATTERN == ID_PATTERN
    # CONTRACT_306 section 3a
    assert defs["wordingVersion"]["properties"]["digest"]["pattern"] == DIGEST_PATTERN
    # CONTRACT_306 section 3a and 3c
    assert model.DIGEST_PATTERN == DIGEST_PATTERN


def test_line_seq_bounds(schema):
    """CONTRACT_306 section 3a: line.seq is an integer from 1 to 2147483647."""
    seq = schema["$defs"]["line"]["properties"]["seq"]
    # CONTRACT_306 section 3a
    assert seq["type"] == "integer"
    # CONTRACT_306 section 3a
    assert seq["minimum"] == 1
    # CONTRACT_306 section 3a
    assert seq["maximum"] == 2147483647


def test_client_body_def(schema):
    """CONTRACT_306 section 3a: clientBody is an object with the two not-required constraints, no properties."""
    body = schema["$defs"]["clientBody"]
    # CONTRACT_306 section 3a
    assert body["type"] == "object"
    # CONTRACT_306 section 3a
    assert {"not": {"required": ["lineOrigin"]}} in body["allOf"]
    # CONTRACT_306 section 3a
    assert {"not": {"required": ["notice"]}} in body["allOf"]
    # CONTRACT_306 section 3a; operator-stated (no properties)
    assert "properties" not in body


CLIENT_BODIES = {
    # CONTRACT_306 section 3a and 3c: the codes and pointers
    "origin": ({"input": "hello", "lineOrigin": "AGENT"}, {"refuse": "ORIGIN_CLIENT_SET", "pointer": "/lineOrigin"}),
    "notice": ({"input": "hello", "notice": {"state": "DELIVERED"}}, {"refuse": "NOTICE_CLIENT_SET", "pointer": "/notice"}),
    "other": ({"input": "hello", "taskKind": "chat"}, ACCEPT),
}


@pytest.mark.parametrize("kind", sorted(CLIENT_BODIES))
def test_client_body_through_model(model, kind):
    """CONTRACT_306 section 3a and 3c: a client body carrying lineOrigin or notice is refused; else accepted."""
    body, expected = CLIENT_BODIES[kind]
    # CONTRACT_306 section 3a, 3b and 3c
    assert model.check_client_body(copy.deepcopy(body)) == expected


def test_trailing_newline_id_refused(model):
    """CONTRACT_306 section 3a (L9): an id followed by a newline is refused by the model as SHAPE."""
    session = _session_v1()
    session["notices"][1]["wordingVersion"]["id"] = "ai-notice/1\n"
    # CONTRACT_306 section 3a and 3d (N-10); 3c (pointer names the field)
    assert model.check_session(session) == {"refuse": "SHAPE", "pointer": "/notices/1/wordingVersion/id"}


# ---------------------------------------------------------------------------------------------------------------
# Part 2: section 3b, the flag, the line's fields and the check unit
# ---------------------------------------------------------------------------------------------------------------


def test_flag_not_delivered_flags_each_agent_line(model):
    """CONTRACT_306 section 3b: with the last notice NOT_DELIVERED each AGENT line is flagged, in order."""
    session = {
        "notices": [_not_delivered()],
        "lines": [_line(1, 1, "SYSTEM"), _line(2, 2, "AGENT"), _line(3, 3, "PERSON"), _line(4, 4, "AGENT")],
    }
    # CONTRACT_306 section 3b
    assert model.check_session(session) == {"accept": True, "flags": [_flag(1), _flag(3)]}


def test_flag_delivered_before_and_same_instant(model):
    """CONTRACT_306 section 3b: an AGENT line before deliveredAt is flagged; at the same instant it is not."""
    session = {
        "notices": [_not_delivered(), _delivered()],
        "lines": [
            _line(1, -1, "AGENT"),
            _line(2, -5, "SYSTEM"),
            _line(3, 0, "AGENT"),
            _line(4, -3, "PERSON"),
            _line(5, -2, "AGENT"),
            _line(6, 5, "AGENT"),
        ],
    }
    # CONTRACT_306 section 3b (document order; SYSTEM and PERSON never flagged)
    assert model.check_session(session) == {"accept": True, "flags": [_flag(0), _flag(4)]}


def test_refused_session_carries_no_flag(model):
    """CONTRACT_306 section 3b and 3g: a refusal precedes the flag; a refused session carries no flag."""
    session = {"notices": [_not_delivered()], "lines": [_line(1, 1, "AGENT"), _line(2, 2, "MODEL")]}
    result = model.check_session(session)
    # CONTRACT_306 section 3c (SHAPE: an enum)
    assert result.get("refuse") == "SHAPE"
    # CONTRACT_306 section 3b
    assert "flags" not in result
    # CONTRACT_306 section 3b
    assert "accept" not in result


def test_line_fields_are_three(schema):
    """CONTRACT_306 section 3b: the line's minimal fields are seq, at and lineOrigin."""
    line = schema["$defs"]["line"]
    # CONTRACT_306 section 3b
    assert set(line["properties"]) == {"seq", "at", "lineOrigin"}
    # CONTRACT_306 section 3b
    assert set(line["required"]) == {"seq", "at", "lineOrigin"}


def test_line_order_not_checked(model):
    """CONTRACT_306 section 3b: the order of seq and at is not checked (reverse order is accepted)."""
    session = {
        "notices": [_not_delivered(), _delivered()],
        "lines": [_line(3, 9, "PERSON"), _line(2, 5, "AGENT"), _line(1, 1, "SYSTEM")],
    }
    # CONTRACT_306 section 3b
    assert model.check_session(session) == ACCEPT


def test_current_record_is_last_notice(model):
    """CONTRACT_306 section 3b: the current record is the last of notices."""
    session = {"notices": [_not_delivered(), _delivered()], "lines": [_line(1, 2, "AGENT")]}
    # CONTRACT_306 section 3b (the last record is DELIVERED at t0, the line after it)
    assert model.check_session(session) == ACCEPT


def test_equal_consecutive_delivered_is_no_move(model):
    """CONTRACT_306 section 3b: two equal consecutive DELIVERED records are no move."""
    session = {
        "notices": [_not_delivered(), _delivered(), _delivered()],
        "lines": [_line(1, 1, "SYSTEM"), _line(2, 2, "AGENT")],
    }
    # CONTRACT_306 section 3b
    assert model.check_session(session) == ACCEPT


# ---------------------------------------------------------------------------------------------------------------
# Part 3: section 3c, the model
# ---------------------------------------------------------------------------------------------------------------


def test_codes_and_flags(model):
    """CONTRACT_306 section 3c: CODES are the six in order; FLAGS the one."""
    # CONTRACT_306 section 3c
    assert list(model.CODES) == CODES
    # CONTRACT_306 section 3c
    assert list(model.FLAGS) == [FLAG]


def _two_code_sessions():
    shape_late = _session_v1()
    del shape_late["lines"][0]["lineOrigin"]
    shape_late["lines"][2]["lineOrigin"] = "MODEL"
    missing_first = _session_v1()
    missing_first["notices"][1]["deliveredAt"] = None
    del missing_first["lines"][1]["lineOrigin"]
    pair_late = {
        "notices": [_delivered(), _not_delivered(), _not_delivered()],
        "lines": [_line(1, 1, "SYSTEM")],
    }
    pair_late["notices"][2]["wordingVersion"] = {"id": "ai-notice/1", "digest": DIGEST_A}
    return {
        # CONTRACT_306 section 3c: the earlier code in CODES order
        "shape-over-origin-missing": (shape_late, "SHAPE"),
        "origin-missing-over-notice-pair": (missing_first, "ORIGIN_MISSING"),
        "notice-pair-over-notice-move": (pair_late, "NOTICE_PAIR"),
    }


@pytest.mark.parametrize("kind", sorted(_two_code_sessions()))
def test_earlier_code_wins(model, kind):
    """CONTRACT_306 section 3c: a session with two faults under different codes is refused with the earlier code."""
    session, code = _two_code_sessions()[kind]
    # CONTRACT_306 section 3c
    assert model.check_session(session).get("refuse") == code


def _two_shape_sessions():
    across = _session_v1()
    across["notices"][1]["wordingVersion"]["digest"] = "sha256:XYZ"
    across["lines"][0]["at"] = "yesterday"
    lines = _session_v1()
    lines["lines"][0]["lineOrigin"] = "MODEL"
    lines["lines"][2]["seq"] = 0
    fields = _session_v1()
    fields["lines"][1]["at"] = "noon"
    fields["lines"][1]["lineOrigin"] = "USER"
    wording = _session_v1()
    wording["notices"][1]["wordingVersion"]["id"] = "Ai-notice/1"
    wording["notices"][1]["wordingVersion"]["digest"] = "md5:00"
    return {
        # CONTRACT_306 section 3c: the first in document order (3a's field order, items by index)
        "notices-before-lines": (across, "/notices/1/wordingVersion/digest"),
        "lines-by-index": (lines, "/lines/0/lineOrigin"),
        "line-fields-in-order": (fields, "/lines/1/at"),
        "wording-fields-in-order": (wording, "/notices/1/wordingVersion/id"),
    }


@pytest.mark.parametrize("kind", sorted(_two_shape_sessions()))
def test_two_shape_faults_first_in_document_order(model, kind):
    """CONTRACT_306 section 3c: with two SHAPE faults the pointer is the first in document order."""
    session, pointer = _two_shape_sessions()[kind]
    # CONTRACT_306 section 3c
    assert model.check_session(session) == {"refuse": "SHAPE", "pointer": pointer}


def _pair_both_sessions():
    delivered = {"notices": [_not_delivered(), _delivered()], "lines": []}
    delivered["notices"][1]["deliveredAt"] = None
    delivered["notices"][1]["wordingVersion"] = None
    not_delivered = {"notices": [_not_delivered()], "lines": []}
    not_delivered["notices"][0]["deliveredAt"] = T0
    not_delivered["notices"][0]["wordingVersion"] = {"id": "ai-notice/1", "digest": DIGEST_A}
    return {
        # CONTRACT_306 section 3c: deliveredAt before wordingVersion
        "delivered-both-null": (delivered, "/notices/1/deliveredAt"),
        "not-delivered-both-set": (not_delivered, "/notices/0/deliveredAt"),
    }


@pytest.mark.parametrize("kind", sorted(_pair_both_sessions()))
def test_notice_pair_points_at_delivered_at(model, kind):
    """CONTRACT_306 section 3c: a NOTICE_PAIR fault on both fields points at deliveredAt."""
    session, pointer = _pair_both_sessions()[kind]
    # CONTRACT_306 section 3c
    assert model.check_session(session) == {"refuse": "NOTICE_PAIR", "pointer": pointer}


def _named_pointer_sessions():
    missing = _session_v1()
    del missing["lines"][2]["lineOrigin"]
    back = {"notices": [_not_delivered(), _delivered(), _not_delivered()], "lines": []}
    other_time = {"notices": [_not_delivered(), _delivered(), _delivered(at=_ts(4))], "lines": []}
    other_wording = {"notices": [_not_delivered(), _delivered(), _delivered(wid="ai-notice/2", digest=DIGEST_B)], "lines": []}
    return {
        # CONTRACT_306 section 3c: ORIGIN_MISSING the line; NOTICE_MOVE the record that moves
        "origin-missing": (missing, {"refuse": "ORIGIN_MISSING", "pointer": "/lines/2"}),
        "move-back": (back, {"refuse": "NOTICE_MOVE", "pointer": "/notices/2"}),
        "second-delivery-time": (other_time, {"refuse": "NOTICE_MOVE", "pointer": "/notices/2"}),
        "second-delivery-wording": (other_wording, {"refuse": "NOTICE_MOVE", "pointer": "/notices/2"}),
    }


@pytest.mark.parametrize("kind", sorted(_named_pointer_sessions()))
def test_named_pointers(model, kind):
    """CONTRACT_306 section 3c: the pointers 3c names for ORIGIN_MISSING and NOTICE_MOVE."""
    session, expected = _named_pointer_sessions()[kind]
    # CONTRACT_306 section 3c
    assert model.check_session(session) == expected


# ---------------------------------------------------------------------------------------------------------------
# Part 4: section 3d, the vectors
# ---------------------------------------------------------------------------------------------------------------


def test_vectors_version_and_labels(vectors):
    """CONTRACT_306 section 3d: the vectors' schemaVersion and 21 cases, one per label."""
    # CONTRACT_306 section 3d
    assert vectors["schemaVersion"] == VECTORS_VERSION
    ids = [case["id"] for case in vectors["cases"]]
    # CONTRACT_306 section 3d (21 cases)
    assert len(ids) == 21
    # CONTRACT_306 section 3d; operator-stated (DD- and the label)
    assert sorted(ids) == sorted("DD-" + label for label in LABELS)


@pytest.mark.parametrize("label", LABELS)
def test_vector_check_and_polarity(vectors, label):
    """CONTRACT_306 section 3d: each case's check and polarity."""
    case = _case(vectors, label)
    check, polarity, _rule = VECTOR_TABLE[label]
    # CONTRACT_306 section 3d (CLIENT_BODY exactly for a client body)
    assert case["check"] == check
    # CONTRACT_306 section 3d and 3b
    assert case["polarity"] == polarity


def _first_index(items, predicate):
    found = [index for index, item in enumerate(items) if predicate(item)]
    # CONTRACT_306 section 3d (a minimal deviation: one field, line or record)
    assert found
    return found[0]


def _pair_broken(notice):
    delivered = notice.get("state") == "DELIVERED"
    return (notice.get("deliveredAt") is not None) != delivered or (notice.get("wordingVersion") is not None) != delivered


def _moves(notices, index):
    if index == 0:
        return False
    before, after = notices[index - 1], notices[index]
    return before.get("state") == "DELIVERED" and (after.get("state") == "NOT_DELIVERED" or after != before)


def _expected_refusal(label, payload):
    code = VECTOR_TABLE[label][2]
    if label == "N-1":
        # CONTRACT_306 section 3d (lineOrigin AGENT)
        assert payload.get("lineOrigin") == "AGENT"
        return {"refuse": code, "pointer": "/lineOrigin"}  # CONTRACT_306 section 3c
    if label == "N-7":
        # CONTRACT_306 section 3d
        assert "notice" in payload
        return {"refuse": code, "pointer": "/notice"}  # CONTRACT_306 section 3c
    notices, lines = payload["notices"], payload["lines"]
    if label == "N-2":
        index = _first_index(lines, lambda line: "lineOrigin" not in line)
        return {"refuse": code, "pointer": f"/lines/{index}"}  # CONTRACT_306 section 3c
    if label == "N-4":
        index = _first_index(lines, lambda line: line.get("lineOrigin") not in ORIGINS)
        # CONTRACT_306 section 3d (MODEL)
        assert lines[index]["lineOrigin"] == "MODEL"
        return {"refuse": code, "pointer": f"/lines/{index}/lineOrigin"}  # CONTRACT_306 section 3c
    if label in ("N-5a", "N-5b", "N-5c", "N-5d"):
        index = _first_index(notices, _pair_broken)
        field = {"N-5a": "deliveredAt", "N-5b": "wordingVersion", "N-5c": "wordingVersion", "N-5d": "deliveredAt"}[label]
        return {"refuse": code, "pointer": f"/notices/{index}/{field}"}  # CONTRACT_306 section 3c and 3d
    if label in ("N-6a", "N-6b", "N-6c"):
        index = next(i for i in range(len(notices)) if _moves(notices, i))
        return {"refuse": code, "pointer": f"/notices/{index}"}  # CONTRACT_306 section 3c
    if label == "N-8a":
        index = _first_index(
            notices,
            lambda n: isinstance(n.get("wordingVersion"), dict)
            and re.fullmatch(DIGEST_PATTERN, n["wordingVersion"]["digest"]) is None,
        )
        return {"refuse": code, "pointer": f"/notices/{index}/wordingVersion/digest"}  # CONTRACT_306 section 3d
    if label in ("N-8b", "N-10"):
        index = _first_index(
            notices,
            lambda n: isinstance(n.get("wordingVersion"), dict)
            and re.fullmatch(ID_PATTERN, n["wordingVersion"]["id"]) is None,
        )
        if label == "N-10":
            wid = notices[index]["wordingVersion"]["id"]
            # CONTRACT_306 section 3d (a valid id followed by a newline)
            assert wid.endswith("\n") and re.fullmatch(ID_PATTERN, wid[:-1]) is not None
        return {"refuse": code, "pointer": f"/notices/{index}/wordingVersion/id"}  # CONTRACT_306 section 3d
    if label == "N-9":
        fields = {"state", "deliveredAt", "wordingVersion"}
        index = _first_index(notices, lambda n: set(n) - fields)
        extra = sorted(set(notices[index]) - fields)
        # CONTRACT_306 section 3d (an extra field on the notice)
        assert len(extra) == 1
        return {"refuse": code, "pointer": f"/notices/{index}/{_pointer_token(extra[0])}"}  # CONTRACT_306 section 3d
    raise AssertionError(label)


def _expected_flags(payload):
    current = payload["notices"][-1]
    flagged = []
    for index, line in enumerate(payload["lines"]):
        if line.get("lineOrigin") != "AGENT":
            continue
        if current["state"] == "NOT_DELIVERED" or line["at"] < current["deliveredAt"]:
            flagged.append(_flag(index))
    # CONTRACT_306 section 3d (one AGENT_BEFORE_NOTICE flag at its AGENT line)
    assert len(flagged) == 1
    return flagged


@pytest.mark.parametrize("label", LABELS)
def test_vector_result(model, vectors, label):
    """CONTRACT_306 section 3d: each vector's result through the model, pointers built from its input."""
    case = _case(vectors, label)
    check, polarity, _rule = VECTOR_TABLE[label]
    got = _run(model, check, case["input"])
    if polarity == "POSITIVE":
        # CONTRACT_306 section 3d (accepted, no flag)
        assert got == ACCEPT
    elif polarity == "FLAGGED":
        # CONTRACT_306 section 3d and 3b
        assert got == {"accept": True, "flags": _expected_flags(case["input"])}
    else:
        # CONTRACT_306 section 3d and 3c
        assert got == _expected_refusal(label, case["input"])


@pytest.mark.parametrize("label", RULED_LABELS)
def test_vector_isolation(model, vectors, label):
    """CONTRACT_306 section 3d: with its rule disabled each refusal or flag case passes with no flag."""
    case = _case(vectors, label)
    check, _polarity, rule = VECTOR_TABLE[label]
    # CONTRACT_306 section 3d
    assert _run(model, check, case["input"], disabled=(rule,)) == ACCEPT


# ---------------------------------------------------------------------------------------------------------------
# Part 5: section 3f, the validator
# ---------------------------------------------------------------------------------------------------------------


def test_validator_codes(validator):
    """CONTRACT_306 section 3f: the validator's three codes, in order."""
    # CONTRACT_306 section 3f
    assert list(validator.CODES) == VALIDATOR_CODES


def test_validator_passes_live(validator):
    """CONTRACT_306 section 3f: the live record passes."""
    # CONTRACT_306 section 3f; operator-stated ([] when the record passes)
    assert validator.check(_reader()) == []


def _record_extra():
    record = json.loads(head._verified(RECORD_PATH))
    record["d5aExtraMember"] = 1
    return {RECORD_PATH: _json_bytes(record)}


def _broken_pin():
    return {SCHEMA_PATH: head._verified(SCHEMA_PATH) + b" "}


def _model_imports_json():
    return {MODEL_PATH: head._verified(MODEL_PATH) + b"\nimport json\n"}


def _origin_dropped():
    schema = json.loads(head._verified(SCHEMA_PATH))
    schema["$defs"]["lineOrigin"]["enum"] = schema["$defs"]["lineOrigin"]["enum"][:-1]
    return {SCHEMA_PATH: _json_bytes(schema)}


def _wrong_expect():
    vectors = json.loads(head._verified(VECTORS_PATH))
    for case in vectors["cases"]:
        if case["id"] == "DD-V-1":
            case["expect"] = {"refuse": "SHAPE", "pointer": "/lines/0"}
    return {VECTORS_PATH: _json_bytes(vectors)}


VALIDATOR_FAILURES = {
    # CONTRACT_306 section 3f; operator-stated (the codes per failing case)
    "record-extra-member": (_record_extra, "DD_RECORD"),
    "broken-pin": (_broken_pin, "DD_BASIS"),
    "model-imports-json": (_model_imports_json, "DD_BASIS"),
    "schema-origin-dropped": (_origin_dropped, "DD_BASIS"),
    "vector-wrong-expect": (_wrong_expect, "DD_VECTOR"),
}


@pytest.mark.parametrize("kind", sorted(VALIDATOR_FAILURES))
def test_validator_failing_case(validator, kind):
    """CONTRACT_306 section 3f: each failing case yields its code."""
    build, code = VALIDATOR_FAILURES[kind]
    codes = [pair[0] for pair in validator.check(_reader(build()))]
    # CONTRACT_306 section 3f
    assert code in codes


# ---------------------------------------------------------------------------------------------------------------
# Part 6: sections 1 and 4, the head and its authority
# ---------------------------------------------------------------------------------------------------------------


def test_authority_k0_form(authority):
    """CONTRACT_306 sections 1 and 4: the authority's K = 0 form, its baseline and its file maps."""
    # CONTRACT_306 section 1 and 4 (K = 0: no productPackets)
    assert "productPackets" not in authority
    # CONTRACT_306 section 1 (no comparator walk)
    assert "productComparators" not in authority
    # MET-024 YAML; operator-stated
    assert authority["authorityPacket"] == "MET-024"
    # CONTRACT_306 section 1 (the 334 YAMLs at f2e73594)
    assert len(authority["baselinePackets"]) == 334
    # MET-024 YAML (334 immutable packets including MET-023); CONTRACT_306 section 1
    assert "MET-023" in authority["baselinePackets"] and "MET-024" not in authority["baselinePackets"]
    new_keys = set(authority["newFiles"])
    # CONTRACT_306 section 4
    assert set(SIX_MEMBERS) <= new_keys
    # CONTRACT_306 section 4
    assert HEAD_TEST in new_keys and HUNK_CLASSES_306 in new_keys
    # CONTRACT_306 section 4
    assert set(INDEX_DOCS) <= set(authority["changedFiles"])


def test_historical_catalog_peels_to_baseline(authority, catalog):
    """CONTRACT_306 sections 1 and 4: the current catalog peels to the authority's baselinePackets ids."""
    era = head.historical_catalog(dict(catalog))
    # CONTRACT_306 section 1; operator-stated (the era catalog is the authority's baselinePackets ids)
    assert set(era) == set(authority["baselinePackets"])


def test_historical_catalog_refuses_loss(authority, catalog):
    """CONTRACT_306 section 4: the current catalog less one id is refused."""
    dropped = sorted(set(catalog) & set(authority["baselinePackets"]))[0]
    packets = {name: payload for name, payload in catalog.items() if name != dropped}
    # operator-stated
    with pytest.raises(ValueError, match=re.escape("unexpected packet addition or loss")):
        head.historical_catalog(packets)


def test_validate_met_024_passes(catalog):
    """CONTRACT_306 section 4: the head's whole check passes on the current catalog."""
    # CONTRACT_306 section 4 (passes: no ValueError)
    head.validate_met_024(dict(catalog))


def _packet_files():
    return {path: head._verified(path) for path in head.PACKET_FILES}


def test_v1_passes():
    """CONTRACT_306 section 4: V1 passes on the live packet files."""
    # CONTRACT_306 section 4 (passes: no ValueError)
    head.validate_packet_files()
    head.check_packet_files(_packet_files())


@pytest.mark.parametrize("kind", ["byte-changed", "file-missing"])
def test_v1_refuses(kind):
    """CONTRACT_306 section 4: V1 refuses a changed byte and a missing file."""
    files = _packet_files()
    target = sorted(files)[0]
    if kind == "byte-changed":
        files[target] = _flip(files[target])
        message = "MET-024 V1 a packet file's bytes equal its pinned digest: " + target  # operator-stated
    else:
        del files[target]
        message = "MET-024 V1 the packet files are exactly the six"  # operator-stated
    # operator-stated
    with pytest.raises(ValueError, match=re.escape(message)):
        head.check_packet_files(files)


def _e1_inputs():
    members = {path: head._verified(path) for path in head.PACKET_FILES}
    after = {path: head.reviewed_bytes(path) for path in head.INDEX_BEFORE_SHA256}
    before = {path: head._undo_this_layer(path, after[path]) for path in after}
    kept = {path: head._bound_read(path, head.KEPT_SHA256[path]) for path in head.KEPT_SHA256}
    return members, before, after, kept


def test_e1_passes():
    """CONTRACT_306 sections 3 and 4: E1 passes on the live members, index docs and kept sources."""
    # CONTRACT_306 section 4 (passes: no ValueError)
    head.validate_disclosure_data()
    head.check_disclosure_data(*_e1_inputs())


E1_KEPT_MESSAGE = "MET-024 E1 runtime.experience.md and " + "services" + ".yaml" + " are unchanged"  # operator-stated
E1_CASES = {
    # operator-stated (the messages)
    "member-missing": "MET-024 E1 the six new files",
    "member-byte-changed": "MET-024 E1 the new files' bytes are the reviewed ones",
    "before-not-base": "MET-024 E1 the index docs' before bytes are the base's",
    "after-changed": "MET-024 E1 the index docs' after bytes are the reviewed ones",
    "kept-changed": E1_KEPT_MESSAGE,
}


@pytest.mark.parametrize("kind", sorted(E1_CASES))
def test_e1_refuses(kind):
    """CONTRACT_306 sections 3 and 4: E1 refuses each one-sided mutation with its message."""
    members, before, after, kept = _e1_inputs()
    if kind == "member-missing":
        del members[sorted(members)[0]]
    elif kind == "member-byte-changed":
        target = sorted(members)[0]
        members[target] = _flip(members[target])
    elif kind == "before-not-base":
        target = sorted(before)[0]
        before[target] = before[target] + b"\n"
    elif kind == "after-changed":
        target = sorted(after)[0]
        after[target] = after[target] + b"\n"
    else:
        target = sorted(kept)[0]
        kept[target] = kept[target] + b"\n"
    # operator-stated
    with pytest.raises(ValueError, match=re.escape(E1_CASES[kind])):
        head.check_disclosure_data(members, before, after, kept)


def _base_files():
    return {path: head._verified(path) for path in head.BASE_FILES}


def test_e2_passes(authority):
    """CONTRACT_306 section 4: E2 passes; the base files keep their base bytes."""
    # CONTRACT_306 section 4 (passes: no ValueError)
    head.validate_base_files()
    head.check_base_files(_base_files(), authority["changedFiles"], authority["newFiles"])


@pytest.mark.parametrize("kind", ["byte-changed", "named-in-changed"])
def test_e2_refuses(authority, kind):
    """CONTRACT_306 section 4: E2 refuses a changed base byte and a base file named in changed."""
    files = _base_files()
    target = next(path for path in sorted(files) if _open_path(path))
    changed = dict(authority["changedFiles"])
    if kind == "byte-changed":
        files[target] = _flip(files[target])
        message = "MET-024 E2 the base files equal their base bytes"  # operator-stated
    else:
        changed[target] = copy.deepcopy(next(iter(authority["changedFiles"].values())))
        message = "MET-024 E2 this step changes no base file"  # operator-stated
    # operator-stated
    with pytest.raises(ValueError, match=re.escape(message)):
        head.check_base_files(files, changed, authority["newFiles"])


def _e3_inputs(authority):
    classes = json.loads(head.reviewed_bytes(head.HUNK_RECORD_PATH))["classes"]
    changed = authority["changedFiles"]
    befores = {
        path: head._undo_this_layer(path, head.reviewed_bytes(path))
        for path in head.ERRATA_LINES
        if path in changed
    }
    return classes, changed, befores


def test_e3_passes(authority):
    """CONTRACT_306 section 4: E3 passes on the live hunk classes."""
    # CONTRACT_306 section 4 (passes: no ValueError)
    head.validate_errata()
    head.check_errata(*_e3_inputs(authority))


def _all_other(value):
    if isinstance(value, str):
        return "other"
    if isinstance(value, list):
        return [_all_other(item) for item in value]
    if isinstance(value, dict):
        return {key: _all_other(item) for key, item in value.items()}
    return value


def test_e3_refuses_other_outside_errata(authority):
    """CONTRACT_306 section 4: an other class on a changed file outside ERRATA_LINES is refused."""
    classes, changed, befores = _e3_inputs(authority)
    target = next(
        path
        for path in sorted(changed)
        if path in classes and path not in head.ERRATA_LINES and _open_path(path)
    )
    mutated = copy.deepcopy(classes)
    mutated[target] = _all_other(mutated[target])
    # operator-stated
    with pytest.raises(ValueError, match=re.escape("MET-024 E3 class-other hunks fall only on the named files")):
        head.check_errata(mutated, changed, befores)


def _registry_inputs():
    raw = head._verified(head.REGISTRY_PATH)
    briefs = {head.PACKET_BRIEF: head._verified(head.PACKET_BRIEF)}
    return raw, briefs


def _holds_rider(item):
    if isinstance(item, str):
        return RIDER in item
    if isinstance(item, dict):
        return any(isinstance(value, str) and RIDER in value for value in item.values())
    return False


def _add_rider(value):
    if isinstance(value, list):
        for item in value:
            if _holds_rider(item):
                value.append(copy.deepcopy(item))
                return True
        return any(_add_rider(item) for item in value)
    if isinstance(value, dict):
        return any(_add_rider(item) for item in value.values())
    return False


def test_v4_passes():
    """CONTRACT_306 section 5: V4 passes; the registry differs from the base by the MET-024 rider."""
    # CONTRACT_306 section 5 (passes: no ValueError)
    head.validate_registry()
    head.check_registry(*_registry_inputs())


def test_v4_refuses_second_rider():
    """CONTRACT_306 section 5: a registry with one more MET-024/packet rider is refused."""
    raw, briefs = _registry_inputs()
    registry = json.loads(raw)
    added = _add_rider(registry)
    # CONTRACT_306 section 5 (the registry holds the MET-024/packet rider)
    assert added
    message = (  # operator-stated
        "the registry differs from the base by exactly the MET-024 packet rider, pinning the generic packet brief"
    )
    # operator-stated
    with pytest.raises(ValueError, match=re.escape(message)):
        head.check_registry(_json_bytes(registry), briefs)


def _v6_inputs(authority):
    raw = head.reviewed_bytes(head.HUNK_RECORD_PATH)
    record = json.loads(raw)
    afters = {path: head.reviewed_bytes(path) for path in authority["changedFiles"]}
    classify = head._era_rule(head.READER_PATH, head.READER_NAME).classify
    context = head._v24_context(head.authority(), record["hunkClassContext"])
    return raw, record, afters, classify, context


def test_v6_context_and_passes(authority):
    """CONTRACT_306 sections 1 and 4: the hunk-class record's K = 0 context; V6 passes."""
    raw, record, afters, classify, context = _v6_inputs(authority)
    # operator-stated; CONTRACT_306 section 1 (K = 0)
    assert record["hunkClassContext"]["steps"] == [1, 1]
    # operator-stated; CONTRACT_306 section 1 (K = 0)
    assert record["hunkClassContext"]["countPairs"] == []
    # CONTRACT_306 section 4 (passes: no ValueError)
    head.validate_hunk_record()
    head.check_hunk_record(raw, authority["changedFiles"], afters, classify, context, head.HUNK_RULE_SHA256)


def test_v6_refuses_changed_steps(authority):
    """CONTRACT_306 section 4: V6 refuses a record whose steps change."""
    _raw, record, afters, classify, context = _v6_inputs(authority)
    mutated = copy.deepcopy(record)
    mutated["hunkClassContext"]["steps"] = [2, 1]
    # operator-stated
    with pytest.raises(ValueError, match=re.escape("MET-024 V6 the hunk-class record's context is this step's names")):
        head.check_hunk_record(
            _json_bytes(mutated), authority["changedFiles"], afters, classify, context, head.HUNK_RULE_SHA256
        )
