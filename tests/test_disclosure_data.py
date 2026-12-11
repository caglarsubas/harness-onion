"""MET-024 (DISCLOSURE-DATA-001): the disclosure data (each stream line's origin, set by the server, and the session's
AI-notice record with its wording version), its vectors, its reference model and its checker.

The live record passes the checker (scripts/validate_disclosure_data.py, DD_RECORD to DD_VECTOR) and validates against
its definition in the schema (architecture/disclosure-data/schema.json, JSON Schema draft 2020-12, with the
repository's pinned jsonschema), as do the vectors; the schema and the model (scripts/disclosure_data.py) agree on
every vector (CONTRACT_306 r2 section 3g), the schema taken at the definition the case's check selects (SESSION cases
against the top level, CLIENT_BODY cases against #/$defs/clientBody): the valid cases pass both with no flag; N-4,
N-8a, N-8b and N-9 are refused by the schema and by the model as SHAPE at the named pointer; N-1 and N-7 by the
schema's clientBody and by the model as ORIGIN_CLIENT_SET and NOTICE_CLIENT_SET; N-2 by the schema's line and by the
model as ORIGIN_MISSING; N-5a-d and N-6a-c pass the schema and are refused by the model with their codes; N-3a and
N-3b pass the schema and are accepted by the model with their one flag; N-10 (an id with a trailing newline) is the
model's alone: Python jsonschema applies `pattern` with re.search, so no jsonschema refusal is claimed for it. A
vector's pointer is compared with the model's result only, never with jsonschema's error path. Then each code and the
flag fire on their vectors and on no valid case, each refusal and flag case passes with its rule disabled, the codes
run in their order, a refusal precedes the flag, two equal consecutive records are no move, the pointer is the first
in document order, the id pattern, the two values closed with no free string, in-memory failing cases for each
checker code, and the two sources unchanged. Every case mutates a copy of the live bytes behind an injected reader;
no file is written."""
import copy
import hashlib
import importlib.util
import json
import re
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DD = _load("scripts/validate_disclosure_data.py", "validate_disclosure_data_under_test")
MODEL = _load("scripts/disclosure_data.py", "disclosure_data_under_test")
READ = DD.disk_reader(ROOT)
RECORD = json.loads(READ(DD.RECORD_PATH))
SCHEMA = json.loads(READ(DD.SCHEMA_PATH))
VECTORS = json.loads(READ(DD.VECTORS_PATH))
CASES = {c["id"]: c for c in VECTORS["cases"]}
VALID = ("DD-V-1", "DD-V-2", "DD-V-3", "DD-V-4")
SCHEMA_SHAPE = ("DD-N-4", "DD-N-8a", "DD-N-8b", "DD-N-9")
CLIENT_SET = ("DD-N-1", "DD-N-7")
MISSING = ("DD-N-2",)
RULE_NEGATIVES = ("DD-N-5a", "DD-N-5b", "DD-N-5c", "DD-N-5d", "DD-N-6a", "DD-N-6b", "DD-N-6c")
FLAGGED = ("DD-N-3a", "DD-N-3b")
MODEL_ONLY = ("DD-N-10",)
VALUES = ("lineOrigin", "line", "wordingVersion", "notice", "session")
ACCEPT = {"accept": True, "flags": []}
EARLY = "2026-12-11T08:59:59Z"


def _bytes(value):
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _reader(record=None, vectors=None, files=None):
    """A reader over the live bytes with overrides; every overridden file the record pins is re-pinned."""
    record = copy.deepcopy(RECORD if record is None else record)
    over = dict(files or {})
    if vectors is not None:
        over[DD.VECTORS_PATH] = _bytes(vectors)
    pins = [record[key] for key in ("schema", "vectors", "model")]
    pins += [row for row in record["sources"] if "path" in row]
    for pin in pins:
        if pin["path"] in over:
            pin["sha256"] = hashlib.sha256(over[pin["path"]]).hexdigest()
    over[DD.RECORD_PATH] = _bytes(record)
    return lambda path: over[path] if path in over else READ(path)


def _codes(record=None, vectors=None, files=None):
    return [code for code, _ in DD.check(_reader(record, vectors, files))]


def _validator(name):
    return jsonschema.Draft202012Validator(dict(SCHEMA["$defs"][name], **{"$defs": SCHEMA["$defs"]}))


SESSION_SCHEMA = jsonschema.Draft202012Validator(SCHEMA)
CLIENT_SCHEMA = _validator("clientBody")


def _schema_refuses(check, value):
    return list((SESSION_SCHEMA if check == "SESSION" else CLIENT_SCHEMA).iter_errors(value)) != []


def _check(check):
    return MODEL.check_session if check == "SESSION" else MODEL.check_client_body


def _session(number=1):
    return copy.deepcopy(CASES["DD-V-%d" % number]["input"])


def _flag(pointer):
    return {"accept": True, "flags": [{"flag": "AGENT_BEFORE_NOTICE", "pointer": pointer}]}


def _nodes(node):
    yield node
    for value in node.values() if type(node) is dict else node if type(node) is list else ():
        yield from _nodes(value)


def test_the_live_record_passes_and_every_document_validates_against_its_definition():
    assert DD.check(READ) == []
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    assert SCHEMA["$ref"] == "#/$defs/session"
    assert list(_validator("record").iter_errors(RECORD)) == []
    assert list(_validator("vectorsFile").iter_errors(VECTORS)) == []
    assert SCHEMA["$defs"]["record"]["required"] == list(RECORD) == list(SCHEMA["$defs"]["record"]["properties"])


def test_the_two_values_are_closed_and_hold_no_free_string():
    for name in VALUES:
        for node in _nodes(SCHEMA["$defs"][name]):
            if type(node) is not dict:
                continue
            assert "patternProperties" not in node, name
            if node.get("type") == "object":
                assert node.get("additionalProperties") is False, name
                assert sorted(node["required"]) == sorted(node["properties"]), name
            kinds = node.get("type") if type(node.get("type")) is list else [node.get("type")]
            if "string" in kinds:
                assert "pattern" in node or "enum" in node, name
    assert "additionalProperties" not in SCHEMA["$defs"]["clientBody"]


def test_the_schema_and_the_model_agree_on_every_vector():
    groups = VALID + SCHEMA_SHAPE + CLIENT_SET + MISSING + RULE_NEGATIVES + FLAGGED + MODEL_ONLY
    assert sorted(groups) == sorted(CASES) and len(groups) == len(set(groups))
    for cid in VALID:
        case = CASES[cid]
        assert case["polarity"] == "POSITIVE", cid
        assert not _schema_refuses(case["check"], case["input"]), cid
        assert _check(case["check"])(case["input"]) == ACCEPT, cid
    for cid in SCHEMA_SHAPE + CLIENT_SET + MISSING:
        assert _schema_refuses(CASES[cid]["check"], CASES[cid]["input"]), cid
    for cid in SCHEMA_SHAPE:
        assert CASES[cid]["expect"]["refuse"] == "SHAPE", cid
    assert [CASES[cid]["check"] for cid in CLIENT_SET] == ["CLIENT_BODY"] * len(CLIENT_SET)
    assert [CASES[cid]["expect"]["refuse"] for cid in CLIENT_SET] == ["ORIGIN_CLIENT_SET", "NOTICE_CLIENT_SET"]
    assert CASES["DD-N-2"]["expect"]["refuse"] == "ORIGIN_MISSING"
    for cid in RULE_NEGATIVES:
        assert not _schema_refuses(CASES[cid]["check"], CASES[cid]["input"]), cid
        assert CASES[cid]["expect"]["refuse"] in ("NOTICE_PAIR", "NOTICE_MOVE"), cid
    for cid in FLAGGED:
        assert not _schema_refuses(CASES[cid]["check"], CASES[cid]["input"]), cid
        assert CASES[cid]["polarity"] == "FLAGGED" and len(CASES[cid]["expect"]["flags"]) == 1, cid
    assert MODEL.check_session(CASES["DD-N-3a"]["input"]) == _flag("/lines/1")
    assert MODEL.check_session(CASES["DD-N-3b"]["input"]) == _flag("/lines/2")
    assert CASES["DD-N-10"]["expect"] == {"refuse": "SHAPE", "pointer": "/notices/1/wordingVersion/id"}
    for case in VECTORS["cases"]:
        ok, got = MODEL.replay(case)
        assert ok, (case["id"], got)


def _rule(code, check):
    if code in MODEL.FLAGS:
        return MODEL.FLAG_RULES[code] if check == "SESSION" else None
    return (MODEL.SESSION_RULES if check == "SESSION" else MODEL.BODY_RULES).get(code)


@pytest.mark.parametrize("code", MODEL.CODES + MODEL.FLAGS)
def test_each_code_and_the_flag_fire_on_their_vectors_and_on_no_valid_case(code):
    own = [c for c in VECTORS["cases"] if c["expect"].get("refuse") == code
           or code in [f["flag"] for f in c["expect"].get("flags", ())]]
    assert own
    for case in own:
        assert _check(case["check"])(case["input"]) == case["expect"], case["id"]
    for cid in VALID:
        rule = _rule(code, CASES[cid]["check"])
        if rule is not None:
            assert list(rule(CASES[cid]["input"])) == [], cid


def test_each_refusal_and_flag_case_passes_with_its_rule_disabled():
    deviations = [c for c in VECTORS["cases"] if c["polarity"] != "POSITIVE"]
    assert len(deviations) == len(VECTORS["cases"]) - len(VALID)
    for case in deviations:
        expect = case["expect"]
        rules = (expect["refuse"],) if "refuse" in expect else tuple(f["flag"] for f in expect["flags"])
        assert _check(case["check"])(case["input"], disabled=rules) == ACCEPT, case["id"]


def test_the_codes_run_in_their_order():
    assert MODEL.CODES == ("SHAPE", "ORIGIN_CLIENT_SET", "NOTICE_CLIENT_SET", "ORIGIN_MISSING", "NOTICE_PAIR",
                           "NOTICE_MOVE")
    assert MODEL.FLAGS == ("AGENT_BEFORE_NOTICE",)
    assert RECORD["codes"] == list(MODEL.CODES) and RECORD["flags"] == list(MODEL.FLAGS)
    session = _session()
    delivered = copy.deepcopy(session["notices"][1])
    session["notices"].append(dict(delivered, deliveredAt=session["lines"][0]["at"]))
    session["notices"][0]["deliveredAt"] = delivered["deliveredAt"]
    del session["lines"][2]["lineOrigin"]
    session["lines"][0]["message"] = "Here is the summary you asked for."
    session["lines"][1]["at"] = EARLY
    pointers = {"SHAPE": "/lines/0/message", "ORIGIN_MISSING": "/lines/2", "NOTICE_PAIR": "/notices/0/deliveredAt",
                "NOTICE_MOVE": "/notices/2"}
    for code, pointer in pointers.items():
        k = MODEL.CODES.index(code)
        assert MODEL.check_session(session, disabled=MODEL.CODES[:k]) == {"refuse": code, "pointer": pointer}
    assert MODEL.check_session(session, disabled=MODEL.CODES) == _flag("/lines/1")
    body = dict(CASES["DD-V-4"]["input"], notice=delivered, lineOrigin="AGENT")
    assert MODEL.check_client_body(body) == {"refuse": "ORIGIN_CLIENT_SET", "pointer": "/lineOrigin"}
    assert MODEL.check_client_body(body, disabled=("ORIGIN_CLIENT_SET",)) == {"refuse": "NOTICE_CLIENT_SET",
                                                                             "pointer": "/notice"}
    assert MODEL.check_client_body(body, disabled=MODEL.CODES) == ACCEPT
    assert MODEL.check_client_body(["lineOrigin"]) == {"refuse": "SHAPE", "pointer": ""}


def test_a_refusal_precedes_the_flag():
    session = copy.deepcopy(CASES["DD-N-3b"]["input"])
    assert MODEL.check_session(session) == _flag("/lines/2")
    session["lines"][0]["seq"] = 0
    assert MODEL.check_session(session) == {"refuse": "SHAPE", "pointer": "/lines/0/seq"}


def test_two_equal_consecutive_records_are_no_move():
    session = _session()
    session["notices"].append(copy.deepcopy(session["notices"][1]))
    assert MODEL.check_session(session) == ACCEPT
    session = _session()
    session["notices"].insert(1, copy.deepcopy(session["notices"][0]))
    assert MODEL.check_session(session) == ACCEPT
    session = _session(2)
    session["notices"].append(copy.deepcopy(session["notices"][0]))
    assert MODEL.check_session(session) == ACCEPT
    session = _session()
    session["notices"].append(dict(copy.deepcopy(session["notices"][1]), deliveredAt=EARLY))
    assert MODEL.check_session(session) == {"refuse": "NOTICE_MOVE", "pointer": "/notices/2"}


def test_the_pointer_is_the_first_refusal_in_document_order():
    session = _session()
    session["lines"][2]["at"] = "noon"
    session["lines"][0]["seq"] = 0
    assert MODEL.check_session(session) == {"refuse": "SHAPE", "pointer": "/lines/0/seq"}
    session = _session()
    session["notices"][1] = dict({"aaa": 1}, **session["notices"][1])
    session["notices"][1]["state"] = "SHOWN"
    assert MODEL.check_session(session) == {"refuse": "SHAPE", "pointer": "/notices/1/state"}
    session = dict({"zzz": 1}, **_session())
    session["lines"][1]["lineOrigin"] = "USER"
    assert MODEL.check_session(session) == {"refuse": "SHAPE", "pointer": "/lines/1/lineOrigin"}
    session = _session()
    del session["notices"][1]["wordingVersion"]
    assert MODEL.check_session(session) == {"refuse": "SHAPE", "pointer": "/notices/1/wordingVersion"}
    session = _session()
    for line in session["lines"][1:]:
        del line["lineOrigin"]
    assert MODEL.check_session(session) == {"refuse": "ORIGIN_MISSING", "pointer": "/lines/1"}
    session = _session()
    session["notices"][1].update(deliveredAt=None, wordingVersion=None)
    assert MODEL.check_session(session) == {"refuse": "NOTICE_PAIR", "pointer": "/notices/1/deliveredAt"}
    assert MODEL.check_session(dict(_session(), **{"a/b~c": 1})) == {"refuse": "SHAPE", "pointer": "/a~1b~0c"}
    assert MODEL.check_session(dict(_session(), notices=[])) == {"refuse": "SHAPE", "pointer": "/notices"}
    assert MODEL.check_session([]) == {"refuse": "SHAPE", "pointer": ""}


@pytest.mark.parametrize("label, accepted", [("ai-notice/3", True), ("a/1", True), ("x-y/999999", True),
                                             ("Ai-notice/3", False), ("ai-notice/0", False), ("ai-notice/03", False),
                                             ("-ai/1", False), ("a" * 33 + "/1", False),
                                             ("ai-notice/1234567", False)])
def test_the_id_pattern_in_the_model_and_in_the_schema(label, accepted):
    assert SCHEMA["$defs"]["wordingVersion"]["properties"]["id"]["pattern"] == MODEL.ID_PATTERN
    assert (re.fullmatch(MODEL.ID_PATTERN, label) is not None) == accepted
    session = _session()
    session["notices"][1]["wordingVersion"]["id"] = label
    assert MODEL.check_session(session) == (ACCEPT if accepted else
                                            {"refuse": "SHAPE", "pointer": "/notices/1/wordingVersion/id"})
    assert _schema_refuses("SESSION", session) != accepted


def test_a_trailing_newline_is_refused_by_the_model():
    session = _session()
    session["notices"][1]["wordingVersion"]["id"] = "ai-notice/1\n"
    assert MODEL.check_session(session) == {"refuse": "SHAPE", "pointer": "/notices/1/wordingVersion/id"}
    assert re.fullmatch(MODEL.ID_PATTERN, "ai-notice/1\n") is None
    session = _session()
    session["lines"][0]["at"] += "\n"
    assert MODEL.check_session(session) == {"refuse": "SHAPE", "pointer": "/lines/0/at"}


def test_the_two_sources_are_unchanged_and_their_pins_hold():
    pins = {row["path"]: row["sha256"] for row in RECORD["sources"] if "path" in row}
    assert list(pins) == ["docs/harnesses/runtime.experience.md", "architecture/services.yaml"]
    for path, sha in pins.items():
        assert hashlib.sha256(READ(path)).hexdigest() == sha, path


def _record(edit):
    record = copy.deepcopy(RECORD)
    edit(record)
    return record


def _vectors(edit):
    vectors = copy.deepcopy(VECTORS)
    edit(vectors)
    return vectors


def _case(vectors, cid):
    return next(c for c in vectors["cases"] if c["id"] == cid)


def _model_importing_json():
    raw = READ(DD.MODEL_PATH)
    assert raw.count(b"\nimport re\n") == 1
    return {DD.MODEL_PATH: raw.replace(b"\nimport re\n", b"\nimport json\nimport re\n", 1)}


def _catalogue_without_the_gateway():
    raw = READ(DD.CATALOGUE_PATH)
    line = b"\n  - id: experience-gateway\n"
    assert raw.count(line) == 1
    return {DD.CATALOGUE_PATH: raw.replace(line, b"\n  - id: experience-portal\n", 1)}


RECORD_CASES = [
    lambda: _codes(record=_record(lambda r: r.update(extra=1))),
    lambda: _codes(record=_record(lambda r: r.update(status="MERGED"))),
    lambda: _codes(record=_record(lambda r: r["sources"][0].update(path="docs/harnesses/runtime.md"))),
    lambda: _codes(record=_record(lambda r: r["codes"].reverse())),
    lambda: _codes(vectors=_vectors(lambda v: v["cases"][0].pop("title"))),
]
BASIS_CASES = [
    lambda: _codes(record=_record(lambda r: r["schema"].update(sha256="0" * 64))),
    lambda: _codes(record=_record(lambda r: r["sources"][1].update(sha256="0" * 64))),
    lambda: _codes(files=_model_importing_json()),
    lambda: _codes(record=_record(lambda r: r["origins"].pop())),
    lambda: _codes(files=_catalogue_without_the_gateway()),
]
VECTOR_CASES = [
    lambda: _codes(vectors=_vectors(lambda v: _case(v, "DD-N-2")["expect"].update(pointer="/lines/2"))),
    lambda: _codes(vectors=_vectors(lambda v: _case(v, "DD-N-5a")["expect"].update(refuse="NOTICE_MOVE"))),
    lambda: _codes(vectors=_vectors(lambda v: _case(v, "DD-V-3")["expect"].update(
        flags=[{"flag": "AGENT_BEFORE_NOTICE", "pointer": "/lines/1"}]))),
    lambda: _codes(vectors=_vectors(lambda v: v.update(cases=[c for c in v["cases"]
                                                              if c["expect"].get("refuse") != "NOTICE_MOVE"]))),
    lambda: _codes(vectors=_vectors(lambda v: _case(v, "DD-N-6c").update(id="DD-N-6b"))),
]


@pytest.mark.parametrize("run, code", [(f, "DD_RECORD") for f in RECORD_CASES] + [(f, "DD_BASIS") for f in BASIS_CASES]
                         + [(f, "DD_VECTOR") for f in VECTOR_CASES])
def test_each_checker_code_has_failing_cases(run, code):
    assert run() == [code]


def test_the_count_cascade_reaches_this_head():
    """The count cascade reaches this head (CONTRACT_306 r2 section 3g; Q-C2-305-1 (a)'s form): the YAML catalog
    under task-packets/ counts C, and the two count-literal lines read C (C = C(305) + 1 + K, K = 0; L4)."""
    count = 335
    assert len(list((ROOT / "task-packets").glob("*.yaml"))) == count
    packets_test = (ROOT / "tests/test_task_packets.py").read_text(encoding="utf-8")
    readiness = (ROOT / "scripts/validate_readiness.py").read_text(encoding="utf-8")
    line = r"(?m)^    assert len\(files\) == EXPECTED_PACKET_COUNT == (\d+)$"
    assert re.findall(line, packets_test) == [str(count)]
    assert re.findall(r"(?m)^EXPECTED_PACKET_COUNT = (\d+)$", readiness) == [str(count)]
