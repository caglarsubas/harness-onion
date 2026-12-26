"""MET-034 (EDGE-V14): operator edge record v14 and the broker's channel to its worker, FD3: files, model and checker.

The live files pass scripts/validate_edge_record_v14.py, and the model (scripts/broker_worker_transcript.py) gives every
vector's own verdict, number and place. Then the largest messages, the special answers of replay, and failing cases for
each of the checker's codes and for each of the 18 checks: a model with one check planted out is refused. Every case
changes a copy of the live bytes behind an injected reader or patches the imported model; no file is written."""
import ast
import base64
import copy
import importlib.util
import json
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


EW = _load("scripts/validate_edge_record_v14.py", "validate_edge_record_v14_under_test")
MODEL = EW.model
READ = EW.disk_reader(ROOT)
RECORD, SCHEMA, DATA, STATUS = (json.loads(READ(path)) for path in (EW.RECORD_PATH, EW.SCHEMA_PATH, EW.VECTORS_PATH,
                                                                    EW.STATUS_PATH))
SHARED = DATA["caseResourceDigests"]
VECTORS = {vector["id"]: vector for vector in DATA["vectors"]}
GOOD = VECTORS["create-get-delete-receipt"]


def _codes(files=None):
    over = dict(files or {})
    return [code for code, _ in EW.check(lambda path: over[path] if path in over else READ(path))]


def _changed(path, value, change, indent=2):
    value = copy.deepcopy(value)
    change(value)
    return {path: EW.dump(value, indent)}


def _with_rows(files):
    """The files with a record whose two new rows bind them, so that only the changed file itself can be refused."""
    raw = {path: files.get(path, READ(path)) for path in EW.NEW_FILES}
    record = copy.deepcopy(RECORD)
    record["artifacts"][EW.CARRIED_ROWS:] = EW.expected_rows(raw)
    readme = READ(EW.RECORD_README_PATH).decode("utf-8")
    for path in EW.NEW_FILES:
        readme = readme.replace(EW.sha(READ(path))[:12], EW.sha(raw[path])[:12])
    return {**files, EW.RECORD_PATH: EW.dump(record, EW.RECORD_INDENT), EW.RECORD_README_PATH: readme.encode("utf-8")}


def _vectors(change):
    return _with_rows(_changed(EW.VECTORS_PATH, DATA, change))


def _replay(vector, **more):
    return MODEL.replay({**vector, **more}, SHARED, SCHEMA)


# ---- the live files and the model


def test_live_files_pass():
    assert EW.check(READ) == []
    assert EW.main([str(ROOT)]) == 0


@pytest.mark.parametrize("name", VECTORS)
def test_every_vector_gives_its_own_answer(name):
    vector = VECTORS[name]
    assert MODEL.replay(vector, SHARED, SCHEMA) == (vector["verdict"], vector["check"], vector["place"])


def test_the_counts_the_readme_names():
    verdicts = [vector["verdict"] for vector in DATA["vectors"]]
    assert (verdicts.count("ACCEPTED"), verdicts.count("REFUSED")) == (4, 50)
    assert len(RECORD["artifacts"]) == 85


def _largest(kind, payload, sequence):
    direction = dict((k, d) for k, d, _ in EW.KINDS)[kind]
    message = {"schemaVersion": MODEL.LABEL, "executionId": "a" * 64, "direction": direction, "sequence": sequence,
               "previousDigest": "sha256:" + "b" * 64, "kind": kind, "payload": payload}
    jsonschema.Draft202012Validator(SCHEMA).validate(message)
    return len(MODEL.canonical(message))


def test_the_largest_messages():
    digest = "sha256:" + "c" * 64
    assert _largest("RESOURCE_ACTION", {"actionId": 256, "verb": "DELETE", "manifestDigest": digest}, 428) == 430
    result = {"actionId": 256, "outcome": "PRESENT", "objectBase64": "A" * 21848}
    assert _largest("RESOURCE_RESULT", result, 256) == 22209
    assert _largest("RESOURCE_RESULT", {**result, "outcome": "AMBIGUOUS"}, 256) == 22211
    assert _largest("RECEIPT_CHUNK", {"index": 170, "dataBase64": "A" * 32768}, 428) == 33102
    assert _largest("RECEIPT_END", {"chunkCount": 171, "receiptSize": 4194304, "receiptDigest": digest}, 428) == 433


def test_open_is_an_answer_and_no_pass():
    assert _replay(GOOD, ends=False) == ("OPEN", None, None)
    assert _replay(GOOD, messages=GOOD["messages"][:1], ends=False) == ("OPEN", None, None)
    assert _replay(GOOD, messages=[], ends=False) == ("OPEN", None, None)
    assert _replay(VECTORS["end-twice"], ends=False)[:2] == ("REFUSED", 11)


@pytest.mark.parametrize("count", range(len(GOOD["messages"])))
def test_a_good_run_that_stops_early_fails_at_its_end(count):
    assert _replay(GOOD, messages=GOOD["messages"][:count]) == ("REFUSED", 18, count + 1)


def test_a_vectors_own_list_replaces_the_files():
    empty = {case: [] for case in SHARED}
    assert _replay(GOOD, caseResourceDigests=empty) == ("REFUSED", 13, 1)
    assert MODEL.replay({**GOOD, "caseResourceDigests": SHARED}, empty, SCHEMA) == ("ACCEPTED", None, None)


@pytest.mark.parametrize("change", [
    {"extra": 1}, {"messages": None}, {"ends": 1}, {"ends": None}, {"start": ""}, {"start": None}, {"check": True},
    {"place": 1.0}, {"messages": [{"sender": "SERVER", "text": "{}"}]},
    {"messages": [{"sender": "WORKER", "text": ""}]},
    {"messages": [{"sender": "WORKER", "text": "{}", "extra": 1}]}, {"messages": [{"text": "{}"}]},
    {"caseResourceDigests": {}}, {"caseResourceDigests": None}, {"recipe": {}},
])
def test_what_is_no_vector_raises(change):
    with pytest.raises(ValueError):
        _replay(GOOD, **change)


@pytest.mark.parametrize("key,value", [
    ("fill", 256), ("fill", True), ("fill", 90.0), ("fullChunks", -1), ("fullChunks", 170.0), ("fullChunks", 429),
    ("lastSize", 24577), ("lastSize", False), ("end", 1), ("receiptDigest", "sha256:" + "0" * 64),
    ("lastMessageDigest", "sha256:" + "0" * 64), ("extra", 1),
])
def test_what_is_no_recipe_raises(key, value):
    vector = VECTORS["four-mib-receipt"]
    with pytest.raises(ValueError):
        _replay(vector, recipe={**vector["recipe"], key: value})


ODD = {"deep": "[" * 30000, "number": "5", "null": "null", "text": '"x"', "mark": "\ufeff{}", "nan": '{"a":NaN}',
       "half": '{"a":"\\ud800"}', "cut": "{", "long": "1" * 5000}


@pytest.mark.parametrize("name", ODD)
def test_odd_texts_are_refused_and_do_not_raise(name):
    verdict, check, place = _replay(GOOD, messages=[{"sender": "WORKER", "text": ODD[name]}])
    assert (verdict, place) == ("REFUSED", 1) and check in (3, 4)


def _message(kind, payload, sequence=1, previous=None):
    direction = dict((k, d) for k, d, _ in EW.KINDS)[kind]
    start = json.loads(GOOD["start"])
    value = {"schemaVersion": MODEL.LABEL, "executionId": start["executionId"], "direction": direction,
             "sequence": sequence, "previousDigest": previous or MODEL.sha(GOOD["start"].encode()), "kind": kind,
             "payload": payload}
    return {"sender": MODEL.SENDER_OF[direction], "text": MODEL.canonical(value).decode()}


@pytest.mark.parametrize("verb", MODEL.OUTCOMES)
@pytest.mark.parametrize("held", [None, base64.b64encode(b"{}").decode()])
@pytest.mark.parametrize("outcome", ["ABSENT", "CREATED", "PRESENT", "DELETED", "DENIED", "AMBIGUOUS"])
def test_each_outcome_fits_its_verbs_and_only_two_carry_an_object(verb, outcome, held):
    manifest = SHARED[json.loads(GOOD["start"])["caseId"]][0]
    rows = [_message("RESOURCE_ACTION", {"actionId": 7, "verb": verb, "manifestDigest": manifest}),
            _message("RESOURCE_RESULT", {"actionId": 7, "outcome": outcome, "objectBase64": held})]
    fits = {"CREATE": "CREATED", "GET": "PRESENT ABSENT", "DELETE": "DELETED"}[verb].split() + ["DENIED", "AMBIGUOUS"]
    good = outcome in fits and (held is not None) == (outcome in ("CREATED", "PRESENT"))
    assert _replay(GOOD, messages=rows, ends=False) == (("OPEN", None, None) if good else ("REFUSED", 14, 2))


# ---- EW_FILES, EW_ROWS


@pytest.mark.parametrize("path", [EW.V13_PATH, EW.HANDOFF_PATH])
def test_another_base_file_is_refused(path):
    assert _codes({path: READ(path) + b"\n"}) == ["EW_FILES"]


@pytest.mark.parametrize("path", [EW.RECORD_PATH, EW.RECORD_README_PATH, EW.SCHEMA_PATH, EW.VECTORS_PATH,
                                  EW.README_PATH, EW.STATUS_PATH, EW.MODEL_PATH])
def test_a_missing_file_is_refused(path):
    def read(name):
        if name == path:
            raise FileNotFoundError(name)
        return READ(name)
    assert [code for code, _ in EW.check(read)] == ["EW_FILES"]


def test_another_json_form_or_a_doubled_member_is_refused():
    raw = READ(EW.VECTORS_PATH)
    assert _codes({EW.VECTORS_PATH: raw[:-1]}) == ["EW_FILES"]
    assert _codes({EW.VECTORS_PATH: raw.replace(b"{\n", b'{\n  "nativeAcceptance": false,\n', 1)}) == ["EW_FILES"]


@pytest.mark.parametrize("change", [
    lambda r: r["artifacts"].pop(),
    lambda r: r["artifacts"].append(copy.deepcopy(r["artifacts"][-1])),
    lambda r: r["artifacts"].reverse(),
    lambda r: r["artifacts"].insert(0, r["artifacts"].pop(1)),
    lambda r: r["artifacts"][0].__setitem__("mode", "100644"),
    lambda r: r["artifacts"][-1].__setitem__("consumerPacket", "HE-005B"),
    lambda r: r["artifacts"][-1].__setitem__("sha256", "0" * 64),
    lambda r: r["artifacts"][-1].__setitem__("status", "ADOPTED"),
    lambda r: r["artifacts"][-1].__setitem__("providerCommit", "0" * 40),
    lambda r: r["artifacts"][-1].__setitem__("size", 1),
    lambda r: r["supersedes"].__setitem__("packet", "MET-ENFORCE-043"),
    lambda r: r.__setitem__("artifact", "broker-handoff-v2"),
    lambda r: r.__setitem__("extra", None),
    lambda r: r.__setitem__("rules", []),
    lambda r: r["notes"].pop(),
    lambda r: r["notes"].__setitem__(0, "Edge record v13's 82 rows are carried unchanged and in order."),
    lambda r: r["notes"].__setitem__(3, "Enforced."),
])
def test_another_record_is_refused(change):
    assert _codes(_changed(EW.RECORD_PATH, RECORD, change, EW.RECORD_INDENT)) == ["EW_ROWS"]


# ---- EW_SCHEMA


def _payload(schema, kind):
    return schema["$defs"][kind]["properties"]["payload"]


@pytest.mark.parametrize("change", [
    lambda s: _payload(s, "RESOURCE_RESULT")["properties"]["actionId"].__setitem__("maximum", 257),
    lambda s: _payload(s, "RECEIPT_CHUNK")["properties"]["index"].__setitem__("maximum", 171),
    lambda s: _payload(s, "RESOURCE_ACTION")["required"].pop(),
    lambda s: s["$defs"]["RESOURCE_ACTION"]["properties"]["sequence"].__setitem__("maximum", 429),
    lambda s: _payload(s, "RECEIPT_END")["properties"]["chunkCount"].__setitem__("minimum", 0),
    lambda s: _payload(s, "RECEIPT_END")["properties"]["chunkCount"].__setitem__("minimum", True),
    lambda s: _payload(s, "RECEIPT_END")["properties"]["chunkCount"].__setitem__("minimum", 1.0),
    lambda s: s["$defs"]["RESOURCE_ACTION"]["properties"].__setitem__("direction", {"enum": sorted(MODEL.SENDER_OF)}),
    lambda s: s["$defs"].__setitem__("workerStart", MODEL.START_FORM),
    lambda s: s["$defs"].__setitem__("ABORT", {}),
    lambda s: s.__setitem__("$comment", "x"),
])
def test_another_schema_is_refused(change):
    assert "EW_SCHEMA" in _codes(_with_rows(_changed(EW.SCHEMA_PATH, SCHEMA, change)))


# ---- EW_VECTORS, EW_RECIPES


def _set(name, key, value):
    return lambda data: next(v for v in data["vectors"] if v["id"] == name).__setitem__(key, value)


@pytest.mark.parametrize("change", [
    _set("sequence-skipped", "check", 10), _set("sequence-skipped", "place", 2), _set("sequence-skipped", "check", 19),
    _set("sequence-skipped", "check", 0), _set("sequence-skipped", "check", 9.0),
    _set("start-with-a-space", "check", True), _set("start-with-a-space", "place", False),
    _set("sequence-skipped", "place", True), _set("sequence-skipped", "place", 1.0),
    _set("sequence-skipped", "verdict", "ACCEPTED"), _set("sequence-skipped", "verdict", "OPEN"),
    _set("one-chunk-no-action", "ends", False), _set("one-chunk-no-action", "verdict", "REFUSED"),
    _set("one-chunk-no-action", "id", "sequence-skipped"), _set("one-chunk-no-action", "extra", None),
    lambda d: d.__setitem__("nativeAcceptance", True), lambda d: d.__setitem__("tenantAcceptance", 0),
    lambda d: d.__setitem__("evidenceClass", "LIVE"), lambda d: d["caseResourceDigests"].popitem(),
    lambda d: d["vectors"].append(copy.deepcopy(d["vectors"][0])),
    lambda d: d["vectors"].append({**copy.deepcopy(d["vectors"][0]), "id": "a-fifth-good-run"}),
    lambda d: d["vectors"].append({**copy.deepcopy(d["vectors"][-1]), "id": "a-refused-run-more"}),
])
def test_other_vectors_are_refused(change):
    assert _codes(_vectors(change)) == ["EW_VECTORS"]


@pytest.mark.parametrize("number", EW.CHECKS)
def test_each_number_needs_a_vector(number):
    def change(data):
        data["vectors"] = [vector for vector in data["vectors"] if vector["check"] != number]
    assert "EW_VECTORS" in _codes(_vectors(change))


@pytest.mark.parametrize("key,value", [
    ("fill", 91), ("fill", 90.0), ("lastSize", 0), ("fullChunks", 171), ("fullChunks", 170.0), ("end", False),
    ("receiptDigest", "sha256:" + "0" * 64), ("lastMessageDigest", "sha256:" + "0" * 64),
])
def test_another_recipe_is_refused(key, value):
    def change(data):
        next(v for v in data["vectors"] if v["id"] == "four-mib-receipt")["recipe"][key] = value
    assert "EW_RECIPES" in _codes(_vectors(change))


def test_a_large_run_as_bytes_is_refused():
    def change(data):
        vector = data["vectors"][-1]
        assert vector["id"] == "channel-ends-in-the-receipt"
        four = next(v for v in data["vectors"] if v["id"] == "171-full-chunks")
        rows, _, _ = MODEL.recipe_messages(four["start"], {**four["recipe"], "fullChunks": 2})
        four["messages"] = rows
        del four["recipe"]
        data["vectors"][data["vectors"].index(four)] = {key: four[key] for key in EW.VECTOR_KEYS}
    assert "EW_RECIPES" in _codes(_vectors(change))


# ---- EW_MODEL: the source, and each check planted out


@pytest.mark.parametrize("line", ["import os", "from pathlib import Path", "from scripts import safe_yaml",
                                  "HOLD = open", "HOLD = eval"])
def test_a_model_that_reaches_further_is_refused(line):
    assert _codes({EW.MODEL_PATH: READ(EW.MODEL_PATH) + (line + "\n").encode()}) == ["EW_MODEL"]


def test_another_form_of_start_is_refused(monkeypatch):
    form = copy.deepcopy(MODEL.START_FORM)
    form["required"].remove("generation")
    monkeypatch.setattr(MODEL, "START_FORM", form)
    assert "EW_MODEL" in _codes()


@pytest.mark.parametrize("number", EW.CHECKS)
def test_a_model_without_one_check_is_refused(number, monkeypatch):
    need = MODEL._need
    monkeypatch.setattr(MODEL, "_need", lambda ok, n: need(ok or n == number, n))
    if number in (3, 6):   # these also refuse by a parser's error
        monkeypatch.setattr(MODEL, "_one_spelling", lambda text: base64.b64decode(text))
        monkeypatch.setattr(MODEL, "_canonical_value", lambda raw, n: json.loads(raw))
    if number == 5:
        monkeypatch.setattr(MODEL, "_bounded", lambda value: None)
    assert "EW_VECTORS" in _codes()


def test_the_model_refuses_by_18_numbers_only():
    tree = ast.parse(READ(EW.MODEL_PATH).decode("utf-8"))
    found = {node.args[-1].value for node in ast.walk(tree) if isinstance(node, ast.Call)
             and getattr(node.func, "id", "") in ("_need", "_Refusal", "_canonical_value")
             and isinstance(node.args[-1], ast.Constant)}
    assert found == set(EW.CHECKS)


# ---- EW_CLAIMS


@pytest.mark.parametrize("old,new", [
    ("not bytes of the channel.**", "and bytes of the channel.**"), ("- **R11.** ", "- **R16.** "),
    ("| 12 | actionId", "| 21 | actionId"), ("`OPEN` is not a pass.", "`OPEN` is a pass."),
    ("No enforcement, no live result and no use of FD3.", "Enforced."),
    ("it cannot show that a descriptor was sent along", "it shows that a descriptor was sent along"),
])
def test_a_readme_that_says_something_else_is_refused(old, new):
    readme = READ(EW.README_PATH).decode("utf-8")
    assert readme.count(old) == 1
    assert _codes({EW.README_PATH: readme.replace(old, new).encode("utf-8")}) == ["EW_CLAIMS"]


@pytest.mark.parametrize("key,value", [("enforcement", "PASS"), ("liveResult", "PASS"), ("fd3Use", "PASS"),
                                       ("evidenceClass", "LIVE"), ("status", "ENFORCED"), ("packet", "MET-014")])
def test_a_status_that_claims_more_is_refused(key, value):
    assert _codes({EW.STATUS_PATH: EW.dump({**STATUS, key: value})}) == ["EW_CLAIMS"]


def test_a_record_readme_with_another_digest_is_refused():
    readme = READ(EW.RECORD_README_PATH).decode("utf-8").replace(EW.PINS[EW.V13_PATH], "0" * 64)
    assert _codes({EW.RECORD_README_PATH: readme.encode("utf-8")}) == ["EW_CLAIMS"]
