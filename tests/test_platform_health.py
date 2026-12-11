"""MET-023 (PLATFORM-HEALTH-READ-001): the content-free platform health read, its vectors, its reference model and
its checker.

The live record passes the checker (scripts/validate_platform_health.py, PH_RECORD to PH_VECTOR) and validates against
its definition in the schema (architecture/platform-health/schema.json, JSON Schema draft 2020-12, with the
repository's pinned jsonschema), as do the vectors; the schema and the model (scripts/platform_health.py) agree on
every vector (CONTRACT_305 r2 section 3g): the valid reads pass both, the content-free negatives and N-9 are refused by
the schema alone and by the model as SHAPE at the named pointer, N-6 by the schema's enum and by the model as
UNKNOWN_SERVICE, the rule negatives pass the schema and are refused by the model with their codes, and N-12 (a version
with a trailing newline) is the model's alone: Python jsonschema applies `pattern` with re.search, so no jsonschema
refusal is claimed for it. Then each code fires on its vectors and on no valid read, each refusal case passes with its
rule disabled, the codes run in their order, the pointer is the first in document order, the tie rule of the error
class, the version pattern, in-memory failing cases for each checker code, and the two sources unchanged. Every case
mutates a copy of the live bytes behind an injected reader; no file is written."""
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


PH = _load("scripts/validate_platform_health.py", "validate_platform_health_under_test")
MODEL = _load("scripts/platform_health.py", "platform_health_under_test")
READ = PH.disk_reader(ROOT)
RECORD = json.loads(READ(PH.RECORD_PATH))
SCHEMA = json.loads(READ(PH.SCHEMA_PATH))
VECTORS = json.loads(READ(PH.VECTORS_PATH))
CASES = {c["id"]: c for c in VECTORS["cases"]}
VALID = ("PH-V-1", "PH-V-2", "PH-V-3")
CONTENT_FREE = ("PH-N-1", "PH-N-2a", "PH-N-2b", "PH-N-3", "PH-N-4a", "PH-N-4b", "PH-N-5")
RULE_NEGATIVES = ("PH-N-7", "PH-N-8a", "PH-N-8b", "PH-N-8c", "PH-N-10a", "PH-N-10b", "PH-N-11a", "PH-N-11b")
SCHEMA_REFUSED = CONTENT_FREE + ("PH-N-6", "PH-N-9")
MODEL_ONLY = ("PH-N-12",)
READ_SCHEMA = jsonschema.Draft202012Validator(SCHEMA)


def _bytes(value):
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _reader(record=None, vectors=None, files=None):
    """A reader over the live bytes with overrides; every overridden file the record pins is re-pinned."""
    record = copy.deepcopy(RECORD if record is None else record)
    over = dict(files or {})
    if vectors is not None:
        over[PH.VECTORS_PATH] = _bytes(vectors)
    for key in ("schema", "vectors", "model"):
        if record[key]["path"] in over:
            record[key]["sha256"] = hashlib.sha256(over[record[key]["path"]]).hexdigest()
    over[PH.RECORD_PATH] = _bytes(record)
    return lambda path: over[path] if path in over else READ(path)


def _codes(record=None, vectors=None, files=None):
    return [code for code, _ in PH.check(_reader(record, vectors, files))]


def _validator(name):
    return jsonschema.Draft202012Validator(dict(SCHEMA["$defs"][name], **{"$defs": SCHEMA["$defs"]}))


def _schema_refuses(read):
    return list(READ_SCHEMA.iter_errors(read)) != []


def _valid_read(number=2):
    return copy.deepcopy(CASES["PH-V-%d" % number]["input"])


def test_the_live_record_passes_and_every_document_validates_against_its_definition():
    assert PH.check(READ) == []
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    assert list(_validator("record").iter_errors(RECORD)) == []
    assert list(_validator("vectorsFile").iter_errors(VECTORS)) == []


def test_the_schema_and_the_model_agree_on_every_vector():
    groups = VALID + SCHEMA_REFUSED + RULE_NEGATIVES + MODEL_ONLY
    assert sorted(groups) == sorted(CASES) and len(groups) == len(set(groups))
    assert [CASES[cid]["polarity"] for cid in VALID] == ["POSITIVE"] * len(VALID)
    for cid in VALID:
        assert not _schema_refuses(CASES[cid]["input"]), cid
        assert MODEL.check_read(CASES[cid]["input"]) == {"accept": True}, cid
    for cid in SCHEMA_REFUSED:
        assert _schema_refuses(CASES[cid]["input"]), cid
    for cid in CONTENT_FREE + ("PH-N-9",):
        assert CASES[cid]["expect"]["refuse"] == "SHAPE", cid
    assert CASES["PH-N-6"]["expect"]["refuse"] == "UNKNOWN_SERVICE"
    for cid in RULE_NEGATIVES:
        assert not _schema_refuses(CASES[cid]["input"]), cid
        assert CASES[cid]["expect"]["refuse"] not in ("SHAPE", "UNKNOWN_SERVICE"), cid
    assert CASES["PH-N-12"]["expect"] == {"refuse": "SHAPE", "pointer": "/services/0/version"}
    for case in VECTORS["cases"]:
        ok, got = MODEL.replay(case)
        assert ok, (case["id"], got)


@pytest.mark.parametrize("code", MODEL.CODES)
def test_each_code_fires_on_its_vectors_and_on_no_valid_read(code):
    own = [c for c in VECTORS["cases"] if c["expect"].get("refuse") == code]
    assert own
    for case in own:
        assert MODEL.check_read(case["input"]) == case["expect"], case["id"]
    for cid in VALID:
        assert list(MODEL.RULES[code](CASES[cid]["input"])) == [], cid


def test_each_refusal_case_passes_with_its_rule_disabled():
    negatives = [c for c in VECTORS["cases"] if c["polarity"] == "NEGATIVE"]
    assert len(negatives) == len(VECTORS["cases"]) - len(VALID)
    for case in negatives:
        assert MODEL.check_read(case["input"], disabled=(case["expect"]["refuse"],)) == {"accept": True}, case["id"]


def test_the_codes_run_in_their_order():
    assert MODEL.CODES == ("SHAPE", "UNKNOWN_SERVICE", "DUPLICATE_SERVICE", "RELEASE_PAIR", "CONFIRMATION_TIME",
                           "ERROR_COUNT")
    assert RECORD["codes"] == list(MODEL.CODES)
    read = _valid_read()
    services = read["services"]
    services[0]["errors"] = {"class": "NONE", "count": 2}
    services[1]["lastConfirmed"] = "2026-12-01T12:00:05Z"
    services[4]["version"] = None
    services[3]["service"] = "control-web"
    services[5]["service"] = "billing-service"
    services[2]["message"] = "Summarise the attached contract"
    pointers = {"SHAPE": "/services/2/message", "UNKNOWN_SERVICE": "/services/5/service",
                "DUPLICATE_SERVICE": "/services/3/service", "RELEASE_PAIR": "/services/4/version",
                "CONFIRMATION_TIME": "/services/1/lastConfirmed", "ERROR_COUNT": "/services/0/errors"}
    for k, code in enumerate(MODEL.CODES):
        assert MODEL.check_read(read, disabled=MODEL.CODES[:k]) == {"refuse": code, "pointer": pointers[code]}
    assert MODEL.check_read(read, disabled=MODEL.CODES) == {"accept": True}


def test_the_pointer_is_the_first_refusal_in_document_order():
    read = _valid_read()
    read["services"][3]["digest"] = "md5:0"
    read["services"][1]["message"] = "x"
    assert MODEL.check_read(read) == {"refuse": "SHAPE", "pointer": "/services/1/message"}
    read = _valid_read()
    read["services"][0] = dict({"aaa": 1}, **read["services"][0])
    read["services"][0]["state"] = "SLEEPING"
    assert MODEL.check_read(read) == {"refuse": "SHAPE", "pointer": "/services/0/state"}
    read = dict({"zzz": 1}, **_valid_read())
    read["services"][2]["state"] = "ASLEEP"
    assert MODEL.check_read(read) == {"refuse": "SHAPE", "pointer": "/services/2/state"}
    read = _valid_read()
    del read["services"][0]["digest"]
    assert MODEL.check_read(read) == {"refuse": "SHAPE", "pointer": "/services/0/digest"}
    assert MODEL.check_read(dict(_valid_read(), **{"a/b~c": 1})) == {"refuse": "SHAPE", "pointer": "/a~1b~0c"}
    assert MODEL.check_read([]) == {"refuse": "SHAPE", "pointer": ""}


def test_the_error_class_is_the_one_with_the_most_errors_and_a_tie_goes_to_the_earlier_class():
    assert MODEL.ERROR_CLASSES == ("NONE", "DEPENDENCY", "ARTIFACT", "CONFIGURATION", "RESOURCE", "TIMEOUT",
                                   "INTERNAL")
    assert MODEL.error_pair({"TIMEOUT": 2, "DEPENDENCY": 2}) == {"class": "DEPENDENCY", "count": 2}
    assert MODEL.error_pair({"INTERNAL": 3, "ARTIFACT": 3, "RESOURCE": 1}) == {"class": "ARTIFACT", "count": 3}
    assert MODEL.error_pair({"INTERNAL": 1, "RESOURCE": 4}) == {"class": "RESOURCE", "count": 4}
    assert MODEL.error_pair({}) == {"class": "NONE", "count": 0}
    assert MODEL.error_pair({"TIMEOUT": 0}) == {"class": "NONE", "count": 0}
    for bad in ({"NONE": 1}, {"TIMEOUT": -1}, {"TIMEOUT": True}, {"reason": 1}):
        with pytest.raises(ValueError):
            MODEL.error_pair(bad)


@pytest.mark.parametrize("version, accepted", [("1.0.0-01", False), ("1.0.0-rc.01", False), ("1.0.0-0", True),
                                               ("1.0.0-0a", True), ("1.0.0-rc.1", True), ("1.0.0+001", True),
                                               ("1.0.0-" + "a" * 59, False)])
def test_the_version_pattern_in_the_model_and_in_the_schema(version, accepted):
    assert SCHEMA["$defs"]["serviceHealth"]["properties"]["version"]["pattern"] == MODEL.VERSION_PATTERN
    assert (re.fullmatch(MODEL.VERSION_PATTERN, version) is not None and len(version) <= 64) == accepted
    read = _valid_read()
    read["services"][0]["version"] = version
    assert MODEL.check_read(read) == ({"accept": True} if accepted else
                                      {"refuse": "SHAPE", "pointer": "/services/0/version"})
    assert _schema_refuses(read) != accepted


def test_a_trailing_newline_is_refused_by_the_model():
    read = _valid_read()
    read["services"][0]["version"] = "2.3.0\n"
    assert MODEL.check_read(read) == {"refuse": "SHAPE", "pointer": "/services/0/version"}
    assert re.fullmatch(MODEL.VERSION_PATTERN, "2.3.0\n") is None


def test_the_two_sources_are_unchanged_and_their_pins_hold():
    pins = {row["path"]: row["sha256"] for row in RECORD["sources"] if "path" in row}
    assert list(pins) == ["architecture/services.yaml", "docs/TENANT_HARNESS_OVERVIEW.md"]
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
    raw = READ(PH.MODEL_PATH)
    return {PH.MODEL_PATH: raw.replace(b"\nimport re\n", b"\nimport json\nimport re\n", 1)}


def _schema_without_a_catalogue_id():
    schema = copy.deepcopy(SCHEMA)
    schema["$defs"]["serviceHealth"]["properties"]["service"]["enum"].pop()
    return {PH.SCHEMA_PATH: _bytes(schema)}


RECORD_CASES = [
    lambda: _codes(record=_record(lambda r: r.update(extra=1))),
    lambda: _codes(record=_record(lambda r: r.update(status="MERGED"))),
    lambda: _codes(record=_record(lambda r: r["sources"][0].update(path="architecture/taxonomy.yaml"))),
    lambda: _codes(record=_record(lambda r: r["errorClasses"].reverse())),
    lambda: _codes(vectors=_vectors(lambda v: v["cases"][0].pop("title"))),
]
BASIS_CASES = [
    lambda: _codes(record=_record(lambda r: r["schema"].update(sha256="0" * 64))),
    lambda: _codes(record=_record(lambda r: r["sources"][0].update(sha256="0" * 64))),
    lambda: _codes(files=_model_importing_json()),
    lambda: _codes(files=_schema_without_a_catalogue_id()),
    lambda: _codes(record=_record(lambda r: r["catalogue"]["services"].reverse())),
]
VECTOR_CASES = [
    lambda: _codes(vectors=_vectors(lambda v: _case(v, "PH-N-7")["expect"].update(pointer="/services/0/service"))),
    lambda: _codes(vectors=_vectors(lambda v: _case(v, "PH-N-8a")["expect"].update(refuse="ERROR_COUNT"))),
    lambda: _codes(vectors=_vectors(lambda v: _case(v, "PH-V-3").update(expect={"refuse": "SHAPE", "pointer": ""}))),
    lambda: _codes(vectors=_vectors(lambda v: v.update(cases=[c for c in v["cases"]
                                                              if c["expect"].get("refuse") != "ERROR_COUNT"]))),
    lambda: _codes(vectors=_vectors(lambda v: _case(v, "PH-N-11b").update(id="PH-N-11a"))),
]


@pytest.mark.parametrize("run, code", [(f, "PH_RECORD") for f in RECORD_CASES] + [(f, "PH_BASIS") for f in BASIS_CASES]
                         + [(f, "PH_VECTOR") for f in VECTOR_CASES])
def test_each_checker_code_has_failing_cases(run, code):
    assert run() == [code]


def test_the_count_cascade_reaches_this_head():
    """The count cascade reaches this head (CONTRACT_305 r2 section 3g; Q-C2-305-1 (a)): the YAML catalog under
    task-packets/ counts C, and the two count-literal lines read C (C = C(304) + 1 + K, K = 0; L4)."""
    count = 335
    assert len(list((ROOT / "task-packets").glob("*.yaml"))) == count
    packets_test = (ROOT / "tests/test_task_packets.py").read_text(encoding="utf-8")
    readiness = (ROOT / "scripts/validate_readiness.py").read_text(encoding="utf-8")
    line = r"(?m)^    assert len\(files\) == EXPECTED_PACKET_COUNT == (\d+)$"
    assert re.findall(line, packets_test) == [str(count)]
    assert re.findall(r"(?m)^EXPECTED_PACKET_COUNT = (\d+)$", readiness) == [str(count)]
