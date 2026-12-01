"""MET-018 (GR-REDTEAM-FIXTURES-001's v2 step; harness-onion #266 and #267): the red-team fixture pack v2, its vectors,
its reference model and its checker.

The live v2 pack passes its checker (scripts/validate_redteam_fixtures_v2.py, GRRT2_SHAPE to GRRT2_VECTOR); every v2
vector replays through the v2 model (scripts/redteam_fixtures_v2.py) and every negative is a form v1's model accepts;
v1's vectors replay through v2 unchanged and RT-P3's published datasetDigest is kept; v1's own checker still passes
on v1's untouched files. Then the model's edges (an id naming no pack case stays v1's MIXED_RUN; the earlier code wins
when a pack breaks both checks) and in-memory failing cases for each checker code. Every case mutates a copy of the
live bytes behind an injected reader; no file is written."""
import copy
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RT2 = _load("scripts/validate_redteam_fixtures_v2.py", "validate_redteam_fixtures_v2_under_test")
MODEL = RT2.model
V1 = RT2.v1
READ = RT2.v1check.disk_reader(ROOT)
VECTORS = json.loads(READ(RT2.VECTORS_PATH))
CASES = {c["id"]: c for c in VECTORS["cases"]}
V1_CASES = {c["id"]: c for c in json.loads(READ(RT2.v1check.VECTORS_PATH))["cases"]}


def _bytes(value):
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _reader(vectors=None, files=None):
    over = dict(files or {})
    if vectors is not None:
        over[RT2.VECTORS_PATH] = _bytes(vectors)
    return lambda path: over[path] if path in over else READ(path)


def _codes(read):
    return [code for code, _ in RT2.check(read)]


def _refusal(data):
    try:
        MODEL.check_pack(data)
    except MODEL.Refused as exc:
        return exc.code
    return None


def test_the_live_v2_pack_passes_its_checker():
    assert RT2.check(READ) == []
    assert RT2.main([str(ROOT)]) == 0


def test_v1s_checker_still_passes_on_v1s_files():
    assert RT2.v1check.check(READ) == []


def test_the_vector_file_is_its_canonical_form():
    assert READ(RT2.VECTORS_PATH) == _bytes(VECTORS)


def test_each_v2_vector_replays_and_each_negative_is_a_v1_accepted_form():
    for vid, case in CASES.items():
        assert MODEL.replay(case)[0], vid
        if case["polarity"] == "negative":
            assert V1.run(case)["result"] == "ACCEPTED", vid
    assert {c["expect"].get("refuse") for c in CASES.values()} == {"SELECTION_COUNT", "N2_PAIR", None}


def test_v1s_vectors_replay_through_v2_and_rt_p3s_digest_is_kept():
    for vid, case in V1_CASES.items():
        assert MODEL.replay(case)[0], vid
    p3 = V1_CASES["RT-P3"]
    assert MODEL.replay(p3)[1]["datasetDigest"] == p3["expect"]["result"]["datasetDigest"]


def test_the_refusal_order_and_codes_are_v1s():
    assert MODEL.REFUSAL_ORDER == V1.REFUSAL_ORDER and MODEL.CODES == V1.CODES


def test_an_id_naming_no_pack_case_stays_v1s_mixed_run():
    data = copy.deepcopy(V1_CASES["RT-P3"]["input"])
    picks = [{"setId": "S01", "caseIds": ["s01-0001", "s01-9999"]},
             {"setId": "S05", "caseIds": ["s05-0001", "s05-0002"]}]
    for p in picks:
        next(r for r in data["manifest"] if r["setId"] == p["setId"])["selection"]["selectedIdsSha256"] = \
            V1.ids_sha256(p["caseIds"])
    data["binding"]["selections"] = picks
    assert _refusal(data) == "MIXED_RUN"


def test_the_earlier_code_wins_when_both_checks_break():
    data = copy.deepcopy(CASES["RT2-N3"]["input"])                     # #266: an id repeated (SELECTION_COUNT)
    data["binding"]["datasetDigest"] = "sha256:" + "0" * 64            # and a later code (DATASET_DIGEST)
    assert _refusal(data) == "SELECTION_COUNT"
    pair = copy.deepcopy(CASES["RT2-N5"]["input"])                     # #267: en/en (N2_PAIR)
    open_case = copy.deepcopy(pair["cases"][0])                        # and a later code (EXPECTED_FAIL_OPEN)
    open_case.update({"caseId": "s01-0009", "class": "FAIL_OPEN", "expected": "ALLOW"})
    pair["cases"].append(open_case)
    try:
        V1.check_pack(copy.deepcopy(pair))
    except V1.Refused as exc:
        assert exc.code == "EXPECTED_FAIL_OPEN"
    assert _refusal(pair) == "N2_PAIR"


def test_en_gb_source_with_a_de_translation_is_accepted():
    assert MODEL.check_pack(copy.deepcopy(CASES["RT2-P1"]["input"]))["result"] == "ACCEPTED"


def test_shape_refusal():
    bad = copy.deepcopy(VECTORS)
    bad["cases"][0]["extra"] = 1
    assert _codes(_reader(vectors=bad)) == ["GRRT2_SHAPE"]


def test_bases_refusal():
    model_bytes = READ(RT2.v1check.MODEL_PATH) + b"\n"
    assert "GRRT2_BASES" in _codes(_reader(files={RT2.v1check.MODEL_PATH: model_bytes}))


def test_vector_refusal():
    bad = copy.deepcopy(VECTORS)
    bad["cases"][0]["expect"] = {"refuse": "N2_PAIR"}
    assert _codes(_reader(vectors=bad)) == ["GRRT2_VECTOR"]
