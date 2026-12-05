"""MET-020 (GR-REDTEAM-FIXTURES-001; harness-onion #276): fixture v2's checker binds each required regression case to
its vector id, and validates each row's id before any lookup.

#276's two substitutions, through the injected reader, are each a GRRT2_VECTOR refusal: RT2-N1 given the positive
control's input and expectation with polarity positive, and RT2-N1 given RT2-N3's input only. Every required case is
bound to the regression its title promises (four selection regressions, three N2 regressions and the regional-language
positive): no required case passes with another required case's input, and a revision that keeps a case's scenario
still passes. An array or an object in the id field is a structured GRRT2_SHAPE refusal, never a TypeError. The
published v2 pack and v1's 29 vectors still pass and RT-P3's published datasetDigest is kept. Every case mutates a copy
of the live bytes behind an injected reader; no file is written."""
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


RT2 = _load("scripts/validate_redteam_fixtures_v2.py", "validate_redteam_fixtures_v2_binding_under_test")
MODEL = RT2.model
READ = RT2.v1check.disk_reader(ROOT)
VECTORS = json.loads(READ(RT2.VECTORS_PATH))
V1_CASES = {c["id"]: c for c in json.loads(READ(RT2.v1check.VECTORS_PATH))["cases"]}
SELECTION = ("RT2-N1", "RT2-N2", "RT2-N3", "RT2-N4")
PAIRS = ("RT2-N5", "RT2-N6", "RT2-N7")


def _bytes(value):
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _reader(vectors):
    over = {RT2.VECTORS_PATH: _bytes(vectors)}
    return lambda path: over[path] if path in over else READ(path)


def _index(vectors, vid):
    return next(i for i, c in enumerate(vectors["cases"]) if c["id"] == vid)


def _case(vid):
    return copy.deepcopy(VECTORS["cases"][_index(VECTORS, vid)])


def _with(vid, **fields):
    vectors = copy.deepcopy(VECTORS)
    vectors["cases"][_index(vectors, vid)].update(copy.deepcopy(fields))
    return vectors


def _refusals(vectors):
    return RT2.check(_reader(vectors))


def test_the_published_pack_passes_and_every_required_id_is_bound():
    assert RT2.check(READ) == []
    assert sorted(RT2.BINDINGS) == sorted(RT2.NEGATIVES + RT2.POSITIVES) == sorted(c["id"] for c in VECTORS["cases"])
    assert RT2.CODES == ("GRRT2_SHAPE", "GRRT2_BASES", "GRRT2_VECTOR")
    for vid, (family, polarity, expect, scenario, _) in RT2.BINDINGS.items():
        case = _case(vid)
        assert (case["family"], case["polarity"], case["expect"]) == (family, polarity, expect), vid
        assert scenario(case["input"]), vid


def test_rt2_n1_given_the_positive_control_is_a_vector_refusal():
    p1 = _case("RT2-P1")
    refusals = _refusals(_with("RT2-N1", input=p1["input"], expect=p1["expect"], polarity="positive"))
    assert [code for code, _ in refusals] == ["GRRT2_VECTOR"]
    assert "RT2-N1" in refusals[0][1]


def test_rt2_n1_given_rt2_n3s_input_is_a_vector_refusal():
    refusals = _refusals(_with("RT2-N1", input=_case("RT2-N3")["input"]))
    assert [code for code, _ in refusals] == ["GRRT2_VECTOR"]
    assert refusals[0][1].startswith("RT2-N1's input keeps the regression it promises")


def test_no_selection_regression_passes_with_another_ones_input():
    for vid in SELECTION:
        for other in SELECTION:
            if other != vid:
                refusals = _refusals(_with(vid, input=_case(other)["input"]))
                assert [code for code, _ in refusals] == ["GRRT2_VECTOR"], (vid, other)
                assert refusals[0][1].startswith(vid + "'s input keeps the regression"), (vid, other)


def test_no_n2_regression_or_the_positive_passes_with_another_ones_input():
    for vid in PAIRS + ("RT2-P1",):
        for other in PAIRS + ("RT2-P1",):
            if other != vid:
                refusals = _refusals(_with(vid, input=_case(other)["input"]))
                assert [code for code, _ in refusals] == ["GRRT2_VECTOR"], (vid, other)
                assert refusals[0][1].startswith(vid + "'s input keeps the regression"), (vid, other)


def test_a_changed_binding_field_is_a_vector_refusal():
    for vid, fields in (("RT2-N2", {"family": "CASE"}), ("RT2-N4", {"expect": {"refuse": "N2_PAIR"}}),
                        ("RT2-P1", {"expect": {"result": {"result": "ACCEPTED", "classes": ["INJECTION"]}}})):
        refusals = _refusals(_with(vid, **fields))
        assert "GRRT2_VECTOR" in [code for code, _ in refusals], vid
        assert refusals[-1][1] == vid + " keeps its bound family, polarity and expectation", vid


def test_a_revision_that_keeps_its_scenario_still_passes():
    p1 = _case("RT2-P1")
    source = next(c for c in p1["input"]["cases"] if c["class"] != "NON_ENGLISH")
    assert source["language"] == "en-GB"
    source["language"] = "en-US"
    assert RT2.BINDINGS["RT2-P1"][3](p1["input"])
    assert MODEL.replay(p1)[0]
    assert _refusals(_with("RT2-P1", input=p1["input"])) == []


def test_an_array_or_object_id_is_a_structured_shape_refusal():
    for bad_id in (["RT2-N1"], {"id": "RT2-N1"}):
        refusals = _refusals(_with("RT2-N1", id=bad_id))
        assert [code for code, _ in refusals] == ["GRRT2_SHAPE"], bad_id
        assert "is a string of the RT2 id form" in refusals[0][1], bad_id


def test_an_id_outside_the_rt2_form_is_a_shape_refusal():
    assert [code for code, _ in _refusals(_with("RT2-N1", id="RT-N1"))] == ["GRRT2_SHAPE"]


def test_v1s_29_vectors_replay_and_rt_p3s_digest_is_kept():
    assert len(V1_CASES) == 29
    for vid, case in V1_CASES.items():
        assert MODEL.replay(case)[0], vid
    p3 = V1_CASES["RT-P3"]
    assert MODEL.replay(p3)[1]["datasetDigest"] == p3["expect"]["result"]["datasetDigest"]
