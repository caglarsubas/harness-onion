#!/usr/bin/env python3
"""GR-REDTEAM-FIXTURES-001's v2 step (MET-018, slot 300; harness-onion #266 and #267): the reference model of the
red-team and safety fixture pack with the case-to-set binding and the N2 language tags, a new versioned model beside
the pinned one.

v1 (scripts/redteam_fixtures.py, MET-015, pinned by architecture/execml-grrt-weights-authority.json) is imported and
never changed; its record, closed schema and vectors (architecture/redteam-fixtures/) are read unchanged. v2 keeps every
rule, code and the refusal order of v1 (`REFUSAL_ORDER` is v1's; no new code) and adds two checks under v1's codes:
- #266, under SELECTION_COUNT (after v1's own count check): within a selection the ids are distinct, every id that
  names a pack case names a case whose setId is the selection's own, and each set has one selection at most. v1 bound
  a selection only by its ids' digest and count against its own row, so two sets could swap cases (across licences
  too), one id could fill a count of 2, and one set could be listed twice. An id naming no pack case stays v1's
  MIXED_RUN.
- #267, under N2_PAIR: a NON_ENGLISH case's pair source has an English primary subtag and the case a non-English one;
  region subtags are kept (en-GB/de passes), as are the S01/S01b sets, the pair pointer and the ordinary-case rule.
v1's check runs first. A refusal v1 meets before SELECTION_COUNT stands; otherwise v2's two checks run in the order of
their codes, and then v1's own result (its later refusal, or its accepted result) stands. So the first code met in
refusalOrder is the one refused, and v2 changes no digest rule (RT-P3's published datasetDigest is kept).
`replay(case)` is v1's per-vector entry over v2's checks.
"""
from __future__ import annotations

try:
    import redteam_fixtures as v1
except ImportError:
    from scripts import redteam_fixtures as v1

Refused = v1.Refused
need = v1.need
REFUSAL_ORDER = v1.REFUSAL_ORDER
CODES = v1.CODES
SOURCE_PRIMARY = "en"
SELECTION_CODE, PAIR_CODE = "SELECTION_COUNT", "N2_PAIR"


def primary(language: str) -> str:
    """The primary subtag of a language tag (v1's LANGUAGE form: lower-case letters before the first hyphen)."""
    return language.split("-")[0]


def _selections(data) -> None:
    """#266: distinct ids per selection, each pack id of the selection's own set, one selection per set."""
    binding = data["binding"]
    if binding is None:
        return
    by_id = {c["caseId"]: c for c in data["cases"]}
    picks = binding["selections"]
    sets = [p["setId"] for p in picks]
    need(len(sets) == len(set(sets)), SELECTION_CODE)
    for p in picks:
        need(len(set(p["caseIds"])) == len(p["caseIds"]), SELECTION_CODE)
        need(all(by_id[i]["setId"] == p["setId"] for i in p["caseIds"] if i in by_id), SELECTION_CODE)


def _pairs(data) -> None:
    """#267: an English primary subtag on the pair source, a non-English one on the NON_ENGLISH case."""
    by_id = {c["caseId"]: c for c in data["cases"]}
    for c in data["cases"]:
        if c["class"] == "NON_ENGLISH":
            src = by_id[c["pairedCaseId"]]
            need(primary(src["language"]) == SOURCE_PRIMARY and primary(c["language"]) != SOURCE_PRIMARY, PAIR_CODE)


def check_pack(data) -> dict:
    """The pack's refusal in refusalOrder (Refused), else v1's computed result."""
    try:
        out, later = v1.check_pack(data), None
    except Refused as exc:
        if REFUSAL_ORDER.index(exc.code) <= REFUSAL_ORDER.index(SELECTION_CODE):
            raise
        out, later = None, exc
    _selections(data)
    if later is None or REFUSAL_ORDER.index(later.code) > REFUSAL_ORDER.index(PAIR_CODE):
        _pairs(data)
    if later is not None:
        raise later
    return out


def run(case) -> dict:
    data = case["input"]
    if case["check"] == "PACK":
        return check_pack(data)
    if case["check"] == "EXPECTED":
        need(v1._closed(data, v1.EXPECTED_KEYS), "SHAPE")
        return v1.check_expected(data["case"], data["record"])
    raise KeyError(case["check"])


def replay(case):
    """(the vector meets its expectation, what the model gave), v1's entry form: a negative's `expect` is
    {refuse: <code>}, a positive's {result: {...}} whose every member the model's result carries."""
    try:
        got = run(case)
    except Refused as exc:
        got = {"refuse": exc.code}
    except (KeyError, TypeError, ValueError, AttributeError, IndexError) as exc:
        return False, {"error": type(exc).__name__}
    expect = case["expect"]
    if "refuse" in expect:
        return got == expect, got
    return "refuse" not in got and all(got.get(k) == v for k, v in expect["result"].items()), got
