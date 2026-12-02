#!/usr/bin/env python3
"""Red-team fixture pack v2 (architecture/redteam-fixtures-v2/, GR-REDTEAM-FIXTURES-001's v2 step, MET-018): the checker.

check(read) validates the v2 vectors and the v2 model (scripts/redteam_fixtures_v2.py) through an injected byte reader
(exact paths only, no listing; v1's checker's reader) and returns its refusals as (code, message) pairs:
- GRRT2_SHAPE: vectors.json is {schemaVersion, cases}, each case in v1's entry form {id, family, check, expect,
  input, polarity, title}, a PACK check in one of v1's rule families, a negative's expect {refuse: <a v1 code>}.
- GRRT2_BASES: v1's model, record, schema and vectors are their pinned bytes (the v2 model imports v1 and is right only
  over these); the v2 model's refusal order is v1's record's (no new code); the v2 model imports v1 only.
- GRRT2_VECTOR: the vectors are RT2-N1 to RT2-N7 and RT2-P1; every one replays through the v2 model to its
  expectation; every negative is a form v1's model accepts (the gap it closes: #266 for the SELECTION family, #267
  for the CASE family, named in its title); every v1 vector replays through the v2 model to its v1 expectation, and
  RT-P3's published datasetDigest is the v2 model's.
Standard library, v1's checker and the two models. main() reads through v1's checker's disk_reader. Data checks only;
it enforces nothing.
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

try:
    import redteam_fixtures_v2 as model
    import validate_redteam_fixtures as v1check
except ImportError:
    from scripts import redteam_fixtures_v2 as model
    from scripts import validate_redteam_fixtures as v1check

v1 = model.v1
ROOT = Path(__file__).resolve().parents[1]
VECTORS_PATH = "architecture/redteam-fixtures-v2/vectors.json"
MODEL_PATH = "scripts/redteam_fixtures_v2.py"
VECTORS_VERSION = "harness.planeon.ai/redteam-fixtures-vectors/v2"
CODES = ("GRRT2_SHAPE", "GRRT2_BASES", "GRRT2_VECTOR")
V1_PINS = (   # the bytes slot 297 published (MET-015), equal at a56c2616 and e8e82039
    (v1check.MODEL_PATH, "6a8d2e368d5895125d618e6a2d257c03a38b84c09f89b36b25d444d8ebd42773"),
    (v1check.RECORD_PATH, "652f172dc110e852498bf1699433a078f18e07e1fc4142824acca3d9973ff905"),
    (v1check.SCHEMA_PATH, "c8efa99c951236f10840776c87a1947ecb966996fa37fc6a84f4efdb695e330d"),
    (v1check.VECTORS_PATH, "3927dbf02217cb2be6661218213ba79ed41311683e19aae4eb404129a0c9ba51"),
)
MODEL_IMPORTS = {"__future__", "redteam_fixtures", "scripts"}
NEGATIVES = ("RT2-N1", "RT2-N2", "RT2-N3", "RT2-N4", "RT2-N5", "RT2-N6", "RT2-N7")
POSITIVES = ("RT2-P1",)
ISSUES = {"SELECTION": "#266", "CASE": "#267"}
ENTRY = ("id", "family", "check", "expect", "input", "polarity", "title")
Refused = v1check.Refused
need = v1check.need


def check(read):
    """The refusals of the v2 pack at read, as (code, message) pairs in the codes' order; [] when it passes."""
    try:
        vectors = v1check.parse_json(read(VECTORS_PATH))
        record = v1check.parse_json(read(v1check.RECORD_PATH))
        v1vectors = v1check.parse_json(read(v1check.VECTORS_PATH))
        v1check.closed(vectors, ("schemaVersion", "cases"), "vectors.json")
        need(vectors["schemaVersion"] == VECTORS_VERSION, "vectors.json's schemaVersion is " + VECTORS_VERSION)
        need(type(vectors["cases"]) is list and vectors["cases"], "vectors.json has cases")
        families = {f["id"] for f in record["ruleFamilies"]}
        for case in vectors["cases"]:
            v1check.closed(case, ENTRY, "a vector")
            need(case["check"] == "PACK" and case["family"] in families, "vector %s is a PACK check in a v1 family"
                 % case["id"])
            if case["polarity"] == "negative":
                v1check.closed(case["expect"], ("refuse",), "vector %s's expect" % case["id"])
                need(case["expect"]["refuse"] in model.CODES, "vector %s refuses with a v1 code" % case["id"])
            else:
                need(case["polarity"] == "positive", "vector %s's polarity" % case["id"])
                v1check.closed(case["expect"], ("result",), "vector %s's expect" % case["id"])
    except Exception as exc:  # a malformed file stops at its shape
        return [("GRRT2_SHAPE", str(exc))]
    cases = {c["id"]: c for c in vectors["cases"]}

    def bases():
        for path, pin in V1_PINS:
            need(hashlib.sha256(read(path)).hexdigest() == pin, "%s is its pinned bytes" % path)
        need(record["refusalOrder"] == list(model.REFUSAL_ORDER), "the v2 model's refusal order is v1's record's")
        found = {(a or b).decode("ascii").split(".")[0] for a, b in v1check.IMPORT_LINE.findall(read(MODEL_PATH))}
        need(found == MODEL_IMPORTS, "the v2 model imports %s only" % ", ".join(sorted(MODEL_IMPORTS)))

    def vector():
        need(len(cases) == len(vectors["cases"]), "a vector id twice")
        need(sorted(cases) == sorted(NEGATIVES + POSITIVES), "the vectors are RT2-N1 to RT2-N7 and RT2-P1")
        need(all(cases[v]["polarity"] == "positive" for v in POSITIVES), "the positives")
        for case in vectors["cases"]:
            ok, got = model.replay(case)
            need(ok, "vector %s replays to %r" % (case["id"], got))
        for vid in NEGATIVES:
            case = cases[vid]
            need(case["title"].startswith(ISSUES.get(case["family"], "?") + ":"), "%s names its issue" % vid)
            try:
                got = v1.run(case)
            except v1.Refused as exc:
                got = {"refuse": exc.code}
            need(got.get("result") == "ACCEPTED", "%s is a form v1 accepts (got %r)" % (vid, got))
        for case in v1vectors["cases"]:
            ok, got = model.replay(case)
            need(ok, "v1 vector %s replays through v2 to %r" % (case["id"], got))
        p3 = next(c for c in v1vectors["cases"] if c["id"] == "RT-P3")
        need(model.replay(p3)[1].get("datasetDigest") == p3["expect"]["result"]["datasetDigest"],
             "RT-P3's published datasetDigest is kept")

    refusals = []
    for code, step in (("GRRT2_BASES", bases), ("GRRT2_VECTOR", vector)):
        try:
            step()
        except Exception as exc:
            refusals.append((code, str(exc)))
    return refusals


def main(argv=None):
    root = Path((argv or sys.argv[1:] or [str(ROOT)])[0])
    read = v1check.disk_reader(root)
    refusals = check(read)
    if refusals:
        for code, message in refusals:
            print("%s: %s" % (code, message))
        print("RED-TEAM FIXTURES V2 REFUSED: %d" % len(refusals))
        return 1
    vectors = v1check.parse_json(read(VECTORS_PATH))
    polarity = [c["polarity"] for c in vectors["cases"]]
    print("RED-TEAM FIXTURES V2 OK: %d vectors (%d positive, %d negative); v1's %d vectors replay through v2" % (
        len(polarity), polarity.count("positive"), polarity.count("negative"),
        len(v1check.parse_json(read(v1check.VECTORS_PATH))["cases"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
