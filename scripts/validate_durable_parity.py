#!/usr/bin/env python3
"""Durable parity (architecture/durable-parity/record.json, PI-DURABLE-PARITY-001): the checker.

check(read) validates the record and its vectors through an injected byte reader (exact paths only, no listing) and
returns its refusals as (code, message) pairs, in the order the codes run:
- DP_RECORD: the record and the vectors file, every object closed to its exact members; the replay kinds, the review
  causes, the written counts, the families and their codes are the judge's; a rule that is ON_MAIN names files of main
  only and at least one, a rule that is ADOPTED_HERE may name none; every source is cited; the background carries no
  rule but the roadmap note's; the digests of the schema, the vectors file and the judge.
- DP_BASIS: the data-correctness record's digest; every place in it that a rule names exists, and its named families are
  the basis's; the judge's effect classes and their idempotency are that record's; the import statements of the judge's
  syntax tree, at any depth, name `__future__`, `copy`, `json` or a part of one of them and nothing else, and no plain
  name in the tree is one of BY_NAME. Such a name reached as an attribute, as a string or through another call is not
  seen. The other sources are cited by path and digest and are not read here.
- DP_VECTOR: every vector is listed by its own family, once and in the file's order; every family has an accepted and a
  refused vector; every rule is named by a vector and every named rule exists, in the vector's family for at least one;
  the judge gives each vector's expected verdict at every bound loss limit; a refused vector is refused by its family's
  code, so each of the judge's ten codes is reached; every review cause is seen in an accepted vector; a vector's replay
  label is the one its trace has; without a removable group, and without all of them, every family keeps an accepted
  and a refused vector and every other rule an accepted one; the note's group is what rests on the note.
Standard library plus the judge. main() reads through the checker's own disk_reader. It shows that the set is well
formed, covers its rules and agrees with the judge; it does not show that an executor behaves so.
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
import stat
import sys
from pathlib import Path

try:
    import durable_parity as judge_module
except ImportError:
    from scripts import durable_parity as judge_module

ROOT = Path(__file__).resolve().parents[1]
RECORD_PATH = "architecture/durable-parity/record.json"
SCHEMA_PATH = "architecture/durable-parity/schema.json"
VECTORS_PATH = "architecture/durable-parity/vectors.json"
JUDGE_PATH = "scripts/durable_parity.py"
CORRECTNESS_PATH = "architecture/data-correctness/record.json"
SCHEMA_VERSION = "harness.planeon.ai/durable-parity/v1"
VECTORS_VERSION = "harness.planeon.ai/durable-parity-vectors/v1"
CODES = ("DP_RECORD", "DP_BASIS", "DP_VECTOR")
TOP = ("schemaVersion", "item", "status", "schema", "vectors", "judge", "basis", "sources", "background", "adoption",
       "replayKinds", "reviewCauses", "driver", "lossLimit", "families", "removable", "outOfScope", "openPoints")
LIMITS = [2, 3, 4, 5, 6]
NOTE, CORRECTNESS = "NOTE", "DC"
ON_MAIN, ADOPTED_HERE = "ON_MAIN", "ADOPTED_HERE"
REMOVABLE = (NOTE,)
JUDGE_IMPORTS = {"__future__", "copy", "json"}
BY_NAME = ("__import__", "__builtins__", "compile", "eval", "exec")  # names that can import without an import statement
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
CITED_DIGEST = re.compile(r"sha256:[0-9a-f]{8}(?:[0-9a-f]{56})?\Z")
MAX_BYTES = 16_777_216


class Refused(Exception):
    pass


def need(ok, message):
    if not ok:
        raise Refused(message)


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def parse_json(raw):
    need(type(raw) is bytes, "a JSON file is present")

    def pairs(items):
        keys = [k for k, _ in items]
        need(len(keys) == len(set(keys)), "a duplicate member")
        return dict(items)
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                      parse_constant=lambda c: (_ for _ in ()).throw(Refused("a non-finite number")))


def closed(value, members, where):
    need(type(value) is dict and set(value) == set(members), "%s is closed to %s" % (where, ", ".join(members)))


def text(value, where):
    need(type(value) is str and value != "", where + " is a non-empty string")


def rows(value, members, where, some=True):
    need(type(value) is list and (value or not some), where + " is a non-empty list")
    for row in value:
        closed(row, members, "a row of " + where)
        for member in members:
            text(row[member], "%s.%s" % (where, member))
    keys = [row[members[0]] for row in value]
    return keys


def check_shape(record, vectors, read):
    closed(record, TOP, "the record")
    need(record["schemaVersion"] == SCHEMA_VERSION, "schemaVersion is " + SCHEMA_VERSION)
    need(record["item"] == "PI-DURABLE-PARITY-001", "the item")
    text(record["status"], "status")
    sources = rows(record["sources"], ("id", "path", "sha256"), "sources")
    background = rows(record["background"], ("id", "name", "digest", "text"), "background")
    need(len(sources + background) == len(set(sources + background)), "a source id twice")
    need(all(DIGEST.match(row["sha256"]) for row in record["sources"]), "a source's sha256")
    need(all(CITED_DIGEST.match(row["digest"]) for row in record["background"]), "a background row's digest")
    closed(record["adoption"], ("source", "at", "text"), "adoption")
    for member in ("source", "at", "text"):
        text(record["adoption"][member], "adoption." + member)
    kinds = rows(record["replayKinds"], ("id", "text"), "replayKinds")
    need(kinds == list(judge_module.REPLAYS), "replayKinds are the judge's")
    need(record["reviewCauses"] == list(judge_module.CAUSES), "reviewCauses are the judge's")
    closed(record["lossLimit"], ("written", "boundTo", "note"), "lossLimit")
    need(record["lossLimit"]["written"] == list(judge_module.COUNTS) and record["lossLimit"]["boundTo"] == LIMITS,
         "lossLimit is written N-1, N, N+1 and bound to 2 to 6")
    text(record["lossLimit"]["note"], "lossLimit.note")
    for member in ("driver", "outOfScope", "openPoints"):
        ids = rows(record[member], ("id", "text"), member)
        need(len(ids) == len(set(ids)), "an id twice in " + member)
    need(type(record["removable"]) is list, "removable is a list")
    for group in record["removable"]:  # a group that was taken out is not listed any more
        closed(group, ("id", "vectors", "rules", "text"), "a removable group")
        text(group["text"], "removable.text")
        need(all(type(group[m]) is list and all(type(v) is str for v in group[m]) for m in ("vectors", "rules")),
             "a removable group lists vectors and rules")
    names = [group["id"] for group in record["removable"]]
    need(names == [name for name in REMOVABLE if name in names], "the removable groups are of " + ", ".join(REMOVABLE))
    families = record["families"]
    need(type(families) is list and len(families) == len(judge_module.FAMILIES), "ten families")
    cited = {record["adoption"]["source"]}
    for family, name, code in zip(families, judge_module.FAMILIES, judge_module.CODES):
        closed(family, ("id", "name", "code", "rules", "vectors"), "a family")
        need(family["id"] == name and family["code"] == code, "family %s has the judge's code %s" % (name, code))
        text(family["name"], name + ".name")
        need(type(family["rules"]) is list and family["rules"], name + " has rules")
        for place, rule in enumerate(family["rules"]):
            closed(rule, ("id", "text", "basis", "sources"), "a rule")
            need(rule["id"] == "%s.%d" % (name, place + 1), "the rules of %s are numbered in order" % name)
            text(rule["text"], rule["id"] + ".text")
            need(rule["basis"] in (ON_MAIN, ADOPTED_HERE), rule["id"] + ".basis")
            named = rows(rule["sources"], ("source", "at"), rule["id"] + ".sources", rule["basis"] == ON_MAIN)
            need(set(named) <= set(sources) | ({NOTE} if rule["basis"] == ADOPTED_HERE else set()),
                 "rule %s names a source that is not listed or cannot carry it" % rule["id"])
            cited.update(named)
        need(type(family["vectors"]) is list and all(type(v) is str for v in family["vectors"]), name + ".vectors")
    need(NOTE in background and cited - {NOTE} == set(sources), "every source is cited")
    closed(vectors, ("schemaVersion", "cases"), "the vectors file")
    need(vectors["schemaVersion"] == VECTORS_VERSION, "the vectors' schemaVersion is " + VECTORS_VERSION)
    need(type(vectors["cases"]) is list and vectors["cases"], "cases is a non-empty list")
    for member, path in (("schema", SCHEMA_PATH), ("vectors", VECTORS_PATH), ("judge", JUDGE_PATH)):
        closed(record[member], ("path", "sha256"), member)
        need(record[member]["path"] == path, "%s.path is %s" % (member, path))
        need(record[member]["sha256"] == digest(read(path)), "the %s's digest" % member)


def at_path(value, path):
    """The value at a dotted path of a JSON document; a list's row is found by its first member's value."""
    for part in path.split("."):
        if type(value) is list:
            value = {next(iter(row.values())): row for row in value if type(row) is dict}
        need(type(value) is dict and part in value, "no such place: " + path)
        value = value[part]
    return value


def imported(raw):
    """The first part of every name that the import statements of a source name, and each plain name out of BY_NAME."""
    found = set()
    for node in ast.walk(ast.parse(raw)):
        if isinstance(node, ast.Import):
            found.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            found.add("." * node.level + (node.module or "").split(".")[0])
        elif isinstance(node, ast.Name) and node.id in BY_NAME:
            found.add(node.id)
    return found


def check_basis(record, read):
    closed(record["basis"], ("dataCorrectness",), "basis")
    pin = record["basis"]["dataCorrectness"]
    closed(pin, ("path", "sha256", "families", "effectClasses"), "basis.dataCorrectness")
    need(pin["path"] == CORRECTNESS_PATH and type(pin["sha256"]) is str and DIGEST.match(pin["sha256"]),
         "basis.dataCorrectness pins " + CORRECTNESS_PATH)
    raw = read(CORRECTNESS_PATH)
    need(pin["sha256"] == digest(raw), "the data-correctness record's digest")
    row = next(s for s in record["sources"] if s["id"] == CORRECTNESS)
    need((row["path"], row["sha256"]) == (pin["path"], pin["sha256"]), "the source DC is the basis's file")
    correctness = parse_json(raw)
    cited = {s["at"] for f in record["families"] for r in f["rules"] for s in r["sources"]
             if s["source"] == CORRECTNESS}
    families = {at for at in cited if at.startswith("RF-")}
    need(pin["families"] == sorted(families), "basis.dataCorrectness.families are the ones the rules cite")
    for at in families:
        at_path(correctness["ruleFamilies"], at)
    for at in cited - families:
        need(type(at_path(correctness, at)) is str, "a cited place holds one text: " + at)
    classes = [r["class"] for r in at_path(correctness, "operationIds.toolEffectClasses")]
    need(pin["effectClasses"] == classes == list(judge_module.EFFECT_CLASSES), "the effect classes are that record's")
    for name, member in (("RECEIPT_KEY", "receiptKey"), ("NATIVE", "native")):
        binds = at_path(correctness, "operationIds.%s.binds" % member)
        need(binds == [c for c in classes if name in judge_module.EFFECT_CLASSES[c]],
             "the classes that %s binds are that record's" % name)
    need(imported(read(JUDGE_PATH)) == JUDGE_IMPORTS, "the judge imports %s only" % ", ".join(sorted(JUDGE_IMPORTS)))


def replay_of(case):
    """The replay kind that a trace has, read from its steps alone (the record's replayKinds say the same in words)."""
    done, asked, repeated, broken = set(), [], False, False
    for step in case["steps"]:
        op, given, saw = step["op"], step["in"], step["saw"]
        if (any(call["as"] != "FIRST" for call in saw.get("calls", []))
                or any(row["reached"] > 1 for row in saw.get("target", {}).values())):
            return "FRESH_EXECUTION"
        if op in ("submit", "approve", "input", "receive"):
            request = [op, given.get("key"), given.get("approval"), given.get("event")]
            repeated = repeated or request in asked
            asked.append(request)
        repeated = repeated or (op == "start" and broken and bool(done))
        broken = broken or op in ("cycle", "lose", "stop", "lapse")
        done |= {key for key, state in saw.get("journal", {}).items() if state == "DONE"}
    return "RECORDED_RESULT_REPLAY" if repeated else "STATE_MACHINE_REPLAY" if broken else "NO_REPLAY"


def check_removable(record, cases):
    """Every removable group, and all of them, can leave: both kinds stay, and an accepted vector for each rule."""
    groups = {group["id"]: group for group in record["removable"]}
    ids = {case["id"] for case in cases}
    rules = {r["id"]: {s["source"] for s in r["sources"]} for f in record["families"] for r in f["rules"]}
    note = [name for name, sources in rules.items() if NOTE in sources]
    resting = [c["id"] for c in cases if set(c["refs"]) <= set(note)]
    need(note == groups.get(NOTE, {"rules": []})["rules"] and resting == groups.get(NOTE, {"vectors": []})["vectors"],
         "the note's group is what rests on the note")
    need(all(name == NOTE or name in {row["id"] for row in record["openPoints"]} for name in groups),
         "a removable group belongs to the note or to an open point")
    for leaving in [[]] + [[g] for g in groups.values()] + [list(groups.values())]:
        gone = {v for g in leaving for v in g["vectors"]}
        need(gone <= ids, "a removable vector does not exist")
        rest = [c for c in cases if c["id"] not in gone]
        kept = set(rules) - {r for g in leaving for r in g["rules"]}
        need({r for c in rest for r in c["refs"]} == kept
             == {r for c in rest if c["expect"] == "ACCEPT" for r in c["refs"]},
             "without %s a rule has no accepted vector" % sorted(gone))
        need({(c["family"], c["expect"] == "ACCEPT") for c in rest} == {(f["id"], kind) for f in record["families"]
                                                                       for kind in (True, False)},
             "without %s a family lacks an accepted or a refused vector" % sorted(gone))


def check_vectors(record, vectors):
    cases = vectors["cases"]
    for case in cases:
        need(type(case) is dict and type(case.get("id")) is str, "a vector has an id")
    ids = [case["id"] for case in cases]
    need(len(ids) == len(set(ids)), "a vector id twice")
    listed = [v for family in record["families"] for v in family["vectors"]]
    need(listed == ids, "the families list every vector once, in the file's order")
    rules = {r["id"]: r for f in record["families"] for r in f["rules"]}
    codes = {f["id"]: f["code"] for f in record["families"]}
    causes, named, polarity = set(), set(), {name: set() for name in codes}
    for case in cases:
        for limit in LIMITS:
            try:
                got = judge_module.judge(case, limit)
            except Exception as exc:
                raise Refused("vector %s is malformed at limit %d: %s" % (case["id"], limit, exc))
            need(got == case["expect"], "vector %s gives %s at limit %d" % (case["id"], json.dumps(got), limit))
        family = case["family"]
        need(case["id"] in next(f["vectors"] for f in record["families"] if f["id"] == family),
             "vector %s is listed by its own family" % case["id"])
        accepted = case["expect"] == "ACCEPT"
        need(accepted == ("-P" in case["id"]), "vector %s's id tells its polarity" % case["id"])
        need(accepted or case["expect"]["refuse"] == codes[family],
             "vector %s is refused by its family's code" % case["id"])
        polarity[family].add(accepted)
        need(set(case["refs"]) <= set(rules), "vector %s names an unknown rule" % case["id"])
        need(any(ref.rsplit(".", 1)[0] == family for ref in case["refs"]),
             "vector %s names a rule of its family" % case["id"])
        need(case["replay"] == replay_of(case), "vector %s is labelled %s" % (case["id"], replay_of(case)))
        named.update(case["refs"])
        if accepted:
            causes.update(r["cause"] for step in case["steps"] for r in step["saw"].get("reviews", []))
    need(all(kinds == {True, False} for kinds in polarity.values()), "a family lacks an accepted or a refused vector")
    need(named == set(rules), "a rule has no vector: " + ", ".join(sorted(set(rules) - named)))
    need(causes == set(judge_module.CAUSES), "a review cause is seen in no accepted vector")
    check_removable(record, cases)


def check(read):
    """The refusals of the record at read, as (code, message) pairs in the codes' order; [] when it passes."""
    try:
        record, vectors = parse_json(read(RECORD_PATH)), parse_json(read(VECTORS_PATH))
        check_shape(record, vectors, read)
    except Exception as exc:  # a malformed record or vectors file stops at its shape
        return [("DP_RECORD", str(exc))]
    refusals = []
    for code, run in (("DP_BASIS", lambda: check_basis(record, read)),
                      ("DP_VECTOR", lambda: check_vectors(record, vectors))):
        try:
            run()
        except Exception as exc:
            refusals.append((code, str(exc)))
    return refusals


def _refuse_unless(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def disk_reader(root: Path = ROOT):
    """The checker's own repository reader: bounded, regular, single-link files under root, exact relative paths only,
    linked ancestors refused (validate_data_correctness's reader form)."""
    def read(path: str) -> bytes:
        _refuse_unless(type(path) is str and path and not path.startswith("/") and "\\" not in path and "\n" not in path
                       and all(part not in ("", ".", "..") for part in path.split("/")),
                       "unsafe repository path: %r" % (path,))
        parent = root
        for part in path.split("/")[:-1]:
            parent /= part
            _refuse_unless(stat.S_ISDIR(parent.lstat().st_mode), "linked or missing ancestor: " + path)
        target = parent / path.split("/")[-1]
        before = target.lstat()
        _refuse_unless(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= MAX_BYTES,
                       "bounded regular single-link file: " + path)
        raw = target.read_bytes()
        after = target.lstat()
        identity = lambda row: (row.st_dev, row.st_ino, row.st_mode, row.st_nlink, row.st_size, row.st_mtime_ns,
                                row.st_ctime_ns)
        _refuse_unless(identity(before) == identity(after) and len(raw) == before.st_size,
                       "file changed during read: " + path)
        return raw
    return read


def main(argv=None):
    root = Path((argv or sys.argv[1:] or [str(ROOT)])[0])
    read = disk_reader(root)
    refusals = check(read)
    if refusals:
        for code, message in refusals:
            print("%s: %s" % (code, message))
        print("DURABLE PARITY REFUSED: %d" % len(refusals))
        return 1
    record, cases = parse_json(read(RECORD_PATH)), parse_json(read(VECTORS_PATH))["cases"]
    accepted = sum(case["expect"] == "ACCEPT" for case in cases)
    print("DURABLE PARITY OK: %d families, %d rules, %d vectors (%d accepted, %d refused) at limits %d to %d" % (
        len(record["families"]), sum(len(f["rules"]) for f in record["families"]), len(cases), accepted,
        len(cases) - accepted, LIMITS[0], LIMITS[-1]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
