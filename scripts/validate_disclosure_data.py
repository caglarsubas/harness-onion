#!/usr/bin/env python3
"""Disclosure data (architecture/disclosure-data/record.json, DISCLOSURE-DATA-001, MET-024): the checker.

check(read) validates the record and its vectors through an injected byte reader (exact paths only, no listing) and
returns its refusals as (code, message) pairs, in the order the codes run:
- DD_RECORD: the schema's top level is its `session` definition; the record against the schema's `record` definition
  and the vectors file against its `vectorsFile` definition (a JSON Schema subset checked here, every pattern with
  re.fullmatch); the pins name the member paths and the two sources, in order; the codes and the flags are the
  model's, in its order, with one rule per code and flag.
- DD_BASIS: every pin against the current bytes (the schema, the vectors, the model,
  docs/harnesses/runtime.experience.md and architecture/services.yaml); the model imports `__future__` and `re`
  only; the schema's patterns are the model's DATE_TIME, ID_PATTERN and DIGEST_PATTERN, one string each; the
  schema's lineOrigin and state enums, the model's ORIGINS and NOTICE_STATES and the record's lists are equal, the
  record's move is NOT_DELIVERED to DELIVERED and its wording version patterns are the model's; the schema's refusal
  codes and flags are the model's; the pinned services.yaml holds experience-gateway among its ids (its `  - id:`
  lines after `services:`, read without a YAML library).
- DD_VECTOR: every vector id once; a POSITIVE vector expects acceptance with no flag, a FLAGGED one acceptance with
  its flags, a NEGATIVE one a refusal; every vector replays through the model (scripts/disclosure_data.py) to its
  expectation; each vector's input is checked against the schema at the definition its `check` selects (SESSION
  against the top level, `session`; CLIENT_BODY against `clientBody`), refused there exactly when its expectation is
  a schema code (SHAPE, ORIGIN_CLIENT_SET, NOTICE_CLIENT_SET, ORIGIN_MISSING); every code and the flag is reached.
Standard library plus the reference model. main() reads through the checker's own disk_reader, which reads the six
member paths and the two sources only. Data checks only.
"""
from __future__ import annotations

import hashlib
import json
import re
import stat
import sys
from pathlib import Path

try:
    import disclosure_data as model
except ImportError:
    from scripts import disclosure_data as model

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = "architecture/disclosure-data/schema.json"
VECTORS_PATH = "architecture/disclosure-data/vectors.json"
RECORD_PATH = "architecture/disclosure-data/record.json"
MODEL_PATH = "scripts/disclosure_data.py"
VALIDATOR_PATH = "scripts/validate_disclosure_data.py"
TEST_PATH = "tests/test_disclosure_data.py"
RUNTIME_PATH = "docs/harnesses/runtime.experience.md"
CATALOGUE_PATH = "architecture/services.yaml"
PATHS = (SCHEMA_PATH, VECTORS_PATH, RECORD_PATH, MODEL_PATH, VALIDATOR_PATH, TEST_PATH, RUNTIME_PATH,
         CATALOGUE_PATH)
CODES = ("DD_RECORD", "DD_BASIS", "DD_VECTOR")
DEFS = ("lineOrigin", "line", "wordingVersion", "notice", "session", "clientBody", "pin", "case", "vectorsFile",
        "record")
VALUE_DEFS = ("lineOrigin", "line", "wordingVersion", "notice", "session")
SCHEMA_CODES = ("SHAPE", "ORIGIN_CLIENT_SET", "NOTICE_CLIENT_SET", "ORIGIN_MISSING")
GATEWAY = "experience-gateway"
MODEL_IMPORTS = {"__future__", "re"}
IMPORT_LINE = re.compile(rb"^\s*(?:from\s+([A-Za-z_][\w.]*)\s+import\b|import\s+([A-Za-z_][\w.]*))", re.M)
KEYWORDS = {"$ref", "type", "const", "enum", "pattern", "minLength", "maxLength", "minimum", "maximum", "minItems",
            "maxItems", "items", "required", "additionalProperties", "properties", "oneOf", "allOf", "not"}
TYPES = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool, "null": type(None)}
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


def same(a, b) -> bool:
    """JSON equality with exact types (true is not 1)."""
    if type(a) is not type(b):
        return False
    if type(a) is dict:
        return a.keys() == b.keys() and all(same(a[k], b[k]) for k in a)
    if type(a) is list:
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    return a == b


def schema_errors(value, node, defs, at=""):
    """The refusals of value against one schema node (the subset in KEYWORDS), as messages with their pointers."""
    where = at or "/"
    unknown = sorted(set(node) - KEYWORDS)
    if unknown or node.get("additionalProperties", False) is not False:
        yield "%s: unsupported schema keyword %s" % (where, (unknown or ["additionalProperties"])[0])
        return
    if "$ref" in node:
        name = node["$ref"][len("#/$defs/"):]
        if not node["$ref"].startswith("#/$defs/") or name not in defs:
            yield "%s: unresolved $ref %s" % (where, node["$ref"])
            return
        yield from schema_errors(value, defs[name], defs, at)
    if "type" in node:
        kinds = node["type"] if type(node["type"]) is list else [node["type"]]
        if not any(type(value) is TYPES[kind] for kind in kinds):
            yield "%s: not of type %s" % (where, "/".join(kinds))
            return
    if "const" in node and not same(value, node["const"]):
        yield "%s: not %r" % (where, node["const"])
    if "enum" in node and not any(same(value, option) for option in node["enum"]):
        yield "%s: not in its enum" % where
    if type(value) is str:
        if "pattern" in node and re.fullmatch(node["pattern"], value) is None:
            yield "%s: does not match its pattern" % where
        if not node.get("minLength", 0) <= len(value) <= node.get("maxLength", len(value)):
            yield "%s: length out of bounds" % where
    if type(value) is int and not node.get("minimum", value) <= value <= node.get("maximum", value):
        yield "%s: out of bounds" % where
    if type(value) is list:
        if not node.get("minItems", 0) <= len(value) <= node.get("maxItems", len(value)):
            yield "%s: item count out of bounds" % where
        for index, item in enumerate(value):
            if "items" in node:
                yield from schema_errors(item, node["items"], defs, "%s/%d" % (at, index))
    if type(value) is dict:
        props = node.get("properties", {})
        for name in node.get("required", ()):
            if name not in value:
                yield "%s/%s: missing" % (at, name)
        if "additionalProperties" in node:
            for name in value:
                if name not in props:
                    yield "%s/%s: not allowed" % (at, name)
        for name, sub in props.items():
            if name in value:
                yield from schema_errors(value[name], sub, defs, "%s/%s" % (at, name))
    if "oneOf" in node:
        passing = sum(1 for sub in node["oneOf"] if next(schema_errors(value, sub, defs, at), None) is None)
        if passing != 1:
            yield "%s: matches %d of oneOf's branches, not 1" % (where, passing)
    for sub in node.get("allOf", ()):
        yield from schema_errors(value, sub, defs, at)
    if "not" in node and next(schema_errors(value, node["not"], defs, at), None) is None:
        yield "%s: matches the schema under not" % where


def conforms(value, defs, name, what):
    first = next(schema_errors(value, defs[name], defs), None)
    need(first is None, "%s against $defs/%s: %s" % (what, name, first))


def catalogue_ids(lines):
    """The ids of services.yaml: its `  - id:` lines after the one `services:` line, to the next top-level key."""
    need(lines.count("services:") == 1, "services.yaml has one services: line")
    ids = []
    for line in lines[lines.index("services:") + 1:]:
        if line and not line.startswith((" ", "#")):
            break
        if line.startswith("  - id: "):
            ids.append(line[len("  - id: "):].strip())
    return ids


def patterns(node):
    """Every `pattern` string under one schema node, in document order."""
    if type(node) is dict:
        for key, value in node.items():
            if key == "pattern":
                yield value
            else:
                yield from patterns(value)
    elif type(node) is list:
        for value in node:
            yield from patterns(value)


def check_shape(schema, record, vectors):
    need(type(schema) is dict and type(schema.get("$defs")) is dict and set(DEFS) <= set(schema["$defs"]),
         "the schema defines " + ", ".join(DEFS))
    need(schema.get("$ref") == "#/$defs/session", "the schema's top level is its session definition")
    defs = schema["$defs"]
    conforms(record, defs, "record", "the record")
    conforms(vectors, defs, "vectorsFile", "the vectors file")
    for key, path in (("schema", SCHEMA_PATH), ("vectors", VECTORS_PATH), ("model", MODEL_PATH)):
        need(record[key]["path"] == path, "%s.path is %s" % (key, path))
    pins = [row["path"] for row in record["sources"] if "path" in row]
    need(pins == [RUNTIME_PATH, CATALOGUE_PATH], "the sources pin %s and %s, in order" % (RUNTIME_PATH,
                                                                                        CATALOGUE_PATH))
    need(record["codes"] == list(model.CODES), "the codes are the model's, in order")
    need(record["flags"] == list(model.FLAGS), "the flags are the model's, in order")
    need([row["code"] for row in record["rules"]] == list(model.CODES + model.FLAGS),
         "one rule per code and flag, in the model's order")


def check(read):
    """The refusals of the record at read, as (code, message) pairs in the codes' order; [] when it passes."""
    try:
        schema = parse_json(read(SCHEMA_PATH))
        record = parse_json(read(RECORD_PATH))
        vectors = parse_json(read(VECTORS_PATH))
        check_shape(schema, record, vectors)
    except Exception as exc:  # a malformed record or vectors file stops at its shape
        return [("DD_RECORD", str(exc))]
    defs = schema["$defs"]

    def basis():
        pins = [(key, record[key]) for key in ("schema", "vectors", "model")]
        pins += [(row["path"], row) for row in record["sources"] if "path" in row]
        for key, pin in pins:
            need(pin["sha256"] == digest(read(pin["path"])), "the %s pin holds the current bytes" % key)
        found = {(a or b).decode("ascii").split(".")[0] for a, b in IMPORT_LINE.findall(read(MODEL_PATH))}
        need(found == MODEL_IMPORTS, "the model imports %s only" % ", ".join(sorted(MODEL_IMPORTS)))
        line, notice, wording = defs["line"]["properties"], defs["notice"]["properties"], defs["wordingVersion"]
        need(line["at"].get("pattern") == notice["deliveredAt"].get("pattern") == model.DATE_TIME,
             "the schema's date-time pattern is the model's DATE_TIME")
        need(wording["properties"]["id"].get("pattern") == model.ID_PATTERN, "the schema's id pattern is the model's")
        need(wording["properties"]["digest"].get("pattern") == model.DIGEST_PATTERN,
             "the schema's digest pattern is the model's")
        found = sorted(set(p for name in VALUE_DEFS for p in patterns(defs[name])))
        need(found == sorted({model.DATE_TIME, model.ID_PATTERN, model.DIGEST_PATTERN}),
             "the two values' defs hold the model's three patterns and no other")
        need(defs["lineOrigin"].get("enum") == list(model.ORIGINS) == [row["origin"] for row in record["origins"]],
             "the schema's lineOrigin enum, the model's ORIGINS and the record's origins are equal")
        need(notice["state"].get("enum") == list(model.NOTICE_STATES) == record["noticeStates"],
             "the schema's state enum, the model's NOTICE_STATES and the record's notice states are equal")
        need([record["move"]["from"], record["move"]["to"]] == list(model.NOTICE_STATES),
             "the record's one move is NOT_DELIVERED to DELIVERED")
        need([record["wordingVersion"]["idPattern"], record["wordingVersion"]["digestPattern"]] ==
             [model.ID_PATTERN, model.DIGEST_PATTERN], "the record's wording version patterns are the model's")
        accept, refuse = defs["case"]["properties"]["expect"]["oneOf"]
        need(refuse["properties"]["refuse"].get("enum") == list(model.CODES),
             "the schema's refusal codes are the model's")
        flag = accept["properties"]["flags"]["items"]["properties"]["flag"]
        need(flag.get("enum") == list(model.FLAGS), "the schema's flags are the model's")
        ids = catalogue_ids(read(CATALOGUE_PATH).decode("utf-8").split("\n"))
        need(GATEWAY in ids, "the pinned services.yaml names %s among its ids" % GATEWAY)

    def vector():
        cases = vectors["cases"]
        need(len({c["id"] for c in cases}) == len(cases), "a vector id twice")
        reached = set()
        for case in cases:
            expect = case["expect"]
            want = {"POSITIVE": "accept" in expect and expect.get("flags") == [],
                    "FLAGGED": "accept" in expect and expect.get("flags") != [],
                    "NEGATIVE": "refuse" in expect}[case["polarity"]]
            need(want, "vector %s: its expectation does not fit its polarity %s" % (case["id"], case["polarity"]))
            ok, got = model.replay(case)
            need(ok, "vector %s replays to %r" % (case["id"], got))
            name = "session" if case["check"] == "SESSION" else "clientBody"
            refused = next(schema_errors(case["input"], defs[name], defs), None) is not None
            need(refused == (expect.get("refuse") in SCHEMA_CODES),
                 "vector %s: the schema at %s %s it" % (case["id"], name, "refuses" if refused else "passes"))
            reached.add(expect.get("refuse"))
            reached.update(flag["flag"] for flag in expect.get("flags", ()))
        need(set(model.CODES + model.FLAGS) <= reached, "every code and the flag is reached by a vector")

    refusals = []
    for code, run in (("DD_BASIS", basis), ("DD_VECTOR", vector)):
        try:
            run()
        except Exception as exc:
            refusals.append((code, str(exc)))
    return refusals


def _refuse_unless(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def disk_reader(root: Path = ROOT):
    """The checker's own repository reader: the eight paths of PATHS only; bounded, regular, single-link files under
    root, linked ancestors refused (validate_platform_health's reader form)."""
    def read(path: str) -> bytes:
        _refuse_unless(path in PATHS, "not a path of this checker: %r" % (path,))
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
        print("DISCLOSURE DATA REFUSED: %d" % len(refusals))
        return 1
    cases = parse_json(read(VECTORS_PATH))["cases"]
    polarity = [c["polarity"] for c in cases]
    print("DISCLOSURE DATA OK: %d codes, %d flag, %d vectors (%d positive, %d flagged, %d negative)" % (
        len(model.CODES), len(model.FLAGS), len(polarity), polarity.count("POSITIVE"), polarity.count("FLAGGED"),
        polarity.count("NEGATIVE")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
