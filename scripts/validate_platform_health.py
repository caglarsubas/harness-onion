#!/usr/bin/env python3
"""Platform health read (architecture/platform-health/record.json, PLATFORM-HEALTH-READ-001, MET-023): the checker.

check(read) validates the record and its vectors through an injected byte reader (exact paths only, no listing) and
returns its refusals as (code, message) pairs, in the order the codes run:
- PH_RECORD: the record against the schema's `record` definition and the vectors file against its `vectorsFile`
  definition (a JSON Schema subset checked here, every pattern with re.fullmatch); the pins name the member paths and
  the two sources, in order; the error classes, the codes and the rules are the model's, in its order.
- PH_BASIS: every pin against the current bytes (the schema, the vectors, the model, architecture/services.yaml and
  docs/TENANT_HARNESS_OVERVIEW.md); the model imports `__future__` and `re` only; the schema's version pattern is the
  model's VERSION_PATTERN; the schema's service enum, the model's SERVICES and the record's catalogue are the 28 ids
  of the pinned services.yaml (its `  - id:` lines after `services:`, read without a YAML library) and its
  catalogVersion; the schema's state enum, the model's STATES and the record's states are the catalogue's observed
  states; the schema's error classes and refusal codes are the model's.
- PH_VECTOR: every vector id once; a positive vector expects acceptance and a negative one a refusal; every vector
  replays through the model (scripts/platform_health.py) to its expectation; every model code is reached.
Standard library plus the reference model. main() reads through the checker's own disk_reader, which reads the six
member paths and the two sources only. Data checks only; it enforces nothing.
"""
from __future__ import annotations

import hashlib
import json
import re
import stat
import sys
from pathlib import Path

try:
    import platform_health as model
except ImportError:
    from scripts import platform_health as model

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = "architecture/platform-health/schema.json"
VECTORS_PATH = "architecture/platform-health/vectors.json"
RECORD_PATH = "architecture/platform-health/record.json"
MODEL_PATH = "scripts/platform_health.py"
VALIDATOR_PATH = "scripts/validate_platform_health.py"
TEST_PATH = "tests/test_platform_health.py"
CATALOGUE_PATH = "architecture/services.yaml"
OVERVIEW_PATH = "docs/TENANT_HARNESS_OVERVIEW.md"
PATHS = (SCHEMA_PATH, VECTORS_PATH, RECORD_PATH, MODEL_PATH, VALIDATOR_PATH, TEST_PATH, CATALOGUE_PATH,
         OVERVIEW_PATH)
CODES = ("PH_RECORD", "PH_BASIS", "PH_VECTOR")
DEFS = ("organization", "serviceHealth", "errors", "pin", "case", "vectorsFile", "record")
MODEL_IMPORTS = {"__future__", "re"}
IMPORT_LINE = re.compile(rb"^\s*(?:from\s+([A-Za-z_][\w.]*)\s+import\b|import\s+([A-Za-z_][\w.]*))", re.M)
KEYWORDS = {"$ref", "type", "const", "enum", "pattern", "minLength", "maxLength", "minimum", "maximum", "minItems",
            "maxItems", "items", "required", "additionalProperties", "properties", "oneOf"}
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


def observed_states(lines):
    """services.yaml's observed states: the `states:` line of `observed:` under `stateMachines:` (l.119)."""
    need(lines.count("stateMachines:") == 1, "services.yaml has one stateMachines: line")
    start = lines.index("stateMachines:")
    need("  observed:" in lines[start:], "services.yaml has an observed state machine")
    for line in lines[lines.index("  observed:", start) + 1:]:
        if not line.startswith("    "):
            break
        if line.startswith("    states: [") and line.endswith("]"):
            return [state.strip() for state in line[len("    states: ["):-1].split(",")]
    raise Refused("services.yaml's observed states")


def check_shape(schema, record, vectors):
    need(type(schema) is dict and type(schema.get("$defs")) is dict and set(DEFS) <= set(schema["$defs"]),
         "the schema defines " + ", ".join(DEFS))
    defs = schema["$defs"]
    conforms(record, defs, "record", "the record")
    conforms(vectors, defs, "vectorsFile", "the vectors file")
    for key, path in (("schema", SCHEMA_PATH), ("vectors", VECTORS_PATH), ("model", MODEL_PATH)):
        need(record[key]["path"] == path, "%s.path is %s" % (key, path))
    pins = [row["path"] for row in record["sources"] if "path" in row]
    need(pins == [CATALOGUE_PATH, OVERVIEW_PATH], "the sources pin %s and %s, in order" % (CATALOGUE_PATH,
                                                                                         OVERVIEW_PATH))
    need(record["codes"] == list(model.CODES), "the codes are the model's, in order")
    need([row["code"] for row in record["rules"]] == list(model.CODES), "one rule per code, in the codes' order")
    need([row["class"] for row in record["errorClasses"]] == list(model.ERROR_CLASSES),
         "the error classes are the model's, in order")


def check(read):
    """The refusals of the record at read, as (code, message) pairs in the codes' order; [] when it passes."""
    try:
        schema = parse_json(read(SCHEMA_PATH))
        record = parse_json(read(RECORD_PATH))
        vectors = parse_json(read(VECTORS_PATH))
        check_shape(schema, record, vectors)
    except Exception as exc:  # a malformed record or vectors file stops at its shape
        return [("PH_RECORD", str(exc))]

    def basis():
        pins = [(key, record[key]) for key in ("schema", "vectors", "model")]
        pins += [(row["path"], row) for row in record["sources"] if "path" in row]
        for key, pin in pins:
            need(pin["sha256"] == digest(read(pin["path"])), "the %s pin holds the current bytes" % key)
        found = {(a or b).decode("ascii").split(".")[0] for a, b in IMPORT_LINE.findall(read(MODEL_PATH))}
        need(found == MODEL_IMPORTS, "the model imports %s only" % ", ".join(sorted(MODEL_IMPORTS)))
        defs = schema["$defs"]
        health = defs["serviceHealth"]["properties"]
        need(health["version"].get("pattern") == model.VERSION_PATTERN, "the schema's version pattern is the model's")
        lines = read(CATALOGUE_PATH).decode("utf-8").split("\n")
        ids = catalogue_ids(lines)
        need(len(ids) == len(set(ids)) == 28, "services.yaml names 28 distinct ids")
        need(health["service"].get("enum") == ids, "the schema's service enum is the catalogue's 28 ids, in order")
        need(list(model.SERVICES) == ids, "the model's SERVICES are the catalogue's 28 ids, in order")
        need(record["catalogue"]["services"] == ids, "the record's catalogue is the catalogue's 28 ids, in order")
        need("catalogVersion: " + record["catalogue"]["catalogVersion"] in lines, "the record's catalogVersion")
        states = observed_states(lines)
        need(health["state"].get("enum") == states == list(model.STATES) == record["states"],
             "the schema's, the model's and the record's states are the catalogue's observed states")
        need(defs["errors"]["properties"]["class"].get("enum") == list(model.ERROR_CLASSES),
             "the schema's error classes are the model's")
        refuse = defs["case"]["properties"]["expect"]["oneOf"][1]["properties"]["refuse"]
        need(refuse.get("enum") == list(model.CODES), "the schema's refusal codes are the model's")

    def vector():
        cases = vectors["cases"]
        need(len({c["id"] for c in cases}) == len(cases), "a vector id twice")
        refused = set()
        for case in cases:
            need((case["polarity"] == "POSITIVE") == ("accept" in case["expect"]),
                 "vector %s: a positive vector expects acceptance, a negative one a refusal" % case["id"])
            ok, got = model.replay(case)
            need(ok, "vector %s replays to %r" % (case["id"], got))
            if "refuse" in case["expect"]:
                refused.add(case["expect"]["refuse"])
        need(refused == set(model.CODES), "every model code is reached by a vector")

    refusals = []
    for code, run in (("PH_BASIS", basis), ("PH_VECTOR", vector)):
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
    root, linked ancestors refused (validate_approval_outcome's reader form)."""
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
        print("PLATFORM HEALTH REFUSED: %d" % len(refusals))
        return 1
    cases = parse_json(read(VECTORS_PATH))["cases"]
    polarity = [c["polarity"] for c in cases]
    print("PLATFORM HEALTH OK: %d codes, %d vectors (%d positive, %d negative)" % (
        len(model.CODES), len(polarity), polarity.count("POSITIVE"), polarity.count("NEGATIVE")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
