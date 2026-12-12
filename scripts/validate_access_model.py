#!/usr/bin/env python3
"""Access model (architecture/access-model/record.json, ACCESS-MODEL-001, MET-025): the checker.

check(read) validates the record, its lists and its vectors through an injected byte reader (exact paths only, no
listing) and returns its refusals as (code, message) pairs, in the order the codes run:
- ACCESS_RECORD: the schema's top level is its `listsFile` definition; the record against the schema's `record`
  definition and the vectors file against its `vectorsFile` definition (a JSON Schema subset checked here, every
  pattern with re.fullmatch); the pins name the member paths and the two sources, in order; the record's checks, codes
  and rules are the model's, in its order, with one rule per code.
- ACCESS_BASIS: every pin against the current bytes (the schema, the lists, the vectors, the model,
  architecture/authority-map.json and docs/harnesses/trust.security-safety.md); the model imports `__future__` and
  `re` only; the schema's patterns are the model's, one string each; the schema's scopeKind enum, the model's
  SCOPE_KINDS and the lists' scopeKinds are equal; the lists validate against the schema's top level and pass the
  model's LISTS check (closed under the role table, the reserved permissions on organization.admin alone, each role's
  scope kind its prefix); the default list's roles are listed and hold neither admin role.
- ACCESS_VECTOR: every vector id once; a POSITIVE vector expects acceptance, a NEGATIVE one a refusal; every vector
  replays through the model (scripts/access_model.py) with the lists to its expectation; each vector's input is
  checked against the schema at the definition its `check` selects, refused there exactly when its expectation is a
  code the schema sees (SHAPE, WILDCARD, KIND_MISMATCH, OBJECT_KIND); every code is reached.
Standard library plus the reference model. main() reads through the checker's own disk_reader, which reads the seven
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
    import access_model as model
except ImportError:
    from scripts import access_model as model

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = "architecture/access-model/schema.json"
LISTS_PATH = "architecture/access-model/lists.json"
VECTORS_PATH = "architecture/access-model/vectors.json"
RECORD_PATH = "architecture/access-model/record.json"
MODEL_PATH = "scripts/access_model.py"
VALIDATOR_PATH = "scripts/validate_access_model.py"
TEST_PATH = "tests/test_access_model.py"
AUTHORITY_PATH = "architecture/authority-map.json"
TRUST_PATH = "docs/harnesses/trust.security-safety.md"
PATHS = (SCHEMA_PATH, LISTS_PATH, VECTORS_PATH, RECORD_PATH, MODEL_PATH, VALIDATOR_PATH, TEST_PATH, AUTHORITY_PATH,
         TRUST_PATH)
CODES = ("ACCESS_RECORD", "ACCESS_BASIS", "ACCESS_VECTOR")
DEFS = ("scopeKind", "permission", "role", "permissionEntry", "roleEntry", "personaRule", "listsFile", "objectRef",
        "principal", "binding", "personaKey", "menuEntry", "nameInput", "bindingsInput", "grantInput", "accessInput",
        "usageInput", "personasInput", "menuInput", "pin", "case", "vectorsFile", "record")
VALUE_DEFS = DEFS[:DEFS.index("pin")]
SCHEMA_CODES = ("SHAPE", "WILDCARD", "KIND_MISMATCH", "OBJECT_KIND")
ADMIN_ROLES = ("organization.admin", "department.admin")
MODEL_IMPORTS = {"__future__", "re"}
IMPORT_LINE = re.compile(rb"^\s*(?:from\s+([A-Za-z_][\w.]*)\s+import\b|import\s+([A-Za-z_][\w.]*))", re.M)
KEYWORDS = {"$ref", "type", "const", "enum", "pattern", "minLength", "maxLength", "minimum", "maximum", "minItems",
            "maxItems", "uniqueItems", "items", "required", "additionalProperties", "properties", "oneOf", "allOf",
            "not"}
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
        if node.get("uniqueItems") is True:
            for index, item in enumerate(value):
                if any(same(item, earlier) for earlier in value[:index]):
                    yield "%s/%d: not unique" % (at, index)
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
    need(schema.get("$ref") == "#/$defs/listsFile", "the schema's top level is its listsFile definition")
    need(schema.get("$id") == model.SCHEMA_ID, "the schema's $id is the model's SCHEMA_ID")
    defs = schema["$defs"]
    conforms(record, defs, "record", "the record")
    conforms(vectors, defs, "vectorsFile", "the vectors file")
    for key, path in (("schema", SCHEMA_PATH), ("lists", LISTS_PATH), ("vectors", VECTORS_PATH),
                      ("model", MODEL_PATH)):
        need(record[key]["path"] == path, "%s.path is %s" % (key, path))
    pins = [row["path"] for row in record["sources"] if "path" in row]
    need(pins == [AUTHORITY_PATH, TRUST_PATH], "the sources pin %s and %s, in order" % (AUTHORITY_PATH, TRUST_PATH))
    need([row["check"] for row in record["checks"]] == list(model.CHECKS), "the checks are the model's, in order")
    for row in record["checks"]:
        need(row["inputDef"] == model.INPUT_DEFS[row["check"]] and row["inputDef"] in defs,
             "check %s's input def is the model's and the schema's" % row["check"])
        need(row["codes"] == list(model.CHECK_CODES[row["check"]]), "check %s's codes are the model's" % row["check"])
    need(record["codes"] == list(model.CODES), "the codes are the model's, in order")
    need([row["code"] for row in record["rules"]] == list(model.CODES), "one rule per code, in the model's order")


def check(read):
    """The refusals of the record at read, as (code, message) pairs in the codes' order; [] when it passes."""
    try:
        schema = parse_json(read(SCHEMA_PATH))
        record = parse_json(read(RECORD_PATH))
        vectors = parse_json(read(VECTORS_PATH))
        check_shape(schema, record, vectors)
    except Exception as exc:  # a malformed record or vectors file stops at its shape
        return [("ACCESS_RECORD", str(exc))]
    defs = schema["$defs"]
    state = {}

    def basis():
        pins = [(key, record[key]) for key in ("schema", "lists", "vectors", "model")]
        pins += [(row["path"], row) for row in record["sources"] if "path" in row]
        for key, pin in pins:
            need(pin["sha256"] == digest(read(pin["path"])), "the %s pin holds the current bytes" % key)
        found = {(a or b).decode("ascii").split(".")[0] for a, b in IMPORT_LINE.findall(read(MODEL_PATH))}
        need(found == MODEL_IMPORTS, "the model imports %s only" % ", ".join(sorted(MODEL_IMPORTS)))
        for name, want in (("permission", model.PERMISSION_PATTERN), ("role", model.ROLE_PATTERN),
                           ("objectRef", model.OBJECT_PATTERN), ("personaKey", model.PERSONA_KEY_PATTERN),
                           ("menuEntry", model.MENU_ENTRY_PATTERN)):
            need(defs[name].get("pattern") == want, "the schema's %s pattern is the model's" % name)
        need(defs["principal"]["properties"]["id"].get("pattern") == model.PRINCIPAL_ID_PATTERN,
             "the schema's principal id pattern is the model's")
        found = sorted(set(p for name in VALUE_DEFS for p in patterns(defs[name])))
        own = {model.PERMISSION_PATTERN, model.ROLE_PATTERN, model.OBJECT_PATTERN, model.PRINCIPAL_ID_PATTERN,
               model.PERSONA_KEY_PATTERN, model.MENU_ENTRY_PATTERN, model.FIELD_PATTERN}
        need(found == sorted(own), "the value defs hold the model's patterns and no other")
        lists = parse_json(read(LISTS_PATH))
        state["lists"] = lists
        need(defs["scopeKind"].get("enum") == list(model.SCOPE_KINDS) == lists.get("scopeKinds"),
             "the schema's scopeKind enum, the model's SCOPE_KINDS and the lists' scopeKinds are equal")
        conforms(lists, defs, "listsFile", "the lists")
        got = model.check("LISTS", lists, lists)
        need(got == {"accept": True}, "the lists pass the model's LISTS check: %r" % (got,))
        roles = [row["role"] for row in lists["roles"]]
        need(all(role in roles and role not in ADMIN_ROLES for role in lists["delegableDefault"]),
             "the default list's roles are listed and hold neither admin role")

    def vector():
        lists = state.get("lists") or parse_json(read(LISTS_PATH))
        cases = vectors["cases"]
        need(len({c["id"] for c in cases}) == len(cases), "a vector id twice")
        reached = set()
        for case in cases:
            expect = case["expect"]
            want = {"POSITIVE": expect == {"accept": True}, "NEGATIVE": "refuse" in expect}[case["polarity"]]
            need(want, "vector %s: its expectation does not fit its polarity %s" % (case["id"], case["polarity"]))
            ok, got = model.replay(case, lists)
            need(ok, "vector %s replays to %r" % (case["id"], got))
            name = model.INPUT_DEFS[case["check"]]
            refused = next(schema_errors(case["input"], defs[name], defs), None) is not None
            need(refused == (expect.get("refuse") in SCHEMA_CODES),
                 "vector %s: the schema at %s %s it" % (case["id"], name, "refuses" if refused else "passes"))
            reached.add(expect.get("refuse"))
        need(set(model.CODES) <= reached, "every code is reached by a vector")

    refusals = []
    for code, run in (("ACCESS_BASIS", basis), ("ACCESS_VECTOR", vector)):
        try:
            run()
        except Exception as exc:
            refusals.append((code, str(exc)))
    return refusals


def _refuse_unless(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def disk_reader(root: Path = ROOT):
    """The checker's own repository reader: the nine paths of PATHS only (the seven members and the two sources);
    bounded, regular, single-link files under root, linked ancestors refused (validate_platform_health's reader
    form)."""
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
        print("ACCESS MODEL REFUSED: %d" % len(refusals))
        return 1
    lists = parse_json(read(LISTS_PATH))
    cases = parse_json(read(VECTORS_PATH))["cases"]
    polarity = [c["polarity"] for c in cases]
    print("ACCESS MODEL OK: %d permissions, %d roles, %d scope kinds, %d checks, %d codes, %d vectors (%d positive, "
          "%d negative)" % (len(lists["permissions"]), len(lists["roles"]), len(lists["scopeKinds"]),
                            len(model.CHECKS), len(model.CODES), len(polarity), polarity.count("POSITIVE"),
                            polarity.count("NEGATIVE")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
