#!/usr/bin/env python3
"""Operator edge record v14 (EDGE-V14, MET-034): the checker of the broker's channel to its worker, FD3.

check(read) checks edge record v14 (architecture/artifact-edges/operator-harness-engineering-v14.json), its README, the
folder architecture/broker-worker-channel/ and the model scripts/broker_worker_transcript.py through an injected byte
reader (exact paths only, no listing), and returns its refusals as (code, message) pairs in the order the codes run.
- EW_FILES: every file reads and parses, no member doubled; edge record v13 and the broker handoff v2 schema have their
  published sha256; every JSON file is in the repository's form (edge records indent 1, inputs indent 2).
- EW_ROWS: v13's 83 rows are the first 83 of v14, unchanged and in order, and exactly two follow, one for each new
  file, each binding its file's bytes; the carried fields are v13's; supersedes binds v13.
- EW_SCHEMA: the schema is the four messages and nothing else; the three payloads "as on I02" equal their originals in
  canonical form; START has no definition in it.
- EW_VECTORS: the model gives every vector's own verdict, number and place; each of the 18 numbers has at least one
  vector and no other number occurs; four runs are accepted, none of which leaves the channel open, and fifty are
  refused. The type of a number is looked at before its value.
- EW_RECIPES: the two large vectors stand as recipes, and the bytes they give have the stated digests.
- EW_MODEL: the model imports base64, jsonschema and the four published helpers only; its form of START equals START's
  home. The vectors run on the imported model. That it is the model read here is held by MET-034's head, which pins its
  bytes and runs both from them; main with another root does not show it.
- EW_CLAIMS: the channel's README numbers the rules and the checks and holds five sentences on the limits, README-v14
  names the files and their digests, and the status fields claim no enforcement, no live result and no use of FD3.
  Other sentences are not looked at.
Data checks only; it enforces nothing.
"""
from __future__ import annotations

import ast
import hashlib
import json
import stat
import sys
from pathlib import Path

try:
    import broker_worker_transcript as model
except ImportError:
    from scripts import broker_worker_transcript as model

ROOT = Path(__file__).resolve().parents[1]
FOLDER = "architecture/broker-worker-channel/"
RECORD_PATH = "architecture/artifact-edges/operator-harness-engineering-v14.json"
RECORD_README_PATH = "architecture/artifact-edges/README-v14.md"
SCHEMA_PATH, VECTORS_PATH = FOLDER + "channel.schema.json", FOLDER + "vectors.json"
README_PATH, STATUS_PATH = FOLDER + "README.md", FOLDER + "status.json"
MODEL_PATH = "scripts/broker_worker_transcript.py"
V13_PATH = "architecture/artifact-edges/operator-harness-engineering-v13.json"
HANDOFF_PATH = "architecture/broker-handoff-inputs-v2/channel.schema.json"
PINS = {V13_PATH: "4f1b77aa3c0ae93307d2b793d92de2416af8630c27688f925745350c7cbd1226",
        HANDOFF_PATH: "b050af6bec767beef0796ee4a25edb76b6e761a9b793a4ffd16b4907e910f34e"}
PACKET, V13_PACKET, ARTIFACT = "MET-034", "MET-014", "broker-worker-v1"
CONSUMER_PACKET, CONSUMER_DIR = "HE-005D", "host-enforcement/contracts/broker-worker-v1/"
NEW_FILES = (SCHEMA_PATH, VECTORS_PATH)
CARRIED_ROWS = 83
ROW_KEYS = ("providerPath", "providerCommit", "sha256", "mode", "consumerPath", "consumerPacket", "relation", "status",
            "providerPacket")
CARRIED = ("schemaVersion", "graph", "consumer", "provider", "ownerDecision", "rules", "notArtifacts", "statuses",
           "ownerDecisions")
FIRST_NOTE = "Edge record v13's 83 rows are carried unchanged and in order."
LAST_NOTE = "DATA_CHECK_ONLY: no enforcement, no live result and no use of FD3 is claimed."
KINDS = (("RESOURCE_ACTION", "WORKER_TO_BROKER", 428), ("RESOURCE_RESULT", "BROKER_TO_WORKER", 256),
         ("RECEIPT_CHUNK", "WORKER_TO_BROKER", 428), ("RECEIPT_END", "WORKER_TO_BROKER", 428))
AS_ON_I02 = ("RESOURCE_ACTION", "RESOURCE_RESULT", "RECEIPT_CHUNK")
END_PAYLOAD = {"type": "object", "additionalProperties": False,
               "required": ["chunkCount", "receiptSize", "receiptDigest"],
               "properties": {"chunkCount": {"type": "integer", "minimum": 1, "maximum": 171},
                              "receiptSize": {"type": "integer", "minimum": 1, "maximum": 4194304},
                              "receiptDigest": model.DIGEST}}
CHECKS = tuple(range(1, 19))
VECTOR_KEYS = ("id", "start", "messages", "ends", "verdict", "check", "place")
RECIPE_KEYS = ("id", "start", "recipe", "ends", "verdict", "check", "place")
RECIPES = {(170, 16384, True): ("ACCEPTED", None, None), (171, 0, False): ("REFUSED", 16, 171)}
CLASS = {"evidenceClass": "DATA_CHECK_ONLY", "nativeAcceptance": False, "tenantAcceptance": False}
MODEL_IMPORTS = {("__future__", ("annotations",)), ("base64", None), ("jsonschema", None),
                 ("validate_proxy_contract", ("canonical", "digest", "parse", "_bounded")),
                 ("scripts.validate_proxy_contract", ("canonical", "digest", "parse", "_bounded"))}
NOT_IN_THE_MODEL = {"open", "exec", "eval", "compile", "input", "print", "globals", "vars", "__import__", "breakpoint"}
STATUS_FIXED = {"schemaVersion": "planeon.internal.broker-worker-channel-status/v1", "packet": PACKET,
                "artifact": ARTIFACT, "status": "PUBLISHED", "evidenceClass": "DATA_CHECK_ONLY",
                "enforcement": "NOT_RUN", "liveResult": "NOT_RUN", "fd3Use": "NOT_RUN",
                "consumerPacket": CONSUMER_PACKET}
STATUS_KEYS = ("schemaVersion", "packet", "date", "artifact", "status", "evidenceClass", "enforcement", "liveResult",
               "fd3Use", "consumerPacket", "waitsFor", "notes")
README_STATEMENTS = (
    "**The list of manifests and the sender of a message are inputs of the model, not bytes of the channel.**",
    "**The limit of `read`:** it cannot show that a descriptor was sent along.",
    "It keeps its one home, `$defs.workerStart` of `architecture/broker-handoff-inputs-v2/channel.schema.json`",
    "`OPEN` is not a pass.",
    "No enforcement, no live result and no use of FD3.",
)
RECORD_INDENT = 1
MAX_BYTES = 16_777_216


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def dump(value, indent=2) -> bytes:
    return (json.dumps(value, indent=indent, ensure_ascii=False) + "\n").encode("utf-8")


def parse_json(raw):
    def pairs(items):
        need(len({key for key, _ in items}) == len(items), "a doubled member")
        return dict(items)

    def no_constant(_value):
        raise ValueError("a number that is not finite")
    need(type(raw) is bytes, "a JSON file is present")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=no_constant)


def same(one, other):
    """Equal in canonical form, so that true, 1 and 1.0 differ."""
    return model.canonical(one) == model.canonical(other)


def original_payloads(handoff):
    return {frame["properties"]["kind"]["const"]: frame["properties"]["payload"]
            for frame in handoff["$defs"]["frame"]["oneOf"] if frame["properties"]["kind"].get("const") in AS_ON_I02}


def expected_schema(handoff):
    """The four messages: seven fields each, the kind tied to its direction and its number of messages."""
    payloads = {**original_payloads(handoff), "RECEIPT_END": END_PAYLOAD}
    out = {"$schema": handoff["$schema"], "oneOf": [{"$ref": "#/$defs/" + kind} for kind, _, _ in KINDS], "$defs": {}}
    for kind, direction, limit in KINDS:
        fields = {"schemaVersion": {"const": model.LABEL}, "executionId": model.HEX, "direction": {"const": direction},
                  "sequence": {"type": "integer", "minimum": 1, "maximum": limit}, "previousDigest": model.DIGEST,
                  "kind": {"const": kind}, "payload": payloads[kind]}
        out["$defs"][kind] = {"type": "object", "additionalProperties": False, "required": list(fields),
                              "properties": fields}
    return out


def expected_rows(raw):
    return [{"providerPath": path, "providerCommit": None, "sha256": sha(raw[path]), "mode": "100644",
             "consumerPath": CONSUMER_DIR + path.rsplit("/", 1)[1], "consumerPacket": CONSUMER_PACKET,
             "relation": "BYTE_IDENTICAL", "status": "REGISTERED_BEFORE_USE", "providerPacket": PACKET}
            for path in NEW_FILES]


def check(read):
    """The refusals at read, as (code, message) pairs in the codes' order; [] when everything holds."""
    refusals = []
    try:
        raw = {path: read(path) for path in (V13_PATH, HANDOFF_PATH, RECORD_PATH, RECORD_README_PATH, SCHEMA_PATH,
                                             VECTORS_PATH, README_PATH, STATUS_PATH, MODEL_PATH)}
        for path, pin in PINS.items():
            need(sha(raw[path]) == pin, "%s is the published file" % path)
        v13, handoff, record, schema, data, status = (
            parse_json(raw[path]) for path in (V13_PATH, HANDOFF_PATH, RECORD_PATH, SCHEMA_PATH, VECTORS_PATH,
                                               STATUS_PATH))
        for path, value, indent in ((RECORD_PATH, record, RECORD_INDENT), (SCHEMA_PATH, schema, 2),
                                    (VECTORS_PATH, data, 2), (STATUS_PATH, status, 2)):
            need(type(value) is dict and raw[path] == dump(value, indent), "%s is in the repository's JSON form" % path)
        readme, record_readme = (raw[path].decode("utf-8") for path in (README_PATH, RECORD_README_PATH))
        tree = ast.parse(raw[MODEL_PATH].decode("utf-8"))
    except Exception as exc:  # a missing, malformed or other file stops at its read
        return [("EW_FILES", str(exc) or type(exc).__name__)]

    def rows():
        need(list(record) == list(v13), "v13's top-level keys, in order")
        need(all(same(record[key], v13[key]) for key in CARRIED), "the carried fields are v13's")
        need(record["artifact"] == ARTIFACT, "artifact is " + ARTIFACT)
        old, new = record["artifacts"][:CARRIED_ROWS], record["artifacts"][CARRIED_ROWS:]
        need(len(v13["artifacts"]) == CARRIED_ROWS and same(old, v13["artifacts"]),
             "v13's 83 rows come first, unchanged")
        need(len(new) == len(NEW_FILES) and all(list(row) == list(ROW_KEYS) for row in new)
             and same(new, expected_rows(raw)), "two new rows, each binding its file's bytes")
        need(record["supersedes"] == {"path": V13_PATH, "sha256": "sha256:" + PINS[V13_PATH], "packet": V13_PACKET},
             "supersedes binds v13")
        notes = record["notes"]
        need(type(notes) is list and len(notes) == 4 and all(type(note) is str for note in notes)
             and notes[0] == FIRST_NOTE and notes[3].startswith(LAST_NOTE), "the four notes")

    def messages():
        need("START" not in json.dumps(schema) and "workerStart" not in json.dumps(schema),
             "START has no definition here")
        for kind, payload in original_payloads(handoff).items():
            need(same(schema["$defs"][kind]["properties"]["payload"], payload), "%s's payload is I02's own" % kind)
        need(same(schema, expected_schema(handoff)), "the four messages and nothing else")

    def vectors():
        need(list(data) == list(CLASS) + ["caseResourceDigests", "vectors"]
             and all(type(data[key]) is type(value) and data[key] == value for key, value in CLASS.items()),
             "the file's fields and its evidence class")
        seen, ids, accepted = set(), set(), 0
        for vector in data["vectors"]:
            keys = [key for key in vector if key != "caseResourceDigests"]
            need(keys in (list(VECTOR_KEYS), list(RECIPE_KEYS)), "a vector's fields")
            name, stated = vector["id"], (vector["verdict"], vector["check"], vector["place"])
            need(type(name) is str and name and name not in ids, "an id is a text, used once")
            ids.add(name)
            need(all(value is None or type(value) is int for value in stated[1:]), "%s: whole numbers by type" % name)
            need(stated[0] in ("ACCEPTED", "REFUSED") and (stated[0] == "ACCEPTED") == (stated[1] is None)
                 and (stated[1] is None) == (stated[2] is None), "%s: a verdict with its number and place" % name)
            need(stated[1] is None or stated[1] in CHECKS, "%s: a number from 1 to 18" % name)
            need(stated[0] == "REFUSED" or vector["ends"] is True, "%s: an accepted run is over" % name)
            answer = model.replay(vector, data["caseResourceDigests"], schema)
            need(answer == stated, "%s: the model says %s" % (name, " ".join(map(str, answer))))
            seen.add(stated[1])
            accepted += stated[0] == "ACCEPTED"
        need(seen - {None} == set(CHECKS), "each of the 18 numbers has a vector")
        need(accepted == 4, "four accepted runs")
        need(len(ids) - accepted == 50, "fifty refused runs")

    def recipes():
        found = [vector for vector in data["vectors"] if "recipe" in vector]
        need(len(found) == len(RECIPES), "two recipes")
        for vector in found:
            recipe = vector["recipe"]
            need(list(recipe) == list(model.RECIPE_FIELDS) and all(
                type(recipe[key]) is int for key in ("fill", "fullChunks", "lastSize")) and type(recipe["end"]) is bool,
                "a recipe's fields, whole numbers by type")
            key = (recipe["fullChunks"], recipe["lastSize"], recipe["end"])
            need(RECIPES.get(key) == (vector["verdict"], vector["check"], vector["place"]), "the two runs as recipes")
            _rows, receipt, last = model.recipe_messages(vector["start"], recipe)
            need((receipt, last) == (recipe["receiptDigest"], recipe["lastMessageDigest"]), "the recipe's two digests")
        need(len({vector["recipe"]["fullChunks"] for vector in found}) == len(RECIPES), "two different recipes")

    def source():
        imports, called = set(), set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports |= {(alias.name, None) for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                need(node.level == 0, "no relative import")
                imports.add((node.module, tuple(alias.name for alias in node.names)))
            elif isinstance(node, ast.Name):
                called.add(node.id)
        need(imports == MODEL_IMPORTS, "the model imports the published helpers only")
        need(not called & NOT_IN_THE_MODEL, "the model reads and starts nothing")
        need(same(model.START_FORM, handoff["$defs"]["workerStart"]), "the model's form of START is its home's")

    def claims():
        text = " ".join(readme.split())
        for statement in README_STATEMENTS:
            need(statement in text, "the README states: " + statement[:60])
        need([n for n in range(1, 30) if "- **R%d.** " % n in readme] == list(range(1, 16)),
             "the README's rules R1 to R15")
        numbers = [line.split("|")[1].strip() for line in readme.split("\n") if line.startswith("| ")]
        need([n for n in numbers if n.isdigit()] == [str(n) for n in CHECKS], "the README's 18 checks, in order")
        for path in (V13_PATH, SCHEMA_PATH, VECTORS_PATH):
            need(path in record_readme, "README-v14 names " + path)
        need(sha(raw[SCHEMA_PATH])[:12] in record_readme and sha(raw[VECTORS_PATH])[:12] in record_readme
             and PINS[V13_PATH] in record_readme, "README-v14 names the digests")
        need(tuple(status) == STATUS_KEYS and all(status[key] == value for key, value in STATUS_FIXED.items()),
             "the status claims no enforcement, no live result and no use of FD3")

    for code, run in (("EW_ROWS", rows), ("EW_SCHEMA", messages), ("EW_VECTORS", vectors), ("EW_RECIPES", recipes),
                      ("EW_MODEL", source), ("EW_CLAIMS", claims)):
        try:
            run()
        except Exception as exc:
            refusals.append((code, str(exc) or type(exc).__name__))
    return refusals


def _refuse_unless(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def disk_reader(root: Path = ROOT):
    """The checker's own repository reader: bounded, regular, single-link files under root, exact relative paths only,
    linked ancestors refused (validate_edge_record_v13's reader)."""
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
        print("EDGE RECORD V14 REFUSED: %d" % len(refusals))
        return 1
    rows, data = parse_json(read(RECORD_PATH))["artifacts"], parse_json(read(VECTORS_PATH))
    good = sum(vector["verdict"] == "ACCEPTED" for vector in data["vectors"])
    print("EDGE RECORD V14 OK: %d rows (%d carried, %d new); %d vectors: %d accepted, %d refused over 18 checks" % (
        len(rows), CARRIED_ROWS, len(rows) - CARRIED_ROWS, len(data["vectors"]), good, len(data["vectors"]) - good))
    return 0


if __name__ == "__main__":
    sys.exit(main())
