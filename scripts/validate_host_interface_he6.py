#!/usr/bin/env python3
"""Host-interface amendment HE6 (MET-034): the checker of its record, text, README and status.

check(read) reads exact repository paths through an injected byte reader (no listing) and returns its refusals as
(code, message) pairs, in the order the codes run; [] when everything holds. The model is
scripts/host_interface_amendment_v5.py.
- HE_FILES: HE5's text and record and the six adopted files have their published sha256; every HE6 file reads; the two
  JSON files parse without a doubled member and stand in the repository's form (record indent 1, status indent 2).
- HE_RECORD: the closed record: its base, the closed list of 29 items with their four kinds, each old text once in HE5,
  no overlap, each kind's source, 35 endpoint rules, none for UDP, the steps, the two superseded clauses, the residuals
  and obligations. The type of a number is tested before its value.
- HE_TEXT: HE5's bytes, the items and section 15 as rendered from the record give the published bytes and their digest.
- HE_UNDO: taking the items back gives HE5's bytes.
- HE_PLACES: every item lies in the section, step or row it names, and nothing outside the items differs but section 15.
- HE_STEPS: the steps are S1 to S5, S5a, S6 and M1, M2, M2a, M3, M3a, M4, M5, M6, in this order.
- HE_TABLE: the 20 cells of the table in 5.1 say what the record's 35 rules say.
- HE_WORDS: the words behind every ALIGNED item and the two superseded clauses each stand on one line of their file.
- HE_MARKS: no mark of an open point is left in the text, the record, the README or the status, and no date is open.
- HE_STATUS: the status claims no enforcement, no live result and no closed obligation.
If a file is missing or the base differs, the check stops there; if the record is not the closed one, only the marks and
the status are still looked at. Data checks only: nothing is enforced and no host is touched.
"""
from __future__ import annotations

import json
import stat
import sys
from pathlib import Path

try:
    import host_interface_amendment_v5 as model
except ImportError:
    from scripts import host_interface_amendment_v5 as model

ROOT = Path(__file__).resolve().parents[1]
README_PATH = model.FOLDER + "README.md"
STATUS_PATH = model.FOLDER + "status.json"
PUBLISHED = (model.EFFECTIVE_PATH, model.RECORD_PATH, README_PATH, STATUS_PATH)
MARKS = ("OWNER-Q", "(date of adoption)", "TODO", "TBD", "PLACEHOLDER", "@" * 2)
RECORD_INDENT = 1
STATUS_SCHEMA = "planeon.internal.host-interface-amendment-he6-status/v1"
STATUS_FIXED = {"schemaVersion": STATUS_SCHEMA, "packet": "MET-034", "designLabel": model.DESIGN_LABEL,
                "status": "PUBLISHED", "enforcement": "NOT_RUN", "liveResult": "NOT_RUN",
                "obligationsE01toE12": "OPEN_UNPROVEN", "obligations": {name: "OPEN" for name in model.OBLIGATIONS}}
STATUS_KEYS = ("schemaVersion", "packet", "date", "designLabel", "status", "enforcement", "liveResult",
               "obligationsE01toE12", "obligations", "supersedes", "waitsFor", "notes")


def need(ok, message):
    if not ok:
        raise ValueError(message)


def dump(value, indent) -> bytes:
    return (json.dumps(value, indent=indent, ensure_ascii=False) + "\n").encode("utf-8")


def check(read):
    """The refusals of HE6 at read, as (code, message) pairs; [] when it passes."""
    refusals = []
    try:
        base, base_record = read(model.BASE_PATH), read(model.BASE_RECORD_PATH)
        adopted = {path: read(path) for path, _pin in model.ADOPTED}
        text, record_raw, readme, status_raw = (read(path) for path in PUBLISHED)
        need(model.digest(base) == model.BASE_SHA256, "HE5's effective text is the published one")
        need(model.digest(base_record) == model.BASE_RECORD_SHA256, "HE5's record is the published one")
        for path, pin in model.ADOPTED:
            need(model.digest(adopted[path]) == pin, "%s is the published file" % path)
        record, status = model.parse(record_raw), model.parse(status_raw)
        need(record_raw == dump(record, RECORD_INDENT) and status_raw == dump(status, 2), "the repository's JSON form")
        text.decode("utf-8"), readme.decode("utf-8")
    except Exception as exc:  # a missing, malformed or other file stops at its read
        return [("HE_FILES", str(exc) or type(exc).__name__)]

    def published():
        need(text == model.effective_spec(record, base), "HE5, the items and section 15 give the published bytes")

    def undo():
        need(model.undo(record, text) == base, "taking the items back gives HE5's bytes")

    def words():
        for item in record["items"]:
            for row in item["source"]["evidence"] if item["kind"] == "ALIGNED" else []:
                lines = adopted[row["path"]].decode("utf-8").split("\n")
                need(any(row["words"] in line for line in lines),
                     "%s: its words stand in %s" % (item["id"], row["path"]))
        for row in record["supersedes"]:
            lines = adopted[row["path"]].decode("utf-8").split("\n")
            need(sum(row["quote"] in line for line in lines) == 1,
                 "the superseded clause stands once in " + row["path"])

    def marks():
        for path, raw in zip(PUBLISHED, (text, record_raw, readme, status_raw)):
            found = [mark for mark in MARKS if mark.encode("utf-8") in raw]
            need(not found, "%s holds the mark %s" % (path, ", ".join(found)))

    def state():
        need(type(status) is dict and tuple(status) == STATUS_KEYS, "the closed status")
        need(all(status[key] == value for key, value in STATUS_FIXED.items()),
             "published as a text: nothing enforced, no live result, every obligation open")
        need(type(status["date"]) is str and type(record) is dict and status["date"] == record.get("date"),
             "the record's date")

    steps = (("HE_RECORD", lambda: model.check_record(record, base)), ("HE_TEXT", published), ("HE_UNDO", undo),
             ("HE_PLACES", lambda: model.check_places(record, base, text)),
             ("HE_STEPS", lambda: model.check_steps(text)), ("HE_TABLE", lambda: model.check_table(record, text)),
             ("HE_WORDS", words), ("HE_MARKS", marks),
             ("HE_STATUS", state))
    for code, run in steps:
        if refusals and refusals[0][0] == "HE_RECORD" and code not in ("HE_MARKS", "HE_STATUS"):
            continue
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
        _refuse_unless(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= model.MAX_BYTES,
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
        print("HOST INTERFACE HE6 REFUSED: %d" % len(refusals))
        return 1
    record = model.parse(read(model.RECORD_PATH))
    print("HOST INTERFACE HE6 OK: %d items, %d endpoint rules, %d steps, %d superseded clauses; HE5 unchanged" % (
        len(record["items"]), len(record["endpointRules"]), len(record["steps"]), len(record["supersedes"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
