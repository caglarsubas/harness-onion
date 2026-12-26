#!/usr/bin/env python3
"""Operator edge record v15 (EDGE-V15, MET-035): the checker of the two rows for the gate channel I05 v5.

check(read) checks edge record v15 (architecture/artifact-edges/operator-harness-engineering-v15.json) and its README
through an injected byte reader (exact paths only, no listing), and returns its refusals as (code, message) pairs in the
order the codes run; [] when everything holds.
- EX_FILES: the five files read; edge record v14 has its published sha256; both records parse, no member doubled; v15 is
  in the repository's form (indent 1).
- EX_ROWS: v14's 85 rows are the first 85 of v15, unchanged and in order, and exactly two follow, one for I05 v5's
  README and one for its vectors, each binding its file's bytes; the carried members are v14's; supersedes binds v14;
  the four notes.
- EX_README: README-v15 names the two files, with the first 12 signs of their digests, and v14 and v15 by path, v14 with
  its whole digest.
I05 v5's rules, vectors and model have their own checker (scripts/validate_i05_gate_channel_v5.py); here only the bytes
of two of its files count. A row states the mode 100644; check sees no mode, so this checker's own disk reader refuses a
file that is executable. Data checks only; it enforces nothing.
"""
from __future__ import annotations

import hashlib
import json
import stat
import sys
from pathlib import Path

try:
    from validate_proxy_contract import canonical
except ImportError:
    from scripts.validate_proxy_contract import canonical

ROOT = Path(__file__).resolve().parents[1]
EDGES, FOLDER = "architecture/artifact-edges/", "architecture/i05-gate-channel-v5/"
V14_PATH, RECORD_PATH = (EDGES + "operator-harness-engineering-v%d.json" % n for n in (14, 15))
RECORD_README_PATH = EDGES + "README-v15.md"
NEW_FILES = (FOLDER + "README.md", FOLDER + "vectors.json")
V14_SHA256 = "a1e5d7d0b872de322cb5fa69872e01cf0d0071f850af37a68c7e1e71cebcdd69"
PACKET, V14_PACKET, ARTIFACT = "MET-035", "MET-034", "i05-v5"
CONSUMER_PACKET, CONSUMER_DIR = "HE-003A4", "host-enforcement/contracts/i05-v5/"
CARRIED_ROWS = 85
ROW_KEYS = ("providerPath", "providerCommit", "sha256", "mode", "consumerPath", "consumerPacket", "relation", "status",
            "providerPacket")
CARRIED = ("schemaVersion", "graph", "consumer", "provider", "ownerDecision", "rules", "notArtifacts", "statuses",
           "ownerDecisions")
NOTES = [
    "Edge record v14's 85 rows are carried unchanged and in order.",
    "The two rows are MET-035's I05 v5 (architecture/i05-gate-channel-v5/): the README with the rules and the vectors, "
    "which HE-003A4 vendors byte-identical under host-enforcement/contracts/i05-v5/. Both are published in this "
    "packet, so each row carries providerPacket MET-035 and providerCommit null (v10's rule).",
    "The rows of I05 v1 to v4 and of the v3 supplement stay: v5 adds a version and replaces no file.",
    "DATA_CHECK_ONLY: no enforcement and no live result is claimed. No R10 file changes in this packet."]
RECORD_INDENT = 1
MAX_BYTES = 16_777_216


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def dump(value) -> bytes:
    return (json.dumps(value, indent=RECORD_INDENT, ensure_ascii=False) + "\n").encode("utf-8")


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
    return canonical(one) == canonical(other)


def expected_rows(raw):
    return [{"providerPath": path, "providerCommit": None, "sha256": sha(raw[path]), "mode": "100644",
             "consumerPath": CONSUMER_DIR + path.rsplit("/", 1)[1], "consumerPacket": CONSUMER_PACKET,
             "relation": "BYTE_IDENTICAL", "status": "REGISTERED_BEFORE_USE", "providerPacket": PACKET}
            for path in NEW_FILES]


def check(read):
    """The refusals at read, as (code, message) pairs in the codes' order; [] when everything holds."""
    refusals = []
    try:
        raw = {path: read(path) for path in (V14_PATH, RECORD_PATH, RECORD_README_PATH) + NEW_FILES}
        need(all(type(content) is bytes for content in raw.values()), "each file is given as bytes")
        need(sha(raw[V14_PATH]) == V14_SHA256, "%s is the published file" % V14_PATH)
        v14, record = parse_json(raw[V14_PATH]), parse_json(raw[RECORD_PATH])
        need(type(record) is dict and raw[RECORD_PATH] == dump(record),
             "%s is in the repository's JSON form" % RECORD_PATH)
        readme = raw[RECORD_README_PATH].decode("utf-8")
    except Exception as exc:  # a missing, malformed or other file stops at its read
        return [("EX_FILES", str(exc) or type(exc).__name__)]

    def rows():
        need(list(record) == list(v14), "v14's top-level keys, in order")
        need(all(same(record[key], v14[key]) for key in CARRIED), "the carried fields are v14's")
        need(record["artifact"] == ARTIFACT, "artifact is " + ARTIFACT)
        need(type(record["artifacts"]) is list, "the rows are a list")
        old, new = record["artifacts"][:CARRIED_ROWS], record["artifacts"][CARRIED_ROWS:]
        need(len(v14["artifacts"]) == CARRIED_ROWS and same(old, v14["artifacts"])
             and [list(row) for row in old] == [list(row) for row in v14["artifacts"]],
             "v14's 85 rows come first, unchanged")
        need(len(new) == len(NEW_FILES) and all(type(row) is dict and list(row) == list(ROW_KEYS) for row in new)
             and same(new, expected_rows(raw)), "two new rows, each binding its file's bytes")
        need(same(record["supersedes"], {"path": V14_PATH, "sha256": "sha256:" + V14_SHA256, "packet": V14_PACKET}),
             "supersedes binds v14")
        need(same(record["notes"], NOTES), "the four notes")

    def names():
        for path in (V14_PATH, RECORD_PATH) + NEW_FILES:
            name = path.rsplit("/", 1)[1] if path == RECORD_PATH else path
            need(name in readme, "README-v15 names " + path)
        need("sha256:" + V14_SHA256 in readme, "README-v15 names v14's digest")
        lines = readme.split("\n")
        for path in NEW_FILES:
            need(any("`%s`" % path in line and "`%s…`" % sha(raw[path])[:12] in line for line in lines),
                 "README-v15 names the digest of " + path)

    for code, run in (("EX_ROWS", rows), ("EX_README", names)):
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
    linked ancestors refused (validate_edge_record_v14's reader); and no executable file, for the rows say 100644."""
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
        _refuse_unless(not before.st_mode & 0o111, "an executable file, where the row says 100644: " + path)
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
        print("EDGE RECORD V15 REFUSED: %d" % len(refusals))
        return 1
    rows = parse_json(read(RECORD_PATH))["artifacts"]
    print("EDGE RECORD V15 OK: %d rows (%d carried, %d new)" % (len(rows), CARRIED_ROWS, len(rows) - CARRIED_ROWS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
