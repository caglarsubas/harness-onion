#!/usr/bin/env python3
"""Validate MET-033 (the durable-execution parity vectors, PI-DURABLE-PARITY-001, and the publishing of RUN-UI-ADOPT-PINS-001, K = 1): V1 this packet's files by digest; E1 the parity set: its six files, its counts and its own validator's result; P1 the product's bytes and facts; P2 its key order; P3 the plans; P4 the registry rider; P5 ownership, the raw count with no diagnostic naming the product and the dispatch chain closed; P6 one added YAML per repository and one per product branch; P7 productComparators and the inheritance predicate; P8 R6 and the chain-inheritance records; E2 the base files unchanged; E3 the authored edits, one at each named span; V6 the hunk-class record under v2.5."""
from __future__ import annotations

import base64
import binascii
import builtins
import difflib
import hashlib
import json
import stat
import types
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
from typing import Any

try:
    from safe_yaml import safe_load
    import validate_met_034 as successor
except ImportError:
    from scripts.safe_yaml import safe_load
    from scripts import validate_met_034 as successor


ROOT = Path(__file__).resolve().parents[1]
AUTHORITY_PATH = "architecture/durable-parity-authority.json"
AUTHORITY_SHA256 = "0a23bc5aed0f3002d733203eb3fe1f8e2cb77fff9eaca3bb729504dccacd3830"
VALIDATOR_PATH = "scripts/validate_met_033.py"
BASE_COMMIT = "b8827089102efc59fa47f11e317093954dd38220"
NEW_PACKET = "MET-033"
PREVIOUS_PACKET = "MET-032"
PRODUCT_PACKETS = ("RUN-UI-ADOPT-PINS-001",)
MAX_FILE_BYTES = 16_777_216
# Test routes cover the top-level ci/test_ files as well as tests/.
TEST_PREFIXES = ("tests/", "ci/test_")


def require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def parse(raw: bytes) -> Any:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            require(key not in result, "duplicate durable-parity authority member")
            result[key] = value
        return result

    def no_constant(_value: str) -> Any:
        raise ValueError("nonfinite durable-parity authority number")

    return json.loads(raw, object_pairs_hook=unique, parse_constant=no_constant)


def _path(path: Any) -> None:
    require(type(path) is str and bool(path) and not path.startswith("/")
            and "\\" not in path and not any(ord(char) < 32 for char in path)
            and all(part not in ("", ".", "..") for part in path.split("/")),
            "relative source path")


def regular_bytes(path: str) -> bytes:
    _path(path)
    parent = ROOT
    for part in path.split("/")[:-1]:
        parent /= part
        require(stat.S_ISDIR(parent.lstat().st_mode), "linked source ancestor")
    target = parent / path.split("/")[-1]
    before = target.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and before.st_size <= MAX_FILE_BYTES, "bounded regular source file")
    raw = target.read_bytes()
    after = target.lstat()
    identity = lambda row: (row.st_dev, row.st_ino, row.st_mode, row.st_nlink,
                            row.st_size, row.st_mtime_ns, row.st_ctime_ns)
    require(identity(before) == identity(after) and len(raw) == before.st_size,
            "source changed during read")
    return raw


# Exact bytes most recently proven to hash to the pin. Every call still reads
# the complete file; byte-identical input implies the identical digest, while
# any other bytes or pin are hashed in full before they are accepted.
_VERIFIED_AUTHORITY: tuple[str, bytes] | None = None


def _checked_authority_raw() -> bytes:
    """Newest first: every newer authority, then this one, each read exactly once."""
    successor._checked_authority_raw()
    return _checked_own_authority_raw()


def _checked_own_authority_raw() -> bytes:
    """Fresh complete read of this layer's authority only; callers reach newer
    authorities through exactly one successor route per public call."""
    global _VERIFIED_AUTHORITY
    raw = regular_bytes(AUTHORITY_PATH)
    if type(raw) is not bytes or _VERIFIED_AUTHORITY != (AUTHORITY_SHA256, raw):
        require(digest(raw) == AUTHORITY_SHA256, "durable parity history authority digest")
        if type(raw) is bytes:
            _VERIFIED_AUTHORITY = (AUTHORITY_SHA256, raw)
    return raw


def fresh_authority() -> None:
    """Re-read the complete pinned authority without reparsing its JSON."""
    _checked_authority_raw()


def _sha(value: Any) -> bool:
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def authority() -> dict[str, Any]:
    value = parse(_checked_authority_raw())
    require(type(value) is dict and set(value) == {
        "schemaVersion", "authorityPacket", "acceptedBase", "baselinePackets",
        "packetSha256", "changedFiles", "newFiles", "validatorNormalizedSha256", "productPackets",
        "productComparators",
    }, "closed durable parity history authority")
    require(value["schemaVersion"] == "harness.planeon.ai/durable-parity-authority/v1"
            and value["authorityPacket"] == NEW_PACKET
            and value["acceptedBase"] == BASE_COMMIT
            and type(value["baselinePackets"]) is dict
            and len(value["baselinePackets"]) == 347
            and NEW_PACKET not in value["baselinePackets"]
            and type(value["changedFiles"]) is dict
            and type(value["newFiles"]) is dict
            and _sha(value["packetSha256"])
            and _sha(value["validatorNormalizedSha256"]),
            "accepted 347-packet base")
    require(type(value["productPackets"]) is dict
            and list(value["productPackets"]) == list(PRODUCT_PACKETS)
            and all(_sha(sha) for sha in value["productPackets"].values())
            and not set(PRODUCT_PACKETS) & (set(value["baselinePackets"]) | {NEW_PACKET}),
            "product packets")
    require(type(value["productComparators"]) is dict
            and list(value["productComparators"]) == [p for p in PRODUCT_PACKETS if p in value["productComparators"]]
            and all(type(pin) is dict and set(pin) == {"packet", "sha256"} and type(pin["packet"]) is str
                    and _sha(pin["sha256"]) and value["baselinePackets"].get(pin["packet"]) == pin["sha256"]
                    for pin in value["productComparators"].values()),
            "product comparators")
    for name, expected in value["baselinePackets"].items():
        require(type(name) is str and name and "/" not in name
                and all(char in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-" for char in name)
                and _sha(expected), "predecessor packet identity")
    for path, expected in value["newFiles"].items():
        _path(path)
        require(_sha(expected), "new source digest")
    for path in value["changedFiles"]:
        _path(path)
    special = {AUTHORITY_PATH, VALIDATOR_PATH, "task-packets/" + NEW_PACKET + ".yaml"}
    require(not (set(value["changedFiles"]) & set(value["newFiles"]))
            and not (special & (set(value["changedFiles"]) | set(value["newFiles"])))
            and all(not path.startswith("task-packets/") or path == "task-packets/README.md"
                    for path in set(value["changedFiles"]) | set(value["newFiles"])),
            "disjoint source routes and immutable predecessor packets")
    return value


def _base64(value: Any) -> bytes:
    require(type(value) is str, "inverse hunk encoding")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("inverse hunk encoding") from exc
    require(base64.b64encode(raw).decode("ascii") == value, "noncanonical inverse hunk")
    return raw


def _rules() -> MappingProxyType:
    changed = authority()["changedFiles"]
    frozen = {}
    for path, rule in changed.items():
        require(type(rule) is dict
                and set(rule) == {"beforeSha256", "afterSha256", "reverseHunks"}
                and _sha(rule["beforeSha256"]) and _sha(rule["afterSha256"])
                and rule["beforeSha256"] != rule["afterSha256"]
                and type(rule["reverseHunks"]) is list
                and 0 < len(rule["reverseHunks"]) <= 4096, "closed inverse route")
        hunks = []
        prior_at, prior_end, total = -1, 0, 0
        for hunk in rule["reverseHunks"]:
            require(type(hunk) is dict
                    and set(hunk) == {"at", "removeBase64", "insertBase64"}
                    and type(hunk["at"]) is int
                    and 0 <= hunk["at"] <= MAX_FILE_BYTES
                    and prior_at < hunk["at"] and hunk["at"] >= prior_end,
                    "ordered inverse hunk")
            removed, inserted = _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"])
            require(removed != inserted, "effective inverse hunk")
            total += len(removed) + len(inserted)
            require(total <= MAX_FILE_BYTES and hunk["at"] + len(removed) <= MAX_FILE_BYTES,
                    "bounded inverse payload")
            hunks.append((hunk["at"], removed, inserted))
            prior_at, prior_end = hunk["at"], hunk["at"] + len(removed)
        frozen[path] = MappingProxyType({"beforeSha256": rule["beforeSha256"],
                                         "afterSha256": rule["afterSha256"],
                                         "reverseHunks": tuple(hunks)})
    return MappingProxyType(frozen)


_PROJECTION_RULES = _rules()


def _packet_byte_rules() -> MappingProxyType:
    record = authority()
    return MappingProxyType(dict(record["baselinePackets"],
                                 **{NEW_PACKET: record["packetSha256"]},
                                 **record["productPackets"]))


_PACKET_BYTE_RULES = _packet_byte_rules()


def _new_packet_rule() -> tuple[str, str]:
    checksum = _PACKET_BYTE_RULES[NEW_PACKET]
    raw = regular_bytes("task-packets/" + NEW_PACKET + ".yaml")
    require(digest(raw) == checksum, "packet YAML drift: " + NEW_PACKET)
    return checksum, digest(canonical(safe_load(raw)))


_NEW_PACKET_RULE = _new_packet_rule()


@lru_cache(maxsize=1)
def _packet_rules_for(source_root: Path, authority_sha: str) -> MappingProxyType:
    """Freeze expected payload digests once per exact source-root/authority pin."""
    require(source_root == ROOT and authority_sha == AUTHORITY_SHA256,
            "packet source identity changed")
    _checked_authority_raw()
    own_raw = regular_bytes("task-packets/" + NEW_PACKET + ".yaml")
    require(digest(own_raw) == _NEW_PACKET_RULE[0],
            "packet YAML drift: " + NEW_PACKET)
    rules = {NEW_PACKET: _NEW_PACKET_RULE}
    for name, checksum in _PACKET_BYTE_RULES.items():
        if name == NEW_PACKET:
            continue
        raw = regular_bytes("task-packets/" + name + ".yaml")
        require(digest(raw) == checksum, "packet YAML drift: " + name)
        rules[name] = (checksum, digest(canonical(safe_load(raw))))
    return MappingProxyType(rules)


def _packet_rules() -> MappingProxyType:
    return _packet_rules_for(ROOT, AUTHORITY_SHA256)


# Only expected parsed-data digests are cached, never a validation verdict.
# Historical traversal checks just this layer's packet. Full payload validation
# hashes every supplied packet anew, and validate() rereads every on-disk YAML.


def _inverse(raw: bytes, hunks: tuple[tuple[int, bytes, bytes], ...]) -> bytes:
    cursor, chunks = 0, []
    for at, removed, inserted in hunks:
        require(type(at) is int and cursor <= at and at + len(removed) <= len(raw),
                "inverse hunk bounds")
        require(raw[at:at + len(removed)] == removed, "inverse hunk current bytes")
        chunks.extend((raw[cursor:at], inserted))
        cursor = at + len(removed)
    chunks.append(raw[cursor:])
    before = b"".join(chunks)
    require(len(before) <= MAX_FILE_BYTES, "bounded predecessor bytes")
    return before


def historical_bytes(path: str, raw: bytes) -> bytes:
    """Undo the newer successor, then this step; every authority is read once."""
    _path(path)
    require(type(raw) is bytes and len(raw) <= MAX_FILE_BYTES, "bounded source bytes required")
    rule = _PROJECTION_RULES.get(path)
    # An exact 347-era byte string is already older than the successor layer.
    # Every newer authority and this one are still rechecked before this fast return.
    if rule is not None and digest(raw) == rule["beforeSha256"]:
        _checked_authority_raw()
        return raw
    # The successor route freshly rechecks every newer authority exactly once.
    raw = successor.historical_bytes(path, raw)
    _checked_own_authority_raw()
    return _undo_this_layer(path, raw)


def _undo_this_layer(path: str, raw: bytes) -> bytes:
    """Apply only this layer's reviewed inverse; callers have already rechecked authorities."""
    rule = _PROJECTION_RULES.get(path)
    if rule is None:
        return raw
    current_sha = digest(raw)
    require(current_sha in (rule["beforeSha256"], rule["afterSha256"]),
            "unreviewed current source: " + path)
    if current_sha == rule["beforeSha256"]:
        return raw
    before = _inverse(raw, rule["reverseHunks"])
    require(digest(before) == rule["beforeSha256"], "predecessor bytes: " + path)
    return before


def historical_test_bytes(raw: bytes) -> bytes:
    require(type(raw) is bytes and len(raw) <= MAX_FILE_BYTES, "bounded test bytes required")
    raw = successor.historical_test_bytes(raw)
    _checked_own_authority_raw()
    current_sha = digest(raw)
    matches = [path for path, rule in _PROJECTION_RULES.items()
               if path.startswith(TEST_PREFIXES) and current_sha == rule["afterSha256"]]
    require(len(matches) <= 1, "ambiguous current test")
    return _undo_this_layer(matches[0], raw) if matches else raw


def current_test_bytes(before: bytes) -> bytes:
    require(type(before) is bytes and len(before) <= MAX_FILE_BYTES, "bounded test bytes required")
    before_sha = digest(before)
    matches = [path for path, rule in _PROJECTION_RULES.items()
               if path.startswith(TEST_PREFIXES) and before_sha == rule["beforeSha256"]]
    require(len(matches) <= 1, "ambiguous predecessor test")
    if not matches:
        current = successor.current_test_bytes(before)
        _checked_own_authority_raw()
        return current
    current = successor.historical_bytes(matches[0], regular_bytes(matches[0]))
    _checked_own_authority_raw()
    require(digest(current) == _PROJECTION_RULES[matches[0]]["afterSha256"],
            "current test drift")
    return successor.current_test_bytes(current)


def historical_catalog(packets: dict[str, Any]) -> dict[str, Any]:
    """Remove only this layer, leaving predecessor checks to their owners."""
    packets = successor.historical_catalog(packets)
    _checked_own_authority_raw()
    require(type(packets) is dict, "packet mapping")
    current_ids = set(_PACKET_BYTE_RULES)
    require(NEW_PACKET in current_ids and set(packets) == current_ids | set(PRODUCT_PACKETS),
            "unexpected packet addition or loss")
    packet_raw = regular_bytes("task-packets/" + NEW_PACKET + ".yaml")
    require(digest(packet_raw) == _NEW_PACKET_RULE[0],
            "packet YAML drift: " + NEW_PACKET)
    try:
        supplied_sha = digest(canonical(packets[NEW_PACKET]))
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError("changed packet payload: " + NEW_PACKET) from exc
    require(supplied_sha == _NEW_PACKET_RULE[1],
            "changed packet payload: " + NEW_PACKET)
    return {name: packets[name] for name in current_ids - {NEW_PACKET} - set(PRODUCT_PACKETS)}


def validate_packet_payloads(packets: dict[str, Any]) -> None:
    """Check all current payloads separately from the inherited traversal."""
    record = authority()
    rules = _packet_rules()
    require(type(packets) is dict, "packet mapping")
    old = set(record["baselinePackets"])
    require(set(packets) == old | {NEW_PACKET} | set(PRODUCT_PACKETS), "unexpected packet addition or loss")
    require(set(rules) == old | {NEW_PACKET} | set(PRODUCT_PACKETS)
            and all(rules[name][0] == expected
                    for name, expected in record["baselinePackets"].items())
            and rules[NEW_PACKET][0] == record["packetSha256"],
            "pinned packet data inventory")
    for name, (_byte_sha, payload_sha) in rules.items():
        try:
            supplied_sha = digest(canonical(packets[name]))
        except (TypeError, ValueError, RecursionError) as exc:
            raise ValueError("changed packet payload: " + name) from exc
        require(supplied_sha == payload_sha, "changed packet payload: " + name)


# MET-033 (rulings: CONTRACT_315 section 2) publishes, in a K = 1 step, one product packet: RUN-UI-ADOPT-PINS-001
# (R05's records-only dossier of AG-UI's event definitions, after PLANE-BOOTSTRAP-R05), and it adds the durable-execution
# parity vectors (PI-DURABLE-PARITY-001) as a contract candidate in six new files. The set enforces nothing and proves no
# executor. Every era reader receives the base bytes through historical_bytes, so no guard byte changes. Repository bytes
# are read only through reviewed_bytes; an era file is refused unless bound by digest on every read. Each refusal is a
# pure check over the values read. Checked here: V1 the packet's eight files by digest; E1 the parity set (the six files,
# the counts of its families, rules and vectors, and the result of its own validator, run with its own judge from their
# reviewed bytes); P1 the product's bytes and facts; P2 its key order; P3 this packet's paths and the plans (R05's differs
# from the base by exactly six tree lines for six and its item 7, each at its place; this repository's plan carries the
# meta item once), every ruled line compared as raw bytes; P4 the registry rider; P5 ownership (the raw diagnostics are
# the base's 151, none naming the product, and the dispatch chain closes the catalog; the head may not import the
# ownership validators, so these are pure checks the head test feeds with their live results); P6 one added YAML per
# repository and one YAML per product branch; P7 the productComparators pin and the inheritance predicate; P8 R6 and the
# chain-inheritance records at their pins; E2 the base files unchanged; E3 class-other hunks exactly at the named spans,
# one or more at each, read under v2.5; V6 the hunk-class record under v2.5. Last, this layer's own inverse hunks are the
# canonical ones. A too deeply nested JSON text is refused by the check that reads it, as any other malformed one.
PACKET_FILES = (
    'architecture/durable-parity/record.json',
    'architecture/durable-parity/schema.json',
    'architecture/durable-parity/vectors.json',
    'docs/repositories/05-mas-harness-runtime-plane.md',
    'scripts/durable_parity.py',
    'scripts/validate_durable_parity.py',
    'task-packets/RUN-UI-ADOPT-PINS-001.yaml',
    'tests/test_durable_parity.py',
)
BASE_FILES = (
    'architecture/language-placement.json',
    'architecture/release-evidence.json',
    'docs/DEVELOPMENT_STATUS.md',
    'docs/adr/0001-repository-boundaries.md',
    'docs/adr/0002-contract-authority.md',
    'docs/adr/0010-language-placement.md',
    'docs/adr/0012-hot-path-language.md',
    'docs/repositories/08-mas-harness-execution-plane.md',
    'docs/repositories/09-mas-harness-trust-plane.md',
    'task-packets/TRUST-SAFE-ADOPT-PINS-001.yaml',
)
REGISTRY_BASE_SHA256 = "849a338f83a5576515875089e1649fc7b1b7b326cebdf098474e796fa757b2ad"
BASE_SHA256 = MappingProxyType({
    "architecture/language-placement.json": "980d8797ce9e3c0864bd4eb828db1ee9cbe1267d8579369760eb9a21fd5d3225",
    "architecture/release-evidence.json": "00934980c951c8a572d97c76272c5e8fb3f6d49f66f62aa3871cb57250b0ac25",
    "docs/DEVELOPMENT_STATUS.md": "837f71ae9427a88243d1ce79c8b1f3c48b3035176159e3c4d00fb7faa4c5bf47",
    "docs/adr/0001-repository-boundaries.md": "4b58208d2afe30651f9f5299bacb26f1a2822799ac07dacae46ca0f165150068",
    "docs/adr/0002-contract-authority.md": "1fb15508fe96351a5956b7a34d2e5c09b7cff7c812b2083e9353ffbf5de0f42d",
    "docs/adr/0010-language-placement.md": "ff48811d1c78ca943df258304344eb88ce96923302d21834b35038c8b0823848",
    "docs/adr/0012-hot-path-language.md": "37108638472377dd75ad9461e6b6d338a71bdc9a11f03fb76572eb65dcc5e011",
    "docs/repositories/08-mas-harness-execution-plane.md": "a0e1d72e07c4ab8eb43b7f1a5d60762670614562a874f8c2ae4fc8e4ce8384a2",
    "docs/repositories/09-mas-harness-trust-plane.md": "d4f6126323819000445d4c3e187a94d4f0fe628cce877c5e80368b7f8bb89c47",
    "task-packets/TRUST-SAFE-ADOPT-PINS-001.yaml": "8ef5d61dc65ce2d0ca1c1e4727451b70c77e053ff44c73c2c45af9450f1c608b",
})
ERA_SHA256 = MappingProxyType({
    "architecture/chain-inheritance/base-tie.json": "9e536eac01affe8e174e2da09d905beb289812c2cf487dfad0d25f95bb482647",
    "architecture/chain-inheritance/decisions.md": "c0d334380200f7de008de31fbd7268cd6a154cda19dfedf4bb9e8a53db9a3f9d",
    "architecture/chain-inheritance/rule.json": "ed2a4d41df9a3624ee4c0d835bd1586b075dfe32feffd7eb0d09cce9731a9b10",
    "architecture/chain-product-packets/rule.json": "5e6e6821eace0e50e416c21ab2e605a165b2e69e455cf3fa6b051f7db99fb4d4",
    "architecture/data-correctness/record.json": "7a3d2aa8785d18322606ea9d394606e6394412012fd00fbe03a4b4ed0c7d6370",
    "architecture/durable-parity/record.json": "390dd482f8f099804fc6c3bf117090938c67b393e70204b9c4f7c7835cd0789e",
    "architecture/durable-parity/schema.json": "623d37a306b5074055ce9741274862b22d8f637ec7f47f5c4c9c61d73c83f3fb",
    "architecture/durable-parity/vectors.json": "c5c19a78f77f786aa0fe43f86442b003f9286c8260142f62a72c82045f9e0af5",
    "architecture/language-placement.json": "980d8797ce9e3c0864bd4eb828db1ee9cbe1267d8579369760eb9a21fd5d3225",
    "architecture/release-evidence.json": "00934980c951c8a572d97c76272c5e8fb3f6d49f66f62aa3871cb57250b0ac25",
    "architecture/review-briefs/REVIEW_BRIEF_PACKET.md": "6dcff68d7e6b01823f1740063e94910edcc159a71a6ee803f1b66c62fd06e274",
    "architecture/review-record/briefs.json": "bcf98a0308cda798943ba2154efd0e98ff234817ca29783215588d9845fc8008",
    "ci/chain_checkpoint.py": "8c8789073698f4e7441b6fda6e7fae8675ad9e8cdd3b30c1a4471809fdc874a0",
    "docs/DEVELOPMENT_STATUS.md": "837f71ae9427a88243d1ce79c8b1f3c48b3035176159e3c4d00fb7faa4c5bf47",
    "docs/adr/0001-repository-boundaries.md": "4b58208d2afe30651f9f5299bacb26f1a2822799ac07dacae46ca0f165150068",
    "docs/adr/0002-contract-authority.md": "1fb15508fe96351a5956b7a34d2e5c09b7cff7c812b2083e9353ffbf5de0f42d",
    "docs/adr/0010-language-placement.md": "ff48811d1c78ca943df258304344eb88ce96923302d21834b35038c8b0823848",
    "docs/adr/0012-hot-path-language.md": "37108638472377dd75ad9461e6b6d338a71bdc9a11f03fb76572eb65dcc5e011",
    "docs/repositories/00-harness-engineering.md": "c7e82c8d89cc91595020668497080fbd38c4ee964b0daafe4078c52ef03d60c4",
    "docs/repositories/05-mas-harness-runtime-plane.md": "15d6290c387da68a5aa00b2b9df741043afd87563a9614476a8bffc0dbe738fa",
    "docs/repositories/08-mas-harness-execution-plane.md": "a0e1d72e07c4ab8eb43b7f1a5d60762670614562a874f8c2ae4fc8e4ce8384a2",
    "docs/repositories/09-mas-harness-trust-plane.md": "d4f6126323819000445d4c3e187a94d4f0fe628cce877c5e80368b7f8bb89c47",
    "scripts/durable_parity.py": "a026fae527b69dc4ff1151ed0378b1fe9265d6cca75804cd8dc2aad1966df28d",
    "scripts/validate_durable_parity.py": "3b46b94110a21b4df2e397841bcd83c7d3a01d04ed48563be846d15f98f06c2f",
    "task-packets/PLANE-BOOTSTRAP-R05.yaml": "bc3ebb3b1f2d79faa8e4ff7680c29d34a59119c3293246c690546887bb773758",
    "task-packets/RUN-UI-ADOPT-PINS-001.yaml": "ce2551f5b87600201b4d05b3225b7fdd02728e9e9e0f68ba530e37d1757e2ec6",
    "task-packets/TRUST-SAFE-ADOPT-PINS-001.yaml": "8ef5d61dc65ce2d0ca1c1e4727451b70c77e053ff44c73c2c45af9450f1c608b",
    "tests/test_durable_parity.py": "1f76183b06094977ffd6a5ff460fe76c033d69cd30aceabf6bd8fa2448681faf",
})
ERRATA_LINES = MappingProxyType({
    "docs/repositories/05-mas-harness-runtime-plane.md": ((78, 78), (80, 81), (83, 83), (166, 166)),
    "task-packets/README.md": ((1988, 1988),),
    "tests/test_ci_performance.py": ((169, 169),),
    "tests/test_credential_lifecycle.py": ((362, 362),),
})
REGISTRY_PATH = "architecture/review-record/briefs.json"
PACKET_BRIEF = "architecture/review-briefs/REVIEW_BRIEF_PACKET.md"
READER_PATH = "ci/chain_checkpoint.py"
RIDERS = (("PACKET", NEW_PACKET + "/packet", PACKET_BRIEF, 1),)
HUNK_RECORD_MEMBERS = frozenset({"authorityPath", "hunkClassVocabulary", "hunkClassRuleSha256", "hunkClassContext",
                                 "classes", "outcomeStatements"})
HUNK_VOCABULARY = ("bridge", "cascade", "other", "record", "register")     # chainmech v2.5 keeps v2.3's vocabulary
NORMALISED = ("bridge", "cascade", "record", "register")                   # the mechanics forms v2.5 normalises
HUNK_RULE_SHA256 = "106e577175d692a5d627b2b21a0adfab8c4cb9cc4e06d7d45d97be5ef663c778"


def reviewed_bytes(path: str) -> bytes:
    """This packet's reviewed bytes of path; a bridged successor projects newer bytes back first."""
    return successor.historical_bytes(path, regular_bytes(path))


def _era_bytes(path: Any, raw: Any) -> bytes:
    """An era file's bytes, checked against its era digest; a path outside the era is refused."""
    expected = ERA_SHA256.get(path) if type(path) is str else None
    require(expected is not None, "MET-033 reviewed bytes are bound: " + str(path))
    require(type(raw) is bytes and digest(raw) == expected, "unreviewed MET-033 source: " + path)
    return raw


def _verified(path: str) -> bytes:
    """reviewed_bytes, checked against its era digest on every read; a path outside the era is refused before it is
    read."""
    require(type(path) is str and path in ERA_SHA256, "MET-033 reviewed bytes are bound: " + str(path))
    return _era_bytes(path, reviewed_bytes(path))


def _bound_read(path: str, expected: Any) -> bytes:
    """reviewed_bytes of a file named by an era-verified record, checked against the digest that record gives it."""
    require(type(path) is str and _sha(expected), "MET-033 bound read: " + str(path))
    _path(path)
    raw = reviewed_bytes(path)
    require(type(raw) is bytes and digest(raw) == expected, "MET-033 bound file drift: " + path)
    return raw


def _parsed(raw: Any) -> Any:
    """raw as this layer's strict JSON, or None when it is not bytes holding such JSON or it nests too deep to read."""
    try:
        return parse(raw) if type(raw) is bytes else None
    except (ValueError, RecursionError):
        return None


def _holds(check: Any) -> bool:
    """A structural check over this era's data; a malformed value does not hold."""
    try:
        return check() is True
    except (KeyError, TypeError, AttributeError, IndexError, ValueError, RecursionError):
        return False


def _bound(check: Any, message: str) -> None:
    require(_holds(check), message)


def check_registry(raw: Any, briefs: Any) -> None:
    """P4: the registry differs from the base by exactly this packet's one rider, appended last and pointing at the
    generic packet brief with the sha256 of the brief's bytes; nothing else in it changes. The rider's version is an
    integer by type before it is compared: JSON's true and 1.0 equal 1 in Python (#303)."""
    registry = _parsed(raw)
    _bound(lambda: type(registry) is dict and type(registry["briefs"]) is list and type(briefs) is dict
           and all(type(briefs[rider[2]]) is bytes for rider in RIDERS)
           and all(type(entry["version"]) is int for entry in registry["briefs"][-len(RIDERS):])
           and [entry for entry in registry["briefs"] if entry["series"].startswith(NEW_PACKET + "/")]
           == registry["briefs"][-len(RIDERS):]
           == [{"kind": rider[0], "series": rider[1], "path": rider[2], "sha256": digest(briefs[rider[2]]),
                "version": rider[3]} for rider in RIDERS]
           and digest(canonical(dict(registry, briefs=[entry for entry in registry["briefs"]
                                                      if not entry["series"].startswith(NEW_PACKET + "/")])))
           == REGISTRY_BASE_SHA256,
           "the registry differs from the base by exactly the MET-033 packet rider, pinning the generic packet "
           "brief")


def validate_registry() -> None:
    """P4 over briefs.json and the generic packet brief."""
    check_registry(_verified(REGISTRY_PATH), {PACKET_BRIEF: _verified(PACKET_BRIEF)})


def check_packet_files(files: Any) -> None:
    """V1: the packet's files are exactly these, and each one's bytes equal the sha256 pinned for it."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(PACKET_FILES) and len(files) == len(PACKET_FILES),
           "MET-033 V1 the packet files are exactly the eight")
    for path in PACKET_FILES:
        _bound(lambda: type(files[path]) is bytes and digest(files[path]) == ERA_SHA256[path],
               "MET-033 V1 a packet file's bytes equal its pinned digest: " + path)


def validate_packet_files() -> None:
    check_packet_files({path: _verified(path) for path in PACKET_FILES})


def _v25_source(path: str) -> bytes:
    """The reader's era-verified bytes with one alias line: its v2.5 copy answers as `classify` (the identity rule's
    attribute names hold `classify`, not `classify_v25`)."""
    return _verified(path) + b"\nclassify = classify_v25\n"


def _era_rule(path: str, name: str) -> types.ModuleType:
    """The reader's v2.5 rule as an era model, executed from its verified bytes plus the alias line (no import, no
    bytecode); it imports only the standard library."""
    module = types.ModuleType(name)
    module.__file__ = str(ROOT / path)
    exec(compile(_v25_source(path), path, "exec", dont_inherit=True), module.__dict__)
    return module


def _v24_context(record: Any, context: Any) -> dict:
    """v2.5's inputs from this step's authority and the record's context (the reader's context_v24 form): the catalog
    pair from the authority's baselinePackets size, then countPairs; the products from the authority's productPackets (K = 1); the new tests from newFiles."""
    n = len(record["baselinePackets"])
    return {"prevValidator": context["prevValidator"], "prevTest": context["prevTest"], "newPacket": context["newPacket"],
            "products": list(record["productPackets"]), "steps": context["steps"],
            "pairs": [[n, n + context["steps"][1]]] + [list(pair) for pair in context["countPairs"]],
            "newTests": [p for p in record["newFiles"] if p.startswith("tests/") and p.endswith(".py")]}


def check_hunk_record(raw: Any, changed: Any, afters: Any, classify: Any, context: Any, rule_sha: Any) -> None:
    """V6 under v2.5: the record's six closed members; it names this layer's authority; the closed vocabulary and v2.5's
    digest, which the reader's copy carries; the context is this step's names with countPairs; no outcome statement; one
    class per reverse hunk for exactly the changed files; and
    every class equals v2.5's class at its position. Both steps are integers by type before they are compared: JSON's
    true and 1.0 equal 1 in Python (#303)."""
    record = _parsed(raw)
    _bound(lambda: type(record) is dict and set(record) == HUNK_RECORD_MEMBERS and record["authorityPath"] == AUTHORITY_PATH
           and record["outcomeStatements"] == [],
           "MET-033 V6 the hunk-class record is closed and names this layer's authority")
    _bound(lambda: record["hunkClassVocabulary"] == list(HUNK_VOCABULARY)
           and record["hunkClassRuleSha256"] == HUNK_RULE_SHA256 == rule_sha,
           "MET-033 V6 the hunk-class record's vocabulary and rule digest are v2.5's")
    _bound(lambda: type(record["hunkClassContext"]) is dict and set(record["hunkClassContext"]) == set(HUNK_CONTEXT)
           and all(type(step) is int for step in record["hunkClassContext"]["steps"])
           and record["hunkClassContext"] == {"newPacket": NEW_PACKET, "prevValidator": HUNK_CONTEXT["prevValidator"],
                                              "prevTest": HUNK_CONTEXT["prevTest"], "steps": [1, 2], "countPairs": []},
           "MET-033 V6 the hunk-class record's context is this step's names")
    classes = record.get("classes") if type(record) is dict else None
    _bound(lambda: type(changed) is dict and type(classes) is dict and set(classes) == set(changed)
           and all(type(classes[p]) is list and all(type(c) is str for c in classes[p])
                   and len(classes[p]) == len(changed[p].get("reverseHunks", [])) for p in changed),
           "MET-033 V6 the hunk-class record lists one class per hunk for exactly the changed files")
    for path, entry in changed.items():
        seen = set()
        for position, (cls, hunk) in enumerate(zip(classes[path], entry.get("reverseHunks", []))):
            _bound(lambda: cls in HUNK_VOCABULARY and cls == classify(
                path, afters[path], hunk["at"], _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"]), context,
                seen=seen),
                   "MET-033 V6 a recorded class re-checks by position: %s hunk %d" % (path, position))


def validate_hunk_record() -> None:
    """V6 over the hunk-class record (bound by its newFiles digest), the changed files (bound by their afterSha256) and
    the reader's copy of v2.5, executed from its era-verified bytes."""
    record = authority()
    raw = _bound_read(HUNK_RECORD_PATH, record["newFiles"].get(HUNK_RECORD_PATH))
    afters = {path: _bound_read(path, entry["afterSha256"]) for path, entry in record["changedFiles"].items()
              if "reverseHunks" in entry}
    rule = _era_rule(READER_PATH, READER_NAME)
    side = _parsed(raw)
    rule_sha = HUNK_RULE_SHA256 if _verified(READER_PATH).count(
        b'RULE_V25_SHA256 = "' + HUNK_RULE_SHA256.encode("ascii") + b'"') == 1 else None
    context = _v24_context(record, side["hunkClassContext"]) if _holds(
        lambda: _v24_context(record, side["hunkClassContext"]) is not None) else None
    check_hunk_record(raw, record["changedFiles"], afters, rule.classify, context, rule_sha)


def _era_import(era: dict) -> Any:
    """An import function that resolves the named modules to this era's executed copies and everything else normally."""
    def era_import(name, globals=None, locals=None, fromlist=(), level=0):
        if level == 0 and name in era:
            return era[name]
        return builtins.__import__(name, globals, locals, fromlist, level)
    return era_import


def _era_model(path: str, name: str, imports: dict | None = None) -> types.ModuleType:
    """A reference module of this era, executed from its reviewed bytes; named imports resolve to this era's copies."""
    module = types.ModuleType(name)
    module.__file__ = str(ROOT / path)
    if imports:
        namespace = dict(vars(builtins))
        namespace["__import__"] = _era_import(imports)
        module.__dict__["__builtins__"] = namespace
    exec(compile(_verified(path), path, "exec", dont_inherit=True), module.__dict__)
    return module


HUNK_RECORD_PATH = "architecture/chain-checkpoint/hunk-classes/315.json"
READER_NAME = "_met_033_chain_checkpoint"
HUNK_CONTEXT = MappingProxyType({"newPacket": NEW_PACKET, "prevValidator": "scripts/validate_met_032.py",
                                 "prevTest": "tests/test_met_032.py", "steps": (1, 2), "countPairs": ()})
# E1: the parity set, its counts as this packet's contracts 2 and 3 state them, and the one other file its validator reads.
PARITY_RECORD_PATH = "architecture/durable-parity/record.json"
PARITY_VECTORS_PATH = "architecture/durable-parity/vectors.json"
PARITY_JUDGE_PATH = "scripts/durable_parity.py"
PARITY_VALIDATOR_PATH = "scripts/validate_durable_parity.py"
PARITY_FILES = (PARITY_RECORD_PATH, "architecture/durable-parity/schema.json", PARITY_VECTORS_PATH, PARITY_JUDGE_PATH,
                PARITY_VALIDATOR_PATH, "tests/test_durable_parity.py")
PARITY_COUNTS = MappingProxyType({"families": 10, "rules": 37, "ON_MAIN": 12, "ADOPTED_HERE": 25, "vectors": 69,
                                  "accepted": 48, "refused": 21})
PRODUCT_PATHS = MappingProxyType({name: "task-packets/" + name + ".yaml" for name in PRODUCT_PACKETS})
# P1: the product's frozen facts; allowedPaths and acceptance argv by the digest of their canonical JSON lists.
PRODUCT_FACTS = MappingProxyType({
    "RUN-UI-ADOPT-PINS-001": MappingProxyType({
        "repository": "mas-harness-runtime-plane", "branch": "codex/run-ui-adopt-pins-001-ag-ui-dossier",
        "predecessors": ("PLANE-BOOTSTRAP-R05",),
        "allowedPaths": "f1a623bdd69fe66d709d899b1d05451bd05f06acfab68ebf5c100db514369d39",
        "commands": "88eb5bafd60b478fbad6e4cfbcdc8df3c463d09b38b1d1913b4441511d015eb1"}),
})
# P1: the commit the product's contracts write in full (R05's main at the seal).
PRODUCT_PINS = MappingProxyType({
    "RUN-UI-ADOPT-PINS-001": ("7fe040e491469f4bd3f41bd66e91de50c25181c7",),
})
# P2: the product's keys are its predecessor's, in the same order.
KEY_ORDER_BASE = MappingProxyType({"RUN-UI-ADOPT-PINS-001": "PLANE-BOOTSTRAP-R05"})
# P3: R05's plan is the base's bytes but for two texts, each at its place: the tree's lines 78 to 83, six for six, so that
# no line that architecture/language-placement.json cites moves, and item 7 at line 166. A row is the place's first line,
# its number of lines, their digest, and the base's text there. This repository's plan: its meta item.
PLAN_PATHS = ("docs/repositories/05-mas-harness-runtime-plane.md",)
PLAN_BASE_SHA256 = MappingProxyType({
    "docs/repositories/05-mas-harness-runtime-plane.md": "d943fdf5740bc6e02e9904ac478924dd2a13c91607f3abf149d88054b054aa9c",
})
PLAN_TEXTS = MappingProxyType({
    "docs/repositories/05-mas-harness-runtime-plane.md": (
        (78, 6, "60d6e15f7c4e4cdef0e32e4774d65b9e1b0bd4405c2eed35fc2f49d9e7f4893b", (
            "\u251c\u2500\u2500 scripts/run_failure_campaign.py\n"
            "\u251c\u2500\u2500 docs/\n"
            "\u2502   \u251c\u2500\u2500 experience.md\n"
            "\u2502   \u251c\u2500\u2500 streaming.md\n"
            "\u2502   \u2514\u2500\u2500 runbooks/\n"
            "\u2514\u2500\u2500 tests/{airgap,common,resilience,security}/\n")),
        (166, 1, "4cf3133864b95ae9ec6a96693ed23ec820cfe1985848c9d86778102495815422", ""),
    ),
})
OWN_PLAN_PATH = "docs/repositories/00-harness-engineering.md"
OWN_ITEM_PREFIX = b"189. `MET-033`: "
OWN_ITEM_SHA256 = "7fcc3af8ec3f7782077ba34cf2043e796c10cf11348deb9941ed34f77b993891"
# P5: the raw ownership count, the base's: the product adds no diagnostic.
OWNERSHIP_COUNT = 151
# P6: one added YAML per repository; the product's branch on exactly one catalog YAML.
ADDED_REPOSITORIES = MappingProxyType({
    "MET-033": "Harness-Engineering",
    "RUN-UI-ADOPT-PINS-001": "mas-harness-runtime-plane",
})
PRODUCT_BRANCH = MappingProxyType({
    "RUN-UI-ADOPT-PINS-001": "codex/run-ui-adopt-pins-001-ag-ui-dossier",
})
# P7 (R13 at the head): the pin this layer's authority holds, and the comparator it names.
COMPARATORS = MappingProxyType({
    "RUN-UI-ADOPT-PINS-001": MappingProxyType({
        "packet": "PLANE-BOOTSTRAP-R05", "sha256": "bc3ebb3b1f2d79faa8e4ff7680c29d34a59119c3293246c690546887bb773758"}),
})
# P8: the frozen product-packet rule still lists R6; the chain-inheritance records sit at their pins (none
# changes at this step).
V2_RULE_PATH = "architecture/chain-product-packets/rule.json"
V3_RECORDS = ("architecture/chain-inheritance/base-tie.json", "architecture/chain-inheritance/decisions.md",
              "architecture/chain-inheritance/rule.json")


def parity_counts(record: Any, vectors: Any) -> dict[str, int]:
    """The parity set's counts: its families, its rules by basis, and its vectors by expected verdict."""
    bases = [rule["basis"] for family in record["families"] for rule in family["rules"]]
    accepted = [case["expect"] == "ACCEPT" for case in vectors["cases"]]
    return {"families": len(record["families"]), "rules": len(bases), "ON_MAIN": bases.count("ON_MAIN"),
            "ADOPTED_HERE": bases.count("ADOPTED_HERE"), "vectors": len(accepted), "accepted": accepted.count(True),
            "refused": accepted.count(False)}


def parity_refusals(read: Any) -> Any:
    """What the parity set's own validator refuses in the bytes that read gives, as its (code, message) pairs. The
    validator and its judge are run as models of this era, from their reviewed bytes, never as imported modules."""
    judge = _era_model(PARITY_JUDGE_PATH, "_met_033_durable_parity")
    model = _era_model(PARITY_VALIDATOR_PATH, "_met_033_validate_durable_parity", {"durable_parity": judge})
    return model.check(read)


def check_parity_set(files: Any, refusals: Any) -> None:
    """E1 (PI-DURABLE-PARITY-001): the set is exactly its six files; it holds the counts that this packet's contracts
    state; its own validator refuses nothing; and the six files are their reviewed bytes. The bytes come last, so each
    of the first three refuses with its own message."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(PARITY_FILES)
           and all(type(files[path]) is bytes for path in PARITY_FILES),
           "MET-033 E1 the six files of the parity set")
    _bound(lambda: parity_counts(_parsed(files[PARITY_RECORD_PATH]), _parsed(files[PARITY_VECTORS_PATH]))
           == dict(PARITY_COUNTS),
           "MET-033 E1 the parity set holds 10 families, 37 rules and 69 vectors")
    _bound(lambda: refusals == [], "MET-033 E1 the parity set's own validator refuses nothing")
    for path in PARITY_FILES:
        _bound(lambda: digest(files[path]) == ERA_SHA256[path],
               "MET-033 E1 a file of the parity set is its reviewed bytes: " + path)


def validate_parity_set() -> None:
    """E1 over the reviewed bytes of the six files and of the one other file that the set's validator reads."""
    check_parity_set({path: _verified(path) for path in PARITY_FILES}, parity_refusals(_verified))


def check_product_bytes(name: Any, raw: Any) -> None:
    """P1: a product's bytes equal the sha256 pinned for it."""
    _bound(lambda: type(raw) is bytes and digest(raw) == ERA_SHA256[PRODUCT_PATHS[name]],
           "the product's bytes equal its pinned digest: " + str(name))


def check_product_facts(name: Any, packet: Any) -> None:
    """P1: a product's parsed facts are the frozen ones: id, repository, branch, predecessors, allowedPaths and
    acceptance argv (by canonical digest, in order), no prefetch, warm-source access prohibited, no source reuse, and
    its repository's main written in full in its contracts."""
    _bound(lambda: type(packet) is dict and packet["id"] == name
           and packet["repository"] == PRODUCT_FACTS[name]["repository"]
           and packet["branch"] == PRODUCT_FACTS[name]["branch"]
           and packet["predecessors"] == list(PRODUCT_FACTS[name]["predecessors"])
           and digest(canonical(packet["allowedPaths"])) == PRODUCT_FACTS[name]["allowedPaths"]
           and digest(canonical(packet["offlineAcceptanceCommands"])) == PRODUCT_FACTS[name]["commands"]
           and packet["prefetchCommands"] == []
           and packet["warmSourceAccess"] == "PROHIBITED_DURING_IMPLEMENTATION" and packet["sourceReuse"] == []
           and all(pin in " ".join(packet["contracts"]) for pin in PRODUCT_PINS[name]),
           "the product's facts are the frozen ones: " + str(name))


def check_key_order(packet: Any, base_packet: Any) -> None:
    """P2: a product's keys are its predecessor's, in the same order."""
    _bound(lambda: type(packet) is dict and type(base_packet) is dict and list(packet) == list(base_packet),
           "a product keeps its predecessor's key order")


def validate_products() -> None:
    """P1 and P2 over the product, read through the era."""
    for name in PRODUCT_PACKETS:
        raw = _verified(PRODUCT_PATHS[name])
        check_product_bytes(name, raw)
        check_product_facts(name, safe_load(raw))
    for name, base_name in KEY_ORDER_BASE.items():
        check_key_order(safe_load(_verified(PRODUCT_PATHS[name])), safe_load(_verified("task-packets/" + base_name + ".yaml")))


def check_own_paths(packet: Any) -> None:
    """P3: this packet's allowedPaths names every product it publishes."""
    _bound(lambda: type(packet) is dict and all(PRODUCT_PATHS[name] in packet["allowedPaths"]
                                                for name in PRODUCT_PACKETS),
           "the meta packet's allowedPaths names its product")


def check_plan(path: Any, raw: Any) -> None:
    """P3: a repository plan is the base's bytes but for its yes'd texts, each at its place: the lines there have the
    pinned digest, and with the base's text back at every place the plan is the base's. Lines are split at the newline
    byte alone, so a carriage return belongs to its line."""
    def holds() -> bool:
        rows = raw.split(b"\n")
        for first, count, expected, base in reversed(PLAN_TEXTS[path]):
            if digest(b"\n".join(rows[first - 1:first - 1 + count]) + b"\n") != expected:
                return False
            rows = rows[:first - 1] + base.encode("utf-8").split(b"\n")[:-1] + rows[first - 1 + count:]
        return type(raw) is bytes and digest(b"\n".join(rows)) == PLAN_BASE_SHA256[path]
    _bound(holds, "the plan differs from the base by exactly its yes'd texts: " + str(path))


def check_own_plan_item(raw: Any) -> None:
    """P3: this repository's plan holds the meta item exactly once, with its pinned bytes, naming every product."""
    def holds() -> bool:
        items = [line + b"\n" for line in raw.split(b"\n") if line.startswith(OWN_ITEM_PREFIX)]
        return (type(raw) is bytes and len(items) == 1 and digest(items[0]) == OWN_ITEM_SHA256
                and all(name.encode("utf-8") in items[0] for name in PRODUCT_PACKETS))
    _bound(holds, "this repository's plan holds the MET-033 item once, naming the product")


def validate_plans() -> None:
    """P3 over R05's plan and this repository's plan."""
    for path in PLAN_PATHS:
        check_plan(path, _verified(path))
    check_own_plan_item(_verified(OWN_PLAN_PATH))


def check_ownership(diagnostics: Any) -> None:
    """P5: validate_packet_ownership's diagnostics are 151, the base's count, and no diagnostic names the product."""
    _bound(lambda: type(diagnostics) is list and all(type(item) is str for item in diagnostics)
           and len(diagnostics) == OWNERSHIP_COUNT
           and not any(name in item for item in diagnostics for name in PRODUCT_PACKETS),
           "the product adds no ownership diagnostic: 151, none naming it")


def check_dispatch(closed: Any) -> None:
    """P5: the dispatch chain closes the live catalog, the product in it, to no diagnostic."""
    _bound(lambda: closed == [], "the dispatch chain closes every ownership diagnostic")


def check_one_per_repository(packets: Any) -> None:
    """P6: the YAMLs this packet adds (itself and its product) name each of their two repositories exactly once."""
    _bound(lambda: type(packets) is dict
           and {name: packets[name]["repository"] for name in (NEW_PACKET, *PRODUCT_PACKETS)} == dict(ADDED_REPOSITORIES)
           and len(set(ADDED_REPOSITORIES.values())) == len(ADDED_REPOSITORIES) == 1 + len(PRODUCT_PACKETS),
           "one added YAML per repository")


def check_branch_unique(packets: Any) -> None:
    """P6: exactly one catalog YAML carries each product's branch, and it is that product."""
    _bound(lambda: type(packets) is dict and all(
        [name for name, packet in packets.items() if type(packet) is dict and packet.get("branch") == branch] == [product]
        for product, branch in PRODUCT_BRANCH.items()), "exactly one YAML carries each product's branch")


def check_comparators(value: Any) -> None:
    """P7: the authority's productComparators is exactly the pinned comparator for every product, in install order."""
    _bound(lambda: type(value) is dict and list(value) == list(PRODUCT_PACKETS)
           and {name: dict(pin) for name, pin in value.items()} == {k: dict(v) for k, v in COMPARATORS.items()},
           "productComparators pins each product's comparator")


def check_inheritance(name: Any, packet: Any, comparator: Any) -> None:
    """P7: the comparator names the product's repository, is the product's one predecessor, and every one of its argv
    is in the product's list, byte-exact and in order (the verifier's require_inherits)."""
    def holds() -> bool:
        it = iter(packet["offlineAcceptanceCommands"])
        return (comparator["repository"] == packet["repository"] and packet["predecessors"] == [comparator["id"]]
                and comparator["id"] == COMPARATORS[name]["packet"]
                and all(any(argv == cand for cand in it) for argv in comparator["offlineAcceptanceCommands"]))
    _bound(holds, "the product keeps every command of its comparator in order: " + str(name))


def validate_comparators() -> None:
    """P7 over the authority and the reviewed product and comparator bytes."""
    check_comparators(authority()["productComparators"])
    for name in PRODUCT_PACKETS:
        base_name = COMPARATORS[name]["packet"]
        check_inheritance(name, safe_load(_verified(PRODUCT_PATHS[name])),
                          safe_load(_verified("task-packets/" + base_name + ".yaml")))


def check_rule_records(rule_raw: Any, records: Any) -> None:
    """P8: the frozen product-packet rule still lists R6, and the chain-inheritance records (base-tie.json,
    decisions.md and rule.json) are at their pins, bound by the era digests: none changes at this step."""
    rule = _parsed(rule_raw)
    _bound(lambda: "R6" in rule["refusals"] and type(records) is dict and sorted(records) == sorted(V3_RECORDS)
           and all(type(records[path]) is bytes and digest(records[path]) == ERA_SHA256[path]
                   for path in V3_RECORDS),
           "R6 stays listed and the chain-inheritance records are at their pins")


def validate_records() -> None:
    """P8 over the reviewed bytes."""
    check_rule_records(_verified(V2_RULE_PATH), {path: _verified(path) for path in V3_RECORDS})


def check_base_files(files: Any, changed: Any, new: Any) -> None:
    """E2: the files of slots 312's, 313's and 314's members (each head's PACKET_FILES at its merge or the base),
    less the files this step changes, equal their base bytes, and this step's authority names none of them."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(BASE_SHA256)
           and all(type(files[path]) is bytes and digest(files[path]) == BASE_SHA256[path] for path in BASE_SHA256),
           "MET-033 E2 the base files equal their base bytes")
    _bound(lambda: type(changed) is dict and type(new) is dict and not set(BASE_SHA256) & (set(changed) | set(new)),
           "MET-033 E2 this step changes no base file")


def validate_base_files() -> None:
    record = authority()
    check_base_files({path: _verified(path) for path in BASE_FILES}, record["changedFiles"], record["newFiles"])


def check_errata(classes: Any, changed: Any, befores: Any) -> None:
    """E3: class-other (authored) hunks fall only on the named files, exactly at their named base-line spans, and every
    named span has one: a hunk is placed in the before bytes by its offset plus the earlier hunks' shift, its before-text
    is there, and the base lines it spans are one of its file's named spans; every other hunk is a mechanics form v2.5
    normalises. A named path without its reverse hunks, or a hunk of another form, is refused before one is placed."""
    _bound(lambda: type(classes) is dict and type(changed) is dict
           and all(cls in NORMALISED or (cls == "other" and path in ERRATA_LINES) for path in classes for cls in classes[path]),
           "MET-033 E3 class-other hunks fall only on the named files")
    for path, spans in ERRATA_LINES.items():
        _bound(lambda: "other" in classes[path] and type(befores[path]) is bytes,
               "MET-033 E3 the named file carries its authored hunk: " + path)
        _bound(lambda: type(changed[path]["reverseHunks"]) is list and all(
            type(hunk["at"]) is int and _base64(hunk["removeBase64"]) != _base64(hunk["insertBase64"])
            for hunk in changed[path]["reverseHunks"]),
               "MET-033 E3 the named file's reverse hunks are well formed: " + path)
        before, shift, found = befores[path], 0, set()
        for position, (cls, hunk) in enumerate(zip(classes[path], changed[path]["reverseHunks"])):
            removed, inserted = _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"])
            at = hunk["at"] + shift
            shift += len(inserted) - len(removed)
            if cls == "other":
                start = before[:at].count(b"\n") + 1
                span = (start, start + inserted[:-1].count(b"\n"))
                _bound(lambda: before[at:at + len(inserted)] == inserted and span in spans,
                       "MET-033 E3 an authored hunk lies at its named lines: %s hunk %d" % (path, position))
                found |= {span}
        _bound(lambda: found == set(spans), "MET-033 E3 every named span has its authored hunk: " + path)


def validate_errata() -> None:
    """E3 over the hunk-class record (bound by its newFiles digest) and each named file's before bytes, projected back
    through this layer's own hunks from its afterSha256-bound bytes."""
    record = authority()
    side = _parsed(_bound_read(HUNK_RECORD_PATH, record["newFiles"].get(HUNK_RECORD_PATH)))
    befores = {path: _undo_this_layer(path, _bound_read(path, record["changedFiles"][path]["afterSha256"]))
               for path in ERRATA_LINES if path in record["changedFiles"]}
    check_errata(side.get("classes") if type(side) is dict else None, record["changedFiles"], befores)


def validate_met_033(packets: dict[str, Any]) -> None:
    """Every era file first; then V1 (the packet's files), E1 (the parity set), P1 and P2 (the product and its key
    order), P3 (this packet's paths and the two plans), P4 (the registry), P6 (one added YAML per repository; one YAML
    per product branch), P7 (the productComparators pin and the inheritance predicate), P8 (R6 and the
    chain-inheritance records), E2 (the base files), E3 (the authored edits) and V6 (the hunk-class record); last, this
    layer's canonical hunks. P5's checks are pure: the head test feeds them their live results."""
    for path in ERA_SHA256:
        _verified(path)
    validate_packet_files()
    validate_parity_set()
    validate_products()
    check_own_paths(packets[NEW_PACKET])
    validate_plans()
    validate_registry()
    check_one_per_repository(packets)
    check_branch_unique(packets)
    validate_comparators()
    validate_records()
    validate_base_files()
    validate_errata()
    validate_hunk_record()
    validate_canonical_hunks()


def _trim(at: int, removed: bytes, inserted: bytes) -> tuple[int, bytes, bytes]:
    head = 0
    while head < min(len(removed), len(inserted)) and removed[head] == inserted[head]:
        head += 1
    tail = 0
    while (tail < min(len(removed), len(inserted)) - head
           and removed[len(removed) - 1 - tail] == inserted[len(inserted) - 1 - tail]):
        tail += 1
    return at + head, removed[head:len(removed) - tail], inserted[head:len(inserted) - tail]


def canonical_hunks(after: bytes, before: bytes) -> tuple[tuple[int, bytes, bytes], ...]:
    """The canonical byte-minimal reverse hunks (record authorityHunks.algorithm) that turn after back into before."""
    current, previous = after.splitlines(keepends=True), before.splitlines(keepends=True)
    offsets = [0]
    for line in current:
        offsets.append(offsets[-1] + len(line))
    runs = []
    for tag, a, b, c, d in difflib.SequenceMatcher(None, current, previous, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        if b - a == d - c:
            runs += [_trim(offsets[a + i], current[a + i], previous[c + i]) for i in range(b - a)
                     if current[a + i] != previous[c + i]]
        else:
            runs.append(_trim(offsets[a], b"".join(current[a:b]), b"".join(previous[c:d])))
    merged: list[tuple[int, bytes, bytes]] = []
    for at, removed, inserted in runs:
        if merged and at <= merged[-1][0] + len(merged[-1][1]):
            prior_at, prior_removed, prior_inserted = merged[-1]
            merged[-1] = (prior_at, after[prior_at:at + len(removed)],
                          prior_inserted + after[prior_at + len(prior_removed):at] + inserted)
        else:
            merged.append((at, removed, inserted))
    return tuple(merged)


def check_canonical_hunks(path: str, rule: Any, after: Any) -> None:
    """Q-PERF40-4 for one path: the rule's hunks are the canonical byte-minimal ones, from this era's bytes."""
    require(type(after) is bytes and digest(after) == rule["afterSha256"], "unreviewed current source: " + path)
    before = _undo_this_layer(path, after)
    require(canonical_hunks(after, before) == rule["reverseHunks"], "canonical byte-minimal inverse hunks: " + path)


def validate_canonical_hunks() -> None:
    """Q-PERF40-4: every hunk of this layer's authority is the canonical byte-minimal one, from this era's bytes."""
    for path, rule in _PROJECTION_RULES.items():
        check_canonical_hunks(path, rule, reviewed_bytes(path))


def validate() -> None:
    record = authority()
    validator_raw = successor.historical_bytes(VALIDATOR_PATH, regular_bytes(VALIDATOR_PATH))
    literal = b'AUTHORITY_SHA256 = "' + AUTHORITY_SHA256.encode("ascii") + b'"'
    placeholder = b'AUTHORITY_SHA256 = "TO_BE_PINNED_AFTER_SOURCE_FREEZE"'
    require(validator_raw.count(literal) == 1
            and digest(validator_raw.replace(literal, placeholder))
            == record["validatorNormalizedSha256"], "durable parity validator drift")
    paths = sorted((ROOT / "task-packets").glob("*.yaml"))
    old = set(record["baselinePackets"])
    require(len(paths) == 383
            and {path.stem for path in paths} == old | {NEW_PACKET, successor.NEW_PACKET, successor.successor.NEW_PACKET, successor.successor.successor.NEW_PACKET, *successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS} | set(PRODUCT_PACKETS),
            "closed 383-packet catalog retaining the 349-packet checkpoint")
    packets = {}
    for path in paths:
        if path.stem in (successor.NEW_PACKET, successor.successor.NEW_PACKET, successor.successor.successor.NEW_PACKET, *successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS):
            continue
        raw = regular_bytes("task-packets/" + path.name)
        expected = (record["packetSha256"] if path.stem == NEW_PACKET
                    else record["productPackets"][path.stem] if path.stem in PRODUCT_PACKETS
                    else record["baselinePackets"][path.stem])
        require(digest(raw) == expected, "packet YAML drift: " + path.stem)
        packets[path.stem] = safe_load(raw)
    validate_packet_payloads(packets)
    packet = packets[NEW_PACKET]
    previous = packets[PREVIOUS_PACKET]
    commands = packet["offlineAcceptanceCommands"]
    require(packet["id"] == NEW_PACKET and packet["repository"] == "Harness-Engineering"
            and packet["predecessors"] == [PREVIOUS_PACKET]
            and packet["warmSourceAccess"] == "PROHIBITED_DURING_IMPLEMENTATION"
            and packet["sourceReuse"] == packet["prefetchCommands"] == []
            and packet["offlineExecution"] == previous["offlineExecution"]
            and "liveCampaignExecution" not in packet
            and len(commands) == 64
            and commands == previous["offlineAcceptanceCommands"]
            and not any(VALIDATOR_PATH in argv for argv in commands),
            "closed source-only durable-parity packet and inherited commands")
    require(len(packet["allowedPaths"]) == len(set(packet["allowedPaths"]))
            and set(packet["allowedPaths"]) == set(record["changedFiles"])
            | set(record["newFiles"]) | {AUTHORITY_PATH, VALIDATOR_PATH,
                                         "task-packets/" + NEW_PACKET + ".yaml"}
            | {"task-packets/" + name + ".yaml" for name in PRODUCT_PACKETS},
            "unreviewed or omitted durable-parity packet path")
    for path, rule in record["changedFiles"].items():
        current = successor.historical_bytes(path, regular_bytes(path))
        require(digest(current) == rule["afterSha256"]
                and digest(historical_bytes(path, current)) == rule["beforeSha256"],
                "unreviewed current source: " + path)
    for path, expected in record["newFiles"].items():
        require(digest(successor.historical_bytes(path, regular_bytes(path))) == expected,
                "new source drift: " + path)
    validate_met_033(packets)


if __name__ == "__main__":
    validate()
    print("Durable parity valid: 383 current specifications at slot 315; 349-packet checkpoint and exact 347-packet predecessor; contract reviewed.")
