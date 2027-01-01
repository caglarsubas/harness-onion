#!/usr/bin/env python3
"""Validate MET-032 (LANG-HOTPATH-DECISION-001, the language of the four request-path services, K = 0): V1 this packet's files by digest; E1 the language record (ADR 0012; amendment 2 of ADR 0010; the register's ruled members; the ruled lines of plans 05 and 08 and of the status file; the seven lines of the release evidence); E2 the base files unchanged; E3 the authored edits at their named lines; V4 the registry rider; V6 the hunk-class record under v2.5."""
from __future__ import annotations

import base64
import binascii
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
    import validate_met_033 as successor
except ImportError:
    from scripts.safe_yaml import safe_load
    from scripts import validate_met_033 as successor


ROOT = Path(__file__).resolve().parents[1]
AUTHORITY_PATH = "architecture/hot-path-language-authority.json"
AUTHORITY_SHA256 = "0ba67ab590db013ea0365b0eaf616a58e43834a66b44ce3be887a6d2d33e00dd"
VALIDATOR_PATH = "scripts/validate_met_032.py"
BASE_COMMIT = "3b92b405dad68765429257a3437cbbccb6da7972"
NEW_PACKET = "MET-032"
PREVIOUS_PACKET = "MET-031"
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
            require(key not in result, "duplicate hot-path-language authority member")
            result[key] = value
        return result

    def no_constant(_value: str) -> Any:
        raise ValueError("nonfinite hot-path-language authority number")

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
        require(digest(raw) == AUTHORITY_SHA256, "hot path language history authority digest")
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
        "packetSha256", "changedFiles", "newFiles", "validatorNormalizedSha256",
    }, "closed hot path language history authority")
    require(value["schemaVersion"] == "harness.planeon.ai/hot-path-language-authority/v1"
            and value["authorityPacket"] == NEW_PACKET
            and value["acceptedBase"] == BASE_COMMIT
            and type(value["baselinePackets"]) is dict
            and len(value["baselinePackets"]) == 346
            and NEW_PACKET not in value["baselinePackets"]
            and type(value["changedFiles"]) is dict
            and type(value["newFiles"]) is dict
            and _sha(value["packetSha256"])
            and _sha(value["validatorNormalizedSha256"]),
            "accepted 346-packet base")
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
                                 **{NEW_PACKET: record["packetSha256"]}))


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
    # An exact 346-era byte string is already older than the successor layer.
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
    require(NEW_PACKET in current_ids and set(packets) == current_ids,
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
    return {name: packets[name] for name in current_ids - {NEW_PACKET}}


def validate_packet_payloads(packets: dict[str, Any]) -> None:
    """Check all current payloads separately from the inherited traversal."""
    record = authority()
    rules = _packet_rules()
    require(type(packets) is dict, "packet mapping")
    old = set(record["baselinePackets"])
    require(set(packets) == old | {NEW_PACKET}, "unexpected packet addition or loss")
    require(set(rules) == old | {NEW_PACKET}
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


# MET-032 (rulings: CONTRACT_314 section 2) records, in a K = 0 step, the decision of LANG-HOTPATH-DECISION-001: Go
# for ai-gateway, experience-gateway, protocol-gateway and tool-broker, as the owner's default that stood. ADR 0012 is
# new; ADR 0010 gains amendment 2, and its register, its rendered tables, its checker and its tests follow, and so do
# the release evidence, two lines of plan 05, one line of plan 08 and one of the status file. Every era reader receives
# the base bytes through historical_bytes, so no guard byte changes. Repository bytes are read only through
# reviewed_bytes; an era file is refused unless bound by digest on every read, a changed file by the authority's
# afterSha256, a new file by its newFiles digest. Each refusal is a pure check over the values read. Checked here: V1
# the packet's seven files by digest; E1 the language record over the same seven, against the ruled texts; E2 the base
# files unchanged; E3 class-other hunks only at the named spans, read under v2.5; V4 the registry rider; V6 the
# hunk-class record under v2.5. Last, this layer's own inverse hunks are the canonical ones. The placement checker, its
# two tests and the identity record are held by their digests in the authority: this layer does not import the checker,
# which a later step may change. That the four moved tables are the register's rendering is the checker's to say, and
# that a cited line number is right is the cited-lines check's.
PACKET_FILES = (
    'architecture/language-placement.json',
    'architecture/release-evidence.json',
    'docs/DEVELOPMENT_STATUS.md',
    'docs/adr/0010-language-placement.md',
    'docs/adr/0012-hot-path-language.md',
    'docs/repositories/05-mas-harness-runtime-plane.md',
    'docs/repositories/08-mas-harness-execution-plane.md',
)
BASE_FILES = (
    'docs/adr/0001-repository-boundaries.md',
    'docs/adr/0002-contract-authority.md',
    'docs/repositories/09-mas-harness-trust-plane.md',
    'docs/repositories/11-mas-harness-distribution.md',
    'task-packets/DIST-CLOSURE-001.yaml',
    'task-packets/TRUST-SAFE-ADOPT-PINS-001.yaml',
)
REGISTRY_BASE_SHA256 = "cdf3c4e6efb4a19722a60f344d96c2c5c77846b82fb0415f75443a10275739d8"
BASE_SHA256 = MappingProxyType({
    "docs/adr/0001-repository-boundaries.md": "4b58208d2afe30651f9f5299bacb26f1a2822799ac07dacae46ca0f165150068",
    "docs/adr/0002-contract-authority.md": "1fb15508fe96351a5956b7a34d2e5c09b7cff7c812b2083e9353ffbf5de0f42d",
    "docs/repositories/09-mas-harness-trust-plane.md": "d4f6126323819000445d4c3e187a94d4f0fe628cce877c5e80368b7f8bb89c47",
    "docs/repositories/11-mas-harness-distribution.md": "781f2533c2fa2a7505770a043ad1fd1ad65e0ead5271b5257b47e545cb14fcb4",
    "task-packets/DIST-CLOSURE-001.yaml": "fee2af7f16281a0f5e9d59c26f02cb7620239412f89b81d6e7fd336f53387ee5",
    "task-packets/TRUST-SAFE-ADOPT-PINS-001.yaml": "8ef5d61dc65ce2d0ca1c1e4727451b70c77e053ff44c73c2c45af9450f1c608b",
})
ERA_SHA256 = MappingProxyType({
    "architecture/language-placement.json": "980d8797ce9e3c0864bd4eb828db1ee9cbe1267d8579369760eb9a21fd5d3225",
    "architecture/release-evidence.json": "00934980c951c8a572d97c76272c5e8fb3f6d49f66f62aa3871cb57250b0ac25",
    "architecture/review-briefs/REVIEW_BRIEF_PACKET.md": "6dcff68d7e6b01823f1740063e94910edcc159a71a6ee803f1b66c62fd06e274",
    "architecture/review-record/briefs.json": "7499a408e12602a46584a56ab759baf5b613b41621bc70682f78cfc38449fffa",
    "ci/chain_checkpoint.py": "8c8789073698f4e7441b6fda6e7fae8675ad9e8cdd3b30c1a4471809fdc874a0",
    "docs/DEVELOPMENT_STATUS.md": "837f71ae9427a88243d1ce79c8b1f3c48b3035176159e3c4d00fb7faa4c5bf47",
    "docs/adr/0001-repository-boundaries.md": "4b58208d2afe30651f9f5299bacb26f1a2822799ac07dacae46ca0f165150068",
    "docs/adr/0002-contract-authority.md": "1fb15508fe96351a5956b7a34d2e5c09b7cff7c812b2083e9353ffbf5de0f42d",
    "docs/adr/0010-language-placement.md": "ff48811d1c78ca943df258304344eb88ce96923302d21834b35038c8b0823848",
    "docs/adr/0012-hot-path-language.md": "37108638472377dd75ad9461e6b6d338a71bdc9a11f03fb76572eb65dcc5e011",
    "docs/repositories/05-mas-harness-runtime-plane.md": "d943fdf5740bc6e02e9904ac478924dd2a13c91607f3abf149d88054b054aa9c",
    "docs/repositories/08-mas-harness-execution-plane.md": "a0e1d72e07c4ab8eb43b7f1a5d60762670614562a874f8c2ae4fc8e4ce8384a2",
    "docs/repositories/09-mas-harness-trust-plane.md": "d4f6126323819000445d4c3e187a94d4f0fe628cce877c5e80368b7f8bb89c47",
    "docs/repositories/11-mas-harness-distribution.md": "781f2533c2fa2a7505770a043ad1fd1ad65e0ead5271b5257b47e545cb14fcb4",
    "task-packets/DIST-CLOSURE-001.yaml": "fee2af7f16281a0f5e9d59c26f02cb7620239412f89b81d6e7fd336f53387ee5",
    "task-packets/TRUST-SAFE-ADOPT-PINS-001.yaml": "8ef5d61dc65ce2d0ca1c1e4727451b70c77e053ff44c73c2c45af9450f1c608b",
})
ERRATA_LINES = MappingProxyType({
    "architecture/language-placement.json": (
        (33, 34), (144, 144), (147, 147), (156, 156), (158, 158), (160, 160), (215, 215), (229, 229), (306, 307),
        (1388, 1389), (1392, 1392), (1397, 1398), (1400, 1400), (1403, 1403), (1406, 1406), (1408, 1413),
        (1415, 1415), (1423, 1424), (1426, 1426), (1428, 1433), (1435, 1435), (1445, 1445), (1811, 1812),
        (1815, 1815), (1820, 1821), (1823, 1823), (1826, 1826), (1829, 1829), (1831, 1839), (1846, 1847),
        (1849, 1849), (1851, 1859), (1868, 1868), (1937, 1938), (1941, 1941), (1949, 1949), (1952, 1952),
        (1955, 1955), (1957, 1961), (1973, 1973), (1975, 1979), (1990, 1990), (1996, 1997), (2000, 2000),
        (2005, 2005), (2008, 2008), (2011, 2011), (2014, 2014), (2016, 2020), (2032, 2032), (2034, 2038),
        (2050, 2050), (2052, 2052), (2061, 2061), (2200, 2247), (2256, 2257), (3003, 3004)),
    "architecture/oracle-identity-language-placement.json": (
        (5, 5), (8, 9), (13, 14), (18, 19), (22, 25), (29, 30), (33, 51)),
    "architecture/release-evidence.json": (
        (11, 11), (2117, 2118), (3349, 3350), (3503, 3504)),
    "docs/DEVELOPMENT_STATUS.md": ((237, 237),),
    "docs/adr/0010-language-placement.md": (
        (107, 107), (112, 112), (115, 115), (118, 118), (146, 146), (153, 153), (155, 156), (184, 188), (286, 286),
        (293, 293), (295, 296), (349, 349)),
    "docs/repositories/05-mas-harness-runtime-plane.md": ((88, 89),),
    "docs/repositories/08-mas-harness-execution-plane.md": ((105, 105),),
    "scripts/language_placement.py": (
        (93, 93), (131, 131), (151, 151), (158, 158), (160, 161), (178, 178), (181, 181), (201, 201), (225, 225),
        (255, 255), (262, 262), (264, 265), (289, 289), (296, 296), (298, 299), (335, 336), (348, 349), (352, 355)),
    "tests/test_ci_performance.py": ((169, 169),),
    "tests/test_credential_lifecycle.py": ((362, 362),),
    "tests/test_language_placement.py": (
        (60, 60), (63, 63), (79, 79), (222, 223), (316, 316), (319, 319), (359, 359), (410, 410), (416, 416),
        (418, 420), (422, 422), (424, 426), (449, 449), (599, 599), (652, 652), (1143, 1144), (1249, 1249)),
    "tests/test_language_placement_oracle.py": (
        (72, 72), (98, 98), (104, 105), (107, 107), (109, 109), (128, 128), (135, 135), (137, 138), (193, 193),
        (925, 925), (934, 934), (1009, 1009), (1115, 1117), (1789, 1789), (1807, 1807)),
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
    require(expected is not None, "MET-032 reviewed bytes are bound: " + str(path))
    require(type(raw) is bytes and digest(raw) == expected, "unreviewed MET-032 source: " + path)
    return raw


def _verified(path: str) -> bytes:
    """reviewed_bytes, checked against its era digest on every read; a path outside the era is refused before it is
    read."""
    require(type(path) is str and path in ERA_SHA256, "MET-032 reviewed bytes are bound: " + str(path))
    return _era_bytes(path, reviewed_bytes(path))


def _bound_read(path: str, expected: Any) -> bytes:
    """reviewed_bytes of a file named by an era-verified record, checked against the digest that record gives it."""
    require(type(path) is str and _sha(expected), "MET-032 bound read: " + str(path))
    _path(path)
    raw = reviewed_bytes(path)
    require(type(raw) is bytes and digest(raw) == expected, "MET-032 bound file drift: " + path)
    return raw


def _parsed(raw: Any) -> Any:
    """raw as this layer's strict JSON, or None when it is not bytes holding such JSON."""
    try:
        return parse(raw) if type(raw) is bytes else None
    except ValueError:
        return None


def _holds(check: Any) -> bool:
    """A structural check over this era's data; a malformed value does not hold."""
    try:
        return check() is True
    except (KeyError, TypeError, AttributeError, IndexError, ValueError):
        return False


def _bound(check: Any, message: str) -> None:
    require(_holds(check), message)


def check_registry(raw: Any, briefs: Any) -> None:
    """V4: the registry differs from the base by exactly this packet's one rider, appended last and pointing at the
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
           "the registry differs from the base by exactly the MET-032 packet rider, pinning the generic packet "
           "brief")


def validate_registry() -> None:
    """V4 over briefs.json and the generic packet brief."""
    check_registry(_verified(REGISTRY_PATH), {PACKET_BRIEF: _verified(PACKET_BRIEF)})


def check_packet_files(files: Any) -> None:
    """V1: the packet's files are exactly these, and each one's bytes equal the sha256 pinned for it."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(PACKET_FILES) and len(files) == len(PACKET_FILES),
           "MET-032 V1 the packet files are exactly the seven")
    for path in PACKET_FILES:
        _bound(lambda: type(files[path]) is bytes and digest(files[path]) == ERA_SHA256[path],
               "MET-032 V1 a packet file's bytes equal its pinned digest: " + path)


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
    pair from the authority's baselinePackets size, then countPairs; no products (K = 0); the new tests from newFiles."""
    n = len(record["baselinePackets"])
    return {"prevValidator": context["prevValidator"], "prevTest": context["prevTest"], "newPacket": context["newPacket"],
            "products": [], "steps": context["steps"],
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
           "MET-032 V6 the hunk-class record is closed and names this layer's authority")
    _bound(lambda: record["hunkClassVocabulary"] == list(HUNK_VOCABULARY)
           and record["hunkClassRuleSha256"] == HUNK_RULE_SHA256 == rule_sha,
           "MET-032 V6 the hunk-class record's vocabulary and rule digest are v2.5's")
    _bound(lambda: type(record["hunkClassContext"]) is dict and set(record["hunkClassContext"]) == set(HUNK_CONTEXT)
           and all(type(step) is int for step in record["hunkClassContext"]["steps"])
           and record["hunkClassContext"] == {"newPacket": NEW_PACKET, "prevValidator": HUNK_CONTEXT["prevValidator"],
                                              "prevTest": HUNK_CONTEXT["prevTest"], "steps": [1, 1], "countPairs": []},
           "MET-032 V6 the hunk-class record's context is this step's names")
    classes = record.get("classes") if type(record) is dict else None
    _bound(lambda: type(changed) is dict and type(classes) is dict and set(classes) == set(changed)
           and all(type(classes[p]) is list and all(type(c) is str for c in classes[p])
                   and len(classes[p]) == len(changed[p].get("reverseHunks", [])) for p in changed),
           "MET-032 V6 the hunk-class record lists one class per hunk for exactly the changed files")
    for path, entry in changed.items():
        seen = set()
        for position, (cls, hunk) in enumerate(zip(classes[path], entry.get("reverseHunks", []))):
            _bound(lambda: cls in HUNK_VOCABULARY and cls == classify(
                path, afters[path], hunk["at"], _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"]), context,
                seen=seen),
                   "MET-032 V6 a recorded class re-checks by position: %s hunk %d" % (path, position))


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


def check_errata(classes: Any, changed: Any, befores: Any) -> None:
    """E3: class-other (authored) hunks fall only on the named files; each carries one, and each such hunk lies inside one
    of its file's named base-line spans: placed in the before bytes by its offset plus the earlier hunks' shift, its
    before-text is there, and the base lines it spans are within the span; every other hunk is a mechanics form v2.5
    normalises."""
    _bound(lambda: type(classes) is dict and type(changed) is dict
           and all(cls in NORMALISED or (cls == "other" and path in ERRATA_LINES) for path in classes for cls in classes[path]),
           "MET-032 E3 class-other hunks fall only on the named files")
    for path, spans in ERRATA_LINES.items():
        _bound(lambda: "other" in classes[path] and type(befores[path]) is bytes,
               "MET-032 E3 the named file carries its authored hunk: " + path)
        before, shift = befores[path], 0
        for position, (cls, hunk) in enumerate(zip(classes[path], changed[path]["reverseHunks"])):
            removed, inserted = _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"])
            at = hunk["at"] + shift
            shift += len(inserted) - len(removed)
            if cls == "other":
                start = before[:at].count(b"\n") + 1
                end = start + inserted[:-1].count(b"\n")
                _bound(lambda: before[at:at + len(inserted)] == inserted
                       and any(first <= start and end <= last for first, last in spans),
                       "MET-032 E3 an authored hunk lies at its named lines: %s hunk %d" % (path, position))


def validate_errata() -> None:
    """E3 over the hunk-class record (bound by its newFiles digest) and each named file's before bytes, projected back
    through this layer's own hunks from its afterSha256-bound bytes."""
    record = authority()
    side = _parsed(_bound_read(HUNK_RECORD_PATH, record["newFiles"].get(HUNK_RECORD_PATH)))
    befores = {path: _undo_this_layer(path, _bound_read(path, record["changedFiles"][path]["afterSha256"]))
               for path in ERRATA_LINES if path in record["changedFiles"]}
    check_errata(side.get("classes") if type(side) is dict else None, record["changedFiles"], befores)


HUNK_RECORD_PATH = "architecture/chain-checkpoint/hunk-classes/314.json"
READER_NAME = "_met_032_chain_checkpoint"
HUNK_CONTEXT = MappingProxyType({"newPacket": NEW_PACKET, "prevValidator": "scripts/validate_met_031.py",
                                 "prevTest": "tests/test_met_031.py", "steps": (1, 1), "countPairs": ()})
ADR_PATH = "docs/adr/0012-hot-path-language.md"
PLACEMENT_ADR_PATH = "docs/adr/0010-language-placement.md"
REGISTER_PATH = "architecture/language-placement.json"
EVIDENCE_PATH = "architecture/release-evidence.json"
PLAN05_PATH = "docs/repositories/05-mas-harness-runtime-plane.md"
PLAN08_PATH = "docs/repositories/08-mas-harness-execution-plane.md"
STATUS_PATH = "docs/DEVELOPMENT_STATUS.md"
# The digests of the ruled texts, taken from the ruled papers and not from the tree. A line's digest covers its newline,
# as a span of the register does.
ADR_SHA256 = "37108638472377dd75ad9461e6b6d338a71bdc9a11f03fb76572eb65dcc5e011"
AMENDMENT_SHA256 = "9416a702e9f78a241d00c7fa7edf90980ab0e02a1d1b59ac5cc81d62fd1b7c7c"
AI_GATEWAY_LINE = "d98dc0f861715ea3a9f398495d6def63c5bbaee3c0bccc5476707001193f7fe4"
EXPERIENCE_GATEWAY_LINE = "c4849a9d5e12e082d318ed648993ad9cc00b65eed5764dea1a5b70d96e4482d7"
EXECUTION_LINE = "c386b4ca9e1d5c532d174606b52e3390d627749fb8036812b63b5c2e9bffe096"
STATUS_LINE = "3e96c13275320d26930f1895336db0aaecdcdd8ab2d14325d25e370458ab2b29"
RUNTIME_STACK_SPAN = "cb8faa34592f10bea6802a39be7df6e00fbb22c4e4bb97d2c9e2157b65399ac5"
RUNTIME_PYTHON_SPAN = "73652575d70f2a9e3d893223d9e44c4c90c8c2114527b5326853ed6b7b573e55"
EXECUTION_PYTHON_SPAN = "2ca7536d269656407fbebbb26cb583fc4f4c9f80c2a0f525f49b6c1f424bc730"
RULED_LINES = MappingProxyType({
    PLAN05_PATH: ((88, AI_GATEWAY_LINE), (89, EXPERIENCE_GATEWAY_LINE)),
    PLAN08_PATH: ((105, EXECUTION_LINE),),
    STATUS_PATH: ((237, STATUS_LINE),),
})
REPLACED = (PLAN05_PATH,)     # the other two files gain their line
MARKED_TABLES = ("language-placement:repositories", "language-placement:deployables",
                 "language-placement:outsideCatalogue", "language-placement:exceptions", "technology-table",
                 "native-table", "bindings-table")
KEPT_TABLES = ("language-placement:outsideCatalogue", "native-table", "bindings-table")
GO = "Go 1.26.7"
EXCEPTION = "connector-controller"
EXCEPTION_EVIDENCE = ("PENDING: KN-DATA-001's (or its successor's) classification of the role as a control loop "
    "or not")
EXCEPTION_TRIGGER = ("the first packet that fixes `connector-controller`'s implementation language, or that "
    "classification, whichever comes first")
EVIDENCE_LINES = (11, 2117, 2118, 3349, 3350, 3503, 3504)
EVIDENCE_SERVICES = ("ai-gateway", "experience-gateway", "protocol-gateway")     # the evidence has no tool-broker row


def _cut_tables(raw: bytes) -> tuple[bytes, dict[str, bytes]]:
    """raw without the bodies of its seven marked tables, and the bodies by name; each marker stands once, in order."""
    rest, bodies = raw, {}
    for name in MARKED_TABLES:
        begin, end = ("<!-- " + name + ":begin -->").encode("ascii"), ("<!-- " + name + ":end -->").encode("ascii")
        require(rest.count(begin) == 1 and rest.count(end) == 1, "a marked table: " + name)
        start, stop = rest.index(begin) + len(begin), rest.index(end)
        require(start < stop, "a marked table: " + name)
        bodies[name] = rest[start:stop]
        rest = rest[:start] + rest[stop:]
    return rest, bodies


def _span(path: str, checksum: str, evidence: list, section: str = "## Deployables and toolchain") -> dict[str, Any]:
    """A cited span of the register; its line numbers are left open."""
    return {"path": path, "section": section, "lines": None, "sha256": checksum, "evidence": evidence}


def _ruled_members() -> dict[tuple[str, str], dict[str, Any]]:
    """The members that the ruled text (the ADR paper, part C) names, by table and row, each with its ruled value."""
    stream, telemetry = ["OpenTelemetry", "SSE support"], ["OpenTelemetry"]
    protocols = ["OpenTelemetry", "MCP 2026-07-28 plus 2025-11-25", "A2A v1"]
    common = {"plannedLanguage": "GO", "toolchain": GO, "runtime": GO, "status": "AS_PLANNED", "decision": ADR_PATH}
    rows = {}
    for name, path, line, frameworks in (("ai-gateway", PLAN05_PATH, AI_GATEWAY_LINE, stream),
                                         ("experience-gateway", PLAN05_PATH, EXPERIENCE_GATEWAY_LINE, stream),
                                         ("protocol-gateway", PLAN08_PATH, EXECUTION_LINE, protocols),
                                         ("tool-broker", PLAN08_PATH, EXECUTION_LINE, telemetry)):
        rows["deployables", name] = dict(
            common, frameworks=frameworks, source=_span(path, line, ["`" + name + "`", GO]),
            frameworksSources=[_span(path, line, frameworks)])
    rows["deployables", "experience-gateway"]["frameworksSources"] = [
        _span(PLAN05_PATH, AI_GATEWAY_LINE, stream), _span(PLAN05_PATH, EXPERIENCE_GATEWAY_LINE, ["same toolchain"])]
    rows["repositories", "runtime-plane"] = {
        "languages": ["GO", "PYTHON", "TYPESCRIPT"], "toolchain": GO,
        "sources": [_span(PLAN05_PATH, RUNTIME_STACK_SPAN, [GO, "TypeScript"]),
                    _span(PLAN05_PATH, RUNTIME_PYTHON_SPAN, ["Python"], "## PR packets")]}
    rows["repositories", "execution-plane"] = {
        "languages": ["GO", "PYTHON"],
        "sources": [_span(PLAN08_PATH, EXECUTION_PYTHON_SPAN, ["Python"]), _span(PLAN08_PATH, EXECUTION_LINE, [GO])]}
    return rows


def _ruled_register(base: dict[str, Any]) -> dict[str, Any]:
    """The base register with every ruled value in it: the one exception that stays, and the ruled members' rows."""
    ruled = _ruled_members()
    tables = {table: [dict(row, **ruled.get((table, row["id"]), {})) for row in base[table]]
              for table in ("deployables", "repositories")}
    return dict(base, exceptions=[dict(row, evidence=EXCEPTION_EVIDENCE, reviewTrigger=EXCEPTION_TRIGGER)
                                  for row in base["exceptions"] if row["deployable"] == EXCEPTION], **tables)


def _unnumbered(value: Any) -> Any:
    """value with every `lines` member emptied: the member must be there, its numbers are not compared."""
    if type(value) is dict:
        return {key: None if key == "lines" else _unnumbered(item) for key, item in value.items()}
    return [_unnumbered(item) for item in value] if type(value) is list else value


def _same(value: Any, expected: Any) -> bool:
    """Equal as canonical JSON but for the cited line numbers; JSON's true and 1.0 are not 1."""
    return canonical(_unnumbered(value)) == canonical(_unnumbered(expected))


def _row(register: dict[str, Any], table: str, name: str) -> dict[str, Any]:
    """The one row of a table with this id."""
    rows = [row for row in register[table] if row["id"] == name]
    require(len(rows) == 1, "one row: " + name)
    return rows[0]


def _other_lines(path: str, raw: bytes, ruled: bool) -> list[bytes]:
    """raw's lines less those at the file's ruled numbers; ruled is False for base bytes that hold no such line."""
    numbers = {number for number, _checksum in RULED_LINES[path]} if ruled else set()
    return [line for number, line in enumerate(raw.splitlines(keepends=True), 1) if number not in numbers]


def _evidence_facts(record: dict[str, Any], name: str) -> list[list[Any]]:
    """Language and status of every deployable of the release evidence with this name."""
    return [[entry["plannedLanguage"], entry["status"]] for row in record["rows"] for entry in row["deployables"]
            if entry["name"] == name]


def check_language_record(before: Any, after: Any) -> None:
    """E1 (CONTRACT_314 section 5c), five points in this order. 1: ADR 0012 is the ruled text. 2: ADR 0010 outside its
    seven marked tables is its base bytes, a newline and amendment 2, and the three tables that do not move keep their
    bytes. 3: the register holds each ruled value and the one ruled exception, and every other member is its base value
    but for `lines`. 4: the two plans and the status file change at the ruled lines only, and each is the ruled one. 5:
    the release evidence changes in its seven lines only, names the register's digest, and gives three services the
    language and status of the register's rows."""
    _bound(lambda: type(before) is dict and type(after) is dict and sorted(after) == sorted(PACKET_FILES)
           and set(before) == set(PACKET_FILES) - {ADR_PATH}
           and all(type(raw) is bytes for raw in list(before.values()) + list(after.values())),
           "MET-032 E1 the seven files of the language record")
    _bound(lambda: digest(after[ADR_PATH]) == ADR_SHA256, "MET-032 E1 ADR 0012 is the ruled text")
    old_adr, new_adr = before[PLACEMENT_ADR_PATH], after[PLACEMENT_ADR_PATH]
    _bound(lambda: _cut_tables(new_adr)[0].startswith(_cut_tables(old_adr)[0] + b"\n")
           and digest(_cut_tables(new_adr)[0][len(_cut_tables(old_adr)[0]) + 1:]) == AMENDMENT_SHA256,
           "MET-032 E1 ADR 0010 outside its seven marked tables is its base bytes, a newline and amendment 2")
    for name in KEPT_TABLES:
        _bound(lambda: _cut_tables(new_adr)[1][name] == _cut_tables(old_adr)[1][name],
               "MET-032 E1 a table of ADR 0010 that does not move keeps its base bytes: " + name)
    base, register = _parsed(before[REGISTER_PATH]), _parsed(after[REGISTER_PATH])
    _bound(lambda: type(base) is dict and type(register) is dict and list(register) == list(base),
           "MET-032 E1 the register is strict JSON with its base members")
    for (table, name), members in _ruled_members().items():
        for member, value in members.items():
            _bound(lambda: _same(_row(register, table, name)[member], value),
                   "MET-032 E1 the register holds the ruled value: %s %s" % (name, member))
    _bound(lambda: _same(register["exceptions"], _ruled_register(base)["exceptions"]),
           "MET-032 E1 the register keeps the one ruled exception")
    _bound(lambda: _same(register, _ruled_register(base)),
           "MET-032 E1 every other member of the register is its base value but for lines")
    for path, lines in RULED_LINES.items():
        _bound(lambda: _other_lines(path, after[path], True) == _other_lines(path, before[path], path in REPLACED),
               "MET-032 E1 only the ruled lines change: " + path)
        for number, checksum in lines:
            _bound(lambda: digest(after[path].splitlines(keepends=True)[number - 1]) == checksum,
                   "MET-032 E1 a ruled line is the ruled text: %s line %d" % (path, number))
    old_lines = before[EVIDENCE_PATH].splitlines(keepends=True)
    new_lines = after[EVIDENCE_PATH].splitlines(keepends=True)
    _bound(lambda: len(new_lines) == len(old_lines) and tuple(
        number for number, pair in enumerate(zip(old_lines, new_lines), 1) if pair[0] != pair[1]) == EVIDENCE_LINES,
           "MET-032 E1 the release evidence changes in its seven lines only")
    evidence = _parsed(after[EVIDENCE_PATH])
    _bound(lambda: evidence["basis"]["deployableRecord"]["sha256"] == digest(after[REGISTER_PATH]),
           "MET-032 E1 the release evidence names the register's digest")
    for name in EVIDENCE_SERVICES:
        _bound(lambda: _evidence_facts(evidence, name) == [[_row(register, "deployables", name)["plannedLanguage"],
                                                            _row(register, "deployables", name)["status"]]],
               "MET-032 E1 the release evidence has the register's language and status: " + name)


def validate_language_record() -> None:
    """E1 over the seven files, each bound by its digest in the authority; the base bytes are projected back through
    this layer's own hunks."""
    record = authority()
    changed, new = record["changedFiles"], record["newFiles"]
    after = {path: _bound_read(path, changed[path]["afterSha256"] if path in changed else new.get(path))
             for path in PACKET_FILES}
    check_language_record({path: _undo_this_layer(path, raw) for path, raw in after.items() if path in changed}, after)


def check_base_files(files: Any, changed: Any, new: Any) -> None:
    """E2: the files of slots 311's, 312's and 313's members (each head's PACKET_FILES at its merge or the base),
    less the files this step changes, equal their base bytes, and this step's authority names none of them."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(BASE_SHA256)
           and all(type(files[path]) is bytes and digest(files[path]) == BASE_SHA256[path] for path in BASE_SHA256),
           "MET-032 E2 the base files equal their base bytes")
    _bound(lambda: type(changed) is dict and type(new) is dict and not set(BASE_SHA256) & (set(changed) | set(new)),
           "MET-032 E2 this step changes no base file")


def validate_base_files() -> None:
    record = authority()
    check_base_files({path: _verified(path) for path in BASE_FILES}, record["changedFiles"], record["newFiles"])


def validate_met_032(packets: dict[str, Any]) -> None:
    """Every era file first; then V1 (the packet's files), E1 (the language record), E2 (the base files), E3 (the
    authored edits), V4 (the registry) and V6 (the hunk-class record); last, this layer's canonical hunks."""
    for path in ERA_SHA256:
        _verified(path)
    validate_packet_files()
    validate_language_record()
    validate_base_files()
    validate_errata()
    validate_registry()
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
            == record["validatorNormalizedSha256"], "hot path language validator drift")
    paths = sorted((ROOT / "task-packets").glob("*.yaml"))
    old = set(record["baselinePackets"])
    require(len(paths) == 383
            and {path.stem for path in paths} == old | {NEW_PACKET, successor.NEW_PACKET, *successor.PRODUCT_PACKETS, successor.successor.NEW_PACKET, successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS},
            "closed 383-packet catalog retaining the 347-packet checkpoint")
    packets = {}
    for path in paths:
        if path.stem in (successor.NEW_PACKET, successor.successor.NEW_PACKET, successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS):
            continue
        if path.stem in successor.PRODUCT_PACKETS:
            continue
        raw = regular_bytes("task-packets/" + path.name)
        expected = (record["packetSha256"] if path.stem == NEW_PACKET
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
            "closed source-only hot-path-language packet and inherited commands")
    require(len(packet["allowedPaths"]) == len(set(packet["allowedPaths"]))
            and set(packet["allowedPaths"]) == set(record["changedFiles"])
            | set(record["newFiles"]) | {AUTHORITY_PATH, VALIDATOR_PATH,
                                         "task-packets/" + NEW_PACKET + ".yaml"},
            "unreviewed or omitted hot-path-language packet path")
    for path, rule in record["changedFiles"].items():
        current = successor.historical_bytes(path, regular_bytes(path))
        require(digest(current) == rule["afterSha256"]
                and digest(historical_bytes(path, current)) == rule["beforeSha256"],
                "unreviewed current source: " + path)
    for path, expected in record["newFiles"].items():
        require(digest(successor.historical_bytes(path, regular_bytes(path))) == expected,
                "new source drift: " + path)
    validate_met_032(packets)


if __name__ == "__main__":
    validate()
    print("Hot path language valid: 383 current specifications at slot 314; 347-packet checkpoint and exact 346-packet predecessor; contract reviewed.")
