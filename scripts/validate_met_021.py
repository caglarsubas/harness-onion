#!/usr/bin/env python3
"""Validate MET-021 (the worker deadline's 1,800 s default, K = 0): V1 this packet's files by digest; E1 the worker deadline (the suite's default, its test's lines and the page's sentences, from their base and reviewed bytes); E2 the base files unchanged; E3 the authored edits at their named lines; V4 the registry rider; V6 the hunk-class record under v2.5."""
from __future__ import annotations

import ast
import base64
import binascii
import builtins
import copy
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
    import validate_met_022 as successor
except ImportError:
    from scripts.safe_yaml import safe_load
    from scripts import validate_met_022 as successor


ROOT = Path(__file__).resolve().parents[1]
AUTHORITY_PATH = "architecture/worker-deadline-authority.json"
AUTHORITY_SHA256 = "af705b63c6f6bbfb8a49425eefd19ff0b43a6237b466ad02e15d6150460f9f14"
VALIDATOR_PATH = "scripts/validate_met_021.py"
BASE_COMMIT = "b21ef289a079bc5a86b7fa30d24e0de832ea7760"
NEW_PACKET = "MET-021"
PREVIOUS_PACKET = "MET-020"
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
            require(key not in result, "duplicate worker-deadline authority member")
            result[key] = value
        return result

    def no_constant(_value: str) -> Any:
        raise ValueError("nonfinite worker-deadline authority number")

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
        require(digest(raw) == AUTHORITY_SHA256, "worker deadline history authority digest")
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
    }, "closed worker deadline history authority")
    require(value["schemaVersion"] == "harness.planeon.ai/worker-deadline-authority/v1"
            and value["authorityPacket"] == NEW_PACKET
            and value["acceptedBase"] == BASE_COMMIT
            and type(value["baselinePackets"]) is dict
            and len(value["baselinePackets"]) == 331
            and NEW_PACKET not in value["baselinePackets"]
            and type(value["changedFiles"]) is dict
            and type(value["newFiles"]) is dict
            and _sha(value["packetSha256"])
            and _sha(value["validatorNormalizedSha256"]),
            "accepted 331-packet base")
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
    # An exact 331-era byte string is already older than the successor layer.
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


# MET-021 (rulings: CONTRACT_303 section 2) moves, in a K = 0 step on VERIFY-HEADROOM-301's route A with S2,
# the default worker deadline of ci/parallel_suite.py from 900 s to 1,800 s, with its test's pins and deadline
# test and the page's two sentences; the bounds (900, 3600) and the override stay, and no guard byte changes:
# every era reader receives the base bytes through historical_bytes. Repository bytes are read only through
# reviewed_bytes; an era file is refused unless bound by digest on every read, a changed file by the
# authority's afterSha256. Each refusal is a pure check over the values read. Checked here: V1 the packet's
# three changed files by digest; E1 the worker deadline (the before bytes are the base's, each authored edit
# holds once on each side, the suite and the page move by those edits alone, the default read from the after
# bytes is 1,800 s and the bounds are unchanged); E2 the base files unchanged; E3 class-other hunks only at
# the named spans, read under v2.5; V4 the registry rider; V6 the hunk-class record under v2.5. Last, this
# layer's own inverse hunks are the canonical ones.
PACKET_FILES = (
    'ci/parallel_suite.py',
    'docs/alpha-2/PARALLEL_SUITE_PERF035.md',
    'tests/test_parallel_suite.py',
)
BASE_FILES = (
    'architecture/redteam-fixtures-v2/vectors.json',
    'architecture/release-evidence.json',
    'scripts/redteam_fixtures_v2.py',
    'scripts/release_evidence.py',
    'scripts/validate_packet_ownership.py',
    'scripts/validate_redteam_fixtures_v2.py',
    'scripts/validate_release_evidence.py',
    'task-packets/CTRL-CLOSURE-001.yaml',
    'task-packets/CTRL-CONSOLE-HONEST-001.yaml',
    'tests/test_ctrl_closure_named_checks.py',
    'tests/test_ctrl_closure_ownership.py',
    'tests/test_redteam_fixtures_v2.py',
    'tests/test_redteam_fixtures_v2_binding.py',
    'tests/test_release_evidence_repoint.py',
)
REGISTRY_BASE_SHA256 = "b0428f3efb9bd7a7b0903ea16cf1032e988f43b3abc35218526a18f845ded202"
BASE_SHA256 = MappingProxyType({
    "architecture/redteam-fixtures-v2/vectors.json": "c66a4669facb19f6b859addac9f10df9e3a681c2af8c341d3b718a5605922745",
    "architecture/release-evidence.json": "a54cfc8b05970fa8463071ba69e0dae016e07370c80d83d620d7d0f439c8bfe0",
    "scripts/redteam_fixtures_v2.py": "d882981078ff25bcd7ece332e72d2871f5ba29d69f07eb8332acc947cf8af85b",
    "scripts/release_evidence.py": "4a34fef2135eb07e954678ea3cb52f1fedb3ff4071e5554becbe7c6f79112a2e",
    "scripts/validate_packet_ownership.py": "5cfb47ea72267b2648a19bdde25350ae5aeee42533e28a57a9ea31c0894fb922",
    "scripts/validate_redteam_fixtures_v2.py": "8df20fc4907e1f36238bdc7603b580eb0ad83ee2f4d7ace409bfd9aa745831c2",
    "scripts/validate_release_evidence.py": "7b58681be287d164b17f277fef5558cccb57235cd2876006449f45810de841d6",
    "task-packets/CTRL-CLOSURE-001.yaml": "af5e87199e964d6063bec1dc97c121fb5b6fc32249debc3e2fd08b21981e2776",
    "task-packets/CTRL-CONSOLE-HONEST-001.yaml": "bfa8a4f61dad2b85d4219551d927de01233470db374bd86b0b0e7dd0521a47a0",
    "tests/test_ctrl_closure_named_checks.py": "f815a8027f129222d45068a36c12afa2f76e48b2c8ae0298fef89f8f946f552b",
    "tests/test_ctrl_closure_ownership.py": "05a19bdecc39aa40c33796893e5692c85259453d8a42629769b5db171fc6f2b1",
    "tests/test_redteam_fixtures_v2.py": "e38f6e6d2836e20a4adc2bcfaf771328ce4222f01657bf9ad251bb892f5e01c1",
    "tests/test_redteam_fixtures_v2_binding.py": "f069a9e0860d6c5fad8b54de02e95b87640f9b459542e4eb0426312acb836a26",
    "tests/test_release_evidence_repoint.py": "2247e355d09a83599235e51ccb68f0023cd4f23c05168ed34f958fe8a030d39d",
})
ERA_SHA256 = MappingProxyType({
    "architecture/redteam-fixtures-v2/vectors.json": "c66a4669facb19f6b859addac9f10df9e3a681c2af8c341d3b718a5605922745",
    "architecture/release-evidence.json": "a54cfc8b05970fa8463071ba69e0dae016e07370c80d83d620d7d0f439c8bfe0",
    "architecture/review-briefs/REVIEW_BRIEF_PACKET.md": "6dcff68d7e6b01823f1740063e94910edcc159a71a6ee803f1b66c62fd06e274",
    "architecture/review-record/briefs.json": "fb7428e1f607823ccf8a81c2b64a17cccd6ed5376ae77b42b4b1f33b4fd6a26e",
    "ci/chain_checkpoint.py": "8c8789073698f4e7441b6fda6e7fae8675ad9e8cdd3b30c1a4471809fdc874a0",
    "ci/parallel_suite.py": "7b36140c5eace41c41ea0a95741dc769fd75c17559cfe074beaab491e268c783",
    "docs/alpha-2/PARALLEL_SUITE_PERF035.md": "81888d501f94e8f6178aa8a320d3413c2344241fdd7df2d67266750ac2e35243",
    "scripts/redteam_fixtures_v2.py": "d882981078ff25bcd7ece332e72d2871f5ba29d69f07eb8332acc947cf8af85b",
    "scripts/release_evidence.py": "4a34fef2135eb07e954678ea3cb52f1fedb3ff4071e5554becbe7c6f79112a2e",
    "scripts/validate_packet_ownership.py": "5cfb47ea72267b2648a19bdde25350ae5aeee42533e28a57a9ea31c0894fb922",
    "scripts/validate_redteam_fixtures_v2.py": "8df20fc4907e1f36238bdc7603b580eb0ad83ee2f4d7ace409bfd9aa745831c2",
    "scripts/validate_release_evidence.py": "7b58681be287d164b17f277fef5558cccb57235cd2876006449f45810de841d6",
    "task-packets/CTRL-CLOSURE-001.yaml": "af5e87199e964d6063bec1dc97c121fb5b6fc32249debc3e2fd08b21981e2776",
    "task-packets/CTRL-CONSOLE-HONEST-001.yaml": "bfa8a4f61dad2b85d4219551d927de01233470db374bd86b0b0e7dd0521a47a0",
    "tests/test_ctrl_closure_named_checks.py": "f815a8027f129222d45068a36c12afa2f76e48b2c8ae0298fef89f8f946f552b",
    "tests/test_ctrl_closure_ownership.py": "05a19bdecc39aa40c33796893e5692c85259453d8a42629769b5db171fc6f2b1",
    "tests/test_parallel_suite.py": "97a379bdd8e9770b7e4936be370279d3ca69aa325f14493d30393d0ba22962ec",
    "tests/test_redteam_fixtures_v2.py": "e38f6e6d2836e20a4adc2bcfaf771328ce4222f01657bf9ad251bb892f5e01c1",
    "tests/test_redteam_fixtures_v2_binding.py": "f069a9e0860d6c5fad8b54de02e95b87640f9b459542e4eb0426312acb836a26",
    "tests/test_release_evidence_repoint.py": "2247e355d09a83599235e51ccb68f0023cd4f23c05168ed34f958fe8a030d39d",
})
ERRATA_LINES = MappingProxyType({
    "architecture/oracle-identity-met-008.json": ((5, 5), (28, 29), (50, 50)),
    "ci/parallel_suite.py": ((64, 64),),
    "docs/alpha-2/PARALLEL_SUITE_PERF035.md": ((24, 24), (55, 55)),
    "tests/test_ci_performance.py": ((169, 169),),
    "tests/test_credential_lifecycle.py": ((362, 362),),
    "tests/test_met_008_oracle.py": ((2145, 2145), (2149, 2150), (2156, 2164), (2178, 2178), (2238, 2240)),
    "tests/test_parallel_suite.py": ((1010, 1016), (1141, 1141), (1200, 1201), (1203, 1203), (1205, 1205), (1210, 1210), (1212, 1213)),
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
    require(expected is not None, "MET-021 reviewed bytes are bound: " + str(path))
    require(type(raw) is bytes and digest(raw) == expected, "unreviewed MET-021 source: " + path)
    return raw


def _verified(path: str) -> bytes:
    """reviewed_bytes, checked against its era digest on every read; a path outside the era is refused before it is
    read."""
    require(type(path) is str and path in ERA_SHA256, "MET-021 reviewed bytes are bound: " + str(path))
    return _era_bytes(path, reviewed_bytes(path))


def _bound_read(path: str, expected: Any) -> bytes:
    """reviewed_bytes of a file named by an era-verified record, checked against the digest that record gives it."""
    require(type(path) is str and _sha(expected), "MET-021 bound read: " + str(path))
    _path(path)
    raw = reviewed_bytes(path)
    require(type(raw) is bytes and digest(raw) == expected, "MET-021 bound file drift: " + path)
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
    generic packet brief with the sha256 of the brief's bytes; nothing else in it changes."""
    registry = _parsed(raw)
    _bound(lambda: type(registry) is dict and type(registry["briefs"]) is list and type(briefs) is dict
           and all(type(briefs[rider[2]]) is bytes for rider in RIDERS)
           and [entry for entry in registry["briefs"] if entry["series"].startswith(NEW_PACKET + "/")]
           == registry["briefs"][-len(RIDERS):]
           == [{"kind": rider[0], "series": rider[1], "path": rider[2], "sha256": digest(briefs[rider[2]]),
                "version": rider[3]} for rider in RIDERS]
           and digest(canonical(dict(registry, briefs=[entry for entry in registry["briefs"]
                                                      if not entry["series"].startswith(NEW_PACKET + "/")])))
           == REGISTRY_BASE_SHA256,
           "the registry differs from the base by exactly the MET-021 packet rider, pinning the generic packet "
           "brief")


def validate_registry() -> None:
    """V4 over briefs.json and the generic packet brief."""
    check_registry(_verified(REGISTRY_PATH), {PACKET_BRIEF: _verified(PACKET_BRIEF)})


def check_packet_files(files: Any) -> None:
    """V1: the packet's files are exactly these, and each one's bytes equal the sha256 pinned for it."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(PACKET_FILES) and len(files) == len(PACKET_FILES),
           "MET-021 V1 the packet files are exactly the three")
    for path in PACKET_FILES:
        _bound(lambda: type(files[path]) is bytes and digest(files[path]) == ERA_SHA256[path],
               "MET-021 V1 a packet file's bytes equal its pinned digest: " + path)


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
    every class equals v2.5's class at its position."""
    record = _parsed(raw)
    _bound(lambda: type(record) is dict and set(record) == HUNK_RECORD_MEMBERS and record["authorityPath"] == AUTHORITY_PATH
           and record["outcomeStatements"] == [],
           "MET-021 V6 the hunk-class record is closed and names this layer's authority")
    _bound(lambda: record["hunkClassVocabulary"] == list(HUNK_VOCABULARY)
           and record["hunkClassRuleSha256"] == HUNK_RULE_SHA256 == rule_sha,
           "MET-021 V6 the hunk-class record's vocabulary and rule digest are v2.5's")
    _bound(lambda: type(record["hunkClassContext"]) is dict and set(record["hunkClassContext"]) == set(HUNK_CONTEXT)
           and record["hunkClassContext"] == {"newPacket": NEW_PACKET, "prevValidator": HUNK_CONTEXT["prevValidator"],
                                              "prevTest": HUNK_CONTEXT["prevTest"], "steps": [1, 1], "countPairs": []},
           "MET-021 V6 the hunk-class record's context is this step's names")
    classes = record.get("classes") if type(record) is dict else None
    _bound(lambda: type(changed) is dict and type(classes) is dict and set(classes) == set(changed)
           and all(type(classes[p]) is list and all(type(c) is str for c in classes[p])
                   and len(classes[p]) == len(changed[p].get("reverseHunks", [])) for p in changed),
           "MET-021 V6 the hunk-class record lists one class per hunk for exactly the changed files")
    for path, entry in changed.items():
        seen = set()
        for position, (cls, hunk) in enumerate(zip(classes[path], entry.get("reverseHunks", []))):
            _bound(lambda: cls in HUNK_VOCABULARY and cls == classify(
                path, afters[path], hunk["at"], _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"]), context,
                seen=seen),
                   "MET-021 V6 a recorded class re-checks by position: %s hunk %d" % (path, position))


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


def check_errata(classes: Any, changed: Any, befores: Any) -> None:
    """E3: class-other (authored) hunks fall only on the named files; each carries one, and each such hunk lies inside one
    of its file's named base-line spans: placed in the before bytes by its offset plus the earlier hunks' shift, its
    before-text is there, and the base lines it spans are within the span; every other hunk is a mechanics form v2.5
    normalises."""
    _bound(lambda: type(classes) is dict and type(changed) is dict
           and all(cls in NORMALISED or (cls == "other" and path in ERRATA_LINES) for path in classes for cls in classes[path]),
           "MET-021 E3 class-other hunks fall only on the named files")
    for path, spans in ERRATA_LINES.items():
        _bound(lambda: "other" in classes[path] and type(befores[path]) is bytes,
               "MET-021 E3 the named file carries its authored hunk: " + path)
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
                       "MET-021 E3 an authored hunk lies at its named lines: %s hunk %d" % (path, position))


def validate_errata() -> None:
    """E3 over the hunk-class record (bound by its newFiles digest) and each named file's before bytes, projected back
    through this layer's own hunks from its afterSha256-bound bytes."""
    record = authority()
    side = _parsed(_bound_read(HUNK_RECORD_PATH, record["newFiles"].get(HUNK_RECORD_PATH)))
    befores = {path: _undo_this_layer(path, _bound_read(path, record["changedFiles"][path]["afterSha256"]))
               for path in ERRATA_LINES if path in record["changedFiles"]}
    check_errata(side.get("classes") if type(side) is dict else None, record["changedFiles"], befores)


SUITE_PATH = "ci/parallel_suite.py"
PAGE_PATH = "docs/alpha-2/PARALLEL_SUITE_PERF035.md"
DEADLINE_MOVE = (900, 1800)                       # the default, before and after (CONTRACT_303 3a)
DEADLINE_RANGE = (900, 3600)                      # the bounds, unchanged
DEADLINE_BASE_SHA256 = MappingProxyType({      # the three files at main
    "ci/parallel_suite.py": "33f6b82dbd5d4eefd1110e89da5e7dd2697028657d4539c157c30126b8ed44c8",
    "docs/alpha-2/PARALLEL_SUITE_PERF035.md": "f491de8aa5609e7e41a4df1ef610038bd090eea815fd48686a6fa98c22f8ceb2",
    "tests/test_parallel_suite.py": "71c299f5ba34294f810aba436a9478b2c25da8dbec84f546667ed495818e6c1e",
})
DEADLINE_EDITS = MappingProxyType({            # c1's authored edits, one context line each side
    "ci/parallel_suite.py": (
        ('WORKERS = 12\nDEADLINE_SECONDS = 900\nWEIGHTS_PATH = "ci/parallel_suite_weights.json"\n',
         'WORKERS = 12\nDEADLINE_SECONDS = 1800\nWEIGHTS_PATH = "ci/parallel_suite_weights.json"\n'),
    ),
    "docs/alpha-2/PARALLEL_SUITE_PERF035.md": (
        ("    (900 to 3,600 s) set the worker count and the worker deadline, read once in the parent at `pytest_configure`.\n    Unset, the defaults hold (12 workers, 900 s); any other value is refused, naming the variable. The verify's runner\n    scrubs both names (it keeps only its allow-listed environment names), so a verify always runs with the defaults.\n",
         "    (900 to 3,600 s) set the worker count and the worker deadline, read once in the parent at `pytest_configure`.\n    Unset, the defaults hold (12 workers, 1,800 s); any other value is refused, naming the variable. The verify's runner\n    scrubs both names (it keeps only its allow-listed environment names), so a verify always runs with the defaults.\n"),
        ("    - every record decoded;\n    - every worker exited 0, or 1 with a failed report of its own, within 900 s (MET-PERF-038; 600 s before).\n  - A failure names the problems (worker-supplied text as repr) and each worker's in-flight node, and adds a\n",
         "    - every record decoded;\n    - every worker exited 0, or 1 with a failed report of its own, within 1,800 s (MET-021; 900 s before).\n  - A failure names the problems (worker-supplied text as repr) and each worker's in-flight node, and adds a\n"),
    ),
    "tests/test_parallel_suite.py": (
        ("def test_deadline_fits_inside_the_verify_budget():\n    # argv 1-62 take about 2 minutes and the launcher's setup about 1, so a 900 s worker deadline fires before the\n    # trusted 1,500 s cap (bundle v8, 288-D-CAP), leaving the parent nodes their time; the unchanged local 750 s gate\n    # can still stop a local run before the deadline fires.\n    assert SUITE.DEADLINE_SECONDS == 900\n    # Q-289-T1 (b): the default deadline fits under the 1,500 s cap with the setup counted, in MET-PERF-038's terms:\n    # the launcher's setup 60 s, argv before the suite 120 s and the parent nodes 90 s (900 + 270 = 1,170).\n    assert SUITE.configured({})[1] + 60 + 120 + 90 <= 1500\n\n",
         "def test_deadline_fits_inside_the_verify_budget():\n    # argv 1-62 take about 2 minutes and the launcher's setup about 1, so a 1,800 s worker deadline fires before the\n    # trusted 3,000 s cap (bundle v11, VERIFY-HEADROOM-301), leaving the parent nodes their time; the unchanged\n    # local 750 s gate can still stop a local run before the deadline fires.\n    assert SUITE.DEADLINE_SECONDS == 1800\n    # Q-289-T1 (b): the default deadline fits under the 3,000 s cap with the setup counted, in MET-PERF-038's terms:\n    # the launcher's setup 60 s, argv before the suite 120 s and the parent nodes 90 s (1,800 + 270 = 2,070).\n    assert SUITE.configured({})[1] + 60 + 120 + 90 <= 3000\n\n"),
        ('    files = _pinned_files()\n    assert SUITE.configured(os.environ) == SUITE.configured({}) == (SUITE.WORKERS, SUITE.DEADLINE_SECONDS) == (12, 900)\n    assert SUITE._plan(files, SUITE.configured({})[0], profile.ROOT) == SUITE._plan(files, 12, profile.ROOT)\n',
         '    files = _pinned_files()\n    assert SUITE.configured(os.environ) == SUITE.configured({}) == (SUITE.WORKERS, SUITE.DEADLINE_SECONDS) == (12, 1800)\n    assert SUITE._plan(files, SUITE.configured({})[0], profile.ROOT) == SUITE._plan(files, 12, profile.ROOT)\n'),
        ('def test_the_run_loop_enforces_the_configured_deadline_and_names_it(monkeypatch, tmp_path):\n    workers, deadline = SUITE.configured({SUITE.DEADLINE_ENV: "1234"})\n    assert (workers, deadline) == (SUITE.WORKERS, 1234)\n    _open_the_gate(monkeypatch, workers, deadline)\n',
         'def test_the_run_loop_enforces_the_configured_deadline_and_names_it(monkeypatch, tmp_path):\n    workers, deadline = SUITE.configured({SUITE.DEADLINE_ENV: "2345"})\n    assert (workers, deadline) == (SUITE.WORKERS, 2345)\n    _open_the_gate(monkeypatch, workers, deadline)\n'),
        ('    _open_the_gate(monkeypatch, workers, deadline)\n    work, clock, reporter = tmp_path / "work", [0.0, 1000.0, 1235.0], _Reporter()\n    work.mkdir()\n',
         '    _open_the_gate(monkeypatch, workers, deadline)\n    work, clock, reporter = tmp_path / "work", [0.0, 2000.0, 2346.0], _Reporter()\n    work.mkdir()\n'),
        ('    work.mkdir()\n    # The patched clock passes the default 900 s first (no problem yet), then the configured 1,234 s.\n    monkeypatch.setattr(SUITE, "time", _NS(monotonic=lambda: clock.pop(0) if len(clock) > 1 else clock[0],\n',
         '    work.mkdir()\n    # The patched clock passes the default 1,800 s first (no problem yet), then the configured 2,345 s.\n    monkeypatch.setattr(SUITE, "time", _NS(monotonic=lambda: clock.pop(0) if len(clock) > 1 else clock[0],\n'),
        ('    monkeypatch.setattr(SUITE, "subprocess", _NS(Popen=lambda *args, **kwargs: _Worker(), STDOUT=_subprocess.STDOUT))\n    with pytest.raises(_Stop, match="parallel suite incomplete: deadline of 1234 s"):\n        SUITE.pytest_runtestloop(_loop_session(reporter))\n',
         '    monkeypatch.setattr(SUITE, "subprocess", _NS(Popen=lambda *args, **kwargs: _Worker(), STDOUT=_subprocess.STDOUT))\n    with pytest.raises(_Stop, match="parallel suite incomplete: deadline of 2345 s"):\n        SUITE.pytest_runtestloop(_loop_session(reporter))\n'),
        ('        SUITE.pytest_runtestloop(_loop_session(reporter))\n    assert "  deadline of 1234 s" in reporter.lines and not any("deadline of 900 s" in line for line in reporter.lines)\n    assert reporter.stats == [(SUITE.INCOMPLETE_STAT, ["deadline of 1234 s"])]\n',
         '        SUITE.pytest_runtestloop(_loop_session(reporter))\n    assert "  deadline of 2345 s" in reporter.lines and not any("deadline of 1800 s" in line for line in reporter.lines)\n    assert reporter.stats == [(SUITE.INCOMPLETE_STAT, ["deadline of 2345 s"])]\n'),
    ),
})
SLOT = 303
HUNK_RECORD_PATH = "architecture/chain-checkpoint/hunk-classes/303.json"
READER_NAME = "_met_021_chain_checkpoint"
HUNK_CONTEXT = MappingProxyType({"newPacket": NEW_PACKET, "prevValidator": "scripts/validate_met_020.py",
                                 "prevTest": "tests/test_met_020.py", "steps": (1, 1), "countPairs": ()})


def _edited(raw: Any, edits: Any) -> Any:
    """raw with each (old, new) edit applied once, in order; None when an edit's old bytes are not there once."""
    for old, new in edits:
        if raw.count(old.encode("utf-8")) != 1:
            return None
        raw = raw.replace(old.encode("utf-8"), new.encode("utf-8"))
    return raw


def _module_value(raw: Any, name: str) -> Any:
    """The literal value of the one assignment to name in raw's Python source; None when there is not exactly one."""
    try:
        tree = ast.parse(raw.decode("utf-8"))
    except SyntaxError:
        return None
    found = [node.value for node in ast.walk(tree) if isinstance(node, ast.Assign)
             and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
    return ast.literal_eval(found[0]) if len(found) == 1 else None


def check_worker_deadline(before: Any, after: Any) -> None:
    """E1 (VERIFY-HEADROOM-301, route A, S2; CONTRACT_303 r3 3a to 3c): the suite's default read from the after bytes
    is 1,800 s (900 s before) and its bounds are unchanged; the three files' before bytes are the base's; each
    authored edit holds once on each side; the suite and the page move by those edits alone."""
    _bound(lambda: type(before) is dict and type(after) is dict and sorted(before) == sorted(after)
           == sorted(PACKET_FILES) and all(type(before[path]) is bytes and type(after[path]) is bytes
                                           for path in PACKET_FILES),
           "MET-021 E1 the three files")
    _bound(lambda: (_module_value(before[SUITE_PATH], "DEADLINE_SECONDS"),
                    _module_value(after[SUITE_PATH], "DEADLINE_SECONDS")) == DEADLINE_MOVE,
           "MET-021 E1 the default worker deadline is 1,800 s (900 s before)")
    _bound(lambda: _module_value(before[SUITE_PATH], "DEADLINE_BOUNDS") == DEADLINE_RANGE
           and _module_value(after[SUITE_PATH], "DEADLINE_BOUNDS") == DEADLINE_RANGE,
           "MET-021 E1 the bounds are unchanged")
    _bound(lambda: all(digest(before[path]) == DEADLINE_BASE_SHA256[path] for path in PACKET_FILES),
           "MET-021 E1 the before bytes are the base's")
    for path in PACKET_FILES:
        _bound(lambda: all(before[path].count(old.encode("utf-8")) == 1 and after[path].count(new.encode("utf-8")) == 1
                           for old, new in DEADLINE_EDITS[path]),
               "MET-021 E1 each authored edit holds once on each side: " + path)
    for path in (SUITE_PATH, PAGE_PATH):
        _bound(lambda: _edited(before[path], DEADLINE_EDITS[path]) == after[path],
               "MET-021 E1 no other byte moves: " + path)


def validate_worker_deadline() -> None:
    """E1 over the three files' afterSha256-bound bytes and their base bytes, projected back through this layer's
    hunks."""
    record = authority()
    after = {path: _bound_read(path, record["changedFiles"][path]["afterSha256"]) for path in PACKET_FILES}
    check_worker_deadline({path: _undo_this_layer(path, raw) for path, raw in after.items()}, after)


def _era_read(path: Any) -> bytes:
    """The checker's injected reader: an era file's verified bytes; any other path is refused (a ValueError), so a
    packet reference outside the era does not resolve."""
    return _verified(path)


def check_base_files(files: Any, changed: Any, new: Any) -> None:
    """E2: the files of slots 300's, 301's and 302's members (each head's PACKET_FILES at its merge), less the files
    this step changes, equal their base bytes, and this step's authority names none of them."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(BASE_SHA256)
           and all(type(files[path]) is bytes and digest(files[path]) == BASE_SHA256[path] for path in BASE_SHA256),
           "MET-021 E2 the base files equal their base bytes")
    _bound(lambda: type(changed) is dict and type(new) is dict and not set(BASE_SHA256) & (set(changed) | set(new)),
           "MET-021 E2 this step changes no base file")


def validate_base_files() -> None:
    record = authority()
    check_base_files({path: _verified(path) for path in BASE_FILES}, record["changedFiles"], record["newFiles"])


def validate_met_021(packets: dict[str, Any]) -> None:
    """Every era file first; then V1 (the packet's files), E1 (the worker deadline: the suite's default, its test's
    lines and the page's sentences), E2 (the base files), E3 (the authored edits), V4 (the registry) and V6
    (the hunk-class record); last, this layer's canonical hunks."""
    for path in ERA_SHA256:
        _verified(path)
    validate_packet_files()
    validate_worker_deadline()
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
            == record["validatorNormalizedSha256"], "worker deadline validator drift")
    paths = sorted((ROOT / "task-packets").glob("*.yaml"))
    old = set(record["baselinePackets"])
    require(len(paths) == 383
            and {path.stem for path in paths} == old | {NEW_PACKET, successor.NEW_PACKET, successor.successor.NEW_PACKET, successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS},
            "closed 383-packet catalog retaining the 332-packet checkpoint")
    packets = {}
    for path in paths:
        if path.stem in (successor.NEW_PACKET, successor.successor.NEW_PACKET, successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS):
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
            "closed source-only worker-deadline packet and inherited commands")
    require(len(packet["allowedPaths"]) == len(set(packet["allowedPaths"]))
            and set(packet["allowedPaths"]) == set(record["changedFiles"])
            | set(record["newFiles"]) | {AUTHORITY_PATH, VALIDATOR_PATH,
                                         "task-packets/" + NEW_PACKET + ".yaml"},
            "unreviewed or omitted worker-deadline packet path")
    for path, rule in record["changedFiles"].items():
        current = successor.historical_bytes(path, regular_bytes(path))
        require(digest(current) == rule["afterSha256"]
                and digest(historical_bytes(path, current)) == rule["beforeSha256"],
                "unreviewed current source: " + path)
    for path, expected in record["newFiles"].items():
        require(digest(successor.historical_bytes(path, regular_bytes(path))) == expected,
                "new source drift: " + path)
    validate_met_021(packets)


if __name__ == "__main__":
    validate()
    print("Worker deadline valid: 383 current specifications at slot 303; 332-packet checkpoint and exact 331-packet predecessor; contract reviewed.")
