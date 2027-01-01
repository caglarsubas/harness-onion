#!/usr/bin/env python3
"""Validate MET-022 (RUN-CHANGE-RECORD-001, the run event CONFIGURATION_CHANGE, K = 0): V1 this packet's files by digest; E1 the run change record (the twelve files' base bytes, their changed line runs, the kept files and the reviewed bytes); E2 the base files unchanged; E3 the authored edits at their named lines; V4 the registry rider; V6 the hunk-class record under v2.5."""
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
    import validate_met_023 as successor
except ImportError:
    from scripts.safe_yaml import safe_load
    from scripts import validate_met_023 as successor


ROOT = Path(__file__).resolve().parents[1]
AUTHORITY_PATH = "architecture/run-change-record-authority.json"
AUTHORITY_SHA256 = "74aca3728b1d034706b7f0b1dda4f1b08fa2db7d617c28c767d7bda33ea01bb3"
VALIDATOR_PATH = "scripts/validate_met_022.py"
BASE_COMMIT = "40f88d55d321f23d65ab49e4696a98054c60642f"
NEW_PACKET = "MET-022"
PREVIOUS_PACKET = "MET-021"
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
            require(key not in result, "duplicate run-change-record authority member")
            result[key] = value
        return result

    def no_constant(_value: str) -> Any:
        raise ValueError("nonfinite run-change-record authority number")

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
        require(digest(raw) == AUTHORITY_SHA256, "run change record history authority digest")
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
    }, "closed run change record history authority")
    require(value["schemaVersion"] == "harness.planeon.ai/run-change-record-authority/v1"
            and value["authorityPacket"] == NEW_PACKET
            and value["acceptedBase"] == BASE_COMMIT
            and type(value["baselinePackets"]) is dict
            and len(value["baselinePackets"]) == 332
            and NEW_PACKET not in value["baselinePackets"]
            and type(value["changedFiles"]) is dict
            and type(value["newFiles"]) is dict
            and _sha(value["packetSha256"])
            and _sha(value["validatorNormalizedSha256"]),
            "accepted 332-packet base")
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
    # An exact 332-era byte string is already older than the successor layer.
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


# MET-022 (rulings: CONTRACT_304 section 2) adds, in a K = 0 step (RUN-CHANGE-RECORD-001), the run event
# CONFIGURATION_CHANGE with its six fields and rules to the run-event contract (its schema, model, vectors and
# README), one sentence to the run-manifest contract, an amendment record to each of the two status records
# and the earlier-version route to the two fixture validators, with their tests (the model C304-MODEL r1
# 793849e7, spec f13ea7c6, cited by name and digest only). The run-manifest model and the evolution surface
# stay, and no guard byte changes: every era reader receives the base bytes through historical_bytes.
# Repository bytes are read only through reviewed_bytes; an era file is refused unless bound by digest on every
# read, a changed file by the authority's afterSha256, a kept file by its base digest. Each refusal is a pure
# check over the values read. Checked here: V1 the packet's twelve changed files by digest; E1 the run change
# record (the before bytes are the base's, the kept files are their base bytes, each changed line run holds at
# its lines on each side, no other line moves and the after bytes are the reviewed ones); E2 the base files
# unchanged; E3 class-other hunks only at the named spans, read under v2.5; V4 the registry rider; V6 the
# hunk-class record under v2.5. Last, this layer's own inverse hunks are the canonical ones.
PACKET_FILES = (
    'architecture/run-events/README.md',
    'architecture/run-events/run-event-log.schema.json',
    'architecture/run-events/status.json',
    'architecture/run-events/vectors.json',
    'architecture/run-manifest/README.md',
    'architecture/run-manifest/status.json',
    'scripts/run_events.py',
    'scripts/validate_redteam_fixtures.py',
    'scripts/validate_replay_fixtures.py',
    'tests/test_redteam_fixtures.py',
    'tests/test_replay_fixtures.py',
    'tests/test_run_events.py',
)
BASE_FILES = (
    'architecture/release-evidence.json',
    'ci/parallel_suite.py',
    'docs/alpha-2/PARALLEL_SUITE_PERF035.md',
    'scripts/release_evidence.py',
    'scripts/validate_packet_ownership.py',
    'scripts/validate_redteam_fixtures_v2.py',
    'scripts/validate_release_evidence.py',
    'task-packets/CTRL-CONSOLE-HONEST-001.yaml',
    'tests/test_ctrl_closure_named_checks.py',
    'tests/test_redteam_fixtures_v2_binding.py',
    'tests/test_release_evidence_repoint.py',
)
REGISTRY_BASE_SHA256 = "10ee6242d28147738e478f988f0e228198d0c40e31d8ba0c4cc4e22e457db7ac"
BASE_SHA256 = MappingProxyType({
    "architecture/release-evidence.json": "a54cfc8b05970fa8463071ba69e0dae016e07370c80d83d620d7d0f439c8bfe0",
    "ci/parallel_suite.py": "7b36140c5eace41c41ea0a95741dc769fd75c17559cfe074beaab491e268c783",
    "docs/alpha-2/PARALLEL_SUITE_PERF035.md": "81888d501f94e8f6178aa8a320d3413c2344241fdd7df2d67266750ac2e35243",
    "scripts/release_evidence.py": "4a34fef2135eb07e954678ea3cb52f1fedb3ff4071e5554becbe7c6f79112a2e",
    "scripts/validate_packet_ownership.py": "5cfb47ea72267b2648a19bdde25350ae5aeee42533e28a57a9ea31c0894fb922",
    "scripts/validate_redteam_fixtures_v2.py": "8df20fc4907e1f36238bdc7603b580eb0ad83ee2f4d7ace409bfd9aa745831c2",
    "scripts/validate_release_evidence.py": "7b58681be287d164b17f277fef5558cccb57235cd2876006449f45810de841d6",
    "task-packets/CTRL-CONSOLE-HONEST-001.yaml": "bfa8a4f61dad2b85d4219551d927de01233470db374bd86b0b0e7dd0521a47a0",
    "tests/test_ctrl_closure_named_checks.py": "f815a8027f129222d45068a36c12afa2f76e48b2c8ae0298fef89f8f946f552b",
    "tests/test_redteam_fixtures_v2_binding.py": "f069a9e0860d6c5fad8b54de02e95b87640f9b459542e4eb0426312acb836a26",
    "tests/test_release_evidence_repoint.py": "2247e355d09a83599235e51ccb68f0023cd4f23c05168ed34f958fe8a030d39d",
})
ERA_SHA256 = MappingProxyType({
    "architecture/release-evidence.json": "a54cfc8b05970fa8463071ba69e0dae016e07370c80d83d620d7d0f439c8bfe0",
    "architecture/review-briefs/REVIEW_BRIEF_PACKET.md": "6dcff68d7e6b01823f1740063e94910edcc159a71a6ee803f1b66c62fd06e274",
    "architecture/review-record/briefs.json": "39d7a6efa2d876d8a4fa8f396ead62084b78fbe785c7ed698fcf43be4b74471a",
    "architecture/run-events/README.md": "b1c918274f72b4591b6c0c3da09c9d9c2693290ce12f9a4b9aa45cbeec588fbb",
    "architecture/run-events/run-event-log.schema.json": "1fad9a6fc389159bf9a53231cc5db821621c0e673faaab4e6d127d3f15fbb9a4",
    "architecture/run-events/status.json": "dcd4e008da49a4ad4b0d1f17ff5b081267557e049a79779f0e446572b9a72504",
    "architecture/run-events/vectors.json": "5cb856e5883f4d03a3fdc40f20d7b6729fa24af58eeadf78dbccfd3b0e816186",
    "architecture/run-manifest/README.md": "0e199e5f923a3b8c3a98578b54478709402bfd609816c7722f03bc3b4c6eb427",
    "architecture/run-manifest/status.json": "a5ebeef5f07e5e49862bd5e778546051373977ca06db1fd31c011cc38973fa6a",
    "ci/chain_checkpoint.py": "8c8789073698f4e7441b6fda6e7fae8675ad9e8cdd3b30c1a4471809fdc874a0",
    "ci/parallel_suite.py": "7b36140c5eace41c41ea0a95741dc769fd75c17559cfe074beaab491e268c783",
    "docs/alpha-2/PARALLEL_SUITE_PERF035.md": "81888d501f94e8f6178aa8a320d3413c2344241fdd7df2d67266750ac2e35243",
    "scripts/release_evidence.py": "4a34fef2135eb07e954678ea3cb52f1fedb3ff4071e5554becbe7c6f79112a2e",
    "scripts/run_events.py": "c8c0261a6a3a3ceb819224e4eee2949a3193dcca898516f5dbb82f2b7d84190f",
    "scripts/validate_packet_ownership.py": "5cfb47ea72267b2648a19bdde25350ae5aeee42533e28a57a9ea31c0894fb922",
    "scripts/validate_redteam_fixtures.py": "af6d082782527b08a622ed83a60bb1f18e5c6b50efb44cb7bef0713043598b32",
    "scripts/validate_redteam_fixtures_v2.py": "8df20fc4907e1f36238bdc7603b580eb0ad83ee2f4d7ace409bfd9aa745831c2",
    "scripts/validate_release_evidence.py": "7b58681be287d164b17f277fef5558cccb57235cd2876006449f45810de841d6",
    "scripts/validate_replay_fixtures.py": "a284bdf1a922d61199fc55e80638ca69624460c0d6097baf685ed8f4b37f6719",
    "task-packets/CTRL-CONSOLE-HONEST-001.yaml": "bfa8a4f61dad2b85d4219551d927de01233470db374bd86b0b0e7dd0521a47a0",
    "tests/test_ctrl_closure_named_checks.py": "f815a8027f129222d45068a36c12afa2f76e48b2c8ae0298fef89f8f946f552b",
    "tests/test_redteam_fixtures.py": "7ad9298334f3e9df0306ccb839c815cb3c74d7053bb71eaa124df2725a782d8f",
    "tests/test_redteam_fixtures_v2_binding.py": "f069a9e0860d6c5fad8b54de02e95b87640f9b459542e4eb0426312acb836a26",
    "tests/test_release_evidence_repoint.py": "2247e355d09a83599235e51ccb68f0023cd4f23c05168ed34f958fe8a030d39d",
    "tests/test_replay_fixtures.py": "18d26834072012f2e6e9588538f038eea3393b5cb8108a3fb5c24a18ba77c7c2",
    "tests/test_run_events.py": "3205a363a25312015a30b37003d04f62ae1847d587d054273bf005d16949f83d",
})
ERRATA_LINES = MappingProxyType({
    "architecture/run-events/README.md": ((10, 13), (27, 28), (50, 50), (59, 59), (66, 66), (71, 73), (185, 185), (234, 234)),
    "architecture/run-events/run-event-log.schema.json": ((145, 145), (883, 883)),
    "architecture/run-events/status.json": ((26, 26),),
    "architecture/run-events/vectors.json": ((17, 17), (213, 213), (40374, 40374)),
    "architecture/run-manifest/README.md": ((58, 58),),
    "architecture/run-manifest/status.json": ((28, 28),),
    "scripts/run_events.py": ((23, 23), (38, 38), (46, 46), (227, 228), (262, 262), (271, 271), (273, 273), (277, 277), (287, 287), (314, 314), (319, 319), (349, 349), (376, 376), (388, 388), (409, 409), (428, 428), (449, 450), (454, 454), (456, 456), (467, 467), (474, 474), (489, 489), (492, 492), (494, 494), (498, 498), (500, 501), (992, 993), (995, 995), (1006, 1006), (1008, 1008)),
    "scripts/validate_redteam_fixtures.py": ((12, 12), (87, 87), (198, 200), (204, 204), (214, 214)),
    "scripts/validate_replay_fixtures.py": ((11, 12), (79, 79), (201, 201), (204, 204)),
    "tests/test_ci_performance.py": ((169, 169),),
    "tests/test_credential_lifecycle.py": ((362, 362),),
    "tests/test_redteam_fixtures.py": ((159, 159),),
    "tests/test_replay_fixtures.py": ((260, 260),),
    "tests/test_run_events.py": ((1078, 1078),),
    "tests/test_run_manifest.py": ((845, 845),),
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
    require(expected is not None, "MET-022 reviewed bytes are bound: " + str(path))
    require(type(raw) is bytes and digest(raw) == expected, "unreviewed MET-022 source: " + path)
    return raw


def _verified(path: str) -> bytes:
    """reviewed_bytes, checked against its era digest on every read; a path outside the era is refused before it is
    read."""
    require(type(path) is str and path in ERA_SHA256, "MET-022 reviewed bytes are bound: " + str(path))
    return _era_bytes(path, reviewed_bytes(path))


def _bound_read(path: str, expected: Any) -> bytes:
    """reviewed_bytes of a file named by an era-verified record, checked against the digest that record gives it."""
    require(type(path) is str and _sha(expected), "MET-022 bound read: " + str(path))
    _path(path)
    raw = reviewed_bytes(path)
    require(type(raw) is bytes and digest(raw) == expected, "MET-022 bound file drift: " + path)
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
           "the registry differs from the base by exactly the MET-022 packet rider, pinning the generic packet "
           "brief")


def validate_registry() -> None:
    """V4 over briefs.json and the generic packet brief."""
    check_registry(_verified(REGISTRY_PATH), {PACKET_BRIEF: _verified(PACKET_BRIEF)})


def check_packet_files(files: Any) -> None:
    """V1: the packet's files are exactly these, and each one's bytes equal the sha256 pinned for it."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(PACKET_FILES) and len(files) == len(PACKET_FILES),
           "MET-022 V1 the packet files are exactly the twelve")
    for path in PACKET_FILES:
        _bound(lambda: type(files[path]) is bytes and digest(files[path]) == ERA_SHA256[path],
               "MET-022 V1 a packet file's bytes equal its pinned digest: " + path)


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
           "MET-022 V6 the hunk-class record is closed and names this layer's authority")
    _bound(lambda: record["hunkClassVocabulary"] == list(HUNK_VOCABULARY)
           and record["hunkClassRuleSha256"] == HUNK_RULE_SHA256 == rule_sha,
           "MET-022 V6 the hunk-class record's vocabulary and rule digest are v2.5's")
    _bound(lambda: type(record["hunkClassContext"]) is dict and set(record["hunkClassContext"]) == set(HUNK_CONTEXT)
           and record["hunkClassContext"] == {"newPacket": NEW_PACKET, "prevValidator": HUNK_CONTEXT["prevValidator"],
                                              "prevTest": HUNK_CONTEXT["prevTest"], "steps": [1, 1], "countPairs": []},
           "MET-022 V6 the hunk-class record's context is this step's names")
    classes = record.get("classes") if type(record) is dict else None
    _bound(lambda: type(changed) is dict and type(classes) is dict and set(classes) == set(changed)
           and all(type(classes[p]) is list and all(type(c) is str for c in classes[p])
                   and len(classes[p]) == len(changed[p].get("reverseHunks", [])) for p in changed),
           "MET-022 V6 the hunk-class record lists one class per hunk for exactly the changed files")
    for path, entry in changed.items():
        seen = set()
        for position, (cls, hunk) in enumerate(zip(classes[path], entry.get("reverseHunks", []))):
            _bound(lambda: cls in HUNK_VOCABULARY and cls == classify(
                path, afters[path], hunk["at"], _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"]), context,
                seen=seen),
                   "MET-022 V6 a recorded class re-checks by position: %s hunk %d" % (path, position))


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
           "MET-022 E3 class-other hunks fall only on the named files")
    for path, spans in ERRATA_LINES.items():
        _bound(lambda: "other" in classes[path] and type(befores[path]) is bytes,
               "MET-022 E3 the named file carries its authored hunk: " + path)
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
                       "MET-022 E3 an authored hunk lies at its named lines: %s hunk %d" % (path, position))


def validate_errata() -> None:
    """E3 over the hunk-class record (bound by its newFiles digest) and each named file's before bytes, projected back
    through this layer's own hunks from its afterSha256-bound bytes."""
    record = authority()
    side = _parsed(_bound_read(HUNK_RECORD_PATH, record["newFiles"].get(HUNK_RECORD_PATH)))
    befores = {path: _undo_this_layer(path, _bound_read(path, record["changedFiles"][path]["afterSha256"]))
               for path in ERRATA_LINES if path in record["changedFiles"]}
    check_errata(side.get("classes") if type(side) is dict else None, record["changedFiles"], befores)


RUN_CHANGE_BASE_SHA256 = MappingProxyType({     # the twelve files at main
    "architecture/run-events/README.md": "b970b144f9770cb94946ea6baf72bfb3eb9f630384debc41e5a98437df471ddb",
    "architecture/run-events/run-event-log.schema.json": "9d0f184ff1240775ba579ebf1b76c2662e5f96f941f223b2eb3159a7abc71024",
    "architecture/run-events/status.json": "c5a6c69cd18dd064fbab6cd4016ec8a2cd55421ee62c5a674a3d349cb7e63664",
    "architecture/run-events/vectors.json": "28061288e5c6cce5d8c10c080ecad3517873d5ab818f6bb285e7d1e775adf9a2",
    "architecture/run-manifest/README.md": "279d374e5ddd1b6305611f3565a7af14046b305e59cf9634a88bd358818ce826",
    "architecture/run-manifest/status.json": "eb3ddd45e43ab6b2dc8c1272e338c49cf15bbe91794e22ddb47026ac1b28b5b7",
    "scripts/run_events.py": "3a6a138071dfafe52a471c5bc2d86cea6730e7008e843025393b8301656c49ef",
    "scripts/validate_redteam_fixtures.py": "fdeda77d86774c2fd1dc89343e215c099b38bca25c3f203a42c5f380f139d7ee",
    "scripts/validate_replay_fixtures.py": "04682b10ae3a7533d18f8c0a0104ceb688aee49b29d2281615c0b98bad8d30ce",
    "tests/test_redteam_fixtures.py": "fd53c6a5175ec3c4225b19e894b82b85c9d414a8b9d853167e2f8ca750e5a093",
    "tests/test_replay_fixtures.py": "f5cfaef54ad9bf445b7e598bbc710a28ad6f986174aea16ee56d4b512f83d33b",
    "tests/test_run_events.py": "ea093eb6b695f6b64407d86f357bc75e0da6adeae35b4b46f39314583f4ae7c5",
})
RUN_CHANGE_RUNS = MappingProxyType({     # c1's changed line runs, 0-based and end-exclusive: (before first,
                                         # before end, after first, after end, the before lines' and the
                                         # after lines' sha256)
    "architecture/run-events/README.md": (
        (9, 13, 9, 13,
         "8ec03d3c3c7bac7e3d3ab2852b0e2899a4fbdfad99721b49eb920fd52350cdd1",
         "4588e02f51604a697f35844bbae1ba7e8fd2235358a38dddb6b430cbcd49dafa"),
        (26, 28, 26, 28,
         "685d713a75d17b8c61c465331dc485b0bd34e33c68b4f2d7beb32bf8c9aa742b",
         "1450f623240485c50cf932a07990440abf40ccaf524c23381e28fed8fb3f11ad"),
        (49, 50, 49, 50,
         "092c724466d0f3ad7af9ff6ffd2989a41974bc12e10f32e4c2d8ae4fe00314bd",
         "d09a760bf85e2f7166be4f647bcb20e6e531a6c82c6107efe96ae18549655e5f"),
        (58, 59, 58, 81,
         "a8fa632e7479c5d13a29fd6057bc635eb5e9a2e1aebc54c61c2cc0debeb7f5d2",
         "c9cad81c871b68a718f9b8e3c91b322d29478c97f89c3f9b504f72357dcf14b9"),
        (65, 66, 87, 89,
         "838becec99bd89476e634a94ab40004bb9c1a205082d214b601124573fa85b08",
         "17b9646a204cb3ec6e93801697c10c9cd1620049b0bbb73c373c057249c33e9f"),
        (70, 73, 93, 106,
         "92ad33b84d3966740ee6853dc78a476664a8059f4b5dfbe2e8d1965c1a2cd846",
         "6d7417839bb74982d7055129da4b81ecbe12e8458adaae0b89c91308a0ce88d6"),
        (184, 185, 217, 220,
         "1330d7ffd6986f36139a69b379895c280b90fe6c1c70143a388a658debddb41d",
         "5c06d5847d098a7d2833b511f7bc407d2398e90f8ec09be79858308fbb8b9a6d"),
        (233, 233, 268, 271,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "8136ee3eda6b2a36d59f6025d8e76797c3d7020b47b0cd22dcd6b28e8ff17143"),
    ),
    "architecture/run-events/run-event-log.schema.json": (
        (144, 145, 144, 146,
         "4e4e5b91648a56fec905c476c535c672ab1f68c7d51e0201bb080f00929bf3b3",
         "a78b7df527b24b41d3facf22052fbbd18b4ec25dd5cbd4c36e814eb9b1358ed9"),
        (882, 882, 883, 981,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "b73062650955840eb41c23298dc0db34e0acf3924b3d5bb82e95a7979e7a4a27"),
    ),
    "architecture/run-events/status.json": (
        (25, 25, 25, 33,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "696a0bc5908bf3543e3faeef7f3c28c763bc19ed2ed5c4961ebb200d56860d1e"),
    ),
    "architecture/run-events/vectors.json": (
        (16, 16, 16, 21,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "4081d50f8ded28192822aa7ca9d454476ccd8ba69fe1b23c9960a549847595ff"),
        (212, 213, 217, 219,
         "74484c742c86cf09f5b661f1f3a1624e5bc0b16f67c0fc98a8a5d83b3fe0971f",
         "5caa12d561fe1fcaf91b0ebb695d6357273602710f718298e007d1d1bb4c271d"),
        (40373, 40373, 40379, 42303,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "19f068147f991667c3fe746ae4d8a4c3b8db62c3930b57deef812ba871ff7e54"),
    ),
    "architecture/run-manifest/README.md": (
        (57, 57, 57, 61,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "e0e6ab5c13acc7f13870c3cf018912734d9f94e8fbdcc00aa3a3ed33c03eaf3c"),
    ),
    "architecture/run-manifest/status.json": (
        (27, 27, 27, 35,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "dc3e40062f964cd8a55d8f94633e8661930025d5be121184bbe677e3346dde9e"),
    ),
    "scripts/run_events.py": (
        (22, 22, 22, 28,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "17a058d7942469a8e2230bcea53524dccbda23ec62a965da07ba200fa27f2c70"),
        (37, 38, 43, 44,
         "adc75a7e8cf7db64409e95e7fea1ed34e11f13dac84c58920721559caaec32ca",
         "37c4307c52cf338d5b6742e37ed40609901c05528dcaebad863b51a4029a09c3"),
        (45, 46, 51, 53,
         "260cb0c1c2792fa2f8153e2490332966228f10c88be65a87b17d533f5d5aba29",
         "f598bbe68096a084121f98570331601772aca3a2d37c73ff845739972bbc2ada"),
        (226, 226, 233, 238,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "4f82b32e3f3297e7d05dbf9d4ed98e94aea9e21ed248915bed2b5e7b86028b6f"),
        (227, 227, 239, 245,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "9e639029334d2c23374db1883cf0f6a468ea8a9d75d2f5c6a2002545aee52d6e"),
        (261, 262, 279, 280,
         "68dae26364e95b0fe522beeacca79f27383682e55e8039b535b31502637168bf",
         "e6bbd8cad69af92825093ebe05356e61218bfac06766f455538afaf8c29cf81a"),
        (270, 270, 288, 290,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "4fd8829377ae99c519e9a22853268e60c58a80e7ce504ffd5aeed8bb184a595b"),
        (272, 273, 292, 293,
         "3518eab7eba2684172452fa450afd408b4ff6dc4e0d3d6b24929dad7bf365450",
         "06380b13a0aad3b92005df0b4e93fc5783e3cd9081c617700879998d36eb0fa7"),
        (276, 277, 296, 297,
         "7df69ef61ebed2d447e77762b8cbb03ad3b2696eb94194ab2ef1a2bd4b0e16fd",
         "3a0be066a577f0f28def30efebcccaeb32dd77cde514bb559c5ea7291726b8ac"),
        (286, 287, 306, 307,
         "1b52371fb5e893fa9f84656d55bc9e88d009bdce3ad1f19bb5ce31f80f85ad85",
         "5d82d5535c6b18840f9aff43996d7cff3bc3b5fbc9a6e2c4c00ffc78d10effd4"),
        (313, 314, 333, 334,
         "b0f48d38f08ad5f16654e46a426fa66bb6e9562f296ba4c688928442a10f4f6c",
         "9b91562fe4cb292849994368f40cf1cba48b7f07557bf62946046f88a7d50f97"),
        (318, 319, 338, 339,
         "33284b8f87c3172eb63b60e86bb6aba23e0f0a98041c31bb9607923ca1798d40",
         "02455e66019e662fbae2c2e26f90d02213d73d65810c24034c243a7e003f96d1"),
        (348, 348, 368, 370,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "ec4755d4b3ef4ad6240e86464920a3322a56b9a4e0aa20777c964ba7c55d6907"),
        (375, 376, 397, 398,
         "c342cd77c0f39513535441ff44dcdf04c99faad15fb1833f8557fd8cf8348db6",
         "d393d6be0082163ac29cd7368efaf050c0e28755816fd69dd16d47fed3154040"),
        (387, 388, 409, 410,
         "a464405c2b8e964fd4b0f67df4e722b6ac656568ce18635831fabad8c1d6a2e1",
         "5f79966ac31988bbf0d760426783c3164df7afd437466a7ce198561a08936cf5"),
        (408, 409, 430, 431,
         "06a4bfe57451812ea3ddd5535136f14d5c014b20b48cdefc11566114cc76dea3",
         "5dee9c7f45610c787609b9e5776424734bffb49034cbb0abf04fd4a94326dcf2"),
        (427, 428, 449, 450,
         "c961f1ea8f9d486fe4264e937699ceb2d7adff3afeb4b36e8ee464e694240648",
         "b296f242021b98191144f725c75ecb2e3235aa226a461c2cf94411effd5dd2ce"),
        (448, 450, 470, 473,
         "30dd668ef8fd09cd27214dce4cba604f2e6db6a88837ce625d16d6b14d2b06c0",
         "5c6cb613c43fe801b32f914647a6dd0b059981d2bf14277d808d60ae90c54124"),
        (453, 453, 476, 480,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "0dc89dcb2683f044104453804462379e311cfca43b2b46bf9970aa406f1e91c7"),
        (455, 456, 482, 483,
         "16312a3d5084b49203bf3f1d68ebc367f9a8aea67d5a8967c9fc2ecc8a11e9dd",
         "dc7f9d76e9ca4bf9af388cf379b62676e1f13e7ff54637694749d44aafc5adc1"),
        (466, 466, 493, 604,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "09e73f3afb9c97d6430d4afa54cec1320ad2e4b792e758adfbf7c8c6e4e3d318"),
        (473, 474, 611, 612,
         "7d19a37942900be2586149de17a65d7747285613e0a6ebac5770e89263bb6404",
         "4aa1d51171b9f33565c2ba7e23852f52f4d7cc66b7463110b33c8f316cdf15da"),
        (488, 489, 626, 629,
         "9caecb899c1d08e114501f2f9a0b6979b80ca220aec553f750afb802363844c4",
         "ccb3d11a037b8e93b15d0f2a3e88db2da676a3dcff216afb5a88afb407617561"),
        (491, 492, 631, 632,
         "770c12778e77d314f940f8542b04274318bb29b5f173f119490be273f6000d3b",
         "df127abbf1631f33a3b2944cdbae01cbfbb74eaf16c2fd0cbc035dd15962ca29"),
        (493, 494, 633, 635,
         "fd017e6350a67b0f067f21343b02129af262d90472ad390afc38dfdf49d412f4",
         "df551b78769f24168ebf357d88058c1f2ac57feef3a2632ba7b092604c39b71a"),
        (497, 498, 638, 639,
         "672d70c46dde167faaf759561b949d09e98d54347bfa07dfcf987bf6438fa363",
         "77a2021cf8ca342199c4363837af1fda4d392ca4b6b2e1b2e2f6ed00c8ecf175"),
        (499, 501, 640, 646,
         "eca9ea389c655b5152c596c920664496be75479b23a6ab4bc6684d63a8481a24",
         "8949dda81d530a240039dec9837f916ebf4b27e227a5511b35d1b38a37b31d4f"),
        (991, 993, 1136, 1137,
         "01695501df27348cf26cef86795ae1044972a9f00bb7edb33922202cd851580b",
         "67dda8355e3e592335b7ae716f4b5bfea34d8ae5be373597a8b8c6a615a1d6c0"),
        (994, 994, 1138, 1151,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "7602cb4ee6ff1a33f20cf6fe323762f8b3365db46607eda398742da767196dab"),
        (1005, 1005, 1162, 1167,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "4c99528ac8124f55dd5802a631ab014b353fc641905e7127afb515d9f391b5cf"),
        (1007, 1008, 1169, 1171,
         "87ce56824f6b2118a043e6d5bc1b4cb21b6a34749045b243a3fd11b87b5f6e45",
         "920be9ee16b9dfb4c06c4accbb1051c79b6dabefa7938dc616224155d4a30c3a"),
    ),
    "scripts/validate_redteam_fixtures.py": (
        (11, 12, 11, 13,
         "44d6e141e8f69fd1cf28927a60de68f7c3b2cf9811fd7a55a3cfcb381aac3fec",
         "ce2551201e00ae6c891999d517c1490ef75d7a48e7379d7de11c52691f032324"),
        (86, 86, 87, 98,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "8c5d3ab8c46e50115645cde66ded9b1abd0d1d03935c0d557cc761194eff4ae2"),
        (197, 197, 209, 210,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "1651b16118cebbea622708e93b78bb2c181e3348630a4ada516814825ca37007"),
        (198, 200, 211, 213,
         "223662f9139e3bd165273b9ede9b7e9aeea1540954855c17d73cee259ce83466",
         "8fcb488927830391c797d8c0f20749e00bb468d90ddd1d457b28a89d0e01b702"),
        (203, 204, 216, 217,
         "ce9c48dfb3741cee4ddc9908b0589c668803254fa9bbdc472c4c222d0ab402f1",
         "d467e4f146051f16e0540711a43361217cf0d042ee6b20992aa58904bf753c74"),
        (213, 214, 226, 227,
         "a411eb568ce62692f24d516710f510c96643863bc108b7207db399373a251d27",
         "9780d1ab717147aff2e36ae73533219f6d5c6634ae876c2475b66594ac1bc3ab"),
    ),
    "scripts/validate_replay_fixtures.py": (
        (10, 12, 10, 12,
         "ec03bde77562e35b6df5a75c9f069f162173ef9098eb4c9f8d6734a8f0ca03b6",
         "a0da6982a3c657e4804618659df61a6a9c99b4d2c0749550600e53bda36c6e42"),
        (78, 78, 78, 89,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "8c5d3ab8c46e50115645cde66ded9b1abd0d1d03935c0d557cc761194eff4ae2"),
        (200, 201, 211, 212,
         "6638cf30cc7203fdc1ce551d9cea81b1974a7e247169870fdf28a929503bc77d",
         "2cfb16b981a273e051af8cbc7edf4299815d2f1d93aab3f1b997685a5228d390"),
        (203, 204, 214, 216,
         "7caea0007118ebf5a15c369072d6615ce8d4d464ae30ecfb482fbba81adf09b8",
         "c16f765eea0c04c4840ed63553d21e2e320743b9c3414dcfb97ea27a18cb8d59"),
    ),
    "tests/test_redteam_fixtures.py": (
        (158, 158, 158, 173,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "5060b8b05873d42099e6e25aef410b6db711a90f8e31748bcd33b8fef90a0c9a"),
    ),
    "tests/test_replay_fixtures.py": (
        (259, 259, 259, 273,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "e5a1c06bd84bd7e67e52b6c0982f829a02535bc396d7c7be368051bb9e4bea85"),
    ),
    "tests/test_run_events.py": (
        (1077, 1077, 1078, 1263,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "5f27e43b19ef67ee2fb84c42990045e1d643eb35bd186196b29a7575e824d8cc"),
    ),
})
RUN_CHANGE_TOUCHED = (     # a c2 step's lines too (the count cascade): no other byte rides E3 and V6
    'tests/test_run_events.py',
)
KEPT_SHA256 = MappingProxyType({     # the run-manifest model and the evolution surface at main, unchanged
    "architecture/run-manifest/run-manifest.schema.json": "ec62c1322179c44df40220a21806e1a0d17d25cc437a9a7e252cd4b1cf9d9636",
    "scripts/run_manifest.py": "f2861b4c23ad51fc5b8cdd9910124b23d2c114bd61786e58d93b20f42f3f423e",
    "architecture/evolution-surface/README.md": "2dc30a7d2a7c3aee557d60371374a857566a3cdec0b19b174fc5af6d079f7d9f",
    "architecture/evolution-surface/REVIEW_BRIEF.md": "4b89f81d3355aeeea26e935e93619001e38771689addc845ffe9dec10676ae61",
    "architecture/evolution-surface/evolution-surface.json": "188c75d4be1b4c0eebfd01b9454873a09c903238ebdc05219126c734b0d245bd",
    "architecture/evolution-surface/evolution-surface.schema.json": "a777ee09e6ce17f137d7f158b71f05f3f6eff205f7f627bb9de917cec82f5ada",
    "architecture/evolution-surface/review-round1.json": "ee803c3a647092075625ae8520cc0c820e17acd6f42b25695335a8fd58f65244",
    "architecture/evolution-surface/review-round2.json": "069d00325a589711b854d81f760308534ad65c4a456164f6b0c5e5e54e59b03b",
    "architecture/evolution-surface/review-round3.json": "df2a8761668d6f5500ec4c0cea89c6a26efa2e579666a96c2625f46ba11304e0",
    "architecture/evolution-surface/review-round4.json": "193c6fb6dcec8134d1d89369c996c3d62ab7f36643048277168d3a3b3c2c7d5b",
    "architecture/evolution-surface/review-round5.json": "dcd467bad420fd3eb5d29fa518a539ca4ac6c5350bd5e5b2f7610c5c9a6cb16c",
    "architecture/evolution-surface/round1/README.md": "be0eec942b95207999ee8cc0cf338bfc055363a617de853e2b4a68addf2b5982",
    "architecture/evolution-surface/round1/REVIEW_BRIEF.md": "4b89f81d3355aeeea26e935e93619001e38771689addc845ffe9dec10676ae61",
    "architecture/evolution-surface/round1/evolution-surface.json": "44dd288ccf888506d432b8f4b9ba72ab635e39185e9f07074a1606a97d223040",
    "architecture/evolution-surface/round1/evolution-surface.schema.json": "a777ee09e6ce17f137d7f158b71f05f3f6eff205f7f627bb9de917cec82f5ada",
    "architecture/evolution-surface/round1/scripts/evolution_surface.py": "c7b860aaed77a0d48c35ffb61d8c98a3e87a87cd74a536dc4edcecd95cb16ec1",
    "architecture/evolution-surface/round2/README.md": "e3ab42ec1c51006442206b370992ac9fde5e274577ac20641b548fe04b05af7c",
    "architecture/evolution-surface/round2/REVIEW_BRIEF.md": "4b89f81d3355aeeea26e935e93619001e38771689addc845ffe9dec10676ae61",
    "architecture/evolution-surface/round2/evolution-surface.json": "44dd288ccf888506d432b8f4b9ba72ab635e39185e9f07074a1606a97d223040",
    "architecture/evolution-surface/round2/evolution-surface.schema.json": "a777ee09e6ce17f137d7f158b71f05f3f6eff205f7f627bb9de917cec82f5ada",
    "architecture/evolution-surface/round2/scripts/evolution_surface.py": "c26b01df4f7603ae4b013cfb7bb7e7d81ab62c3274873bea049990c459f2993b",
    "architecture/evolution-surface/round3/README.md": "c9396f215e90ab4df3bc59fea0dcde7b00edbef29e4f46598302b5b154070bbf",
    "architecture/evolution-surface/round3/REVIEW_BRIEF.md": "4b89f81d3355aeeea26e935e93619001e38771689addc845ffe9dec10676ae61",
    "architecture/evolution-surface/round3/evolution-surface.json": "44dd288ccf888506d432b8f4b9ba72ab635e39185e9f07074a1606a97d223040",
    "architecture/evolution-surface/round3/evolution-surface.schema.json": "a777ee09e6ce17f137d7f158b71f05f3f6eff205f7f627bb9de917cec82f5ada",
    "architecture/evolution-surface/round3/scripts/evolution_surface.py": "ab378a381a9c374cb2ac14ef1535ca29e2bb9de153c22db245afe8685b1001c1",
    "architecture/evolution-surface/round4/README.md": "d4b51fb8aa8961bc4f45c82472f4ade96f638b6cd98b226628f9c98c2e5335b0",
    "architecture/evolution-surface/round4/REVIEW_BRIEF.md": "4b89f81d3355aeeea26e935e93619001e38771689addc845ffe9dec10676ae61",
    "architecture/evolution-surface/round4/evolution-surface.json": "44dd288ccf888506d432b8f4b9ba72ab635e39185e9f07074a1606a97d223040",
    "architecture/evolution-surface/round4/evolution-surface.schema.json": "a777ee09e6ce17f137d7f158b71f05f3f6eff205f7f627bb9de917cec82f5ada",
    "architecture/evolution-surface/round4/scripts/evolution_surface.py": "1229dc433ecc5ebc619e5b508249e13590739be875da0ce461f43c054bb3eaba",
    "architecture/evolution-surface/round5/README.md": "289db88bbb52cb4bea183123ab156594b96940dac2499a16aadcb24a3ab3c4a4",
    "architecture/evolution-surface/round5/REVIEW_BRIEF.md": "4b89f81d3355aeeea26e935e93619001e38771689addc845ffe9dec10676ae61",
    "architecture/evolution-surface/round5/evolution-surface.json": "44dd288ccf888506d432b8f4b9ba72ab635e39185e9f07074a1606a97d223040",
    "architecture/evolution-surface/round5/evolution-surface.schema.json": "a777ee09e6ce17f137d7f158b71f05f3f6eff205f7f627bb9de917cec82f5ada",
    "architecture/evolution-surface/round5/scripts/evolution_surface.py": "514f73ba94493ee27c797f079b51a3b1d79587fe881ab9a843a0e9e9072ca283",
    "architecture/evolution-surface/status.json": "bb77c3449a0bd577ce54b8e79f5705d784a1590681142a5a19fe5ee3c430f125",
    "architecture/evolution-surface/vectors.json": "a3e14943ba93dc2071f1d23f103719b803957299640c5d1630b2600871e091f3",
    "scripts/evolution_surface.py": "f38fa6d00ec5fbbbcab8ff01d0e56824e805327b872dc1e23e579e522a681fd9",
})
SLOT = 304
HUNK_RECORD_PATH = "architecture/chain-checkpoint/hunk-classes/304.json"
READER_NAME = "_met_022_chain_checkpoint"
HUNK_CONTEXT = MappingProxyType({"newPacket": NEW_PACKET, "prevValidator": "scripts/validate_met_021.py",
                                 "prevTest": "tests/test_met_021.py", "steps": (1, 1), "countPairs": ()})


def _lines(raw: Any) -> list:
    """raw's lines, each with its line end."""
    return raw.splitlines(keepends=True)


def _run_holds(before: Any, after: Any, run: Any) -> bool:
    """One changed line run of c1: its before lines and its after lines hash to the run's digests at its lines."""
    first, end, after_first, after_end, before_sha, after_sha = run
    old, new = _lines(before), _lines(after)
    return (0 <= first <= end <= len(old) and 0 <= after_first <= after_end <= len(new)
            and digest(b"".join(old[first:end])) == before_sha
            and digest(b"".join(new[after_first:after_end])) == after_sha)


def _rebuilt(before: Any, after: Any, runs: Any) -> bytes:
    """before with each run's lines replaced by after's lines at the run's place; every other line is before's."""
    old, new, out, position = _lines(before), _lines(after), [], 0
    for first, end, after_first, after_end, _, _ in runs:
        out += old[position:first] + new[after_first:after_end]
        position = end
    return b"".join(out + old[position:])


def check_run_change_record(before: Any, after: Any, kept: Any) -> None:
    """E1 (RUN-CHANGE-RECORD-001; CONTRACT_304 r3 3a to 3h and 4): the twelve files' before bytes are the base's; the
    run-manifest model and the evolution surface are their base bytes; each changed line run of c1 holds at its lines
    on each side; outside the runs no other line moves (the test of 3g excepted: a c2 step's lines are E3's and V6's);
    the after bytes are the reviewed ones."""
    _bound(lambda: type(before) is dict and type(after) is dict and sorted(before) == sorted(after)
           == sorted(PACKET_FILES) and all(type(before[path]) is bytes and type(after[path]) is bytes
                                           for path in PACKET_FILES),
           "MET-022 E1 the twelve files")
    _bound(lambda: all(digest(before[path]) == RUN_CHANGE_BASE_SHA256[path] for path in PACKET_FILES),
           "MET-022 E1 the before bytes are the base's")
    _bound(lambda: type(kept) is dict and sorted(kept) == sorted(KEPT_SHA256)
           and all(type(kept[path]) is bytes and digest(kept[path]) == KEPT_SHA256[path] for path in KEPT_SHA256),
           "MET-022 E1 the run-manifest model and the evolution surface are unchanged")
    for path in PACKET_FILES:
        _bound(lambda: all(_run_holds(before[path], after[path], run) for run in RUN_CHANGE_RUNS[path]),
               "MET-022 E1 each changed line run holds at its lines on each side: " + path)
    for path in PACKET_FILES:
        if path not in RUN_CHANGE_TOUCHED:
            _bound(lambda: _rebuilt(before[path], after[path], RUN_CHANGE_RUNS[path]) == after[path],
                   "MET-022 E1 no other line moves: " + path)
    _bound(lambda: all(digest(after[path]) == ERA_SHA256[path] for path in PACKET_FILES),
           "MET-022 E1 the after bytes are the reviewed ones")


def validate_run_change_record() -> None:
    """E1 over the twelve files' afterSha256-bound bytes, their base bytes projected back through this layer's hunks,
    and the kept files' bytes bound by their base digests."""
    record = authority()
    after = {path: _bound_read(path, record["changedFiles"][path]["afterSha256"]) for path in PACKET_FILES}
    kept = {path: _bound_read(path, expected) for path, expected in KEPT_SHA256.items()}
    check_run_change_record({path: _undo_this_layer(path, raw) for path, raw in after.items()}, after, kept)


def _era_read(path: Any) -> bytes:
    """The checker's injected reader: an era file's verified bytes; any other path is refused (a ValueError), so a
    packet reference outside the era does not resolve."""
    return _verified(path)


def check_base_files(files: Any, changed: Any, new: Any) -> None:
    """E2: the files of slots 301's, 302's and 303's members (each head's PACKET_FILES at its merge), less the files
    this step changes, equal their base bytes, and this step's authority names none of them."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(BASE_SHA256)
           and all(type(files[path]) is bytes and digest(files[path]) == BASE_SHA256[path] for path in BASE_SHA256),
           "MET-022 E2 the base files equal their base bytes")
    _bound(lambda: type(changed) is dict and type(new) is dict and not set(BASE_SHA256) & (set(changed) | set(new)),
           "MET-022 E2 this step changes no base file")


def validate_base_files() -> None:
    record = authority()
    check_base_files({path: _verified(path) for path in BASE_FILES}, record["changedFiles"], record["newFiles"])


def validate_met_022(packets: dict[str, Any]) -> None:
    """Every era file first; then V1 (the packet's files), E1 (the run change record: the twelve files' base bytes,
    their changed line runs, the kept files and the reviewed bytes), E2 (the base files), E3 (the authored
    edits), V4 (the registry) and V6 (the hunk-class record); last, this layer's canonical hunks."""
    for path in ERA_SHA256:
        _verified(path)
    validate_packet_files()
    validate_run_change_record()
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
            == record["validatorNormalizedSha256"], "run change record validator drift")
    paths = sorted((ROOT / "task-packets").glob("*.yaml"))
    old = set(record["baselinePackets"])
    require(len(paths) == 383
            and {path.stem for path in paths} == old | {NEW_PACKET, successor.NEW_PACKET, successor.successor.NEW_PACKET, successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS},
            "closed 383-packet catalog retaining the 333-packet checkpoint")
    packets = {}
    for path in paths:
        if path.stem in (successor.NEW_PACKET, successor.successor.NEW_PACKET, successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS):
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
            "closed source-only run-change-record packet and inherited commands")
    require(len(packet["allowedPaths"]) == len(set(packet["allowedPaths"]))
            and set(packet["allowedPaths"]) == set(record["changedFiles"])
            | set(record["newFiles"]) | {AUTHORITY_PATH, VALIDATOR_PATH,
                                         "task-packets/" + NEW_PACKET + ".yaml"},
            "unreviewed or omitted run-change-record packet path")
    for path, rule in record["changedFiles"].items():
        current = successor.historical_bytes(path, regular_bytes(path))
        require(digest(current) == rule["afterSha256"]
                and digest(historical_bytes(path, current)) == rule["beforeSha256"],
                "unreviewed current source: " + path)
    for path, expected in record["newFiles"].items():
        require(digest(successor.historical_bytes(path, regular_bytes(path))) == expected,
                "new source drift: " + path)
    validate_met_022(packets)


if __name__ == "__main__":
    validate()
    print("Run change record valid: 383 current specifications at slot 304; 333-packet checkpoint and exact 332-packet predecessor; contract reviewed.")
