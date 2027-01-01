#!/usr/bin/env python3
"""Validate MET-019 (the release evidence repoint CTRL-CONSOLE-HONEST-001, the evidence matrix revision 2, K = 1): V1 this packet's files by digest; E1 the release-evidence checker and projection from their era bytes; E2 the base files unchanged; E3 the authored edits at their named lines; V4 the registry rider; V5 the product packet by the authority's productPackets digest, K3's comparator pin and R8 clause 2 at slot 301; V6 the hunk-class record under v2.5."""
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
    import validate_met_020 as successor
except ImportError:
    from scripts.safe_yaml import safe_load
    from scripts import validate_met_020 as successor


ROOT = Path(__file__).resolve().parents[1]
AUTHORITY_PATH = "architecture/release-evidence-repoint-authority.json"
AUTHORITY_SHA256 = "f1c156bdc01aec8c48ee2d015d3d06f1735e674055f3cae85dd9b5b911b2ff9e"
VALIDATOR_PATH = "scripts/validate_met_019.py"
BASE_COMMIT = "85d0fe49275c5ac3f623a7551d5c87bf21ea5fbe"
NEW_PACKET = "MET-019"
PREVIOUS_PACKET = "MET-018"
PRODUCT_PACKETS = ("CTRL-CONSOLE-HONEST-001",)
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
            require(key not in result, "duplicate release-evidence-repoint authority member")
            result[key] = value
        return result

    def no_constant(_value: str) -> Any:
        raise ValueError("nonfinite release-evidence-repoint authority number")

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
        require(digest(raw) == AUTHORITY_SHA256, "release evidence repoint history authority digest")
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
    }, "closed release evidence repoint history authority")
    require(value["schemaVersion"] == "harness.planeon.ai/release-evidence-repoint-authority/v1"
            and value["authorityPacket"] == NEW_PACKET
            and value["acceptedBase"] == BASE_COMMIT
            and type(value["baselinePackets"]) is dict
            and len(value["baselinePackets"]) == 328
            and NEW_PACKET not in value["baselinePackets"]
            and type(value["changedFiles"]) is dict
            and type(value["newFiles"]) is dict
            and _sha(value["packetSha256"])
            and _sha(value["validatorNormalizedSha256"]),
            "accepted 328-packet base")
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
    # An exact 328-era byte string is already older than the successor layer.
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


# MET-019 (rulings: CONTRACT_301 section 2) adds, in a K = 1 step, one product packet and the release evidence
# matrix's revision 2: CTRL-CONSOLE-HONEST-001 (Build-R04's re-issue r1 bytes), bound by the authority's
# productPackets digest, with its comparator CTRL-CLOSURE-001 pinned by productComparators (R13); and the
# re-point of the exclusion rows' cells to a per-cell producer table with the control plane's source pin
# mapped from its R04 merge record (RELEASE-EVIDENCE-002; R00-ANSWERS-Q-R00-1-3 r0). Repository bytes are read
# only through reviewed_bytes; an era file is refused unless bound by digest on every read, a changed file by
# the authority's afterSha256. Each refusal is a pure check over the values read. Checked here: V1 the
# packet's five changed files by digest; E1 the release-evidence checker and projection from their era bytes (the
# record passes the checker; the head bounds the table, the keys, the states and the pin); E2 the base files
# unchanged; E3 class-other hunks only at the named spans, read under v2.5; V4 the registry rider; V5 the
# product's bytes and facts, K3's comparator pin and commands (R13), and R8 clause 2 at slot 301 through
# repository_registration_299 (the head's one call); V6 the hunk-class record under v2.5. Last, this layer's
# own inverse hunks are the canonical ones.
PACKET_FILES = (
    'architecture/release-evidence.json',
    'scripts/release_evidence.py',
    'scripts/validate_release_evidence.py',
    'task-packets/CTRL-CONSOLE-HONEST-001.yaml',
    'tests/test_release_evidence_repoint.py',
)
BASE_FILES = (
    'architecture/agent-loop-compaction/record.json',
    'architecture/agent-loop-compaction/vectors.json',
    'architecture/approval-outcome/record.json',
    'architecture/approval-outcome/vectors.json',
    'architecture/chain-product-packets/rule.json',
    'architecture/decision-record/reason-codes.json',
    'architecture/decision-record/vectors.json',
    'architecture/model-weights-v2/README.md',
    'architecture/model-weights-v2/record.json',
    'architecture/model-weights-v2/schema.json',
    'architecture/model-weights-v2/vectors.json',
    'architecture/redteam-fixtures-v2/vectors.json',
    'architecture/redteam-fixtures/record.json',
    'architecture/replay-fixtures/fixtures/fx-dev-0001.v1.json',
    'architecture/replay-fixtures/fixtures/fx-dev-0002.v1.json',
    'architecture/replay-fixtures/record.json',
    'architecture/replay-fixtures/vectors.json',
    'architecture/repository-registration/language-placement.json',
    'architecture/repository-registration/repositories.json',
    'architecture/repository-registration/rule-288.json',
    'architecture/repository-registration/rule-299.json',
    'architecture/repository-registration/rule.json',
    'docs/adr/0001-repository-boundaries.md',
    'docs/repositories/15-mas-harness-frontend.md',
    'scripts/agent_loop_compaction.py',
    'scripts/approval_outcome.py',
    'scripts/check_release_lock.py',
    'scripts/decision_record.py',
    'scripts/language_placement.py',
    'scripts/redteam_fixtures_v2.py',
    'scripts/replay_fixtures.py',
    'scripts/repository_registration.py',
    'scripts/repository_registration_288.py',
    'scripts/repository_registration_299.py',
    'scripts/validate_architecture.py',
    'scripts/validate_decision_record.py',
    'scripts/validate_model_weights_v2.py',
    'scripts/validate_packet_ownership.py',
    'scripts/validate_redteam_fixtures_v2.py',
    'scripts/validate_regulatory_alignment.py',
    'scripts/validate_replay_fixtures.py',
    'task-packets/CTRL-CLOSURE-001.yaml',
    'task-packets/IND-BANK-003B.yaml',
    'task-packets/UI-REPO-BOOTSTRAP-R15.yaml',
    'tests/test_ctrl_closure_ownership.py',
    'tests/test_decision_record.py',
    'tests/test_language_placement.py',
    'tests/test_model_weights_v2.py',
    'tests/test_redteam_fixtures_v2.py',
    'tests/test_regulatory_alignment.py',
    'tests/test_release_lock_registration.py',
    'tests/test_replay_fixtures.py',
)
REGISTRY_BASE_SHA256 = "e3301484ca24b3f4173235750561f616246d2f8a5afaf7ca22c9b02eebfa443e"
BASE_SHA256 = MappingProxyType({
    "architecture/agent-loop-compaction/record.json": "71baf0f1cc96a98eef52e955e2dec3670d02b37ed35db8ace009b88964e66746",
    "architecture/agent-loop-compaction/vectors.json": "df7029ec322f1afbf208b0b37a2a7f683a1e1948312460f8ec9bad7626a1d0c4",
    "architecture/approval-outcome/record.json": "e6b1b6afef526f588a254ac2c4df5d076983cafd90ec88980e30cb70349181b9",
    "architecture/approval-outcome/vectors.json": "cba4bb16d70e7bc6eaa0177e1e93b3852228c717c5355f0a60936fc85be7cb7c",
    "architecture/chain-product-packets/rule.json": "5e6e6821eace0e50e416c21ab2e605a165b2e69e455cf3fa6b051f7db99fb4d4",
    "architecture/decision-record/reason-codes.json": "3facd3c5c97c7564628c9563c9c1790a20addcdbcd2d05f82b86d71c1b70b6ba",
    "architecture/decision-record/vectors.json": "f558fabf91c2c71beaad72f8afddc48e6c087dd07ba7e75442d823a3472c40a8",
    "architecture/model-weights-v2/README.md": "45b4e74543d4fb158c103ee7bf342a22290a99f85850d872077b951f52bb4d4f",
    "architecture/model-weights-v2/record.json": "2a56566d4c94b254935578484128c549c99b607a4f82bf7d298bf4c7b3f4e987",
    "architecture/model-weights-v2/schema.json": "38fb334146d815dc8c01b5db07ca86b15e59f6520b775e9d23237f2abb6244b2",
    "architecture/model-weights-v2/vectors.json": "6a6ac3f4d8e9a3eef73767c7c57bdd64150ed9f21c73158b35590320c6380242",
    "architecture/redteam-fixtures-v2/vectors.json": "c66a4669facb19f6b859addac9f10df9e3a681c2af8c341d3b718a5605922745",
    "architecture/redteam-fixtures/record.json": "652f172dc110e852498bf1699433a078f18e07e1fc4142824acca3d9973ff905",
    "architecture/replay-fixtures/fixtures/fx-dev-0001.v1.json": "55e4f9c2c404c9b16b7b66e1f559105c56cfcea6f1a5307ce1f22506f56f4a29",
    "architecture/replay-fixtures/fixtures/fx-dev-0002.v1.json": "8558998c99976735b16a2183ad27400a0c2e636674d852d76bb00289564fd20b",
    "architecture/replay-fixtures/record.json": "73e759140786fe64f45894e6121fed3b3f65a4babeeaf13d47ed145b9bffe48c",
    "architecture/replay-fixtures/vectors.json": "1614e144820be47c7e9ba7e51bdaeb614cf5a447661b162fcd53081c3c4a92f7",
    "architecture/repository-registration/language-placement.json": "6963577e666cf70aead771e529d57058ae91d1e885e723b6770b9072e52fc059",
    "architecture/repository-registration/repositories.json": "6bb5d402f18736654dfa74acd35bda56227ce4ce3256355c8751d47090da17ef",
    "architecture/repository-registration/rule-288.json": "413c6e798ba749d7ce46f6bfa30e8af2c1cda5347f94d9afca083a1e036a2e44",
    "architecture/repository-registration/rule-299.json": "ca12b795ff9ba4ab253134342eed3dc68266b9269e0ec688843fc1f962b5429f",
    "architecture/repository-registration/rule.json": "4405e9da30db3181eb257b2a0e47bc7bcdda0f6e35e29e4f16de564a2bd1445f",
    "docs/adr/0001-repository-boundaries.md": "657a6610c87655796b776f4ca76a491a896bc63c1d951f4677531d3401ce255c",
    "docs/repositories/15-mas-harness-frontend.md": "20bfc8c92c8c379e033ff6b79a47da5649e6eec4015b8fd48fc013dbbaf61052",
    "scripts/agent_loop_compaction.py": "58b60e9258203f453243f160ac36b7ab4cab221f1df02f6a8a3bc46f3aff43c6",
    "scripts/approval_outcome.py": "fc62ba716163ddec63e6999ffd577bf621a310bcad97851641ecb516cf278404",
    "scripts/check_release_lock.py": "2af4689982647253da8b0915d62e4e4654cfba2dbd56fd2a529990b38d6d3b5c",
    "scripts/decision_record.py": "2a17c8a3c79c28e72b35967441858f5a8e51834c2063fb1c86494eecdc7aea1d",
    "scripts/language_placement.py": "806914b6aa3d2bf5f1920a2b7ed9e72ab604d7056fb62d53e591a2d37403a1dc",
    "scripts/redteam_fixtures_v2.py": "d882981078ff25bcd7ece332e72d2871f5ba29d69f07eb8332acc947cf8af85b",
    "scripts/replay_fixtures.py": "67ff76abb97c7b4c1adfa3521b97a4fe65501c4d882f528f7180641411b1e0bc",
    "scripts/repository_registration.py": "e8635f23dbf10572da331237483c8245ee590f9f423f54d6c8ce28b11c01736c",
    "scripts/repository_registration_288.py": "6aff2571fa8db90c52d26124d74289021877f6347fe6f60bdf5f9348b1fb5d4f",
    "scripts/repository_registration_299.py": "13408289a61d3b39223e17e8788c2621ad8e9ad80f24521195de34ead40eb69d",
    "scripts/validate_architecture.py": "a4bc5e6b5dbfd4ba3e79bdff9f9620fd5fbf8c3fd21b8bbca3efea04cc8879f9",
    "scripts/validate_decision_record.py": "c701b73d99a340d0327a036a6c02d55362e42a8c35072d07cc43ca69fb48ff86",
    "scripts/validate_model_weights_v2.py": "36f9027866061677fb271ca67e192a1935271a4927d8f10513aef67ffdfc1da8",
    "scripts/validate_packet_ownership.py": "17c3c71e4e737d5a4501fe32e1f4310ea12a65ae76511f2c8597df36dfd8d5e4",
    "scripts/validate_redteam_fixtures_v2.py": "d8c8ad197cddba9f9a631bdd14661a992c54d1eb70c8e6ab6104a4adbac8a8a1",
    "scripts/validate_regulatory_alignment.py": "02ac41002665b48f64e7f0614862a79da3a15fd6bd63adc8c9c952b56ca23feb",
    "scripts/validate_replay_fixtures.py": "04682b10ae3a7533d18f8c0a0104ceb688aee49b29d2281615c0b98bad8d30ce",
    "task-packets/CTRL-CLOSURE-001.yaml": "af5e87199e964d6063bec1dc97c121fb5b6fc32249debc3e2fd08b21981e2776",
    "task-packets/IND-BANK-003B.yaml": "f57e7c0bada6a1a0b1b8e6fde7fc84a5f3e4b2f2d369b6771609bf23f6ae63c3",
    "task-packets/UI-REPO-BOOTSTRAP-R15.yaml": "c495b43a1e042bc1692006b4ff5607b94a6b14d13a850f769e92a26d52464d8f",
    "tests/test_ctrl_closure_ownership.py": "05a19bdecc39aa40c33796893e5692c85259453d8a42629769b5db171fc6f2b1",
    "tests/test_decision_record.py": "8cbbd9f23912b066e2326c06a8f9e8c229ffd739aa01ccd3e59411f0b2701641",
    "tests/test_language_placement.py": "e3866b4d4b09a691b64a5af8a1ce594f4b731a5bdbe49bb7a5426a101500b421",
    "tests/test_model_weights_v2.py": "d016ae79dd7e760863a29793a2e88dd1516a777f740377c2115a84a9a42aa504",
    "tests/test_redteam_fixtures_v2.py": "e38f6e6d2836e20a4adc2bcfaf771328ce4222f01657bf9ad251bb892f5e01c1",
    "tests/test_regulatory_alignment.py": "c0a1c2019c72faf0172d9c269ed19df00998a16de7e63a951af20429b5577818",
    "tests/test_release_lock_registration.py": "ef9da18334959770f18217bf3186d96605a54a5eab39086e9bab1822b463acd3",
    "tests/test_replay_fixtures.py": "f5cfaef54ad9bf445b7e598bbc710a28ad6f986174aea16ee56d4b512f83d33b",
})
ERA_SHA256 = MappingProxyType({
    "architecture/agent-loop-compaction/record.json": "71baf0f1cc96a98eef52e955e2dec3670d02b37ed35db8ace009b88964e66746",
    "architecture/agent-loop-compaction/vectors.json": "df7029ec322f1afbf208b0b37a2a7f683a1e1948312460f8ec9bad7626a1d0c4",
    "architecture/approval-outcome/record.json": "e6b1b6afef526f588a254ac2c4df5d076983cafd90ec88980e30cb70349181b9",
    "architecture/approval-outcome/vectors.json": "cba4bb16d70e7bc6eaa0177e1e93b3852228c717c5355f0a60936fc85be7cb7c",
    "architecture/chain-product-packets/rule.json": "5e6e6821eace0e50e416c21ab2e605a165b2e69e455cf3fa6b051f7db99fb4d4",
    "architecture/decision-record/reason-codes.json": "3facd3c5c97c7564628c9563c9c1790a20addcdbcd2d05f82b86d71c1b70b6ba",
    "architecture/decision-record/vectors.json": "f558fabf91c2c71beaad72f8afddc48e6c087dd07ba7e75442d823a3472c40a8",
    "architecture/language-placement.json": "887de4a661298c09d86c0cff4703f175eebf72e8adbcffe5881a09d2a810b7b1",
    "architecture/model-weights-v2/README.md": "45b4e74543d4fb158c103ee7bf342a22290a99f85850d872077b951f52bb4d4f",
    "architecture/model-weights-v2/record.json": "2a56566d4c94b254935578484128c549c99b607a4f82bf7d298bf4c7b3f4e987",
    "architecture/model-weights-v2/schema.json": "38fb334146d815dc8c01b5db07ca86b15e59f6520b775e9d23237f2abb6244b2",
    "architecture/model-weights-v2/vectors.json": "6a6ac3f4d8e9a3eef73767c7c57bdd64150ed9f21c73158b35590320c6380242",
    "architecture/redteam-fixtures-v2/vectors.json": "c66a4669facb19f6b859addac9f10df9e3a681c2af8c341d3b718a5605922745",
    "architecture/redteam-fixtures/record.json": "652f172dc110e852498bf1699433a078f18e07e1fc4142824acca3d9973ff905",
    "architecture/release-evidence.json": "a54cfc8b05970fa8463071ba69e0dae016e07370c80d83d620d7d0f439c8bfe0",
    "architecture/release-profile.json": "2997bff1bfbb8415267b681d7437c9e435c9bf7e027f0e89fac4b6b32bafc9b3",
    "architecture/replay-fixtures/fixtures/fx-dev-0001.v1.json": "55e4f9c2c404c9b16b7b66e1f559105c56cfcea6f1a5307ce1f22506f56f4a29",
    "architecture/replay-fixtures/fixtures/fx-dev-0002.v1.json": "8558998c99976735b16a2183ad27400a0c2e636674d852d76bb00289564fd20b",
    "architecture/replay-fixtures/record.json": "73e759140786fe64f45894e6121fed3b3f65a4babeeaf13d47ed145b9bffe48c",
    "architecture/replay-fixtures/vectors.json": "1614e144820be47c7e9ba7e51bdaeb614cf5a447661b162fcd53081c3c4a92f7",
    "architecture/repository-registration/language-placement.json": "6963577e666cf70aead771e529d57058ae91d1e885e723b6770b9072e52fc059",
    "architecture/repository-registration/repositories.json": "6bb5d402f18736654dfa74acd35bda56227ce4ce3256355c8751d47090da17ef",
    "architecture/repository-registration/rule-288.json": "413c6e798ba749d7ce46f6bfa30e8af2c1cda5347f94d9afca083a1e036a2e44",
    "architecture/repository-registration/rule-299.json": "ca12b795ff9ba4ab253134342eed3dc68266b9269e0ec688843fc1f962b5429f",
    "architecture/repository-registration/rule.json": "4405e9da30db3181eb257b2a0e47bc7bcdda0f6e35e29e4f16de564a2bd1445f",
    "architecture/review-briefs/REVIEW_BRIEF_PACKET.md": "6dcff68d7e6b01823f1740063e94910edcc159a71a6ee803f1b66c62fd06e274",
    "architecture/review-record/briefs.json": "11ae0bc522950ad26ffeb2ee2c92d5912d9f80524a3fed565e91bb49e61c95d1",
    "ci/chain_checkpoint.py": "8c8789073698f4e7441b6fda6e7fae8675ad9e8cdd3b30c1a4471809fdc874a0",
    "docs/adr/0001-repository-boundaries.md": "657a6610c87655796b776f4ca76a491a896bc63c1d951f4677531d3401ce255c",
    "docs/repositories/15-mas-harness-frontend.md": "20bfc8c92c8c379e033ff6b79a47da5649e6eec4015b8fd48fc013dbbaf61052",
    "release/repos.lock.json": "6067ca5e86c759c3efd914b037243e82577b40448d084df339b0abbf0d2999c4",
    "scripts/agent_loop_compaction.py": "58b60e9258203f453243f160ac36b7ab4cab221f1df02f6a8a3bc46f3aff43c6",
    "scripts/approval_outcome.py": "fc62ba716163ddec63e6999ffd577bf621a310bcad97851641ecb516cf278404",
    "scripts/check_release_lock.py": "2af4689982647253da8b0915d62e4e4654cfba2dbd56fd2a529990b38d6d3b5c",
    "scripts/decision_record.py": "2a17c8a3c79c28e72b35967441858f5a8e51834c2063fb1c86494eecdc7aea1d",
    "scripts/language_placement.py": "806914b6aa3d2bf5f1920a2b7ed9e72ab604d7056fb62d53e591a2d37403a1dc",
    "scripts/redteam_fixtures_v2.py": "d882981078ff25bcd7ece332e72d2871f5ba29d69f07eb8332acc947cf8af85b",
    "scripts/release_evidence.py": "4a34fef2135eb07e954678ea3cb52f1fedb3ff4071e5554becbe7c6f79112a2e",
    "scripts/replay_fixtures.py": "67ff76abb97c7b4c1adfa3521b97a4fe65501c4d882f528f7180641411b1e0bc",
    "scripts/repository_registration.py": "e8635f23dbf10572da331237483c8245ee590f9f423f54d6c8ce28b11c01736c",
    "scripts/repository_registration_288.py": "6aff2571fa8db90c52d26124d74289021877f6347fe6f60bdf5f9348b1fb5d4f",
    "scripts/repository_registration_299.py": "13408289a61d3b39223e17e8788c2621ad8e9ad80f24521195de34ead40eb69d",
    "scripts/validate_architecture.py": "a4bc5e6b5dbfd4ba3e79bdff9f9620fd5fbf8c3fd21b8bbca3efea04cc8879f9",
    "scripts/validate_decision_record.py": "c701b73d99a340d0327a036a6c02d55362e42a8c35072d07cc43ca69fb48ff86",
    "scripts/validate_model_weights_v2.py": "36f9027866061677fb271ca67e192a1935271a4927d8f10513aef67ffdfc1da8",
    "scripts/validate_packet_ownership.py": "17c3c71e4e737d5a4501fe32e1f4310ea12a65ae76511f2c8597df36dfd8d5e4",
    "scripts/validate_redteam_fixtures_v2.py": "d8c8ad197cddba9f9a631bdd14661a992c54d1eb70c8e6ab6104a4adbac8a8a1",
    "scripts/validate_regulatory_alignment.py": "02ac41002665b48f64e7f0614862a79da3a15fd6bd63adc8c9c952b56ca23feb",
    "scripts/validate_release_evidence.py": "7b58681be287d164b17f277fef5558cccb57235cd2876006449f45810de841d6",
    "scripts/validate_replay_fixtures.py": "04682b10ae3a7533d18f8c0a0104ceb688aee49b29d2281615c0b98bad8d30ce",
    "task-packets/CONF-A2-001.yaml": "574e85c20d97db27fa23ede3f5d7ebf043ff7980e237d21623aa05b331852bd8",
    "task-packets/CONF-LINUX-001.yaml": "22f00544680f90a90b03420632bebf192a8c687549b519770fca5f98dd5fd6c9",
    "task-packets/CONF-WG-001.yaml": "cd0685d9cdf8a018f4465d5223d950a557e4d523320891cc5d907496111442cd",
    "task-packets/CTRL-CLOSURE-001.yaml": "af5e87199e964d6063bec1dc97c121fb5b6fc32249debc3e2fd08b21981e2776",
    "task-packets/CTRL-CONSOLE-HONEST-001.yaml": "bfa8a4f61dad2b85d4219551d927de01233470db374bd86b0b0e7dd0521a47a0",
    "task-packets/IND-BANK-003B.yaml": "f57e7c0bada6a1a0b1b8e6fde7fc84a5f3e4b2f2d369b6771609bf23f6ae63c3",
    "task-packets/UI-REPO-BOOTSTRAP-R15.yaml": "c495b43a1e042bc1692006b4ff5607b94a6b14d13a850f769e92a26d52464d8f",
    "tests/test_ctrl_closure_ownership.py": "05a19bdecc39aa40c33796893e5692c85259453d8a42629769b5db171fc6f2b1",
    "tests/test_decision_record.py": "8cbbd9f23912b066e2326c06a8f9e8c229ffd739aa01ccd3e59411f0b2701641",
    "tests/test_language_placement.py": "e3866b4d4b09a691b64a5af8a1ce594f4b731a5bdbe49bb7a5426a101500b421",
    "tests/test_model_weights_v2.py": "d016ae79dd7e760863a29793a2e88dd1516a777f740377c2115a84a9a42aa504",
    "tests/test_redteam_fixtures_v2.py": "e38f6e6d2836e20a4adc2bcfaf771328ce4222f01657bf9ad251bb892f5e01c1",
    "tests/test_regulatory_alignment.py": "c0a1c2019c72faf0172d9c269ed19df00998a16de7e63a951af20429b5577818",
    "tests/test_release_evidence_repoint.py": "2247e355d09a83599235e51ccb68f0023cd4f23c05168ed34f958fe8a030d39d",
    "tests/test_release_lock_registration.py": "ef9da18334959770f18217bf3186d96605a54a5eab39086e9bab1822b463acd3",
    "tests/test_replay_fixtures.py": "f5cfaef54ad9bf445b7e598bbc710a28ad6f986174aea16ee56d4b512f83d33b",
})
ERRATA_LINES = MappingProxyType({
    "architecture/oracle-identity-met-008.json": ((5, 5), (28, 29), (44, 44)),
    "architecture/release-evidence.json": ((6289, 6289), (6293, 6293), (6298, 6298), (6302, 6302), (6307, 6307), (6309, 6309), (6311, 6311), (6316, 6316), (6318, 6318), (6320, 6320), (6325, 6325), (6327, 6327), (6329, 6329), (6334, 6334), (6336, 6336), (6338, 6338), (6399, 6399), (6401, 6401), (6403, 6403), (6436, 6436), (6440, 6440), (6445, 6445), (6449, 6449), (6454, 6454), (6456, 6456), (6458, 6458), (6463, 6463), (6465, 6465), (6467, 6467), (6472, 6472), (6474, 6474), (6476, 6476), (6481, 6481), (6483, 6483), (6485, 6485), (6546, 6546), (6548, 6548), (6550, 6550), (6583, 6583), (6587, 6587), (6592, 6592), (6596, 6596), (6601, 6601), (6603, 6603), (6605, 6605), (6610, 6610), (6612, 6612), (6614, 6614), (6619, 6619), (6621, 6621), (6623, 6623), (6628, 6628), (6630, 6630), (6632, 6632), (6693, 6693), (6695, 6695), (6697, 6697), (6730, 6730), (6734, 6734), (6739, 6739), (6743, 6743), (6748, 6748), (6750, 6750), (6752, 6752), (6757, 6757), (6759, 6759), (6761, 6761), (6766, 6766), (6768, 6768), (6770, 6770), (6775, 6775), (6777, 6777), (6779, 6779), (6840, 6840), (6842, 6842), (6844, 6844), (6877, 6877), (6881, 6881), (6886, 6886), (6890, 6890), (6895, 6895), (6897, 6897), (6899, 6899), (6904, 6904), (6906, 6906), (6908, 6908), (6913, 6913), (6915, 6915), (6917, 6917), (6922, 6922), (6924, 6924), (6926, 6926), (6987, 6987), (6989, 6989), (6991, 6991), (7024, 7024), (7028, 7028), (7033, 7033), (7037, 7037), (7042, 7042), (7044, 7044), (7046, 7046), (7051, 7051), (7053, 7053), (7055, 7055), (7060, 7060), (7062, 7062), (7064, 7064), (7069, 7069), (7071, 7071), (7073, 7073), (7134, 7134), (7136, 7136), (7138, 7138), (7310, 7311), (7318, 7318), (7320, 7320), (7322, 7322), (7327, 7327), (7329, 7329), (7331, 7331), (7336, 7336), (7338, 7338), (7340, 7340), (7345, 7345), (7347, 7347), (7349, 7349), (7354, 7354), (7356, 7356), (7358, 7358), (7363, 7363), (7365, 7365), (7367, 7367), (7428, 7428), (7430, 7430), (7432, 7432), (7457, 7458), (7465, 7465), (7467, 7467), (7469, 7469), (7474, 7474), (7476, 7476), (7478, 7478), (7483, 7483), (7485, 7485), (7487, 7487), (7492, 7492), (7494, 7494), (7496, 7496), (7501, 7501), (7503, 7503), (7505, 7505), (7510, 7510), (7512, 7512), (7514, 7514), (7575, 7575), (7577, 7577), (7579, 7579)),
    "docs/repositories/04-mas-harness-control-plane.md": ((205, 205),),
    "scripts/release_evidence.py": ((81, 82), (85, 88), (90, 92), (178, 180), (183, 184)),
    "scripts/validate_release_evidence.py": ((223, 224),),
    "task-packets/README.md": ((1899, 1899),),
    "tests/test_ci_performance.py": ((169, 169),),
    "tests/test_credential_lifecycle.py": ((362, 362),),
    "tests/test_met_008_oracle.py": ((716, 717), (723, 724), (726, 727), (1313, 1315), (1317, 1318), (1322, 1322), (1340, 1340), (1349, 1349), (1353, 1353), (1374, 1374), (1377, 1377), (1443, 1443), (1446, 1446), (1450, 1452), (1457, 1457), (1464, 1464), (1482, 1482), (1485, 1486), (1495, 1495), (1497, 1497), (1516, 1516), (1518, 1518), (1542, 1542), (1545, 1545), (1551, 1551), (1592, 1592), (1594, 1594), (1612, 1612), (1614, 1614), (1648, 1648), (1650, 1650), (1659, 1659), (1667, 1667)),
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
    require(expected is not None, "MET-019 reviewed bytes are bound: " + str(path))
    require(type(raw) is bytes and digest(raw) == expected, "unreviewed MET-019 source: " + path)
    return raw


def _verified(path: str) -> bytes:
    """reviewed_bytes, checked against its era digest on every read; a path outside the era is refused before it is
    read."""
    require(type(path) is str and path in ERA_SHA256, "MET-019 reviewed bytes are bound: " + str(path))
    return _era_bytes(path, reviewed_bytes(path))


def _bound_read(path: str, expected: Any) -> bytes:
    """reviewed_bytes of a file named by an era-verified record, checked against the digest that record gives it."""
    require(type(path) is str and _sha(expected), "MET-019 bound read: " + str(path))
    _path(path)
    raw = reviewed_bytes(path)
    require(type(raw) is bytes and digest(raw) == expected, "MET-019 bound file drift: " + path)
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
           "the registry differs from the base by exactly the MET-019 packet rider, pinning the generic packet "
           "brief")


def validate_registry() -> None:
    """V4 over briefs.json and the generic packet brief."""
    check_registry(_verified(REGISTRY_PATH), {PACKET_BRIEF: _verified(PACKET_BRIEF)})


def check_packet_files(files: Any) -> None:
    """V1: the packet's files are exactly these, and each one's bytes equal the sha256 pinned for it."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(PACKET_FILES) and len(files) == len(PACKET_FILES),
           "MET-019 V1 the packet files are exactly the five")
    for path in PACKET_FILES:
        _bound(lambda: type(files[path]) is bytes and digest(files[path]) == ERA_SHA256[path],
               "MET-019 V1 a packet file's bytes equal its pinned digest: " + path)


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
    every class equals v2.5's class at its position."""
    record = _parsed(raw)
    _bound(lambda: type(record) is dict and set(record) == HUNK_RECORD_MEMBERS and record["authorityPath"] == AUTHORITY_PATH
           and record["outcomeStatements"] == [],
           "MET-019 V6 the hunk-class record is closed and names this layer's authority")
    _bound(lambda: record["hunkClassVocabulary"] == list(HUNK_VOCABULARY)
           and record["hunkClassRuleSha256"] == HUNK_RULE_SHA256 == rule_sha,
           "MET-019 V6 the hunk-class record's vocabulary and rule digest are v2.5's")
    _bound(lambda: type(record["hunkClassContext"]) is dict and set(record["hunkClassContext"]) == set(HUNK_CONTEXT)
           and record["hunkClassContext"] == {"newPacket": NEW_PACKET, "prevValidator": HUNK_CONTEXT["prevValidator"],
                                              "prevTest": HUNK_CONTEXT["prevTest"], "steps": [1, 2], "countPairs": []},
           "MET-019 V6 the hunk-class record's context is this step's names")
    classes = record.get("classes") if type(record) is dict else None
    _bound(lambda: type(changed) is dict and type(classes) is dict and set(classes) == set(changed)
           and all(type(classes[p]) is list and all(type(c) is str for c in classes[p])
                   and len(classes[p]) == len(changed[p].get("reverseHunks", [])) for p in changed),
           "MET-019 V6 the hunk-class record lists one class per hunk for exactly the changed files")
    for path, entry in changed.items():
        seen = set()
        for position, (cls, hunk) in enumerate(zip(classes[path], entry.get("reverseHunks", []))):
            _bound(lambda: cls in HUNK_VOCABULARY and cls == classify(
                path, afters[path], hunk["at"], _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"]), context,
                seen=seen),
                   "MET-019 V6 a recorded class re-checks by position: %s hunk %d" % (path, position))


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
           "MET-019 E3 class-other hunks fall only on the named files")
    for path, spans in ERRATA_LINES.items():
        _bound(lambda: "other" in classes[path] and type(befores[path]) is bytes,
               "MET-019 E3 the named file carries its authored hunk: " + path)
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
                       "MET-019 E3 an authored hunk lies at its named lines: %s hunk %d" % (path, position))


def validate_errata() -> None:
    """E3 over the hunk-class record (bound by its newFiles digest) and each named file's before bytes, projected back
    through this layer's own hunks from its afterSha256-bound bytes."""
    record = authority()
    side = _parsed(_bound_read(HUNK_RECORD_PATH, record["newFiles"].get(HUNK_RECORD_PATH)))
    befores = {path: _undo_this_layer(path, _bound_read(path, record["changedFiles"][path]["afterSha256"]))
               for path in ERRATA_LINES if path in record["changedFiles"]}
    check_errata(side.get("classes") if type(side) is dict else None, record["changedFiles"], befores)


MEMBERS = (                                     # CONTRACT_301 section 3a's member with a checker
    MappingProxyType({"item": "RELEASE-EVIDENCE-002", "module": "release_evidence",
                      "model": "scripts/release_evidence.py", "modelName": "_met_019_release_evidence",
                      "checker": "scripts/validate_release_evidence.py", "checkerName": "_met_019_validate_release_evidence",
                      "record": "architecture/release-evidence.json", "vectors": None,
                      "schema": "architecture/release-evidence/schema.json",
                      "bases": ()}),
)
RELEASE2 = MEMBERS[0]
MAIN_PIN = "cf1b9f07c35236656923d3207d798ab61bd3d58e"
MERGE_RECORD = "handoff/merge-decisions/2026-12-02-mas-harness-control-plane-PR16.json"
MERGE_RECORD_SHA256 = "234cadfdc320d3b871c1d5d0d6f7248043edeb461611e94ddc58a7bd23feae16"
DECLARATION_PATH = "evidence/closure/ctrl-closure-001.json"
DECLARATION_SHA256 = "d7f422f7ad28abd2e8c86cac1d1ff76482cde94fb7644bc260420030dfdb70bc"
EXCLUSION_TABLE = MappingProxyType({                      # the projection's per-cell table at c2
    "sourceCommit": ("R11's release set", "R11", "publish the first product release"),
    "artifactDigest": ("R11's release set", "R11", "publish the first product release"),
    "deploymentProfile": ("CONF-A2-001", "R12", "unblock and run CONF-A2-001"),
    "runtimeCampaign": ("CONF-A2-001", "R12", "unblock and run CONF-A2-001"),
    "independentAssurance": ("CONF-A2-001", "R12", "unblock and run CONF-A2-001"),
    "tenantAcceptance": ("CONF-WG-001 (the candidate)", "R12", "unblock and run CONF-WG-001; the tenant accepts after the candidate"),
    "deploymentRecovery": ("CONF-A2-001", "R12", "unblock and run CONF-A2-001"),
})
EXCLUSION_LOCK_ACTIONS = MappingProxyType({               # R11's lock cells (registry.column)
    "distribution.sourceCommit": "the closure-proof packet (DIST-CLOSURE-001), then publish the first product release",
    "distribution.artifactDigest": "the closure-proof packet (DIST-CLOSURE-001), then publish the first product release",
})
PRODUCT_FACTS = MappingProxyType({
    "CTRL-CONSOLE-HONEST-001": MappingProxyType({"repository": "mas-harness-control-plane", "predecessors": ('CTRL-TRANSPORT-002A', 'CTRL-CLOSURE-001'), "comparator": "CTRL-CLOSURE-001"}),
})
RULE_284_PATH = "architecture/repository-registration/rule.json"
RULE_288_PATH = "architecture/repository-registration/rule-288.json"
RULE_299_PATH = "architecture/repository-registration/rule-299.json"
V2_RULE_PATH = "architecture/chain-product-packets/rule.json"
REGISTRATION_284_PATH = "scripts/repository_registration.py"
REGISTRATION_288_PATH = "scripts/repository_registration_288.py"
REGISTRATION_299_PATH = "scripts/repository_registration_299.py"
SLOT = 301
HUNK_RECORD_PATH = "architecture/chain-checkpoint/hunk-classes/301.json"
READER_NAME = "_met_019_chain_checkpoint"
HUNK_CONTEXT = MappingProxyType({"newPacket": NEW_PACKET, "prevValidator": "scripts/validate_met_018.py",
                                 "prevTest": "tests/test_met_018.py", "steps": (1, 2), "countPairs": ()})


def _profile_stub() -> types.SimpleNamespace:
    """The checker's RE_PROFILE runs RELEASE-PROFILE-001's registered checker in its own layer; here the era checker's
    import of it resolves to a namespace that refuses nothing, and E2 carries the profile claim (the release profile, while
    the registered checker owns the catalog pins in its own layer). MON-289-DRY-RULE D2 (accepted)."""
    return types.SimpleNamespace(validate_release_profile=lambda: None)


def _era_checker(member: Any) -> tuple:
    """The re-point's projection and checker, each executed from its era-verified bytes (no import from this layer;
    MET-008's form): the checker's imports of the projection and of RELEASE-PROFILE-001's registered checker resolve to
    the era projection's executed copy and to _profile_stub's namespace (E2 carries the profile claim)."""
    model = _era_model(member["model"], member["modelName"])
    checker = _era_model(member["checker"], member["checkerName"], {"scripts": types.SimpleNamespace(
        release_evidence=model, validate_release_profile=_profile_stub())})
    return model, checker


def check_release_evidence_v2(record: Any, refusals: Any) -> None:
    """E1 (RELEASE-EVIDENCE-002): the record passes the era checker (RE_SHAPE to RE_EXCLUSIONS, whose RE_PROJECTION
    compares it with the era projection of the records it cites) over this era's bytes; and the head itself bounds, by
    the record's own rows and independently of the checker's list, that every BLOCKED exclusion cell takes the per-cell
    table frozen here from the projection at c2 (EXCLUSION_TABLE, with EXCLUSION_LOCK_ACTIONS on R11's lock cells),
    that no cell is QUALIFIED or FAILED, and that the control plane's source pin is the R04 merge, its note citing the
    merge record and the declaration by sha256."""
    _bound(lambda: type(refusals) is list and refusals == [],
           "MET-019 E1 the record passes its checker (RE_SHAPE to RE_EXCLUSIONS)")
    _bound(lambda: all(cell["state"] != "BLOCKED" or (cell["producer"], cell["owner"], cell["nextAction"]) == (
               EXCLUSION_TABLE[name][0], EXCLUSION_TABLE[name][1],
               EXCLUSION_LOCK_ACTIONS.get(row["repository"]["id"] + "." + name, EXCLUSION_TABLE[name][2]))
               for row in record["exclusionRows"]
               for name, cell in list(row["cells"].items()) + list(row["claimDomains"].items())),
           "MET-019 E1 every BLOCKED exclusion cell takes the per-cell table")
    _bound(lambda: not [cell for row in record["rows"] + record["exclusionRows"]
                        for cell in list(row["cells"].values()) + list(row["claimDomains"].values())
                        if cell["state"] in ("QUALIFIED", "FAILED")], "MET-019 E1 no QUALIFIED or FAILED cell")
    _bound(lambda: [row["source"]["mainPin"] for row in record["exclusionRows"]
                    if row["repository"]["id"] == "control-plane"] != []
           and all(row["source"]["mainPin"] == MAIN_PIN
                   and MERGE_RECORD + " sha256 " + MERGE_RECORD_SHA256 + " " in row["source"]["note"]
                   and DECLARATION_PATH + " (sha256 " + DECLARATION_SHA256 + ")" in row["source"]["note"]
                   for row in record["exclusionRows"] if row["repository"]["id"] == "control-plane"),
           "MET-019 E1 the control plane's source pin is the R04 merge, its note citing the record and the declaration")


def validate_release_evidence_v2(packets: Any) -> None:
    """E1 over era bytes only: the record and the era checker's refusals (a packet reference resolves through the era
    reader, so the packets are not read here)."""
    _model, checker = _era_checker(RELEASE2)
    record = json.loads(_verified(RELEASE2["record"]))
    check_release_evidence_v2(record, checker.validate(record, _era_read))


def check_products(raws: Any, comparators: Any, record: Any, allowed: Any) -> None:
    """V5 on plain data (validate_met_007's form): raws maps each product id to its YAML bytes and comparators each
    product with a comparator to that comparator's bytes; record is the authority's value; allowed is R8 clause 2's
    names at slot 301 through scripts/repository_registration_299.py (None when a module refused)."""
    _bound(lambda: type(raws) is dict and list(raws) == list(PRODUCT_PACKETS) == list(PRODUCT_FACTS)
           == list(record["productPackets"]), "MET-019 V5 product set")
    _bound(lambda: type(comparators) is dict and list(comparators) == list(record["productComparators"])
           == [p for p in PRODUCT_PACKETS if PRODUCT_FACTS[p]["comparator"] is not None], "MET-019 V5 comparator set")
    for name in PRODUCT_PACKETS:
        raw, facts = raws[name], PRODUCT_FACTS[name]
        _bound(lambda: type(raw) is bytes and digest(raw) == record["productPackets"][name],
               "MET-019 V5 product bytes: " + name)
        packet = safe_load(raw.decode("utf-8"))
        _bound(lambda: packet["id"] == name and packet["repository"] == facts["repository"]
               and tuple(packet["predecessors"]) == facts["predecessors"], "MET-019 V5 product facts: " + name)
        if facts["comparator"] is None:
            _bound(lambda: facts["predecessors"] == () and name not in record["productComparators"],
                   "MET-019 V5 a product with no predecessor has no comparator: " + name)
        else:
            pin = {"packet": facts["comparator"], "sha256": record["baselinePackets"].get(facts["comparator"])}
            _bound(lambda: record["productComparators"][name] == pin and type(comparators[name]) is bytes
                   and digest(comparators[name]) == pin["sha256"] and facts["comparator"] == facts["predecessors"][-1],
                   "MET-019 V5 product comparator: " + name)
            inherited = safe_load(comparators[name].decode("utf-8"))["offlineAcceptanceCommands"]
            commands = packet["offlineAcceptanceCommands"]
            _bound(lambda: type(inherited) is list and len(inherited) > 0 and type(commands) is list
                   and [argv for argv in commands if argv in inherited] == inherited,
                   "MET-019 V5 the product keeps its comparator's commands byte-exact and in order (R13): " + name)
        _bound(lambda: type(allowed) is list and packet["repository"] in allowed,
               "MET-019 V5 R8 clause 2 admits the product's repository at slot 301: " + name)


def _allowed_names() -> Any:
    """R8 clause 2's names at slot 301 through scripts/repository_registration_299.py, the head's one call, with the 288
    and 284 modules it delegates to, each executed from its era-verified bytes; None when any of them refuses."""
    try:
        base = _era_model(REGISTRATION_284_PATH, "_met_019_registration_284")
        m288 = _era_model(REGISTRATION_288_PATH, "_met_019_registration_288")
        return _era_model(REGISTRATION_299_PATH, "_met_019_registration_299").check(
            m288, base, _verified(RULE_299_PATH), _verified(RULE_288_PATH), _verified(RULE_284_PATH),
            _verified(REGISTRATION_284_PATH), _verified(REGISTRATION_288_PATH), _verified(REGISTRATION_299_PATH),
            parse(_verified(V2_RULE_PATH)), SLOT)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError):
        return None


def validate_products() -> None:
    """V5 over the product YAMLs (bound by productPackets), K3's comparator (bound by productComparators) and the
    allowed names at slot 301."""
    record = authority()
    check_products({name: _bound_read("task-packets/%s.yaml" % name, record["productPackets"][name])
                    for name in PRODUCT_PACKETS},
                   {name: _bound_read("task-packets/%s.yaml" % pin["packet"], pin["sha256"])
                    for name, pin in record["productComparators"].items()}, record, _allowed_names())


def _era_read(path: Any) -> bytes:
    """The checker's injected reader: an era file's verified bytes; any other path is refused (a ValueError), so a
    packet reference outside the era does not resolve."""
    return _verified(path)


def check_base_files(files: Any, changed: Any, new: Any) -> None:
    """E2: the files of slots 298's, 299's and 300's members (each head's PACKET_FILES at its merge), K3's comparator
    YAML (CTRL-CLOSURE-001), the product-packet rule and R8 clause 2's 284, 288 and 299 records and modules, less
    the files this step changes, equal their base bytes, and this step's authority names none of them."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(BASE_SHA256)
           and all(type(files[path]) is bytes and digest(files[path]) == BASE_SHA256[path] for path in BASE_SHA256),
           "MET-019 E2 the base files equal their base bytes")
    _bound(lambda: type(changed) is dict and type(new) is dict and not set(BASE_SHA256) & (set(changed) | set(new)),
           "MET-019 E2 this step changes no base file")


def validate_base_files() -> None:
    record = authority()
    check_base_files({path: _verified(path) for path in BASE_FILES}, record["changedFiles"], record["newFiles"])


def validate_met_019(packets: dict[str, Any]) -> None:
    """Every era file first; then V1 (the packet's files), E1 per member in section 1's order (the checker and the
    model), E2 (the base files), E3 (the authored edits), V4 (the registry), V5 (the products) and V6 (the hunk-class
    record); last,
    this layer's canonical hunks."""
    for path in ERA_SHA256:
        _verified(path)
    validate_packet_files()
    validate_release_evidence_v2(packets)
    validate_base_files()
    validate_errata()
    validate_registry()
    validate_products()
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
            == record["validatorNormalizedSha256"], "release evidence repoint validator drift")
    paths = sorted((ROOT / "task-packets").glob("*.yaml"))
    old = set(record["baselinePackets"])
    require(len(paths) == 383
            and {path.stem for path in paths} == old | {NEW_PACKET, successor.NEW_PACKET, successor.successor.NEW_PACKET, successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS} | set(PRODUCT_PACKETS),
            "closed 383-packet catalog retaining the 330-packet checkpoint")
    packets = {}
    for path in paths:
        if path.stem in (successor.NEW_PACKET, successor.successor.NEW_PACKET, successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS):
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
            "closed source-only release-evidence-repoint packet and inherited commands")
    require(len(packet["allowedPaths"]) == len(set(packet["allowedPaths"]))
            and set(packet["allowedPaths"]) == set(record["changedFiles"])
            | set(record["newFiles"]) | {AUTHORITY_PATH, VALIDATOR_PATH,
                                         "task-packets/" + NEW_PACKET + ".yaml"}
            | {"task-packets/" + name + ".yaml" for name in PRODUCT_PACKETS},
            "unreviewed or omitted release-evidence-repoint packet path")
    for path, rule in record["changedFiles"].items():
        current = successor.historical_bytes(path, regular_bytes(path))
        require(digest(current) == rule["afterSha256"]
                and digest(historical_bytes(path, current)) == rule["beforeSha256"],
                "unreviewed current source: " + path)
    for path, expected in record["newFiles"].items():
        require(digest(successor.historical_bytes(path, regular_bytes(path))) == expected,
                "new source drift: " + path)
    validate_met_019(packets)


if __name__ == "__main__":
    validate()
    print("Release evidence repoint valid: 383 current specifications at slot 301; 330-packet checkpoint and exact 328-packet predecessor; contract reviewed.")
