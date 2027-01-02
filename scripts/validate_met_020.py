#!/usr/bin/env python3
"""Validate MET-020 (the red-team v2 id bindings, the closure's named checks and the plan rows' rider class, K = 0): V1 this packet's files by digest; E1 #276 the red-team v2 checker and model from their era bytes, the issue's substitutions refused; E1 #277 the ownership validator's named-checks rule; E1 S1 the ten plan rows' class; E2 the base files unchanged; E3 the authored edits at their named lines; V4 the registry rider; V6 the hunk-class record under v2.5."""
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
    import validate_met_021 as successor
except ImportError:
    from scripts.safe_yaml import safe_load
    from scripts import validate_met_021 as successor


ROOT = Path(__file__).resolve().parents[1]
AUTHORITY_PATH = "architecture/redteam-v2-ctrl-fixes-authority.json"
AUTHORITY_SHA256 = "d256324e788d78377406e73a243a455ceeeea0e52221cb0d3627ddf3405b0317"
VALIDATOR_PATH = "scripts/validate_met_020.py"
BASE_COMMIT = "0f8fb6f9a85435a5a542ef17ce91892b81569ad2"
NEW_PACKET = "MET-020"
PREVIOUS_PACKET = "MET-019"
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
            require(key not in result, "duplicate redteam-v2-ctrl-fixes authority member")
            result[key] = value
        return result

    def no_constant(_value: str) -> Any:
        raise ValueError("nonfinite redteam-v2-ctrl-fixes authority number")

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
        require(digest(raw) == AUTHORITY_SHA256, "redteam v2 ctrl fixes history authority digest")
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
    }, "closed redteam v2 ctrl fixes history authority")
    require(value["schemaVersion"] == "harness.planeon.ai/redteam-v2-ctrl-fixes-authority/v1"
            and value["authorityPacket"] == NEW_PACKET
            and value["acceptedBase"] == BASE_COMMIT
            and type(value["baselinePackets"]) is dict
            and len(value["baselinePackets"]) == 330
            and NEW_PACKET not in value["baselinePackets"]
            and type(value["changedFiles"]) is dict
            and type(value["newFiles"]) is dict
            and _sha(value["packetSha256"])
            and _sha(value["validatorNormalizedSha256"]),
            "accepted 330-packet base")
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
    # An exact 330-era byte string is already older than the successor layer.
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


# MET-020 (rulings: CONTRACT_302 section 2) fixes, in a K = 0 step, two earlier members and ten plan rows:
# #276, red-team v2's checker binds each required regression case to its vector id and checks each row's id
# before any lookup (GR-REDTEAM-FIXTURES-001); #277, the ownership validator runs CTRL-CLOSURE-001's named
# checks whatever the generic conformance classification says; S1, the ten merged rows of the master plan
# whose gate list names the registry rider without its class take GATE_REVIEW_PROCESS. Repository bytes are
# read only through reviewed_bytes; an era file is refused unless bound by digest on every read, a changed
# file by the authority's afterSha256. Each refusal is a pure check over the values read. Checked here: V1
# the packet's four changed files by digest; E1 #276 the red-team v2 checker and model from their era bytes
# (the pack passes, every vector replays, and the issue's substitutions and a non-string id are refused by
# their codes alone); E1 #277 the ownership validator's named-checks rule, its form read from its era bytes by
# ast.dump (the identity rule's attribute list names none of its functions); E1 S1 the plan's rows (none
# left; the ten differ from the base by the class only); E2 the base files unchanged; E3 class-other hunks
# only at the named spans, read under v2.5; V4 the registry rider; V6 the hunk-class record under v2.5.
# Last, this layer's own inverse hunks are the canonical ones.
PACKET_FILES = (
    'scripts/validate_packet_ownership.py',
    'scripts/validate_redteam_fixtures_v2.py',
    'tests/test_ctrl_closure_named_checks.py',
    'tests/test_redteam_fixtures_v2_binding.py',
)
BASE_FILES = (
    'architecture/model-weights-v2/README.md',
    'architecture/model-weights-v2/record.json',
    'architecture/model-weights-v2/schema.json',
    'architecture/model-weights-v2/vectors.json',
    'architecture/redteam-fixtures-v2/vectors.json',
    'architecture/release-evidence.json',
    'architecture/repository-registration/language-placement.json',
    'architecture/repository-registration/repositories.json',
    'architecture/repository-registration/rule-299.json',
    'docs/adr/0001-repository-boundaries.md',
    'docs/repositories/04-mas-harness-control-plane.md',
    'docs/repositories/15-mas-harness-frontend.md',
    'scripts/check_release_lock.py',
    'scripts/language_placement.py',
    'scripts/redteam_fixtures_v2.py',
    'scripts/release_evidence.py',
    'scripts/repository_registration_299.py',
    'scripts/validate_architecture.py',
    'scripts/validate_model_weights_v2.py',
    'scripts/validate_release_evidence.py',
    'task-packets/CTRL-CLOSURE-001.yaml',
    'task-packets/CTRL-CONSOLE-HONEST-001.yaml',
    'task-packets/IND-BANK-003B.yaml',
    'task-packets/UI-REPO-BOOTSTRAP-R15.yaml',
    'tests/test_ctrl_closure_ownership.py',
    'tests/test_language_placement.py',
    'tests/test_model_weights_v2.py',
    'tests/test_redteam_fixtures_v2.py',
    'tests/test_release_evidence_repoint.py',
    'tests/test_release_lock_registration.py',
)
REGISTRY_BASE_SHA256 = "e74ad972093fad69c839f7f4b2821fc4785bac21fcb67206975a9fead335faeb"
BASE_SHA256 = MappingProxyType({
    "architecture/model-weights-v2/README.md": "45b4e74543d4fb158c103ee7bf342a22290a99f85850d872077b951f52bb4d4f",
    "architecture/model-weights-v2/record.json": "2a56566d4c94b254935578484128c549c99b607a4f82bf7d298bf4c7b3f4e987",
    "architecture/model-weights-v2/schema.json": "38fb334146d815dc8c01b5db07ca86b15e59f6520b775e9d23237f2abb6244b2",
    "architecture/model-weights-v2/vectors.json": "6a6ac3f4d8e9a3eef73767c7c57bdd64150ed9f21c73158b35590320c6380242",
    "architecture/redteam-fixtures-v2/vectors.json": "c66a4669facb19f6b859addac9f10df9e3a681c2af8c341d3b718a5605922745",
    "architecture/release-evidence.json": "a54cfc8b05970fa8463071ba69e0dae016e07370c80d83d620d7d0f439c8bfe0",
    "architecture/repository-registration/language-placement.json": "6963577e666cf70aead771e529d57058ae91d1e885e723b6770b9072e52fc059",
    "architecture/repository-registration/repositories.json": "6bb5d402f18736654dfa74acd35bda56227ce4ce3256355c8751d47090da17ef",
    "architecture/repository-registration/rule-299.json": "ca12b795ff9ba4ab253134342eed3dc68266b9269e0ec688843fc1f962b5429f",
    "docs/adr/0001-repository-boundaries.md": "657a6610c87655796b776f4ca76a491a896bc63c1d951f4677531d3401ce255c",
    "docs/repositories/04-mas-harness-control-plane.md": "4c2ce005ae944d8aad7a5091d423c4a8aec5c2999fd63971869c07cba7c21c92",
    "docs/repositories/15-mas-harness-frontend.md": "20bfc8c92c8c379e033ff6b79a47da5649e6eec4015b8fd48fc013dbbaf61052",
    "scripts/check_release_lock.py": "2af4689982647253da8b0915d62e4e4654cfba2dbd56fd2a529990b38d6d3b5c",
    "scripts/language_placement.py": "806914b6aa3d2bf5f1920a2b7ed9e72ab604d7056fb62d53e591a2d37403a1dc",
    "scripts/redteam_fixtures_v2.py": "d882981078ff25bcd7ece332e72d2871f5ba29d69f07eb8332acc947cf8af85b",
    "scripts/release_evidence.py": "4a34fef2135eb07e954678ea3cb52f1fedb3ff4071e5554becbe7c6f79112a2e",
    "scripts/repository_registration_299.py": "13408289a61d3b39223e17e8788c2621ad8e9ad80f24521195de34ead40eb69d",
    "scripts/validate_architecture.py": "a4bc5e6b5dbfd4ba3e79bdff9f9620fd5fbf8c3fd21b8bbca3efea04cc8879f9",
    "scripts/validate_model_weights_v2.py": "36f9027866061677fb271ca67e192a1935271a4927d8f10513aef67ffdfc1da8",
    "scripts/validate_release_evidence.py": "7b58681be287d164b17f277fef5558cccb57235cd2876006449f45810de841d6",
    "task-packets/CTRL-CLOSURE-001.yaml": "af5e87199e964d6063bec1dc97c121fb5b6fc32249debc3e2fd08b21981e2776",
    "task-packets/CTRL-CONSOLE-HONEST-001.yaml": "bfa8a4f61dad2b85d4219551d927de01233470db374bd86b0b0e7dd0521a47a0",
    "task-packets/IND-BANK-003B.yaml": "f57e7c0bada6a1a0b1b8e6fde7fc84a5f3e4b2f2d369b6771609bf23f6ae63c3",
    "task-packets/UI-REPO-BOOTSTRAP-R15.yaml": "c495b43a1e042bc1692006b4ff5607b94a6b14d13a850f769e92a26d52464d8f",
    "tests/test_ctrl_closure_ownership.py": "05a19bdecc39aa40c33796893e5692c85259453d8a42629769b5db171fc6f2b1",
    "tests/test_language_placement.py": "e3866b4d4b09a691b64a5af8a1ce594f4b731a5bdbe49bb7a5426a101500b421",
    "tests/test_model_weights_v2.py": "d016ae79dd7e760863a29793a2e88dd1516a777f740377c2115a84a9a42aa504",
    "tests/test_redteam_fixtures_v2.py": "e38f6e6d2836e20a4adc2bcfaf771328ce4222f01657bf9ad251bb892f5e01c1",
    "tests/test_release_evidence_repoint.py": "2247e355d09a83599235e51ccb68f0023cd4f23c05168ed34f958fe8a030d39d",
    "tests/test_release_lock_registration.py": "ef9da18334959770f18217bf3186d96605a54a5eab39086e9bab1822b463acd3",
})
ERA_SHA256 = MappingProxyType({
    "architecture/model-weights-v2/README.md": "45b4e74543d4fb158c103ee7bf342a22290a99f85850d872077b951f52bb4d4f",
    "architecture/model-weights-v2/record.json": "2a56566d4c94b254935578484128c549c99b607a4f82bf7d298bf4c7b3f4e987",
    "architecture/model-weights-v2/schema.json": "38fb334146d815dc8c01b5db07ca86b15e59f6520b775e9d23237f2abb6244b2",
    "architecture/model-weights-v2/vectors.json": "6a6ac3f4d8e9a3eef73767c7c57bdd64150ed9f21c73158b35590320c6380242",
    "architecture/redteam-fixtures-v2/vectors.json": "c66a4669facb19f6b859addac9f10df9e3a681c2af8c341d3b718a5605922745",
    "architecture/redteam-fixtures/record.json": "652f172dc110e852498bf1699433a078f18e07e1fc4142824acca3d9973ff905",
    "architecture/redteam-fixtures/schema.json": "c8efa99c951236f10840776c87a1947ecb966996fa37fc6a84f4efdb695e330d",
    "architecture/redteam-fixtures/vectors.json": "3927dbf02217cb2be6661218213ba79ed41311683e19aae4eb404129a0c9ba51",
    "architecture/release-evidence.json": "a54cfc8b05970fa8463071ba69e0dae016e07370c80d83d620d7d0f439c8bfe0",
    "architecture/repository-registration/language-placement.json": "6963577e666cf70aead771e529d57058ae91d1e885e723b6770b9072e52fc059",
    "architecture/repository-registration/repositories.json": "6bb5d402f18736654dfa74acd35bda56227ce4ce3256355c8751d47090da17ef",
    "architecture/repository-registration/rule-299.json": "ca12b795ff9ba4ab253134342eed3dc68266b9269e0ec688843fc1f962b5429f",
    "architecture/review-briefs/REVIEW_BRIEF_PACKET.md": "6dcff68d7e6b01823f1740063e94910edcc159a71a6ee803f1b66c62fd06e274",
    "architecture/review-record/briefs.json": "63d512562f9fb73800120a8a8701214820527e1106495f1c7bb8b60c0848a2c6",
    "ci/chain_checkpoint.py": "8c8789073698f4e7441b6fda6e7fae8675ad9e8cdd3b30c1a4471809fdc874a0",
    "docs/adr/0001-repository-boundaries.md": "657a6610c87655796b776f4ca76a491a896bc63c1d951f4677531d3401ce255c",
    "docs/repositories/04-mas-harness-control-plane.md": "4c2ce005ae944d8aad7a5091d423c4a8aec5c2999fd63971869c07cba7c21c92",
    "docs/repositories/15-mas-harness-frontend.md": "20bfc8c92c8c379e033ff6b79a47da5649e6eec4015b8fd48fc013dbbaf61052",
    "scripts/check_release_lock.py": "2af4689982647253da8b0915d62e4e4654cfba2dbd56fd2a529990b38d6d3b5c",
    "scripts/language_placement.py": "806914b6aa3d2bf5f1920a2b7ed9e72ab604d7056fb62d53e591a2d37403a1dc",
    "scripts/redteam_fixtures.py": "6a8d2e368d5895125d618e6a2d257c03a38b84c09f89b36b25d444d8ebd42773",
    "scripts/redteam_fixtures_v2.py": "d882981078ff25bcd7ece332e72d2871f5ba29d69f07eb8332acc947cf8af85b",
    "scripts/release_evidence.py": "4a34fef2135eb07e954678ea3cb52f1fedb3ff4071e5554becbe7c6f79112a2e",
    "scripts/repository_registration_299.py": "13408289a61d3b39223e17e8788c2621ad8e9ad80f24521195de34ead40eb69d",
    "scripts/validate_architecture.py": "a4bc5e6b5dbfd4ba3e79bdff9f9620fd5fbf8c3fd21b8bbca3efea04cc8879f9",
    "scripts/validate_model_weights_v2.py": "36f9027866061677fb271ca67e192a1935271a4927d8f10513aef67ffdfc1da8",
    "scripts/validate_packet_ownership.py": "5cfb47ea72267b2648a19bdde25350ae5aeee42533e28a57a9ea31c0894fb922",
    "scripts/validate_redteam_fixtures.py": "fdeda77d86774c2fd1dc89343e215c099b38bca25c3f203a42c5f380f139d7ee",
    "scripts/validate_redteam_fixtures_v2.py": "8df20fc4907e1f36238bdc7603b580eb0ad83ee2f4d7ace409bfd9aa745831c2",
    "scripts/validate_release_evidence.py": "7b58681be287d164b17f277fef5558cccb57235cd2876006449f45810de841d6",
    "task-packets/CTRL-CLOSURE-001.yaml": "af5e87199e964d6063bec1dc97c121fb5b6fc32249debc3e2fd08b21981e2776",
    "task-packets/CTRL-CONSOLE-HONEST-001.yaml": "bfa8a4f61dad2b85d4219551d927de01233470db374bd86b0b0e7dd0521a47a0",
    "task-packets/IND-BANK-003B.yaml": "f57e7c0bada6a1a0b1b8e6fde7fc84a5f3e4b2f2d369b6771609bf23f6ae63c3",
    "task-packets/UI-REPO-BOOTSTRAP-R15.yaml": "c495b43a1e042bc1692006b4ff5607b94a6b14d13a850f769e92a26d52464d8f",
    "tests/test_ctrl_closure_named_checks.py": "f815a8027f129222d45068a36c12afa2f76e48b2c8ae0298fef89f8f946f552b",
    "tests/test_ctrl_closure_ownership.py": "05a19bdecc39aa40c33796893e5692c85259453d8a42629769b5db171fc6f2b1",
    "tests/test_language_placement.py": "e3866b4d4b09a691b64a5af8a1ce594f4b731a5bdbe49bb7a5426a101500b421",
    "tests/test_model_weights_v2.py": "d016ae79dd7e760863a29793a2e88dd1516a777f740377c2115a84a9a42aa504",
    "tests/test_redteam_fixtures_v2.py": "e38f6e6d2836e20a4adc2bcfaf771328ce4222f01657bf9ad251bb892f5e01c1",
    "tests/test_redteam_fixtures_v2_binding.py": "f069a9e0860d6c5fad8b54de02e95b87640f9b459542e4eb0426312acb836a26",
    "tests/test_release_evidence_repoint.py": "2247e355d09a83599235e51ccb68f0023cd4f23c05168ed34f958fe8a030d39d",
    "tests/test_release_lock_registration.py": "ef9da18334959770f18217bf3186d96605a54a5eab39086e9bab1822b463acd3",
})
ERRATA_LINES = MappingProxyType({
    "docs/MASTER_DEVELOPMENT_PLAN.md": ((3737, 3745), (3747, 3748)),
    "scripts/validate_packet_ownership.py": ((317, 317), (320, 320)),
    "scripts/validate_redteam_fixtures_v2.py": ((7, 7), (10, 13), (20, 20), (47, 47), (49, 49), (63, 63), (86, 86)),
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
    require(expected is not None, "MET-020 reviewed bytes are bound: " + str(path))
    require(type(raw) is bytes and digest(raw) == expected, "unreviewed MET-020 source: " + path)
    return raw


def _verified(path: str) -> bytes:
    """reviewed_bytes, checked against its era digest on every read; a path outside the era is refused before it is
    read."""
    require(type(path) is str and path in ERA_SHA256, "MET-020 reviewed bytes are bound: " + str(path))
    return _era_bytes(path, reviewed_bytes(path))


def _bound_read(path: str, expected: Any) -> bytes:
    """reviewed_bytes of a file named by an era-verified record, checked against the digest that record gives it."""
    require(type(path) is str and _sha(expected), "MET-020 bound read: " + str(path))
    _path(path)
    raw = reviewed_bytes(path)
    require(type(raw) is bytes and digest(raw) == expected, "MET-020 bound file drift: " + path)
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
           "the registry differs from the base by exactly the MET-020 packet rider, pinning the generic packet "
           "brief")


def validate_registry() -> None:
    """V4 over briefs.json and the generic packet brief."""
    check_registry(_verified(REGISTRY_PATH), {PACKET_BRIEF: _verified(PACKET_BRIEF)})


def check_packet_files(files: Any) -> None:
    """V1: the packet's files are exactly these, and each one's bytes equal the sha256 pinned for it."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(PACKET_FILES) and len(files) == len(PACKET_FILES),
           "MET-020 V1 the packet files are exactly the four")
    for path in PACKET_FILES:
        _bound(lambda: type(files[path]) is bytes and digest(files[path]) == ERA_SHA256[path],
               "MET-020 V1 a packet file's bytes equal its pinned digest: " + path)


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
           "MET-020 V6 the hunk-class record is closed and names this layer's authority")
    _bound(lambda: record["hunkClassVocabulary"] == list(HUNK_VOCABULARY)
           and record["hunkClassRuleSha256"] == HUNK_RULE_SHA256 == rule_sha,
           "MET-020 V6 the hunk-class record's vocabulary and rule digest are v2.5's")
    _bound(lambda: type(record["hunkClassContext"]) is dict and set(record["hunkClassContext"]) == set(HUNK_CONTEXT)
           and record["hunkClassContext"] == {"newPacket": NEW_PACKET, "prevValidator": HUNK_CONTEXT["prevValidator"],
                                              "prevTest": HUNK_CONTEXT["prevTest"], "steps": [1, 1], "countPairs": []},
           "MET-020 V6 the hunk-class record's context is this step's names")
    classes = record.get("classes") if type(record) is dict else None
    _bound(lambda: type(changed) is dict and type(classes) is dict and set(classes) == set(changed)
           and all(type(classes[p]) is list and all(type(c) is str for c in classes[p])
                   and len(classes[p]) == len(changed[p].get("reverseHunks", [])) for p in changed),
           "MET-020 V6 the hunk-class record lists one class per hunk for exactly the changed files")
    for path, entry in changed.items():
        seen = set()
        for position, (cls, hunk) in enumerate(zip(classes[path], entry.get("reverseHunks", []))):
            _bound(lambda: cls in HUNK_VOCABULARY and cls == classify(
                path, afters[path], hunk["at"], _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"]), context,
                seen=seen),
                   "MET-020 V6 a recorded class re-checks by position: %s hunk %d" % (path, position))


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
           "MET-020 E3 class-other hunks fall only on the named files")
    for path, spans in ERRATA_LINES.items():
        _bound(lambda: "other" in classes[path] and type(befores[path]) is bytes,
               "MET-020 E3 the named file carries its authored hunk: " + path)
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
                       "MET-020 E3 an authored hunk lies at its named lines: %s hunk %d" % (path, position))


def validate_errata() -> None:
    """E3 over the hunk-class record (bound by its newFiles digest) and each named file's before bytes, projected back
    through this layer's own hunks from its afterSha256-bound bytes."""
    record = authority()
    side = _parsed(_bound_read(HUNK_RECORD_PATH, record["newFiles"].get(HUNK_RECORD_PATH)))
    befores = {path: _undo_this_layer(path, _bound_read(path, record["changedFiles"][path]["afterSha256"]))
               for path in ERRATA_LINES if path in record["changedFiles"]}
    check_errata(side.get("classes") if type(side) is dict else None, record["changedFiles"], befores)


MEMBERS = (                                     # CONTRACT_302 section 3a's member with a checker (#276)
    MappingProxyType({"item": "GR-REDTEAM-FIXTURES-001", "module": "redteam_fixtures_v2",
                      "model": "scripts/redteam_fixtures_v2.py", "modelName": "_met_020_redteam_fixtures_v2",
                      "checker": "scripts/validate_redteam_fixtures_v2.py", "checkerName": "_met_020_validate_redteam_fixtures_v2",
                      "record": "architecture/redteam-fixtures/record.json", "vectors": "architecture/redteam-fixtures-v2/vectors.json",
                      "schema": "architecture/redteam-fixtures/schema.json",
                      "bases": (("redteam_fixtures", "scripts/redteam_fixtures.py"),
                                ("validate_redteam_fixtures", "scripts/validate_redteam_fixtures.py"))}),
)
REDTEAM2 = MEMBERS[0]
SUBSTITUTIONS = MappingProxyType({             # #276: each refused by its code alone (the issue's)
    "the positive control as RT2-N1": "GRRT2_VECTOR",
    "RT2-N3's input as RT2-N1's": "GRRT2_VECTOR",
    "an array id": "GRRT2_SHAPE",
    "an object id": "GRRT2_SHAPE",
})
OWNERSHIP_PATH = "scripts/validate_packet_ownership.py"
CLOSURE_PACKET = "CTRL-CLOSURE-001"
GENERIC_PREDICATE = "is_generic_conformance_consumer"
CLOSURE_DIAGNOSTICS = (                         # #277: the named branch's diagnostics (section 3b)
    "CTRL-CLOSURE-001 must target mas-harness-control-plane",
    "CTRL-CLOSURE-001 must depend only on CTRL-TRANSPORT-002A",
    "CTRL-CLOSURE-001 path authority is not the closed re-run declaration",
    "CTRL-CLOSURE-001 closed re-run packets are not in the catalog for mas-harness-control-plane",
    "CTRL-CLOSURE-001 Make targets are not the closed verified re-run set",
)
PLAN_PATH = "docs/MASTER_DEVELOPMENT_PLAN.md"
S1_ROWS = (                                     # S1: the hub's named rows (section 3d)
    "MET-PERF-050",
    "MET-009",
    "MET-010",
    "MET-011",
    "MET-012",
    "MET-013",
    "MET-014",
    "MET-015",
    "MET-016",
    "MET-018",
)
S1_ANCHOR = "gate material (the registry rider, "
S1_FIXED = "gate material (the registry rider (GATE_REVIEW_PROCESS), "
SLOT = 302
HUNK_RECORD_PATH = "architecture/chain-checkpoint/hunk-classes/302.json"
READER_NAME = "_met_020_chain_checkpoint"
HUNK_CONTEXT = MappingProxyType({"newPacket": NEW_PACKET, "prevValidator": "scripts/validate_met_019.py",
                                 "prevTest": "tests/test_met_019.py", "steps": (1, 1), "countPairs": ()})


def _era_checker(member: Any) -> tuple:
    """A member's model and checker, each executed from its era-verified bytes (no import from this layer); the
    checker's imports of the model, and of a base model the member names, resolve to the era copies: under `scripts`
    (CONTRACT_295 4a N2) and under their bare names (ORC-295-C2-Q1 (a)), the same objects. Each base runs with the
    bases listed before it injected, the model with all of them (CONTRACT_296 4a difference 1 (ii); BUILD_PLAN_296
    ERR-4), and a member with no model gets its checker alone with its bases (difference 1 (i))."""
    era = {}

    def injected() -> dict | None:
        return dict(era, scripts=types.SimpleNamespace(**era)) if era else None
    for name, path in member["bases"]:
        era[name] = _era_model(path, "_met_020_" + name, injected())
    model = None
    if member["model"] is not None:
        model = _era_model(member["model"], member["modelName"], injected())
        era[member["module"]] = model
    checker = _era_model(member["checker"], member["checkerName"], injected())
    return model, checker


def check_redteam_bindings(vectors: Any, refusals: Any, replayed: Any, substituted: Any) -> None:
    """E1 #276 (GR-REDTEAM-FIXTURES-001's v2 checker; CONTRACT_302 r1 3a): the v2 vectors and model pass the era checker
    (GRRT2_SHAPE to GRRT2_VECTOR) over this era's bytes, v1's pinned files read as its bases, and every vector replays
    through the era model to its expectation (MET-018's E1); and the head itself bounds the id bindings over copies of
    the vectors it edits in memory: each substitution of SUBSTITUTIONS (the issue's two, a case replaced under a kept id
    and title, and two ids that are not strings) is refused by its code alone."""
    _bound(lambda: type(refusals) is list and refusals == [],
           "MET-020 E1 red-team v2 passes its checker (GRRT2_SHAPE to GRRT2_VECTOR)")
    _bound(lambda: type(vectors) is dict and type(vectors["cases"]) is list and len(vectors["cases"]) > 0
           and type(replayed) is list and len(replayed) == len(vectors["cases"]) and all(ok is True for ok in replayed),
           "MET-020 E1 every red-team v2 vector replays through its era model to its expectation")
    _bound(lambda: type(substituted) is dict and sorted(substituted) == sorted(SUBSTITUTIONS)
           and all(type(substituted[name]) is list and [row[0] for row in substituted[name]] == [SUBSTITUTIONS[name]]
                   for name in SUBSTITUTIONS),
           "MET-020 E1 each substitution of a bound case is refused by its code alone (#276)")


def _substituted(vectors: Any, name: str) -> Any:
    """The era reader over a copy of the v2 vectors with one substitution of SUBSTITUTIONS made in RT2-N1 (the
    positive control's input, expectation and polarity; RT2-N3's input; its id as an array or an object); every other
    path reads its era bytes."""
    cases = [dict(case) for case in vectors["cases"]]
    by_id = {case["id"]: case for case in cases}
    if name == "the positive control as RT2-N1":
        by_id["RT2-N1"].update(input=by_id["RT2-P1"]["input"], expect=by_id["RT2-P1"]["expect"], polarity="positive")
    elif name == "RT2-N3's input as RT2-N1's":
        by_id["RT2-N1"].update(input=by_id["RT2-N3"]["input"])
    else:
        by_id["RT2-N1"].update(id=["RT2-N1"] if name == "an array id" else {"id": "RT2-N1"})
    raw = json.dumps(dict(vectors, cases=cases)).encode("utf-8")
    return lambda path: raw if path == REDTEAM2["vectors"] else _era_read(path)


def validate_redteam_bindings(packets: Any) -> None:
    """E1 #276 over era bytes only: the era checker's refusals through the era reader, each vector's replay, and the
    checker's refusals over each substitution (the packets are not read here)."""
    model, checker = _era_checker(REDTEAM2)
    vectors = json.loads(_verified(REDTEAM2["vectors"]))
    check_redteam_bindings(vectors, checker.check(_era_read), [model.replay(case)[0] for case in vectors["cases"]],
                           {name: checker.check(_substituted(vectors, name)) for name in SUBSTITUTIONS})


def _closure_compare(op: str) -> str:
    """The ast dump of the comparison `packet_id <op> CLOSURE_PACKET`."""
    return ast.dump(ast.parse("packet_id %s %s" % (op, json.dumps(CLOSURE_PACKET)), mode="eval").body)


def check_closure_named_checks(tree: Any) -> None:
    """E1 #277 (CONTRACT_302 r1 3b), over the ownership validator's era bytes parsed by ast. The chain identity rule's
    attribute list names none of the validator's functions and none of the node classes BoolOp, If, Or and NotEq, so
    the head bounds the rule's form through ast.dump: the generic conformance predicate is assigned once, a
    conjunction with no disjunct anywhere in it, holding the conjunct `packet_id != CTRL-CLOSURE-001` once, so for that
    id the generic branch never runs; the branch after it is an if keyed by `packet_id == CTRL-CLOSURE-001`, and it
    holds the named diagnostics."""
    assigned = lambda: [node for node in ast.walk(tree) if isinstance(node, ast.Assign) and len(node.targets) == 1
                        and isinstance(node.targets[0], ast.Name) and node.targets[0].id == GENERIC_PREDICATE]
    if_type = type(ast.parse("if x:\n    pass\n").body[0])     # ast's if class, read without its name
    branches = lambda: [node for node in ast.walk(tree) if type(node) is if_type and isinstance(node.test, ast.Name)
                        and node.test.id == GENERIC_PREDICATE]
    _bound(lambda: len(assigned()) == 1 and ast.dump(assigned()[0].value).startswith("BoolOp(op=And(), values=[")
           and "op=Or()" not in ast.dump(assigned()[0].value)
           and [ast.dump(value) for value in assigned()[0].value.values].count(_closure_compare("!=")) == 1,
           "MET-020 E1 the generic conformance predicate excludes CTRL-CLOSURE-001 (#277)")
    _bound(lambda: len(branches()) == 1 and len(branches()[0].orelse) == 1
           and type(branches()[0].orelse[0]) is if_type
           and ast.dump(branches()[0].orelse[0].test) == _closure_compare("==")
           and tuple(node.value for node in ast.walk(branches()[0].orelse[0]) if isinstance(node, ast.Constant)
                     and type(node.value) is str
                     and node.value.startswith(CLOSURE_PACKET + " ")) == CLOSURE_DIAGNOSTICS,
           "MET-020 E1 the branch after the generic one is keyed by CTRL-CLOSURE-001 and holds its named checks")


def validate_closure_named_checks(packets: Any) -> None:
    """E1 #277 over era bytes only: the ownership validator's verified bytes, parsed (the packets are not read here)."""
    check_closure_named_checks(ast.parse(_verified(OWNERSHIP_PATH)))


def _gate_list(row: Any) -> str:
    """A plan row's gate list: the text inside its "gate material (...)", parentheses balanced; "" without one."""
    start = row.find("gate material (")
    if start < 0:
        return ""
    depth, begin = 0, start + len("gate material ")
    for stop in range(begin, len(row)):
        depth += {"(": 1, ")": -1}.get(row[stop], 0)
        if depth == 0:
            return row[begin + 1:stop]
    return ""


def _s1_rows(raw: Any) -> list:
    """S1's parse (CONTRACT_302 r1 3d): the merged rows ("- [x] ") whose gate list names the registry rider without its
    class GATE_REVIEW_PROCESS beside ci/parallel_suite_weights.json's class GATE_CI."""
    return [row for row in raw.decode("utf-8").split("\n") if row.startswith("- [x] ")
            and "the registry rider" in _gate_list(row) and "GATE_REVIEW_PROCESS" not in _gate_list(row)
            and "ci/parallel_suite_weights.json (GATE_CI" in _gate_list(row)]


def check_plan_rows(before: Any, after: Any) -> None:
    """E1 S1 (the hub's scope line; CONTRACT_302 r1 3d), over the plan's base bytes and its bytes here: at the base the
    parse is exactly S1_ROWS, in order; here it is empty; and each named row differs from its base row only by the
    class, S1_ANCHOR -> S1_FIXED, once."""
    rows = lambda raw, packet: [row for row in raw.decode("utf-8").split("\n")
                                if row.startswith("- [x] ") and " / " + packet + " \u00b7 " in row]
    _bound(lambda: len(_s1_rows(before)) == len(S1_ROWS) and [packet for row in _s1_rows(before) for packet in S1_ROWS
                                                              if " / " + packet + " \u00b7 " in row] == list(S1_ROWS),
           "MET-020 E1 S1 at the base the parse is exactly the named rows")
    _bound(lambda: _s1_rows(after) == [], "MET-020 E1 S1 no merged plan row names the rider without its class")
    _bound(lambda: all(len(rows(before, packet)) == 1 and len(rows(after, packet)) == 1
                       and rows(before, packet)[0].count(S1_ANCHOR) == 1
                       and rows(before, packet)[0].replace(S1_ANCHOR, S1_FIXED) == rows(after, packet)[0]
                       for packet in S1_ROWS),
           "MET-020 E1 S1 each named row takes the class and nothing else")


def validate_plan_rows() -> None:
    """E1 S1 over the plan's afterSha256-bound bytes and its base bytes, projected back through this layer's hunks."""
    record = authority()
    after = _bound_read(PLAN_PATH, record["changedFiles"][PLAN_PATH]["afterSha256"])
    check_plan_rows(_undo_this_layer(PLAN_PATH, after), after)


def _era_read(path: Any) -> bytes:
    """The checker's injected reader: an era file's verified bytes; any other path is refused (a ValueError), so a
    packet reference outside the era does not resolve."""
    return _verified(path)


def check_base_files(files: Any, changed: Any, new: Any) -> None:
    """E2: the files of slots 299's, 300's and 301's members (each head's PACKET_FILES at its merge; 300's red-team
    v2 model and vectors and both members' earlier tests among them), less the files this step changes, equal
    their base bytes, and this step's authority names none of them."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(BASE_SHA256)
           and all(type(files[path]) is bytes and digest(files[path]) == BASE_SHA256[path] for path in BASE_SHA256),
           "MET-020 E2 the base files equal their base bytes")
    _bound(lambda: type(changed) is dict and type(new) is dict and not set(BASE_SHA256) & (set(changed) | set(new)),
           "MET-020 E2 this step changes no base file")


def validate_base_files() -> None:
    record = authority()
    check_base_files({path: _verified(path) for path in BASE_FILES}, record["changedFiles"], record["newFiles"])


def validate_met_020(packets: dict[str, Any]) -> None:
    """Every era file first; then V1 (the packet's files), E1 per member in section 3's order (#276's checker and
    model, #277's validator, S1's plan rows), E2 (the base files), E3 (the authored edits), V4 (the registry) and V6
    (the hunk-class record); last, this layer's canonical hunks."""
    for path in ERA_SHA256:
        _verified(path)
    validate_packet_files()
    validate_redteam_bindings(packets)
    validate_closure_named_checks(packets)
    validate_plan_rows()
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
            == record["validatorNormalizedSha256"], "redteam v2 ctrl fixes validator drift")
    paths = sorted((ROOT / "task-packets").glob("*.yaml"))
    old = set(record["baselinePackets"])
    require(len(paths) == 383
            and {path.stem for path in paths} == old | {NEW_PACKET, successor.NEW_PACKET, successor.successor.NEW_PACKET, successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS},
            "closed 383-packet catalog retaining the 331-packet checkpoint")
    packets = {}
    for path in paths:
        if path.stem in (successor.NEW_PACKET, successor.successor.NEW_PACKET, successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS):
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
            "closed source-only redteam-v2-ctrl-fixes packet and inherited commands")
    require(len(packet["allowedPaths"]) == len(set(packet["allowedPaths"]))
            and set(packet["allowedPaths"]) == set(record["changedFiles"])
            | set(record["newFiles"]) | {AUTHORITY_PATH, VALIDATOR_PATH,
                                         "task-packets/" + NEW_PACKET + ".yaml"},
            "unreviewed or omitted redteam-v2-ctrl-fixes packet path")
    for path, rule in record["changedFiles"].items():
        current = successor.historical_bytes(path, regular_bytes(path))
        require(digest(current) == rule["afterSha256"]
                and digest(historical_bytes(path, current)) == rule["beforeSha256"],
                "unreviewed current source: " + path)
    for path, expected in record["newFiles"].items():
        require(digest(successor.historical_bytes(path, regular_bytes(path))) == expected,
                "new source drift: " + path)
    validate_met_020(packets)


if __name__ == "__main__":
    validate()
    print("Redteam v2 ctrl fixes valid: 383 current specifications at slot 302; 331-packet checkpoint and exact 330-packet predecessor; contract reviewed.")
