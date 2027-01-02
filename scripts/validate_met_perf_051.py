#!/usr/bin/env python3
"""Validate MET-PERF-051 (a K = 0 step with one part: ci/pytest_diagnostics.py writes one diagnostic record for each passed test, record version 3): the commands are the predecessor's; V1 this packet's seven files by digest; V2 the four changed ones give their older bytes back; E2 the base files unchanged, the module's seven neighbours among them; E3 the authored edits, exactly one at each named span; V4 the registry rider; V6 the hunk-class record under v2.5."""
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
    import validate_met_perf_052 as successor
except ImportError:
    from scripts.safe_yaml import safe_load
    from scripts import validate_met_perf_052 as successor


ROOT = Path(__file__).resolve().parents[1]
AUTHORITY_PATH = "architecture/one-record-authority.json"
AUTHORITY_SHA256 = "6bae8266efb1213c4a3cba25ec292a192be02053966c01f0d87549544bcfbf3e"
VALIDATOR_PATH = "scripts/validate_met_perf_051.py"
BASE_COMMIT = "e3c23c533823de3dea7981d4617a1d7fd2484874"
NEW_PACKET = "MET-PERF-051"
PREVIOUS_PACKET = "MET-036"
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
            require(key not in result, "duplicate one-record authority member")
            result[key] = value
        return result

    def no_constant(_value: str) -> Any:
        raise ValueError("nonfinite one-record authority number")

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
        require(digest(raw) == AUTHORITY_SHA256, "one record history authority digest")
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
    }, "closed one record history authority")
    require(value["schemaVersion"] == "harness.planeon.ai/one-record-authority/v1"
            and value["authorityPacket"] == NEW_PACKET
            and value["acceptedBase"] == BASE_COMMIT
            and type(value["baselinePackets"]) is dict
            and len(value["baselinePackets"]) == 354
            and NEW_PACKET not in value["baselinePackets"]
            and type(value["changedFiles"]) is dict
            and type(value["newFiles"]) is dict
            and _sha(value["packetSha256"])
            and _sha(value["validatorNormalizedSha256"]),
            "accepted 354-packet base")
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
    # An exact 354-era byte string is already older than the successor layer.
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


# MET-PERF-051 (rulings: CONTRACT_319 section 2) has one part in a K = 0 step. ci/pytest_diagnostics.py writes one PASSED record
# for each test whose setup, call and teardown passed; every other phase keeps its own END record. The record version is 3, and
# no cap changes. Repository bytes are read only through reviewed_bytes; an era file is refused unless bound by digest on every
# read. Each refusal is a pure check over the values read. Checked here: the commands (validate() asks for exactly the
# predecessor's list, as it is, and for the list's pinned digest); V1 the packet's seven files by digest, four changed and three
# new; V2 this layer's reverse hunks give the four changed ones their older bytes back, by their own pinned digests; E2 the base
# files unchanged: the earlier members' files and the module's seven neighbours; E3 class-other hunks exactly at the named spans,
# one at each, read under v2.5; V4 the registry rider; V6 the hunk-class record under v2.5. Last, this layer's own inverse hunks
# are the canonical ones. No check reads the module's syntax tree: its digest covers its limits and its record version, and the
# packet's own tests ask for its behaviour. The older checkers of MET-PERF-041 and MET-PERF-043 hold the older module and tests by
# digest; they read them through historical_bytes, so no guard byte of theirs changes.
PACKET_FILES = (
    'architecture/diagnostic-one-record/README.md',
    'architecture/diagnostic-one-record/limits.json',
    'ci/pytest_diagnostics.py',
    'tests/test_diagnostic_repair.py',
    'tests/test_met_perf_043_oracle.py',
    'tests/test_met_perf_051_one_record_oracle.py',
    'tests/test_pytest_diagnostics.py',
)
BASE_FILES = (
    'architecture/artifact-edges/README-v14.md',
    'architecture/artifact-edges/README-v15.md',
    'architecture/artifact-edges/operator-harness-engineering-v14.json',
    'architecture/artifact-edges/operator-harness-engineering-v15.json',
    'architecture/broker-worker-channel/README.md',
    'architecture/broker-worker-channel/channel.schema.json',
    'architecture/broker-worker-channel/status.json',
    'architecture/broker-worker-channel/vectors.json',
    'architecture/diagnostic-caps/README.md',
    'architecture/diagnostic-caps/limits.json',
    'architecture/diagnostic-end-only/README.md',
    'architecture/diagnostic-end-only/boundaries.json',
    'architecture/host-interface-amendment-he6/HOST_INTERFACE_SPEC.md',
    'architecture/host-interface-amendment-he6/README.md',
    'architecture/host-interface-amendment-he6/amendment.json',
    'architecture/host-interface-amendment-he6/status.json',
    'architecture/i05-gate-channel-v5/README.md',
    'architecture/i05-gate-channel-v5/coverage.json',
    'architecture/i05-gate-channel-v5/status.json',
    'architecture/i05-gate-channel-v5/vectors.json',
    'architecture/suite-weights-318-inputs.json',
    'ci/chain_checkpoint.py',
    'ci/parallel_suite.py',
    'ci/parallel_suite_weights.json',
    'conftest.py',
    'docs/alpha-2/PARALLEL_SUITE_PERF035.md',
    'docs/repositories/01-mas-harness-contracts.md',
    'docs/repositories/03-mas-harness-industry-packs.md',
    'scripts/broker_worker_transcript.py',
    'scripts/host_interface_amendment_v5.py',
    'scripts/i05_gate_channel_v5.py',
    'scripts/run_validator.py',
    'scripts/validate_edge_record_v14.py',
    'scripts/validate_edge_record_v15.py',
    'scripts/validate_host_interface_he6.py',
    'scripts/validate_i05_gate_channel_v5.py',
    'task-packets/CON-TRANSPORT-001.yaml',
    'task-packets/IND-BANK-003C.yaml',
    'tests/test_edge_record_v14.py',
    'tests/test_edge_record_v15.py',
    'tests/test_host_interface_he6.py',
    'tests/test_i05_gate_channel_v5.py',
    'tests/test_linux_gate_by_repository.py',
    'tests/test_run_validator.py',
)
REGISTRY_BASE_SHA256 = "50e665c27a2dba7c97c1eea6e33586c4b6c40172b6e209904fa9cd239db5d685"
BASE_SHA256 = MappingProxyType({
    "architecture/artifact-edges/README-v14.md": "1e646936b1d6cc69eef20db57f22796d411a769747cc3cd49383255b2ce62b10",
    "architecture/artifact-edges/README-v15.md": "72d97ca9a81f2283850df5f947a31b6bec3afbd113777942366fd75ef3c6ee6c",
    "architecture/artifact-edges/operator-harness-engineering-v14.json": "a1e5d7d0b872de322cb5fa69872e01cf0d0071f850af37a68c7e1e71cebcdd69",
    "architecture/artifact-edges/operator-harness-engineering-v15.json": "818647f3d2daa03f3ddc03a43c4587d62c82104d1f0e5208e526ee1f2754b3eb",
    "architecture/broker-worker-channel/README.md": "7b1192201562d092fe8da61241ec0f81dbb9d4405e32939758895d4170aec193",
    "architecture/broker-worker-channel/channel.schema.json": "80426050c22fb760b466c5aff30ef721fe0b6fe11bcaeef502c23450da33efcc",
    "architecture/broker-worker-channel/status.json": "5b0fb63227f7f8705a30cea5d02b5e3b80b14845425f5b4de541c5612f9d7c30",
    "architecture/broker-worker-channel/vectors.json": "96aeb3afb1593ae9f0b0d2fe2ef2f94256a4eb54cc9a565177ddac23e219ea6e",
    "architecture/diagnostic-caps/README.md": "8216ec1b3e12bbce15fead83884517251db77d3034ee63e7a92c24591f4af4bf",
    "architecture/diagnostic-caps/limits.json": "5b95b1a42bc15a4de3a8f74e7520ee09da94a15ddd00ef2e8da2c738ca4f0a2c",
    "architecture/diagnostic-end-only/README.md": "8cfcf561f55bea00b7ac970ef4baa1e48798dfde731aadc88c39456e49e10965",
    "architecture/diagnostic-end-only/boundaries.json": "973dd3b6f843d8a83e2fcc0cc600aa1013a4d23c6363aa5636437594c525b792",
    "architecture/host-interface-amendment-he6/HOST_INTERFACE_SPEC.md": "156113f29b93a7c5cd48083cfa195291e60bf7ecc703476be6e2ce41417b290c",
    "architecture/host-interface-amendment-he6/README.md": "36ff9e3efc273acbddbc91e9a126a84483ac25d666ec457b212be7e5783cb4e7",
    "architecture/host-interface-amendment-he6/amendment.json": "a1449ebc986c2e2ffbe87b95a29b19f99d01f74576e920e748350a889a5c2290",
    "architecture/host-interface-amendment-he6/status.json": "f7f2b92f7c31eb2ddb9168ad8f491ece60b428d9613d8497a3409338b9e1dc7c",
    "architecture/i05-gate-channel-v5/README.md": "1c301d53ae03734e2a9b1023ddc7c156f530515bbc49482dccb56da19458dfb6",
    "architecture/i05-gate-channel-v5/coverage.json": "4dba79279868689f7d130d3ffa40c73c3f791e76dbc13e52f0c82a06260156b2",
    "architecture/i05-gate-channel-v5/status.json": "ae6a8688373eabcf189779439a789ff918cf1c9bebcd43ec9c5a72749f7fef1d",
    "architecture/i05-gate-channel-v5/vectors.json": "5ef9725e6331ffeae69dce5b20a57c8d7aba3425d37ee55aa5a6fa00cd910e52",
    "architecture/suite-weights-318-inputs.json": "fc015be967782c3a1a7d1f420bfc9fe7ad3896cf933be9a7f3ebd2d34f397dd2",
    "ci/chain_checkpoint.py": "8c8789073698f4e7441b6fda6e7fae8675ad9e8cdd3b30c1a4471809fdc874a0",
    "ci/parallel_suite.py": "3781c13371a31363cecc13dd381c80f8532a78488b2c412ebc4e85c38bf99cd3",
    "ci/parallel_suite_weights.json": "8edb9776a4364a9fe8f2fb99677b96e41debc9cfdf8cc60fb3171547f036b07c",
    "conftest.py": "ca9230511c1c4c14aed3099fb82733900491893c70538b644a3f4d33aa304fad",
    "docs/alpha-2/PARALLEL_SUITE_PERF035.md": "2bbaf6640057580497db7121838578138280e0d1b1d983da06e1251f8d5a4a45",
    "docs/repositories/01-mas-harness-contracts.md": "f6b1c5b1ce040e8648558184769a92ba758381b297578ad7a090d6a1a3817822",
    "docs/repositories/03-mas-harness-industry-packs.md": "ccad3a4070a8aa03d4fd5721e1202fe3b16add03e25b34634eec847ec34eca49",
    "scripts/broker_worker_transcript.py": "e866c497fbf11e62dcac3e3e8bdfb58589ad53a76f82b8c2abd2b8f6e9148da8",
    "scripts/host_interface_amendment_v5.py": "c2a8765be161a6f96694fdcee260c881ebab547fffeff29569eba828ef53b657",
    "scripts/i05_gate_channel_v5.py": "96bf10869511b1f93647134078369a357f3d1641b7d7ea3a0a20bb686aac3a1c",
    "scripts/run_validator.py": "5ec78da2a8d3b6cc0e59aa9059c0f91d219840d58b9366e7e2685f794fef0651",
    "scripts/validate_edge_record_v14.py": "00fdfbeeb9799dbfa1bcff915f57659a1e6e3eac99604aec3dada41bf67fc041",
    "scripts/validate_edge_record_v15.py": "811f1731cd90eaff19d2ac003b0ca3ab3bc4803a7f527a689d8785e1a3165c88",
    "scripts/validate_host_interface_he6.py": "d1b9f0cfbe87fdbcd77c80bf1a2da6a6157565ebc82a39651496888496fa2a59",
    "scripts/validate_i05_gate_channel_v5.py": "a7a506f8707a72f5aeeeb9f5c2e29cb71223c1f5f90a5c8735d0e49593cd4929",
    "task-packets/CON-TRANSPORT-001.yaml": "96d3a53bc70d9bfc61ca818c5359dce087f2cf4e66d6d079c6d3abde2ff23b8d",
    "task-packets/IND-BANK-003C.yaml": "d2a5850ef3f1813dd93c103de4d7d4913a2910f39f0f7ae3486f18aa935157e2",
    "tests/test_edge_record_v14.py": "e186c3fd429cbab76c8fff30b50cb8632e252b28f644473c0a547e23bb96fe3d",
    "tests/test_edge_record_v15.py": "c73164965974c479f469506f8ddb97622b4f5abc9360e2cc65ee5412d17e0402",
    "tests/test_host_interface_he6.py": "f6b8339e6e3279881630be8f27e2cc211aed1f8e8fc1e210da14c45535a818f9",
    "tests/test_i05_gate_channel_v5.py": "4d850db3b34c15102522b4912d9afda9495a28fe2055fa5ef6627bc044a6dfab",
    "tests/test_linux_gate_by_repository.py": "b11848f1824862fd050fcf19bde9699acb672063737949d12fe24f931d423d8b",
    "tests/test_run_validator.py": "0e7fa30e150a6933a079e719ccdded22d8be76e15258e684234d2ada0df5e580",
})
ERA_SHA256 = MappingProxyType({
    "architecture/artifact-edges/README-v14.md": "1e646936b1d6cc69eef20db57f22796d411a769747cc3cd49383255b2ce62b10",
    "architecture/artifact-edges/README-v15.md": "72d97ca9a81f2283850df5f947a31b6bec3afbd113777942366fd75ef3c6ee6c",
    "architecture/artifact-edges/operator-harness-engineering-v14.json": "a1e5d7d0b872de322cb5fa69872e01cf0d0071f850af37a68c7e1e71cebcdd69",
    "architecture/artifact-edges/operator-harness-engineering-v15.json": "818647f3d2daa03f3ddc03a43c4587d62c82104d1f0e5208e526ee1f2754b3eb",
    "architecture/broker-worker-channel/README.md": "7b1192201562d092fe8da61241ec0f81dbb9d4405e32939758895d4170aec193",
    "architecture/broker-worker-channel/channel.schema.json": "80426050c22fb760b466c5aff30ef721fe0b6fe11bcaeef502c23450da33efcc",
    "architecture/broker-worker-channel/status.json": "5b0fb63227f7f8705a30cea5d02b5e3b80b14845425f5b4de541c5612f9d7c30",
    "architecture/broker-worker-channel/vectors.json": "96aeb3afb1593ae9f0b0d2fe2ef2f94256a4eb54cc9a565177ddac23e219ea6e",
    "architecture/diagnostic-caps/README.md": "8216ec1b3e12bbce15fead83884517251db77d3034ee63e7a92c24591f4af4bf",
    "architecture/diagnostic-caps/limits.json": "5b95b1a42bc15a4de3a8f74e7520ee09da94a15ddd00ef2e8da2c738ca4f0a2c",
    "architecture/diagnostic-end-only/README.md": "8cfcf561f55bea00b7ac970ef4baa1e48798dfde731aadc88c39456e49e10965",
    "architecture/diagnostic-end-only/boundaries.json": "973dd3b6f843d8a83e2fcc0cc600aa1013a4d23c6363aa5636437594c525b792",
    "architecture/diagnostic-one-record/README.md": "28be5c9add259c3090b979b779aa8404b41a6860356f40447306382b262adebf",
    "architecture/diagnostic-one-record/limits.json": "5880909cba821af22022e353f28ce8627cd9e0155188f8feb746a5324f21d424",
    "architecture/host-interface-amendment-he6/HOST_INTERFACE_SPEC.md": "156113f29b93a7c5cd48083cfa195291e60bf7ecc703476be6e2ce41417b290c",
    "architecture/host-interface-amendment-he6/README.md": "36ff9e3efc273acbddbc91e9a126a84483ac25d666ec457b212be7e5783cb4e7",
    "architecture/host-interface-amendment-he6/amendment.json": "a1449ebc986c2e2ffbe87b95a29b19f99d01f74576e920e748350a889a5c2290",
    "architecture/host-interface-amendment-he6/status.json": "f7f2b92f7c31eb2ddb9168ad8f491ece60b428d9613d8497a3409338b9e1dc7c",
    "architecture/i05-gate-channel-v5/README.md": "1c301d53ae03734e2a9b1023ddc7c156f530515bbc49482dccb56da19458dfb6",
    "architecture/i05-gate-channel-v5/coverage.json": "4dba79279868689f7d130d3ffa40c73c3f791e76dbc13e52f0c82a06260156b2",
    "architecture/i05-gate-channel-v5/status.json": "ae6a8688373eabcf189779439a789ff918cf1c9bebcd43ec9c5a72749f7fef1d",
    "architecture/i05-gate-channel-v5/vectors.json": "5ef9725e6331ffeae69dce5b20a57c8d7aba3425d37ee55aa5a6fa00cd910e52",
    "architecture/review-briefs/REVIEW_BRIEF_PACKET.md": "6dcff68d7e6b01823f1740063e94910edcc159a71a6ee803f1b66c62fd06e274",
    "architecture/review-record/briefs.json": "f8b0ff021ccdb0cd11362a6a71c98f5ff4ef8c157900598d149d7fc2d490f17d",
    "architecture/suite-weights-318-inputs.json": "fc015be967782c3a1a7d1f420bfc9fe7ad3896cf933be9a7f3ebd2d34f397dd2",
    "ci/chain_checkpoint.py": "8c8789073698f4e7441b6fda6e7fae8675ad9e8cdd3b30c1a4471809fdc874a0",
    "ci/parallel_suite.py": "3781c13371a31363cecc13dd381c80f8532a78488b2c412ebc4e85c38bf99cd3",
    "ci/parallel_suite_weights.json": "8edb9776a4364a9fe8f2fb99677b96e41debc9cfdf8cc60fb3171547f036b07c",
    "ci/pytest_diagnostics.py": "d7b7c9a4c89a9b7286d96fedb42d6c75fac1aabed63cb2e432191a7340f73cec",
    "conftest.py": "ca9230511c1c4c14aed3099fb82733900491893c70538b644a3f4d33aa304fad",
    "docs/alpha-2/PARALLEL_SUITE_PERF035.md": "2bbaf6640057580497db7121838578138280e0d1b1d983da06e1251f8d5a4a45",
    "docs/repositories/01-mas-harness-contracts.md": "f6b1c5b1ce040e8648558184769a92ba758381b297578ad7a090d6a1a3817822",
    "docs/repositories/03-mas-harness-industry-packs.md": "ccad3a4070a8aa03d4fd5721e1202fe3b16add03e25b34634eec847ec34eca49",
    "scripts/broker_worker_transcript.py": "e866c497fbf11e62dcac3e3e8bdfb58589ad53a76f82b8c2abd2b8f6e9148da8",
    "scripts/host_interface_amendment_v5.py": "c2a8765be161a6f96694fdcee260c881ebab547fffeff29569eba828ef53b657",
    "scripts/i05_gate_channel_v5.py": "96bf10869511b1f93647134078369a357f3d1641b7d7ea3a0a20bb686aac3a1c",
    "scripts/run_validator.py": "5ec78da2a8d3b6cc0e59aa9059c0f91d219840d58b9366e7e2685f794fef0651",
    "scripts/validate_edge_record_v14.py": "00fdfbeeb9799dbfa1bcff915f57659a1e6e3eac99604aec3dada41bf67fc041",
    "scripts/validate_edge_record_v15.py": "811f1731cd90eaff19d2ac003b0ca3ab3bc4803a7f527a689d8785e1a3165c88",
    "scripts/validate_host_interface_he6.py": "d1b9f0cfbe87fdbcd77c80bf1a2da6a6157565ebc82a39651496888496fa2a59",
    "scripts/validate_i05_gate_channel_v5.py": "a7a506f8707a72f5aeeeb9f5c2e29cb71223c1f5f90a5c8735d0e49593cd4929",
    "task-packets/CON-TRANSPORT-001.yaml": "96d3a53bc70d9bfc61ca818c5359dce087f2cf4e66d6d079c6d3abde2ff23b8d",
    "task-packets/IND-BANK-003C.yaml": "d2a5850ef3f1813dd93c103de4d7d4913a2910f39f0f7ae3486f18aa935157e2",
    "tests/test_diagnostic_repair.py": "81520a2c2dc0529fc7668a0215da509c3c86ba6213d846496df54106b7dae5b8",
    "tests/test_edge_record_v14.py": "e186c3fd429cbab76c8fff30b50cb8632e252b28f644473c0a547e23bb96fe3d",
    "tests/test_edge_record_v15.py": "c73164965974c479f469506f8ddb97622b4f5abc9360e2cc65ee5412d17e0402",
    "tests/test_host_interface_he6.py": "f6b8339e6e3279881630be8f27e2cc211aed1f8e8fc1e210da14c45535a818f9",
    "tests/test_i05_gate_channel_v5.py": "4d850db3b34c15102522b4912d9afda9495a28fe2055fa5ef6627bc044a6dfab",
    "tests/test_linux_gate_by_repository.py": "b11848f1824862fd050fcf19bde9699acb672063737949d12fe24f931d423d8b",
    "tests/test_met_perf_043_oracle.py": "9703f10c45485419a6a55c94953995c93bdbcbaeb3cbe9f680e29fd4d1e30b63",
    "tests/test_met_perf_051_one_record_oracle.py": "8474074343052b2336198a058781f995b0104b917eef150265dd009af8e28416",
    "tests/test_pytest_diagnostics.py": "2881b5e7487c88f7ca58da1774dcc6805948348d17c752db76fbdf4c2e7684ac",
    "tests/test_run_validator.py": "0e7fa30e150a6933a079e719ccdded22d8be76e15258e684234d2ada0df5e580",
})
ERRATA_LINES = MappingProxyType({
    "architecture/oracle-identity-met-perf-043.json": (
        (5, 5), (8, 8), (9, 9), (13, 13), (14, 14), (18, 18),
        (21, 21), (22, 22), (23, 23), (24, 24), (28, 28), (29, 29),
        (32, 36)),
    "ci/pytest_diagnostics.py": (
        (5, 4), (19, 18), (55, 54), (71, 70), (85, 85), (87, 87),
        (89, 89), (94, 93), (97, 96), (106, 105), (113, 112), (123, 123),
        (129, 129), (133, 132), (134, 134), (137, 137), (163, 163), (197, 196),
        (198, 197), (206, 205), (213, 212), (215, 215), (216, 216), (235, 234),
        (236, 237), (241, 241), (242, 242), (266, 265), (267, 267), (271, 270),
        (283, 283), (284, 284), (286, 286), (293, 292), (317, 317), (345, 344),
        (346, 346), (348, 348), (351, 352), (385, 385)),
    "tests/test_ci_performance.py": ((169, 169),),
    "tests/test_credential_lifecycle.py": ((362, 362),),
    "tests/test_diagnostic_repair.py": ((133, 133),),
    "tests/test_met_perf_043_oracle.py": (
        (7, 6), (34, 34), (98, 97), (153, 153), (171, 170), (172, 172),
        (184, 184), (278, 277), (306, 306), (311, 310), (313, 312), (396, 395),
        (399, 398), (431, 430), (460, 459), (530, 531), (536, 536), (549, 549),
        (551, 550), (559, 559), (561, 560), (565, 565), (578, 578), (741, 741),
        (743, 742), (776, 775), (786, 785), (814, 814), (815, 815), (816, 816),
        (826, 826), (837, 837), (838, 838), (847, 846), (880, 879), (1193, 1193),
        (1195, 1194), (1198, 1197), (1615, 1614), (1627, 1627), (1686, 1685), (1689, 1688),
        (1692, 1691), (1697, 1697), (1700, 1699), (1757, 1756)),
    "tests/test_pytest_diagnostics.py": (
        (70, 74), (76, 76), (77, 77), (113, 112), (326, 326), (328, 328),
        (495, 494), (554, 554), (560, 560), (569, 569), (576, 576), (587, 587),
        (592, 591), (613, 613), (615, 615), (642, 642), (737, 737), (747, 748),
        (750, 750), (816, 815)),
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
COMMANDS_SHA256 = "023acc114d43d3211f11ab42adf17bef58642da22877293d7df6f10c5a158466"
# V2: the four changed files of the packet as they were before this step.
OLDER_SHA256 = MappingProxyType({
    "ci/pytest_diagnostics.py": "289591d27e0b0e9d4918dc0c6989147d60b400dfd682d64a228031d278b19576",
    "tests/test_diagnostic_repair.py": "a9a8f405fdfc2f6c937b93a4bacdd6edca7e57c5b5125cb00d5ce0ab4f00d93c",
    "tests/test_met_perf_043_oracle.py": "83c6cd5a989c2ccd7fd293b73e75feea37232dfa91565fd2268ead20f25fb90f",
    "tests/test_pytest_diagnostics.py": "e9fb71a91f3b7ba1a8d8ddd9c311605fe9304f7b3d7b58dccf2ba758a34fddc7",
})


def reviewed_bytes(path: str) -> bytes:
    """This packet's reviewed bytes of path; a bridged successor projects newer bytes back first."""
    return successor.historical_bytes(path, regular_bytes(path))


def _era_bytes(path: Any, raw: Any) -> bytes:
    """An era file's bytes, checked against its era digest; a path outside the era is refused."""
    expected = ERA_SHA256.get(path) if type(path) is str else None
    require(expected is not None, "MET-PERF-051 reviewed bytes are bound: " + str(path))
    require(type(raw) is bytes and digest(raw) == expected, "unreviewed MET-PERF-051 source: " + path)
    return raw


def _verified(path: str) -> bytes:
    """reviewed_bytes, checked against its era digest on every read; a path outside the era is refused before it is
    read."""
    require(type(path) is str and path in ERA_SHA256, "MET-PERF-051 reviewed bytes are bound: " + str(path))
    return _era_bytes(path, reviewed_bytes(path))


def _bound_read(path: str, expected: Any) -> bytes:
    """reviewed_bytes of a file named by an era-verified record, checked against the digest that record gives it."""
    require(type(path) is str and _sha(expected), "MET-PERF-051 bound read: " + str(path))
    _path(path)
    raw = reviewed_bytes(path)
    require(type(raw) is bytes and digest(raw) == expected, "MET-PERF-051 bound file drift: " + path)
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
           "the registry differs from the base by exactly the MET-PERF-051 packet rider, pinning the generic packet "
           "brief")


def validate_registry() -> None:
    """V4 over briefs.json and the generic packet brief."""
    check_registry(_verified(REGISTRY_PATH), {PACKET_BRIEF: _verified(PACKET_BRIEF)})


def check_commands(commands: Any, expected: Any) -> None:
    """The commands are the predecessor's list as it is, word for word and in order, and they are the pinned 64. A value
    that is no list, in either place, is refused like a wrong list."""
    _bound(lambda: type(commands) is list and type(expected) is list and len(commands) == 64 and commands == expected
           and digest(canonical(commands)) == COMMANDS_SHA256
           and not any(VALIDATOR_PATH in argv for argv in commands),
           "acceptance commands: the predecessor's 64, as they are")


def check_packet_files(files: Any) -> None:
    """V1: the packet's files are exactly these, and each one's bytes equal the sha256 pinned for it."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(PACKET_FILES) and len(files) == len(PACKET_FILES),
           "MET-PERF-051 V1 the packet files are exactly the seven")
    for path in PACKET_FILES:
        _bound(lambda: type(files[path]) is bytes and digest(files[path]) == ERA_SHA256[path],
               "MET-PERF-051 V1 a packet file's bytes equal its pinned digest: " + path)


def validate_packet_files() -> None:
    check_packet_files({path: _verified(path) for path in PACKET_FILES})


def check_older_bytes(files: Any) -> None:
    """V2: the changed packet files are exactly these four, and each one's bytes before this step equal the sha256 pinned
    for them."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(OLDER_SHA256),
           "MET-PERF-051 V2 the changed packet files are exactly the four")
    for path in OLDER_SHA256:
        _bound(lambda: type(files[path]) is bytes and digest(files[path]) == OLDER_SHA256[path],
               "MET-PERF-051 V2 a changed packet file gives its older bytes back: " + path)


def validate_older_bytes() -> None:
    """V2 over each of the four, undone by this layer's own reverse hunks from its era-verified bytes."""
    check_older_bytes({path: _undo_this_layer(path, _verified(path)) for path in OLDER_SHA256})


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
           "MET-PERF-051 V6 the hunk-class record is closed and names this layer's authority")
    _bound(lambda: record["hunkClassVocabulary"] == list(HUNK_VOCABULARY)
           and record["hunkClassRuleSha256"] == HUNK_RULE_SHA256 == rule_sha,
           "MET-PERF-051 V6 the hunk-class record's vocabulary and rule digest are v2.5's")
    _bound(lambda: type(record["hunkClassContext"]) is dict and set(record["hunkClassContext"]) == set(HUNK_CONTEXT)
           and all(type(step) is int for step in record["hunkClassContext"]["steps"])
           and record["hunkClassContext"] == {"newPacket": NEW_PACKET, "prevValidator": HUNK_CONTEXT["prevValidator"],
                                              "prevTest": HUNK_CONTEXT["prevTest"], "steps": [1, 1], "countPairs": []},
           "MET-PERF-051 V6 the hunk-class record's context is this step's names")
    classes = record.get("classes") if type(record) is dict else None
    _bound(lambda: type(changed) is dict and type(classes) is dict and set(classes) == set(changed)
           and all(type(classes[p]) is list and all(type(c) is str for c in classes[p])
                   and len(classes[p]) == len(changed[p].get("reverseHunks", [])) for p in changed),
           "MET-PERF-051 V6 the hunk-class record lists one class per hunk for exactly the changed files")
    for path, entry in changed.items():
        seen = set()
        for position, (cls, hunk) in enumerate(zip(classes[path], entry.get("reverseHunks", []))):
            _bound(lambda: cls in HUNK_VOCABULARY and cls == classify(
                path, afters[path], hunk["at"], _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"]), context,
                seen=seen),
                   "MET-PERF-051 V6 a recorded class re-checks by position: %s hunk %d" % (path, position))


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


HUNK_RECORD_PATH = "architecture/chain-checkpoint/hunk-classes/319.json"
READER_NAME = "_met_perf_051_chain_checkpoint"
HUNK_CONTEXT = MappingProxyType({"newPacket": NEW_PACKET, "prevValidator": "scripts/validate_met_036.py",
                                 "prevTest": "tests/test_met_036.py", "steps": (1, 1), "countPairs": ()})


def check_base_files(files: Any, changed: Any, new: Any) -> None:
    """E2: the files of slots 316's, 317's and 318's members (each head's PACKET_FILES at its merge or the base),
    less the files this step changes, and the module's seven neighbours equal their base bytes, and this step's
    authority names none of them."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(BASE_SHA256)
           and all(type(files[path]) is bytes and digest(files[path]) == BASE_SHA256[path] for path in BASE_SHA256),
           "MET-PERF-051 E2 the base files equal their base bytes")
    _bound(lambda: type(changed) is dict and type(new) is dict and not set(BASE_SHA256) & (set(changed) | set(new)),
           "MET-PERF-051 E2 this step changes no base file")


def validate_base_files() -> None:
    record = authority()
    check_base_files({path: _verified(path) for path in BASE_FILES}, record["changedFiles"], record["newFiles"])


def check_errata(classes: Any, changed: Any, befores: Any) -> None:
    """E3: class-other (authored) hunks fall only on the named files, exactly at their named base-line spans, and every
    named span has exactly one: a hunk is placed in the before bytes by its offset plus the earlier hunks' shift, its before-text
    is there, and the base lines it spans are one of its file's named spans; every other hunk is a mechanics form v2.5
    normalises. A named path without its reverse hunks, or a hunk of another form, is refused before one is placed.
    A hunk that takes nothing from the base, new lines before line n or text put inside line n, has the span
    (n, n - 1). The check assumes from its caller, and _rules, _inverse and V6 give it: places inside the file and in
    rising order, removed bytes that are in the file, and one class for each hunk."""
    _bound(lambda: type(classes) is dict and type(changed) is dict
           and all(cls in NORMALISED or (cls == "other" and path in ERRATA_LINES) for path in classes for cls in classes[path]),
           "MET-PERF-051 E3 class-other hunks fall only on the named files")
    for path, spans in ERRATA_LINES.items():
        _bound(lambda: "other" in classes[path] and type(befores[path]) is bytes,
               "MET-PERF-051 E3 the named file carries its authored hunk: " + path)
        _bound(lambda: type(changed[path]["reverseHunks"]) is list and all(
            type(hunk["at"]) is int and _base64(hunk["removeBase64"]) != _base64(hunk["insertBase64"])
            for hunk in changed[path]["reverseHunks"]),
               "MET-PERF-051 E3 the named file's reverse hunks are well formed: " + path)
        before, shift, found = befores[path], 0, []
        for position, (cls, hunk) in enumerate(zip(classes[path], changed[path]["reverseHunks"])):
            removed, inserted = _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"])
            at = hunk["at"] + shift
            shift += len(inserted) - len(removed)
            if cls == "other":
                start = before[:at].count(b"\n") + 1
                span = (start, start + inserted[:-1].count(b"\n") - (not inserted))
                _bound(lambda: before[at:at + len(inserted)] == inserted and span in spans,
                       "MET-PERF-051 E3 an authored hunk lies at its named lines: %s hunk %d" % (path, position))
                found.append(span)
        _bound(lambda: sorted(found) == sorted(spans), "MET-PERF-051 E3 every named span has its authored hunk: " + path)


def validate_errata() -> None:
    """E3 over the hunk-class record (bound by its newFiles digest) and each named file's before bytes, projected back
    through this layer's own hunks from its afterSha256-bound bytes."""
    record = authority()
    side = _parsed(_bound_read(HUNK_RECORD_PATH, record["newFiles"].get(HUNK_RECORD_PATH)))
    befores = {path: _undo_this_layer(path, _bound_read(path, record["changedFiles"][path]["afterSha256"]))
               for path in ERRATA_LINES if path in record["changedFiles"]}
    check_errata(side.get("classes") if type(side) is dict else None, record["changedFiles"], befores)


def validate_met_perf_051(packets: dict[str, Any]) -> None:
    """Every era file first; then V1 (the packet's files), V2 (their older bytes), E2 (the base files), E3 (the authored
    edits), V4 (the registry) and V6 (the hunk-class record); last, this layer's canonical hunks. The commands are checked in
    validate(). The packets are an argument for the chain's form; no check of this layer needs them."""
    for path in ERA_SHA256:
        _verified(path)
    validate_packet_files()
    validate_older_bytes()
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
            == record["validatorNormalizedSha256"], "one record validator drift")
    paths = sorted((ROOT / "task-packets").glob("*.yaml"))
    old = set(record["baselinePackets"])
    require(len(paths) == 383
            and {path.stem for path in paths} == old | {NEW_PACKET, successor.NEW_PACKET, *successor.PRODUCT_PACKETS, successor.successor.NEW_PACKET, *successor.successor.PRODUCT_PACKETS, successor.successor.successor.NEW_PACKET, *successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS},
            "closed 383-packet catalog retaining the 355-packet checkpoint")
    packets = {}
    for path in paths:
        if path.stem in (successor.NEW_PACKET, successor.successor.NEW_PACKET, *successor.successor.PRODUCT_PACKETS, successor.successor.successor.NEW_PACKET, *successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS):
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
            and "liveCampaignExecution" not in packet,
            "closed source-only one-record packet")
    check_commands(commands, previous["offlineAcceptanceCommands"])
    require(len(packet["allowedPaths"]) == len(set(packet["allowedPaths"]))
            and set(packet["allowedPaths"]) == set(record["changedFiles"])
            | set(record["newFiles"]) | {AUTHORITY_PATH, VALIDATOR_PATH,
                                         "task-packets/" + NEW_PACKET + ".yaml"},
            "unreviewed or omitted one-record packet path")
    for path, rule in record["changedFiles"].items():
        current = successor.historical_bytes(path, regular_bytes(path))
        require(digest(current) == rule["afterSha256"]
                and digest(historical_bytes(path, current)) == rule["beforeSha256"],
                "unreviewed current source: " + path)
    for path, expected in record["newFiles"].items():
        require(digest(successor.historical_bytes(path, regular_bytes(path))) == expected,
                "new source drift: " + path)
    validate_met_perf_051(packets)


if __name__ == "__main__":
    validate()
    print("One diagnostic record for each passed test valid: 383 current specifications at slot 319; 355-packet checkpoint and exact 354-packet predecessor; contract reviewed.")
