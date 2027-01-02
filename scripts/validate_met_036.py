#!/usr/bin/env python3
"""Validate MET-036 (the starter for 61 acceptance commands, the suite's time limit and weights, and the publishing of IND-BANK-003C and CON-TRANSPORT-001, K = 2): the commands are the predecessor's, 61 of them through the starter; V1 this packet's files by digest; L the suite's default limit; W the weights table made again from its record; P1 the products' bytes and facts; P2 their key order; P3 the plans; P4 the registry rider; P5 ownership, the raw count with no diagnostic naming a product and the dispatch chain closed; P6 one added YAML per repository and one per product branch; P7 productComparators and the inheritance predicate; P8 R6 and the chain-inheritance records; E2 the base files unchanged; E3 the authored edits, one at each named span; V6 the hunk-class record under v2.5."""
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
    import validate_met_perf_051 as successor
except ImportError:
    from scripts.safe_yaml import safe_load
    from scripts import validate_met_perf_051 as successor


ROOT = Path(__file__).resolve().parents[1]
AUTHORITY_PATH = "architecture/starter-limit-weights-authority.json"
AUTHORITY_SHA256 = "7c809fb054e472845368d34da0c7dcc56e388643928c43c32a7a228fd8f0b85a"
VALIDATOR_PATH = "scripts/validate_met_036.py"
BASE_COMMIT = "6bf1ac4ae9231ae85305fb24585f3ef9f544d9a7"
NEW_PACKET = "MET-036"
PREVIOUS_PACKET = "MET-035"
PRODUCT_PACKETS = ("IND-BANK-003C", "CON-TRANSPORT-001")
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
            require(key not in result, "duplicate starter-limit-weights authority member")
            result[key] = value
        return result

    def no_constant(_value: str) -> Any:
        raise ValueError("nonfinite starter-limit-weights authority number")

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
        require(digest(raw) == AUTHORITY_SHA256, "starter limit weights history authority digest")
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
    }, "closed starter limit weights history authority")
    require(value["schemaVersion"] == "harness.planeon.ai/starter-limit-weights-authority/v1"
            and value["authorityPacket"] == NEW_PACKET
            and value["acceptedBase"] == BASE_COMMIT
            and type(value["baselinePackets"]) is dict
            and len(value["baselinePackets"]) == 351
            and NEW_PACKET not in value["baselinePackets"]
            and type(value["changedFiles"]) is dict
            and type(value["newFiles"]) is dict
            and _sha(value["packetSha256"])
            and _sha(value["validatorNormalizedSha256"]),
            "accepted 351-packet base")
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
    # An exact 351-era byte string is already older than the successor layer.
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


# MET-036 (rulings: CONTRACT_318 section 2) has four parts in a K = 2 step. Starter: 61 of the 64 acceptance commands start
# their script through scripts/run_validator.py, which raises Python's recursion limit to 2,000; validate() above asks for
# exactly the predecessor's list with that one word added, and for the list's pinned digest. Limit: the parallel suite's
# default limit is 2,100 s. Weights: the whole table ci/parallel_suite_weights.json is made new from the seconds of two runs,
# and the record of those seconds lies beside it. Products: IND-BANK-003C (after IND-BANK-003B) and CON-TRANSPORT-001 (after
# CON-MODEL-001, through the base-tie item). Every era reader receives the base bytes through historical_bytes, so no guard
# byte changes. Repository bytes are read only through reviewed_bytes; an era file is refused unless bound by digest on every
# read. Each refusal is a pure check over the values read. Checked here: V1 the packet's eleven files by digest; L the suite's
# module and its page are the base's but for the limit's lines; W the table's names are the base's test files, the record has
# its form, and the table made again from it is the table's bytes; P1 the products' bytes and facts; P2 their key order; P3
# this packet's paths and the plans (plan 01 and plan 03 differ from the base by exactly one item each, at its place; this
# repository's plan carries the meta item once); P4 the registry rider; P5 ownership (the raw diagnostics are the base's 151,
# none naming a product, and the dispatch chain closes the catalog; the head may not import the ownership validators, so these
# are pure checks the head test feeds with their live results); P6 one added YAML per repository and one YAML per product
# branch; P7 the productComparators pins and the inheritance predicate; P8 R6 and the chain-inheritance records at their pins;
# E2 the base files unchanged; E3 class-other hunks exactly at the named spans, read under v2.5; V6 the hunk-class record
# under v2.5. Last, this layer's own inverse hunks are the canonical ones. Refusal R4 ("exactly the predecessor's 64",
# architecture/chain-product-packets/README.md) is read so: at slot 318 the predecessor's 64 with the starter put before the
# script in 61 of them, and from slot 319 on exactly the predecessor's 64 again: the list whose digest is COMMANDS_SHA256.
PACKET_FILES = (
    'architecture/suite-weights-318-inputs.json',
    'ci/parallel_suite.py',
    'ci/parallel_suite_weights.json',
    'docs/alpha-2/PARALLEL_SUITE_PERF035.md',
    'docs/repositories/01-mas-harness-contracts.md',
    'docs/repositories/03-mas-harness-industry-packs.md',
    'scripts/run_validator.py',
    'task-packets/CON-TRANSPORT-001.yaml',
    'task-packets/IND-BANK-003C.yaml',
    'tests/test_parallel_suite.py',
    'tests/test_run_validator.py',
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
    'architecture/durable-parity/record.json',
    'architecture/durable-parity/schema.json',
    'architecture/durable-parity/vectors.json',
    'architecture/host-interface-amendment-he6/HOST_INTERFACE_SPEC.md',
    'architecture/host-interface-amendment-he6/README.md',
    'architecture/host-interface-amendment-he6/amendment.json',
    'architecture/host-interface-amendment-he6/status.json',
    'architecture/i05-gate-channel-v5/README.md',
    'architecture/i05-gate-channel-v5/coverage.json',
    'architecture/i05-gate-channel-v5/status.json',
    'architecture/i05-gate-channel-v5/vectors.json',
    'docs/repositories/05-mas-harness-runtime-plane.md',
    'scripts/broker_worker_transcript.py',
    'scripts/durable_parity.py',
    'scripts/host_interface_amendment_v5.py',
    'scripts/i05_gate_channel_v5.py',
    'scripts/validate_durable_parity.py',
    'scripts/validate_edge_record_v14.py',
    'scripts/validate_edge_record_v15.py',
    'scripts/validate_host_interface_he6.py',
    'scripts/validate_i05_gate_channel_v5.py',
    'task-packets/RUN-UI-ADOPT-PINS-001.yaml',
    'tests/test_durable_parity.py',
    'tests/test_edge_record_v14.py',
    'tests/test_edge_record_v15.py',
    'tests/test_host_interface_he6.py',
    'tests/test_i05_gate_channel_v5.py',
    'tests/test_linux_gate_by_repository.py',
)
REGISTRY_BASE_SHA256 = "fd3a50e7beb33538426a8dfd1ef6d2538e12ddf5eb4f5d94eb55acaf8032806f"
BASE_SHA256 = MappingProxyType({
    "architecture/artifact-edges/README-v14.md": "1e646936b1d6cc69eef20db57f22796d411a769747cc3cd49383255b2ce62b10",
    "architecture/artifact-edges/README-v15.md": "72d97ca9a81f2283850df5f947a31b6bec3afbd113777942366fd75ef3c6ee6c",
    "architecture/artifact-edges/operator-harness-engineering-v14.json": "a1e5d7d0b872de322cb5fa69872e01cf0d0071f850af37a68c7e1e71cebcdd69",
    "architecture/artifact-edges/operator-harness-engineering-v15.json": "818647f3d2daa03f3ddc03a43c4587d62c82104d1f0e5208e526ee1f2754b3eb",
    "architecture/broker-worker-channel/README.md": "7b1192201562d092fe8da61241ec0f81dbb9d4405e32939758895d4170aec193",
    "architecture/broker-worker-channel/channel.schema.json": "80426050c22fb760b466c5aff30ef721fe0b6fe11bcaeef502c23450da33efcc",
    "architecture/broker-worker-channel/status.json": "5b0fb63227f7f8705a30cea5d02b5e3b80b14845425f5b4de541c5612f9d7c30",
    "architecture/broker-worker-channel/vectors.json": "96aeb3afb1593ae9f0b0d2fe2ef2f94256a4eb54cc9a565177ddac23e219ea6e",
    "architecture/durable-parity/record.json": "390dd482f8f099804fc6c3bf117090938c67b393e70204b9c4f7c7835cd0789e",
    "architecture/durable-parity/schema.json": "623d37a306b5074055ce9741274862b22d8f637ec7f47f5c4c9c61d73c83f3fb",
    "architecture/durable-parity/vectors.json": "c5c19a78f77f786aa0fe43f86442b003f9286c8260142f62a72c82045f9e0af5",
    "architecture/host-interface-amendment-he6/HOST_INTERFACE_SPEC.md": "156113f29b93a7c5cd48083cfa195291e60bf7ecc703476be6e2ce41417b290c",
    "architecture/host-interface-amendment-he6/README.md": "36ff9e3efc273acbddbc91e9a126a84483ac25d666ec457b212be7e5783cb4e7",
    "architecture/host-interface-amendment-he6/amendment.json": "a1449ebc986c2e2ffbe87b95a29b19f99d01f74576e920e748350a889a5c2290",
    "architecture/host-interface-amendment-he6/status.json": "f7f2b92f7c31eb2ddb9168ad8f491ece60b428d9613d8497a3409338b9e1dc7c",
    "architecture/i05-gate-channel-v5/README.md": "1c301d53ae03734e2a9b1023ddc7c156f530515bbc49482dccb56da19458dfb6",
    "architecture/i05-gate-channel-v5/coverage.json": "4dba79279868689f7d130d3ffa40c73c3f791e76dbc13e52f0c82a06260156b2",
    "architecture/i05-gate-channel-v5/status.json": "ae6a8688373eabcf189779439a789ff918cf1c9bebcd43ec9c5a72749f7fef1d",
    "architecture/i05-gate-channel-v5/vectors.json": "5ef9725e6331ffeae69dce5b20a57c8d7aba3425d37ee55aa5a6fa00cd910e52",
    "docs/repositories/05-mas-harness-runtime-plane.md": "15d6290c387da68a5aa00b2b9df741043afd87563a9614476a8bffc0dbe738fa",
    "scripts/broker_worker_transcript.py": "e866c497fbf11e62dcac3e3e8bdfb58589ad53a76f82b8c2abd2b8f6e9148da8",
    "scripts/durable_parity.py": "a026fae527b69dc4ff1151ed0378b1fe9265d6cca75804cd8dc2aad1966df28d",
    "scripts/host_interface_amendment_v5.py": "c2a8765be161a6f96694fdcee260c881ebab547fffeff29569eba828ef53b657",
    "scripts/i05_gate_channel_v5.py": "96bf10869511b1f93647134078369a357f3d1641b7d7ea3a0a20bb686aac3a1c",
    "scripts/validate_durable_parity.py": "3b46b94110a21b4df2e397841bcd83c7d3a01d04ed48563be846d15f98f06c2f",
    "scripts/validate_edge_record_v14.py": "00fdfbeeb9799dbfa1bcff915f57659a1e6e3eac99604aec3dada41bf67fc041",
    "scripts/validate_edge_record_v15.py": "811f1731cd90eaff19d2ac003b0ca3ab3bc4803a7f527a689d8785e1a3165c88",
    "scripts/validate_host_interface_he6.py": "d1b9f0cfbe87fdbcd77c80bf1a2da6a6157565ebc82a39651496888496fa2a59",
    "scripts/validate_i05_gate_channel_v5.py": "a7a506f8707a72f5aeeeb9f5c2e29cb71223c1f5f90a5c8735d0e49593cd4929",
    "task-packets/RUN-UI-ADOPT-PINS-001.yaml": "ce2551f5b87600201b4d05b3225b7fdd02728e9e9e0f68ba530e37d1757e2ec6",
    "tests/test_durable_parity.py": "1f76183b06094977ffd6a5ff460fe76c033d69cd30aceabf6bd8fa2448681faf",
    "tests/test_edge_record_v14.py": "e186c3fd429cbab76c8fff30b50cb8632e252b28f644473c0a547e23bb96fe3d",
    "tests/test_edge_record_v15.py": "c73164965974c479f469506f8ddb97622b4f5abc9360e2cc65ee5412d17e0402",
    "tests/test_host_interface_he6.py": "f6b8339e6e3279881630be8f27e2cc211aed1f8e8fc1e210da14c45535a818f9",
    "tests/test_i05_gate_channel_v5.py": "4d850db3b34c15102522b4912d9afda9495a28fe2055fa5ef6627bc044a6dfab",
    "tests/test_linux_gate_by_repository.py": "b11848f1824862fd050fcf19bde9699acb672063737949d12fe24f931d423d8b",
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
    "architecture/chain-inheritance/base-tie.json": "9e536eac01affe8e174e2da09d905beb289812c2cf487dfad0d25f95bb482647",
    "architecture/chain-inheritance/decisions.md": "c0d334380200f7de008de31fbd7268cd6a154cda19dfedf4bb9e8a53db9a3f9d",
    "architecture/chain-inheritance/rule.json": "ed2a4d41df9a3624ee4c0d835bd1586b075dfe32feffd7eb0d09cce9731a9b10",
    "architecture/chain-product-packets/rule.json": "5e6e6821eace0e50e416c21ab2e605a165b2e69e455cf3fa6b051f7db99fb4d4",
    "architecture/durable-parity/record.json": "390dd482f8f099804fc6c3bf117090938c67b393e70204b9c4f7c7835cd0789e",
    "architecture/durable-parity/schema.json": "623d37a306b5074055ce9741274862b22d8f637ec7f47f5c4c9c61d73c83f3fb",
    "architecture/durable-parity/vectors.json": "c5c19a78f77f786aa0fe43f86442b003f9286c8260142f62a72c82045f9e0af5",
    "architecture/host-interface-amendment-he6/HOST_INTERFACE_SPEC.md": "156113f29b93a7c5cd48083cfa195291e60bf7ecc703476be6e2ce41417b290c",
    "architecture/host-interface-amendment-he6/README.md": "36ff9e3efc273acbddbc91e9a126a84483ac25d666ec457b212be7e5783cb4e7",
    "architecture/host-interface-amendment-he6/amendment.json": "a1449ebc986c2e2ffbe87b95a29b19f99d01f74576e920e748350a889a5c2290",
    "architecture/host-interface-amendment-he6/status.json": "f7f2b92f7c31eb2ddb9168ad8f491ece60b428d9613d8497a3409338b9e1dc7c",
    "architecture/i05-gate-channel-v5/README.md": "1c301d53ae03734e2a9b1023ddc7c156f530515bbc49482dccb56da19458dfb6",
    "architecture/i05-gate-channel-v5/coverage.json": "4dba79279868689f7d130d3ffa40c73c3f791e76dbc13e52f0c82a06260156b2",
    "architecture/i05-gate-channel-v5/status.json": "ae6a8688373eabcf189779439a789ff918cf1c9bebcd43ec9c5a72749f7fef1d",
    "architecture/i05-gate-channel-v5/vectors.json": "5ef9725e6331ffeae69dce5b20a57c8d7aba3425d37ee55aa5a6fa00cd910e52",
    "architecture/review-briefs/REVIEW_BRIEF_PACKET.md": "6dcff68d7e6b01823f1740063e94910edcc159a71a6ee803f1b66c62fd06e274",
    "architecture/review-record/briefs.json": "407f1288109330c477c30263928076a98188fa2a2eee7df877d4fe8bcea475e0",
    "architecture/suite-weights-318-inputs.json": "fc015be967782c3a1a7d1f420bfc9fe7ad3896cf933be9a7f3ebd2d34f397dd2",
    "ci/chain_checkpoint.py": "8c8789073698f4e7441b6fda6e7fae8675ad9e8cdd3b30c1a4471809fdc874a0",
    "ci/parallel_suite.py": "3781c13371a31363cecc13dd381c80f8532a78488b2c412ebc4e85c38bf99cd3",
    "ci/parallel_suite_weights.json": "8edb9776a4364a9fe8f2fb99677b96e41debc9cfdf8cc60fb3171547f036b07c",
    "docs/alpha-2/PARALLEL_SUITE_PERF035.md": "2bbaf6640057580497db7121838578138280e0d1b1d983da06e1251f8d5a4a45",
    "docs/repositories/00-harness-engineering.md": "57b7ad4cb573cf6a1ec5dd1902604062bcb54b8cddfb62d3fbf1ae75a7c6b1f5",
    "docs/repositories/01-mas-harness-contracts.md": "f6b1c5b1ce040e8648558184769a92ba758381b297578ad7a090d6a1a3817822",
    "docs/repositories/03-mas-harness-industry-packs.md": "ccad3a4070a8aa03d4fd5721e1202fe3b16add03e25b34634eec847ec34eca49",
    "docs/repositories/05-mas-harness-runtime-plane.md": "15d6290c387da68a5aa00b2b9df741043afd87563a9614476a8bffc0dbe738fa",
    "scripts/broker_worker_transcript.py": "e866c497fbf11e62dcac3e3e8bdfb58589ad53a76f82b8c2abd2b8f6e9148da8",
    "scripts/durable_parity.py": "a026fae527b69dc4ff1151ed0378b1fe9265d6cca75804cd8dc2aad1966df28d",
    "scripts/host_interface_amendment_v5.py": "c2a8765be161a6f96694fdcee260c881ebab547fffeff29569eba828ef53b657",
    "scripts/i05_gate_channel_v5.py": "96bf10869511b1f93647134078369a357f3d1641b7d7ea3a0a20bb686aac3a1c",
    "scripts/run_validator.py": "5ec78da2a8d3b6cc0e59aa9059c0f91d219840d58b9366e7e2685f794fef0651",
    "scripts/validate_durable_parity.py": "3b46b94110a21b4df2e397841bcd83c7d3a01d04ed48563be846d15f98f06c2f",
    "scripts/validate_edge_record_v14.py": "00fdfbeeb9799dbfa1bcff915f57659a1e6e3eac99604aec3dada41bf67fc041",
    "scripts/validate_edge_record_v15.py": "811f1731cd90eaff19d2ac003b0ca3ab3bc4803a7f527a689d8785e1a3165c88",
    "scripts/validate_host_interface_he6.py": "d1b9f0cfbe87fdbcd77c80bf1a2da6a6157565ebc82a39651496888496fa2a59",
    "scripts/validate_i05_gate_channel_v5.py": "a7a506f8707a72f5aeeeb9f5c2e29cb71223c1f5f90a5c8735d0e49593cd4929",
    "task-packets/CON-MODEL-001.yaml": "d5f7ccf98a8dfa8862c204bd9be99cbfbc2307b98be00f0112f6e9dcb59abd9e",
    "task-packets/CON-TRANSPORT-001.yaml": "96d3a53bc70d9bfc61ca818c5359dce087f2cf4e66d6d079c6d3abde2ff23b8d",
    "task-packets/IND-BANK-003B.yaml": "f57e7c0bada6a1a0b1b8e6fde7fc84a5f3e4b2f2d369b6771609bf23f6ae63c3",
    "task-packets/IND-BANK-003C.yaml": "d2a5850ef3f1813dd93c103de4d7d4913a2910f39f0f7ae3486f18aa935157e2",
    "task-packets/RUN-UI-ADOPT-PINS-001.yaml": "ce2551f5b87600201b4d05b3225b7fdd02728e9e9e0f68ba530e37d1757e2ec6",
    "tests/test_durable_parity.py": "1f76183b06094977ffd6a5ff460fe76c033d69cd30aceabf6bd8fa2448681faf",
    "tests/test_edge_record_v14.py": "e186c3fd429cbab76c8fff30b50cb8632e252b28f644473c0a547e23bb96fe3d",
    "tests/test_edge_record_v15.py": "c73164965974c479f469506f8ddb97622b4f5abc9360e2cc65ee5412d17e0402",
    "tests/test_host_interface_he6.py": "f6b8339e6e3279881630be8f27e2cc211aed1f8e8fc1e210da14c45535a818f9",
    "tests/test_i05_gate_channel_v5.py": "4d850db3b34c15102522b4912d9afda9495a28fe2055fa5ef6627bc044a6dfab",
    "tests/test_linux_gate_by_repository.py": "b11848f1824862fd050fcf19bde9699acb672063737949d12fe24f931d423d8b",
    "tests/test_parallel_suite.py": "eee36e7f100065bc4dc7fcffa77082e681554b8cbd257779bae38e7d60011fdb",
    "tests/test_run_validator.py": "0e7fa30e150a6933a079e719ccdded22d8be76e15258e684234d2ada0df5e580",
})
# An authored hunk that only adds lines has no line of the base; its span is written (n, n - 1): before the base's line n.
ERRATA_LINES = MappingProxyType({
    "ci/parallel_suite.py": ((64, 64),),
    "ci/parallel_suite_weights.json": ((2, 236),),
    "docs/alpha-2/PARALLEL_SUITE_PERF035.md": ((24, 24), (55, 55)),
    "docs/repositories/01-mas-harness-contracts.md": ((182, 181),),
    "docs/repositories/03-mas-harness-industry-packs.md": ((461, 460),),
    "task-packets/README.md": ((2007, 2006),),
    "tests/test_ci_performance.py": ((169, 169),),
    "tests/test_credential_lifecycle.py": ((362, 362),),
    "tests/test_parallel_suite.py": (
        (1029, 1029), (1030, 1030), (1031, 1030), (1032, 1032), (1033, 1033), (1034, 1034),
        (1160, 1160), (1222, 1222), (1224, 1224), (1231, 1231)),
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
    require(expected is not None, "MET-036 reviewed bytes are bound: " + str(path))
    require(type(raw) is bytes and digest(raw) == expected, "unreviewed MET-036 source: " + path)
    return raw


def _verified(path: str) -> bytes:
    """reviewed_bytes, checked against its era digest on every read; a path outside the era is refused before it is
    read."""
    require(type(path) is str and path in ERA_SHA256, "MET-036 reviewed bytes are bound: " + str(path))
    return _era_bytes(path, reviewed_bytes(path))


def _bound_read(path: str, expected: Any) -> bytes:
    """reviewed_bytes of a file named by an era-verified record, checked against the digest that record gives it."""
    require(type(path) is str and _sha(expected), "MET-036 bound read: " + str(path))
    _path(path)
    raw = reviewed_bytes(path)
    require(type(raw) is bytes and digest(raw) == expected, "MET-036 bound file drift: " + path)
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
           "the registry differs from the base by exactly the MET-036 packet rider, pinning the generic packet "
           "brief")


def validate_registry() -> None:
    """P4 over briefs.json and the generic packet brief."""
    check_registry(_verified(REGISTRY_PATH), {PACKET_BRIEF: _verified(PACKET_BRIEF)})


def check_packet_files(files: Any) -> None:
    """V1: the packet's files are exactly these, and each one's bytes equal the sha256 pinned for it."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(PACKET_FILES) and len(files) == len(PACKET_FILES),
           "MET-036 V1 the packet files are exactly the eleven")
    for path in PACKET_FILES:
        _bound(lambda: type(files[path]) is bytes and digest(files[path]) == ERA_SHA256[path],
               "MET-036 V1 a packet file's bytes equal its pinned digest: " + path)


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
    pair from the authority's baselinePackets size, then countPairs; the products from the authority's productPackets (K = 2); the new tests from newFiles."""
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
           "MET-036 V6 the hunk-class record is closed and names this layer's authority")
    _bound(lambda: record["hunkClassVocabulary"] == list(HUNK_VOCABULARY)
           and record["hunkClassRuleSha256"] == HUNK_RULE_SHA256 == rule_sha,
           "MET-036 V6 the hunk-class record's vocabulary and rule digest are v2.5's")
    _bound(lambda: type(record["hunkClassContext"]) is dict and set(record["hunkClassContext"]) == set(HUNK_CONTEXT)
           and all(type(step) is int for step in record["hunkClassContext"]["steps"])
           and record["hunkClassContext"] == {"newPacket": NEW_PACKET, "prevValidator": HUNK_CONTEXT["prevValidator"],
                                              "prevTest": HUNK_CONTEXT["prevTest"], "steps": [1, 3], "countPairs": []},
           "MET-036 V6 the hunk-class record's context is this step's names")
    classes = record.get("classes") if type(record) is dict else None
    _bound(lambda: type(changed) is dict and type(classes) is dict and set(classes) == set(changed)
           and all(type(classes[p]) is list and all(type(c) is str for c in classes[p])
                   and len(classes[p]) == len(changed[p].get("reverseHunks", [])) for p in changed),
           "MET-036 V6 the hunk-class record lists one class per hunk for exactly the changed files")
    for path, entry in changed.items():
        seen = set()
        for position, (cls, hunk) in enumerate(zip(classes[path], entry.get("reverseHunks", []))):
            _bound(lambda: cls in HUNK_VOCABULARY and cls == classify(
                path, afters[path], hunk["at"], _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"]), context,
                seen=seen),
                   "MET-036 V6 a recorded class re-checks by position: %s hunk %d" % (path, position))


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


HUNK_RECORD_PATH = "architecture/chain-checkpoint/hunk-classes/318.json"
READER_NAME = "_met_036_chain_checkpoint"
HUNK_CONTEXT = MappingProxyType({"newPacket": NEW_PACKET, "prevValidator": "scripts/validate_met_035.py",
                                 "prevTest": "tests/test_met_035.py", "steps": (1, 3), "countPairs": ()})
# The commands: the starter, the one script that raises the limit itself, and the list's digest from this packet on.
STARTER = "scripts/run_validator.py"
SELF_RAISING = "scripts/validate_readiness.py"
UV_PYTHON = ["uv", "run", "--offline", "--frozen", "--no-sync", "python"]
STARTED_COMMANDS = 61
COMMANDS_SHA256 = "023acc114d43d3211f11ab42adf17bef58642da22877293d7df6f10c5a158466"
# L: the suite's module and its page. A row is a place's first line, its number of lines, their digest and the base's text there.
SUITE_PATH, SUITE_PAGE = "ci/parallel_suite.py", "docs/alpha-2/PARALLEL_SUITE_PERF035.md"
LIMIT_BASE_SHA256 = MappingProxyType({
    "ci/parallel_suite.py": "7b36140c5eace41c41ea0a95741dc769fd75c17559cfe074beaab491e268c783",
    "docs/alpha-2/PARALLEL_SUITE_PERF035.md": "81888d501f94e8f6178aa8a320d3413c2344241fdd7df2d67266750ac2e35243",
})
LIMIT_TEXTS = MappingProxyType({
    "ci/parallel_suite.py": (
        (64, 1, "272b6f967a4661994627494d47da226ef3eb206cadf75e818a3d5e82267717cb",
         "DEADLINE_SECONDS = 1800\n"),
    ),
    "docs/alpha-2/PARALLEL_SUITE_PERF035.md": (
        (24, 1, "9f096e7c60ea918e43a8c4e668b9c56f62288e46675269e6df881a28daef1948",
         "    Unset, the defaults hold (12 workers, 1,800 s); any other value is refused, naming the "
         "variable. The verify's runner\n"),
        (55, 1, "c60cc9c265fcb9412b4bbc1d3ba729b39de4d7c73419ea92cd242f3baf54df1a",
         "    - every worker exited 0, or 1 with a failed report of its own, within 1,800 s (MET-021; 900 s "
         "before).\n"),
    ),
})
# W: the table, its record, and the names that must have a row: the test files of the base, by the digest of their sorted list.
WEIGHTS_PATH, WEIGHTS_RECORD_PATH = "ci/parallel_suite_weights.json", "architecture/suite-weights-318-inputs.json"
WEIGHTS_SCHEMA = "harness.planeon.ai/suite-weights-inputs/v1"
WEIGHTS_RULE = (
    "ms[f] = c3Ms[f], or (c3Ms[f] + dryMs[f]) / 2 where the dry row counts; table[f] = max(round(ms[f] / "
    "1000 * 0.25, 2), 0.01); round is Python 3's, half to even on the binary float. c3Ms and dryMs are "
    "whole numbers: the seconds in the last line that pytest prints for the row, times 1,000."
)
TEST_FILES_SHA256 = "fa838a4e77f7f091309cc703beb9f7eb1f1ca193b50754783004b1b603709ca7"
PRODUCT_PATHS = MappingProxyType({name: "task-packets/" + name + ".yaml" for name in PRODUCT_PACKETS})
# P1: the products' frozen facts; allowedPaths and acceptance argv by the digest of their canonical JSON lists.
PRODUCT_FACTS = MappingProxyType({
    "IND-BANK-003C": MappingProxyType({
        "repository": "mas-harness-industry-packs", "branch": "codex/ind-bank-003c-readiness-evaluator-contract",
        "predecessors": ("IND-BANK-003B",),
        "allowedPaths": "61e21d6518410ef121de1550bc6bec3f424127b385bf9eb7b5ca0469754eae3e",
        "commands": "86c0d9fe19840c1a52613672d2e0129acf91aa28b822aea44341056cfa4973fc"}),
    "CON-TRANSPORT-001": MappingProxyType({
        "repository": "mas-harness-contracts", "branch": "codex/con-transport-001-offline-transport",
        "predecessors": ("CON-MODEL-001",),
        "allowedPaths": "38740b577e1b079f289b27de838039e7e5c60b25185e8f47f6112e1bfa7b7af8",
        "commands": "1346ca2b2ed62b54c872249d97b0cae291dd1c6288acc96e975bb0fa0d95a562"}),
})
# P1: the commit that each product's contracts write in full: its repository's main at the seal.
PRODUCT_PINS = MappingProxyType({
    "IND-BANK-003C": ("ec7e14294f5108fb3dcc6f1dbf04c7c82d8d9cf7",),
    "CON-TRANSPORT-001": ("e9de8e53cf036a90a03b1e114eba08fc0ba89ae3",),
})
# P2: a product's keys are its predecessor's, in the same order.
KEY_ORDER_BASE = MappingProxyType({"IND-BANK-003C": "IND-BANK-003B", "CON-TRANSPORT-001": "CON-MODEL-001"})
# P3: each product repository's plan is the base's bytes but for one new item at its place, in LIMIT_TEXTS' form. This
# repository's plan: its meta item.
PLAN_PATHS = ("docs/repositories/03-mas-harness-industry-packs.md", "docs/repositories/01-mas-harness-contracts.md")
PLAN_BASE_SHA256 = MappingProxyType({
    "docs/repositories/03-mas-harness-industry-packs.md": "f929338202fd5b442b69877fdb21504a62b50146d94753783186ccdd40e1cc95",
    "docs/repositories/01-mas-harness-contracts.md": "7a14f815e1da053756f72d1856a0a4e2cdb810846c6cd8fcac7dd944e47cff6a",
})
PLAN_TEXTS = MappingProxyType({
    "docs/repositories/03-mas-harness-industry-packs.md": (
        (461, 1, "d047334d40952cf29d4840994f715d4332039940ce26673f5e1d69d17e68386a", ""),
    ),
    "docs/repositories/01-mas-harness-contracts.md": (
        (182, 1, "0583d291e4931afc826f127c4505cb186e8d433ba33a7c6143dfd4cb28920b12", ""),
    ),
})
OWN_PLAN_PATH = "docs/repositories/00-harness-engineering.md"
OWN_ITEM_PREFIX = b"192. `MET-036`: "
OWN_ITEM_SHA256 = "6b5b47908e537563057beaf99e14d605ecd8268b1d8e4a9fd5675c4bd7cf903b"
# P5: the raw ownership count, the base's: the products add no diagnostic.
OWNERSHIP_COUNT = 151
# P6: one added YAML per repository; each product's branch on exactly one catalog YAML.
ADDED_REPOSITORIES = MappingProxyType({
    "MET-036": "Harness-Engineering",
    "IND-BANK-003C": "mas-harness-industry-packs",
    "CON-TRANSPORT-001": "mas-harness-contracts",
})
PRODUCT_BRANCH = MappingProxyType({
    "IND-BANK-003C": "codex/ind-bank-003c-readiness-evaluator-contract",
    "CON-TRANSPORT-001": "codex/con-transport-001-offline-transport",
})
# P7 (R13 at the head): the pins this layer's authority holds, and the comparators they name. Nine packets of the contracts
# repository tie on the base; the ruling that architecture/chain-inheritance/base-tie.json asks for names CON-MODEL-001.
COMPARATORS = MappingProxyType({
    "IND-BANK-003C": MappingProxyType({
        "packet": "IND-BANK-003B", "sha256": "f57e7c0bada6a1a0b1b8e6fde7fc84a5f3e4b2f2d369b6771609bf23f6ae63c3"}),
    "CON-TRANSPORT-001": MappingProxyType({
        "packet": "CON-MODEL-001", "sha256": "d5f7ccf98a8dfa8862c204bd9be99cbfbc2307b98be00f0112f6e9dcb59abd9e"}),
})
# P8: the frozen product-packet rule still lists R6; the chain-inheritance records sit at their pins (none
# changes at this step).
V2_RULE_PATH = "architecture/chain-product-packets/rule.json"
V3_RECORDS = ("architecture/chain-inheritance/base-tie.json", "architecture/chain-inheritance/decisions.md",
              "architecture/chain-inheritance/rule.json")


def through_starter(commands: list[list[str]]) -> list[list[str]]:
    """The predecessor's commands, in order, with the starter before the script in each one that starts a file of
    scripts/; validate_readiness.py raises the limit itself and stays."""
    result = []
    for argv in commands:
        moves = (argv[:6] == UV_PYTHON and len(argv) > 6 and argv[6][:8] == "scripts/"
                 and argv[6] not in (SELF_RAISING, STARTER))
        result.append([*argv[:6], STARTER, *argv[6:]] if moves else argv)
    return result


def check_commands(commands: list[list[str]], expected: list[list[str]]) -> None:
    """The commands are the expected ones, word for word and in order, and they are the pinned 64."""
    require(len(commands) == 64 and commands == expected
            and digest(canonical(commands)) == COMMANDS_SHA256
            and sum(argv[6:7] == [STARTER] for argv in commands) == STARTED_COMMANDS
            and not any(VALIDATOR_PATH in argv for argv in commands),
            "acceptance commands: the predecessor's 64, 61 of them through the starter")


def _with_base_texts(raw: bytes, texts: Any) -> bytes:
    """raw with the base's text back at each named place, once the lines there have their pinned digest. Lines are split at
    the newline byte alone, so a carriage return belongs to its line."""
    rows = raw.split(b"\n")
    for first, count, expected, base in reversed(texts):
        require(digest(b"\n".join(rows[first - 1:first - 1 + count]) + b"\n") == expected, "MET-036 a named text drifted")
        rows = rows[:first - 1] + base.encode("utf-8").split(b"\n")[:-1] + rows[first - 1 + count:]
    return b"\n".join(rows)


def check_limit(files: Any) -> None:
    """L: the module's default limit is 2,100 s, and the module and its page are the base's bytes but for the limit's lines."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(LIMIT_TEXTS)
           and files[SUITE_PATH].count(b"\nDEADLINE_SECONDS = 2100\n") == 1 and files[SUITE_PAGE].count(b"2,100 s") == 2,
           "MET-036 L the suite's default limit is 2,100 s, in the module and on its page")
    for path in LIMIT_TEXTS:
        _bound(lambda: type(files[path]) is bytes
               and digest(_with_base_texts(files[path], LIMIT_TEXTS[path])) == LIMIT_BASE_SHA256[path],
               "MET-036 L the file differs from the base by exactly the limit's lines: " + path)


def validate_limit() -> None:
    check_limit({path: _verified(path) for path in LIMIT_TEXTS})


def recomputed(inputs: Any) -> bytes:
    """The table's bytes by the record's rule: the c3 run's milliseconds, or their mean with the dry run's where that row
    counts; a quarter of the seconds, two decimals, at least 0.01."""
    table = {}
    for name, rows in inputs["files"].items():
        counted = [rows["c3"]["ms"]]
        if rows["dry"] is not None and rows["dry"]["marked"] is False:
            counted.append(rows["dry"]["ms"])
        table[name] = max(round(sum(counted) / len(counted) / 1000 * 0.25, 2), 0.01)
    return (json.dumps(table, indent=1, sort_keys=True) + "\n").encode("utf-8")


def _whole(value: Any, least: int) -> bool:
    return type(value) is int and value >= least


def _hex(value: Any, size: int) -> bool:
    return type(value) is str and len(value) == size and all(char in "0123456789abcdef" for char in value)


def _run_row(row: Any, members: set[str]) -> bool:
    """A run's row for one file: its number and its milliseconds, and in the dry run whether it is marked."""
    return (type(row) is dict and set(row) == members and _whole(row["row"], 1) and _whole(row["ms"], 0)
            and type(row.get("marked", False)) is bool)


def check_test_files(names: Any) -> None:
    """W: the names that must have a row are the test files of the base, tests/ and ci/ alike."""
    _bound(lambda: type(names) is frozenset and digest(canonical(sorted(names))) == TEST_FILES_SHA256,
           "MET-036 W the names with a weight are the base's test files")


def check_weights(table_raw: Any, inputs_raw: Any, files: Any) -> None:
    """W: the table is what the record's rule gives, byte for byte, with one row for each name of files. Every refusal is a
    ValueError, also for bytes that are no strict JSON (a name twice, NaN, too deep) and for an argument of another kind."""
    table, record = _parsed(table_raw), _parsed(inputs_raw)
    _bound(lambda: type(table) is dict and type(record) is dict, "MET-036 W the table and its record are strict JSON objects")
    _bound(lambda: set(record) == {"schemaVersion", "factor", "rule", "runs", "files"}
           and record["schemaVersion"] == WEIGHTS_SCHEMA and record["rule"] == WEIGHTS_RULE
           and type(record["factor"]) is float and record["factor"] == 0.25,
           "MET-036 W the record's members, version, factor and rule")
    _bound(lambda: type(record["runs"]) is dict and set(record["runs"]) == {"c3", "dry"} and all(
        type(run) is dict and set(run) == {"commit", "tree", "rowsSha256", "lanes"} and _hex(run["commit"], 40)
        and _hex(run["tree"], 40) and _hex(run["rowsSha256"], 64) and _whole(run["lanes"], 1)
        for run in record["runs"].values()), "MET-036 W the record's two runs")
    _bound(lambda: type(record["files"]) is dict and all(
        name.startswith(("tests/", "ci/")) and type(rows) is dict and set(rows) == {"c3", "dry"}
        and _run_row(rows["c3"], {"row", "ms"}) and (rows["dry"] is None or _run_row(rows["dry"], {"row", "ms", "marked"}))
        for name, rows in record["files"].items()), "MET-036 W the record's rows")
    _bound(lambda: type(files) is frozenset and set(table) == set(record["files"]) == files,
           "MET-036 W the table, its record and the test files have the same names")

    def same() -> bool:
        try:
            return recomputed(record) == table_raw
        except OverflowError:
            return False
    _bound(same, "MET-036 W the table is the record's, byte for byte")


def validate_weights() -> None:
    """W over the reviewed bytes; the names are the table's own, bound to the base's test files first."""
    table_raw = _verified(WEIGHTS_PATH)
    names = frozenset(_parsed(table_raw))
    check_test_files(names)
    check_weights(table_raw, _verified(WEIGHTS_RECORD_PATH), names)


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
    """P1 and P2 over both products, read through the era."""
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
           "the meta packet's allowedPaths names both products")


def check_plan(path: Any, raw: Any) -> None:
    """P3: a product repository's plan is the base's bytes but for its one new item, at its place and with its pinned
    digest."""
    _bound(lambda: type(raw) is bytes and digest(_with_base_texts(raw, PLAN_TEXTS[path])) == PLAN_BASE_SHA256[path],
           "the plan differs from the base by exactly its one new item: " + str(path))


def check_own_plan_item(raw: Any) -> None:
    """P3: this repository's plan holds the meta item exactly once, with its pinned bytes, naming every product."""
    def holds() -> bool:
        items = [line + b"\n" for line in raw.split(b"\n") if line.startswith(OWN_ITEM_PREFIX)]
        return (type(raw) is bytes and len(items) == 1 and digest(items[0]) == OWN_ITEM_SHA256
                and all(name.encode("utf-8") in items[0] for name in PRODUCT_PACKETS))
    _bound(holds, "this repository's plan holds the MET-036 item once, naming both products")


def validate_plans() -> None:
    """P3 over the two product repositories' plans and this repository's."""
    for path in PLAN_PATHS:
        check_plan(path, _verified(path))
    check_own_plan_item(_verified(OWN_PLAN_PATH))


def check_ownership(diagnostics: Any) -> None:
    """P5: validate_packet_ownership's diagnostics are 151, the base's count, and no diagnostic names a product."""
    _bound(lambda: type(diagnostics) is list and all(type(item) is str for item in diagnostics)
           and len(diagnostics) == OWNERSHIP_COUNT
           and not any(name in item for item in diagnostics for name in PRODUCT_PACKETS),
           "the products add no ownership diagnostic: 151, none naming one")


def check_dispatch(closed: Any) -> None:
    """P5: the dispatch chain closes the live catalog, both products in it, to no diagnostic."""
    _bound(lambda: closed == [], "the dispatch chain closes every ownership diagnostic")


def check_one_per_repository(packets: Any) -> None:
    """P6: the YAMLs this packet adds (itself and its products) name each of their three repositories exactly once."""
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
    """E2: the files of slots 315's, 316's and 317's members (each head's PACKET_FILES at its merge or the base),
    less the files this step changes, equal their base bytes, and this step's authority names none of them."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(BASE_SHA256)
           and all(type(files[path]) is bytes and digest(files[path]) == BASE_SHA256[path] for path in BASE_SHA256),
           "MET-036 E2 the base files equal their base bytes")
    _bound(lambda: type(changed) is dict and type(new) is dict and not set(BASE_SHA256) & (set(changed) | set(new)),
           "MET-036 E2 this step changes no base file")


def validate_base_files() -> None:
    record = authority()
    check_base_files({path: _verified(path) for path in BASE_FILES}, record["changedFiles"], record["newFiles"])


def check_errata(classes: Any, changed: Any, befores: Any) -> None:
    """E3: class-other (authored) hunks fall only on the named files, exactly at their named base-line spans, and every
    named span has one: a hunk is placed in the before bytes by its offset plus the earlier hunks' shift, its before-text
    is there, and the base lines it spans are one of its file's named spans; every other hunk is a mechanics form v2.5
    normalises. A named path without its reverse hunks, or a hunk of another form, is refused before one is placed.
    A hunk that only adds lines before line n has the empty span (n, n - 1)."""
    _bound(lambda: type(classes) is dict and type(changed) is dict
           and all(cls in NORMALISED or (cls == "other" and path in ERRATA_LINES) for path in classes for cls in classes[path]),
           "MET-036 E3 class-other hunks fall only on the named files")
    for path, spans in ERRATA_LINES.items():
        _bound(lambda: "other" in classes[path] and type(befores[path]) is bytes,
               "MET-036 E3 the named file carries its authored hunk: " + path)
        _bound(lambda: type(changed[path]["reverseHunks"]) is list and all(
            type(hunk["at"]) is int and _base64(hunk["removeBase64"]) != _base64(hunk["insertBase64"])
            for hunk in changed[path]["reverseHunks"]),
               "MET-036 E3 the named file's reverse hunks are well formed: " + path)
        before, shift, found = befores[path], 0, set()
        for position, (cls, hunk) in enumerate(zip(classes[path], changed[path]["reverseHunks"])):
            removed, inserted = _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"])
            at = hunk["at"] + shift
            shift += len(inserted) - len(removed)
            if cls == "other":
                start = before[:at].count(b"\n") + 1
                span = (start, start + inserted[:-1].count(b"\n") - (not inserted))
                _bound(lambda: before[at:at + len(inserted)] == inserted and span in spans,
                       "MET-036 E3 an authored hunk lies at its named lines: %s hunk %d" % (path, position))
                found |= {span}
        _bound(lambda: found == set(spans), "MET-036 E3 every named span has its authored hunk: " + path)


def validate_errata() -> None:
    """E3 over the hunk-class record (bound by its newFiles digest) and each named file's before bytes, projected back
    through this layer's own hunks from its afterSha256-bound bytes."""
    record = authority()
    side = _parsed(_bound_read(HUNK_RECORD_PATH, record["newFiles"].get(HUNK_RECORD_PATH)))
    befores = {path: _undo_this_layer(path, _bound_read(path, record["changedFiles"][path]["afterSha256"]))
               for path in ERRATA_LINES if path in record["changedFiles"]}
    check_errata(side.get("classes") if type(side) is dict else None, record["changedFiles"], befores)


def validate_met_036(packets: dict[str, Any]) -> None:
    """Every era file first; then V1 (the packet's files), L (the suite's limit), W (the weights), P1 and P2 (the products
    and their key order), P3 (this packet's paths and the three plans), P4 (the registry), P6 (one added YAML per
    repository; one YAML per product branch), P7 (the productComparators pins and the inheritance predicate), P8 (R6 and
    the chain-inheritance records), E2 (the base files), E3 (the authored edits) and V6 (the hunk-class record); last, this
    layer's canonical hunks. P5's checks are pure: the head test feeds them their live results. The commands are checked in
    validate()."""
    for path in ERA_SHA256:
        _verified(path)
    validate_packet_files()
    validate_limit()
    validate_weights()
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
            == record["validatorNormalizedSha256"], "starter limit weights validator drift")
    paths = sorted((ROOT / "task-packets").glob("*.yaml"))
    old = set(record["baselinePackets"])
    require(len(paths) == 383
            and {path.stem for path in paths} == old | {NEW_PACKET, successor.NEW_PACKET, successor.successor.NEW_PACKET, *successor.successor.PRODUCT_PACKETS, successor.successor.successor.NEW_PACKET, *successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS} | set(PRODUCT_PACKETS),
            "closed 383-packet catalog retaining the 354-packet checkpoint")
    packets = {}
    for path in paths:
        if path.stem in (successor.NEW_PACKET, successor.successor.NEW_PACKET, *successor.successor.PRODUCT_PACKETS, successor.successor.successor.NEW_PACKET, *successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS):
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
            and "liveCampaignExecution" not in packet,
            "closed source-only starter-limit-weights packet")
    check_commands(commands, through_starter(previous["offlineAcceptanceCommands"]))
    require(len(packet["allowedPaths"]) == len(set(packet["allowedPaths"]))
            and set(packet["allowedPaths"]) == set(record["changedFiles"])
            | set(record["newFiles"]) | {AUTHORITY_PATH, VALIDATOR_PATH,
                                         "task-packets/" + NEW_PACKET + ".yaml"}
            | {"task-packets/" + name + ".yaml" for name in PRODUCT_PACKETS},
            "unreviewed or omitted starter-limit-weights packet path")
    for path, rule in record["changedFiles"].items():
        current = successor.historical_bytes(path, regular_bytes(path))
        require(digest(current) == rule["afterSha256"]
                and digest(historical_bytes(path, current)) == rule["beforeSha256"],
                "unreviewed current source: " + path)
    for path, expected in record["newFiles"].items():
        require(digest(successor.historical_bytes(path, regular_bytes(path))) == expected,
                "new source drift: " + path)
    validate_met_036(packets)


if __name__ == "__main__":
    validate()
    print("Starter, limit and weights valid: 383 current specifications at slot 318; 354-packet checkpoint and exact 351-packet predecessor; contract reviewed.")
