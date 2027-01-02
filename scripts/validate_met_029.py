#!/usr/bin/env python3
"""Validate MET-029 (the distribution closure proof publishing step: DIST-CLOSURE-001, K = 1): V1 this packet's files by digest; P1 the product's bytes and facts; P2 its key order; P3 the plans; P4 the registry rider; P5 ownership, the raw count with no diagnostic naming the product and the dispatch chain closed; P6 one added YAML per repository and one per product branch; P7 productComparators and the inheritance predicate; P8 R6, the chain-inheritance records and the ownership validator's named branch; E2 the base files unchanged; E3 the authored edits at their named lines; V6 the hunk-class record under v2.5."""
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
    import validate_met_030 as successor
except ImportError:
    from scripts.safe_yaml import safe_load
    from scripts import validate_met_030 as successor


ROOT = Path(__file__).resolve().parents[1]
AUTHORITY_PATH = "architecture/dist-closure-001-authority.json"
AUTHORITY_SHA256 = "b2d1e9be153f5ae5cf62e6c0ea8acdece6ba2b84f0b1cfe24617c433b18a4e66"
VALIDATOR_PATH = "scripts/validate_met_029.py"
BASE_COMMIT = "ee7d2d75d7c1da345fc915440057ad4c7f34de52"
NEW_PACKET = "MET-029"
PREVIOUS_PACKET = "MET-028"
PRODUCT_PACKETS = ("DIST-CLOSURE-001",)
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
            require(key not in result, "duplicate dist-closure-001 authority member")
            result[key] = value
        return result

    def no_constant(_value: str) -> Any:
        raise ValueError("nonfinite dist-closure-001 authority number")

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
        require(digest(raw) == AUTHORITY_SHA256, "dist closure 001 history authority digest")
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
    }, "closed dist closure 001 history authority")
    require(value["schemaVersion"] == "harness.planeon.ai/dist-closure-001-authority/v1"
            and value["authorityPacket"] == NEW_PACKET
            and value["acceptedBase"] == BASE_COMMIT
            and type(value["baselinePackets"]) is dict
            and len(value["baselinePackets"]) == 341
            and NEW_PACKET not in value["baselinePackets"]
            and type(value["changedFiles"]) is dict
            and type(value["newFiles"]) is dict
            and _sha(value["packetSha256"])
            and _sha(value["validatorNormalizedSha256"]),
            "accepted 341-packet base")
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
    # An exact 341-era byte string is already older than the successor layer.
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


# MET-029 (rulings: CONTRACT_311 section 2) publishes, in a K = 1 step, one product packet:
# task-packets/DIST-CLOSURE-001.yaml (the distribution's closure proof of the seven pre-verifier packets, after
# DIST-005B), so the catalog holds C = 343 packets at slot S = 311, under the R13 inheritance guard, and it adds
# DIST-CLOSURE-001's named branch, the second closed exact ownership exemption, to
# scripts/validate_packet_ownership.py. The product is not a chain packet: its bytes are pinned by the authority's
# productPackets, and the class functions carry the product forms. Its review series is registered by this
# packet's own rider in architecture/review-record/briefs.json (MET-029/packet).
# Repository bytes are read only through reviewed_bytes; an era file is refused unless bound by digest on every
# read. Each refusal is a pure check over the values read. Checked here: V1 the packet's two files by digest; P1
# the product's bytes and facts; P2 its key order; P3 this packet's paths and the plans (R11's differs from the
# base by exactly its tree line and its item 14; this repository's plan carries the meta item once); P4 the
# registry rider; P5 ownership (the raw diagnostics are the base's 151, none naming the product, and the dispatch
# chain closes the catalog; the head may not import the ownership validators, so these are pure checks the head
# test feeds with their live results); P6 one added YAML per repository and one YAML per product branch; P7 the
# productComparators pin and the inheritance predicate; P8 R6, the chain-inheritance records at their pins and
# the ownership validator's named branch; E2 the base files unchanged; E3 class-other hunks only at the named
# spans, read under v2.5; V6 the hunk-class record under v2.5. Last, this layer's own inverse hunks are the
# canonical ones.
PACKET_FILES = (
    'docs/repositories/11-mas-harness-distribution.md',
    'task-packets/DIST-CLOSURE-001.yaml',
)
BASE_FILES = (
    'architecture/model-weights-v2/README.md',
    'architecture/model-weights-v2/record.json',
    'docs/repositories/10-mas-harness-operator.md',
    'linux-probe-kit/README.md',
    'linux-probe-kit/cluster/admission.json',
    'linux-probe-kit/cluster/limit-range.json',
    'linux-probe-kit/cluster/namespace.json',
    'linux-probe-kit/cluster/network-policy.json',
    'linux-probe-kit/cluster/resource-quota.json',
    'linux-probe-kit/cluster/service-account.json',
    'linux-probe-kit/cluster/workloads/postgres-fixture.json',
    'linux-probe-kit/fixtures/postgres/fixture.json',
    'linux-probe-kit/helpers/arbitrary_non_root_uid.py',
    'linux-probe-kit/helpers/control_container_startup.py',
    'linux-probe-kit/helpers/default_deny_network.py',
    'linux-probe-kit/helpers/durable_restart.py',
    'linux-probe-kit/helpers/full_predecessor_regression.py',
    'linux-probe-kit/helpers/host_isolation_negatives.py',
    'linux-probe-kit/helpers/kubernetes_smoke.py',
    'linux-probe-kit/helpers/linux_target_build.py',
    'linux-probe-kit/helpers/manifest.json',
    'linux-probe-kit/helpers/postgres_migration_and_rls.py',
    'linux-probe-kit/helpers/probe_frame.py',
    'linux-probe-kit/helpers/read_only_root_filesystem.py',
    'linux-probe-kit/kit-manifest.json',
    'linux-probe-kit/kubernetes-target/target.json',
    'linux-probe-kit/rules/ARBITRARY_NON_ROOT_UID.json',
    'linux-probe-kit/rules/CONTROL_CONTAINER_STARTUP.json',
    'linux-probe-kit/rules/DEFAULT_DENY_NETWORK.json',
    'linux-probe-kit/rules/DURABLE_RESTART.json',
    'linux-probe-kit/rules/FULL_PREDECESSOR_REGRESSION.json',
    'linux-probe-kit/rules/HOST_ISOLATION_NEGATIVES.json',
    'linux-probe-kit/rules/KUBERNETES_SMOKE.json',
    'linux-probe-kit/rules/LINUX_TARGET_BUILD.json',
    'linux-probe-kit/rules/POSTGRES_MIGRATION_AND_RLS.json',
    'linux-probe-kit/rules/READ_ONLY_ROOT_FILESYSTEM.json',
    'linux-probe-kit/slots.json',
    'scripts/validate_linux_probe_kit_data.py',
    'task-packets/DIST-005B.yaml',
    'task-packets/OP-002A.yaml',
    'tests/test_linux_probe_kit_data.py',
)
REGISTRY_BASE_SHA256 = "17e1215c1ab62385d53fbfcb18fd4ca664f4f71103091ac8c83c162664dc8aa7"
BASE_SHA256 = MappingProxyType({
    "architecture/model-weights-v2/README.md": "d683c15dfb887eb543a875c133f84b97df07c70b1332b8f25f761b2df96b075a",
    "architecture/model-weights-v2/record.json": "8a9b0b4da568a7a6cf59f6603aac3e55d48d0edaabbcd50026b4fda3e9fc3605",
    "docs/repositories/10-mas-harness-operator.md": "0491b657e042bb6cc5cc3aece1ac7246fe14406c899256d354e0303946e413f2",
    "linux-probe-kit/README.md": "ded4bd3ecd685a0b1aaeab07acc2fc5ec974155da32285174aa766510ca5cff5",
    "linux-probe-kit/cluster/admission.json": "0f932f0e0a78c45b2ede64a128f782a6a5b271c10380a7e6880542f7296ea108",
    "linux-probe-kit/cluster/limit-range.json": "dbdf996bc925f75446eaf1978c3ab5f5d5355c6c8987bb71490143077cba17e6",
    "linux-probe-kit/cluster/namespace.json": "4d10d02b7a00313a535ad51588e97357c62253465cbd451d7955b040b09ef350",
    "linux-probe-kit/cluster/network-policy.json": "8b9f4d0847b26782f852d622ab70fc04a02ee2697273f2ba4fee71504380bf77",
    "linux-probe-kit/cluster/resource-quota.json": "106a51074eda122f4b2fa7e3bb2190e9b19dd9ec374f2eab45df531c781970f8",
    "linux-probe-kit/cluster/service-account.json": "38109507ff474021b07febc092e7e2739ca50f381322adbb7814334afbfe625d",
    "linux-probe-kit/cluster/workloads/postgres-fixture.json": "2039d6c54e6fd3adbbc92a4653d15acdfa535fc4c7143512bc9ea248818e770b",
    "linux-probe-kit/fixtures/postgres/fixture.json": "a9052f232b85dcc04a5a6fbb5951dc1074ea6a93af4e9433268febf65168c259",
    "linux-probe-kit/helpers/arbitrary_non_root_uid.py": "798a956bf55fc3075a36583a0bb898437c29d0a90b40c8396e26daffe4b89919",
    "linux-probe-kit/helpers/control_container_startup.py": "aa7bd27675fd6ff6aaba6fc867f398ece00e121124c283183c1975778a63f7c6",
    "linux-probe-kit/helpers/default_deny_network.py": "ab459dd7917550fe03ea6f0ff6d90db6d0fd9be592e483f62afd323454877adc",
    "linux-probe-kit/helpers/durable_restart.py": "7f16de586e967aaf1318c684342c44654c8da032bd8eb9cbc70145707deb949e",
    "linux-probe-kit/helpers/full_predecessor_regression.py": "05789494968f353266188ff53a69e8fdc59c58201e65d49fdc639c66057304e3",
    "linux-probe-kit/helpers/host_isolation_negatives.py": "629d92edb9deee805364473d9dbbafdae442c53ec88cb6f916f6cd5c9ec4caa7",
    "linux-probe-kit/helpers/kubernetes_smoke.py": "a45629df24521d9c3bd713e016e534e8be050409ff3480b73e43795f9c7b7434",
    "linux-probe-kit/helpers/linux_target_build.py": "099bcdb5435d2b6014d37fee152d8b445f42dfa56328c7b0e73e622ff4c41b6f",
    "linux-probe-kit/helpers/manifest.json": "90206a14f5f923412bb0fa68a5dc7e02bcee5a128e658a05f17e1d6f73ee7850",
    "linux-probe-kit/helpers/postgres_migration_and_rls.py": "a79f3f0f25253fe23f56a40e7830fe93f90620f63a5bb348f9797ab188c9c954",
    "linux-probe-kit/helpers/probe_frame.py": "6cb154eceaee2168b801215c892c9bce7408253c8f43e0ef12c2f08f704f8ebb",
    "linux-probe-kit/helpers/read_only_root_filesystem.py": "1e39f7819a0ca238bfb75e629b57f1d7d52476d5ff752adbf38d5a395fffacb4",
    "linux-probe-kit/kit-manifest.json": "e06ef71c14848061bf021ded89a5568462825b5dfe2ec450aa6584fc10dd29c2",
    "linux-probe-kit/kubernetes-target/target.json": "5b3e51ffb6e55232857b257d3dbf2aa70a96d4eb220ce00da5f13bf4a62728e8",
    "linux-probe-kit/rules/ARBITRARY_NON_ROOT_UID.json": "f9641240fe2a7b2f47430a68e0533ad72609c36c9be26cfad6a9461db07204db",
    "linux-probe-kit/rules/CONTROL_CONTAINER_STARTUP.json": "07364b20930981b31655fe0c3096b795007a0e6c08138197b30a7f7c1577baf3",
    "linux-probe-kit/rules/DEFAULT_DENY_NETWORK.json": "c8012fa45a245586c6983a3b03fb32a08ff17f60610f1d54348f7c0097c3d5a6",
    "linux-probe-kit/rules/DURABLE_RESTART.json": "46006a1a0bdd2428a22ce9a3b6ec6c79298c174e5b7cd8b56f40cb34c6f16aee",
    "linux-probe-kit/rules/FULL_PREDECESSOR_REGRESSION.json": "e59ebca6b122e4e6b1e4d13d46ead36609ca147b4356be8795256e1138e9f9ba",
    "linux-probe-kit/rules/HOST_ISOLATION_NEGATIVES.json": "6bebea7efda6766cd7303f53a7860f48e6e9d5f3851caf3898ffd7f823915c37",
    "linux-probe-kit/rules/KUBERNETES_SMOKE.json": "ebc32786f840e4e8526d5588fe45588325b118bcb2f03f8cc24ddb9717add5db",
    "linux-probe-kit/rules/LINUX_TARGET_BUILD.json": "ad912f7406a2c9e31c42bdeee8589c0124c09d028460e6a3e028ac8d45fdefb8",
    "linux-probe-kit/rules/POSTGRES_MIGRATION_AND_RLS.json": "48f248ba41f9f5ba0dde1e1307694f2e64967ac83b14110d18a6e2f8818cc2e7",
    "linux-probe-kit/rules/READ_ONLY_ROOT_FILESYSTEM.json": "500ecb25a861ae83cc42be46525b093aeae09eea02887aa6197747f9be2554e7",
    "linux-probe-kit/slots.json": "5d29336154d53330a1049b06db2a001df3c124ada4e714c928a7b202536fee8e",
    "scripts/validate_linux_probe_kit_data.py": "87d3948042b21d1d94c6c6ffca9805c0492554413c6e367113c15826d26aa343",
    "task-packets/DIST-005B.yaml": "bf4cfabd26a700a8eacec623018be88b06a49fa16fe17399d6c5c3b74b2db62c",
    "task-packets/OP-002A.yaml": "b5d638b56f21f686695b7fb77b1a590298b0f49433d76f427d18ef717d2a3333",
    "tests/test_linux_probe_kit_data.py": "74c974575a63b7183a8f4002e095bec279ce1cafd17efb0e7fd4fe4c07278bd6",
})
ERA_SHA256 = MappingProxyType({
    "architecture/chain-inheritance/base-tie.json": "9e536eac01affe8e174e2da09d905beb289812c2cf487dfad0d25f95bb482647",
    "architecture/chain-inheritance/decisions.md": "c0d334380200f7de008de31fbd7268cd6a154cda19dfedf4bb9e8a53db9a3f9d",
    "architecture/chain-inheritance/rule.json": "ed2a4d41df9a3624ee4c0d835bd1586b075dfe32feffd7eb0d09cce9731a9b10",
    "architecture/chain-product-packets/rule.json": "5e6e6821eace0e50e416c21ab2e605a165b2e69e455cf3fa6b051f7db99fb4d4",
    "architecture/model-weights-v2/README.md": "d683c15dfb887eb543a875c133f84b97df07c70b1332b8f25f761b2df96b075a",
    "architecture/model-weights-v2/record.json": "8a9b0b4da568a7a6cf59f6603aac3e55d48d0edaabbcd50026b4fda3e9fc3605",
    "architecture/review-briefs/REVIEW_BRIEF_PACKET.md": "6dcff68d7e6b01823f1740063e94910edcc159a71a6ee803f1b66c62fd06e274",
    "architecture/review-record/briefs.json": "8aac0dd95ccba7affcb7ea56029a9d76f6f5685bb55cdd65dbdd7e93529e7f3d",
    "ci/chain_checkpoint.py": "8c8789073698f4e7441b6fda6e7fae8675ad9e8cdd3b30c1a4471809fdc874a0",
    "docs/repositories/00-harness-engineering.md": "f2ba189300667c8a6a8b45fd6666802c610cb33151e689539d091d024e476ad3",
    "docs/repositories/10-mas-harness-operator.md": "0491b657e042bb6cc5cc3aece1ac7246fe14406c899256d354e0303946e413f2",
    "docs/repositories/11-mas-harness-distribution.md": "781f2533c2fa2a7505770a043ad1fd1ad65e0ead5271b5257b47e545cb14fcb4",
    "linux-probe-kit/README.md": "ded4bd3ecd685a0b1aaeab07acc2fc5ec974155da32285174aa766510ca5cff5",
    "linux-probe-kit/cluster/admission.json": "0f932f0e0a78c45b2ede64a128f782a6a5b271c10380a7e6880542f7296ea108",
    "linux-probe-kit/cluster/limit-range.json": "dbdf996bc925f75446eaf1978c3ab5f5d5355c6c8987bb71490143077cba17e6",
    "linux-probe-kit/cluster/namespace.json": "4d10d02b7a00313a535ad51588e97357c62253465cbd451d7955b040b09ef350",
    "linux-probe-kit/cluster/network-policy.json": "8b9f4d0847b26782f852d622ab70fc04a02ee2697273f2ba4fee71504380bf77",
    "linux-probe-kit/cluster/resource-quota.json": "106a51074eda122f4b2fa7e3bb2190e9b19dd9ec374f2eab45df531c781970f8",
    "linux-probe-kit/cluster/service-account.json": "38109507ff474021b07febc092e7e2739ca50f381322adbb7814334afbfe625d",
    "linux-probe-kit/cluster/workloads/postgres-fixture.json": "2039d6c54e6fd3adbbc92a4653d15acdfa535fc4c7143512bc9ea248818e770b",
    "linux-probe-kit/fixtures/postgres/fixture.json": "a9052f232b85dcc04a5a6fbb5951dc1074ea6a93af4e9433268febf65168c259",
    "linux-probe-kit/helpers/arbitrary_non_root_uid.py": "798a956bf55fc3075a36583a0bb898437c29d0a90b40c8396e26daffe4b89919",
    "linux-probe-kit/helpers/control_container_startup.py": "aa7bd27675fd6ff6aaba6fc867f398ece00e121124c283183c1975778a63f7c6",
    "linux-probe-kit/helpers/default_deny_network.py": "ab459dd7917550fe03ea6f0ff6d90db6d0fd9be592e483f62afd323454877adc",
    "linux-probe-kit/helpers/durable_restart.py": "7f16de586e967aaf1318c684342c44654c8da032bd8eb9cbc70145707deb949e",
    "linux-probe-kit/helpers/full_predecessor_regression.py": "05789494968f353266188ff53a69e8fdc59c58201e65d49fdc639c66057304e3",
    "linux-probe-kit/helpers/host_isolation_negatives.py": "629d92edb9deee805364473d9dbbafdae442c53ec88cb6f916f6cd5c9ec4caa7",
    "linux-probe-kit/helpers/kubernetes_smoke.py": "a45629df24521d9c3bd713e016e534e8be050409ff3480b73e43795f9c7b7434",
    "linux-probe-kit/helpers/linux_target_build.py": "099bcdb5435d2b6014d37fee152d8b445f42dfa56328c7b0e73e622ff4c41b6f",
    "linux-probe-kit/helpers/manifest.json": "90206a14f5f923412bb0fa68a5dc7e02bcee5a128e658a05f17e1d6f73ee7850",
    "linux-probe-kit/helpers/postgres_migration_and_rls.py": "a79f3f0f25253fe23f56a40e7830fe93f90620f63a5bb348f9797ab188c9c954",
    "linux-probe-kit/helpers/probe_frame.py": "6cb154eceaee2168b801215c892c9bce7408253c8f43e0ef12c2f08f704f8ebb",
    "linux-probe-kit/helpers/read_only_root_filesystem.py": "1e39f7819a0ca238bfb75e629b57f1d7d52476d5ff752adbf38d5a395fffacb4",
    "linux-probe-kit/kit-manifest.json": "e06ef71c14848061bf021ded89a5568462825b5dfe2ec450aa6584fc10dd29c2",
    "linux-probe-kit/kubernetes-target/target.json": "5b3e51ffb6e55232857b257d3dbf2aa70a96d4eb220ce00da5f13bf4a62728e8",
    "linux-probe-kit/rules/ARBITRARY_NON_ROOT_UID.json": "f9641240fe2a7b2f47430a68e0533ad72609c36c9be26cfad6a9461db07204db",
    "linux-probe-kit/rules/CONTROL_CONTAINER_STARTUP.json": "07364b20930981b31655fe0c3096b795007a0e6c08138197b30a7f7c1577baf3",
    "linux-probe-kit/rules/DEFAULT_DENY_NETWORK.json": "c8012fa45a245586c6983a3b03fb32a08ff17f60610f1d54348f7c0097c3d5a6",
    "linux-probe-kit/rules/DURABLE_RESTART.json": "46006a1a0bdd2428a22ce9a3b6ec6c79298c174e5b7cd8b56f40cb34c6f16aee",
    "linux-probe-kit/rules/FULL_PREDECESSOR_REGRESSION.json": "e59ebca6b122e4e6b1e4d13d46ead36609ca147b4356be8795256e1138e9f9ba",
    "linux-probe-kit/rules/HOST_ISOLATION_NEGATIVES.json": "6bebea7efda6766cd7303f53a7860f48e6e9d5f3851caf3898ffd7f823915c37",
    "linux-probe-kit/rules/KUBERNETES_SMOKE.json": "ebc32786f840e4e8526d5588fe45588325b118bcb2f03f8cc24ddb9717add5db",
    "linux-probe-kit/rules/LINUX_TARGET_BUILD.json": "ad912f7406a2c9e31c42bdeee8589c0124c09d028460e6a3e028ac8d45fdefb8",
    "linux-probe-kit/rules/POSTGRES_MIGRATION_AND_RLS.json": "48f248ba41f9f5ba0dde1e1307694f2e64967ac83b14110d18a6e2f8818cc2e7",
    "linux-probe-kit/rules/READ_ONLY_ROOT_FILESYSTEM.json": "500ecb25a861ae83cc42be46525b093aeae09eea02887aa6197747f9be2554e7",
    "linux-probe-kit/slots.json": "5d29336154d53330a1049b06db2a001df3c124ada4e714c928a7b202536fee8e",
    "scripts/validate_linux_probe_kit_data.py": "87d3948042b21d1d94c6c6ffca9805c0492554413c6e367113c15826d26aa343",
    "scripts/validate_packet_ownership.py": "294fbecf9328cd509e281eac9e34aa5bfddf7ff03c7ec3431323a27a67a946c5",
    "task-packets/DIST-005B.yaml": "bf4cfabd26a700a8eacec623018be88b06a49fa16fe17399d6c5c3b74b2db62c",
    "task-packets/DIST-CLOSURE-001.yaml": "fee2af7f16281a0f5e9d59c26f02cb7620239412f89b81d6e7fd336f53387ee5",
    "task-packets/OP-002A.yaml": "b5d638b56f21f686695b7fb77b1a590298b0f49433d76f427d18ef717d2a3333",
    "tests/test_linux_probe_kit_data.py": "74c974575a63b7183a8f4002e095bec279ce1cafd17efb0e7fd4fe4c07278bd6",
})
ERRATA_LINES = MappingProxyType({
    "docs/repositories/11-mas-harness-distribution.md": ((157, 157), (238, 238)),
    "scripts/validate_packet_ownership.py": ((416, 416), (441, 441)),
    "task-packets/README.md": ((1962, 1962),),
    "tests/test_ci_performance.py": ((169, 169),),
    "tests/test_credential_lifecycle.py": ((362, 362),),
    "tests/test_met_verify_006.py": ((1111, 1112),),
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
    require(expected is not None, "MET-029 reviewed bytes are bound: " + str(path))
    require(type(raw) is bytes and digest(raw) == expected, "unreviewed MET-029 source: " + path)
    return raw


def _verified(path: str) -> bytes:
    """reviewed_bytes, checked against its era digest on every read; a path outside the era is refused before it is
    read."""
    require(type(path) is str and path in ERA_SHA256, "MET-029 reviewed bytes are bound: " + str(path))
    return _era_bytes(path, reviewed_bytes(path))


def _bound_read(path: str, expected: Any) -> bytes:
    """reviewed_bytes of a file named by an era-verified record, checked against the digest that record gives it."""
    require(type(path) is str and _sha(expected), "MET-029 bound read: " + str(path))
    _path(path)
    raw = reviewed_bytes(path)
    require(type(raw) is bytes and digest(raw) == expected, "MET-029 bound file drift: " + path)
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
           "the registry differs from the base by exactly the MET-029 packet rider, pinning the generic packet "
           "brief")


def validate_registry() -> None:
    """V4 over briefs.json and the generic packet brief."""
    check_registry(_verified(REGISTRY_PATH), {PACKET_BRIEF: _verified(PACKET_BRIEF)})


def check_packet_files(files: Any) -> None:
    """V1: the packet's files are exactly these, and each one's bytes equal the sha256 pinned for it."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(PACKET_FILES) and len(files) == len(PACKET_FILES),
           "MET-029 V1 the packet files are exactly the two")
    for path in PACKET_FILES:
        _bound(lambda: type(files[path]) is bytes and digest(files[path]) == ERA_SHA256[path],
               "MET-029 V1 a packet file's bytes equal its pinned digest: " + path)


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
           "MET-029 V6 the hunk-class record is closed and names this layer's authority")
    _bound(lambda: record["hunkClassVocabulary"] == list(HUNK_VOCABULARY)
           and record["hunkClassRuleSha256"] == HUNK_RULE_SHA256 == rule_sha,
           "MET-029 V6 the hunk-class record's vocabulary and rule digest are v2.5's")
    _bound(lambda: type(record["hunkClassContext"]) is dict and set(record["hunkClassContext"]) == set(HUNK_CONTEXT)
           and record["hunkClassContext"] == {"newPacket": NEW_PACKET, "prevValidator": HUNK_CONTEXT["prevValidator"],
                                              "prevTest": HUNK_CONTEXT["prevTest"], "steps": [1, 2], "countPairs": []},
           "MET-029 V6 the hunk-class record's context is this step's names")
    classes = record.get("classes") if type(record) is dict else None
    _bound(lambda: type(changed) is dict and type(classes) is dict and set(classes) == set(changed)
           and all(type(classes[p]) is list and all(type(c) is str for c in classes[p])
                   and len(classes[p]) == len(changed[p].get("reverseHunks", [])) for p in changed),
           "MET-029 V6 the hunk-class record lists one class per hunk for exactly the changed files")
    for path, entry in changed.items():
        seen = set()
        for position, (cls, hunk) in enumerate(zip(classes[path], entry.get("reverseHunks", []))):
            _bound(lambda: cls in HUNK_VOCABULARY and cls == classify(
                path, afters[path], hunk["at"], _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"]), context,
                seen=seen),
                   "MET-029 V6 a recorded class re-checks by position: %s hunk %d" % (path, position))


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
           "MET-029 E3 class-other hunks fall only on the named files")
    for path, spans in ERRATA_LINES.items():
        _bound(lambda: "other" in classes[path] and type(befores[path]) is bytes,
               "MET-029 E3 the named file carries its authored hunk: " + path)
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
                       "MET-029 E3 an authored hunk lies at its named lines: %s hunk %d" % (path, position))


def validate_errata() -> None:
    """E3 over the hunk-class record (bound by its newFiles digest) and each named file's before bytes, projected back
    through this layer's own hunks from its afterSha256-bound bytes."""
    record = authority()
    side = _parsed(_bound_read(HUNK_RECORD_PATH, record["newFiles"].get(HUNK_RECORD_PATH)))
    befores = {path: _undo_this_layer(path, _bound_read(path, record["changedFiles"][path]["afterSha256"]))
               for path in ERRATA_LINES if path in record["changedFiles"]}
    check_errata(side.get("classes") if type(side) is dict else None, record["changedFiles"], befores)


SLOT = 311
HUNK_RECORD_PATH = "architecture/chain-checkpoint/hunk-classes/311.json"
READER_NAME = "_met_029_chain_checkpoint"
HUNK_CONTEXT = MappingProxyType({"newPacket": NEW_PACKET, "prevValidator": "scripts/validate_met_028.py",
                                 "prevTest": "tests/test_met_028.py", "steps": (1, 2), "countPairs": ()})
PRODUCT_PATHS = MappingProxyType({name: "task-packets/" + name + ".yaml" for name in PRODUCT_PACKETS})
# P1: the product's frozen facts; allowedPaths and acceptance argv by the digest of their canonical JSON lists.
PRODUCT_FACTS = MappingProxyType({
    "DIST-CLOSURE-001": MappingProxyType({"repository": "mas-harness-distribution", "branch": "codex/dist-closure-001-proof",
                 "predecessors": ("DIST-005B",),
                 "allowedPaths": "05c22f0593b305652794d582a5a04f59a942185403d233957ab4f60929d57447",
                 "commands": "1c119a2ffce2f264ee2e77fc2355157d8087f096eb8267aec8c1764d12c92820"}),
})
# P1: the commit the product's contracts write in full (R11's main at DIST-005B's merge).
PRODUCT_PINS = MappingProxyType({
    "DIST-CLOSURE-001": ("948783b92007dac6cf46cd22a10970c78ab2557a",),
})
# P2: the product's keys are its predecessor's, in the same order.
KEY_ORDER_BASE = MappingProxyType({"DIST-CLOSURE-001": "DIST-005B"})
# P3: R11's plan, the base's bytes plus exactly its tree line and its item 14; this repository's plan, its meta item.
PLAN_PATHS = ("docs/repositories/11-mas-harness-distribution.md",)
PLAN_BASE_SHA256 = MappingProxyType({
    "docs/repositories/11-mas-harness-distribution.md": "10ac191a39b2b584e91fd650af9760ebc504bc6d23fd622ee004f58966ea7d52",
})
PLAN_INSERT_SHA256 = MappingProxyType({
    "docs/repositories/11-mas-harness-distribution.md": ("f125dd73f5550af30cb7b87df83d491239fd7cb38671fce330bec6dff34af1d8", "04176b409e8f04b9a5bcdae77a0b125428f2d85eb14baa1a1198aaa05f664520"),
})
OWN_PLAN_PATH = "docs/repositories/00-harness-engineering.md"
OWN_ITEM_PREFIX = "185. `MET-029`: "
OWN_ITEM_SHA256 = "75630378ca31f9028a62ff443c39e099a68d3d9c7faf3a6cb015757c8c2a7c58"
# P5: the raw ownership count, the base's: DIST-CLOSURE-001's named branch clears its descriptor diagnostic.
OWNERSHIP_COUNT = 151
# P6: one added YAML per repository; the product's branch on exactly one catalog YAML.
ADDED_REPOSITORIES = MappingProxyType({
    "MET-029": "Harness-Engineering",
    "DIST-CLOSURE-001": "mas-harness-distribution",
})
PRODUCT_BRANCH = MappingProxyType({
    "DIST-CLOSURE-001": "codex/dist-closure-001-proof",
})
# P7 (R13 at the head): the pin this layer's authority holds, and the comparator it names.
COMPARATORS = MappingProxyType({
    "DIST-CLOSURE-001": MappingProxyType({"packet": "DIST-005B",
                 "sha256": "bf4cfabd26a700a8eacec623018be88b06a49fa16fe17399d6c5c3b74b2db62c"}),
})
# P8: the frozen product-packet rule still lists R6; the chain-inheritance records sit at their pins (none
# changes at this step); the ownership validator holds DIST-CLOSURE-001's named branch once, after
# CTRL-CLOSURE-001's and before the exact-descriptor rule.
V2_RULE_PATH = "architecture/chain-product-packets/rule.json"
V3_RECORDS = ("architecture/chain-inheritance/base-tie.json", "architecture/chain-inheritance/decisions.md",
              "architecture/chain-inheritance/rule.json")
OWNERSHIP_PATH = "scripts/validate_packet_ownership.py"
OWNERSHIP_RULE = "elif targets and not is_product_bootstrap and repository in PRODUCT_BOOTSTRAP_PACKETS:"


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


def check_plan(path: Any, raw: Any, inserts: Any) -> None:
    """P3: a repository plan is the base's bytes plus exactly its yes'd texts: each insert occurs once, and with every
    insert removed the plan's digest is the base's."""
    def holds() -> bool:
        text = raw.decode("utf-8")
        if type(inserts) is not list or len(inserts) != len(PLAN_INSERT_SHA256[path]):
            return False
        rest = text
        for insert, expected in zip(inserts, PLAN_INSERT_SHA256[path]):
            if type(insert) is not str or digest(insert.encode("utf-8")) != expected or text.count(insert) != 1:
                return False
            rest = rest.replace(insert, "", 1)
        return digest(rest.encode("utf-8")) == PLAN_BASE_SHA256[path]
    _bound(holds, "the plan differs from the base by exactly its yes'd texts: " + str(path))


def plan_inserts(path: str, raw: bytes) -> list[str]:
    """The yes'd texts in a plan, found by digest: every line of the plan whose digest is one of the pinned inserts
    (R11's tree line and its item 14 are one line each)."""
    lines = raw.decode("utf-8").splitlines(keepends=True)
    found = []
    for expected in PLAN_INSERT_SHA256[path]:
        hits = [line for line in lines if digest(line.encode("utf-8")) == expected]
        found.append(hits[0] if len(hits) == 1 else "")
    return found


def check_own_plan_item(raw: Any) -> None:
    """P3: this repository's plan holds the meta item exactly once, with its pinned text, naming every product."""
    def holds() -> bool:
        items = [line for line in raw.decode("utf-8").splitlines(keepends=True) if line.startswith(OWN_ITEM_PREFIX)]
        return (len(items) == 1 and digest(items[0].encode("utf-8")) == OWN_ITEM_SHA256
                and all(name in items[0] for name in PRODUCT_PACKETS))
    _bound(holds, "this repository's plan holds the MET-029 item once, naming the product")


def validate_plans() -> None:
    """P3 over R11's plan and this repository's plan."""
    for path in PLAN_PATHS:
        raw = _verified(path)
        check_plan(path, raw, plan_inserts(path, raw))
    check_own_plan_item(_verified(OWN_PLAN_PATH))


def check_ownership(diagnostics: Any) -> None:
    """P5: validate_packet_ownership's diagnostics are 151, the base's count: DIST-CLOSURE-001's named branch
    clears its exact-descriptor diagnostic, and no diagnostic names the product."""
    _bound(lambda: type(diagnostics) is list and all(type(item) is str for item in diagnostics)
           and len(diagnostics) == OWNERSHIP_COUNT
           and not any(name in item for item in diagnostics for name in PRODUCT_PACKETS),
           "the product adds no ownership diagnostic: 151, none naming it")


def check_dispatch(closed: Any) -> None:
    """P5: the dispatch chain closes the live catalog, DIST-CLOSURE-001 in it, to no diagnostic."""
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


def check_ownership_validator(raw: Any) -> None:
    """P8: validate_packet_ownership is its reviewed bytes, with DIST-CLOSURE-001's named branch once,
    directly after CTRL-CLOSURE-001's and before the exact-descriptor rule (CONTRACT_311 section 4b)."""
    def holds() -> bool:
        text = raw.decode("utf-8")
        ctrl, dist = 'elif packet_id == "CTRL-CLOSURE-001":', 'elif packet_id == "DIST-CLOSURE-001":'
        return (digest(raw) == ERA_SHA256[OWNERSHIP_PATH] and text.count(ctrl) == 1 and text.count(dist) == 1
                and text.count(OWNERSHIP_RULE) == 1
                and text.index(ctrl) < text.index(dist) < text.index(OWNERSHIP_RULE))
    _bound(holds, "validate_packet_ownership holds DIST-CLOSURE-001's named branch once, after CTRL-CLOSURE-001's")


def _era_read(path: Any) -> bytes:
    """The checker's injected reader: an era file's verified bytes; any other path is refused (a ValueError), so a
    packet reference outside the era does not resolve."""
    return _verified(path)


def check_base_files(files: Any, changed: Any, new: Any) -> None:
    """E2: the files of slots 308's, 309's and 310's members (each head's PACKET_FILES at its merge or the base),
    less the files this step changes, equal their base bytes, and this step's authority names none of them."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(BASE_SHA256)
           and all(type(files[path]) is bytes and digest(files[path]) == BASE_SHA256[path] for path in BASE_SHA256),
           "MET-029 E2 the base files equal their base bytes")
    _bound(lambda: type(changed) is dict and type(new) is dict and not set(BASE_SHA256) & (set(changed) | set(new)),
           "MET-029 E2 this step changes no base file")


def validate_base_files() -> None:
    record = authority()
    check_base_files({path: _verified(path) for path in BASE_FILES}, record["changedFiles"], record["newFiles"])


def validate_met_029(packets: dict[str, Any]) -> None:
    """Every era file first; then V1 (the packet's files), P1 and P2 (the product and its key order), P3
    (this packet's paths and the two plans), P4 (the registry), P6 (one added YAML per repository; one YAML per
    product branch), P7 (the productComparators pin and the inheritance predicate), P8 (R6, the
    chain-inheritance records, the ownership validator's named branch), E2 (the base files), E3 (the authored
    edits) and V6 (the hunk-class record); last, this layer's canonical hunks. P5's checks are pure: the head
    test feeds them their live results."""
    for path in ERA_SHA256:
        _verified(path)
    validate_packet_files()
    validate_products()
    check_own_paths(packets[NEW_PACKET])
    validate_plans()
    validate_registry()
    check_one_per_repository(packets)
    check_branch_unique(packets)
    validate_comparators()
    validate_records()
    check_ownership_validator(_verified(OWNERSHIP_PATH))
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
            == record["validatorNormalizedSha256"], "dist closure 001 validator drift")
    paths = sorted((ROOT / "task-packets").glob("*.yaml"))
    old = set(record["baselinePackets"])
    require(len(paths) == 383
            and {path.stem for path in paths} == old | {NEW_PACKET, successor.NEW_PACKET, successor.successor.NEW_PACKET, *successor.successor.PRODUCT_PACKETS, successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS} | set(PRODUCT_PACKETS),
            "closed 383-packet catalog retaining the 343-packet checkpoint")
    packets = {}
    for path in paths:
        if path.stem in (successor.NEW_PACKET, successor.successor.NEW_PACKET, *successor.successor.PRODUCT_PACKETS, successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS):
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
            "closed source-only dist-closure-001 packet and inherited commands")
    require(len(packet["allowedPaths"]) == len(set(packet["allowedPaths"]))
            and set(packet["allowedPaths"]) == set(record["changedFiles"])
            | set(record["newFiles"]) | {AUTHORITY_PATH, VALIDATOR_PATH,
                                         "task-packets/" + NEW_PACKET + ".yaml"}
            | {"task-packets/" + name + ".yaml" for name in PRODUCT_PACKETS},
            "unreviewed or omitted dist-closure-001 packet path")
    for path, rule in record["changedFiles"].items():
        current = successor.historical_bytes(path, regular_bytes(path))
        require(digest(current) == rule["afterSha256"]
                and digest(historical_bytes(path, current)) == rule["beforeSha256"],
                "unreviewed current source: " + path)
    for path, expected in record["newFiles"].items():
        require(digest(successor.historical_bytes(path, regular_bytes(path))) == expected,
                "new source drift: " + path)
    validate_met_029(packets)


if __name__ == "__main__":
    validate()
    print("Distribution closure proof valid: 383 current specifications at slot 311; 343-packet checkpoint and exact 341-packet predecessor; contract reviewed.")
