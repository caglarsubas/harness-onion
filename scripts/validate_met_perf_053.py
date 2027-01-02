#!/usr/bin/env python3
"""Validate MET-PERF-053 (a K = 4 step: scripts/run_validator.py imports a script's chain of modules newest first, by scripts/chain_order.py, and it publishes KN-TRANSPORT-001, CTRL-STATUS-HONEST-001, TRUST-SAFE-OPA-001 and CON-PROTOCOL-002): the commands are the predecessor's; V1 this packet's files by digest, the order, the starter, its test and the closed list among them; V2 the two changed files of the order give their older bytes back; P1 to P8 the products, their plans and pins, the registry rider and the ownership findings with their one closer; E2 the base files, the ownership validator among them; E3 the authored edits; V6 the hunk-class record; every older layer reads history through this one."""
from __future__ import annotations

import ast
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
    import validate_met_perf_054 as successor
except ImportError:
    from scripts.safe_yaml import safe_load
    from scripts import validate_met_perf_054 as successor


ROOT = Path(__file__).resolve().parents[1]
AUTHORITY_PATH = "architecture/chain-order-authority.json"
AUTHORITY_SHA256 = "d707cb390ccdf2c104a93a70ba53ecd8995834e68de957e83db0b92655eb2add"
VALIDATOR_PATH = "scripts/validate_met_perf_053.py"
BASE_COMMIT = "0be0eb99939409042d6658fd0b5b5eff4f1b2625"
NEW_PACKET = "MET-PERF-053"
PREVIOUS_PACKET = "MET-PERF-052"
PRODUCT_PACKETS = ("KN-TRANSPORT-001", "CTRL-STATUS-HONEST-001", "TRUST-SAFE-OPA-001", "CON-PROTOCOL-002")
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
            require(key not in result, "duplicate chain-order authority member")
            result[key] = value
        return result

    def no_constant(_value: str) -> Any:
        raise ValueError("nonfinite chain-order authority number")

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
        require(digest(raw) == AUTHORITY_SHA256, "chain order history authority digest")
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
    }, "closed chain order history authority")
    require(value["schemaVersion"] == "harness.planeon.ai/chain-order-authority/v1"
            and value["authorityPacket"] == NEW_PACKET
            and value["acceptedBase"] == BASE_COMMIT
            and type(value["baselinePackets"]) is dict
            and len(value["baselinePackets"]) == 358
            and NEW_PACKET not in value["baselinePackets"]
            and type(value["changedFiles"]) is dict
            and type(value["newFiles"]) is dict
            and _sha(value["packetSha256"])
            and _sha(value["validatorNormalizedSha256"]),
            "accepted 358-packet base")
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
    # An exact 358-era byte string is already older than the successor layer.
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


# MET-PERF-053 (rulings: CONTRACT_321 section 2) has two parts, a K = 4 step. Order: before scripts/run_validator.py runs a script, it reads the
# script's chain of modules by scripts/chain_order.py and imports them one after the other, each after all that it imports, under a
# recursion limit of 500; so no import waits inside another one. The packet's 64 commands are the predecessor's; how the
# starter begins 61 of them changes, not which.
# Published with it: KN-TRANSPORT-001, CTRL-STATUS-HONEST-001, TRUST-SAFE-OPA-001 and CON-PROTOCOL-002.
# Repository bytes are read only through reviewed_bytes; an era file is refused unless bound by digest on every read. Each refusal
# is a pure check over the values read. Checked here: the commands (validate() asks for exactly the predecessor's list, as it
# is, and for the list's pinned digest); V1 the packet's files by digest; V2 this layer's reverse hunks give the starter and its
# test their older bytes back, by their own pinned digests;
# P1 the products' bytes and facts; P2 their key order; P3 this packet's paths and the plans (each product repository's plan
# differs from the base by exactly one item, at its place; this repository's plan carries the meta item once); P4 the registry
# rider; P5 ownership (the raw diagnostics are 162: the base's 151 and the eleven of the closed list, which name two products; this
# layer's closer, the outermost call of the dispatch chain, takes exactly these eleven, and the chain closes the catalog; the
# head may not import the ownership validators, so the counts are pure checks the head test feeds with their live results);
# P6 one added YAML per repository and one YAML per product branch; P7 the productComparators pins and the inheritance
# predicate, whose comparator is the last predecessor; P8 R6 and the chain-inheritance records at their pins; E2 the base files
# unchanged: the earlier members' files and the ownership validator; E3 class-other hunks exactly at the named spans, one at
# each, read under v2.5; V6 the hunk-class record under v2.5. Last, this layer's own inverse hunks are the canonical ones. No check
# reads the order's or the starter's syntax tree: their digests cover them, and the packet's tests ask for their behaviour.
# check_canonical_hunks is the chain's common frame: its rules come from _rules(), which holds their shape; handed a rule of
# another shape by itself, it leaves with Python's own error. The
# earlier heads that hold the older starter or its test by digest read them through historical_bytes, so no guard byte changes.
PACKET_FILES = (
    'architecture/chain-order-guest-pairs.json',
    'docs/repositories/01-mas-harness-contracts.md',
    'docs/repositories/04-mas-harness-control-plane.md',
    'docs/repositories/07-mas-harness-knowledge-plane.md',
    'docs/repositories/09-mas-harness-trust-plane.md',
    'scripts/chain_order.py',
    'scripts/run_validator.py',
    'task-packets/CON-PROTOCOL-002.yaml',
    'task-packets/CTRL-STATUS-HONEST-001.yaml',
    'task-packets/KN-TRANSPORT-001.yaml',
    'task-packets/TRUST-SAFE-OPA-001.yaml',
    'tests/test_met_perf_053_chain_order_oracle.py',
    'tests/test_run_validator.py',
)
BASE_FILES = (
    'architecture/diagnostic-one-record/README.md',
    'architecture/diagnostic-one-record/limits.json',
    'architecture/suite-weights-318-inputs.json',
    'ci/parallel_suite.py',
    'ci/parallel_suite_weights.json',
    'ci/pytest_diagnostics.py',
    'ci/run_packet_argv.py',
    'docs/TRUSTED_RUNNER_CONTRACT.md',
    'docs/alpha-2/PARALLEL_SUITE_PERF035.md',
    'docs/repositories/03-mas-harness-industry-packs.md',
    'scripts/validate_packet_ownership.py',
    'task-packets/CON-PROTOCOL-001.yaml',
    'task-packets/CON-TRANSPORT-001.yaml',
    'task-packets/CTRL-SETUP-LATER-001.yaml',
    'task-packets/IND-BANK-003C.yaml',
    'tests/test_diagnostic_repair.py',
    'tests/test_met_perf_043_oracle.py',
    'tests/test_met_perf_051_one_record_oracle.py',
    'tests/test_met_perf_052_runner_lanes_oracle.py',
    'tests/test_pytest_diagnostics.py',
)
REGISTRY_BASE_SHA256 = "ba479c67699f1d010d713a33379f8641fc19eda18487596471755762841f210e"
BASE_SHA256 = MappingProxyType({
    "architecture/diagnostic-one-record/README.md": "28be5c9add259c3090b979b779aa8404b41a6860356f40447306382b262adebf",
    "architecture/diagnostic-one-record/limits.json": "5880909cba821af22022e353f28ce8627cd9e0155188f8feb746a5324f21d424",
    "architecture/suite-weights-318-inputs.json": "fc015be967782c3a1a7d1f420bfc9fe7ad3896cf933be9a7f3ebd2d34f397dd2",
    "ci/parallel_suite.py": "87161bd09b796b36ef7e205f5ec1d52cbb1e88f521c212c5b26bd5735f0350b7",
    "ci/parallel_suite_weights.json": "8edb9776a4364a9fe8f2fb99677b96e41debc9cfdf8cc60fb3171547f036b07c",
    "ci/pytest_diagnostics.py": "d7b7c9a4c89a9b7286d96fedb42d6c75fac1aabed63cb2e432191a7340f73cec",
    "ci/run_packet_argv.py": "445cf3595c17d352baa655f6ffd7b692bca98dd6be59f18f1415a94c24ae6437",
    "docs/TRUSTED_RUNNER_CONTRACT.md": "3eee94797d8eef8aba3f109eb43cc7436258d3599abb429567b7c5b8383faab1",
    "docs/alpha-2/PARALLEL_SUITE_PERF035.md": "ccab4b8ec2ec6885057046e1032c71a0a7c57ba08e2cb26dedfabefe9cd65da7",
    "docs/repositories/03-mas-harness-industry-packs.md": "ccad3a4070a8aa03d4fd5721e1202fe3b16add03e25b34634eec847ec34eca49",
    "scripts/validate_packet_ownership.py": "087d848b34bbab76d9bce36e3df59178376635ce8f1f3cbe5939ffbcebbd787f",
    "task-packets/CON-PROTOCOL-001.yaml": "1cdd19a7c1cfc23d03706b99f522795d1f89e3610acb36645cd0df4c4ed51d25",
    "task-packets/CON-TRANSPORT-001.yaml": "96d3a53bc70d9bfc61ca818c5359dce087f2cf4e66d6d079c6d3abde2ff23b8d",
    "task-packets/CTRL-SETUP-LATER-001.yaml": "f0b8940b89f95cba4446a4c32541d6228daf12ac550fb8b5385e052c8368f9ca",
    "task-packets/IND-BANK-003C.yaml": "d2a5850ef3f1813dd93c103de4d7d4913a2910f39f0f7ae3486f18aa935157e2",
    "tests/test_diagnostic_repair.py": "81520a2c2dc0529fc7668a0215da509c3c86ba6213d846496df54106b7dae5b8",
    "tests/test_met_perf_043_oracle.py": "9703f10c45485419a6a55c94953995c93bdbcbaeb3cbe9f680e29fd4d1e30b63",
    "tests/test_met_perf_051_one_record_oracle.py": "8474074343052b2336198a058781f995b0104b917eef150265dd009af8e28416",
    "tests/test_met_perf_052_runner_lanes_oracle.py": "c133e7a26c003428353b2a0f8395a9fce61499a33073f3839fbab892917cedfc",
    "tests/test_pytest_diagnostics.py": "2881b5e7487c88f7ca58da1774dcc6805948348d17c752db76fbdf4c2e7684ac",
})
ERA_SHA256 = MappingProxyType({
    "architecture/chain-inheritance/base-tie.json": "9e536eac01affe8e174e2da09d905beb289812c2cf487dfad0d25f95bb482647",
    "architecture/chain-inheritance/decisions.md": "c0d334380200f7de008de31fbd7268cd6a154cda19dfedf4bb9e8a53db9a3f9d",
    "architecture/chain-inheritance/rule.json": "ed2a4d41df9a3624ee4c0d835bd1586b075dfe32feffd7eb0d09cce9731a9b10",
    "architecture/chain-order-guest-pairs.json": "a29ae4724d3afadf7f5d68c127b5efd2750b2aba7c6bdb10d75c80428c0528ab",
    "architecture/chain-product-packets/rule.json": "5e6e6821eace0e50e416c21ab2e605a165b2e69e455cf3fa6b051f7db99fb4d4",
    "architecture/diagnostic-one-record/README.md": "28be5c9add259c3090b979b779aa8404b41a6860356f40447306382b262adebf",
    "architecture/diagnostic-one-record/limits.json": "5880909cba821af22022e353f28ce8627cd9e0155188f8feb746a5324f21d424",
    "architecture/review-briefs/REVIEW_BRIEF_PACKET.md": "6dcff68d7e6b01823f1740063e94910edcc159a71a6ee803f1b66c62fd06e274",
    "architecture/review-record/briefs.json": "3564e55a6d03e8311908244b9f5cd6d5d72016d8c791a5059d29e5547e81dee3",
    "architecture/suite-weights-318-inputs.json": "fc015be967782c3a1a7d1f420bfc9fe7ad3896cf933be9a7f3ebd2d34f397dd2",
    "ci/chain_checkpoint.py": "8c8789073698f4e7441b6fda6e7fae8675ad9e8cdd3b30c1a4471809fdc874a0",
    "ci/parallel_suite.py": "87161bd09b796b36ef7e205f5ec1d52cbb1e88f521c212c5b26bd5735f0350b7",
    "ci/parallel_suite_weights.json": "8edb9776a4364a9fe8f2fb99677b96e41debc9cfdf8cc60fb3171547f036b07c",
    "ci/pytest_diagnostics.py": "d7b7c9a4c89a9b7286d96fedb42d6c75fac1aabed63cb2e432191a7340f73cec",
    "ci/run_packet_argv.py": "445cf3595c17d352baa655f6ffd7b692bca98dd6be59f18f1415a94c24ae6437",
    "docs/TRUSTED_RUNNER_CONTRACT.md": "3eee94797d8eef8aba3f109eb43cc7436258d3599abb429567b7c5b8383faab1",
    "docs/alpha-2/PARALLEL_SUITE_PERF035.md": "ccab4b8ec2ec6885057046e1032c71a0a7c57ba08e2cb26dedfabefe9cd65da7",
    "docs/repositories/00-harness-engineering.md": "138301e91dc7204ce4eecf8b0a9bbf9afa5e5a96ce29f644c0888d0586182198",
    "docs/repositories/01-mas-harness-contracts.md": "8dd631e4b7698437d42686f3e2e04a9ab84a789ad3237f423f56539d60ef355c",
    "docs/repositories/03-mas-harness-industry-packs.md": "ccad3a4070a8aa03d4fd5721e1202fe3b16add03e25b34634eec847ec34eca49",
    "docs/repositories/04-mas-harness-control-plane.md": "9f86b992aa617eb77db22c8131d60395bd6f04071127c9f637e3362e59a54c3d",
    "docs/repositories/07-mas-harness-knowledge-plane.md": "0de0c9c7f499981c2de7f8eb200f13b69d6da1eb7048ecc3531ac218cf4dab19",
    "docs/repositories/09-mas-harness-trust-plane.md": "ef5c285ef759e25ee4ab116c007e31b0d911d4249b7406301845c678ad2279b5",
    "scripts/chain_order.py": "c6828308b31f64032fa18ec6c808905d3f2496bcf7f05a9189be6d0962793ebd",
    "scripts/run_validator.py": "56ff75f6c295e9a7ec35b6370490f16db3e3562d708e0b175e8d5e07a30055bc",
    "scripts/validate_conformance_reference_measurement.py": "bcdc4304b55b94d79d5d0548a2a49772a4ab9075ce0a64c6e0177fa0797352ab",
    "scripts/validate_packet_ownership.py": "087d848b34bbab76d9bce36e3df59178376635ce8f1f3cbe5939ffbcebbd787f",
    "task-packets/CON-PROTOCOL-001.yaml": "1cdd19a7c1cfc23d03706b99f522795d1f89e3610acb36645cd0df4c4ed51d25",
    "task-packets/CON-PROTOCOL-002.yaml": "8025362a976a4e1ed9c011faff52ca7cd7f858d7dbbbee85a87669c806619b33",
    "task-packets/CON-TRANSPORT-001.yaml": "96d3a53bc70d9bfc61ca818c5359dce087f2cf4e66d6d079c6d3abde2ff23b8d",
    "task-packets/CTRL-INTEGRATE-001.yaml": "28441f4febf41c7228b516ca8f674785d28842aa6c3443f8fefebeb4a6e7de95",
    "task-packets/CTRL-SETUP-LATER-001.yaml": "f0b8940b89f95cba4446a4c32541d6228daf12ac550fb8b5385e052c8368f9ca",
    "task-packets/CTRL-STATUS-HONEST-001.yaml": "04d938aac1444e8cabda4a750257d7c58909d8b1ae107934eab8018ebf54e503",
    "task-packets/IND-BANK-003C.yaml": "d2a5850ef3f1813dd93c103de4d7d4913a2910f39f0f7ae3486f18aa935157e2",
    "task-packets/KN-DATA-002.yaml": "ddd3b5f0f21705eb1ea07103dc91b194703dea50935e0e37c9796101e3239e40",
    "task-packets/KN-TRANSPORT-001.yaml": "0fce77329d9675ca6344973768dfadd22c34fb6fde0f2ca4ba5ac3e1279133ab",
    "task-packets/TRUST-SAFE-ADOPT-PINS-001.yaml": "8ef5d61dc65ce2d0ca1c1e4727451b70c77e053ff44c73c2c45af9450f1c608b",
    "task-packets/TRUST-SAFE-OPA-001.yaml": "5f2236486cbf996a55098dbaa27b72b945c6db33a5c6553e15c2b619d47081f2",
    "tests/test_diagnostic_repair.py": "81520a2c2dc0529fc7668a0215da509c3c86ba6213d846496df54106b7dae5b8",
    "tests/test_met_perf_043_oracle.py": "9703f10c45485419a6a55c94953995c93bdbcbaeb3cbe9f680e29fd4d1e30b63",
    "tests/test_met_perf_051_one_record_oracle.py": "8474074343052b2336198a058781f995b0104b917eef150265dd009af8e28416",
    "tests/test_met_perf_052_runner_lanes_oracle.py": "c133e7a26c003428353b2a0f8395a9fce61499a33073f3839fbab892917cedfc",
    "tests/test_met_perf_053_chain_order_oracle.py": "582ed697c93fc16ed4f074c671df43332c5a4df613b91d3245bb943f7d647828",
    "tests/test_pytest_diagnostics.py": "2881b5e7487c88f7ca58da1774dcc6805948348d17c752db76fbdf4c2e7684ac",
    "tests/test_run_validator.py": "3abbbc227b0e6e8cb88fcfbc6c08d175c0dfd6b555552f3e79b6212e1b4c7f8f",
})
# An authored hunk that only adds lines has no line of the base; its span is written (n, n - 1): before the base's line n.
ERRATA_LINES = MappingProxyType({
    "docs/repositories/01-mas-harness-contracts.md": ((184, 183),),
    "docs/repositories/04-mas-harness-control-plane.md": ((207, 206),),
    "docs/repositories/07-mas-harness-knowledge-plane.md": ((425, 424),),
    "docs/repositories/09-mas-harness-trust-plane.md": ((177, 176),),
    "scripts/run_validator.py": ((3, 3), (7, 6), (14, 13), (39, 38), (43, 43), (46, 45)),
    "scripts/validate_conformance_reference_measurement.py": ((618, 617), (645, 645)),
    "task-packets/README.md": ((2029, 2028),),
    "tests/test_ci_performance.py": ((169, 169),),
    "tests/test_conformance_consumer_closure.py": ((132, 132), (133, 132), (158, 157)),
    "tests/test_conformance_performance_followup.py": ((123, 123), (124, 123), (149, 148)),
    "tests/test_conformance_reference_measurement.py": ((203, 203), (224, 223)),
    "tests/test_conformance_successor_checkpoint.py": ((188, 188), (190, 190)),
    "tests/test_credential_lifecycle.py": ((362, 362),),
    "tests/test_met_028.py": ((1625, 1625),),
    "tests/test_met_029.py": ((1608, 1608),),
    "tests/test_met_031.py": ((1665, 1665),),
    "tests/test_met_033.py": ((1803, 1803),),
    "tests/test_met_036.py": ((1936, 1936),),
    "tests/test_met_verify_006.py": ((1125, 1129),),
    "tests/test_run_validator.py": ((8, 7), (16, 16), (40, 39), (59, 58), (152, 152), (158, 157)),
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
HUNK_RECORD_PATH = "architecture/chain-checkpoint/hunk-classes/321.json"
READER_NAME = "_met_perf_053_chain_checkpoint"
HUNK_CONTEXT = MappingProxyType({"newPacket": NEW_PACKET, "prevValidator": "scripts/validate_met_perf_052.py",
                                 "prevTest": "tests/test_met_perf_052.py", "steps": (1, 5), "countPairs": ()})
# V2: the two changed files of the order as they were before this step.
OLDER_SHA256 = MappingProxyType({
    "scripts/run_validator.py": "5ec78da2a8d3b6cc0e59aa9059c0f91d219840d58b9366e7e2685f794fef0651",
    "tests/test_run_validator.py": "0e7fa30e150a6933a079e719ccdded22d8be76e15258e684234d2ada0df5e580",
})
PRODUCT_PATHS = MappingProxyType({name: "task-packets/" + name + ".yaml" for name in PRODUCT_PACKETS})
# P1: the products' frozen facts; allowedPaths and acceptance argv by the digest of their canonical JSON lists. The
# predecessors stand in the packet's order; the last one is the comparator (P7).
PRODUCT_FACTS = MappingProxyType({
    "KN-TRANSPORT-001": MappingProxyType({
        "repository": "mas-harness-knowledge-plane", "branch": "codex/kn-transport-001-offline-transport",
        "predecessors": ("KN-DATA-002",),
        "allowedPaths": "303fced1ce9c844755a47a246018d81df1545989ab15cff019548097a345512e",
        "commands": "8c8759328c0a93bd9f9e9469446ffc6167bd81c3b446545884ebf884edeb993d",
        "prefetch": (("make", "prefetch"),)}),
    "CTRL-STATUS-HONEST-001": MappingProxyType({
        "repository": "mas-harness-control-plane", "branch": "codex/ctrl-status-honest-001-not-known",
        "predecessors": ("CTRL-TRANSPORT-002A", "CTRL-CLOSURE-001", "CTRL-CONSOLE-HONEST-001", "CTRL-SETUP-LATER-001"),
        "allowedPaths": "05c3da6f8abb929fbec1f843c221a5f63b3948b9d6676a9798976b80ccab6c56",
        "commands": "4f5580a0afa845faa7d8d8cff60681929c0f33de2c72017d78656e1876f8930e",
        "prefetch": ()}),
    "TRUST-SAFE-OPA-001": MappingProxyType({
        "repository": "mas-harness-trust-plane", "branch": "codex/trust-safe-opa-001-engine-adapter",
        "predecessors": ("TRUST-003", "TRUST-SAFE-ADOPT-PINS-001"),
        "allowedPaths": "2b92f50397a0763608546bfa9b1118b0ffd14d0532d4b158f6e3afd7831dbd9d",
        "commands": "b7076439aa870b8f659d07780234bc60056072c7d4d9b052d17756843f90a10f",
        "prefetch": ()}),
    "CON-PROTOCOL-002": MappingProxyType({
        "repository": "mas-harness-contracts", "branch": "codex/con-protocol-002-protocol-pairs",
        "predecessors": ("CON-PROTOCOL-001",),
        "allowedPaths": "09c2ce33931880ba582a41781747e16bbf34fb7dedbcac91b680fcb8e945bf1a",
        "commands": "1346ca2b2ed62b54c872249d97b0cae291dd1c6288acc96e975bb0fa0d95a562",
        "prefetch": ()}),
})
# P1: the commit that each product's contracts write in full: its repository's main at the seal.
PRODUCT_PINS = MappingProxyType({
    "KN-TRANSPORT-001": ("2056405d747f10bcea36f089fcd6f2de474b3ee5",),
    "CTRL-STATUS-HONEST-001": ("16f9255137f0876dafda4a28b8d55388b4fb7173",),
    "TRUST-SAFE-OPA-001": ("932adb95a43c98ef7303e09223a8cd0e6d087266",),
    "CON-PROTOCOL-002": ("5b06b1d7a90fdf896a68fe44c5b4f6a6d9622367",),
})
# P2: a product's keys are its comparator's, its last predecessor's, in the same order.
KEY_ORDER_BASE = MappingProxyType({name: PRODUCT_FACTS[name]["predecessors"][-1] for name in PRODUCT_PACKETS})
# P3: each product repository's plan is the base's bytes but for one new item at its place: the item's line, 1, its digest, and
# the base's text there, which is empty. This repository's plan: its meta item.
PLAN_PATHS = ("docs/repositories/07-mas-harness-knowledge-plane.md", "docs/repositories/04-mas-harness-control-plane.md",
              "docs/repositories/09-mas-harness-trust-plane.md", "docs/repositories/01-mas-harness-contracts.md")
PLAN_BASE_SHA256 = MappingProxyType({
    "docs/repositories/07-mas-harness-knowledge-plane.md": "fade5781b66dfd89c8b78e704566d9425df050e0625fd40a65ef29b1a2cec12d",
    "docs/repositories/04-mas-harness-control-plane.md": "d56bd40a0ea74559b6bae3f0a2b6eb15fd4344c7e835023ef75fc3e69cefe3e0",
    "docs/repositories/09-mas-harness-trust-plane.md": "d4f6126323819000445d4c3e187a94d4f0fe628cce877c5e80368b7f8bb89c47",
    "docs/repositories/01-mas-harness-contracts.md": "ab5365e88869f01c5d1f5304d6e8bf75b59e5e07399718b8989dee1c6aaf98c3",
})
PLAN_TEXTS = MappingProxyType({
    "docs/repositories/07-mas-harness-knowledge-plane.md": (
        (425, 1, "6cbce02ce41e084c6e7ba7775aa78ae0cee606f643b530288f9a41d0eeca4b35", ""),
    ),
    "docs/repositories/04-mas-harness-control-plane.md": (
        (207, 1, "451f9075fd28562a7cb602e989ed34744f7ff4546dabc1225b94585a76aad409", ""),
    ),
    "docs/repositories/09-mas-harness-trust-plane.md": (
        (177, 1, "bedc22aa40c5ad6927c8f5010aa584fb573331940a4c4533267d1ba10753cb28", ""),
    ),
    "docs/repositories/01-mas-harness-contracts.md": (
        (184, 1, "e1bedd6463531e3c4229b7391d16ce61aa6160cfceb42c3b342e93ba8789593a", ""),
    ),
})
OWN_PLAN_PATH = "docs/repositories/00-harness-engineering.md"
OWN_ITEM_PREFIX = b"195. `MET-PERF-053`: "
OWN_ITEM_SHA256 = "a0de95f6ec5c0b2023b3ee43b5b3c308f9efd30c96cb2efceb9c58bfc9802c60"
# P5: the raw ownership count: the base's 151 and the eleven findings of the closed list. Ten are pairs of a product and a packet of
# its repository that another packet has superseded; the last names one product alone, for one exact path of its repository's
# root. The list keys each finding by its whole text and by the sha256 of every packet that it names.
CHAIN_PATH = "scripts/validate_conformance_reference_measurement.py"
CLOSER_NAME = "close_chain_order_guest_findings"
CLOSED_BEFORE = "close_signature_bundle_v03_overlaps"
CLOSER_REFUSAL = "missing or changed closed chain-order guest dispatch"
UNTOLD = "diagnostics that give no text"
CHAIN_REFUSAL = "errors + ['missing or changed closed reference/candidate dispatch']"
PAIRS_PATH = "architecture/chain-order-guest-pairs.json"
PAIRS_SHA256 = "a29ae4724d3afadf7f5d68c127b5efd2750b2aba7c6bdb10d75c80428c0528ab"
PAIRS_MEMBERS = frozenset({"baseDiagnostics", "closes", "counts", "liveDiagnosticsWithProducts", "noPredecessorSemantics", "pairs",
                           "rule", "singles"})
PAIR_PARTNER, PAIR_PRODUCT, SINGLE_PRODUCT = "CTRL-INTEGRATE-001", "CTRL-STATUS-HONEST-001", "KN-TRANSPORT-001"
PAIR_PACKETS = MappingProxyType({
    "CTRL-INTEGRATE-001": "28441f4febf41c7228b516ca8f674785d28842aa6c3443f8fefebeb4a6e7de95",
    "CTRL-STATUS-HONEST-001": "04d938aac1444e8cabda4a750257d7c58909d8b1ae107934eab8018ebf54e503",
    "KN-TRANSPORT-001": "0fce77329d9675ca6344973768dfadd22c34fb6fde0f2ca4ba5ac3e1279133ab",
})
PAIR_MESSAGE = "unordered same-repository packets %s and %s overlap at '%s' and '%s'"
SINGLE_MESSAGE = "product packet KN-TRANSPORT-001 may not share bootstrap-owned Makefile"
OWNERSHIP_BASE_COUNT, LISTED_COUNT, OWNERSHIP_COUNT = 151, 11, 162
# P6: one added YAML per repository; each product's branch on exactly one catalog YAML.
ADDED_REPOSITORIES = MappingProxyType({
    "MET-PERF-053": "Harness-Engineering",
    "KN-TRANSPORT-001": "mas-harness-knowledge-plane",
    "CTRL-STATUS-HONEST-001": "mas-harness-control-plane",
    "TRUST-SAFE-OPA-001": "mas-harness-trust-plane",
    "CON-PROTOCOL-002": "mas-harness-contracts",
})
PRODUCT_BRANCH = MappingProxyType({name: PRODUCT_FACTS[name]["branch"] for name in PRODUCT_PACKETS})
# P7 (R13 at the head): the pins this layer's authority holds, and the comparators they name: each product's last predecessor.
COMPARATORS = MappingProxyType({
    "KN-TRANSPORT-001": MappingProxyType({
        "packet": "KN-DATA-002", "sha256": "ddd3b5f0f21705eb1ea07103dc91b194703dea50935e0e37c9796101e3239e40"}),
    "CTRL-STATUS-HONEST-001": MappingProxyType({
        "packet": "CTRL-SETUP-LATER-001", "sha256": "f0b8940b89f95cba4446a4c32541d6228daf12ac550fb8b5385e052c8368f9ca"}),
    "TRUST-SAFE-OPA-001": MappingProxyType({
        "packet": "TRUST-SAFE-ADOPT-PINS-001", "sha256": "8ef5d61dc65ce2d0ca1c1e4727451b70c77e053ff44c73c2c45af9450f1c608b"}),
    "CON-PROTOCOL-002": MappingProxyType({
        "packet": "CON-PROTOCOL-001", "sha256": "1cdd19a7c1cfc23d03706b99f522795d1f89e3610acb36645cd0df4c4ed51d25"}),
})
# P8: the frozen product-packet rule still lists R6; the chain-inheritance records sit at their pins (none
# changes at this step).
V2_RULE_PATH = "architecture/chain-product-packets/rule.json"
V3_RECORDS = ("architecture/chain-inheritance/base-tie.json", "architecture/chain-inheritance/decisions.md",
              "architecture/chain-inheritance/rule.json")


def reviewed_bytes(path: str) -> bytes:
    """This packet's reviewed bytes of path; a bridged successor projects newer bytes back first."""
    return successor.historical_bytes(path, regular_bytes(path))


def _era_bytes(path: Any, raw: Any) -> bytes:
    """An era file's bytes, checked against its era digest; a path outside the era is refused."""
    expected = ERA_SHA256.get(path) if type(path) is str else None
    require(expected is not None, "MET-PERF-053 reviewed bytes are bound: " + str(path))
    require(type(raw) is bytes and digest(raw) == expected, "unreviewed MET-PERF-053 source: " + path)
    return raw


def _verified(path: str) -> bytes:
    """reviewed_bytes, checked against its era digest on every read; a path outside the era is refused before it is
    read."""
    require(type(path) is str and path in ERA_SHA256, "MET-PERF-053 reviewed bytes are bound: " + str(path))
    return _era_bytes(path, reviewed_bytes(path))


def _bound_read(path: str, expected: Any) -> bytes:
    """reviewed_bytes of a file named by an era-verified record, checked against the digest that record gives it."""
    require(type(path) is str and _sha(expected), "MET-PERF-053 bound read: " + str(path))
    _path(path)
    raw = reviewed_bytes(path)
    require(type(raw) is bytes and digest(raw) == expected, "MET-PERF-053 bound file drift: " + path)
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
           "the registry differs from the base by exactly the MET-PERF-053 packet rider, pinning the generic packet "
           "brief")


def validate_registry() -> None:
    """P4 over briefs.json and the generic packet brief."""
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
           "MET-PERF-053 V1 the packet files are exactly these")
    for path in PACKET_FILES:
        _bound(lambda: type(files[path]) is bytes and digest(files[path]) == ERA_SHA256[path],
               "MET-PERF-053 V1 a packet file's bytes equal its pinned digest: " + path)


def validate_packet_files() -> None:
    check_packet_files({path: _verified(path) for path in PACKET_FILES})


def check_older_bytes(files: Any) -> None:
    """V2: the changed files of the order are exactly these two, and each one's bytes before this step equal the sha256
    pinned for them."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(OLDER_SHA256),
           "MET-PERF-053 V2 the changed files of the order are exactly the two")
    for path in OLDER_SHA256:
        _bound(lambda: type(files[path]) is bytes and digest(files[path]) == OLDER_SHA256[path],
               "MET-PERF-053 V2 a changed file of the order gives its older bytes back: " + path)


def validate_older_bytes() -> None:
    """V2 over each of the two, undone by this layer's own reverse hunks from its era-verified bytes."""
    check_older_bytes({path: _undo_this_layer(path, _verified(path)) for path in OLDER_SHA256})


def _with_base_texts(raw: bytes, texts: Any) -> bytes:
    """raw with the base's text back at each named place, once the lines there have their pinned digest. Lines are split at
    the newline byte alone, so a carriage return belongs to its line."""
    rows = raw.split(b"\n")
    for first, count, expected, base in reversed(texts):
        require(digest(b"\n".join(rows[first - 1:first - 1 + count]) + b"\n") == expected, "MET-PERF-053 a named text drifted")
        rows = rows[:first - 1] + base.encode("utf-8").split(b"\n")[:-1] + rows[first - 1 + count:]
    return b"\n".join(rows)


def check_product_bytes(name: Any, raw: Any) -> None:
    """P1: a product's bytes equal the sha256 pinned for it."""
    _bound(lambda: type(raw) is bytes and digest(raw) == ERA_SHA256[PRODUCT_PATHS[name]],
           "the product's bytes equal its pinned digest: " + str(name))


def check_product_facts(name: Any, packet: Any) -> None:
    """P1: a product's parsed facts are the frozen ones: id, repository, branch, predecessors, allowedPaths and
    acceptance argv (by canonical digest, in order), its frozen prefetch, warm-source access prohibited, no source reuse, and
    its repository's main written in full in its contracts."""
    _bound(lambda: type(packet) is dict and packet["id"] == name
           and packet["repository"] == PRODUCT_FACTS[name]["repository"]
           and packet["branch"] == PRODUCT_FACTS[name]["branch"]
           and packet["predecessors"] == list(PRODUCT_FACTS[name]["predecessors"])
           and digest(canonical(packet["allowedPaths"])) == PRODUCT_FACTS[name]["allowedPaths"]
           and digest(canonical(packet["offlineAcceptanceCommands"])) == PRODUCT_FACTS[name]["commands"]
           and packet["prefetchCommands"] == [list(argv) for argv in PRODUCT_FACTS[name]["prefetch"]]
           and packet["warmSourceAccess"] == "PROHIBITED_DURING_IMPLEMENTATION" and packet["sourceReuse"] == []
           and all(pin in " ".join(packet["contracts"]) for pin in PRODUCT_PINS[name]),
           "the product's facts are the frozen ones: " + str(name))


def check_key_order(packet: Any, base_packet: Any) -> None:
    """P2: a product's keys are its predecessor's, in the same order."""
    _bound(lambda: type(packet) is dict and type(base_packet) is dict and list(packet) == list(base_packet),
           "a product keeps its predecessor's key order")


def validate_products() -> None:
    """P1 and P2 over every product, read through the era."""
    for name in PRODUCT_PACKETS:
        raw = _verified(PRODUCT_PATHS[name])
        check_product_bytes(name, raw)
        check_product_facts(name, safe_load(raw))
    for name, base_name in KEY_ORDER_BASE.items():
        check_key_order(safe_load(_verified(PRODUCT_PATHS[name])), safe_load(_verified("task-packets/" + base_name + ".yaml")))


def check_own_paths(packet: Any) -> None:
    """P3: this packet's allowedPaths, a list by its type, names every product it publishes."""
    _bound(lambda: type(packet) is dict and type(packet["allowedPaths"]) is list
           and all(PRODUCT_PATHS[name] in packet["allowedPaths"] for name in PRODUCT_PACKETS),
           "the meta packet's allowedPaths names every product")


def check_plan(path: Any, raw: Any) -> None:
    """P3: a product repository's plan is the base's bytes but for its one new item, at its place and with its pinned
    digest."""
    _bound(lambda: type(raw) is bytes and digest(_with_base_texts(raw, PLAN_TEXTS[path])) == PLAN_BASE_SHA256[path],
           "the plan differs from the base by exactly its one new item: " + str(path))


def check_own_plan_item(raw: Any) -> None:
    """P3: this repository's plan holds the meta item exactly once, with its pinned bytes, naming every product."""
    def holds() -> bool:
        if type(raw) is not bytes:
            return False
        items = [line + b"\n" for line in raw.split(b"\n") if line.startswith(OWN_ITEM_PREFIX)]
        return (len(items) == 1 and digest(items[0]) == OWN_ITEM_SHA256
                and all(name.encode("utf-8") in items[0] for name in PRODUCT_PACKETS))
    _bound(holds, "this repository's plan holds the MET-PERF-053 item once, naming every product")


def validate_plans() -> None:
    """P3 over each product repository's plan and this repository's."""
    for path in PLAN_PATHS:
        check_plan(path, _verified(path))
    check_own_plan_item(_verified(OWN_PLAN_PATH))


def listed_messages() -> tuple[str, ...]:
    """The eleven messages of the era-bound closed list, the pairs first (its shape is check_pairs')."""
    record = parse(_verified(PAIRS_PATH))
    return tuple(entry["message"] for entry in (*record["pairs"], *record["singles"]))


def check_pairs(record: Any) -> None:
    """P5: the closed list is ten distinct pair messages, each made of its own two paths and keyed by CTRL-INTEGRATE-001 and
    CTRL-STATUS-HONEST-001 with their pinned sha256, and one message on the root Makefile, keyed by KN-TRANSPORT-001 alone;
    each reason is a closed mapping of texts and names no product, so none says that a product supersedes or follows its
    partner; the counts are 11, 151 and 162, integers by type; a listed packet has its id and its sha256 and no more."""
    def holds() -> bool:
        pairs, singles = record["pairs"], record["singles"]
        closed = lambda value, *names: type(value) is dict and set(value) == set(names)
        number = lambda value, wanted: type(value) is int and value == wanted
        key = lambda entry: [(packet["id"], packet["sha256"]) if closed(packet, "id", "sha256") else None for packet in entry["packets"]]
        listed = lambda *names: [(name, PAIR_PACKETS[name]) for name in names]
        ten, one = PAIR_PARTNER + " x " + PAIR_PRODUCT, SINGLE_PRODUCT + " Makefile"
        text = lambda value: type(value) is str and value != ""
        return (type(record) is dict and set(record) == PAIRS_MEMBERS and type(pairs) is list and type(singles) is list
                and len(pairs) == len({entry["message"] for entry in pairs}) == LISTED_COUNT - 1
                and all(type(entry["overlap"]) is list and len(entry["overlap"]) == 2 and key(entry) == listed(PAIR_PARTNER, PAIR_PRODUCT)
                        and entry["message"] == PAIR_MESSAGE % (PAIR_PARTNER, PAIR_PRODUCT, *entry["overlap"]) for entry in pairs)
                and [(entry["message"], key(entry)) for entry in singles] == [(SINGLE_MESSAGE, listed(SINGLE_PRODUCT))]
                and all(closed(entry, "message", "overlap", "packets", "reason")
                        and closed(entry["reason"], "ruling", "successorOfSuperseded", "superseded") for entry in pairs)
                and all(closed(entry, "message", "packets", "reason")
                        and closed(entry["reason"], "namedException", "ruling") for entry in singles)
                and text(record["rule"]) and text(record["noPredecessorSemantics"])
                and all(text(value) for entry in (*pairs, *singles) for value in entry["reason"].values())
                and not any(name in canonical(entry["reason"]).decode("utf-8")
                            for entry in (*pairs, *singles) for name in PRODUCT_PACKETS)
                and closed(record["counts"], ten, one) and number(record["counts"][ten], LISTED_COUNT - 1) and number(record["counts"][one], 1)
                and number(record["closes"], LISTED_COUNT) and number(record["baseDiagnostics"], OWNERSHIP_BASE_COUNT)
                and number(record["liveDiagnosticsWithProducts"], OWNERSHIP_COUNT))
    _bound(holds, "the closed list keys ten pair messages and one Makefile message by the three listed packets")


def check_ownership(diagnostics: Any) -> None:
    """P5: validate_packet_ownership's diagnostics are 162: the eleven of the closed list, each once, and 151 others, the base's
    count, none of which names a product."""
    def holds() -> bool:
        messages = listed_messages()
        others = [item for item in diagnostics if item not in messages]
        return (type(diagnostics) is list and all(type(item) is str for item in diagnostics)
                and len(diagnostics) == OWNERSHIP_COUNT and len(others) == OWNERSHIP_BASE_COUNT
                and len(messages) == LISTED_COUNT and all(diagnostics.count(item) == 1 for item in messages)
                and not any(name in item for item in others for name in PRODUCT_PACKETS))
    _bound(holds, "the products add exactly the eleven listed ownership diagnostics: 162, none other naming one")


def check_dispatch(closed: Any) -> None:
    """P5: the dispatch chain closes the live catalog, every product in it, to no diagnostic."""
    _bound(lambda: closed == [], "the dispatch chain closes every ownership diagnostic")


def check_closer_position(raw: Any) -> None:
    """P5: validate_dispatch_ownership has two returns and no third: the first calls this layer's closer, outermost, around slot
    310's; the other, for a refusal, gives the raw findings and one more line. The chain file calls the closer nowhere else."""
    def holds() -> bool:
        try:
            tree = ast.parse(raw.decode("utf-8"))
        except SyntaxError:
            return False
        called = lambda node: node.func.id if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) else ""
        chain = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "validate_dispatch_ownership"]
        returns = [node.value for node in ast.walk(chain[0]) if isinstance(node, ast.Return)]     # the outer one comes first
        return ([called(node) for node in ast.walk(tree)].count(CLOSER_NAME) == 1 and (len(chain), len(returns)) == (1, 2)
                and called(returns[0]) == CLOSER_NAME and len(returns[0].args) == 2 and not returns[0].keywords
                and called(returns[0].args[1]) == CLOSED_BEFORE and ast.unparse(returns[1]) == CHAIN_REFUSAL)
    _bound(holds, "close_chain_order_guest_findings is the outermost closer of validate_dispatch_ownership")


def _told(errors: Any) -> list[Any]:
    """Every member of a list or a tuple; for any other value one line: its text, or UNTOLD when the text itself fails."""
    if type(errors) in (list, tuple):
        return [*errors]
    try:
        return [str(errors)]
    except Exception:
        return [UNTOLD]


def close_chain_order_guest_findings(packets: Any, errors: Any) -> list[str]:
    """CONTRACT_321 section 6c: remove exactly the eleven messages of the era-bound closed list, only if each stands there exactly
    once, and only while each listed packet in packets equals its verified YAML bytes, parsed; otherwise keep every error and
    add a refusal. An error on the way is that refusal and goes no further; a value that is no list and no tuple is told in one
    line (_told). The outermost call of validate_dispatch_ownership; a second call finds no message and refuses. It carries no
    predecessor semantics, and it knows no path and no pattern: another finding on the same packets stays."""
    try:
        require(type(errors) is list and all(type(item) is str for item in errors), "diagnostic list")
        raw = _verified(PAIRS_PATH)
        require(digest(raw) == PAIRS_SHA256, "exact closed list")
        check_pairs(parse(raw))
        for name, expected in PAIR_PACKETS.items():
            packet_raw = _verified("task-packets/" + name + ".yaml")
            require(digest(packet_raw) == expected and type(packets) is dict
                    and canonical(packets.get(name)) == canonical(safe_load(packet_raw)), "exact listed packet")
        messages = listed_messages()
        require(all(errors.count(item) == 1 for item in messages), "exact single chain-order guest findings")
        return [item for item in errors if item not in messages]
    except Exception:
        return [*_told(errors), CLOSER_REFUSAL]


def validate_ownership() -> None:
    """P5 over the reviewed bytes of the dispatch chain and of the closed list."""
    check_closer_position(_verified(CHAIN_PATH))
    check_pairs(_parsed(_verified(PAIRS_PATH)))


def check_one_per_repository(packets: Any) -> None:
    """P6: the YAMLs this packet adds (itself and its products) name each of their repositories exactly once."""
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
    """P7: the authority's productComparators is exactly the pinned comparator for every product, in install order; each pin is
    an object by its type."""
    _bound(lambda: type(value) is dict and list(value) == list(PRODUCT_PACKETS)
           and all(type(pin) is dict for pin in value.values()) and value == {k: dict(v) for k, v in COMPARATORS.items()},
           "productComparators pins each product's comparator")


def check_inheritance(name: Any, packet: Any, comparator: Any) -> None:
    """P7: the packet's predecessors are exactly those that its text names, in that order; the comparator is the last of them,
    the pinned one, and names the product's repository; and every one of its argv is in the product's list, byte-exact and
    in order (the verifier's require_inherits); a comparator without commands is refused. The digest of its bytes on the base is check_comparators' part."""
    def holds() -> bool:
        it, kept = iter(packet["offlineAcceptanceCommands"]), comparator["offlineAcceptanceCommands"]
        return (type(kept) is list and len(kept) > 0 and packet["predecessors"] == list(PRODUCT_FACTS[name]["predecessors"])
                and comparator["id"] == packet["predecessors"][-1] == COMPARATORS[name]["packet"]
                and comparator["repository"] == packet["repository"]
                and all(any(argv == cand for cand in it) for argv in kept))
    _bound(holds, "the product keeps every command of its comparator, its last predecessor, in order: " + str(name))


def validate_comparators() -> None:
    """P7 over the authority and the reviewed product and comparator bytes."""
    check_comparators(authority()["productComparators"])
    for name in PRODUCT_PACKETS:
        base_name = COMPARATORS[name]["packet"]
        check_inheritance(name, safe_load(_verified(PRODUCT_PATHS[name])),
                          safe_load(_verified("task-packets/" + base_name + ".yaml")))


def check_rule_records(rule_raw: Any, records: Any) -> None:
    """P8: the frozen product-packet rule still lists R6 in its list of refusals, and the chain-inheritance records (base-tie.json,
    decisions.md and rule.json) are at their pins, bound by the era digests: none changes at this step."""
    rule = _parsed(rule_raw)
    _bound(lambda: type(rule) is dict and type(rule["refusals"]) is list and "R6" in rule["refusals"]
           and type(records) is dict and sorted(records) == sorted(V3_RECORDS)
           and all(type(records[path]) is bytes and digest(records[path]) == ERA_SHA256[path]
                   for path in V3_RECORDS),
           "R6 stays listed and the chain-inheritance records are at their pins")


def validate_records() -> None:
    """P8 over the reviewed bytes."""
    check_rule_records(_verified(V2_RULE_PATH), {path: _verified(path) for path in V3_RECORDS})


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
    pair from the authority's baselinePackets size, then countPairs; the products from the authority's productPackets (K = 4); the new tests from newFiles."""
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
           "MET-PERF-053 V6 the hunk-class record is closed and names this layer's authority")
    _bound(lambda: record["hunkClassVocabulary"] == list(HUNK_VOCABULARY)
           and record["hunkClassRuleSha256"] == HUNK_RULE_SHA256 == rule_sha,
           "MET-PERF-053 V6 the hunk-class record's vocabulary and rule digest are v2.5's")
    _bound(lambda: type(record["hunkClassContext"]) is dict and set(record["hunkClassContext"]) == set(HUNK_CONTEXT)
           and all(type(step) is int for step in record["hunkClassContext"]["steps"])
           and record["hunkClassContext"] == {name: list(value) if type(value) is tuple else value
                                              for name, value in HUNK_CONTEXT.items()},
           "MET-PERF-053 V6 the hunk-class record's context is this step's names")
    classes = record.get("classes") if type(record) is dict else None
    _bound(lambda: type(changed) is dict and type(classes) is dict and set(classes) == set(changed)
           and all(type(classes[p]) is list and all(type(c) is str for c in classes[p])
                   and len(classes[p]) == len(changed[p].get("reverseHunks", [])) for p in changed),
           "MET-PERF-053 V6 the hunk-class record lists one class per hunk for exactly the changed files")
    for path, entry in changed.items():
        seen = set()
        for position, (cls, hunk) in enumerate(zip(classes[path], entry.get("reverseHunks", []))):
            _bound(lambda: cls in HUNK_VOCABULARY and cls == classify(
                path, afters[path], hunk["at"], _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"]), context,
                seen=seen),
                   "MET-PERF-053 V6 a recorded class re-checks by position: %s hunk %d" % (path, position))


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


def check_base_files(files: Any, changed: Any, new: Any) -> None:
    """E2: the files of slots 318's, 319's and 320's members (each head's PACKET_FILES at its merge or the base),
    less the files this step changes, and the ownership validator equal their base bytes, and this step's
    authority names none of them."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(BASE_SHA256)
           and all(type(files[path]) is bytes and digest(files[path]) == BASE_SHA256[path] for path in BASE_SHA256),
           "MET-PERF-053 E2 the base files equal their base bytes")
    _bound(lambda: type(changed) is dict and type(new) is dict and not set(BASE_SHA256) & (set(changed) | set(new)),
           "MET-PERF-053 E2 this step changes no base file")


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
           "MET-PERF-053 E3 class-other hunks fall only on the named files")
    for path, spans in ERRATA_LINES.items():
        _bound(lambda: "other" in classes[path] and type(befores[path]) is bytes,
               "MET-PERF-053 E3 the named file carries its authored hunk: " + path)
        _bound(lambda: type(changed[path]["reverseHunks"]) is list and all(
            type(hunk["at"]) is int and _base64(hunk["removeBase64"]) != _base64(hunk["insertBase64"])
            for hunk in changed[path]["reverseHunks"]),
               "MET-PERF-053 E3 the named file's reverse hunks are well formed: " + path)
        before, shift, found = befores[path], 0, []
        for position, (cls, hunk) in enumerate(zip(classes[path], changed[path]["reverseHunks"])):
            removed, inserted = _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"])
            at = hunk["at"] + shift
            shift += len(inserted) - len(removed)
            if cls == "other":
                start = before[:at].count(b"\n") + 1
                span = (start, start + inserted[:-1].count(b"\n") - (not inserted))
                _bound(lambda: before[at:at + len(inserted)] == inserted and span in spans,
                       "MET-PERF-053 E3 an authored hunk lies at its named lines: %s hunk %d" % (path, position))
                found.append(span)
        _bound(lambda: sorted(found) == sorted(spans), "MET-PERF-053 E3 every named span has its authored hunk: " + path)


def validate_errata() -> None:
    """E3 over the hunk-class record (bound by its newFiles digest) and each named file's before bytes, projected back
    through this layer's own hunks from its afterSha256-bound bytes."""
    record = authority()
    side = _parsed(_bound_read(HUNK_RECORD_PATH, record["newFiles"].get(HUNK_RECORD_PATH)))
    befores = {path: _undo_this_layer(path, _bound_read(path, record["changedFiles"][path]["afterSha256"]))
               for path in ERRATA_LINES if path in record["changedFiles"]}
    check_errata(side.get("classes") if type(side) is dict else None, record["changedFiles"], befores)


def validate_met_perf_053(packets: dict[str, Any]) -> None:
    """Every era file first; then V1 (the packet's files), V2 (the older bytes), P1 and P2 (the products and their key order), P3
    (this packet's paths and the plans), P4 (the registry), P5 (the closer's place and its closed list), P6 (one added YAML per
    repository; one YAML per product branch), P7 (the productComparators pins and the inheritance predicate), P8 (R6 and the
    chain-inheritance records), E2 (the base files), E3 (the authored edits) and V6 (the hunk-class record); last, this layer's
    canonical hunks. P5's counts are pure: the head test feeds them their live results. The commands are checked in validate()."""
    for path in ERA_SHA256:
        _verified(path)
    validate_packet_files()
    validate_older_bytes()
    validate_products()
    check_own_paths(packets[NEW_PACKET])
    validate_plans()
    validate_registry()
    validate_ownership()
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
            == record["validatorNormalizedSha256"], "chain order validator drift")
    paths = sorted((ROOT / "task-packets").glob("*.yaml"))
    old = set(record["baselinePackets"])
    require(len(paths) == 383
            and {path.stem for path in paths} == old | {NEW_PACKET, successor.NEW_PACKET, *successor.PRODUCT_PACKETS, successor.successor.NEW_PACKET, *successor.successor.PRODUCT_PACKETS, successor.successor.successor.NEW_PACKET, *successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.PRODUCT_PACKETS} | set(PRODUCT_PACKETS),
            "closed 383-packet catalog retaining the 363-packet checkpoint")
    packets = {}
    for path in paths:
        if path.stem in (successor.NEW_PACKET, successor.successor.NEW_PACKET, *successor.successor.PRODUCT_PACKETS, successor.successor.successor.NEW_PACKET, *successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.PRODUCT_PACKETS):
            continue
        if path.stem in successor.PRODUCT_PACKETS:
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
            "closed source-only chain-order packet")
    check_commands(commands, previous["offlineAcceptanceCommands"])
    require(len(packet["allowedPaths"]) == len(set(packet["allowedPaths"]))
            and set(packet["allowedPaths"]) == set(record["changedFiles"])
            | set(record["newFiles"]) | {AUTHORITY_PATH, VALIDATOR_PATH,
                                         "task-packets/" + NEW_PACKET + ".yaml"}
            | {"task-packets/" + name + ".yaml" for name in PRODUCT_PACKETS},
            "unreviewed or omitted chain-order packet path")
    for path, rule in record["changedFiles"].items():
        current = successor.historical_bytes(path, regular_bytes(path))
        require(digest(current) == rule["afterSha256"]
                and digest(historical_bytes(path, current)) == rule["beforeSha256"],
                "unreviewed current source: " + path)
    for path, expected in record["newFiles"].items():
        require(digest(successor.historical_bytes(path, regular_bytes(path))) == expected,
                "new source drift: " + path)
    validate_met_perf_053(packets)


if __name__ == "__main__":
    validate()
    print("Chain order valid: 383 current specifications at slot 321; 363-packet checkpoint and exact 358-packet predecessor; contract reviewed.")
