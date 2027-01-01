#!/usr/bin/env python3
"""Validate MET-039 (a K = 6 step: the page of the Linux release condition says three things more exactly, and a test asks that Python can read every .py file, and the publishing of CON-RETRIEVAL-001, EXEC-ORCH-PG-001, MODEL-PATH-001, TRUST-ACCESS-START-001, CTRL-ASK-PAGE-001 and RUN-UI-ADOPT-PINS-001A): the commands are the predecessor's; V1 this packet's files by digest, the outside test file among them; V2 the changed files of the step give their older bytes back; V3 the Linux release condition; P1 to P8 the products, their plans and pins, the registry rider and the ownership findings, of which this layer closes fourteen; P9 the named exception; E2 the base files, the reader, the runner and the earlier identity records among them; E3 the authored edits; V6 the hunk-class record; every older layer reads history through this one."""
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
    import validate_met_040 as successor
except ImportError:
    from scripts.safe_yaml import safe_load
    from scripts import validate_met_040 as successor


ROOT = Path(__file__).resolve().parents[1]
AUTHORITY_PATH = "architecture/working-path-authority.json"
AUTHORITY_SHA256 = "b12661bd656cb9f4f7f5d5ef1c46b7f616f7f8a46baa14ee134088d5482874a1"
VALIDATOR_PATH = "scripts/validate_met_039.py"
BASE_COMMIT = "26e5d4ef3dd03fb9c024d0071f988260a032634a"
NEW_PACKET = "MET-039"
PREVIOUS_PACKET = "MET-PERF-055"
PRODUCT_PACKETS = ("CON-RETRIEVAL-001", "EXEC-ORCH-PG-001", "MODEL-PATH-001", "TRUST-ACCESS-START-001", "CTRL-ASK-PAGE-001", "RUN-UI-ADOPT-PINS-001A")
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
            require(key not in result, "duplicate working-path authority member")
            result[key] = value
        return result

    def no_constant(_value: str) -> Any:
        raise ValueError("nonfinite working-path authority number")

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
        require(digest(raw) == AUTHORITY_SHA256, "working path history authority digest")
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
    }, "closed working path history authority")
    require(value["schemaVersion"] == "harness.planeon.ai/working-path-authority/v1"
            and value["authorityPacket"] == NEW_PACKET
            and value["acceptedBase"] == BASE_COMMIT
            and type(value["baselinePackets"]) is dict
            and len(value["baselinePackets"]) == 371
            and NEW_PACKET not in value["baselinePackets"]
            and type(value["changedFiles"]) is dict
            and type(value["newFiles"]) is dict
            and _sha(value["packetSha256"])
            and _sha(value["validatorNormalizedSha256"]),
            "accepted 371-packet base")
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
    # An exact 371-era byte string is already older than the successor layer.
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


# MET-039 (rulings: CONTRACT_324 sections 2, 4b, 6 and 9)
# publishes six product packets and changes one page and one test, a K = 6 step. The products are the work orders of the
# working path; no product code stands in this repository. The page on the Linux release condition says how the lines that stand are
# read, names one page more, and says until when its list was made and that the rule counts for a sentence that is not on it.
# tests/test_class_rule_and_summary.py asks beside its older question that Python can read every .py file of the tree. No program
# changes, no file of ci/ among them. The packet's 64 commands are the predecessor's.
# Published with it: CON-RETRIEVAL-001, EXEC-ORCH-PG-001, MODEL-PATH-001, TRUST-ACCESS-START-001, CTRL-ASK-PAGE-001 and RUN-UI-ADOPT-PINS-001A.
# Repository bytes are read only through reviewed_bytes; an era file is refused unless bound by digest on every read. Each refusal
# is a pure check over the values read. Checked here: the commands (validate() asks for exactly the predecessor's list, as it
# is, and for the list's pinned digest); V1 the packet's files by digest; V2 this layer's reverse hunks give each changed file of
# the step its older bytes back, by their own pinned digests; V3 the Linux release condition, its rule on a proof and the older page;
# P1 the products' bytes and facts; P2 their key order; P3 this packet's paths and the plans (each product repository's plan
# differs from the base by exactly one item and, in plan 04, one line of its folder tree and the blank line taken out for it, each at
# its place; this repository's plan carries the meta item once); P4 the registry
# rider; P5 ownership (the raw diagnostics are 179: the base's 165 and the fourteen of the closed list, each a pair of one product and
# one older packet; this layer's closer, the outermost call of the dispatch chain, takes exactly these, and the chain closes the
# catalog; the head may not import the ownership validators, so the counts are pure checks the head test feeds with their live
# results); P6 one added YAML per repository and one YAML per product branch; P7 the productComparators pins and the inheritance
# predicate, whose comparator is the last predecessor; P8 R6 and the chain-inheritance records at their pins; P9 the named
# exception stands in this packet's contracts as an entry of its own, whole and once; E2 the base files unchanged: the earlier
# members' files, the runner's published test and the identity records of the earlier outside test files; E3 class-other hunks
# exactly at the named spans, one at each, read under v2.6; V6 the hunk-class record under v2.6. Last, this layer's own inverse
# hunks are the canonical ones. No check reads the syntax tree of a changed program: its digest covers it, and the packet's tests ask
# for its behaviour. A product's id is searched as a whole id in every text (_named). No published outside test file changes. The
# identity record of this packet's own outside test file comes with the next commit, for it names this one's tree; so no digest of
# it can stand here.
# check_canonical_hunks is the chain's common frame: its rules come from _rules(), which holds their shape; handed a rule of
# another shape by itself, it leaves with Python's own error. The
# earlier heads that hold an older file by digest read it through historical_bytes, so no guard byte changes.
PACKET_FILES = (
    'architecture/working-path-guest-pairs.json',
    'docs/alpha-2/LINUX_RELEASE_CONDITION.md',
    'docs/repositories/01-mas-harness-contracts.md',
    'docs/repositories/04-mas-harness-control-plane.md',
    'docs/repositories/05-mas-harness-runtime-plane.md',
    'docs/repositories/06-mas-harness-model-plane.md',
    'docs/repositories/08-mas-harness-execution-plane.md',
    'docs/repositories/09-mas-harness-trust-plane.md',
    'task-packets/CON-RETRIEVAL-001.yaml',
    'task-packets/CTRL-ASK-PAGE-001.yaml',
    'task-packets/EXEC-ORCH-PG-001.yaml',
    'task-packets/MODEL-PATH-001.yaml',
    'task-packets/RUN-UI-ADOPT-PINS-001A.yaml',
    'task-packets/TRUST-ACCESS-START-001.yaml',
    'tests/test_class_rule_and_summary.py',
    'tests/test_met_039_guests_oracle.py',
)
BASE_FILES = (
    'architecture/chain-checkpoint/README.md',
    'architecture/chain-order-guest-pairs.json',
    'architecture/checkpoint-off-guest-pairs.json',
    'architecture/oracle-identity-met-perf-043.json',
    'architecture/oracle-identity-met-perf-051-one-record.json',
    'architecture/oracle-identity-met-perf-053-chain-order.json',
    'architecture/oracle-identity-met-perf-054-runner-stop.json',
    'architecture/oracle-identity-met-perf-055-checkpoint-off.json',
    'ci/chain_checkpoint.py',
    'ci/pytest_diagnostics.py',
    'ci/run_packet_argv.py',
    'ci/test_offline_runner.py',
    'conftest.py',
    'docs/TRUSTED_RUNNER_CONTRACT.md',
    'docs/alpha-2/LINUX_READINESS.md',
    'docs/repositories/07-mas-harness-knowledge-plane.md',
    'docs/repositories/10-mas-harness-operator.md',
    'scripts/chain_order.py',
    'scripts/run_validator.py',
    'scripts/validate_packet_ownership.py',
    'task-packets/CON-PROTOCOL-002.yaml',
    'task-packets/CON-REPO-WORDS-001.yaml',
    'task-packets/CTRL-EXIT-001.yaml',
    'task-packets/CTRL-SQL-FIX-001.yaml',
    'task-packets/CTRL-STATUS-HONEST-001.yaml',
    'task-packets/KN-TRANSPORT-001.yaml',
    'task-packets/KN-TRANSPORT-001A.yaml',
    'task-packets/OP-VERIFIER-JOB-001.yaml',
    'task-packets/TRUST-SAFE-OPA-001.yaml',
    'task-packets/TRUST-SQL-FIX-001.yaml',
    'tests/conftest.py',
    'tests/test_chain_checkpoint.py',
    'tests/test_ctrl_closure_ownership.py',
    'tests/test_ctrl_exit_ownership.py',
    'tests/test_diagnostic_repair.py',
    'tests/test_met_perf_043_oracle.py',
    'tests/test_met_perf_051_one_record_oracle.py',
    'tests/test_met_perf_053_chain_order_oracle.py',
    'tests/test_met_perf_054_runner_stop_oracle.py',
    'tests/test_met_perf_055_checkpoint_off_oracle.py',
    'tests/test_pytest_diagnostics.py',
    'tests/test_run_validator.py',
    'tests/test_runner_shared_folder.py',
)
REGISTRY_BASE_SHA256 = "9471cd4d17aa018cdc0989e2aaf9b88968a1acab1426dbb17461a26bd88bdb48"
BASE_SHA256 = MappingProxyType({
    "architecture/chain-checkpoint/README.md": "e129c45efd9238690e6f3941a2855d994766dd6f308a6a8d8aabfc3370cd17c7",
    "architecture/chain-order-guest-pairs.json": "a29ae4724d3afadf7f5d68c127b5efd2750b2aba7c6bdb10d75c80428c0528ab",
    "architecture/checkpoint-off-guest-pairs.json": "943be46ece7ea5ccb4b426f1884c6f105cad0c8e01bd10e66038e3e70eb512f7",
    "architecture/oracle-identity-met-perf-043.json": "f58315e41f515a75daf97bc29d935fc068763d1924fee4882806bce9fb51af66",
    "architecture/oracle-identity-met-perf-051-one-record.json": "5d6f9fa892107ce06a43bd38daa94ef2b3de2a416c82e2b5ba2bdff081848c96",
    "architecture/oracle-identity-met-perf-053-chain-order.json": "9323c5a80c6bbaaa85b94f45f3202b0d565a71c7bd222e49463e7199838caabc",
    "architecture/oracle-identity-met-perf-054-runner-stop.json": "22aa48e2386c64a51ee6509c1c970a59c53d4cc8c39a1d41f45e42c5f60fd71e",
    "architecture/oracle-identity-met-perf-055-checkpoint-off.json": "40b9c8a4b87fd9bb762d8fbfad1cf434989299c1b1ccef5b758f1797030af3ee",
    "ci/chain_checkpoint.py": "7f74ed4457821a096ac0b7dfe43f8560ef3d676b4f377a27f43e371d85ec8678",
    "ci/pytest_diagnostics.py": "17504629753c1c96c77da17af21426569c2a8a61395af918241a112c0a800846",
    "ci/run_packet_argv.py": "f58baf6dd2b6f89bd82aea3891c8789c5a0eeb7586d82b042a33ecf1add0c0f8",
    "ci/test_offline_runner.py": "a1b8f6fcf76da3cd5077c4eb9708e16358f64b5669c338bdc271ef431cc4b53c",
    "conftest.py": "3b83866e00afbaca22030623d1d9e6a37e02fc5ff7518ddfb39d562cbd3fb3a6",
    "docs/TRUSTED_RUNNER_CONTRACT.md": "b2ff09e0ea36d038e8eb3938a696982e61af05a2b780b667ca739339931c6132",
    "docs/alpha-2/LINUX_READINESS.md": "ce9c3dfbc7265735b5f41874c82d18b64260f6e3f8f44e623c6b623dbf9bf171",
    "docs/repositories/07-mas-harness-knowledge-plane.md": "a8e4eeb11986a05bcca7f6b56cc8874df06aa5067559d831c681828feae6dabc",
    "docs/repositories/10-mas-harness-operator.md": "b303ff247c860365c3a141591e45ed0fb733340ce52684dc84b0b7c37cfb186b",
    "scripts/chain_order.py": "c6828308b31f64032fa18ec6c808905d3f2496bcf7f05a9189be6d0962793ebd",
    "scripts/run_validator.py": "56ff75f6c295e9a7ec35b6370490f16db3e3562d708e0b175e8d5e07a30055bc",
    "scripts/validate_packet_ownership.py": "cef8b47ab923170e977c71e0fe451e3ea547e4f6be459ac590b5feba647b9ee5",
    "task-packets/CON-PROTOCOL-002.yaml": "8025362a976a4e1ed9c011faff52ca7cd7f858d7dbbbee85a87669c806619b33",
    "task-packets/CON-REPO-WORDS-001.yaml": "5cfbdf98be9c989f6e688e11d7a2d7558640c1c1b068f704726ce821ea548b1a",
    "task-packets/CTRL-EXIT-001.yaml": "f2ea68dd6f7c0e974208eff21dd2dea44ecf656003b806e2e21e545eb3a87239",
    "task-packets/CTRL-SQL-FIX-001.yaml": "9c84c46eee8e72e78cf6752bb0048a1dc1814e9820d88215d1a062527c869893",
    "task-packets/CTRL-STATUS-HONEST-001.yaml": "04d938aac1444e8cabda4a750257d7c58909d8b1ae107934eab8018ebf54e503",
    "task-packets/KN-TRANSPORT-001.yaml": "0fce77329d9675ca6344973768dfadd22c34fb6fde0f2ca4ba5ac3e1279133ab",
    "task-packets/KN-TRANSPORT-001A.yaml": "01dec534235e228f80a794470591190bd5650ad212db0bfbfc62bbc478357719",
    "task-packets/OP-VERIFIER-JOB-001.yaml": "bcea7625a9227b26a5fe07f9bf27d7487c1c4684e67f62cab9faf1506b863c3f",
    "task-packets/TRUST-SAFE-OPA-001.yaml": "5f2236486cbf996a55098dbaa27b72b945c6db33a5c6553e15c2b619d47081f2",
    "task-packets/TRUST-SQL-FIX-001.yaml": "3c282cfc41505f2bb6bf1a21483dd119789741af7e872409a5274d226c1a8449",
    "tests/conftest.py": "447f70a4fb31757d2c7f943280f501961252698f378d5f1fe42642dee1b763bc",
    "tests/test_chain_checkpoint.py": "ef21caa8e7255b572fb650782dba34b2aca2d27098c9270f82412c11120c9af8",
    "tests/test_ctrl_closure_ownership.py": "20b005c9162683de002e6183418f474b68cc1cb191bbd135c6644b5eb4b15227",
    "tests/test_ctrl_exit_ownership.py": "0d46517422ad66519c2718c0cc894e841119a0cd960806c7d280cc463f976276",
    "tests/test_diagnostic_repair.py": "63f7bc25fdc7b27d6348c26a9f16f581a0a59cf48346e196a63dabf84a3560f1",
    "tests/test_met_perf_043_oracle.py": "263711fb58ceb610431e44d9c30b216dbd5531e59da89530166af230193306c5",
    "tests/test_met_perf_051_one_record_oracle.py": "8063f7d408bb86bb8a72410d7676755f083e8b9968dffa787ca7a8170996951e",
    "tests/test_met_perf_053_chain_order_oracle.py": "582ed697c93fc16ed4f074c671df43332c5a4df613b91d3245bb943f7d647828",
    "tests/test_met_perf_054_runner_stop_oracle.py": "71e29554ee661a2d4fc896bae69d46fdeb23798c0a850f764c402e50674bb27f",
    "tests/test_met_perf_055_checkpoint_off_oracle.py": "661656bbfb56df271d99a5d2d16fb54643eb8a08b1aa0ce18738bc73ae2ffa87",
    "tests/test_pytest_diagnostics.py": "3cc0a6e331a77cdc3fbf74f4d4d612f3114f799d633418351cbfb1007bafd679",
    "tests/test_run_validator.py": "1c78bd42da7df00e2246eccf9d258ea511eb91c2c3685d6cf9a74e6bf27b17f5",
    "tests/test_runner_shared_folder.py": "98b23a571e61f2a634c26a7e034ea1fa1bc025fccfddc6cd79187f086628933e",
})
ERA_SHA256 = MappingProxyType({
    "architecture/chain-checkpoint/README.md": "e129c45efd9238690e6f3941a2855d994766dd6f308a6a8d8aabfc3370cd17c7",
    "architecture/chain-inheritance/base-tie.json": "9e536eac01affe8e174e2da09d905beb289812c2cf487dfad0d25f95bb482647",
    "architecture/chain-inheritance/decisions.md": "c0d334380200f7de008de31fbd7268cd6a154cda19dfedf4bb9e8a53db9a3f9d",
    "architecture/chain-inheritance/rule.json": "ed2a4d41df9a3624ee4c0d835bd1586b075dfe32feffd7eb0d09cce9731a9b10",
    "architecture/chain-order-guest-pairs.json": "a29ae4724d3afadf7f5d68c127b5efd2750b2aba7c6bdb10d75c80428c0528ab",
    "architecture/chain-product-packets/rule.json": "5e6e6821eace0e50e416c21ab2e605a165b2e69e455cf3fa6b051f7db99fb4d4",
    "architecture/checkpoint-off-guest-pairs.json": "943be46ece7ea5ccb4b426f1884c6f105cad0c8e01bd10e66038e3e70eb512f7",
    "architecture/oracle-identity-met-perf-043.json": "f58315e41f515a75daf97bc29d935fc068763d1924fee4882806bce9fb51af66",
    "architecture/oracle-identity-met-perf-051-one-record.json": "5d6f9fa892107ce06a43bd38daa94ef2b3de2a416c82e2b5ba2bdff081848c96",
    "architecture/oracle-identity-met-perf-053-chain-order.json": "9323c5a80c6bbaaa85b94f45f3202b0d565a71c7bd222e49463e7199838caabc",
    "architecture/oracle-identity-met-perf-054-runner-stop.json": "22aa48e2386c64a51ee6509c1c970a59c53d4cc8c39a1d41f45e42c5f60fd71e",
    "architecture/oracle-identity-met-perf-055-checkpoint-off.json": "40b9c8a4b87fd9bb762d8fbfad1cf434989299c1b1ccef5b758f1797030af3ee",
    "architecture/review-briefs/REVIEW_BRIEF_PACKET.md": "6dcff68d7e6b01823f1740063e94910edcc159a71a6ee803f1b66c62fd06e274",
    "architecture/review-record/briefs.json": "f05fd3938ca9136ff3caf1f9b952de3de0bc87b647c5eb1da15d53a03f7871c0",
    "architecture/working-path-guest-pairs.json": "37684867fde9e7552352918335d05f60c62145e1c99122e558d0e864fc942735",
    "ci/chain_checkpoint.py": "7f74ed4457821a096ac0b7dfe43f8560ef3d676b4f377a27f43e371d85ec8678",
    "ci/pytest_diagnostics.py": "17504629753c1c96c77da17af21426569c2a8a61395af918241a112c0a800846",
    "ci/run_packet_argv.py": "f58baf6dd2b6f89bd82aea3891c8789c5a0eeb7586d82b042a33ecf1add0c0f8",
    "ci/test_offline_runner.py": "a1b8f6fcf76da3cd5077c4eb9708e16358f64b5669c338bdc271ef431cc4b53c",
    "conftest.py": "3b83866e00afbaca22030623d1d9e6a37e02fc5ff7518ddfb39d562cbd3fb3a6",
    "docs/TRUSTED_RUNNER_CONTRACT.md": "b2ff09e0ea36d038e8eb3938a696982e61af05a2b780b667ca739339931c6132",
    "docs/alpha-2/LINUX_READINESS.md": "ce9c3dfbc7265735b5f41874c82d18b64260f6e3f8f44e623c6b623dbf9bf171",
    "docs/alpha-2/LINUX_RELEASE_CONDITION.md": "e904cb2704a88089bd2f621ae6b31d3f83d42cd946fab12ed7c6715f9c1924d7",
    "docs/repositories/00-harness-engineering.md": "b86c725fb7f0b938332fe330fffa380556c415b4a062fe7944ba0fa148eb2d4a",
    "docs/repositories/01-mas-harness-contracts.md": "9d2688b8dd21a0c833c2d516d167455047fe39bd98775048bffcfb69dbed4dea",
    "docs/repositories/04-mas-harness-control-plane.md": "91b305fb987b167a5fba808b072c2db2212efe85a8788765f19b08c4cf838bc3",
    "docs/repositories/05-mas-harness-runtime-plane.md": "048f0be5ec410e74dd17e957edf1d0712be7cadc68c2c790328d72ca381c01e8",
    "docs/repositories/06-mas-harness-model-plane.md": "e956253735546d9d83b7395501d367c243291d515428986396e793db109e8dc2",
    "docs/repositories/07-mas-harness-knowledge-plane.md": "a8e4eeb11986a05bcca7f6b56cc8874df06aa5067559d831c681828feae6dabc",
    "docs/repositories/08-mas-harness-execution-plane.md": "ba37de8e890a83f65acbe62410e02ca0762f7677d9401c1a1e61d49a16659449",
    "docs/repositories/09-mas-harness-trust-plane.md": "2f2b28a649ae435423b123d91ca0d0416b378634f7637bf296361fd732971654",
    "docs/repositories/10-mas-harness-operator.md": "b303ff247c860365c3a141591e45ed0fb733340ce52684dc84b0b7c37cfb186b",
    "scripts/chain_order.py": "c6828308b31f64032fa18ec6c808905d3f2496bcf7f05a9189be6d0962793ebd",
    "scripts/run_validator.py": "56ff75f6c295e9a7ec35b6370490f16db3e3562d708e0b175e8d5e07a30055bc",
    "scripts/validate_conformance_reference_measurement.py": "835e9af2cc6a339a6bb6c53dfa0869267df1d5df41e1f0eb3758856cf1a809ba",
    "scripts/validate_packet_ownership.py": "cef8b47ab923170e977c71e0fe451e3ea547e4f6be459ac590b5feba647b9ee5",
    "task-packets/CON-PROTOCOL-002.yaml": "8025362a976a4e1ed9c011faff52ca7cd7f858d7dbbbee85a87669c806619b33",
    "task-packets/CON-REPO-WORDS-001.yaml": "5cfbdf98be9c989f6e688e11d7a2d7558640c1c1b068f704726ce821ea548b1a",
    "task-packets/CON-RETRIEVAL-001.yaml": "283421b94aa4edaa8295def695bb44d719de5c09c3a1536e42ae4fcadf42c15f",
    "task-packets/CTRL-ASK-PAGE-001.yaml": "ac832732ff89359a46677944a10979318e3aeb90924c964565ddb4809fd98c61",
    "task-packets/CTRL-EXIT-001.yaml": "f2ea68dd6f7c0e974208eff21dd2dea44ecf656003b806e2e21e545eb3a87239",
    "task-packets/CTRL-SQL-FIX-001.yaml": "9c84c46eee8e72e78cf6752bb0048a1dc1814e9820d88215d1a062527c869893",
    "task-packets/CTRL-STATUS-HONEST-001.yaml": "04d938aac1444e8cabda4a750257d7c58909d8b1ae107934eab8018ebf54e503",
    "task-packets/EXEC-001.yaml": "7a6a95f429315d157c8f2ee4bcfb63584bbfd2ae9dcfb26420adaf30fbf76108",
    "task-packets/EXEC-002.yaml": "a8eeb8d1a1c56c87329818c827d398a329356420fdc2dd0b9df8e8d23f4c76c5",
    "task-packets/EXEC-ML-ADOPT-PINS-001.yaml": "05b84bf42325995eb928c310623fa109aba2e99fc0765701e23569565d89734f",
    "task-packets/EXEC-ORCH-001.yaml": "bab8ff0d2a85f22484c29011836c2458449755634bf27b3462199ef445354d75",
    "task-packets/EXEC-ORCH-PG-001.yaml": "29efda7c3350e83d6b37911bb8e45ced5f48d1f8571720b2763a925b081ae396",
    "task-packets/KN-TRANSPORT-001.yaml": "0fce77329d9675ca6344973768dfadd22c34fb6fde0f2ca4ba5ac3e1279133ab",
    "task-packets/KN-TRANSPORT-001A.yaml": "01dec534235e228f80a794470591190bd5650ad212db0bfbfc62bbc478357719",
    "task-packets/MODEL-001.yaml": "753847ad57b2247a281b23c8f7db1956da3ae5d33f32433b25e80d44585160c0",
    "task-packets/MODEL-ADOPT-PINS-001.yaml": "f99afe08d9bc6daf02407ea6247de59c5cf4a73ce2d9b7912e40eb86b661cb58",
    "task-packets/MODEL-PATH-001.yaml": "ca6d05d869503647c7e6352bedd5602426ff240184c7f784aca83bcbd17546a2",
    "task-packets/OP-VERIFIER-JOB-001.yaml": "bcea7625a9227b26a5fe07f9bf27d7487c1c4684e67f62cab9faf1506b863c3f",
    "task-packets/RUN-UI-ADOPT-PINS-001.yaml": "ce2551f5b87600201b4d05b3225b7fdd02728e9e9e0f68ba530e37d1757e2ec6",
    "task-packets/RUN-UI-ADOPT-PINS-001A.yaml": "b6045adb0c918e922ec549efb7239ad06a2da15e18a6b014411319801e139243",
    "task-packets/TRUST-ACCESS-START-001.yaml": "88b9397a32b912aef3b14bbf0b209935986c88de6c7b83e8257c8ba121250534",
    "task-packets/TRUST-SAFE-OPA-001.yaml": "5f2236486cbf996a55098dbaa27b72b945c6db33a5c6553e15c2b619d47081f2",
    "task-packets/TRUST-SQL-FIX-001.yaml": "3c282cfc41505f2bb6bf1a21483dd119789741af7e872409a5274d226c1a8449",
    "tests/conftest.py": "447f70a4fb31757d2c7f943280f501961252698f378d5f1fe42642dee1b763bc",
    "tests/test_chain_checkpoint.py": "ef21caa8e7255b572fb650782dba34b2aca2d27098c9270f82412c11120c9af8",
    "tests/test_class_rule_and_summary.py": "965ddeb88a0d6b818bbbd491f51a93d601d715c7dae9672fee98c2df5c2ebcd7",
    "tests/test_ctrl_closure_ownership.py": "20b005c9162683de002e6183418f474b68cc1cb191bbd135c6644b5eb4b15227",
    "tests/test_ctrl_exit_ownership.py": "0d46517422ad66519c2718c0cc894e841119a0cd960806c7d280cc463f976276",
    "tests/test_diagnostic_repair.py": "63f7bc25fdc7b27d6348c26a9f16f581a0a59cf48346e196a63dabf84a3560f1",
    "tests/test_met_039_guests_oracle.py": "872f0213b33e3116e40cc53f08347f3c33683d86303e1cd788a4bdffc023798a",
    "tests/test_met_perf_043_oracle.py": "263711fb58ceb610431e44d9c30b216dbd5531e59da89530166af230193306c5",
    "tests/test_met_perf_051_one_record_oracle.py": "8063f7d408bb86bb8a72410d7676755f083e8b9968dffa787ca7a8170996951e",
    "tests/test_met_perf_053_chain_order_oracle.py": "582ed697c93fc16ed4f074c671df43332c5a4df613b91d3245bb943f7d647828",
    "tests/test_met_perf_054_runner_stop_oracle.py": "71e29554ee661a2d4fc896bae69d46fdeb23798c0a850f764c402e50674bb27f",
    "tests/test_met_perf_055_checkpoint_off_oracle.py": "661656bbfb56df271d99a5d2d16fb54643eb8a08b1aa0ce18738bc73ae2ffa87",
    "tests/test_pytest_diagnostics.py": "3cc0a6e331a77cdc3fbf74f4d4d612f3114f799d633418351cbfb1007bafd679",
    "tests/test_run_validator.py": "1c78bd42da7df00e2246eccf9d258ea511eb91c2c3685d6cf9a74e6bf27b17f5",
    "tests/test_runner_shared_folder.py": "98b23a571e61f2a634c26a7e034ea1fa1bc025fccfddc6cd79187f086628933e",
})
# An authored hunk that only adds lines has no line of the base; its span is written (n, n - 1): before the base's line n.
ERRATA_LINES = MappingProxyType({
    "docs/MASTER_DEVELOPMENT_PLAN.md": ((7, 7),),
    "docs/alpha-2/LINUX_RELEASE_CONDITION.md": ((8, 7), (47, 46), (58, 57)),
    "docs/repositories/00-harness-engineering.md": ((3, 3), (5, 5)),
    "docs/repositories/01-mas-harness-contracts.md": ((186, 185),),
    "docs/repositories/04-mas-harness-control-plane.md": ((98, 97), (101, 101), (210, 209)),
    "docs/repositories/05-mas-harness-runtime-plane.md": ((167, 166),),
    "docs/repositories/06-mas-harness-model-plane.md": ((169, 168),),
    "docs/repositories/08-mas-harness-execution-plane.md": ((176, 175),),
    "docs/repositories/09-mas-harness-trust-plane.md": ((179, 178),),
    "scripts/validate_conformance_reference_measurement.py": ((626, 625), (653, 653)),
    "task-packets/README.md": ((3, 3), (5, 5), (2056, 2056)),
    "tests/test_ci_performance.py": ((169, 169),),
    "tests/test_class_rule_and_summary.py": ((3, 2), (7, 6), (490, 489), (492, 491), (502, 502)),
    "tests/test_conformance_consumer_closure.py": ((132, 132), (133, 132), (158, 157)),
    "tests/test_conformance_performance_followup.py": ((123, 123), (124, 123), (149, 148)),
    "tests/test_conformance_reference_measurement.py": ((203, 203), (224, 223)),
    "tests/test_conformance_successor_checkpoint.py": ((188, 188), (190, 190)),
    "tests/test_credential_lifecycle.py": ((362, 362),),
})
REGISTRY_PATH = "architecture/review-record/briefs.json"
PACKET_BRIEF = "architecture/review-briefs/REVIEW_BRIEF_PACKET.md"
READER_PATH = "ci/chain_checkpoint.py"
RIDERS = (("PACKET", NEW_PACKET + "/packet", PACKET_BRIEF, 1),)
HUNK_RECORD_MEMBERS = frozenset({"authorityPath", "hunkClassVocabulary", "hunkClassRuleSha256", "hunkClassContext",
                                 "classes", "outcomeStatements"})
HUNK_VOCABULARY = ("bridge", "cascade", "other", "record", "register")     # chainmech v2.6 keeps v2.3's vocabulary
NORMALISED = ("bridge", "cascade", "record", "register")                   # the mechanics forms v2.6 normalises
HUNK_RULE_SHA256 = "442eb6ad580a9bcd189020270e9f0e05b780078a011e39ac836ae5f6738da78d"
COMMANDS_SHA256 = "023acc114d43d3211f11ab42adf17bef58642da22877293d7df6f10c5a158466"
HUNK_RECORD_PATH = "architecture/chain-checkpoint/hunk-classes/324.json"
READER_NAME = "_met_039_chain_checkpoint"
HUNK_CONTEXT = MappingProxyType({"newPacket": NEW_PACKET, "prevValidator": "scripts/validate_met_perf_055.py",
                                 "prevTest": "tests/test_met_perf_055.py", "steps": (1, 7), "countPairs": ()})
# V2: the changed files of the step as they were before it.
OLDER_SHA256 = MappingProxyType({
    "docs/alpha-2/LINUX_RELEASE_CONDITION.md": "aabd72064cc508dfe00d5eb867c69d1da9339f2af234a52ab93deeadd15a2be1",
    "tests/test_class_rule_and_summary.py": "ce30f0a43196a59409e4cd456b39defe73d4de2d58d15e514843dd818a2651e1",
})
# V3: the page, its rule on what counts as proven, and the older page whose lines 27 to 34 it takes the place of.
CONDITION_PATH, READINESS_PATH = "docs/alpha-2/LINUX_RELEASE_CONDITION.md", "docs/alpha-2/LINUX_READINESS.md"
CONDITION_RULE = b"A result counts as proven on Linux only after its own Linux run."
PRODUCT_PATHS = MappingProxyType({name: "task-packets/" + name + ".yaml" for name in PRODUCT_PACKETS})
# P1: the products' frozen facts; allowedPaths and acceptance argv by the digest of their canonical JSON lists. The
# predecessors stand in the packet's order; the last one is the comparator (P7).
PRODUCT_FACTS = MappingProxyType({
    "CON-RETRIEVAL-001": MappingProxyType({
        "repository": "mas-harness-contracts", "branch": "codex/con-retrieval-001-retrieval-contracts",
        "predecessors": ("CONF-LINUX-001", "CON-REPO-WORDS-001"),
        "allowedPaths": "f52422a86687143aa931cd6f57e9276c225aa2328f482e1ff31780047d6c4ed5",
        "commands": "1346ca2b2ed62b54c872249d97b0cae291dd1c6288acc96e975bb0fa0d95a562",
        "prefetch": ()}),
    "EXEC-ORCH-PG-001": MappingProxyType({
        "repository": "mas-harness-execution-plane", "branch": "codex/exec-orch-pg-001",
        "predecessors": ("CONF-LINUX-001", "EXEC-ML-ADOPT-PINS-001"),
        "allowedPaths": "8689bd88b94737606797330c917aff00713bf2f7b6ed4e0a2505e5526d6bde17",
        "commands": "fdab22ab7ec5cafd3814d549aa75e3f627cf4792734bf0a8add204d4d03f40ec",
        "prefetch": ()}),
    "MODEL-PATH-001": MappingProxyType({
        "repository": "mas-harness-model-plane", "branch": "codex/model-path-001-model-service",
        "predecessors": ("CONF-LINUX-001", "MODEL-ADOPT-PINS-001"),
        "allowedPaths": "e5b17040b6926578b7a45a65efd5df00559db7cd4a59a903ace1abb11b34ef35",
        "commands": "0cf5cc3c2225e500b08392f23d9f366399906c05491c1d0e489159248477bea2",
        "prefetch": ()}),
    "TRUST-ACCESS-START-001": MappingProxyType({
        "repository": "mas-harness-trust-plane", "branch": "codex/trust-access-start-001",
        "predecessors": ("CONF-LINUX-001", "TRUST-SQL-FIX-001"),
        "allowedPaths": "09726e68bcd32419f2738a8973b7c9109ae795ab5cfbc8bcae5bbf8a9eb41d05",
        "commands": "da6b01385f298a9034d223b19403a3b9cf7ab4244e4b0a26dbe2f724daaefded",
        "prefetch": ()}),
    "CTRL-ASK-PAGE-001": MappingProxyType({
        "repository": "mas-harness-control-plane", "branch": "codex/ctrl-ask-page-001",
        "predecessors": ("CONF-LINUX-001", "CTRL-STATUS-HONEST-001", "CTRL-EXIT-001", "CTRL-SQL-FIX-001"),
        "allowedPaths": "f6bc3ec0fb8d75c0c32929e14cd99a2657319c832ef4e16aff93e9403662f674",
        "commands": "829d51612a2c58e2f5ddad9be6b5b91d15b3038232d2b1a8bc426278619d4093",
        "prefetch": ()}),
    "RUN-UI-ADOPT-PINS-001A": MappingProxyType({
        "repository": "mas-harness-runtime-plane", "branch": "codex/run-ui-adopt-pins-001a-ag-ui-dossier",
        "predecessors": ("CONF-LINUX-001", "RUN-UI-ADOPT-PINS-001"),
        "allowedPaths": "f1a623bdd69fe66d709d899b1d05451bd05f06acfab68ebf5c100db514369d39",
        "commands": "88eb5bafd60b478fbad6e4cfbcdc8df3c463d09b38b1d1913b4441511d015eb1",
        "prefetch": ()}),
})
# P1: the commit, or the git tree, from which each product's base is described: the first 40-digit name of its contracts.
PRODUCT_PINS = MappingProxyType({
    "CON-RETRIEVAL-001": ("26c9dd03c7773f4d50f327a38a2aaab7aec14985",),
    "EXEC-ORCH-PG-001": ("c99c142721205e5e6b7ca1505d0b51ae7a655714",),
    "MODEL-PATH-001": ("cb8ee12f51262e84994fc5f089455a09ad773ebe",),
    "TRUST-ACCESS-START-001": ("6d2d1146190f93dc0e1a539c79df0eabd35049fb",),
    "CTRL-ASK-PAGE-001": ("ad2146b7886deeefa7b1190f25510f36777cf6fb",),
    "RUN-UI-ADOPT-PINS-001A": ("7fe040e491469f4bd3f41bd66e91de50c25181c7",),
})
# P2: a product's keys are its comparator's, its last predecessor's, in the same order.
KEY_ORDER_BASE = MappingProxyType({name: PRODUCT_FACTS[name]["predecessors"][-1] for name in PRODUCT_PACKETS})
# P3: each product repository's plan is the base's bytes but for its new lines, each at its place: the line's number, 1, its
# digest, and the base's text there. That is one item each, where the base has nothing. Before it, in plan 04, stands the line of the
# folder ports/ in the tree of its repository's folders; for it the blank line under the next heading is taken out, so that no line
# from there to the item gets another number: architecture/language-placement.json cites two of them. This repository's plan: its meta item.
PLAN_PATHS = ("docs/repositories/01-mas-harness-contracts.md", "docs/repositories/08-mas-harness-execution-plane.md",
              "docs/repositories/06-mas-harness-model-plane.md", "docs/repositories/09-mas-harness-trust-plane.md",
              "docs/repositories/04-mas-harness-control-plane.md", "docs/repositories/05-mas-harness-runtime-plane.md")
PLAN_BASE_SHA256 = MappingProxyType({
    "docs/repositories/01-mas-harness-contracts.md": "57a214c2dbc1d5ecc43b8522b0332073df7cf21e1200c493f91347dd435a6f96",
    "docs/repositories/08-mas-harness-execution-plane.md": "a0e1d72e07c4ab8eb43b7f1a5d60762670614562a874f8c2ae4fc8e4ce8384a2",
    "docs/repositories/06-mas-harness-model-plane.md": "705840a51cc0574a3fcfd2e28197327ac771255e4962d64a5a5464e762d135a7",
    "docs/repositories/09-mas-harness-trust-plane.md": "f5644fd45b3c059f30074bdee941bcd852656b4420520cdcdcf248891cc8e5dc",
    "docs/repositories/04-mas-harness-control-plane.md": "49d5b98f5efd56104100e09dc1a8aca65980b8c92d2f3567039865a2ba6e2181",
    "docs/repositories/05-mas-harness-runtime-plane.md": "15d6290c387da68a5aa00b2b9df741043afd87563a9614476a8bffc0dbe738fa",
})
PLAN_TEXTS = MappingProxyType({
    "docs/repositories/01-mas-harness-contracts.md": (
        (186, 1, "d2023269150a47bd30ddea08d7ccd97a71da320b96296a19a74b069a8b6b1048", ""),
    ),
    "docs/repositories/08-mas-harness-execution-plane.md": (
        (176, 1, "e2c761d855091b91280a33a11972c39975f11236d3da08b711f76ba36d6e5b1d", ""),
    ),
    "docs/repositories/06-mas-harness-model-plane.md": (
        (169, 1, "21dbac3dc9eb68e01580f584189babbbf973d7f778657307d88e525f6a0f8b74", ""),
    ),
    "docs/repositories/09-mas-harness-trust-plane.md": (
        (179, 1, "9f134c797cb5ca0429df2d4965d9dad0f4d29f1592197b65bb00816b230d8e51", ""),
    ),
    "docs/repositories/04-mas-harness-control-plane.md": (
        (98, 1, "5c333e01b2c4612bab7d26ec8d5067972455ae73d7dc71eac78a96c7686b5615", ""),
        (101, 1, "a49cd2bde7e1e17d21c6c5b1b9b3af6eacc7d0080eff760fa21d03a8d722f4e7", "## Deployables and toolchain\n\n"),
        (210, 1, "ca4f38bb2b6b022d71370cbd74402507dff3bf1ae33e34ad5ecc9f4979a2e239", ""),
    ),
    "docs/repositories/05-mas-harness-runtime-plane.md": (
        (167, 1, "f01a39f1b3d8bfaf928b8f92d3955198ec9178596de78c566b77d16958d9ac05", ""),
    ),
})
OWN_PLAN_PATH = "docs/repositories/00-harness-engineering.md"
OWN_ITEM_PREFIX = b"198. `MET-039`: "
OWN_ITEM_SHA256 = "7bd4970632aa16ac606c8894580f91124cd99c6d6e403a200c25d8448bb1f7ff"
# P5: the raw ownership count: the base's 165 and the fourteen findings of the closed list. Each is a pair of a product and an older
# packet of its repository that is published and not built. The list keys each finding by its whole text and by the sha256 of
# both packets that it names.
CHAIN_PATH = "scripts/validate_conformance_reference_measurement.py"
CLOSER_NAME = "close_working_path_guest_findings"
CLOSED_BEFORE = "close_checkpoint_off_guest_findings"
CLOSER_REFUSAL = "missing or changed closed working-path guest dispatch"
UNTOLD = "diagnostics that give no text"
CHAIN_REFUSAL = "errors + ['missing or changed closed reference/candidate dispatch']"
PAIRS_PATH = "architecture/working-path-guest-pairs.json"
PAIRS_SHA256 = "37684867fde9e7552352918335d05f60c62145e1c99122e558d0e864fc942735"
PAIRS_MEMBERS = frozenset({"baseDiagnostics", "closes", "counts", "liveDiagnosticsWithProducts", "noPredecessorSemantics", "pairs",
                           "rule", "singles"})
# the older packet, the product, and how many entries they have, in the list's order
PAIR_ROWS = (
    ("EXEC-001", "EXEC-ORCH-PG-001", 3),
    ("EXEC-002", "EXEC-ORCH-PG-001", 3),
    ("EXEC-ORCH-001", "EXEC-ORCH-PG-001", 6),
    ("MODEL-001", "MODEL-PATH-001", 2),
)
PAIR_PACKETS = MappingProxyType({
    "EXEC-001": "7a6a95f429315d157c8f2ee4bcfb63584bbfd2ae9dcfb26420adaf30fbf76108",
    "EXEC-ORCH-PG-001": "29efda7c3350e83d6b37911bb8e45ced5f48d1f8571720b2763a925b081ae396",
    "EXEC-002": "a8eeb8d1a1c56c87329818c827d398a329356420fdc2dd0b9df8e8d23f4c76c5",
    "EXEC-ORCH-001": "bab8ff0d2a85f22484c29011836c2458449755634bf27b3462199ef445354d75",
    "MODEL-001": "753847ad57b2247a281b23c8f7db1956da3ae5d33f32433b25e80d44585160c0",
    "MODEL-PATH-001": "ca6d05d869503647c7e6352bedd5602426ff240184c7f784aca83bcbd17546a2",
})
PAIR_MESSAGE = "unordered same-repository packets %s and %s overlap at '%s' and '%s'"
PAIR_WHY, PAIR_RULING = "published and not built", "ORC-324-OVERLAP-RULED"
PAIR_RULE = (
    "remove exactly these messages, each present exactly once, only while every listed packet's YAML bytes equal the pinned "
    "sha256; any other message, or a changed byte, stays a diagnostic"
)
PAIR_SEMANTICS = "no entry states that a product supersedes or succeeds the packet it overlaps"
OWNERSHIP_BASE_COUNT, LISTED_COUNT, OWNERSHIP_COUNT = 165, 14, 179
# P9: the named exception for the products that name a predecessor which is not built; empty if no such product rides.
EXCEPTION_MARK = "Named exception to two rules"
NAMED_EXCEPTION = (
    "Named exception to two rules on main: schemas/task-packet.schema.json, line 21, and docs/READINESS_INDEX.md, lines 358 "
    "and 359, ask that a predecessor's source is merged and its evidence passes. RUN-UI-ADOPT-PINS-001A names "
    "RUN-UI-ADOPT-PINS-001, sha256 ce2551f5b87600201b4d05b3225b7fdd02728e9e9e0f68ba530e37d1757e2ec6, and its source is not "
    "merged and never will be: no record can meet its text, and RUN-UI-ADOPT-PINS-001A takes its place. No evidence of "
    "RUN-UI-ADOPT-PINS-001 is used or claimed. This is no form for later packets."
)
# P6: one added YAML per repository; each product's branch on exactly one catalog YAML.
ADDED_REPOSITORIES = MappingProxyType({
    "MET-039": "Harness-Engineering",
    "CON-RETRIEVAL-001": "mas-harness-contracts",
    "EXEC-ORCH-PG-001": "mas-harness-execution-plane",
    "MODEL-PATH-001": "mas-harness-model-plane",
    "TRUST-ACCESS-START-001": "mas-harness-trust-plane",
    "CTRL-ASK-PAGE-001": "mas-harness-control-plane",
    "RUN-UI-ADOPT-PINS-001A": "mas-harness-runtime-plane",
})
PRODUCT_BRANCH = MappingProxyType({name: PRODUCT_FACTS[name]["branch"] for name in PRODUCT_PACKETS})
# P7 (R13 at the head): the pins this layer's authority holds, and the comparators they name: each product's last predecessor.
COMPARATORS = MappingProxyType({
    "CON-RETRIEVAL-001": MappingProxyType({
        "packet": "CON-REPO-WORDS-001", "sha256": "5cfbdf98be9c989f6e688e11d7a2d7558640c1c1b068f704726ce821ea548b1a"}),
    "EXEC-ORCH-PG-001": MappingProxyType({
        "packet": "EXEC-ML-ADOPT-PINS-001", "sha256": "05b84bf42325995eb928c310623fa109aba2e99fc0765701e23569565d89734f"}),
    "MODEL-PATH-001": MappingProxyType({
        "packet": "MODEL-ADOPT-PINS-001", "sha256": "f99afe08d9bc6daf02407ea6247de59c5cf4a73ce2d9b7912e40eb86b661cb58"}),
    "TRUST-ACCESS-START-001": MappingProxyType({
        "packet": "TRUST-SQL-FIX-001", "sha256": "3c282cfc41505f2bb6bf1a21483dd119789741af7e872409a5274d226c1a8449"}),
    "CTRL-ASK-PAGE-001": MappingProxyType({
        "packet": "CTRL-SQL-FIX-001", "sha256": "9c84c46eee8e72e78cf6752bb0048a1dc1814e9820d88215d1a062527c869893"}),
    "RUN-UI-ADOPT-PINS-001A": MappingProxyType({
        "packet": "RUN-UI-ADOPT-PINS-001", "sha256": "ce2551f5b87600201b4d05b3225b7fdd02728e9e9e0f68ba530e37d1757e2ec6"}),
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
    require(expected is not None, "MET-039 reviewed bytes are bound: " + str(path))
    require(type(raw) is bytes and digest(raw) == expected, "unreviewed MET-039 source: " + path)
    return raw


def _verified(path: str) -> bytes:
    """reviewed_bytes, checked against its era digest on every read; a path outside the era is refused before it is
    read."""
    require(type(path) is str and path in ERA_SHA256, "MET-039 reviewed bytes are bound: " + str(path))
    return _era_bytes(path, reviewed_bytes(path))


def _bound_read(path: str, expected: Any) -> bytes:
    """reviewed_bytes of a file named by an era-verified record, checked against the digest that record gives it."""
    require(type(path) is str and _sha(expected), "MET-039 bound read: " + str(path))
    _path(path)
    raw = reviewed_bytes(path)
    require(type(raw) is bytes and digest(raw) == expected, "MET-039 bound file drift: " + path)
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


def _named(name: str, text: str) -> bool:
    """The whole id stands in the text: no letter, digit or hyphen directly before it, and no letter or digit directly behind it."""
    part = lambda sign: sign.isalpha() or sign in frozenset("0123456789")
    at = text.find(name)
    while at >= 0:
        before, behind = text[max(at - 1, 0):at], text[at + len(name):at + len(name) + 1]
        if not part(before) and before != "-" and not part(behind):
            return True
        at = text.find(name, at + 1)
    return False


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
           "the registry differs from the base by exactly the MET-039 packet rider, pinning the generic packet "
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
           "MET-039 V1 the packet files are exactly these")
    for path in PACKET_FILES:
        _bound(lambda: type(files[path]) is bytes and digest(files[path]) == ERA_SHA256[path],
               "MET-039 V1 a packet file's bytes equal its pinned digest: " + path)


def validate_packet_files() -> None:
    check_packet_files({path: _verified(path) for path in PACKET_FILES})


def check_older_bytes(files: Any) -> None:
    """V2: the changed files of the step are exactly these, and each one's bytes before this step equal the sha256
    pinned for them."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(OLDER_SHA256),
           "MET-039 V2 the changed files of the step are exactly these")
    for path in OLDER_SHA256:
        _bound(lambda: type(files[path]) is bytes and digest(files[path]) == OLDER_SHA256[path],
               "MET-039 V2 a changed file of the step gives its older bytes back: " + path)


def validate_older_bytes() -> None:
    """V2 over each of them, undone by this layer's own reverse hunks from its era-verified bytes."""
    check_older_bytes({path: _undo_this_layer(path, _verified(path)) for path in OLDER_SHA256})


def check_release_condition(page: Any, older: Any) -> None:
    """V3: the page has its reviewed bytes and holds its rule on a proof once; the page whose place it takes keeps its own bytes."""
    _bound(lambda: type(page) is bytes and digest(page) == ERA_SHA256[CONDITION_PATH] and page.count(CONDITION_RULE) == 1,
           "MET-039 V3 the Linux release condition has its reviewed bytes and its rule on a proof once")
    _bound(lambda: type(older) is bytes and digest(older) == ERA_SHA256[READINESS_PATH],
           "MET-039 V3 the older page on Linux readiness keeps its bytes")


def validate_release_condition() -> None:
    check_release_condition(_verified(CONDITION_PATH), _verified(READINESS_PATH))


def _with_base_texts(raw: bytes, texts: Any) -> bytes:
    """raw with the base's text back at each named place, once the lines there have their pinned digest. Lines are split at
    the newline byte alone, so a carriage return belongs to its line."""
    rows = raw.split(b"\n")
    for first, count, expected, base in reversed(texts):
        require(digest(b"\n".join(rows[first - 1:first - 1 + count]) + b"\n") == expected, "MET-039 a named text drifted")
        rows = rows[:first - 1] + base.encode("utf-8").split(b"\n")[:-1] + rows[first - 1 + count:]
    return b"\n".join(rows)


def check_product_bytes(name: Any, raw: Any) -> None:
    """P1: a product's bytes equal the sha256 pinned for it."""
    _bound(lambda: type(raw) is bytes and digest(raw) == ERA_SHA256[PRODUCT_PATHS[name]],
           "the product's bytes equal its pinned digest: " + str(name))


def first_commit_name(contracts: Any) -> str:
    """The first 40-digit name in a packet's contracts; a longer row of such digits, a sha256 for one, is none."""
    text = "".join(sign if sign in "0123456789abcdef" else " " for sign in " ".join(contracts))
    return [word for word in text.split() if len(word) == 40][0]


def check_product_facts(name: Any, packet: Any) -> None:
    """P1: a product's parsed facts are the frozen ones: id, repository, branch, predecessors, allowedPaths and
    acceptance argv (by canonical digest, in order), its frozen prefetch, warm-source access prohibited, no source reuse, and
    the commit, or the git tree, from which its repository's base is described, as the first 40-digit name
    of its contracts."""
    _bound(lambda: type(packet) is dict and packet["id"] == name
           and packet["repository"] == PRODUCT_FACTS[name]["repository"]
           and packet["branch"] == PRODUCT_FACTS[name]["branch"]
           and packet["predecessors"] == list(PRODUCT_FACTS[name]["predecessors"])
           and digest(canonical(packet["allowedPaths"])) == PRODUCT_FACTS[name]["allowedPaths"]
           and digest(canonical(packet["offlineAcceptanceCommands"])) == PRODUCT_FACTS[name]["commands"]
           and packet["prefetchCommands"] == [list(argv) for argv in PRODUCT_FACTS[name]["prefetch"]]
           and packet["warmSourceAccess"] == "PROHIBITED_DURING_IMPLEMENTATION" and packet["sourceReuse"] == []
           and type(packet["contracts"]) is list and (first_commit_name(packet["contracts"]),) == PRODUCT_PINS[name],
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
    """P3: a product repository's plan is the base's bytes but for its one new item and, in plan 04, the line of a new
    folder in its tree and the blank line taken out for it, each at its place and with its pinned digest."""
    _bound(lambda: type(raw) is bytes and digest(_with_base_texts(raw, PLAN_TEXTS[path])) == PLAN_BASE_SHA256[path],
           "the plan differs from the base by exactly its named new lines: " + str(path))


def check_own_plan_item(raw: Any) -> None:
    """P3: this repository's plan holds the meta item exactly once, with its pinned bytes, naming every product by its whole id."""
    def holds() -> bool:
        if type(raw) is not bytes:
            return False
        items = [line + b"\n" for line in raw.split(b"\n") if line.startswith(OWN_ITEM_PREFIX)]
        return (len(items) == 1 and digest(items[0]) == OWN_ITEM_SHA256
                and all(_named(name, items[0].decode("utf-8")) for name in PRODUCT_PACKETS))
    _bound(holds, "this repository's plan holds the MET-039 item once, naming every product")


def validate_plans() -> None:
    """P3 over each product repository's plan and this repository's."""
    for path in PLAN_PATHS:
        check_plan(path, _verified(path))
    check_own_plan_item(_verified(OWN_PLAN_PATH))


def check_named_exception(packet: Any) -> None:
    """P9: the ruled sentence stands in this packet's contracts as an entry of its own, whole and exactly once, and no other entry
    holds its first words, in any case of letters; if no product of the step needs it, no entry holds them."""
    def holds() -> bool:
        if type(packet) is not dict or type(packet["contracts"]) is not list or not all(type(entry) is str for entry in packet["contracts"]):
            return False
        return [entry for entry in packet["contracts"] if EXCEPTION_MARK.lower() in entry.lower()] == ([NAMED_EXCEPTION] if NAMED_EXCEPTION else [])
    _bound(holds, "the contracts hold the named exception as an entry of its own, whole and once, or none if none is needed")


def listed_messages() -> tuple[str, ...]:
    """The messages of the era-bound closed list, in its order (its shape is check_pairs')."""
    return tuple(entry["message"] for entry in parse(_verified(PAIRS_PATH))["pairs"])


def check_pairs(record: Any) -> None:
    """P5: the closed list is one entry for each of PAIR_ROWS' findings, in their order: a message made of its own two paths, no two
    alike, the older packet and the product with their pinned sha256 and no more, and the ruled reason, a closed mapping of three
    texts that names no product. singles is the empty list. The list's own two texts are held letter for letter, and its numbers
    are integers by type."""
    def holds() -> bool:
        wanted = [(older, product) for older, product, count in PAIR_ROWS for _ in range(count)]
        closed = lambda value, *names: type(value) is dict and set(value) == set(names)
        number = lambda value, count: type(value) is int and value == count
        pairs = record["pairs"]
        return (closed(record, *PAIRS_MEMBERS) and type(pairs) is list and record["singles"] == []
                and len(pairs) == len(wanted) == len({entry["message"] for entry in pairs}) == LISTED_COUNT
                and all(closed(entry, "message", "overlap", "packets", "reason")
                        and type(entry["overlap"]) is list and [type(path) for path in entry["overlap"]] == [str, str]
                        and entry["message"] == PAIR_MESSAGE % (*names, *entry["overlap"])
                        and entry["packets"] == [{"id": name, "sha256": PAIR_PACKETS[name]} for name in names]
                        and entry["reason"] == {"olderPacket": names[0], "why": PAIR_WHY, "ruling": PAIR_RULING}
                        for names, entry in zip(wanted, pairs))
                and record["rule"] == PAIR_RULE and record["noPredecessorSemantics"] == PAIR_SEMANTICS
                and closed(record["counts"], *(older + " x " + product for older, product, _count in PAIR_ROWS))
                and all(number(record["counts"][older + " x " + product], count) for older, product, count in PAIR_ROWS)
                and number(record["closes"], LISTED_COUNT) and number(record["baseDiagnostics"], OWNERSHIP_BASE_COUNT)
                and number(record["liveDiagnosticsWithProducts"], OWNERSHIP_COUNT))
    _bound(holds, "the closed list keys each pair message by its two listed packets, with the ruled texts")


def check_ownership(diagnostics: Any) -> None:
    """P5: validate_packet_ownership's diagnostics are 179: those of the closed list, each once, and 165 others, the base's
    count, none of which names a product by its whole id."""
    def holds() -> bool:
        messages = listed_messages()
        others = [item for item in diagnostics if item not in messages]
        return (type(diagnostics) is list and all(type(item) is str for item in diagnostics)
                and len(diagnostics) == OWNERSHIP_COUNT and len(others) == OWNERSHIP_BASE_COUNT
                and len(messages) == LISTED_COUNT and all(diagnostics.count(item) == 1 for item in messages)
                and not any(_named(name, item) for item in others for name in PRODUCT_PACKETS))
    _bound(holds, "the products add exactly the listed ownership diagnostics: 179, none other naming one")


def check_dispatch(closed: Any) -> None:
    """P5: the dispatch chain closes the live catalog, every product in it, to no diagnostic."""
    _bound(lambda: closed == [], "the dispatch chain closes every ownership diagnostic")


def check_closer_position(raw: Any) -> None:
    """P5: validate_dispatch_ownership has two returns and no third: the first calls this layer's closer, outermost, around slot
    323's; the other, for a refusal, gives the raw findings and one more line. The chain file calls the closer nowhere else."""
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
    _bound(holds, "close_working_path_guest_findings is the outermost closer of validate_dispatch_ownership")


def _told(errors: Any) -> list[Any]:
    """Every member of a list or a tuple; for any other value one line: its text, or UNTOLD when the text itself fails."""
    if type(errors) in (list, tuple):
        return [*errors]
    try:
        return [str(errors)]
    except Exception:
        return [UNTOLD]


def close_working_path_guest_findings(packets: Any, errors: Any) -> list[str]:
    """CONTRACT_324 section 4b: remove exactly the messages of the era-bound closed list, only if each stands there exactly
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
        require(all(errors.count(item) == 1 for item in messages), "exact single working-path guest findings")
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


def _v26_source(path: str) -> bytes:
    """The reader's era-verified bytes with one alias line: its v2.6 rule answers as `classify` (the identity rule's
    attribute names hold `classify`, not `classify_v26`)."""
    return _verified(path) + b"\nclassify = classify_v26\n"


def _era_rule(path: str, name: str) -> types.ModuleType:
    """The reader's v2.6 rule as an era model, executed from its verified bytes plus the alias line (no import, no
    bytecode); it imports only the standard library."""
    module = types.ModuleType(name)
    module.__file__ = str(ROOT / path)
    exec(compile(_v26_source(path), path, "exec", dont_inherit=True), module.__dict__)
    return module


def _v24_context(record: Any, context: Any) -> dict:
    """v2.6's inputs from this step's authority and the record's context (the reader's context_v24 form): the catalog
    pair from the authority's baselinePackets size, then countPairs; the products from the authority's productPackets (K = 6); the new tests from newFiles."""
    n = len(record["baselinePackets"])
    return {"prevValidator": context["prevValidator"], "prevTest": context["prevTest"], "newPacket": context["newPacket"],
            "products": list(record["productPackets"]), "steps": context["steps"],
            "pairs": [[n, n + context["steps"][1]]] + [list(pair) for pair in context["countPairs"]],
            "newTests": [p for p in record["newFiles"] if p.startswith("tests/") and p.endswith(".py")]}


def check_hunk_record(raw: Any, changed: Any, afters: Any, classify: Any, context: Any, rule_sha: Any) -> None:
    """V6 under v2.6: the record's six closed members; it names this layer's authority; the closed vocabulary and v2.6's
    digest, which the reader's copy carries; the context is this step's names with countPairs; no outcome statement; one
    class per reverse hunk for exactly the changed files; and
    every class equals v2.6's class at its position. Both steps are integers by type before they are compared: JSON's
    true and 1.0 equal 1 in Python (#303)."""
    record = _parsed(raw)
    _bound(lambda: type(record) is dict and set(record) == HUNK_RECORD_MEMBERS and record["authorityPath"] == AUTHORITY_PATH
           and record["outcomeStatements"] == [],
           "MET-039 V6 the hunk-class record is closed and names this layer's authority")
    _bound(lambda: record["hunkClassVocabulary"] == list(HUNK_VOCABULARY)
           and record["hunkClassRuleSha256"] == HUNK_RULE_SHA256 == rule_sha,
           "MET-039 V6 the hunk-class record's vocabulary and rule digest are v2.6's")
    _bound(lambda: type(record["hunkClassContext"]) is dict and set(record["hunkClassContext"]) == set(HUNK_CONTEXT)
           and all(type(step) is int for step in record["hunkClassContext"]["steps"])
           and record["hunkClassContext"] == {name: list(value) if type(value) is tuple else value
                                              for name, value in HUNK_CONTEXT.items()},
           "MET-039 V6 the hunk-class record's context is this step's names")
    classes = record.get("classes") if type(record) is dict else None
    _bound(lambda: type(changed) is dict and type(classes) is dict and set(classes) == set(changed)
           and all(type(classes[p]) is list and all(type(c) is str for c in classes[p])
                   and len(classes[p]) == len(changed[p].get("reverseHunks", [])) for p in changed),
           "MET-039 V6 the hunk-class record lists one class per hunk for exactly the changed files")
    for path, entry in changed.items():
        seen = set()
        for position, (cls, hunk) in enumerate(zip(classes[path], entry.get("reverseHunks", []))):
            _bound(lambda: cls in HUNK_VOCABULARY and cls == classify(
                path, afters[path], hunk["at"], _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"]), context,
                seen=seen),
                   "MET-039 V6 a recorded class re-checks by position: %s hunk %d" % (path, position))


def validate_hunk_record() -> None:
    """V6 over the hunk-class record (bound by its newFiles digest), the changed files (bound by their afterSha256) and
    the reader's copy of v2.6, executed from its era-verified bytes."""
    record = authority()
    raw = _bound_read(HUNK_RECORD_PATH, record["newFiles"].get(HUNK_RECORD_PATH))
    afters = {path: _bound_read(path, entry["afterSha256"]) for path, entry in record["changedFiles"].items()
              if "reverseHunks" in entry}
    rule = _era_rule(READER_PATH, READER_NAME)
    side = _parsed(raw)
    rule_sha = HUNK_RULE_SHA256 if _verified(READER_PATH).count(
        b'RULE_V26_SHA256 = "' + HUNK_RULE_SHA256.encode("ascii") + b'"') == 1 else None
    context = _v24_context(record, side["hunkClassContext"]) if _holds(
        lambda: _v24_context(record, side["hunkClassContext"]) is not None) else None
    check_hunk_record(raw, record["changedFiles"], afters, rule.classify, context, rule_sha)


def check_base_files(files: Any, changed: Any, new: Any) -> None:
    """E2: the files of slots 321's, 322's and 323's members (each head's PACKET_FILES at its merge or the base),
    less the files this step changes, the runner's published test, the older page on Linux readiness and the identity records of the earlier outside
    test files equal their base bytes, and this step's authority names none of them."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(BASE_SHA256)
           and all(type(files[path]) is bytes and digest(files[path]) == BASE_SHA256[path] for path in BASE_SHA256),
           "MET-039 E2 the base files equal their base bytes")
    _bound(lambda: type(changed) is dict and type(new) is dict and not set(BASE_SHA256) & (set(changed) | set(new)),
           "MET-039 E2 this step changes no base file")


def validate_base_files() -> None:
    record = authority()
    check_base_files({path: _verified(path) for path in BASE_FILES}, record["changedFiles"], record["newFiles"])


def check_errata(classes: Any, changed: Any, befores: Any) -> None:
    """E3: class-other (authored) hunks fall only on the named files, exactly at their named base-line spans, and every
    named span has exactly one: a hunk is placed in the before bytes by its offset plus the earlier hunks' shift, its before-text
    is there, and the base lines it spans are one of its file's named spans; every other hunk is a mechanics form v2.6
    normalises. A named path without its reverse hunks, or a hunk of another form, is refused before one is placed.
    A hunk that takes nothing from the base, new lines before line n or text put inside line n, has the span
    (n, n - 1). The check assumes from its caller, and _rules, _inverse and V6 give it: places inside the file and in
    rising order, removed bytes that are in the file, and one class for each hunk."""
    _bound(lambda: type(classes) is dict and type(changed) is dict
           and all(cls in NORMALISED or (cls == "other" and path in ERRATA_LINES) for path in classes for cls in classes[path]),
           "MET-039 E3 class-other hunks fall only on the named files")
    for path, spans in ERRATA_LINES.items():
        _bound(lambda: "other" in classes[path] and type(befores[path]) is bytes,
               "MET-039 E3 the named file carries its authored hunk: " + path)
        _bound(lambda: type(changed[path]["reverseHunks"]) is list and all(
            type(hunk["at"]) is int and _base64(hunk["removeBase64"]) != _base64(hunk["insertBase64"])
            for hunk in changed[path]["reverseHunks"]),
               "MET-039 E3 the named file's reverse hunks are well formed: " + path)
        before, shift, found = befores[path], 0, []
        for position, (cls, hunk) in enumerate(zip(classes[path], changed[path]["reverseHunks"])):
            removed, inserted = _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"])
            at = hunk["at"] + shift
            shift += len(inserted) - len(removed)
            if cls == "other":
                start = before[:at].count(b"\n") + 1
                span = (start, start + inserted[:-1].count(b"\n") - (not inserted))
                _bound(lambda: before[at:at + len(inserted)] == inserted and span in spans,
                       "MET-039 E3 an authored hunk lies at its named lines: %s hunk %d" % (path, position))
                found.append(span)
        _bound(lambda: sorted(found) == sorted(spans), "MET-039 E3 every named span has its authored hunk: " + path)


def validate_errata() -> None:
    """E3 over the hunk-class record (bound by its newFiles digest) and each named file's before bytes, projected back
    through this layer's own hunks from its afterSha256-bound bytes."""
    record = authority()
    side = _parsed(_bound_read(HUNK_RECORD_PATH, record["newFiles"].get(HUNK_RECORD_PATH)))
    befores = {path: _undo_this_layer(path, _bound_read(path, record["changedFiles"][path]["afterSha256"]))
               for path in ERRATA_LINES if path in record["changedFiles"]}
    check_errata(side.get("classes") if type(side) is dict else None, record["changedFiles"], befores)


def validate_met_039(packets: dict[str, Any]) -> None:
    """Every era file first; then V1 (the packet's files), V2 (the older bytes), V3 (the Linux release condition), P1 and P2 (the
    products and their key order), P3 (this packet's paths and the plans), P9 (the named exception), P4 (the registry), P5 (the
    closer's place and its closed list), P6 (one added YAML per repository; one YAML per product branch), P7 (the productComparators
    pins and the inheritance predicate), P8 (R6 and the chain-inheritance records), E2 (the base files), E3 (the authored edits) and
    V6 (the hunk-class record); last, this layer's canonical hunks. P5's counts are pure: the head test feeds them their live
    results. The commands are checked in validate()."""
    for path in ERA_SHA256:
        _verified(path)
    validate_packet_files()
    validate_older_bytes()
    validate_release_condition()
    validate_products()
    check_own_paths(packets[NEW_PACKET])
    validate_plans()
    check_named_exception(packets[NEW_PACKET])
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
            == record["validatorNormalizedSha256"], "working path validator drift")
    paths = sorted((ROOT / "task-packets").glob("*.yaml"))
    old = set(record["baselinePackets"])
    require(len(paths) == 383
            and {path.stem for path in paths} == old | {NEW_PACKET, successor.NEW_PACKET, *successor.PRODUCT_PACKETS} | set(PRODUCT_PACKETS),
            "closed 383-packet catalog retaining the 378-packet checkpoint")
    packets = {}
    for path in paths:
        if path.stem == successor.NEW_PACKET:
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
            "closed source-only working-path packet")
    check_commands(commands, previous["offlineAcceptanceCommands"])
    require(len(packet["allowedPaths"]) == len(set(packet["allowedPaths"]))
            and set(packet["allowedPaths"]) == set(record["changedFiles"])
            | set(record["newFiles"]) | {AUTHORITY_PATH, VALIDATOR_PATH,
                                         "task-packets/" + NEW_PACKET + ".yaml"}
            | {"task-packets/" + name + ".yaml" for name in PRODUCT_PACKETS},
            "unreviewed or omitted working-path packet path")
    for path, rule in record["changedFiles"].items():
        current = successor.historical_bytes(path, regular_bytes(path))
        require(digest(current) == rule["afterSha256"]
                and digest(historical_bytes(path, current)) == rule["beforeSha256"],
                "unreviewed current source: " + path)
    for path, expected in record["newFiles"].items():
        require(digest(successor.historical_bytes(path, regular_bytes(path))) == expected,
                "new source drift: " + path)
    validate_met_039(packets)


if __name__ == "__main__":
    validate()
    print("Working path valid: 383 current specifications at slot 324; 378-packet checkpoint and exact 371-packet predecessor; contract reviewed.")
