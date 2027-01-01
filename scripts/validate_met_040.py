#!/usr/bin/env python3
"""Validate MET-040 (a K = 4 step: KN-PATH-001, RUN-PATH-001, TRUST-PERSON-TOKEN-001 and CTRL-CONSOLE-TRUE-001): the commands are the predecessor's; V1 this packet's files by digest, the outside test file among them; P1 to P8 the products, their plans and pins, the registry rider and the ownership findings, of which this layer closes fifty-three; P9 that no exception is named; E2 the base files, the reader, the runner and the earlier identity records among them; E3 the authored edits; V6 the hunk-class record; every older layer reads history through this one."""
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
except ImportError:
    from scripts.safe_yaml import safe_load


ROOT = Path(__file__).resolve().parents[1]
AUTHORITY_PATH = "architecture/working-path-2-authority.json"
AUTHORITY_SHA256 = "4bcfd29507803bf8a8383aa28831eddfb452b99a50b94bd97badacc28f7d6c28"
VALIDATOR_PATH = "scripts/validate_met_040.py"
BASE_COMMIT = "9c8b545e30b0b2d8b6687bcfd4698019c96ffbb3"
NEW_PACKET = "MET-040"
PREVIOUS_PACKET = "MET-039"
PRODUCT_PACKETS = ("KN-PATH-001", "RUN-PATH-001", "TRUST-PERSON-TOKEN-001", "CTRL-CONSOLE-TRUE-001")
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
            require(key not in result, "duplicate working-path-2 authority member")
            result[key] = value
        return result

    def no_constant(_value: str) -> Any:
        raise ValueError("nonfinite working-path-2 authority number")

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
    global _VERIFIED_AUTHORITY
    raw = regular_bytes(AUTHORITY_PATH)
    if type(raw) is not bytes or _VERIFIED_AUTHORITY != (AUTHORITY_SHA256, raw):
        require(digest(raw) == AUTHORITY_SHA256, "working path 2 history authority digest")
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
    }, "closed working path 2 history authority")
    require(value["schemaVersion"] == "harness.planeon.ai/working-path-2-authority/v1"
            and value["authorityPacket"] == NEW_PACKET
            and value["acceptedBase"] == BASE_COMMIT
            and type(value["baselinePackets"]) is dict
            and len(value["baselinePackets"]) == 378
            and NEW_PACKET not in value["baselinePackets"]
            and type(value["changedFiles"]) is dict
            and type(value["newFiles"]) is dict
            and _sha(value["packetSha256"])
            and _sha(value["validatorNormalizedSha256"]),
            "accepted 378-packet base")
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
    """Recheck the pinned authority and undo only this reviewed successor."""
    _checked_authority_raw()
    _path(path)
    require(type(raw) is bytes and len(raw) <= MAX_FILE_BYTES, "bounded source bytes required")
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
    _checked_authority_raw()
    require(type(raw) is bytes and len(raw) <= MAX_FILE_BYTES, "bounded test bytes required")
    current_sha = digest(raw)
    matches = [path for path, rule in _PROJECTION_RULES.items()
               if path.startswith(TEST_PREFIXES) and current_sha == rule["afterSha256"]]
    require(len(matches) <= 1, "ambiguous current test")
    return _undo_this_layer(matches[0], raw) if matches else raw


def current_test_bytes(before: bytes) -> bytes:
    _checked_authority_raw()
    require(type(before) is bytes and len(before) <= MAX_FILE_BYTES, "bounded test bytes required")
    before_sha = digest(before)
    matches = [path for path, rule in _PROJECTION_RULES.items()
               if path.startswith(TEST_PREFIXES) and before_sha == rule["beforeSha256"]]
    require(len(matches) <= 1, "ambiguous predecessor test")
    if not matches:
        return before
    current = regular_bytes(matches[0])
    require(digest(current) == _PROJECTION_RULES[matches[0]]["afterSha256"],
            "current test drift")
    return current


def historical_catalog(packets: dict[str, Any]) -> dict[str, Any]:
    """Remove only this layer, leaving predecessor checks to their owners."""
    _checked_authority_raw()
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


# MET-040 (rulings: CONTRACT_325 sections 2 and 4b)
# publishes four product packets, a K = 4 step. The products are the work orders of the
# working path; no product code stands in this repository. No product program changes, and of this repository's
# programs only the chain's own checks do; no page on Linux changes and no file of ci/. The packet's 64 commands are the predecessor's.
# Published with it: KN-PATH-001, RUN-PATH-001, TRUST-PERSON-TOKEN-001 and CTRL-CONSOLE-TRUE-001.
# Repository bytes are read only through reviewed_bytes; an era file is refused unless bound by digest on every read. Each refusal
# is a pure check over the values read. Checked here: the commands (validate() asks for exactly the predecessor's list, as it
# is, and for the list's pinned digest); V1 the packet's files by digest;
# P1 the products' bytes and facts; P2 their key order; P3 this packet's paths and the plans (each product repository's plan
# differs from the base by exactly one item and, in plan 05, one line of its folder tree and the blank line taken out for it, each at
# its place; this repository's plan carries the meta item once); P4 the registry
# rider; P5 ownership (the raw diagnostics are 232: the base's 179 and the fifty-three of the closed list, each a pair of one product and
# one older packet; this layer's closer, the outermost call of the dispatch chain, takes exactly these, and the chain closes the
# catalog; the head may not import the ownership validators, so the counts are pure checks the head test feeds with their live
# results); P6 one added YAML per repository and one YAML per product branch; P7 the productComparators pins and the inheritance
# predicate, whose comparator is the last predecessor; P8 R6 and the chain-inheritance records at their pins; P9 no named
# exception stands in this packet's contracts, for no product of this step needs one; E2 the base files unchanged: the earlier
# members' files, the runner's published test and the identity records of the earlier outside test files; E3 class-other hunks
# exactly at the named spans, one at each, read under v2.6; V6 the hunk-class record under v2.6. Last, this layer's own inverse
# hunks are the canonical ones. No check but one reads the syntax tree of a changed program: check_closer_position reads the chain
# file's, for the closer's place. A changed program's digest covers it, and the packet's tests ask for its behaviour. A product's id
# is searched as a whole id in every text (_named). No published outside test file changes. The identity record of this packet's own
# outside test file comes with the next commit, for it names this one's tree; so no digest of it can stand here.
# check_canonical_hunks is the chain's common frame: its rules come from _rules(), which holds their shape; handed a rule of
# another shape by itself, it leaves with Python's own error. The
# earlier heads that hold an older file by digest read it through historical_bytes, so no guard byte changes.
PACKET_FILES = (
    'architecture/working-path-2-guest-pairs.json',
    'docs/repositories/04-mas-harness-control-plane.md',
    'docs/repositories/05-mas-harness-runtime-plane.md',
    'docs/repositories/07-mas-harness-knowledge-plane.md',
    'docs/repositories/09-mas-harness-trust-plane.md',
    'task-packets/CTRL-CONSOLE-TRUE-001.yaml',
    'task-packets/KN-PATH-001.yaml',
    'task-packets/RUN-PATH-001.yaml',
    'task-packets/TRUST-PERSON-TOKEN-001.yaml',
    'tests/test_met_040_guests_oracle.py',
)
BASE_FILES = (
    'architecture/chain-checkpoint/README.md',
    'architecture/checkpoint-off-guest-pairs.json',
    'architecture/oracle-identity-met-039-guests.json',
    'architecture/oracle-identity-met-perf-043.json',
    'architecture/oracle-identity-met-perf-051-one-record.json',
    'architecture/oracle-identity-met-perf-054-runner-stop.json',
    'architecture/oracle-identity-met-perf-055-checkpoint-off.json',
    'architecture/working-path-guest-pairs.json',
    'ci/chain_checkpoint.py',
    'ci/pytest_diagnostics.py',
    'ci/run_packet_argv.py',
    'ci/test_offline_runner.py',
    'conftest.py',
    'docs/TRUSTED_RUNNER_CONTRACT.md',
    'docs/alpha-2/LINUX_READINESS.md',
    'docs/alpha-2/LINUX_RELEASE_CONDITION.md',
    'docs/repositories/01-mas-harness-contracts.md',
    'docs/repositories/06-mas-harness-model-plane.md',
    'docs/repositories/08-mas-harness-execution-plane.md',
    'docs/repositories/10-mas-harness-operator.md',
    'scripts/validate_packet_ownership.py',
    'task-packets/CON-REPO-WORDS-001.yaml',
    'task-packets/CON-RETRIEVAL-001.yaml',
    'task-packets/CTRL-ASK-PAGE-001.yaml',
    'task-packets/CTRL-EXIT-001.yaml',
    'task-packets/CTRL-SQL-FIX-001.yaml',
    'task-packets/EXEC-ORCH-PG-001.yaml',
    'task-packets/KN-TRANSPORT-001A.yaml',
    'task-packets/MODEL-PATH-001.yaml',
    'task-packets/OP-VERIFIER-JOB-001.yaml',
    'task-packets/RUN-UI-ADOPT-PINS-001A.yaml',
    'task-packets/TRUST-ACCESS-START-001.yaml',
    'task-packets/TRUST-SQL-FIX-001.yaml',
    'tests/conftest.py',
    'tests/test_chain_checkpoint.py',
    'tests/test_class_rule_and_summary.py',
    'tests/test_ctrl_closure_ownership.py',
    'tests/test_ctrl_exit_ownership.py',
    'tests/test_diagnostic_repair.py',
    'tests/test_met_039_guests_oracle.py',
    'tests/test_met_perf_043_oracle.py',
    'tests/test_met_perf_051_one_record_oracle.py',
    'tests/test_met_perf_054_runner_stop_oracle.py',
    'tests/test_met_perf_055_checkpoint_off_oracle.py',
    'tests/test_pytest_diagnostics.py',
    'tests/test_run_validator.py',
    'tests/test_runner_shared_folder.py',
)
REGISTRY_BASE_SHA256 = "b5a4841298331d2081b040e5a496186f86cbd0696c1cb5352ce5db72433a0c3e"
BASE_SHA256 = MappingProxyType({
    "architecture/chain-checkpoint/README.md": "e129c45efd9238690e6f3941a2855d994766dd6f308a6a8d8aabfc3370cd17c7",
    "architecture/checkpoint-off-guest-pairs.json": "943be46ece7ea5ccb4b426f1884c6f105cad0c8e01bd10e66038e3e70eb512f7",
    "architecture/oracle-identity-met-039-guests.json": "a0fd511931d2a42d712e93f8bc537146829b2b5c85de114e127880d176669e07",
    "architecture/oracle-identity-met-perf-043.json": "f58315e41f515a75daf97bc29d935fc068763d1924fee4882806bce9fb51af66",
    "architecture/oracle-identity-met-perf-051-one-record.json": "5d6f9fa892107ce06a43bd38daa94ef2b3de2a416c82e2b5ba2bdff081848c96",
    "architecture/oracle-identity-met-perf-054-runner-stop.json": "22aa48e2386c64a51ee6509c1c970a59c53d4cc8c39a1d41f45e42c5f60fd71e",
    "architecture/oracle-identity-met-perf-055-checkpoint-off.json": "40b9c8a4b87fd9bb762d8fbfad1cf434989299c1b1ccef5b758f1797030af3ee",
    "architecture/working-path-guest-pairs.json": "37684867fde9e7552352918335d05f60c62145e1c99122e558d0e864fc942735",
    "ci/chain_checkpoint.py": "7f74ed4457821a096ac0b7dfe43f8560ef3d676b4f377a27f43e371d85ec8678",
    "ci/pytest_diagnostics.py": "17504629753c1c96c77da17af21426569c2a8a61395af918241a112c0a800846",
    "ci/run_packet_argv.py": "f58baf6dd2b6f89bd82aea3891c8789c5a0eeb7586d82b042a33ecf1add0c0f8",
    "ci/test_offline_runner.py": "a1b8f6fcf76da3cd5077c4eb9708e16358f64b5669c338bdc271ef431cc4b53c",
    "conftest.py": "3b83866e00afbaca22030623d1d9e6a37e02fc5ff7518ddfb39d562cbd3fb3a6",
    "docs/TRUSTED_RUNNER_CONTRACT.md": "b2ff09e0ea36d038e8eb3938a696982e61af05a2b780b667ca739339931c6132",
    "docs/alpha-2/LINUX_READINESS.md": "ce9c3dfbc7265735b5f41874c82d18b64260f6e3f8f44e623c6b623dbf9bf171",
    "docs/alpha-2/LINUX_RELEASE_CONDITION.md": "e904cb2704a88089bd2f621ae6b31d3f83d42cd946fab12ed7c6715f9c1924d7",
    "docs/repositories/01-mas-harness-contracts.md": "9d2688b8dd21a0c833c2d516d167455047fe39bd98775048bffcfb69dbed4dea",
    "docs/repositories/06-mas-harness-model-plane.md": "e956253735546d9d83b7395501d367c243291d515428986396e793db109e8dc2",
    "docs/repositories/08-mas-harness-execution-plane.md": "ba37de8e890a83f65acbe62410e02ca0762f7677d9401c1a1e61d49a16659449",
    "docs/repositories/10-mas-harness-operator.md": "b303ff247c860365c3a141591e45ed0fb733340ce52684dc84b0b7c37cfb186b",
    "scripts/validate_packet_ownership.py": "cef8b47ab923170e977c71e0fe451e3ea547e4f6be459ac590b5feba647b9ee5",
    "task-packets/CON-REPO-WORDS-001.yaml": "5cfbdf98be9c989f6e688e11d7a2d7558640c1c1b068f704726ce821ea548b1a",
    "task-packets/CON-RETRIEVAL-001.yaml": "283421b94aa4edaa8295def695bb44d719de5c09c3a1536e42ae4fcadf42c15f",
    "task-packets/CTRL-ASK-PAGE-001.yaml": "ac832732ff89359a46677944a10979318e3aeb90924c964565ddb4809fd98c61",
    "task-packets/CTRL-EXIT-001.yaml": "f2ea68dd6f7c0e974208eff21dd2dea44ecf656003b806e2e21e545eb3a87239",
    "task-packets/CTRL-SQL-FIX-001.yaml": "9c84c46eee8e72e78cf6752bb0048a1dc1814e9820d88215d1a062527c869893",
    "task-packets/EXEC-ORCH-PG-001.yaml": "29efda7c3350e83d6b37911bb8e45ced5f48d1f8571720b2763a925b081ae396",
    "task-packets/KN-TRANSPORT-001A.yaml": "01dec534235e228f80a794470591190bd5650ad212db0bfbfc62bbc478357719",
    "task-packets/MODEL-PATH-001.yaml": "ca6d05d869503647c7e6352bedd5602426ff240184c7f784aca83bcbd17546a2",
    "task-packets/OP-VERIFIER-JOB-001.yaml": "bcea7625a9227b26a5fe07f9bf27d7487c1c4684e67f62cab9faf1506b863c3f",
    "task-packets/RUN-UI-ADOPT-PINS-001A.yaml": "b6045adb0c918e922ec549efb7239ad06a2da15e18a6b014411319801e139243",
    "task-packets/TRUST-ACCESS-START-001.yaml": "88b9397a32b912aef3b14bbf0b209935986c88de6c7b83e8257c8ba121250534",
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
    "architecture/chain-product-packets/rule.json": "5e6e6821eace0e50e416c21ab2e605a165b2e69e455cf3fa6b051f7db99fb4d4",
    "architecture/checkpoint-off-guest-pairs.json": "943be46ece7ea5ccb4b426f1884c6f105cad0c8e01bd10e66038e3e70eb512f7",
    "architecture/oracle-identity-met-039-guests.json": "a0fd511931d2a42d712e93f8bc537146829b2b5c85de114e127880d176669e07",
    "architecture/oracle-identity-met-perf-043.json": "f58315e41f515a75daf97bc29d935fc068763d1924fee4882806bce9fb51af66",
    "architecture/oracle-identity-met-perf-051-one-record.json": "5d6f9fa892107ce06a43bd38daa94ef2b3de2a416c82e2b5ba2bdff081848c96",
    "architecture/oracle-identity-met-perf-054-runner-stop.json": "22aa48e2386c64a51ee6509c1c970a59c53d4cc8c39a1d41f45e42c5f60fd71e",
    "architecture/oracle-identity-met-perf-055-checkpoint-off.json": "40b9c8a4b87fd9bb762d8fbfad1cf434989299c1b1ccef5b758f1797030af3ee",
    "architecture/review-briefs/REVIEW_BRIEF_PACKET.md": "6dcff68d7e6b01823f1740063e94910edcc159a71a6ee803f1b66c62fd06e274",
    "architecture/review-record/briefs.json": "a341fae150516fbfa972df086f03f959c489135de99afa9d4431c68e3cae5d1c",
    "architecture/working-path-2-guest-pairs.json": "db6956f357346cc6fa5720e57a996fb54fcb7189296e54cc1ad68594d3d034af",
    "architecture/working-path-guest-pairs.json": "37684867fde9e7552352918335d05f60c62145e1c99122e558d0e864fc942735",
    "ci/chain_checkpoint.py": "7f74ed4457821a096ac0b7dfe43f8560ef3d676b4f377a27f43e371d85ec8678",
    "ci/pytest_diagnostics.py": "17504629753c1c96c77da17af21426569c2a8a61395af918241a112c0a800846",
    "ci/run_packet_argv.py": "f58baf6dd2b6f89bd82aea3891c8789c5a0eeb7586d82b042a33ecf1add0c0f8",
    "ci/test_offline_runner.py": "a1b8f6fcf76da3cd5077c4eb9708e16358f64b5669c338bdc271ef431cc4b53c",
    "conftest.py": "3b83866e00afbaca22030623d1d9e6a37e02fc5ff7518ddfb39d562cbd3fb3a6",
    "docs/TRUSTED_RUNNER_CONTRACT.md": "b2ff09e0ea36d038e8eb3938a696982e61af05a2b780b667ca739339931c6132",
    "docs/alpha-2/LINUX_READINESS.md": "ce9c3dfbc7265735b5f41874c82d18b64260f6e3f8f44e623c6b623dbf9bf171",
    "docs/alpha-2/LINUX_RELEASE_CONDITION.md": "e904cb2704a88089bd2f621ae6b31d3f83d42cd946fab12ed7c6715f9c1924d7",
    "docs/repositories/00-harness-engineering.md": "fb2afefec25e85d7fb423b2d50f3da94eca3d37cc9f0e1c8f1965c6d4418524d",
    "docs/repositories/01-mas-harness-contracts.md": "9d2688b8dd21a0c833c2d516d167455047fe39bd98775048bffcfb69dbed4dea",
    "docs/repositories/04-mas-harness-control-plane.md": "d131b68e26f80121352fcfb3bdfa10f5c3ce1596e00a81384b1adf0195b297cb",
    "docs/repositories/05-mas-harness-runtime-plane.md": "8f554b418cc1ae195ed2563b956daafd86daf749c38a6a6118da6e08a0397ddd",
    "docs/repositories/06-mas-harness-model-plane.md": "e956253735546d9d83b7395501d367c243291d515428986396e793db109e8dc2",
    "docs/repositories/07-mas-harness-knowledge-plane.md": "b3944f59c9ae4bbe4205eace8eaff0984332a296e6daae31533a40360889c3f5",
    "docs/repositories/08-mas-harness-execution-plane.md": "ba37de8e890a83f65acbe62410e02ca0762f7677d9401c1a1e61d49a16659449",
    "docs/repositories/09-mas-harness-trust-plane.md": "1f22486501f3203e596c223e8420264f293e1266a6ca085a3be505ed119272c0",
    "docs/repositories/10-mas-harness-operator.md": "b303ff247c860365c3a141591e45ed0fb733340ce52684dc84b0b7c37cfb186b",
    "scripts/validate_conformance_reference_measurement.py": "f1fee24da65a4b44068d22d2eedf9fbec113cbc35d8ce81eac0bc5fd87e53c7a",
    "scripts/validate_packet_ownership.py": "cef8b47ab923170e977c71e0fe451e3ea547e4f6be459ac590b5feba647b9ee5",
    "task-packets/CON-REPO-WORDS-001.yaml": "5cfbdf98be9c989f6e688e11d7a2d7558640c1c1b068f704726ce821ea548b1a",
    "task-packets/CON-RETRIEVAL-001.yaml": "283421b94aa4edaa8295def695bb44d719de5c09c3a1536e42ae4fcadf42c15f",
    "task-packets/CTRL-ASK-PAGE-001.yaml": "ac832732ff89359a46677944a10979318e3aeb90924c964565ddb4809fd98c61",
    "task-packets/CTRL-CONSOLE-TRUE-001.yaml": "ce9ba9ead6fa5425bdcd6b535a66a62b120a959d4273ece6adb38158916c91d3",
    "task-packets/CTRL-EXIT-001.yaml": "f2ea68dd6f7c0e974208eff21dd2dea44ecf656003b806e2e21e545eb3a87239",
    "task-packets/CTRL-INTEGRATE-001.yaml": "28441f4febf41c7228b516ca8f674785d28842aa6c3443f8fefebeb4a6e7de95",
    "task-packets/CTRL-SQL-FIX-001.yaml": "9c84c46eee8e72e78cf6752bb0048a1dc1814e9820d88215d1a062527c869893",
    "task-packets/EXEC-ORCH-PG-001.yaml": "29efda7c3350e83d6b37911bb8e45ced5f48d1f8571720b2763a925b081ae396",
    "task-packets/KN-002.yaml": "96a61677ee41b973a9282f858c4f355d54afe4b2c5f47d6cc18aea2114226fb6",
    "task-packets/KN-PATH-001.yaml": "0eb46c076e0c11a5cb19e8f7ed66680d2907950c28fa0deac5b2f77acfccbe97",
    "task-packets/KN-RET-001.yaml": "d417da2b27707a0b69590019e556f35cf6d6f737c37858c9099481323415a5b1",
    "task-packets/KN-TRANSPORT-001A.yaml": "01dec534235e228f80a794470591190bd5650ad212db0bfbfc62bbc478357719",
    "task-packets/MODEL-PATH-001.yaml": "ca6d05d869503647c7e6352bedd5602426ff240184c7f784aca83bcbd17546a2",
    "task-packets/OP-VERIFIER-JOB-001.yaml": "bcea7625a9227b26a5fe07f9bf27d7487c1c4684e67f62cab9faf1506b863c3f",
    "task-packets/RUN-PATH-001.yaml": "9eac5c5721561e8c160107fc78bbcb65a0acb653a5c277218433d3b2da19413e",
    "task-packets/RUN-UI-ADOPT-PINS-001A.yaml": "b6045adb0c918e922ec549efb7239ad06a2da15e18a6b014411319801e139243",
    "task-packets/TRUST-ACCESS-START-001.yaml": "88b9397a32b912aef3b14bbf0b209935986c88de6c7b83e8257c8ba121250534",
    "task-packets/TRUST-PERSON-TOKEN-001.yaml": "a7f132a66c3345af33795e2084f57c27e307fe80adc10b99f4720b31f2e030d9",
    "task-packets/TRUST-SQL-FIX-001.yaml": "3c282cfc41505f2bb6bf1a21483dd119789741af7e872409a5274d226c1a8449",
    "tests/conftest.py": "447f70a4fb31757d2c7f943280f501961252698f378d5f1fe42642dee1b763bc",
    "tests/test_chain_checkpoint.py": "ef21caa8e7255b572fb650782dba34b2aca2d27098c9270f82412c11120c9af8",
    "tests/test_class_rule_and_summary.py": "965ddeb88a0d6b818bbbd491f51a93d601d715c7dae9672fee98c2df5c2ebcd7",
    "tests/test_ctrl_closure_ownership.py": "20b005c9162683de002e6183418f474b68cc1cb191bbd135c6644b5eb4b15227",
    "tests/test_ctrl_exit_ownership.py": "0d46517422ad66519c2718c0cc894e841119a0cd960806c7d280cc463f976276",
    "tests/test_diagnostic_repair.py": "63f7bc25fdc7b27d6348c26a9f16f581a0a59cf48346e196a63dabf84a3560f1",
    "tests/test_met_039_guests_oracle.py": "872f0213b33e3116e40cc53f08347f3c33683d86303e1cd788a4bdffc023798a",
    "tests/test_met_040_guests_oracle.py": "84b2c882386cf1609f28e32dfb94a2ca009f8326a9a505b59949e348afc01944",
    "tests/test_met_perf_043_oracle.py": "263711fb58ceb610431e44d9c30b216dbd5531e59da89530166af230193306c5",
    "tests/test_met_perf_051_one_record_oracle.py": "8063f7d408bb86bb8a72410d7676755f083e8b9968dffa787ca7a8170996951e",
    "tests/test_met_perf_054_runner_stop_oracle.py": "71e29554ee661a2d4fc896bae69d46fdeb23798c0a850f764c402e50674bb27f",
    "tests/test_met_perf_055_checkpoint_off_oracle.py": "661656bbfb56df271d99a5d2d16fb54643eb8a08b1aa0ce18738bc73ae2ffa87",
    "tests/test_pytest_diagnostics.py": "3cc0a6e331a77cdc3fbf74f4d4d612f3114f799d633418351cbfb1007bafd679",
    "tests/test_run_validator.py": "1c78bd42da7df00e2246eccf9d258ea511eb91c2c3685d6cf9a74e6bf27b17f5",
    "tests/test_runner_shared_folder.py": "98b23a571e61f2a634c26a7e034ea1fa1bc025fccfddc6cd79187f086628933e",
})
# An authored hunk that only adds lines has no line of the base; its span is written (n, n - 1): before the base's line n.
ERRATA_LINES = MappingProxyType({
    "docs/repositories/04-mas-harness-control-plane.md": ((211, 210),),
    "docs/repositories/05-mas-harness-runtime-plane.md": ((75, 74), (87, 87), (168, 167)),
    "docs/repositories/07-mas-harness-knowledge-plane.md": ((427, 426),),
    "docs/repositories/09-mas-harness-trust-plane.md": ((180, 179),),
    "scripts/validate_conformance_reference_measurement.py": ((630, 629), (657, 657)),
    "task-packets/README.md": ((2069, 2068),),
    "tests/test_ci_performance.py": ((169, 169),),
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
HUNK_RECORD_PATH = "architecture/chain-checkpoint/hunk-classes/325.json"
READER_NAME = "_met_040_chain_checkpoint"
HUNK_CONTEXT = MappingProxyType({"newPacket": NEW_PACKET, "prevValidator": "scripts/validate_met_039.py",
                                 "prevTest": "tests/test_met_039.py", "steps": (1, 5), "countPairs": ()})
PRODUCT_PATHS = MappingProxyType({name: "task-packets/" + name + ".yaml" for name in PRODUCT_PACKETS})
# P1: the products' frozen facts; allowedPaths and acceptance argv by the digest of their canonical JSON lists. The
# predecessors stand in the packet's order; the last one is the comparator (P7).
PRODUCT_FACTS = MappingProxyType({
    "KN-PATH-001": MappingProxyType({
        "repository": "mas-harness-knowledge-plane", "branch": "codex/kn-path-001-working-path",
        "predecessors": ("CONF-LINUX-001", "KN-TRANSPORT-001A"),
        "allowedPaths": "9003516fb988f6108516398bb7e5de5e38f1dae7879882fbd9d43c7cb0dc9bbb",
        "commands": "90208630f94afa46223d8bc80c69e1de74d7d46c77504296c3e4462fa94136d7",
        "prefetch": ()}),
    "RUN-PATH-001": MappingProxyType({
        "repository": "mas-harness-runtime-plane", "branch": "codex/run-path-001-gateway",
        "predecessors": ("CONF-LINUX-001", "RUN-UI-ADOPT-PINS-001A"),
        "allowedPaths": "9110cfb1386a0c9aa358da192b79ca203cccc6f2e782af4193a974cef5a9dae7",
        "commands": "177185ab047892847137283a95b7e0e22ecf85fc319cffffc4785eb71140c123",
        "prefetch": ()}),
    "TRUST-PERSON-TOKEN-001": MappingProxyType({
        "repository": "mas-harness-trust-plane", "branch": "codex/trust-person-token-001",
        "predecessors": ("CONF-LINUX-001", "TRUST-ACCESS-START-001"),
        "allowedPaths": "624baa66da6fbb917f1fe3c998427c61cfe57dd24b4a9a09cb6ec1fc5d56de99",
        "commands": "654cc341a7cce41b0a3bc6c44eee005f325fb1209c1244a14f39ab21068f14c8",
        "prefetch": ()}),
    "CTRL-CONSOLE-TRUE-001": MappingProxyType({
        "repository": "mas-harness-control-plane", "branch": "codex/ctrl-console-true-001",
        "predecessors": ("CONF-LINUX-001", "CTRL-ASK-PAGE-001"),
        "allowedPaths": "d0972edf3c6b8ac757b785742e0fe144efb901fd1b18a37e80a69e1eb2c09dea",
        "commands": "83547a3bee3e04d891f390b5d1fc0695969364ad4345842d81cf7a7ebc0c41d9",
        "prefetch": ()}),
})
# P1: the commit, or the git tree, from which each product's base is described: the first 40-digit name of its contracts.
PRODUCT_PINS = MappingProxyType({
    "KN-PATH-001": ("800709e6f909ff54bb60e3265d852b8cdc70deb3",),
    "RUN-PATH-001": ("c871b004bea1900c1cd813fcc2b5e33e3f7aa277",),
    "TRUST-PERSON-TOKEN-001": ("b3a0ef14df7b489ad3eaf715cdf964cd80c1a27c",),
    "CTRL-CONSOLE-TRUE-001": ("4279d73919061eb3fbe27ca5ef840f642954cb5f",),
})
# P2: a product's keys are its comparator's, its last predecessor's, in the same order.
KEY_ORDER_BASE = MappingProxyType({name: PRODUCT_FACTS[name]["predecessors"][-1] for name in PRODUCT_PACKETS})
# P3: each product repository's plan is the base's bytes but for its new lines, each at its place: the line's number, 1, its
# digest, and the base's text there. That is one item each, where the base has nothing. Before it, in plan 05, stands the line of the
# folder go/ in the tree of its repository's folders; for it the blank line under the next heading is taken out, so that no line
# from there to the item gets another number: architecture/language-placement.json cites some of them. This repository's plan: its meta item.
PLAN_PATHS = ("docs/repositories/07-mas-harness-knowledge-plane.md", "docs/repositories/05-mas-harness-runtime-plane.md",
              "docs/repositories/09-mas-harness-trust-plane.md", "docs/repositories/04-mas-harness-control-plane.md")
PLAN_BASE_SHA256 = MappingProxyType({
    "docs/repositories/07-mas-harness-knowledge-plane.md": "a8e4eeb11986a05bcca7f6b56cc8874df06aa5067559d831c681828feae6dabc",
    "docs/repositories/05-mas-harness-runtime-plane.md": "048f0be5ec410e74dd17e957edf1d0712be7cadc68c2c790328d72ca381c01e8",
    "docs/repositories/09-mas-harness-trust-plane.md": "2f2b28a649ae435423b123d91ca0d0416b378634f7637bf296361fd732971654",
    "docs/repositories/04-mas-harness-control-plane.md": "91b305fb987b167a5fba808b072c2db2212efe85a8788765f19b08c4cf838bc3",
})
PLAN_TEXTS = MappingProxyType({
    "docs/repositories/07-mas-harness-knowledge-plane.md": (
        (427, 1, "671a1eea613ebd54f0ff0909a6681a58a12f58b5df920bfaae5262666a5d2cb9", ""),
    ),
    "docs/repositories/05-mas-harness-runtime-plane.md": (
        (75, 1, "024872cb9055616d63f6b933636649f9c3a953adc6b42add5fdb41b35bce49df", ""),
        (87, 1, "a49cd2bde7e1e17d21c6c5b1b9b3af6eacc7d0080eff760fa21d03a8d722f4e7", "## Deployables and toolchain\n\n"),
        (168, 1, "19a2128035a0fb92d958addf7647a0b10c28666af450fae45e2762241f5ea7e0", ""),
    ),
    "docs/repositories/09-mas-harness-trust-plane.md": (
        (180, 1, "32177cb2471e5ad621afd71d846da5f439e5088b0ea9443a1ca6fd725b639768", ""),
    ),
    "docs/repositories/04-mas-harness-control-plane.md": (
        (211, 1, "d9c1e6413119c5cb29fdef57087d581574788ebc5baef299dabea1907f625c4f", ""),
    ),
})
OWN_PLAN_PATH = "docs/repositories/00-harness-engineering.md"
OWN_ITEM_PREFIX = b"199. `MET-040`: "
OWN_ITEM_SHA256 = "bf07c635d534d9c62283626eaf5899c2f62490e17d5b2a586f1b6822967877f5"
# P5: the raw ownership count: the base's 179 and the fifty-three findings of the closed list. Each is a pair of a product and an older
# packet of its repository that is published and not built. The list keys each finding by its whole text and by the sha256 of
# both packets that it names.
CHAIN_PATH = "scripts/validate_conformance_reference_measurement.py"
CLOSER_NAME = "close_working_path_2_guest_findings"
CLOSED_BEFORE = "close_working_path_guest_findings"
CLOSER_REFUSAL = "missing or changed closed working-path-2 guest dispatch"
UNTOLD = "diagnostics that give no text"
CHAIN_REFUSAL = "errors + ['missing or changed closed reference/candidate dispatch']"
PAIRS_PATH = "architecture/working-path-2-guest-pairs.json"
PAIRS_SHA256 = "db6956f357346cc6fa5720e57a996fb54fcb7189296e54cc1ad68594d3d034af"
PAIRS_MEMBERS = frozenset({"baseDiagnostics", "closes", "counts", "liveDiagnosticsWithProducts", "noPredecessorSemantics", "pairs",
                           "rule", "singles"})
# the older packet, the product, and how many entries they have, in the list's order
PAIR_ROWS = (
    ("KN-002", "KN-PATH-001", 20),
    ("KN-RET-001", "KN-PATH-001", 29),
    ("CTRL-INTEGRATE-001", "CTRL-CONSOLE-TRUE-001", 4),
)
PAIR_PACKETS = MappingProxyType({
    "KN-002": "96a61677ee41b973a9282f858c4f355d54afe4b2c5f47d6cc18aea2114226fb6",
    "KN-PATH-001": "0eb46c076e0c11a5cb19e8f7ed66680d2907950c28fa0deac5b2f77acfccbe97",
    "KN-RET-001": "d417da2b27707a0b69590019e556f35cf6d6f737c37858c9099481323415a5b1",
    "CTRL-INTEGRATE-001": "28441f4febf41c7228b516ca8f674785d28842aa6c3443f8fefebeb4a6e7de95",
    "CTRL-CONSOLE-TRUE-001": "ce9ba9ead6fa5425bdcd6b535a66a62b120a959d4273ece6adb38158916c91d3",
})
# the rule names the two packets in the order of their ids, so not always the older one first
PAIR_MESSAGE = "unordered same-repository packets %s and %s overlap at '%s' and '%s'"
PAIR_WHY, PAIR_RULING = "published and not built", "ORC-325-OVERLAP-RULED"
PAIR_RULE = (
    "remove exactly these messages, each present exactly once, only while every listed packet's YAML bytes equal the pinned "
    "sha256; any other message, or a changed byte, stays a diagnostic"
)
PAIR_SEMANTICS = "no entry states that a product supersedes or succeeds the packet it overlaps"
OWNERSHIP_BASE_COUNT, LISTED_COUNT, OWNERSHIP_COUNT = 179, 53, 232
# P9: the named exception for the products that name a predecessor which is not built; empty if no such product rides.
EXCEPTION_MARK = "Named exception to two rules"
NAMED_EXCEPTION = (
    ""
)
# P6: one added YAML per repository; each product's branch on exactly one catalog YAML.
ADDED_REPOSITORIES = MappingProxyType({
    "MET-040": "Harness-Engineering",
    "KN-PATH-001": "mas-harness-knowledge-plane",
    "RUN-PATH-001": "mas-harness-runtime-plane",
    "TRUST-PERSON-TOKEN-001": "mas-harness-trust-plane",
    "CTRL-CONSOLE-TRUE-001": "mas-harness-control-plane",
})
PRODUCT_BRANCH = MappingProxyType({name: PRODUCT_FACTS[name]["branch"] for name in PRODUCT_PACKETS})
# P7 (R13 at the head): the pins this layer's authority holds, and the comparators they name: each product's last predecessor.
COMPARATORS = MappingProxyType({
    "KN-PATH-001": MappingProxyType({
        "packet": "KN-TRANSPORT-001A", "sha256": "01dec534235e228f80a794470591190bd5650ad212db0bfbfc62bbc478357719"}),
    "RUN-PATH-001": MappingProxyType({
        "packet": "RUN-UI-ADOPT-PINS-001A", "sha256": "b6045adb0c918e922ec549efb7239ad06a2da15e18a6b014411319801e139243"}),
    "TRUST-PERSON-TOKEN-001": MappingProxyType({
        "packet": "TRUST-ACCESS-START-001", "sha256": "88b9397a32b912aef3b14bbf0b209935986c88de6c7b83e8257c8ba121250534"}),
    "CTRL-CONSOLE-TRUE-001": MappingProxyType({
        "packet": "CTRL-ASK-PAGE-001", "sha256": "ac832732ff89359a46677944a10979318e3aeb90924c964565ddb4809fd98c61"}),
})
# P8: the frozen product-packet rule still lists R6; the chain-inheritance records sit at their pins (none
# changes at this step).
V2_RULE_PATH = "architecture/chain-product-packets/rule.json"
V3_RECORDS = ("architecture/chain-inheritance/base-tie.json", "architecture/chain-inheritance/decisions.md",
              "architecture/chain-inheritance/rule.json")


def reviewed_bytes(path: str) -> bytes:
    """This packet's reviewed bytes of path; a bridged successor projects newer bytes back first."""
    return regular_bytes(path)


def _era_bytes(path: Any, raw: Any) -> bytes:
    """An era file's bytes, checked against its era digest; a path outside the era is refused."""
    expected = ERA_SHA256.get(path) if type(path) is str else None
    require(expected is not None, "MET-040 reviewed bytes are bound: " + str(path))
    require(type(raw) is bytes and digest(raw) == expected, "unreviewed MET-040 source: " + path)
    return raw


def _verified(path: str) -> bytes:
    """reviewed_bytes, checked against its era digest on every read; a path outside the era is refused before it is
    read."""
    require(type(path) is str and path in ERA_SHA256, "MET-040 reviewed bytes are bound: " + str(path))
    return _era_bytes(path, reviewed_bytes(path))


def _bound_read(path: str, expected: Any) -> bytes:
    """reviewed_bytes of a file named by an era-verified record, checked against the digest that record gives it."""
    require(type(path) is str and _sha(expected), "MET-040 bound read: " + str(path))
    _path(path)
    raw = reviewed_bytes(path)
    require(type(raw) is bytes and digest(raw) == expected, "MET-040 bound file drift: " + path)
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
           "the registry differs from the base by exactly the MET-040 packet rider, pinning the generic packet "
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
           "MET-040 V1 the packet files are exactly these")
    for path in PACKET_FILES:
        _bound(lambda: type(files[path]) is bytes and digest(files[path]) == ERA_SHA256[path],
               "MET-040 V1 a packet file's bytes equal its pinned digest: " + path)


def validate_packet_files() -> None:
    check_packet_files({path: _verified(path) for path in PACKET_FILES})


def _with_base_texts(raw: bytes, texts: Any) -> bytes:
    """raw with the base's text back at each named place, once the lines there have their pinned digest. Lines are split at
    the newline byte alone, so a carriage return belongs to its line."""
    rows = raw.split(b"\n")
    for first, count, expected, base in reversed(texts):
        require(digest(b"\n".join(rows[first - 1:first - 1 + count]) + b"\n") == expected, "MET-040 a named text drifted")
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
    """P3: a product repository's plan is the base's bytes but for its one new item and, in plan 05, the line of a new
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
    _bound(holds, "this repository's plan holds the MET-040 item once, naming every product")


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
    """P5: the closed list is one entry for each of PAIR_ROWS' findings, in their order: a message made of its two ids, in their own
    order, and of its own two paths, no two alike; the older packet and the product, in this order, with their pinned
    sha256 and no more, and the ruled reason, a closed mapping of three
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
                        and entry["message"] == PAIR_MESSAGE % (*sorted(names), *entry["overlap"])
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
    """P5: validate_packet_ownership's diagnostics are 232: those of the closed list, each once, and 179 others, the base's
    count, none of which names a product by its whole id."""
    def holds() -> bool:
        messages = listed_messages()
        others = [item for item in diagnostics if item not in messages]
        return (type(diagnostics) is list and all(type(item) is str for item in diagnostics)
                and len(diagnostics) == OWNERSHIP_COUNT and len(others) == OWNERSHIP_BASE_COUNT
                and len(messages) == LISTED_COUNT and all(diagnostics.count(item) == 1 for item in messages)
                and not any(_named(name, item) for item in others for name in PRODUCT_PACKETS))
    _bound(holds, "the products add exactly the listed ownership diagnostics: 232, none other naming one")


def check_dispatch(closed: Any) -> None:
    """P5: the dispatch chain closes the live catalog, every product in it, to no diagnostic."""
    _bound(lambda: closed == [], "the dispatch chain closes every ownership diagnostic")


def check_closer_position(raw: Any) -> None:
    """P5: validate_dispatch_ownership has two returns and no third: the first calls this layer's closer, outermost, around slot
    324's; the other, for a refusal, gives the raw findings and one more line. The chain file calls the closer nowhere else."""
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
    _bound(holds, "close_working_path_2_guest_findings is the outermost closer of validate_dispatch_ownership")


def _told(errors: Any) -> list[Any]:
    """Every member of a list or a tuple; for any other value one line: its text, or UNTOLD when the text itself fails."""
    if type(errors) in (list, tuple):
        return [*errors]
    try:
        return [str(errors)]
    except Exception:
        return [UNTOLD]


def close_working_path_2_guest_findings(packets: Any, errors: Any) -> list[str]:
    """CONTRACT_325 section 4b: remove exactly the messages of the era-bound closed list, only if each stands there exactly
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
        require(all(errors.count(item) == 1 for item in messages), "exact single working-path-2 guest findings")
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
    pair from the authority's baselinePackets size, then countPairs; the products from the authority's productPackets (K = 4); the new tests from newFiles."""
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
           "MET-040 V6 the hunk-class record is closed and names this layer's authority")
    _bound(lambda: record["hunkClassVocabulary"] == list(HUNK_VOCABULARY)
           and record["hunkClassRuleSha256"] == HUNK_RULE_SHA256 == rule_sha,
           "MET-040 V6 the hunk-class record's vocabulary and rule digest are v2.6's")
    _bound(lambda: type(record["hunkClassContext"]) is dict and set(record["hunkClassContext"]) == set(HUNK_CONTEXT)
           and all(type(step) is int for step in record["hunkClassContext"]["steps"])
           and record["hunkClassContext"] == {name: list(value) if type(value) is tuple else value
                                              for name, value in HUNK_CONTEXT.items()},
           "MET-040 V6 the hunk-class record's context is this step's names")
    classes = record.get("classes") if type(record) is dict else None
    _bound(lambda: type(changed) is dict and type(classes) is dict and set(classes) == set(changed)
           and all(type(classes[p]) is list and all(type(c) is str for c in classes[p])
                   and len(classes[p]) == len(changed[p].get("reverseHunks", [])) for p in changed),
           "MET-040 V6 the hunk-class record lists one class per hunk for exactly the changed files")
    for path, entry in changed.items():
        seen = set()
        for position, (cls, hunk) in enumerate(zip(classes[path], entry.get("reverseHunks", []))):
            _bound(lambda: cls in HUNK_VOCABULARY and cls == classify(
                path, afters[path], hunk["at"], _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"]), context,
                seen=seen),
                   "MET-040 V6 a recorded class re-checks by position: %s hunk %d" % (path, position))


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
    """E2: the files of slots 322's, 323's and 324's members (each head's PACKET_FILES at its merge or the base),
    less the files this step changes, the runner's published test, the older page on Linux readiness and the identity records of the earlier outside
    test files equal their base bytes, and this step's authority names none of them."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(BASE_SHA256)
           and all(type(files[path]) is bytes and digest(files[path]) == BASE_SHA256[path] for path in BASE_SHA256),
           "MET-040 E2 the base files equal their base bytes")
    _bound(lambda: type(changed) is dict and type(new) is dict and not set(BASE_SHA256) & (set(changed) | set(new)),
           "MET-040 E2 this step changes no base file")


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
           "MET-040 E3 class-other hunks fall only on the named files")
    for path, spans in ERRATA_LINES.items():
        _bound(lambda: "other" in classes[path] and type(befores[path]) is bytes,
               "MET-040 E3 the named file carries its authored hunk: " + path)
        _bound(lambda: type(changed[path]["reverseHunks"]) is list and all(
            type(hunk["at"]) is int and _base64(hunk["removeBase64"]) != _base64(hunk["insertBase64"])
            for hunk in changed[path]["reverseHunks"]),
               "MET-040 E3 the named file's reverse hunks are well formed: " + path)
        before, shift, found = befores[path], 0, []
        for position, (cls, hunk) in enumerate(zip(classes[path], changed[path]["reverseHunks"])):
            removed, inserted = _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"])
            at = hunk["at"] + shift
            shift += len(inserted) - len(removed)
            if cls == "other":
                start = before[:at].count(b"\n") + 1
                span = (start, start + inserted[:-1].count(b"\n") - (not inserted))
                _bound(lambda: before[at:at + len(inserted)] == inserted and span in spans,
                       "MET-040 E3 an authored hunk lies at its named lines: %s hunk %d" % (path, position))
                found.append(span)
        _bound(lambda: sorted(found) == sorted(spans), "MET-040 E3 every named span has its authored hunk: " + path)


def validate_errata() -> None:
    """E3 over the hunk-class record (bound by its newFiles digest) and each named file's before bytes, projected back
    through this layer's own hunks from its afterSha256-bound bytes."""
    record = authority()
    side = _parsed(_bound_read(HUNK_RECORD_PATH, record["newFiles"].get(HUNK_RECORD_PATH)))
    befores = {path: _undo_this_layer(path, _bound_read(path, record["changedFiles"][path]["afterSha256"]))
               for path in ERRATA_LINES if path in record["changedFiles"]}
    check_errata(side.get("classes") if type(side) is dict else None, record["changedFiles"], befores)


def validate_met_040(packets: dict[str, Any]) -> None:
    """Every era file first; then V1 (the packet's files), P1 and P2 (the
    products and their key order), P3 (this packet's paths and the plans), P9 (no named exception), P4 (the registry), P5 (the
    closer's place and its closed list), P6 (one added YAML per repository; one YAML per product branch), P7 (the productComparators
    pins and the inheritance predicate), P8 (R6 and the chain-inheritance records), E2 (the base files), E3 (the authored edits) and
    V6 (the hunk-class record); last, this layer's canonical hunks. P5's counts are pure: the head test feeds them their live
    results. The commands are checked in validate()."""
    for path in ERA_SHA256:
        _verified(path)
    validate_packet_files()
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
    validator_raw = regular_bytes(VALIDATOR_PATH)
    literal = b'AUTHORITY_SHA256 = "' + AUTHORITY_SHA256.encode("ascii") + b'"'
    placeholder = b'AUTHORITY_SHA256 = "TO_BE_PINNED_AFTER_SOURCE_FREEZE"'
    require(validator_raw.count(literal) == 1
            and digest(validator_raw.replace(literal, placeholder))
            == record["validatorNormalizedSha256"], "working path 2 validator drift")
    paths = sorted((ROOT / "task-packets").glob("*.yaml"))
    old = set(record["baselinePackets"])
    require(len(paths) == 383 and {path.stem for path in paths} == old | {NEW_PACKET} | set(PRODUCT_PACKETS),
            "closed 383-packet catalog")
    packets = {}
    for path in paths:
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
            "closed source-only working-path-2 packet")
    check_commands(commands, previous["offlineAcceptanceCommands"])
    require(len(packet["allowedPaths"]) == len(set(packet["allowedPaths"]))
            and set(packet["allowedPaths"]) == set(record["changedFiles"])
            | set(record["newFiles"]) | {AUTHORITY_PATH, VALIDATOR_PATH,
                                         "task-packets/" + NEW_PACKET + ".yaml"}
            | {"task-packets/" + name + ".yaml" for name in PRODUCT_PACKETS},
            "unreviewed or omitted working-path-2 packet path")
    for path, rule in record["changedFiles"].items():
        current = regular_bytes(path)
        require(digest(current) == rule["afterSha256"]
                and digest(historical_bytes(path, current)) == rule["beforeSha256"],
                "unreviewed current source: " + path)
    for path, expected in record["newFiles"].items():
        require(digest(regular_bytes(path)) == expected, "new source drift: " + path)
    validate_met_040(packets)


if __name__ == "__main__":
    validate()
    print("Working path 2 valid: 383 current specifications at slot 325; exact 378-packet predecessor; contract reviewed.")
