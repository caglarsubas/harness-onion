#!/usr/bin/env python3
"""Validate MET-027 (LINUX-PROBE-KIT-001 step 8, LPK-2a, the linux probe kit data: the kit's data folder and its checker, K = 0): V1 this packet's files by digest; E1 the linux probe kit data (the thirty-six new files are the reviewed ones, the kit folder's files are its manifest's list, the index docs' base and reviewed bytes, the interface contract and docs/linux-probe-kit/README.md unchanged); E2 the base files unchanged; E3 the authored edits at their named lines; V4 the registry rider; V6 the hunk-class record under v2.5."""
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
    import validate_met_028 as successor
except ImportError:
    from scripts.safe_yaml import safe_load
    from scripts import validate_met_028 as successor


ROOT = Path(__file__).resolve().parents[1]
AUTHORITY_PATH = "architecture/linux-probe-kit-data-authority.json"
AUTHORITY_SHA256 = "5ef90d8980dac69bd8ad48e0733bb6372c1a12682b2a178cd7bbda541f3f5bdf"
VALIDATOR_PATH = "scripts/validate_met_027.py"
BASE_COMMIT = "c12d0134b8c1a7712d2d9c6fdec016be1ede4a09"
NEW_PACKET = "MET-027"
PREVIOUS_PACKET = "MET-026"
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
            require(key not in result, "duplicate linux-probe-kit-data authority member")
            result[key] = value
        return result

    def no_constant(_value: str) -> Any:
        raise ValueError("nonfinite linux-probe-kit-data authority number")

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
        require(digest(raw) == AUTHORITY_SHA256, "linux probe kit data history authority digest")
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
    }, "closed linux probe kit data history authority")
    require(value["schemaVersion"] == "harness.planeon.ai/linux-probe-kit-data-authority/v1"
            and value["authorityPacket"] == NEW_PACKET
            and value["acceptedBase"] == BASE_COMMIT
            and type(value["baselinePackets"]) is dict
            and len(value["baselinePackets"]) == 337
            and NEW_PACKET not in value["baselinePackets"]
            and type(value["changedFiles"]) is dict
            and type(value["newFiles"]) is dict
            and _sha(value["packetSha256"])
            and _sha(value["validatorNormalizedSha256"]),
            "accepted 337-packet base")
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
    # An exact 337-era byte string is already older than the successor layer.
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


# MET-027 (rulings: CONTRACT_309 section 2) adds, in a K = 0 step (LINUX-PROBE-KIT-001 step 8, LPK-2a), the Linux
# probe kit's data folder linux-probe-kit/ (the ten per-case proxy rules, the ten hash-pinned helpers and their
# manifest, the cluster data, the fixture and target specs, the typed slot catalogue, the kit manifest and its
# README) and its checker and test: thirty-six new files. The interface contract and docs/linux-probe-kit/README.md keep
# their bytes: every era reader receives the base bytes through historical_bytes.
# Repository bytes are read only through reviewed_bytes; an era file is refused unless bound by digest on every
# read, a changed file by the authority's afterSha256, a new file by its newFiles digest, a kept file by its
# base digest. Each refusal is a pure check over the values read. Checked here: V1 the packet's thirty-six new files
# by digest; E1 the linux probe kit data (the files are the reviewed new files, the kit folder's files are
# exactly the files its kit manifest lists at the manifest's digests and sizes, the index docs' before bytes are
# the base's and their after bytes the reviewed ones, the kept files are their base bytes); E2 the base files
# unchanged; E3 class-other hunks only at the named spans, read under v2.5; V4 the registry rider; V6 the
# hunk-class record under v2.5. Last, this layer's own inverse hunks are the canonical ones.
PACKET_FILES = (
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
    'tests/test_linux_probe_kit_data.py',
)
BASE_FILES = (
    'architecture/access-model/lists.json',
    'architecture/access-model/record.json',
    'architecture/access-model/schema.json',
    'architecture/access-model/vectors.json',
    'architecture/disclosure-data/record.json',
    'architecture/disclosure-data/schema.json',
    'architecture/disclosure-data/vectors.json',
    'architecture/model-weights-v2/README.md',
    'architecture/model-weights-v2/record.json',
    'scripts/access_model.py',
    'scripts/disclosure_data.py',
    'scripts/validate_access_model.py',
    'scripts/validate_disclosure_data.py',
)
REGISTRY_BASE_SHA256 = "826e92d26130c9a1429e490254c8e21e00d4c1c4abc8a25be23207f3bb0f85c5"
BASE_SHA256 = MappingProxyType({
    "architecture/access-model/lists.json": "9179f708af74959fb9bcda52e51103c0ff69ab58921ca722d5e83a8ffdafc3e7",
    "architecture/access-model/record.json": "b52e0a60139c3224fca8af80c83512efae583390d023d998f22746c087e34f77",
    "architecture/access-model/schema.json": "220b9c500f84b33b657122d3dae1622ebec2ee1dc8537212bd495d0fac8f3943",
    "architecture/access-model/vectors.json": "616cbf64a0a2e1b2d71f88455dcdc7bbea386b643b0a833a521562bd9f27d60c",
    "architecture/disclosure-data/record.json": "1e396a2241ecee7a6bffbd03f6092d2474cd4da7debeb1f651ae02eeeb879644",
    "architecture/disclosure-data/schema.json": "520ea5ea2d28da13c42b04ca62bd660d7fa46b9a840b18afb5010e1a8018e63b",
    "architecture/disclosure-data/vectors.json": "df1c717956ea399b159fef6ba70373cf9a487ba32757b527a1690213b4cd3435",
    "architecture/model-weights-v2/README.md": "d683c15dfb887eb543a875c133f84b97df07c70b1332b8f25f761b2df96b075a",
    "architecture/model-weights-v2/record.json": "8a9b0b4da568a7a6cf59f6603aac3e55d48d0edaabbcd50026b4fda3e9fc3605",
    "scripts/access_model.py": "781d0c29ad7e2c932ca4f087e48fa40d41c921d4ea9b7efb4ac61db3fed9527a",
    "scripts/disclosure_data.py": "48fe2cc4cb1586381aaef3a06fffe3735ccfa55978a7efb61d73fd8489821b3a",
    "scripts/validate_access_model.py": "8b26de92e7cfd3546a961d6acd203fd13d2d2909a412f1f2dea75407563ad7eb",
    "scripts/validate_disclosure_data.py": "f7ec5d44a95113cfb80a925e311ebf230eb232cf55481712b45dc2bf02ef7be3",
})
ERA_SHA256 = MappingProxyType({
    "architecture/access-model/lists.json": "9179f708af74959fb9bcda52e51103c0ff69ab58921ca722d5e83a8ffdafc3e7",
    "architecture/access-model/record.json": "b52e0a60139c3224fca8af80c83512efae583390d023d998f22746c087e34f77",
    "architecture/access-model/schema.json": "220b9c500f84b33b657122d3dae1622ebec2ee1dc8537212bd495d0fac8f3943",
    "architecture/access-model/vectors.json": "616cbf64a0a2e1b2d71f88455dcdc7bbea386b643b0a833a521562bd9f27d60c",
    "architecture/disclosure-data/record.json": "1e396a2241ecee7a6bffbd03f6092d2474cd4da7debeb1f651ae02eeeb879644",
    "architecture/disclosure-data/schema.json": "520ea5ea2d28da13c42b04ca62bd660d7fa46b9a840b18afb5010e1a8018e63b",
    "architecture/disclosure-data/vectors.json": "df1c717956ea399b159fef6ba70373cf9a487ba32757b527a1690213b4cd3435",
    "architecture/model-weights-v2/README.md": "d683c15dfb887eb543a875c133f84b97df07c70b1332b8f25f761b2df96b075a",
    "architecture/model-weights-v2/record.json": "8a9b0b4da568a7a6cf59f6603aac3e55d48d0edaabbcd50026b4fda3e9fc3605",
    "architecture/review-briefs/REVIEW_BRIEF_PACKET.md": "6dcff68d7e6b01823f1740063e94910edcc159a71a6ee803f1b66c62fd06e274",
    "architecture/review-record/briefs.json": "92a3b34268250a36ae858e0b24915aaaeda786ba93ab253e4d2f9a8e4673a77d",
    "ci/chain_checkpoint.py": "8c8789073698f4e7441b6fda6e7fae8675ad9e8cdd3b30c1a4471809fdc874a0",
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
    "scripts/access_model.py": "781d0c29ad7e2c932ca4f087e48fa40d41c921d4ea9b7efb4ac61db3fed9527a",
    "scripts/disclosure_data.py": "48fe2cc4cb1586381aaef3a06fffe3735ccfa55978a7efb61d73fd8489821b3a",
    "scripts/validate_access_model.py": "8b26de92e7cfd3546a961d6acd203fd13d2d2909a412f1f2dea75407563ad7eb",
    "scripts/validate_disclosure_data.py": "f7ec5d44a95113cfb80a925e311ebf230eb232cf55481712b45dc2bf02ef7be3",
    "scripts/validate_linux_probe_kit_data.py": "87d3948042b21d1d94c6c6ffca9805c0492554413c6e367113c15826d26aa343",
    "tests/test_linux_probe_kit_data.py": "74c974575a63b7183a8f4002e095bec279ce1cafd17efb0e7fd4fe4c07278bd6",
})
ERRATA_LINES = MappingProxyType({
    "docs/repositories/00-harness-engineering.md": ((1451, 1451),),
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
    require(expected is not None, "MET-027 reviewed bytes are bound: " + str(path))
    require(type(raw) is bytes and digest(raw) == expected, "unreviewed MET-027 source: " + path)
    return raw


def _verified(path: str) -> bytes:
    """reviewed_bytes, checked against its era digest on every read; a path outside the era is refused before it is
    read."""
    require(type(path) is str and path in ERA_SHA256, "MET-027 reviewed bytes are bound: " + str(path))
    return _era_bytes(path, reviewed_bytes(path))


def _bound_read(path: str, expected: Any) -> bytes:
    """reviewed_bytes of a file named by an era-verified record, checked against the digest that record gives it."""
    require(type(path) is str and _sha(expected), "MET-027 bound read: " + str(path))
    _path(path)
    raw = reviewed_bytes(path)
    require(type(raw) is bytes and digest(raw) == expected, "MET-027 bound file drift: " + path)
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
           "the registry differs from the base by exactly the MET-027 packet rider, pinning the generic packet "
           "brief")


def validate_registry() -> None:
    """V4 over briefs.json and the generic packet brief."""
    check_registry(_verified(REGISTRY_PATH), {PACKET_BRIEF: _verified(PACKET_BRIEF)})


def check_packet_files(files: Any) -> None:
    """V1: the packet's files are exactly these, and each one's bytes equal the sha256 pinned for it."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(PACKET_FILES) and len(files) == len(PACKET_FILES),
           "MET-027 V1 the packet files are exactly the thirty-six")
    for path in PACKET_FILES:
        _bound(lambda: type(files[path]) is bytes and digest(files[path]) == ERA_SHA256[path],
               "MET-027 V1 a packet file's bytes equal its pinned digest: " + path)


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
           "MET-027 V6 the hunk-class record is closed and names this layer's authority")
    _bound(lambda: record["hunkClassVocabulary"] == list(HUNK_VOCABULARY)
           and record["hunkClassRuleSha256"] == HUNK_RULE_SHA256 == rule_sha,
           "MET-027 V6 the hunk-class record's vocabulary and rule digest are v2.5's")
    _bound(lambda: type(record["hunkClassContext"]) is dict and set(record["hunkClassContext"]) == set(HUNK_CONTEXT)
           and record["hunkClassContext"] == {"newPacket": NEW_PACKET, "prevValidator": HUNK_CONTEXT["prevValidator"],
                                              "prevTest": HUNK_CONTEXT["prevTest"], "steps": [1, 1], "countPairs": []},
           "MET-027 V6 the hunk-class record's context is this step's names")
    classes = record.get("classes") if type(record) is dict else None
    _bound(lambda: type(changed) is dict and type(classes) is dict and set(classes) == set(changed)
           and all(type(classes[p]) is list and all(type(c) is str for c in classes[p])
                   and len(classes[p]) == len(changed[p].get("reverseHunks", [])) for p in changed),
           "MET-027 V6 the hunk-class record lists one class per hunk for exactly the changed files")
    for path, entry in changed.items():
        seen = set()
        for position, (cls, hunk) in enumerate(zip(classes[path], entry.get("reverseHunks", []))):
            _bound(lambda: cls in HUNK_VOCABULARY and cls == classify(
                path, afters[path], hunk["at"], _base64(hunk["removeBase64"]), _base64(hunk["insertBase64"]), context,
                seen=seen),
                   "MET-027 V6 a recorded class re-checks by position: %s hunk %d" % (path, position))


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
           "MET-027 E3 class-other hunks fall only on the named files")
    for path, spans in ERRATA_LINES.items():
        _bound(lambda: "other" in classes[path] and type(befores[path]) is bytes,
               "MET-027 E3 the named file carries its authored hunk: " + path)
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
                       "MET-027 E3 an authored hunk lies at its named lines: %s hunk %d" % (path, position))


def validate_errata() -> None:
    """E3 over the hunk-class record (bound by its newFiles digest) and each named file's before bytes, projected back
    through this layer's own hunks from its afterSha256-bound bytes."""
    record = authority()
    side = _parsed(_bound_read(HUNK_RECORD_PATH, record["newFiles"].get(HUNK_RECORD_PATH)))
    befores = {path: _undo_this_layer(path, _bound_read(path, record["changedFiles"][path]["afterSha256"]))
               for path in ERRATA_LINES if path in record["changedFiles"]}
    check_errata(side.get("classes") if type(side) is dict else None, record["changedFiles"], befores)


KIT_ROOT = "linux-probe-kit/"     # r3 3: the kit's data folder
KIT_MANIFEST = "linux-probe-kit/kit-manifest.json"     # r3 3h: lists the folder's other files
INDEX_BEFORE_SHA256 = MappingProxyType({     # the index docs at the base
    "docs/MASTER_DEVELOPMENT_PLAN.md": "28b9194bcb22dba2fe880757c97d64d7c2c1ba07c448be2838f2500056a94832",
    "docs/repositories/00-harness-engineering.md": "6bb355d784988e5ff8613c4178d1e697bc6364be467a412825d73a71eba0a96f",
    "task-packets/README.md": "ae8fe0a026f4c6f4aa18a0b662602c44df45b13b8edcd8aa794ca08acf85c6cc",
})
INDEX_AFTER_SHA256 = MappingProxyType({     # the index docs' reviewed bytes (section 5's rows)
    "docs/MASTER_DEVELOPMENT_PLAN.md": "46b55b22687e961dad3389f7f1994f36ef36190740cae1acf987e45e1c0a5951",
    "docs/repositories/00-harness-engineering.md": "aa7dded7ac19776b2f9503bfe155d454bdf61ee3cd8999543522ff345a2d5a94",
    "task-packets/README.md": "479c7bafed743e0b6e7faad0d6a917b3805df871385c479b8d7944f968a96b82",
})
KEPT_SHA256 = MappingProxyType({     # r3 3i: the interface contract and the kit doc at the base
    "architecture/linux-probe-interface/v1/probe-interface.json": "8c630b41bed90cd10781edc66ba122d2c4caf06fbf5adfaa2be996e3d90233be",
    "docs/linux-probe-kit/README.md": "66d28efbb0b180fc1013fc669ad00fca1fd12a108f0cdfc8150cdf22a50e9241",
})
SLOT = 309
HUNK_RECORD_PATH = "architecture/chain-checkpoint/hunk-classes/309.json"
READER_NAME = "_met_027_chain_checkpoint"
HUNK_CONTEXT = MappingProxyType({"newPacket": NEW_PACKET, "prevValidator": "scripts/validate_met_026.py",
                                 "prevTest": "tests/test_met_026.py", "steps": (1, 1), "countPairs": ()})


def check_linux_probe_kit_data(members: Any, before: Any, after: Any, kept: Any) -> None:
    """E1 (LINUX-PROBE-KIT-001 step 8, LPK-2a; CONTRACT_309 r3 sections 3 and 4): the kit folder's files are
    exactly the files its kit manifest lists (the manifest aside), each at the manifest's digest and size; the
    thirty-six files are the reviewed new files; the index docs' before bytes are the base's and their after bytes
    the reviewed ones; the interface contract and docs/linux-probe-kit/README.md are their base bytes."""
    _bound(lambda: type(members) is dict and sorted(members) == sorted(PACKET_FILES)
           and all(type(members[path]) is bytes for path in PACKET_FILES),
           "MET-027 E1 the thirty-six new files")
    manifest = _parsed(members[KIT_MANIFEST])
    folder = sorted(path for path in PACKET_FILES if path.startswith(KIT_ROOT) and path != KIT_MANIFEST)
    _bound(lambda: type(manifest) is dict and type(manifest.get("files")) is list
           and all(type(entry) is dict and type(entry.get("path")) is str for entry in manifest["files"])
           and sorted(KIT_ROOT + entry["path"] for entry in manifest["files"]) == folder
           and all(entry.get("sha256") == digest(members[KIT_ROOT + entry["path"]])
                   and entry.get("bytes") == len(members[KIT_ROOT + entry["path"]]) for entry in manifest["files"]),
           "MET-027 E1 the kit folder's files are its manifest's list, at its digests and sizes")
    _bound(lambda: all(digest(members[path]) == ERA_SHA256[path] for path in PACKET_FILES),
           "MET-027 E1 the new files' bytes are the reviewed ones")
    _bound(lambda: type(before) is dict and type(after) is dict and sorted(before) == sorted(after)
           == sorted(INDEX_BEFORE_SHA256) and all(type(before[path]) is bytes and type(after[path]) is bytes
                                                  for path in INDEX_BEFORE_SHA256),
           "MET-027 E1 the three index docs")
    _bound(lambda: all(digest(before[path]) == INDEX_BEFORE_SHA256[path] for path in INDEX_BEFORE_SHA256),
           "MET-027 E1 the index docs' before bytes are the base's")
    _bound(lambda: all(digest(after[path]) == INDEX_AFTER_SHA256[path] for path in INDEX_AFTER_SHA256),
           "MET-027 E1 the index docs' after bytes are the reviewed ones")
    _bound(lambda: type(kept) is dict and sorted(kept) == sorted(KEPT_SHA256)
           and all(type(kept[path]) is bytes and digest(kept[path]) == KEPT_SHA256[path] for path in KEPT_SHA256),
           "MET-027 E1 the interface contract and docs/linux-probe-kit/README.md are unchanged")


def validate_linux_probe_kit_data() -> None:
    """E1 over the thirty-six files bound by their newFiles digests, the index docs' afterSha256-bound bytes and their
    base bytes projected back through this layer's hunks, and the two kept files bound by their base digests."""
    record = authority()
    members = {path: _bound_read(path, record["newFiles"].get(path)) for path in PACKET_FILES}
    after = {path: _bound_read(path, record["changedFiles"][path]["afterSha256"]) for path in INDEX_BEFORE_SHA256}
    kept = {path: _bound_read(path, expected) for path, expected in KEPT_SHA256.items()}
    check_linux_probe_kit_data(members, {path: _undo_this_layer(path, raw) for path, raw in after.items()}, after,
                               kept)


def _era_read(path: Any) -> bytes:
    """The checker's injected reader: an era file's verified bytes; any other path is refused (a ValueError), so a
    packet reference outside the era does not resolve."""
    return _verified(path)


def check_base_files(files: Any, changed: Any, new: Any) -> None:
    """E2: the files of slots 306's, 307's and 308's members (each head's PACKET_FILES at its merge or the base),
    less the files this step changes, equal their base bytes, and this step's authority names none of them."""
    _bound(lambda: type(files) is dict and sorted(files) == sorted(BASE_SHA256)
           and all(type(files[path]) is bytes and digest(files[path]) == BASE_SHA256[path] for path in BASE_SHA256),
           "MET-027 E2 the base files equal their base bytes")
    _bound(lambda: type(changed) is dict and type(new) is dict and not set(BASE_SHA256) & (set(changed) | set(new)),
           "MET-027 E2 this step changes no base file")


def validate_base_files() -> None:
    record = authority()
    check_base_files({path: _verified(path) for path in BASE_FILES}, record["changedFiles"], record["newFiles"])


def validate_met_027(packets: dict[str, Any]) -> None:
    """Every era file first; then V1 (the packet's files), E1 (the linux probe kit data: the thirty-six new files,
    the kit folder against its manifest, the index docs' base and reviewed bytes and the kept files), E2 (the base
    files), E3 (the authored edits), V4 (the registry) and V6 (the hunk-class record); last, this layer's
    canonical hunks."""
    for path in ERA_SHA256:
        _verified(path)
    validate_packet_files()
    validate_linux_probe_kit_data()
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
            == record["validatorNormalizedSha256"], "linux probe kit data validator drift")
    paths = sorted((ROOT / "task-packets").glob("*.yaml"))
    old = set(record["baselinePackets"])
    require(len(paths) == 383
            and {path.stem for path in paths} == old | {NEW_PACKET, successor.NEW_PACKET, *successor.PRODUCT_PACKETS, successor.successor.NEW_PACKET, *successor.successor.PRODUCT_PACKETS, successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS},
            "closed 383-packet catalog retaining the 338-packet checkpoint")
    packets = {}
    for path in paths:
        if path.stem in (successor.NEW_PACKET, successor.successor.NEW_PACKET, *successor.successor.PRODUCT_PACKETS, successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS, successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.NEW_PACKET, *successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.successor.PRODUCT_PACKETS):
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
            and "liveCampaignExecution" not in packet
            and len(commands) == 64
            and commands == previous["offlineAcceptanceCommands"]
            and not any(VALIDATOR_PATH in argv for argv in commands),
            "closed source-only linux-probe-kit-data packet and inherited commands")
    require(len(packet["allowedPaths"]) == len(set(packet["allowedPaths"]))
            and set(packet["allowedPaths"]) == set(record["changedFiles"])
            | set(record["newFiles"]) | {AUTHORITY_PATH, VALIDATOR_PATH,
                                         "task-packets/" + NEW_PACKET + ".yaml"},
            "unreviewed or omitted linux-probe-kit-data packet path")
    for path, rule in record["changedFiles"].items():
        current = successor.historical_bytes(path, regular_bytes(path))
        require(digest(current) == rule["afterSha256"]
                and digest(historical_bytes(path, current)) == rule["beforeSha256"],
                "unreviewed current source: " + path)
    for path, expected in record["newFiles"].items():
        require(digest(successor.historical_bytes(path, regular_bytes(path))) == expected,
                "new source drift: " + path)
    validate_met_027(packets)


if __name__ == "__main__":
    validate()
    print("Linux probe kit data valid: 383 current specifications at slot 309; 338-packet checkpoint and exact 337-packet predecessor; contract reviewed.")
