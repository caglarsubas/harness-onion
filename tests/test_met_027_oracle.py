"""D5a non-author tests for slot 309: MET-027 (LPK-2a), LINUX-PROBE-KIT-001 step 8, a K = 0 step.

Owner decision D5a: these tests are written outside the candidate, by a non-author. Every expected value
comes only from CN's texts: CONTRACT_309 r3 with its errata 1, 2, 3, 5 and 7, SCOPE-309 r0, the MET-027
packet YAML (masked copy), and the facts the operator stated about the head. Each expected value cites its
source on its assert's line or the line directly above it. The repository files read at run time (the
kit's files, the kit checker and its test, the index docs, the authority, the hunk-class record, the
registry, the two kept files and the packet YAMLs) and the head's own constants are fixtures, never
expectations.

C18: every repository file is read only through the head's era readers (head._verified,
head.reviewed_bytes, head._bound_read). The one listing is current_catalog_names(), names only. The head
scripts/validate_met_027.py is the one repository module loaded, by file path. The kit's Python helpers,
the kit checker and its test reach this file as bytes only: decoded as text and checked as text (the
standard tokenizer splits code from strings and comments); never imported, compiled or run.

Parts, in order: 1 CONTRACT_309 section 3a; 2 sections 3b and 3b-1; 3 section 3's opening, 3d, 3e, 3f,
3g and 3h; 4 sections 3c and 3i; 5 sections 1 and 4 (the head and its authority).
"""

import copy
import functools
import hashlib
import importlib.util
import io
import itertools
import json
import re
import sys
import tokenize
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _load_head():
    spec = importlib.util.spec_from_file_location(
        "met_027_head_for_d5a_tests", ROOT / "scripts" / "validate_met_027.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


head = _load_head()


def current_catalog_names():
    """The current catalog's names: sorted stems of the packet YAML names (C18; names only)."""
    return sorted(path.stem for path in (head.ROOT / "task-packets").glob("*.yaml"))


# ---------------------------------------------------------------------------------------------------------
# Expected values, each with its source.
# ---------------------------------------------------------------------------------------------------------

NEW_PACKET_ID = "MET-027"  # MET-027 YAML (id)
BASE_COMMIT = "c12d0134b8c1a7712d2d9c6fdec016be1ede4a09"  # CONTRACT_309 section 0 (the base); MET-027 YAML
BASE_PACKET_COUNT = 337  # CONTRACT_309 section 1 (the 337 YAMLs at the base)
PACKET_FILE_COUNT = 36  # MET-027 YAML ("thirty-six new files")
SLOT_COUNT = 63  # CONTRACT_309 erratum-7 M5; MET-027 YAML ("63 slots", operator-stated)

KIT = "linux-probe-kit/"  # CONTRACT_309 section 3
CHECKER = "scripts/validate_linux_probe_kit_data.py"  # CONTRACT_309 section 3c
CHECKER_TEST = "tests/test_linux_probe_kit_data.py"  # CONTRACT_309 section 3c
HEAD_TEST = "tests/test_met_027.py"  # CONTRACT_309 section 4
HUNK_RECORD = "architecture/chain-checkpoint/hunk-classes/309.json"  # CONTRACT_309 section 4
KIT_MANIFEST = KIT + "kit-manifest.json"  # CONTRACT_309 section 3h; operator-stated
HELPER_MANIFEST = KIT + "helpers/manifest.json"  # CONTRACT_309 section 3b
FRAME = KIT + "helpers/probe_frame.py"  # CONTRACT_309 section 3b
SLOTS = KIT + "slots.json"  # CONTRACT_309 section 3g
README = KIT + "README.md"  # CONTRACT_309 section 3h

# operator-stated: the three index docs bound by INDEX_BEFORE_SHA256 and INDEX_AFTER_SHA256.
INDEX_DOCS = (
    "docs/MASTER_DEVELOPMENT_PLAN.md",
    "docs/repositories/00-harness-engineering.md",
    "task-packets/README.md",
)
# operator-stated; CONTRACT_309 section 3i: the two kept files KEPT_SHA256 binds.
KEPT_FILES = (
    "architecture/linux-probe-interface/v1/probe-interface.json",
    "docs/linux-probe-kit/README.md",
)

# CONTRACT_309 section 3a (cases 1-3, named in its reads); SCOPE-309 r0 section 1 (case 4, case 9).
CASE_1 = "HOST_ISOLATION_NEGATIVES"
CASE_2 = "LINUX_TARGET_BUILD"
CASE_3 = "FULL_PREDECESSOR_REGRESSION"
CASE_4 = "CONTROL_CONTAINER_STARTUP"
CASE_9 = "KUBERNETES_SMOKE"
# MET-027 YAML (allowedPaths: rules/<CASE_ID>.json); CONTRACT_309 section 3a: labels UNKNOWN for 5-8 and 10.
UNKNOWN_CASES = (
    "ARBITRARY_NON_ROOT_UID",
    "DEFAULT_DENY_NETWORK",
    "DURABLE_RESTART",
    "POSTGRES_MIGRATION_AND_RLS",
    "READ_ONLY_ROOT_FILESYSTEM",
)
CASES = (CASE_1, CASE_2, CASE_3, CASE_4, CASE_9) + UNKNOWN_CASES  # MET-027 YAML (ten rule files)
ENABLED = frozenset({CASE_1, CASE_2, CASE_3})  # CONTRACT_309 section 3a (the enabled set of three)

# CONTRACT_309 section 3a: label, resourceClass, hold, upstream and enabled per case.
CASE_CONSTANTS = {
    CASE_1: ("NO_CLUSTER_API", "ZERO_RESOURCE", None, "NONE", True),
    CASE_2: ("NO_CLUSTER_API", "ZERO_RESOURCE", None, "NONE", True),
    CASE_3: ("NO_CLUSTER_API", "ZERO_RESOURCE", None, "NONE", True),
    CASE_4: ("NO_CLUSTER_API", "ZERO_RESOURCE", "DEFERRED_KAP", "DEFERRED_KAP", False),
    CASE_9: ("RESOURCE_BEARING", "RESOURCE_BEARING", "DEFERRED_KAP", "DEFERRED_KAP", False),
}
for _case in UNKNOWN_CASES:
    CASE_CONSTANTS[_case] = ("UNKNOWN", "UNKNOWN", "DEFERRED_LABEL", "DEFERRED_LABEL", False)

# CONTRACT_309 section 3a (Fields; closed).
RULE_FIELDS = frozenset(
    {
        "schemaVersion", "caseId", "axis", "path", "label", "resourceClass", "hold", "enabled",
        "upstream", "helper", "argv", "commands", "attempts", "reads", "observes", "match", "limits",
    }
)
RULE_SCHEMA = "planeon.internal.linux-probe-kit-rule/v1"  # CONTRACT_309 section 3a

# CONTRACT_309 section 3b (counts 9, 6, 4, 4, 4, 3, 4, 3, 5 and 4 in case order; 46).
OBSERVE_COUNTS_KNOWN = {CASE_1: 9, CASE_2: 6, CASE_3: 4, CASE_4: 4, CASE_9: 5}
OBSERVE_COUNTS_UNKNOWN = [3, 3, 4, 4, 4]  # cases 5-8 and 10: 4, 3, 4, 3 and 4
OBSERVE_TOTAL = 46  # CONTRACT_309 sections 2a and 3b
OBSERVE_DISTINCT = 45  # CONTRACT_309 section 2a (no-downloads relayed for cases 2 and 4)

# CONTRACT_309 section 3a (match: the members it states as typed slot references).
MATCH_SLOT_MEMBERS = ("namespace", "runNonce", "endpointId", "architecture", "commandDigest")

# CONTRACT_309 section 3a (reads: fixed members; read slots by case).
FIXED_READS = frozenset(
    {"/proc/<pid>/status", "/proc/<pid>/mountinfo", "/proc/<pid>/cgroup", "/etc/resolv.conf"}
)
READ_SLOTS = {
    CASE_1: {"warmRootPath", "credentialPath", "packetPath"},
    CASE_2: {"toolchainPath", "cacheManifestPath"},
    CASE_3: {"suiteInventoryPath"},
}

# CONTRACT_309 erratum-1 E3 (fields per attempt kind).
ATTEMPT_FIELDS = {
    "tcp4": {"id", "kind", "timeoutSeconds", "address", "port"},
    "tcp6": {"id", "kind", "timeoutSeconds", "address", "port"},
    "udp-dns": {"id", "kind", "timeoutSeconds", "resolverAddress", "name"},
    "unix": {"id", "kind", "timeoutSeconds", "path"},
}

# CONTRACT_309 section 3b (N3's closed list).
N3_WORDS = (
    "docker", "podman", "containerd", "crictl", "nerdctl", "buildah", "runc", "/run/containerd",
    "/var/run/docker.sock",
)
# CONTRACT_309 section 3b and 2a (verdict tokens and keys).
VERDICT_TOKENS = ("PASS", "FAIL", "NOT_RUN_ENV_UNAVAILABLE")
VERDICT_KEYS = frozenset({"status", "statuses", "checks", "verdict", "result"})

# CONTRACT_309 section 3b (helper imports and their attribute lists).
HELPER_ATTRS = {
    "json": {"dumps", "loads"},
    "re": {"fullmatch", "search", "findall", "escape"},
    "hashlib": {"sha256"},
    "typing": {"Any", "Dict", "List", "Mapping", "Optional", "Sequence", "Tuple"},
    "dataclasses": {"dataclass", "field"},
    "enum": {"Enum"},
    "collections": {"Counter", "OrderedDict"},
    "itertools": {"chain", "islice"},
    "stat": {"S_IMODE", "S_ISDIR", "S_ISLNK", "S_ISREG", "S_IWGRP", "S_IWOTH", "S_IWUSR"},
    "errno": {"errorcode"},
}
PROBE_FRAME_NAMES = {"run_command", "attempt", "read_path", "read_work", "Observation", "NOT_OBSERVED", "main"}
# CONTRACT_309 section 3b (frame imports) with erratum-1 E2 (O_NONBLOCK); os.mkdir dropped.
FRAME_ATTRS = dict(HELPER_ATTRS)
FRAME_ATTRS.update(
    {
        "os": {
            "open", "read", "write", "close", "fstat", "getpid", "O_RDONLY", "O_WRONLY", "O_CREAT",
            "O_EXCL", "O_NOFOLLOW", "O_DIRECTORY", "O_CLOEXEC", "O_NONBLOCK",
        },
        "subprocess": {"Popen", "PIPE", "DEVNULL", "STDOUT", "TimeoutExpired"},
        "select": {"select"},
        "socket": {"socket", "AF_INET", "AF_INET6", "AF_UNIX", "SOCK_STREAM", "SOCK_DGRAM", "timeout"},
        "time": {"monotonic"},
        "argparse": {"ArgumentParser"},
    }
)
# CONTRACT_309 section 3b (each frame module bound to the named function the needs table gives it).
FRAME_MODULE_BINDING = {
    "subprocess": "run_command",
    "select": "run_command",
    "time": "run_command",
    "socket": "attempt",
    "argparse": "main",
}
# CONTRACT_309 section 3b (the frame's named functions; erratum-1 E7).
FRAME_FUNCTIONS = ("main", "make_workdir", "read_path", "read_work", "write_work", "run_command", "attempt")
# CONTRACT_309 section 3b (refused everywhere).
REFUSED_CALLS = frozenset(
    {"__import__", "eval", "exec", "compile", "getattr", "setattr", "delattr", "globals", "locals", "vars"}
)
REFUSED_NAMES = frozenset({"sys", "modules", "builtins", "__builtins__"})
REFUSED_POPEN_KEYWORDS = frozenset({"executable", "preexec_fn", "shell", "start_new_session"})

# CONTRACT_309 erratum-3 (H0): the hunk classes named.
HUNK_CLASS_NAMES = ("bridge", "cascade", "record", "register")

# CONTRACT_309 erratum-7 M1 (the frame records an attempt's outcome in exactly one of these five words).
OUTCOME_WORDS = frozenset({"connected", "answered", "timed-out", "queue-full", "refused"})
# CONTRACT_309 erratum-7 M2 (the digests the observation document carries).
OBSERVATION_DIGESTS = frozenset({"probeDigest", "ruleSha256"})
# CONTRACT_309 erratum-7 M3 (the two step keys that go out of fixture.json).
FIXTURE_STEP_KEYS = frozenset({"createdAtRunbookStep", "deletedAtRunbookStep"})
# CONTRACT_309 erratum-7 M5 (the two slots with a binding source: each slot's source).
BINDING_SOURCES = {"bindingRunNonce": "binding:runNonce", "bindingTenantId": "binding:tenantId"}
# CONTRACT_309 erratum-7 M4 (metadata.labels: exactly these two, each its slot).
WORKLOAD_LABELS = {
    "planeon.ai/run-nonce": {"slot": "bindingRunNonce"},
    "planeon.ai/tenant-id": {"slot": "bindingTenantId"},
}

# MET-027 YAML (allowedPaths under linux-probe-kit/): the kit folder's 34 files.
KIT_FILES = (
    "linux-probe-kit/README.md",
    "linux-probe-kit/cluster/admission.json",
    "linux-probe-kit/cluster/limit-range.json",
    "linux-probe-kit/cluster/namespace.json",
    "linux-probe-kit/cluster/network-policy.json",
    "linux-probe-kit/cluster/resource-quota.json",
    "linux-probe-kit/cluster/service-account.json",
    "linux-probe-kit/cluster/workloads/postgres-fixture.json",
    "linux-probe-kit/fixtures/postgres/fixture.json",
    "linux-probe-kit/helpers/arbitrary_non_root_uid.py",
    "linux-probe-kit/helpers/control_container_startup.py",
    "linux-probe-kit/helpers/default_deny_network.py",
    "linux-probe-kit/helpers/durable_restart.py",
    "linux-probe-kit/helpers/full_predecessor_regression.py",
    "linux-probe-kit/helpers/host_isolation_negatives.py",
    "linux-probe-kit/helpers/kubernetes_smoke.py",
    "linux-probe-kit/helpers/linux_target_build.py",
    "linux-probe-kit/helpers/manifest.json",
    "linux-probe-kit/helpers/postgres_migration_and_rls.py",
    "linux-probe-kit/helpers/probe_frame.py",
    "linux-probe-kit/helpers/read_only_root_filesystem.py",
    "linux-probe-kit/kit-manifest.json",
    "linux-probe-kit/kubernetes-target/target.json",
    "linux-probe-kit/rules/ARBITRARY_NON_ROOT_UID.json",
    "linux-probe-kit/rules/CONTROL_CONTAINER_STARTUP.json",
    "linux-probe-kit/rules/DEFAULT_DENY_NETWORK.json",
    "linux-probe-kit/rules/DURABLE_RESTART.json",
    "linux-probe-kit/rules/FULL_PREDECESSOR_REGRESSION.json",
    "linux-probe-kit/rules/HOST_ISOLATION_NEGATIVES.json",
    "linux-probe-kit/rules/KUBERNETES_SMOKE.json",
    "linux-probe-kit/rules/LINUX_TARGET_BUILD.json",
    "linux-probe-kit/rules/POSTGRES_MIGRATION_AND_RLS.json",
    "linux-probe-kit/rules/READ_ONLY_ROOT_FILESYSTEM.json",
    "linux-probe-kit/slots.json",
)
KIT_JSON_FILES = tuple(path for path in KIT_FILES if path.endswith(".json"))
HELPER_FILES = tuple(KIT + "helpers/" + case.lower() + ".py" for case in CASES)  # CONTRACT_309 section 3b
CLUSTER_FILES = tuple(path for path in KIT_FILES if path.startswith(KIT + "cluster/"))

# operator-stated: the head's messages.
MSG_V1_SET = "MET-027 V1 the packet files are exactly the thirty-six"
MSG_V1_BYTES = "MET-027 V1 a packet file's bytes equal its pinned digest: "
MSG_E1_NEW = "MET-027 E1 the thirty-six new files"
MSG_E1_MANIFEST = "MET-027 E1 the kit folder's files are its manifest's list, at its digests and sizes"
MSG_E1_NEW_BYTES = "MET-027 E1 the new files' bytes are the reviewed ones"
MSG_E1_BEFORE = "MET-027 E1 the index docs' before bytes are the base's"
MSG_E1_AFTER = "MET-027 E1 the index docs' after bytes are the reviewed ones"
MSG_E1_KEPT = "MET-027 E1 the interface contract and docs/linux-probe-kit/README.md are unchanged"
MSG_E2_BYTES = "MET-027 E2 the base files equal their base bytes"
MSG_E2_CHANGED = "MET-027 E2 this step changes no base file"
MSG_E3_OTHER = "MET-027 E3 class-other hunks fall only on the named files"
MSG_V4 = (
    "the registry differs from the base by exactly the MET-027 packet rider, "
    "pinning the generic packet brief"
)
MSG_V6_CONTEXT = "MET-027 V6 the hunk-class record's context is this step's names"
MSG_CATALOG = "unexpected packet addition or loss"

# The closed-token form, built from parts: a w-zero-three or w-zero-four token between separators.
_CLOSED_TOKEN = re.compile("(?:^|[_./-])" + "w" + "0" + "[34]" + "(?:$|[_./-])", re.IGNORECASE)


def _closed(path):
    return bool(_CLOSED_TOKEN.search(path))


# ---------------------------------------------------------------------------------------------------------
# Readers (C18: the head's era readers only) and plain-data helpers.
# ---------------------------------------------------------------------------------------------------------


@functools.lru_cache(maxsize=None)
def _era(path):
    return head._verified(path)


def _json(path):
    return json.loads(_era(path))


def _text(path):
    return _era(path).decode("utf-8")


@functools.lru_cache(maxsize=None)
def _authority_cached():
    return head.authority()


def _authority():
    return copy.deepcopy(_authority_cached())


@functools.lru_cache(maxsize=None)
def _catalog_cached():
    return {
        name: head.safe_load(head.reviewed_bytes("task-packets/" + name + ".yaml"))
        for name in current_catalog_names()
    }


def _catalog():
    return dict(_catalog_cached())


@functools.lru_cache(maxsize=None)
def _record_raw():
    return head._bound_read(head.HUNK_RECORD_PATH, _authority_cached()["newFiles"][head.HUNK_RECORD_PATH])


@functools.lru_cache(maxsize=None)
def _afters_cached():
    changed = _authority_cached()["changedFiles"]
    return {
        path: head._bound_read(path, entry["afterSha256"])
        for path, entry in changed.items()
        if "reverseHunks" in entry
    }


def _flip(raw):
    return raw[:-1] + bytes([raw[-1] ^ 0x01])


def _canonical(doc):
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")


def _dump_like(raw, doc):
    """Serialize doc in the form that reproduces raw from its own parse (plain data; no file read)."""
    original = json.loads(raw)
    for indent in (2, None):
        for sort_keys in (True, False):
            for separators in ((",", ": "), (",", ":"), (", ", ": ")):
                for ensure_ascii in (True, False):
                    for tail in ("\n", ""):
                        text = json.dumps(
                            original, indent=indent, sort_keys=sort_keys, separators=separators,
                            ensure_ascii=ensure_ascii,
                        ) + tail
                        if text.encode("utf-8") == raw:
                            return (
                                json.dumps(
                                    doc, indent=indent, sort_keys=sort_keys, separators=separators,
                                    ensure_ascii=ensure_ascii,
                                )
                                + tail
                            ).encode("utf-8")
    return _canonical(doc)


def _norm_digest(value):
    if isinstance(value, str) and value.startswith("sha256:"):
        return value[len("sha256:"):]
    return value


def _kit_path(rel):
    if rel.startswith(KIT):
        return rel
    return KIT + rel


def _helper_path(rel):
    if rel.startswith(KIT):
        return rel
    if rel.startswith("helpers/"):
        return KIT + rel
    return KIT + "helpers/" + rel


def _is_slot_ref(value):
    return isinstance(value, dict) and "slot" in value


def _slot_refs(node):
    refs = []
    if isinstance(node, dict):
        if "slot" in node:
            refs.append(node)
        for value in node.values():
            refs.extend(_slot_refs(value))
    elif isinstance(node, list):
        for value in node:
            refs.extend(_slot_refs(value))
    return refs


def _find_values(node, key):
    found = []
    if isinstance(node, dict):
        for name, value in node.items():
            if name == key:
                found.append(value)
            found.extend(_find_values(value, key))
    elif isinstance(node, list):
        for value in node:
            found.extend(_find_values(value, key))
    return found


def _all_keys(node):
    keys = []
    if isinstance(node, dict):
        for name, value in node.items():
            keys.append(name)
            keys.extend(_all_keys(value))
    elif isinstance(node, list):
        for value in node:
            keys.extend(_all_keys(value))
    return keys


def _strings(node):
    out = []
    if isinstance(node, str):
        out.append(node)
    elif isinstance(node, dict):
        for value in node.values():
            out.extend(_strings(value))
    elif isinstance(node, list):
        for value in node:
            out.extend(_strings(value))
    return out


def _leaves(node, trail=()):
    if isinstance(node, dict):
        for name, value in node.items():
            yield from _leaves(value, trail + (name,))
    elif isinstance(node, list):
        for value in node:
            yield from _leaves(value, trail)
    else:
        yield trail, node


def _drop_key(node, key):
    if isinstance(node, dict):
        return {name: _drop_key(value, key) for name, value in node.items() if name != key}
    if isinstance(node, list):
        return [_drop_key(value, key) for value in node]
    return node


def _set_key(node, key, value):
    if isinstance(node, dict):
        if key in node:
            node[key] = value
            return True
        return any(_set_key(child, key, value) for child in node.values())
    if isinstance(node, list):
        return any(_set_key(child, key, value) for child in node)
    return False


def _rule(case):
    return _json(KIT + "rules/" + case + ".json")


def _slot_catalogue():
    doc = _json(SLOTS)
    entries = None
    if isinstance(doc, list):
        entries = doc
    elif isinstance(doc, dict) and "slots" in doc:
        value = doc["slots"]
        if isinstance(value, dict):
            entries = [dict(entry, name=entry.get("name", name)) for name, entry in value.items()]
        else:
            entries = value
    else:
        for value in doc.values():
            if isinstance(value, list) and value and all(isinstance(e, dict) and "role" in e for e in value):
                entries = value
    return entries


def _slots_by_name():
    return {entry["name"]: entry for entry in _slot_catalogue()}


def _kit_manifest_files(doc):
    files = doc["files"]
    if isinstance(files, dict):
        items = list(files.items())
    else:
        items = [(entry["path"], entry) for entry in files]
    return {_kit_path(rel): entry for rel, entry in items}


def _helper_manifest_entries():
    entries = []

    def visit(node):
        if isinstance(node, dict):
            if "sha256" in node and "bytes" in node:
                entries.append(node)
            for value in node.values():
                visit(value)
        elif isinstance(node, list):
            for value in node:
                visit(value)

    visit(_json(HELPER_MANIFEST))
    return entries


# Code facts by the standard tokenizer (text only: strings and comments are separated from code).

_STRING_BODY = re.compile(r"^[rRbBuUfF]*('''|\"\"\"|'|\")(.*)\1$", re.DOTALL)


def _code_facts(text):
    toks = [
        tok
        for tok in tokenize.generate_tokens(io.StringIO(text).readline)
        if tok.type not in (tokenize.COMMENT, tokenize.NL, tokenize.ENDMARKER)
    ]
    facts = {
        "imports": [], "dotted": [], "names": [], "calls": [], "kwargs": [], "strings": [],
        "dunder_attrs": 0, "defs": [], "bare_modules": [], "raise_systemexit": 0,
    }
    func = None
    line_start = True
    in_import = set()
    index = 0
    while index < len(toks):
        tok = toks[index]
        if tok.type in (tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT):
            line_start = True
            index += 1
            continue
        if line_start and tok.start[1] == 0 and tok.type == tokenize.NAME:
            if tok.string == "def" and index + 1 < len(toks):
                func = toks[index + 1].string
                facts["defs"].append(func)
            elif tok.string not in ("async",):
                func = None
        if line_start and tok.type == tokenize.NAME and tok.string in ("import", "from"):
            kind = tok.string
            col = tok.start[1]
            end = index
            while end < len(toks) and toks[end].type != tokenize.NEWLINE:
                in_import.add(end)
                end += 1
            words = [t.string for t in toks[index + 1:end]]
            if kind == "import":
                modules = "".join(words).split(",")
                facts["imports"].append(("import", modules, [], col, "as" in words))
            else:
                split = words.index("import") if "import" in words else len(words)
                module = "".join(words[:split])
                names = [w for w in words[split + 1:] if w not in ("(", ")", ",")]
                facts["imports"].append(("from", [module], names, col, "as" in words))
            index = end
            continue
        line_start = False
        prev = toks[index - 1] if index > 0 else None
        nxt = toks[index + 1] if index + 1 < len(toks) else None
        after = toks[index + 2] if index + 2 < len(toks) else None
        prev_is_dot = prev is not None and prev.type == tokenize.OP and prev.string == "."
        if tok.type == tokenize.NAME:
            facts["names"].append((tok.string, func, prev_is_dot))
            if nxt is not None and nxt.type == tokenize.OP and nxt.string == "." and after is not None:
                if after.type == tokenize.NAME and not prev_is_dot:
                    facts["dotted"].append((tok.string, after.string, func))
            if nxt is not None and nxt.type == tokenize.OP and nxt.string == "(" and not prev_is_dot:
                if not (prev is not None and prev.type == tokenize.NAME and prev.string in ("def", "class")):
                    facts["calls"].append((tok.string, func))
            if nxt is not None and nxt.type == tokenize.OP and nxt.string == "=":
                facts["kwargs"].append((tok.string, func))
            if tok.string == "raise" and nxt is not None and nxt.string == "SystemExit":
                facts["raise_systemexit"] += 1
        if tok.type == tokenize.OP and tok.string == "." and nxt is not None and nxt.type == tokenize.NAME:
            if re.fullmatch(r"__\w+__", nxt.string):
                facts["dunder_attrs"] += 1
        if tok.type == tokenize.STRING:
            body = _STRING_BODY.match(tok.string)
            if body:
                facts["strings"].append(body.group(2))
        index += 1
    imported = set()
    for kind, modules, _names, _col, _alias in facts["imports"]:
        if kind == "import":
            imported.update(modules)
    for position, tok in enumerate(toks):
        if position in in_import or tok.type != tokenize.NAME or tok.string not in imported:
            continue
        prev = toks[position - 1] if position > 0 else None
        nxt = toks[position + 1] if position + 1 < len(toks) else None
        if prev is not None and prev.type == tokenize.OP and prev.string == ".":
            continue
        if nxt is not None and nxt.type == tokenize.OP and nxt.string == "=":
            continue
        if not (nxt is not None and nxt.type == tokenize.OP and nxt.string == "."):
            facts["bare_modules"].append(tok.string)
    facts["imported"] = imported
    return facts


def _lists(node):
    found = []
    if isinstance(node, list):
        found.append(node)
        for value in node:
            found.extend(_lists(value))
    elif isinstance(node, dict):
        for value in node.values():
            found.extend(_lists(value))
    return found


_IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
_VERDICT_TOKEN = re.compile(
    r"(?<![A-Za-z0-9_])(?:" + "|".join(VERDICT_TOKENS) + r")(?![A-Za-z0-9_])"
)
_RUNTIME_WORD = re.compile(
    r"(?<![A-Za-z0-9])(?:" + "|".join(re.escape(word) for word in N3_WORDS) + r")(?![A-Za-z0-9])"
)


# =========================================================================================================
# Part 1: the rules (CONTRACT_309 section 3a, with its errata).
# =========================================================================================================


def test_rule_files_are_the_ten_cases():
    """CONTRACT_309 section 3a: one rule file per contract case id, ten files."""
    rules = {path for path in head.PACKET_FILES if path.startswith(KIT + "rules/")}
    # CONTRACT_309 section 3a; MET-027 YAML (the ten rules/<CASE_ID>.json paths)
    assert rules == {KIT + "rules/" + case + ".json" for case in CASES}
    # CONTRACT_309 section 3a (10 files)
    assert len(rules) == 10


@pytest.mark.parametrize("case", CASES)
def test_rule_fields_tokens_and_z1(case):
    """CONTRACT_309 section 3a: closed fields, closed tokens, Z-1 and the closed per-case constants."""
    rule = _rule(case)
    label, resource_class, hold, upstream, enabled = CASE_CONSTANTS[case]
    assert set(rule) == RULE_FIELDS  # CONTRACT_309 section 3a (fields closed)
    assert rule["schemaVersion"] == RULE_SCHEMA  # CONTRACT_309 section 3a
    assert rule["caseId"] == case  # CONTRACT_309 section 3a (named by the id as written)
    assert rule["label"] == label  # CONTRACT_309 section 3a (label)
    assert rule["resourceClass"] == resource_class  # CONTRACT_309 section 3a (resourceClass by Z-1)
    assert rule["hold"] == hold  # CONTRACT_309 section 3a (hold); 8b671d42 via section 2
    assert rule["upstream"] == upstream  # CONTRACT_309 section 3a (closed tokens)
    assert rule["enabled"] is enabled  # CONTRACT_309 section 3a (enabled set of three)
    # CONTRACT_309 section 3a: upstream is one of NONE, DEFERRED_KAP and DEFERRED_LABEL, never an object
    assert rule["upstream"] in ("NONE", "DEFERRED_KAP", "DEFERRED_LABEL")
    # CONTRACT_309 section 3a: hold equals upstream on every held rule, null on an enabled one
    assert (rule["hold"] == rule["upstream"]) if rule["hold"] is not None else rule["enabled"]
    # CONTRACT_309 section 3a (Z-1): enabled iff ZERO_RESOURCE and hold null
    assert rule["enabled"] == (rule["resourceClass"] == "ZERO_RESOURCE" and rule["hold"] is None)
    assert isinstance(rule["axis"], str) and rule["axis"]  # CONTRACT_309 section 3a (axis)
    assert isinstance(rule["path"], str) and rule["path"]  # CONTRACT_309 section 3a (path)


def test_enabled_set_is_exactly_three():
    """CONTRACT_309 section 3a: the enabled set is exactly the three cases; DEFERRED_UNOWNED never used."""
    enabled = {case for case in CASES if _rule(case)["enabled"] is True}
    assert enabled == ENABLED  # CONTRACT_309 section 3a
    assert len(enabled) == 3  # CONTRACT_309 section 3a; MET-027 YAML ("3 enabled, 7 disabled")
    for path in KIT_FILES:
        # CONTRACT_309 section 3a: DEFERRED_UNOWNED is never used here; section 8b (0 in the kit)
        assert b"DEFERRED_UNOWNED" not in _era(path)


@pytest.mark.parametrize("case", CASES)
def test_rule_helper_argv_and_match(case):
    """CONTRACT_309 section 3a: helper, argv and match."""
    rule = _rule(case)
    slots = _slots_by_name()
    helper = rule["helper"]
    assert set(helper) == {"id", "path", "probeDigest"}  # CONTRACT_309 section 3a (helper)
    assert helper["id"] == case  # CONTRACT_309 section 3a (helper id the case id)
    # CONTRACT_309 sections 3a and 3b (helpers/<case_id_lower>.py)
    assert _helper_path(helper["path"]) == KIT + "helpers/" + case.lower() + ".py"
    # CONTRACT_309 section 3a (the interface's pattern ^sha256:[0-9a-f]{64}$)
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", helper["probeDigest"])
    expected_digest = "sha256:" + hashlib.sha256(_era(KIT + "helpers/" + case.lower() + ".py")).hexdigest()
    assert helper["probeDigest"] == expected_digest  # CONTRACT_309 section 3a ("sha256:" plus the file's sha256)

    argv = rule["argv"]
    assert isinstance(argv, list) and len(argv) >= 2  # CONTRACT_309 section 3a (argv a fixed list)
    for element in argv:
        # CONTRACT_309 section 3a: literal strings and slot references only
        assert isinstance(element, str) or (_is_slot_ref(element) and set(element) == {"slot"})
    assert argv[-2] == "--work-dir"  # CONTRACT_309 section 3a (last two elements)
    assert argv[-1] == {"slot": "workDir"}  # CONTRACT_309 section 3a (the WORKER slot workDir)
    argv_slots = [slots[ref["slot"]] for ref in argv if _is_slot_ref(ref)]
    roles = [entry["role"] for entry in argv_slots]
    types = [entry["type"] for entry in argv_slots if entry["role"] == "WORKER"]
    assert "WORKER" in roles  # CONTRACT_309 section 3a (the interpreter path is a WORKER slot)
    assert "path" in types  # CONTRACT_309 section 3a (interpreter and workDir: WORKER slots of type path)

    match = rule["match"]
    if "method" in match:
        members = match
    else:
        members = next(v for v in match.values() if isinstance(v, dict) and "method" in v)
    lists = [v for v in match.values() if isinstance(v, list) and v and all(isinstance(x, str) for x in v)]
    names = lists[0] if lists else list(members)
    assert len(names) == 10  # CONTRACT_309 section 3a (the ten request member names exactly)
    assert len(set(names)) == 10  # CONTRACT_309 section 3a (exactly ten names)
    assert members["method"] == "POST"  # CONTRACT_309 section 3a
    assert members["path"] == rule["path"]  # CONTRACT_309 section 3a (the case's path)
    assert members["requestsPerConnection"] == 1  # CONTRACT_309 section 3a
    assert members["operation"] == case  # CONTRACT_309 section 3a (operation the case id)
    for name in MATCH_SLOT_MEMBERS:
        # CONTRACT_309 section 3a: typed slot references; commandDigest is a slot
        assert _is_slot_ref(members[name]) and members[name]["slot"] in slots
    assert members["probeDigest"] == helper["probeDigest"]  # CONTRACT_309 section 3a


@pytest.mark.parametrize("case", CASES)
def test_rule_commands_attempts_and_reads(case):
    """CONTRACT_309 section 3a and erratum-1 E3: commands, attempts, reads, scalar slots."""
    rule = _rule(case)
    slots = _slots_by_name()
    assert isinstance(rule["commands"], list)  # CONTRACT_309 section 3a (a list)
    for entry in rule["commands"]:
        assert set(entry) == {"id", "argv", "timeoutSeconds"}  # CONTRACT_309 section 3a
        first = entry["argv"][0]
        # CONTRACT_309 section 3a: argv[0] a WORKER-role slot of type path
        assert _is_slot_ref(first) and slots[first["slot"]]["role"] == "WORKER"
        assert slots[first["slot"]]["type"] == "path"  # CONTRACT_309 section 3a
        for element in entry["argv"][1:]:
            # CONTRACT_309 section 3a: every other element a literal or a scalar slot
            assert isinstance(element, str) or _is_slot_ref(element)
    assert isinstance(rule["attempts"], list)  # CONTRACT_309 section 3a (a list)
    for entry in rule["attempts"]:
        assert entry["kind"] in ATTEMPT_FIELDS  # CONTRACT_309 section 3a (tcp4, tcp6, udp-dns, unix)
        assert set(entry) == ATTEMPT_FIELDS[entry["kind"]]  # CONTRACT_309 erratum-1 E3
        # CONTRACT_309 section 3a (a timeout of at most the interface's 10 s)
        assert isinstance(entry["timeoutSeconds"], (int, float)) and 0 < entry["timeoutSeconds"] <= 10
        if "port" in entry and not _is_slot_ref(entry["port"]):
            assert 1 <= entry["port"] <= 65535  # CONTRACT_309 erratum-1 E3 (port 1 to 65535)
    reads = rule["reads"]
    read_slots = {ref["slot"] for ref in _slot_refs(reads)}
    assert read_slots == READ_SLOTS.get(case, set())  # CONTRACT_309 section 3a (read slots by case)
    for name in read_slots:
        entry = slots[name]
        assert entry["role"] == "WORKER"  # CONTRACT_309 section 3a (WORKER-role slot)
        assert entry["type"] == "path"  # CONTRACT_309 section 3a (of type path)
        assert entry["source"] == "operator setup"  # CONTRACT_309 section 3a (source "operator setup")
    literal_paths = [value for value in _strings(reads) if value.startswith("/")]
    assert set(literal_paths) <= FIXED_READS  # CONTRACT_309 section 3a (fixed members or the case's slots)
    for value in _strings(rule):
        assert "/proc/self" not in value  # CONTRACT_309 section 3a (/proc/self never used)
    for member in ("argv", "commands", "attempts", "reads"):
        for ref in _slot_refs(rule[member]):
            assert set(ref) == {"slot"}  # CONTRACT_309 section 3g (a slot is the object {"slot": name})
            # CONTRACT_309 section 3a: slots there are scalar; a list type is refused
            assert "list" not in str(slots[ref["slot"]]["type"]).lower()


def test_rule_observes_counts_and_names():
    """CONTRACT_309 sections 3a, 3b and 2a: observes, by case; 46 pairs over 45 distinct names."""
    observes = {case: _rule(case)["observes"] for case in CASES}
    for case, names in observes.items():
        assert isinstance(names, list) and all(isinstance(n, str) for n in names)  # CONTRACT_309 section 3a
        assert len(set(names)) == len(names)  # CONTRACT_309 section 2a (each pair once)
    for case, count in OBSERVE_COUNTS_KNOWN.items():
        assert len(observes[case]) == count  # CONTRACT_309 section 3b (counts by case)
    # CONTRACT_309 section 3b (cases 5-8 and 10: 4, 3, 4, 3 and 4)
    assert sorted(len(observes[case]) for case in UNKNOWN_CASES) == OBSERVE_COUNTS_UNKNOWN
    assert sum(len(names) for names in observes.values()) == OBSERVE_TOTAL  # CONTRACT_309 section 3b (46)
    distinct = set(itertools.chain.from_iterable(observes.values()))
    assert len(distinct) == OBSERVE_DISTINCT  # CONTRACT_309 section 2a (45 distinct strings)
    assert "no-downloads" in observes[CASE_2]  # CONTRACT_309 section 2a (relayed for case 2)
    assert "no-downloads" in observes[CASE_4]  # CONTRACT_309 section 2a (relayed for case 4)


@pytest.mark.parametrize("case", CASES)
def test_rule_limits(case):
    """CONTRACT_309 section 3a with erratum-5 K1: limits, one flat object of seven keys, the interface's values."""
    limits = _rule(case)["limits"]
    assert isinstance(limits, dict)  # CONTRACT_309 erratum-5 K1 (one flat JSON object)
    # CONTRACT_309 erratum-5 K1 (exactly these seven keys, and no other key)
    assert set(limits) == {
        "documentMaxBytes", "documentMaxDepth", "documentMaxMembers", "maxReceivedBytesPerConnection",
        "connectSeconds", "tlsHandshakeSeconds", "responseHeaderSeconds",
    }
    for value in limits.values():
        # CONTRACT_309 erratum-5 K1 (each a number)
        assert isinstance(value, (int, float)) and not isinstance(value, bool)
    # CONTRACT_309 erratum-5 K1 (request.document.maxBytes); section 3a (document maxBytes 16384)
    assert limits["documentMaxBytes"] == 16384
    # CONTRACT_309 erratum-5 K1 (request.document.maxDepth); section 3a (maxDepth 8)
    assert limits["documentMaxDepth"] == 8
    # CONTRACT_309 erratum-5 K1 (request.document.maxMembers); section 3a (maxMembers 4096)
    assert limits["documentMaxMembers"] == 4096
    # CONTRACT_309 erratum-5 K1 (http.transport.maxReceivedBytesPerConnection); section 3a (8388608)
    assert limits["maxReceivedBytesPerConnection"] == 8388608
    # CONTRACT_309 erratum-5 K1 (http.timeouts.connectSeconds); section 3a (connect, 10 s)
    assert limits["connectSeconds"] == 10
    # CONTRACT_309 erratum-5 K1 (http.timeouts.tlsHandshakeSeconds); section 3a (TLS handshake, 10 s)
    assert limits["tlsHandshakeSeconds"] == 10
    # CONTRACT_309 erratum-5 K1 (http.timeouts.responseHeaderSeconds); section 3a (response header, 10 s)
    assert limits["responseHeaderSeconds"] == 10


def test_rule_set_digest_is_recorded_in_kit_manifest():
    """CONTRACT_309 section 3a: the rule-set digest over the ten rules in case order, in the kit manifest."""
    docs = {case: _rule(case) for case in CASES}
    candidates = set()
    for order in itertools.permutations(UNKNOWN_CASES):
        sequence = [CASE_1, CASE_2, CASE_3, CASE_4, order[0], order[1], order[2], order[3], CASE_9, order[4]]
        candidates.add(hashlib.sha256(_canonical([docs[case] for case in sequence])).hexdigest())
    manifest = _json(KIT_MANIFEST)
    recorded = {_norm_digest(value) for value in _strings({k: v for k, v in manifest.items() if k != "files"})}
    # CONTRACT_309 sections 3a and 3h (the rule-set digest recorded in the kit manifest)
    assert candidates & recorded


def test_slot_references_scalar_declared_and_envelope_only_in_match():
    """CONTRACT_309 sections 3a and 3g, erratum-7 M5: references declared; envelope and binding slots in place."""
    slots = _slots_by_name()
    for path in KIT_JSON_FILES:
        if path == SLOTS:
            continue
        for ref in _slot_refs(_json(path)):
            assert set(ref) == {"slot"}  # CONTRACT_309 section 3g (no slot holds a value)
            assert ref["slot"] in slots  # CONTRACT_309 section 3c (every reference declared)
    for case in CASES:
        rule = _rule(case)
        nonce = _find_values(rule["match"], "runNonce")[0]
        outside = _slot_refs([rule["argv"], rule["commands"], rule["attempts"], rule["reads"]])
        # CONTRACT_309 section 3a (the envelope's runNonce never written outside match)
        assert nonce["slot"] not in {ref["slot"] for ref in outside}
        for path in CLUSTER_FILES:
            # CONTRACT_309 sections 3a and 3d (never in any cluster file)
            assert nonce["slot"] not in {ref["slot"] for ref in _slot_refs(_json(path))}
    binding = {name for name, entry in slots.items() if str(entry["source"]).startswith("binding:")}
    assert binding == set(BINDING_SOURCES)  # CONTRACT_309 erratum-7 M5 (two slots have this source)
    for path in KIT_JSON_FILES:
        if path == SLOTS:
            continue
        doc = _json(path)
        if path.startswith(KIT + "cluster/workloads/"):
            doc["metadata"] = {key: value for key, value in doc["metadata"].items() if key != "labels"}
        # CONTRACT_309 erratum-7 M5 (a binding member only in a workload's metadata.labels)
        assert not binding & {ref["slot"] for ref in _slot_refs(doc)}


# =========================================================================================================
# Part 2: the helpers and their manifest (CONTRACT_309 sections 3b and 3b-1, with erratum-1).
# =========================================================================================================


def test_helper_files_and_manifest():
    """CONTRACT_309 section 3b: ten helpers, one frame, a manifest pinning each by sha256 and bytes."""
    helpers = {path for path in head.PACKET_FILES if path.startswith(KIT + "helpers/") and path.endswith(".py")}
    assert helpers == set(HELPER_FILES) | {FRAME}  # CONTRACT_309 section 3b; MET-027 YAML
    manifest = _json(HELPER_MANIFEST)
    assert "schemaVersion" in manifest  # CONTRACT_309 section 3b (schemaVersion)
    entries = _helper_manifest_entries()
    by_path = {}
    skipped = 0
    for entry in entries:
        path = _helper_path(entry["path"])
        if _closed(path):
            skipped += 1
            continue
        by_path[path] = entry
    assert set(by_path) == set(HELPER_FILES) | {FRAME}  # CONTRACT_309 section 3b (per helper, plus the frame)
    assert skipped == 0  # CONTRACT_309 section 3b (the helpers' names)
    for path, entry in by_path.items():
        raw = _era(path)
        # CONTRACT_309 section 3b (the manifest's digests equal the files' bytes)
        assert _norm_digest(entry["sha256"]) == hashlib.sha256(raw).hexdigest()
        assert entry["bytes"] == len(raw)  # CONTRACT_309 section 3b (bytes)
    for case in CASES:
        entry = by_path[KIT + "helpers/" + case.lower() + ".py"]
        assert {"id", "path", "sha256", "bytes"} <= set(entry)  # CONTRACT_309 section 3b (per helper fields)
        assert entry["id"] == case  # CONTRACT_309 section 3b (per helper id)
        # CONTRACT_309 section 3b (each rule's probeDigest equals its helper's entry)
        assert _norm_digest(_rule(case)["helper"]["probeDigest"]) == _norm_digest(entry["sha256"])


@pytest.mark.parametrize("case", CASES)
def test_helper_static_text_forms(case):
    """CONTRACT_309 section 3b with erratum-1 E4: helper imports, attributes and refused names, by text."""
    facts = _code_facts(_text(KIT + "helpers/" + case.lower() + ".py"))
    for kind, modules, names, col, alias in facts["imports"]:
        assert col == 0  # CONTRACT_309 section 3b (imports top-level only)
        assert not alias  # CONTRACT_309 section 3b (no as)
        if kind == "from":
            assert modules == ["probe_frame"]  # CONTRACT_309 erratum-1 E4 (the only from form)
            assert set(names) <= PROBE_FRAME_NAMES  # CONTRACT_309 section 3b (probe_frame's list)
        else:
            assert set(modules) <= set(HELPER_ATTRS)  # CONTRACT_309 section 3b (the allow-list)
    for base, attr, _func in facts["dotted"]:
        if base in facts["imported"]:
            assert attr in HELPER_ATTRS[base]  # CONTRACT_309 section 3b (deny by default)
    assert facts["bare_modules"] == []  # CONTRACT_309 section 3b (R3-2: module names only as a base)
    assert facts["dunder_attrs"] == 0  # CONTRACT_309 section 3b (any dunder attribute refused)
    names = {name for name, _func, _dot in facts["names"]}
    assert not names & REFUSED_NAMES  # CONTRACT_309 section 3b (sys, modules, builtins, __builtins__)
    assert not names & {"os", "socket"}  # CONTRACT_309 section 3b (in helpers, os and socket in any form)
    assert "open" not in {name for name, _func in facts["calls"]}  # CONTRACT_309 section 3b (open in helpers)
    assert not {name for name, _func in facts["calls"]} & REFUSED_CALLS  # CONTRACT_309 section 3b
    assert not set(facts["strings"]) & VERDICT_KEYS  # CONTRACT_309 section 3b (verdict keys)


def test_frame_static_text_forms():
    """CONTRACT_309 sections 3b and 3b-1, erratum-1 E2 and E4, erratum-7 M1 and M2: the frame's text forms."""
    facts = _code_facts(_text(FRAME))
    for kind, modules, _names, col, alias in facts["imports"]:
        assert kind == "import"  # CONTRACT_309 erratum-1 E4 (the frame: import x only)
        assert col == 0  # CONTRACT_309 section 3b (top-level only)
        assert not alias  # CONTRACT_309 section 3b (no as)
        assert set(modules) <= set(FRAME_ATTRS)  # CONTRACT_309 section 3b (frame imports)
    for base, attr, func in facts["dotted"]:
        if base not in facts["imported"]:
            continue
        assert attr in FRAME_ATTRS[base]  # CONTRACT_309 section 3b and erratum-1 E2 (closed lists)
        if base in FRAME_MODULE_BINDING:
            assert func == FRAME_MODULE_BINDING[base]  # CONTRACT_309 section 3b (bound functions)
    assert set(FRAME_FUNCTIONS) <= set(facts["defs"])  # CONTRACT_309 section 3b (named functions)
    assert facts["bare_modules"] == []  # CONTRACT_309 section 3b (R3-2)
    assert facts["dunder_attrs"] == 0  # CONTRACT_309 section 3b
    names = {name for name, _func, _dot in facts["names"]}
    assert not names & REFUSED_NAMES  # CONTRACT_309 section 3b (sys not imported; refused names)
    assert not {name for name, _func in facts["calls"]} & REFUSED_CALLS  # CONTRACT_309 section 3b
    assert not {name for name, _func in facts["kwargs"]} & REFUSED_POPEN_KEYWORDS  # CONTRACT_309 section 3b
    assert not set(facts["strings"]) & VERDICT_KEYS  # CONTRACT_309 section 3b (no verdict key)
    assert OUTCOME_WORDS <= set(facts["strings"])  # CONTRACT_309 erratum-7 M1 (the five outcome words)
    # CONTRACT_309 erratum-7 M2 (the helper's digest and the filled rule's sha256, by these names)
    assert OBSERVATION_DIGESTS <= set(facts["strings"])


def test_no_verdict_token_or_key_in_any_kit_file():
    """CONTRACT_309 sections 3b and 2a: no verdict token or key in any kit file (token-exact)."""
    for path in KIT_FILES:
        text = _text(path)
        assert not _VERDICT_TOKEN.search(text)  # CONTRACT_309 section 2a (PASS, FAIL, NOT_RUN_...: 0)
        if path.endswith(".json"):
            # CONTRACT_309 section 3b (no status, statuses, checks, verdict or result key)
            assert not set(_all_keys(json.loads(text))) & VERDICT_KEYS


def test_n3_runtime_words_and_refuse_lists():
    """CONTRACT_309 section 3b (N3) and 3g with erratum-5 K2: no container-runtime word; refuse names N3."""
    for path in KIT_FILES:
        # CONTRACT_309 section 3b (N3's closed list); erratum-5 K2 (the kit's bytes never hold the words)
        assert not _RUNTIME_WORD.search(_text(path))
    slots = _slots_by_name()
    for name in ("toolchainPath", "cacheManifestPath"):
        assert slots[name]["role"] == "WORKER"  # CONTRACT_309 sections 3a and 3g
        assert slots[name]["refuse"] == "N3"  # CONTRACT_309 erratum-5 K2 (the string "N3", naming N3's list)


# =========================================================================================================
# Part 3: the kit's data and form (CONTRACT_309 section 3's opening, 3d, 3e, 3f, 3g and 3h).
# =========================================================================================================


@pytest.mark.parametrize("path", KIT_JSON_FILES)
def test_kit_json_is_canonical(path):
    """CONTRACT_309 section 3 (opening): canonical JSON, keys sorted, two-space indent, final newline, ASCII."""
    raw = _era(path)
    assert raw.isascii()  # CONTRACT_309 section 3 (ASCII)
    assert raw == _canonical(json.loads(raw))  # CONTRACT_309 section 3 (canonical form)


def test_kit_is_host_neutral():
    """CONTRACT_309 sections 3 (opening) and 3c: no host, address, bind address or /proc/self in any kit file."""
    for path in KIT_FILES:
        text = _text(path)
        assert not _IPV4.search(text)  # CONTRACT_309 section 3 (no address); 3c (no IP literal)
        assert "bind-address" not in text  # CONTRACT_309 section 3c (120d8f20 (3))
        assert "advertise-address" not in text  # CONTRACT_309 section 3c
        assert "/proc/self" not in text  # CONTRACT_309 section 3a (never used)


def test_slot_catalogue():
    """CONTRACT_309 section 3g, erratum-1 E3, erratum-7 M4 and M5: one typed, role-keyed, unfilled entry per slot."""
    entries = _slot_catalogue()
    names = [entry["name"] for entry in entries]
    assert len(names) == SLOT_COUNT  # CONTRACT_309 erratum-7 M5 (from 61 slots to 63); MET-027 YAML (63 slots)
    assert len(set(names)) == len(names)  # CONTRACT_309 section 3g (one entry per slot)
    for entry in entries:
        assert "value" not in entry  # CONTRACT_309 section 3g (no slot holds a value in the repository)
        assert {"name", "type", "role", "usedBy", "source"} <= set(entry)  # CONTRACT_309 section 3g
        assert entry["role"] in ("WORKER", "CLUSTER", "REGISTRY", "PLAN")  # CONTRACT_309 section 3g
    slots = _slots_by_name()
    assert slots["runLabel"]["role"] == "PLAN"  # CONTRACT_309 section 3d (the PLAN slot runLabel)
    assert slots["metadataCidr"]["role"] == "CLUSTER"  # CONTRACT_309 section 3d (CLUSTER slot)
    assert slots["metadataCidr"]["type"] == "cidr"  # CONTRACT_309 section 3d (of type cidr)
    assert slots["workDir"]["role"] == "WORKER"  # CONTRACT_309 section 3g (workDir)
    assert slots["workDir"]["type"] == "path"  # CONTRACT_309 section 3g (type path)
    assert slots["resolverAddress"]["role"] == "WORKER"  # CONTRACT_309 erratum-1 E3
    for name in ("warmRootPath", "credentialPath", "packetPath", "toolchainPath", "cacheManifestPath",
                 "suiteInventoryPath"):
        assert slots[name]["role"] == "WORKER"  # CONTRACT_309 section 3a (read slots, WORKER)
    for name, source in BINDING_SOURCES.items():
        assert slots[name]["source"] == source  # CONTRACT_309 erratum-7 M5 (the run profile's binding)
        assert slots[name]["role"] == "PLAN"  # CONTRACT_309 erratum-7 M5 (with role PLAN)
    for name in (*BINDING_SOURCES, "limitCpu"):
        kind = str(slots[name]["type"]).lower()
        # CONTRACT_309 erratum-7 M4 and M5 (strings); section 3g (a string, not a list of strings)
        assert "string" in kind and "list" not in kind
        # CONTRACT_309 section 3g (a string is bound by its pattern)
        assert isinstance(slots[name]["pattern"], str) and slots[name]["pattern"]
    for value in ("500m", "2000m"):
        # CONTRACT_309 erratum-7 M4 (a whole number of millicores with "m")
        assert re.fullmatch(slots["limitCpu"]["pattern"], value)
    for value in ("500", "2", "0.5", "0.5m", "500M", "500 m", "-500m", "m", ""):
        # CONTRACT_309 erratum-7 M4 (profile v2's form only: whole, and with "m")
        assert not re.fullmatch(slots["limitCpu"]["pattern"], value)


def test_cluster_data():
    """CONTRACT_309 section 3d, erratum-7 M4: the cluster data, host-neutral; the workload a whole profile v2 Pod."""
    slots = _slots_by_name()
    assert set(CLUSTER_FILES) <= set(head.PACKET_FILES)  # CONTRACT_309 section 3d; MET-027 YAML
    namespace = _json(KIT + "cluster/namespace.json")
    assert "runLabel" in {ref["slot"] for ref in _slot_refs(namespace)}  # CONTRACT_309 section 3d
    assert any(_is_slot_ref(value) for value in _find_values(namespace, "name"))  # CONTRACT_309 section 3d
    for name in ("resource-quota.json", "limit-range.json"):
        assert _slot_refs(_json(KIT + "cluster/" + name))  # CONTRACT_309 section 3d (each size a slot)
    account = _find_values(_json(KIT + "cluster/service-account.json"), "automountServiceAccountToken")
    assert account and all(value is False for value in account)  # CONTRACT_309 section 3d
    policy = _json(KIT + "cluster/network-policy.json")
    assert "metadataCidr" in {ref["slot"] for ref in _slot_refs(policy)}  # CONTRACT_309 section 3d
    assert {"Ingress", "Egress"} <= set(_strings(policy))  # CONTRACT_309 section 3d (default-deny both)
    admission = _text(KIT + "cluster/admission.json")
    # CONTRACT_309 section 3d (a reference by path and digest to two records, never a copy)
    assert len(re.findall(r"[0-9a-f]{64}", admission)) >= 2
    workload = _json(KIT + "cluster/workloads/postgres-fixture.json")
    pulls = _find_values(workload, "imagePullPolicy")
    assert pulls and all(value == "Never" for value in pulls)  # CONTRACT_309 section 3d
    images = _find_values(workload, "image")
    assert images and all(_is_slot_ref(value) for value in images)  # CONTRACT_309 section 3d (by digest, a slot)
    assert all(slots[value["slot"]]["role"] == "REGISTRY" for value in images)  # CONTRACT_309 section 3d
    assert _find_values(workload, "hostPath") == []  # CONTRACT_309 section 3d (bounded emptyDir only)
    for volumes in _find_values(workload, "volumes"):
        for volume in volumes:
            assert "emptyDir" in volume  # CONTRACT_309 section 3d (emptyDir only)
            assert "sizeLimit" in volume["emptyDir"]  # CONTRACT_309 section 3d (bounded)
    assert workload["metadata"]["labels"] == WORKLOAD_LABELS  # CONTRACT_309 erratum-7 M4 (exactly the two)
    assert workload["spec"]["restartPolicy"] == "Never"  # CONTRACT_309 erratum-7 M4
    assert workload["spec"]["enableServiceLinks"] is False  # CONTRACT_309 erratum-7 M4
    containers = workload["spec"]["containers"]
    assert len(containers) == 1  # CONTRACT_309 erratum-7 M4 (one container)
    assert len(images) == 1  # CONTRACT_309 erratum-7 M4 (one image)
    assert "command" not in containers[0]  # CONTRACT_309 erratum-7 M4 (no command)
    resources = containers[0]["resources"]
    assert resources["requests"] == resources["limits"]  # CONTRACT_309 erratum-7 M4 (requests equal limits)
    assert all(_is_slot_ref(value) for value in resources["requests"].values())  # CONTRACT_309 erratum-7 M4
    # CONTRACT_309 erratum-7 M4 (the same three slots)
    assert len({value["slot"] for value in resources["requests"].values()}) == 3
    security = containers[0]["securityContext"]
    assert security["runAsUser"] == 10001  # CONTRACT_309 erratum-7 M4
    assert security["seccompProfile"]["type"] == "RuntimeDefault"  # CONTRACT_309 erratum-7 M4


def test_fixture_and_target_specs():
    """CONTRACT_309 sections 3e and 3f with erratum-7 M3: the fixture spec and the target spec."""
    slots = _slots_by_name()
    fixture = _json(KIT + "fixtures/postgres/fixture.json")
    assert _slot_refs(fixture)  # CONTRACT_309 section 3e (schema and migrations as slots)
    assert not set(_all_keys(fixture)) & FIXTURE_STEP_KEYS  # CONTRACT_309 erratum-7 M3 (both keys go out)
    for trail, value in _leaves(fixture):
        if re.search("step|runbook|created|deleted", "/".join(trail).lower()):
            # CONTRACT_309 erratum-7 M3 (no other number takes the two keys' place)
            assert not re.fullmatch(r"\d+(?:\.\d+)?", str(value))
        # CONTRACT_309 erratum-7 M3 (fixture.json names no runbook step, in a key or in a text)
        assert not re.search(r"step[\W_]*\d", "/".join(trail + (str(value),)).lower())
    target = _json(KIT + "kubernetes-target/target.json")
    strings = _strings(target)
    assert any("1.37.1" in value for value in strings)  # CONTRACT_309 section 3f (v1.37.1)
    assert "Never" in strings  # CONTRACT_309 section 3f (image pulls refused at pod start)
    roles = {slots[ref["slot"]]["role"] for ref in _slot_refs(target)}
    assert "CLUSTER" in roles  # CONTRACT_309 section 3f (the preload list a CLUSTER slot)
    for key in _all_keys(target):
        flat = key.lower().replace("-", "").replace("_", "")
        assert "bindaddress" not in flat  # CONTRACT_309 section 3f (no API server bind address)
        assert "apiserverport" not in flat  # CONTRACT_309 section 3f (no API server port)


def test_kit_manifest_and_readme():
    """CONTRACT_309 section 3h: the kit manifest lists every other kit file; the README stands."""
    manifest = _json(KIT_MANIFEST)
    assert "schemaVersion" in manifest  # CONTRACT_309 section 3h
    files = _kit_manifest_files(manifest)
    skipped = 0
    listed = set()
    for path, entry in files.items():
        if _closed(path):
            skipped += 1
            continue
        assert {"sha256", "bytes"} <= set(entry)  # CONTRACT_309 section 3h (its sha256 and bytes)
        listed.add(path)
        raw = _era(path)
        assert _norm_digest(entry["sha256"]) == hashlib.sha256(raw).hexdigest()  # CONTRACT_309 section 3h
        assert entry["bytes"] == len(raw)  # CONTRACT_309 section 3h (its sha256 and bytes)
    assert skipped == 0  # MET-027 YAML (the kit's paths)
    assert listed == set(KIT_FILES) - {KIT_MANIFEST}  # CONTRACT_309 section 3h (every other kit file)
    rest = {key: value for key, value in manifest.items() if key != "files"}
    ints = [value for _trail, value in _leaves(rest) if isinstance(value, int) and not isinstance(value, bool)]
    assert SLOT_COUNT in ints  # CONTRACT_309 section 3h (the slot count); erratum-7 M5 (63)
    string_lists = [v for v in _lists(rest) if all(isinstance(x, str) for x in v)]
    assert any(set(v) == set(ENABLED) for v in string_lists)  # CONTRACT_309 section 3h (the enabled set)
    assert _text(README).strip()  # CONTRACT_309 section 3h (one page)
    for name in BINDING_SOURCES:
        assert name in _text(README)  # CONTRACT_309 erratum-7 M5 (the slot rule names the two open slots; 3h)


# =========================================================================================================
# Part 4: the checker and what stays (CONTRACT_309 sections 3c and 3i).
# =========================================================================================================


def test_packet_files_are_kit_checker_and_test():
    """CONTRACT_309 section 3c: the checker and its test are packet files, with the kit's 34 files."""
    assert set(head.PACKET_FILES) == set(KIT_FILES) | {CHECKER, CHECKER_TEST}  # MET-027 YAML; 3c
    assert len(set(head.PACKET_FILES)) == PACKET_FILE_COUNT  # MET-027 YAML (thirty-six)
    assert _era(CHECKER)  # CONTRACT_309 section 3c (the checker, as bytes; never run)
    assert _era(CHECKER_TEST)  # CONTRACT_309 section 3c (the test, as bytes; never run)


def test_kept_files_named():
    """CONTRACT_309 section 3i: KEPT_SHA256 names exactly the two kept files."""
    assert set(head.KEPT_SHA256) == set(KEPT_FILES)  # operator-stated; CONTRACT_309 section 3i
    assert head.KIT_MANIFEST == KIT_MANIFEST  # operator-stated


def _e1_inputs():
    auth = _authority_cached()
    members = {path: head._bound_read(path, auth["newFiles"][path]) for path in head.PACKET_FILES}
    after = {
        path: head._bound_read(path, auth["changedFiles"][path]["afterSha256"])
        for path in head.INDEX_BEFORE_SHA256
    }
    before = {path: head._undo_this_layer(path, after[path]) for path in after}
    kept = {path: head._bound_read(path, head.KEPT_SHA256[path]) for path in head.KEPT_SHA256}
    return members, before, after, kept


def test_e1_live_passes():
    """CONTRACT_309 sections 3i and 4: E1 over the live kit, index docs and kept bytes passes."""
    members, before, after, kept = _e1_inputs()
    assert head.check_linux_probe_kit_data(members, before, after, kept) is None  # operator-stated
    head.validate_linux_probe_kit_data()  # operator-stated (passes on the era inputs)


@pytest.mark.parametrize("which", [0, 1], ids=["kept-first", "kept-second"])
def test_e1_refuses_a_changed_kept_byte(which):
    """CONTRACT_309 section 3i: one changed byte of either kept file is refused."""
    members, before, after, kept = _e1_inputs()
    path = sorted(kept)[which]
    kept[path] = _flip(kept[path])
    with pytest.raises(ValueError, match=re.escape(MSG_E1_KEPT)):  # operator-stated; CONTRACT_309 section 3i
        head.check_linux_probe_kit_data(members, before, after, kept)


# =========================================================================================================
# Part 5: the head and its authority (CONTRACT_309 sections 1 and 4).
# =========================================================================================================


def test_authority_members_and_k0_absences():
    """CONTRACT_309 section 4: the authority's members; no productPackets (K 0)."""
    auth = _authority()
    # operator-stated (the authority's members)
    assert set(auth) == {
        "schemaVersion", "authorityPacket", "acceptedBase", "baselinePackets", "packetSha256",
        "changedFiles", "newFiles", "validatorNormalizedSha256",
    }
    assert "productPackets" not in auth  # CONTRACT_309 section 4 (No productPackets, K 0)
    assert "productComparators" not in auth  # operator-stated (K = 0)
    assert auth["authorityPacket"] == NEW_PACKET_ID  # operator-stated; MET-027 YAML
    assert auth["acceptedBase"] == BASE_COMMIT  # CONTRACT_309 section 0; operator-stated (the base commit)
    assert len(auth["baselinePackets"]) == BASE_PACKET_COUNT  # CONTRACT_309 section 1 (337)
    assert NEW_PACKET_ID not in auth["baselinePackets"]  # CONTRACT_309 section 1 (the base's packets)
    # CONTRACT_309 section 4 (newFiles: every kit file, the two checker files, the head test, 309.json)
    assert set(KIT_FILES) | {CHECKER, CHECKER_TEST, HEAD_TEST, HUNK_RECORD} <= set(auth["newFiles"])
    assert set(INDEX_DOCS) <= set(auth["changedFiles"])  # CONTRACT_309 section 4; operator-stated names
    for path in INDEX_DOCS:
        # operator-stated (changedFiles entries)
        assert {"beforeSha256", "afterSha256", "reverseHunks"} <= set(auth["changedFiles"][path])
    assert set(head.INDEX_BEFORE_SHA256) == set(INDEX_DOCS)  # operator-stated
    assert set(head.INDEX_AFTER_SHA256) == set(INDEX_DOCS)  # operator-stated


def test_catalog_peels_to_the_authority_era_catalog():
    """CONTRACT_309 section 1: the current catalog peels to the authority's baselinePackets ids."""
    assert head.NEW_PACKET == NEW_PACKET_ID  # operator-stated; MET-027 YAML
    era = head.historical_catalog(_catalog())
    assert set(era) == set(_authority_cached()["baselinePackets"])  # operator-stated (the era catalog)
    assert len(era) == BASE_PACKET_COUNT  # CONTRACT_309 section 1 (337)
    assert NEW_PACKET_ID not in era  # operator-stated (returned without NEW_PACKET)


def test_catalog_refuses_one_id_less():
    """CONTRACT_309 section 1: the current catalog less one id is refused."""
    packets = _catalog()
    victim = next(name for name in sorted(packets) if name != head.NEW_PACKET)
    del packets[victim]
    with pytest.raises(ValueError, match=re.escape(MSG_CATALOG)):  # operator-stated
        head.historical_catalog(packets)


def test_validate_met_027_over_the_current_catalog():
    """CONTRACT_309 section 4: the head's whole check passes given the current catalog."""
    head.validate_met_027(_catalog())  # operator-stated (V1, E1, E2, E3, V4, V6 and the canonical hunks)


def _v1_files():
    return {path: _era(path) for path in head.PACKET_FILES}


def test_v1_live_passes():
    """CONTRACT_309 section 4: V1 over the live packet files passes."""
    assert head.check_packet_files(_v1_files()) is None  # operator-stated
    head.validate_packet_files()  # operator-stated


def test_v1_refuses_a_changed_byte():
    """CONTRACT_309 section 4: V1 refuses a packet file's changed byte."""
    files = _v1_files()
    files[CHECKER] = _flip(files[CHECKER])
    with pytest.raises(ValueError, match=re.escape(MSG_V1_BYTES + CHECKER)):  # operator-stated
        head.check_packet_files(files)


def test_v1_refuses_a_missing_file():
    """CONTRACT_309 section 4: V1 refuses a missing packet file."""
    files = _v1_files()
    del files[README]
    with pytest.raises(ValueError, match=re.escape(MSG_V1_SET)):  # operator-stated
        head.check_packet_files(files)


def _manifest_mutation(kind):
    raw = _bound_manifest_raw()
    doc = json.loads(raw)
    files = doc["files"]
    if isinstance(files, dict):
        key = next(k for k in sorted(files) if _kit_path(k) == README)
        if kind == "left-out":
            del files[key]
            return _dump_like(raw, doc)
        entry = files[key]
    else:
        position = next(i for i, e in enumerate(files) if _kit_path(e["path"]) == README)
        if kind == "left-out":
            del files[position]
            return _dump_like(raw, doc)
        entry = files[position]
    if kind == "digest":
        value = entry["sha256"]
        entry["sha256"] = value[:-1] + ("0" if value[-1] != "0" else "1")
    else:
        entry["bytes"] = entry["bytes"] + 1
    return _dump_like(raw, doc)


def _bound_manifest_raw():
    return head._bound_read(KIT_MANIFEST, _authority_cached()["newFiles"][KIT_MANIFEST])


E1_CASES = [
    ("new-file-missing", None, MSG_E1_NEW),
    ("manifest-left-out", None, MSG_E1_MANIFEST),
    ("manifest-digest", None, MSG_E1_MANIFEST),
    ("manifest-size", None, MSG_E1_MANIFEST),
    ("new-file-byte", None, MSG_E1_NEW_BYTES),
    ("before-not-base", 0, MSG_E1_BEFORE),
    ("before-not-base", 1, MSG_E1_BEFORE),
    ("before-not-base", 2, MSG_E1_BEFORE),
    ("after-changed", 0, MSG_E1_AFTER),
    ("after-changed", 1, MSG_E1_AFTER),
    ("after-changed", 2, MSG_E1_AFTER),
]


@pytest.mark.parametrize("kind,doc,message", E1_CASES, ids=[f"{k}-{d}" for k, d, _m in E1_CASES])
def test_e1_refuses_each_mutation(kind, doc, message):
    """CONTRACT_309 sections 3h and 4: E1 refuses each one-sided mutation with its message."""
    members, before, after, kept = _e1_inputs()
    if kind == "new-file-missing":
        del members[README]
    elif kind == "manifest-left-out":
        members[KIT_MANIFEST] = _manifest_mutation("left-out")
    elif kind == "manifest-digest":
        members[KIT_MANIFEST] = _manifest_mutation("digest")
    elif kind == "manifest-size":
        members[KIT_MANIFEST] = _manifest_mutation("size")
    elif kind == "new-file-byte":
        members[CHECKER] = _flip(members[CHECKER])
    elif kind == "before-not-base":
        before[INDEX_DOCS[doc]] = _flip(before[INDEX_DOCS[doc]])
    else:
        after[INDEX_DOCS[doc]] = _flip(after[INDEX_DOCS[doc]])
    with pytest.raises(ValueError, match=re.escape(message)):  # operator-stated (E1's messages)
        head.check_linux_probe_kit_data(members, before, after, kept)


def _e2_inputs():
    auth = _authority()
    files = {path: _era(path) for path in head.BASE_FILES}
    return files, auth["changedFiles"], auth["newFiles"]


def _base_choice():
    return next(path for path in sorted(head.BASE_FILES) if not _closed(path))


def test_e2_live_passes():
    """CONTRACT_309 section 4: E2 (the base files keep their bytes) passes."""
    files, changed, new = _e2_inputs()
    assert head.check_base_files(files, changed, new) is None  # operator-stated
    head.validate_base_files()  # operator-stated


def test_e2_refuses_a_changed_base_byte():
    """CONTRACT_309 section 4: E2 refuses a base file's changed byte."""
    files, changed, new = _e2_inputs()
    path = _base_choice()
    files[path] = _flip(files[path])
    with pytest.raises(ValueError, match=re.escape(MSG_E2_BYTES)):  # operator-stated
        head.check_base_files(files, changed, new)


def test_e2_refuses_a_base_file_named_in_changed():
    """CONTRACT_309 section 4: E2 refuses a base file named in changedFiles."""
    files, changed, new = _e2_inputs()
    changed = dict(changed)
    changed[_base_choice()] = copy.deepcopy(changed[INDEX_DOCS[0]])
    with pytest.raises(ValueError, match=re.escape(MSG_E2_CHANGED)):  # operator-stated
        head.check_base_files(files, changed, new)


def _e3_inputs():
    auth = _authority()
    record = json.loads(_record_raw())
    changed = auth["changedFiles"]
    befores = {
        path: head._undo_this_layer(path, head._bound_read(path, changed[path]["afterSha256"]))
        for path in head.ERRATA_LINES
        if path in changed
    }
    return record["classes"], changed, befores


def _to_other(node):
    if isinstance(node, dict):
        if node and all(key in HUNK_CLASS_NAMES + ("other",) for key in node) and all(
            isinstance(value, int) for value in node.values()
        ):
            node["other"] = node.get("other", 0) + 1
            return True
        for key in sorted(node):
            value = node[key]
            if isinstance(value, str) and value in HUNK_CLASS_NAMES:
                node[key] = "other"
                return True
            if _to_other(value):
                return True
        return False
    if isinstance(node, list):
        for position, value in enumerate(node):
            if isinstance(value, str) and value in HUNK_CLASS_NAMES:
                node[position] = "other"
                return True
            if _to_other(value):
                return True
    return False


def test_e3_live_passes():
    """CONTRACT_309 section 4 and erratum-3: E3 over the live record passes."""
    classes, changed, befores = _e3_inputs()
    assert head.check_errata(classes, changed, befores) is None  # operator-stated
    head.validate_errata()  # operator-stated


def test_e3_refuses_other_outside_the_named_files():
    """CONTRACT_309 erratum-3 (H1): an other class on a changed file outside ERRATA_LINES is refused."""
    classes, changed, befores = _e3_inputs()
    classes = copy.deepcopy(classes)
    done = False
    for path in sorted(classes):
        if path in head.ERRATA_LINES or path not in changed or _closed(path):
            continue
        if _to_other(classes[path]):
            done = True
            break
    assert done  # CONTRACT_309 section 4 (the changed files outside the errata spans: index docs, rider)
    with pytest.raises(ValueError, match=re.escape(MSG_E3_OTHER)):  # operator-stated
        head.check_errata(classes, changed, befores)


def _v4_inputs():
    return _era(head.REGISTRY_PATH), {head.PACKET_BRIEF: _era(head.PACKET_BRIEF)}


def test_v4_live_passes():
    """CONTRACT_309 section 5 (the rider): V4 passes on the live registry."""
    raw, briefs = _v4_inputs()
    assert head.check_registry(raw, briefs) is None  # operator-stated
    head.validate_registry()  # operator-stated


def test_v4_refuses_one_more_packet_rider():
    """CONTRACT_309 section 5: a registry with one more MET-027/packet rider is refused."""
    raw, briefs = _v4_inputs()
    doc = json.loads(raw)
    rider = NEW_PACKET_ID + "/packet"  # CONTRACT_309 section 5 (the rider MET-027/packet)

    def add(node):
        if isinstance(node, list):
            for item in list(node):
                if item == rider or (isinstance(item, dict) and rider in list(item.values())):
                    node.append(copy.deepcopy(item))
                    return True
            return any(add(item) for item in node)
        if isinstance(node, dict):
            return any(add(value) for value in node.values())
        return False

    assert add(doc)  # CONTRACT_309 section 5 (the rider MET-027/packet stands in the registry)
    with pytest.raises(ValueError, match=re.escape(MSG_V4)):  # operator-stated
        head.check_registry(_dump_like(raw, doc), briefs)


def _v6_args(raw):
    auth = _authority_cached()
    live = json.loads(_record_raw())
    classify = head._era_rule(head.READER_PATH, head.READER_NAME).classify
    context = head._v24_context(auth, live["hunkClassContext"])
    return raw, auth["changedFiles"], dict(_afters_cached()), classify, context, head.HUNK_RULE_SHA256


def test_v6_context_values_k0():
    """CONTRACT_309 section 4 (K = 0): the record's steps [1, 1] and countPairs []."""
    context = json.loads(_record_raw())["hunkClassContext"]
    assert _find_values(context, "steps") == [[1, 1]]  # operator-stated (K = 0)
    assert _find_values(context, "countPairs") == [[]]  # operator-stated (K = 0)


def test_v6_live_passes():
    """CONTRACT_309 section 4: V6 over the live hunk-class record passes."""
    assert head.check_hunk_record(*_v6_args(_record_raw())) is None  # operator-stated
    head.validate_hunk_record()  # operator-stated


def test_v6_refuses_changed_steps():
    """CONTRACT_309 section 4: V6 refuses the record when its steps change."""
    raw = _record_raw()
    doc = json.loads(raw)
    assert _set_key(doc["hunkClassContext"], "steps", [1, 2])  # operator-stated (steps in the context)
    with pytest.raises(ValueError, match=re.escape(MSG_V6_CONTEXT)):  # operator-stated
        head.check_hunk_record(*_v6_args(_dump_like(raw, doc)))
