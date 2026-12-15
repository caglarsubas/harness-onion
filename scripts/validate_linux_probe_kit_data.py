#!/usr/bin/env python3
"""Validate the Linux probe kit's data folder linux-probe-kit/ (MET-027; LPK-2a; CONTRACT_309 r3 with its errata, 3c).

Default mode reads only the kit folder and the pinned interface contract and runs every check but the filled one.
`--filled DIR` mode reads only DIR (a filled copy of the kit folder's JSON files), the kit folder and the pinned
interface contract: it runs the form, digest and static-rule checks over the kit, checks each filled value's type,
pattern and refuse list, that a slot has one value wherever it is used, that no envelope-sourced or binding-sourced
slot was filled and each rule's commandDigest.
It prints refusal codes, counts, each rule's commandDigest and the names of the two binding slots, which are open on
purpose, never a filled value. The checker fills nothing and writes nothing.
"""
from __future__ import annotations

import ast
import hashlib
import ipaddress
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KIT_DIR = "linux-probe-kit"
INTERFACE_PATH = "architecture/linux-probe-interface/v1/probe-interface.json"
INTERFACE_SHA256 = "8c630b41bed90cd10781edc66ba122d2c4caf06fbf5adfaa2be996e3d90233be"
RULE_SCHEMA = "planeon.internal.linux-probe-kit-rule/v1"

# The closed per-case constants (3a): id, label (d876474d), resourceClass (Z-1), hold, upstream, enabled, and the
# relayed names in 9a2fa570's order. A change of any of them is a hub word and a content review.
CASES = (
    ("HOST_ISOLATION_NEGATIVES", "NO_CLUSTER_API", "ZERO_RESOURCE", None, "NONE", True,
     ("ipv4-denied", "ipv6-denied", "dns-denied", "loopback-denied", "descendants-denied", "warm-roots-hidden",
      "credentials-hidden", "sockets-denied", "packet-immutable")),
    ("LINUX_TARGET_BUILD", "NO_CLUSTER_API", "ZERO_RESOURCE", None, "NONE", True,
     ("target-local-build", "native-dependencies", "linux-executable", "cache-pinned", "sbom-pinned",
      "no-downloads")),
    ("FULL_PREDECESSOR_REGRESSION", "NO_CLUSTER_API", "ZERO_RESOURCE", None, "NONE", True,
     ("full-inventory", "all-suites-executed", "no-deselection", "no-skip-or-xfail")),
    ("CONTROL_CONTAINER_STARTUP", "NO_CLUSTER_API", "ZERO_RESOURCE", "DEFERRED_KAP", "DEFERRED_KAP", False,
     ("standalone-started", "health-ready", "no-downloads", "telemetry-disabled")),
    ("POSTGRES_MIGRATION_AND_RLS", "UNKNOWN", "UNKNOWN", "DEFERRED_LABEL", "DEFERRED_LABEL", False,
     ("forward-migration", "idempotent-migration", "cross-tenant-denied", "fixture-only")),
    ("DURABLE_RESTART", "UNKNOWN", "UNKNOWN", "DEFERRED_LABEL", "DEFERRED_LABEL", False,
     ("restart-completed", "records-persisted", "tenant-boundaries-preserved")),
    ("ARBITRARY_NON_ROOT_UID", "UNKNOWN", "UNKNOWN", "DEFERRED_LABEL", "DEFERRED_LABEL", False,
     ("arbitrary-nonroot-uid", "capabilities-dropped", "seccomp-enforced", "no-fixed-home")),
    ("READ_ONLY_ROOT_FILESYSTEM", "UNKNOWN", "UNKNOWN", "DEFERRED_LABEL", "DEFERRED_LABEL", False,
     ("root-read-only", "declared-volumes-only", "no-privilege-escalation")),
    ("KUBERNETES_SMOKE", "RESOURCE_BEARING", "RESOURCE_BEARING", "DEFERRED_KAP", "DEFERRED_KAP", False,
     ("namespace-pinned", "quota-pinned", "admission-enforced", "readiness-passed", "run-labelled-cleanup")),
    ("DEFAULT_DENY_NETWORK", "UNKNOWN", "UNKNOWN", "DEFERRED_LABEL", "DEFERRED_LABEL", False,
     ("undeclared-egress-denied", "metadata-denied", "proxy-only", "policy-not-bypassable")),
)
CASE_IDS = tuple(case[0] for case in CASES)
NAMES = {case[0]: case[6] for case in CASES}
ENABLED_SET = frozenset({"HOST_ISOLATION_NEGATIVES", "LINUX_TARGET_BUILD", "FULL_PREDECESSOR_REGRESSION"})
UPSTREAM_TOKENS = ("NONE", "DEFERRED_KAP", "DEFERRED_LABEL")
LABEL_CLASS = {"NO_CLUSTER_API": "ZERO_RESOURCE", "RESOURCE_BEARING": "RESOURCE_BEARING", "UNKNOWN": "UNKNOWN"}
EMPTY_SHA256 = "37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570"
# Each case's command table and attempts, closed by the sha256 of their canonical serialization (3a).
COMMAND_TABLE_SHA256 = {
    "HOST_ISOLATION_NEGATIVES": "dd9649776157e562b4f492ee4402ecae380df50499c71cf89c7195bcd79db3f3",
    "LINUX_TARGET_BUILD": "20e54c3b98c51483477f416b307049f6313c76c2e0bb7bcc28ad65f6ecdc57e7",
    "FULL_PREDECESSOR_REGRESSION": "ced0e9f12a9bc591e0ca722a1b91a93d960dcdba30c1c769d75bbaabd521e9ca",
}
ATTEMPTS_SHA256 = {"HOST_ISOLATION_NEGATIVES": "81d61b213503336f348da0c345302b57716cbb12cfdae9cf49a4325ebedae691"}
# F-R5-1 (ORC 461cae2a): the frame's and the ten helpers' bytes, pinned; any byte change needs a checker edit.
FRAME_PATH = "helpers/probe_frame.py"
FRAME_SHA256 = "6cb154eceaee2168b801215c892c9bce7408253c8f43e0ef12c2f08f704f8ebb"
HELPER_SHA256 = {
    "ARBITRARY_NON_ROOT_UID":
        "798a956bf55fc3075a36583a0bb898437c29d0a90b40c8396e26daffe4b89919",
    "CONTROL_CONTAINER_STARTUP":
        "aa7bd27675fd6ff6aaba6fc867f398ece00e121124c283183c1975778a63f7c6",
    "DEFAULT_DENY_NETWORK":
        "ab459dd7917550fe03ea6f0ff6d90db6d0fd9be592e483f62afd323454877adc",
    "DURABLE_RESTART":
        "7f16de586e967aaf1318c684342c44654c8da032bd8eb9cbc70145707deb949e",
    "FULL_PREDECESSOR_REGRESSION":
        "05789494968f353266188ff53a69e8fdc59c58201e65d49fdc639c66057304e3",
    "HOST_ISOLATION_NEGATIVES":
        "629d92edb9deee805364473d9dbbafdae442c53ec88cb6f916f6cd5c9ec4caa7",
    "KUBERNETES_SMOKE":
        "a45629df24521d9c3bd713e016e534e8be050409ff3480b73e43795f9c7b7434",
    "LINUX_TARGET_BUILD":
        "099bcdb5435d2b6014d37fee152d8b445f42dfa56328c7b0e73e622ff4c41b6f",
    "POSTGRES_MIGRATION_AND_RLS":
        "a79f3f0f25253fe23f56a40e7830fe93f90620f63a5bb348f9797ab188c9c954",
    "READ_ONLY_ROOT_FILESYSTEM":
        "1e39f7819a0ca238bfb75e629b57f1d7d52476d5ff752adbf38d5a395fffacb4",
}
FIXED_READS = (("proc-status", "/proc/<pid>/status"), ("proc-mountinfo", "/proc/<pid>/mountinfo"),
               ("proc-cgroup", "/proc/<pid>/cgroup"), ("resolv-conf", "/etc/resolv.conf"))
READ_SLOTS = {
    "HOST_ISOLATION_NEGATIVES": (("warm-root", "warmRootPath"), ("credential", "credentialPath"),
                                 ("packet", "packetPath")),
    "LINUX_TARGET_BUILD": (("toolchain", "toolchainPath"), ("cache-manifest", "cacheManifestPath")),
    "FULL_PREDECESSOR_REGRESSION": (("suite-inventory", "suiteInventoryPath"),),
}
RULE_KEYS = frozenset({"schemaVersion", "caseId", "axis", "path", "label", "resourceClass", "hold", "enabled",
                       "upstream", "helper", "argv", "commands", "attempts", "reads", "observes", "match", "limits"})
MATCH_KEYS = frozenset({"members", "method", "operation", "path", "requestsPerConnection", "namespace", "runNonce",
                        "endpointId", "architecture", "probeDigest", "commandDigest"})
ATTEMPT_FIELDS = {"tcp4": ("address", "port"), "tcp6": ("address", "port"), "udp-dns": ("resolverAddress", "name"),
                  "unix": ("path",)}

PATH_PATTERN = r"^/(?:[A-Za-z0-9._@+-]+/)*[A-Za-z0-9._@+-]+$"
NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
DIGEST_PATTERN = r"^sha256:[0-9a-f]{64}$"
ID_PATTERN = r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$"
OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
V4_PATTERN = r"^" + OCTET + r"(?:[.]" + OCTET + r"){3}$"
V6_PATTERN = r"^[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}$"
ADDRESS_PATTERN = r"^(?:" + OCTET + r"(?:[.]" + OCTET + r"){3}|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})$"
ADDRESS_VERSIONS = {V4_PATTERN: (4,), V6_PATTERN: (6,), ADDRESS_PATTERN: (4, 6)}
DNS_PATTERN = r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:[.][a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
QUANTITY_PATTERN = r"^[1-9][0-9]{0,14}$"
CPU_PATTERN = r"^[1-9][0-9]{0,5}m?$"
MILLICPU_PATTERN = r"^[1-9][0-9]{0,5}m$"  # erratum-7 M4: profile v2 takes a container's cpu in this form only
BINDING_PATTERN = r"^[a-z0-9](?:[a-z0-9.-]{0,62})$"  # profile v2's form of a label value
IMAGE_PATTERN = r"^[a-z0-9][a-z0-9.:/-]*@sha256:[0-9a-f]{64}$"
ECHO_PATTERN = r"^probe=[a-z0-9][a-z0-9.:/-]*@sha256:[0-9a-f]{64}$"
ARCH_PATTERN = r"^(?:amd64|arm64)$"
SETUP = "operator setup"
N3_WORDS = ("docker", "podman", "containerd", "crictl", "nerdctl", "buildah", "runc")
N3_PATHS = ("/run/containerd", "/var/run/docker.sock")
N3_REFUSE = "N3"


def _slot(name, kind, role, source=SETUP, pattern=None, refuse=False):
    entry = {"name": name, "type": kind, "role": role, "source": source}
    if pattern is not None:
        entry["pattern"] = pattern
    if refuse:
        entry["refuse"] = N3_REFUSE
    return entry


# The typed slot catalogue (3g), closed here without its usedBy lists, which the checker computes.
SLOT_CATALOGUE = {entry["name"]: entry for entry in (
    [_slot("interpreterPath", "path", "WORKER", pattern=PATH_PATTERN),
     _slot("workDir", "path", "WORKER", pattern=PATH_PATTERN)]
    + [_slot("helperPath%02d" % n, "path", "WORKER", pattern=PATH_PATTERN) for n in range(1, 11)]
    + [_slot(name, "path", "WORKER", pattern=PATH_PATTERN) for name in (
        "warmRootPath", "credentialPath", "packetPath", "descendantProbePath", "unixSocketPath", "suiteInventoryPath",
        "suiteCollectPath", "suiteRunnerPath")]
    + [_slot(name, "path", "WORKER", pattern=PATH_PATTERN, refuse=True) for name in (
        "toolchainPath", "cacheManifestPath", "toolchainBuildPath", "toolchainInspectPath", "buildRecipePath")]
    + [_slot("egressAddress4", "string", "WORKER", pattern=V4_PATTERN),
       _slot("egressAddress6", "string", "WORKER", pattern=V6_PATTERN),
       _slot("loopbackAddress", "string", "WORKER", pattern=V4_PATTERN),
       _slot("resolverAddress", "string", "WORKER", pattern=ADDRESS_PATTERN),
       _slot("egressPort", "integer", "WORKER"), _slot("loopbackPort", "integer", "WORKER"),
       _slot("dnsProbeName", "string", "WORKER", pattern=DNS_PATTERN)]
    + [_slot("namespace", "string", "PLAN", "plan:namespace", ID_PATTERN),
       _slot("endpointId", "string", "PLAN", "plan:endpointId", ID_PATTERN),
       _slot("architecture", "string", "PLAN", "plan:target.architecture", ARCH_PATTERN),
       _slot("runLabel", "string", "PLAN", SETUP, ID_PATTERN),
       _slot("runNonce", "string", "PLAN", "envelope:nonce", ID_PATTERN),
       _slot("bindingRunNonce", "string", "PLAN", "binding:runNonce", BINDING_PATTERN),
       _slot("bindingTenantId", "string", "PLAN", "binding:tenantId", BINDING_PATTERN)]
    + [_slot("commandDigest%02d" % n, "digest", "PLAN", "plan:probes.%s.commandDigest" % CASE_IDS[n - 1],
             DIGEST_PATTERN) for n in range(1, 11)]
    + [_slot("metadataCidr", "cidr", "CLUSTER"), _slot("quotaPods", "integer", "CLUSTER"),
       _slot("quotaCpu", "string", "CLUSTER", pattern=CPU_PATTERN),
       _slot("limitCpu", "string", "CLUSTER", pattern=MILLICPU_PATTERN)]
    + [_slot(name, "string", "CLUSTER", pattern=QUANTITY_PATTERN) for name in (
        "quotaMemory", "quotaEphemeralStorage", "limitMemory", "limitEphemeralStorage", "fixtureVolumeSizeLimit")]
    + [_slot("fixtureSchemaDigest", "digest", "CLUSTER", pattern=DIGEST_PATTERN),
       _slot("fixtureMigrationsDigest", "digest", "CLUSTER", pattern=DIGEST_PATTERN),
       _slot("preloadImages", "list", "CLUSTER", pattern=IMAGE_PATTERN),
       _slot("postgresImage", "string", "REGISTRY", pattern=IMAGE_PATTERN),
       _slot("postgresContainersEcho", "string", "REGISTRY", pattern=ECHO_PATTERN)])}
SLOT_ROLES = ("WORKER", "CLUSTER", "REGISTRY", "PLAN")
SLOT_TYPES = ("path", "digest", "integer", "cidr", "string", "list")
SCALAR_SECTIONS = ("argv", "commands", "attempts", "reads")
FRAME_FILES = ("rule.json", "observation.json")
# Erratum-7 M5: the two slots that stay open at setup; the Pod's creator fills them from the run profile's binding.
OPEN_SLOTS = ("bindingRunNonce", "bindingTenantId")
WORKLOAD_LABELS = {"planeon.ai/run-nonce": {"slot": "bindingRunNonce"},
                   "planeon.ai/tenant-id": {"slot": "bindingTenantId"}}
# Erratum-7 M4: the container's requests equal its limits, by the same three slots.
WORKLOAD_QUANTITIES = {"cpu": {"slot": "limitCpu"}, "memory": {"slot": "limitMemory"},
                       "ephemeral-storage": {"slot": "limitEphemeralStorage"}}
WORKLOAD_USER = 10001  # a later image packet may replace it
MATCH_SLOTS = {"namespace": "namespace", "runNonce": "runNonce", "endpointId": "endpointId",
               "architecture": "architecture"}
# The sha256 of the canonical sorted list of [slot, file#pointer] uses over the kit's JSON files.
SLOT_USES_SHA256 = "1a93759af330cd3fc29fd6834d609bc68d49adeee8a9d4b395b97b44e18e2845"

KIT_FILES = tuple(sorted(
    ["rules/%s.json" % case for case in CASE_IDS] + ["helpers/%s.py" % case.lower() for case in CASE_IDS]
    + ["helpers/probe_frame.py", "helpers/manifest.json", "cluster/namespace.json", "cluster/resource-quota.json",
       "cluster/limit-range.json", "cluster/service-account.json", "cluster/network-policy.json",
       "cluster/admission.json", "cluster/workloads/postgres-fixture.json", "fixtures/postgres/fixture.json",
       "kubernetes-target/target.json", "slots.json", "kit-manifest.json", "README.md"]))
LPK1_RECORDS = {
    "architecture/admission-semantics-v4/status.json":
        "f2557234c7cb48f6b36c206a0730e6c7bf501fb6cc3d444e323afb9b6e2e78d4",
    "architecture/admission-semantics-v4/admission-manifests/planeon-a2.json":
        "92c21612304cb704d13b506c1ae885d62a47c01f0ed0d284affe563aa1868e32",
    "architecture/proxy-profile-v2/status.json": "950810f369e10e89224cd712d7eba2864b664ef5184152fe886a6b9351d9f685",
    "architecture/proxy-profile-v2/profile.schema.json":
        "e5ef3c3d112bce97d94da4b465b52feb69935a144f26dd711440acd6c67ad592",
}

# The static rules of 3b (deny by default), as closed constants.
HELPER_MODULES = {
    "json": frozenset({"dumps", "loads"}),
    "re": frozenset({"fullmatch", "search", "findall", "escape"}),
    "hashlib": frozenset({"sha256"}),
    "typing": frozenset({"Any", "Dict", "List", "Mapping", "Optional", "Sequence", "Tuple"}),
    "dataclasses": frozenset({"dataclass", "field"}),
    "enum": frozenset({"Enum"}),
    "collections": frozenset({"Counter", "OrderedDict"}),
    "itertools": frozenset({"chain", "islice"}),
    "stat": frozenset({"S_IMODE", "S_ISDIR", "S_ISLNK", "S_ISREG", "S_IWGRP", "S_IWOTH", "S_IWUSR"}),
    "errno": frozenset({"errorcode"}),
}
PROBE_FRAME_NAMES = frozenset({"run_command", "attempt", "read_path", "read_work", "Observation", "NOT_OBSERVED",
                               "main"})
# F-R4-1: a helper imports only these from the frame; the four frame functions reach it only through the source.
HELPER_FRAME_NAMES = frozenset({"Observation", "NOT_OBSERVED", "main"})
GUARDED = ("read_path", "read_work", "run_command", "attempt")
GUARD_HOLDER = "OWN_CONTEXT = {\"context\": None}\n"
GUARD_REGISTER = "OWN_CONTEXT[\"context\"] = context\n"
GUARD_TEST = "if context is None or context is not OWN_CONTEXT[\"context\"]:\n    raise SystemExit(6)\n"
FRAME_MODULES = dict(HELPER_MODULES)
FRAME_MODULES.update({
    "os": frozenset({"open", "read", "write", "close", "fstat", "getpid", "O_RDONLY", "O_WRONLY", "O_CREAT",
                     "O_EXCL", "O_NOFOLLOW", "O_DIRECTORY", "O_CLOEXEC", "O_NONBLOCK"}),
    "subprocess": frozenset({"Popen", "PIPE", "DEVNULL", "STDOUT", "TimeoutExpired"}),
    "select": frozenset({"select"}),
    "socket": frozenset({"socket", "AF_INET", "AF_INET6", "AF_UNIX", "SOCK_STREAM", "SOCK_DGRAM", "timeout"}),
    "time": frozenset({"monotonic"}),
    "argparse": frozenset({"ArgumentParser"}),
})
_WALK = ("os.open", "os.close", "os.O_RDONLY", "os.O_DIRECTORY", "os.O_NOFOLLOW", "os.O_CLOEXEC", "os.fstat",
         "re.fullmatch")
# The needs table (3b-1 with erratum-1) as bindings: each dotted name, and the frame functions that may use it.
FRAME_BINDINGS = {}
for _function, _names in (
        ("main", ("argparse.ArgumentParser", "json.loads", "json.dumps", "hashlib.sha256")),
        ("make_workdir", _WALK + ("stat.S_ISDIR",)),
        ("read_path", _WALK + ("os.O_NONBLOCK", "os.getpid", "os.read", "stat.S_IMODE", "stat.S_ISREG",
                               "stat.S_ISDIR", "hashlib.sha256", "errno.errorcode")),
        ("read_work", ("re.fullmatch", "os.open", "os.O_RDONLY", "os.O_NONBLOCK", "os.O_NOFOLLOW", "os.O_CLOEXEC",
                       "os.fstat", "stat.S_ISREG", "os.read", "os.close")),
        ("write_work", ("re.fullmatch", "os.open", "os.O_WRONLY", "os.O_CREAT", "os.O_EXCL", "os.O_NOFOLLOW",
                        "os.O_CLOEXEC", "os.write", "os.close")),
        ("run_command", ("subprocess.Popen", "subprocess.DEVNULL", "subprocess.PIPE", "subprocess.STDOUT",
                         "subprocess.TimeoutExpired", "time.monotonic", "select.select", "os.read",
                         "hashlib.sha256")),
        ("attempt", ("socket.socket", "socket.AF_INET", "socket.AF_INET6", "socket.AF_UNIX", "socket.SOCK_STREAM",
                     "socket.SOCK_DGRAM", "socket.timeout", "errno.errorcode"))):
    for _name in _names:
        FRAME_BINDINGS.setdefault(_name, set()).add(_function)
FRAME_BINDINGS = {name: frozenset(functions) for name, functions in FRAME_BINDINGS.items()}
FRAME_FUNCTIONS = ("main", "make_workdir", "read_path", "read_work", "write_work", "run_command", "attempt")
FRAME_CALLS = {"main": frozenset({"make_workdir", "read_work", "write_work"})}
FRAME_REFERENCES = {"main": frozenset({"run_command", "attempt", "read_path", "read_work"})}
FRAME_BUILTINS = frozenset({"str", "int", "min", "len", "bytes", "dict", "ValueError", "SystemExit", "OSError",
                            "FileExistsError"})
FRAME_CALLABLE = frozenset({"str", "int", "min", "len", "bytes", "ValueError", "SystemExit"})
# The closed AST node types (STATIC_NODE): each list is what the live files use, nothing wider (ORC 3c20c79e).
HELPER_NODES = frozenset((
    "Assign Attribute BoolOp Call Compare Constant Dict Eq Expr FunctionDef If IfExp Import ImportFrom Is IsNot List "
    "Load Module Name Or Return Slice Store Subscript alias arg arguments keyword").split())
FRAME_NODES = frozenset((
    "Add And Assign Attribute AugAssign BinOp BitOr BoolOp Break Call Compare Constant Continue Dict Eq ExceptHandler "
    "Expr For FunctionDef Gt GtE If IfExp Import In Is IsNot List ListComp Load Lt LtE Module Name Not NotEq Or Raise "
    "Return Slice Store Sub Subscript Try Tuple USub UnaryOp While alias arg arguments comprehension keyword").split())
COMPREHENSIONS = ("ListComp", "SetComp", "DictComp", "GeneratorExp")
UNRESOLVED_BINDINGS = tuple(getattr(ast, name) for name in (
    "MatchAs", "MatchStar", "MatchMapping", "Global", "Nonlocal",
    "TypeAlias", "NamedExpr") if hasattr(ast, name))
HELPER_BUILTINS = frozenset({"len"})
POPEN_KEYWORDS = {"stdin": "subprocess.DEVNULL", "stdout": "subprocess.PIPE", "stderr": "subprocess.STDOUT",
                  "env": "ENV", "close_fds": True, "cwd": "workDir"}
POPEN_NAMES = frozenset({"wait", "kill", "poll", "returncode", "stdout"})
POPEN_STDOUT_NAMES = frozenset({"fileno", "close"})
SOCKET_NAMES = frozenset({"settimeout", "connect_ex", "sendto", "recvfrom", "close"})
FRAME_OBJECT_NAMES = frozenset({"split", "replace", "startswith", "decode", "encode", "hexdigest", "update", "append",
                                "splitlines", "join", "group", "add_argument", "parse_args", "st_mode", "st_uid",
                                "st_gid", "st_size", "st_nlink", "errno", "work_dir"})
HELPER_OBJECT_NAMES = frozenset({"hexdigest", "hex"})
SOURCE_KINDS = frozenset({"command", "attempt", "read", "work", "cluster"})
REFUSED_CALLS = frozenset({"__import__", "eval", "exec", "compile", "getattr", "setattr", "delattr", "globals",
                           "locals", "vars"})
REFUSED_NAMES = frozenset({"sys", "modules", "builtins", "__builtins__"})
HELPER_REFUSED = frozenset({"open", "os", "socket"})
REFUSED_MODULES = ("importlib", "ctypes", "multiprocessing", "asyncio", "threading", "pty", "ssl", "http", "urllib",
                   "ftplib", "smtplib", "socketserver", "xmlrpc", "telnetlib", "imaplib", "poplib", "pickle",
                   "marshal", "runpy", "shutil", "tempfile", "io", "pathlib")
VERDICT_TOKENS = ("PASS", "FAIL", "NOT_RUN_ENV_UNAVAILABLE")
VERDICT_KEYS = frozenset({"status", "statuses", "checks", "verdict", "result"})
HOST_PATTERNS = (
    r"(?<![0-9A-Za-z.])[0-9]{1,3}(?:[.][0-9]{1,3}){3}(?![0-9A-Za-z.])",
    r"(?<![0-9A-Za-z:])[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![0-9A-Za-z:])",
    r"::[0-9A-Fa-f]{1,4}(?![0-9A-Za-z])",
    r"(?i)localhost", r"(?i)bind-address", r"(?i)advertise-address", r"(?<![0-9A-Za-z])6443(?![0-9A-Za-z])",
    r"(?i)https?://", r"(?i)[.]svc(?![0-9A-Za-z])", r"(?i)[.]cluster[.]local",
)


def canonical(obj) -> bytes:
    """The kit's canonical JSON form (3): keys sorted, two-space indent, one final newline, ASCII."""
    return (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode("ascii")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def command_digest(filled_rule) -> str:
    """The commandDigest (R2-10; R3-6): sha256 of the canonical form of a filled rule's four members."""
    return "sha256:" + sha256(canonical({member: filled_rule[member] for member in SCALAR_SECTIONS}))


def is_slot(value) -> bool:
    return isinstance(value, dict) and set(value) == {"slot"} and isinstance(value["slot"], str)


def slot_uses(obj, pointer="", out=None):
    """Every slot reference in a JSON value, as (name, JSON pointer)."""
    out = [] if out is None else out
    if is_slot(obj):
        out.append((obj["slot"], pointer))
    elif isinstance(obj, dict):
        for key in sorted(obj):
            slot_uses(obj[key], pointer + "/" + key.replace("~", "~0").replace("/", "~1"), out)
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            slot_uses(value, "%s/%d" % (pointer, index), out)
    return out


def load_kit(kit: Path):
    """Every kit file's bytes, by relative path; the set itself is checked by check_files."""
    return {path.relative_to(kit).as_posix(): path.read_bytes() for path in sorted(kit.rglob("*")) if path.is_file()}


def check_files(files, findings):
    if tuple(sorted(files)) != KIT_FILES:
        findings.append("FILE_SET")
    for rel, data in sorted(files.items()):
        try:
            data.decode("ascii")
        except UnicodeDecodeError:
            findings.append("FORM_ASCII " + rel)
            continue
        if rel.endswith(".json"):
            try:
                if canonical(json.loads(data)) != data:
                    findings.append("FORM_JSON " + rel)
            except ValueError:
                findings.append("FORM_JSON " + rel)


def _verdict_keys(obj):
    if isinstance(obj, dict):
        return any(key in VERDICT_KEYS or _verdict_keys(value) for key, value in obj.items())
    if isinstance(obj, list):
        return any(_verdict_keys(value) for value in obj)
    return False


def check_words(files, findings, host_neutral=True):
    """N3, the verdict tokens and keys (token-exact, case-sensitive), and host-neutrality, over every kit file."""
    for rel, data in sorted(files.items()):
        text = data.decode("ascii", "replace")
        lower = text.lower()
        if any(re.search(r"(?<![a-z0-9])" + word + r"(?![a-z0-9])", lower) for word in N3_WORDS) or any(
                path in lower for path in N3_PATHS):
            findings.append("N3_RUNTIME_WORD " + rel)
        if any(re.search(r"(?<![A-Za-z0-9_])" + token + r"(?![A-Za-z0-9_])", text) for token in VERDICT_TOKENS):
            findings.append("VERDICT_TOKEN " + rel)
        if rel.endswith(".json"):
            try:
                if _verdict_keys(json.loads(data)):
                    findings.append("VERDICT_KEY " + rel)
            except ValueError:
                pass
        if host_neutral and any(re.search(pattern, text) for pattern in HOST_PATTERNS):
            findings.append("HOST_LITERAL " + rel)


def _json(files, rel):
    try:
        return json.loads(files[rel])
    except (KeyError, ValueError):
        return None


def check_slots(files, findings):
    """The catalogue against its closed form; every reference declared; scalar and envelope placement; usedBy."""
    catalogue = _json(files, "slots.json")
    if not isinstance(catalogue, dict) or set(catalogue) != {"schemaVersion", "slots"}:
        findings.append("SLOT_CATALOGUE")
        return {}
    entries = {entry.get("name"): entry for entry in catalogue["slots"] if isinstance(entry, dict)}
    uses = []
    for rel in sorted(files):
        if rel.endswith(".json") and rel not in ("slots.json", "kit-manifest.json", "helpers/manifest.json"):
            obj = _json(files, rel)
            uses += [(name, rel + "#" + pointer) for name, pointer in slot_uses(obj)]
    if len(entries) != len(catalogue["slots"]) or set(entries) != set(SLOT_CATALOGUE):
        findings.append("SLOT_CATALOGUE")
    for name, entry in sorted(entries.items()):
        closed = SLOT_CATALOGUE.get(name)
        if closed is None or {key: value for key, value in entry.items() if key != "usedBy"} != closed:
            findings.append("SLOT_CATALOGUE " + str(name))
        if entry.get("role") not in SLOT_ROLES or entry.get("type") not in SLOT_TYPES:
            findings.append("SLOT_TYPED " + str(name))
        if "value" in entry:
            findings.append("SLOT_FILLED " + str(name))
        if entry.get("usedBy") != sorted(where for used, where in uses if used == name):
            findings.append("SLOT_USED_BY " + str(name))
    for name, where in uses:
        entry = SLOT_CATALOGUE.get(name)
        if entry is None:
            findings.append("SLOT_UNDECLARED " + where)
            continue
        section = where.split("#/")[1].split("/")[0] if where.startswith("rules/") else ""
        if section in SCALAR_SECTIONS and entry["type"] == "list":
            findings.append("SLOT_SCALAR " + where)
        if entry["source"].startswith("envelope:") and not (where.startswith("rules/") and section == "match"):
            findings.append("SLOT_ENVELOPE " + where)
        if entry["source"].startswith("binding:") and not (
                where.startswith("cluster/workloads/") and "#/metadata/labels/" in where):
            findings.append("SLOT_BINDING " + where)
    if sha256(canonical(sorted([name, where] for name, where in uses))) != SLOT_USES_SHA256:
        findings.append("SLOT_UNFILLED")
    return entries


def _slot_role(value, role, kind):
    if not is_slot(value):
        return False
    entry = SLOT_CATALOGUE.get(value["slot"])
    return entry is not None and entry["role"] == role and entry["type"] == kind


def check_rule(rule, index, interface, helper_digest, findings):
    case_id, label, resource_class, hold, upstream, enabled, names = CASES[index]
    tag = " " + case_id
    if not isinstance(rule, dict) or set(rule) != RULE_KEYS:
        findings.append("RULE_FIELDS" + tag)
        return
    entry = interface["cases"][index]
    if (rule["schemaVersion"], rule["caseId"], rule["axis"], rule["path"]) != (
            RULE_SCHEMA, entry["id"], entry["axis"], entry["path"]) or entry["id"] != case_id:
        findings.append("RULE_CASE" + tag)
    if (rule["label"], rule["resourceClass"], rule["hold"], rule["upstream"], rule["enabled"]) != (
            label, resource_class, hold, upstream, enabled):
        findings.append("RULE_CONSTANTS" + tag)
    if rule["upstream"] not in UPSTREAM_TOKENS or (rule["hold"] is not None and rule["hold"] != rule["upstream"]) or (
            rule["hold"] is None and rule["upstream"] != "NONE") or rule["hold"] == "DEFERRED_UNOWNED":
        findings.append("RULE_TOKENS" + tag)
    if LABEL_CLASS.get(rule["label"]) != rule["resourceClass"] or rule["enabled"] is not (
            rule["resourceClass"] == "ZERO_RESOURCE" and rule["hold"] is None):
        findings.append("Z1" + tag)
    fixed = [{"id": read_id, "path": path} for read_id, path in FIXED_READS]
    if not rule["enabled"] and (rule["commands"] or rule["attempts"] or rule["reads"] != fixed):
        findings.append("HELD_TARGET" + tag)
    if rule["observes"] != list(names):
        findings.append("OBSERVES" + tag)
    if sha256(canonical(rule["commands"])) != COMMAND_TABLE_SHA256.get(case_id, EMPTY_SHA256):
        findings.append("COMMAND_TABLE" + tag)
    if sha256(canonical(rule["attempts"])) != ATTEMPTS_SHA256.get(case_id, EMPTY_SHA256):
        findings.append("ATTEMPTS_TABLE" + tag)
    for command in rule["commands"] if isinstance(rule["commands"], list) else [None]:
        if not isinstance(command, dict) or set(command) != {"id", "argv", "timeoutSeconds"}:
            findings.append("COMMAND_FORM" + tag)
            continue
        argv, timeout = command["argv"], command["timeoutSeconds"]
        # argv[0] is a WORKER path slot; each other element a scalar slot or a bare work-directory name (E5) that is
        # not one of the frame's own files.
        if not isinstance(argv, list) or not argv or not _slot_role(argv[0], "WORKER", "path") or any(
                not (is_slot(item) or (isinstance(item, str) and re.fullmatch(NAME_PATTERN, item)
                                       and item not in FRAME_FILES))
                for item in argv[1:]) or not isinstance(timeout, int) or not 1 <= timeout <= 3600:
            findings.append("COMMAND_FORM" + tag)
    for item in rule["attempts"] if isinstance(rule["attempts"], list) else [None]:
        fields = ATTEMPT_FIELDS.get(item.get("kind")) if isinstance(item, dict) else None
        if fields is None or set(item) != {"id", "kind", "timeoutSeconds"} | set(fields) or not isinstance(
                item["timeoutSeconds"], int) or not 1 <= item["timeoutSeconds"] <= 10:
            findings.append("ATTEMPT_FORM" + tag)
            continue
        for field in fields:
            value = item[field]
            if field == "port":
                good = _slot_role(value, "WORKER", "integer") or (
                    isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535)
            elif field == "path":
                good = _slot_role(value, "WORKER", "path")
            else:
                good = _slot_role(value, "WORKER", "string")
            if not good:
                findings.append("ATTEMPT_FORM" + tag)
    reads = fixed + [{"id": read_id, "path": {"slot": slot}} for read_id, slot in READ_SLOTS.get(case_id, ())]
    if rule["reads"] != reads:
        findings.append("READS" + tag)
    n = index + 1
    if rule["argv"] != [{"slot": "interpreterPath"}, "-E", "-s", "-B", {"slot": "helperPath%02d" % n}, "--work-dir",
                        {"slot": "workDir"}]:
        findings.append("ARGV" + tag)
    helper = {"id": case_id, "path": "helpers/%s.py" % case_id.lower(), "probeDigest": "sha256:" + helper_digest}
    if rule["helper"] != helper:
        findings.append("HELPER_REF" + tag)
    match = rule["match"]
    members = [member["name"] for member in interface["request"]["members"]]
    if not isinstance(match, dict) or set(match) != MATCH_KEYS:
        findings.append("MATCH" + tag)
    elif match["members"] != members or (
            match["method"], match["path"], match["requestsPerConnection"], match["operation"]) != (
            "POST", entry["path"], 1, case_id) or any(
            match[key] != {"slot": slot} for key, slot in MATCH_SLOTS.items()) or (
            match["probeDigest"] != helper["probeDigest"]) or (
            match["commandDigest"] != {"slot": "commandDigest%02d" % n}):
        findings.append("MATCH" + tag)
    document = interface["request"]["document"]
    timeouts = interface["http"]["timeouts"]
    limits = {"documentMaxBytes": document["maxBytes"], "documentMaxDepth": document["maxDepth"],
              "documentMaxMembers": document["maxMembers"],
              "maxReceivedBytesPerConnection": interface["http"]["transport"]["maxReceivedBytesPerConnection"],
              "connectSeconds": timeouts["connectSeconds"], "tlsHandshakeSeconds": timeouts["tlsHandshakeSeconds"],
              "responseHeaderSeconds": timeouts["responseHeaderSeconds"]}
    if rule["limits"] != limits:
        findings.append("LIMITS" + tag)


class _Static:
    """The static rules of 3b over one helper or the frame (deny by default; the needs table for the frame)."""

    def __init__(self, source: str, kind: str, names=None):
        self.kind, self.names, self.findings = kind, names, []
        try:
            self.tree = ast.parse(source)
        except SyntaxError:
            self.findings.append("STATIC_PARSE")
            return
        self.parents = {child: node for node in ast.walk(self.tree) for child in ast.iter_child_nodes(node)}
        self.modules = {}
        self.imported = set()
        self.run()

    def refuse(self, code, node):
        self.findings.append("%s l.%d" % (code, getattr(node, "lineno", 0)))

    def function(self, node):
        while node in self.parents:
            node = self.parents[node]
            if isinstance(node, ast.FunctionDef) and isinstance(self.parents.get(node), ast.Module):
                return node.name
        return None

    def main_guard(self, node):
        return (isinstance(node, ast.If) and isinstance(node.test, ast.Compare)
                and isinstance(node.test.left, ast.Name) and node.test.left.id == "__name__"
                and len(node.test.ops) == 1 and isinstance(node.test.ops[0], ast.Eq)
                and len(node.test.comparators) == 1 and isinstance(node.test.comparators[0], ast.Constant)
                and node.test.comparators[0].value == "__main__")

    def run(self):
        allowed = FRAME_MODULES if self.kind == "frame" else HELPER_MODULES
        guards = [node for node in self.tree.body if self.main_guard(node)]
        for node in self.tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname is not None or alias.name not in allowed:
                        self.refuse("STATIC_IMPORT", node)
                    else:
                        self.modules[alias.name] = allowed[alias.name]
            elif isinstance(node, ast.ImportFrom):
                if self.kind == "frame" or node.module != "probe_frame" or node.level != 0 or any(
                        alias.asname is not None or alias.name not in HELPER_FRAME_NAMES for alias in node.names):
                    self.refuse("STATIC_IMPORT", node)
                else:
                    self.imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.FunctionDef) or node in guards:
                pass
            elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and node is self.tree.body[0]:
                pass
            elif self.kind == "frame" and isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(
                    node.targets[0], ast.Name) and self.constant(node.value):
                pass
            else:
                self.refuse("STATIC_FORM", node)
        defs = [node.name for node in self.tree.body if isinstance(node, ast.FunctionDef)]
        if self.kind == "frame":
            if sorted(defs) != sorted(FRAME_FUNCTIONS) or guards:
                self.findings.append("STATIC_FUNCTIONS")
            self.frame_order()
        else:
            if len(guards) != 1 or not self.guard_body(guards[0]) or "core" not in defs:
                self.findings.append("STATIC_MAIN_GUARD")
            self.core_names()
        self.name_rules(defs)
        for node in ast.walk(self.tree):
            self.visit(node, defs, guards)

    def name_rules(self, defs):
        """F-R2-1 and F-R2-2, deny by default on names: every Name load is a local of its function, a def, a frame
        import, a module constant (frame), a listed module (as an attribute base, held in visit_name), or a closed
        builtin; no decorator and no parameter default; no binding shadows any of those global names."""
        # Layer 1 (ORC 3c20c79e): a closed list of AST node types per kind, deny by default.
        allowed = FRAME_NODES if self.kind == "frame" else HELPER_NODES
        for node in ast.walk(self.tree):
            if type(node).__name__ not in allowed:
                self.refuse("STATIC_NODE", node)
            # Layer 2: the binding forms the name rules do not resolve are refused whatever layer 1 says.
            if isinstance(node, UNRESOLVED_BINDINGS) or getattr(node, "type_params", None):
                self.refuse("STATIC_FORM", node)
        builtins = FRAME_BUILTINS if self.kind == "frame" else HELPER_BUILTINS
        constants = {target.id for node in self.tree.body if isinstance(node, ast.Assign)
                     for target in node.targets if isinstance(target, ast.Name)}
        reserved = set(defs) | self.imported | set(self.modules) | builtins | constants
        for function in [node for node in self.tree.body if isinstance(node, ast.FunctionDef)]:
            if function.decorator_list or function.args.defaults or any(
                    item is not None for item in function.args.kw_defaults):
                self.refuse("STATIC_FORM", function)
            arguments = function.args
            bound = {item.arg for item in arguments.posonlyargs + arguments.args + arguments.kwonlyargs}
            bound |= {item.arg for item in (arguments.vararg, arguments.kwarg) if item is not None}
            if function.name in self.imported | set(self.modules) | builtins:
                self.refuse("STATIC_SHADOW", function)  # F-R4-1: no def named main, a module or a builtin
            if self.kind == "helper" and ("ctx" in bound or ("source" in bound and function.name != "core")):
                self.refuse("STATIC_CONTEXT", function)  # F-R4-1: ctx is never a parameter; source only core's
            inner = set()
            for node in ast.walk(function):
                if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
                    # A comprehension's target binds only inside that comprehension (F-R3-1, point 1).
                    (inner if self.comprehension_target(node) else bound).add(node.id)
                elif isinstance(node, ast.ExceptHandler) and node.name is not None:
                    bound.add(node.name)
            for name in sorted((bound | inner) & reserved):
                self.refuse("STATIC_SHADOW", function)
            for node in ast.walk(function):
                if not (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)):
                    continue
                if self.kind == "helper" and node.id == "main":
                    self.refuse("STATIC_NAME", node)  # F-R3-2: main is called only by the guard
                elif self.kind == "helper" and node.id == "source" and function.name != "core":
                    self.refuse("STATIC_CONTEXT", node)  # F-R4-1: source calls only inside core
                elif node.id not in bound | reserved | self.comprehension_scope(node):
                    if not (node.id.startswith("__") and node.id.endswith("__")):
                        self.refuse("STATIC_NAME", node)
        for node in self.tree.body:
            if isinstance(node, ast.FunctionDef):
                continue
            for item in ast.walk(node):
                if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load) and item.id not in reserved:
                    if not (item.id.startswith("__") and item.id.endswith("__")):
                        self.refuse("STATIC_NAME", item)

    def constant(self, node):
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.Tuple):
            return all(self.constant(item) for item in node.elts)
        if isinstance(node, ast.Dict):
            return all(self.constant(item) for item in node.keys + node.values)
        return isinstance(node, ast.Name) and node.id == "dict"

    def guard_body(self, guard):
        body = guard.body
        return (len(body) == 1 and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Call)
                and isinstance(body[0].value.func, ast.Name) and body[0].value.func.id == "main"
                and len(body[0].value.args) == 1 and isinstance(body[0].value.args[0], ast.Name)
                and body[0].value.args[0].id == "core" and not body[0].value.keywords and not guard.orelse)

    def core_names(self):
        """The core returns one seen(<name>, ...) per relayed name, in 9a2fa570's order."""
        cores = [node for node in self.tree.body if isinstance(node, ast.FunctionDef) and node.name == "core"]
        found = []
        if len(cores) == 1 and len(cores[0].body) == 2 and isinstance(cores[0].body[1], ast.Return) and isinstance(
                cores[0].body[1].value, ast.List):
            for item in cores[0].body[1].value.elts:
                if isinstance(item, ast.Call) and isinstance(item.func, ast.Name) and item.func.id == "seen" and len(
                        item.args) == 2 and isinstance(item.args[0], ast.Constant):
                    found.append(item.args[0].value)
                else:
                    found.append(None)
        first = cores[0].body[0] if len(cores) == 1 and cores[0].body else None
        bound = (isinstance(first, ast.Assign) and len(first.targets) == 1 and isinstance(first.targets[0], ast.Name)
                 and first.targets[0].id == "ctx" and self.source_context(first.value))
        if tuple(found) != tuple(self.names or ()) or not bound:
            self.findings.append("HELPER_NAMES")

    def ancestors(self, node):
        """(child, parent) pairs from node up to the module."""
        while node in self.parents:
            yield node, self.parents[node]
            node = self.parents[node]

    def comprehension_target(self, node):
        return any(isinstance(parent, ast.comprehension) and child is parent.target
                   for child, parent in self.ancestors(node))

    def comprehension_scope(self, node):
        """The comprehension targets visible at a load, scope by scope (Python 3): generator k's iter sees the
        targets of generators 0..k-1 (the first iter is the enclosing scope's), its ifs see 0..k, the element all."""
        names = set()
        path = list(self.ancestors(node))
        for index, (child, parent) in enumerate(path):
            if type(parent).__name__ not in COMPREHENSIONS:
                continue
            generators = parent.generators
            if child in generators:
                position = generators.index(child)
                inside = path[index - 1][0] if index else node
                seen = generators[:position] if inside is child.iter else generators[:position + 1]
            else:
                seen = generators
            for generator in seen:
                names |= {item.id for item in ast.walk(generator.target) if isinstance(item, ast.Name)}
        return names

    def core_first(self):
        """The core's first statement, `ctx = source["context"]`: the only place ctx is bound."""
        cores = [node for node in self.tree.body if isinstance(node, ast.FunctionDef) and node.name == "core"]
        return cores[0].body[0] if len(cores) == 1 and cores[0].body else None

    def source_context(self, node):
        return (isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id == "source"
                and isinstance(node.slice, ast.Constant) and node.slice.value == "context")

    def frame_order(self):
        """The hold refusal comes before the core (main), and each read follows its type check (E2)."""
        for node in self.tree.body:
            if not isinstance(node, ast.FunctionDef):
                continue
            if node.name == "main":
                cores = [call for call in ast.walk(node) if isinstance(call, ast.Call) and isinstance(
                    call.func, ast.Name) and call.func.id == "core"]
                holds = [branch for branch in ast.walk(node) if isinstance(branch, ast.If) and any(
                    isinstance(item, ast.Constant) and item.value == "hold" for item in ast.walk(branch.test))]
                if len(cores) != 1 or len(holds) != 1 or not any(cores[0] in set(ast.walk(item))
                                                                 for item in holds[0].orelse):
                    self.findings.append("STATIC_HOLD_ORDER")
                # MINOR 1: the document write sits in a try whose only handler is FileExistsError -> SystemExit(5).
                writes = [item for item in ast.walk(node) if isinstance(item, ast.Try) and any(
                    isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == "write_work"
                    for call in ast.walk(ast.Module(body=item.body, type_ignores=[])))]
                if len(writes) != 1 or [ast.dump(handler) for handler in writes[0].handlers] != [ast.dump(
                        ast.parse("try:\n    pass\nexcept FileExistsError:\n    raise SystemExit(5)\n").body[0]
                        .handlers[0])]:
                    self.findings.append("STATIC_EXIT_CODE")
                # F-R4-1, the frame side: main registers its context right after making it, before any read.
                made = [index for index, item in enumerate(node.body) if isinstance(item, ast.Assign) and any(
                    isinstance(target, ast.Name) and target.id == "context" for target in item.targets)]
                if len(made) != 1 or made[0] + 1 >= len(node.body) or ast.dump(node.body[made[0] + 1]) != ast.dump(
                        ast.parse(GUARD_REGISTER).body[0]):
                    self.findings.append("STATIC_CONTEXT_GUARD main")
            if node.name in GUARDED:
                body = node.body[1:] if node.body and isinstance(node.body[0], ast.Expr) and isinstance(
                    node.body[0].value, ast.Constant) else node.body
                if not node.args.args or node.args.args[0].arg != "context" or not body or ast.dump(
                        body[0]) != ast.dump(ast.parse(GUARD_TEST).body[0]):
                    self.findings.append("STATIC_CONTEXT_GUARD " + node.name)
        if not any(ast.dump(item) == ast.dump(ast.parse(GUARD_HOLDER).body[0]) for item in self.tree.body):
            self.findings.append("STATIC_CONTEXT_GUARD holder")
        # F-R5-1: OWN_CONTEXT is used only as OWN_CONTEXT["context"], stored once (main's register), bound once.
        uses = [node for node in ast.walk(self.tree) if isinstance(node, ast.Name) and node.id == "OWN_CONTEXT"]
        held = [self.parents.get(node) for node in uses if isinstance(node.ctx, ast.Load)]
        if not all(isinstance(item, ast.Subscript) and isinstance(item.slice, ast.Constant)
                   and item.slice.value == "context" for item in held) or len(
                [item for item in held if not isinstance(item.ctx, ast.Load)]) != 1 or len(
                [node for node in uses if not isinstance(node.ctx, ast.Load)]) != 1:
            self.findings.append("STATIC_CONTEXT_GUARD stores")
        for node in self.tree.body:
            if not isinstance(node, ast.FunctionDef):
                continue
            if node.name in ("read_path", "read_work"):
                reads = [item.lineno for item in ast.walk(node) if self.dotted(item) == "os.read"]
                checks = [item.lineno for item in ast.walk(node) if self.dotted(item) == "stat.S_ISREG"]
                if not reads or not checks or min(checks) > min(reads):
                    self.findings.append("STATIC_TYPE_CHECK " + node.name)

    def dotted(self, node):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in self.modules:
            return node.value.id + "." + node.attr
        return None

    def visit(self, node, defs, guards):
        function = self.function(node)
        if isinstance(node, (ast.Lambda, ast.ClassDef, ast.AsyncFunctionDef, ast.Global, ast.Nonlocal, ast.Await,
                             ast.Yield, ast.YieldFrom, ast.Starred)) or (
                isinstance(node, ast.FunctionDef) and not isinstance(self.parents.get(node), ast.Module)) or (
                isinstance(node, (ast.Import, ast.ImportFrom)) and not isinstance(self.parents.get(node), ast.Module)):
            self.refuse("STATIC_FORM", node)
        if isinstance(node, ast.keyword) and node.arg is None:
            self.refuse("STATIC_FORM", node)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in VERDICT_KEYS:
            self.refuse("STATIC_VERDICT_KEY", node)
        # F-K3-2: a helper writes no subscript or attribute, deletes nothing and uses no walrus, so a core cannot
        # change the rule the frame holds.
        if self.kind == "helper" and (isinstance(node, (ast.NamedExpr, ast.Delete)) or (
                isinstance(node, (ast.Subscript, ast.Attribute)) and not isinstance(node.ctx, ast.Load))):
            self.refuse("STATIC_MUTATION", node)
        if isinstance(node, ast.Name):
            self.visit_name(node, function, guards)
        elif isinstance(node, ast.Attribute):
            self.visit_attribute(node, function)
        elif isinstance(node, ast.Call):
            self.visit_call(node, function, defs)

    def visit_name(self, node, function, guards):
        name = node.id
        if name in REFUSED_NAMES:
            self.refuse("STATIC_REFUSED_NAME", node)
        elif name.startswith("__") and name.endswith("__"):
            if not (name == "__name__" and any(node is guard.test.left for guard in guards)):
                self.refuse("STATIC_DUNDER", node)
        if self.kind == "helper" and name in HELPER_REFUSED:
            self.refuse("STATIC_HELPER_EFFECT", node)
        # F-K3-1: a refused call's name is refused in any use, called or not.
        if name in REFUSED_CALLS or (self.kind == "helper" and name == "open"):
            self.refuse("STATIC_REFUSED_CALL", node)
        if self.kind == "helper" and name == "ctx":
            parent = self.parents.get(node)
            if isinstance(node.ctx, ast.Load):
                good = isinstance(parent, ast.Call) and parent.args[:1] == [node] and self.frame_args(parent)
            else:
                good = isinstance(parent, ast.Assign) and parent is self.core_first()
            if not good:
                self.refuse("STATIC_CONTEXT", node)
        if self.kind == "helper" and name == "source":
            parent = self.parents.get(node)
            if not (isinstance(parent, ast.Subscript) and parent.value is node
                    and isinstance(parent.slice, ast.Constant) and parent.slice.value in SOURCE_KINDS | {"context"}):
                self.refuse("STATIC_CONTEXT", node)
        if name in self.modules:
            parent = self.parents.get(node)
            if not (isinstance(parent, ast.Attribute) and parent.value is node):
                self.refuse("STATIC_MODULE_BOUND", node)
            elif parent.attr not in self.modules[name]:
                self.refuse("STATIC_ATTRIBUTE", node)
            elif self.kind == "frame" and function not in FRAME_BINDINGS.get(name + "." + parent.attr, ()):
                self.refuse("STATIC_BINDING", node)
        if self.kind == "frame" and name in FRAME_FUNCTIONS and isinstance(node.ctx, ast.Load):
            parent = self.parents.get(node)
            called = isinstance(parent, ast.Call) and parent.func is node
            bound = FRAME_CALLS if called else FRAME_REFERENCES
            if name not in bound.get(function, ()):
                self.refuse("STATIC_BINDING", node)
        if self.kind == "frame" and name == "proc" and function != "run_command":
            self.refuse("STATIC_BINDING", node)
        if self.kind == "frame" and name == "sock" and function != "attempt":
            self.refuse("STATIC_BINDING", node)

    def visit_attribute(self, node, function):
        attr = node.attr
        if attr.startswith("__") and attr.endswith("__"):
            self.refuse("STATIC_DUNDER", node)
            return
        if attr in REFUSED_NAMES:
            self.refuse("STATIC_REFUSED_NAME", node)
            return
        value = node.value
        if isinstance(value, ast.Name) and value.id in self.modules:
            return
        if self.kind == "frame" and isinstance(value, ast.Name) and value.id == "proc":
            good = attr in POPEN_NAMES
        elif self.kind == "frame" and isinstance(value, ast.Attribute) and isinstance(
                value.value, ast.Name) and value.value.id == "proc" and value.attr == "stdout":
            good = attr in POPEN_STDOUT_NAMES
        elif self.kind == "frame" and isinstance(value, ast.Name) and value.id == "sock":
            good = attr in SOCKET_NAMES
        else:
            good = attr in (FRAME_OBJECT_NAMES if self.kind == "frame" else HELPER_OBJECT_NAMES)
        if not good:
            self.refuse("STATIC_OBJECT_NAME", node)

    def visit_call(self, node, function, defs):
        func = node.func
        if isinstance(func, ast.Name):
            name = func.id
            if name in REFUSED_CALLS or (self.kind == "helper" and name == "open"):
                pass  # refused at the name itself (visit_name), in any use
            elif self.kind == "frame":
                if name not in FRAME_CALLABLE | set(FRAME_FUNCTIONS) | {"Observation"} and not (
                        name == "core" and function == "main"):
                    self.refuse("STATIC_CALL", node)
            elif name in ("run_command", "attempt", "read_path", "read_work"):
                if not self.frame_args(node):
                    self.refuse("STATIC_SOURCE_CALL", node)
            elif name not in HELPER_BUILTINS | set(defs) | {"Observation", "main"}:
                self.refuse("STATIC_CALL", node)
        elif isinstance(func, ast.Subscript):
            if self.kind == "frame" or not (isinstance(func.value, ast.Name) and func.value.id == "source"
                                            and isinstance(func.slice, ast.Constant)
                                            and func.slice.value in SOURCE_KINDS) or not self.frame_args(node):
                self.refuse("STATIC_SOURCE_CALL", node)
        elif not isinstance(func, ast.Attribute):
            # F-K3-1: deny by default on the callee's form; only a name, an attribute or a source subscript is called.
            self.refuse("STATIC_CALL_FORM", node)
        if self.kind == "frame" and self.dotted(func) == "subprocess.Popen":
            self.popen(node)

    def frame_args(self, node):
        """A call to the frame or the source: (ctx, "<id>") only, so no argv, path or target is built."""
        return (len(node.args) == 2 and not node.keywords and isinstance(node.args[0], ast.Name)
                and node.args[0].id == "ctx" and isinstance(node.args[1], ast.Constant)
                and isinstance(node.args[1].value, str))

    def popen(self, node):
        keywords = {keyword.arg: keyword.value for keyword in node.keywords}
        good = len(node.args) == 1 and set(keywords) == set(POPEN_KEYWORDS)
        for key, want in POPEN_KEYWORDS.items():
            value = keywords.get(key)
            if key == "close_fds":
                good = good and isinstance(value, ast.Constant) and value.value is True
            elif key == "env":
                good = good and isinstance(value, ast.Name) and value.id == want
            elif key == "cwd":
                good = good and isinstance(value, ast.Subscript) and isinstance(value.value, ast.Name) and (
                    value.value.id == "context") and isinstance(value.slice, ast.Constant) and value.slice.value == want
            else:
                good = good and value is not None and self.dotted(value) == want
        if not good:
            self.refuse("STATIC_POPEN", node)


def static_findings(source: str, kind: str, names=None):
    """The static rules of 3b over one file: kind "frame" or "helper" (with the case's relayed names)."""
    return _Static(source, kind, names).findings


def check_static(files, findings):
    findings += ["FRAME " + item for item in static_findings(
        files.get("helpers/probe_frame.py", b"").decode("ascii", "replace"), "frame")]
    for case_id in CASE_IDS:
        rel = "helpers/%s.py" % case_id.lower()
        findings += [case_id + " " + item for item in static_findings(
            files.get(rel, b"").decode("ascii", "replace"), "helper", NAMES[case_id])]


def check_manifests(files, rules, findings):
    helpers = _json(files, "helpers/manifest.json")
    want = {"schemaVersion": "planeon.internal.linux-probe-kit-helpers/v1",
            "frame": {"path": "helpers/probe_frame.py", "sha256": sha256(files.get("helpers/probe_frame.py", b"")),
                      "bytes": len(files.get("helpers/probe_frame.py", b""))},
            "helpers": [{"id": case_id, "path": "helpers/%s.py" % case_id.lower(),
                         "sha256": sha256(files.get("helpers/%s.py" % case_id.lower(), b"")),
                         "bytes": len(files.get("helpers/%s.py" % case_id.lower(), b""))} for case_id in CASE_IDS]}
    if helpers != want:
        findings.append("HELPER_MANIFEST")
    kit = _json(files, "kit-manifest.json")
    want = {"schemaVersion": "planeon.internal.linux-probe-kit-manifest/v1",
            "files": [{"path": rel, "sha256": sha256(data), "bytes": len(data)}
                      for rel, data in sorted(files.items()) if rel != "kit-manifest.json"],
            "ruleSetDigest": "sha256:" + sha256(canonical(rules)),
            "enabled": [case_id for case_id in CASE_IDS if case_id in ENABLED_SET],
            "slotCount": len(SLOT_CATALOGUE)}
    if kit != want:
        findings.append("KIT_MANIFEST")


def check_cluster(files, findings):
    """3d-3f's fixed facts: the admission reference by path and digest, the policy, the workload, the target."""
    admission = _json(files, "cluster/admission.json") or {}
    records = [record for part in ("admission", "profile") for record in admission.get(part, {}).get("records", [])]
    if {record.get("path"): record.get("sha256") for record in records} != LPK1_RECORDS or len(records) != 4:
        findings.append("ADMISSION_REF")
    policy = _json(files, "cluster/network-policy.json") or {}
    spec = policy.get("policy", {}).get("spec", {})
    if spec.get("policyTypes") != ["Ingress", "Egress"] or spec.get("ingress") != [] or spec.get("egress") != [] or (
            spec.get("podSelector") != {}) or policy.get("refusedEgress") != [
            {"name": "metadata", "cidr": {"slot": "metadataCidr"}}]:
        findings.append("NETWORK_POLICY")
    account = _json(files, "cluster/service-account.json") or {}
    if account.get("automountServiceAccountToken") is not False:
        findings.append("SERVICE_ACCOUNT")
    pod = _json(files, "cluster/workloads/postgres-fixture.json") or {}
    containers = pod.get("spec", {}).get("containers", [])
    notes = pod.get("metadata", {}).get("annotations", {})
    volumes = pod.get("spec", {}).get("volumes", [])
    names = [volume.get("name", "") for volume in volumes]
    container = containers[0] if len(containers) == 1 else {}
    if container.get("name") != "probe" or container.get("imagePullPolicy") != "Never" or container.get(
            "image") != {"slot": "postgresImage"} or container.get("securityContext", {}).get(
            "readOnlyRootFilesystem") is not True or "initContainers" in pod.get("spec", {}):
        findings.append("WORKLOAD")
    # Erratum-7 M4: the fields that make the file a whole profile v2 Pod once its slots are filled.
    security, quantities = container.get("securityContext", {}), container.get("resources", {})
    if pod.get("metadata", {}).get("labels") != WORKLOAD_LABELS or pod.get("spec", {}).get(
            "restartPolicy") != "Never" or pod.get("spec", {}).get("enableServiceLinks") is not False or (
            quantities.get("requests") != WORKLOAD_QUANTITIES) or quantities.get("limits") != WORKLOAD_QUANTITIES or (
            security.get("runAsUser") != WORKLOAD_USER) or security.get("seccompProfile") != {
            "type": "RuntimeDefault"}:
        findings.append("WORKLOAD")
    # Profile v2's echo annotations, and bounded emptyDir volumes mounted at /work/<name> only.
    if notes.get("planeon.ai/a2-init-containers") != "" or notes.get("planeon.ai/a2-volumes") != ",".join(
            names) or any(set(volume) != {"name", "emptyDir"} or set(volume["emptyDir"]) != {"sizeLimit"}
                          for volume in volumes) or [mount.get("mountPath") for mount in container.get(
                              "volumeMounts", [])] != ["/work/" + name for name in names]:
        findings.append("WORKLOAD")
    target = _json(files, "kubernetes-target/target.json") or {}
    if target.get("imagePullPolicy") != "Never" or target.get("version") != "v1.37.1" or target.get(
            "nodes") != 1 or target.get("airGapped") is not True or target.get("preload", {}).get(
            "images") != {"slot": "preloadImages"}:
        findings.append("TARGET")


def check_pins_and_work(files, rules, findings):
    """F-R5-1: the frame's and the ten helpers' bytes equal the checker's closed pins, so any byte change needs a
    checker edit a review sees. F-R5-2: a helper reads only the bare names its own rule's argv writes (FRAME_FILES
    excluded), through source["work"] (STATIC_WORK_NAME)."""
    if sha256(files.get(FRAME_PATH, b"")) != FRAME_SHA256:
        findings.append("FRAME_PIN")
    for case_id, rule in zip(CASE_IDS, rules):
        helper = files.get("helpers/%s.py" % case_id.lower(), b"")
        if sha256(helper) != HELPER_SHA256[case_id]:
            findings.append("HELPER_PIN " + case_id)
        commands = rule.get("commands") if isinstance(rule, dict) else None
        written = {item for command in commands if isinstance(command, dict) and isinstance(command.get("argv"), list)
                   for item in command["argv"][1:] if isinstance(item, str)} if isinstance(commands, list) else set()
        try:
            tree = ast.parse(helper.decode("ascii"))
        except (SyntaxError, UnicodeDecodeError, ValueError):
            continue  # the static rules already refuse it
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Subscript)
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == "source"
                    and isinstance(node.func.slice, ast.Constant) and node.func.slice.value == "work"):
                name = node.args[1].value if len(node.args) == 2 and isinstance(node.args[1], ast.Constant) else None
                if name not in written - set(FRAME_FILES):
                    findings.append("STATIC_WORK_NAME %s l.%d" % (case_id, node.lineno))


def check_kit(kit: Path, interface_path: Path, host_neutral=True):
    """Every default-mode check (host-neutral) or the kit half of --filled mode; returns (findings, counts)."""
    findings = []
    interface_bytes = interface_path.read_bytes()
    if sha256(interface_bytes) != INTERFACE_SHA256:
        return ["INTERFACE_DIGEST"], {}
    interface = json.loads(interface_bytes)
    files = load_kit(kit)
    check_files(files, findings)
    check_words(files, findings, host_neutral)
    check_slots(files, findings)
    rules = []
    if [case["id"] for case in interface["cases"]] != list(CASE_IDS):
        findings.append("RULE_CASE")
    for index, case_id in enumerate(CASE_IDS):
        rule = _json(files, "rules/%s.json" % case_id)
        rules.append(rule)
        helper = files.get("helpers/%s.py" % case_id.lower(), b"")
        check_rule(rule, index, interface, sha256(helper), findings)
    enabled = {rule["caseId"] for rule in rules if isinstance(rule, dict) and rule.get("enabled") is True}
    if enabled != ENABLED_SET:
        findings.append("Z1 ENABLED_SET")
    check_static(files, findings)
    check_pins_and_work(files, rules, findings)
    check_manifests(files, rules, findings)
    check_cluster(files, findings)
    counts = {"files": len(files), "rules": len(rules), "enabled": len(enabled), "helpers": len(CASE_IDS),
              "names": sum(len(names) for names in NAMES.values()), "slots": len(SLOT_CATALOGUE),
              "slotUses": sum(len(slot_uses(_json(files, rel))) for rel in files if rel.endswith(".json")
                              and rel not in ("slots.json", "kit-manifest.json", "helpers/manifest.json"))}
    return findings, counts


def _value_ok(entry, value):
    kind = entry["type"]
    if kind == "integer":
        return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535
    if kind == "cidr":
        try:
            ipaddress.ip_network(value, strict=True)
        except (TypeError, ValueError):
            return False
        return isinstance(value, str)
    if kind == "list":
        return isinstance(value, list) and bool(value) and all(
            isinstance(item, str) and re.fullmatch(entry["pattern"], item) for item in value)
    if not isinstance(value, str) or not re.fullmatch(entry["pattern"], value):
        return False
    versions = ADDRESS_VERSIONS.get(entry["pattern"])
    if versions is not None:
        # MINOR 4: an address slot also parses as an address of its kind, so a malformed one is never filled.
        try:
            return ipaddress.ip_address(value).version in versions
        except ValueError:
            return False
    return kind != "path" or ".." not in value.split("/")


def _refused(value):
    text = json.dumps(value).lower()
    return any(re.search(r"(?<![a-z0-9])" + word + r"(?![a-z0-9])", text) for word in N3_WORDS) or any(
        path in text for path in N3_PATHS)


def _compare(kit, filled, pointer, findings, values):
    """One filled member against the kit's; values holds each slot's first value over all files."""
    if is_slot(kit):
        entry = SLOT_CATALOGUE.get(kit["slot"])
        if entry is None:
            findings.append("FILLED_UNDECLARED " + pointer)
        elif entry["source"].startswith("envelope:"):
            if filled != kit:
                findings.append("FILLED_ENVELOPE " + pointer)
        elif kit["slot"] in OPEN_SLOTS:
            if filled != kit:
                findings.append("FILLED_BINDING " + pointer)
        elif is_slot(filled):
            findings.append("FILLED_MISSING " + pointer)
        elif not _value_ok(entry, filled):
            findings.append("FILLED_VALUE " + pointer)
        elif entry.get("refuse") == N3_REFUSE and _refused(filled):
            findings.append("FILLED_REFUSE " + pointer)
        elif canonical(values.setdefault(kit["slot"], filled)) != canonical(filled):
            findings.append("FILLED_DIFFERS " + pointer)
    elif isinstance(kit, dict):
        if not isinstance(filled, dict) or set(kit) != set(filled):
            findings.append("FILLED_SHAPE " + pointer)
            return
        for key in sorted(kit):
            _compare(kit[key], filled[key], pointer + "/" + key, findings, values)
    elif isinstance(kit, list):
        if not isinstance(filled, list) or len(kit) != len(filled):
            findings.append("FILLED_SHAPE " + pointer)
            return
        for index, (left, right) in enumerate(zip(kit, filled)):
            _compare(left, right, "%s/%d" % (pointer, index), findings, values)
    elif canonical(kit) != canonical(filled):  # false is not 0
        findings.append("FILLED_SHAPE " + pointer)


def check_filled(kit: Path, filled_dir: Path):
    """The filled half of --filled mode; returns (findings, {caseId: commandDigest of the filled rule})."""
    findings, digests, values = [], {}, {}
    files = load_kit(kit)
    for rel in sorted(files):
        if not rel.endswith(".json") or rel in ("slots.json", "kit-manifest.json", "helpers/manifest.json"):
            continue
        kit_obj = json.loads(files[rel])
        if not slot_uses(kit_obj):
            continue
        try:
            filled = json.loads((filled_dir / rel).read_bytes())
        except (OSError, ValueError):
            findings.append("FILLED_MISSING " + rel)
            continue
        _compare(kit_obj, filled, rel + "#", findings, values)
        if rel.startswith("rules/"):
            digest = command_digest(filled)
            digests[filled.get("caseId")] = digest
            if filled.get("match", {}).get("commandDigest") != digest:
                findings.append("FILLED_COMMAND_DIGEST " + rel)
    # F-R6-1 (ORC e8056002): each filled helperPathNN names its own case's helper file, and all ten sit in one folder.
    folders = set()
    for n, case_id in enumerate(CASE_IDS, 1):
        try:
            argv = json.loads((filled_dir / ("rules/%s.json" % case_id)).read_bytes())["argv"]
            value = argv[4] if isinstance(argv, list) and len(argv) > 4 else None
        except (OSError, ValueError, KeyError, TypeError):
            continue  # FILLED_MISSING or FILLED_SHAPE already holds it
        if not isinstance(value, str) or "/" not in value:
            continue  # FILLED_VALUE or FILLED_MISSING already holds it
        folder, name = value.rsplit("/", 1)
        folders.add(folder)
        if name != "%s.py" % case_id.lower():
            findings.append("FILLED_HELPER_NAME helperPath%02d" % n)
    if len(folders) > 1:
        findings.append("FILLED_HELPER_FOLDER")
    return findings, digests


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    kit, interface = ROOT / KIT_DIR, ROOT / INTERFACE_PATH
    if args and (len(args) != 2 or args[0] != "--filled"):
        print("usage: validate_linux_probe_kit_data.py [--filled DIR]")
        return 2
    findings, counts = check_kit(kit, interface, host_neutral=not args)
    digests = {}
    if args:
        filled_findings, digests = check_filled(kit, Path(args[1]))
        findings += filled_findings
    for finding in findings:
        print("REFUSED " + finding)
    for case_id in CASE_IDS:
        if case_id in digests:
            print("commandDigest %s %s" % (case_id, digests[case_id]))
    for name in OPEN_SLOTS if args else ():
        print("open on purpose: %s" % name)
    if findings:
        print("LINUX_PROBE_KIT_DATA: REFUSED (%d findings)" % len(findings))
        return 1
    print("LINUX_PROBE_KIT_DATA: PASS (%s)" % ", ".join("%s %d" % item for item in sorted(counts.items())))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
