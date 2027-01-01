#!/usr/bin/env python3
"""Closed performance authority; no cached acceptance or snapshot execution."""
from __future__ import annotations

import ast
from pathlib import Path

import yaml

try:
    from safe_yaml import safe_load
    from validate_proxy_contract import canonical, digest, parse, regular_bytes
    from validate_successor_inventory import packet_semantics
except ModuleNotFoundError:
    from scripts.safe_yaml import safe_load
    from scripts.validate_proxy_contract import canonical, digest, parse, regular_bytes
    from scripts.validate_successor_inventory import packet_semantics

try:
    from validate_credential_ordering import historical_bytes, current_test_bytes, validate_additions as ordering_additions
except ImportError:
    from scripts.validate_credential_ordering import historical_bytes, current_test_bytes, validate_additions as ordering_additions

ROOT = Path(__file__).resolve().parents[1]
RECORD_PATH = "architecture/ci-performance-amendment.json"
BEFORE_PATH = "architecture/ci-performance-inputs/tests.before.json"
RECORD_SHA256 = "c533d6afdb7c8afc72a80a249d05e9812e18cd1aa6d54f9df7e3b1f4a158c5c3"
PACKET_SHA256 = "e5d8e021c7e779040118b8ba71fb45ec14d7a5a4e39386a2580ff4f1eb821284"
ADDITIONS = ("MET-PERF-001",)
CURRENT_PACKET_COUNT = 383
HISTORICAL_PACKET_COUNT = 139
SUCCESSOR_ADDITIONS = ("MET-REPAIR-012", "CONF-FIX-005", "MET-REPAIR-013", "MET-REPAIR-014", "MET-REPAIR-015", "MET-PERF-002", "CONF-PERF-001", "MET-PERF-003", "CONF-PERF-002", "MET-PERF-004", "CONF-PERF-003", "MET-PERF-005", "CONF-PERF-004", "CONF-BENCH-001", "MET-REPAIR-016", "CONF-FIX-006", "MET-ADOPT-001", "MET-PERF-006", "CONF-DIAG-001", "MET-PERF-007", "MET-PERF-008", "CONF-DIAG-002", "MET-ACCEPT-001", "MET-PUBLISH-001", "MET-REPAIR-017", "CONF-FIX-007", "MET-ADOPT-002", "MET-PERF-010", "MET-PERF-009", "CONF-DIAG-003", "MET-PERF-011", "MET-PERF-012", "CONF-PERF-006", "CONF-BENCH-002", "MET-PERF-013", "CONF-BENCH-003", "MET-REPAIR-018", "CONF-FIX-008", "MET-PERF-014", "CONF-DIAG-004", "MET-PERF-015", "CONF-FIX-009", "MET-PERF-016", "MET-PERF-017", "MET-REPAIR-019", "MET-ENFORCE-001", "MET-PERF-018", "MET-ENFORCE-003", "CONF-FIX-010")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pinned(record):
    require(type(record) is dict and digest(canonical(record)) == RECORD_SHA256,
            "exact approved performance authority required")


def validate_additions(packets):
    try:
        require(type(packets) is dict and digest(canonical(packets.get("MET-PERF-001"))) == PACKET_SHA256,
                "exact performance packet required")
        return []
    except (ValueError, TypeError, RecursionError):
        return ["unreviewed performance packet"]


def load_performance_inputs(root):
    record = parse(regular_bytes(root, RECORD_PATH))
    pinned(record)
    paths = {**record["protectedFiles"], **record["inputFiles"]}
    inputs = {path: regular_bytes(root, path) for path in paths}
    current_tests = {path: regular_bytes(root, path) for path in record["mechanicalTestUpdates"]}
    return record, inputs, current_tests


def expected_test_source(before, rule):
    require(type(before) is bytes and type(rule) is dict
            and set(rule) == {"safeParserReference", "catalogScalar"}
            and all(type(value) is bool for value in rule.values()), "closed test transformation")
    result = before
    if rule["safeParserReference"]:
        require(result.count(b"import yaml\n") == 1 and b"yaml.safe_load(" in result,
                "exact original parser import required")
        result = result.replace(b"import yaml\n",
            b"import yaml\nfrom scripts.safe_yaml import safe_load as safe_yaml_load\n")
        result = result.replace(b"yaml.safe_load(", b"safe_yaml_load(")
    if rule["catalogScalar"]:
        require(b"== 138" in result, "original current-catalog assertion required")
        result = result.replace(b"== 138", ("== " + str(HISTORICAL_PACKET_COUNT)).encode())
    return result


def expected_current_test_source(before, rule):
    """Keep historical reconstruction; apply only the pinned successor recipe."""
    try:
        from validate_credential_lifecycle import reconcile_meta_test_bytes
    except ImportError:
        from scripts.validate_credential_lifecycle import reconcile_meta_test_bytes
    return reconcile_meta_test_bytes(expected_test_source(before, rule))


def test_definitions(raw):
    tree = ast.parse(raw)
    # Read AST names only. Never execute the stored previous test source.
    names = []
    def visit(nodes, prefix=""):
        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name.startswith("test_"):
                    names.append(prefix + node.name)
            elif isinstance(node, ast.ClassDef):
                visit(node.body, prefix + node.name + ".")
    visit(tree.body)
    require(len(names) == len(set(names)), "duplicate test identity")
    return names


def validate_test_preservation(record, before_raw, current_tests):
    try:
        pinned(record)
        require(type(before_raw) is bytes and digest(before_raw) == record["inputFiles"][BEFORE_PATH],
                "exact previous test bytes required")
        before = parse(before_raw)
        require(before["baseCommit"] == record["baseCommit"], "test checkpoint identity")
        rules = record["mechanicalTestUpdates"]
        require(type(current_tests) is dict and set(current_tests) == set(rules) == set(before["files"]),
                "exact previous/current test inventory")
        for path, rule in rules.items():
            original = before["files"][path].encode()
            require(type(current_tests[path]) is bytes
                    and current_tests[path] == expected_current_test_source(original, rule),
                    "previous test bytes changed: " + path)
            require(test_definitions(original) == test_definitions(current_tests[path]),
                    "previous test identity changed")
        return []
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError, SyntaxError, RecursionError):
        return ["previous tests differ beyond exact safe-parser/catalog substitutions"]


def validate_ci_performance(packets, record, inputs, current_tests):
    try:
        pinned(record)
        errors = validate_additions(packets)
        pins = {**record["protectedFiles"], **record["inputFiles"]}
        require(type(inputs) is dict and set(inputs) == set(pins), "complete independent input inventory")
        for path, checksum in pins.items():
            require(type(inputs[path]) is bytes and digest(historical_bytes(path, inputs[path])) == checksum,
                    "protected input changed: " + path)
            if path.startswith("task-packets/"):
                require(canonical(packets[Path(path).stem]) == packet_semantics(inputs[path]),
                        "packet semantics differ from current bytes")
        previous = {Path(path).stem for path in record["protectedFiles"] if path.startswith("task-packets/")}
        require(len(previous) == 138 and len(packets) == CURRENT_PACKET_COUNT
                and set(packets) == previous | set(ADDITIONS) | set(SUCCESSOR_ADDITIONS)
                    | {"MET-UNIFY-005", "MET-RUNNER-001", "MET-PERF-028", "MET-LINUX-005", "MET-VERIFY-001", "MET-PERF-029", "MET-PERF-030", "MET-LINUX-006", "MET-VERIFY-002", "MET-VERIFY-003", "MET-VERIFY-004", "MET-ENFORCE-004", "MET-ENFORCE-005", "MET-ENFORCE-006", "MET-ENFORCE-007", "MET-PERF-031", "MET-ENFORCE-008", "MET-ENFORCE-009", "MET-SECTOR-001", "MET-PERF-032", "MET-ENFORCE-010", "MET-ENFORCE-011", "MET-ENFORCE-012", "MET-ENFORCE-013", "MET-ENFORCE-014", "MET-ENFORCE-015", "MET-ENFORCE-016", "MET-PERF-035", "MET-PERF-036", "MET-SECTOR-002", "MET-ENFORCE-017", "MET-ENFORCE-018", "MET-ENFORCE-019", "MET-ENFORCE-020", "MET-ENFORCE-021", "MET-ENFORCE-022", "MET-ENFORCE-023", "MET-PERF-037", "MET-ENFORCE-024", "MET-ADOPT-003", "MET-MAS-001", "MET-MAS-002", "MET-MAS-006", "MET-ENFORCE-025", "MET-MAS-003", "MET-PERF-038", "MET-ADOPT-004", "MET-ENFORCE-026", "MET-ENFORCE-027", "MET-PERF-039", "MET-ENFORCE-028", "MET-ENFORCE-029", "MET-PERF-040", "MET-ENFORCE-030", "MET-ENFORCE-031", "MET-ENFORCE-032", "MET-MAS-004", "MET-ENFORCE-033", "MET-ENFORCE-034", "MET-ENFORCE-035", "MET-ENFORCE-036", "MET-ENFORCE-037", "MET-LINUX-007", "MET-ENFORCE-038", "MET-PERF-041", "MET-ENFORCE-039", "MET-PERF-042", "MET-ENFORCE-040", "MET-GOV-001", "MET-ENFORCE-041", "MET-GOV-002", "MET-LIVE-002", "MET-GOV-003", "MET-LIVE-003", "MET-LIVE-004", "MET-LINUX-009", "MET-ENFORCE-042", "MET-LINUX-008", "MET-GOV-004", "MET-ADOPT-005", "MET-GOV-005", "MET-PERF-043", "MET-ENFORCE-043", "MET-ADOPT-006", "MET-PERF-044", "MET-SECTOR-003", "IND-BANK-001", "MET-VERIFY-005", "DIST-TRANSPORT-001", "CTRL-TRANSPORT-001", "MET-SECTOR-004", "IND-BANK-002", "MET-PERF-045", "MET-SECTOR-005", "IND-BANK-002A", "MET-VERIFY-006", "DIST-005A", "CTRL-FIX-004", "MET-PERF-046", "MET-ADOPT-007", "MET-PERF-047", "MET-VERIFY-007", "DIST-TRANSPORT-002", "CTRL-TRANSPORT-002", "IND-TRANSPORT-001", "MET-REGISTRY-001", "LAB-REPO-001", "MET-ADOPT-008", "MET-PERF-049", "MET-006", "MET-007", "LAB-SYNC-001", "MET-008", "MET-PERF-050", "MET-009", "PLANE-BOOTSTRAP-R05", "PLANE-BOOTSTRAP-R06", "PLANE-BOOTSTRAP-R08", "DIST-TRANSPORT-002A", "CTRL-TRANSPORT-002A", "IND-TRANSPORT-001A", "LAB-TRANSPORT-001", "MET-010", "IND-BANK-003", "LAB-SYNC-002", "MET-011", "MET-012", "MODEL-ADOPT-PINS-001", "IND-BANK-003A", "EXEC-TEMPORAL-PINS-001", "MET-013", "MET-014", "MET-015", "EXEC-ML-ADOPT-PINS-001", "MET-016", "MET-017", "IND-BANK-003B", "UI-REPO-BOOTSTRAP-R15", "MET-018", "CTRL-CLOSURE-001", "MET-019", "CTRL-CONSOLE-HONEST-001", "MET-020", "MET-021", "MET-022", "MET-023", "MET-024", "MET-025", "MET-026", "MET-027", "MET-028", "OP-002A", "DIST-005B", "MET-029", "DIST-CLOSURE-001", "MET-030", "MET-031", "TRUST-SAFE-ADOPT-PINS-001", "MET-032", "MET-033", "RUN-UI-ADOPT-PINS-001", "MET-034", "MET-035", "MET-036", "IND-BANK-003C", "CON-TRANSPORT-001", "MET-PERF-051", "MET-PERF-052", "CON-PROTOCOL-001", "CTRL-SETUP-LATER-001", "MET-PERF-053", "KN-TRANSPORT-001", "CTRL-STATUS-HONEST-001", "TRUST-SAFE-OPA-001", "CON-PROTOCOL-002", "MET-PERF-054", "CTRL-EXIT-001", "OP-VERIFIER-JOB-001", "CON-REPO-WORDS-001", "MET-PERF-055", "KN-TRANSPORT-001A", "CTRL-SQL-FIX-001", "TRUST-SQL-FIX-001", "MET-039", "CON-RETRIEVAL-001", "EXEC-ORCH-PG-001", "MODEL-PATH-001", "TRUST-ACCESS-START-001", "CTRL-ASK-PAGE-001", "RUN-UI-ADOPT-PINS-001A", "MET-040", "KN-PATH-001", "RUN-PATH-001", "TRUST-PERSON-TOKEN-001", "CTRL-CONSOLE-TRUE-001"},
                "138 exact predecessors, performance packet and two exact credential packets")
        try:
            from validate_credential_lifecycle import validate_additions as credential_additions
        except ImportError:
            from scripts.validate_credential_lifecycle import validate_additions as credential_additions
        errors.extend(credential_additions(packets))
        errors.extend(ordering_additions(packets))
        packet = packets["MET-PERF-001"]
        prefix = ["uv", "run", "--offline", "--frozen", "--no-sync", "python"]
        previous_commands = packets["MET-REPAIR-011"]["offlineAcceptanceCommands"]
        expected = [prefix + ["ci/measure_yaml_parsing.py"], *previous_commands[:-2],
                    prefix + ["scripts/validate_ci_performance.py"], *previous_commands[-2:]]
        require(packet["offlineAcceptanceCommands"] == expected and len(expected) == 19,
                "complete declared replay/validator commands required")
        errors.extend(validate_test_preservation(record, inputs[BEFORE_PATH], current_tests))
        return errors
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError, SyntaxError, RecursionError, yaml.YAMLError):
        return ["invalid bounded CI-performance authority"]


def main():
    try:
        packets = {p.stem: safe_load(regular_bytes(ROOT, str(p.relative_to(ROOT))))
                   for p in (ROOT / "task-packets").glob("*.yaml")}
        errors = validate_ci_performance(packets, *load_performance_inputs(ROOT))
    except (OSError, ValueError, TypeError, RecursionError, yaml.YAMLError):
        errors = ["performance authority unavailable"]
    for error in errors:
        print("ERROR: " + error)
    if not errors:
        print("CI performance authority valid: 383 packets; historical 139 authority and all prior tests/both complete replays preserved; no native acceptance.")
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
