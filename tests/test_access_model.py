"""MET-025 (ACCESS-MODEL-001): the access model (the closed lists of permissions and roles, the four scope kinds and
the persona rule), its vectors, its reference model and its checker.

The live record passes the checker (scripts/validate_access_model.py, ACCESS_RECORD to ACCESS_VECTOR) and validates
against its definition in the schema (architecture/access-model/schema.json, JSON Schema draft 2020-12, with the
repository's pinned jsonschema), as do the lists (the top level) and the vectors; the schema and the model
(scripts/access_model.py) agree on every vector (CONTRACT_307 r2 section 3h), the schema taken at the definition the
case's check selects: the valid cases pass both; V-01a, V-01b and V-03 are refused by nameInput's two branches and
V-04 by objectRef, and by the model under their own codes; the relational cases pass the schema and are refused by
the model with their codes; N-3 (a permission with a trailing newline) is the model's alone: Python jsonschema applies
`pattern` with re.search, so no jsonschema refusal is claimed for it. A vector's pointer is compared with the model's
result only, never with jsonschema's error path. Then each code fires on its vectors and on no valid case, each
refusal case passes with its rule disabled, the codes run in their order and each check returns only its own,
`expand` and `granted` (segment-wise descent, no permission from a persona), the lists by script, the patterns,
in-memory failing cases for each checker code, and the two sources unchanged (their pins hold). Every case mutates a
copy of the live bytes behind an injected reader; no file is written."""
import copy
import hashlib
import importlib.util
import json
import re
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


AM = _load("scripts/validate_access_model.py", "validate_access_model_under_test")
MODEL = _load("scripts/access_model.py", "access_model_under_test")
READ = AM.disk_reader(ROOT)
RECORD = json.loads(READ(AM.RECORD_PATH))
SCHEMA = json.loads(READ(AM.SCHEMA_PATH))
LISTS = json.loads(READ(AM.LISTS_PATH))
VECTORS = json.loads(READ(AM.VECTORS_PATH))
CASES = {c["id"]: c for c in VECTORS["cases"]}
VALID = tuple("AM-P-%d" % n for n in range(1, 14))
SCHEMA_SEEN = ("AM-V-01a", "AM-V-01b", "AM-V-03", "AM-V-04")
MODEL_ONLY = ("AM-N-3",)
RELATIONAL = tuple(i for i in CASES if i not in VALID + SCHEMA_SEEN + MODEL_ONLY)
REFUSALS = tuple(i for i in CASES if i not in VALID)
ACCEPT = {"accept": True}
O = "organization/o1"
D1 = O + "/department/d1"
W1 = D1 + "/workspace/w1"
F1 = W1 + "/workflow/f1"


def _bytes(value):
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _reader(record=None, vectors=None, lists=None, files=None, repin=True):
    """A reader over the live bytes with overrides; every overridden file the record pins is re-pinned (unless
    repin is False)."""
    record = copy.deepcopy(RECORD if record is None else record)
    over = dict(files or {})
    if vectors is not None:
        over[AM.VECTORS_PATH] = _bytes(vectors)
    if lists is not None:
        over[AM.LISTS_PATH] = _bytes(lists)
    pins = [record[key] for key in ("schema", "lists", "vectors", "model")]
    pins += [row for row in record["sources"] if "path" in row]
    for pin in pins:
        if repin and pin["path"] in over:
            pin["sha256"] = hashlib.sha256(over[pin["path"]]).hexdigest()
    over[AM.RECORD_PATH] = _bytes(record)
    return lambda path: over[path] if path in over else READ(path)


def _codes(**kwargs):
    return [code for code, _ in AM.check(_reader(**kwargs))]


def _validator(name):
    return jsonschema.Draft202012Validator(dict(SCHEMA["$defs"][name], **{"$defs": SCHEMA["$defs"]}))


TOP = jsonschema.Draft202012Validator(SCHEMA)


def _schema_refuses(check, value):
    validator = TOP if check == "LISTS" else _validator(MODEL.INPUT_DEFS[check])
    return list(validator.iter_errors(value)) != []


def _run(case_id, disabled=()):
    case = CASES[case_id]
    return MODEL.check(case["check"], copy.deepcopy(case["input"]), LISTS, disabled)


def _bind(n, role, obj):
    return {"principal": {"kind": "PERSON", "id": "p%d" % n}, "role": role, "object": obj}


# ---- the live record, the schema and the files ----

def test_live_record_passes_the_checker():
    assert AM.check(READ) == []
    assert AM.main([str(ROOT)]) == 0


def test_schema_is_valid_2020_12_and_the_live_files_validate():
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    assert SCHEMA["$id"] == MODEL.SCHEMA_ID and SCHEMA["$ref"] == "#/$defs/listsFile"
    assert list(_validator("record").iter_errors(RECORD)) == []
    assert list(TOP.iter_errors(LISTS)) == []
    assert list(_validator("vectorsFile").iter_errors(VECTORS)) == []


def test_record_required_list_is_its_keys():
    assert SCHEMA["$defs"]["record"]["required"] == list(RECORD)
    assert len(RECORD) == 15
    assert RECORD["item"] == "ACCESS-MODEL-001" and RECORD["packet"] == "MET-025"
    assert RECORD["status"] == "CONTRACT_ADOPTED"


def test_vector_counts():
    ids = [c["id"] for c in VECTORS["cases"]]
    assert len(ids) == len(set(ids)) == 50
    assert [sum(1 for i in ids if i.startswith(p)) for p in ("AM-P-", "AM-V-", "AM-N-")] == [13, 33, 4]


# ---- schema and model agree, per vector ----

@pytest.mark.parametrize("case_id", VALID)
def test_valid_cases_pass_schema_and_model(case_id):
    case = CASES[case_id]
    assert case["expect"] == ACCEPT
    assert not _schema_refuses(case["check"], case["input"])
    assert _run(case_id) == ACCEPT


@pytest.mark.parametrize("case_id", SCHEMA_SEEN)
def test_schema_seen_refusals(case_id):
    case = CASES[case_id]
    assert _schema_refuses(case["check"], case["input"])
    assert _run(case_id) == case["expect"]
    assert case["expect"]["refuse"] in ("WILDCARD", "KIND_MISMATCH", "OBJECT_KIND")


@pytest.mark.parametrize("case_id", RELATIONAL)
def test_relational_refusals_pass_the_schema(case_id):
    case = CASES[case_id]
    assert not _schema_refuses(case["check"], case["input"])
    assert _run(case_id) == case["expect"]


def test_trailing_newline_is_the_models_alone():
    case = CASES["AM-N-3"]
    assert _run("AM-N-3") == {"refuse": "SHAPE", "pointer": "/permissions/16/permission"} == case["expect"]
    assert MODEL.check("NAME", {"required": "PERMISSION", "name": "workflow:view\n"}, LISTS)["refuse"] == "SHAPE"


# ---- per code ----

@pytest.mark.parametrize("code", MODEL.CODES)
def test_each_code_fires_on_its_vectors_and_no_valid_case(code):
    want = {i for i, c in CASES.items() if c["expect"].get("refuse") == code}
    assert want
    assert {i for i in CASES if _run(i).get("refuse") == code} == want
    assert all(_run(i) == ACCEPT for i in VALID)


@pytest.mark.parametrize("case_id", REFUSALS)
def test_isolation_each_refusal_passes_with_its_rule_disabled(case_id):
    assert _run(case_id, disabled=(CASES[case_id]["expect"]["refuse"],)) == ACCEPT


def test_code_order_and_each_checks_own_codes():
    assert MODEL.CODES == ("SHAPE", "WILDCARD", "KIND_MISMATCH", "NOT_LISTED", "OBJECT_KIND", "SCOPE_MISMATCH",
                           "LIST_NOT_CLOSED", "RESERVED_PERMISSION", "SECOND_DEPARTMENT_ADMIN", "CONFIRMER_REFUSED",
                           "DELEGATED_REFUSED", "NOT_GRANTED", "GRANT_REFUSED", "BREAK_GLASS_READ_ONLY",
                           "USAGE_SCOPE", "TWO_PERSONAS", "PERSONA_ASSIGNER", "MENU_WIDENED")
    assert len(MODEL.CODES) == 18 and MODEL.CHECKS == tuple(MODEL.CHECK_CODES)
    for check, codes in MODEL.CHECK_CODES.items():
        assert list(codes) == [c for c in MODEL.CODES if c in codes]
    for case in CASES.values():
        got = MODEL.check(case["check"], case["input"], LISTS)
        assert got.get("refuse") in (None,) + MODEL.CHECK_CODES[case["check"]]


def test_first_pointer_in_document_order():
    value = copy.deepcopy(CASES["AM-P-13"]["input"])
    value["departmentMenu"] = ["m5", "m1", "m4"]
    assert MODEL.check("MENU", value, LISTS) == {"refuse": "MENU_WIDENED", "pointer": "/departmentMenu/0"}
    value = copy.deepcopy(CASES["AM-P-4"]["input"])
    value["bindings"][3]["object"] = O + "/person/p4"
    value["bindings"][1]["object"] = O + "/team/t1"
    assert MODEL.check("BINDINGS", value, LISTS) == {"refuse": "OBJECT_KIND", "pointer": "/bindings/1/object"}


def test_unknown_check_is_refused_by_the_model():
    with pytest.raises(ValueError):
        MODEL.check("TENANT", {}, LISTS)


# ---- expand and granted ----

def test_expand_gives_each_roles_set():
    for row in LISTS["roles"]:
        assert MODEL.expand(row["role"], LISTS) == tuple(row["permissions"])
    assert MODEL.expand("workspace.editor", LISTS) == ()


def test_granted_descends_segment_wise():
    org = [_bind(1, "organization.admin", O)]
    assert "workspace:break-glass" in MODEL.granted(org, F1, LISTS)
    assert MODEL.granted(org, "organization/o10/department/d1", LISTS) == set()
    dept = [_bind(2, "department.admin", D1)]
    assert "usage:view" in MODEL.granted(dept, W1, LISTS)
    assert MODEL.granted(dept, O + "/department/d10", LISTS) == set()
    assert MODEL.granted(dept, O, LISTS) == set()
    owner = [_bind(3, "workflow.owner", F1)]
    assert MODEL.granted(owner, W1, LISTS) == set()


def test_no_permission_from_a_persona():
    value = copy.deepcopy(CASES["AM-V-15"]["input"])
    assert value["bindings"] == [] and value["persona"] is not None
    assert MODEL.check("ACCESS", value, LISTS)["refuse"] == "NOT_GRANTED"
    assert LISTS["personaRule"]["grantsPermissions"] is False


# ---- the lists, by script ----

def test_lists_closed_under_the_role_table():
    listed = [row["permission"] for row in LISTS["permissions"]]
    held = {p for row in LISTS["roles"] for p in row["permissions"]}
    assert len(listed) == len(set(listed)) == 17 and set(listed) == held
    assert len(LISTS["roles"]) == 7


def test_reserved_permissions_on_organization_admin_alone():
    for permission in MODEL.RESERVED:
        assert [row["role"] for row in LISTS["roles"] if permission in row["permissions"]] == ["organization.admin"]


def test_scope_kinds_equal_prefixes_and_the_default_list():
    assert LISTS["scopeKinds"] == list(MODEL.SCOPE_KINDS) == SCHEMA["$defs"]["scopeKind"]["enum"]
    assert all(row["role"].split(".")[0] == row["scopeKind"] for row in LISTS["roles"])
    assert LISTS["delegableDefault"] == ["workspace.viewer", "workflow.reviewer", "workflow.confirmer"]


# ---- the patterns ----

def _accepts(name, value):
    return list(_validator(name).iter_errors(value)) == []


def test_patterns_accept_the_lists_names():
    for row in LISTS["permissions"]:
        assert re.fullmatch(MODEL.PERMISSION_PATTERN, row["permission"]) and _accepts("permission", row["permission"])
    for row in LISTS["roles"]:
        assert re.fullmatch(MODEL.ROLE_PATTERN, row["role"]) and _accepts("role", row["role"])


@pytest.mark.parametrize("value", ["task:*", "Workflow:view", "workflow:", "workflow:examples:view:x",
                                   "tenant.admin", "workspace.Owner"])
def test_patterns_refuse(value):
    for pattern, name in ((MODEL.PERMISSION_PATTERN, "permission"), (MODEL.ROLE_PATTERN, "role")):
        assert re.fullmatch(pattern, value) is None
        assert not _accepts(name, value)


def test_object_ref_pattern():
    assert re.fullmatch(MODEL.OBJECT_PATTERN, O + "/workspace/w1") and _accepts("objectRef", O + "/workspace/w1")
    for value in ("department/d1", D1 + "/department/d2", O + "/workspace/w1/department/d1", O + "/person/p1"):
        assert re.fullmatch(MODEL.OBJECT_PATTERN, value) is None
        assert not _accepts("objectRef", value)


# ---- the checker's codes ----

def test_checker_record_code():
    record = copy.deepcopy(RECORD)
    del record["outOfScope"]
    assert _codes(record=record) == ["ACCESS_RECORD"]
    record = copy.deepcopy(RECORD)
    record["codes"] = list(reversed(record["codes"]))
    assert _codes(record=record) == ["ACCESS_RECORD"]


def test_checker_basis_code_broken_pin_and_model_import():
    trust = READ(AM.TRUST_PATH) + b"\n"
    assert _codes(files={AM.TRUST_PATH: trust}, repin=False) == ["ACCESS_BASIS"]
    model = b"import json\n" + READ(AM.MODEL_PATH)
    assert _codes(files={AM.MODEL_PATH: model}) == ["ACCESS_BASIS"]


def test_checker_basis_code_lists_not_closed_and_reserved():
    """The vectors replay with the lists document read, so a broken document may break a replay too: the claim is
    that ACCESS_BASIS comes first and names the model's LISTS check."""
    for edit, code in ((lambda v: v["permissions"].append({"permission": "workflow:delete", "meaning": "delete"}),
                        "LIST_NOT_CLOSED"),
                       (lambda v: v["roles"][1]["permissions"].append("workspace:break-glass"),
                        "RESERVED_PERMISSION")):
        lists = copy.deepcopy(LISTS)
        edit(lists)
        refusals = AM.check(_reader(lists=lists))
        assert refusals[0][0] == "ACCESS_BASIS" and "LISTS check" in refusals[0][1] and code in refusals[0][1]


def test_checker_vector_code():
    vectors = copy.deepcopy(VECTORS)
    vectors["cases"][1]["expect"] = {"refuse": "NOT_LISTED", "pointer": "/name"}
    vectors["cases"][1]["polarity"] = "NEGATIVE"
    assert _codes(vectors=vectors) == ["ACCESS_VECTOR"]


def test_disk_reader_reads_its_paths_only():
    with pytest.raises(ValueError):
        READ("task-packets/README.md")
    assert len(AM.PATHS) == 9


def test_sources_unchanged_their_pins_hold():
    pins = [row for row in RECORD["sources"] if "path" in row]
    assert [row["path"] for row in pins] == [AM.AUTHORITY_PATH, AM.TRUST_PATH] == [
        "architecture/authority-map.json", "docs/harnesses/trust.security-safety.md"]
    for row in pins:
        assert hashlib.sha256(READ(row["path"])).hexdigest() == row["sha256"]


def test_the_count_cascade_reaches_this_head():
    """The count cascade reaches this head (CONTRACT_307 r3 section 3h; OQ-C306-5 (a)'s form): the YAML catalog
    under task-packets/ counts C, and the two count-literal lines read C (C = C(306) + 1 + K, K = 0; L4)."""
    count = 346
    assert len(list((ROOT / "task-packets").glob("*.yaml"))) == count
    packets_test = (ROOT / "tests/test_task_packets.py").read_text(encoding="utf-8")
    readiness = (ROOT / "scripts/validate_readiness.py").read_text(encoding="utf-8")
    line = r"(?m)^    assert len\(files\) == EXPECTED_PACKET_COUNT == (\d+)$"
    assert re.findall(line, packets_test) == [str(count)]
    assert re.findall(r"(?m)^EXPECTED_PACKET_COUNT = (\d+)$", readiness) == [str(count)]
