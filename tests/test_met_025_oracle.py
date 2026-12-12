"""D5a non-author tests for MET-025 (ACCESS-MODEL-001), slot 307: the access model, in seven parts.

Owner decision D5a: these black-box tests were written outside the candidate, by someone who is not its builder,
from CN's three texts alone (CONTRACT_307 r3, SCOPE-307 r1 and the MET-025 YAML) and the operator-stated facts of
the brief. Every expected value cites its source on the assert's own line or the line directly above it:
CONTRACT_307 (sections 1, 3a to 3g and 4), SCOPE-307 r1, the MET-025 YAML, or operator-stated. The repository's
files (the seven members, the index docs, the authority, the hunk-class record, the registry, the two kept sources
and the packet YAMLs) are fixtures to load and mutate, never the source of an expectation.

C18, the era-read rule: every repository file is read through the head's era readers (reviewed_bytes, _verified,
_bound_read); the one rooted listing is current_catalog_names(), which lists names and reads no bytes. The model
and the validator reach these tests only as era modules the head executes (_era_model), one fresh module per test.
"""

from __future__ import annotations

import copy
import importlib.util
import itertools
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_HEAD_SPEC = importlib.util.spec_from_file_location("met_025_d5a_head", ROOT / "scripts" / "validate_met_025.py")
head = importlib.util.module_from_spec(_HEAD_SPEC)
_HEAD_SPEC.loader.exec_module(head)


def current_catalog_names():
    """The current catalog's names: sorted stems of the task-packets YAML names (names only, no bytes)."""
    return sorted(path.stem for path in (head.ROOT / "task-packets").glob("*.yaml"))


# ---------------------------------------------------------------------------------------------------------------
# Literals taken from CN (each assert below cites its source again).
# ---------------------------------------------------------------------------------------------------------------

MODEL_PATH = "scripts/access_model.py"
VALIDATOR_PATH = "scripts/validate_access_model.py"
SCHEMA_PATH = "architecture/access-model/schema.json"
LISTS_PATH = "architecture/access-model/lists.json"
VECTORS_PATH = "architecture/access-model/vectors.json"
RECORD_PATH = "architecture/access-model/record.json"
SEVEN_MEMBERS = (
    "architecture/access-model/lists.json",
    "architecture/access-model/record.json",
    "architecture/access-model/schema.json",
    "architecture/access-model/vectors.json",
    "scripts/access_model.py",
    "scripts/validate_access_model.py",
    "tests/test_access_model.py",
)
HEAD_TEST = "tests/test_met_025.py"
HUNK_CLASSES_307 = "architecture/chain-checkpoint/hunk-classes/307.json"
INDEX_DOCS = (
    "docs/MASTER_DEVELOPMENT_PLAN.md",
    "docs/repositories/00-harness-engineering.md",
    "task-packets/README.md",
)
AUTHORITY_MAP = "architecture/authority-map.json"

SCHEMA_ID = "harness.planeon.ai/access-model/v1"
LISTS_VERSION = "harness.planeon.ai/access-model-lists/v1"
VECTORS_VERSION = "harness.planeon.ai/access-model-vectors/v1"
SCOPE_KINDS = ("organization", "department", "workspace", "workflow")

PERMISSION_RE = r"^[a-z]+(-[a-z]+)*(:[a-z]+(-[a-z]+)*){1,2}$"
ROLE_RE = r"^(organization|department|workspace|workflow)\.[a-z]+(-[a-z]+)*$"
OBJECT_RE = (
    r"^organization/[a-z0-9][a-z0-9-]{0,62}(/department/[a-z0-9][a-z0-9-]{0,62})?"
    r"(/workspace/[a-z0-9][a-z0-9-]{0,62})?(/workflow/[a-z0-9][a-z0-9-]{0,62})?$"
)
PRINCIPAL_ID_RE = r"^[a-z0-9][a-z0-9-]{0,62}$"
PERSONA_KEY_RE = r"^[a-z][a-z0-9-]{0,62}$"
MENU_ENTRY_RE = r"^[a-z][a-z0-9-]{0,62}$"
FIELD_TOKEN_RE = r"^[a-z][a-z0-9-]{0,62}$"

SCHEMA_DEFS = (
    "scopeKind", "permission", "role", "permissionEntry", "roleEntry", "personaRule", "listsFile", "objectRef",
    "principal", "binding", "personaKey", "menuEntry", "nameInput", "bindingsInput", "grantInput", "accessInput",
    "usageInput", "personasInput", "menuInput", "pin", "case", "vectorsFile", "record",
)

PERMISSIONS = (
    "budget:allocate", "budget:view", "usage:view", "settings:edit-department-menu", "rolebinding:manage",
    "workspace:break-glass", "persona:assign", "settings:edit-organization-menu", "workspace:view",
    "workspace:share", "workflow:view", "workflow:edit", "workflow:run", "workflow:examples:view",
    "workflow:examples:confirm", "approval:view", "approval:act",
)
ROLE_TABLE = (
    ("organization.admin", "organization", (
        "rolebinding:manage", "persona:assign", "settings:edit-organization-menu", "settings:edit-department-menu",
        "budget:allocate", "budget:view", "usage:view", "workspace:break-glass")),
    ("department.admin", "department", (
        "budget:allocate", "budget:view", "usage:view", "settings:edit-department-menu", "rolebinding:manage")),
    ("workspace.owner", "workspace", (
        "workspace:view", "workspace:share", "workflow:view", "workflow:edit", "workflow:run")),
    ("workspace.viewer", "workspace", ("workspace:view", "workflow:view")),
    ("workflow.owner", "workflow", ("workflow:view", "workflow:edit", "workflow:run", "workflow:examples:view")),
    ("workflow.reviewer", "workflow", ("workflow:view", "approval:view", "approval:act")),
    ("workflow.confirmer", "workflow", ("workflow:examples:view", "workflow:examples:confirm")),
)
ROLES = tuple(row[0] for row in ROLE_TABLE)
DELEGABLE_DEFAULT = ("workspace.viewer", "workflow.reviewer", "workflow.confirmer")
RESERVED = ("workspace:break-glass", "persona:assign")
VIEW_PERMISSIONS = ("workspace:view", "workflow:view", "workflow:examples:view")
USAGE_FIELDS = ("given", "used", "left")

CHECKS = ("LISTS", "NAME", "BINDINGS", "GRANT", "ACCESS", "USAGE", "PERSONAS", "MENU")
CODES = (
    "SHAPE", "WILDCARD", "KIND_MISMATCH", "NOT_LISTED", "OBJECT_KIND", "SCOPE_MISMATCH", "LIST_NOT_CLOSED",
    "RESERVED_PERMISSION", "SECOND_DEPARTMENT_ADMIN", "CONFIRMER_REFUSED", "DELEGATED_REFUSED", "NOT_GRANTED",
    "GRANT_REFUSED", "BREAK_GLASS_READ_ONLY", "USAGE_SCOPE", "TWO_PERSONAS", "PERSONA_ASSIGNER", "MENU_WIDENED",
)
CHECK_CODES = {
    "LISTS": ("SHAPE", "WILDCARD", "KIND_MISMATCH", "SCOPE_MISMATCH", "LIST_NOT_CLOSED", "RESERVED_PERMISSION"),
    "NAME": ("SHAPE", "WILDCARD", "KIND_MISMATCH", "NOT_LISTED"),
    "BINDINGS": ("SHAPE", "NOT_LISTED", "OBJECT_KIND", "SCOPE_MISMATCH", "SECOND_DEPARTMENT_ADMIN",
                 "CONFIRMER_REFUSED", "DELEGATED_REFUSED"),
    "GRANT": ("SHAPE", "NOT_LISTED", "OBJECT_KIND", "SCOPE_MISMATCH", "NOT_GRANTED", "GRANT_REFUSED"),
    "ACCESS": ("SHAPE", "NOT_LISTED", "OBJECT_KIND", "DELEGATED_REFUSED", "NOT_GRANTED", "BREAK_GLASS_READ_ONLY"),
    "USAGE": ("SHAPE", "OBJECT_KIND", "NOT_GRANTED", "USAGE_SCOPE"),
    "PERSONAS": ("SHAPE", "OBJECT_KIND", "TWO_PERSONAS", "PERSONA_ASSIGNER"),
    "MENU": ("SHAPE", "OBJECT_KIND", "NOT_GRANTED", "MENU_WIDENED"),
}
VALIDATOR_CODES = ("ACCESS_RECORD", "ACCESS_BASIS", "ACCESS_VECTOR")

# CONTRACT_307 section 3e (each label's check and its code; None for a valid case); P labels' checks and the
# V labels' checks per section 3b's check units; N labels are LISTS cases (operator-stated).
VECTOR_LABELS = {
    "AM-P-1": ("LISTS", None),
    "AM-P-2": ("NAME", None),
    "AM-P-3": ("NAME", None),
    "AM-P-4": ("BINDINGS", None),
    "AM-P-5": ("GRANT", None),
    "AM-P-6": ("GRANT", None),
    "AM-P-7": ("GRANT", None),
    "AM-P-8": ("ACCESS", None),
    "AM-P-9": ("ACCESS", None),
    "AM-P-10": ("ACCESS", None),
    "AM-P-11": ("USAGE", None),
    "AM-P-12": ("PERSONAS", None),
    "AM-P-13": ("MENU", None),
    "AM-V-01a": ("NAME", "KIND_MISMATCH"),
    "AM-V-01b": ("NAME", "KIND_MISMATCH"),
    "AM-V-02a": ("NAME", "NOT_LISTED"),
    "AM-V-02b": ("NAME", "NOT_LISTED"),
    "AM-V-03": ("NAME", "WILDCARD"),
    "AM-V-04": ("BINDINGS", "OBJECT_KIND"),
    "AM-V-05": ("BINDINGS", "SCOPE_MISMATCH"),
    "AM-V-06a": ("GRANT", "GRANT_REFUSED"),
    "AM-V-06b": ("GRANT", "GRANT_REFUSED"),
    "AM-V-06c": ("GRANT", "GRANT_REFUSED"),
    "AM-V-06d": ("GRANT", "GRANT_REFUSED"),
    "AM-V-07": ("BINDINGS", "SECOND_DEPARTMENT_ADMIN"),
    "AM-V-08a": ("ACCESS", "NOT_GRANTED"),
    "AM-V-08b": ("ACCESS", "NOT_GRANTED"),
    "AM-V-08c": ("ACCESS", "DELEGATED_REFUSED"),
    "AM-V-09a": ("ACCESS", "BREAK_GLASS_READ_ONLY"),
    "AM-V-09b": ("ACCESS", "BREAK_GLASS_READ_ONLY"),
    "AM-V-09c": ("ACCESS", "BREAK_GLASS_READ_ONLY"),
    "AM-V-09d": ("ACCESS", "BREAK_GLASS_READ_ONLY"),
    "AM-V-10a": ("USAGE", "USAGE_SCOPE"),
    "AM-V-10b": ("USAGE", "USAGE_SCOPE"),
    "AM-V-11": ("ACCESS", "NOT_GRANTED"),
    "AM-V-12a": ("BINDINGS", "CONFIRMER_REFUSED"),
    "AM-V-12b": ("BINDINGS", "DELEGATED_REFUSED"),
    "AM-V-13a": ("ACCESS", "NOT_GRANTED"),
    "AM-V-13b": ("ACCESS", "NOT_GRANTED"),
    "AM-V-13c": ("ACCESS", "NOT_GRANTED"),
    "AM-V-14": ("PERSONAS", "TWO_PERSONAS"),
    "AM-V-15": ("ACCESS", "NOT_GRANTED"),
    "AM-V-16": ("MENU", "MENU_WIDENED"),
    "AM-V-17a": ("LISTS", "LIST_NOT_CLOSED"),
    "AM-V-17b": ("LISTS", "LIST_NOT_CLOSED"),
    "AM-V-18": ("PERSONAS", "PERSONA_ASSIGNER"),
    "AM-N-1": ("LISTS", "RESERVED_PERMISSION"),
    "AM-N-2": ("LISTS", "RESERVED_PERMISSION"),
    "AM-N-3": ("LISTS", "SHAPE"),
    "AM-N-4": ("LISTS", "SCOPE_MISMATCH"),
}
REFUSAL_LABELS = tuple(label for label, (_check, code) in VECTOR_LABELS.items() if code is not None)

# The head's messages (operator-stated, whole).
MSG_CATALOG_LOSS = "unexpected packet addition or loss"
MSG_V1_SEVEN = "MET-025 V1 the packet files are exactly the seven"
MSG_V1_DIGEST = "MET-025 V1 a packet file's bytes equal its pinned digest: "
MSG_E1 = {
    "member-missing": "MET-025 E1 the seven new files",
    "member-byte": "MET-025 E1 the new files' bytes are the reviewed ones",
    "before-not-base": "MET-025 E1 the index docs' before bytes are the base's",
    "after-changed": "MET-025 E1 the index docs' after bytes are the reviewed ones",
    "kept-changed": "MET-025 E1 authority-map.json and trust.security-safety.md are unchanged",
}
MSG_E2_BYTES = "MET-025 E2 the base files equal their base bytes"
MSG_E2_CHANGED = "MET-025 E2 this step changes no base file"
MSG_E3 = "MET-025 E3 class-other hunks fall only on the named files"
MSG_V4 = "the registry differs from the base by exactly the MET-025 packet rider, pinning the generic packet brief"
MSG_V6 = "MET-025 V6 the hunk-class record's context is this step's names"

O1 = "organization/o1"
D1 = O1 + "/department/d1"
W1 = D1 + "/workspace/w1"
F1 = W1 + "/workflow/f1"

# ---------------------------------------------------------------------------------------------------------------
# Helpers (plain data only; no patching).
# ---------------------------------------------------------------------------------------------------------------

_CLOSED_TOKEN = re.compile(
    r"(?:^|[_./-])(?:" + "|".join("w0" + digit for digit in "34") + r")(?=$|[_./-])", re.IGNORECASE
)
_MODULE_NAMES = itertools.count(1)


def _passes_closed_check(path):
    return not _CLOSED_TOKEN.search(path)


def _fresh_name(kind):
    return f"met025_d5a_{kind}_{next(_MODULE_NAMES)}"


def _model():
    return head._era_model(MODEL_PATH, _fresh_name("model"))


def _validator(model):
    return head._era_model(VALIDATOR_PATH, _fresh_name("validator"), imports={"access_model": model})


def _era_json(path):
    return json.loads(head._verified(path))


def _dump(document):
    return (json.dumps(document, indent=2) + "\n").encode("utf-8")


def _flip_first_byte(raw):
    return bytes([raw[0] ^ 0x01]) + raw[1:]


def _reader(served=None):
    served = dict(served or {})

    def read(path):
        if path in served:
            return served[path]
        if path in head.ERA_SHA256:
            return head._verified(path)
        if path in head.KEPT_SHA256:
            return head._bound_read(path, head.KEPT_SHA256[path])
        raise ValueError("the D5a reader serves only the era files and the kept sources")

    return read


def _person(pid):
    return {"kind": "PERSON", "id": pid}


def _binding(pid, role, obj):
    return {"principal": _person(pid), "role": role, "object": obj}


def _resolve(document, pointer):
    # CONTRACT_307 section 3d: the pointer is a JSON pointer into the checked value
    assert isinstance(pointer, str) and (pointer == "" or pointer.startswith("/"))
    node = document
    if pointer == "":
        return node
    for raw in pointer[1:].split("/"):
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(node, list):
            # CONTRACT_307 section 3d: a pointer into an array names an index that exists
            assert token.isdigit() and int(token) < len(node)
            node = node[int(token)]
        else:
            # CONTRACT_307 section 3d: a pointer into an object names a member that exists
            assert isinstance(node, dict) and token in node
            node = node[token]
    return node


def _cases_by_id():
    return {case["id"]: case for case in _era_json(VECTORS_PATH)["cases"]}


def _current_catalog():
    return {
        name: head.safe_load(head.reviewed_bytes(f"task-packets/{name}.yaml")) for name in current_catalog_names()
    }


# ---------------------------------------------------------------------------------------------------------------
# Part 1: section 3a's forms (and 3h's pattern cases).
# ---------------------------------------------------------------------------------------------------------------


def test_schema_id_top_level_and_defs():
    """CONTRACT_307 section 3a: the schema's $id, its top level and its $defs names; section 3d: SCHEMA_ID."""
    schema = _era_json(SCHEMA_PATH)
    model = _model()
    assert schema["$id"] == SCHEMA_ID  # CONTRACT_307 section 3a
    assert model.SCHEMA_ID == SCHEMA_ID  # CONTRACT_307 section 3d
    assert schema["$ref"] == "#/$defs/listsFile"  # CONTRACT_307 section 3a
    assert set(SCHEMA_DEFS) <= set(schema["$defs"])  # CONTRACT_307 section 3a


def test_scope_kind_enum_in_chain_order():
    """CONTRACT_307 section 3a: scopeKind is an enum of the four kinds in chain order, equal to SCOPE_KINDS."""
    defs = _era_json(SCHEMA_PATH)["$defs"]
    model = _model()
    assert defs["scopeKind"] == {"enum": list(SCOPE_KINDS)}  # CONTRACT_307 section 3a; operator-stated (enum alone)
    assert tuple(model.SCOPE_KINDS) == SCOPE_KINDS  # CONTRACT_307 section 3d


@pytest.mark.parametrize(
    ("where", "constant", "expected"),
    [
        ("permission", "PERMISSION_PATTERN", PERMISSION_RE),
        ("role", "ROLE_PATTERN", ROLE_RE),
        ("objectRef", "OBJECT_PATTERN", OBJECT_RE),
        ("personaKey", "PERSONA_KEY_PATTERN", PERSONA_KEY_RE),
        ("menuEntry", "MENU_ENTRY_PATTERN", MENU_ENTRY_RE),
        ("principal.id", "PRINCIPAL_ID_PATTERN", PRINCIPAL_ID_RE),
    ],
)
def test_schema_patterns_equal_model_constants(where, constant, expected):
    """CONTRACT_307 sections 3a and 3d: each schema pattern equals the model's constant and 3a's string."""
    defs = _era_json(SCHEMA_PATH)["$defs"]
    model = _model()
    if where == "principal.id":
        node = defs["principal"]["properties"]["id"]
    else:
        node = defs[where]
        assert node["type"] == "string"  # operator-stated (a pattern def has type string)
    assert node["pattern"] == expected  # CONTRACT_307 section 3a
    assert getattr(model, constant) == expected  # CONTRACT_307 section 3d (each 3a's string itself)


@pytest.mark.parametrize(
    ("name", "properties"),
    [
        ("permissionEntry", {"permission", "meaning"}),
        ("roleEntry", {"role", "scopeKind", "permissions"}),
        ("personaRule", {"assignPermission", "perPersonPerOrganization", "grantsPermissions", "keys", "default",
                         "noPersona"}),
        ("listsFile", {"schemaVersion", "scopeKinds", "permissions", "roles", "delegableDefault", "personaRule"}),
        ("principal", {"kind", "id"}),
        ("binding", {"principal", "role", "object"}),
    ],
)
def test_closed_defs(name, properties):
    """CONTRACT_307 sections 3a and 3c: each closed def has exactly its fields, each required."""
    node = _era_json(SCHEMA_PATH)["$defs"][name]
    assert node["additionalProperties"] is False  # CONTRACT_307 section 3a
    assert set(node["properties"]) == properties  # CONTRACT_307 sections 3a and 3c
    assert sorted(node["required"]) == sorted(properties)  # CONTRACT_307 section 3a


def test_principal_kind_enum():
    """CONTRACT_307 sections 3a and 3b: principal's kind is an enum of PERSON and DELEGATED."""
    node = _era_json(SCHEMA_PATH)["$defs"]["principal"]["properties"]["kind"]
    assert sorted(node["enum"]) == ["DELEGATED", "PERSON"]  # CONTRACT_307 sections 3a and 3b


def test_name_input_one_of_two_closed_branches():
    """CONTRACT_307 section 3a [F2]: nameInput is a oneOf of PERMISSION/permission and ROLE/role branches."""
    node = _era_json(SCHEMA_PATH)["$defs"]["nameInput"]
    branches = node["oneOf"]
    assert len(branches) == 2  # CONTRACT_307 section 3a
    seen = {}
    for branch in branches:
        assert branch["additionalProperties"] is False  # CONTRACT_307 section 3a (closed branches)
        assert set(branch["required"]) == {"required", "name"}  # CONTRACT_307 section 3a
        seen[branch["properties"]["required"]["const"]] = branch["properties"]["name"]["$ref"]
    assert seen == {"PERMISSION": "#/$defs/permission", "ROLE": "#/$defs/role"}  # CONTRACT_307 section 3a


def test_usage_input_fields_are_open_tokens():
    """CONTRACT_307 section 3a [F5]: usageInput's fields is a non-empty array of unique open field tokens."""
    fields = _era_json(SCHEMA_PATH)["$defs"]["usageInput"]["properties"]["fields"]
    assert fields["items"]["pattern"] == FIELD_TOKEN_RE  # CONTRACT_307 section 3a
    assert "enum" not in fields["items"]  # CONTRACT_307 section 3a (not an enum of given, used and left)


def test_name_patterns_take_listed_names():
    """CONTRACT_307 section 3h: the 17 permissions and 7 roles of 3c pass the model's patterns (re.fullmatch)."""
    model = _model()
    for permission in PERMISSIONS:
        assert re.fullmatch(model.PERMISSION_PATTERN, permission)  # CONTRACT_307 sections 3c and 3h
    for role in ROLES:
        assert re.fullmatch(model.ROLE_PATTERN, role)  # CONTRACT_307 sections 3c and 3h


@pytest.mark.parametrize(
    "value", ["task:*", "Workflow:view", "workflow:", "workflow:examples:view:x", "tenant.admin", "workspace.Owner"]
)
def test_name_patterns_refuse_3h_cases(value):
    """CONTRACT_307 section 3h: the six refused names match neither the permission nor the role pattern."""
    model = _model()
    assert not re.fullmatch(model.PERMISSION_PATTERN, value)  # CONTRACT_307 section 3h
    assert not re.fullmatch(model.ROLE_PATTERN, value)  # CONTRACT_307 section 3h


@pytest.mark.parametrize(
    ("value", "accepted"),
    [
        ("organization/o1/workspace/w1", True),
        ("organization/o1/workflow/f1", True),
        ("department/d1/workspace/w1", False),
        ("organization/o1/department/d1/department/d2", False),
        ("organization/o1/workspace/w1/department/d1", False),
        ("organization/o1/person/p1", False),
    ],
)
def test_object_pattern_cases(value, accepted):
    """CONTRACT_307 sections 3a [F7] and 3h: OBJECT_PATTERN's accepted and refused chain paths."""
    model = _model()
    assert bool(re.fullmatch(model.OBJECT_PATTERN, value)) is accepted  # CONTRACT_307 sections 3a and 3h


def test_trailing_newline_refused_by_model():
    """CONTRACT_307 section 3a (L9): a NAME input holding a listed permission and a newline is refused."""
    model = _model()
    lists = _era_json(LISTS_PATH)
    got = model.check("NAME", {"required": "PERMISSION", "name": "workflow:view\n"}, lists)
    assert "refuse" in got  # CONTRACT_307 section 3a (L9: re.fullmatch refuses a trailing newline)


# ---------------------------------------------------------------------------------------------------------------
# Part 2: section 3b's check units, object form and rules.
# ---------------------------------------------------------------------------------------------------------------


def test_case_check_enum_and_unknown_check():
    """CONTRACT_307 section 3b: the case def's check enum is the eight; the model refuses another kind."""
    defs = _era_json(SCHEMA_PATH)["$defs"]
    assert sorted(defs["case"]["properties"]["check"]["enum"]) == sorted(CHECKS)  # CONTRACT_307 section 3b
    model = _model()
    lists = _era_json(LISTS_PATH)
    # operator-stated: check raises ValueError for a kind outside the eight (CONTRACT_307 section 3b)
    with pytest.raises(ValueError):
        model.check("ROLES", {"required": "ROLE", "name": "workspace.owner"}, lists)


@pytest.mark.parametrize(
    ("binding", "target", "role"),
    [
        (_binding("p1", "workspace.owner", W1), W1, "workspace.owner"),
        (_binding("p1", "workspace.owner", W1), F1, "workspace.owner"),
        (_binding("p1", "department.admin", D1), W1, "department.admin"),
        (_binding("p1", "organization.admin", O1), "organization/o10/department/d1", None),
        (_binding("p1", "department.admin", D1), "organization/o1/department/d10/workspace/w1", None),
    ],
)
def test_descent_is_segment_wise(binding, target, role):
    """CONTRACT_307 section 3b [F3]: a binding on the target's chain gives its role's set; no bare prefix."""
    model = _model()
    lists = _era_json(LISTS_PATH)
    got = set(model.granted([binding], target, lists))
    expected = set(dict((row[0], row[2]) for row in ROLE_TABLE).get(role, ()))
    assert got == expected  # CONTRACT_307 sections 3b [F3] and 3c


@pytest.mark.parametrize(
    ("target", "code"),
    [(W1, None), (O1, "BREAK_GLASS_READ_ONLY"), (D1, "BREAK_GLASS_READ_ONLY")],
)
def test_break_glass_targets(target, code):
    """CONTRACT_307 section 3b [F6]: break-glass by organization.admin on a workspace for a view permission only."""
    model = _model()
    lists = _era_json(LISTS_PATH)
    value = {
        "actor": _person("p1"),
        "bindings": [_binding("p1", "organization.admin", O1)],
        "persona": None,
        "permission": "workspace:view",
        "target": target,
        "breakGlass": True,
    }
    got = model.check("ACCESS", value, lists)
    if code is None:
        assert got == {"accept": True}  # CONTRACT_307 section 3b; section 3e P-9
    else:
        assert got.get("refuse") == code  # CONTRACT_307 sections 3b [F6] and 3d


@pytest.mark.parametrize(
    "assigner_binding",
    [_binding("p2", "workspace.viewer", W1), _binding("p2", "organization.admin", "organization/o2")],
)
def test_grant_without_granting_permission_is_not_granted(assigner_binding):
    """CONTRACT_307 sections 3b and 3d [F1]: an assigner holding neither granting permission in o1: NOT_GRANTED."""
    model = _model()
    lists = _era_json(LISTS_PATH)
    value = {
        "assigner": _person("p2"),
        "assignerBindings": [assigner_binding],
        "allowed": list(DELEGABLE_DEFAULT),
        "grant": _binding("p3", "workspace.viewer", W1),
    }
    assert model.check("GRANT", value, lists).get("refuse") == "NOT_GRANTED"  # CONTRACT_307 section 3b [F1]


def test_share_outside_share_set_is_grant_refused():
    """CONTRACT_307 section 3b [F1]: workspace.owner sharing a role outside workspace:share's set: GRANT_REFUSED."""
    model = _model()
    lists = _era_json(LISTS_PATH)
    value = {
        "assigner": _person("p1"),
        "assignerBindings": [_binding("p1", "workspace.owner", W1)],
        "allowed": list(DELEGABLE_DEFAULT),
        "grant": _binding("p3", "workspace.owner", W1),
    }
    assert model.check("GRANT", value, lists).get("refuse") == "GRANT_REFUSED"  # CONTRACT_307 section 3b [F1]


def test_usage_by_organization_admin_has_no_field_limit():
    """CONTRACT_307 section 3b [F5]: organization.admin reading a field beyond given, used and left is accepted."""
    model = _model()
    lists = _era_json(LISTS_PATH)
    value = {
        "actor": _person("p1"),
        "bindings": [_binding("p1", "organization.admin", O1)],
        "person": {"id": "p2", "department": D1},
        "fields": ["given", "used", "left", "balance"],
    }
    assert model.check("USAGE", value, lists) == {"accept": True}  # CONTRACT_307 section 3b [F5] [N1]


# ---------------------------------------------------------------------------------------------------------------
# Part 3: section 3c's lists.
# ---------------------------------------------------------------------------------------------------------------


def test_lists_version_and_scope_kinds():
    """CONTRACT_307 section 3c: schemaVersion and scopeKinds."""
    lists = _era_json(LISTS_PATH)
    assert lists["schemaVersion"] == LISTS_VERSION  # CONTRACT_307 section 3c
    assert tuple(lists["scopeKinds"]) == SCOPE_KINDS  # CONTRACT_307 section 3c


def test_lists_permissions_in_order():
    """CONTRACT_307 section 3c: the 17 published permissions in 3c's order."""
    lists = _era_json(LISTS_PATH)
    assert tuple(entry["permission"] for entry in lists["permissions"]) == PERMISSIONS  # CONTRACT_307 section 3c


def test_lists_role_table_in_order():
    """CONTRACT_307 section 3c: the seven roles, each with its scope kind and permissions, in 3c's order."""
    lists = _era_json(LISTS_PATH)
    got = tuple((entry["role"], entry["scopeKind"], tuple(entry["permissions"])) for entry in lists["roles"])
    assert got == ROLE_TABLE  # CONTRACT_307 section 3c


def test_lists_delegable_default_and_persona_rule():
    """CONTRACT_307 section 3c: delegableDefault (O2 (a)) and personaRule's three fixed fields."""
    lists = _era_json(LISTS_PATH)
    assert tuple(lists["delegableDefault"]) == DELEGABLE_DEFAULT  # CONTRACT_307 section 3c (O2 (a))
    rule = lists["personaRule"]
    assert rule["assignPermission"] == "persona:assign"  # CONTRACT_307 section 3c
    assert rule["perPersonPerOrganization"] == 1  # CONTRACT_307 section 3c
    assert rule["grantsPermissions"] is False  # CONTRACT_307 section 3c


def test_lists_closed_reserved_and_prefixes():
    """CONTRACT_307 section 3c (SC-4, reserved): closed under the role table, reserved two, prefix scope kinds."""
    lists = _era_json(LISTS_PATH)
    listed = {entry["permission"] for entry in lists["permissions"]}
    held = {permission for entry in lists["roles"] for permission in entry["permissions"]}
    assert listed == held  # CONTRACT_307 section 3c (closed under the role table)
    for reserved in RESERVED:
        holders = {entry["role"] for entry in lists["roles"] if reserved in entry["permissions"]}
        assert holders == {"organization.admin"}  # CONTRACT_307 section 3c (reserved, A8 D2, O1 (a))
    for entry in lists["roles"]:
        assert entry["scopeKind"] == entry["role"].split(".")[0]  # CONTRACT_307 sections 3c and 3d


def test_live_lists_pass_model_lists_check():
    """CONTRACT_307 sections 3c and 3e (P-1): the live lists pass the model's LISTS check."""
    model = _model()
    lists = _era_json(LISTS_PATH)
    assert model.check("LISTS", copy.deepcopy(lists), lists) == {"accept": True}  # CONTRACT_307 section 3c


# ---------------------------------------------------------------------------------------------------------------
# Part 4: section 3d's model.
# ---------------------------------------------------------------------------------------------------------------


def test_model_codes_and_sets():
    """CONTRACT_307 section 3d: CODES (18, in order); 3b's view permissions and fields; 3c's reserved two."""
    model = _model()
    assert tuple(model.CODES) == CODES  # CONTRACT_307 section 3d (18 codes, in this order)
    assert set(model.VIEW_PERMISSIONS) == set(VIEW_PERMISSIONS)  # CONTRACT_307 section 3b
    assert set(model.USAGE_FIELDS) == set(USAGE_FIELDS)  # CONTRACT_307 sections 3b and 3d
    assert set(model.RESERVED) == set(RESERVED)  # CONTRACT_307 section 3c


@pytest.mark.parametrize(("role", "scope_kind", "permissions"), ROLE_TABLE)
def test_expand_gives_each_role_its_set(role, scope_kind, permissions):
    """CONTRACT_307 sections 3c and 3d: expand gives a role its 3c permissions."""
    model = _model()
    got = model.expand(role, _era_json(LISTS_PATH))
    assert len(got) == len(permissions)  # CONTRACT_307 section 3c
    assert set(got) == set(permissions)  # CONTRACT_307 section 3c


def test_expand_unlisted_role_gives_nothing():
    """CONTRACT_307 section 3d: expand gives an unlisted role no permission."""
    model = _model()
    assert len(model.expand("workspace.editor", _era_json(LISTS_PATH))) == 0  # CONTRACT_307 sections 3d and 3e


def test_two_codes_in_one_check_give_the_earlier_code():
    """CONTRACT_307 section 3d: faults under two codes of one check give the earlier code in CODES."""
    model = _model()
    lists = _era_json(LISTS_PATH)
    value = {
        "bindings": [
            _binding("p1", "workspace.owner", "organization/o1/person/p1"),
            _binding("p2", "workspace.editor", W1),
        ]
    }
    got = model.check("BINDINGS", value, lists)
    assert got.get("refuse") == "NOT_LISTED"  # CONTRACT_307 section 3d (NOT_LISTED precedes OBJECT_KIND)
    _resolve(value, got["pointer"])
    assert got["pointer"].split("/")[1:3] == ["bindings", "1"]  # CONTRACT_307 section 3d


def test_two_faults_under_one_code_give_the_lower_index():
    """CONTRACT_307 section 3d (L9): several refusals under one code: the first in document order."""
    model = _model()
    lists = _era_json(LISTS_PATH)
    value = {
        "bindings": [
            _binding("p1", "workspace.owner", W1),
            _binding("p2", "workspace.editor", W1),
            _binding("p3", "workflow.manager", F1),
        ]
    }
    got = model.check("BINDINGS", value, lists)
    assert got.get("refuse") == "NOT_LISTED"  # CONTRACT_307 sections 3d and 3e (V-02b's kind of name)
    _resolve(value, got["pointer"])
    assert got["pointer"].split("/")[1:3] == ["bindings", "1"]  # CONTRACT_307 section 3d (L9)


def test_refusal_vector_codes_in_their_check_sets():
    """CONTRACT_307 section 3d: each refusal vector's code is in its check's code set."""
    model = _model()
    lists = _era_json(LISTS_PATH)
    cases = _cases_by_id()
    for label in REFUSAL_LABELS:
        check, _code = VECTOR_LABELS[label]
        got = model.check(check, copy.deepcopy(cases[label]["input"]), lists)
        assert got.get("refuse") in CHECK_CODES[check]  # CONTRACT_307 section 3d


# ---------------------------------------------------------------------------------------------------------------
# Part 5: section 3e's vectors.
# ---------------------------------------------------------------------------------------------------------------


def test_vectors_version_and_labels():
    """CONTRACT_307 section 3e: the vectors' schemaVersion and its 50 cases, one per label."""
    vectors = _era_json(VECTORS_PATH)
    assert vectors["schemaVersion"] == VECTORS_VERSION  # CONTRACT_307 section 3e
    ids = [case["id"] for case in vectors["cases"]]
    assert len(ids) == 50  # CONTRACT_307 section 3e (13 + 33 + 4)
    assert sorted(ids) == sorted(VECTOR_LABELS)  # CONTRACT_307 section 3e; operator-stated (AM- ids)


@pytest.mark.parametrize("label", sorted(VECTOR_LABELS))
def test_vector_check_and_polarity(label):
    """CONTRACT_307 sections 3b and 3e: each case's check and polarity."""
    case = _cases_by_id()[label]
    check, code = VECTOR_LABELS[label]
    assert case["check"] == check  # CONTRACT_307 sections 3b and 3e; operator-stated (N cases are LISTS)
    assert case["polarity"] == ("POSITIVE" if code is None else "NEGATIVE")  # CONTRACT_307 section 3e


@pytest.mark.parametrize("label", sorted(VECTOR_LABELS))
def test_vector_replays_to_its_label(label):
    """CONTRACT_307 section 3e: replayed with the live lists, accepted or refused with its label's code."""
    model = _model()
    lists = _era_json(LISTS_PATH)
    case = _cases_by_id()[label]
    check, code = VECTOR_LABELS[label]
    value = copy.deepcopy(case["input"])
    got = model.check(check, value, lists)
    if code is None:
        assert got == {"accept": True}  # CONTRACT_307 section 3e
    else:
        assert set(got) == {"refuse", "pointer"}  # CONTRACT_307 sections 3d and 3e
        assert got["refuse"] == code  # CONTRACT_307 section 3e
        assert got["pointer"].startswith("/")  # CONTRACT_307 section 3e (expect's pointer form "/...")
        _resolve(value, got["pointer"])


@pytest.mark.parametrize("label", REFUSAL_LABELS)
def test_refusal_vector_passes_with_its_rule_disabled(label):
    """CONTRACT_307 section 3e: each refusal case passes with its own code disabled."""
    model = _model()
    lists = _era_json(LISTS_PATH)
    check, code = VECTOR_LABELS[label]
    value = copy.deepcopy(_cases_by_id()[label]["input"])
    assert model.check(check, value, lists, disabled=(code,)) == {"accept": True}  # CONTRACT_307 section 3e


# ---------------------------------------------------------------------------------------------------------------
# Part 6: section 3g's validator (3h's failing cases).
# ---------------------------------------------------------------------------------------------------------------


def test_validator_codes_and_live_pass():
    """CONTRACT_307 section 3g: the validator's three codes in order; the live record passes."""
    model = _model()
    validator = _validator(model)
    assert tuple(validator.CODES) == VALIDATOR_CODES  # CONTRACT_307 section 3g
    assert validator.check(_reader()) == []  # CONTRACT_307 sections 3g and 3h


def _failing_served(case):
    if case == "record-extra-member":
        record = _era_json(RECORD_PATH)
        record["unexpectedMember"] = True
        return {RECORD_PATH: _dump(record)}
    if case == "broken-pin":
        return {AUTHORITY_MAP: head._bound_read(AUTHORITY_MAP, head.KEPT_SHA256[AUTHORITY_MAP]) + b"\n"}
    if case == "model-imports-json":
        return {MODEL_PATH: head._verified(MODEL_PATH) + b"\nimport json\n"}
    if case == "lists-not-closed":
        lists = _era_json(LISTS_PATH)
        lists["permissions"].append({"permission": "workflow:delete", "meaning": "a permission no role holds"})
        return {LISTS_PATH: _dump(lists)}
    if case == "department-admin-reserved":
        lists = _era_json(LISTS_PATH)
        for entry in lists["roles"]:
            if entry["role"] == "department.admin":
                entry["permissions"].append("persona:assign")
        return {LISTS_PATH: _dump(lists)}
    if case == "vector-wrong-expect":
        vectors = _era_json(VECTORS_PATH)
        for entry in vectors["cases"]:
            if entry["id"] == "AM-V-03":
                entry["expect"]["refuse"] = "NOT_LISTED"
        return {VECTORS_PATH: _dump(vectors)}
    raise AssertionError("unknown failing case")


@pytest.mark.parametrize(
    ("case", "code"),
    [
        ("record-extra-member", "ACCESS_RECORD"),
        ("broken-pin", "ACCESS_BASIS"),
        ("model-imports-json", "ACCESS_BASIS"),
        ("lists-not-closed", "ACCESS_BASIS"),
        ("department-admin-reserved", "ACCESS_BASIS"),
        ("vector-wrong-expect", "ACCESS_VECTOR"),
    ],
)
def test_validator_failing_cases(case, code):
    """CONTRACT_307 sections 3g and 3h: each failing case's code is among the returned codes."""
    model = _model()
    validator = _validator(model)
    result = validator.check(_reader(_failing_served(case)))
    assert result  # CONTRACT_307 section 3h (a failing case fails)
    assert code in [pair[0] for pair in result]  # CONTRACT_307 sections 3g and 3h; operator-stated


# ---------------------------------------------------------------------------------------------------------------
# Part 7: section 4's head and its authority (sections 1 and 4).
# ---------------------------------------------------------------------------------------------------------------


def test_authority_k0_form():
    """CONTRACT_307 sections 1, 4 and 5: the authority's K = 0 form, its packet, base ids, new and changed files."""
    authority = head.authority()
    assert "productPackets" not in authority  # CONTRACT_307 sections 1 and 4 (K = 0)
    assert "productComparators" not in authority  # CONTRACT_307 section 1 (no comparator walk); operator-stated
    assert authority["authorityPacket"] == "MET-025"  # CONTRACT_307 section 1; MET-025 YAML
    assert len(authority["baselinePackets"]) == 335  # CONTRACT_307 section 1 (the 335 YAMLs at 533d91e1)
    required_new = set(SEVEN_MEMBERS) | {HEAD_TEST, HUNK_CLASSES_307}
    assert required_new <= set(authority["newFiles"])  # CONTRACT_307 section 4
    assert set(INDEX_DOCS) <= set(authority["changedFiles"])  # CONTRACT_307 section 5


def test_historical_catalog_peels_to_baseline():
    """CONTRACT_307 section 1: the current catalog peels to the authority's baselinePackets ids."""
    peeled = head.historical_catalog(_current_catalog())
    assert set(peeled) == set(head.authority()["baselinePackets"])  # CONTRACT_307 section 1; operator-stated


def test_historical_catalog_refuses_a_lost_packet():
    """CONTRACT_307 section 1: the current catalog less one id is refused."""
    packets = _current_catalog()
    del packets[sorted(head.authority()["baselinePackets"])[0]]
    # operator-stated: the catalog refusal's message
    with pytest.raises(ValueError, match=re.escape(MSG_CATALOG_LOSS)):
        head.historical_catalog(packets)


def test_validate_met_025_passes_on_current_catalog():
    """CONTRACT_307 section 4: the head passes over the current catalog."""
    head.validate_met_025(_current_catalog())


@pytest.mark.parametrize(
    "name",
    [
        "validate_packet_files",
        "validate_access_model",
        "validate_base_files",
        "validate_errata",
        "validate_registry",
        "validate_hunk_record",
    ],
)
def test_head_validators_pass_on_live_inputs(name):
    """CONTRACT_307 section 4: each of the head's checks passes on the live era inputs."""
    getattr(head, name)()


@pytest.mark.parametrize("mutation", ["byte-changed", "file-missing"])
def test_v1_refuses(mutation):
    """CONTRACT_307 section 4: V1 refuses a packet file's changed byte and a missing file."""
    files = {path: head._verified(path) for path in head.PACKET_FILES}
    target = sorted(files)[0]
    if mutation == "byte-changed":
        files[target] = _flip_first_byte(files[target])
        message = MSG_V1_DIGEST + target
    else:
        del files[target]
        message = MSG_V1_SEVEN
    # operator-stated: V1's messages
    with pytest.raises(ValueError, match=re.escape(message)):
        head.check_packet_files(files)


def _e1_inputs():
    members = {path: head._verified(path) for path in head.PACKET_FILES}
    after = {path: head.reviewed_bytes(path) for path in head.INDEX_BEFORE_SHA256}
    before = {path: head._undo_this_layer(path, after[path]) for path in after}
    kept = {path: head._bound_read(path, head.KEPT_SHA256[path]) for path in head.KEPT_SHA256}
    return members, before, after, kept


@pytest.mark.parametrize("mutation", sorted(MSG_E1))
def test_e1_refuses(mutation):
    """CONTRACT_307 sections 3 and 4: E1 refuses each one-sided mutation of its inputs."""
    members, before, after, kept = _e1_inputs()
    if mutation == "member-missing":
        del members[sorted(members)[0]]
    elif mutation == "member-byte":
        key = sorted(members)[0]
        members[key] = _flip_first_byte(members[key])
    elif mutation == "before-not-base":
        key = sorted(before)[0]
        before[key] = before[key] + b"\n"
    elif mutation == "after-changed":
        key = sorted(after)[0]
        after[key] = after[key] + b"\n"
    else:
        key = sorted(kept)[0]
        kept[key] = kept[key] + b"\n"
    # operator-stated: E1's messages
    with pytest.raises(ValueError, match=re.escape(MSG_E1[mutation])):
        head.check_access_model(members, before, after, kept)


@pytest.mark.parametrize("mutation", ["byte-changed", "named-in-changed"])
def test_e2_refuses(mutation):
    """CONTRACT_307 section 4: E2 refuses a base file's changed byte and a base file named in changedFiles."""
    authority = head.authority()
    changed = copy.deepcopy(authority["changedFiles"])
    new = copy.deepcopy(authority["newFiles"])
    files = {path: head._verified(path) for path in head.BASE_FILES}
    candidates = [path for path in sorted(files) if _passes_closed_check(path)]
    assert candidates  # operator-stated (BASE_FILES are the earlier slots' member files)
    target = candidates[0]
    if mutation == "byte-changed":
        files[target] = _flip_first_byte(files[target])
        message = MSG_E2_BYTES
    else:
        changed[target] = copy.deepcopy(next(iter(authority["changedFiles"].values())))
        message = MSG_E2_CHANGED
    # operator-stated: E2's messages
    with pytest.raises(ValueError, match=re.escape(message)):
        head.check_base_files(files, changed, new)


def _as_other(value):
    if isinstance(value, str):
        return "other"
    if isinstance(value, list):
        return [_as_other(item) for item in value]
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if key == "class":
                result[key] = "other"
            elif isinstance(item, (list, dict)):
                result[key] = _as_other(item)
            else:
                result[key] = item
        return result
    return value


def test_e3_refuses_other_class_outside_errata_lines():
    """CONTRACT_307 section 4: E3 refuses an other-class hunk on a changed file outside ERRATA_LINES."""
    authority = head.authority()
    changed = authority["changedFiles"]
    classes = json.loads(head.reviewed_bytes(head.HUNK_RECORD_PATH))["classes"]
    befores = {
        path: head._undo_this_layer(path, head.reviewed_bytes(path))
        for path in head.ERRATA_LINES
        if path in changed
    }
    mutated = None
    for path in sorted(changed):
        if path in head.ERRATA_LINES or path not in classes or not _passes_closed_check(path):
            continue
        candidate = _as_other(classes[path])
        if candidate != classes[path]:
            mutated = copy.deepcopy(classes)
            mutated[path] = candidate
            break
    assert mutated is not None  # CONTRACT_307 section 5 (the index docs are changed files)
    # operator-stated: E3's first check's message
    with pytest.raises(ValueError, match=re.escape(MSG_E3)):
        head.check_errata(mutated, changed, befores)


def _rider_holder(node):
    if isinstance(node, list):
        for item in node:
            if isinstance(item, dict) and "MET-025/packet" in [v for v in item.values() if isinstance(v, str)]:
                return node, item
            found = _rider_holder(item)
            if found:
                return found
    elif isinstance(node, dict):
        for item in node.values():
            found = _rider_holder(item)
            if found:
                return found
    return None


def test_v4_refuses_a_second_rider():
    """CONTRACT_307 section 5: V4 refuses a registry with one more MET-025/packet rider."""
    raw = head._verified(head.REGISTRY_PATH)
    briefs = {head.PACKET_BRIEF: head._verified(head.PACKET_BRIEF)}
    registry = json.loads(raw)
    found = _rider_holder(registry)
    assert found is not None  # CONTRACT_307 section 5 (the rider, series MET-025/packet)
    holder, rider = found
    holder.append(copy.deepcopy(rider))
    # operator-stated: V4's message
    with pytest.raises(ValueError, match=re.escape(MSG_V4)):
        head.check_registry(_dump(registry), briefs)


def test_v6_context_and_refusal_when_steps_change():
    """CONTRACT_307 sections 1 and 4: the hunk-class record's K = 0 context; V6 refuses changed steps."""
    raw = head.reviewed_bytes(head.HUNK_RECORD_PATH)
    record = json.loads(raw)
    context_in = record["hunkClassContext"]
    assert context_in["steps"] == [1, 1]  # operator-stated (K = 0)
    assert context_in["countPairs"] == []  # operator-stated (K = 0)
    authority = head.authority()
    changed = authority["changedFiles"]
    afters = {path: head.reviewed_bytes(path) for path in changed}
    classify = head._era_rule(head.READER_PATH, head.READER_NAME).classify
    context = head._v24_context(authority, context_in)
    mutated = copy.deepcopy(record)
    mutated["hunkClassContext"]["steps"] = [2, 1]
    # operator-stated: V6's context message
    with pytest.raises(ValueError, match=re.escape(MSG_V6)):
        head.check_hunk_record(_dump(mutated), changed, afters, classify, context, head.HUNK_RULE_SHA256)
