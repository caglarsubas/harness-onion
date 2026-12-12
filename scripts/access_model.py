#!/usr/bin/env python3
"""ACCESS-MODEL-001 (MET-025, slot 307): the reference model of the access model.

The schema is architecture/access-model/schema.json, the lists architecture/access-model/lists.json, the vectors
architecture/access-model/vectors.json and the record architecture/access-model/record.json. The model holds no list
and no binding store and has no clock: it decides one case from the lists document it is given and the case's input
alone. An object is named by its chain path (organization/<id>, then optionally department/<id>, workspace/<id>,
workflow/<id>, in chain order); a binding at object B applies to a target T when T equals B or T begins with B
followed by "/" (segment-wise, never a bare string prefix). The path's first id is the organisation's; no field names
it as a tenant key.

- check(kind, value, lists, disabled=()): kind one of CHECKS (LISTS, NAME, BINDINGS, GRANT, ACCESS, USAGE, PERSONAS,
  MENU). The first refusal in CODES order among the check's own codes (CHECK_CODES), as {"refuse": CODE, "pointer":
  "/..."}, or {"accept": True}. Under one code the pointer is the first refusal in document order: a depth-first walk,
  each object's fields in the schema's order (a missing field refused at its own pointer), then its extra members in
  the input's order, array items by index. A code in `disabled` is skipped (the isolation cases).
- expand(role, lists): a role's permissions, as the lists give them.
- granted(bindings, target, lists): the permissions the bindings on the target's chain give (segment-wise descent).
- replay(case, lists): (ok, got) for one vector, through the check its `check` names.
SHAPE is any schema refusal but the ones a code of the same check names: a name holding `*` is WILDCARD's, a role where
a permission is required (or the reverse) is KIND_MISMATCH's, an object path holding a kind outside the four is
OBJECT_KIND's, each where the check has that code. Every pattern is applied with re.fullmatch, never re.match or
re.search, so a value with a trailing newline is refused. A persona grants no permission. The model reads no file and
holds no digest; the sources bind through the record's pins, which the checker holds against the current bytes.
"""
from __future__ import annotations

import re

SCHEMA_ID = "harness.planeon.ai/access-model/v1"
SCOPE_KINDS = ("organization", "department", "workspace", "workflow")
PERMISSION_PATTERN = r"^[a-z]+(-[a-z]+)*(:[a-z]+(-[a-z]+)*){1,2}$"
ROLE_PATTERN = r"^(organization|department|workspace|workflow)\.[a-z]+(-[a-z]+)*$"
OBJECT_PATTERN = (r"^organization/[a-z0-9][a-z0-9-]{0,62}(/department/[a-z0-9][a-z0-9-]{0,62})?"
                  r"(/workspace/[a-z0-9][a-z0-9-]{0,62})?(/workflow/[a-z0-9][a-z0-9-]{0,62})?$")
PRINCIPAL_ID_PATTERN = r"^[a-z0-9][a-z0-9-]{0,62}$"
PERSONA_KEY_PATTERN = r"^[a-z][a-z0-9-]{0,62}$"
MENU_ENTRY_PATTERN = r"^[a-z][a-z0-9-]{0,62}$"
FIELD_PATTERN = r"^[a-z][a-z0-9-]{0,62}$"
ANY_KIND_PATH = r"^organization/[a-z0-9][a-z0-9-]{0,62}(/[a-z]+/[a-z0-9][a-z0-9-]{0,62})+$"
LISTS_VERSION = "harness.planeon.ai/access-model-lists/v1"
TEXT_MAX = 400
VIEW_PERMISSIONS = ("workspace:view", "workflow:view", "workflow:examples:view")
USAGE_FIELDS = ("given", "used", "left")
RESERVED = ("workspace:break-glass", "persona:assign")
ADMIN_ROLES = ("organization.admin", "department.admin")
PRINCIPAL_KINDS = ("PERSON", "DELEGATED")
REQUIRED_KINDS = ("PERMISSION", "ROLE")
CODES = ("SHAPE", "WILDCARD", "KIND_MISMATCH", "NOT_LISTED", "OBJECT_KIND", "SCOPE_MISMATCH", "LIST_NOT_CLOSED",
         "RESERVED_PERMISSION", "SECOND_DEPARTMENT_ADMIN", "CONFIRMER_REFUSED", "DELEGATED_REFUSED", "NOT_GRANTED",
         "GRANT_REFUSED", "BREAK_GLASS_READ_ONLY", "USAGE_SCOPE", "TWO_PERSONAS", "PERSONA_ASSIGNER", "MENU_WIDENED")
CHECKS = ("LISTS", "NAME", "BINDINGS", "GRANT", "ACCESS", "USAGE", "PERSONAS", "MENU")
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
INPUT_DEFS = {"LISTS": "listsFile", "NAME": "nameInput", "BINDINGS": "bindingsInput", "GRANT": "grantInput",
              "ACCESS": "accessInput", "USAGE": "usageInput", "PERSONAS": "personasInput", "MENU": "menuInput"}

# The input forms, in the schema's field order: ("obj", ((field, form), ...)) closed with every field required;
# ("arr", form, min_items) with unique items; ("str", slot); ("enum", values); ("const", value); ("bool",);
# ("null_or", form). Name and object slots are classified by the rules; the other slots by their patterns.
PRINCIPAL = ("obj", (("kind", ("enum", PRINCIPAL_KINDS)), ("id", ("str", "pid"))))
BINDING = ("obj", (("principal", PRINCIPAL), ("role", ("str", "role")), ("object", ("str", "object"))))
BINDINGS = ("arr", BINDING, 0)
FORMS = {
    "LISTS": ("obj", (
        ("schemaVersion", ("const", LISTS_VERSION)),
        ("scopeKinds", ("const", list(SCOPE_KINDS))),
        ("permissions", ("arr", ("obj", (("permission", ("str", "permission")), ("meaning", ("str", "text")))), 1)),
        ("roles", ("arr", ("obj", (("role", ("str", "role")), ("scopeKind", ("enum", SCOPE_KINDS)),
                                   ("permissions", ("arr", ("str", "permission"), 1)))), 1)),
        ("delegableDefault", ("arr", ("str", "role"), 0)),
        ("personaRule", ("obj", (("assignPermission", ("str", "permission")),
                                 ("perPersonPerOrganization", ("const", 1)), ("grantsPermissions", ("const", False)),
                                 ("keys", ("str", "text")), ("default", ("str", "text")),
                                 ("noPersona", ("str", "text"))))))),
    "BINDINGS": ("obj", (("bindings", ("arr", BINDING, 1)),)),
    "GRANT": ("obj", (("assigner", PRINCIPAL), ("assignerBindings", BINDINGS), ("allowed", ("arr", ("str", "role"), 0)),
                      ("grant", BINDING))),
    "ACCESS": ("obj", (("actor", PRINCIPAL), ("bindings", BINDINGS), ("persona", ("null_or", ("str", "persona"))),
                       ("permission", ("str", "permission")), ("target", ("str", "object")),
                       ("breakGlass", ("bool",)))),
    "USAGE": ("obj", (("actor", PRINCIPAL), ("bindings", BINDINGS),
                      ("person", ("obj", (("id", ("str", "pid")), ("department", ("str", "object"))))),
                      ("fields", ("arr", ("str", "field"), 1)))),
    "PERSONAS": ("obj", (("organization", ("str", "object")), ("assigner", PRINCIPAL), ("assignerBindings", BINDINGS),
                         ("assignments", ("arr", ("obj", (("person", ("str", "pid")),
                                                           ("persona", ("str", "persona")))), 0)))),
    "MENU": ("obj", (("editor", PRINCIPAL), ("editorBindings", BINDINGS), ("department", ("str", "object")),
                     ("organizationMenu", ("arr", ("str", "menu"), 0)),
                     ("departmentMenu", ("arr", ("str", "menu"), 0)))),
}
SLOT_PATTERNS = {"pid": PRINCIPAL_ID_PATTERN, "persona": PERSONA_KEY_PATTERN, "menu": MENU_ENTRY_PATTERN,
                 "field": FIELD_PATTERN}


def _pointer(*parts) -> str:
    return "".join("/" + str(part).replace("~", "~0").replace("/", "~1") for part in parts)


def _matches(pattern: str, value) -> bool:
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _same(a, b) -> bool:
    """JSON equality with exact types (true is not 1)."""
    if type(a) is not type(b):
        return False
    if type(a) is dict:
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)
    if type(a) is list:
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    return a == b


def _walk(value, form, parts):
    """The schema walk of one value: ("SHAPE", pointer) for a structural refusal, ("SLOT", slot, pointer, value) for
    each name or object string, in document order."""
    tag = form[0]
    if tag == "obj":
        if type(value) is not dict:
            yield ("SHAPE", _pointer(*parts))
            return
        fields = [name for name, _ in form[1]]
        for name, sub in form[1]:
            if name not in value:
                yield ("SHAPE", _pointer(*parts, name))
            else:
                yield from _walk(value[name], sub, parts + (name,))
        for key in value:
            if key not in fields:
                yield ("SHAPE", _pointer(*parts, key))
    elif tag == "arr":
        if type(value) is not list or len(value) < form[2]:
            yield ("SHAPE", _pointer(*parts))
            return
        for index, item in enumerate(value):
            if any(_same(item, earlier) for earlier in value[:index]):
                yield ("SHAPE", _pointer(*parts, index))
            yield from _walk(item, form[1], parts + (index,))
    elif tag == "str":
        slot = form[1]
        if slot in ("permission", "role", "object"):
            yield ("SLOT", slot, _pointer(*parts), value)
        elif slot == "text":
            if not (type(value) is str and 1 <= len(value) <= TEXT_MAX):
                yield ("SHAPE", _pointer(*parts))
        elif not _matches(SLOT_PATTERNS[slot], value):
            yield ("SHAPE", _pointer(*parts))
    elif tag == "enum":
        if not (type(value) is str and value in form[1]):
            yield ("SHAPE", _pointer(*parts))
    elif tag == "const":
        if not _same(value, form[1]):
            yield ("SHAPE", _pointer(*parts))
    elif tag == "bool":
        if type(value) is not bool:
            yield ("SHAPE", _pointer(*parts))
    elif tag == "null_or":
        if value is not None:
            yield from _walk(value, form[1], parts)


def _name_walk(value):
    """NAME's input: a oneOf of two closed branches, {required: PERMISSION, name: permission} and {required: ROLE,
    name: role}."""
    if type(value) is not dict:
        yield ("SHAPE", "")
        return
    required = value.get("required")
    if "required" not in value or required not in REQUIRED_KINDS:
        yield ("SHAPE", _pointer("required"))
    if "name" not in value:
        yield ("SHAPE", _pointer("name"))
    elif required in REQUIRED_KINDS:
        yield ("SLOT", "permission" if required == "PERMISSION" else "role", _pointer("name"), value["name"])
    else:
        yield ("SHAPE", _pointer("name"))
    for key in value:
        if key not in ("required", "name"):
            yield ("SHAPE", _pointer(key))


def _foreign_kind(value) -> bool:
    if not _matches(ANY_KIND_PATH, value):
        return False
    return any(kind not in SCOPE_KINDS for kind in value.split("/")[0::2])


def _slot_named(slot, value, named) -> bool:
    """A slot refusal a code of this check names (so not SHAPE's)."""
    if slot in ("permission", "role"):
        other = ROLE_PATTERN if slot == "permission" else PERMISSION_PATTERN
        if "WILDCARD" in named and type(value) is str and "*" in value:
            return True
        return "KIND_MISMATCH" in named and _matches(other, value)
    return "OBJECT_KIND" in named and _foreign_kind(value)


def _slot_ok(slot, value) -> bool:
    return _matches({"permission": PERMISSION_PATTERN, "role": ROLE_PATTERN, "object": OBJECT_PATTERN}[slot], value)


def _entries(kind, value):
    return list(_name_walk(value) if kind == "NAME" else _walk(value, FORMS[kind], ()))


def _slots(entries, *slots):
    return [(slot, pointer, value) for tag, *rest in entries if tag == "SLOT" for slot, pointer, value in [rest]
            if slot in slots]


def _shape(kind, value, lists, entries):
    named = CHECK_CODES[kind]
    for entry in entries:
        if entry[0] == "SHAPE":
            yield entry[1]
        else:
            _, slot, pointer, item = entry
            if not _slot_ok(slot, item) and not _slot_named(slot, item, named):
                yield pointer


def _wildcard(kind, value, lists, entries):
    for _, pointer, item in _slots(entries, "permission", "role"):
        if type(item) is str and "*" in item:
            yield pointer


def _kind_mismatch(kind, value, lists, entries):
    for slot, pointer, item in _slots(entries, "permission", "role"):
        if "*" not in str(item) and _matches(ROLE_PATTERN if slot == "permission" else PERMISSION_PATTERN, item):
            yield pointer


def _listed(lists):
    permissions = [row.get("permission") for row in lists.get("permissions", ()) if type(row) is dict]
    roles = [row.get("role") for row in lists.get("roles", ()) if type(row) is dict]
    return permissions, roles


def _not_listed(kind, value, lists, entries):
    permissions, roles = _listed(lists)
    for slot, pointer, item in _slots(entries, "permission", "role"):
        if _slot_ok(slot, item) and item not in (permissions if slot == "permission" else roles):
            yield pointer


def _object_kind(kind, value, lists, entries):
    for _, pointer, item in _slots(entries, "object"):
        if _foreign_kind(item):
            yield pointer


def expand(role, lists) -> tuple:
    """A role's permissions, as the lists give them (none for a role the lists do not hold)."""
    for row in lists.get("roles", ()):
        if type(row) is dict and row.get("role") == role:
            return tuple(row.get("permissions", ()))
    return ()


def _within(target, base) -> bool:
    """Segment-wise descent: T equals B, or T begins with B followed by "/"."""
    return type(target) is str and type(base) is str and (target == base or target.startswith(base + "/"))


def _org(path) -> str:
    return "/".join(path.split("/")[:2]) if type(path) is str else ""


def _last_kind(path) -> str:
    return path.split("/")[-2] if type(path) is str and path.count("/") >= 1 else ""


def _same_principal(a, b) -> bool:
    return type(a) is dict and type(b) is dict and a.get("kind") == b.get("kind") and a.get("id") == b.get("id")


def _held(bindings, principal):
    return [row for row in bindings if type(row) is dict and _same_principal(row.get("principal"), principal)]


def granted(bindings, target, lists) -> set:
    """The permissions the bindings on the target's chain give: each binding whose object the target equals or
    descends from, segment-wise. A persona gives none."""
    out = set()
    for row in bindings:
        if type(row) is dict and _within(target, row.get("object")):
            out.update(expand(row.get("role"), lists))
    return out


def _rows(value, field):
    rows = value.get(field) if type(value) is dict else None
    return [(index, row) for index, row in enumerate(rows)] if type(rows) is list else []


def _scope_mismatch(kind, value, lists, entries):
    if kind == "LISTS":
        for index, row in _rows(value, "roles"):
            role = row.get("role") if type(row) is dict else None
            if _matches(ROLE_PATTERN, role) and row.get("scopeKind") in SCOPE_KINDS and \
                    role.split(".")[0] != row.get("scopeKind"):
                yield _pointer("roles", index, "scopeKind")
        return
    for field in ("bindings", "assignerBindings"):
        for index, row in _rows(value, field):
            yield from _binding_scope(row, (field, index))
    if kind == "GRANT" and type(value) is dict:
        yield from _binding_scope(value.get("grant"), ("grant",))


def _binding_scope(row, parts):
    if type(row) is dict and _matches(ROLE_PATTERN, row.get("role")) and _matches(OBJECT_PATTERN, row.get("object")):
        if row["role"].split(".")[0] != _last_kind(row["object"]):
            yield _pointer(*parts, "object")


def _list_not_closed(kind, value, lists, entries):
    permissions, roles = _listed(value)
    held = {p for _, row in _rows(value, "roles") if type(row) is dict for p in row.get("permissions", ())
            if type(p) is str}
    for index, permission in enumerate(permissions):
        if permission not in held:
            yield _pointer("permissions", index, "permission")
    for index, row in _rows(value, "roles"):
        for at, permission in enumerate(row.get("permissions", ()) if type(row) is dict else ()):
            if permission not in permissions:
                yield _pointer("roles", index, "permissions", at)
    for index, role in _rows(value, "delegableDefault"):
        if role not in roles or role in ADMIN_ROLES:
            yield _pointer("delegableDefault", index)
    rule = value.get("personaRule") if type(value) is dict else None
    if type(rule) is dict and rule.get("assignPermission") not in permissions:
        yield _pointer("personaRule", "assignPermission")


def _reserved_permission(kind, value, lists, entries):
    for index, row in _rows(value, "roles"):
        if type(row) is dict and row.get("role") != "organization.admin":
            for at, permission in enumerate(row.get("permissions", ())):
                if permission in RESERVED:
                    yield _pointer("roles", index, "permissions", at)


def _second_department_admin(kind, value, lists, entries):
    seen = set()
    for index, row in _rows(value, "bindings"):
        if type(row) is dict and row.get("role") == "department.admin":
            if row.get("object") in seen:
                yield _pointer("bindings", index)
            seen.add(row.get("object"))


def _confirmer_refused(kind, value, lists, entries):
    rows = _rows(value, "bindings")
    for index, row in rows:
        if type(row) is dict and row.get("role") == "workflow.confirmer":
            if any(type(other) is dict and other.get("role") == "workflow.owner" and
                   other.get("object") == row.get("object") and
                   _same_principal(other.get("principal"), row.get("principal")) for _, other in rows):
                yield _pointer("bindings", index)


def _delegated(principal) -> bool:
    return type(principal) is dict and principal.get("kind") == "DELEGATED"


def _delegated_refused(kind, value, lists, entries):
    if kind == "BINDINGS":
        for index, row in _rows(value, "bindings"):
            if type(row) is dict and row.get("role") == "workflow.confirmer" and _delegated(row.get("principal")):
                yield _pointer("bindings", index, "principal")
    elif kind == "ACCESS" and value.get("breakGlass") is True and _delegated(value.get("actor")):
        yield _pointer("breakGlass")


def _not_granted(kind, value, lists, entries):
    if kind == "GRANT":
        target = value["grant"]["object"]
        rows = [row for row in _held(value["assignerBindings"], value["assigner"])
                if _org(row.get("object")) == _org(target)]
        if not any({"rolebinding:manage", "workspace:share"} & set(expand(row.get("role"), lists)) for row in rows):
            yield _pointer("grant")
    elif kind == "ACCESS":
        need = "workspace:break-glass" if value["breakGlass"] else value["permission"]
        if need not in granted(_held(value["bindings"], value["actor"]), value["target"], lists):
            yield _pointer("breakGlass" if value["breakGlass"] else "permission")
    elif kind == "USAGE":
        org = _org(value["person"]["department"])
        rows = [row for row in _held(value["bindings"], value["actor"]) if _org(row.get("object")) == org]
        if not any("usage:view" in expand(row.get("role"), lists) for row in rows):
            yield _pointer("actor")
    elif kind == "MENU":
        rows = _held(value["editorBindings"], value["editor"])
        if "settings:edit-department-menu" not in granted(rows, value["department"], lists):
            yield _pointer("editor")


def _grant_bounds(row, grant, allowed, lists):
    """(role within the bound, object within the bound) for one granting binding of the assigner."""
    perms, role, obj = set(expand(row.get("role"), lists)), grant.get("role"), grant.get("object")
    inside = _within(obj, row.get("object"))
    out = []
    if "rolebinding:manage" in perms:
        if row.get("role") == "organization.admin":
            out.append((True, inside))
        else:
            out.append((role in allowed and role not in ADMIN_ROLES, inside))
    if "workspace:share" in perms:
        out.append((role == "workspace.viewer" or str(role).startswith("workflow."), inside))
    return out


def _grant_refused(kind, value, lists, entries):
    grant = value["grant"]
    rows = [row for row in _held(value["assignerBindings"], value["assigner"])
            if _org(row.get("object")) == _org(grant["object"])]
    bounds = [b for row in rows for b in _grant_bounds(row, grant, value["allowed"], lists)]
    if bounds and not any(role_ok and obj_ok for role_ok, obj_ok in bounds):
        yield _pointer("grant", "object" if any(role_ok for role_ok, _ in bounds) else "role")


def _break_glass_read_only(kind, value, lists, entries):
    if value["breakGlass"] is not True:
        return
    if value["permission"] not in VIEW_PERMISSIONS:
        yield _pointer("permission")
    if _last_kind(value["target"]) in ("organization", "department"):
        yield _pointer("target")


def _usage_scope(kind, value, lists, entries):
    org = _org(value["person"]["department"])
    rows = [row for row in _held(value["bindings"], value["actor"]) if _org(row.get("object")) == org
            and "usage:view" in expand(row.get("role"), lists)]
    if any(row.get("role") == "organization.admin" for row in rows):
        return
    if not any(_within(value["person"]["department"], row.get("object")) for row in rows):
        yield _pointer("person", "department")
    for index, field in enumerate(value["fields"]):
        if field not in USAGE_FIELDS:
            yield _pointer("fields", index)


def _two_personas(kind, value, lists, entries):
    seen = set()
    for index, row in _rows(value, "assignments"):
        if row.get("person") in seen:
            yield _pointer("assignments", index, "person")
        seen.add(row.get("person"))


def _persona_assigner(kind, value, lists, entries):
    rows = _held(value["assignerBindings"], value["assigner"])
    if "persona:assign" not in granted(rows, value["organization"], lists):
        yield _pointer("assigner")


def _menu_widened(kind, value, lists, entries):
    for index, entry in enumerate(value["departmentMenu"]):
        if entry not in value["organizationMenu"]:
            yield _pointer("departmentMenu", index)


RULES = {"SHAPE": _shape, "WILDCARD": _wildcard, "KIND_MISMATCH": _kind_mismatch, "NOT_LISTED": _not_listed,
         "OBJECT_KIND": _object_kind, "SCOPE_MISMATCH": _scope_mismatch, "LIST_NOT_CLOSED": _list_not_closed,
         "RESERVED_PERMISSION": _reserved_permission, "SECOND_DEPARTMENT_ADMIN": _second_department_admin,
         "CONFIRMER_REFUSED": _confirmer_refused, "DELEGATED_REFUSED": _delegated_refused,
         "NOT_GRANTED": _not_granted, "GRANT_REFUSED": _grant_refused,
         "BREAK_GLASS_READ_ONLY": _break_glass_read_only, "USAGE_SCOPE": _usage_scope,
         "TWO_PERSONAS": _two_personas, "PERSONA_ASSIGNER": _persona_assigner, "MENU_WIDENED": _menu_widened}


def check(kind, value, lists, disabled=()) -> dict:
    """The first refusal in CODES order among the check's own codes, with its first pointer in document order; else
    accept. The relational rules run only on a value the walk refuses nowhere (SHAPE, WILDCARD, KIND_MISMATCH and
    OBJECT_KIND come first in each check's order, and a value they refuse is decided there)."""
    if kind not in CHECKS:
        raise ValueError("not a check: %r" % (kind,))
    entries = _entries(kind, value)
    structural = ("SHAPE", "WILDCARD", "KIND_MISMATCH", "NOT_LISTED", "OBJECT_KIND")
    clean = not any(e[0] == "SHAPE" for e in entries) and all(_slot_ok(e[1], e[3]) for e in entries if e[0] == "SLOT")
    for code in CODES:
        if code not in CHECK_CODES[kind] or code in disabled:
            continue
        if code not in structural and not clean:
            break
        for pointer in RULES[code](kind, value, lists, entries):
            return {"refuse": code, "pointer": pointer}
    return {"accept": True}


def replay(case: dict, lists: dict):
    """(ok, got): whether the case's expectation holds, and what the model gave through the check it names."""
    got = check(case["check"], case["input"], lists)
    return got == case["expect"], got
