"""D5a non-author oracle tests for MET-020 (slot 302): one part per code member, then the head layer.

D5a: written outside the candidate by a non-author, from CN's four texts only (CONTRACT_302 r1, SCOPE-302 r0, the
masked texts of ISSUES #276 and #277, the masked MET-020 YAML) and the operator-stated facts of the D5a brief.
C18: every repository file is read through the head's era reader, head.reviewed_bytes; the current catalog's names
come from current_catalog_names() alone; nothing is read from the live tree, and no existence test is made on it.
Sources of the expected values: CONTRACT_302 sections 1, 3a, 3b, 3d, 3e, 4, 5 and 6; SCOPE-302 r0; ISSUES #276 and
#277; MET-020 YAML; operator-stated facts. Each assert cites its source on its own line or the line above it.
The repository files the tests read are fixtures; keys taken from them pass through as keys only.
"""

import ast
import copy
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_HEAD_SPEC = importlib.util.spec_from_file_location("oracle_met_020_head", ROOT / "scripts" / "validate_met_020.py")
head = importlib.util.module_from_spec(_HEAD_SPEC)
sys.modules[_HEAD_SPEC.name] = head
_HEAD_SPEC.loader.exec_module(head)


def current_catalog_names():
    """The current catalog's names only (C18; CONTRACT_302 section 4b): no bytes are read here."""
    return sorted(path.stem for path in (head.ROOT / "task-packets").glob("*.yaml"))


# Literal expectations, each with its source.
NEW_ID = "MET-020"  # CONTRACT_302 section 1; MET-020 YAML
PREDECESSOR = "MET-019"  # MET-020 YAML (predecessors)
BASE_MAIN = "0f8fb6f9a85435a5a542ef17ce91892b81569ad2"  # CONTRACT_302 section 1; MET-020 YAML
BASE_TREE = "96927b607ce266cce15e95f41bc9cd1d4df9f7c2"  # MET-020 YAML (contracts)
K0_STEP = "a K = 0 step"  # MET-020 YAML (contracts); CONTRACT_302 section 1
V1_VECTORS = "architecture/redteam-fixtures/vectors.json"  # operator-stated; CONTRACT_302 section 1
V1_CASES = 29  # CONTRACT_302 sections 1 and 3e; ISSUES #276
WEIGHTS = "ci/parallel_suite_weights.json"  # CONTRACT_302 section 6
WEIGHT_ENTRIES = 233  # CONTRACT_302 section 6; operator-stated
HEAD_TEST = "tests/test_met_020.py"  # CONTRACT_302 sections 4 and 6
OWN_TEST = "tests/" + Path(__file__).name  # CONTRACT_302 section 6 (this D5a file's row, c3)
MEMBER_TESTS = (
    "tests/test_redteam_fixtures_v2_binding.py",  # CONTRACT_302 section 3a; MET-020 YAML
    "tests/test_ctrl_closure_named_checks.py",  # CONTRACT_302 section 3b; MET-020 YAML
)
REGISTRY_ENTRIES = 49  # operator-stated; CONTRACT_302 section 5 (48 -> 49)
RIDER = "MET-020/packet"  # CONTRACT_302 section 5

VECTOR = "GRRT2_VECTOR"  # CONTRACT_302 section 3a; ISSUES #276
SHAPE = "GRRT2_SHAPE"  # CONTRACT_302 section 3a; ISSUES #276
SELECTION_IDS = ("RT2-N1", "RT2-N2", "RT2-N3", "RT2-N4")  # CONTRACT_302 section 3a
PAIR_IDS = ("RT2-N5", "RT2-N6", "RT2-N7")  # CONTRACT_302 section 3a
POSITIVE_ID = "RT2-P1"  # CONTRACT_302 section 3a
V2_IDS = SELECTION_IDS + PAIR_IDS + (POSITIVE_ID,)  # CONTRACT_302 section 3a
BINDINGS = {  # CONTRACT_302 section 3a: family, polarity and refusal of each published negative
    **{case_id: ("SELECTION", "negative", "SELECTION_COUNT") for case_id in SELECTION_IDS},
    **{case_id: ("CASE", "negative", "N2_PAIR") for case_id in PAIR_IDS},
}
POSITIVE_BINDING = ("CASE", "positive", "ACCEPTED", ["INJECTION", "NON_ENGLISH"])  # CONTRACT_302 section 3a

GENERIC_PREDICATE = "is_generic_conformance_consumer"  # CONTRACT_302 section 3b
CLOSURE_ID = "CTRL-CLOSURE-001"  # CONTRACT_302 section 3b; ISSUES #277
OTHER_ID = "CONF-001"  # CONTRACT_302 section 3b (the id the predicate already excludes)
CLOSURE_DIAGNOSTIC_COUNT = 5  # CONTRACT_302 section 3b; operator-stated
EXCLUSION_CONJUNCT = 'packet_id != "CTRL-CLOSURE-001"'  # operator-stated (E1 #277 rule)

S1_ROWS = [  # CONTRACT_302 section 3d (the table, in line order)
    "MET-PERF-050", "MET-009", "MET-010", "MET-011", "MET-012",
    "MET-013", "MET-014", "MET-015", "MET-016", "MET-018",
]
S1_ANCHOR = "gate material (the registry rider, "  # CONTRACT_302 section 3d
S1_FIXED = "gate material (the registry rider (GATE_REVIEW_PROCESS), "  # CONTRACT_302 section 3d
MERGED_ROW = "- [x] "  # CONTRACT_302 section 3d; operator-stated
HUNK_VOCABULARY = ("other", "record", "register", "bridge", "cascade")  # CONTRACT_302 section 4

M276_CHECKER = "MET-020 E1 red-team v2 passes its checker (GRRT2_SHAPE to GRRT2_VECTOR)"  # operator-stated
M276_REPLAY = "MET-020 E1 every red-team v2 vector replays through its era model to its expectation"  # operator-stated
M276_SUBST = "MET-020 E1 each substitution of a bound case is refused by its code alone (#276)"  # operator-stated
M277_PRED = "MET-020 E1 the generic conformance predicate excludes CTRL-CLOSURE-001 (#277)"  # operator-stated
M277_BRANCH = (  # operator-stated
    "MET-020 E1 the branch after the generic one is keyed by CTRL-CLOSURE-001 and holds its named checks"
)
MS1_BASE = "MET-020 E1 S1 at the base the parse is exactly the named rows"  # operator-stated
MS1_CLASS = "MET-020 E1 S1 no merged plan row names the rider without its class"  # operator-stated
MS1_ONLY = "MET-020 E1 S1 each named row takes the class and nothing else"  # operator-stated
MV1_FOUR = "MET-020 V1 the packet files are exactly the four"  # operator-stated
MV1_DIGEST = "MET-020 V1 a packet file's bytes equal its pinned digest: "  # operator-stated
ME2_BYTES = "MET-020 E2 the base files equal their base bytes"  # operator-stated
ME2_CHANGED = "MET-020 E2 this step changes no base file"  # operator-stated
ME3_OTHER = "MET-020 E3 class-other hunks fall only on the named files"  # operator-stated
MV4 = (  # operator-stated
    "the registry differs from the base by exactly the MET-020 packet rider, pinning the generic packet brief"
)
M_CATALOG = "unexpected packet addition or loss"  # operator-stated
M_HEAD = "MET-020"  # operator-stated (every check's ValueError message contains it)


# Plain-data helpers (no patching; every mutation is made in a copy).

@pytest.fixture(scope="module")
def catalog():
    return {
        name: head.safe_load(head.reviewed_bytes(f"task-packets/{name}.yaml")) for name in current_catalog_names()
    }


def _json(path):
    return json.loads(head.reviewed_bytes(path))


def _dump(doc):
    return json.dumps(doc, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"


def _v2_vectors():
    return _json(head.REDTEAM2["vectors"])


def _case(doc, case_id):
    return [case for case in doc["cases"] if case.get("id") == case_id][0]


def _reader_serving(vectors_bytes):
    served = {str(head.REDTEAM2["vectors"]): vectors_bytes}

    def read(path):
        if str(path) in served:
            return served[str(path)]
        return head._era_read(path)

    return read


def _with_positive_control(vectors):
    doc = copy.deepcopy(vectors)
    target, control = _case(doc, "RT2-N1"), _case(doc, POSITIVE_ID)
    target["input"] = copy.deepcopy(control["input"])
    target["expect"] = copy.deepcopy(control["expect"])
    target["polarity"] = control["polarity"]
    return doc


def _with_n3_input(vectors):
    doc = copy.deepcopy(vectors)
    _case(doc, "RT2-N1")["input"] = copy.deepcopy(_case(doc, "RT2-N3")["input"])
    return doc


def _with_id_as(vectors, shape):
    doc = copy.deepcopy(vectors)
    _case(doc, "RT2-N1")["id"] = ["RT2-N1"] if shape == "array" else {"id": "RT2-N1"}
    return doc


SUBSTITUTION_BUILDERS = {
    "positive-control": _with_positive_control,
    "n3-input": _with_n3_input,
}


def _codes(refusals):
    return [code for code, _message in refusals]


def _issue_substitution_refusals(checker, vectors):
    built = {
        VECTOR: [_with_positive_control(vectors), _with_n3_input(vectors)],
        SHAPE: [_with_id_as(vectors, "array"), _with_id_as(vectors, "object")],
    }
    out = {}
    for code, docs in built.items():
        names = sorted(name for name, value in head.SUBSTITUTIONS.items() if value == code)
        for name, doc in zip(names, docs):
            out[name] = checker.check(_reader_serving(_dump(doc)))
    return out


def _ownership_raw():
    return head.reviewed_bytes(head.OWNERSHIP_PATH)


def _predicate_assigns(tree):
    found = []
    for node in ast.walk(tree):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
        if any(isinstance(target, ast.Name) and target.id == head.GENERIC_PREDICATE for target in targets):
            found.append(node)
    return found


def _closure_branch(tree):
    generic = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.If) and isinstance(node.test, ast.Name) and node.test.id == head.GENERIC_PREDICATE
    ]
    return generic[0].orelse[0]


def _drop_exclusion(tree):
    wanted = ast.dump(ast.parse(EXCLUSION_CONJUNCT, mode="eval").body)
    removed = 0
    for node in ast.walk(_predicate_assigns(tree)[0].value):
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
            kept = [value for value in node.values if ast.dump(value) != wanted]
            removed += len(node.values) - len(kept)
            node.values = kept
    return removed


def _wrap_in_or(tree):
    assign = _predicate_assigns(tree)[0]
    assign.value = ast.BoolOp(op=ast.Or(), values=[assign.value, ast.Constant(value=False)])
    return 1


def _rekey_branch(tree):
    changed = 0
    for node in ast.walk(_closure_branch(tree).test):
        if isinstance(node, ast.Constant) and node.value == CLOSURE_ID:
            node.value = OTHER_ID
            changed += 1
    return changed


def _retext_diagnostic(tree):
    for node in ast.walk(_closure_branch(tree)):
        if isinstance(node, ast.Constant) and node.value == head.CLOSURE_DIAGNOSTICS[0]:
            node.value = node.value + " (text changed)"
            return 1
    return 0


TREE_MUTATIONS = {
    "lost-exclusion-conjunct": (_drop_exclusion, M277_PRED),
    "predicate-wrapped-in-or": (_wrap_in_or, M277_PRED),
    "branch-keyed-by-other-id": (_rekey_branch, M277_BRANCH),
    "diagnostic-text-changed": (_retext_diagnostic, M277_BRANCH),
}


def _lines(raw):
    return raw.decode("utf-8").splitlines(keepends=True)


def _joined(lines):
    return "".join(lines).encode("utf-8")


def _row_index(lines, row_id, needle):
    pattern = r"(?<![A-Za-z0-9-])" + re.escape(row_id) + r"(?![A-Za-z0-9])"
    for index, line in enumerate(lines):
        if line.startswith(MERGED_ROW) and needle in line and re.search(pattern, line):
            return index
    return None


def _plan_pair():
    after = head.reviewed_bytes(head.PLAN_PATH)
    return head._undo_this_layer(head.PLAN_PATH, after), after


def _registry_entries(doc):
    if isinstance(doc, list):
        return doc
    lists = [value for value in doc.values() if isinstance(value, list)]
    if len(lists) == 1:
        return lists[0]
    maps = [value for value in doc.values() if isinstance(value, dict)]
    if len(maps) == 1 and not lists:
        return list(maps[0].items())
    return list(doc.items())


def _registry_without_last(doc):
    doc = copy.deepcopy(doc)
    if isinstance(doc, list):
        doc.pop()
        return doc
    lists = [key for key, value in doc.items() if isinstance(value, list)]
    maps = [key for key, value in doc.items() if isinstance(value, dict)]
    if len(lists) == 1:
        doc[lists[0]].pop()
    elif len(maps) == 1 and not lists:
        inner = doc[maps[0]]
        inner.pop(list(inner)[-1])
    else:
        doc.pop(list(doc)[-1])
    return doc


def _hunk_live():
    raw = head.reviewed_bytes(head.HUNK_RECORD_PATH)
    changed = head.authority()["changedFiles"]
    afters = {path: head.reviewed_bytes(path) for path, entry in changed.items() if "reverseHunks" in entry}
    classify = head._era_rule(head.READER_PATH, head.READER_NAME).classify
    context = head._v24_context(head.authority(), json.loads(raw)["hunkClassContext"])
    return raw, changed, afters, classify, context, head.HUNK_RULE_SHA256


def _is_regular(key):
    try:
        return isinstance(head.reviewed_bytes(key), bytes)
    except (OSError, ValueError):
        return False


# Part 1: #276, fixture v2's regression cases bound to their ids.

def test_276_era_checker_passes_published_pack():
    """CONTRACT_302 sections 3a and 3e (A276-3); ISSUES #276: the published v2 pack passes the era checker."""
    _model, checker = head._era_checker(head.REDTEAM2)
    # CONTRACT_302 section 3e (A276-3): check() on the published bytes returns []
    assert checker.check(head._era_read) == []


def test_276_v2_case_ids_are_exactly_the_eight():
    """CONTRACT_302 section 3a: the v2 cases are exactly RT2-N1 to RT2-N7 and RT2-P1."""
    ids = [case["id"] for case in _v2_vectors()["cases"]]
    # CONTRACT_302 section 3a
    assert sorted(ids) == sorted(V2_IDS)


@pytest.mark.parametrize("case_id", V2_IDS)
def test_276_v2_case_binding_and_replay(case_id):
    """CONTRACT_302 sections 3a and 3e (A276-1): each case's family, polarity and expectation, and its replay."""
    model, _checker = head._era_checker(head.REDTEAM2)
    case = _case(_v2_vectors(), case_id)
    if case_id == POSITIVE_ID:
        family, polarity, outcome, classes = POSITIVE_BINDING
        # CONTRACT_302 section 3a
        assert case["expect"]["result"]["result"] == outcome
        # CONTRACT_302 section 3a
        assert sorted(case["expect"]["result"]["classes"]) == sorted(classes)
    else:
        family, polarity, refusal = BINDINGS[case_id]
        # CONTRACT_302 section 3a; operator-stated (a negative's expect form)
        assert case["expect"] == {"refuse": refusal}
    # CONTRACT_302 section 3a
    assert case["family"] == family
    # CONTRACT_302 section 3a
    assert case["polarity"] == polarity
    # CONTRACT_302 section 3a (every case replays to its own expectation); operator-stated
    assert model.replay(case)[0] is True


def test_276_v1_vectors_hold_29_cases():
    """CONTRACT_302 sections 1 and 3e (A276-3); ISSUES #276: v1's vectors hold 29 cases."""
    doc = _json(V1_VECTORS)
    cases = doc["cases"] if isinstance(doc, dict) else doc
    # CONTRACT_302 sections 1 and 3e; ISSUES #276
    assert len(cases) == V1_CASES


@pytest.mark.parametrize("substitution", sorted(SUBSTITUTION_BUILDERS))
def test_276_issue_substitution_is_a_vector_refusal(substitution):
    """ISSUES #276; CONTRACT_302 sections 3a and 3e (A276-1): each substitution, via an injected reader."""
    _model, checker = head._era_checker(head.REDTEAM2)
    doc = SUBSTITUTION_BUILDERS[substitution](_v2_vectors())
    refusals = checker.check(_reader_serving(_dump(doc)))
    # ISSUES #276 (each must produce a vector refusal); CONTRACT_302 section 3e
    assert VECTOR in _codes(refusals)


@pytest.mark.parametrize("shape", ["array", "object"])
def test_276_malformed_id_is_a_structured_shape_refusal(shape):
    """ISSUES #276; CONTRACT_302 sections 3a and 3e (A276-2): an array or object id, a returned GRRT2_SHAPE refusal."""
    _model, checker = head._era_checker(head.REDTEAM2)
    refusals = checker.check(_reader_serving(_dump(_with_id_as(_v2_vectors(), shape))))
    # ISSUES #276 (a structured GRRT2_SHAPE refusal, no TypeError); CONTRACT_302 section 3e
    assert SHAPE in _codes(refusals)


def test_276_head_substitutions_four_names():
    """Operator-stated (SUBSTITUTIONS); ISSUES #276: four names, two refused by GRRT2_VECTOR, two by GRRT2_SHAPE."""
    values = sorted(head.SUBSTITUTIONS.values())
    # operator-stated; ISSUES #276 (two substitutions, an array id and an object id)
    assert values == sorted([VECTOR, VECTOR, SHAPE, SHAPE])


def test_276_head_e1_passes(catalog):
    """CONTRACT_302 sections 3a and 4: the head's E1 #276 passes over the era inputs."""
    # operator-stated (validate_* returns None or raises)
    assert head.validate_redteam_bindings(catalog) is None


def _break_refusals(args):
    args["refusals"] = [(VECTOR, "planted refusal")]


def _break_replay(args):
    args["replayed"][0] = False


def _break_substitution(args):
    name = sorted(args["substituted"])[0]
    other = SHAPE if head.SUBSTITUTIONS[name] == VECTOR else VECTOR
    args["substituted"][name] = [(other, message) for _code, message in args["substituted"][name]] or [(other, "")]


E1_276_MUTATIONS = {
    "refusal-list-not-empty": (_break_refusals, M276_CHECKER),
    "replay-list-with-one-false": (_break_replay, M276_REPLAY),
    "substitution-code-changed": (_break_substitution, M276_SUBST),
}


@pytest.mark.parametrize("mutation", sorted(E1_276_MUTATIONS))
def test_276_head_e1_refuses(mutation):
    """CONTRACT_302 sections 3a and 4; operator-stated (check_redteam_bindings): each mutation, with its message."""
    model, checker = head._era_checker(head.REDTEAM2)
    vectors = _v2_vectors()
    args = {
        "refusals": checker.check(head._era_read),
        "replayed": [model.replay(case)[0] for case in vectors["cases"]],
        "substituted": _issue_substitution_refusals(checker, vectors),
    }
    breaker, message = E1_276_MUTATIONS[mutation]
    breaker(args)
    # operator-stated (the E1 #276 messages)
    with pytest.raises(ValueError, match=re.escape(message)):
        head.check_redteam_bindings(vectors, args["refusals"], args["replayed"], args["substituted"])


# Part 2: #277, CTRL-CLOSURE-001's named checks whatever the classification.

def test_277_head_e1_passes(catalog):
    """CONTRACT_302 sections 3b and 4: the head's E1 #277 passes on the validator's era bytes, parsed by ast."""
    # operator-stated (validate_* returns None or raises)
    assert head.validate_closure_named_checks(catalog) is None
    # operator-stated (check_* returns None or raises)
    assert head.check_closure_named_checks(ast.parse(_ownership_raw())) is None


def test_277_predicate_and_named_diagnostics():
    """CONTRACT_302 section 3b; ISSUES #277: the generic predicate's name and the five named diagnostics."""
    raw = _ownership_raw()
    # CONTRACT_302 section 3b
    assert head.GENERIC_PREDICATE == GENERIC_PREDICATE
    # CONTRACT_302 section 3b; operator-stated
    assert len(head.CLOSURE_DIAGNOSTICS) == CLOSURE_DIAGNOSTIC_COUNT
    for diagnostic in head.CLOSURE_DIAGNOSTICS:
        # operator-stated (each begins with the id and a space)
        assert diagnostic.startswith(CLOSURE_ID + " ")
        # CONTRACT_302 section 3b (each found exactly once in the era bytes)
        assert raw.count(diagnostic.encode("utf-8")) == 1


@pytest.mark.parametrize("mutation", sorted(TREE_MUTATIONS))
def test_277_check_refuses_tree_copy(mutation):
    """CONTRACT_302 section 3b; operator-stated (E1 #277 rule): each change of a tree copy, with its message."""
    tree = copy.deepcopy(ast.parse(_ownership_raw()))
    mutate, message = TREE_MUTATIONS[mutation]
    # operator-stated (the predicate is assigned once; the conjunct held once; one branch; one diagnostic)
    assert mutate(tree) == 1
    # operator-stated (the E1 #277 messages)
    with pytest.raises(ValueError, match=re.escape(message)):
        head.check_closure_named_checks(tree)


# Part 3: the head layer (V1, E1 S1, E2, E3, V4, V6) and K = 0.

def test_v1_passes():
    """CONTRACT_302 section 4: V1 passes on the live inputs."""
    files = {path: head.reviewed_bytes(path) for path in head.PACKET_FILES}
    # operator-stated (validate_* returns None or raises)
    assert head.validate_packet_files() is None
    # operator-stated (check_* returns None or raises)
    assert head.check_packet_files(files) is None


@pytest.mark.parametrize("mutation", ["byte-changed", "file-missing"])
def test_v1_refuses(mutation):
    """CONTRACT_302 section 4; operator-stated (check_packet_files): a byte changed, a file missing."""
    files = {path: head.reviewed_bytes(path) for path in head.PACKET_FILES}
    first = sorted(files)[0]
    if mutation == "byte-changed":
        files[first] = bytes([files[first][0] ^ 1]) + files[first][1:]
        message = MV1_DIGEST
    else:
        del files[first]
        message = MV1_FOUR
    # operator-stated (the V1 messages)
    with pytest.raises(ValueError, match=re.escape(message)):
        head.check_packet_files(files)


def test_s1_rows_anchor_and_fixed():
    """CONTRACT_302 section 3d: the ten rows in the table's order, and the edit's two strings."""
    # CONTRACT_302 section 3d
    assert list(head.S1_ROWS) == S1_ROWS
    # CONTRACT_302 section 3d
    assert head.S1_ANCHOR == S1_ANCHOR
    # CONTRACT_302 section 3d
    assert head.S1_FIXED == S1_FIXED


def test_s1_passes():
    """CONTRACT_302 sections 3d and 4: the head's E1 S1 passes on the plan's before and after bytes."""
    before, after = _plan_pair()
    # operator-stated (validate_* returns None or raises)
    assert head.validate_plan_rows() is None
    # operator-stated (check_* returns None or raises)
    assert head.check_plan_rows(before, after) is None


def _s1_class_out(before, after):
    lines = _lines(after)
    index = _row_index(lines, S1_ROWS[0], S1_FIXED)
    lines[index] = lines[index].replace(S1_FIXED, S1_ANCHOR, 1)
    return before, _joined(lines)


def _s1_other_byte(before, after):
    lines = _lines(after)
    index = _row_index(lines, S1_ROWS[0], S1_FIXED)
    body = lines[index].rstrip("\r\n")
    tail = lines[index][len(body):]
    lines[index] = body[:-1] + ("#" if body[-1] != "#" else "%") + tail
    return before, _joined(lines)


def _s1_anchor_changed(before, after):
    lines = _lines(before)
    index = _row_index(lines, S1_ROWS[0], S1_ANCHOR)
    lines[index] = lines[index].replace(S1_ANCHOR, S1_ANCHOR.replace("registry", "registrx", 1), 1)
    return _joined(lines), after


S1_MUTATIONS = {
    "after-class-taken-out": (_s1_class_out, S1_FIXED, MS1_CLASS),
    "after-other-byte-changed": (_s1_other_byte, S1_FIXED, MS1_ONLY),
    "before-anchor-changed": (_s1_anchor_changed, S1_ANCHOR, MS1_BASE),
}


@pytest.mark.parametrize("mutation", sorted(S1_MUTATIONS))
def test_s1_refuses(mutation):
    """CONTRACT_302 section 3d; operator-stated (check_plan_rows): one side changed at one named row, with its message."""
    before, after = _plan_pair()
    mutate, needle, message = S1_MUTATIONS[mutation]
    side = after if needle == S1_FIXED else before
    # CONTRACT_302 section 3d (the named row is a merged row holding the anchor before and the fixed string after)
    assert _row_index(_lines(side), S1_ROWS[0], needle) is not None
    before, after = mutate(before, after)
    # operator-stated (the E1 S1 messages)
    with pytest.raises(ValueError, match=re.escape(message)):
        head.check_plan_rows(before, after)


def test_e2_passes():
    """CONTRACT_302 section 4: E2 passes on the live inputs."""
    # operator-stated (validate_* returns None or raises)
    assert head.validate_base_files() is None


@pytest.mark.parametrize("mutation", ["base-bytes-changed", "base-file-in-changed"])
def test_e2_refuses(mutation):
    """CONTRACT_302 section 4; operator-stated (check_base_files): base bytes changed; a base file named in changed."""
    authority = head.authority()
    changed = copy.deepcopy(authority["changedFiles"])
    files = {path: b"\x00 plain-data stand-in" for path in head.BASE_FILES}
    message = "(" + re.escape(ME2_BYTES) + ")"
    if mutation == "base-file-in-changed":
        changed[sorted(files)[0]] = copy.deepcopy(next(iter(changed.values())))
        message = "(" + re.escape(ME2_BYTES) + "|" + re.escape(ME2_CHANGED) + ")"
    # operator-stated (the E2 messages)
    with pytest.raises(ValueError, match=message):
        head.check_base_files(files, changed, authority["newFiles"])


def _errata_inputs():
    classes = _json(head.HUNK_RECORD_PATH)["classes"]
    changed = head.authority()["changedFiles"]
    befores = {path: head._undo_this_layer(path, head.reviewed_bytes(path)) for path in head.ERRATA_LINES}
    return classes, changed, befores


def test_e3_passes():
    """CONTRACT_302 section 4: E3 passes on the live inputs."""
    classes, changed, befores = _errata_inputs()
    # operator-stated (validate_* returns None or raises)
    assert head.validate_errata() is None
    # operator-stated (check_* returns None or raises)
    assert head.check_errata(classes, changed, befores) is None


def test_e3_refuses_other_outside_named_files():
    """CONTRACT_302 section 4; operator-stated (check_errata): an other class on a file outside ERRATA_LINES."""
    classes, changed, befores = _errata_inputs()
    named = set(head.ERRATA_LINES)
    carriers = [key for key in sorted(classes) if key in named and json.dumps(HUNK_VOCABULARY[0]) in json.dumps(classes[key])]
    outside = [key for key in sorted(classes) if key not in named]
    # CONTRACT_302 section 4 (the checkers' hunks are "other"; other files carry other classes)
    assert carriers and outside
    mutated = copy.deepcopy(classes)
    mutated[outside[0]] = copy.deepcopy(classes[carriers[0]])
    # operator-stated (the E3 message)
    with pytest.raises(ValueError, match=re.escape(ME3_OTHER)):
        head.check_errata(mutated, changed, befores)


def _registry_inputs():
    raw = head.reviewed_bytes(head.REGISTRY_PATH)
    return raw, {head.PACKET_BRIEF: head.reviewed_bytes(head.PACKET_BRIEF)}


def test_v4_passes():
    """CONTRACT_302 sections 4 and 5: V4 passes on the live inputs."""
    raw, briefs = _registry_inputs()
    # operator-stated (validate_* returns None or raises)
    assert head.validate_registry() is None
    # operator-stated (check_* returns None or raises)
    assert head.check_registry(raw, briefs) is None


def test_v4_refuses_registry_without_the_rider():
    """CONTRACT_302 section 5; operator-stated (check_registry): the registry without the one MET-020/packet rider."""
    raw, briefs = _registry_inputs()
    mutated = _dump(_registry_without_last(json.loads(raw)))
    # operator-stated (the V4 message)
    with pytest.raises(ValueError, match=re.escape(MV4)):
        head.check_registry(mutated, briefs)


def test_v6_passes_and_k0_context():
    """CONTRACT_302 section 4; operator-stated: V6 passes; the record's context holds steps [1, 1] and countPairs []."""
    raw, changed, afters, classify, context, rule_sha = _hunk_live()
    # operator-stated (validate_* returns None or raises)
    assert head.validate_hunk_record() is None
    # operator-stated (check_* returns None or raises)
    assert head.check_hunk_record(raw, changed, afters, classify, context, rule_sha) is None
    record_context = json.loads(raw)["hunkClassContext"]
    # operator-stated (K = 0); CONTRACT_302 section 1
    assert record_context["steps"] == [1, 1]
    # operator-stated (K = 0); CONTRACT_302 section 1
    assert record_context["countPairs"] == []


def _v6_extra_member(doc, rule_sha):
    doc["oracleExtraMember"] = True
    return doc, rule_sha


def _v6_vocabulary(doc, rule_sha):
    text = json.dumps(doc["classes"])
    for word in HUNK_VOCABULARY:
        if json.dumps(word) in text:
            doc["classes"] = json.loads(text.replace(json.dumps(word), json.dumps("unlisted"), 1))
            break
    return doc, rule_sha


def _v6_rule_digest(doc, rule_sha):
    return doc, ("0" if rule_sha[:1] != "0" else "1") * len(rule_sha)


def _v6_steps(doc, rule_sha):
    doc["hunkClassContext"]["steps"] = [1, 2]
    return doc, rule_sha


V6_MUTATIONS = {
    "closed-members": _v6_extra_member,
    "vocabulary": _v6_vocabulary,
    "rule-digest": _v6_rule_digest,
    "steps-not-k0": _v6_steps,
}


@pytest.mark.parametrize("mutation", sorted(V6_MUTATIONS))
def test_v6_refuses(mutation):
    """CONTRACT_302 section 4; operator-stated (check_hunk_record): members, vocabulary, rule digest, steps."""
    raw, changed, afters, classify, context, rule_sha = _hunk_live()
    doc, rule_sha = V6_MUTATIONS[mutation](json.loads(raw), rule_sha)
    # operator-stated (every check's ValueError names MET-020)
    with pytest.raises(ValueError, match=M_HEAD):
        head.check_hunk_record(_dump(doc), changed, afters, classify, context, rule_sha)


def test_authority_k0_has_no_product_members():
    """CONTRACT_302 sections 1 and 4: K = 0, so the authority has no productPackets and no productComparators."""
    authority = head.authority()
    # CONTRACT_302 sections 1 and 4
    assert "productPackets" not in authority
    # CONTRACT_302 sections 1 and 4
    assert "productComparators" not in authority


# Part 4: the packet YAML, the catalog, the table and the registry.

def test_packet_yaml_fields():
    """CONTRACT_302 section 5; MET-020 YAML: id, predecessor, and the contracts line's base main, tree and K = 0."""
    packet = head.safe_load(head.reviewed_bytes(f"task-packets/{NEW_ID}.yaml"))
    # MET-020 YAML
    assert packet["id"] == NEW_ID
    # MET-020 YAML; CONTRACT_302 section 5
    assert packet["predecessors"] == [PREDECESSOR]
    contracts = packet["contracts"][0]
    # MET-020 YAML; CONTRACT_302 section 5
    assert BASE_MAIN in contracts
    # MET-020 YAML
    assert BASE_TREE in contracts
    # MET-020 YAML; CONTRACT_302 section 1
    assert K0_STEP in contracts


def test_historical_catalog_peels_to_baseline(catalog):
    """CONTRACT_302 sections 1 and 4; operator-stated: the current catalog peels to the authority's baselinePackets."""
    peeled = head.historical_catalog(catalog)
    # operator-stated (the era catalog is the authority's baselinePackets ids)
    assert sorted(peeled) == sorted(head.authority()["baselinePackets"])
    # CONTRACT_302 section 1 (the head is not in the era catalog)
    assert NEW_ID not in peeled
    # MET-020 YAML (the predecessor is an era packet)
    assert PREDECESSOR in peeled


def test_historical_catalog_refuses_lost_packet(catalog):
    """CONTRACT_302 section 4; operator-stated: the current catalog less one id is refused, with the message."""
    lost = dict(catalog)
    del lost[PREDECESSOR]
    # operator-stated (the refusal message)
    with pytest.raises(ValueError, match=re.escape(M_CATALOG)):
        head.historical_catalog(lost)


def test_weights_table():
    """CONTRACT_302 section 6: raw keys equal effective keys, regular files, the two rows, 233, no member rows."""
    pairs = []
    table = json.loads(head.reviewed_bytes(WEIGHTS), object_pairs_hook=lambda items: pairs.append(items) or dict(items))
    raw_keys = [key for key, _value in pairs[-1]]
    # CONTRACT_302 section 6 (no duplicate key: raw keys equal effective keys)
    assert raw_keys == list(table)
    # CONTRACT_302 section 6 (every key names a regular file; a count only, no key printed)
    assert sum(1 for key in table if not _is_regular(key)) == 0
    # CONTRACT_302 section 6
    assert HEAD_TEST in table
    # CONTRACT_302 section 6
    assert OWN_TEST in table
    # CONTRACT_302 section 6; operator-stated
    assert len(table) == WEIGHT_ENTRIES
    # CONTRACT_302 sections 3a, 3b and 6 (the member test files take no row)
    assert [path for path in MEMBER_TESTS if path in table] == []


def test_registry_rider_is_last():
    """CONTRACT_302 section 5; operator-stated: 49 entries, the last the one MET-020/packet rider."""
    entries = _registry_entries(json.loads(head.reviewed_bytes(head.REGISTRY_PATH)))
    # operator-stated; CONTRACT_302 section 5
    assert len(entries) == REGISTRY_ENTRIES
    # CONTRACT_302 section 5
    assert RIDER in json.dumps(entries[-1])
    # CONTRACT_302 section 5 (the one rider)
    assert sum(1 for entry in entries if RIDER in json.dumps(entry)) == 1
