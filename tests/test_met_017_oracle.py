"""D5a oracle tests for MET-017 (slot 299), written outside the candidate by a non-author.

Owner decision D5a: a contract packet carries tests written by someone who is not its builder.
C18: every repository file is read only through the head's era reader ``head.reviewed_bytes``;
the one listing is ``current_catalog_names`` (names only, no bytes).

Every expected value comes from the slot's texts, cited on the assert's line or the line above:
CONTRACT_299 r5 (sections 1, 2, 2a, 3a-3d, 4, 5, 6), SCOPE-299 r1, notes 268 r2, 269 r1 and 270 r1,
HUB-268-ANSWERS r0, R06's WEIGHTS-TRIGGER-TABLE r0 and O1-INPUTS r0, weights v1's step4 r2 and
class r2 drafts, RELEASE-MODEL-R15-OPTIONS r0 (option (c)), R15-REPO-PLAN-TEXT r3, K3's and K1's
published YAMLs, MET-017's YAML, or the operator-stated facts of the brief ("operator-stated").
Repository files read at run time are fixtures, never expectations.
"""

import copy
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

HEAD_PATH = ROOT / "scripts" / "validate_met_017.py"
_SPEC = importlib.util.spec_from_file_location("met_017_oracle_head", HEAD_PATH)
head = importlib.util.module_from_spec(_SPEC)
sys.modules["met_017_oracle_head"] = head
_SPEC.loader.exec_module(head)

K1 = "IND-BANK-003B"
K3 = "UI-REPO-BOOTSTRAP-R15"
K1_COMPARATOR = "IND-BANK-003A"
STATED = "ORACLE_STATED_TERM"


def current_catalog_names():
    """Sorted stems of the task-packet YAML names under the head's ROOT (names only)."""
    return sorted(path.stem for path in (head.ROOT / "task-packets").glob("*.yaml"))


# ---------------------------------------------------------------- helpers (plain data)

def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _field(row, name):
    try:
        return row[name]
    except (TypeError, KeyError, IndexError):
        return getattr(row, name)


def _packet_bytes(packet_id):
    return head.reviewed_bytes(f"task-packets/{packet_id}.yaml")


def _packet(packet_id):
    return head.safe_load(_packet_bytes(packet_id))


def _flip_byte(raw):
    data = bytearray(raw)
    data[len(data) // 2] ^= 0x01
    return bytes(data)


def _json(path):
    return json.loads(head.reviewed_bytes(path))


def _raises_met(call, *args):
    with pytest.raises(ValueError) as caught:
        call(*args)
    return str(caught.value)


def _pairs(result):
    return [(code, message) for code, message in result]


def _codes(result):
    return [code for code, _ in result]


@pytest.fixture(scope="module")
def catalog():
    return {name: _packet(name) for name in current_catalog_names()}


@pytest.fixture
def chk():
    model, checker = head._era_checker(head.WEIGHTS2)
    return checker


def _weights_path(name):
    return _field(head.WEIGHTS2, name)


def _live_record():
    return json.loads(head.reviewed_bytes(_weights_path("record")))


def _vectors():
    return json.loads(head.reviewed_bytes(_weights_path("vectors")))


def _case(case_id):
    for case in _vectors()["cases"]:
        if case["id"] == case_id:
            return copy.deepcopy(case)
    raise AssertionError(f"vector case {case_id} not found")


def _rows(record):
    return record["releases"]


def _row(record, predicate):
    for row in _rows(record):
        if predicate(row):
            return row
    raise AssertionError("no row matches")


def _outcome(row):
    return row["licence"]["outcome"]


def _rule(row):
    return row["licence"]["rule"]


def _restr(row):
    return row["licence"]["restrictions"]


def _set(mapping, keys, value):
    target = mapping
    for key in keys[:-1]:
        target = target[key]
    target[keys[-1]] = value


def _check_case(checker, case):
    reader = checker._source_reader(case["sources"])
    policy = checker.policy_facts(head._era_read)
    return _pairs(checker.check_record(case["record"], reader, policy))


def _check_live(checker, record):
    path = _weights_path("record")
    served = {path: json.dumps(record, indent=2).encode("utf-8")}

    def read(name):
        if name in served:
            return served[name]
        return head._era_read(name)

    return _pairs(checker.check(read))


def _trigger_message(row_id, trigger):
    return f"{row_id}: DEFAULT_ALLOWED with review trigger {trigger}; declare OPTIONAL_EXPLICIT_REVIEW"


def _p2_default(case):
    return _row(case["record"], lambda r: _outcome(r) == "DEFAULT_ALLOWED")


# ================================================================ M3: weights v2 (contract 3b)

BARS = [
    ("T1", ("useRestrictions", "flowDown"), True),
    ("T1b", ("useRestrictions", "list"), [STATED]),
    ("T3", ("licensorPowers", "revocation"), STATED),
    ("T4", ("licensorPowers", "update"), STATED),
    ("T5", ("licensorPowers", "remoteRestriction"), STATED),
    ("T6", ("acceptance", "byRegistration"), True),
    ("T7", ("thresholds", "users"), STATED),
    ("T7", ("thresholds", "revenue"), STATED),
    ("T7", ("thresholds", "duty"), STATED),
    ("T8", ("acceptance", "byUse"), True),
    ("T8b", ("acceptance", "byClick"), True),
    ("T9", ("governingLaw",), STATED),
    ("B", ("attribution", "displayOrNamingDuty"), STATED),
]

EXCEPTION_BARRED = [bar for bar in BARS if bar[0] in ("T1", "T1b", "T3", "T4", "T5", "T6", "T8", "T8b", "T9")]
EXCEPTION_FREE = [bar for bar in BARS if bar[0] in ("T7", "B")]


def test_m3_era_row_and_live_record_pass(chk):
    """CONTRACT_299 3b and operator-stated facts: the M3 row has no model and the live record passes."""
    model, _ = head._era_checker(head.WEIGHTS2)
    # operator-stated: WEIGHTS2's model is None
    assert model is None
    # CONTRACT_299 section 3b / operator-stated: check(head._era_read) is []
    assert _pairs(chk.check(head._era_read)) == []
    # CONTRACT_299 section 3b: 0 of 12 record rows change (twelve rows); MET-017 YAML expectedEvidence "12 rows"
    assert len(_rows(_live_record())) == 12


def test_m3_readme_states_the_gaps():
    """CONTRACT_299 3b: the README states the T2/T10 gap and the exact-duplicate treatment."""
    text = head.reviewed_bytes("architecture/model-weights-v2/README.md").decode("utf-8").lower()
    # CONTRACT_299 section 3b: no bar on T10 (indemnity); the README states the gap
    assert "indemnity" in text
    # CONTRACT_299 section 3b: no bar on T2 (termination)
    assert "termination" in text
    # CONTRACT_299 section 3b: an exact duplicate entry is refused too, as stated in the README
    assert "duplicate" in text


def test_m3_published_positive_vectors_accepted(chk):
    """CONTRACT_299 3b: every published positive vector is still accepted (MW-P cases)."""
    positives = [case for case in _vectors()["cases"] if case["id"].startswith("MW-P")]
    # TRIGGER-TABLE r0 section 4: MW-P1 and MW-P2 are the published positives
    assert {"MW-P1", "MW-P2"} <= {case["id"] for case in positives}
    for case in positives:
        # CONTRACT_299 section 3b: every published positive vector still accepted
        assert _check_case(chk, copy.deepcopy(case)) == [], case["id"]


@pytest.mark.parametrize("trigger,keys,value", BARS, ids=[f"{b[0]}-{b[1][-1]}" for b in BARS])
def test_m3_268_each_bar_refuses_default_allowed(chk, trigger, keys, value):
    """Note 268 r2, CONTRACT_299 3b, TRIGGER-TABLE r0 sections 2 and 5: one negative per bar on MW-P2's DEFAULT row."""
    case = _case("MW-P2")
    row = _p2_default(case)
    _set(_restr(row), keys, value)
    result = _check_case(chk, case)
    messages = [message for code, message in result if code == "MW_CLASS"]
    # CONTRACT_299 section 3b: MW_CLASS "<id>: DEFAULT_ALLOWED with review trigger <T>; declare OPTIONAL_EXPLICIT_REVIEW"
    assert any(_trigger_message(row["id"], trigger) in message for message in messages), result


def test_m3_268_registration_pair(chk):
    """CONTRACT_299 3b, TRIGGER-TABLE r0 section 5: byRegistration true refused, false accepted and ALLOW."""
    case = _case("MW-P2")
    row = _p2_default(case)
    _set(_restr(row), ("acceptance", "byRegistration"), True)
    refused = _check_case(chk, case)
    # TRIGGER-TABLE r0 section 5: the #268 pair, true refused by MW_CLASS (trigger T6)
    assert any(code == "MW_CLASS" and _trigger_message(row["id"], "T6") in message for code, message in refused)
    case = _case("MW-P2")
    row = _p2_default(case)
    _set(_restr(row), ("acceptance", "byRegistration"), False)
    # TRIGGER-TABLE r0 section 5: false passes
    assert _check_case(chk, case) == []
    # TRIGGER-TABLE r0 section 5 / note 268 r2: the false row derives ALLOW
    assert chk.release_outcome(row) == "ALLOW"


def test_m3_268_no_bar_on_termination_or_indemnity(chk):
    """CONTRACT_299 3b, TRIGGER-TABLE r0 Q-268-1 and Q-268-4: no bar on T2; no indemnity field exists."""
    case = _case("MW-P2")
    row = _p2_default(case)
    # TRIGGER-TABLE r0 section 2 T10: the overlay defines no indemnity field
    assert "indemnity" not in _restr(row)
    _set(_restr(row), ("licensorPowers", "termination"), "AT_LICENSOR_WILL")
    # CONTRACT_299 section 3b: no bar on T2 (termination)
    assert _check_case(chk, case) == []


@pytest.mark.parametrize("spelling", ["none", "None", "NONE ", "not_stated"])
def test_m3_268_no_term_is_byte_exact(chk, spelling):
    """CONTRACT_299 3b, TRIGGER-TABLE r0 section 1: a near spelling of NONE/NOT_STATED is a stated term and bars."""
    case = _case("MW-P2")
    row = _p2_default(case)
    _set(_restr(row), ("licensorPowers", "revocation"), spelling)
    result = _check_case(chk, case)
    # TRIGGER-TABLE r0 section 5: revocation "none" (lower case) is refused; comparison is exact (T3)
    assert any(code == "MW_CLASS" and _trigger_message(row["id"], "T3") in message for code, message in result), result


@pytest.mark.parametrize("token", ["NONE", "NOT_STATED"])
def test_m3_268_no_term_tokens_pass(chk, token):
    """CONTRACT_299 3b: NO_TERM is byte-exact NONE or NOT_STATED; those tokens do not bar."""
    case = _case("MW-P2")
    row = _p2_default(case)
    _set(_restr(row), ("licensorPowers", "revocation"), token)
    # CONTRACT_299 section 3b: NO_TERM is byte-exact NONE or NOT_STATED
    assert _check_case(chk, case) == []


def test_m3_268_null_field_skipped_by_bars(chk):
    """CONTRACT_299 3b, TRIGGER-TABLE r0 section 1: null restriction fields are skipped by the bars."""
    case = _case("MW-P2")
    row = _p2_default(case)
    _set(_restr(row), ("acceptance", "byClick"), None)
    result = _check_case(chk, case)
    # CONTRACT_299 section 3b: null fields are skipped (no review-trigger refusal)
    assert not any("with review trigger" in message for _, message in result), result


@pytest.mark.parametrize("trigger,keys,value", EXCEPTION_BARRED, ids=[f"{b[0]}-{b[1][-1]}" for b in EXCEPTION_BARRED])
def test_m3_268_exception_barred(chk, trigger, keys, value):
    """CONTRACT_299 3b, TRIGGER-TABLE r0 Q-268-6: ALLOWED_EXCEPTION is barred by T1, T1b, T3, T4, T5, T6, T8, T8b, T9."""
    case = _case("MW-P1")
    row = _row(case["record"], lambda r: _outcome(r) == "ALLOWED_EXCEPTION")
    _set(_restr(row), keys, value)
    # CONTRACT_299.md:262-263 (the effect MW_CLASS; ALLOWED_EXCEPTION gains the bars); step4-r2:161,165 (C-3 class)
    assert "MW_CLASS" in _codes(_check_case(chk, case))


@pytest.mark.parametrize("trigger,keys,value", EXCEPTION_FREE, ids=[f"{b[0]}-{b[1][-1]}" for b in EXCEPTION_FREE])
def test_m3_268_exception_not_barred_by_t7_or_b(chk, trigger, keys, value):
    """CONTRACT_299 3b, TRIGGER-TABLE r0 Q-268-6: T7 and B do not bar ALLOWED_EXCEPTION."""
    case = _case("MW-P1")
    row = _row(case["record"], lambda r: _outcome(r) == "ALLOWED_EXCEPTION")
    _set(_restr(row), keys, value)
    # CONTRACT_299 section 3b: not T7 or B
    assert _check_case(chk, case) == []


def test_m3_268_w3_registration_refused_published_w3_passes(chk):
    """CONTRACT_299 3b, TRIGGER-TABLE r0 section 5 and note b: the W-3 row with byRegistration true is refused."""
    case = _case("MW-P1")
    # TRIGGER-TABLE r0 section 5: MW-P1's valid W-3 row still passes
    assert _check_case(chk, copy.deepcopy(case)) == []
    row = _row(case["record"], lambda r: _outcome(r) == "DEFAULT_ALLOWED" and _rule(r) == "W-3")
    _set(_restr(row), ("acceptance", "byRegistration"), True)
    result = _check_case(chk, case)
    # CONTRACT_299 section 3b: the W-3 row with byRegistration true refused (T6, MW_CLASS)
    assert any(code == "MW_CLASS" and _trigger_message(row["id"], "T6") in message for code, message in result), result


def test_m3_268_approved_review_row_keeps_outcome(chk):
    """CONTRACT_299 3b, TRIGGER-TABLE r0 section 5, Q-268-7: an approved review row with T6 keeps its outcome."""
    found = None
    for case in _vectors()["cases"]:
        if not case["id"].startswith("MW-P"):
            continue
        for row in _rows(case["record"]):
            if _outcome(row) == "OPTIONAL_EXPLICIT_REVIEW" and row["licence"].get("decisionRef"):
                found = (copy.deepcopy(case), row["id"])
                break
        if found:
            break
    # step4 r2 section 5: a positive case with one served review row with an approved decisionRef
    assert found is not None
    case, row_id = found
    row = _row(case["record"], lambda r: r["id"] == row_id)
    _set(_restr(row), ("acceptance", "byRegistration"), True)
    # CONTRACT_299 section 3b: approved review rows (with a decisionRef) are unchanged
    assert _check_case(chk, case) == []
    # TRIGGER-TABLE r0 section 5: still derives TENANT_FETCH_APPROVED
    assert chk.release_outcome(row) == "TENANT_FETCH_APPROVED"


# ---- #269: derivation graph (note 269 r1)

def _renamed(node, old, new):
    """A copy of node with the row id old (whole, or as a prefix before a separator) replaced by new."""
    if isinstance(node, str):
        if node == old:
            return new
        for sep in (".", ":", "/", "#", "[", " "):
            if node.startswith(old + sep):
                return new + node[len(old):]
        return node
    if isinstance(node, list):
        return [_renamed(item, old, new) for item in node]
    if isinstance(node, dict):
        return {key: _renamed(value, old, new) for key, value in node.items()}
    return node


def _list_nulls(record, source, old, new, only=None):
    """Copy source's nullValues entries for row old into record's list under row new.

    CONTRACT_299 3b (CONTRACT_299.md:273-274): nullValues lists the values missing from a read; step4 r2 C-1
    (step4-r2:158): the record is valid against the schema. A copied row keeps the record's own null listing.
    """
    entries = source.get("nullValues")
    target = record.setdefault("nullValues", [] if isinstance(entries, list) else {})
    if isinstance(entries, dict):
        for key in list(entries):
            copied_key = _renamed(key, old, new)
            if copied_key != key and (only is None or only in json.dumps([key, entries[key]])):
                target[copied_key] = _renamed(copy.deepcopy(entries[key]), old, new)
        return
    if not isinstance(entries, list):
        return
    for entry in list(entries):
        copied = _renamed(entry, old, new)
        if copied != entry and (only is None or only in json.dumps(entry)):
            target.append(copied)


def _quant_template():
    records = [_live_record()] + [case["record"] for case in _vectors()["cases"]]
    for record in records:
        for row in _rows(record):
            if isinstance(row.get("quantization"), dict):
                return copy.deepcopy(row["quantization"]), copy.deepcopy(record), row["id"]
    raise AssertionError("no row with a quantization object to copy")


def _graph_record(edges, quantized=False):
    """Live record plus copies of its first UNKNOWN row, with ids oracle-g-* and the given parent edges.

    Each copy also takes the template row's nullValues entries under its new id (triage nodes 1-2), so the built
    record is otherwise valid and only the derivation graph differs (CONTRACT_299.md:265-267).
    """
    record = _live_record()
    template = _row(record, lambda r: _outcome(r) == "UNKNOWN")
    source = copy.deepcopy(record)
    quant = _quant_template() if quantized else None
    for row_id, parent in edges:
        row = copy.deepcopy(template)
        row["id"] = row_id
        row["derivedFrom"] = parent
        _list_nulls(record, source, template["id"], row_id)
        if quantized:
            quant_obj, quant_record, quant_id = quant
            row["quantization"] = copy.deepcopy(quant_obj)
            row["quantization"]["baseRow"] = parent
            _list_nulls(record, quant_record, quant_id, row_id, only="quantization")
        _rows(record).append(row)
    return record, template["id"]


def _derivation_refusal(result):
    """The #269 refusal: the derivation error of CONTRACT_299 3b alone, never a shape refusal (the hub's line)."""
    codes = _codes(result)
    # hub line on triage open point 1 / operator-stated (MW_SCHEMA is the shape refusal): a shape refusal fails
    assert "MW_SCHEMA" not in codes, result
    # CONTRACT_299.md:265 "as a derivation error"; step4-r2:171 "C-6 derived": only the derivation code refuses
    assert codes and all("DERIV" in code for code in codes), result


def test_m3_269_self_reference_missing_parent_kept(chk):
    """Note 269 r1, CONTRACT_299 3b: the self-reference and missing-parent refusals are kept (derivation errors)."""
    record, _ = _graph_record([("oracle-g-a", "oracle-g-a")])
    # CONTRACT_299.md:265-266: keep the self-reference refusal (a derivation error)
    _derivation_refusal(_check_live(chk, record))
    record, _ = _graph_record([("oracle-g-a", "oracle-g-missing")])
    # CONTRACT_299.md:265-266: keep the missing-parent refusal (a derivation error)
    _derivation_refusal(_check_live(chk, record))


def test_m3_269_more_permissive_child_kept(chk):
    """Note 269 r1, step4 r2 C-6: a derived row more permissive than its base is refused."""
    record = _live_record()
    source = copy.deepcopy(record)
    base = _row(record, lambda r: _outcome(r) == "UNKNOWN")
    parent = _row(record, lambda r: _outcome(r) == "DEFAULT_ALLOWED")
    child = copy.deepcopy(parent)
    child["id"] = "oracle-g-child"
    child["derivedFrom"] = base["id"]
    _list_nulls(record, source, parent["id"], child["id"])
    _rows(record).append(child)
    # CONTRACT_299.md:265-266: keep the more-permissive-child refusal (a derivation error)
    _derivation_refusal(_check_live(chk, record))


@pytest.mark.parametrize("quantized", [False, True], ids=["derivedFrom", "baseRow-too"])
def test_m3_269_acyclic_chain_accepted(chk, quantized):
    """Note 269 r1: an acyclic multi-generation chain with a valid root is accepted."""
    root = _row(_live_record(), lambda r: _outcome(r) == "UNKNOWN")["id"]
    record, _ = _graph_record(
        [("oracle-g-a", root), ("oracle-g-b", "oracle-g-a"), ("oracle-g-c", "oracle-g-b")], quantized
    )
    # note 269 r1: accept an acyclic multi-generation chain with a valid root
    assert _check_live(chk, record) == []


@pytest.mark.parametrize("length", [2, 3])
@pytest.mark.parametrize("quantized", [False, True], ids=["derivedFrom", "baseRow-too"])
def test_m3_269_cycles_refused(chk, length, quantized):
    """Note 269 r1, CONTRACT_299 3b: 2- and 3-row cycles, also through quantization.baseRow, are derivation errors."""
    ids = [f"oracle-g-{n}" for n in range(length)]
    edges = [(ids[n], ids[(n + 1) % length]) for n in range(length)]
    record, _ = _graph_record(edges, quantized)
    # CONTRACT_299.md:265: refuse any cycle in the combined derivedFrom + quantization.baseRow graph as a derivation error
    _derivation_refusal(_check_live(chk, record))


# ---- #270: unique paths (note 270 r1)

def _p2_files(case):
    row = _p2_default(case)
    files = row["weights"]["files"]
    # note 270 r1: a positive vector's PINNED row
    assert row["weights"]["digestStatus"] == "PINNED" and files
    return files


def test_m3_270_second_entry_at_one_path_refused(chk):
    """Note 270 r1, CONTRACT_299 3b: a second entry at the same path (another size and digest) is refused."""
    case = _case("MW-P2")
    files = _p2_files(case)
    extra = copy.deepcopy(files[0])
    extra["sha256"] = "ab" * 32 if extra["sha256"] != "ab" * 32 else "cd" * 32
    extra["bytes"] = extra["bytes"] + 1
    files.append(extra)
    # CONTRACT_299 section 3b: unique paths within each release
    assert _check_case(chk, case) != []


def test_m3_270_exact_duplicate_refused(chk):
    """Note 270 r1, CONTRACT_299 3b: an exact duplicate entry is refused too."""
    case = _case("MW-P2")
    files = _p2_files(case)
    files.append(copy.deepcopy(files[0]))
    # CONTRACT_299 section 3b: an exact duplicate entry is refused too
    assert _check_case(chk, case) != []


def test_m3_270_distinct_paths_may_share_digest(chk):
    """Note 270 r1, CONTRACT_299 3b: distinct paths may share a digest."""
    case = _case("MW-P2")
    files = _p2_files(case)
    extra = copy.deepcopy(files[0])
    stem, dot, ext = extra["path"].rpartition(".")
    extra["path"] = f"{stem}-oracle.{ext}" if dot else extra["path"] + "-oracle"
    files.append(extra)
    # CONTRACT_299 section 3b: distinct paths may share a digest
    assert _check_case(chk, case) == []


# ---- O-1: licenceId (O1-INPUTS r0 section 3, CONTRACT_299 3b)

def test_m3_o1_licence_ids_in_live_record():
    """CONTRACT_299 3b, O1-INPUTS r0 sections 1-3: licenceId values of record v2."""
    record = _live_record()
    by_id = {row["id"]: row for row in _rows(record)}
    # CONTRACT_299 section 3b: qwen3-8b Apache-2.0
    assert by_id["qwen3-8b"]["licence"]["text"]["licenceId"] == "Apache-2.0"
    # CONTRACT_299 section 3b: deepseek-r1 MIT
    assert by_id["deepseek-r1"]["licence"]["text"]["licenceId"] == "MIT"
    # CONTRACT_299 section 3b: kimi-k2-instruct null (member present)
    assert "licenceId" in by_id["kimi-k2-instruct"]["licence"]["text"]
    # CONTRACT_299 section 3b: kimi-k2-instruct null
    assert by_id["kimi-k2-instruct"]["licence"]["text"]["licenceId"] is None
    w1 = [row for row in _rows(record) if _rule(row) == "W-1"]
    # CONTRACT_299 section 3b: every W-1 row null (five rows: four under review, one DENIED)
    assert len(w1) == 5
    for row in w1:
        # CONTRACT_299 section 3b: every W-1 row carries licenceId null
        assert "licenceId" in row["licence"]["text"] and row["licence"]["text"]["licenceId"] is None, row["id"]
    # O1-INPUTS r0 section 2: four under review, one DENIED
    assert sorted(_outcome(row) for row in w1) == ["DENIED"] + ["OPTIONAL_EXPLICIT_REVIEW"] * 4
    for row in _rows(record):
        if _rule(row) in ("W-2", "W-3", "W-4"):
            text = row["licence"].get("text") or {}
            # CONTRACT_299 section 3b: rows under W-2, W-3 and W-4 carry no member
            assert "licenceId" not in text, row["id"]


def test_m3_o1_w1_review_row_with_null_passes_as_review(chk):
    """CONTRACT_299 3b, O1-INPUTS r0 section 3: a W-1 review row with null passes as review."""
    record = _live_record()
    row = _row(record, lambda r: _rule(r) == "W-1" and _outcome(r) == "OPTIONAL_EXPLICIT_REVIEW")
    # CONTRACT_299 section 3b: a W-1 review row with null
    assert row["licence"]["text"]["licenceId"] is None
    # CONTRACT_299 section 3b: passing as review
    assert _check_live(chk, record) == []


def test_m3_o1_swapped_text_null_id_refused(chk):
    """CONTRACT_299 3b, HUB-268 section 2 point 2: MW-P2's swapped text with licenceId null is refused (MW_CLASS)."""
    case = _case("MW-P2")
    row = _p2_default(case)
    text = row["licence"]["text"]
    text["licenceId"] = None
    text["sha256"] = "ab" * 32 if text["sha256"] != "ab" * 32 else "cd" * 32
    # CONTRACT_299 section 3b: DEFAULT_ALLOWED needs licenceId in defaultAllowed.texts; otherwise MW_CLASS
    assert "MW_CLASS" in _codes(_check_case(chk, case))


def test_m3_o1_null_id_on_live_default_row_refused(chk):
    """CONTRACT_299 3b: on W-2a, DEFAULT_ALLOWED with licenceId null is refused under MW_CLASS."""
    record = _live_record()
    row = _row(record, lambda r: r["id"] == "qwen3-8b")
    row["licence"]["text"]["licenceId"] = None
    # CONTRACT_299 section 3b: otherwise MW_CLASS
    assert "MW_CLASS" in _codes(_check_live(chk, record))


def test_m3_o1_gpl_id_refused_by_closed_enum(chk):
    """CONTRACT_299 3b: a W-2a DEFAULT row with licenceId GPL-3.0 is refused by the closed enum."""
    record = _live_record()
    row = _row(record, lambda r: r["id"] == "qwen3-8b")
    row["licence"]["text"]["licenceId"] = "GPL-3.0"
    # CONTRACT_299 section 3b: closed schema enum; operator-stated: MW_SCHEMA alone when the shape fails
    assert set(_codes(_check_live(chk, record))) == {"MW_SCHEMA"}


# ================================================================ M1: registration under option (c) (contract 3d)

REGISTRATION = "architecture/repository-registration/repositories.json"
PLACEMENT = "architecture/repository-registration/language-placement.json"
BASE_REGISTRY = "architecture/repositories.yaml"
PLAN_15 = "docs/repositories/15-mas-harness-frontend.md"
PLAN_04 = "docs/repositories/04-mas-harness-control-plane.md"

M1_CHANGED = [
    REGISTRATION,
    PLACEMENT,
    PLAN_04,
    "scripts/language_placement.py",
    "scripts/check_release_lock.py",
    "scripts/validate_architecture.py",
    "scripts/validate_readiness.py",
    "tests/test_language_placement.py",
    "tests/test_release_lock_registration.py",
]
M1_READ = [REGISTRATION, PLACEMENT, PLAN_04]


def _walk(node, path=()):
    yield path, node
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _walk(value, path + (str(key),))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _walk(value, path + (str(index),))


def _successor_rows(data):
    rows = []
    for path, node in _walk(data):
        if isinstance(node, dict) and "name" in node and "kind" in node:
            row = dict(node)
            row.setdefault("id", path[-1] if path else None)
            rows.append(row)
    return rows


def test_m1_docstring_note():
    """Option (c)'s rule lives in the release-lock checker, which reads the provider catalogue.

    This file never loads it (it is not the head); M1's own member tests cover the rule (CONTRACT_299 3d,
    OPTIONS r0 (c)). Here M1 is checked through its registration files only, read by ``head.reviewed_bytes``.
    """
    # CONTRACT_299 section 3d: the plan page for repository 15 is a new file of the slot
    assert PLAN_15 in head.authority()["newFiles"]


def test_m1_successor_row_frontend():
    """CONTRACT_299 3d, OPTIONS r0 (c): the successor row "frontend" (kind product, no releaseSet, dependsOn)."""
    rows = [row for row in _successor_rows(_json(REGISTRATION)) if row.get("id") == "frontend"]
    # CONTRACT_299 section 3d: a successor row id "frontend"
    assert len(rows) == 1
    row = rows[0]
    # CONTRACT_299 section 3d: name mas-harness-frontend
    assert row["name"] == "mas-harness-frontend"
    # CONTRACT_299.md:335 "kind product"; RELEASE-MODEL-R15-OPTIONS.r0.md:15 ("kind meta") and :47 ("kind product")
    assert row["kind"] == "product"
    # CONTRACT_299 section 3d / OPTIONS r0 (c): no releaseSet member
    assert "releaseSet" not in row
    # CONTRACT_299 section 2 Q-C298-6 (a) / section 3d: dependsOn ["contracts", "sdks"]
    assert row["dependsOn"] == ["contracts", "sdks"]


def test_m1_placement_row():
    """CONTRACT_299 3d: the placement row for repository 15 is TYPESCRIPT, "Node 24.20.0 LTS"."""
    data = _json(PLACEMENT)
    names = ("mas-harness-frontend", "frontend", 15, "15")
    linked = []
    for path, node in _walk(data):
        if not isinstance(node, dict):
            continue
        own = [value for value in node.values() if not isinstance(value, (dict, list))]
        if not (any(name in own for name in names) or (path and path[-1] in ("mas-harness-frontend", "frontend", "15"))):
            continue
        values = list(own)
        for value in node.values():
            if isinstance(value, list):
                values.extend(item for item in value if not isinstance(item, (dict, list)))
        linked.append(values)
    # CONTRACT_299.md:337: the placement row of repository 15: TYPESCRIPT, "Node 24.20.0 LTS" (scalar or list item)
    assert any("TYPESCRIPT" in s and "Node 24.20.0 LTS" in s for s in linked), linked


def _base_names():
    data = head.safe_load(head.reviewed_bytes(BASE_REGISTRY))
    rows = data["repositories"] if isinstance(data, dict) and "repositories" in data else data
    if isinstance(rows, dict):
        return [value.get("name", key) if isinstance(value, dict) else value for key, value in rows.items()]
    return [row["name"] for row in rows]


def test_m1_composed_registry_count():
    """CONTRACT_299 3d (census B1, F4): base registry rows plus successor rows compose 16 names, each once."""
    base = _base_names()
    successors = [row["name"] for row in _successor_rows(_json(REGISTRATION))]
    # CONTRACT_299 section 3d: the base-registry literals (13) stay
    assert len(base) == 13
    # CONTRACT_299 section 3d (F4): two typed successor rows today plus "frontend"; OPTIONS r0 fact 2
    assert len(successors) == 3
    composed = base + successors
    # CONTRACT_299 section 3d: the composed counts, 15 -> 16
    assert len(composed) == 16
    # CONTRACT_299 section 3d: each name once
    assert len(set(composed)) == 16
    # CONTRACT_299 section 3d: the composed registry holds mas-harness-frontend
    assert "mas-harness-frontend" in composed


def test_m1_plan_page_15():
    """CONTRACT_299 3d, PLAN-TEXT r3: the plan page carries r3's token pins and leaves out r3's header and line 23."""
    raw = head.reviewed_bytes(PLAN_15)
    text = raw.decode("utf-8")
    # CONTRACT_299 section 3d: the plan page is a newFiles key bound to its bytes
    assert head.authority()["newFiles"][PLAN_15] == _sha(raw)
    # PLAN-TEXT r3 lines 10-12 / CONTRACT_299 3d: tokens.json 94c838bb ...
    assert "94c838bb10f06356e54cbf6a3b234cb1a241ddbae2a8a24e7b241fbbc8ed716c" in text
    # PLAN-TEXT r3 lines 10-12 / CONTRACT_299 3d: at bridge commit e2b2a8baa
    assert "e2b2a8baa3dc5a41b588ff66f5f77b8620fc4650" in text
    # CONTRACT_299 section 3d: 132 tokens
    assert "132 tokens" in text
    # CONTRACT_299 section 3d: export r4 (PLAN-TEXT r3 tree: X1 to X11 of R15-TOKEN-EXPORT r4)
    assert "R15-TOKEN-EXPORT r4" in text
    # CONTRACT_299 section 3d: r3's own header still reads "r2"; the page does not carry it
    assert "PLAN-TEXT r2" not in text
    # CONTRACT_299 section 3d: r3's line 23 names the export r3 in the read list; the page does not carry it
    assert "export r3" not in text.lower()
    # PLAN-TEXT r3 "Release and rollback": R15's row is not yet expected in a release lock
    assert "not yet expected in a" in text


def _dependency_lines(text):
    """The entries under "## Dependencies": a "- " line plus its indented continuation lines, joined.

    CN's own "one line" is one list entry, which may wrap (R15-REPO-PLAN-TEXT.r3.md:15 and :219-220).
    """
    entries, inside = [], False
    for line in text.splitlines():
        if line.startswith("## "):
            inside = line.strip() == "## Dependencies"
            continue
        if not inside or not line.strip():
            continue
        if line.lstrip().startswith("- ") or not entries or line[:1] not in (" ", "\t"):
            entries.append(line.strip())
        else:
            entries[-1] = entries[-1] + " " + line.strip()
    return entries


def test_m1_r04_dependency_line():
    """CONTRACT_299 3d, section 2 Q-C298-6 (a): one line added under R04's plan page "## Dependencies"."""
    after = head.reviewed_bytes(PLAN_04)
    before = head._undo_this_layer(PLAN_04, after)
    new_lines = _dependency_lines(after.decode("utf-8"))
    old_lines = _dependency_lines(before.decode("utf-8"))
    remaining = list(new_lines)
    for line in old_lines:
        # CONTRACT_299 section 3d: R04's existing dependency lines stay
        assert line in remaining
        remaining.remove(line)
    # CONTRACT_299.md:181 and :346: one line (one entry) under R04's plan page's "## Dependencies"
    assert len(remaining) == 1, remaining
    # CONTRACT_299.md:181 (the R04 edge); PLAN-TEXT r3:132 and :162-163 (the edge R15 to control-web): that entry
    assert "frontend" in remaining[0] or "R15" in remaining[0]


@pytest.mark.parametrize("path", M1_CHANGED)
def test_m1_changed_files_are_bound(path):
    """CONTRACT_299 3d and section 4 (F5): each of M1's changed files is a changedFiles key."""
    changed = head.authority()["changedFiles"]
    # CONTRACT_299 section 4: changedFiles holds each changed earlier-slot file (section 3d's files)
    assert path in changed
    if path in M1_READ:
        raw = head.reviewed_bytes(path)
        # CONTRACT_299 section 4: with before bytes (the undo of this layer)
        assert _sha(head._undo_this_layer(path, raw)) == changed[path]["beforeSha256"]
        # CONTRACT_299 section 4: and after bytes
        assert _sha(raw) == changed[path]["afterSha256"]


# ================================================================ K3: UI-REPO-BOOTSTRAP-R15 (contract 3c)

K3_SHA = "c495b43a1e042bc1692006b4ff5607b94a6b14d13a850f769e92a26d52464d8f"
K1_SHA = "f57e7c0bada6a1a0b1b8e6fde7fc84a5f3e4b2f2d369b6771609bf23f6ae63c3"
K1_COMPARATOR_SHA = "ad10b6622b8bd3ab9aa79ef47b2855c489930ba457df66826323cc50ac9859c4"


def test_k3_digest_and_authority():
    """CONTRACT_299 3c (F8): K3's bytes are draft-r4, frozen at c495b43a..., the authority's productPackets value."""
    raw = _packet_bytes(K3)
    # CONTRACT_299 section 3c: sha256 c495b43a...
    assert _sha(raw) == K3_SHA
    # CONTRACT_299 section 3c: 34 lines, 11,488 B
    assert (raw.count(b"\n"), len(raw)) == (34, 11488)
    # CONTRACT_299 section 3c: the authority's productPackets value for K3 is that same value
    assert head.authority()["productPackets"][K3] == K3_SHA
    # CONTRACT_299 section 3c: K3 has no comparator (predecessors [])
    assert K3 not in head.authority()["productComparators"]


def test_k3_yaml_facts():
    """CONTRACT_299 3c, K3 YAML lines 1-3, 5 and 26: id, repository, branch, predecessors and its one command."""
    packet = _packet(K3)
    # K3 YAML line 1
    assert packet["id"] == "UI-REPO-BOOTSTRAP-R15"
    # K3 YAML line 2 / CONTRACT_299 section 3c
    assert packet["repository"] == "mas-harness-frontend"
    # K3 YAML line 3 / CONTRACT_299 section 3c
    assert packet["branch"] == "codex/ui-repo-bootstrap-r15-token-shell"
    # K3 YAML line 5 / CONTRACT_299 section 3c: predecessors []
    assert packet["predecessors"] == []
    # K3 YAML line 26 / CONTRACT_299 section 3c: one offline command
    assert packet["offlineAcceptanceCommands"] == [["node", "--test", "tests/tokens.test.mjs"]]


def test_k3_rule_299_record():
    """CONTRACT_299 3c (Q-C298-5 (a)): rule-299.json admits mas-harness-frontend from slot 299 and extends 288's."""
    # CONTRACT_299 section 3c: architecture/repository-registration/rule-299.json
    assert head.RULE_299_PATH == "architecture/repository-registration/rule-299.json"
    rule = _json(head.RULE_299_PATH)
    # CONTRACT_299 section 3c: allowedNames [{"fromSlot": 299, "add": ["mas-harness-frontend"]}]
    assert rule["allowedNames"] == [{"fromSlot": 299, "add": ["mas-harness-frontend"]}]
    extends = json.dumps(rule["extends"])
    # CONTRACT_299 section 3c: its extends names rule-288.json's bytes by sha256 (413c6e79)
    assert "rule-288.json" in extends and "413c6e79" in extends


def test_k3_allowed_names():
    """CONTRACT_299 3c and 3a: the head's one call into the 299 module admits mas-harness-frontend and K1's repository."""
    allowed = head._allowed_names()
    # operator-stated: None when a module refuses
    assert allowed is not None
    # CONTRACT_299 section 3c: mas-harness-frontend from slot 299
    assert "mas-harness-frontend" in allowed
    # CONTRACT_299 section 3a / K1 YAML line 2: K1's repository is in the list
    assert "mas-harness-industry-packs" in allowed


def _product_inputs():
    raws = {pid: _packet_bytes(pid) for pid in head.PRODUCT_PACKETS}
    comparators = {K1: _packet_bytes(K1_COMPARATOR)}
    return raws, comparators, head.authority(), list(head._allowed_names())


def test_k3_check_products_refusals():
    """CONTRACT_299 3c: check_products refuses an allowed list without mas-harness-frontend, K3 bytes changed, a K3 comparator."""
    raws, comparators, record, allowed = _product_inputs()
    # CONTRACT_299 section 3c: the live inputs pass
    assert head.check_products(raws, comparators, record, allowed) is None
    without = [name for name in allowed if name != "mas-harness-frontend"]
    # CONTRACT_299 section 3c / operator-stated: refusal message names MET-017
    assert "MET-017" in _raises_met(head.check_products, raws, comparators, record, without)
    changed = dict(raws)
    changed[K3] = _flip_byte(raws[K3])
    # CONTRACT_299 section 3c: K3's bytes with one byte changed
    assert "MET-017" in _raises_met(head.check_products, changed, comparators, record, allowed)
    extra = dict(comparators)
    extra[K3] = comparators[K1]
    # CONTRACT_299 section 3c: K3 has no comparator entry
    assert "MET-017" in _raises_met(head.check_products, raws, extra, record, allowed)
    record_extra = copy.deepcopy(record)
    record_extra["productComparators"][K3] = copy.deepcopy(record["productComparators"][K1])
    # CONTRACT_299 section 3c: a comparator entry for K3 in the record is refused
    assert "MET-017" in _raises_met(head.check_products, raws, comparators, record_extra, allowed)


# ================================================================ head layer (sections 3 and 4)

def test_head_constants():
    """CONTRACT_299 sections 1, 4 and 5: NEW_PACKET and PRODUCT_PACKETS in section 1's order."""
    # CONTRACT_299 section 1 / operator-stated
    assert head.NEW_PACKET == "MET-017"
    # CONTRACT_299 section 1: K1 then K3
    assert list(head.PRODUCT_PACKETS) == [K1, K3]


def test_head_validate_met_017_passes(catalog):
    """CONTRACT_299 section 4: validate_met_017 runs every check in order over the current catalog."""
    # operator-stated: validate_met_017(packets) returns None on the live inputs
    assert head.validate_met_017(dict(catalog)) is None


def test_v1_packet_files():
    """CONTRACT_299 section 4 (V1): live inputs pass; a byte changed and a file missing are refused."""
    # operator-stated: validate_packet_files() passes
    assert head.validate_packet_files() is None
    files = {path: head.reviewed_bytes(path) for path in head.PACKET_FILES}
    # operator-stated: the two product YAMLs are among PACKET_FILES
    assert {f"task-packets/{K1}.yaml", f"task-packets/{K3}.yaml"} <= set(files)
    # operator-stated: check_packet_files passes on the live bytes
    assert head.check_packet_files(dict(files)) is None
    first = sorted(files)[0]
    changed = dict(files)
    changed[first] = _flip_byte(files[first])
    # CONTRACT_299 section 4 / operator-stated: a packet file's byte changed is refused
    assert "MET-017" in _raises_met(head.check_packet_files, changed)
    missing = dict(files)
    del missing[first]
    # CONTRACT_299 section 4 / operator-stated: a missing file is refused
    assert "MET-017" in _raises_met(head.check_packet_files, missing)


def test_e1_model_weights_v2(catalog):
    """CONTRACT_299 section 4 (E1): passes on the catalog; a non-empty refusal list is refused."""
    # operator-stated: validate_model_weights_v2(packets) passes
    assert head.validate_model_weights_v2(dict(catalog)) is None
    # step4 r2 section 2: E1 is refusals [] with no replay half
    assert head.check_model_weights_v2([]) is None
    # operator-stated: a non-empty refusal list raises a MET-017 ValueError
    assert "MET-017" in _raises_met(head.check_model_weights_v2, [("MW_CLASS", "oracle refusal")])


def test_e2_base_files():
    """CONTRACT_299 section 4 (E2): base files byte-equal; a byte changed and a base file in changed are refused."""
    # operator-stated: validate_base_files() passes
    assert head.validate_base_files() is None
    files = {path: head.reviewed_bytes(path) for path in head.BASE_FILES}
    record = head.authority()
    changed, new = record["changedFiles"], record["newFiles"]
    # operator-stated: check_base_files passes on the live bytes
    assert head.check_base_files(dict(files), changed, new) is None
    first = sorted(files)[0]
    flipped = dict(files)
    flipped[first] = _flip_byte(files[first])
    # CONTRACT_299 section 4: a base file's byte changed
    assert "MET-017" in _raises_met(head.check_base_files, flipped, changed, new)
    named = copy.deepcopy(changed)
    named[first] = copy.deepcopy(next(iter(changed.values())))
    # CONTRACT_299 section 4: a base file named in changed
    assert "MET-017" in _raises_met(head.check_base_files, dict(files), named, new)


def _relabel(value, word):
    if isinstance(value, str):
        return word
    if isinstance(value, list) and value:
        return [_relabel(value[0], word)] + list(value[1:])
    if isinstance(value, dict) and value:
        out = dict(value)
        for key in ("class", "hunkClass"):
            if key in out:
                out[key] = word
                return out
        key = sorted(out)[0]
        out[key] = _relabel(out[key], word)
        return out
    return word


def _set_class(classes, word, avoid):
    out = copy.deepcopy(classes)
    if isinstance(out, dict):
        for key in sorted(out):
            if key not in avoid:
                out[key] = _relabel(out[key], word)
                return out
    if isinstance(out, list):
        for index, entry in enumerate(out):
            if isinstance(entry, dict) and entry.get("path") not in avoid:
                for key in ("class", "hunkClass", "classes"):
                    if key in entry:
                        entry[key] = _relabel(entry[key], word)
                        return out
    raise AssertionError("no file outside the errata lines to relabel")


def _hunk_record():
    return _json(head.HUNK_RECORD_PATH)


def test_e3_errata():
    """CONTRACT_299 section 4 (E3): passes; an other class on a file outside ERRATA_LINES is refused."""
    # operator-stated: validate_errata() passes
    assert head.validate_errata() is None
    classes = _hunk_record()["classes"]
    changed = head.authority()["changedFiles"]
    befores = {path: head._undo_this_layer(path, head.reviewed_bytes(path)) for path in head.ERRATA_LINES}
    # operator-stated: check_errata passes on the live inputs
    assert head.check_errata(copy.deepcopy(classes), changed, befores) is None
    other = _set_class(classes, "other", set(head.ERRATA_LINES))
    # CONTRACT_299 section 4: an other class on a file outside ERRATA_LINES is refused
    assert "MET-017" in _raises_met(head.check_errata, other, changed, befores)


def _registry_entries(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        lists = [value for value in data.values() if isinstance(value, list)]
        if len(lists) == 1:
            return lists[0]
        return [{key: value} for key, value in data.items()]
    raise AssertionError("registry shape")


def _registry_without_last(data):
    out = copy.deepcopy(data)
    if isinstance(out, list):
        out.pop()
        return out
    lists = [key for key, value in out.items() if isinstance(value, list)]
    if len(lists) == 1:
        out[lists[0]].pop()
        return out
    out.pop(list(out)[-1])
    return out


def test_v4_registry():
    """CONTRACT_299 sections 4 and 5 (V4): base plus the one MET-017/packet rider; 46 entries."""
    # operator-stated: validate_registry() passes
    assert head.validate_registry() is None
    raw = head.reviewed_bytes(head.REGISTRY_PATH)
    briefs = {head.PACKET_BRIEF: head.reviewed_bytes(head.PACKET_BRIEF)}
    # CONTRACT_299 section 5: architecture/review-record/briefs.json
    assert head.REGISTRY_PATH == "architecture/review-record/briefs.json"
    # operator-stated: check_registry passes on the live inputs
    assert head.check_registry(raw, dict(briefs)) is None
    data = json.loads(raw)
    entries = _registry_entries(data)
    # operator-stated: the registry holds 46 entries; CONTRACT_299 section 5: 45 -> 46
    assert len(entries) == 46
    # CONTRACT_299 section 5: the last entry is the MET-017/packet rider
    assert "MET-017/packet" in json.dumps(entries[-1])
    # CONTRACT_299 section 5: one rider only
    assert sum("MET-017/packet" in json.dumps(entry) for entry in entries) == 1
    base_only = json.dumps(_registry_without_last(data), indent=2).encode("utf-8") + b"\n"
    # CONTRACT_299 section 4: a registry that is not the base plus the one rider is refused
    assert "MET-017" in _raises_met(head.check_registry, base_only, dict(briefs))


def test_v5_k1_row():
    """CONTRACT_299 3a and section 4 (V5): K1's digest, its comparator pin and its offline commands."""
    raw = _packet_bytes(K1)
    record = head.authority()
    # CONTRACT_299 section 3a / operator-stated: K1 is R03's r5 bytes f57e7c0b
    assert _sha(raw) == K1_SHA
    # CONTRACT_299 section 3a: the authority's productPackets digest
    assert record["productPackets"][K1] == K1_SHA
    comparator = record["productComparators"][K1]
    # operator-stated: productComparators maps K1 to {packet, sha256}; comparator IND-BANK-003A
    assert comparator["packet"] == K1_COMPARATOR
    # operator-stated: IND-BANK-003A sha256 ad10b662...
    assert comparator["sha256"] == K1_COMPARATOR_SHA
    # operator-stated: also its baselinePackets digest
    assert record["baselinePackets"][K1_COMPARATOR] == K1_COMPARATOR_SHA
    # operator-stated: the comparator's live era bytes
    assert _sha(_packet_bytes(K1_COMPARATOR)) == K1_COMPARATOR_SHA
    packet = _packet(K1)
    # K1 YAML lines 1-2, 5 / CONTRACT_299 section 3a
    assert (packet["id"], packet["repository"], packet["predecessors"]) == (K1, "mas-harness-industry-packs", [K1_COMPARATOR])
    # CONTRACT_299 section 3a: 16 offline commands
    assert len(packet["offlineAcceptanceCommands"]) == 16
    # K1 YAML line 44 (expectedEvidence): the 16 commands are IND-BANK-003A's, unchanged and in order
    assert packet["offlineAcceptanceCommands"] == _packet(K1_COMPARATOR)["offlineAcceptanceCommands"]


def test_v5_check_products_refusals():
    """CONTRACT_299 section 4 (V5): passes; K1's bytes changed and a product set out of order are refused."""
    # operator-stated: validate_products() passes
    assert head.validate_products() is None
    raws, comparators, record, allowed = _product_inputs()
    changed = dict(raws)
    changed[K1] = _flip_byte(raws[K1])
    # CONTRACT_299 section 3a: any byte change is a new digest and is refused
    assert "MET-017" in _raises_met(head.check_products, changed, comparators, record, allowed)
    reordered = {pid: raws[pid] for pid in reversed(list(raws))}
    # CONTRACT_299 section 4 / operator-stated: a product set out of PRODUCT_PACKETS order is refused
    assert "MET-017" in _raises_met(head.check_products, reordered, comparators, record, allowed)
    wrong_comparator = {K1: _flip_byte(comparators[K1])}
    # CONTRACT_299 section 4: the comparator pinned at its baselinePackets digest
    assert "MET-017" in _raises_met(head.check_products, raws, wrong_comparator, record, allowed)


def _v6_inputs():
    raw = head.reviewed_bytes(head.HUNK_RECORD_PATH)
    record = json.loads(raw)
    changed = head.authority()["changedFiles"]
    afters = {path: head.reviewed_bytes(path) for path in changed}
    classify = head._era_rule(head.READER_PATH, head.READER_NAME).classify
    context = head._v24_context(head.authority(), record["hunkClassContext"])
    return raw, record, changed, afters, classify, context


def test_v6_hunk_record():
    """CONTRACT_299 section 4 (V6): steps [1, 3] at K = 2, countPairs [], closed members, vocabulary, rule digest."""
    # operator-stated: validate_hunk_record() passes
    assert head.validate_hunk_record() is None
    # CONTRACT_299 section 4: architecture/chain-checkpoint/hunk-classes/299.json
    assert head.HUNK_RECORD_PATH == "architecture/chain-checkpoint/hunk-classes/299.json"
    raw, record, changed, afters, classify, context = _v6_inputs()
    # operator-stated: at K = 2, steps [1, 3]
    assert record["hunkClassContext"]["steps"] == [1, 3]
    # operator-stated: countPairs []
    assert record["hunkClassContext"]["countPairs"] == []
    rule_sha = head.HUNK_RULE_SHA256
    # operator-stated: check_hunk_record passes on the live inputs
    assert head.check_hunk_record(raw, changed, afters, classify, context, rule_sha) is None
    # operator-stated: v2.5's rule digest is checked (another digest refused)
    assert "MET-017" in _raises_met(head.check_hunk_record, raw, changed, afters, classify, context, "0" * 64)
    extra = copy.deepcopy(record)
    extra["oracleExtraMember"] = 1
    extra_raw = json.dumps(extra, indent=2).encode("utf-8") + b"\n"
    # CONTRACT_299 section 4: the record's closed members
    assert "MET-017" in _raises_met(head.check_hunk_record, extra_raw, changed, afters, classify, context, rule_sha)
    word = copy.deepcopy(record)
    word["classes"] = _set_class(record["classes"], "oracle-not-a-class", set())
    word_raw = json.dumps(word, indent=2).encode("utf-8") + b"\n"
    # CONTRACT_299 section 4: the record's vocabulary
    assert "MET-017" in _raises_met(head.check_hunk_record, word_raw, changed, afters, classify, context, rule_sha)
    steps = copy.deepcopy(record)
    steps["hunkClassContext"]["steps"] = [1, 2]
    steps_raw = json.dumps(steps, indent=2).encode("utf-8") + b"\n"
    # operator-stated: steps [1, 3] at K = 2
    assert "MET-017" in _raises_met(head.check_hunk_record, steps_raw, changed, afters, classify, context, rule_sha)
    pairs = copy.deepcopy(record)
    pairs["hunkClassContext"]["countPairs"] = [[1, 1]]
    pairs_raw = json.dumps(pairs, indent=2).encode("utf-8") + b"\n"
    # operator-stated: countPairs []
    assert "MET-017" in _raises_met(head.check_hunk_record, pairs_raw, changed, afters, classify, context, rule_sha)


def test_canonical_hunks_pass():
    """CONTRACT_299 section 4: validate_canonical_hunks passes on the live inputs."""
    # operator-stated: validate_canonical_hunks() returns None
    assert head.validate_canonical_hunks() is None


# ================================================================ YAML, catalog, table (sections 1, 5, 6)

def test_met_017_yaml():
    """CONTRACT_299 section 5: MET-017.yaml's id, predecessor and contracts line (base main and tree)."""
    packet = _packet("MET-017")
    # operator-stated: task-packets/MET-017.yaml holds 16 keys
    assert len(packet) == 16
    # MET-017 YAML line 1
    assert packet["id"] == "MET-017"
    # CONTRACT_299 section 5: predecessors ["MET-016"]
    assert packet["predecessors"] == ["MET-016"]
    line = packet["contracts"][0]
    # CONTRACT_299 section 5 / MET-017 YAML line 11: the base main a56c2616
    assert "a56c26167f4e9d433870971f57c836c24eefbb42" in line
    # MET-017 YAML line 11: and its tree
    assert "52162a623afaed8997d70653b139dc806b2bb3c6" in line
    # CONTRACT_299 section 5: holding 323 immutable packets including MET-016
    assert "323 immutable packets including MET-016" in line


def test_historical_catalog(catalog):
    """CONTRACT_299 sections 1 and 4: the current catalog peels to the authority's baselinePackets ids."""
    baseline = head.authority()["baselinePackets"]
    # CONTRACT_299 section 1: the 323 YAMLs at a56c2616
    assert len(baseline) == 323
    # CONTRACT_299 section 1: the head and the two K packets are not in the era catalog
    assert not {"MET-017", K1, K3} & set(baseline)
    peeled = head.historical_catalog(dict(catalog))
    # operator-stated: historical_catalog returns the era catalog, the authority's baselinePackets ids
    assert sorted(peeled) == sorted(baseline)
    less = dict(catalog)
    del less[sorted(baseline)[0]]
    # operator-stated: any other mapping is refused with this message
    with pytest.raises(ValueError, match="unexpected packet addition or loss"):
        head.historical_catalog(less)


def _table_pairs():
    pairs = []
    json.loads(head.reviewed_bytes("ci/parallel_suite_weights.json"), object_pairs_hook=lambda p: pairs.append(p) or dict(p))
    return pairs[-1]


def test_weights_table():
    """CONTRACT_299 section 6 (GATE_CI): raw keys equal effective keys, every key a file, 227 entries, the two rows."""
    raw_pairs = _table_pairs()
    raw_keys = [key for key, _ in raw_pairs]
    effective = json.loads(head.reviewed_bytes("ci/parallel_suite_weights.json"))
    # CONTRACT_299 section 6: the table's raw keys equal its effective keys (no duplicate key)
    assert raw_keys == list(effective)
    # operator-stated: 227 entries; CONTRACT_299 section 6: 225 -> 227
    assert len(effective) == 227
    # CONTRACT_299 section 6: tests/test_met_017.py holds a row
    assert "tests/test_met_017.py" in effective
    # CONTRACT_299 section 6: 299's D5a file holds a row
    assert "tests/test_met_017_oracle.py" in effective
    # CONTRACT_299 sections 3b and 6: the member tests take no row (weights v2's test, as 297's)
    assert "tests/test_model_weights_v2.py" not in effective
    # CONTRACT_299 section 6: 297's test_model_weights.py has none
    assert "tests/test_model_weights.py" not in effective
    for key in raw_keys:
        # CONTRACT_299 section 6 / brief: every key names a regular file, read through the era reader
        assert isinstance(head.reviewed_bytes(key), bytes), key
