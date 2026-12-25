"""MET-034 (HE6): the host-interface amendment HE6: its record, its text and its checker.

The live files pass scripts/validate_host_interface_he6.py. Then failing cases for each of its codes: every case
changes a copy of the live bytes behind an injected reader, and where a changed record or text would only trip the
digest, the digest is set again, so that the rule itself has to refuse. No file is written."""
import copy
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HE = _load("scripts/validate_host_interface_he6.py", "validate_host_interface_he6_under_test")
MODEL = HE.model
READ = HE.disk_reader(ROOT)
BASE = READ(MODEL.BASE_PATH)
TEXT = READ(MODEL.EFFECTIVE_PATH)
RECORD = json.loads(READ(MODEL.RECORD_PATH))
STATUS = json.loads(READ(HE.STATUS_PATH))


def _refusals(files=None):
    over = dict(files or {})
    return HE.check(lambda path: over[path] if path in over else READ(path))


def _codes(files=None):
    return [code for code, _ in _refusals(files)]


def _record_files(change, rebuild=True, text=None):
    """The record changed by change(record); the text built from it again and its digest set, unless told otherwise."""
    record = copy.deepcopy(RECORD)
    change(record)
    files = {}
    if rebuild:
        files[MODEL.EFFECTIVE_PATH] = MODEL.build(record, BASE) if text is None else text
        record["effective"]["sha256"] = MODEL.digest(files[MODEL.EFFECTIVE_PATH])
    files[MODEL.RECORD_PATH] = HE.dump(record, HE.RECORD_INDENT)
    return files


def _item(record, name):
    return next(item for item in record["items"] if item["id"] == name)


def _text_files(text):
    return _record_files(lambda record: None, text=text)


def _put(name, key, value):
    return lambda record: _item(record, name).__setitem__(key, value)


# ---- the live files


def test_live_files_pass():
    assert HE.check(READ) == []
    assert HE.main([str(ROOT)]) == 0


def test_the_text_is_built_from_he5_and_the_record_and_taken_back():
    assert MODEL.effective_spec(RECORD, BASE) == TEXT
    assert MODEL.undo(RECORD, TEXT) == BASE


def test_the_counts_the_readme_names():
    kinds = [item["kind"] for item in RECORD["items"]]
    assert [kinds.count(kind) for kind in ("AGREED", "ALIGNED", "ANSWERED", "EDITORIAL")] == [14, 10, 2, 3]
    assert len(RECORD["endpointRules"]) == 35 and len(RECORD["residuals"]) == 7 and len(RECORD["obligations"]) == 9
    assert sum(len(item["source"]["evidence"]) for item in RECORD["items"] if item["kind"] == "ALIGNED") == 28


def test_the_basis_says_what_only_explains_or_follows():
    basis = {item["id"]: item["basis"] for item in RECORD["items"]}
    assert all("follows from" in basis[name] for name in ("H4c", "H4d", "R1"))
    assert all("explain" in basis[name] for name in ("D1", "H1c", "H2d"))


# ---- HE_FILES


@pytest.mark.parametrize("path", [MODEL.BASE_PATH, MODEL.BASE_RECORD_PATH] + [row[0] for row in MODEL.ADOPTED])
def test_another_base_or_adopted_file_is_refused(path):
    assert _codes({path: READ(path) + b"\n"}) == ["HE_FILES"]


@pytest.mark.parametrize("path", HE.PUBLISHED)
def test_a_missing_file_is_refused(path):
    def read(name):
        if name == path:
            raise FileNotFoundError(name)
        return READ(name)
    assert [code for code, _ in HE.check(read)] == ["HE_FILES"]


def test_another_json_form_or_a_doubled_member_is_refused():
    raw = READ(MODEL.RECORD_PATH)
    assert _codes({MODEL.RECORD_PATH: raw[:-1]}) == ["HE_FILES"]
    assert _codes({MODEL.RECORD_PATH: raw.replace(b"{\n", b'{\n "date": "2026-12-25",\n', 1)}) == ["HE_FILES"]


# ---- HE_RECORD


@pytest.mark.parametrize("change", [
    lambda r: r["items"].pop(),
    lambda r: r["items"].reverse(),
    lambda r: r["items"].append(copy.deepcopy(r["items"][0])),
    lambda r: r.__setitem__("extra", None),
    lambda r: r["items"][0].__setitem__("extra", None),
    lambda r: r["steps"].remove("S5a"),
    lambda r: r["steps"].append("M7"),
    lambda r: r["supersedes"].pop(),
    lambda r: r["residuals"].pop(),
    lambda r: r["obligations"].pop(),
    lambda r: r["residuals"][0].__setitem__("followUp", []),
    lambda r: r["residuals"][0].__setitem__("followUp", ["O-NOT-THERE"]),
    lambda r: r["supersedes"][0].__setitem__("quote", "S3: pin"),
    lambda r: r["base"].__setitem__("sha256", "0" * 64),
    lambda r: r["ownerDecision"][0].__setitem__("date", "2026-12-18"),
    lambda r: r["ownerDecision"][0]["rules"].pop("H5"),
    lambda r: r["ownerDecision"][0]["rules"].__setitem__("H2", "x"),
    lambda r: r["ownerDecision"][1].__setitem__("sha256", "0" * 64),
    lambda r: r["ownerDecision"][1].__setitem__("point", 1),
    lambda r: r["ownerDecision"].pop(),
    lambda r: r["ownerDecision"].reverse(),
    lambda r: r["laneRulings"][0].__setitem__("sha256", "0" * 64),
    lambda r: r["ownerAnswers"][1].__setitem__("sha256", "0" * 64),
    lambda r: r["adoptedFiles"].reverse(),
    lambda r: r["endpointRules"].pop(),
    lambda r: r["endpointRules"][0].__setitem__("admits", "ANYTHING"),
    lambda r: r["endpointRules"][1].__setitem__("onlyWithResources", True),
    lambda r: r.__setitem__("notAmended", []),
])
def test_an_open_record_is_refused(change):
    record = copy.deepcopy(RECORD)
    change(record)
    assert _codes({MODEL.RECORD_PATH: HE.dump(record, HE.RECORD_INDENT)}) == ["HE_RECORD"]


@pytest.mark.parametrize("name,key,value", [
    ("H1a", "kind", "ALIGNED"), ("A1", "kind", "AGREED"), ("H5", "section", "5.2, S6"), ("H5", "current", "not in HE5"),
    ("H5", "current", "planeon"), ("H5", "proposed", ""), ("E1", "source", {"evidence": []}), ("E1", "basis", "H1"),
    ("H1a", "basis", "H1"), ("H1a", "source", None),
    ("H1a", "source", {"ownerDecision": [MODEL.DECISIONS[0][0]], "rules": ["H2"]}),
    ("H2d", "source", {"ownerDecision": [MODEL.DECISIONS[0][0]], "rules": ["H2"]}),
    ("H2d", "basis", "H2, agreed 2026-12-17"), ("C2", "basis", "H1, H2 and H4, agreed 2026-12-17"),
    ("D1", "source", {"ownerDecision": [MODEL.DECISIONS[0][0]], "rules": ["H1"]}), ("W1", "source", {"answers": []}),
    ("W1", "basis", "the owner's answer"), ("A1", "source", {"evidence": []}),
    ("A1", "source", {"evidence": [{"path": "README.md", "words": "x"}]}), ("H5", "baseLines", "1"),
])
def test_an_item_with_another_kind_place_or_source_is_refused(name, key, value):
    assert _codes(_record_files(_put(name, key, value), rebuild=False)) == ["HE_RECORD"]


@pytest.mark.parametrize("value", [True, 1.0, "1", 2, None])
@pytest.mark.parametrize("place", [
    lambda r: (_item(r, "H5"), "occurrences"),
    lambda r: (r["laneRulings"][0], "point"),
    lambda r: (r["ownerDecision"][0], "point"),
    lambda r: (_item(r, "W1")["source"]["answers"][0], "point"),
], ids=["occurrences", "ruling", "decision", "answer"])
def test_a_number_is_checked_by_its_type_first(place, value):
    def change(record):
        row, key = place(record)
        assert type(row[key]) is int and row[key] == 1
        row[key] = value
    assert _codes(_record_files(change, rebuild=False)) == ["HE_RECORD"]


@pytest.mark.parametrize("value", [1, 0, 1.0, None, "false"])
def test_a_flag_is_a_flag(value):
    assert _codes(_record_files(lambda r: r["endpointRules"][5].__setitem__("onlyWithResources", value),
                                rebuild=False)) == ["HE_RECORD"]


@pytest.mark.parametrize("hook", MODEL.UDP_HOOKS)
@pytest.mark.parametrize("role", MODEL.ROLES)
def test_no_rule_may_admit_udp(role, hook):
    def change(record):
        rule = next(r for r in record["endpointRules"] if (r["role"], r["hook"]) == (role, hook))
        rule["admits"] = "CAMPAIGN_PROXY"
    ((code, message),) = _refusals(_record_files(change, rebuild=False))
    assert code == "HE_RECORD" and "UDP" in message


def test_overlapping_items_are_refused():
    def change(record):
        item = _item(record, "A4c")
        item["current"] = _item(record, "A4b")["current"][-30:] + " " + item["current"][:20]
    record = copy.deepcopy(RECORD)
    change(record)
    start = BASE.decode("utf-8").count(_item(record, "A4c")["current"])
    assert start == 1 and _codes({MODEL.RECORD_PATH: HE.dump(record, HE.RECORD_INDENT)}) == ["HE_RECORD"]


@pytest.mark.parametrize("separator", MODEL.LINE_SEPARATORS)
def test_no_other_line_separator(separator):
    assert _codes(_record_files(lambda r: r["residuals"][0].__setitem__("text", "a" + separator + "b"),
                                rebuild=False)) == ["HE_RECORD"]


# ---- HE_TEXT, HE_UNDO, HE_PLACES


def test_a_text_that_differs_is_refused():
    changed = TEXT.replace(b"boot serves one", b"boot serves two", 1)
    assert changed != TEXT
    assert "HE_TEXT" in _codes({MODEL.EFFECTIVE_PATH: changed})
    assert {"HE_TEXT", "HE_UNDO", "HE_PLACES"} <= set(_codes(_text_files(changed)))


@pytest.mark.parametrize("old", ["## 3. ", "Obligations: O-R10-HE005", "| BROKER | "])
def test_a_change_outside_the_items_is_refused(old):
    text = TEXT.decode("utf-8")
    assert old in BASE.decode("utf-8")
    codes = _codes(_text_files(text.replace(old, "x" + old, 1).encode("utf-8")))
    assert {"HE_TEXT", "HE_UNDO", "HE_PLACES"} <= set(codes)


def test_a_change_of_section_15_alone_is_refused():
    text = TEXT.decode("utf-8")
    at = text.index("## 15. ")
    changed = text[:at] + text[at:].replace("Nothing on the host", "Something on the host", 1)
    assert changed != text and {"HE_TEXT", "HE_PLACES"} <= set(_codes(_text_files(changed.encode("utf-8"))))


@pytest.mark.parametrize("name,section,step,row", [
    ("H5", "5.2", "S2", ""), ("H4b", "5.5", "M1", ""), ("D1", "4.2", None, ""), ("H2c", "2.6", None, "| "),
])
def test_an_item_in_another_place_is_refused(name, section, step, row):
    """The item takes a free line of HE5: once in the text and in no other item, so only its place is wrong."""
    base = BASE.decode("utf-8")
    lines = base.split("\n")
    others = [item["current"] for item in RECORD["items"]]
    line = next(line for n, line in enumerate(lines)
                if len(line) > 20 and line.startswith(row) and not line.startswith("#")
                and MODEL._place_of(lines, n) == (section, step) and base.count(line) == 1
                and not any(line in other or other.rstrip("\n") in line for other in others))

    def change(record):
        item = _item(record, name)
        item.update({"current": line, "proposed": line.replace(" ", "  ", 1),
                     "baseLines": MODEL.base_lines(base, line)})
    codes = _codes(_record_files(change))
    assert "HE_PLACES" in codes and not {"HE_RECORD", "HE_TEXT", "HE_UNDO"} & set(codes)


# ---- HE_STEPS, HE_TABLE, HE_WORDS


@pytest.mark.parametrize("name,old,new", [
    ("H2d", "M6. Before", "M7. Before"), ("H1a", "S5a. After", "After"), ("H5", "\nM2a. The", "\nM2a. x\nM2a. The"),
    ("H4b", "\nM3a. A", "\nM2b. x\nM3a. A"),
    ("H4b", "\nM3a. A", "\n  M9. x\nM3a. A"), ("H1b", "S6. Datastore", "S6b. x\nS6. Datastore"),
])
def test_other_steps_are_refused(name, old, new):
    def change(record):
        item = _item(record, name)
        assert item["proposed"].count(old) == 1
        item["proposed"] = item["proposed"].replace(old, new)
    assert _codes(_record_files(change)) == ["HE_STEPS"]


@pytest.mark.parametrize("old,new", [
    ("| BROKER | nothing | nothing |", "| BROKER | TCP stream sockets | nothing |"),
    ("| OBSERVER | TCP stream sockets | nothing |",
     "| OBSERVER | TCP stream sockets | the internal apiserver address and port |"),
    (", only in a run with resources | nothing |", " | nothing |"),
    ("| WORKER | nothing | nothing | nothing | nothing |\n", ""),
    ("| EFFECT_GATE | TCP", "| GATE | TCP"),
    ("UDP4_SENDMSG, UDP6_SENDMSG |", "UDP4_SENDMSG |"),
])
def test_a_table_that_says_something_else_is_refused(old, new):
    def change(record):
        item = _item(record, "R1")
        assert item["proposed"].count(old) == 1
        item["proposed"] = item["proposed"].replace(old, new)
    assert _codes(_record_files(change)) == ["HE_TABLE"]


@pytest.mark.parametrize("index", [n for n, rule in enumerate(RECORD["endpointRules"])
                                   if rule["hook"] not in MODEL.UDP_HOOKS])
def test_a_rule_that_differs_from_its_cell_is_refused(index):
    def change(record):
        rule = record["endpointRules"][index]
        rule["admits"] = "CAMPAIGN_PROXY" if rule["admits"] != "CAMPAIGN_PROXY" else "NOTHING"
        rule["onlyWithResources"] = False
    assert _codes(_record_files(change)) == ["HE_TABLE"]


def test_words_that_do_not_stand_in_their_file_are_refused():
    def change(record):
        _item(record, "A2")["source"]["evidence"][0]["words"] = "S4 sets both booleans one after the other"
    assert _codes(_record_files(change)) == ["HE_WORDS"]


# ---- HE_MARKS, HE_STATUS


@pytest.mark.parametrize("mark", HE.MARKS)
@pytest.mark.parametrize("path", HE.PUBLISHED)
def test_a_mark_of_an_open_point_is_refused(path, mark):
    raw = READ(path)
    if path == MODEL.RECORD_PATH:
        record = copy.deepcopy(RECORD)
        record["notAmended"].append(mark)
        raw = HE.dump(record, HE.RECORD_INDENT)
    elif path == HE.STATUS_PATH:
        raw = HE.dump(dict(STATUS, notes=STATUS["notes"] + [mark]), 2)
    else:
        raw += mark.encode("utf-8")
    codes = _codes({path: raw})
    assert "HE_MARKS" in codes
    if path != MODEL.EFFECTIVE_PATH:
        assert codes == ["HE_MARKS"]


@pytest.mark.parametrize("key,value", [
    ("enforcement", "PASS"), ("liveResult", "PASS"), ("obligationsE01toE12", "PROVEN"), ("status", "ENFORCED"),
    ("packet", "MET-033"), ("date", "2026-12-26"), ("obligations", {}),
    ("obligations", {**STATUS["obligations"], "O-T04-HE6": "CLOSED"}),
])
def test_a_status_that_claims_more_is_refused(key, value):
    assert _codes({HE.STATUS_PATH: HE.dump(dict(STATUS, **{key: value}), 2)}) == ["HE_STATUS"]


def test_the_reader_refuses_paths_outside_the_repository():
    for path in ("/etc/hosts", "../x", "a//b", "./README.md", "", None):
        with pytest.raises(ValueError):
            READ(path)
