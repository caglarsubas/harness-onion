import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
_spec = importlib.util.spec_from_file_location("_he6_met_034_head", ROOT / "scripts/validate_met_034.py")
head = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(head)

def reader(changes=None):
    """The repository of this step, byte by byte; changes maps a path to the bytes that stand there instead."""
    changes = dict(changes or {})
    return lambda path: changes[path] if path in changes else head._verified(path)


import functools
import hashlib
import re

he6 = head._era_part(head.HE6_MODULES)

# ---------------------------------------------------------------------------------------------------------------------
# Part A: the host-interface amendment HE6. The names below come from the record, SECTION-3A and the operator's facts.

HE5 = "architecture/host-interface-amendment-he5/HOST_INTERFACE_SPEC.md"
HE5_RECORD = "architecture/host-interface-amendment-he5/amendment.json"
HE6 = "architecture/host-interface-amendment-he6/"
SPEC = HE6 + "HOST_INTERFACE_SPEC.md"
RECORD = HE6 + "amendment.json"
README = HE6 + "README.md"
STATUS = HE6 + "status.json"
ADOPTED = [
    "architecture/native-profile-v2/README.md",
    "architecture/seccomp-allowlists-v5/allowlists.json",
    "architecture/selinux-matrix-v4/README.md",
    "docs/alpha-2/NATIVE_QUALIFICATION_READINESS.md",
    "scripts/native_qualification_v4.py",
]
READ = [HE5, HE5_RECORD, SPEC, RECORD, README, STATUS] + ADOPTED

KINDS = {
    "AGREED": ["H1a", "H1b", "H1c", "H2a", "H2b", "H2c", "H2d", "H4a", "H4b", "H4c", "H4d", "H5", "C2", "D1"],
    "ALIGNED": ["A1", "A2", "A3", "A4a", "A4b", "A4c", "A5", "R1", "D2", "D2a"],
    "ANSWERED": ["W1", "Q3a"],
    "EDITORIAL": ["E1", "E2", "C1"],
}
IDS = [name for names in KINDS.values() for name in names]
STEPS = ["S1", "S2", "S3", "S4", "S5", "S5a", "S6", "M1", "M2", "M2a", "M3", "M3a", "M4", "M5", "M6"]
ROLES = ["SERVER", "OBSERVER", "BROKER", "WORKER", "EFFECT_GATE"]
UDP_HOOKS = ["UDP4_SENDMSG", "UDP6_SENDMSG"]
HOOKS = ["INET_SOCK_CREATE", "INET4_BIND", "INET6_BIND", "INET4_CONNECT", "INET6_CONNECT"] + UDP_HOOKS
MARKS = ["OWNER-Q", "(date of adoption)", "TODO", "TBD", "PLACEHOLDER", "@" * 2]
HEADING_15 = "\n## 15. "

DECISION_FIVE = "OWNER-ANSWERS-2026-12-17-FIVE"
DECISION_FIRST_CONTENT = "OWNER-ANSWER-2026-12-25-316-FIRST-CONTENT"
RULING_B = "RULINGS-316-B"
RULING_D = "RULINGS-316-D"


@functools.lru_cache(maxsize=None)
def good(path):
    """The step's own bytes of one file, read once."""
    return reader()(path)


def text_of(path):
    return good(path).decode("utf-8")


def dump(value, indent):
    """The one form of the JSON files of HE6."""
    return (json.dumps(value, indent=indent, ensure_ascii=False) + "\n").encode("utf-8")


def record():
    return json.loads(good(RECORD))


def item(value, name):
    return next(row for row in value["items"] if row["id"] == name)


def place(value, keys):
    """Walk down: a word picks a member of a dict, or the row of a list with that id."""
    for key in keys:
        if isinstance(value, list) and isinstance(key, str):
            value = next(row for row in value if row["id"] == key)
        else:
            value = value[key]
    return value


def letter_more(words):
    middle = len(words) // 2
    return words[:middle] + "x" + words[middle:]


def codes(path, new):
    """The checker's codes when one file holds other bytes."""
    differs = new != good(path)
    assert differs  # operator-stated: a change is a change
    files = {name: good(name) for name in READ}
    files[path] = new
    return [code for code, message in he6.check(reader(files))]


def record_codes(value):
    return codes(RECORD, dump(value, 1))


def spec_codes(text):
    return codes(SPEC, text.encode("utf-8"))


def before_section_15(text):
    count = text.count(HEADING_15)
    assert count == 1  # SECTION-3A: rule 4, one section 15
    return text[:text.index(HEADING_15) + 1]


def replaced(text, pairs):
    """The text with every pair's first words replaced by its second; each stands once and none overlaps another."""
    spans = []
    for old, new in pairs:
        count = text.count(old)
        assert count == 1  # SECTION-3A: rule 2, exactly once
        start = text.index(old)
        spans.append((start, start + len(old), new))
    spans.sort()
    # SECTION-3A: rule 2, no two items overlap
    assert all(first[1] <= second[0] for first, second in zip(spans, spans[1:]))
    out, at = [], 0
    for start, end, new in spans:
        out.append(text[at:start])
        out.append(new)
        at = end
    out.append(text[at:])
    return "".join(out)


# Case 1

def test_c01_as_published():
    assert he6.check(reader()) == []  # operator-stated


# Case 2

def test_c02_the_adopted_files_are_the_named_ones():
    # operator-stated: HE5's text and the five other adopted files
    assert sorted(row["path"] for row in record()["adoptedFiles"]) == sorted([HE5] + ADOPTED)
    # SECTION-3A: rule 1
    assert hashlib.sha256(good(HE5)).hexdigest().startswith("f6e81cec")


@pytest.mark.parametrize("path", [HE5, HE5_RECORD] + ADOPTED)
def test_c02_one_byte_more(path):
    found = "HE_FILES" in codes(path, good(path) + b" ")
    assert found  # SECTION-3A: rules 1 and 7


# Case 3

def test_c03_the_items_make_the_text():
    items = record()["items"]
    # operator-stated: the 29 items
    assert sorted(row["id"] for row in items) == sorted(IDS)
    for row in items:
        # SECTION-3A: rule 2, exactly once
        assert type(row["occurrences"]) is int and row["occurrences"] == 1
    built = replaced(text_of(HE5), [(row["current"], row["proposed"]) for row in items])
    same = built + "\n" == before_section_15(text_of(SPEC))
    assert same  # SECTION-3A: rule 2, the result equals the published bytes


def test_c03_an_item_less():
    missed = []
    for name in IDS:
        value = record()
        value["items"] = [row for row in value["items"] if row["id"] != name]
        # operator-stated: a change is a change
        assert len(value["items"]) == 28
        if "HE_RECORD" not in record_codes(value):
            missed.append(name)
    assert missed == []  # SECTION-3A: the 29 items


def test_c03_a_letter_more_in_an_old_text():
    missed = []
    for name in IDS:
        value = record()
        row = item(value, name)
        row["current"] = letter_more(row["current"])
        count = text_of(HE5).count(row["current"])
        assert count == 0  # SECTION-3A: rule 2, this old text occurs nowhere
        if "HE_RECORD" not in record_codes(value):
            missed.append(name)
    assert missed == []  # SECTION-3A: rule 2


def test_c03_occurrences_two():
    missed = []
    for name in IDS:
        value = record()
        item(value, name)["occurrences"] = 2
        if "HE_RECORD" not in record_codes(value):
            missed.append(name)
    assert missed == []  # SECTION-3A: rule 2


def test_c03_a_letter_more_in_a_new_text():
    missed = []
    for name in IDS:
        value = record()
        row = item(value, name)
        row["proposed"] = letter_more(row["proposed"])
        if "HE_TEXT" not in record_codes(value):
            missed.append(name)
    assert missed == []  # SECTION-3A: rule 2


# Case 4

def test_c04_taking_the_items_back():
    pairs = [(row["proposed"], row["current"]) for row in record()["items"]]
    same = replaced(before_section_15(text_of(SPEC)), pairs) == text_of(HE5) + "\n"
    assert same  # SECTION-3A: rule 3


@pytest.mark.parametrize("old, new", [("# W01 host ", "# W01 hostx "), (" HE5 and HE6\n", " HE5 and HE6x\n")])
def test_c04_a_letter_more_in_the_title(old, new):
    title, rest = text_of(SPEC).split("\n", 1)
    title += "\n"
    # HE6: its first line
    assert title.count(old) == 1
    found = "HE_UNDO" in spec_codes(title.replace(old, new) + rest)
    assert found  # SECTION-3A: rule 3


# Case 5

@pytest.mark.parametrize("heading", ["\n## 3. ", "\n### 5.4 ", "\n## 7. ", "\n## 15. "])
def test_c05_a_sentence_between_two_sections(heading):
    text = text_of(SPEC)
    count = text.count(heading)
    assert count == 1  # HE6: the heading stands once
    broken = text.replace(heading, "\nThis sentence belongs to no item.\n" + heading)
    found = "HE_PLACES" in spec_codes(broken)
    assert found  # SECTION-3A: rule 4


@pytest.mark.parametrize("old, new", [
    ("defines the words they", "definez the words they"),
    ("| H4b | 5.5, M3a |", "| H4b | 5.5, M3b |"),
    ("- R-HE6-LISTEN: The seven hooks", "- R-HE6-LISTEN: The seven hookz"),
    ("\nObligations: O-RECORD-PARTS ", "\nObligations: O-RECORD-PARTZ "),
])
def test_c05_a_letter_changed_in_section_15(old, new):
    text = text_of(SPEC)
    start = text.index(HEADING_15)
    once = text.count(old) == 1 and text.index(old) > start
    assert once  # HE6: the words stand once, and in section 15
    found = "HE_PLACES" in spec_codes(text.replace(old, new))
    assert found  # SECTION-3A: rule 4


def test_c05_an_item_names_another_section():
    missed = []
    for name in IDS:
        value = record()
        row = item(value, name)
        # RECORD: notAmended, no item names section 5.4
        assert not row["section"].startswith("5.4")
        row["section"] = "5.4"
        if "HE_RECORD" not in record_codes(value):
            missed.append(name)
    assert missed == []  # SECTION-3A: rule 4


# Case 6

def test_c06_the_steps():
    assert record()["steps"] == STEPS  # SECTION-3A: rule 5
    lines = re.findall(r"(?m)^([SM][0-9]+[a-z]?)\. ", text_of(SPEC))
    assert lines == STEPS  # SECTION-3A: rule 5


def test_c06_the_line_of_s5a_renamed():
    text = text_of(SPEC)
    old = "\nS5a. After the seal, "
    count = text.count(old)
    assert count == 1  # HE6: section 5.2
    found = "HE_STEPS" in spec_codes(text.replace(old, "\nS5b. After the seal, "))
    assert found  # SECTION-3A: rule 5


def test_c06_two_steps_exchanged_in_the_record():
    missed = []
    for at in range(len(STEPS) - 1):
        value = record()
        steps = value["steps"]
        steps[at], steps[at + 1] = steps[at + 1], steps[at]
        if "HE_RECORD" not in record_codes(value):
            missed.append(at)
    assert missed == []  # SECTION-3A: rule 5


# Case 7

def section_5_1(text):
    start = text.index("\n### 5.1 ")
    return start, text.index("\n### 5.2 ", start)


def role_rows(text, role):
    start, end = section_5_1(text)
    return [line for line in text[start:end].split("\n") if line.startswith("| " + role + " |")]


def test_c07_the_rules():
    rules = record()["endpointRules"]
    assert len(rules) == 35  # SECTION-3A: rule 6
    pairs = sorted((row["role"], row["hook"]) for row in rules)
    # SECTION-3A: rule 6, one for each role and hook
    assert pairs == sorted((role, hook) for role in ROLES for hook in HOOKS)
    udp = [row["admits"] for row in rules if row["hook"] in UDP_HOOKS]
    assert udp == ["NOTHING"] * 10  # SECTION-3A: rule 6, none allows UDP


@pytest.mark.parametrize("role", ROLES)
def test_c07_the_table(role):
    rows = role_rows(text_of(SPEC), role)
    assert len(rows) == 1  # SECTION-3A: rule 6, 5 roles
    cells = rows[0].split("|")
    # SECTION-3A: rule 6, 4 columns; the line begins and ends with a bar
    assert len(cells) == 7 and cells[0] == "" and cells[6] == "" and all(cell.strip() for cell in cells[1:6])


@pytest.mark.parametrize("role", ROLES)
def test_c07_a_cell_changed(role):
    text = text_of(SPEC)
    start, end = section_5_1(text)
    part, line = text[start:end], role_rows(text, role)[0]
    count = part.count(line)
    assert count == 1  # HE6: section 5.1 holds this row once
    missed = []
    for at in range(2, 6):
        cells = line.split("|")
        cells[at] = " TCP stream sockets " if cells[at] == " nothing " else " nothing "
        if "HE_TABLE" not in spec_codes(text[:start] + part.replace(line, "|".join(cells)) + text[end:]):
            missed.append(at)
    assert missed == []  # SECTION-3A: rule 6


@pytest.mark.parametrize("role", ROLES)
def test_c07_a_rule_less(role):
    value = record()
    at = next(i for i, row in enumerate(value["endpointRules"]) if row["role"] == role)
    del value["endpointRules"][at]
    # operator-stated: a change is a change
    assert len(value["endpointRules"]) == 34
    found = "HE_RECORD" in record_codes(value)
    assert found  # SECTION-3A: rule 6


@pytest.mark.parametrize("hook", UDP_HOOKS)
@pytest.mark.parametrize("role", ROLES)
def test_c07_a_rule_that_admits_udp(role, hook):
    value = record()
    row = next(row for row in value["endpointRules"] if row["role"] == role and row["hook"] == hook)
    row["admits"] = "INTERNAL_APISERVER"
    found = "HE_RECORD" in record_codes(value)
    assert found  # SECTION-3A: rule 6


# Case 8

@pytest.mark.parametrize("path", ["architecture/seccomp-allowlists-v5/allowlists.json",
                                  "architecture/selinux-matrix-v4/README.md"])
def test_c08_the_superseded_quotes(path):
    value = record()
    # operator-stated: two rows
    assert len(value["supersedes"]) == 2
    rows = [row for row in value["supersedes"] if row["path"] == path]
    assert len(rows) == 1  # SECTION-3A: rule 7
    lines = [line for line in text_of(path).split("\n") if rows[0]["quote"] in line]
    assert len(lines) == 1  # SECTION-3A: rule 7
    rows[0]["quote"] = letter_more(rows[0]["quote"])
    found = "HE_RECORD" in record_codes(value)
    assert found  # SECTION-3A: rule 7


# Case 9

def marked_spec(mark):
    text = text_of(SPEC)
    at = text.index("\n", text.index(HEADING_15) + 1)
    return [text[:at] + " " + mark + text[at:], text + "\n" + mark + "\n"]


def marked_record(mark):
    value = record()
    value["notAmended"][0] += " " + mark
    return [dump(value, 1).decode("utf-8")]


def marked_readme(mark):
    return [text_of(README) + "\n" + mark + "\n"]


def marked_status(mark):
    value = json.loads(good(STATUS))
    value["notes"][0] += " " + mark
    return [dump(value, 2).decode("utf-8")]


@pytest.mark.parametrize("mark", MARKS)
@pytest.mark.parametrize("path, marked", [(SPEC, marked_spec), (RECORD, marked_record), (README, marked_readme),
                                          (STATUS, marked_status)])
def test_c09_a_mark(path, marked, mark):
    absent = mark not in text_of(path)
    assert absent  # SECTION-3A: rule 8, no mark is left
    for text in marked(mark):
        found = "HE_MARKS" in codes(path, text.encode("utf-8"))
        assert found  # SECTION-3A: rule 8


# Case 10

def test_c10_the_ids_of_each_kind():
    found = {}
    for row in record()["items"]:
        found.setdefault(row["kind"], []).append(row["id"])
    # operator-stated: the ids of each kind
    assert {kind: sorted(names) for kind, names in found.items()} == {kind: sorted(KINDS[kind]) for kind in KINDS}


@pytest.mark.parametrize("step", [1, 2, 3])
def test_c10_another_kind(step):
    kinds, missed = sorted(KINDS), []
    for name in IDS:
        value = record()
        row = item(value, name)
        row["kind"] = kinds[(kinds.index(row["kind"]) + step) % 4]
        if "HE_RECORD" not in record_codes(value):
            missed.append(name)
    assert missed == []  # SECTION-3A: the table of the kinds


def evidence():
    return [(name, at) for name in KINDS["ALIGNED"] for at in range(len(item(record(), name)["source"]["evidence"]))]


def test_c10_the_words_behind_an_aligned_item():
    rows = evidence()
    assert len(rows) == 28  # SECTION-3A: 28 lines, all found
    # SECTION-3A: every ALIGNED item has the words that decided it
    assert {name for name, at in rows} == set(KINDS["ALIGNED"])
    for name, at in rows:
        row = item(record(), name)["source"]["evidence"][at]
        lines = [line for line in text_of(row["path"]).split("\n") if row["words"] in line]
        assert row["words"].strip() and len(lines) >= 1  # SECTION-3A: the words must occur there


def test_c10_words_that_stand_nowhere():
    missed = []
    for name, at in evidence():
        value = record()
        row = item(value, name)["source"]["evidence"][at]
        row["words"] = letter_more(row["words"])
        absent = row["words"] not in text_of(row["path"])
        assert absent  # SECTION-3A: these words do not occur there
        if "HE_WORDS" not in record_codes(value):
            missed.append((name, at))
    assert missed == []  # SECTION-3A: the words must occur there


# Case 11

def test_c11_the_decisions_behind_the_agreed_items():
    value = record()
    dates = {rule: row["date"] for row in value["ownerDecision"] for rule in row["rules"]}
    # HE6: section 15, H1, H4 and H5 on 2026-12-17, H2 on 2026-12-25
    assert dates == {"H1": "2026-12-17", "H4": "2026-12-17", "H5": "2026-12-17", "H2": "2026-12-25"}
    for name in KINDS["AGREED"]:
        if name == "D1":
            continue
        source = item(value, name)["source"]
        named = [row for row in value["ownerDecision"] if row["id"] in source["ownerDecision"]]
        # SECTION-3A: the owner's decision with its date
        assert len(named) == len(source["ownerDecision"]) >= 1
        # SECTION-3A: the owner's decision with its date
        assert all(re.fullmatch(r"20[0-9]{2}-[0-9]{2}-[0-9]{2}", row["date"]) for row in named)
        rules = {rule for row in named for rule in row["rules"]}
        assert source["rules"] and set(source["rules"]) <= rules  # RECORD: the decision holds the item's rules
    points = {row["id"]: row["point"] for row in value["ownerDecision"]}
    # operator-stated: the decision on H2 has null
    assert points == {DECISION_FIVE: 1, DECISION_FIRST_CONTENT: None}


def test_c11_the_rulings_behind_d1():
    value = record()
    # SECTION-3A: RULINGS-316-B, 1, and D, 1
    assert item(value, "D1")["source"]["laneRulings"] == [RULING_B, RULING_D]
    # SECTION-3A: RULINGS-316-B, 1, and D, 1
    assert [(row["id"], row["point"]) for row in value["laneRulings"]] == [(RULING_B, 1), (RULING_D, 1)]


def test_c11_the_answers_behind_w1_and_q3a():
    value = record()
    digests = {row["id"]: row["sha256"] for row in value["ownerAnswers"]}
    # SECTION-3A: the full sha256 of the answer file
    assert all(re.fullmatch(r"[0-9a-f]{64}", digest) for digest in digests.values())
    # SECTION-3A: the owner's answer with its date
    assert [row["date"] for row in value["ownerAnswers"]] == ["2026-12-24", "2026-12-24"]
    found = {name: [(digests[row["id"]][:8], row["point"]) for row in item(value, name)["source"]["answers"]]
             for name in KINDS["ANSWERED"]}
    # SECTION-3A: 59c5228d, point 1, for W1 and the addresses; ed8961b1 for the limits and the list
    assert found == {"W1": [("59c5228d", 1)], "Q3a": [("59c5228d", 1), ("ed8961b1", None)]}


POINTS = [
    (("ownerDecision", DECISION_FIVE), 2),
    (("ownerDecision", DECISION_FIRST_CONTENT), 1),
    (("laneRulings", RULING_B), 2),
    (("laneRulings", RULING_D), 2),
    (("items", "W1", "source", "answers", 0), 2),
    (("items", "Q3a", "source", "answers", 0), 2),
    (("items", "Q3a", "source", "answers", 1), 1),
]


@pytest.mark.parametrize("keys, point", POINTS)
def test_c11_a_changed_point(keys, point):
    value = record()
    place(value, keys)["point"] = point
    found = "HE_RECORD" in record_codes(value)
    assert found  # SECTION-3A: the table of the kinds


@pytest.mark.parametrize("at", [0, 1])
def test_c11_a_changed_digest_of_an_answer(at):
    value = record()
    row = value["ownerAnswers"][at]
    row["sha256"] = row["sha256"][:-1] + ("0" if row["sha256"][-1] != "0" else "1")
    found = "HE_RECORD" in record_codes(value)
    assert found  # SECTION-3A: the full sha256 of the answer file


# Case 12

NUMBERS = [
    (("ownerDecision", DECISION_FIVE), "point"),
    (("laneRulings", RULING_B), "point"),
    (("laneRulings", RULING_D), "point"),
    (("items", "W1", "source", "answers", 0), "point"),
    (("items", "Q3a", "source", "answers", 0), "point"),
    (("items", "A2"), "occurrences"),
]


@pytest.mark.parametrize("other", [True, 1.0], ids=["true", "float"])
@pytest.mark.parametrize("keys, member", NUMBERS)
def test_c12_the_type_of_a_number(keys, member, other):
    value = record()
    row = place(value, keys)
    # RECORD: the whole number 1
    assert type(row[member]) is int and row[member] == 1
    row[member] = other
    found = "HE_RECORD" in record_codes(value)
    assert found  # operator-stated


# Case 13

STATES = {"status": "PUBLISHED", "enforcement": "NOT_RUN", "liveResult": "NOT_RUN",
          "obligationsE01toE12": "OPEN_UNPROVEN"}


@pytest.mark.parametrize("member", sorted(STATES))
def test_c13_a_state(member):
    value = json.loads(good(STATUS))
    assert value[member] == STATES[member]  # operator-stated
    value[member] = "PASS"
    found = "HE_STATUS" in codes(STATUS, dump(value, 2))
    assert found  # operator-stated


def test_c13_an_obligation():
    names = [row["id"] for row in record()["obligations"]]
    # operator-stated: the record's nine ids, each OPEN
    assert len(names) == 9 and json.loads(good(STATUS))["obligations"] == {name: "OPEN" for name in names}
    missed = []
    for name in names:
        value = json.loads(good(STATUS))
        value["obligations"][name] = "CLOSED"
        if "HE_STATUS" not in codes(STATUS, dump(value, 2)):
            missed.append(name)
    assert missed == []  # operator-stated


# ---------------------------------------------------------------------------------------------------------------------
# Part B: the chain layer. A path that comes from the authority is handed on as a key and never printed, so every
# comparison on such paths is made first and only its yes or no is asserted.

PACKET = "MET-034"
AUTHORITY = "architecture/he6-edgev14-guard-authority.json"
CLASS_RECORD = "architecture/chain-checkpoint/hunk-classes/316.json"
PACKET_YAML = "task-packets/MET-034.yaml"
HEAD_FILE = "scripts/validate_met_034.py"
BASE_COMMIT = "fddcb3ca27cb3684b95f768751ab8397b15fe811"
NAMED = ["scripts/validate_linux_readiness.py", "task-packets/README.md", "tests/test_ci_performance.py",
         "tests/test_credential_lifecycle.py"]

V1_SET = "MET-034 V1 the packet files are exactly the eighteen"
V1_BYTES = "MET-034 V1 a packet file's bytes equal its pinned digest: "
E1_HE6 = "MET-034 E1 the host-interface amendment HE6 passes its checker (HE_FILES to HE_STATUS)"
E1_EDGE = "MET-034 E1 the edge record v14 passes its checker (EW_FILES to EW_CLAIMS)"
E1_LINUX = "MET-034 E1 the Linux gate accepts this era's catalog"
E2_BYTES = "MET-034 E2 the base files equal their base bytes"
E2_NAMED = "MET-034 E2 this step changes no base file"
E3_OTHER = "MET-034 E3 class-other hunks fall only on the named files"
E3_NAMED = "MET-034 E3 the named file carries its authored hunk: "
V4 = "the registry differs from the base by exactly the MET-034 packet rider, pinning the generic packet brief"
V6_CLOSED = "MET-034 V6 the hunk-class record is closed and names this layer's authority"
V6_WORDS = "MET-034 V6 the hunk-class record's vocabulary and rule digest are v2.5's"
V6_CONTEXT = "MET-034 V6 the hunk-class record's context is this step's names"
V6_LISTS = "MET-034 V6 the hunk-class record lists one class per hunk for exactly the changed files"


def refusal(call, *args):
    """The words of the ValueError, or None when the call passes."""
    try:
        call(*args)
    except ValueError as error:
        return str(error)
    return None


def refused(words, call, *args):
    answer = refusal(call, *args)
    return answer is not None and words in answer


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def authority():
    return copy.deepcopy(head.authority())


# Case 14

def test_c14_the_authority():
    value = authority()
    # operator-stated: exactly these members
    assert set(value) == {"schemaVersion", "authorityPacket", "acceptedBase", "baselinePackets", "packetSha256",
                          "changedFiles", "newFiles", "validatorNormalizedSha256"}
    assert value["authorityPacket"] == PACKET  # operator-stated
    assert value["acceptedBase"] == BASE_COMMIT  # operator-stated
    names = set(value["baselinePackets"])
    holds = len(names) == 349 and "MET-033" in names and PACKET not in names
    assert holds  # operator-stated: 349 packets before the step


def test_c14_no_path_is_both_changed_and_new():
    value = authority()
    both = len(set(value["changedFiles"]) & set(value["newFiles"]))
    assert both == 0  # operator-stated


def test_c14_each_changed_file_undone():
    changed = authority()["changedFiles"]
    wrong = 0
    for path in changed:
        after = head._bound_read(path, changed[path]["afterSha256"])
        before = head._undo_this_layer(path, after)
        wrong += before == after or digest(before) != changed[path]["beforeSha256"]
    # operator-stated: _undo_this_layer gives a changed file's bytes before the step
    assert len(changed) > 0 and wrong == 0


# Case 15

@functools.lru_cache(maxsize=None)
def packet(name):
    return head.safe_load(head.reviewed_bytes("task-packets/" + name + ".yaml"))


def test_c15_the_packet():
    value = packet(PACKET)
    assert value["id"] == "MET-034"  # MET-034 YAML
    assert value["repository"] == "Harness-Engineering"  # MET-034 YAML
    assert value["branch"] == "codex/met-034-he6-edge14-guard"  # MET-034 YAML
    assert value["predecessors"] == ["MET-033"]  # MET-034 YAML
    assert value["prefetchCommands"] == []  # MET-034 YAML


def test_c15_the_commands():
    commands = packet(PACKET)["offlineAcceptanceCommands"]
    assert len(commands) == 64  # MET-034 YAML: the 64 inherited acceptance commands
    same = commands == packet("MET-033")["offlineAcceptanceCommands"]
    assert same  # MET-034 YAML: the 64 inherited acceptance commands


def test_c15_the_allowed_paths():
    value, listed = authority(), packet(PACKET)["allowedPaths"]
    once = len(listed) == len(set(listed))
    assert once  # operator-stated: each once
    wanted = set(value["changedFiles"]) | set(value["newFiles"]) | {AUTHORITY, HEAD_FILE, PACKET_YAML}
    same = set(listed) == wanted
    assert same  # operator-stated: the changed files, the new files, the authority, the head and the YAML


# Case 16

def packet_files():
    return {path: head._verified(path) for path in head.PACKET_FILES}


def test_c16_the_packet_files_pass():
    files = packet_files()
    count = len(files)
    assert count == 18  # operator-stated
    passes = refusal(head.check_packet_files, files) is None
    assert passes  # operator-stated


def test_c16_one_byte_more():
    files = packet_files()
    missed = 0
    for path in files:
        broken = dict(files)
        broken[path] = files[path] + b" "
        missed += not refused(V1_BYTES + path, head.check_packet_files, broken)
    assert missed == 0  # operator-stated


def test_c16_a_file_missing():
    files = packet_files()
    missed = 0
    for path in files:
        broken = {name: raw for name, raw in files.items() if name != path}
        missed += len(broken) != 17 or not refused(V1_SET, head.check_packet_files, broken)
    assert missed == 0  # operator-stated


# Case 17

E1 = [("check_he6", E1_HE6), ("check_edge_v14", E1_EDGE), ("check_linux_gate", E1_LINUX)]
E1_CALLS = {"check_he6": head.check_he6, "check_edge_v14": head.check_edge_v14, "check_linux_gate": head.check_linux_gate}


@pytest.mark.parametrize("name, words", E1)
def test_c17_each_check(name, words):
    call = E1_CALLS[name]
    assert refusal(call, []) is None  # operator-stated
    entry = "one entry" if name == "check_linux_gate" else ("PLANTED", "one entry")
    assert refused(words, call, [entry])  # operator-stated
    assert refused(words, call, ())  # operator-stated


def test_c17_the_two_checkers_on_the_step():
    assert refusal(head.validate_he6) is None  # operator-stated
    assert refusal(head.validate_edge_v14) is None  # operator-stated


@functools.lru_cache(maxsize=None)
def packets():
    return {name: packet(name) for name in [PACKET] + sorted(head.authority()["baselinePackets"])}


def test_c17_the_linux_gate_on_the_step():
    count = len(packets())
    assert count == 350  # operator-stated
    empty = head.gate_refusals(dict(packets())) == []
    assert empty  # operator-stated


def test_c17_the_linux_gate_beside_a_later_packet():
    # A later packet that the gate would ask about: the copy of one that has the gate as predecessor, without any.
    models = {}
    for name, value in packets().items():
        if "CONF-LINUX-001" in (value.get("predecessors") or []):
            models.setdefault(value["repository"], name)
    wrong = 0
    for model in sorted(models.values()) or [PACKET]:
        name = model.rsplit("-", 1)[0] + "-999"
        later = copy.deepcopy(packets()[model])
        later["id"], later["predecessors"] = name, []
        more = dict(packets())
        more[name] = later
        wrong += len(more) != 351 or head.gate_refusals(more) != []
    assert wrong == 0  # operator-stated: it leaves out packets that a later step adds


# Case 18

def base_call():
    value = authority()
    return {path: head.reviewed_bytes(path) for path in head.BASE_FILES}, value["changedFiles"], value["newFiles"]


def test_c18_the_base_files_pass():
    assert refusal(head.validate_base_files) is None  # operator-stated
    files, changed, new = base_call()
    count = len(files)
    assert count == 16  # operator-stated
    passes = refusal(head.check_base_files, files, changed, new) is None
    assert passes  # operator-stated


def test_c18_one_byte_more():
    files, changed, new = base_call()
    missed = 0
    for path in files:
        broken = dict(files)
        broken[path] = files[path] + b" "
        missed += not refused(E2_BYTES, head.check_base_files, broken, changed, new)
    assert missed == 0  # operator-stated


@pytest.mark.parametrize("where", ["changed", "new"])
def test_c18_a_base_file_named(where):
    files, changed, new = base_call()
    entry = changed[sorted(changed)[0]]
    missed = 0
    for path in files:
        more_changed, more_new = dict(changed), dict(new)
        # operator-stated: the step changes no base file, so the name is one more
        absent = path not in changed and path not in new
        if where == "changed":
            more_changed[path] = copy.deepcopy(entry)
        else:
            more_new[path] = digest(files[path])
        missed += not absent or not refused(E2_NAMED, head.check_base_files, files, more_changed, more_new)
    assert missed == 0  # operator-stated


# Case 19

def class_record():
    raw = head._bound_read(head.HUNK_RECORD_PATH, head.authority()["newFiles"][head.HUNK_RECORD_PATH])
    return raw, json.loads(raw)


def errata_call():
    changed = authority()["changedFiles"]
    befores = {path: head._undo_this_layer(path, head._bound_read(path, changed[path]["afterSha256"])) for path in NAMED}
    return class_record()[1]["classes"], changed, befores


def test_c19_the_errata_pass():
    assert refusal(head.validate_errata) is None  # operator-stated
    passes = refusal(head.check_errata, *errata_call()) is None
    assert passes  # operator-stated


def test_c19_other_on_another_file():
    classes, changed, befores = errata_call()
    others = [path for path in sorted(changed) if path not in NAMED and classes[path]]
    picks = [others[0], others[len(others) // 2], others[-1]]
    missed = 0
    for path in picks:
        broken = copy.deepcopy(classes)
        broken[path][0] = "other"
        missed += broken == classes or not refused(E3_OTHER, head.check_errata, broken, changed, befores)
    assert missed == 0  # operator-stated


@pytest.mark.parametrize("path", NAMED)
def test_c19_a_named_file_without_other(path):
    classes, changed, befores = errata_call()
    broken = copy.deepcopy(classes)
    broken[path] = ["record" if word == "other" else word for word in classes[path]]
    differs = broken != classes
    assert differs  # operator-stated: a change is a change
    missed = not refused(E3_NAMED + path, head.check_errata, broken, changed, befores)
    assert not missed  # operator-stated


# Case 20

def registry():
    """The registry's bytes, its briefs, and where the last row begins and ends in the text, with what stands before it."""
    raw = head._verified(head.REGISTRY_PATH)
    text = raw.decode("utf-8")
    at = text.rindex('"MET-034/packet"')
    start = text.rindex("{", 0, at)
    row, end = json.JSONDecoder().raw_decode(text, start)
    while "MET-034/packet" not in row.values():
        start = text.rindex("{", 0, start)
        row, end = json.JSONDecoder().raw_decode(text, start)
    # operator-stated: the last row in briefs is this step's rider
    assert row == json.loads(raw)["briefs"][-1]
    return raw, {head.PACKET_BRIEF: head._verified(head.PACKET_BRIEF)}, text, text.rindex("}", 0, start) + 1, start, end


def test_c20_the_registry_passes():
    assert refusal(head.validate_registry) is None  # operator-stated
    raw, briefs, text, gap, start, end = registry()
    row = json.loads(text[start:end])
    # operator-stated: the rider of this step
    assert (row["kind"], row["series"]) == ("PACKET", "MET-034/packet")
    assert type(row["version"]) is int and row["version"] == 1  # operator-stated
    passes = refusal(head.check_registry, raw, briefs) is None
    assert passes  # operator-stated


def test_c20_a_second_rider():
    raw, briefs, text, gap, start, end = registry()
    before = len(json.loads(raw)["briefs"])
    second = re.sub(r'("version":\s*)1\b', r"\g<1>2", text[start:end])
    # operator-stated: a change is a change
    assert second != text[start:end]
    for row in (text[start:end], second):
        broken = (text[:end] + text[gap:start] + row + text[end:]).encode("utf-8")
        assert len(json.loads(broken)["briefs"]) == before + 1  # operator-stated: one row more
        missed = not refused(V4, head.check_registry, broken, briefs)
        assert not missed  # operator-stated


def test_c20_no_rider():
    raw, briefs, text, gap, start, end = registry()
    broken = (text[:gap] + text[end:]).encode("utf-8")
    # operator-stated: one row less
    assert len(json.loads(broken)["briefs"]) == len(json.loads(raw)["briefs"]) - 1
    missed = not refused(V4, head.check_registry, broken, briefs)
    assert not missed  # operator-stated


@pytest.mark.parametrize("words, kind", [("true", bool), ("1.0", float)])
def test_c20_the_type_of_the_version(words, kind):
    raw, briefs, text, gap, start, end = registry()
    row, count = re.subn(r'("version":\s*)1\b', r"\g<1>" + words, text[start:end])
    broken = (text[:start] + row + text[end:]).encode("utf-8")
    # operator-stated: only the version's type is another
    assert count == 1 and type(json.loads(broken)["briefs"][-1]["version"]) is kind
    missed = not refused(V4, head.check_registry, broken, briefs)
    assert not missed  # operator-stated


# Case 21

def in_the_form_of(raw):
    """The writer that gives these very bytes back for their own value, so that a broken copy differs in its value only."""
    value = json.loads(raw)
    for indent in (2, 1, 4, 3, 0, None):
        for plain in (False, True):
            for ordered in (False, True):
                for marks in (None, (",", ":")):
                    for end in ("\n", ""):
                        def write(new, indent=indent, plain=plain, ordered=ordered, marks=marks, end=end):
                            words = json.dumps(new, indent=indent, ensure_ascii=plain, sort_keys=ordered, separators=marks)
                            return (words + end).encode("utf-8")
                        if write(value) == raw:
                            return write
    return lambda new: dump(new, 2)


def hunk_call(change):
    """The call on a changed class record; change works on the parsed value."""
    raw, value = class_record()
    change(value)
    broken = in_the_form_of(raw)(value)
    differs = broken != raw and broken != in_the_form_of(raw)(json.loads(raw))
    assert differs  # operator-stated: a change is a change
    return head.check_hunk_record, broken, authority()["changedFiles"], {}, None, None, value["hunkClassRuleSha256"]


def another_member(value):
    value["another"] = 1


def another_authority(value):
    value["authorityPath"] = "architecture/another-authority.json"


def a_word_more(value):
    value["hunkClassVocabulary"].append("another")


def a_file_less(value):
    del value["classes"][sorted(value["classes"])[0]]


def steps_as(steps):
    def change(value):
        value["hunkClassContext"]["steps"] = steps
    return change


def test_c21_the_class_record_passes():
    assert refusal(head.validate_hunk_record) is None  # operator-stated
    value = class_record()[1]
    # operator-stated: its members
    assert set(value) == {"authorityPath", "classes", "hunkClassContext", "hunkClassRuleSha256", "hunkClassVocabulary",
                          "outcomeStatements"}
    assert value["authorityPath"] == AUTHORITY  # operator-stated
    assert json.dumps(value["hunkClassContext"]["steps"]) == "[1, 1]"  # operator-stated
    words = value["hunkClassVocabulary"]
    assert len(words) == 5 and "other" in words and "record" in words  # operator-stated


@pytest.mark.parametrize("change, words", [
    (another_member, V6_CLOSED),
    (another_authority, V6_CLOSED),
    (a_word_more, V6_WORDS),
    (steps_as([True, 1]), V6_CONTEXT),
    (steps_as([1, 1.0]), V6_CONTEXT),
    (steps_as([1, 2]), V6_CONTEXT),
    (a_file_less, V6_LISTS),
], ids=["member", "authority", "vocabulary", "steps-true", "steps-float", "steps-two", "classes"])
def test_c21_a_changed_class_record(change, words):
    missed = not refused(words, *hunk_call(change))
    assert not missed  # operator-stated


# Case 22

@pytest.mark.parametrize("path", [HE6 + "NO_SUCH_FILE.md", "no-such-folder/no-such-file.txt"])
def test_c22_a_path_outside_the_step(path):
    assert refusal(head._verified, path) is not None  # operator-stated: refused with a ValueError


def test_c22_a_bound_read():
    bound = head.authority()["newFiles"][CLASS_RECORD]
    holds = digest(head._bound_read(CLASS_RECORD, bound)) == bound
    assert holds  # operator-stated: the bytes of a file that a record binds
    for other in (None, "", "none", "z" * 64):
        assert refusal(head._bound_read, CLASS_RECORD, other) is not None  # operator-stated: a digest that is none
    # operator-stated: other bytes
    assert refusal(head._bound_read, CLASS_RECORD, digest(b"other bytes")) is not None
