"""D5a non-author tests for MET-030: the amendments of ADR 0001 and ADR 0002 (slot 312, a K = 0 step).

Owner decision D5a: written outside the candidate, by someone who is not its builder. C18: every repository file is
read through the head's era readers only, and the current catalog's names come from one helper that reads no bytes.

Source of every expected value: CONTRACT_312 r3 (sections 1, 3, 4 and 5), its ERRATUM E1, the MET-030 YAML, and the
operator-stated facts (the head's names, shapes and messages, and the index rows' forms). Each assert cites its own.
The repository's files and the head's constants are fixtures, never the source of an expectation.
"""
# This file reads the services catalog through head.SERVICES_PATH;
# the listed reader is the head's validator.
import base64
import collections
import copy
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
_spec = importlib.util.spec_from_file_location("met_030_d5a_head", ROOT / "scripts/validate_met_030.py")
head = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(head)

ADR_1 = "docs/adr/0001-repository-boundaries.md"
ADR_2 = "docs/adr/0002-contract-authority.md"
ADRS = [ADR_1, ADR_2]
SECTOR = "tests/test_sector_catalog.py"
CI_PERFORMANCE = "tests/test_ci_performance.py"
LIFECYCLE = "tests/test_credential_lifecycle.py"
AUTHORITY = "architecture/adr-amend-0001-0002-authority.json"
HUNKS = "architecture/chain-checkpoint/hunk-classes/312.json"
VALIDATOR = "scripts/validate_met_030.py"
PACKET = "task-packets/MET-030.yaml"
PREDECESSOR = "task-packets/MET-029.yaml"
LABEL = "management-plane"

# CONTRACT_312 section 3a; the mark stands for the services catalog's path, put in at run time.
SECTION_1 = """\
## Amendment 1: four planes; `management-plane` is a label

- Status: Accepted
- Owner decision: PA-D7 (D7a), 2026-10-19
- Packet: `MET-030` (ADR-AMEND-0001-0002)

The architecture has exactly four planes: runtime, execution, knowledge and trust. `architecture/taxonomy.yaml`
places the sixteen harness IDs in them, four in each.

`management-plane`, which `@SERVICES@` sets in the field `harness` of the deployables
`control-web` and `profile-compiler-worker`, is a label inside the four planes. It is not a fifth plane and not a
harness ID: it names no plane, adds no harness and draws no plane boundary.

Evolution is a cross-plane loop, not a fifth plane.

This amendment changes no harness ID, plane, repository row, service row or dependency of this record.
"""

# CONTRACT_312 section 3b
SECTION_2 = """\
## Amendment 1: internal-contract authority in R00; graduation to R01

- Status: Accepted
- Owner decisions: PA-D7 (D7a), 2026-10-19; what "stable" means, and that a stable candidate may graduate, not
  that it must, 2026-12-22
- Packet: `MET-030` (ADR-AMEND-0001-0002)

Internal-contract authority. `Harness-Engineering` (R00, harness-onion) is the authority for the platform's
internal contract candidates: a contract that an R00 packet publishes in harness-onion with its schema,
constraints and vectors, checked by R00's verifier. A candidate is not a released contract version in the sense
of step 3 of the change flow above, and `mas-harness-contracts` does not hold it until it graduates.

Graduation. A stable candidate moves to `mas-harness-contracts` (R01) as a released, digest-pinned version:
1. A candidate is stable when its packet is merged in harness-onion, the roadmap item's contract step is done,
   and no open packet changes it. Stable means that it may graduate, not that it must: a candidate that no
   graduation packet names stays in R00.
2. The graduation is a packet of its own in R01, opened on the owner's pick. It carries the candidate's bytes, or
   a translation that its vectors prove equal, and releases them under steps 2 and 3 of the change flow above.
3. From the release on, R01 is the authority for that contract. R01's release record names the candidate's packet
   and digest. The candidate's schema, record and vectors stay in R00 as history: no packet edits them again,
   and none keeps them as a competing copy.
4. Consumers move to the release through their own packets (step 4 of the change flow).

This amendment changes no other authority of this record.
"""

SECTIONS = {
    ADR_1: SECTION_1.replace("@SERVICES@", head.SERVICES_PATH).encode("utf-8"),
    ADR_2: SECTION_2.encode("utf-8"),
}


def current_catalog_names():
    return sorted(path.stem for path in (head.ROOT / "task-packets").glob("*.yaml"))


@pytest.fixture(scope="module")
def catalog():
    """The current catalog: each name to its parsed YAML, read through the era reader."""
    return {
        name: head.safe_load(head.reviewed_bytes(f"task-packets/{name}.yaml")) for name in current_catalog_names()
    }


def refusal(call, *arguments):
    """The message of the head's refusal; a call that is accepted fails the test."""
    with pytest.raises(ValueError) as caught:
        call(*arguments)
    return str(caught.value)


def flipped(raw, at):
    """The same bytes with one byte changed."""
    return raw[:at] + bytes([raw[at] ^ 1]) + raw[at + 1:]


def after_bytes(path):
    return head._bound_read(path, head.authority()["changedFiles"][path]["afterSha256"])


def before_bytes(path):
    return head._undo_this_layer(path, after_bytes(path))


def packet_files():
    return {path: head._verified(path) for path in ADRS}


def amendment_inputs():
    """The four inputs of check_amendments, from the era's bytes."""
    after = packet_files()
    before = {path: head._undo_this_layer(path, raw) for path, raw in after.items()}
    return before, after, kept_bytes(head.TAXONOMY_PATH), kept_bytes(head.SERVICES_PATH)


def kept_bytes(path):
    return head._bound_read(path, head.KEPT_SHA256[path])


def rows_of(raw, table, field):
    """The rows of one kept file, each cut to the two fields that the check reads."""
    return [{key: row[key] for key in ("id", field) if key in row} for row in head.safe_load(raw)[table]]


def table_bytes(table, rows):
    return json.dumps({table: rows}, indent=2).encode("utf-8")


def hunk_record():
    return json.loads(head._bound_read(head.HUNK_RECORD_PATH, head.authority()["newFiles"][head.HUNK_RECORD_PATH]))


def errata_inputs():
    """Fresh copies of the three inputs of check_errata, from the era's bytes."""
    changed = copy.deepcopy(head.authority()["changedFiles"])
    befores = {path: before_bytes(path) for path in head.ERRATA_LINES if path in changed}
    return copy.deepcopy(hunk_record()["classes"]), changed, befores


def errata_spans(path):
    value = head.ERRATA_LINES[path]
    return [tuple(row) for row in ([value] if isinstance(value[0], int) else value)]


# Part 1: the bytes


@pytest.mark.parametrize(
    "path, lines_before, lines_after, before_prefix, after_sha256",
    [
        # CONTRACT_312 section 3a
        (ADR_1, 93, 110, "657a6610", "4b58208d2afe30651f9f5299bacb26f1a2822799ac07dacae46ca0f165150068"),
        # CONTRACT_312 section 3b
        (ADR_2, 86, 111, "654c6ef2", "1fb15508fe96351a5956b7a34d2e5c09b7cff7c812b2083e9353ffbf5de0f42d"),
    ],
    ids=["adr-1", "adr-2"],
)
def test_record_is_its_base_a_blank_line_and_the_section(
    path, lines_before, lines_after, before_prefix, after_sha256
):
    """CONTRACT_312 section 3, the rule for both files, 3a and 3b."""
    after = head._verified(path)
    before = head._undo_this_layer(path, after)
    assert after == before + b"\n" + SECTIONS[path]  # CONTRACT_312 section 3
    assert len(before.splitlines()) == lines_before  # CONTRACT_312 section 3 (3a, 3b)
    assert len(after.splitlines()) == lines_after  # CONTRACT_312 section 3 (3a, 3b)
    assert hashlib.sha256(before).hexdigest()[:8] == before_prefix  # CONTRACT_312 section 3 (3a, 3b)
    assert hashlib.sha256(after).hexdigest() == after_sha256  # CONTRACT_312 section 3 (3a, 3b)
    # CONTRACT_312 section 3: no earlier line changes
    assert after.splitlines(keepends=True)[:lines_before] == before.splitlines(keepends=True)


def test_v1_accepts_the_two_records():
    """CONTRACT_312 section 3: the packet files are the two decision records, as pinned."""
    assert sorted(head.PACKET_FILES) == ADRS  # CONTRACT_312 section 3
    head.validate_packet_files()  # passes: operator-stated


@pytest.mark.parametrize("path", ADRS, ids=["adr-1", "adr-2"])
def test_v1_refuses_a_changed_byte(path):
    """CONTRACT_312 section 3: a record's bytes are the stated ones."""
    files = packet_files()
    files[path] = flipped(files[path], 0)
    # operator-stated
    assert refusal(head.check_packet_files, files) == (
        f"MET-030 V1 a packet file's bytes equal its pinned digest: {path}"
    )


@pytest.mark.parametrize("path", ADRS, ids=["adr-1", "adr-2"])
def test_v1_refuses_a_missing_record(path):
    """CONTRACT_312 section 3: both records are there."""
    files = packet_files()
    del files[path]
    # operator-stated
    assert refusal(head.check_packet_files, files) == "MET-030 V1 the packet files are exactly the two"


# Part 2: the check of the amendments


def test_amendments_pass_on_the_live_bytes():
    """CONTRACT_312 section 4c: the five points hold."""
    head.validate_amendments()  # passes: CONTRACT_312 section 4c
    assert head.check_amendments(*amendment_inputs()) is None  # CONTRACT_312 section 4c; operator-stated


@pytest.mark.parametrize("place", ["earlier-line", "section"])
@pytest.mark.parametrize("path", ADRS, ids=["adr-1", "adr-2"])
def test_point_1_refuses_a_changed_after_byte(path, place):
    """CONTRACT_312 section 4c, point 1: the base bytes are a prefix and the rest is the section."""
    before, after, taxonomy, services = amendment_inputs()
    after[path] = flipped(after[path], 0 if place == "earlier-line" else len(after[path]) - 2)
    # CONTRACT_312 section 4c point 1; the message operator-stated
    assert refusal(head.check_amendments, before, after, taxonomy, services) == (
        f"MET-030 E1 the ADR is its base bytes, a newline and the pinned section: {path}"
    )


@pytest.mark.parametrize("path", ADRS, ids=["adr-1", "adr-2"])
def test_point_2_refuses_a_second_heading(path):
    """CONTRACT_312 section 4c, point 2: one amendment heading; the line stands in both sides, so point 1 holds."""
    before, after, taxonomy, services = amendment_inputs()
    line = b"## Amendment 1: an older section\n"
    before[path] = line + before[path]
    after[path] = line + after[path]
    # CONTRACT_312 section 4c point 2; the message operator-stated
    assert refusal(head.check_amendments, before, after, taxonomy, services) == (
        f"MET-030 E1 the ADR has one amendment heading, in the new section: {path}"
    )


@pytest.mark.parametrize("plane", ["evolution", "execution"], ids=["fifth-plane", "other-plane"])
def test_point_3_refuses_a_misplaced_harness(plane):
    """CONTRACT_312 section 4c, point 3: sixteen harness IDs in exactly the four planes, four in each."""
    before, after, taxonomy, services = amendment_inputs()
    rows = rows_of(taxonomy, "harnesses", "plane")
    next(row for row in rows if row["plane"] == "runtime")["plane"] = plane
    # CONTRACT_312 section 4c point 3; the message operator-stated
    assert refusal(head.check_amendments, before, after, table_bytes("harnesses", rows), services) == (
        "MET-030 E1 the taxonomy places sixteen harness IDs in the four planes, four in each"
    )


@pytest.mark.parametrize("case", ["one-too-many", "one-too-few"])
def test_point_4_refuses_another_set_of_labelled_deployables(case):
    """CONTRACT_312 section 4c, point 4: the label is on exactly the two deployables."""
    before, after, taxonomy, services = amendment_inputs()
    rows = rows_of(services, "services", "harness")
    other = next(row for row in rows if row.get("harness") != LABEL)
    if case == "one-too-many":
        other["harness"] = LABEL
    else:
        next(row for row in rows if row["id"] == "control-web")["harness"] = other["harness"]
    # CONTRACT_312 section 4c point 4; the message operator-stated
    assert refusal(head.check_amendments, before, after, taxonomy, table_bytes("services", rows)) == (
        "MET-030 E1 the label management-plane is on exactly the two deployables"
    )


@pytest.mark.parametrize("change", ["one-byte-more", "same-rows-only"])
@pytest.mark.parametrize("kept", ["taxonomy", "services"])
def test_point_5_refuses_a_kept_file_off_its_base_bytes(kept, change):
    """CONTRACT_312 section 4c, point 5: both files keep their base bytes; points 3 and 4 still hold here."""
    before, after, taxonomy, services = amendment_inputs()
    if kept == "taxonomy":
        rows = table_bytes("harnesses", rows_of(taxonomy, "harnesses", "plane"))
        taxonomy = taxonomy + b"\n" if change == "one-byte-more" else rows
    else:
        rows = table_bytes("services", rows_of(services, "services", "harness"))
        services = services + b"\n" if change == "one-byte-more" else rows
    message = refusal(head.check_amendments, before, after, taxonomy, services)
    assert message.startswith("MET-030 E1 taxonomy.yaml and")  # CONTRACT_312 section 4c point 5; operator-stated
    assert message.endswith("keep their base bytes")  # CONTRACT_312 section 4c point 5; operator-stated


def test_the_points_run_in_order():
    """CONTRACT_312 section 4c: a heading added to the after bytes alone breaks points 1 and 2; point 1 answers."""
    before, after, taxonomy, services = amendment_inputs()
    after[ADR_1] = b"## Amendment 1: an older section\n" + after[ADR_1]
    # CONTRACT_312 section 4c (the order 1 to 5); the message operator-stated
    assert refusal(head.check_amendments, before, after, taxonomy, services) == (
        f"MET-030 E1 the ADR is its base bytes, a newline and the pinned section: {ADR_1}"
    )


def test_the_taxonomy_places_sixteen_harnesses_four_in_each_plane():
    """CONTRACT_312 section 4c, point 3, from the live bytes."""
    rows = rows_of(kept_bytes(head.TAXONOMY_PATH), "harnesses", "plane")
    assert len({row["id"] for row in rows}) == 16  # CONTRACT_312 section 4c point 3
    # CONTRACT_312 section 4c point 3
    assert collections.Counter(row["plane"] for row in rows) == {
        "runtime": 4, "execution": 4, "knowledge": 4, "trust": 4,
    }


def test_the_label_is_on_the_two_deployables():
    """CONTRACT_312 section 4c, point 4, from the live bytes."""
    rows = rows_of(kept_bytes(head.SERVICES_PATH), "services", "harness")
    labelled = sorted(row["id"] for row in rows if row.get("harness") == LABEL)
    assert labelled == ["control-web", "profile-compiler-worker"]  # CONTRACT_312 section 4c point 4


# Part 3: the step, the chain and the cascade


def test_the_authority_has_the_k0_form():
    """CONTRACT_312 sections 1 and 4a: the authority of a step that publishes no product packet."""
    authority = head.authority()
    # CONTRACT_312 section 4a (no product packets); the members operator-stated
    assert set(authority) == {
        "schemaVersion", "authorityPacket", "acceptedBase", "baselinePackets",
        "packetSha256", "changedFiles", "newFiles", "validatorNormalizedSha256",
    }
    assert authority["authorityPacket"] == "MET-030"  # CONTRACT_312 section 1
    count = len(authority["baselinePackets"])
    assert count == 343  # CONTRACT_312 section 1
    has_predecessor = "MET-029" in authority["baselinePackets"]
    assert has_predecessor  # CONTRACT_312 section 1
    holds_both = all(path in authority["changedFiles"] for path in ADRS)
    assert holds_both  # CONTRACT_312 section 4a


def test_new_files_hold_the_added_files_and_not_the_three_excepted():
    """CONTRACT_312 section 4a: every added file except the authority, the packet YAML and the head's validator."""
    new = head.authority()["newFiles"]
    holds_added = all(path in new for path in (HUNKS, "tests/test_met_030.py"))
    assert holds_added  # CONTRACT_312 section 4a
    holds_excepted = any(path in new for path in (AUTHORITY, PACKET, VALIDATOR))
    assert not holds_excepted  # CONTRACT_312 section 4a


def test_the_inherited_commands_and_the_predecessor():
    """CONTRACT_312 sections 1 and 4a: 64 commands, byte-equal to MET-029's; predecessors ["MET-029"]."""
    raw = head.reviewed_bytes(PACKET)
    ours, theirs = (
        [line for line in text.splitlines(keepends=True) if line.startswith(b"offlineAcceptanceCommands: ")]
        for text in (raw, head.reviewed_bytes(PREDECESSOR))
    )
    assert len(ours) == 1  # operator-stated: each key on one line
    assert ours == theirs  # CONTRACT_312 section 4a
    payload = head.safe_load(raw)
    assert len(payload["offlineAcceptanceCommands"]) == 64  # CONTRACT_312 section 4a
    assert payload["predecessors"] == ["MET-029"]  # CONTRACT_312 section 1


def test_the_current_catalog_peels_to_the_era_catalog(catalog):
    """CONTRACT_312 sections 1 and 4a: the chain's own peel gives the authority's base packets."""
    same = set(head.historical_catalog(dict(catalog))) == set(head.authority()["baselinePackets"])
    assert same  # CONTRACT_312 section 1; operator-stated


def test_the_peel_refuses_a_lost_packet(catalog):
    """CONTRACT_312 section 1: the predecessor may not be lost."""
    short = {name: payload for name, payload in catalog.items() if name != "MET-029"}
    assert refusal(head.historical_catalog, short) == "unexpected packet addition or loss"  # operator-stated


def step_context():
    """CONTRACT_312 section 4a: the hunk-class record's context."""
    return {
        "newPacket": "MET-030",
        "prevValidator": "scripts/validate_met_029.py",
        "prevTest": "tests/test_met_029.py",
        "steps": [1, 1],
        "countPairs": [],
    }


def test_v6_accepts_the_hunk_class_record():
    """CONTRACT_312 section 4a: the record's context is this step's names."""
    head.validate_hunk_record()  # passes: CONTRACT_312 section 4a
    assert hunk_record()["hunkClassContext"] == step_context()  # CONTRACT_312 section 4a


def test_v6_refuses_other_steps():
    """CONTRACT_312 section 4a: steps [1, 1]."""
    record = hunk_record()
    record["hunkClassContext"]["steps"] = [1, 2]
    raw = json.dumps(record, indent=2).encode("utf-8") + b"\n"
    changed = head.authority()["changedFiles"]
    # CONTRACT_312 section 4a; the message operator-stated
    assert refusal(head.check_hunk_record, raw, changed, {}, None, step_context(), head.HUNK_RULE_SHA256) == (
        "MET-030 V6 the hunk-class record's context is this step's names"
    )


# Part 4: the authored hunks


def test_the_other_hunks_fall_on_the_five_named_files():
    """CONTRACT_312 section 4b and ERRATUM E1 section 2: five files, six hunks."""
    head.validate_errata()  # passes: CONTRACT_312 section 4b, ERRATUM E1
    counts = {path: classes.count("other") for path, classes in hunk_record()["classes"].items()}
    found = {path: count for path, count in counts.items() if count}
    # CONTRACT_312 section 4b (one hunk in each of four); ERRATUM E1 sections 2 and 3 (two in the fifth)
    same = found == {ADR_1: 1, ADR_2: 1, CI_PERFORMANCE: 1, LIFECYCLE: 1, SECTOR: 2}
    assert same  # CONTRACT_312 section 4b; ERRATUM E1


@pytest.mark.parametrize(
    "path, spans",
    [
        (ADR_1, [(94, 94)]),  # CONTRACT_312 section 4b
        (ADR_2, [(87, 87)]),  # CONTRACT_312 section 4b
        (SECTOR, [(794, 794), (812, 812)]),  # ERRATUM E1 section 2
    ],
    ids=["adr-1", "adr-2", "sector"],
)
def test_the_named_spans(path, spans):
    """CONTRACT_312 section 4b and ERRATUM E1 section 2: the spans, as before lines."""
    assert sorted(errata_spans(path)) == spans  # CONTRACT_312 section 4b; ERRATUM E1 section 2


@pytest.mark.parametrize(
    "path, line",
    [
        (CI_PERFORMANCE, 169),  # CONTRACT_312 section 4b
        (LIFECYCLE, 362),  # CONTRACT_312 section 4b
    ],
    ids=["ci-performance", "lifecycle"],
)
def test_the_two_count_files_are_named_at_their_line(path, line):
    """CONTRACT_312 section 4b: one hunk each, at the line that holds the number of YAML files."""
    spans = errata_spans(path)
    assert len(spans) == 1  # CONTRACT_312 section 4b
    assert spans[0][0] <= line <= spans[0][1]  # CONTRACT_312 section 4b


@pytest.mark.parametrize("path", ADRS, ids=["adr-1", "adr-2"])
def test_a_record_has_one_hunk_at_its_end_that_puts_back_nothing(path):
    """CONTRACT_312 section 4b: one hunk each, at the end of the file, inserting nothing back."""
    hunks = head.authority()["changedFiles"][path]["reverseHunks"]
    before = head._undo_this_layer(path, head._verified(path))
    assert len(hunks) == 1  # CONTRACT_312 section 4b
    assert base64.b64decode(hunks[0]["insertBase64"]) == b""  # CONTRACT_312 section 4b
    assert hunks[0]["at"] == len(before)  # CONTRACT_312 section 4b


def raised_line(path, number, old, new):
    """The before line of that number, the same line with the count raised, and the lines before and after."""
    before, after = before_bytes(path).splitlines(), after_bytes(path).splitlines()
    line = before[number - 1]
    return line, re.sub(rb"\b" + old + rb"\b", new, line), before, after


def test_the_number_of_yaml_files_rises_by_one():
    """CONTRACT_312 section 4b: 360 -> 361 in line 169 of tests/test_ci_performance.py."""
    line, raised, before, after = raised_line(CI_PERFORMANCE, 169, b"360", b"361")
    assert re.findall(rb"\b36[01]\b", line) == [b"360"]  # CONTRACT_312 section 4b
    assert (before.count(raised), after.count(raised)) == (0, 1)  # CONTRACT_312 section 4b
    assert after.count(line) == 0  # CONTRACT_312 section 4b


@pytest.mark.parametrize(
    "row, previous",
    [
        # ERRATUM E1 section 2
        (b'    "scripts/validate_met_030.py",', b'    "scripts/validate_met_024.py",'),
        # ERRATUM E1 section 2
        (b'    "tests/test_met_030.py",', b'    "tests/test_met_024.py",'),
    ],
    ids=["validator", "test"],
)
def test_the_closed_list_gains_the_two_rows(row, previous):
    """ERRATUM E1 section 2: each row directly after its MET-024 row."""
    before, after = before_bytes(SECTOR).splitlines(), after_bytes(SECTOR).splitlines()
    assert before.count(row) == 0  # ERRATUM E1 section 2
    assert after.count(row) == 1  # ERRATUM E1 section 2
    assert after[after.index(row) - 1] == previous  # ERRATUM E1 section 2


def test_errata_refuse_an_authored_hunk_on_another_file():
    """CONTRACT_312 section 4b, the stop rule: any other class-other hunk is refused."""
    classes, changed, befores = errata_inputs()
    classes["scripts/validate_met_029.py"][0] = "other"
    # CONTRACT_312 section 4b; the message operator-stated
    assert refusal(head.check_errata, classes, changed, befores) == (
        "MET-030 E3 class-other hunks fall only on the named files"
    )


@pytest.mark.parametrize(
    "path", [ADR_1, ADR_2, CI_PERFORMANCE, LIFECYCLE, SECTOR],
    ids=["adr-1", "adr-2", "ci-performance", "lifecycle", "sector"],
)
def test_errata_refuse_a_named_file_without_its_authored_hunk(path):
    """CONTRACT_312 section 4b and ERRATUM E1 section 2: each named file carries its authored hunk."""
    classes, changed, befores = errata_inputs()
    classes[path] = ["cascade" if name == "other" else name for name in classes[path]]
    # CONTRACT_312 section 4b, ERRATUM E1 section 2; the message operator-stated
    assert refusal(head.check_errata, classes, changed, befores) == (
        f"MET-030 E3 the named file carries its authored hunk: {path}"
    )


@pytest.mark.parametrize("path", ADRS, ids=["adr-1", "adr-2"])
def test_errata_refuse_a_record_hunk_at_byte_0(path):
    """CONTRACT_312 section 4b: a record's hunk stands at the end of the file."""
    classes, changed, befores = errata_inputs()
    changed[path]["reverseHunks"][0]["at"] = 0
    # CONTRACT_312 section 4b; the message operator-stated
    assert refusal(head.check_errata, classes, changed, befores) == (
        f"MET-030 E3 an authored hunk lies at its named lines: {path} hunk 0"
    )


def test_errata_refuse_a_true_before_text_outside_both_spans():
    """ERRATUM E1 section 2: the spans are before lines 794 and 812; a hunk that puts back line 1 lies in neither."""
    classes, changed, befores = errata_inputs()
    lines = befores[SECTOR].splitlines(keepends=True)
    first, replaced = lines[0], b"# another first line\n"
    row = b'    "scripts/validate_met_030.py",\n'
    named = len(b"".join(lines[:793])) + len(replaced) - len(first)
    # Hunk 0 puts back before line 1, at its true place; hunk 1 stands at the start of before line 794.
    changed[SECTOR]["reverseHunks"] = [
        {
            "at": at,
            "removeBase64": base64.b64encode(removed).decode("ascii"),
            "insertBase64": base64.b64encode(inserted).decode("ascii"),
        }
        for at, removed, inserted in ((0, replaced, first), (named, row, b""))
    ]
    classes[SECTOR] = ["other", "other"]
    # ERRATUM E1 section 2; the message operator-stated
    assert refusal(head.check_errata, classes, changed, befores) == (
        f"MET-030 E3 an authored hunk lies at its named lines: {SECTOR} hunk 0"
    )


# Part 5: the YAML, the docs and the rider


def test_allowed_paths_are_the_authority_s_files_and_the_three():
    """CONTRACT_312 section 5: changedFiles, newFiles, the authority, the validator and the packet YAML."""
    authority = head.authority()
    expected = set(authority["changedFiles"]) | set(authority["newFiles"]) | {AUTHORITY, VALIDATOR, PACKET}
    same = sorted(head.safe_load(head.reviewed_bytes(PACKET))["allowedPaths"]) == sorted(expected)
    assert same  # CONTRACT_312 section 5


def test_excluded_names_what_the_step_leaves_alone():
    """CONTRACT_312 section 5: the excluded list."""
    text = " ".join(head.safe_load(head.reviewed_bytes(PACKET))["excluded"])
    names = [
        "predecessor packet YAML", "architecture/taxonomy.yaml", head.SERVICES_PATH, "architecture/repositories.yaml",
        "any ci/ path", "schemas/", "policies/", ".github/", "any other ADR", "the contract files of MET-023 and MET-024",
        "any R01 file", "any graduation", "any guard byte", "install", "the push", "the merge",
    ]
    assert [name for name in names if name not in text] == []  # CONTRACT_312 section 5; MET-030 YAML


def test_the_expected_packet_count_rises_by_one():
    """CONTRACT_312 section 5: EXPECTED_PACKET_COUNT, line 161 of scripts/validate_readiness.py, 343 -> 344."""
    line, raised, before, after = raised_line("scripts/validate_readiness.py", 161, b"343", b"344")
    assert line.startswith(b"EXPECTED_PACKET_COUNT")  # CONTRACT_312 section 5
    assert re.findall(rb"\b34[34]\b", line) == [b"343"]  # CONTRACT_312 section 5
    assert (before.count(raised), after.count(raised)) == (0, 1)  # CONTRACT_312 section 5
    assert after.count(line) == 0  # CONTRACT_312 section 5


def test_the_readme_row():
    """CONTRACT_312 section 5: task-packets/README.md row 344."""
    rows = [line for line in after_bytes("task-packets/README.md").splitlines() if line.startswith(b"| 344 |")]
    assert len(rows) == 1  # CONTRACT_312 section 5; the form operator-stated
    assert b"MET-030" in rows[0].split(b"|")[2]  # CONTRACT_312 section 5; the form operator-stated


def test_the_plan_item():
    """CONTRACT_312 section 5: docs/repositories/00-harness-engineering.md item 186."""
    lines = after_bytes("docs/repositories/00-harness-engineering.md").splitlines()
    starts = [at for at, line in enumerate(lines) if line.startswith(b"186. ")]
    assert len(starts) == 1  # CONTRACT_312 section 5; the form operator-stated
    item = [lines[starts[0]]]
    for line in lines[starts[0] + 1:]:
        if not line.strip() or re.match(rb"\d+\. |#", line):
            break
        item.append(line)
    assert b"MET-030" in b"\n".join(item)  # CONTRACT_312 section 5; operator-stated


def test_the_current_checkpoint():
    """CONTRACT_312 section 5: the current checkpoint of docs/MASTER_DEVELOPMENT_PLAN.md."""
    lines = after_bytes("docs/MASTER_DEVELOPMENT_PLAN.md").splitlines()
    checkpoint = next(line for line in lines if line.startswith(b"## Current checkpoint"))
    assert b"MET-030" in checkpoint  # CONTRACT_312 section 5; the form operator-stated


def rider_places(value):
    """Each (list, row) in a JSON value whose row is the MET-030/packet rider."""
    places = []
    if isinstance(value, list):
        places += [(value, row) for row in value if isinstance(row, dict) and "MET-030/packet" in row.values()]
    for child in value.values() if isinstance(value, dict) else value if isinstance(value, list) else ():
        places += rider_places(child)
    return places


def test_v4_accepts_the_registry_and_refuses_a_second_rider():
    """CONTRACT_312 section 4a: the registry gains one rider, MET-030/packet."""
    head.validate_registry()  # passes: CONTRACT_312 section 4a
    registry = json.loads(head._verified(head.REGISTRY_PATH))
    places = rider_places(registry)
    assert len(places) == 1  # CONTRACT_312 section 4a
    rows, rider = places[0]
    rows.append(copy.deepcopy(rider))
    raw = json.dumps(registry, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
    briefs = {head.PACKET_BRIEF: head._verified(head.PACKET_BRIEF)}
    # CONTRACT_312 section 4a; the message operator-stated
    assert refusal(head.check_registry, raw, briefs) == (
        "the registry differs from the base by exactly the MET-030 packet rider, pinning the generic packet brief"
    )


def base_file_inputs():
    authority = head.authority()
    files = {path: head._verified(path) for path in head.BASE_FILES}
    return files, dict(authority["changedFiles"]), dict(authority["newFiles"])


def test_e2_accepts_the_base_files():
    """MET-030 YAML, contracts: the named earlier files stay unchanged."""
    head.validate_base_files()  # passes: operator-stated


def test_e2_refuses_a_changed_base_file():
    """MET-030 YAML, contracts: a base file keeps its base bytes."""
    files, changed, new = base_file_inputs()
    path = sorted(files)[0]
    files[path] = flipped(files[path], 0)
    # operator-stated
    assert refusal(head.check_base_files, files, changed, new) == "MET-030 E2 the base files equal their base bytes"


def test_e2_refuses_a_base_file_named_as_changed():
    """MET-030 YAML, contracts: no base file is in changedFiles."""
    files, changed, new = base_file_inputs()
    changed[sorted(files)[0]] = copy.deepcopy(changed[ADR_1])
    # operator-stated
    assert refusal(head.check_base_files, files, changed, new) == "MET-030 E2 this step changes no base file"


def test_the_whole_layer_passes(catalog):
    """CONTRACT_312 sections 4a to 4c: every check of the layer holds over the current catalog."""
    head.validate_met_030(dict(catalog))  # passes: CONTRACT_312 section 4c; operator-stated
