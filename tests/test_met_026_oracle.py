"""Non-author D5a tests for MET-026, slot 308 (MODEL-WEIGHTS-POLICY-001 step 2; K = 0).

Owner decision D5a: a contract packet carries tests written outside the candidate by someone
who is not its builder.  These are black-box tests.  Every expected value is a literal taken
from three exported texts only: CONTRACT_308 r0 (sections 1, 2, 3a, 3b, 3c and 4; it rules
where the texts differ), SCOPE-308 r0 and the packet YAML MET-026, or from facts the operator
states about the head's names, arguments and refusal messages (cited "operator-stated").  Each
expected value cites its source on the assert's own line or the line directly above it.

C18, the era-read rule: every repository file is read only through the head's era readers
(head.reviewed_bytes, head._verified and head._bound_read); the single listing is
current_catalog_names(), which lists names and reads no bytes.  The head
scripts/validate_met_026.py is the only repository module loaded.  The record, the README,
the authority, the hunk-class record, the registry, the index docs, the kept files, the
packet YAMLs and the head's constants are fixtures: the subjects of the asserts, never the
source of an expectation.  Paths taken from a fixture's content go to the head as keys only;
a path this file picks from such a list passes the closed-token check first.

Parts: 1, CONTRACT_308 section 3a (the record); 2, section 3b (the README); 3, section 3c
(the kept files); 4, sections 1 and 4 (the head and its authority).
"""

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

_HEAD_SPEC = importlib.util.spec_from_file_location("validate_met_026", ROOT / "scripts" / "validate_met_026.py")
head = importlib.util.module_from_spec(_HEAD_SPEC)
_HEAD_SPEC.loader.exec_module(head)


# ---- Expected values, each with its source -------------------------------------------------

# CONTRACT_308 section 3; operator-stated (PACKET_FILES): the two changed files
RECORD = "architecture/model-weights-v2/record.json"
README = "architecture/model-weights-v2/README.md"
CHANGED_MEMBERS = (README, RECORD)
# operator-stated (the three index docs of INDEX_BEFORE_SHA256); CONTRACT_308 section 5
INDEX_DOCS = (
    "docs/MASTER_DEVELOPMENT_PLAN.md",
    "docs/repositories/00-harness-engineering.md",
    "task-packets/README.md",
)
# CONTRACT_308 section 3c; operator-stated (KEPT_SHA256): v1's five files and v2's four kept files
KEPT_NINE = (
    "architecture/model-weights/record.json",
    "architecture/model-weights/schema.json",
    "architecture/model-weights/vectors.json",
    "scripts/validate_model_weights.py",
    "tests/test_model_weights.py",
    "architecture/model-weights-v2/schema.json",
    "architecture/model-weights-v2/vectors.json",
    "scripts/validate_model_weights_v2.py",
    "tests/test_model_weights_v2.py",
)
# CONTRACT_308 section 4 (the authority's newFiles hold the head test and the slot's hunk-class record)
HEAD_TEST = "tests/test_met_026.py"
HUNK_LEDGER = "architecture/chain-checkpoint/hunk-classes/308.json"
# CONTRACT_308 section 1 (C(307) = 336 base packets, K = 0); MET-026 YAML (predecessors MET-025)
BASELINE_COUNT = 336
HEAD_PACKET = "MET-026"
PREDECESSOR = "MET-025"

# CONTRACT_308 section 3a (schemaVersion kept; recordVersion 2 to 3; twelve rows)
SCHEMA_VERSION = "planeon.internal.model-weights/v2"
RECORD_VERSION = 3
ROW_COUNT = 12
# CONTRACT_308 section 3a (rows 1-11: the listed files per row, in row order)
ROW_FILE_COUNTS = (5, 37, 2, 4, 11, 102, 163, 163, 93, 10, 61)
# CONTRACT_308 section 3a (row 12: one GGUF file of 5,027,783,488 B; contextTokens 32768)
ROW12_FILE_BYTES = 5_027_783_488
ROW12_CONTEXT_TOKENS = 32768
# CONTRACT_308 sections 3a and 3b (row 12 is qwen3-8b-gguf-cpu, the GGUF row)
ROW12_ID = "qwen3-8b-gguf-cpu"
# CONTRACT_308 section 3a (totals: 652 files, 3,921,530,216,962 B; PINNED rows 12; nullValues 43)
TOTAL_FILES = 652
TOTAL_BYTES = 3_921_530_216_962
PINNED_ROWS = 12
NULL_VALUE_COUNT = 43
# CONTRACT_308 section 1 (the null kinds NOT_A_READ, READ_NOT_STATED and UNREAD)
NULL_KINDS = ("NOT_A_READ", "READ_NOT_STATED", "UNREAD")
# CONTRACT_308 section 3a (the trace: sha256 64 lowercase hex, commits 40 hex)
HEX64 = re.compile(r"[0-9a-f]{64}")
HEX40 = re.compile(r"[0-9a-f]{40}")

# CONTRACT_308 section 3b (58 lines; the sections in order; the preamble's base headings)
README_LINES = 58
SECTIONS = ("## What v2 adds", "## Values written by MET-026", "## Gaps stated")
# CONTRACT_308 section 3b (E1, l.5 as 4d, verbatim)
E1_SENTENCE = (
    "The record holds v1's twelve rows; since MET-026 it is record version 3 and carries the weights values,"
    " which v1 does not."
)
# CONTRACT_308 section 3b (E2: the two lines in this contract's words, verbatim)
DECLARED_LINE = (
    "Each `weights.files` entry's `sha256` and `bytes` are the values its repository declares for the file"
    " at the row's pinned commit (`release.commit`)."
)
LAYOUTS_LINE = (
    "mistral-small-3.2-24b-instruct-2506 and mistral-large-instruct-2411 publish their weights in two layouts,"
    " consolidated files and sharded model files; `weights.files` lists both layouts whole."
)
# CONTRACT_308 section 3b (E2: 4c's checker clause, quoted verbatim)
CHECKER_SENTENCE = "The checker asks 64 hex of a set digest and does not compare outputDigest with the listed file."
# CONTRACT_308 section 3b (E2: 4c's two sentences, given there in short; their named tokens)
OUTPUT_DIGEST_TOKENS = ("outputDigest", "sha256", "GGUF", ROW12_ID)
INPUT_DIGEST_TOKENS = ("inputDigest", "READ_NOT_STATED")
# CONTRACT_308 section 3b (E3: the closing sentence, verbatim)
CLOSING_SENTENCE = (
    "An empty value is never cleared: a null restriction field yields no allowing outcome, and a served row"
    " holds no null (the schema's candidateNullRule)."
)
# CONTRACT_308 section 3b (E3: 4b's three bold gap bullets in order, each row with its UNREAD fields)
GAP_BULLETS = (
    ("gemma-3-4b-it", "modelCard.sha256", "trainingDataStatement", "languages", "contextTokens", "UNREAD"),
    ("nvidia-nemotron-nano-9b-v2", "useRestrictions", "UNREAD"),
    ("mistral-small-3.2-24b-instruct-2506", "licence.restrictions", "UNREAD"),
)

# operator-stated: the head's refusal messages, quoted whole
MSG_CATALOG = "unexpected packet addition or loss"
MSG_V1_TWO = "MET-026 V1 the packet files are exactly the two"
MSG_V1_DIGEST = "MET-026 V1 a packet file's bytes equal its pinned digest: "
MSG_E1_TWO = "MET-026 E1 the two changed files"
MSG_E1_REVIEWED = "MET-026 E1 the changed files' bytes are the reviewed ones"
MSG_E1_BEFORE = "MET-026 E1 the changed files' before bytes are the base's"
MSG_E1_INDEX_BEFORE = "MET-026 E1 the index docs' before bytes are the base's"
MSG_E1_INDEX_AFTER = "MET-026 E1 the index docs' after bytes are the reviewed ones"
MSG_E1_KEPT = "MET-026 E1 v1's five files and v2's four kept files are unchanged"
MSG_E2_BASE = "MET-026 E2 the base files equal their base bytes"
MSG_E2_CHANGED = "MET-026 E2 this step changes no base file"
MSG_E3_OTHER = "MET-026 E3 class-other hunks fall only on the named files"
MSG_V4_RIDER = (
    "the registry differs from the base by exactly the MET-026 packet rider, pinning the generic packet brief"
)
MSG_V6_CONTEXT = "MET-026 V6 the hunk-class record's context is this step's names"
# operator-stated: each check's validate_* over the era inputs (no V5 at K = 0)
VALIDATORS = (
    "validate_packet_files",
    "validate_model_weights_values",
    "validate_base_files",
    "validate_errata",
    "validate_registry",
    "validate_hunk_record",
)
# operator-stated: at K = 0 the hunk-class record's hunkClassContext holds steps [1, 1] and countPairs []
K0_STEPS = [1, 1]
K0_COUNT_PAIRS = []
# CONTRACT_308 section 4 (a hunk outside the index records and the count forms is class "other")
OTHER_CLASS = "other"
# CONTRACT_308 section 5 (the rider's series)
RIDER_SERIES = "MET-026/packet"

# The closed-token form, built from parts and never typed whole: a hit is skipped, never named.
_CLOSED_TOKEN = re.compile(r"(?:^|[_./-])" + "w" + "0" + "[34]" + r"(?:[_./-]|$)", re.IGNORECASE)


# ---- Helpers (plain data only) -------------------------------------------------------------


def current_catalog_names():
    """The current catalog's names: the sorted stems of the YAML names in task-packets/."""
    return sorted(path.stem for path in (head.ROOT / "task-packets").glob("*.yaml"))


def _fold(text):
    """Whitespace folded to single spaces."""
    return " ".join(text.split())


def _flip(raw):
    """The same bytes with the first byte changed."""
    changed = bytearray(raw)
    changed[0] ^= 0x01
    return bytes(changed)


def _refusal(call, *args):
    """The message of the ValueError the call raises (the head's require)."""
    with pytest.raises(ValueError) as info:
        call(*args)
    return str(info.value)


def _first_open(paths):
    """The first sorted path that passes the closed-token check; hits are skipped, never named."""
    return sorted(path for path in paths if not _CLOSED_TOKEN.search(path))[0]


def _rows(record):
    """The record's one list of rows (each row holds a weights member)."""
    lists = [
        value
        for value in record.values()
        if isinstance(value, list) and value and all(isinstance(row, dict) and "weights" in row for row in value)
    ]
    return lists[0] if len(lists) == 1 else []


def _values_under(node, key):
    """Every value stored under key anywhere in a parsed JSON tree."""
    found = []
    stack = [node]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for name, value in item.items():
                if name == key:
                    found.append(value)
                stack.append(value)
        elif isinstance(item, list):
            stack.extend(item)
    return found


def _positive_int(value):
    """True for a positive integer (a bool is not one)."""
    return type(value) is int and value > 0


def _null_kinds(record, row_id, field_word):
    """The null kinds of the nullValues entries naming row_id and a field holding field_word."""
    kinds = []
    for entry in record["nullValues"]:
        texts = [value for value in entry.values() if isinstance(value, str)]
        if row_id in texts and any(field_word in text for text in texts):
            kinds.append(sorted(text for text in texts if text in NULL_KINDS))
    return kinds


def _section(lines, heading):
    """The lines under a '## ' heading, up to the next '## ' heading."""
    start = lines.index(heading) + 1
    stop = next((index for index in range(start, len(lines)) if lines[index].startswith("## ")), len(lines))
    return lines[start:stop]


def _bullet_spans(lines):
    """Each Markdown bullet as (first line, end line exclusive); a blank line or heading ends one."""
    spans = []
    first = None
    for index, line in enumerate(lines):
        if line.startswith(("- ", "* ")):
            if first is not None:
                spans.append((first, index))
            first = index
        elif first is not None and (not line.strip() or line.startswith("#")):
            spans.append((first, index))
            first = None
    if first is not None:
        spans.append((first, len(lines)))
    return spans


def _span_text(lines, span):
    """A bullet's text, whitespace folded."""
    return _fold(" ".join(lines[span[0]:span[1]]))


def _redump(raw, value):
    """value in the JSON form that reproduces raw's own bytes (two-space indent if none does)."""
    original = json.loads(raw)
    for indent in (2, None, 4, 1):
        for separators in (None, (",", ":")):
            for ensure_ascii in (True, False):
                text = json.dumps(original, indent=indent, separators=separators, ensure_ascii=ensure_ascii)
                for tail in ("\n", ""):
                    if (text + tail).encode("utf-8") == raw:
                        form = json.dumps(value, indent=indent, separators=separators, ensure_ascii=ensure_ascii)
                        return (form + tail).encode("utf-8")
    return (json.dumps(value, indent=2) + "\n").encode("utf-8")


def _as_other(value):
    """Every string leaf of a hunk-class value set to the class "other"."""
    if isinstance(value, str):
        return OTHER_CLASS
    if isinstance(value, list):
        return [_as_other(item) for item in value]
    if isinstance(value, dict):
        return {name: _as_other(item) for name, item in value.items()}
    return value


def _with_extra_rider(raw):
    """The registry's bytes with one more copy of its MET-026/packet rider entry."""
    registry = json.loads(raw)
    direct = []
    nested = []
    stack = [registry]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            stack.extend(node.values())
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, str) and RIDER_SERIES in item:
                    direct.append((node, item))
                elif isinstance(item, dict):
                    if any(isinstance(value, str) and RIDER_SERIES in value for value in item.values()):
                        direct.append((node, item))
                    elif RIDER_SERIES in json.dumps(item):
                        nested.append((node, item))
            stack.extend(node)
    holder, entry = direct[0] if direct else nested[-1]
    holder.append(copy.deepcopy(entry))
    return _redump(raw, registry)


def _e1_refusal(members, member_before, before, after, kept):
    """E1's refusal message over the five plain-data maps."""
    return _refusal(head.check_model_weights_values, members, member_before, before, after, kept)


def _base_inputs():
    """E2's inputs: the base files through _verified, the authority's changedFiles and newFiles."""
    files = {path: head._verified(path) for path in head.BASE_FILES}
    authority = head.authority()
    return files, authority["changedFiles"], authority["newFiles"]


# ---- Fixtures ------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def record():
    """v2's record through the head's era reader."""
    return json.loads(head._verified(RECORD))


@pytest.fixture(scope="module")
def rows(record):
    """The record's rows, in row order."""
    return _rows(record)


@pytest.fixture(scope="module")
def readme_lines():
    """v2's README through the head's era reader, as lines."""
    return head._verified(README).decode("utf-8").splitlines()


@pytest.fixture(scope="module")
def catalog():
    """The current catalog: each helper name to its YAML parsed through the head's safe_load."""
    return {
        name: head.safe_load(head.reviewed_bytes(f"task-packets/{name}.yaml")) for name in current_catalog_names()
    }


@pytest.fixture(scope="module")
def e1_inputs():
    """E1's five maps, built from the live era bytes as the operator states them."""
    members = {path: head._verified(path) for path in head.PACKET_FILES}
    member_before = {path: head._undo_this_layer(path, members[path]) for path in members}
    after = {path: head.reviewed_bytes(path) for path in head.INDEX_BEFORE_SHA256}
    before = {path: head._undo_this_layer(path, after[path]) for path in after}
    kept = {path: head._bound_read(path, head.KEPT_SHA256[path]) for path in head.KEPT_SHA256}
    return members, member_before, before, after, kept


# ---- Part 1: CONTRACT_308 section 3a, the record -------------------------------------------


def test_record_version_and_twelve_rows(record, rows):
    """CONTRACT_308 section 3a: schemaVersion kept, recordVersion 2 to 3, twelve rows."""
    assert record["schemaVersion"] == SCHEMA_VERSION  # CONTRACT_308 section 3a
    assert record["recordVersion"] == RECORD_VERSION  # CONTRACT_308 section 3a
    assert len(rows) == ROW_COUNT  # CONTRACT_308 section 3a


@pytest.mark.parametrize("number, file_count", list(enumerate(ROW_FILE_COUNTS, start=1)))
def test_rows_one_to_eleven_carry_the_weights_values(rows, number, file_count):
    """CONTRACT_308 section 3a (rows 1-11): SAFETENSORS, PINNED, the listed files, the tokenizer."""
    row = rows[number - 1]
    weights = row["weights"]
    files = weights["files"]
    odd_entries = sum(1 for entry in files if sorted(entry) != ["bytes", "path", "sha256"])
    tokenizer = row["tokenizer"]
    assert weights["format"] == "SAFETENSORS"  # CONTRACT_308 section 3a
    assert weights["digestStatus"] == "PINNED"  # CONTRACT_308 section 3a
    assert len(files) == file_count  # CONTRACT_308 section 3a (files per row, in row order)
    assert odd_entries == 0  # CONTRACT_308 section 3a (each entry exactly {path, sha256, bytes})
    assert sorted(tokenizer) == ["embeddedInWeights", "path", "sha256"]  # CONTRACT_308 section 3a
    assert tokenizer["embeddedInWeights"] is False  # CONTRACT_308 section 3a


def test_row_twelve_carries_its_values(record, rows):
    """CONTRACT_308 section 3a (row 12): the GGUF file, PINNED, NOT_STATED, 32768 and the two digests."""
    row = rows[ROW_COUNT - 1]
    weights = row["weights"]
    files = weights["files"]
    statement = row["trainingDataStatement"]
    states = list(statement.values()) if isinstance(statement, dict) else [statement]
    quantization = row["quantization"]
    assert len(files) == 1  # CONTRACT_308 section 3a (one GGUF file)
    assert files[0]["bytes"] == ROW12_FILE_BYTES  # CONTRACT_308 section 3a
    assert files[0]["path"].lower().endswith(".gguf")  # CONTRACT_308 section 3a (a GGUF file)
    assert weights["digestStatus"] == "PINNED"  # CONTRACT_308 section 3a
    assert "NOT_STATED" in states  # CONTRACT_308 section 3a (trainingDataStatement NOT_STATED)
    assert row["contextTokens"] == ROW12_CONTEXT_TOKENS  # CONTRACT_308 section 3a
    assert quantization["outputDigest"] == files[0]["sha256"]  # CONTRACT_308 section 3a (the owner's S4)
    assert quantization["inputDigest"] is None  # CONTRACT_308 section 3a (inputDigest stays null)
    kinds = _null_kinds(record, ROW12_ID, "inputDigest")
    assert kinds == [["READ_NOT_STATED"]]  # CONTRACT_308 section 3a (its kind UNREAD -> READ_NOT_STATED)


def test_record_totals(record, rows):
    """CONTRACT_308 section 3a (totals): files, bytes, PINNED rows, nullValues, consumers."""
    file_total = sum(len(row["weights"]["files"]) for row in rows)
    byte_total = sum(entry["bytes"] for row in rows for entry in row["weights"]["files"])
    pinned = sum(1 for row in rows if row["weights"]["digestStatus"] == "PINNED")
    null_total = len(record["nullValues"])
    licence_id_nulls = sum(1 for entry in record["nullValues"] if "licenceId" in json.dumps(entry))
    assert file_total == TOTAL_FILES  # CONTRACT_308 section 3a
    assert byte_total == TOTAL_BYTES  # CONTRACT_308 section 3a
    assert pinned == PINNED_ROWS  # CONTRACT_308 section 3a (PINNED rows 0 to 12)
    assert null_total == NULL_VALUE_COUNT  # CONTRACT_308 section 3a (nullValues 72 to 43)
    assert licence_id_nulls == 0  # CONTRACT_308 section 3a (no licenceId null listed)
    assert record["consumers"] == []  # CONTRACT_308 section 3a (consumers [])


def test_record_value_forms(record, rows):
    """CONTRACT_308 section 3a (the trace): hex digests, positive bytes, 40-hex commits, one path per release."""
    set_digests = [value for value in _values_under(record, "sha256") if value is not None]
    bad_digests = sum(1 for value in set_digests if not (isinstance(value, str) and HEX64.fullmatch(value)))
    file_entries = [entry for row in rows for entry in row["weights"]["files"]]
    bad_file_digests = sum(
        1 for entry in file_entries if not (isinstance(entry["sha256"], str) and HEX64.fullmatch(entry["sha256"]))
    )
    bad_file_sizes = sum(1 for entry in file_entries if not _positive_int(entry["bytes"]))
    bad_sizes = sum(1 for value in _values_under(record, "bytes") if value is not None and not _positive_int(value))
    commits = [row["release"]["commit"] for row in rows]
    bad_commits = sum(1 for commit in commits if not (isinstance(commit, str) and HEX40.fullmatch(commit)))
    repeated = sum(
        1 for row in rows if len({entry["path"] for entry in row["weights"]["files"]}) != len(row["weights"]["files"])
    )
    assert bad_digests == 0  # CONTRACT_308 section 3a (every set sha256 64 lowercase hex)
    assert bad_file_digests == 0  # CONTRACT_308 section 3a (every listed file's sha256 64 lowercase hex)
    assert bad_file_sizes == 0  # CONTRACT_308 section 3a; SCOPE-308 r0 (file bytes positive integers)
    assert bad_sizes == 0  # CONTRACT_308 section 3a (bytes positive integers)
    assert bad_commits == 0  # CONTRACT_308 section 3a (commits 40 hex)
    assert repeated == 0  # CONTRACT_308 section 3a (#270's rule: 0 paths twice in a release)


# ---- Part 2: CONTRACT_308 section 3b, the README -------------------------------------------


def test_readme_line_count(readme_lines):
    """CONTRACT_308 section 3b: the planned README's line count."""
    assert len(readme_lines) == README_LINES  # CONTRACT_308 section 3b (58 lines)


def test_readme_sections_in_order(readme_lines):
    """CONTRACT_308 section 3b: the sections in order, the new one between the two base sections."""
    headings = [line for line in readme_lines if line.startswith("## ")]
    assert headings == list(SECTIONS)  # CONTRACT_308 section 3b (sections in order)


def test_readme_line_five_holds_the_reworded_sentence(readme_lines):
    """CONTRACT_308 section 3b (E1): l.5 as 4d, verbatim, whitespace folded."""
    line_five = _fold(readme_lines[4])
    lines_five_six = _fold(readme_lines[4] + " " + readme_lines[5])
    start = lines_five_six.find(E1_SENTENCE)
    begins_on_five = 0 <= start < len(line_five)
    assert begins_on_five  # CONTRACT_308 section 3b (E1's sentence begins on l.5 and stands whole)


def test_readme_values_section_holds_its_four_bullets(readme_lines):
    """CONTRACT_308 section 3b (E2): "Values written by MET-026" holds 4c's two sentences and the two lines."""
    section = _section(readme_lines, SECTIONS[1])
    texts = [_span_text(section, span) for span in _bullet_spans(section)]
    declared = sum(1 for text in texts if DECLARED_LINE in text)
    layouts = sum(1 for text in texts if LAYOUTS_LINE in text)
    output_digest = sum(1 for text in texts if all(token in text for token in OUTPUT_DIGEST_TOKENS))
    input_digest = sum(1 for text in texts if all(token in text for token in INPUT_DIGEST_TOKENS))
    checker = sum(1 for text in texts if CHECKER_SENTENCE in text)
    assert len(texts) == 4  # CONTRACT_308 section 3b (four bullets)
    assert declared == 1  # CONTRACT_308 section 3b (the declared-digest line, verbatim)
    assert layouts == 1  # CONTRACT_308 section 3b (the two-layouts line, verbatim)
    assert output_digest >= 1  # CONTRACT_308 section 3b (4c: outputDigest is the GGUF file's sha256)
    assert input_digest >= 1  # CONTRACT_308 section 3b (4c: inputDigest stays null, READ_NOT_STATED)
    assert checker == 1  # CONTRACT_308 section 3b (4c's checker clause, verbatim)


def test_readme_gap_reasons_and_closing_sentence(readme_lines):
    """CONTRACT_308 section 3b (E3): three gap bullets after the T10 bullet, a blank line, the closing sentence."""
    section = _section(readme_lines, SECTIONS[2])
    spans = _bullet_spans(section)
    texts = [_span_text(section, span) for span in spans]
    t10 = next(index for index, text in enumerate(texts) if re.search(r"\bT10\b", text))
    gaps = spans[t10 + 1:t10 + 4]
    assert len(gaps) == len(GAP_BULLETS)  # CONTRACT_308 section 3b (4b's three bullets after the T10 bullet)
    for span, tokens in zip(gaps, GAP_BULLETS):
        bold = section[span[0]].startswith(("- **", "* **"))
        missing = [token for token in tokens if token not in _span_text(section, span)]
        assert bold  # CONTRACT_308 section 3b (bold bullets)
        assert missing == []  # CONTRACT_308 section 3b (each gap bullet's row and its UNREAD fields)
    after = gaps[-1][1]
    stop = next((index for index in range(after + 1, len(section)) if not section[index].strip()), len(section))
    blank = section[after].strip() == ""
    closing = _fold(" ".join(section[after + 1:stop]))
    assert blank  # CONTRACT_308 section 3b (a blank line)
    assert closing == CLOSING_SENTENCE  # CONTRACT_308 section 3b (the closing sentence, verbatim)


# ---- Part 3: CONTRACT_308 section 3c, the kept files ---------------------------------------


def test_kept_sha256_names_exactly_the_nine():
    """CONTRACT_308 section 3c: KEPT_SHA256 names v1's five files and v2's four kept files, no other."""
    names = set(head.KEPT_SHA256)
    unexpected = len(names - set(KEPT_NINE))
    absent = sorted(set(KEPT_NINE) - names)
    assert unexpected == 0  # CONTRACT_308 section 3c (nine files, no other)
    assert absent == []  # CONTRACT_308 section 3c (v1's five, v2's four)


def test_e1_passes_over_the_live_kept_bytes(e1_inputs):
    """CONTRACT_308 section 3c: E1 accepts the live kept bytes (v1 byte-equal, v2's four unchanged)."""
    head.check_model_weights_values(*e1_inputs)


@pytest.mark.parametrize("path", KEPT_NINE)
def test_e1_refuses_one_changed_kept_byte(e1_inputs, path):
    """CONTRACT_308 section 3c: one changed byte of one kept file is refused with E1's message."""
    members, member_before, before, after, kept = e1_inputs
    kept = dict(kept)
    kept[path] = _flip(kept[path])
    matched = _e1_refusal(members, member_before, before, after, kept) == MSG_E1_KEPT  # operator-stated
    assert matched  # operator-stated


# ---- Part 4: CONTRACT_308 sections 1 and 4, the head and its authority ---------------------


def test_authority_holds_the_k0_form():
    """CONTRACT_308 sections 1 and 4: the authority's K = 0 form, its packet, baseline and file keys."""
    authority = head.authority()
    has_product_packets = "productPackets" in authority
    has_product_comparators = "productComparators" in authority
    packet = authority["authorityPacket"]
    baseline = authority["baselinePackets"]
    baseline_size = len(baseline)
    head_in_baseline = HEAD_PACKET in baseline
    predecessor_in_baseline = PREDECESSOR in baseline
    absent_new = sorted({HEAD_TEST, HUNK_LEDGER} - set(authority["newFiles"]))
    absent_changed = sorted(set(CHANGED_MEMBERS + INDEX_DOCS) - set(authority["changedFiles"]))
    assert has_product_packets is False  # CONTRACT_308 section 1 (K = 0: no productPackets)
    assert has_product_comparators is False  # CONTRACT_308 section 1 (K = 0: no comparator walk)
    assert packet == HEAD_PACKET  # operator-stated; MET-026 YAML
    assert baseline_size == BASELINE_COUNT  # CONTRACT_308 section 1 (the 336 YAMLs at the base)
    assert head_in_baseline is False  # CONTRACT_308 section 1 (MET-026 is the head, not a base packet)
    assert predecessor_in_baseline is True  # MET-026 YAML (336 packets including MET-025)
    assert absent_new == []  # CONTRACT_308 section 4 (newFiles: the head test and hunk-classes/308.json)
    assert absent_changed == []  # CONTRACT_308 section 4 (changedFiles: the two members and the index docs)


def test_historical_catalog_peels_to_the_baseline(catalog):
    """CONTRACT_308 sections 1 and 4: the current catalog peels to the authority's baselinePackets ids."""
    era = head.historical_catalog(copy.deepcopy(catalog))
    baseline = head.authority()["baselinePackets"]
    differing = len(set(era) ^ set(baseline))
    assert differing == 0  # operator-stated (the era catalog is the authority's baselinePackets ids)


def test_historical_catalog_refuses_one_id_less(catalog):
    """CONTRACT_308 section 1: the current catalog less one id is refused with its message."""
    less = {name: copy.deepcopy(payload) for name, payload in catalog.items() if name != PREDECESSOR}
    matched = _refusal(head.historical_catalog, less) == MSG_CATALOG  # operator-stated
    assert matched  # operator-stated


@pytest.mark.parametrize("name", VALIDATORS)
def test_each_check_passes_on_the_live_inputs(name):
    """CONTRACT_308 section 4: each check's validate_* passes on the live era inputs."""
    getattr(head, name)()


def test_validate_met_026_passes_on_the_current_catalog(catalog):
    """CONTRACT_308 section 4: validate_met_026 passes given the current catalog."""
    head.validate_met_026(copy.deepcopy(catalog))


@pytest.mark.parametrize("path", CHANGED_MEMBERS)
def test_v1_refuses_a_changed_packet_file_byte(path):
    """CONTRACT_308 section 4 (V1): a packet file's changed byte is refused with its message."""
    files = {member: head._verified(member) for member in head.PACKET_FILES}
    files[path] = _flip(files[path])
    expected = MSG_V1_DIGEST + path  # operator-stated
    matched = _refusal(head.check_packet_files, files) == expected  # operator-stated
    assert matched  # operator-stated


@pytest.mark.parametrize("path", CHANGED_MEMBERS)
def test_v1_refuses_a_missing_packet_file(path):
    """CONTRACT_308 section 4 (V1): a missing packet file is refused with its message."""
    files = {member: head._verified(member) for member in head.PACKET_FILES if member != path}
    matched = _refusal(head.check_packet_files, files) == MSG_V1_TWO  # operator-stated
    assert matched  # operator-stated


@pytest.mark.parametrize("path", CHANGED_MEMBERS)
def test_e1_refuses_a_missing_changed_file(e1_inputs, path):
    """CONTRACT_308 section 4 (E1): a changed file missing is refused with its message."""
    members, member_before, before, after, kept = e1_inputs
    members = {name: raw for name, raw in members.items() if name != path}
    matched = _e1_refusal(members, member_before, before, after, kept) == MSG_E1_TWO  # operator-stated
    assert matched  # operator-stated


@pytest.mark.parametrize("path", CHANGED_MEMBERS)
def test_e1_refuses_a_changed_member_byte(e1_inputs, path):
    """CONTRACT_308 section 4 (E1): a changed file's byte changed (its before kept) is refused."""
    members, member_before, before, after, kept = e1_inputs
    members = dict(members)
    members[path] = _flip(members[path])
    matched = _e1_refusal(members, member_before, before, after, kept) == MSG_E1_REVIEWED  # operator-stated
    assert matched  # operator-stated


@pytest.mark.parametrize("path", CHANGED_MEMBERS)
def test_e1_refuses_a_member_before_that_is_not_the_base(e1_inputs, path):
    """CONTRACT_308 section 4 (E1): a changed file's before that is not the base's is refused."""
    members, member_before, before, after, kept = e1_inputs
    member_before = dict(member_before)
    member_before[path] = _flip(member_before[path])
    matched = _e1_refusal(members, member_before, before, after, kept) == MSG_E1_BEFORE  # operator-stated
    assert matched  # operator-stated


@pytest.mark.parametrize("path", INDEX_DOCS)
def test_e1_refuses_an_index_before_that_is_not_the_base(e1_inputs, path):
    """CONTRACT_308 section 4 (E1): an index doc's before that is not the base's is refused."""
    members, member_before, before, after, kept = e1_inputs
    before = dict(before)
    before[path] = _flip(before[path])
    matched = _e1_refusal(members, member_before, before, after, kept) == MSG_E1_INDEX_BEFORE  # operator-stated
    assert matched  # operator-stated


@pytest.mark.parametrize("path", INDEX_DOCS)
def test_e1_refuses_a_changed_index_after(e1_inputs, path):
    """CONTRACT_308 section 4 (E1): an index doc's after changed (its before kept) is refused."""
    members, member_before, before, after, kept = e1_inputs
    after = dict(after)
    after[path] = _flip(after[path])
    matched = _e1_refusal(members, member_before, before, after, kept) == MSG_E1_INDEX_AFTER  # operator-stated
    assert matched  # operator-stated


def test_e2_refuses_a_changed_base_byte():
    """CONTRACT_308 section 4 (E2): a base file's changed byte is refused with its message."""
    files, changed, new = _base_inputs()
    target = _first_open(files)
    files[target] = _flip(files[target])
    matched = _refusal(head.check_base_files, files, changed, new) == MSG_E2_BASE  # operator-stated
    assert matched  # operator-stated


def test_e2_refuses_a_base_file_named_in_changed():
    """CONTRACT_308 section 4 (E2): a base file named in changedFiles is refused with its message."""
    files, changed, new = _base_inputs()
    target = _first_open(files)
    changed = dict(changed)
    changed[target] = copy.deepcopy(changed[RECORD])
    matched = _refusal(head.check_base_files, files, changed, new) == MSG_E2_CHANGED  # operator-stated
    assert matched  # operator-stated


def test_e3_refuses_an_other_class_outside_the_errata_lines():
    """CONTRACT_308 section 4 (E3): an "other" class on a changed file outside ERRATA_LINES is refused."""
    changed = head.authority()["changedFiles"]
    classes = json.loads(head.reviewed_bytes(head.HUNK_RECORD_PATH))["classes"]
    befores = {
        path: head._undo_this_layer(path, head.reviewed_bytes(path)) for path in head.ERRATA_LINES if path in changed
    }
    target = _first_open(path for path in classes if path in changed and path not in head.ERRATA_LINES)
    mutated = copy.deepcopy(classes)
    mutated[target] = _as_other(mutated[target])
    matched = _refusal(head.check_errata, mutated, changed, befores) == MSG_E3_OTHER  # operator-stated
    assert matched  # operator-stated


def test_v4_refuses_one_more_rider():
    """CONTRACT_308 section 5 and section 4 (V4): a registry with one more MET-026/packet rider is refused."""
    raw = head._verified(head.REGISTRY_PATH)
    briefs = {head.PACKET_BRIEF: head._verified(head.PACKET_BRIEF)}
    mutated = _with_extra_rider(raw)
    matched = _refusal(head.check_registry, mutated, briefs) == MSG_V4_RIDER  # operator-stated
    assert matched  # operator-stated


def test_v6_context_is_the_k0_steps_and_count_pairs():
    """CONTRACT_308 sections 1 and 4 (V6): the hunk-class record's context holds K = 0's steps and countPairs."""
    context = json.loads(head.reviewed_bytes(head.HUNK_RECORD_PATH))["hunkClassContext"]
    steps = context["steps"]
    count_pairs = context["countPairs"]
    assert steps == K0_STEPS  # operator-stated; CONTRACT_308 section 1 (K = 0)
    assert count_pairs == K0_COUNT_PAIRS  # operator-stated; CONTRACT_308 section 1 (K = 0)


def test_v6_refuses_changed_steps():
    """CONTRACT_308 section 4 (V6): the hunk-class record with its steps changed is refused with its message."""
    raw = head.reviewed_bytes(head.HUNK_RECORD_PATH)
    ledger = json.loads(raw)
    authority = head.authority()
    changed = authority["changedFiles"]
    afters = {path: head.reviewed_bytes(path) for path in changed}
    classify = head._era_rule(head.READER_PATH, head.READER_NAME).classify
    context = head._v24_context(authority, ledger["hunkClassContext"])
    mutated = copy.deepcopy(ledger)
    mutated["hunkClassContext"]["steps"] = [1, 2]
    changed_raw = _redump(raw, mutated)
    outcome = _refusal(head.check_hunk_record, changed_raw, changed, afters, classify, context, head.HUNK_RULE_SHA256)
    matched = outcome == MSG_V6_CONTEXT  # operator-stated
    assert matched  # operator-stated
