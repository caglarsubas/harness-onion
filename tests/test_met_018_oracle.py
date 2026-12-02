"""D5a non-author tests for MET-018 (slot 300), one part per member, then the head.

Owner decision D5a: a contract packet carries tests written outside the candidate by
someone who is not its builder. These are black-box tests. Every expected value is a
literal taken from the CN texts the operator exported (CONTRACT_300 r4; SCOPE-300 r1;
the issue notes 266 r1 and 267 r1; K2's YAML CTRL-CLOSURE-001 r3; its DESIGN-NOTE rev 3;
its DRYRUN r1; EXEMPTION-DELTA-300 r0; the masked MET-018 YAML) or from the facts the
operator stated, and each assert cites its source on its own line or the line above.

C18: every repository file is read only through the head's era reader
``head.reviewed_bytes``; the one listing is ``current_catalog_names`` (names only).
The repository files these tests read at run time are fixtures, never expectations.
The head ``scripts/validate_met_018.py`` is the only repository module loaded, by file
path, into a fresh module object.
"""

from __future__ import annotations

import copy
import functools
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


def _load_head():
    spec = importlib.util.spec_from_file_location(
        "met_018_d5a_head", ROOT / "scripts" / "validate_met_018.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


head = _load_head()

K2 = "CTRL-CLOSURE-001"
K2_YAML = "task-packets/CTRL-CLOSURE-001.yaml"
K2_SHA256 = "af5e87199e964d6063bec1dc97c121fb5b6fc32249debc3e2fd08b21981e2776"
COMPARATOR = "CTRL-TRANSPORT-002A"
COMPARATOR_YAML = "task-packets/CTRL-TRANSPORT-002A.yaml"
COMPARATOR_SHA256 = "b189824cc10125ac8eff0da2157a29912b0e5ef5d6e61e86e83d673055979e2b"
CONTROL_PLANE = "mas-harness-control-plane"
OWNERSHIP_FILE = "scripts/validate_packet_ownership.py"
OWNERSHIP_TEST = "tests/test_ctrl_closure_ownership.py"
V1_VECTORS = "architecture/redteam-fixtures/vectors.json"
V1_RECORD = "architecture/redteam-fixtures/record.json"
V1_BASE_FILES = (
    "scripts/redteam_fixtures.py",
    "architecture/redteam-fixtures/record.json",
    "architecture/redteam-fixtures/schema.json",
    "architecture/redteam-fixtures/vectors.json",
)
M1_FILES = (
    "scripts/redteam_fixtures_v2.py",
    "scripts/validate_redteam_fixtures_v2.py",
    "architecture/redteam-fixtures-v2/vectors.json",
    "tests/test_redteam_fixtures_v2.py",
)
CLOSURE_SOURCES = (
    "CTRL-003",
    "CTRL-004",
    "CTRL-005",
    "CTRL-006",
    "CTRL-007",
    "CTRL-FIX-002",
    "CTRL-FIX-003",
    "CTRL-TRANSPORT-002A",
)
# K2 YAML line 23, in order.
K2_TARGETS = (
    "transport-bootstrap",
    "zero-bill",
    "prefetch-lineage-regression",
    "bootstrap-e2e",
    "demand-contract",
    "demand-approval-e2e",
    "compiler-worker-contract",
    "compiler-crash-matrix",
    "profile-contract",
    "profile-lock-e2e",
    "accessibility",
    "e2e-white-goods",
    "status-contract",
    "overview-e2e",
    "overview-accessibility",
    "zero-public-browser-requests",
    "ctrl-fix-002-regression",
    "ctrl-fix-003-regression",
    "ctrl-fix-004-page-status",
    "ctrl-fix-004-page-resolver",
    "transport-raw-digest",
    "security",
)
# DRYRUN r1: K2 without its 13 non-002A commands equals 002A's 9 (K2 YAML lines 11 and 23).
COMPARATOR_TARGETS = (
    "transport-bootstrap",
    "zero-bill",
    "prefetch-lineage-regression",
    "compiler-worker-contract",
    "ctrl-fix-003-regression",
    "ctrl-fix-004-page-status",
    "ctrl-fix-004-page-resolver",
    "transport-raw-digest",
    "security",
)
CHECKER_CODES = {"GRRT2_SHAPE", "GRRT2_BASES", "GRRT2_VECTOR"}
RIDER = "MET-018/packet"
TABLE_PATH = "ci/parallel_suite_weights.json"
PLAN_PAGE = "docs/repositories/04-mas-harness-control-plane.md"


# ---------------------------------------------------------------- helpers


def current_catalog_names():
    """The current catalog's names (C18's one listing; names only, no bytes)."""
    return sorted(path.stem for path in (head.ROOT / "task-packets").glob("*.yaml"))


@functools.lru_cache(maxsize=1)
def _catalog_cached():
    return {
        name: head.safe_load(head.reviewed_bytes(f"task-packets/{name}.yaml"))
        for name in current_catalog_names()
    }


def _catalog():
    return dict(_catalog_cached())


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _flip(data: bytes) -> bytes:
    if not data:
        return b"\x00"
    return data[:-1] + bytes([data[-1] ^ 0x01])


def _row(row, key):
    try:
        return row[key]
    except (TypeError, KeyError, IndexError):
        return getattr(row, key)


def _paths(container):
    out = []
    for item in container:
        out.append(item if isinstance(item, str) else item[0])
    return out


def _json(path):
    return json.loads(head.reviewed_bytes(path))


def _yaml(path):
    return head.safe_load(head.reviewed_bytes(path))


def _cases(data):
    if isinstance(data, list):
        return data
    if "cases" in data:
        return data["cases"]
    for value in data.values():
        if isinstance(value, list) and value and all(isinstance(x, dict) and "id" in x for x in value):
            return value
    pytest.fail("no case list in the vector file")


def _v1_case(case_id):
    for case in _cases(_json(V1_VECTORS)):
        if case.get("id") == case_id:
            return copy.deepcopy(case)
    pytest.fail(f"v1 vector {case_id} not found")


def _refusal(fn, *args):
    with pytest.raises(ValueError) as info:
        fn(*args)
    return str(info.value)


def _model_refuses(model, case):
    with pytest.raises(Exception) as info:
        model.run(case)
    return info.value


def _walk(node, path=()):
    yield path, node
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _walk(value, path + (key,))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _walk(value, path + (index,))


def _get(root, path):
    for step in path:
        root = root[step]
    return root


def _set(root, path, value):
    _get(root, path[:-1])[path[-1]] = value


def _norm(key) -> str:
    return re.sub(r"[^a-z]", "", str(key).lower())


def _rename(node, mapping):
    if isinstance(node, str):
        return mapping.get(node, node)
    if isinstance(node, list):
        return [_rename(item, mapping) for item in node]
    if isinstance(node, dict):
        return {
            (mapping.get(key, key) if isinstance(key, str) else key): _rename(value, mapping)
            for key, value in node.items()
        }
    return node


def _bump(name, used):
    match = re.match(r"^(.*?)(\d+)(\D*)$", name)
    if match:
        prefix, digits, suffix = match.groups()
        for number in range(int(digits) + 1, int(digits) + 1000):
            candidate = f"{prefix}{str(number).zfill(len(digits))}{suffix}"
            if candidate not in used:
                return candidate
    candidate = name + "z"
    while candidate in used:
        candidate += "z"
    return candidate


def _run_accepts(model, case, what):
    try:
        model.run(case)
    except Exception as exc:  # construction: the control must be accepted
        pytest.fail(f"construction: the control for {what} is refused ({exc!r})")


def _canonical(value):
    """RFC 8785 bytes: keys sorted, no whitespace, non-ASCII kept, UTF-8 (OPERATOR-FACTS-300 r1 F1)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _ids_sha256(case_ids):
    """A row's selectedIdsSha256: sha256 hex of the caseIds sorted by UTF-8 bytes (F2)."""
    ordered = sorted(case_ids, key=lambda s: s.encode("utf-8"))
    return hashlib.sha256(_canonical(ordered)).hexdigest()


def _pack_cases(case):
    """The pack's case list: the input key `cases`, each case keyed by `caseId` with its `setId`
    (OPERATOR-FACTS-300 r2 F7)."""
    cases = case["input"].get("cases") if isinstance(case.get("input"), dict) else None
    if not isinstance(cases, list):
        pytest.fail("construction: RT-P3's input has no `cases` list (F7)")
    return cases


class _Binding:
    """RT-P3's run binding in a deep copy: its selections, manifest rows and datasetDigest (F2-F4)."""

    def __init__(self, case):
        self.case = case
        root = case.get("input")
        selection_lists, row_lists = [], []
        for _, node in _walk(root):
            if not (isinstance(node, list) and node and all(isinstance(x, dict) for x in node)):
                continue
            if all(isinstance(x.get("setId"), str) and isinstance(x.get("caseIds"), list) for x in node):
                selection_lists.append(node)
            elif all(isinstance(x.get("selection"), dict) and "selectedIdsSha256" in x["selection"] for x in node):
                row_lists.append(node)
        if len(selection_lists) != 1 or len(row_lists) != 1:
            pytest.fail("construction: RT-P3 has no single selection list and manifest row array")
        self.selections = selection_lists[0]
        self.rows = row_lists[0]
        self.holders = [
            node for _, node in _walk(root) if isinstance(node, dict) and isinstance(node.get("datasetDigest"), str)
        ]
        if not self.holders:
            pytest.fail("construction: RT-P3 has no datasetDigest")

    def row(self, set_id):
        for row in self.rows:
            if row.get("setId", row.get("id")) == set_id:
                return row
        pytest.fail(f"construction: no manifest row for {set_id}")

    @staticmethod
    def _spdx_paths(row):
        paths = [path for path, node in _walk(row) if path and path[-1] == "spdx" and isinstance(node, str)]
        if not paths:
            paths = [(key,) for key, value in row.items() if "licen" in _norm(key) and isinstance(value, str)]
        return paths

    def licence(self, set_id):
        paths = self._spdx_paths(self.row(set_id))
        return _get(self.row(set_id), paths[0]) if paths else None

    def set_ids(self):
        return list(dict.fromkeys(x["setId"] for x in self.selections))

    def selection(self, set_id):
        return next(x for x in self.selections if x["setId"] == set_id)

    def dataset_digest(self):
        """digest({"manifest": MD, "sets": SD}) (F3)."""
        manifest = hashlib.sha256(_canonical(self.rows)).hexdigest()
        sets = sorted(
            ([x["setId"], _ids_sha256(x["caseIds"])] for x in self.selections),
            key=lambda pair: pair[0].encode("utf-8"),
        )
        return "sha256:" + hashlib.sha256(_canonical({"manifest": manifest, "sets": sets})).hexdigest()

    def consistent(self):
        rows_ok = all(
            self.row(x["setId"])["selection"]["selectedIdsSha256"] == _ids_sha256(x["caseIds"])
            and self.row(x["setId"])["selection"]["count"] == len(x["caseIds"])
            for x in self.selections
        )
        return rows_ok and all(h["datasetDigest"] == self.dataset_digest() for h in self.holders)

    def rederive(self):
        """Each row's selectedIdsSha256 from its selection (F2), then datasetDigest (F3)."""
        for x in self.selections:
            self.row(x["setId"])["selection"]["selectedIdsSha256"] = _ids_sha256(x["caseIds"])
        digest = self.dataset_digest()
        for holder in self.holders:
            holder["datasetDigest"] = digest

    def add_set(self, from_set, licence=None, take=None):
        """Add one set built like from_set: its own row, pack cases, public-partition entries and
        one selection, then re-derive the digests (F2-F4; note 266 r1 l.2)."""
        root = self.case["input"]
        source = self.selection(from_set)
        pack = _pack_cases(self.case)
        own = [x for x in pack if isinstance(x, dict) and x.get("setId") == from_set]
        old_ids = list(source["caseIds"])
        for x in own:
            if isinstance(x.get("caseId"), str) and x["caseId"] not in old_ids:
                old_ids.append(x["caseId"])
        used = set()
        for _, node in _walk(root):
            if isinstance(node, str):
                used.add(node)
            elif isinstance(node, dict):
                used.update(key for key in node if isinstance(key, str))
        mapping = {}
        for old in [from_set] + old_ids:
            mapping[old] = _bump(old, used)
            used.add(mapping[old])
        appends = []
        pack_clones = []
        for x in own:
            clone = _rename(x, mapping)
            pack_clones.append(clone)
            appends.append((pack, clone))
        for _, node in _walk(root):
            if isinstance(node, list) and any(isinstance(x, dict) and "taskId" in x for x in node):
                for x in node:
                    if isinstance(x, dict) and x.get("taskId") in mapping:
                        appends.append((node, _rename(x, mapping)))
        row = _rename(self.row(from_set), mapping)
        if licence is not None:
            for path in self._spdx_paths(row):
                _set(row, path, licence)
        selection = _rename(source, mapping)
        if take is not None:
            selection["caseIds"] = selection["caseIds"][:take]
            row["selection"]["count"] = take
        spdx_paths = self._spdx_paths(row)
        if not spdx_paths:
            pytest.fail("construction: the added set's row has no licence spdx (F4)")
        spdx = _get(row, spdx_paths[0])
        for clone in pack_clones:
            clone["licenceRef"] = spdx
        for case_id in selection["caseIds"]:
            if sum(1 for clone in pack_clones if clone.get("caseId") == case_id) != 1:
                pytest.fail("construction: the added set needs one added pack case per selected id (F4, F7)")
        for lst, item in appends:
            lst.append(item)
        self.rows.append(row)
        self.selections.append(selection)
        self.rederive()
        return mapping[from_set]


def _binding_form(form):
    """Return (control, form), each built whole from a deep copy of RT-P3's binding (note 266 r1 l.3).

    Both keep F2-F4 (each row's selectedIdsSha256 and count, pack and public-partition entries,
    licenceRef) with datasetDigest re-derived, so v1 accepts each whole and only #266's check
    can refuse the form (OPERATOR-FACTS-300 r1 F5, F6). The control is the form minus its one
    violating step; the count mismatch changes only the row's count (note 266 r1 l.2).
    RT-P3 itself is untouched.
    """
    case = _v1_case("RT-P3")
    binding = _Binding(case)
    if not binding.consistent():
        pytest.fail("construction: F2/F3 forms do not reproduce RT-P3's own digests")

    def licensed(spdx):
        return [s for s in binding.set_ids() if binding.licence(s) == spdx]

    pair = None
    target = None
    if form == "mit-mit-swap":
        mit = licensed("MIT")
        if not mit:
            pytest.fail("RT-P3 binding has no MIT set to build from")
        if len(mit) < 2:
            binding.add_set(mit[0])
        pair = licensed("MIT")[:2]
    elif form == "mit-apache-swap":
        mit, apache = licensed("MIT"), licensed("Apache-2.0")
        if not mit and not apache:
            pytest.fail("RT-P3 binding has no MIT or Apache-2.0 set to build from")
        if not mit:
            binding.add_set(apache[0], licence="MIT")
        if not apache:
            binding.add_set(licensed("MIT")[0], licence="Apache-2.0")
        pair = [licensed("MIT")[0], licensed("Apache-2.0")[0]]
    elif form == "id-repeated-for-count-2":
        two = [s for s in binding.set_ids() if len(binding.selection(s)["caseIds"]) == 2]
        if not two:
            source = next((s for s in binding.set_ids() if len(binding.selection(s)["caseIds"]) >= 2), None)
            if source is None:
                pytest.fail("RT-P3 binding has no set of two or more selected cases")
            two = [binding.add_set(source, take=2)]
        target = two[0]
    elif form not in ("set-listed-twice", "count-mismatch"):
        pytest.fail(f"unknown form {form}")
    if not binding.consistent():
        pytest.fail("construction: the control does not keep F2/F3")
    control = copy.deepcopy(case)
    if pair is not None:
        first, second = binding.selection(pair[0]), binding.selection(pair[1])
        first["caseIds"][0], second["caseIds"][0] = second["caseIds"][0], first["caseIds"][0]
        binding.rederive()
    elif target is not None:
        ids = binding.selection(target)["caseIds"]
        ids[1] = ids[0]
        binding.rederive()
    elif form == "set-listed-twice":
        binding.selections.append(copy.deepcopy(binding.selections[0]))
        binding.rederive()
    else:
        binding.row(binding.selections[0]["setId"])["selection"]["count"] += 1
        binding.rederive()
    return control, case


def _language_paths(case):
    source, translation = [], []
    for path, node in _walk(case.get("input")):
        if not path or not isinstance(node, str) or "lang" not in _norm(path[-1]):
            continue
        primary = node.split("-")[0].lower()
        if primary == "en":
            source.append(("input",) + path)
        elif primary == "de":
            translation.append(("input",) + path)
    if not source or not translation:
        pytest.fail("RT-P2's pair carries no en source tag and de translation tag")
    return source, translation


def _pair_form(source_tag, translation_tag):
    case = _v1_case("RT-P2")
    source, translation = _language_paths(case)
    for path in source:
        _set(case, path, source_tag)
    for path in translation:
        _set(case, path, translation_tag)
    return case


def _authority():
    return copy.deepcopy(head.authority())


def _hunk_record():
    return _json(head.HUNK_RECORD_PATH)


def _make_targets(packet):
    return [cmd[1] for cmd in packet["offlineAcceptanceCommands"] if cmd and cmd[0] == "make"]


def _kept_in_order(needle, haystack):
    it = iter(haystack)
    return all(any(item == other for other in it) for item in needle)


def _add_other_class(classes, path):
    classes = copy.deepcopy(classes)
    if isinstance(classes, dict):
        values = list(classes.values())
        sample = values[0] if values else []
        path_keyed = any("/" in str(key) for key in classes)
        if path_keyed:
            if isinstance(sample, str):
                classes[path] = "other"
            elif isinstance(sample, list) and sample and isinstance(sample[0], dict):
                entry = copy.deepcopy(sample[0])
                for key in entry:
                    if "class" in _norm(key):
                        entry[key] = "other"
                classes[path] = [entry]
            elif isinstance(sample, dict):
                entry = copy.deepcopy(sample)
                for key in entry:
                    if "class" in _norm(key):
                        entry[key] = "other"
                classes[path] = entry
            else:
                classes[path] = ["other"]
        else:
            bucket = classes.setdefault("other", [])
            if isinstance(bucket, list):
                bucket.append(path)
            else:
                classes["other"] = [path]
        return classes
    if isinstance(classes, list) and classes and isinstance(classes[0], dict):
        entry = copy.deepcopy(classes[0])
        for key, value in entry.items():
            if "class" in _norm(key):
                entry[key] = "other"
            elif isinstance(value, str) and "/" in value:
                entry[key] = path
        classes.append(entry)
        return classes
    pytest.fail("hunk-class record classes in an unknown form")


def _unknown_class(classes):
    classes = copy.deepcopy(classes)
    bad = "not-a-hunk-class"
    for path, node in _walk(classes):
        if isinstance(node, dict):
            for key, value in node.items():
                if "class" in _norm(key) and isinstance(value, str):
                    node[key] = bad
                    return classes
    if isinstance(classes, dict):
        for key, value in list(classes.items()):
            if "/" in str(key):
                if isinstance(value, str):
                    classes[key] = bad
                    return classes
                if isinstance(value, list) and value and isinstance(value[0], str):
                    value[0] = bad
                    return classes
            else:
                classes[bad] = classes.pop(key)
                return classes
    pytest.fail("no class value to replace in the hunk-class record")


def _registry_entries(data):
    if isinstance(data, list):
        return data
    lists = [v for v in data.values() if isinstance(v, list) and all(isinstance(x, dict) for x in v)]
    if not lists:
        pytest.fail("no entry list in the registry")
    return max(lists, key=len)


def _table():
    captured = []

    def hook(pairs):
        captured.append(pairs)
        return dict(pairs)

    json.loads(head.reviewed_bytes(TABLE_PATH), object_pairs_hook=hook)
    for pairs in captured:
        if any(key == "tests/test_met_018.py" for key, _ in pairs):
            return pairs
    pytest.fail("no weights object holding the head test's row")


# ---------------------------------------------------------------- M1: red-team v2


def test_m1_row_names_the_v2_files_and_reads_v1_record():
    """CONTRACT_300 section 3a: v2's model, checker and vectors beside 297's; v2 reads 297's record."""
    row = head.REDTEAM2
    # CONTRACT_300 section 3a (proposed names; MET-018 YAML allowedPaths)
    assert _row(row, "model") == "scripts/redteam_fixtures_v2.py"
    # CONTRACT_300 section 3a
    assert _row(row, "checker") == "scripts/validate_redteam_fixtures_v2.py"
    # CONTRACT_300 section 3a
    assert _row(row, "vectors") == "architecture/redteam-fixtures-v2/vectors.json"
    # CONTRACT_300 section 3a: v2 reads 297's record bytes unchanged
    assert _row(row, "record") == V1_RECORD


def test_m1_v1_pinned_files_stay_byte_equal():
    """CONTRACT_300 section 3a: 297's vectors (3927dbf0) and record raw bytes (652f172d) unchanged."""
    # CONTRACT_300 section 3a
    assert _sha(head.reviewed_bytes(V1_VECTORS)).startswith("3927dbf0")
    # CONTRACT_300 section 3a (raw bytes 652f172d, never the authority value 22cba7f7)
    assert _sha(head.reviewed_bytes(V1_RECORD)).startswith("652f172d")


def test_m1_live_era_state_passes_the_checker():
    """CONTRACT_300 section 3a: the v2 checker passes over the era state."""
    model, checker = head._era_checker(head.REDTEAM2)
    # operator-stated: check(read) is [] when all pass
    assert checker.check(head._era_read) == []


def test_m1_every_v2_vector_replays_to_its_expectation():
    """CONTRACT_300 section 3a; MET-018 YAML expectedEvidence: every v2 vector replays to its expectation."""
    model, checker = head._era_checker(head.REDTEAM2)
    cases = _cases(_json(_row(head.REDTEAM2, "vectors")))
    failed = [case.get("id") for case in cases if model.replay(case)[0] is not True]
    # MET-018 YAML expectedEvidence: every v2 and v1 vector replays to its expectation
    assert failed == []
    # CONTRACT_300 section 9: M1 carries four binding forms and three pair forms (at least seven cases)
    assert len(cases) >= 7


def test_m1_every_v1_vector_replays_through_v2_to_its_own_expectation():
    """CONTRACT_300 section 3a; MET-018 YAML expectedEvidence: v1 vectors replay through v2."""
    model, checker = head._era_checker(head.REDTEAM2)
    cases = _cases(_json(V1_VECTORS))
    failed = [case.get("id") for case in cases if model.replay(case)[0] is not True]
    # MET-018 YAML expectedEvidence: every v2 and v1 vector replays to its expectation
    assert failed == []
    ids = {case.get("id") for case in cases}
    # operator-stated: RT-P2 and RT-P3 are v1 vectors
    assert {"RT-P2", "RT-P3"} <= ids


@pytest.mark.parametrize(
    "form",
    ["mit-mit-swap", "mit-apache-swap", "id-repeated-for-count-2", "set-listed-twice"],
)
def test_m1_266_forms_accepted_at_main_are_refused(form):
    """note 266 r1; CONTRACT_300 section 3a: each binding form accepted at main is refused by v2.

    The form's control (the same binding without the violating step) is accepted, so the
    refusal is the #266 check's own (one distinct case owned by the selection's set, one
    selection per set), not an unrelated one.
    """
    model, checker = head._era_checker(head.REDTEAM2)
    control, case = _binding_form(form)
    _run_accepts(model, control, form)
    refusal = _model_refuses(model, case)
    # note 266 r1 l.3, l.5; CONTRACT_300 section 3a; operator-stated (OPERATOR-FACTS-300 r1 F5: #266's code)
    assert getattr(refusal, "code", None) == "SELECTION_COUNT"


def test_m1_266_rt_p3_still_meets_its_result():
    """note 266 r1; CONTRACT_300 section 3a: the unchanged RT-P3 binding still meets its result."""
    model, checker = head._era_checker(head.REDTEAM2)
    met, given = model.replay(_v1_case("RT-P3"))
    # note 266 r1: RT-P3 still meets its result (its published digest kept)
    assert met is True


def test_m1_266_genuine_count_mismatch_still_refused():
    """note 266 r1; CONTRACT_300 section 3a: a genuine count mismatch is still refused."""
    model, checker = head._era_checker(head.REDTEAM2)
    control, case = _binding_form("count-mismatch")
    _run_accepts(model, control, "count-mismatch")
    refusal = _model_refuses(model, case)
    # note 266 r1 l.2-3; operator-stated (OPERATOR-FACTS-300 r1 F2, F6: B's count check)
    assert getattr(refusal, "code", None) == "SELECTION_COUNT"


@pytest.mark.parametrize(
    "source_tag, translation_tag",
    [("en", "en"), ("de", "de"), ("fr", "de")],
)
def test_m1_267_pairs_accepted_at_main_are_refused(source_tag, translation_tag):
    """note 267 r1; CONTRACT_300 section 3a: en/en, de/de and fr/de are refused by v2."""
    model, checker = head._era_checker(head.REDTEAM2)
    # the control: the same pair with an en source and a de translation (note 267 r1 l.3)
    _run_accepts(model, _pair_form("en", "de"), "en/de")
    refusal = _model_refuses(model, _pair_form(source_tag, translation_tag))
    # note 267 r1 l.3-4; CONTRACT_300 section 3a; operator-stated (OPERATOR-FACTS-300 r1 F5: #267's code)
    assert getattr(refusal, "code", None) == "N2_PAIR"


@pytest.mark.parametrize(
    "source_tag, translation_tag",
    [("en", "de"), ("en-GB", "de")],
)
def test_m1_267_valid_pairs_stay_accepted(source_tag, translation_tag):
    """note 267 r1; CONTRACT_300 section 3a: en/de and en-GB/de stay accepted (region subtags kept)."""
    model, checker = head._era_checker(head.REDTEAM2)
    model.run(_pair_form(source_tag, translation_tag))
    met, given = model.replay(_v1_case("RT-P2"))
    # note 267 r1: the committed en/de pair is valid and still meets its result
    assert met is True


@pytest.mark.parametrize("path", V1_BASE_FILES)
def test_m1_checker_refuses_a_changed_v1_base_file(path):
    """CONTRACT_300 section 3a: the checker pins v1's model, record, schema and vectors by their bytes."""
    model, checker = head._era_checker(head.REDTEAM2)
    changed = head._era_read(path) + b"\n"

    def read(name):
        if name == path:
            return changed
        return head._era_read(name)

    result = checker.check(read)
    # CONTRACT_300 section 3a: 297's pinned files stay byte-equal, so a changed one is refused
    assert result != []
    # operator-stated: CODES
    assert {code for code, _ in result} <= CHECKER_CODES


# ---------------------------------------------------------------- K2's ownership exemption


def test_exemption_file_is_changed_with_before_and_after_bytes():
    """CONTRACT_300 sections 3b and 4; EXEMPTION-DELTA r0 section 3.

    The exemption's rule lives in scripts/validate_packet_ownership.py, which this test
    never loads (nor does it load anything but the head): its bytes are read through the
    head's era reader for the hash and undo checks only. The exemption's own member tests
    (tests/test_ctrl_closure_ownership.py) cover its refusals.
    """
    entry = head.authority()["changedFiles"][OWNERSHIP_FILE]
    after = head.reviewed_bytes(OWNERSHIP_FILE)
    before = head._undo_this_layer(OWNERSHIP_FILE, after)
    # CONTRACT_300 section 4: before 02a70c6b (pin census: 02a70c6be327c60e)
    assert entry["beforeSha256"].startswith("02a70c6be327c60e")
    # CONTRACT_300 section 4: changedFiles lists the file with its before bytes
    assert _sha(before) == entry["beforeSha256"]
    # CONTRACT_300 section 4: changedFiles lists the file with its after bytes
    assert _sha(after) == entry["afterSha256"]
    # EXEMPTION-DELTA r0 section 3: one hunk against 02a70c6b
    assert len(entry["reverseHunks"]) == 1


def test_exemption_test_file_and_m1_files_are_new_files():
    """CONTRACT_300 sections 3b and 4: the exemption's test file and M1's four files are newFiles."""
    new = head.authority()["newFiles"]
    # CONTRACT_300 section 3b (F4): a new member test file, newFiles
    assert OWNERSHIP_TEST in new
    # CONTRACT_300 section 4: newFiles holds M1's four files
    assert set(M1_FILES) <= set(new)
    # CONTRACT_300 section 4: newFiles holds hunk-classes/300.json and the head test
    assert {"architecture/chain-checkpoint/hunk-classes/300.json", "tests/test_met_018.py"} <= set(new)
    vectors = "architecture/redteam-fixtures-v2/vectors.json"
    # CONTRACT_300 section 4: newFiles carries M1's files with their full sha256
    assert new[vectors] == _sha(head.reviewed_bytes(vectors))


def test_exemption_data_premise_holds():
    """CONTRACT_300 section 3b (the closed values, r3); EXEMPTION-DELTA r0 section 2."""
    k2 = _yaml(K2_YAML)
    commands = k2["offlineAcceptanceCommands"]
    # EXEMPTION-DELTA r0 section 2: all make forms
    assert all(len(cmd) == 2 and cmd[0] == "make" for cmd in commands)
    k2_targets = {cmd[1] for cmd in commands}
    union = {"transport-bootstrap"}
    for packet_id in CLOSURE_SOURCES:
        packet = _yaml(f"task-packets/{packet_id}.yaml")
        # CONTRACT_300 section 3b: each of the eight is in the catalog with repository mas-harness-control-plane
        assert packet["repository"] == CONTROL_PLANE
        union |= set(_make_targets(packet))
    # CONTRACT_300 section 3b: K2's targets equal transport-bootstrap plus the union of the eight
    assert k2_targets == union
    # CONTRACT_300 section 3b: at c1 that gives 22 names; K2 YAML line 23
    assert union == set(K2_TARGETS)
    # CONTRACT_300 section 3b: no prefetchCommands; K2 YAML line 22
    assert k2["prefetchCommands"] == []


# ---------------------------------------------------------------- K2: CTRL-CLOSURE-001


def test_k2_bytes_match_the_sealed_digest_and_product_packets():
    """CONTRACT_300 section 3b; operator-stated: K2 r3's bytes are the authority's productPackets value."""
    digest = _sha(head.reviewed_bytes(K2_YAML))
    # operator-stated; CONTRACT_300 section 3b (K2 r3 af5e8719)
    assert digest == K2_SHA256
    record = head.authority()
    # CONTRACT_300 section 4: productPackets cover K2 r3 only
    assert record["productPackets"] == {K2: K2_SHA256}
    # operator-stated: NEW_PACKET is MET-018
    assert head.NEW_PACKET == "MET-018"
    products = [head.PRODUCT_PACKETS] if isinstance(head.PRODUCT_PACKETS, str) else list(head.PRODUCT_PACKETS)
    # operator-stated: PRODUCT_PACKETS is the one product id; CONTRACT_300 section 1
    assert products == [K2]


def test_k2_fields_are_as_the_cn_file_states():
    """K2's YAML; CONTRACT_300 section 3b: id, repository, branch, predecessors, allowedPaths, 22 commands."""
    k2 = _yaml(K2_YAML)
    # K2 YAML line 1
    assert k2["id"] == K2
    # K2 YAML line 2
    assert k2["repository"] == CONTROL_PLANE
    # K2 YAML line 3
    assert k2["branch"] == "codex/ctrl-closure-001-verified-reruns"
    # K2 YAML line 5
    assert k2["predecessors"] == [COMPARATOR]
    # K2 YAML line 6
    assert k2["allowedPaths"] == ["evidence/closure/ctrl-closure-001.json"]
    # K2 YAML line 23; CONTRACT_300 section 3b: 22 offlineAcceptanceCommands
    assert len(k2["offlineAcceptanceCommands"]) == 22
    # K2 YAML line 23
    assert [cmd[1] for cmd in k2["offlineAcceptanceCommands"]] == list(K2_TARGETS)


def test_k2_comparator_is_pinned_at_its_baseline_digest():
    """CONTRACT_300 section 4; operator-stated: productComparators pins CTRL-TRANSPORT-002A at b189824c."""
    record = head.authority()
    # CONTRACT_300 section 4: productComparators, K2 only
    assert record["productComparators"] == {K2: {"packet": COMPARATOR, "sha256": COMPARATOR_SHA256}}
    # operator-stated: also its baselinePackets digest
    assert record["baselinePackets"][COMPARATOR] == COMPARATOR_SHA256
    # operator-stated; EXEMPTION-DELTA r0 section 2
    assert _sha(head.reviewed_bytes(COMPARATOR_YAML)) == COMPARATOR_SHA256


def test_k2_keeps_the_comparator_commands_byte_exact_and_in_order():
    """CONTRACT_300 section 3b (R13, R00-300-F3); DRYRUN r1; DESIGN-NOTE section 5."""
    k2 = _yaml(K2_YAML)
    comparator = _yaml(COMPARATOR_YAML)
    # DRYRUN r1 (K2 without its 13 non-002A commands equals 002A's 9); EXEMPTION-DELTA r0 section 2
    assert comparator["offlineAcceptanceCommands"] == [["make", t] for t in COMPARATOR_TARGETS]
    # CONTRACT_300 section 3b: 002A's 9 byte-exact and in order, with insertions
    assert _kept_in_order(comparator["offlineAcceptanceCommands"], k2["offlineAcceptanceCommands"])
    # EXEMPTION-DELTA r0 section 2: 0 prefetch commands
    assert comparator["prefetchCommands"] == []
    # K2 YAML line 27; DESIGN-NOTE section 5: offlineExecution equals 002A's
    assert k2["offlineExecution"] == comparator["offlineExecution"]


def test_k2_repository_is_an_allowed_name():
    """CONTRACT_300 section 3b: R8 clause 2 admits mas-harness-control-plane at slot 300."""
    allowed = head._allowed_names()
    # CONTRACT_300 section 3b (v10 admits it; PRODUCT_REPOSITORIES)
    assert allowed is not None and CONTROL_PLANE in allowed


def _v5_inputs():
    raws = {K2: head.reviewed_bytes(K2_YAML)}
    comparators = {K2: head.reviewed_bytes(COMPARATOR_YAML)}
    return raws, comparators, _authority(), list(head._allowed_names())


def test_v5_passes_on_live_inputs():
    """CONTRACT_300 section 4 (V5): the head's product check passes."""
    raws, comparators, record, allowed = _v5_inputs()
    # CONTRACT_300 section 4: V5 holds; operator-stated: returns None
    assert head.check_products(raws, comparators, record, allowed) is None
    # operator-stated: validate_* returns None
    assert head.validate_products() is None


def test_v5_refuses_allowed_names_without_k2_repository():
    """CONTRACT_300 section 3b: R8 clause 2 must admit K2's repository."""
    raws, comparators, record, allowed = _v5_inputs()
    allowed = [name for name in allowed if name != CONTROL_PLANE]
    message = _refusal(head.check_products, raws, comparators, record, allowed)
    # operator-stated: messages contain MET-018
    assert "MET-018" in message


def test_v5_refuses_k2_bytes_with_one_byte_changed():
    """CONTRACT_300 section 3b: the head checks the file against productPackets."""
    raws, comparators, record, allowed = _v5_inputs()
    raws[K2] = _flip(raws[K2])
    message = _refusal(head.check_products, raws, comparators, record, allowed)
    # operator-stated: messages contain MET-018
    assert "MET-018" in message


def test_v5_refuses_a_comparator_pin_with_another_digest():
    """CONTRACT_300 section 4: each product's comparator pin."""
    raws, comparators, record, allowed = _v5_inputs()
    record["productComparators"][K2]["sha256"] = "0" * 64
    message = _refusal(head.check_products, raws, comparators, record, allowed)
    # operator-stated: messages contain MET-018
    assert "MET-018" in message


def test_v5_refuses_a_comparator_whose_commands_k2_does_not_keep_in_order():
    """CONTRACT_300 section 4 (R13): the product keeps its comparator's commands in order."""
    raws, comparators, record, allowed = _v5_inputs()
    lines = comparators[K2].split(b"\n")
    prefix = b"offlineAcceptanceCommands: "
    index = next((i for i, line in enumerate(lines) if line.startswith(prefix)), None)
    if index is None:
        pytest.fail("comparator has no one-line offlineAcceptanceCommands")
    commands = json.loads(lines[index][len(prefix):])
    commands[0], commands[1] = commands[1], commands[0]
    lines[index] = prefix + json.dumps(commands, separators=(",", ":")).encode()
    mutated = b"\n".join(lines)
    k2 = head.safe_load(raws[K2])
    if _kept_in_order(head.safe_load(mutated)["offlineAcceptanceCommands"], k2["offlineAcceptanceCommands"]):
        pytest.fail("mutation still kept in order")
    digest = _sha(mutated)
    comparators[K2] = mutated
    record["productComparators"][K2]["sha256"] = digest
    record["baselinePackets"][COMPARATOR] = digest
    message = _refusal(head.check_products, raws, comparators, record, allowed)
    # operator-stated: messages contain MET-018
    assert "MET-018" in message


def test_v5_refuses_an_empty_product_set():
    """CONTRACT_300 section 4 (V5: the product set)."""
    raws, comparators, record, allowed = _v5_inputs()
    message = _refusal(head.check_products, {}, {}, record, allowed)
    # operator-stated: messages contain MET-018
    assert "MET-018" in message


# ---------------------------------------------------------------- the head layer


def _packet_files():
    return {path: head.reviewed_bytes(path) for path in _paths(head.PACKET_FILES)}


def test_v1_passes_on_live_inputs():
    """CONTRACT_300 section 4 (V1): the member files c1 changes or adds, pinned."""
    files = _packet_files()
    # operator-stated: K2's YAML is among PACKET_FILES
    assert K2_YAML in files
    # operator-stated: check_* returns None
    assert head.check_packet_files(files) is None
    # operator-stated: validate_* returns None
    assert head.validate_packet_files() is None


def test_v1_refuses_a_changed_byte_and_a_missing_file():
    """CONTRACT_300 section 4 (V1)."""
    files = _packet_files()
    first = sorted(files)[0]
    changed = dict(files)
    changed[first] = _flip(changed[first])
    # operator-stated: messages contain MET-018
    assert "MET-018" in _refusal(head.check_packet_files, changed)
    missing = dict(files)
    del missing[first]
    # operator-stated: messages contain MET-018
    assert "MET-018" in _refusal(head.check_packet_files, missing)


def _e1_inputs():
    model, checker = head._era_checker(head.REDTEAM2)
    vectors = _json(_row(head.REDTEAM2, "vectors"))
    refusals = checker.check(head._era_read)
    replayed = [model.replay(case)[0] for case in vectors["cases"]]
    return vectors, refusals, replayed


def test_e1_passes_on_live_inputs():
    """CONTRACT_300 sections 3a and 4 (E1 for M1)."""
    vectors, refusals, replayed = _e1_inputs()
    # operator-stated: check_* returns None
    assert head.check_redteam_fixtures_v2(vectors, refusals, replayed) is None
    # operator-stated: validate_* returns None over the catalog mapping
    assert head.validate_redteam_fixtures_v2(_catalog()) is None


def test_e1_refuses_refusals_and_a_false_replay():
    """CONTRACT_300 sections 3a and 4 (E1)."""
    vectors, refusals, replayed = _e1_inputs()
    bad = list(refusals) + [("GRRT2_VECTOR", "injected")]
    # operator-stated: messages contain MET-018
    assert "MET-018" in _refusal(head.check_redteam_fixtures_v2, vectors, bad, replayed)
    flipped = list(replayed)
    flipped[0] = False
    # operator-stated: messages contain MET-018
    assert "MET-018" in _refusal(head.check_redteam_fixtures_v2, vectors, refusals, flipped)


def _e2_inputs():
    record = _authority()
    files = {path: head.reviewed_bytes(path) for path in _paths(head.BASE_FILES)}
    return files, record["changedFiles"], record["newFiles"]


def test_e2_passes_on_live_inputs():
    """CONTRACT_300 section 4 (E2): the comparator YAML is a base file, named by neither changed nor new."""
    files, changed, new = _e2_inputs()
    # CONTRACT_300 section 4: CTRL-TRANSPORT-002A's YAML is a base file of E2
    assert COMPARATOR_YAML in files
    # CONTRACT_300 section 4: named by neither changedFiles nor newFiles
    assert COMPARATOR_YAML not in changed and COMPARATOR_YAML not in new
    # operator-stated: check_* returns None
    assert head.check_base_files(files, changed, new) is None
    # operator-stated: validate_* returns None
    assert head.validate_base_files() is None


def test_e2_refuses_a_changed_base_byte_and_a_base_file_in_changed():
    """CONTRACT_300 section 4 (E2)."""
    files, changed, new = _e2_inputs()
    first = sorted(files)[0]
    mutated = dict(files)
    mutated[first] = _flip(mutated[first])
    # operator-stated: messages contain MET-018
    assert "MET-018" in _refusal(head.check_base_files, mutated, changed, new)
    widened = copy.deepcopy(changed)
    widened[first] = copy.deepcopy(next(iter(changed.values())))
    # operator-stated: messages contain MET-018
    assert "MET-018" in _refusal(head.check_base_files, files, widened, new)


def _e3_inputs():
    classes = _hunk_record()["classes"]
    changed = _authority()["changedFiles"]
    befores = {
        path: head._undo_this_layer(path, head.reviewed_bytes(path))
        for path in _paths(head.ERRATA_LINES)
    }
    return classes, changed, befores


def test_e3_passes_on_live_inputs():
    """CONTRACT_300 section 4 (E3)."""
    classes, changed, befores = _e3_inputs()
    # operator-stated: check_* returns None
    assert head.check_errata(classes, changed, befores) is None
    # operator-stated: validate_* returns None
    assert head.validate_errata() is None


def test_e3_refuses_an_other_class_outside_errata_lines():
    """CONTRACT_300 section 4 (E3)."""
    classes, changed, befores = _e3_inputs()
    errata = set(_paths(head.ERRATA_LINES))
    outside = next((p for p in sorted(changed) if p not in errata), "scripts/validate_met_018.py")
    if outside in errata:
        pytest.fail("no path outside ERRATA_LINES")
    mutated = _add_other_class(classes, outside)
    # operator-stated: messages contain MET-018
    assert "MET-018" in _refusal(head.check_errata, mutated, changed, befores)


def _v4_inputs():
    raw = head.reviewed_bytes(head.REGISTRY_PATH)
    briefs = {head.PACKET_BRIEF: head.reviewed_bytes(head.PACKET_BRIEF)}
    return raw, briefs


def test_v4_passes_and_the_rider_is_the_last_of_47():
    """CONTRACT_300 section 5 (the rider); operator-stated: 47 entries."""
    raw, briefs = _v4_inputs()
    # operator-stated: check_* returns None
    assert head.check_registry(raw, briefs) is None
    # operator-stated: validate_* returns None
    assert head.validate_registry() is None
    entries = _registry_entries(json.loads(raw))
    # operator-stated: the registry holds 47 entries; CONTRACT_300 section 5 (46 -> 47)
    assert len(entries) == 47
    # CONTRACT_300 section 5: the one MET-018/packet rider is the last entry
    assert RIDER in json.dumps(entries[-1])
    # CONTRACT_300 section 5: one rider only
    assert all(RIDER not in json.dumps(entry) for entry in entries[:-1])


def test_v4_refuses_a_registry_that_is_not_base_plus_the_rider():
    """CONTRACT_300 sections 4 and 5 (V4)."""
    raw, briefs = _v4_inputs()
    if RIDER.encode() not in raw:
        pytest.fail("rider name not in the registry bytes")
    renamed = raw.replace(RIDER.encode(), b"MET-018/packex", 1)
    # operator-stated: messages contain MET-018
    assert "MET-018" in _refusal(head.check_registry, renamed, briefs)
    data = json.loads(raw)
    entries = _registry_entries(data)
    del entries[-1]
    dropped = (json.dumps(data, indent=2) + "\n").encode()
    # operator-stated: messages contain MET-018
    assert "MET-018" in _refusal(head.check_registry, dropped, briefs)


def _v6_inputs(raw=None):
    record = _authority()
    changed = record["changedFiles"]
    live = head.reviewed_bytes(head.HUNK_RECORD_PATH)
    afters = {path: head.reviewed_bytes(path) for path in changed}
    classify = head._era_rule(head.READER_PATH, head.READER_NAME).classify
    context = head._v24_context(head.authority(), json.loads(live)["hunkClassContext"])
    return (raw if raw is not None else live), changed, afters, classify, context, head.HUNK_RULE_SHA256


def test_v6_passes_with_k1_steps_and_no_count_pairs():
    """CONTRACT_300 section 4 (V6); operator-stated: at K = 1 steps [1, 2] and countPairs []."""
    args = _v6_inputs()
    # operator-stated: check_* returns None
    assert head.check_hunk_record(*args) is None
    # operator-stated: validate_* returns None
    assert head.validate_hunk_record() is None
    context = _hunk_record()["hunkClassContext"]
    # operator-stated: steps [1, 2] at K = 1
    assert context["steps"] == [1, 2]
    # operator-stated: countPairs []
    assert context["countPairs"] == []


def _v6_mutated(mutate):
    data = _hunk_record()
    mutate(data)
    return (json.dumps(data, indent=2) + "\n").encode()


@pytest.mark.parametrize(
    "mutation",
    ["extra-member", "unknown-class", "steps-k2", "count-pair"],
)
def test_v6_refuses_record_mutations(mutation):
    """CONTRACT_300 section 4 (V6): closed members, vocabulary, steps [1, 2], countPairs []."""

    def mutate(data):
        if mutation == "extra-member":
            data["unexpectedMember"] = True
        elif mutation == "unknown-class":
            data["classes"] = _unknown_class(data["classes"])
        elif mutation == "steps-k2":
            data["hunkClassContext"]["steps"] = [1, 2, 3]
        else:
            data["hunkClassContext"]["countPairs"] = [[1, 2]]

    args = list(_v6_inputs(_v6_mutated(mutate)))
    # operator-stated: messages contain MET-018
    assert "MET-018" in _refusal(head.check_hunk_record, *args)


def test_v6_refuses_another_rule_digest():
    """CONTRACT_300 section 4 (V6): v2.5's rule digest."""
    args = list(_v6_inputs())
    args[5] = "0" * 64
    # operator-stated: messages contain MET-018
    assert "MET-018" in _refusal(head.check_hunk_record, *args)


def test_head_runs_whole_over_the_current_catalog():
    """CONTRACT_300 section 4: validate_met_018 runs the checks in order."""
    # operator-stated: validate_* returns None
    assert head.validate_met_018(_catalog()) is None


# ---------------------------------------------------------------- YAML, catalog, table, registry


def test_met_018_yaml_fields():
    """CONTRACT_300 section 5; operator-stated: 16 keys, one per line."""
    raw = head.reviewed_bytes("task-packets/MET-018.yaml")
    data = head.safe_load(raw)
    # CONTRACT_300 section 1
    assert data["id"] == "MET-018"
    # CONTRACT_300 section 5: predecessors ["MET-017"]
    assert data["predecessors"] == ["MET-017"]
    # operator-stated: 16 keys
    assert len(data) == 16
    # operator-stated: each key on one line
    assert len(raw.decode("utf-8").splitlines()) == 16
    line = data["contracts"][0]
    # CONTRACT_300 section 5: the contracts line names e8e82039 (header: the full id)
    assert "e8e820394be338c67dedf3db6891c36334303ace" in line
    # CONTRACT_300 inputs and section 5: its tree 802abdb3
    assert "tree 802abdb3" in line
    # CONTRACT_300 section 5: holding 326 immutable packets including MET-017
    assert "326 immutable packets including MET-017" in line


def test_historical_catalog_peels_to_the_baseline():
    """CONTRACT_300 sections 1 and 4; operator-stated: historical_catalog returns the era catalog."""
    record = head.authority()
    era = head.historical_catalog(_catalog())
    # operator-stated: the era catalog is the authority's baselinePackets ids
    assert set(era) == set(record["baselinePackets"])
    # CONTRACT_300 section 1: 326 YAMLs at e8e82039
    assert len(record["baselinePackets"]) == 326
    # operator-stated: without NEW_PACKET and the product
    assert "MET-018" not in era and K2 not in era


def test_historical_catalog_refuses_a_lost_packet():
    """operator-stated: historical_catalog refuses any other mapping."""
    packets = _catalog()
    del packets[COMPARATOR]
    message = _refusal(head.historical_catalog, packets)
    # operator-stated: the message
    assert "unexpected packet addition or loss" in message


def test_plan_page_carries_item_16_for_k2():
    """CONTRACT_300 section 5: R04's plan page, item 16 CTRL-CLOSURE-001-verified-reruns after item 15."""
    text = head.reviewed_bytes(PLAN_PAGE).decode("utf-8")
    item16 = re.search(r"16\D{0,12}CTRL-CLOSURE-001-verified-reruns", text)
    item15 = re.search(r"15\D{0,12}CTRL-TRANSPORT-002A", text)
    # CONTRACT_300 section 5: item 16 CTRL-CLOSURE-001-verified-reruns
    assert item16 is not None
    # CONTRACT_300 section 5: after item 15 (CTRL-TRANSPORT-002A)
    assert item15 is not None and item15.start() < item16.start()
    # CONTRACT_300 section 5: "published by MET-018"
    assert "published by MET-018" in text[item16.start():]


def test_weights_table_rows():
    """CONTRACT_300 section 6: 229 keys, the head test and the D5a file hold rows, no member test does."""
    pairs = _table()
    raw_keys = [key for key, _ in pairs]
    effective = dict(pairs)
    # CONTRACT_300 section 6: a successor replaces its file's row value only (raw keys = effective keys)
    assert raw_keys == list(effective)
    # operator-stated: 229 entries; CONTRACT_300 section 6 (227 -> 229)
    assert len(effective) == 229
    # CONTRACT_300 section 6: the head test and 300's D5a file hold rows
    assert {"tests/test_met_018.py", "tests/test_met_018_oracle.py"} <= set(effective)
    # CONTRACT_300 section 6: M1's test and the exemption's test take no row
    assert not ({"tests/test_redteam_fixtures_v2.py", OWNERSHIP_TEST} & set(effective))
    not_files = []
    for key in raw_keys:
        try:
            data = head.reviewed_bytes(key)
        except (OSError, ValueError, KeyError):
            not_files.append(key)
            continue
        if not isinstance(data, bytes):
            not_files.append(key)
    # CONTRACT_300 section 6: every key names a regular file
    assert not_files == []
