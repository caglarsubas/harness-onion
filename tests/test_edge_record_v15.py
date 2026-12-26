"""MET-035 (EDGE-V15): operator edge record v15 with the two rows for the gate channel I05 v5: record, README, checker.

The live files pass scripts/validate_edge_record_v15.py. Then failing cases for each of its three codes: every case
changes a copy of the live bytes behind an injected reader. Only the case of an executable file writes, into a temporary
folder."""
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


EX = _load("scripts/validate_edge_record_v15.py", "validate_edge_record_v15_under_test")
READ = EX.disk_reader(ROOT)
FILES = (EX.V14_PATH, EX.RECORD_PATH, EX.RECORD_README_PATH) + EX.NEW_FILES
RAW = {path: READ(path) for path in FILES}
RECORD, V14 = json.loads(RAW[EX.RECORD_PATH]), json.loads(RAW[EX.V14_PATH])
README = RAW[EX.RECORD_README_PATH].decode("utf-8")


def _refusals(files=None):
    over = dict(files or {})
    return EX.check(lambda path: over[path] if path in over else RAW[path])


def _codes(files=None):
    return [code for code, _ in _refusals(files)]


def _changed(change):
    record = copy.deepcopy(RECORD)
    change(record)
    return {EX.RECORD_PATH: EX.dump(record)}


def _readme(old, new):
    assert old in README, "the README has this text: " + old
    return {EX.RECORD_README_PATH: README.replace(old, new).encode("utf-8")}


def test_live_files_pass(capsys):
    assert EX.check(READ) == [], "the live files have no refusal"
    assert EX.main([str(ROOT)]) == 0, "main accepts the live tree"
    assert capsys.readouterr().out == "EDGE RECORD V15 OK: 87 rows (85 carried, 2 new)\n", "the printed line"


def test_the_record_is_v14_and_two_rows():
    """The values stand here once more, so that a wrong constant in the checker is seen."""
    assert RECORD["artifacts"][:85] == V14["artifacts"] and len(RECORD["artifacts"]) == 87, "85 rows and two more"
    folder, consumer = "architecture/i05-gate-channel-v5/", "host-enforcement/contracts/i05-v5/"
    for row, name in zip(RECORD["artifacts"][85:], ("README.md", "vectors.json")):
        assert row == {"providerPath": folder + name, "providerCommit": None, "sha256": EX.sha(RAW[folder + name]),
                       "mode": "100644", "consumerPath": consumer + name, "consumerPacket": "HE-003A4",
                       "relation": "BYTE_IDENTICAL", "status": "REGISTERED_BEFORE_USE",
                       "providerPacket": "MET-035"}, "the row of " + name
    different = [key for key in V14 if RECORD[key] != V14[key]]
    assert different == ["artifact", "artifacts", "supersedes", "notes"], "nothing else differs from v14"
    assert RECORD["supersedes"] == {"path": "architecture/artifact-edges/operator-harness-engineering-v14.json",
                                    "sha256": "sha256:" + EX.sha(RAW[EX.V14_PATH]), "packet": "MET-034"}, "v14 is bound"


# ---- EX_FILES


@pytest.mark.parametrize("path", FILES)
def test_a_missing_file_is_refused(path):
    def read(name):
        if name == path:
            raise FileNotFoundError(name)
        return RAW[name]
    refusals = EX.check(read)
    assert [code for code, _ in refusals] == ["EX_FILES"] and path in refusals[0][1], "the missing file is named"


@pytest.mark.parametrize("path", FILES)
def test_a_file_that_is_no_bytes_is_refused(path):
    assert _codes({path: None}) == ["EX_FILES"], "None in place of a file"


def test_another_v14_is_refused():
    assert _codes({EX.V14_PATH: RAW[EX.V14_PATH] + b"\n"}) == ["EX_FILES"], "one byte more in v14"


def test_another_json_form_or_a_doubled_member_is_refused():
    raw = RAW[EX.RECORD_PATH]
    line = b' "graph": "buildArtifact",\n'
    assert raw.count(line) == 1, "the line that is doubled below"
    for other, words in ((raw[:-1], "without the last newline"), (EX.dump(RECORD).replace(b"\n ", b"\n  "), "indent 2"),
                         (raw.replace(line, line * 2), "a member twice"), (b"[]\n", "a list"),
                         (raw.replace(b"null", b"NaN", 1), "a number that is not finite"), (b"{", "half a file")):
        assert _codes({EX.RECORD_PATH: other}) == ["EX_FILES"], words


# ---- EX_ROWS


def _row(at, key, value):
    return lambda record: record["artifacts"][at].__setitem__(key, value)


def _swap(one, other):
    def change(record):
        rows = record["artifacts"]
        rows[one], rows[other] = rows[other], rows[one]
    return change


def _keys_turned(at):
    return lambda record: record["artifacts"].__setitem__(at, dict(reversed(record["artifacts"][at].items())))


ROW_VALUES = {"providerPath": "architecture/i05-gate-channel-v4/README.md", "providerCommit": "0" * 40,
              "sha256": "0" * 64, "mode": 100644, "consumerPath": "host-enforcement/contracts/i05-v4/README.md",
              "consumerPacket": "HE-003A3", "relation": "DERIVED", "status": "IN_USE", "providerPacket": "MET-034"}
CHANGES = {
    "a carried row less": lambda r: r["artifacts"].pop(0),
    "the last row is gone": lambda r: r["artifacts"].pop(),
    "the last row twice": lambda r: r["artifacts"].append(copy.deepcopy(r["artifacts"][-1])),
    "no row": lambda r: r.__setitem__("artifacts", []),
    "the rows are no list": lambda r: r.__setitem__("artifacts", {}),
    "a row that is no object": lambda r: r["artifacts"].__setitem__(-1, "row"),
    "the rows turned round": lambda r: r["artifacts"].reverse(),
    "the first two swapped": _swap(0, 1),
    "the two new ones swapped": _swap(-1, -2),
    "a new row before a carried one": _swap(84, 85),
    "a carried row's mode": _row(0, "mode", "100644"),
    "a carried row's status": _row(84, "status", "IN_USE"),
    "a tenth key": _row(-1, "note", "x"),
    "a key less": lambda r: r["artifacts"][-1].pop("providerPacket"),
    "a new row's keys in another order": _keys_turned(-1),
    "a carried row's keys in another order": _keys_turned(0),
    "another artifact": lambda r: r.__setitem__("artifact", "broker-worker-v1"),
    "a member more": lambda r: r.__setitem__("more", 1),
    "a member less": lambda r: r.pop("ownerDecisions"),
    "no rules": lambda r: r.__setitem__("rules", []),
    "supersedes names v13": lambda r: r["supersedes"].__setitem__("path", EX.V14_PATH.replace("v14", "v13")),
    "supersedes with another packet": lambda r: r["supersedes"].__setitem__("packet", "MET-014"),
    "supersedes with another digest": lambda r: r["supersedes"].__setitem__("sha256", "sha256:" + "0" * 64),
    "three notes": lambda r: r["notes"].pop(),
}
CHANGES.update({"a new row's %s, row %d" % (key, at): _row(at, key, value) for at in (85, 86)
                for key, value in ROW_VALUES.items()})
CHANGES.update({"note %d" % (at + 1): lambda r, at=at: r["notes"].__setitem__(at, r["notes"][at] + " More.")
                for at in range(4)})


@pytest.mark.parametrize("name", CHANGES)
def test_another_record_is_refused(name):
    assert _codes(_changed(CHANGES[name])) == ["EX_ROWS"], name


@pytest.mark.parametrize("key", EX.CARRIED)
def test_each_carried_member_is_v14s(key):
    assert _codes(_changed(lambda record: record.__setitem__(key, "x"))) == ["EX_ROWS"], key


def test_true_is_not_one():
    """v14 has no number, so the comparison itself is asked."""
    assert not EX.same([1], [True]) and not EX.same([1], [1.0]) and EX.same({"a": 1, "b": 2}, {"b": 2, "a": 1})


# ---- the two files are bound by their bytes, whatever they say


@pytest.mark.parametrize("path", EX.NEW_FILES)
def test_a_changed_file_of_i05_v5_needs_a_new_row(path):
    changed = {path: RAW[path] + b" "}
    assert _codes(changed) == ["EX_ROWS", "EX_README"], "the row and the README have the old digest"
    row = EX.NEW_FILES.index(path) - 2
    changed.update(_changed(_row(row, "sha256", EX.sha(changed[path]))))
    assert _codes(changed) == ["EX_README"], "the row is new, the README is not"
    changed.update(_readme(EX.sha(RAW[path])[:12], EX.sha(changed[path])[:12]))
    assert _codes(changed) == [], "both are new"


# ---- EX_README


@pytest.mark.parametrize("old,new", [
    (EX.V14_SHA256, "0" * 64), (EX.V14_PATH, "v14"), ("operator-harness-engineering-v15.json", "v15"),
    ("`%s`" % EX.NEW_FILES[0], "`README.md`"), ("`%s`" % EX.NEW_FILES[1], "`vectors.json`"),
    (EX.sha(RAW[EX.NEW_FILES[0]])[:12], "0" * 12), (EX.sha(RAW[EX.NEW_FILES[1]])[:12], "0" * 12)])
def test_a_readme_that_names_something_else_is_refused(old, new):
    assert _codes(_readme(old, new)) == ["EX_README"], old


def test_the_two_digests_stand_at_their_own_files():
    first, second = (EX.sha(RAW[path])[:12] for path in EX.NEW_FILES)
    swapped = README.replace(first, "x" * 12).replace(second, first).replace("x" * 12, second)
    assert _codes({EX.RECORD_README_PATH: swapped.encode("utf-8")}) == ["EX_README"], "the two digests swapped"


# ---- the checker's own reader


def test_an_executable_file_is_refused(tmp_path):
    for path in FILES:
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(RAW[path])
        target.chmod(0o644)
    assert EX.check(EX.disk_reader(tmp_path)) == [], "the copy passes"
    for path in FILES:
        (tmp_path / path).chmod(0o755)
        refusals = EX.check(EX.disk_reader(tmp_path))
        assert [code for code, _ in refusals] == ["EX_FILES"] and "executable" in refusals[0][1], path
        (tmp_path / path).chmod(0o644)


@pytest.mark.parametrize("path", ["", "/etc/hosts", "../x", "a//b", "a/./b", "a\\b", "a\nb", None])
def test_an_unsafe_path_is_refused(path):
    with pytest.raises(ValueError, match="unsafe repository path"):
        READ(path)
