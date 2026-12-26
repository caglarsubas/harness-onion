"""MET-035 (I05-V5): the gate channel with several cases under one run nonce: vectors, text, model and checker.

The live files pass scripts/validate_i05_gate_channel_v5.py. The rows of vectors.json and the published rows of v3, its
supplement and v4 run in one test for each group, and a message names every row that differs. Then failing cases for each
of the checker's nine codes: a changed file, a changed row, or a model with one rule planted out. Every case changes a copy
of the live bytes behind an injected reader; no file is written."""
import copy
import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CHECKER = "scripts/validate_i05_gate_channel_v5.py"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / CHECKER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GC = _load("validate_i05_gate_channel_v5_under_test")
MODEL = GC.model
READ = GC.disk_reader(ROOT)
OWN = (GC.README_PATH, GC.VECTORS_PATH, GC.STATUS_PATH, GC.COVERAGE_PATH)
RAW = {path: READ(path) for path in tuple(GC.PUBLISHED) + OWN + GC.OLD_MODELS + (GC.MODEL_PATH,)}
README, SOURCE = (RAW[path].decode("utf-8") for path in (GC.README_PATH, GC.MODEL_PATH))
VECTORS, STATUS, COVERAGE = (GC.parse(RAW[path]) for path in OWN[1:])
DATA = {path: GC.parse(raw) for path, raw in RAW.items() if path in GC.PUBLISHED and path.endswith(".json")}
SCHEMA = DATA[GC.V3 + "channel.schema.json"]
ROWS, PUBLISHED_ROWS = GC.replay_vectors(VECTORS, SCHEMA), GC.replay_published(DATA)
GROUPS = ("configRefusals", "eventRefusals", "transcripts", "orderTranscripts", "starts", "endStates")
PUBLISHED_COUNTS = {"v3 transcripts": 120, "supplement transcripts": 6, "v4 transcripts and orders": 38,
                    "v3 refused configurations": 5, "v4 refused configurations": 9, "v4 refused events": 9,
                    "agreement": 42, "frames": 34, "byte frames": 14}


def _refusals(files=None, checker=GC):
    over = dict(files or {})

    def read(path):
        raw = over[path] if path in over else RAW[path]
        if raw is None:
            raise FileNotFoundError(path)
        return raw
    return checker.check(read)


@pytest.fixture
def known_rows(monkeypatch):
    """The rows as they came out above, for a case that changes neither the vectors nor the model."""
    monkeypatch.setattr(GC, "replay_vectors", lambda _vectors, _schema: ROWS)
    monkeypatch.setattr(GC, "replay_published", lambda _data: PUBLISHED_ROWS)


def _refused_with(code, words, files, checker=GC):
    refusals = _refusals(files, checker)
    assert code in [found for found, _ in refusals], "%s is among the refusals: %s" % (code, refusals)
    assert words in " ".join(message for found, message in refusals if found == code), "the message names: " + words
    return [found for found, _ in refusals]


def _text(old, new, path=GC.README_PATH):
    text = RAW[path].decode("utf-8")
    assert text.count(old) == 1, "the text stands there once: " + old
    return {path: text.replace(old, new).encode("utf-8")}


# ---- the live files


def test_live_files_pass(capsys):
    assert GC.check(READ) == [], "the live files have no refusal"
    assert GC.main([str(ROOT)]) == 0, "main accepts the live tree"
    assert "I05 GATE CHANNEL V5 OK" in capsys.readouterr().out, "the printed line"


@pytest.mark.parametrize("group", GROUPS)
def test_every_row_of_the_vectors_comes_out_as_stated(group):
    rows = [row for row in ROWS if row.group == group]
    assert [row.id for row in rows] == [line["id"] for line in VECTORS[group]] != [], "every row of the file ran"
    assert [row.id for row in rows if not GC.same(row.got, row.stated)] == [], "rows with another result"


@pytest.mark.parametrize("group", PUBLISHED_COUNTS)
def test_every_published_row_comes_out_as_published(group):
    names = ("v4 transcripts", "v4 orderTranscripts") if group == "v4 transcripts and orders" else (group,)
    rows = [row for row in PUBLISHED_ROWS if row.group in names]
    assert len(rows) == PUBLISHED_COUNTS[group], "every published row ran"
    assert [row.id for row in rows if not GC.same(row.got, row.stated)] == [], "rows with another result"


def test_every_number_of_an_answer_is_a_whole_number():
    def numbers(value, place):
        if type(value) is dict:
            for key, child in value.items():
                yield from numbers(child, place + "." + key)
        elif type(value) is list:
            for child in value:
                yield from numbers(child, place)
        elif isinstance(value, float) or (type(value) is bool and place.rsplit(".", 1)[1] in whole):
            yield place
    whole = {"sequence", "actionId", "stampsIssued", "consumptions", "httpStatus", "writeId"}
    wrong = {place for row in ROWS + PUBLISHED_ROWS for place in numbers(row.got, row.group)}
    assert wrong == set(), "a number that is no whole number"


# ---- a case of the author's own, from the README


def _events(name, count):
    line = next(line for line in VECTORS["transcripts"] if line["id"] == name)
    return VECTORS["configs"][line["config"]], copy.deepcopy(line["events"][:count])


def _run_of(config, events):
    before = GC._text([config, events])
    outputs, final, _ = MODEL.replay_observed(config, events, SCHEMA)
    assert GC._text([config, events]) == before, "a call leaves its arguments as they are"
    return outputs, final


def test_an_end_before_the_last_bind_does_not_count_after_a_restart():
    """README 5.6: whether the execution has expired comes from the last BIND and what follows it. V60 asks it too."""
    config, events = _events("V58", 4)
    _, final = _run_of(config, events + [{"type": "GATE_RESTART"}, {"type": "EXPIRE"}])
    binds = [record[1] for record in final["journal"] if record[0] == "BIND"]
    assert len(binds) == 2 and binds[0] != binds[1], "two executions were bound"
    assert [record for record in final["journal"] if record[0] != "BIND"] == [
        ["EXPIRED", binds[0]], ["RESTARTED", "HELD"], ["EXPIRED", binds[1]]], "the second end is recorded too"
    assert final["state"] == "HELD", "the state after the restart"


# ---- the arguments of a call


def test_a_replay_leaves_its_arguments_as_they_are():
    for line in VECTORS["transcripts"] + VECTORS["orderTranscripts"]:
        config, events = VECTORS["configs"][line["config"]], line["events"]
        before = GC._text([config, events])
        MODEL.replay_observed(config, events, SCHEMA)
        assert GC._text([config, events]) == before, "changed by " + line["id"]


def test_a_start_leaves_its_arguments_as_they_are():
    for line in VECTORS["starts"]:
        config = GC.config_of(line, VECTORS["configs"][line["config"]])
        journal = [GC._entry(record) for record in line["journal"] or []]
        before = GC._text([config, journal])
        GC._tell(lambda: MODEL.start_on_journal(config, journal, bool(line["failureMarker"])))
        assert GC._text([config, journal]) == before, "changed by " + line["id"]


# ---- GC_FILES


@pytest.mark.parametrize("path", RAW)
def test_a_missing_file_is_refused(path):
    assert _refused_with("GC_FILES", path, {path: None}) == ["GC_FILES"], "nothing runs after a missing file"


def test_a_published_file_with_one_byte_more_is_refused():
    for path in tuple(GC.PUBLISHED) + (GC.VECTORS_PATH,):
        assert [code for code, _ in _refusals({path: RAW[path] + b" "})] == ["GC_FILES"], path


def test_a_doubled_member_or_another_json_form_is_refused():
    line = '  "packet": "MET-035",\n'
    _refused_with("GC_FILES", "doubled", _text(line, line * 2, GC.STATUS_PATH))
    _refused_with("GC_FILES", "form", {GC.STATUS_PATH: json.dumps(STATUS).encode("utf-8")})
    _refused_with("GC_FILES", "form", {GC.COVERAGE_PATH: RAW[GC.COVERAGE_PATH].rstrip()})


# ---- GC_TEXTS, GC_KINDS, GC_MARKS: the README


@pytest.mark.parametrize("code,words,old,new", [
    ("GC_TEXTS", "README 2", "`a case is not a closed v5 case` |", "`a case is not a closed case` |"),
    ("GC_TEXTS", "README 2", "| `an incomplete priorBindings record` |", "| `an incomplete prior record` |"),
    ("GC_TEXTS", "5.2", "`a journal record does not fit the signed configuration`. Nobody", "`it does not fit`. Nobody"),
    ("GC_KINDS", "EXPIRED", "| `EXPIRED` | executionId |", "| `EXPIRED` | execution |"),
    ("GC_KINDS", "ARM", "`CREATE`, `GET` or `DELETE`; a digest; a UID", "`CREATE`, `GET`, `PATCH` or `DELETE`; a digest; a UID"),
    ("GC_KINDS", "14 kinds", "| `DRAIN_STARTED` | none | |\n", ""),
    ("GC_KINDS", "MAINT_HELD", "| `MAINT_HELD` | `HELD` |", "| `MAINT_HELD` | `HELD` or `CLOSED` |"),
    ("GC_KINDS", "aborted", "`WRITER_PROTOCOL_FAILURE` or `UPSTREAM_TIMEOUT`", "`UPSTREAM_TIMEOUT`"),
    ("GC_KINDS", "26 pairs", "| `RECONCILIATION_REQUIRED` | `HELD` |", "| `RECONCILIATION_REQUIRED` | `INVALIDATED` |"),
    ("GC_KINDS", "values", "| UID | 1 to 128 signs", "| UID | 1 to 127 signs"),
    ("GC_STATUS", "claim nothing", "No enforcement and no live result.", "It is enforced.")])
def test_a_readme_that_says_something_else_is_refused(known_rows, code, words, old, new):
    _refused_with(code, words, _text(old, new))


def test_a_model_source_with_another_text_is_refused(known_rows):
    changed = SOURCE.replace('"a run is not a closed v5 run"', '"a run is not closed"')
    _refused_with("GC_TEXTS", "stands in the model", {GC.MODEL_PATH: changed.encode("utf-8")})


@pytest.mark.parametrize("path", [GC.README_PATH, GC.STATUS_PATH, GC.MODEL_PATH])
def test_a_mark_of_an_open_point_is_refused(known_rows, path):
    for mark in GC.MARKS:
        raw = GC.dump(dict(STATUS, notes=[mark])) if path == GC.STATUS_PATH else RAW[path] + b"\n# " + mark.encode("utf-8")
        _refused_with("GC_MARKS", mark, {path: raw})


# ---- GC_STATUS


@pytest.mark.parametrize("key,value", [
    ("enforcement", "ENFORCED"), ("liveResult", "PASS"), ("evidenceClass", "LIVE"), ("packet", "MET-034"),
    ("status", "ADOPTED"), ("contract", "x"), ("date", "soon"), ("notes", [1]), ("notes", "x"),
    ("buildsOn", STATUS["buildsOn"][1:]), ("readsAnew", STATUS["readsAnew"][:1]),
    ("readsAnew", [dict(STATUS["readsAnew"][0], sentence="No such sentence.")] + STATUS["readsAnew"][1:]), ("more", 1)])
def test_a_status_that_says_something_else_is_refused(known_rows, key, value):
    _refused_with("GC_STATUS", "", {GC.STATUS_PATH: GC.dump(dict(STATUS, **{key: value}))})


# ---- GC_VECTORS and GC_TEXTS: changed rows. The digest of vectors.json is pinned, so the pin moves with them here.


def _moved(monkeypatch, change):
    changed = copy.deepcopy(VECTORS)
    change(changed)
    raw = json.dumps(changed).encode("utf-8")
    monkeypatch.setattr(GC, "VECTORS_SHA256", GC.digest(raw))
    return {GC.VECTORS_PATH: raw}


def _by(vectors, group, name):
    return next(line for line in vectors[group] if line["id"] == name)


def _as_float(vectors):
    counters = _by(vectors, "transcripts", "V57")["final"]["counters"]
    counters["consumptions"] = float(counters["consumptions"])


@pytest.mark.parametrize("words,change", [
    ("transcripts V02", lambda v: _by(v, "transcripts", "V02")["outputs"][-1]["response"].update(reason="UNKNOWN_BINDING")),
    ("transcripts V57", _as_float),
    ("orderTranscripts OB01", lambda v: _by(v, "orderTranscripts", "OB01")["observations"].append({})),
    ("starts S203", lambda v: _by(v, "starts", "S203")["expect"].update(state="CLOSED")),
    ("starts S47", lambda v: _by(v, "starts", "S47")["then"][1]["answer"]["response"].update(reason="UNKNOWN_BINDING")),
    ("endStates Z03", lambda v: _by(v, "endStates", "Z03")["final"].update(channel="OPEN")),
    ("configRefusals C20", lambda v: _by(v, "configRefusals", "C20").update(expect=GC.NEW_TEXTS[1]))],
    ids=["an answer", "1 as 1.0", "an observation", "a start", "an answer after a start", "an end state", "a refusal"])
def test_a_row_that_states_something_else_is_named(monkeypatch, words, change):
    _refused_with("GC_VECTORS", words, _moved(monkeypatch, change))


def test_the_texts_that_the_rows_expect(monkeypatch):
    own = _moved(monkeypatch, lambda v: _by(v, "configRefusals", "C20").update(expect="a text of its own"))
    _refused_with("GC_TEXTS", "a text of its own", own)
    less = _moved(monkeypatch, lambda v: v.update(configRefusals=[
        line for line in v["configRefusals"] if line["expect"] != GC.NEW_TEXTS[3]]))
    _refused_with("GC_TEXTS", "no row expects", less)


def test_each_row_is_named_when_it_differs():
    silent = []
    for row in ROWS + PUBLISHED_ROWS:
        told = GC._tell(lambda: GC.refuse_different([row._replace(stated="another")])).get("refused", "")
        if "%s %s" % (row.group, row.id) not in told:
            silent.append(row.id)
    assert silent == [], "rows that differ and are not named"


# ---- GC_REACHED


def _line(name, test="test_there"):
    return {"alternative": name, "testFile": "tests/test_old.py", "test": test}


def _coverage(*lines):
    return {GC.COVERAGE_PATH: GC.dump(dict(COVERAGE, notReached=list(lines))),
            "tests/test_old.py": b"class T:\n    def test_there(self):\n        pass\n"}


@pytest.mark.parametrize("words,files", [
    ("listed and reached: BIND 4a", _coverage(_line("BIND 4a"))), ("not known", _coverage(_line("BIND 4b"))),
    ("closed line", _coverage(dict(_line("BIND 4a"), more=1))),
    ("closed coverage", {GC.COVERAGE_PATH: GC.dump(dict(COVERAGE, more=1))})])
def test_another_coverage_file_is_refused(known_rows, words, files):
    _refused_with("GC_REACHED", words, files)


def test_each_alternative_is_named_when_its_rows_are_gone():
    found, silent = GC.reached(VECTORS, ROWS), []
    assert set(found) == set(GC.ALTERNATIVES), "every alternative is reached"
    for name in GC.ALTERNATIVES:
        fewer = {group: [line for line in VECTORS[group] if line["id"] not in found[name]] for group in GROUPS}
        if name.startswith("list:"):        # its rows are end states; their starts stay
            fewer["starts"] = VECTORS["starts"]
        starts = {line["id"] for line in fewer["starts"]}
        fewer["endStates"] = [line for line in fewer["endStates"] if line["start"] in starts]
        told = GC._tell(lambda: GC.check_reached(dict(VECTORS, **fewer), ROWS, COVERAGE, None)).get("refused", "")
        if name not in told:
            silent.append(name)
    assert silent == [], "alternatives whose loss is not named"


def test_only_what_an_old_test_shows_may_stand_in_the_coverage_file():
    """Without V56 one alternative that v3 knows is reached by no row: refused without a line, accepted with one."""
    fewer = dict(VECTORS, transcripts=[line for line in VECTORS["transcripts"] if line["id"] != "V56"])
    name = "start: a RESTARTED that cannot be written"

    def told(*lines):
        files = _coverage(*lines)
        return GC._tell(lambda: GC.check_reached(fewer, ROWS, GC.parse(files[GC.COVERAGE_PATH]), files.get))
    assert name in told()["refused"], "without a line"
    assert told(_line(name)) == {"answer": None}, "with a line that names an existing test"
    assert "no such test" in told(_line(name, "test_gone"))["refused"], "with a test that does not exist"


# ---- the model: one rule planted out at a time


PLANTED = {
    "GC_VECTORS": [
        ("the end of one nonce counts for the next", "self.expired, self.actions, self.mutation_keys, self.created_uids "
         "= False, {}, set(), {}", "self.actions, self.mutation_keys, self.created_uids = {}, set(), {}"),
        ("RESTARTED records no state", 'elif kind in ("DRAINED", "RESTARTED"):', 'elif kind == "DRAINED":'),
        ("a restart forgets the end", "self.expired = self.expired or (self.bound", "self.expired = False and (self.bound"),
        ("an end before the last BIND counts after a restart",
         'self.bound, self.expired = {"executionId": record[1], "runNonce": record[2]}, False',
         'self.bound = {"executionId": record[1], "runNonce": record[2]}'),
        ("BIND 6e", '"6e": p["runNonce"] in self.expired_nonces', '"6e": False'),
        ("the record of a BIND has the nonce's manifests", 'p["reservationDigest"], digests, identities)',
         'p["reservationDigest"], sorted(d for c in run["cases"].values() for d in c["manifests"]), identities)')],
    "GC_PUBLISHED": [
        ("the converter sorts", '"manifests": run.pop("manifests")}', '"manifests": sorted(run.pop("manifests"))}'),
        ("DRAINED records no state", 'elif kind in ("DRAINED", "RESTARTED"):', 'elif kind == "RESTARTED":')],
    "GC_REACHED": [("a torn record does not count", "if self.marker or torn or", "if self.marker or")],
    "GC_NUMBERS": [("true is a number", "type(value) is int and low", "isinstance(value, int) and low")],
    "GC_KINDS": [
        ("a record without a form in UTF-8", "canonical(record)       #", "pass  #"),
        ("a deep entry", "gate.journal = _copy(journal)", "gate.journal = copy.deepcopy(journal)")]}


@pytest.mark.parametrize("code,name,old,new", [(code,) + plant for code, plants in PLANTED.items() for plant in plants],
                         ids=[plant[0] for plants in PLANTED.values() for plant in plants])
def test_a_model_without_one_rule_is_refused(monkeypatch, code, name, old, new):
    assert SOURCE.count(old) == 1, "the rule stands in the model once"
    planted = types.ModuleType("i05_gate_channel_v5")
    monkeypatch.setitem(sys.modules, "i05_gate_channel_v5", planted)
    exec(compile(SOURCE.replace(old, new), GC.MODEL_PATH, "exec"), planted.__dict__)
    checker = _load("validate_i05_gate_channel_v5_planted")
    assert checker.model is planted, "the checker runs the planted model"
    _refused_with(code, "", {}, checker)


def test_the_readers_paths():
    for path in ("", "/etc/hosts", "../x", "a//b", "a/./b", "a\\b", "a\nb", None):
        with pytest.raises(ValueError, match="unsafe repository path"):
            READ(path)
