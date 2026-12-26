#!/usr/bin/env python3
"""I05 broker-gate channel v5 (MET-035): the checker of its text, vectors, status, coverage and model.

check(read) reads exact repository paths through an injected byte reader (no listing) and returns its refusals as
(code, message) pairs, in the order the codes run; [] when everything holds. The model is
scripts/i05_gate_channel_v5.py.
- GC_FILES: the files of v3, its supplement, v4 and I07 that status.json names have their published bytes, vectors.json
  has the pinned digest, and the JSON files parse without a doubled member.
- GC_VECTORS: every row of vectors.json gives the stated answers, end state and journal, or the stated refusal text.
- GC_PUBLISHED: everything that v4's own checker replays gives its published result on v5's model, through the converter;
  the converter changes nothing but the form of `runs`.
- GC_TEXTS: the seven new refusal texts stand in the README, in the model and in a vector; the old ones are those of v3's
  and v4's published models; no row expects another text.
- GC_REACHED: each alternative of the rules is reached alone by a row, or stands in coverage.json; there only what is
  known from v3 or v4 may stand, each with an existing test.
- GC_NUMBERS: `true` and `1.0` are no number, in a frame, in the kernel table and in a journal record.
- GC_KINDS: the README's table of the record kinds and the model's are the same: 22 kinds, 26 pairs of reason and state;
  the published journals fit it.
- GC_MARKS: no mark of an open point is left.
- GC_STATUS: the closed status; no enforcement and no live result is claimed.
If a file is missing or another one, the check stops there. Two values are the same only if their canonical JSON is, so
1, true and 1.0 are three values. What a row reaches is read a second time here, from the README and not from the model's
code; only the letters of a BIND come from the model's local list. Data checks only: no gate is started and nothing is
enforced.
"""
from __future__ import annotations

import ast
import base64
import collections
import copy
import hashlib
import json
import re
import stat
import sys
from pathlib import Path

try:
    import i05_gate_channel_v5 as model
except ImportError:
    from scripts import i05_gate_channel_v5 as model

ROOT = Path(__file__).resolve().parents[1]
MAX_BYTES = 16_777_216
FOLDER = "architecture/i05-gate-channel-v5/"
README_PATH, VECTORS_PATH, STATUS_PATH, COVERAGE_PATH = (
    FOLDER + name for name in ("README.md", "vectors.json", "status.json", "coverage.json"))
MODEL_PATH = "scripts/i05_gate_channel_v5.py"
OLD_MODELS = ("scripts/i05_gate_channel_v3.py", "scripts/i05_gate_channel_v4.py")
VECTORS_SHA256 = "5ef9725e6331ffeae69dce5b20a57c8d7aba3425d37ee55aa5a6fa00cd910e52"
V3, SUPPLEMENT, V4 = ("architecture/i05-gate-channel-v3/", "architecture/i05-gate-channel-v3-supplement/",
                      "architecture/i05-gate-channel-v4/")
I07, I07_V3 = "architecture/i07-policy-write/", "architecture/i07-policy-write-v3/"
PUBLISHED = {
    V3 + "README.md": "f82f43330125640d3ac946d2afc9a1804a21e5e60a7ac4b94e5d6cb6ed2ea3aa",
    V3 + "channel.schema.json": "3bfee13c9d32e82fe5ab908eb6f716bc11881f9d57b324f8ea4a21a3ad35356f",
    V3 + "outcome-mapping.json": "4466f379f1cc669e047cffd8afa5fa88b2cc7648a51e2d38b17f0bd5e2252a3a",
    V3 + "vectors.json": "ab75d86fe54ade7ee2695ef84b200d0473e14e4112e64e7702032593658763ed",
    SUPPLEMENT + "README.md": "c90eacd3692af35fa2f35083779780e93acb4c1b14dbf7b790f28a42ec099ed3",
    SUPPLEMENT + "vectors.json": "1c00bdb3ea112af6098a09158cce3e4a7a6098c9670f490ead4ca65d8bdbb5ac",
    V4 + "README.md": "b0af1f8784c7e9bcdd3793a1002d1000e222a13e5a7613b50b04ce5a116ed04d",
    V4 + "vectors.json": "f314610f7ee3feb08533cb535f0a4c19fc991384b852b99a50a1646b0739b1e9",
    I07 + "README.md": "9e5cb3d1023bc12b9e2643ae42dde5a87640cf04fc8ac1aa88350c65b12ba2dc",
    I07_V3 + "README.md": "a8c51a725b99d84351aba7a326196e7078c239ba4e28d3eaec1cf09fb3dca43d",
    I07_V3 + "vectors.json": "c4c24c5ff15618aa2f0fe0f016011359bc4316220c6e40d5168f9ee24b6f736d",
}
BASE = "CASES"      # vectors.json names no configuration for its rows of refused configurations and refused events
MARKS = ("OWNER-Q", "(date of adoption)", "TODO", "TBD", "PLACEHOLDER", "@" * 2, "[OPEN")

NEW_TEXTS = ("configuration field runs is not an object", "a run is not a closed v5 run", "a case is not a closed v5 case",
             "a request digest belongs to more than one case", "a run with several cases has a case without a manifest",
             "a manifest digest belongs to more than one case", model.DOES_NOT_FIT)
OLD_TEXTS_OF_README = (
    "v4 observes the kernel; a static observedWorkers list is refused (convert_v3_config)",
    "a closed kernel process table", "a closed kernel process", "a run manifest is not in the signed profile",
    "a manifest digest resolves to more than one run", "a manifest identity resolves to more than one manifest",
    "an incomplete priorBindings record")

STATUS_SCHEMA = "planeon.internal.i05-gate-channel-v5-status/v1"
STATUS_FIXED = {"schemaVersion": STATUS_SCHEMA, "packet": "MET-035", "contract": model.MODEL_VERSION,
                "frame": model.FRAME_VERSION, "status": "PUBLISHED", "evidenceClass": "DATA_CHECK_ONLY",
                "enforcement": "NOT_RUN", "liveResult": "NOT_RUN"}
STATUS_KEYS = ("schemaVersion", "packet", "date", "contract", "frame", "status", "evidenceClass", "enforcement",
               "liveResult", "buildsOn", "readsAnew", "notes")
COVERAGE_SCHEMA = "planeon.internal.i05-gate-channel-v5-coverage/v1"

Row = collections.namedtuple("Row", "group id got stated letters")


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "a doubled member: " + key)
        result[key] = value
    return result


def parse(raw: bytes):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)


def dump(value) -> bytes:
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _text(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def same(one, other) -> bool:
    return _text(one) == _text(other)


def _tell(call):
    """What a call gives. A program error is told by its name; it is never a refusal."""
    try:
        return {"answer": call()}
    except ValueError as exc:
        return {"refused": str(exc) if len(exc.args) == 1 else repr(exc.args)}
    except Exception as exc:
        return {"fault": type(exc).__name__}


def _accepted(call):
    told = _tell(call)
    return {"answer": "accepted"} if "answer" in told else told


# ---------------------------------------------------------------- the rows of vectors.json

def config_of(line: dict, config: dict) -> dict:
    config = dict(copy.deepcopy(config), **copy.deepcopy(line["override"]))
    for member in line.get("absent", ()):
        del config[member]
    return config


def _entry(record):
    """vectors.json writes a record given as text with `recordText`, the model with `text`."""
    return {"text": record["recordText"]} if type(record) is dict and set(record) == {"recordText"} else record


def _entry_back(entry):
    return {"recordText": entry["text"]} if type(entry) is dict and set(entry) == {"text"} else entry


def _with_earlier(config: dict, line: dict) -> dict:
    """README 3: "Had bound" means a BIND record in an earlier generation's journal, or an entry in priorBindings. A torn
    record there blocks nothing (README 5.1)."""
    config = copy.deepcopy(config)
    for earlier in line["earlierJournals"]:
        for record in map(model.whole_record, map(_entry, earlier["journal"])):
            if record is not None and record[0] == "BIND":
                for member, more in (("executionIds", [record[1]]), ("runNonces", [record[2]]),
                                     ("manifestDigests", record[4]), ("manifestIdentities", record[5])):
                    config["priorBindings"][member] += more
    return config


def is_first_start(line: dict, generation: str) -> bool:
    """README 5.1, "What a first start is": no journal, no index entry, no failure marker. Everything else is a restart."""
    return line["journal"] is None and generation not in line["index"] and not line["failureMarker"]


def begin(line: dict, configs: dict, schema: dict):
    """One start: what `expect` and `then` say of it, the end state of a restart, and the letters."""
    config = config_of(line, configs[line["config"]])
    generation, marker = config["generation"], bool(line["failureMarker"])
    journal = [_entry(record) for record in line["journal"] or []]
    end = None
    try:
        model.Gate(copy.deepcopy(config))       # the configuration comes before the files and the records
        config = _with_earlier(config, line)
        gate = model.Gate(copy.deepcopy(config))
        if is_first_start(line, generation):
            said = {"start": "FIRST_START", "text": None, "state": gate.state, "newRecords": gate.journal[:],
                    "channel": gate.channel}
        else:
            end = model.start_on_journal(config, journal, marker)
            gate.journal = copy.deepcopy(journal)
            gate.marker = [[generation, "STORAGE_FAILURE"]] if marker else []
            gate._restart()                     # the same start, on a gate that can be asked further
            need(same(gate.snapshot(), end) and same(end["journal"][:len(journal)], journal), "one start, two end states")
            said = {"start": "RESTART", "text": None, "state": end["state"], "newRecords": end["journal"][len(journal):],
                    "channel": end["channel"]}
            end = dict(end, journal=[_entry_back(entry) for entry in end["journal"]])
    except ValueError as exc:
        said = {"start": "REFUSED", "text": str(exc), "state": None, "newRecords": [], "channel": None}
        return {"expect": said, "answers": []}, None, getattr(exc, "alternatives", [])
    answers = []
    for step in line["then"]:
        frame = {"schemaVersion": model.FRAME_VERSION, "generation": generation, "challenge": config["brokerChallenge"],
                 "sequence": gate.next_sequence, "previousDigest": gate.last_digest, "direction": "BROKER_TO_GATE",
                 "operation": step["frame"]["operation"], "payload": copy.deepcopy(step["frame"]["payload"])}
        answers.append(gate.handle({"type": "FRAME", "frame": frame}, schema))
    return {"expect": said, "answers": answers}, end, gate.alternatives


def _refusal_letters(call) -> list:
    try:
        call()
    except ValueError as exc:
        return getattr(exc, "alternatives", [])
    except Exception:
        return []
    return []


def _transcript(config: dict, line: dict, schema: dict):
    """The answers, the end state and the observations of one transcript, and the letters of its refused BINDs."""
    letters = []

    def run():
        gate, outputs = model._run(config, line["events"], schema)
        letters.extend(gate.alternatives)
        return {"outputs": outputs, "final": gate.snapshot(), "observations": copy.deepcopy(gate.observations)}

    return _tell(run), letters


def replay_vectors(vectors: dict, schema: dict) -> list:
    configs, rows, ends = vectors["configs"], [], {}
    for line in vectors["configRefusals"]:
        def build(line=line):
            return model.Gate(config_of(line, configs[BASE]))
        rows.append(Row("configRefusals", line["id"], _accepted(build), {"refused": line["expect"]}, _refusal_letters(build)))
    for line in vectors["eventRefusals"]:
        got = _accepted(lambda: model.replay(configs[BASE], line["events"], schema))
        rows.append(Row("eventRefusals", line["id"], got, {"refused": line["expect"]}, []))
    for group in ("transcripts", "orderTranscripts"):
        for line in vectors[group]:
            got, letters = _transcript(configs[line["config"]], line, schema)
            stated = {"answer": {key: line[key] for key in ("outputs", "final", "observations")}}
            if group == "orderTranscripts" and "answer" in got:
                last = got["answer"]["outputs"][line["from"]["event"]]
                got["answer"]["bind"] = last.get("response", {}).get("reason", last.get("fatal"))
                stated["answer"]["bind"] = line["answer"]
            rows.append(Row(group, line["id"], got, stated, letters))
    for line in vectors["starts"]:
        told = _tell(lambda: begin(line, configs, schema))
        got, ends[line["id"]], letters = told["answer"] if "answer" in told else (told, None, [])
        stated = {"expect": line["expect"], "answers": [step["answer"] for step in line["then"]]}
        rows.append(Row("starts", line["id"], got, stated, letters))
    for line in vectors["endStates"]:
        rows.append(Row("endStates", line["id"], ends.get(line["start"]), line["final"], []))
    return rows


# ---------------------------------------------------------------- the published rows (v3, its supplement, v4)

FRAME_TYPES = {"bytes": bytes, "bytearray": bytearray, "str": lambda raw: raw.decode("ascii")}


def replay_published(data: dict) -> list:
    """Everything that v4's own checker replays, on v5's model, through the converter."""
    schema, mapping = data[V3 + "channel.schema.json"], data[V3 + "outcome-mapping.json"]
    v3, v4, rows = data[V3 + "vectors.json"], data[V4 + "vectors.json"], []
    to_v5 = model.convert_v4_config

    def from_v3(config):
        return to_v5(model.convert_v3_config(config))

    for name, lines in (("v3 transcripts", v3["transcripts"]),
                        ("supplement transcripts", data[SUPPLEMENT + "vectors.json"]["transcripts"])):
        for line in lines:
            got, _ = _transcript(from_v3(v3["configs"][line["config"]]), line, schema)
            got.get("answer", {}).pop("observations", None)     # v3 has no observation
            rows.append(Row(name, line["id"], got, {"answer": {"outputs": line["outputs"], "final": line["final"]}}, []))
    for group in ("transcripts", "orderTranscripts"):
        for line in v4[group]:
            got, _ = _transcript(to_v5(v4["configs"][line["config"]]), line, schema)
            stated = {"answer": {key: line[key] for key in ("outputs", "final", "observations")}}
            rows.append(Row("v4 " + group, line["id"], got, stated, []))
    for name, lines, config, convert in (("v3 refused configurations", v3["configRefusals"], v3["configs"]["ACTIVE"], from_v3),
                                         ("v4 refused configurations", v4["configRefusals"], v4["configs"]["OBSERVING"], to_v5)):
        for line in lines:
            got = _accepted(lambda: model.Gate(convert(config_of(line, config))))
            rows.append(Row(name, line["id"], got, {"refused": line["expect"]}, []))
    for line in v4["eventRefusals"]:
        got = _accepted(lambda: model.replay(to_v5(v4["configs"]["OBSERVING"]), line["events"], schema))
        rows.append(Row("v4 refused events", line["id"], got, {"refused": line["expect"]}, []))
    for line in v3["agreement"]:
        got = _tell(lambda: model.check_agreement(mapping, line["verb"], line["identity"], line["outcome"],
                                                  line["resourceResult"]))
        rows.append(Row("agreement", line["id"], got, {"answer": line["expect"]}, []))
    for line in v3["frames"] + v3["byteFrames"]:
        if "frame" in line:
            got = _accepted(lambda: model.check_frame(line["frame"], schema))
        else:
            raw = FRAME_TYPES[line["inputType"]](base64.b64decode(line["base64"]))
            got = _accepted(lambda: model.decode_frame(raw, schema))
        stated = {"answer": "accepted"} if line["expect"] is None else {"refused": line["expect"]}
        rows.append(Row("frames" if "frame" in line else "byte frames", line["id"], got, stated, []))
    return rows


def check_converter(data: dict) -> None:
    for path, convert in ((V3, lambda c: model.convert_v3_config(c)), (V4, copy.deepcopy)):
        for name, config in data[path + "vectors.json"]["configs"].items():
            before, old = _text(config), convert(config)
            need(_text(config) == before, "the converter leaves its input as it is: " + name)
            mixed = copy.deepcopy(old)          # not sorted, and one member twice: v4 refuses it, and so must v5
            for run in mixed["runs"].values():
                run["manifests"] = sorted(run["manifests"], reverse=True) + run["manifests"][:1]
            for given in (old, mixed):
                before, new = _text(given), model.convert_v4_config(given)
                cases = {nonce: {"bindingDigest": run["bindingDigest"], "serverCertificateDigest": run["serverCertificateDigest"],
                                 "cases": {run["caseId"]: {"requestDigest": run["requestDigest"], "manifests": run["manifests"]}}}
                         for nonce, run in given["runs"].items()}
                need(same(new, dict(given, runs=cases)) and _text(given) == before,
                     "the converter gives each nonce its one case and changes nothing else: " + name)


def refuse_different(rows: list) -> None:
    found = collections.OrderedDict()
    for row in rows:
        if not same(row.got, row.stated):
            found.setdefault(row.group, []).append(row.id)
    need(not found, "another result than stated: " + "; ".join("%s %s" % (g, " ".join(ids)) for g, ids in found.items()))


# ---------------------------------------------------------------- the refusal texts

def _constants(source: bytes) -> set:
    return {node.value for node in ast.walk(ast.parse(source)) if type(node) is ast.Constant and type(node.value) is str}


def check_texts(vectors: dict, readme: str, sources: dict) -> None:
    published = set().union(*(_constants(sources[path]) for path in OLD_MODELS))
    mine = _constants(sources[MODEL_PATH])
    table = re.findall(r"\| `([^`|]+)` \|$", readme[readme.index("## 2. "):readme.index("## 3. ")], re.M)
    need(sorted(table) == sorted(NEW_TEXTS[:-1] + OLD_TEXTS_OF_README), "the texts in the two tables of README 2")
    need("`%s`" % NEW_TEXTS[-1] in readme[readme.index("### 5.2 "):readme.index("### 5.3 ")], "the text in README 5.2")
    need(set(OLD_TEXTS_OF_README) <= published and not set(NEW_TEXTS) & published, "the old texts are v3's and v4's")
    need(set(NEW_TEXTS) <= mine, "each new text stands in the model")
    stated = {line["expect"] for group in ("configRefusals", "eventRefusals") for line in vectors[group]}
    stated |= {line["expect"]["text"] for line in vectors["starts"]} - {None}
    need(set(NEW_TEXTS) <= stated, "no row expects: " + "; ".join(sorted(set(NEW_TEXTS) - stated)))
    need(stated <= set(NEW_TEXTS) | published, "a row expects a text of its own: " + "; ".join(
        sorted(stated - set(NEW_TEXTS) - published)))


# ---------------------------------------------------------------- what a configuration, a record or a journal holds
# A second reading of README 2, 5 and 6. It says every fault or reason that holds, where the model says the first.

def _is_texts(value) -> bool:
    return type(value) is list and all(type(member) is str for member in value)


def configuration_faults(config: dict) -> set:
    faults = set()
    if "observedWorkers" in config:
        faults.add("1")
    kernel = config.get("kernel")
    if type(kernel) is not dict or set(kernel) != {"processes"} or type(kernel["processes"]) is not list:
        faults.add("2")
    else:
        pids = []
        for process in kernel["processes"]:
            if type(process) is not dict or set(process) != {"pid", "startTicks", "cgroup"} or not (
                    type(process["pid"]) is int and process["pid"] > 0 and type(process["startTicks"]) is int
                    and process["startTicks"] >= 0 and type(process["cgroup"]) is str and process["cgroup"].startswith("/")):
                faults.add("3")
            else:
                pids.append(process["pid"])
        if len(pids) != len(set(pids)):
            faults.add("3")
    if "runs" not in config:
        faults.add("4, runs is absent")
    elif type(config["runs"]) is not dict:
        faults.add("4, runs is no object")
    runs = config["runs"] if type(config.get("runs")) is dict else {}
    listed = []                                 # (nonce, caseId, manifests) of every case that is closed
    for nonce, run in runs.items():
        faults |= _run_faults(run)
        cases = run.get("cases") if type(run) is dict and type(run.get("cases")) is dict else {}
        closed = {}
        for case_id, case in cases.items():
            fault = _case_faults(case)
            faults |= fault
            if not fault:
                closed[case_id] = case
        requests = [case["requestDigest"] for case in closed.values()]
        if len(requests) != len(set(requests)):
            faults.add("5, one request digest in two cases")
        if len(cases) > 1 and any(not case["manifests"] for case in closed.values()):
            faults.add("5, an empty case among several")
        listed += [(nonce, case_id, case["manifests"]) for case_id, case in closed.items()]
    places = collections.defaultdict(set)
    for nonce, case_id, manifests in listed:
        if len(manifests) != len(set(manifests)):
            faults.add("7b")
        for name in manifests:
            places[name].add((nonce, case_id))
    for where in places.values():
        if len({nonce for nonce, _ in where}) > 1:
            faults.add("7a")
        if len(where) > len({nonce for nonce, _ in where}):
            faults.add("5, one manifest digest in two cases")
    profile = config["manifests"]
    if any(name not in profile for name in places):
        faults.add("6")
    identities = [model.identity_of(profile[name]) for name in places if name in profile]
    if len(identities) != len(set(identities)):
        faults.add("8")
    if "priorBindings" not in config:
        faults.add("9, priorBindings is absent")
    else:
        prior = config["priorBindings"]
        if type(prior) is not dict or any(type(value) is not list for value in prior.values()) or set(prior) != {
                "executionIds", "runNonces", "manifestDigests", "manifestIdentities"}:
            faults.add("9")
    return faults


def _member_faults(value, members: set, name: str) -> set:
    faults = set()
    if members - set(value):
        faults.add("5, a %s without a member" % name)
    if set(value) - members:
        faults.add("5, a %s with a member more" % name)
    return faults


def _run_faults(run) -> set:
    if type(run) is not dict:
        return {"5, a run is no object"}
    faults = _member_faults(run, {"bindingDigest", "serverCertificateDigest", "cases"}, "run")
    for member in ("bindingDigest", "serverCertificateDigest"):
        if type(run.get(member, "")) is not str:
            faults.add("5, %s is no text" % member)
    if type(run.get("cases", {})) is not dict:
        faults.add("5, cases is no object")
    elif run.get("cases") == {}:
        faults.add("5, a run without a case")
    return faults


def _case_faults(case) -> set:
    if type(case) is not dict:
        return {"5, a case is no object"}
    faults = _member_faults(case, {"requestDigest", "manifests"}, "case")
    if type(case.get("requestDigest", "")) is not str:
        faults.add("5, requestDigest is no text")
    if type(case.get("manifests", [])) is not list:
        faults.add("5, manifests is no list")
    elif not _is_texts(case.get("manifests", [])):
        faults.add("5, a member of manifests is no text")
    return faults


NUMBER_FORMS = ("an action number", "a write number", "a whole number, 0 to 256")
FORM_TYPES = {"true or false": (bool,), "a text or null": (str, type(None)), "a UID or null": (str, type(None)),
              "a list of digests": (list,), "a list of identities": (list,), "a list of write numbers": (list,),
              "null or a prior object": (dict, type(None)), "one of the four objects": (dict,)}
NAMES = {"state": "a state that does not exist", "classification": "a classification that does not exist",
         "reason": "a reason that does not exist", "verb": "a verb that does not exist"}
RANGE, WRONG_TYPE = "a value out of its range", "a wrong type"


def record_fault(entry) -> str | None:
    """What makes an entry of a journal a malformed record (README 5.3 and 6); None for a whole one."""
    record, canonical = entry, True
    if type(entry) is dict:
        if set(entry) != {"text"}:
            return "no record"
        try:
            record = json.loads(entry["text"])
        except ValueError:
            return "no record"
        canonical = model.canonical(record) == entry["text"].encode("utf-8")
    if type(record) is not list or not record or type(record[0]) is not str:
        return "no record"
    if record == ["TORN"]:
        return "the sign of a torn record"
    if record[0] not in model.RECORD_KINDS:
        return "an unknown kind"
    members, forms = record[1:], model.RECORD_KINDS[record[0]]
    if len(members) != len(forms):
        return "too few members" if len(members) < len(forms) else "too many members"
    for (name, form), member in zip(forms, members):
        if type(form) is tuple:
            fault = WRONG_TYPE if type(member) is not str else None if member in form else NAMES.get(name, "another word")
        elif type(member) not in FORM_TYPES.get(form, (int,) if form in NUMBER_FORMS else (str,)):
            fault = WRONG_TYPE
        elif model.FORMS[form](member):
            fault = None
        else:
            fault = RANGE if form in NUMBER_FORMS else "a value of another form"
        if fault:
            return fault
    return _together_fault(record[0], members) or (None if canonical else "another spelling")


def _together_fault(kind: str, members: list) -> str | None:
    if kind == "INVALIDATED" and tuple(members) not in model.INVALIDATED_PAIRS:
        for at, name in enumerate(("reason", "state")):
            if members[at] not in {pair[at] for pair in model.INVALIDATED_PAIRS}:
                return NAMES[name]
        return "a pair that does not exist"
    if kind == "MAINT_ENDED" and members[2] != sorted(set(members[2])):
        return "a list that does not rise"
    if kind == "ARM" and (members[1] == "DELETE") != (members[3] is not None):
        return "a UID without DELETE, or DELETE without one"
    if kind in ("TERMINAL", "WRITE_TERMINAL"):
        status = members[-1].get("httpStatus", 200)
        if type(status) is not int:
            return WRONG_TYPE
        if not 100 <= status <= 599:
            return RANGE
        if not model._whole_details(kind, members[1], members[-1]):
            return "details of another form"
    return None


ACTION_KINDS = ("CONSUMED", "TERMINAL", "DENIED", "SEALED")


def held_reasons(records: list, marker: bool, anew: bool = True) -> set:
    """Every reason of README 5.5 for HELD that these whole records give. With `anew` false a second ARM would not begin
    the action anew; so a row shows that rule if the two readings differ."""
    reasons, actions, writes, bind, state = {"the marker"} if marker else set(), {}, {}, 0, None
    for record in records:
        kind = record[0]
        if kind == "BIND":
            bind += 1
        elif kind == "ARM" and (anew or (bind, record[1]) not in actions):
            actions[bind, record[1]] = [record]
        elif kind == "ARM" or kind in ACTION_KINDS:
            if (bind, record[1]) in actions:
                actions[bind, record[1]].append(record)
            else:
                reasons.add("a %s without an ARM" % kind)
        elif kind in ("WRITE_FORWARDED", "WRITE_TERMINAL"):
            writes[record[1]] = record, bind
        elif kind in ("INVALIDATED", "CLOSED"):
            state = record[2]
        elif kind in ("DRAINED", "RESTARTED"):
            state = record[1]
    for (its_bind, _), of_action in actions.items():
        last, place = of_action[-1], "before the last BIND" if its_bind != bind else "since the last BIND"
        if last[0] == "ARM" or last[0] == "CONSUMED" or not any(record[0] == "SEALED" for record in of_action):
            reasons.add("an open action " + place)
        if last[0] in ("TERMINAL", "SEALED") and last[2] == "IO_AMBIGUOUS":
            reasons.add("an ambiguous action " + place)
    for record, its_bind in writes.values():
        if record[0] == "WRITE_FORWARDED" or record[2] == "IO_AMBIGUOUS":
            reasons.add("a policy write %s%s" % ("without an end" if record[0] == "WRITE_FORWARDED" else "with an ambiguous end",
                                                 ", and a BIND after it" if its_bind != bind else ""))
    if state not in ("CLOSED", "INVALIDATED"):
        reasons.add("the last recorded state")
    return reasons


# ---------------------------------------------------------------- the alternatives

KNOWN = ("BIND 4a", "BIND 6a", "BIND 6b", "BIND 8a", "BIND 8b", "configuration 1", "configuration 2", "configuration 3",
         "configuration 6", "configuration 7a", "configuration 7b", "configuration 8", "configuration 9",
         "start: a RESTARTED that cannot be written")
STEP_5 = ("a run is no object", "a run without a member", "a run with a member more", "a run without a case",
          "cases is no object", "bindingDigest is no text", "serverCertificateDigest is no text", "a case is no object",
          "a case without a member", "a case with a member more", "requestDigest is no text", "manifests is no list",
          "a member of manifests is no text", "one request digest in two cases", "an empty case among several",
          "one manifest digest in two cases")
RECORD_FAULTS = ("an unknown kind", "too few members", "too many members", WRONG_TYPE) + tuple(NAMES.values()) + (
    "another spelling", RANGE, "a list that does not rise")
HELD_ALONE = ("an open action before the last BIND", "an ambiguous action before the last BIND") + tuple(
    "a %s without an ARM" % kind for kind in ACTION_KINDS) + (
    "a policy write without an end", "a policy write with an ambiguous end")
ALTERNATIVES = tuple("BIND " + letter for letter in ("4a", "4b", "4c", "6a", "6b", "6c", "6d", "6e", "8a", "8b", "8c", "8d")) + (
    "BIND answered OK, a nonce with several cases",) + tuple("configuration " + step for step in (
        "1", "2", "3", "4, runs is no object", "4, runs is absent") + tuple("5, " + row for row in STEP_5) + (
        "6", "7a", "7b", "8", "9", "9, priorBindings is absent")) + tuple("does not fit: " + row for row in (
            "Ba", "Ba, a list that is not sorted", "Ba, a list that holds a member twice", "Bb", "Bc", "ARM", "EXPIRED")) + (
    "start: an empty journal", "start: a torn record", "start: a marker with a record that does not fit") + tuple(
    "start: " + reason for reason in HELD_ALONE) + (
    "start: a policy write that is open or ambiguous, and a BIND after it", "start: a second ARM with a number",
    "start: a LATE_UPSTREAM without an ARM", "start: an ended maintenance", "start: a RESTARTED that cannot be written",
    "start: HELD in the last RESTARTED, and no other reason", "EXPIRED for one nonce, then an action of another",
    "EXPIRED is recorded once, also over a restart", "EXPIRED before the last BIND, then a restart and the end again") + tuple(
    "list: a DENIED after a " + kind for kind in ("CONSUMED", "TERMINAL", "SEALED")) + tuple(
    "record: " + fault for fault in RECORD_FAULTS)


def _lists_of(config: dict, nonce: str, case_id: str) -> list:
    names = config["runs"][nonce]["cases"][case_id]["manifests"]
    return [sorted(names), sorted(model.identity_of(config["manifests"][name]) for name in names)]


def _bound_as_told(config: dict, line: dict) -> bool:
    """Whether a BIND of a nonce with several cases is answered OK and its record holds that case's manifests only."""
    for event, output in zip(line["events"], line["outputs"]):
        asked, said = event.get("payload", {}), output.get("response", {})
        if event.get("operation") == "BIND_EXECUTION" and said.get("result") == "OK" \
                and len(config["runs"][asked["runNonce"]]["cases"]) > 1:
            lists = _lists_of(config, asked["runNonce"], asked["caseId"])
            record = ["BIND", asked["executionId"], asked["runNonce"], asked["reservationDigest"]] + lists
            return record in line["final"]["journal"] and said["caseManifestSetDigest"] == model.sha(model.canonical(lists[0]))
    return False


def misfits(config: dict, records: list) -> set:
    """The rows of README 5.2 that these whole records break: Ba, Bb, Bc, ARM, EXPIRED; none if all fit."""
    found, binds = set(), []
    for record in records:
        if record[0] == "BIND":
            cases = [case_id for case_id in config["runs"].get(record[2], {"cases": {}})["cases"]
                     if _lists_of(config, record[2], case_id) == record[4:6]]
            if len(cases) != 1:
                found.add("Ba")
            if any(cases and (record[2], cases) == (nonce, its) for _, nonce, its, _ in binds):
                found.add("Bb")
            if record[1] in [execution for execution, _, _, _ in binds]:
                found.add("Bc")
            binds.append((record[1], record[2], cases, record[4]))
        elif record[0] == "ARM" and not (binds and record[3] in binds[-1][3]):
            found.add("ARM")
        elif record[0] == "EXPIRED" and not (binds and record[1] == binds[-1][0]):
            found.add("EXPIRED")
    return found


def _end_time_alternatives(line: dict) -> list:
    """README 3, S6: the end time belongs to one nonce, and it is recorded once."""
    journal, names, nonces, ended, last, before = line["final"]["journal"], [], {}, set(), None, False
    for record in journal:
        if record[0] == "BIND":
            last, before = record[1], bool(ended)
            nonces[last] = record[2]
        elif record[0] == "EXPIRED":
            ended.add(nonces[record[1]])
        elif record[0] == "ARM" and ended and nonces[last] not in ended and names == []:
            names.append("EXPIRED for one nonce, then an action of another")
    kinds = [event["type"] for event in line["events"] if event["type"] in ("EXPIRE", "GATE_RESTART")]
    if kinds[-3:] == ["EXPIRE", "GATE_RESTART", "EXPIRE"] \
            and journal[-2:] == [["EXPIRED", last], ["RESTARTED", "HELD"]]:
        names.append("EXPIRED is recorded once, also over a restart")
    if before and journal[-2:] == [["RESTARTED", "HELD"], ["EXPIRED", last]]:
        names.append("EXPIRED before the last BIND, then a restart and the end again")
    return names


def _unsorted_or_twice(config: dict, records: list) -> set:
    """For a BIND that names a case but not as its lists are: whether one is not sorted, or holds a member twice."""
    found = set()
    for record in records:
        if record[0] == "BIND" and record[2] in config["runs"]:
            for case_id in config["runs"][record[2]]["cases"]:
                wanted, given = _lists_of(config, record[2], case_id), record[4:6]
                if given != wanted and [sorted(part) for part in given] == wanted:
                    found.add("Ba, a list that is not sorted")
                if given != wanted and [sorted(set(part)) for part in given] == wanted and given == [sorted(p) for p in given]:
                    found.add("Ba, a list that holds a member twice")
    return found


def reached(vectors: dict, rows: list) -> dict:
    """Each alternative with the ids of the rows that reach it alone. Only a row that came out as stated counts."""
    found = collections.defaultdict(list)
    good = {(row.group, row.id): row for row in rows if same(row.got, row.stated)}
    configs = vectors["configs"]

    def each(group):
        return [(line, good[group, line["id"]]) for line in vectors[group] if (group, line["id"]) in good]

    for group in ("transcripts", "orderTranscripts", "starts"):
        for line, row in each(group):
            for step in row.letters:
                if type(step) is dict and len(step["holds"]) == 1:
                    found["BIND " + step["holds"][0]].append(line["id"])
    for line, _ in each("transcripts"):
        if _bound_as_told(configs[line["config"]], line):
            found["BIND answered OK, a nonce with several cases"].append(line["id"])
        journal, kinds = line["final"]["journal"], [event["type"] for event in line["events"]]
        if kinds[-2:] == ["STORAGE_FAIL_NEXT", "GATE_RESTART"] and line["outputs"][-1] == {"restartState": "HELD"} \
                and journal[-1] == ["INVALIDATED", "STORAGE_FAILURE", "HELD"] and not held_reasons(journal[:-1], False):
            found["start: a RESTARTED that cannot be written"].append(line["id"])
        for name in _end_time_alternatives(line):
            found[name].append(line["id"])
    for line, _ in each("configRefusals"):
        faults = configuration_faults(config_of(line, configs[BASE]))
        if len(faults) == 1:
            found["configuration " + faults.pop()].append(line["id"])
    for line, row in each("starts"):
        for name in _start_alternatives(line, row, config_of(line, configs[line["config"]])):
            found[name].append(line["id"])
    starts = {line["id"]: line for line in vectors["starts"]}
    for line, _ in each("endStates"):
        records = [model.whole_record(_entry(entry)) for entry in starts[line["start"]]["journal"] or []]
        if None in records:
            continue
        last_bind = max((n for n, record in enumerate(records) if record[0] == "BIND"), default=-1)
        for number, shown in line["final"]["actions"].items():
            of_action = [record for record in records[last_bind + 1:] if record[0] in ACTION_KINDS and record[1] == int(number)]
            if len(of_action) > 1 and of_action[-1][0] == "DENIED" and (
                    shown["classification"], shown["admittedBeforeInvalidation"]) == ("NOT_FORWARDED", False):
                found["list: a DENIED after a " + of_action[-2][0]].append(line["id"])
    return dict(found)


def _start_alternatives(line: dict, row: Row, config: dict) -> list:
    """The alternatives of README 5 that one row of `starts` reaches alone."""
    said, marker, names = line["expect"], bool(line["failureMarker"]), []
    if line["journal"] is None:
        return names
    entries = [_entry(entry) for entry in line["journal"]]
    faults = [fault for fault in map(record_fault, entries) if fault]
    records = [entry if type(entry) is list else json.loads(entry["text"]) for entry in entries if not record_fault(entry)]
    reasons, letters = held_reasons(records, marker), misfits(config, records)
    need(faults or sorted(letters) == sorted(row.letters if said["start"] == "REFUSED" else []),
         "%s: the model's letters and the second reading differ" % line["id"])
    if said["start"] == "REFUSED":
        if len(letters) == 1:
            names.append("does not fit: " + min(letters))
            if letters == {"Ba"}:
                names += ["does not fit: " + part for part in _unsorted_or_twice(config, records)]
            if marker:
                names.append("start: a marker with a record that does not fit")
        return names
    if faults:
        # Alone: without this record the start would be CLOSED or INVALIDATED, or it would be refused.
        if len(faults) == 1 and (letters or not reasons) and not marker and said["state"] == "HELD":
            names.append("start: a torn record")
            if faults[0] in RECORD_FAULTS:
                names.append("record: " + faults[0])
        return names
    if said["state"] == "HELD":
        if not entries and not marker:
            names.append("start: an empty journal")
        if len(reasons) == 1:
            reason = reasons.copy().pop()
            if reason in HELD_ALONE:
                names.append("start: " + reason)
            if reason.startswith("a policy write") and reason.endswith("and a BIND after it"):
                names.append("start: a policy write that is open or ambiguous, and a BIND after it")
            if reason == "the last recorded state" and records[-1:] == [["RESTARTED", "HELD"]] \
                    and not held_reasons(records[:-1], marker):
                names.append("start: HELD in the last RESTARTED, and no other reason")
    elif not reasons:
        armed, bind = set(), 0
        for record in records:
            bind += record[0] == "BIND"
            if record[0] == "ARM":
                armed.add((bind, record[1]))
            if record[0] == "LATE_UPSTREAM" and (bind, record[1]) not in armed:
                names.append("start: a LATE_UPSTREAM without an ARM")
        if any(record[0] == "MAINT_ENDED" for record in records):
            names.append("start: an ended maintenance")
    if bool(held_reasons(records, marker, anew=False)) != bool(reasons):
        names.append("start: a second ARM with a number")
    return names


def check_reached(vectors: dict, rows: list, coverage: dict, read) -> None:
    need(type(coverage) is dict and set(coverage) == {"schemaVersion", "packet", "notReached"}
         and (coverage["schemaVersion"], coverage["packet"]) == (COVERAGE_SCHEMA, "MET-035")
         and type(coverage["notReached"]) is list, "the closed coverage file")
    found, listed = reached(vectors, rows), []
    need(set(found) <= set(ALTERNATIVES), "an alternative without a name: " + "; ".join(sorted(set(found) - set(ALTERNATIVES))))
    for line in coverage["notReached"]:
        need(type(line) is dict and set(line) == {"alternative", "testFile", "test"}, "a closed line of the coverage file")
        need(line["alternative"] in KNOWN, "not known from v3 or v4: %s" % line["alternative"])
        need(re.search(r"^ *def %s\(" % re.escape(line["test"]), read(line["testFile"]).decode("utf-8"), re.M) is not None,
             "no such test: %s in %s" % (line["test"], line["testFile"]))
        listed.append(line["alternative"])
    missing = [name for name in ALTERNATIVES if name not in found]
    need(sorted(listed) == sorted(missing), "reached by no row and not listed: %s; listed and reached: %s" % (
        "; ".join(name for name in missing if name not in listed) or "none",
        "; ".join(name for name in listed if name not in missing) or "none"))


# ---------------------------------------------------------------- numbers

def _wrong_numbers(right: int):
    return (("true", True), ("1.0", 1.0), ("%d.0" % right, float(right)))


def check_numbers(vectors: dict, schema: dict, samples: dict) -> None:
    config = vectors["configs"][BASE]
    for operation, place in (("GENERATION_STATUS", ["sequence"]), ("ARM_ACTION", ["payload", "actionId"]),
                             ("BIND_EXECUTION", ["payload", "workerPid"]), ("BIND_EXECUTION", ["payload", "workerStartTicks"])):
        event = next(event for line in vectors["transcripts"] for event in line["events"] if event.get("operation") == operation)
        right = model.replay(config, [event], schema)[0][0]
        need(not str(right.get("fatal")).endswith("_INVALID_FRAME"), "the frame without the change is a good one")
        for name, value, answer in (("true", True, "F00_INVALID_FRAME"), ("1.0", 1.0, "F03_INVALID_FRAME")):
            changed = dict(event, mutate=[{"op": "set", "path": place, "value": value}])
            need(same(model.replay(config, [changed], schema)[0], [{"fatal": answer}]), "%s as %s in a frame" % (name, place[-1]))
    for member in ("pid", "startTicks"):
        for name, value in _wrong_numbers(1):
            changed = copy.deepcopy(config)
            changed["kernel"]["processes"][0][member] = value
            need(_accepted(lambda: model.Gate(changed)) == {"refused": "a closed kernel process"},
                 "%s as %s in the kernel table" % (name, member))
    for kind, forms in model.RECORD_KINDS.items():
        record = samples[kind]
        for at, (member, form) in enumerate(forms, 1):
            if form in NUMBER_FORMS:
                changes = [(name, value) for name, value in _wrong_numbers(record[at])]
            elif form == "a list of write numbers":
                changes = [(name, [value]) for name, value in _wrong_numbers(1)]
                need(model.whole_record(record[:at] + [[1]] + record[at + 1:]) is not None, "a list with a number is whole")
            elif form == "one of the four objects":
                need("httpStatus" in record[at], "a sample with a status")
                changes = [(name, dict(record[at], httpStatus=value)) for name, value in _wrong_numbers(record[at]["httpStatus"])]
            else:
                continue
            for name, value in changes:
                need(model.whole_record(record[:at] + [value] + record[at + 1:]) is None,
                     "%s as %s of a %s" % (name, member, kind))


# ---------------------------------------------------------------- the record kinds

PHRASES = {"a UID with `DELETE` and null with the two others": "a UID or null",
           "one of the four objects below": "one of the four objects",
           "one of the four objects above": "one of the four objects",
           "a list of write numbers, rising, each once": "a list of write numbers",
           "null, or an object with exactly `projectionDigest` (a digest), `resourceVersion` (a version) and `uid` (a UID)":
               "null or a prior object"}
VALUE_ROWS = {
    "execution ID, generation": "64 signs 0-9, a-f",
    "nonce": "1 to 63 signs a-z, 0-9, point and hyphen; the first is a letter or a digit",
    "digest": "`sha256:` and 64 signs 0-9, a-f",
    "identity": "kind, namespace and name with a `/` between them; the kind is `Pod`, `ConfigMap` or `Service`, and no part "
                "is empty or has a `/`",
    "action number, write number": "a whole number, 1 to 256",
    "UID": "1 to 128 signs A-Z, a-z, 0-9 and hyphen",
    "version": "1 to 64 signs A-Z, a-z, 0-9"}
_HEX = "0123456789abcdef" * 4
PROBES = {      # a form of the model: what the README's words allow at the edges, and what they do not
    "an execution ID": ((_HEX,), (_HEX[1:], _HEX + "0", _HEX.upper(), _HEX + "\n", "g" + _HEX[1:], "")),
    "a generation": ((_HEX,), (_HEX[1:], _HEX + "0", _HEX.upper(), _HEX + "\n")),
    "a nonce": (("a", "0", "a.-", "z" * 63), ("", "-a", ".a", "z" * 64, "A", "a_b", "a\n")),
    "a digest": (("sha256:" + _HEX,), (_HEX, "sha256:" + _HEX[1:], "sha256:" + _HEX + "0", "SHA256:" + _HEX,
                                       "sha256:" + _HEX.upper(), "sha256:" + _HEX + "\n")),
    "an identity": (("Pod/a/b", "ConfigMap/a/b", "Service/a/b"),
                    ("Secret/a/b", "Pod/a", "Pod//b", "Pod/a/", "Pod/a/b/c", "pod/a/b")),
    "a UID": (("a", "A-9", "a" * 128), ("", "a" * 129, "a_b", "a.b", "a\n")),
    "a version": (("1", "aZ9", "1" * 64), ("", "1" * 65, "1-2", "1.2", "1\n")),
    "an action number": ((1, 256), (0, 257, -1, True, 1.0, "1", None)),
    "a write number": ((1, 256), (0, 257, -1, True, 1.0, "1", None)),
    "a whole number, 0 to 256": ((0, 256), (-1, 257, False, 0.0, "0", None)),
    "a status": ((100, 599), (99, 600, True, 200.0, "200", None)),
    "true or false": ((True, False), (1, 0, 1.0, "true", None))}


def _rows_of(section: str, columns: int) -> list:
    rows = [[cell.strip() for cell in line.strip("|").split(" | ")] for line in section.split("\n") if line.startswith("| `")]
    return [row for row in rows if len(row) == columns]


def _forms_of(cell: str) -> tuple:
    """The README's words for the members of one kind, as the model's forms."""
    cell = cell.replace(". A list may be empty", "")
    forms = []
    for part in filter(None, map(str.strip, cell.split(";"))):
        if part in PHRASES:
            forms.append(PHRASES[part])
        elif part.startswith("`"):
            forms.append(tuple(re.findall(r"`([A-Z_]+)`", part)))
        else:
            forms.append(part)
    return tuple(forms)


def _journals(value):
    if type(value) is dict:
        for key, child in value.items():
            if key == "journal" and type(child) is list:
                yield child
            else:
                yield from _journals(child)
    elif type(value) is list:
        for child in value:
            yield from _journals(child)


def published_records(data: dict) -> tuple:
    """The records in the journals of the published vectors, without the models' sign; and how often the sign occurs."""
    records = [record for path in (V3, SUPPLEMENT, V4, I07_V3) for journal in _journals(data[path + "vectors.json"])
               for record in journal]
    return [record for record in records if record != ["TORN"]], records.count(["TORN"])


def samples_of(records: list) -> dict:
    """One record of each kind; of the two with details one that has a status."""
    samples = {}
    for record in records:
        if record[0] not in samples or (type(record[-1]) is dict and "httpStatus" in record[-1]):
            samples[record[0]] = record
    return samples


def check_odd_entries(config: dict, samples: dict) -> None:
    """Two entries that a file of vectors cannot hold: one without a form in UTF-8, and one nested deeper than a decoder goes."""
    record = samples["WRITE_FORWARDED"]
    need(model.whole_record(record[:3] + ["\ud800"] + record[4:]) is None, "a record without a form in UTF-8 is torn")
    deep = []
    for _ in range(100_000):
        deep = [deep]
    end = model.start_on_journal(copy.deepcopy(config), [deep], False)
    need(end["state"] == "HELD" and len(end["journal"]) == 2 and end["journal"][1] == ["RESTARTED", "HELD"],
         "a start on a journal with an entry nested to any depth is HELD")


def check_kinds(readme: str, texts: dict, records: list, signs: int) -> None:
    section = readme[readme.index("## 6. The record kinds"):readme.index("## 7. ")]
    first, second = section[:section.index("**The other eight")], section[section.index("**The other eight"):]
    table = {}
    for kind, members, allowed in _rows_of(first, 3):
        if re.fullmatch(r"`[A-Z_]+`", kind):
            names = () if members == "none" else tuple(members.split(", "))
            forms = ("a text", "a text") if allowed == "one of the pairs below" else _forms_of(allowed)
            table[kind.strip("`")] = names, forms
    need(len(table) == 14, "14 kinds of I05 in README 6")
    of_i07 = {kind: tuple(filter(None, members.split(", "))) for text in (texts[I07_V3 + "README.md"], texts[I07 + "README.md"])
              for kind, members in re.findall(r"^\| ([A-Z_]+)\(([^){]*)\) \|", text, re.M)}
    for kind, allowed in _rows_of(second[:second.index("| The reason of")], 2):
        words, _, more = allowed.partition(". Its `aborted` is ")
        table[kind.strip("`")] = of_i07.get(kind.strip("`")), _forms_of(words)
        need(not more or tuple(re.findall(r"`([A-Z_]+)`", more)) == model.ABORTED["WRITE_TERMINAL"], "the words of `aborted`")
    ours = {kind: (tuple(name for name, _ in forms), tuple(form for _, form in forms))
            for kind, forms in model.RECORD_KINDS.items()}
    different = sorted(kind for kind in set(table) | set(ours) if table.get(kind) != ours.get(kind))
    need(len(table) == len(ours) == 22 and not different, "README 6 and the model differ on: " + " ".join(different))
    pairs = []
    for reasons, state in _rows_of(second[second.index("| The reason of"):second.index("| Value | Form |")], 2):
        names = re.findall(r"`([A-Z0-9_]+)`", reasons)
        if "`F00_INVALID_FRAME` to `F07_INVALID_FRAME`" in reasons:
            names = names[:-2] + ["F0%d_INVALID_FRAME" % n for n in range(8)]
        pairs += [(name, its) for its in re.findall(r"`([A-Z]+)`", state) for name in names]
    need(len(pairs) == len(set(pairs)) == 26 and set(pairs) == set(model.INVALIDATED_PAIRS)
         and len(model.INVALIDATED_PAIRS) == 26, "the 26 pairs of reason and state")
    values = dict(re.findall(r"^\| ([^|]+) \| ([^|]+) \|$", second[second.index("| Value | Form |\n|---|---|\n") + 27:], re.M))
    need(values == VALUE_ROWS, "the README's forms of the values")
    for form, (good, wrong) in PROBES.items():
        need(all(model.FORMS[form](value) for value in good) and not any(model.FORMS[form](value) for value in wrong),
             "the model's form: " + form)
    need(signs > 0 and model.whole_record(["TORN"]) is None and all(
        same(model.whole_record(record), record) and record_fault(record) is None
        and same(model.whole_record({"text": model.canonical(record).decode("utf-8")}), record) for record in records),
         "every published record is whole, and the sign is torn")
    need({record[0] for record in records} == set(model.RECORD_KINDS), "all 22 kinds occur in the published journals")


# ---------------------------------------------------------------- the check

def check_status(status: dict, readme: str, vectors: dict) -> None:
    need(type(status) is dict and tuple(status) == STATUS_KEYS, "the closed status")
    need(all(same(status[key], value) for key, value in STATUS_FIXED.items()),
         "published as data: nothing enforced and no live result")
    need(type(status["date"]) is str and re.fullmatch(r"20\d\d-\d\d-\d\d", status["date"]) is not None, "the date")
    need(status["buildsOn"] == [{"path": path, "sha256": pin} for path, pin in PUBLISHED.items()],
         "the published files by digest")
    flat = " ".join(readme.split())
    need(type(status["readsAnew"]) is list and len(status["readsAnew"]) == 2 and all(
        type(line) is dict and set(line) == {"path", "sha256", "sentence"} and '"%s"' % line["sentence"] in flat
        and line["path"] in flat for line in status["readsAnew"]), "the README quotes the two sentences that the status names")
    need(type(status["notes"]) is list and all(type(note) is str for note in status["notes"]), "the notes")
    need("## 10. Not claimed No enforcement and no live result." in flat and vectors["evidenceClass"] == "DATA_CHECK_ONLY",
         "the README and the vectors claim nothing more")


def check(read):
    """The refusals of I05 v5 at read, as (code, message) pairs; [] when it passes."""
    refusals = []
    try:
        raw = {path: read(path) for path in PUBLISHED}
        for path, pin in PUBLISHED.items():
            need(digest(raw[path]) == pin, "%s is the published file" % path)
        readme_raw, vectors_raw, status_raw, coverage_raw = (
            read(path) for path in (README_PATH, VECTORS_PATH, STATUS_PATH, COVERAGE_PATH))
        need(digest(vectors_raw) == VECTORS_SHA256, "vectors.json is the pinned file")
        data = {path: parse(content) for path, content in raw.items() if path.endswith(".json")}
        texts = {path: content.decode("utf-8") for path, content in raw.items() if path.endswith(".md")}
        vectors, status, coverage = parse(vectors_raw), parse(status_raw), parse(coverage_raw)
        need(status_raw == dump(status) and coverage_raw == dump(coverage), "the repository's JSON form")
        readme = readme_raw.decode("utf-8")
        sources = {path: read(path) for path in OLD_MODELS + (MODEL_PATH,)}
    except Exception as exc:  # a missing, malformed or other file stops at its read
        return [("GC_FILES", str(exc) or type(exc).__name__)]
    schema = data[V3 + "channel.schema.json"]
    rows = replay_vectors(vectors, schema)
    records, signs = published_records(data)

    def published():
        check_converter(data)
        refuse_different(replay_published(data))

    def marks():
        for path, content in zip((README_PATH, STATUS_PATH, COVERAGE_PATH, MODEL_PATH),
                                 (readme_raw, status_raw, coverage_raw, sources[MODEL_PATH])):
            found = [mark for mark in MARKS if mark.encode("utf-8") in content]
            need(not found, "%s holds the mark %s" % (path, ", ".join(found)))

    steps = (("GC_VECTORS", lambda: refuse_different(rows)), ("GC_PUBLISHED", published),
             ("GC_TEXTS", lambda: check_texts(vectors, readme, sources)),
             ("GC_REACHED", lambda: check_reached(vectors, rows, coverage, read)),
             ("GC_NUMBERS", lambda: check_numbers(vectors, schema, samples_of(records))),
             ("GC_KINDS", lambda: (check_kinds(readme, texts, records, signs),
                                   check_odd_entries(vectors["configs"][BASE], samples_of(records)))), ("GC_MARKS", marks),
             ("GC_STATUS", lambda: check_status(status, readme, vectors)))
    for code, run in steps:
        try:
            run()
        except Exception as exc:
            refusals.append((code, str(exc) or type(exc).__name__))
    return refusals


def _refuse_unless(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def disk_reader(root: Path = ROOT):
    """The checker's own repository reader: bounded, regular, single-link files under root, exact relative paths only,
    linked ancestors refused (validate_edge_record_v13's reader)."""
    def read(path: str) -> bytes:
        _refuse_unless(type(path) is str and path and not path.startswith("/") and "\\" not in path and "\n" not in path
                       and all(part not in ("", ".", "..") for part in path.split("/")),
                       "unsafe repository path: %r" % (path,))
        parent = root
        for part in path.split("/")[:-1]:
            parent /= part
            _refuse_unless(stat.S_ISDIR(parent.lstat().st_mode), "linked or missing ancestor: " + path)
        target = parent / path.split("/")[-1]
        before = target.lstat()
        _refuse_unless(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= MAX_BYTES,
                       "bounded regular single-link file: " + path)
        raw = target.read_bytes()
        after = target.lstat()
        identity = lambda row: (row.st_dev, row.st_ino, row.st_mode, row.st_nlink, row.st_size, row.st_mtime_ns,
                                row.st_ctime_ns)
        _refuse_unless(identity(before) == identity(after) and len(raw) == before.st_size,
                       "file changed during read: " + path)
        return raw
    return read


def main(argv=None):
    root = Path((argv or sys.argv[1:] or [str(ROOT)])[0])
    refusals = check(disk_reader(root))
    if refusals:
        for code, message in refusals:
            print("%s: %s" % (code, message))
        print("I05 GATE CHANNEL V5 REFUSED: %d" % len(refusals))
        return 1
    print("I05 GATE CHANNEL V5 OK: every vector and every published row as stated, %d alternatives, %d record kinds" % (
        len(ALTERNATIVES), len(model.RECORD_KINDS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
