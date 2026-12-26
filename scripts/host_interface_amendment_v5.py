#!/usr/bin/env python3
"""HE6: changes to the W01 host-interface specification, applied on top of amendment HE5.

Amendment HE5's effective specification (architecture/host-interface-amendment-he5/HOST_INTERFACE_SPEC.md) and its
record stay byte-identical: this module pins both digests. The HE6 record (architecture/host-interface-amendment-he6/
amendment.json) lists 29 exact, counted substring replacements of that text. effective_spec() applies them to the pinned
HE5 bytes, adds section 15, which is rendered from the record, and must give exactly the pinned HE6 bytes, which are
published beside the record. undo() takes them back.

The record's form is v3. v4's model of HE5 (scripts/host_interface_amendment_v4.py) lets an item touch section 5.4 only
and knows two kinds of item. Here an item has one of four kinds, and each kind names its source in a closed form:
- AGREED: a rule the owner agreed to, with the date; for D1, the definition those rules need, the lane's two rulings;
- ALIGNED: a place where the text differs from an adopted file: the file's path and the exact words that decided the
  point, each on one line of the file, which is pinned by its sha256;
- ANSWERED: the owner's answer: its date, the sha256 of the answer file and its point;
- EDITORIAL: nothing else.
The items, their kinds, their sections and their places (a step, a table row or the section alone) are a closed list, so
a record cannot drop, add or move one without a change of this module.

Pure functions over bytes and parsed JSON: no file is read and nothing is enforced. The checker is
scripts/validate_host_interface_he6.py.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

SCHEMA = "planeon.internal.host-interface-amendment/v3"
FOLDER = "architecture/host-interface-amendment-he6/"
RECORD_PATH = FOLDER + "amendment.json"
EFFECTIVE_PATH = FOLDER + "HOST_INTERFACE_SPEC.md"
DESIGN_LABEL = "HOST-INTERFACE-DRAFT-002-HE6"
BASE_PATH = "architecture/host-interface-amendment-he5/HOST_INTERFACE_SPEC.md"
BASE_SHA256 = "f6e81cecbb775782413aaa4864979c50ce001455c6e512080005a5074ffc9b57"
BASE_LABEL = "HOST-INTERFACE-DRAFT-002-HE5"
BASE_RECORD_PATH = "architecture/host-interface-amendment-he5/amendment.json"
BASE_RECORD_SHA256 = "82ca60cd553c177917f4748ff3a6305bc5dd249da1522d4b3e38c1f5b1c52e84"
KINDS = ("AGREED", "ALIGNED", "ANSWERED", "EDITORIAL")
MAX_BYTES = 16_777_216
# id, kind, the section as section 15 names it, the numbered heading above the old text, and its place there: a step
# ("S3": its lines run from "S3. " to the next step or the next blank line), a table row (its first cell), or None.
ITEMS = (
    ("E1", "EDITORIAL", "title", None, None),
    ("E2", "EDITORIAL", "head", None, None),
    ("H4a", "AGREED", "1, D3", "1", "| D3 |"),
    ("H2a", "AGREED", "2.2", "2.2", "| Datastore |"),
    ("H4c", "AGREED", "2.4, WRITE_END", "2.4", "| WRITE_END |"),
    ("H2b", "AGREED", "2.6", "2.6", "| RBAC and identity |"),
    ("H2c", "AGREED", "2.6", "2.6", "| Namespace / quota / admission |"),
    ("D1", "AGREED", "4.1", "4.1", None),
    ("A4a", "ALIGNED", "5.1", "5.1", None),
    ("R1", "ALIGNED", "5.1", "5.1", None),
    ("D2a", "ALIGNED", "5.2, S1", "5.2", "S1"),
    ("Q3a", "ANSWERED", "5.2, S3", "5.2", "S3"),
    ("A1", "ALIGNED", "5.2, S3", "5.2", "S3"),
    ("A2", "ALIGNED", "5.2, S4", "5.2", "S4"),
    ("A3", "ALIGNED", "5.2, S5", "5.2", "S5"),
    ("H1a", "AGREED", "5.2, S5a", "5.2", "S5"),
    ("H1b", "AGREED", "5.2, S6", "5.2", "S6"),
    ("D2", "ALIGNED", "5.2, policy digest", "5.2", None),
    ("W1", "ANSWERED", "5.3, POLICY_WRITER row", "5.3", "| POLICY_WRITER |"),
    ("A5", "ALIGNED", "5.3, WORKER row", "5.3", "| WORKER |"),
    ("A4b", "ALIGNED", "5.3, HOST_CONTAINMENT row", "5.3", "| HOST_CONTAINMENT |"),
    ("A4c", "ALIGNED", "5.3, HOST_CONTAINMENT row", "5.3", "| HOST_CONTAINMENT |"),
    ("H1c", "AGREED", "5.5", "5.5", None),
    ("H5", "AGREED", "5.5, M2a", "5.5", "M2"),
    ("H4b", "AGREED", "5.5, M3a", "5.5", "M3"),
    ("H4d", "AGREED", "5.5, M4", "5.5", "M4"),
    ("H2d", "AGREED", "5.5, M6", "5.5", "M5"),
    ("C1", "EDITORIAL", "9, heading", "9", None),
    ("C2", "AGREED", "9", "9", None),
)
DECISIONS = (   # id, date, sha256 of the answer's file (local, not published), point, the rules it agrees to
    ("OWNER-ANSWERS-2026-12-17-FIVE", "2026-12-17",
     "25f9787cd65800cc46162b1fce31f4c61ecbecb82fdf12adf9899a1a04ad35da", 1, ("H1", "H4", "H5")),
    ("OWNER-ANSWER-2026-12-25-316-FIRST-CONTENT", "2026-12-25",
     "a6bd87994efd5dee9e1d0d094bc4b3fab13f876a4eb4813d64e850f9a118934b", None, ("H2",)),
)
# The agreed rules behind each AGREED item; D1 rests on the lane's rulings instead.
RULES_OF = {"H4a": ("H4",), "H2a": ("H2",), "H4c": ("H4", "H1"), "H2b": ("H2",), "H2c": ("H2",), "H1a": ("H1",),
            "H1b": ("H1",), "H1c": ("H1",), "H5": ("H5",), "H4b": ("H4",), "H4d": ("H4", "H1"), "H2d": ("H2",),
            "C2": ("H1", "H2", "H4")}
RULINGS = (   # id, date, sha256 of the ruling's file (local, not published), point
    ("RULINGS-316-B", "2026-12-24", "3216f1ac59a47588142f7c0a3bd5ee0c039b730b6c6ad4cd0feb8eb2f72af99a", 1),
    ("RULINGS-316-D", "2026-12-24", "10e88692cd508618c85973a44e3358eef6aac083f2773479d41641aba4816a4d", 1),
)
ANSWERS = (   # id, date, sha256 of the answer's file (local, not published)
    ("OWNER-ANSWER-2026-12-24-NOON-FIVE", "2026-12-24",
     "59c5228d879bfa425698a32a828e703b87bb924591ba874d61ca07253a8ee893"),
    ("OWNER-ANSWER-2026-12-24-SIGNED-FILE", "2026-12-24",
     "ed8961b1257b27e2290dad139206244dd596f8b2e97f0f142851d8c6468d022f"),
)
ANSWERS_OF = {"W1": ((ANSWERS[0][0], 1),), "Q3a": ((ANSWERS[0][0], 1), (ANSWERS[1][0], None))}
ADOPTED = (   # the files whose words decided the ALIGNED items
    (BASE_PATH, BASE_SHA256),
    ("architecture/native-profile-v2/README.md", "7eb2bf5f8e78bf19f942893f57da5e7ca519bdf134c26b98d7b79ef4cc47fc89"),
    ("architecture/seccomp-allowlists-v5/allowlists.json",
     "879909a86037b153a951770b4a47a8c075364fbd7cf9a44405537807621b55a8"),
    ("architecture/selinux-matrix-v4/README.md", "70c537948532496737ec6228306db015f2c93b6df4bdeb0c476d3481b1861c40"),
    ("docs/alpha-2/NATIVE_QUALIFICATION_READINESS.md",
     "60bed4c5358527dabfba15bf4e7a7f584872715ef2ca4f9b4350303b656bf595"),
    ("scripts/native_qualification_v4.py", "f7c718072d1ffbb9b8bbc310e6141d476ea5f25296f70ff8c1bc9ada3db02387"),
)
# The adopted clauses HE6 overrides, a closed list in order: path, quote, items. Each file stays byte-identical.
SUPERSEDED = (
    ("architecture/seccomp-allowlists-v5/allowlists.json", "S3: enable fs-verity on artifacts", ("A1",)),
    ("architecture/selinux-matrix-v4/README.md", "issuance and datastore restore", ("H2d",)),
)
STEPS = ("S1", "S2", "S3", "S4", "S5", "S5a", "S6", "M1", "M2", "M2a", "M3", "M3a", "M4", "M5", "M6")
ROLES = ("SERVER", "OBSERVER", "BROKER", "WORKER", "EFFECT_GATE")
COLUMNS = (("INET_SOCK_CREATE",), ("INET4_BIND", "INET6_BIND"), ("INET4_CONNECT", "INET6_CONNECT"),
           ("UDP4_SENDMSG", "UDP6_SENDMSG"))
UDP_HOOKS = COLUMNS[3]
ADMITS = {"NOTHING": "nothing", "TCP_STREAM_SOCKETS": "TCP stream sockets",
          "CAMPAIGN_PROXY": "the signed campaign proxy address and port",
          "API_PROXY": "the signed Kubernetes API proxy address and port",
          "INTERNAL_APISERVER": "the internal apiserver address and port"}
ONLY_WITH_RESOURCES = ", only in a run with resources"
RESIDUALS = ("R-HE6-LISTEN", "R-HE6-ONE-BOOT-PART", "R-HE6-ONE-DATASTORE", "R-HE6-WRITTEN-ONCE", "R-HE6-POLICY-SOURCE",
             "R-HE6-RULES-OF-RUN", "R-HE6-WRITER-BOUNDING")
OBLIGATIONS = ("O-RECORD-PARTS", "O-MATRIX-S5A", "O-HE008-HE6", "O-R10-HE006", "O-R10-HE007", "O-MATRIX-CONTAIN-READS",
               "O-CONTAIN-CONFIG", "O-SECCOMP-CONTAIN-VERITY", "O-T04-HE6")
RECORD_KEYS = ("schemaVersion", "designLabel", "date", "base", "effective", "ownerDecision", "laneRulings",
               "ownerAnswers", "adoptedFiles", "items", "endpointRules", "steps", "supersedes", "residuals",
               "obligations", "notAmended")
ITEM_KEYS = ("id", "kind", "section", "baseLines", "current", "proposed", "occurrences", "basis", "source")
HEADING = re.compile(r"#{2,3} (\d+(?:\.\d+)?)[. ]")
STEP = re.compile(r" {0,3}([SM]\d+\w*)\.\s")
DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
RESIDUAL_REF = re.compile(r"\bR-HE6(?:-[A-Z0-9]+)+\b")
OBLIGATION_REF = re.compile(r"\bO-[A-Z0-9]+(?:-[A-Z0-9]+)*\b")
# CommonMark also ends a line at these, so none may stand in the record (HE5's review, SOL5-1).
LINE_SEPARATORS = ("\r", "\x0b", "\x0c", "\x85", "\u2028", "\u2029")
INTRO = """\
HE6 adds the four rules the owner agreed to (H1, H4 and H5 on 2026-12-17, H2 on 2026-12-25) and defines the words they
need (D1). It brings the policy digest in line with the readiness text (D2, D2a), the boot steps with SELinux matrix v6
(A1 to A4) and the worker's row with owner decision D5 (A5). It writes out what the seven programs of each role admit
(R1), and it carries the owner's two answers on the writer's bounding set and on containment's configuration (W1, Q3a).
Three editorial items (E1, E2 and C1) stand in the record only.
It is applied to the HE5 effective text, which stays byte-identical;
`architecture/host-interface-amendment-he6/amendment.json` gives every change and its reason.
"""


def require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def parse(raw: bytes) -> Any:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            require(key not in result, "duplicate member: " + key)
            result[key] = value
        return result

    def no_constant(_value: str) -> Any:
        raise ValueError("nonfinite number")

    require(type(raw) is bytes and len(raw) <= MAX_BYTES, "bounded bytes")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=no_constant)


def _text(value: Any) -> bool:
    return type(value) is str and bool(value.strip())


def _closed(value: Any, keys: tuple, message: str) -> None:
    require(type(value) is dict and tuple(value) == keys, message)


def _strings(value: Any):
    """Every string in a parsed record, keys included."""
    if type(value) is str:
        yield value
    elif type(value) is dict:
        for key, entry in value.items():
            yield key
            yield from _strings(entry)
    elif type(value) is list:
        for entry in value:
            yield from _strings(entry)


def render_section15(record: dict) -> str:
    """Section 15, rendered only from the record and this module's fixed sentences."""
    out = ["## 15. Amendment HE6 (%s)\n\n" % record["date"], INTRO, "\n| Item | Where | Basis |\n|---|---|---|\n"]
    out += ["| %s | %s | %s |\n" % (item["id"], item["section"], item["basis"].replace("|", "\\|"))
            for item in record["items"] if item["kind"] != "EDITORIAL"]
    out.append("\nAdopted text HE6 overrides (each file stays byte-identical; HE6 governs, and a successor of that "
               "contract adopts it):\n\n| Superseded clause | In | Replaced by |\n|---|---|---|\n")
    out += ["| \"%s\" | `%s` | %s (%s) |\n" % (row["quote"], row["path"], row["replacement"], ", ".join(row["items"]))
            for row in record["supersedes"]]
    out.append("\nStated residuals:\n\n")
    out += ["- %s: %s Follow-up: %s.\n" % (row["id"], row["text"], ", ".join(row["followUp"]))
            for row in record["residuals"]]
    labels = ", ".join("%s (%s)" % (row["id"], row["label"]) for row in record["obligations"])
    out.append("\nObligations: %s. Every E01-E12 obligation stays OPEN_UNPROVEN.\n" % labels)
    return "".join(out)


def base_text(base: bytes) -> str:
    require(type(base) is bytes and digest(base) == BASE_SHA256, "HE5's effective text is the pinned one")
    return base.decode("utf-8")


def base_lines(text: str, current: str) -> str:
    start = text.count("\n", 0, text.index(current)) + 1
    end = start + current.rstrip("\n").count("\n")
    return str(start) if end == start else "%d-%d" % (start, end)


def _check_source(item: dict) -> None:
    """Each kind names its source in its own closed form."""
    name, kind, source = item["id"], item["kind"], item["source"]
    if kind == "EDITORIAL":
        require(source is None and item["basis"] == "editorial", "editorial item %s names nothing else" % name)
    elif kind == "AGREED" and name == "D1":
        require(source == {"laneRulings": [row[0] for row in RULINGS]}, "D1 names the lane's two rulings")
    elif kind == "AGREED":
        decided = [row for row in DECISIONS if set(row[4]) & set(RULES_OF[name])]
        require(source == {"ownerDecision": [row[0] for row in decided], "rules": list(RULES_OF[name])}
                and all(row[1] in item["basis"] for row in decided),
                "agreed item %s names the owner's decisions, its rules and their dates" % name)
    elif kind == "ANSWERED":
        _closed(source, ("answers",), "closed source of " + name)
        rows = source["answers"]
        require(type(rows) is list and all(type(row) is dict and tuple(row) == ("id", "point", "covers")
                                           and _text(row["covers"]) for row in rows)
                and [(row["id"], row["point"]) for row in rows] == list(ANSWERS_OF[name])
                and all(row["point"] is None or type(row["point"]) is int for row in rows),
                "answered item %s names the owner's answer and its point" % name)
        for key, _point in ANSWERS_OF[name]:
            date, sha = next((row[1], row[2]) for row in ANSWERS if row[0] == key)
            require(date in item["basis"] and sha[:8] in item["basis"], "the basis of %s names answer %s" % (name, key))
    else:
        _closed(source, ("evidence",), "closed source of " + name)
        rows = source["evidence"]
        require(type(rows) is list and bool(rows) and all(
            type(row) is dict and tuple(row) == ("path", "words") and row["path"] in dict(ADOPTED)
            and _text(row["words"]) and "\n" not in row["words"] for row in rows),
            "aligned item %s names adopted files and their words" % name)


def check_record(record: Any, base: bytes) -> None:
    """The closed record: pinned base, sources, the closed list of items with their kinds, exact and counted old texts,
    endpoint rules, steps, superseded clauses, residuals and obligations. Every number is checked by its type first."""
    _closed(record, RECORD_KEYS, "closed amendment record")
    require(not any(sep in s for s in _strings(record) for sep in LINE_SEPARATORS),
            "no line separator but the line feed")
    require(record["schemaVersion"] == SCHEMA and record["designLabel"] == DESIGN_LABEL
            and type(record["date"]) is str and DATE.fullmatch(record["date"]) is not None, "schema, label and date")
    require(record["base"] == {"path": BASE_PATH, "sha256": BASE_SHA256, "designLabel": BASE_LABEL,
                               "record": {"path": BASE_RECORD_PATH, "sha256": BASE_RECORD_SHA256}},
            "pinned HE5 base and record")
    text = base_text(base)
    _closed(record["effective"], ("path", "sha256"), "closed effective pin")
    require(record["effective"]["path"] == EFFECTIVE_PATH and type(record["effective"]["sha256"]) is str
            and re.fullmatch("[0-9a-f]{64}", record["effective"]["sha256"]) is not None, "effective path and digest")
    rows, members = record["ownerDecision"], ("id", "date", "sha256", "point")
    require(type(rows) is list and len(rows) == len(DECISIONS), "the closed list ownerDecision")
    for row, want in zip(rows, DECISIONS):
        _closed(row, members + ("rules",), "closed row of ownerDecision")
        require(tuple(row[m] for m in members) == want[:4]
                and all(type(row[m]) is type(w) for m, w in zip(members, want)) and type(row["rules"]) is dict
                and tuple(row["rules"]) == want[4] and all(_text(rule) for rule in row["rules"].values()),
                "ownerDecision: " + want[0])
    for key, pinned, members in (("laneRulings", RULINGS, ("id", "date", "sha256", "point")),
                                 ("ownerAnswers", ANSWERS, ("id", "date", "sha256"))):
        rows = record[key]
        require(type(rows) is list and len(rows) == len(pinned), "the closed list " + key)
        for row, want in zip(rows, pinned):
            _closed(row, members + ("says",), "closed row of " + key)
            require(tuple(row[m] for m in members) == want
                    and all(type(row[m]) is type(w) for m, w in zip(members, want)) and _text(row["says"]),
                    "%s: %s" % (key, want[0]))
    require(record["adoptedFiles"] == [{"path": path, "sha256": sha} for path, sha in ADOPTED],
            "the adopted files' pins")
    items = record["items"]
    require(type(items) is list and all(type(item) is dict and tuple(item) == ITEM_KEYS for item in items),
            "closed amendment items")
    require([(item["id"], item["kind"], item["section"]) for item in items] == [row[:3] for row in ITEMS],
            "the 29 items with their kinds and sections, in order")
    for item in items:
        name = item["id"]
        require(_text(item["current"]) and _text(item["proposed"]) and item["current"] != item["proposed"]
                and _text(item["basis"]), "item %s has an old text, a new text and a basis" % name)
        require(type(item["occurrences"]) is int and item["occurrences"] == 1 and text.count(item["current"]) == 1,
                "the old text of %s occurs exactly once in HE5" % name)
        require(item["baseLines"] == base_lines(text, item["current"]), "the lines of " + name)
        _check_source(item)
    spans = sorted((text.index(item["current"]), len(item["current"]), item["id"]) for item in items)
    for (start, size, name), (after, _size, other) in zip(spans, spans[1:]):
        require(start + size <= after, "items %s and %s do not overlap" % (name, other))
    require(record["steps"] == list(STEPS), "the steps, in order")
    rules = record["endpointRules"]
    require(type(rules) is list and all(
        type(rule) is dict and tuple(rule) == ("role", "hook", "admits", "onlyWithResources")
        and type(rule["admits"]) is str and rule["admits"] in ADMITS and type(rule["onlyWithResources"]) is bool
        for rule in rules), "closed endpoint rules")
    require([(rule["role"], rule["hook"]) for rule in rules]
            == [(role, hook) for role in ROLES for column in COLUMNS for hook in column],
            "35 rules: each role, each hook")
    require(all(rule["admits"] == "NOTHING" for rule in rules if rule["hook"] in UDP_HOOKS), "no rule admits UDP")
    require(all(rule["onlyWithResources"] == (rule["admits"] == "API_PROXY") for rule in rules),
            "the API proxy address only in a run with resources")
    rows = record["supersedes"]
    require(type(rows) is list and len(rows) == len(SUPERSEDED), "the closed list of superseded clauses")
    for row, (path, quote, names) in zip(rows, SUPERSEDED):
        _closed(row, ("path", "sha256", "quote", "replacement", "items"), "closed superseded clause")
        require(row["path"] == path and row["sha256"] == dict(ADOPTED)[path] and row["quote"] == quote
                and row["items"] == list(names) and _text(row["replacement"]) and "|" not in row["replacement"]
                and "\n" not in row["replacement"], "superseded clause in " + path)
    for key, names, last in (("residuals", RESIDUALS, "followUp"), ("obligations", OBLIGATIONS, None)):
        rows = record[key]
        members = ("id", "text", "followUp") if last else ("id", "label")
        require(type(rows) is list and all(type(row) is dict and tuple(row) == members and _text(row[members[1]])
                                           and "\n" not in row[members[1]] for row in rows)
                and [row["id"] for row in rows] == list(names), "the closed list of " + key)
        if last:
            require(all(type(row[last]) is list and row[last] and len(set(row[last])) == len(row[last])
                        and set(row[last]) <= set(OBLIGATIONS) for row in rows), "each residual names its follow-up")
    named = {ref for item in items for ref in RESIDUAL_REF.findall(item["proposed"])}
    require(named <= set(RESIDUALS), "the new text names the record's residuals only")
    known = set(OBLIGATIONS) | set(OBLIGATION_REF.findall(text))
    require(all(set(OBLIGATION_REF.findall(item["proposed"])) <= known for item in items), "and no unknown obligation")
    require(type(record["notAmended"]) is list and bool(record["notAmended"])
            and all(_text(row) for row in record["notAmended"]), "what HE6 does not change")


def build(record: dict, base: bytes) -> bytes:
    """HE5's bytes with every item applied and section 15 added."""
    text = base_text(base)
    for item in record["items"]:
        require(text.count(item["current"]) == 1, "the old text of %s occurs once when it is applied" % item["id"])
        text = text.replace(item["current"], item["proposed"])
    return (text + "\n" + render_section15(record)).encode("utf-8")


def effective_spec(record: dict, base: bytes) -> bytes:
    """The built text, which must have the record's digest."""
    raw = build(record, base)
    require(digest(raw) == record["effective"]["sha256"], "the built text has the record's digest")
    return raw


def undo(record: dict, effective: bytes) -> bytes:
    """Section 15 and every item taken back, last first."""
    text, section = effective.decode("utf-8"), "\n" + render_section15(record)
    require(text.endswith(section), "the text ends with section 15 as rendered from the record")
    text = text[:-len(section)]
    for item in reversed(record["items"]):
        require(text.count(item["proposed"]) == 1, "the new text of %s occurs once" % item["id"])
        text = text.replace(item["proposed"], item["current"])
    return text.encode("utf-8")


def _place_of(lines: list[str], row: int) -> tuple[str | None, str | None]:
    """The numbered heading at or above a line, and the step whose lines hold it (None outside a step)."""
    section = next((m.group(1) for m in (HEADING.match(line) for line in reversed(lines[:row + 1])) if m), None)
    for line in reversed(lines[:row + 1]):
        if not line.strip() or line.startswith("#"):
            return section, None
        if STEP.match(line):
            return section, STEP.match(line).group(1)
    return section, None


def check_places(record: dict, base: bytes, effective: bytes) -> None:
    """Every item lies in the section and place it names, and nothing outside the items differs but section 15. The
    second part walks the published text itself: HE5's text between the items, each new text, HE5's end, section 15."""
    text, new = base_text(base), effective.decode("utf-8")
    lines = text.split("\n")
    where = {row[0]: row[3:] for row in ITEMS}
    for item in record["items"]:
        name, start = item["id"], text.index(item["current"])
        first = text.count("\n", 0, start)
        last = first + item["current"].rstrip("\n").count("\n")
        heading, place = where[name]
        found = [_place_of(lines, row) for row in range(first, last + 1)]
        require(all(section == heading for section, _ in found), "item %s lies in section %s" % (name, item["section"]))
        if place is not None and place.startswith("|"):
            require(first == last and lines[first].startswith(place + " ") and "\n" not in item["proposed"]
                    and item["proposed"].count("|") == item["current"].count("|"),
                    "item %s stays in the row %s" % (name, place))
        elif place is not None:
            require(all(step == place for _, step in found), "item %s lies in the lines of step %s" % (name, place))
    at = mark = 0
    for item in sorted(record["items"], key=lambda entry: text.index(entry["current"])):
        start = text.index(item["current"])
        want = text[mark:start] + item["proposed"]
        require(new.startswith(want, at), "the text up to and with item %s is HE5's and the item's" % item["id"])
        at, mark = at + len(want), start + len(item["current"])
    require(new[at:] == text[mark:] + "\n" + render_section15(record), "after the last item: HE5's end and section 15")


def check_steps(effective: bytes) -> None:
    found = [m.group(1) for m in (STEP.match(line + "\n") for line in effective.decode("utf-8").split("\n")) if m]
    require(tuple(found) == STEPS, "the steps are exactly " + ", ".join(STEPS))


def check_table(record: dict, effective: bytes) -> None:
    """The table in 5.1, 5 roles and 4 columns, says what the record's 35 rules say, one for each role and hook."""
    lines = effective.decode("utf-8").split("\n")
    head = "| Role | " + " | ".join(", ".join(column) for column in COLUMNS) + " |"
    require(lines.count(head) == 1, "one table with the seven hooks")
    at = lines.index(head)
    require(_place_of(lines, at)[0] == "5.1" and lines[at + 1] == "|---|---|---|---|---|", "the table stands in 5.1")
    rules = {(rule["role"], rule["hook"]): ADMITS[rule["admits"]] + ONLY_WITH_RESOURCES * rule["onlyWithResources"]
             for rule in record["endpointRules"]}
    for offset, role in enumerate(ROLES):
        cells = lines[at + 2 + offset].strip("|").split("|")
        require([cell.strip() for cell in cells[:1]] == [role] and len(cells) == 1 + len(COLUMNS), "the row of " + role)
        for cell, column in zip(cells[1:], COLUMNS):
            require(all(rules[role, hook] == cell.strip() for hook in column), "%s, %s" % (role, ", ".join(column)))
    require(not lines[at + 2 + len(ROLES)].startswith("|"), "five roles, no more")
