"""The checks of slot 324's guests in the head scripts/validate_met_039.py, by an outside author (NA-324C).

A guest is a packet for another repository that the slot publishes. Each function of the head takes the true value and
refuses it, by ValueError, with one member changed. Without the head every case misses, and none is ever skipped.

All that this file knows of a guest hangs on its row in _GUESTS: without the row its cases are gone, its entries of the
closed list are no longer asked for, and the number of ownership findings is smaller by them. A packet is read in _raw
and nowhere else; plans, records and the closed list are the bytes that the head's _verified gives.

An id in a text counts only as a whole: no letter, no digit and no hyphen directly before it, and no letter and no digit
directly behind it. A hyphen behind it is allowed.
"""
import collections
import copy
import functools
import hashlib
import importlib
import itertools
import json
import pathlib
import re
import sys
import typing

import pytest


class _Guest(typing.NamedTuple):
    name: str
    comparator: str  # the last of its predecessors
    other: str  # one more packet of its repository
    plan: str
    item: int  # its number in the plan
    first: str = "CONF-LINUX-001"  # the first of its predecessors


# ---- the table ----
_HEAD = "scripts.validate_met_039"
_OWN = "MET-039"
_GUESTS = (
    _Guest("CON-RETRIEVAL-001", "CON-REPO-WORDS-001", "CON-PROTOCOL-002", "01-mas-harness-contracts.md", 14),
    _Guest("EXEC-ORCH-PG-001", "EXEC-ML-ADOPT-PINS-001", "EXEC-TEMPORAL-PINS-001",
           "08-mas-harness-execution-plane.md", 12),
    _Guest("MODEL-PATH-001", "MODEL-ADOPT-PINS-001", "PLANE-BOOTSTRAP-R06", "06-mas-harness-model-plane.md", 10),
    _Guest("TRUST-ACCESS-START-001", "TRUST-SQL-FIX-001", "TRUST-SAFE-OPA-001", "09-mas-harness-trust-plane.md", 13),
    _Guest("CTRL-ASK-PAGE-001", "CTRL-SQL-FIX-001", "CTRL-STATUS-HONEST-001", "04-mas-harness-control-plane.md", 22),
    _Guest("RUN-UI-ADOPT-PINS-001A", "RUN-UI-ADOPT-PINS-001", "PLANE-BOOTSTRAP-R05",
           "05-mas-harness-runtime-plane.md", 8),
)
_UNLISTED, _ALL = 165, 179  # ownership findings: those that name no guest, and all while every guest has its row
_LIST = "architecture/working-path-guest-pairs.json"  # the closed list
_CLOSER = "close_working_path_guest_findings"
# An older packet, a guest of the same repository, and how many entries of the closed list name the two. A row with ""
# for the older packet would be an entry in `singles`; slot 324 has none.
_PAIRS = (
    ("EXEC-001", "EXEC-ORCH-PG-001", 3),
    ("EXEC-002", "EXEC-ORCH-PG-001", 3),
    ("EXEC-ORCH-001", "EXEC-ORCH-PG-001", 6),
    ("MODEL-001", "MODEL-PATH-001", 2),
)
_REASON = ("olderPacket", "why", "ruling")  # the texts of a `reason` in `pairs`
_EXCEPTED = "RUN-UI-ADOPT-PINS-001A"  # the named exception hangs on this guest's row
_FORM = "Named exception to two rules on main"
_EXCEPTION = _FORM + (
    ": schemas/task-packet.schema.json, line 21, and docs/READINESS_INDEX.md, lines 358 and 359, ask that a "
    "predecessor's source is merged and its evidence passes. RUN-UI-ADOPT-PINS-001A names RUN-UI-ADOPT-PINS-001, "
    "sha256 ce2551f5b87600201b4d05b3225b7fdd02728e9e9e0f68ba530e37d1757e2ec6, and its source is not merged and never "
    "will be: no record can meet its text, and RUN-UI-ADOPT-PINS-001A takes its place. No evidence of "
    "RUN-UI-ADOPT-PINS-001 is used or claimed. This is no form for later packets.")
# ---- the end of the table ----

_TREE = pathlib.Path(__file__).resolve().parents[1]
_NAMES = tuple(guest.name for guest in _GUESTS)
_RIDING = tuple(row for row in _PAIRS if row[1] in _NAMES)
_LEFT = sum(count for _, name, count in _PAIRS if name not in _NAMES)  # listed findings that left with their guest
_SIX = tuple(dict.fromkeys(name for row in _RIDING for name in row[:2] if name))  # the packets of the closed list
_PLANS = "docs/repositories/"
_OWN_PLAN = _PLANS + "00-harness-engineering.md"
_RULE = "architecture/chain-product-packets/rule.json"
_RECORDS = tuple("architecture/chain-inheritance/" + name for name in ("base-tie.json", "decisions.md", "rule.json"))
_COMMANDS = "offlineAcceptanceCommands"
_FORTY = re.compile("(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])")


@functools.lru_cache(maxsize=None)
def _raw(name):
    """The bytes of a packet. Its file never changes after its slot."""
    return (_TREE / "task-packets" / (name + ".yaml")).read_bytes()


@functools.lru_cache(maxsize=None)
def _parsed(head, name):
    return head.safe_load(_raw(name))


# ---- how a value is changed ----

def _other(text):
    """The text with another last character."""
    return text[:-1] + ("1" if text[-1:] == "0" else "0")


def _changed(value):
    """Another value of the same kind."""
    if isinstance(value, str):
        return _other(value)
    if isinstance(value, dict):
        return dict(value, **{"made-up": "made-up"})
    if isinstance(value, list):
        return value + ["made-up"]
    return value + 1


def _spelled(text):
    """Other texts: one letter changed at nine places, a space more, the last letter less, and a text of its own."""
    places = sorted({(len(text) - 1) * part // 8 for part in range(9)})
    return [text[:at] + ("y" if text[at] == "x" else "x") + text[at + 1:] for at in places] + [
        text + " ", text[:-1], "made-up"]


def _put(value, *path):
    """A copy of the value; the last word of the path stands where the words before it lead."""
    value = copy.deepcopy(value)
    spot = value
    for key in path[:-2]:
        spot = spot[key]
    spot[path[-2]] = path[-1]
    return value


def _without(value, *path):
    """A copy of the value without the member to which the path leads."""
    value = copy.deepcopy(value)
    spot = value
    for key in path[:-1]:
        spot = spot[key]
    del spot[path[-1]]
    return value


def _swapped(rows):
    """The rows with two of them in each other's place, once for each two."""
    rows = list(rows)
    return [rows[:one] + [rows[two]] + rows[one + 1:two] + [rows[one]] + rows[two + 1:]
            for one, two in itertools.combinations(range(len(rows)), 2)]


def _bent(raw, first=0, end=None):
    """The bytes with one changed, for nine places from `first` to `end`, both ends among them."""
    end = len(raw) if end is None else end
    places = sorted({first + (end - 1 - first) * part // 8 for part in range(9)})
    return [raw[:at] + bytes([raw[at] ^ 1]) + raw[at + 1:] for at in places]


def _whole(name):
    return re.compile("(?<![A-Za-z0-9-])%s(?![A-Za-z0-9])" % re.escape(name))


def _near(name):
    """Longer ids that hold this one and are not it."""
    return [name + "Z", name + "z", name + "7", "Z" + name, "z" + name, "7" + name, "MADE-" + name]


def _naming(value, name):
    """Copies of the value in which one text, at any depth, names this packet as well."""
    if isinstance(value, str):
        return [value + " " + name, value + " " + name + "-made-up", name]
    keys = value if isinstance(value, dict) else range(len(value)) if isinstance(value, list) else ()
    return [_put(value, key, new) for key in keys for new in _naming(value[key], name)]


# ---- how a case speaks with the head ----

class _Case:
    """One function of the head in one case. Every miss names the case and the function."""

    def __init__(self, head, name):
        self.head, self.name = head, name

    def of(self, function):
        """The case is about this function."""
        self.name += ", " + function
        self.must(not isinstance(self.head, str), self.head)
        self.function = getattr(self.head, function, None)
        self.must(callable(self.function), "the head has no such function")

    def must(self, ok, what):
        if not ok:
            pytest.fail("%s: %s" % (self.name, what), pytrace=False)

    def given(self, what, function, *values):
        """What a function gives that is only the way to the true value."""
        try:
            return function(*values)
        except Exception as error:
            self.must(False, "no true value, %s: %s: %.200s" % (what, type(error).__name__, error))

    def raw(self, name):
        return self.given("packet " + name, _raw, name)

    def sha256(self, name):
        return hashlib.sha256(self.raw(name)).hexdigest()

    def packet(self, name):
        return copy.deepcopy(self.given("packet " + name, _parsed, self.head, name))

    def packets(self):
        """The head's own packet, the guests and their comparators."""
        names = [_OWN] + [guest.name for guest in _GUESTS] + [guest.comparator for guest in _GUESTS]
        return {name: self.packet(name) for name in names}

    def verified(self, path):
        return self.given(path, lambda: self.head._verified(path))

    def comparators(self):
        return copy.deepcopy(self.given("authority()", lambda: self.head.authority()["productComparators"]))

    def item(self, path, number, name):
        """A plan, its lines, and the place of the one line that is this item. No number stands for any."""
        raw = self.verified(path)
        lines = raw.split(b"\n")
        form = re.compile(r"%s\. `%s(?![A-Za-z0-9])" % (number or "[0-9]+", re.escape(name)))
        places = [at for at, line in enumerate(lines) if form.match(line.decode("utf-8", "replace"))]
        self.must(len(places) == 1, "no true value: %d lines of %s are item %s, %s, and not one" % (
            len(places), path, number or "", name))
        return raw, lines, places[0]

    def listed(self):
        """The closed list, parsed, once it holds the entries that the rows ask for."""
        record = self.given(_LIST, json.loads, self.verified(_LIST))
        wanted = collections.Counter({tuple(sorted(name for name in row[:2] if name)): row[2] for row in _RIDING})

        def entries():
            found = collections.Counter()
            for entry in record["pairs"] + record["singles"]:
                names = tuple(sorted(packet["id"] for packet in entry["packets"]))
                found[names] += 1
                self.must(all(_whole(name).search(entry["message"]) for name in names),
                          "no true value: a message of the closed list does not name its packets")
                self.must(all(packet["sha256"] == self.sha256(packet["id"]) for packet in entry["packets"]),
                          "no true value: the closed list has another sha256 for a packet than its file")
            return record["closes"], len(record["singles"]), found

        self.must(self.given(_LIST, entries) == (sum(wanted.values()), sum(not row[0] for row in _RIDING), wanted),
                  "no true value: the closed list has not the entries that hang on the rows of this file")
        return record

    def findings(self):
        """The texts that the closed list closes."""
        record = self.listed() if _RIDING else {"pairs": [], "singles": []}
        return [entry["message"] for entry in record["pairs"] + record["singles"]]

    def takes(self, what, values):
        try:
            answer = self.function(*values)
        except (Exception, SystemExit) as error:
            self.must(False, "%s is refused: %s: %.200s" % (what, type(error).__name__, error))
        self.must(answer is None, "%s: a check returns nothing, this one gave %.80r" % (what, answer))

    def judge(self, change, true, refused, taken=()):
        """The function takes the true values, and refuses or takes each row of changed ones."""
        before = repr(true)  # unlike ==, it sees the order of the keys
        self.takes("the true value", true)
        if change == "true":
            return
        taken = dict(taken)
        rows = (taken if change in taken else refused)[change]()
        self.must(rows, "there is nothing to change")
        for count, row in enumerate(rows, 1):
            what = "change %d of %d" % (count, len(rows))
            self.must(repr(row) != before, what + " changes nothing")
            if change in taken:
                self.takes(what, row)
                continue
            try:
                self.function(*row)
            except ValueError:
                continue
            except (Exception, SystemExit) as error:
                self.must(False, "%s: %s and not ValueError: %.200s" % (what, type(error).__name__, error))
            self.must(False, what + " is not refused")


@pytest.fixture(scope="module")
def head():
    """The head, or the words that say why there is none."""
    sys.path.insert(0, str(_TREE))
    try:
        try:
            found = importlib.import_module(_HEAD)
        except (Exception, SystemExit) as error:
            found = "the head %s cannot be imported: %s: %.200s" % (_HEAD, type(error).__name__, error)
        yield found
    finally:
        sys.path.remove(str(_TREE))


@pytest.fixture
def case(head, request):
    return _Case(head, request.node.name)


def _rows(*changes, **more):
    """One case for each guest and change; `more` has changes that only some of the guests have."""
    return [pytest.param(guest, change, id=guest.name + "-" + change) for guest in _GUESTS
            for change in ("true",) + changes + tuple(word for word in more if more[word](guest))]


# ---- each guest by itself ----

@pytest.mark.parametrize("guest, change", _rows("byte"))
def test_g_product_bytes(case, guest, change):
    case.of("check_product_bytes")
    raw = case.raw(guest.name)
    case.judge(change, (guest.name, raw), {"byte": lambda: [(guest.name, bad) for bad in _bent(raw)]})


@pytest.mark.parametrize("guest, change", _rows("id", "repository", "branch", "predecessor", "path", "command",
                                                "prefetch", "warm", "reuse", "base", "sha256-in-front"))
def test_g_product_facts(case, guest, change):
    case.of("check_product_facts")
    packet = case.packet(guest.name)
    contracts = packet["contracts"]
    for key in ("prefetchCommands", "sourceReuse"):
        case.must(packet[key] == [], "no true value: %s is not the empty list" % key)

    def one(key):
        return lambda: [(guest.name, _put(packet, key, _other(packet[key])))]

    def each(key):
        return lambda: [(guest.name, _put(packet, key, at, _other(text))) for at, text in enumerate(packet[key])]

    def entry(key, *entries):
        return lambda: [(guest.name, _put(packet, key, [new])) for new in entries]

    def words():
        return [(guest.name, _put(packet, _COMMANDS, at, place, _other(word)))
                for at, command in enumerate(packet[_COMMANDS]) for place, word in enumerate(command)]

    def base():
        """The guest's base is the first name of exactly 40 digits; it goes wherever it stands."""
        names = [name for text in contracts for name in _FORTY.findall(text)]
        case.must(names, "the packet's contracts name no base: no name of exactly 40 digits 0-9a-f")
        zeros = [_FORTY.sub(lambda found: "0" * 40 if found[0] == names[0] else found[0], text) for text in contracts]
        return [(guest.name, _put(packet, "contracts", zeros))]

    def in_front():
        """A longer run of digits is no base, also in front of it."""
        return [(guest.name, _put(packet, "contracts", [text] + contracts))
                for text in ("0123456789abcdef" * 4, "f" * 64)]

    case.judge(change, (guest.name, packet), {
        "id": one("id"), "repository": one("repository"), "branch": one("branch"),
        "predecessor": each("predecessors"), "path": each("allowedPaths"), "command": words,
        "prefetch": entry("prefetchCommands", ["make", "prefetch"], ["made-up"]),
        "warm": one("warmSourceAccess"), "reuse": entry("sourceReuse", "made-up", {"made-up": "made-up"}),
        "base": base}, {"sha256-in-front": in_front})


@pytest.mark.parametrize("guest, change", _rows("order", "missing"))
def test_g_key_order(case, guest, change):
    case.of("check_key_order")
    packet, comparator = case.packet(guest.name), case.packet(guest.comparator)
    case.judge(change, (packet, comparator), {
        "order": lambda: [(dict(rows), comparator) for rows in _swapped(packet.items())],
        "missing": lambda: [(_without(packet, key), comparator) for key in packet]})


@pytest.mark.parametrize("guest, change", _rows("path"))
def test_g_own_paths(case, guest, change):
    case.of("check_own_paths")
    own = case.packet(_OWN)
    path = "task-packets/%s.yaml"
    rest = [entry for entry in own["allowedPaths"] if entry != path % guest.name]
    near = [path % name for name in [guest.comparator] + _near(guest.name)]
    case.judge(change, (own,), {"path": lambda: [
        (_put(own, "allowedPaths", paths),) for paths in [rest] + [rest + [entry] for entry in near]]})


@pytest.mark.parametrize("guest, change", _rows("byte", "number", "up", "missing"))
def test_g_plan(case, guest, change):
    case.of("check_plan")
    path = _PLANS + guest.plan
    raw, lines, at = case.item(path, guest.item, guest.name)
    first = len(b"\n".join(lines[:at] + [b""]))

    def item(*instead):
        return path, b"\n".join(lines[:at] + list(instead) + lines[at + 1:])

    case.judge(change, (path, raw), {
        "byte": lambda: [(path, bad) for bad in _bent(raw, first, first + len(lines[at]))],
        "number": lambda: [item(re.sub(b"^[0-9]+", b"%d" % number, lines[at]))
                           for number in (guest.item - 1, guest.item + 1, guest.item + 100)],
        "up": lambda: [(path, b"\n".join(lines[:at - 1] + [lines[at], lines[at - 1]] + lines[at + 1:]))],
        "missing": lambda: [item()]})


@pytest.mark.parametrize("guest, change", _rows("id"))
def test_g_own_plan_item_of_a_guest(case, guest, change):
    case.of("check_own_plan_item")
    raw, lines, at = case.item(_OWN_PLAN, None, _OWN)
    line = lines[at].decode("utf-8", "surrogateescape")
    case.must(_whole(guest.name).search(line), "no true value: the head's own item does not name the guest")

    def renamed(name):
        new = _whole(guest.name).sub(name, line).encode("utf-8", "surrogateescape")
        return (b"\n".join(lines[:at] + [new] + lines[at + 1:]),)

    case.judge(change, (raw,), {"id": lambda: [
        renamed(name) for name in [_other(guest.name), guest.comparator] + _near(guest.name)]})


@pytest.mark.parametrize("guest, change", _rows("repository"))
def test_g_one_per_repository(case, guest, change):
    case.of("check_one_per_repository")
    packets = case.packets()
    others = [name for name in _NAMES if name != guest.name] or [_OWN]
    case.judge(change, (packets,), {"repository": lambda: [
        (_put(packets, guest.name, "repository", packets[name]["repository"]),) for name in others]})


@pytest.mark.parametrize("guest, change", _rows("second", "another"))
def test_g_branch_unique(case, guest, change):
    case.of("check_branch_unique")
    packets = case.packets()
    branch = packets[guest.name]["branch"]
    case.judge(change, (packets,), {
        "second": lambda: [(_put(packets, name, "branch", branch),) for name in packets if name != guest.name],
        "another": lambda: [(_put(packets, guest.name, "branch", _other(branch)),)]})


@pytest.mark.parametrize("guest, change", _rows("sha256", "packet", "missing"))
def test_g_comparators_of_a_guest(case, guest, change):
    case.of("check_comparators")
    value = case.comparators()
    true = {"packet": guest.comparator, "sha256": case.sha256(guest.comparator)}
    case.must(value.get(guest.name) == true, "no true value: productComparators has not %s and its sha256" % (
        guest.comparator,))
    case.judge(change, (value,), {
        "sha256": lambda: [(_put(value, guest.name, "sha256", new),)
                           for new in (_other(true["sha256"]), case.sha256(guest.other))],
        "packet": lambda: [(_put(value, guest.name, new),) for new in (
            dict(true, packet=guest.other), {"packet": guest.other, "sha256": case.sha256(guest.other)})],
        "missing": lambda: [(_without(value, guest.name),)]})


@pytest.mark.parametrize("guest, change", _rows("other", "repository", "command", "order", "predecessor",
                                                first=lambda guest: guest.first != guest.comparator))
def test_g_inheritance(case, guest, change):
    case.of("check_inheritance")
    packet, comparator = case.packet(guest.name), case.packet(guest.comparator)
    before, commands, inherited = packet["predecessors"], packet[_COMMANDS], comparator[_COMMANDS]
    case.must((before[0], before[-1]) == (guest.first, guest.comparator),
              "no true value: the predecessors do not begin and end as the table says")
    places = [commands.index(command) for command in inherited if commands.count(command) == 1]
    case.must(len(places) == len(inherited) and places == sorted(set(places)),
              "no true value: the comparator's commands do not stand in the packet, once each and in their order")

    def against(name):
        return lambda: [(guest.name, packet, case.packet(name))]

    def other():
        case.must(case.packet(guest.other)["repository"] == packet["repository"],
                  "the table is wrong: %s is of another repository" % guest.other)
        return against(guest.other)()

    def ordered():
        rows = []
        for one, two in itertools.combinations(places, 2):
            swap = {one: commands[two], two: commands[one]}
            rows.append([swap.get(at, command) for at, command in enumerate(commands)])
        return [(guest.name, _put(packet, _COMMANDS, row), comparator) for row in rows]

    case.judge(change, (guest.name, packet, comparator), {
        "other": other, "first": against(guest.first),
        "repository": lambda: [(guest.name, packet, _put(comparator, "repository", _other(comparator["repository"])))],
        "command": lambda: [(guest.name, _without(packet, _COMMANDS, at), comparator) for at in places],
        "order": ordered,
        "predecessor": lambda: [(guest.name, _put(packet, "predecessors", at, _other(name)), comparator)
                                for at, name in enumerate(before)]})


# ---- all guests together ----

@pytest.mark.parametrize("change", ["true", "more"] + ["order"] * (len(_GUESTS) > 1))
def test_g_comparators(case, change):
    case.of("check_comparators")
    value = case.comparators()
    case.judge(change, (value,), {
        "order": lambda: [(dict(rows),) for rows in _swapped(value.items())],
        "more": lambda: [(dict(value, **{"MADE-UP-001": copy.deepcopy(value[name])}),) for name in value]})


@pytest.mark.parametrize("change", ["true", "missing", "twice"])
def test_g_own_plan_item(case, change):
    case.of("check_own_plan_item")
    raw, lines, at = case.item(_OWN_PLAN, None, _OWN)
    case.judge(change, (raw,), {
        "missing": lambda: [(b"\n".join(lines[:at] + lines[at + 1:]),)],
        "twice": lambda: [(b"\n".join(lines[:at] + [lines[at]] + lines[at:]),)]})


@pytest.mark.parametrize("change", ["true", "text"])
def test_g_dispatch(case, change):
    case.of("check_dispatch")
    case.judge(change, ([],), {"text": lambda: [(["a made-up text"],)]})


@pytest.mark.parametrize("change", ["true", "R6", "base-tie.json", "decisions.md", "rule.json"])
def test_g_rule_records(case, change):
    case.of("check_rule_records")
    rule = case.verified(_RULE)
    records = {path: case.verified(path) for path in _RECORDS}

    def without_r6():
        """Only the word goes, every other byte stays."""
        less = re.sub(rb'"R6"\s*,\s*|,\s*"R6"(?=\s*\])', b"", rule)
        old, new = json.loads(rule), json.loads(less)
        case.must("R6" in old["refusals"], "no true value: the rule has no R6 in refusals")
        case.must(new == dict(old, refusals=[word for word in old["refusals"] if word != "R6"]), "R6 goes not alone")
        return [(less, records)]

    def bent(path):
        return lambda: [(rule, _put(records, path, bad)) for bad in _bent(records[path])]

    case.judge(change, (rule, records), {"R6": without_r6, **{path.split("/")[-1]: bent(path) for path in _RECORDS}})


@pytest.mark.parametrize("change", ["true", "more", "less"] + ["listed"] * bool(_RIDING) + [
    name + word for name in _NAMES for word in ("", "-in-a-longer-id")] + ["comparators"])
def test_g_ownership(case, change):
    case.of("check_ownership")
    listed = case.findings()
    made_up = ["made-up finding %d" % count for count in range(_UNLISTED)]
    true = made_up + listed
    case.must(len(true) == _ALL - _LEFT, "the two numbers at the top of this file do not fit the closed list")

    def instead(*texts):
        """Each text in the place of a made-up one, at the front and in the middle."""
        return [(true[:at] + [text] + true[at + 1:],) for text in texts for at in (0, _UNLISTED // 2)]

    def named(name):
        return lambda: instead(name, "made-up finding: %s and MADE-UP-001" % name, "made-up finding: %s-made-up" % name,
                               name + "-", "made-up finding at 'task-packets/%s.yaml'" % name)

    def longer(name):
        return lambda: instead(*[form % near for near in _near(name) for form in ("%s", "made-up finding: %s, more")])

    def comparators():
        """A comparator is no guest, also if a guest's id begins with its id."""
        return instead(*["made-up finding: %s and MADE-UP-001" % guest.comparator for guest in _GUESTS
                         if guest.comparator not in _NAMES])

    case.judge(change, (true,), {
        "more": lambda: [(true + ["one made-up finding more"],)],
        "less": lambda: [(true[1:],)] + [([text for text in true if text != gone],) for gone in listed],
        "listed": lambda: [(["made-up instead" if text == gone else text for text in true],) for gone in listed]
        + instead(*listed),
        **{name: named(name) for name in _NAMES}},
        {"comparators": comparators, **{name + "-in-a-longer-id": longer(name) for name in _NAMES}})


@pytest.mark.parametrize("change", ["true"] + (["missing", "twice", "word", "part"] if _EXCEPTED in _NAMES
                                               else ["entry"]))
def test_g_named_exception(case, change):
    case.of("check_named_exception")
    own = case.packet(_OWN)
    contracts, words = own["contracts"], _EXCEPTION.split(" ")
    case.must([text for text in contracts if text.startswith(_FORM)] == [_EXCEPTION] * (_EXCEPTED in _NAMES),
              "no true value: the head's own packet has not the named exception that hangs on the rows of this file")
    rest = [text for text in contracts if text != _EXCEPTION]

    def beside(*texts):
        return (_put(own, "contracts", rest + list(texts)),)

    case.judge(change, (own,), {
        "missing": lambda: [beside()],
        "twice": lambda: [beside(_EXCEPTION, _EXCEPTION)],
        "word": lambda: [beside(" ".join(words[:at] + [_other(word)] + words[at + 1:]))
                         for at, word in enumerate(words)],
        "part": lambda: [beside(_EXCEPTION + " Made up."), beside("Made up. " + _EXCEPTION)],
        "entry": lambda: [beside(text) for text in (_EXCEPTION, _FORM + ": made up.", _FORM)]})


# ---- the closed list, as long as one of its guests has a row ----

if _RIDING:
    @pytest.mark.parametrize("change", ["true"] + ["missing-%s-%s" % row[:2] for row in _RIDING if row[0]] + [
        "twice", "closes", "id", "sha256", "message"] + ["older"] * (sum(bool(row[0]) for row in _RIDING) > 1) + [
        "singles", "reason", "members", "overlap", "rule", "noPredecessorSemantics", "reason-another-text",
        "more-in-the-list", "more-in-an-entry", "more-in-a-reason",
        "less-in-the-list", "less-in-an-entry", "less-in-a-reason"])
    def test_g_pairs(case, change):
        case.of("check_pairs")
        record = case.listed()
        pairs, singles = record["pairs"], record["singles"]
        others = [key for key in record if key not in ("pairs", "singles", "closes")]

        def names(entry):
            return [packet["id"] for packet in entry["packets"]]

        def lists(key, rows):
            """The list with these entries, once with `closes` as it is and once as it fits them."""
            rows = [_put(record, key, row) for row in rows]
            return [(row,) for row in rows] + [
                (_put(row, "closes", len(row["pairs"] + row["singles"])),) for row in rows]

        def missing(older, name):
            return lambda: lists("pairs", [pairs[:at] + pairs[at + 1:] for at, entry in enumerate(pairs)
                                           if sorted(names(entry)) == sorted((older, name))])

        def member(word):
            return lambda: [(_put(record, "pairs", at, "packets", place, word, _other(packet[word])),)
                            for at, entry in enumerate(pairs) for place, packet in enumerate(entry["packets"])]

        def older():
            """The older packet of one pair, with its own sha256, in an entry of another pair."""
            found = {packet["id"]: packet for entry in pairs for packet in entry["packets"]}
            olds = [row[0] for row in _RIDING if row[0]]
            return [(_put(record, "pairs", at, "packets", place, found[old]),)
                    for at, entry in enumerate(pairs) for place, name in enumerate(names(entry)) if name in olds
                    for old in olds if old != name]

        def spelled(key):
            """The list with another text in this member of its own."""
            def rows():
                case.must(isinstance(record.get(key), str) and record[key], "no true value: the list has no " + key)
                return [(_put(record, key, text),) for text in _spelled(record[key])]
            return rows

        def reasons():
            """The place of each entry and its reason, once that has the three texts."""
            for entry in pairs:
                reason = entry["reason"]
                case.must(isinstance(reason, dict) and sorted(reason) == sorted(_REASON)
                          and all(isinstance(text, str) and text for text in reason.values()),
                          "no true value: a reason of the closed list has not the texts %s, %s and %s" % _REASON)
            return [(at, entry["reason"]) for at, entry in enumerate(pairs)]

        made_up = {"message": "made-up", "packets": [{"id": "MADE-UP-001", "sha256": "0" * 64}],
                   "overlap": ["made-up"], "reason": copy.deepcopy(pairs[0]["reason"]) if pairs else "made-up"}
        case.judge(change, (record,), {
            **{"missing-%s-%s" % row[:2]: missing(*row[:2]) for row in _RIDING},
            "twice": lambda: lists("pairs", [pairs + [entry] for entry in pairs]),
            "closes": lambda: [(_put(record, "closes", record["closes"] + 1),)],
            "id": member("id"), "sha256": member("sha256"), "older": older,
            "message": lambda: [(_put(record, "pairs", at, "message", text),) for at, entry in enumerate(pairs)
                                for text in (_other(entry["message"]), "made-up")],
            "singles": lambda: lists("singles", [singles + [entry] for entry in (
                made_up, "made-up", *[entry["message"] for entry in pairs], *pairs)]),
            "reason": lambda: [(_put(record, "pairs", at, "reason", reason),) for at, entry in enumerate(pairs)
                               for name in _NAMES for reason in _naming(entry["reason"], name)],
            # the list's other members: none may be missing, and a number or a count may not change
            "members": lambda: [(_without(record, key),) for key in others] + [
                (_put(record, key, _changed(record[key])),) for key in others if not isinstance(record[key], str)],
            "overlap": lambda: [(_put(record, "pairs", at, "overlap", place, new),) for at, entry in enumerate(pairs)
                                for place, path in enumerate(entry["overlap"]) for new in (_other(path), "made-up")],
            "rule": spelled("rule"), "noPredecessorSemantics": spelled("noPredecessorSemantics"),
            "reason-another-text": lambda: [(_put(record, "pairs", at, "reason", key, new),) for at, reason in reasons()
                                            for key, text in reason.items() for new in _spelled(text)],
            "more-in-the-list": lambda: [(_put(record, "made-up", "made-up"),)],
            "more-in-an-entry": lambda: [(_put(record, "pairs", at, "made-up", "made-up"),)
                                         for at in range(len(pairs))],
            "more-in-a-reason": lambda: [(_put(record, "pairs", at, "reason", "made-up", "made-up"),)
                                         for at, _ in reasons()],
            "less-in-the-list": lambda: [(_without(record, key),) for key in record],
            "less-in-an-entry": lambda: [(_without(record, "pairs", at, key),) for at, entry in enumerate(pairs)
                                         for key in entry],
            "less-in-a-reason": lambda: [(_without(record, "pairs", at, "reason", key),) for at, reason in reasons()
                                         for key in reason]})

    @pytest.mark.parametrize("change", ["true", "elsewhere", "missing", "twice", "again", *_SIX])
    def test_g_close(case, change):
        """The closer never raises: it takes the listed away, or gives all back with one text more at the end."""
        case.of(_CLOSER)
        listed = case.findings()
        packets = {name: case.packet(name) for name in _SIX}
        rest = ["made-up %d" % count for count in range(len(listed), -1, -1)]

        def mixed(texts):
            return [text for two in zip(rest, texts) for text in two] + rest[-1:]

        errors = mixed(listed)

        def close(packets, errors):
            try:
                return list(case.function(copy.deepcopy(packets), list(errors)))
            except (Exception, SystemExit) as error:
                case.must(False, "it raises %s: %.200s" % (type(error).__name__, error))

        def closes(errors, wanted, packets=packets):
            case.must(close(packets, errors) == wanted, "it does not give back the other texts alone, in their order")

        def refuses(packets, errors):
            answer = close(packets, errors)
            case.must(answer[:-1] == errors, "refused, it has to give back all texts and one more at the end")
            case.must(isinstance(answer[-1], str) and answer[-1] not in errors + [""], "the last text says nothing")

        closes(errors, rest)
        if change == "true":
            closes(mixed(listed[::-1]), rest)
            closes(listed, [])
            closes(errors, rest, dict(packets, **{guest.comparator: case.packet(guest.comparator)
                                                  for guest in _GUESTS}))
        elif change == "elsewhere":
            record = case.listed()
            others = [entry["message"].replace(path, path + "made-up") for entry in record["pairs"]
                      for path in entry["overlap"]]
            case.must(others and not set(others) & set(listed), "no true value: a message does not name its paths")
            for text in others:
                closes([text] + errors, [text] + rest)
                closes(errors[:2] + [text] + errors[2:], rest[:1] + [text] + rest[1:])
        elif change == "missing":
            for gone in listed:
                refuses(packets, [text for text in errors if text != gone])
        elif change == "twice":
            for text in listed:
                refuses(packets, errors + [text])
                refuses(packets, [text] + errors)
        elif change == "again":
            refuses(packets, close(packets, errors))
        else:
            for key, value in packets[change].items():
                refuses(_put(packets, change, key, _changed(value)), errors)
