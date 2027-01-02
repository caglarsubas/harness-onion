"""Slot 325's four guests, seen from outside: each check of the head takes the true value and refuses one change.

Written from sentences, before the head was there, by an author who has not read its code.
Everything about a guest hangs on its one row in GUESTS: a guest that leaves the slot takes its row along.
A case without the head misses by its own message. No case is skipped.
"""

import copy
import importlib
import json
import re
import sys
from collections import namedtuple
from pathlib import Path

import pytest

HEAD = "scripts.validate_met_040"
OWN = "MET-040"
CLOSER = "close_working_path_2_guest_findings"
CLOSED_LIST = "architecture/working-path-2-guest-pairs.json"

# The two numbers of check_ownership: the texts that are not listed, and all of them while every row rides. They stand
# here alone, for they can still move. A row that is taken out needs no change here: TOGETHER holds for EVERY_ROW only.
MADE_UP = 179
TOGETHER = 232
EVERY_ROW = 4

# `older` names each older packet of the closed list with the number of its entries.
Guest = namedtuple("Guest", "id comparator other repository plan item folder older")
GUESTS = (
    Guest("KN-PATH-001", "KN-TRANSPORT-001A", "KN-TRANSPORT-001", "mas-harness-knowledge-plane",
          "07-mas-harness-knowledge-plane.md", 10, None, (("KN-002", 20), ("KN-RET-001", 29))),
    Guest("RUN-PATH-001", "RUN-UI-ADOPT-PINS-001A", "RUN-UI-ADOPT-PINS-001", "mas-harness-runtime-plane",
          "05-mas-harness-runtime-plane.md", 9, "go/", ()),
    Guest("TRUST-PERSON-TOKEN-001", "TRUST-ACCESS-START-001", "TRUST-SQL-FIX-001", "mas-harness-trust-plane",
          "09-mas-harness-trust-plane.md", 14, None, ()),
    Guest("CTRL-CONSOLE-TRUE-001", "CTRL-ASK-PAGE-001", "CTRL-SQL-FIX-001", "mas-harness-control-plane",
          "04-mas-harness-control-plane.md", 23, None, (("CTRL-INTEGRATE-001", 4),)),
)

FIRST = "CONF-LINUX-001"
OWN_PLAN = "docs/repositories/00-harness-engineering.md"
HEADING = "## Deployables and toolchain"
RULE = "architecture/chain-product-packets/rule.json"
RECORDS = tuple("architecture/chain-inheritance/" + name for name in ("base-tie.json", "decisions.md", "rule.json"))
EXCEPTION = "Named exception to two rules on main"

ROOT = Path(__file__).resolve().parents[1]
Pair = namedtuple("Pair", "older guest count")
PAIRS = tuple(Pair(older, guest.id, count) for guest in GUESTS for older, count in guest.older)


def packet_bytes(name):
    """The one place that opens a file of the repository. A packet file never changes after its slot."""
    return (ROOT / "task-packets" / (name + ".yaml")).read_bytes()


class Head:
    """The head, or the reason why it is not there. Every miss names the case that it belongs to."""

    def __init__(self, module, why, case):
        self.module, self.why, self.case = module, why, case

    def miss(self, text):
        pytest.fail(self.case + ": " + text, pytrace=False)

    def use(self, name):
        if self.module is None:
            self.miss("the head " + HEAD + " is not there: " + self.why)
        function = getattr(self.module, name, None)
        if not callable(function):
            self.miss("the head has no function " + name)
        return function

    def give(self, name, *args):
        function = self.use(name)
        try:
            return function(*args)
        except (Exception, SystemExit) as error:
            self.miss(name + " gives nothing back: " + told(error))

    def takes(self, name, *changes):
        function = self.use(name)
        for what, args in changes:
            try:
                result = function(*args)
            except (Exception, SystemExit) as error:
                self.miss(name + " refuses " + what + ": " + told(error))
            if result is not None:
                self.miss(name + " takes " + what + ", but gives something back: " + repr(result)[:200])

    def refuses(self, name, changes):
        function = self.use(name)
        changes = list(changes)
        wrong = []
        for what, args in changes:
            try:
                function(*args)
            except ValueError:
                continue
            except (Exception, SystemExit) as error:
                wrong.append(what + " (another error, " + told(error) + ")")
            else:
                wrong.append(what + " (taken)")
        if not changes:
            self.miss("nothing was there to change for " + name)
        if wrong:
            self.miss("{} does not refuse {} of {} changes: {}".format(
                name, len(wrong), len(changes), "; ".join(wrong[:4])))

    def raw(self, name):
        self.use("safe_load")
        try:
            return packet_bytes(name)
        except OSError as error:
            self.miss("the packet " + name + " cannot be read: " + type(error).__name__)

    def packet(self, name):
        return copy.deepcopy(self.give("safe_load", self.raw(name)))

    def packets(self):
        names = [OWN] + [guest.id for guest in GUESTS] + [guest.comparator for guest in GUESTS]
        return {name: self.packet(name) for name in names}

    def page(self, path):
        return bytes(self.give("_verified", path))

    def comparators(self):
        return copy.deepcopy(self.give("authority")["productComparators"])

    def record(self):
        return json.loads(self.page(CLOSED_LIST))

    def listed(self):
        """The listed texts. Without a guest that has some there is no list, and it is not asked for."""
        return [entry["message"] for entry in self.record()["pairs"]] if PAIRS else []

    def close(self, packets, errors):
        function = self.use(CLOSER)
        try:
            return list(function(packets, list(errors)))
        except (Exception, SystemExit) as error:
            self.miss(CLOSER + " raises, which it never may: " + told(error))


@pytest.fixture
def head(request):
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    module, why = None, ""
    try:
        module = importlib.import_module(HEAD)
    except (Exception, SystemExit) as error:
        why = told(error)
    return Head(module, why, request.node.name)


def told(error):
    return type(error).__name__ + ": " + str(error)[:200]


def whole(name):
    """A whole id: no letter, digit or hyphen directly before it, no letter and no digit directly behind it."""
    return re.compile(r"(?<![A-Za-z0-9-])" + re.escape(name) + r"(?![A-Za-z0-9])")


def put(value, key, new):
    """A copy of a mapping or a list with one member set to another value."""
    changed = copy.copy(value)
    changed[key] = new
    assert changed != value, "the case changed nothing at " + str(key)
    return changed


def without(value, key):
    changed = copy.copy(value)
    del changed[key]
    return changed


def turned(items, one, two):
    changed = list(items)
    changed[one], changed[two] = changed[two], changed[one]
    return changed


def other_id(name):
    return name[:-1] + ("8" if name[-1] == "9" else "9")


def other_ids(name):
    """Another id; then three longer ones that hold the whole text of the id, but are not the id."""
    return (other_id(name), name + "A", "X" + name, "X-" + name)


def bytes_changed(raw, start=0, end=None, count=24):
    """Copies of raw with one ASCII byte changed, at places spread from start to end, both ends included."""
    last = (len(raw) if end is None else end) - 1
    for at in sorted({start + (last - start) * step // (count - 1) for step in range(count)}):
        while raw[at] > 127:
            at -= 1
        new = b"y" if raw[at:at + 1] == b"x" else b"x"
        yield "byte " + str(at), raw[:at] + new + raw[at + 1:]


each_guest = pytest.mark.parametrize("guest", GUESTS, ids=[guest.id for guest in GUESTS])


def each_change(changes):
    return pytest.mark.parametrize("change", list(changes.values()), ids=list(changes))


# ---- the packets of the guests, as the page names them


def base_of(head, guest, packet):
    """The first name of exactly 40 digits in contracts. A longer run of digits is none."""
    for text in packet["contracts"]:
        found = re.search(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])", text)
        if found:
            return found.group()
    head.miss("the contracts of " + guest.id + " name no base of exactly 40 digits")


@each_guest
def test_g_packet_is_the_one_of_its_row(head, guest):
    packet = head.packet(guest.id)
    comparator = head.packet(guest.comparator)
    seen = (packet["id"], packet["repository"], packet["predecessors"][0], packet["predecessors"][-1])
    wanted = (guest.id, guest.repository, FIRST, guest.comparator)
    if seen != wanted:
        head.miss("the packet says " + repr(seen) + ", the row " + repr(wanted))
    if packet["prefetchCommands"] != []:
        head.miss("prefetchCommands is not the empty list")
    if set(base_of(head, guest, packet)) == {"0"}:
        head.miss("the base is made of zeros alone")
    if (comparator["repository"], head.packet(guest.other)["repository"]) != (guest.repository,) * 2:
        head.miss("the comparator or the other packet is one of another repository")
    if head.packet(FIRST)["repository"] == guest.repository:
        head.miss(FIRST + " is a packet of the guest's repository")


@each_guest
def test_g_product_bytes_takes(head, guest):
    head.takes("check_product_bytes", ("the true bytes", (guest.id, head.raw(guest.id))))


@each_guest
def test_g_product_bytes_refuses_one_byte_changed(head, guest):
    raw = head.raw(guest.id)
    head.refuses("check_product_bytes", [(what, (guest.id, new)) for what, new in bytes_changed(raw)])


def entries_changed(packet, key, changes):
    for at, entry in enumerate(packet[key]):
        for new in changes(entry):
            yield "{}[{}] as {}".format(key, at, new), put(packet, key, put(packet[key], at, new))


def words_changed(packet):
    commands = packet["offlineAcceptanceCommands"]
    for at, command in enumerate(commands):
        for place, word in enumerate(command):
            new = put(commands, at, put(command, place, word + "x"))
            yield "word {} of command {}".format(place, at), put(packet, "offlineAcceptanceCommands", new)


def members(key, *values):
    return lambda head, guest, packet: [(key + " as " + repr(new), put(packet, key, new)) for new in values]


def base_as_zeros(head, guest, packet):
    base = base_of(head, guest, packet)
    texts = [text.replace(base, "0" * 40) for text in packet["contracts"]]
    return [("the base as zeros", put(packet, "contracts", texts)),
            ("the base as zeros behind 64 digits", put(packet, "contracts", ["0123456789abcdef" * 4] + texts))]


FACTS = {
    "another-id": lambda head, guest, packet: [("id " + new, put(packet, "id", new)) for new in other_ids(guest.id)],
    "another-repository": members("repository", "mas-harness-made-up", "Harness-Engineering"),
    "another-branch": members("branch", "codex/made-up", "main"),
    "one-predecessor-changed": lambda head, guest, packet: entries_changed(packet, "predecessors", other_ids),
    "one-allowed-path-changed": lambda head, guest, packet: entries_changed(
        packet, "allowedPaths", lambda path: (path + "x", "x" + path)),
    "one-word-of-a-command-changed": lambda head, guest, packet: words_changed(packet),
    "an-entry-in-prefetch-commands": members("prefetchCommands", [["make", "made-up"]]),
    "another-warm-source-access": members("warmSourceAccess", "ALLOWED"),
    "an-entry-in-source-reuse": members("sourceReuse", ["made-up"], [{"source": "made-up"}]),
    "the-base-as-forty-zeros": base_as_zeros,
}


@each_guest
def test_g_product_facts_takes(head, guest):
    head.takes("check_product_facts", ("the true packet", (guest.id, head.packet(guest.id))))


@each_guest
def test_g_product_facts_takes_64_digits_in_front_of_the_contracts(head, guest):
    packet = head.packet(guest.id)
    digits = "0123456789abcdef" * 4
    for text in (digits, "A made-up sha256 " + digits + " stands here."):
        more = put(packet, "contracts", [text] + packet["contracts"])
        if base_of(head, guest, more) != base_of(head, guest, packet):
            head.miss("the case itself takes 64 digits for the base")
        head.takes("check_product_facts", ("64 digits in front of the contracts", (guest.id, more)))


@each_change(FACTS)
@each_guest
def test_g_product_facts_refuses(head, guest, change):
    changes = change(head, guest, head.packet(guest.id))
    head.refuses("check_product_facts", [(what, (guest.id, new)) for what, new in changes])


@each_guest
def test_g_key_order_takes(head, guest):
    head.takes("check_key_order", ("the true order", (head.packet(guest.id), head.packet(guest.comparator))))


@each_guest
def test_g_key_order_refuses_two_keys_that_changed_places(head, guest):
    packet, comparator = head.packet(guest.id), head.packet(guest.comparator)
    keys = list(packet)
    changes = []
    for one in range(len(keys)):
        for two in range(one + 1, len(keys)):
            new = {key: packet[key] for key in turned(keys, one, two)}
            changes.append((keys[one] + " and " + keys[two], (new, comparator)))
    head.refuses("check_key_order", changes)


@each_guest
def test_g_key_order_refuses_one_key_missing(head, guest):
    packet, comparator = head.packet(guest.id), head.packet(guest.comparator)
    head.refuses("check_key_order", [("no " + key, (without(packet, key), comparator)) for key in packet])


def test_g_own_paths_takes(head):
    head.takes("check_own_paths", ("the own packet", (head.packet(OWN),)))


@each_guest
def test_g_own_paths_refuses_without_the_file_of_the_guest(head, guest):
    own = head.packet(OWN)
    path = "task-packets/" + guest.id + ".yaml"
    if own["allowedPaths"].count(path) != 1:
        head.miss("the own packet does not name " + path + " once")
    at = own["allowedPaths"].index(path)
    changes = [("no " + path, (put(own, "allowedPaths", without(own["allowedPaths"], at)),))]
    for name in other_ids(guest.id):
        paths = put(own["allowedPaths"], at, "task-packets/" + name + ".yaml")
        changes.append((name + " in its place", (put(own, "allowedPaths", paths),)))
    head.refuses("check_own_paths", changes)


# ---- the plans


def split(raw):
    return raw.split(b"\n")


def joined(lines):
    return b"\n".join(lines)


def line_at(head, lines, pattern, what):
    found = [at for at, line in enumerate(lines) if re.search(pattern, line)]
    if len(found) != 1:
        head.miss("the page has " + str(len(found)) + " lines for " + what + ", and not one")
    return found[0]


def plan_of(head, guest):
    """The path of the guest's plan, its lines and the place of the guest's item."""
    path = "docs/repositories/" + guest.plan
    lines = split(head.page(path))
    pattern = r"^%d\. `%s(?![A-Za-z0-9])" % (guest.item, re.escape(guest.id))
    return path, lines, line_at(head, lines, pattern.encode("ascii"), "item " + str(guest.item) + " of " + guest.id)


def item_byte_changed(lines, at):
    start = len(joined(lines[:at])) + 1
    raw = joined(lines)
    return bytes_changed(raw, start, start + len(lines[at]), 40)


def item_with_another_number(lines, at):
    number, rest = lines[at].split(b".", 1)
    for new in (int(number) - 1, int(number) + 1, int(number) + 100):
        yield "number " + str(new), joined(put(lines, at, str(new).encode("ascii") + b"." + rest))


PLAN = {
    "one-byte-of-the-item-changed": item_byte_changed,
    "the-item-with-another-number": item_with_another_number,
    "the-item-one-line-further-up": lambda lines, at: [("one line up", joined(turned(lines, at - 1, at)))],
    "the-item-missing": lambda lines, at: [("no item", joined(without(lines, at)))],
}


@each_guest
def test_g_plan_takes(head, guest):
    path, lines, _ = plan_of(head, guest)
    head.takes("check_plan", ("the true page", (path, joined(lines))))


@each_change(PLAN)
@each_guest
def test_g_plan_refuses(head, guest, change):
    path, lines, at = plan_of(head, guest)
    head.refuses("check_plan", [(what, (path, new)) for what, new in change(lines, at)])


def blank_line_back(lines, folder, heading):
    return lines[:heading + 1] + [b""] + lines[heading + 1:]


FOLDER = {
    "the-folder-line-missing": lambda lines, folder, heading: without(lines, folder),
    "the-folder-line-one-line-further-down": lambda lines, folder, heading: turned(lines, folder, folder + 1),
    "the-blank-line-back-under-the-heading": blank_line_back,
}
FOLDER_CASES = [pytest.param(guest, change, id=guest.id + "-" + name)
                for guest in GUESTS if guest.folder for name, change in FOLDER.items()]

if FOLDER_CASES:
    @pytest.mark.parametrize("guest, change", FOLDER_CASES)
    def test_g_plan_folder_line_refuses(head, guest, change):
        path, lines, _ = plan_of(head, guest)
        ending = (" " + guest.folder).encode("ascii")
        folder = line_at(head, lines, re.escape(ending) + rb"$", "the folder " + guest.folder)
        heading = line_at(head, lines, b"^" + re.escape(HEADING.encode("ascii")) + b"$", "the heading")
        if not lines[heading + 1].strip():
            head.miss("a blank line stands under the heading of the true page")
        new = change(lines, folder, heading)
        head.refuses("check_plan", [("the changed page", (path, joined(new)))])


def own_item(head):
    lines = split(head.page(OWN_PLAN))
    pattern = r"^[0-9]+\. `%s`" % re.escape(OWN)
    return lines, line_at(head, lines, pattern.encode("ascii"), "the item of " + OWN)


def test_g_own_plan_item_takes(head):
    lines, _ = own_item(head)
    head.takes("check_own_plan_item", ("the true page", (joined(lines),)))


@each_guest
def test_g_own_plan_item_refuses_another_id_for_the_guest(head, guest):
    lines, at = own_item(head)
    item = lines[at].decode("utf-8")
    if not whole(guest.id).search(item):
        head.miss("the item of " + OWN + " does not name " + guest.id)
    changes = []
    for name in other_ids(guest.id):
        new = whole(guest.id).sub(name, item).encode("utf-8")
        changes.append((name + " for " + guest.id, (joined(put(lines, at, new)),)))
    head.refuses("check_own_plan_item", changes)


def test_g_own_plan_item_refuses_the_item_missing(head):
    lines, at = own_item(head)
    head.refuses("check_own_plan_item", [("no item", (joined(without(lines, at)),))])


def test_g_own_plan_item_refuses_the_item_twice(head):
    lines, at = own_item(head)
    beside = joined(lines[:at] + [lines[at]] + lines[at:])
    at_the_end = joined(lines[:-1] + [lines[at]] + lines[-1:])
    head.refuses("check_own_plan_item", [("twice, beside", (beside,)), ("twice, at the end", (at_the_end,))])


# ---- the packets together


def test_g_one_per_repository_takes(head):
    head.takes("check_one_per_repository", ("the true packets", (head.packets(),)))


@each_guest
def test_g_one_per_repository_refuses_the_repository_of_another(head, guest):
    packets = head.packets()
    others = [other.id for other in GUESTS if other.id != guest.id] or [OWN]
    changes = []
    for other in others:
        new = put(packets[guest.id], "repository", packets[other]["repository"])
        changes.append(("the repository of " + other, (put(packets, guest.id, new),)))
    head.refuses("check_one_per_repository", changes)


def test_g_branch_unique_takes(head):
    head.takes("check_branch_unique", ("the true packets", (head.packets(),)))


@each_guest
def test_g_branch_unique_refuses_the_branch_on_a_second_packet(head, guest):
    packets = head.packets()
    branch = packets[guest.id]["branch"]
    changes = [("on " + name, (put(packets, name, put(packet, "branch", branch)),))
               for name, packet in packets.items() if name != guest.id]
    head.refuses("check_branch_unique", changes)


@each_guest
def test_g_branch_unique_refuses_another_branch(head, guest):
    packets = head.packets()
    branch = packets[guest.id]["branch"]
    changes = [(new, (put(packets, guest.id, put(packets[guest.id], "branch", new)),))
               for new in ("codex/made-up", branch + "-2")]
    head.refuses("check_branch_unique", changes)


def last_digit_changed(digest):
    return digest[:-1] + ("1" if digest[-1] == "0" else "0")


COMPARATORS = {
    "another-sha256": lambda value, guest: put(
        value, guest.id, put(value[guest.id], "sha256", last_digit_changed(value[guest.id]["sha256"]))),
    "another-packet": lambda value, guest: put(value, guest.id, put(value[guest.id], "packet", guest.other)),
    "missing": lambda value, guest: without(value, guest.id),
}


def test_g_comparators_takes(head):
    head.takes("check_comparators", ("the true value", (head.comparators(),)))


@each_change(COMPARATORS)
@each_guest
def test_g_comparators_refuses_for_a_guest(head, guest, change):
    value = head.comparators()
    if value.get(guest.id, {}).get("packet") != guest.comparator:
        head.miss("the head's record has another comparator for " + guest.id)
    head.refuses("check_comparators", [("the changed entry", (change(value, guest),))])


def test_g_comparators_refuses_one_entry_more(head):
    value = head.comparators()
    entry = dict(value[GUESTS[0].id])
    changes = [(name + " more", (put(value, name, dict(entry)),)) for name in ("MADE-UP-001", GUESTS[0].id + "A")]
    head.refuses("check_comparators", changes)


if len(GUESTS) > 1:
    def test_g_comparators_refuses_two_guests_in_the_other_order(head):
        value = head.comparators()
        names = list(value)
        changes = []
        for one in range(len(names)):
            for two in range(one + 1, len(names)):
                new = {name: value[name] for name in turned(names, one, two)}
                changes.append((names[one] + " and " + names[two], (new,)))
        head.refuses("check_comparators", changes)


def commands_changed(head, guest, packet, comparator, change):
    """The guest holds all commands of its comparator, in their order. The change takes that away in the guest."""
    commands = packet["offlineAcceptanceCommands"]
    older = comparator["offlineAcceptanceCommands"]
    places = [commands.index(command) for command in older if command in commands]
    if len(places) != len(older) or len(set(places)) != len(older):
        head.miss("the packet does not hold each command of its comparator once")
    return [(what, (guest.id, put(packet, "offlineAcceptanceCommands", new), comparator))
            for what, new in change(commands, places)]


def command_missing(commands, places):
    return [("no command " + str(at), without(commands, at)) for at in places]


def commands_turned(commands, places):
    return [("commands {} and {} turned".format(one, two), turned(commands, one, two))
            for one, two in zip(places, places[1:])]


INHERITANCE = {
    "the-other-packet-as-comparator": lambda head, guest, packet, comparator: [
        (guest.other, (guest.id, packet, head.packet(guest.other)))],
    "the-first-predecessor-as-comparator": lambda head, guest, packet, comparator: [
        (FIRST, (guest.id, packet, head.packet(packet["predecessors"][0])))],
    "a-comparator-of-another-repository": lambda head, guest, packet, comparator: [
        (new, (guest.id, packet, put(comparator, "repository", new)))
        for new in ("mas-harness-made-up", head.packet(OWN)["repository"])],
    "a-command-of-the-comparator-missing": lambda head, guest, packet, comparator: commands_changed(
        head, guest, packet, comparator, command_missing),
    "two-of-its-commands-in-the-other-order": lambda head, guest, packet, comparator: commands_changed(
        head, guest, packet, comparator, commands_turned),
    "one-predecessor-changed": lambda head, guest, packet, comparator: [
        (what, (guest.id, new, comparator)) for what, new in entries_changed(packet, "predecessors", other_ids)],
}


@each_guest
def test_g_inheritance_takes(head, guest):
    args = (guest.id, head.packet(guest.id), head.packet(guest.comparator))
    head.takes("check_inheritance", ("the true comparator", args))


@each_change(INHERITANCE)
@each_guest
def test_g_inheritance_refuses(head, guest, change):
    packet, comparator = head.packet(guest.id), head.packet(guest.comparator)
    head.refuses("check_inheritance", change(head, guest, packet, comparator))


# ---- the sentences for all together


def test_g_dispatch_takes_the_empty_list(head):
    head.takes("check_dispatch", ("the empty list", ([],)))


def test_g_dispatch_refuses_a_list_with_one_text(head):
    texts = ["a made-up text"] + [guest.id for guest in GUESTS]
    head.refuses("check_dispatch", [(text, ([text],)) for text in texts])


def rule_and_records(head):
    return head.page(RULE), {path: head.page(path) for path in RECORDS}


def test_g_rule_records_takes(head):
    head.takes("check_rule_records", ("the true records", rule_and_records(head)))


def test_g_rule_records_refuses_the_rule_without_r6(head):
    rule, records = rule_and_records(head)
    found = re.search(rb'"refusals"\s*:\s*\[[^\]]*\]', rule)
    if not found:
        head.miss("the rule has no list refusals")
    fewer = re.sub(rb'"R6"\s*,\s*', b"", found.group())
    new = rule[:found.start()] + fewer + rule[found.end():]
    before, after = json.loads(rule), json.loads(new)
    wanted = dict(before, refusals=[name for name in before["refusals"] if name != "R6"])
    if after != wanted or after == before:
        head.miss("the case could not take R6 alone out of refusals")
    head.refuses("check_rule_records", [("no R6", (new, records))])


@pytest.mark.parametrize("path", RECORDS, ids=[path.rsplit("/", 1)[1] for path in RECORDS])
def test_g_rule_records_refuses_one_byte_changed(head, path):
    rule, records = rule_and_records(head)
    changes = [(what, (rule, put(records, path, new))) for what, new in bytes_changed(records[path])]
    head.refuses("check_rule_records", changes)


def made_up(count):
    return ["made-up finding {:04d} without a packet".format(at) for at in range(count)]


def in_the_place_of_a_made_up_one(head, texts):
    """The true list, once for each text, with that text for a made-up one: in front, in the middle, at the end."""
    listed = head.listed()
    for text in texts:
        for at in (0, MADE_UP // 2, MADE_UP - 1):
            yield "{!r} at {}".format(text, at), (put(made_up(MADE_UP), at, text) + listed,)


def test_g_ownership_numbers_are_those_of_the_rows(head):
    """The closed list holds what the rows say, and with every row the two numbers at the top differ by it."""
    listed = head.listed()
    of_rows = sum(pair.count for pair in PAIRS)
    if (len(listed), len(set(listed))) != (of_rows, of_rows):
        head.miss("the closed list has {} texts, the rows name {}".format(len(listed), of_rows))
    if MADE_UP + of_rows > TOGETHER or (len(GUESTS) == EVERY_ROW and MADE_UP + of_rows != TOGETHER):
        head.miss("{} and {} listed texts are not {}".format(MADE_UP, of_rows, TOGETHER))


def test_g_ownership_takes(head):
    texts = made_up(MADE_UP) + head.listed()
    head.takes("check_ownership", (str(len(texts)) + " texts", (texts,)))


def test_g_ownership_refuses_one_more(head):
    head.refuses("check_ownership", [("one more", (made_up(MADE_UP + 1) + head.listed(),))])


def test_g_ownership_refuses_one_less(head):
    head.refuses("check_ownership", [("one less", (made_up(MADE_UP - 1) + head.listed(),))])


@each_guest
def test_g_ownership_refuses_a_text_that_names_the_guest(head, guest):
    texts = ("made-up finding about " + guest.id + " at a path", guest.id, guest.id + " in front",
             "at the end " + guest.id, "in quotes '" + guest.id + "'", "task-packets/" + guest.id + ".yaml")
    head.refuses("check_ownership", in_the_place_of_a_made_up_one(head, texts))


@each_guest
def test_g_ownership_refuses_the_guest_with_a_hyphen_behind(head, guest):
    texts = ("made-up finding about " + guest.id + "-made-up at a path", guest.id + "-", guest.id + "-2")
    head.refuses("check_ownership", in_the_place_of_a_made_up_one(head, texts))


@each_guest
def test_g_ownership_takes_a_longer_id_behind(head, guest):
    texts = ["made-up finding about " + guest.id + sign + " at a path" for sign in "AZaz09"]
    head.takes("check_ownership", *in_the_place_of_a_made_up_one(head, texts))


@each_guest
def test_g_ownership_takes_a_longer_id_before(head, guest):
    texts = ["made-up finding about " + sign + guest.id + " at a path" for sign in ("X", "x", "7", "-", "X-", "7-")]
    head.takes("check_ownership", *in_the_place_of_a_made_up_one(head, texts))


def one_contract_more(head, text):
    own = head.packet(OWN)
    return [(where + ": " + text, (put(own, "contracts", new),)) for where, new in (
        ("at the end", own["contracts"] + [text]), ("in front", [text] + own["contracts"]))]


def test_g_named_exception_takes_the_own_packet(head):
    head.takes("check_named_exception", ("the own packet", (head.packet(OWN),)))


def test_g_named_exception_takes_an_exception_of_another_kind(head):
    head.takes("check_named_exception", *one_contract_more(head, "A named exception of another kind."))


@pytest.mark.parametrize("text", [
    pytest.param(EXCEPTION, id="the-words-alone"),
    pytest.param("A made-up entry. " + EXCEPTION + ", and more words.", id="in-the-middle-of-an-entry"),
    pytest.param(EXCEPTION.lower(), id="in-small-letters"),
])
def test_g_named_exception_refuses_one_entry_more(head, text):
    head.refuses("check_named_exception", one_contract_more(head, text))


# ---- the closed list; it is there only if a guest with listed texts rides


def entries_of(head, record, pair):
    """The places of a pair's entries."""
    found = [at for at, entry in enumerate(record["pairs"])
             if {member["id"] for member in entry["packets"]} == {pair.older, pair.guest}]
    if len(found) != pair.count:
        head.miss("the list has {} entries of {} and {}, and not {}".format(
            len(found), pair.older, pair.guest, pair.count))
    return found


def with_entry(record, at, **new):
    """A copy of the list with other members in one entry."""
    entry = record["pairs"][at]
    for key, value in new.items():
        entry = put(entry, key, value)
    return put(record, "pairs", put(record["pairs"], at, entry))


def each_entry(change):
    """One change, made by itself in each entry of the list."""
    def changes(record):
        for at, entry in enumerate(record["pairs"]):
            for new in change(entry):
                yield "entry {}: {}".format(at, sorted(new)), with_entry(record, at, **new)
    return changes


def member_changed(place, key, new):
    return each_entry(lambda entry: [{"packets": put(
        entry["packets"], place, put(entry["packets"][place], key, new(entry["packets"][place][key])))}])


def reason_changed(key):
    return each_entry(lambda entry: [{"reason": put(entry["reason"], key, new)}
                                     for new in (entry["reason"][key] + "x", "made-up")])


def guest_in_a_reason(record):
    for guest in GUESTS:
        for key in ("why", "ruling"):
            yield from each_entry(lambda entry: [{"reason": put(
                entry["reason"], key, entry["reason"][key] + " " + guest.id)}])(record)


def entry_twice(record):
    pairs = record["pairs"]
    for at, entry in enumerate(pairs):
        yield "entry {} at the end again".format(at), put(record, "pairs", pairs + [entry])
        yield "entry {} beside itself".format(at), put(record, "pairs", pairs[:at] + [entry] + pairs[at:])
        yield "entry {} for the next one".format(at), put(record, "pairs", put(pairs, (at + 1) % len(pairs), entry))


def count_changed(record):
    for name, number in record["counts"].items():
        yield "counts of " + name, put(record, "counts", put(record["counts"], name, number + 1))


def count_as_text(record):
    for name, number in record["counts"].items():
        yield "counts of " + name + " as a text", put(record, "counts", put(record["counts"], name, str(number)))


def count_missing(record):
    for new in member_less(record["counts"]) + member_more(record["counts"]):
        yield "counts of " + ", ".join(new), put(record, "counts", new)


def member_less(value):
    return [without(value, key) for key in value]


def member_more(value):
    return [put(value, "madeUp", "made-up")]


def number_changed(key):
    return lambda record: [(key + " one higher", put(record, key, record[key] + 1))]


def number_as_text(key):
    return lambda record: [(key + " as a text", put(record, key, str(record[key])))]


def text_changed(key):
    return lambda record: [(key + " as " + repr(new), put(record, key, new)) for new in (record[key] + "x", "made-up")]


PAIRS_CHANGES = {
    "one-entry-twice": entry_twice,
    "closes-one-higher": number_changed("closes"),
    "base-diagnostics-one-higher": number_changed("baseDiagnostics"),
    "live-diagnostics-one-higher": number_changed("liveDiagnosticsWithProducts"),
    "closes-as-a-text": number_as_text("closes"),
    "base-diagnostics-as-a-text": number_as_text("baseDiagnostics"),
    "live-diagnostics-as-a-text": number_as_text("liveDiagnosticsWithProducts"),
    "one-number-of-counts-changed": count_changed,
    "one-number-of-counts-as-a-text": count_as_text,
    "one-pair-more-or-less-in-counts": count_missing,
    "another-id-of-the-older-packet": member_changed(0, "id", other_id),
    "another-id-of-the-guest": member_changed(1, "id", other_id),
    "another-sha256-of-the-older-packet": member_changed(0, "sha256", last_digit_changed),
    "another-sha256-of-the-guest": member_changed(1, "sha256", last_digit_changed),
    "another-message": each_entry(lambda entry: [{"message": new} for new in (entry["message"] + "x", "made-up")]),
    "a-plain-text-in-singles": lambda record: [("a text in singles", put(record, "singles", ["made-up"]))],
    "an-entry-in-singles": lambda record: [("an entry in singles", put(record, "singles", [record["pairs"][0]]))],
    "a-reason-that-names-a-guest": guest_in_a_reason,
    "another-first-path-in-overlap": each_entry(
        lambda entry: [{"overlap": put(entry["overlap"], 0, entry["overlap"][0] + "x")}]),
    "another-second-path-in-overlap": each_entry(
        lambda entry: [{"overlap": put(entry["overlap"], 1, entry["overlap"][1] + "x")}]),
    "another-text-in-rule": text_changed("rule"),
    "another-text-in-no-predecessor-semantics": text_changed("noPredecessorSemantics"),
    "another-text-in-the-reason-older-packet": reason_changed("olderPacket"),
    "another-text-in-the-reason-why": reason_changed("why"),
    "another-text-in-the-reason-ruling": reason_changed("ruling"),
    "one-member-more-in-the-list": lambda record: [("one more", new) for new in member_more(record)],
    "one-member-less-in-the-list": lambda record: [("no " + key, without(record, key)) for key in record],
    "one-member-more-in-a-reason": each_entry(lambda entry: [{"reason": new} for new in member_more(entry["reason"])]),
    "one-member-less-in-a-reason": each_entry(lambda entry: [{"reason": new} for new in member_less(entry["reason"])]),
    "one-member-more-in-an-entry": lambda record: [
        ("entry " + str(at), put(record, "pairs", put(record["pairs"], at, new)))
        for at, entry in enumerate(record["pairs"]) for new in member_more(entry)],
    "one-member-less-in-an-entry": lambda record: [
        ("entry " + str(at), put(record, "pairs", put(record["pairs"], at, new)))
        for at, entry in enumerate(record["pairs"]) for new in member_less(entry)],
}


def ids_of_the_message_turned(head, record, pair, at):
    """Both ids of the message change places, and nothing else."""
    message = record["pairs"][at]["message"]
    places = sorted((found.start(), found.end(), name) for name in (pair.older, pair.guest)
                    for found in whole(name).finditer(message))
    if len(places) != 2 or places[0][2] == places[1][2]:
        head.miss("a message of the list does not name its two packets once each")
    (start, end, one), (begin, stop, two) = places
    new = message[:start] + two + message[end:begin] + one + message[stop:]
    return [("the ids of message {} turned".format(at), with_entry(record, at, message=new))]


def packets_turned(head, record, pair, at):
    return [("the packets of entry {} turned".format(at),
             with_entry(record, at, packets=turned(record["pairs"][at]["packets"], 0, 1)))]


def entry_missing(head, record, pair, at):
    return [("no entry " + str(at), put(record, "pairs", without(record["pairs"], at)))]


def older_packet_of_another_pair(head, record, pair, at):
    """Alone, and then with the message and the reason that would go with it."""
    entry = record["pairs"][at]
    for other in PAIRS:
        if other.older == pair.older:
            continue
        member = record["pairs"][entries_of(head, record, other)[0]]["packets"][0]
        packets = put(entry["packets"], 0, member)
        yield other.older + " in entry " + str(at), with_entry(record, at, packets=packets)
        yield other.older + " in all of entry " + str(at), with_entry(
            record, at, packets=packets, message=whole(pair.older).sub(other.older, entry["message"]),
            reason=put(entry["reason"], "olderPacket", other.older))


PAIR_CHANGES = {
    "one-entry-missing": entry_missing,
    "the-ids-of-the-message-in-the-other-order": ids_of_the_message_turned,
    "packets-in-the-other-order": packets_turned,
}
if len(PAIRS) > 1:
    PAIR_CHANGES["the-older-packet-of-another-pair"] = older_packet_of_another_pair


def closer_packets(head):
    names = sorted({name for pair in PAIRS for name in (pair.older, pair.guest)})
    return {name: head.packet(name) for name in names}


def mixed(listed, rest):
    """The listed texts, last one first, with the rest between them, in front and at the end."""
    texts = list(reversed(listed))
    for at, text in enumerate(rest):
        texts.insert(min(at * 3, len(texts)), text)
    return texts + ["made-up finding at the end"]


def refused(head, packets, errors, what):
    """A refusal gives all of the errors back, in their order, and one text more at the end."""
    got = head.close(packets, errors)
    if got[:-1] != errors or len(got) != len(errors) + 1 or not isinstance(got[-1], str):
        head.miss("{}: {} errors went in, {} came back, and not all of them with one text more".format(
            what, len(errors), len(got)))
    if got[-1] in errors or not got[-1].strip():
        head.miss(what + ": the last text is no new one")


def value_changed(value):
    if isinstance(value, str):
        return value + "x"
    if isinstance(value, list):
        return value + ["made-up"]
    if isinstance(value, dict):
        return dict(value, madeUp="made-up")
    return "made-up"


if PAIRS:
    each_pair = pytest.mark.parametrize("pair", PAIRS, ids=[pair.older + "-and-" + pair.guest for pair in PAIRS])
    FIVE = sorted({name for pair in PAIRS for name in (pair.older, pair.guest)})

    def test_g_pairs_takes(head):
        head.takes("check_pairs", ("the true list", (head.record(),)))

    @each_pair
    def test_g_pairs_list_has_the_two_orders_of_the_page(head, pair):
        """The older packet stands first in packets; the message goes by the alphabet, and overlap with it."""
        record = head.record()
        if record["singles"] != [] or record["closes"] != len(record["pairs"]):
            head.miss("singles is not empty, or closes is not the number of the entries")
        one, two = sorted((pair.older, pair.guest))
        for at in entries_of(head, record, pair):
            entry = record["pairs"][at]
            if [member["id"] for member in entry["packets"]] != [pair.older, pair.guest]:
                head.miss("packets of entry {} does not name the older packet first".format(at))
            places = [entry["message"].find(text) for text in (one, two, *map(repr, entry["overlap"]))]
            if -1 in places or places[:3] != sorted(places[:3]) or places[3] < places[2]:
                head.miss("the message of entry {} has another order".format(at))

    @each_change(PAIR_CHANGES)
    @each_pair
    def test_g_pairs_refuses_for_a_pair(head, pair, change):
        record = head.record()
        changes = [(what, (new,)) for at in entries_of(head, record, pair)
                   for what, new in change(head, record, pair, at)]
        head.refuses("check_pairs", changes)

    @each_change(PAIRS_CHANGES)
    def test_g_pairs_refuses(head, change):
        head.refuses("check_pairs", [(what, (new,)) for what, new in change(head.record())])

    def test_g_closer_takes_the_listed_texts_out(head):
        packets, rest = closer_packets(head), made_up(12)
        wanted = rest + ["made-up finding at the end"]
        for errors in (mixed(head.listed(), rest), rest + head.listed() + wanted[-1:]):
            for given in (packets, dict(head.packets(), **packets)):
                if head.close(given, errors) != wanted:
                    head.miss("the errors without the listed texts do not come back in their order")

    @each_pair
    def test_g_ownership_refuses_a_listed_text_missing(head, pair):
        record, listed = head.record(), head.listed()
        head.refuses("check_ownership", [
            ("a made-up text for listed text " + str(at), (made_up(MADE_UP + 1) + without(listed, at),))
            for at in entries_of(head, record, pair)])

    @each_pair
    def test_g_closer_lets_the_same_packets_at_another_path_stay(head, pair):
        record, listed = head.record(), head.listed()
        others = []
        for at in entries_of(head, record, pair):
            path = record["pairs"][at]["overlap"][1]
            front, found, behind = record["pairs"][at]["message"].rpartition(path)
            others.append(front + path + "made-up" + behind)
            if not found or others[-1] in listed:
                head.miss("the case could not make a text with another path")
        errors = mixed(listed, others)
        if head.close(closer_packets(head), errors) != [text for text in errors if text not in listed]:
            head.miss("a text that is not listed does not stay")

    @each_pair
    def test_g_closer_refuses_one_missing(head, pair):
        packets, record, errors = closer_packets(head), head.record(), mixed(head.listed(), made_up(4))
        for at in entries_of(head, record, pair):
            place = errors.index(record["pairs"][at]["message"])
            refused(head, packets, without(errors, place), "text " + str(at) + " missing")

    @each_pair
    def test_g_closer_refuses_one_twice(head, pair):
        packets, record, errors = closer_packets(head), head.record(), mixed(head.listed(), made_up(4))
        for at in entries_of(head, record, pair):
            text = record["pairs"][at]["message"]
            place = errors.index(text)
            refused(head, packets, errors + [text], "text " + str(at) + " again at the end")
            refused(head, packets, errors[:place] + [text] + errors[place:], "text " + str(at) + " beside itself")

    def test_g_closer_refuses_a_second_call_on_its_result(head):
        packets = closer_packets(head)
        refused(head, packets, head.close(packets, mixed(head.listed(), made_up(4))), "the second call")

    @pytest.mark.parametrize("name", FIVE)
    def test_g_closer_refuses_a_changed_packet(head, name):
        packets, errors = closer_packets(head), mixed(head.listed(), made_up(4))
        for key, value in packets[name].items():
            changed = put(packets, name, put(packets[name], key, value_changed(value)))
            refused(head, changed, errors, name + " with another " + key)
