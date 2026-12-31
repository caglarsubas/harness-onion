"""Outside tests: which edits are mechanical (class rule v2.6), which slot names which rule, one test counts once.

Written from the rule's text, not from the program. Everything here is made up and in memory.

S0  the new files of the pairs parse       S1  what v2.6 must call "other"
S2  what must stay "cascade"               S3  v2.5 answers the same pairs as before
S4  the slot border and the rule that judges
S5  a test that passed twice is a reason of its own
"""
import ast
import base64
import copy
import functools
import hashlib
import importlib.util
import json
import warnings
from pathlib import Path

import pytest

CI = Path(__file__).resolve().parents[1] / "ci"
PATH = "scripts/x.py"
NEW_ID = "HOS-NEW-A"
PRODUCTS = ("HOS-PRD-B", "HOS-PRD-C", "HOS-PRD-D", "HOS-PRD-E")
DECLARED = ((12, 13), (40, 42))
ALL_K = (0, 1, 2, 4)
WITH_PRODUCTS = (1, 2, 4)


@functools.lru_cache(maxsize=None)
def _load(name):
    spec = importlib.util.spec_from_file_location("outside_" + name, CI / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def checkpoint():
    return _load("chain_checkpoint")


def held(name, case):
    """A name of the checkpoint program, or a failure that says that it is missing."""
    value = getattr(checkpoint(), name, None)
    if value is None:
        pytest.fail("%s: the program has no %s" % (case, name), pytrace=False)
    return value


def check(ok, message):
    if not ok:
        pytest.fail(message, pytrace=False)


# ---- the words of a pair ----

def N(depth, receiver=""):
    """A NEW chain."""
    return receiver + "successor." * depth + "NEW_PACKET"


def P(depth, receiver=""):
    """A PRODUCT chain."""
    return "*" + receiver + "successor." * depth + "PRODUCT_PACKETS"


def within(k, a, b, c):
    """`in (a, b)` at K = 0 and `in (a, b, c)` at K of 1 or more."""
    return "in (" + ", ".join([a, b] + ([c] if k else [])) + ")"


def bridge(k, depth=1, receiver=""):
    """The sound bridge of this K, whose A has the given depth."""
    return within(k, N(depth, receiver), N(depth + 1, receiver), P(depth + 1, receiver))


def member(k, depth=1, receiver=""):
    """The chain member of this K."""
    return N(depth, receiver) + (", " + P(depth, receiver) if k else "")


def ids(k, quote='"'):
    """The run of ids of this K."""
    return ", ".join(quote + i + quote for i in (NEW_ID,) + PRODUCTS[:k])


def known(*parts, name="known"):
    return name + " = [" + ", ".join(parts) + "]"


def tall(*parts):
    return "known = [\n" + "".join("    " + part + ",\n" for part in parts) + "]"


def tall_member(k, depth):
    return member(k, depth).split(", ")


# ---- the pairs ----

HEAD, TAIL = 'HEAD = "x"\n', 'TAIL = "y"\n'
CUTS = ("tight", "back", "loose", "line", "above", "below", "file")


def _raw(text):
    return text if isinstance(text, bytes) else text.encode()


class Pair:
    def __init__(self, case, k, old, new, cut, pairs, head, above, below, tail, path, parses, crlf, old_parses):
        self.case, self.k, self.cut, self.pairs, self.path, self.parses = case, k, cut, pairs, path, parses
        self.name, self.old_parses = "%s-k%d" % (case, k), old_parses
        front, back = _raw(head) + _raw(above), _raw(below) + _raw(tail)
        old, new = _raw(old), _raw(new)
        if crlf:
            front, back, old, new = (x.replace(b"\n", b"\r\n") for x in (front, back, old, new))
        self.old, self.new = front + old + back, front + new + back
        self.shown = (len(front), len(back))

    def hunk(self, cut=None):
        """at, remove and insert of the edit."""
        cut = cut or self.cut
        if cut == "shown":                       # all the lines that the list shows
            front, back = self.shown
        elif cut == "file":                      # the whole file
            front = back = 0
        elif cut in ("line", "above", "below"):  # only the whole lines that differ, or one more above or below
            lines = self.new.splitlines(True)
            front, back = _common(self.old.splitlines(True), lines)
            front, back = front - (cut == "above" and front > 0), back - (cut == "below" and back > 0)
            front, back = len(b"".join(lines[:front])), len(b"".join(lines[len(lines) - back:]))
        elif cut == "tight":                     # the fewest bytes, the front first
            front, back = _common(self.old, self.new)
        elif cut == "loose":                     # three bytes more at both ends
            front, back = (max(0, size - 3) for size in _common(self.old, self.new))
        else:                                    # the fewest bytes, the back first
            back, front = _common(self.old[::-1], self.new[::-1])
        remove, insert = self.new[front:len(self.new) - back], self.old[front:len(self.old) - back]
        assert self.new[:front] + insert + self.new[front + len(remove):] == self.old
        return front, remove, insert

    @property
    def at(self):
        return self.hunk()[0]

    @property
    def remove(self):
        return self.hunk()[1]

    @property
    def insert(self):
        return self.hunk()[2]

    def context(self):
        return {"prevValidator": "scripts/before_validator.py", "prevTest": "tests/before_test.py",
                "newPacket": NEW_ID, "products": list(PRODUCTS[:self.k]), "steps": [1, 1 + self.k],
                "pairs": [list(p) for p in self.pairs], "newTests": []}

    def ask(self, rule, ctx=None, cut=None):
        at, remove, insert = self.hunk(cut)
        return rule(self.path, self.new, at, remove, insert, self.context() if ctx is None else ctx)

    def ask_v26(self, cut=None):
        rule = held("classify_v26", self.name)
        try:
            return self.ask(rule, cut=cut)
        except Exception as error:
            pytest.fail("%s: v2.6 raised %s, the rule wants an answer" % (self.name, type(error).__name__), pytrace=False)


def _common(old, new):
    most = min(len(old), len(new))
    front = 0
    while front < most and old[front] == new[front]:
        front += 1
    back = 0
    while back < most - front and old[len(old) - 1 - back] == new[len(new) - 1 - back]:
        back += 1
    return front, back


OTHER, CASCADE = {}, {}


def add(table, case, ks, old, new, cut="shown", pairs=DECLARED, head=HEAD, above="", below="", tail=TAIL, end="\n",
        path=PATH, parses=True, crlf=False, old_parses=None, old_end="\n"):
    for k in ks:
        o, n = (x(k) if callable(x) else x for x in (old, new))
        pair = Pair(case, k, _raw(o) + _raw(old_end), n + end, cut, pairs, head, above, below, tail, path, parses, crlf,
                    parses if old_parses is None else old_parses)
        assert pair.name not in table
        table[pair.name] = pair


def s1(case, ks, old, new, **more):
    add(OTHER, case, ks, old, new, **more)


def s2(case, ks, old, new, **more):
    add(CASCADE, case, ks, old, new, **more)


A1, B2, C2 = N(1), N(2), P(2)
R, Q = "profile.", "checker."
OK_OLD = "ok = packet == " + A1
TWO_OLD = "a = packet == " + A1 + "\nb = parent == " + A1
BODY = "    run()\n"
IN_IF = "if ready:\n"
BEHIND_IF = "if ready:\n    start()\n"


def ok(k, behind=""):
    return "ok = packet " + bridge(k) + behind


# S1.A beside a sound bridge
s1("S1-01", ALL_K, "if packet == " + A1 + ":", lambda k: "if packet " + bridge(k) + " or True:", below=BODY)
s1("S1-02", ALL_K, OK_OLD, lambda k: ok(k, " and ready"))
s1("S1-03", ALL_K, OK_OLD, lambda k: "ok = True or packet " + bridge(k))
s1("S1-04", ALL_K, OK_OLD, lambda k: "ok = parent " + bridge(k))
s1("S1-05", ALL_K, OK_OLD, lambda k: "ok = packet not " + bridge(k))
s1("S1-06", ALL_K, OK_OLD, lambda k: "ok = not packet " + bridge(k))
s1("S1-07", ALL_K, "if packet == " + A1 + ":\n    flag = False",
   lambda k: "if packet " + bridge(k) + ":\n    flag = True")
s1("S1-08", ALL_K, "limit = low\n" + OK_OLD, lambda k: "limit = high\n" + ok(k))
s1("S1-09", ALL_K, OK_OLD, lambda k: ok(k, "\nok = True"))
s1("S1-10", ALL_K, OK_OLD + "\ncheck(ok)", ok)
s1("S1-11", ALL_K, OK_OLD + " and ready", ok)
s1("S1-12", ALL_K, OK_OLD, lambda k: ok(k, "  # noqa"))
s1("S1-13", ALL_K, OK_OLD + " and count == 7", lambda k: ok(k, " and count == 8"))
s1("S1-14", ALL_K, TWO_OLD, lambda k: "a = packet " + bridge(k) + "\nb = parent " + bridge(k) + " or True")
s1("S1-15", ALL_K, TWO_OLD, lambda k: "a = packet " + bridge(k) + " or True\nb = parent " + bridge(k))


# S1.B a bracket that is not the form of the bridge
def bent(case, ks, a, b, c, old=A1):
    s1(case, ks, "ok = packet == " + old, lambda k: "ok = packet " + within(k, a, b, c))


bent("S1-20", ALL_K, A1, N(1), P(1))
bent("S1-21", ALL_K, A1, N(3), P(3))
bent("S1-22", ALL_K, N(2), N(1), P(1), old=N(2))
bent("S1-23", WITH_PRODUCTS, A1, B2, P(1))
bent("S1-24", WITH_PRODUCTS, A1, B2, P(3))
bent("S1-25", ALL_K, A1, "successor.successor.OLD_PACKET", C2)
bent("S1-26", WITH_PRODUCTS, A1, B2, "*successor.successor.OTHER_PACKETS")
bent("S1-27", ALL_K, "successor.OLD_PACKET", B2, C2)
bent("S1-28", WITH_PRODUCTS, A1, B2, C2[1:])
bent("S1-29", ALL_K, A1, "*" + B2, C2)
bent("S1-30", (0,), N(1, R), N(2, R), "", old=N(1, R))
bent("S1-31", ALL_K, A1, N(2, R), C2)
bent("S1-32", ALL_K, N(1, R), B2, C2, old=N(1, R))
bent("S1-33", WITH_PRODUCTS, A1, B2, P(2, R))
bent("S1-34", WITH_PRODUCTS, N(1, R), N(2, R), P(2, Q), old=N(1, R))
bent("S1-35", WITH_PRODUCTS, N(1, R), N(2, Q), P(2, R), old=N(1, R))
bent("S1-36", WITH_PRODUCTS, N(1, Q), N(2, Q), P(2, Q), old=N(1, R))
bent("S1-37", ALL_K, A1, B2, C2, old=N(1, R))
bent("S1-38", ALL_K, B2, A1, C2)
bent("S1-39", WITH_PRODUCTS, A1, C2, B2)
bent("S1-40", WITH_PRODUCTS, C2, A1, B2)
s1("S1-41", ALL_K, OK_OLD, lambda k: "ok = packet in (" + A1 + (", " + C2 if k else ",") + ")")
s1("S1-42", WITH_PRODUCTS, OK_OLD, "ok = packet in (" + B2 + ", " + C2 + ")")
s1("S1-43", ALL_K, OK_OLD, lambda k: ok(k)[:-1] + ", anything)")
s1("S1-44", ALL_K, OK_OLD, lambda k: ok(k).replace("(", "(anything, "))
s1("S1-45", ALL_K, OK_OLD, lambda k: ok(k).replace(", ", ", packet, ", 1))
s1("S1-46", WITH_PRODUCTS, OK_OLD, lambda k: ok(k)[:-1] + ", " + N(3) + ")")
s1("S1-47", (0,), OK_OLD, "ok = packet " + bridge(1))
s1("S1-48", WITH_PRODUCTS, OK_OLD, "ok = packet " + bridge(0))
s1("S1-49", ALL_K, OK_OLD, lambda k: ok(k)[:-1] + ",)")
s1("S1-50", ALL_K, OK_OLD, lambda k: "ok = packet ==" + bridge(k)[2:])
s1("S1-51", ALL_K, OK_OLD, lambda k: ok(k).replace("(", "[").replace(")", "]"))
bent("S1-52", ALL_K, N(0), N(1), P(1), old=N(0))
bent("S1-53", ALL_K, A1, B2, C2, old=N(2))
s1("S1-54", ALL_K, OK_OLD, lambda k: ok(k)[:-1] + ", " + member(k, 3) + ")")
s1("S1-55", ALL_K, OK_OLD, lambda k: ok(k).replace("in (", "in  ("))
s1("S1-56", ALL_K, OK_OLD, lambda k: ok(k).replace("in (", "in("))
bent("S1-57", ALL_K, N(2), N(3), P(3))
s1("S1-58", ALL_K, "ok = packet ==" + A1, ok)
s1("S1-59", ALL_K, "ok = packet ==  " + A1, ok)

# S1.C a sound bridge at a place where the old text has no `== A`, or beside what may not stand with it
s1("S1-60", ALL_K, "ok = packet == expected", ok)
s1("S1-61", ALL_K, "ok = packet != " + A1, ok)
s1("S1-62", ALL_K, "a = packet == " + A1 + "\nb = parent == expected",
   lambda k: "a = packet == " + B2 + "\nb = parent " + bridge(k))
s1("S1-64", ALL_K, ok, lambda k: ok(k, " or True"))
s1("S1-65", ALL_K, ok, OK_OLD)
IDS = 'ids = ["HOS-OLD-X", "HOS-OLD-Y"]'


def with_ids(run):
    return IDS[:-1] + ", " + run + "]"


def base(k):
    """A list that may get a member of depth 2."""
    return known("alpha", member(k))


def grown(k):
    return known("alpha", member(k), member(k, 2))


s1("S1-67", ALL_K, OK_OLD + "\n" + IDS, lambda k: ok(k) + "\n" + with_ids(ids(k)))
s1("S1-68", ALL_K, lambda k: OK_OLD + "\n" + base(k), lambda k: ok(k) + "\n" + grown(k))
s1("S1-69", ALL_K, IDS + "\n" + OK_OLD, lambda k: with_ids(ids(k)) + "\n" + ok(k))
s1("S1-63", ALL_K, lambda k: base(k) + "\n" + OK_OLD, lambda k: grown(k) + "\n" + ok(k))

# S1.D the bracket is not the last part of its comparison
for number, behind in (("270", " + extra"), ("271", " - extra"), ("272", "(late)"), ("273", "[0]"), ("274", " == late"),
                       ("275", " in rows")):
    s1("S1-" + number, ALL_K, OK_OLD + behind, functools.partial(ok, behind=behind))

# S1.E a member that has not the form
s1("S1-70", (0,), base, known("alpha", A1, P(2)))
s1("S1-71", WITH_PRODUCTS, base, lambda k: known("alpha", member(k), N(2)))
s1("S1-72", WITH_PRODUCTS, base, lambda k: known("alpha", member(k), P(2)))
s1("S1-73", WITH_PRODUCTS, base, lambda k: known("alpha", member(k), P(2), N(2)))
s1("S1-74", WITH_PRODUCTS, lambda k: known(member(k), "alpha"), lambda k: known(member(k), N(2), "alpha", P(2)))
s1("S1-75", WITH_PRODUCTS, base, lambda k: known("alpha", member(k), N(2), P(2)[1:]))
s1("S1-76", ALL_K, base, lambda k: known("alpha", member(k), member(k, 2), member(k, 3)))
s1("S1-77", ALL_K, lambda k: base(k) + "\n" + known(member(k), name="seen"),
   lambda k: grown(k) + "\n" + known(member(k), member(k, 2), name="seen"))
s1("S1-78", ALL_K, base, lambda k: known("alpha", member(k), member(k, 0)))
s1("S1-79", ALL_K, base, lambda k: known("alpha", member(k), "successor.successor.OLD_PACKET"))
s1("S1-81", ALL_K, base, lambda k: known("beta", member(k), member(k, 2)))
s1("S1-82", ALL_K, grown, base)
s1("S1-83", ALL_K, base, lambda k: grown(k)[:-1] + ",]")
s1("S1-84", ALL_K, IDS, with_ids('"HOS-BAD-Z"'))
s1("S1-85", WITH_PRODUCTS, IDS, with_ids(ids(0)))
s1("S1-86", WITH_PRODUCTS, IDS, lambda k: with_ids(", ".join(['"HOS-PRD-B"', '"HOS-NEW-A"'] + ids(k).split(", ")[2:])))
s1("S1-87", (2, 4), IDS, lambda k: with_ids(", ".join(['"HOS-NEW-A"'] + ids(k).split(", ")[:0:-1])))
s1("S1-88", (2, 4), IDS, lambda k: with_ids(ids(k - 1)))
s1("S1-93", ALL_K, lambda k: IDS + "\n" + base(k), lambda k: with_ids(ids(k)) + "\n" + grown(k))
s1("S1-96", ALL_K, lambda k: tall("alpha", *tall_member(k, 1)),
   lambda k: tall("alpha", *tall_member(k, 1), *tall_member(k, 2), *tall_member(k, 3)), cut="line")
s1("S1-97", ALL_K, lambda k: tall("alpha", *tall_member(k, 1)),
   lambda k: tall("alpha", *tall_member(k, 1), *tall_member(k, 2), "beta"), cut="line")
s1("S1-260", WITH_PRODUCTS, base, lambda k: known("alpha", member(k), N(2), P(3)))


def two(k):
    return known("alpha", member(k), member(k, 1, R))


s1("S1-261", WITH_PRODUCTS, two, lambda k: two(k)[:-1] + ", " + N(2, R) + ", " + P(2) + "]")
s1("S1-262", WITH_PRODUCTS, two, lambda k: two(k)[:-1] + ", " + N(2) + ", " + P(2, R) + "]")
s1("S1-264", (0,), base, known("alpha", A1, N(2), P(2)))
s1("S1-265", (0, 1, 2), IDS, lambda k: with_ids(ids(k + 1)))

# S1.F M1: not whole elements of one set, tuple or list
s1("S1-80", ALL_K, known("alpha", A1 + " | beta"), lambda k: known("alpha", A1, member(k, 2) + " | beta"))
s1("S1-200", ALL_K, lambda k: "check(alpha, " + member(k) + ")", lambda k: "check(alpha, " + member(k) + ", " + member(k, 2) + ")")
s1("S1-201", ALL_K, 'check("HOS-OLD-X")', lambda k: 'check("HOS-OLD-X", ' + ids(k) + ")")
s1("S1-202", ALL_K, "x = table[" + A1 + ", beta]", lambda k: "x = table[" + A1 + ", " + member(k, 2) + ", beta]")
s1("S1-203", ALL_K, 'x = table["HOS-OLD-X", beta]', lambda k: 'x = table["HOS-OLD-X", ' + ids(k) + ", beta]")
s1("S1-204", ALL_K, A1 + ", beta = rows", lambda k: A1 + ", " + member(k, 2) + ", beta = rows")
s1("S1-205", ALL_K, "[" + A1 + ", beta] = rows", lambda k: "[" + A1 + ", " + member(k, 2) + ", beta] = rows")
s1("S1-206", ALL_K, "for " + A1 + ", beta in rows:", lambda k: "for " + A1 + ", " + member(k, 2) + ", beta in rows:", below=BODY)
s1("S1-209", ALL_K, known("alpha", A1 + "()"), lambda k: known("alpha", A1, member(k, 2) + "()"))
s1("S1-210", ALL_K, 'ids = ["HOS-OLD-X" + beta]', lambda k: 'ids = ["HOS-OLD-X", ' + ids(k) + " + beta]")

# S1.G M2: without the member it is no set, tuple or list with an element
s1("S1-94", ALL_K, "known = []", lambda k: known(member(k)))
s1("S1-215", ALL_K, "x = (" + A1 + ")", lambda k: "x = (" + A1 + ", " + member(k, 2) + ")")
s1("S1-216", ALL_K, 'x = ("HOS-OLD-X")', lambda k: 'x = ("HOS-OLD-X", ' + ids(k) + ")")
s1("S1-217", ALL_K, "x = " + A1, lambda k: "x = " + A1 + ", " + member(k, 2))

# S1.H M3: no chain with this receiver among the other elements
s1("S1-220", ALL_K, known("alpha"), lambda k: known("alpha", member(k)))
s1("S1-221", ALL_K, base, lambda k: known("alpha", member(k), member(k, 2, R)))
s1("S1-222", ALL_K, lambda k: known("alpha", member(k, 1, R)), lambda k: known("alpha", member(k, 1, R), member(k, 2)))
s1("S1-223", ALL_K, lambda k: known("alpha", member(k, 1, R)), lambda k: known("alpha", member(k, 1, R), member(k, 2, Q)))
s1("S1-224", ALL_K, known(A1, "[beta]"), lambda k: known(A1, "[" + member(k, 2) + ", beta]"))
s1("S1-225", ALL_K, known(A1, name="seen") + "\n" + known("alpha"),
   lambda k: known(A1, name="seen") + "\n" + known("alpha", member(k, 2)))

# S1.I M4: a gap
s1("S1-230", ALL_K, base, lambda k: known("alpha", member(k), member(k, 3)))
s1("S1-231", ALL_K, lambda k: known(member(k), member(k, 3)), lambda k: known(member(k), member(k, 3), member(k, 4)))
s1("S1-232", ALL_K, known("NEW_PACKET"), lambda k: known("NEW_PACKET", member(k, 2)))
s1("S1-233", ALL_K, lambda k: known(member(k, 3)), lambda k: known(member(k, 1), member(k, 3)))
s1("S1-234", ALL_K, lambda k: known(member(k), member(k, 3), member(k, 5)),
   lambda k: known(member(k), member(k, 2), member(k, 3), member(k, 5)))
s1("S1-235", ALL_K, lambda k: known(member(k, 1, R)), lambda k: known(member(k, 1, R), member(k, 3, R)))

# S1.J M5: no id among the others, or the wrong neighbours
s1("S1-89", ALL_K, 'ids = ["alpha", "beta"]', lambda k: 'ids = ["alpha", "beta", ' + ids(k) + "]")
s1("S1-90", ALL_K, 'ids = ["HOS-OLD-X", alpha]', lambda k: 'ids = ["HOS-OLD-X", alpha, ' + ids(k) + "]")
s1("S1-91", ALL_K, IDS.replace('"', "'"), lambda k: IDS.replace('"', "'")[:-1] + ", " + ids(k) + "]")
s1("S1-99", ALL_K, "ids = [\"HOS-OLD-X\", 'HOS-OLD-Y']", lambda k: "ids = [\"HOS-OLD-X\", " + ids(k) + ", 'HOS-OLD-Y']")
s1("S1-240", ALL_K, 'ids = ["hos-old-x"]', lambda k: 'ids = ["hos-old-x", ' + ids(k) + "]")
s1("S1-241", ALL_K, 'ids = ["HOS-OLD-X", alpha, beta]', lambda k: 'ids = ["HOS-OLD-X", alpha, ' + ids(k) + ", beta]")

# S1.K M6: an element that stands there already
s1("S1-250", ALL_K, base, lambda k: known("alpha", member(k), member(k)))
s1("S1-251", ALL_K, lambda k: with_ids(ids(k)), lambda k: with_ids(ids(k) + ", " + ids(k)))
s1("S1-252", WITH_PRODUCTS, known(A1, P(2), "alpha"), known(A1, P(2), "alpha", N(2), P(2)))
s1("S1-253", WITH_PRODUCTS, known(A1, N(2), "alpha"), known(A1, N(2), "alpha", N(2), P(2)))
s1("S1-254", WITH_PRODUCTS, 'ids = ["HOS-PRD-B", "HOS-OLD-X"]', lambda k: 'ids = ["HOS-PRD-B", "HOS-OLD-X", ' + ids(k) + "]")
s1("S1-255", WITH_PRODUCTS, 'ids = ["HOS-NEW-A", "HOS-OLD-X"]', lambda k: 'ids = ["HOS-NEW-A", "HOS-OLD-X", ' + ids(k) + "]")

# S1.L numbers and names
s1("S1-100", ALL_K, "count = 7", "count = 8")
s1("S1-101", ALL_K, "count = 13", "count = 12")
s1("S1-102", ALL_K, "count = 12", "count = 42")
s1("S1-103", ALL_K, "count = 12", "count = 14")
s1("S1-104", ALL_K, "count = 112", "count = 113")
s1("S1-105", ALL_K, "count = 12", "count = 13", pairs=())
s1("S1-106", WITH_PRODUCTS, "count = 12", lambda k: "count = %d" % (13 + k), pairs=())
s1("S1-107", ALL_K, "count = 12 + 7", "count = 13 + 8")
s1("S1-108", ALL_K, "x = " + N(2), "x = " + N(1))
s1("S1-109", ALL_K, "x = (" + N(1) + ", successor.successor.OLD_PACKET)", "x = (" + N(2) + ", successor.OLD_PACKET)")
s1("S1-110", ALL_K, "x = " + N(1), "x = predecessor." + N(1))
s1("S1-111", ALL_K, "x = " + N(1), "x = successor.successors.NEW_PACKET")
s1("S1-112", ALL_K, "x = " + N(1), "x = successor.OLD_PACKET")
s1("S1-113", ALL_K, "ok = count >= 12", "ok = count > 12")
s1("S1-114", ALL_K, "count = 12", "count = 13\ncheck = None")
s1("S1-115", ALL_K, "x = first(" + N(1) + ")", "x = last(" + N(2) + ")")
s1("S1-116", ALL_K, "x = total12", "x = total13")
s1("S1-117", ALL_K, "count = 012", "count = 13", old_parses=False)
s1("S1-118", ALL_K, "count = 12", "count = 013", parses=False, old_parses=True)
s1("S1-119", ALL_K, "x = pick(alpha, beta)", "x = pick(beta, alpha)")
s1("S1-290", ALL_K, "x = " + N(1), "x = " + N(3))
s1("S1-291", ALL_K, "x = " + N(0), "x = " + N(1))
s1("S1-292", ALL_K, "x = successor.OLD_PACKET", "x = successor.successor.OLD_PACKET")
s1("S1-293", ALL_K, "x = packet.size", "x = packet.successor.size")
s1("S1-294", ALL_K, "x = [" + P(1) + "]", "x = [" + P(3) + "]")
s1("S1-295", ALL_K, "x = " + P(1)[1:], "x = " + P(2)[1:])
s1("S1-296", ALL_K, "x = [" + P(0) + "]", "x = [" + P(1) + "]")
s1("S1-297", ALL_K, "x = " + N(1, R), "x = " + N(2, Q))
s1("S1-298", ALL_K, "x = " + N(1, R), "x = " + N(2))

# S1.M white space: alone, beside a number, beside a bridge, beside a member
s1("S1-120", ALL_K, "if ready:\n    run()\n    stop()", "if ready:\n    run()\nstop()")
s1("S1-121", ALL_K, "if ready:\n    run()\nstop()", "if ready:\n    run()\n    stop()")
s1("S1-122", ALL_K, "    stop()", "        stop()", above=IN_IF)
s1("S1-123", ALL_K, "run()\nstop()", "run()\n\nstop()")
s1("S1-124", ALL_K, "run()\n\nstop()", "run()\nstop()")
s1("S1-125", ALL_K, "run()\n\nstop()", "run()\n\n\nstop()")
s1("S1-126", ALL_K, "    stop()", "\tstop()", above=IN_IF)
s1("S1-127", ALL_K, "stop()", "stop() ")
s1("S1-128", ALL_K, "stop() ", "stop()")
s1("S1-129", ALL_K, "count = total", "count  = total")
s1("S1-130", ALL_K, "run(a, b)", "run(a,b)")
s1("S1-132", ALL_K, "stop()", "stop()", tail="", end="")
s1("S1-140", ALL_K, "    count = 12", "count = 13", above=BEHIND_IF)
s1("S1-141", ALL_K, "count = 12\nstop()", "count = 13\n\nstop()")
s1("S1-142", ALL_K, "    count = 12", "\tcount = 13", above=IN_IF)
s1("S1-143", ALL_K, "count = 12", "count = 13 ")
IF_OLD = "if packet == " + A1 + ":\n    run()\n"
s1("S1-150", ALL_K, "    " + OK_OLD, ok, above=BEHIND_IF)
s1("S1-151", ALL_K, IF_OLD + "    stop()", lambda k: "if packet " + bridge(k) + ":\n    run()\nstop()")
s1("S1-152", ALL_K, IF_OLD + "stop()", lambda k: "if packet " + bridge(k) + ":\n    run()\n    stop()")
s1("S1-153", ALL_K, OK_OLD + "\nstop()", lambda k: ok(k, "\n\nstop()"))
s1("S1-154", ALL_K, OK_OLD + "\n\nstop()", lambda k: ok(k, "\nstop()"))
s1("S1-155", ALL_K, "    " + OK_OLD, lambda k: "\t" + ok(k), above=IN_IF)
s1("S1-156", ALL_K, OK_OLD, lambda k: ok(k, " "))
s1("S1-157", ALL_K, OK_OLD, lambda k: "ok = packet  " + bridge(k))
s1("S1-160", ALL_K, base, lambda k: grown(k)[:-1] + " ]")
s1("S1-161", ALL_K, lambda k: "    " + base(k), grown, above=BEHIND_IF)
s1("S1-162", ALL_K, "    x = " + N(1), "x = " + N(2), above=BEHIND_IF)
s1("S1-163", ALL_K, lambda k: tall(member(k)), lambda k: tall(member(k), member(k, 2) + " "))
s1("S1-164", ALL_K, lambda k: tall(member(k)), lambda k: tall(member(k), member(k, 2)) + "\n")

# S2.A numbers and depth
s2("S2-01", ALL_K, "count = 12", "count = 13")
s2("S2-02", ALL_K, "count = 40", "count = 42")
s2("S2-03", ALL_K, "count = 12\ntotal = 40", "count = 13\ntotal = 42")
s2("S2-04", ALL_K, "x = " + N(1), "x = " + N(2))
s2("S2-06", ALL_K, "x = [" + P(1) + "]", "x = [" + P(2) + "]")
s2("S2-07", ALL_K, "x = " + N(1, R), "x = " + N(2, R))
s2("S2-08", ALL_K, "x = " + N(4), "x = " + N(5))
s2("S2-09", ALL_K, "check(" + N(1) + ", 12)", "check(" + N(2) + ", 13)")
s2("S2-11", ALL_K, "if ready:\n    count = 12\n\n    stop(12)", "if ready:\n    count = 13\n\n    stop(13)")
s2("S2-12", ALL_K, "x = pick(" + N(1) + ", " + N(1) + ", 12, 12)", "x = pick(" + N(1) + ", " + N(2) + ", 12, 13)")
s2("S2-13", ALL_K, "x = [" + P(1, R) + "]", "x = [" + P(2, R) + "]")

# S2.B the bridge
s2("S2-20", ALL_K, OK_OLD, ok)
s2("S2-21", ALL_K, "ok = packet == " + N(3), lambda k: "ok = packet " + bridge(k, 3))
s2("S2-22", WITH_PRODUCTS, "ok = packet == " + N(1, R), lambda k: "ok = packet " + bridge(k, 1, R))
s2("S2-23", ALL_K, "ok = packet == " + N(2), lambda k: "ok = packet " + bridge(k, 2))
s2("S2-24", ALL_K, "    if ready and packet == " + A1 + " or late:",
   lambda k: "    if ready and packet " + bridge(k) + " or late:", above=IN_IF, below="    " + BODY)
s2("S2-25", ALL_K, "a = packet == " + N(1) + "\nb = parent == " + N(2),
   lambda k: "a = packet " + bridge(k) + "\nb = parent " + bridge(k, 2))
s2("S2-26", ALL_K, OK_OLD + " or parent == " + A1, lambda k: ok(k, " or parent " + bridge(k)))
s2("S2-27", ALL_K, OK_OLD + " and count == 12", lambda k: ok(k, " and count == 13"))
s2("S2-28", ALL_K, OK_OLD + "\nx = " + N(1), lambda k: ok(k, "\nx = " + N(2)))
s2("S2-30", ALL_K, ok, lambda k: "ok = packet " + bridge(k, 2))
s2("S2-31", ALL_K, lambda k: "a = packet " + bridge(0 if k else 1) + "\nb = parent == " + A1,
   lambda k: "a = packet " + bridge(0 if k else 1, 2) + "\nb = parent " + bridge(k))
s2("S2-33", ALL_K, lambda k: "a = packet " + bridge(k) + "\nb = parent == " + N(1),
   lambda k: "a = packet " + bridge(k, 2) + "\nb = parent == " + N(2))
s2("S2-34", ALL_K, lambda k: "a = packet " + bridge(k) + "\nb = parent == " + A1,
   lambda k: "a = packet " + bridge(k, 2) + "\nb = parent " + bridge(k))
s2("S2-35", ALL_K, "ok = low < packet == " + A1, lambda k: "ok = low < packet " + bridge(k))
s2("S2-36", ALL_K, "ok = not packet == " + A1, lambda k: "ok = not packet " + bridge(k))
s2("S2-37", ALL_K, "assert packet == " + A1 + ', "late"', lambda k: "assert packet " + bridge(k) + ', "late"')
s2("S2-38", ALL_K, OK_OLD + " if ready else late", lambda k: ok(k, " if ready else late"))
s2("S2-39", ALL_K, "x = pick([packet == " + A1 + ", beta])", lambda k: "x = pick([packet " + bridge(k) + ", beta])")

# S2.C one added member
s2("S2-40", ALL_K, base, grown)
s2("S2-41", ALL_K, lambda k: known(member(k, 2), "alpha"), lambda k: known(member(k, 1), member(k, 2), "alpha"))
s2("S2-42", ALL_K, lambda k: "known = {" + member(k) + ", beta}",
   lambda k: "known = {" + member(k) + ", " + member(k, 2) + ", beta}")
s2("S2-44", (0,), known("alpha", N(1, R)), known("alpha", N(1, R), N(2, R)))
s2("S2-46", ALL_K, "check([alpha, " + N(1) + "], 12)",
   lambda k: "check([alpha, " + N(2) + ", " + member(k, 3) + "], 13)")
s2("S2-47", ALL_K, IDS, lambda k: with_ids(ids(k)))
s2("S2-48", ALL_K, "ids = ['HOS-OLD-X', 'HOS-OLD-Y']", lambda k: "ids = [" + ids(k, "'") + ", 'HOS-OLD-X', 'HOS-OLD-Y']")
s2("S2-49", ALL_K, 'check(["HOS-OLD-X", "HOS-OLD-Y"], 12)',
   lambda k: 'check(["HOS-OLD-X", "HOS-OLD-Y", ' + ids(k) + "], 13)")
s2("S2-50", ALL_K, "known = (alpha, " + A1 + ")", lambda k: "known = (alpha, " + A1 + ", " + member(k, 2) + ")")
s2("S2-51", WITH_PRODUCTS, lambda k: known("alpha", member(k, 1, R)),
   lambda k: known("alpha", member(k, 1, R), member(k, 2, R)))
s2("S2-52", ALL_K, lambda k: tall("alpha", *tall_member(k, 1)),
   lambda k: tall("alpha", *tall_member(k, 1), *tall_member(k, 2)), cut="line")
s2("S2-53", ALL_K, lambda k: tall(*tall_member(k, 1), "beta"),
   lambda k: tall(*tall_member(k, 1), *tall_member(k, 2), "beta"), cut="line")
s2("S2-55", ALL_K, tall('"HOS-OLD-X"'), lambda k: tall('"HOS-OLD-X"', *ids(k).split(", ")), cut="line")
s2("S2-56", ALL_K, lambda k: tall(*tall_member(k, 2)), lambda k: tall(*tall_member(k, 1), *tall_member(k, 2)), cut="line")
s2("S2-57", ALL_K, 'ids = ["HOS-OLD-X", alpha]', lambda k: 'ids = ["HOS-OLD-X", ' + ids(k) + ", alpha]")
s2("S2-60", ALL_K, "x = " + A1 + ", beta", lambda k: "x = " + A1 + ", " + member(k, 2) + ", beta")
s2("S2-61", ALL_K, "for packet in " + A1 + ", beta:", lambda k: "for packet in " + A1 + ", " + member(k, 2) + ", beta:", below=BODY)
s2("S2-62", ALL_K, "x = (" + A1 + ",)", lambda k: "x = (" + A1 + ", " + member(k, 2) + ",)")
s2("S2-63", ALL_K, known("NEW_PACKET"), lambda k: known("NEW_PACKET", member(k)))
s2("S2-64", ALL_K, lambda k: known(member(k), member(k, 3)), lambda k: known(member(k), member(k, 2), member(k, 3)))
s2("S2-65", ALL_K, lambda k: known(member(k, 2)), lambda k: known(member(k, 2), member(k, 3)))
s2("S2-66", ALL_K, 'x = ("HOS-OLD-X",)', lambda k: 'x = ("HOS-OLD-X", ' + ids(k) + ",)")
s2("S2-68", ALL_K, 'ids = ["HOS-OLD-X", "alpha"]', lambda k: 'ids = ["HOS-OLD-X", "alpha", ' + ids(k) + "]")
s2("S2-69", ALL_K, base, lambda k: known("alpha", member(k), " " + member(k, 2)))
s2("S2-70", ALL_K, lambda k: base(k) + "\n" + known(member(k), name="seen"),
   lambda k: grown(k) + "\n" + known(member(k, 2), name="seen"))
s2("S2-71", ALL_K, 'x = {"HOS-OLD-X": [' + A1 + "]}", lambda k: 'x = {"HOS-OLD-X": [' + A1 + ", " + member(k, 2) + "]}")
s2("S2-72", ALL_K, 'ids = {"HOS-OLD-X", alpha}', lambda k: "ids = {" + ids(k) + ', "HOS-OLD-X", alpha}')
s2("S2-73", WITH_PRODUCTS, two, lambda k: two(k)[:-1] + ", " + member(k, 2, R) + "]")
s2("S2-74", ALL_K, 'ids = ["HOS-OLD-X", alpha, "beta"]', lambda k: 'ids = ["HOS-OLD-X", alpha, "beta", ' + ids(k) + "]")
s2("S2-75", ALL_K, known(A1 + " ", "alpha"), lambda k: known(A1 + " ", member(k, 2) + " ", "alpha"))

# S2.E lines that are no file by themselves, and a move before the place that makes the line longer
s2("S2-76", ALL_K, "x = pick(\n    packet == " + A1 + ",\n    beta,\n)", lambda k: "x = pick(\n    packet " + bridge(k) + ",\n    beta,\n)",
   cut="line")
s2("S2-77", ALL_K, "count = 9 + 99\n" + OK_OLD, lambda k: "count = 10 + 100\n" + ok(k), pairs=((9, 10), (99, 100)))
s2("S2-78", ALL_K, lambda k: "x = pick(9, 99, [" + member(k) + "])",
   lambda k: "x = pick(10, 100, [" + member(k) + ", " + member(k, 2) + "])", pairs=((9, 10), (99, 100)))

# S2.D the places of Python's parser: letters of two bytes, signs that end a line for some and not for Python, CR LF
WIDE = "Z\u00fcrich \u2192"
SPLIT = 'NOTE = "a\u2028b\x0cc\x1cd\u0085e"\n'
s2("S2-80", ALL_K, 'x = pick("' + WIDE + '", packet == ' + A1 + ")", lambda k: 'x = pick("' + WIDE + '", packet ' + bridge(k) + ")")
s2("S2-81", ALL_K, 'x = pick("' + WIDE + '", [' + A1 + "])", lambda k: 'x = pick("' + WIDE + '", [' + A1 + ", " + member(k, 2) + "])")
s2("S2-82", ALL_K, OK_OLD, ok, above=SPLIT)
s2("S2-83", ALL_K, base, grown, above=SPLIT)
s2("S2-84", ALL_K, OK_OLD, ok, crlf=True)
s2("S2-85", ALL_K, lambda k: tall(member(k)), lambda k: tall(member(k), member(k, 2)), crlf=True)
# ---- the addendum to the rule: whole numbers, the star, an index, whose comma, and the old text ----

def S(depth):
    """PRODUCT_PACKETS with its steps and without a star: no chain."""
    return P(depth)[1:]


X_ID, Y_ID = '"HOS-OLD-X"', '"HOS-OLD-Y"'

# R2: a number is a whole number
WHOLE = (("12_000", "13_000"), ("12.5", "13.5"), (".12", ".13"), ("12e5", "13e5"), ("1e-12", "1e-13"), ("12j", "13j"),
         ("0x12", "0x13"), ("5.12", "5.13"), ("1_12", "1_13"))
for number, (whole, moved) in enumerate(WHOLE):
    s1("S1-40%d" % number, ALL_K, "x = " + whole, "x = " + moved)
    s2("S2-40%d" % number, ALL_K, "x = pick(" + whole + ", 12)", "x = pick(" + whole + ", 13)")
s2("S2-410", ALL_K, "x = 12-1", "x = 13-1")
s2("S2-411", ALL_K, 'x = "at 12."', 'x = "at 13."')
s2("S2-412", ALL_K, "x = total  # at 12.", "x = total  # at 13.")

# The star belongs to a PRODUCT chain and to no NEW chain
s1("S1-410", ALL_K, base, lambda k: known("alpha", member(k), "*" + member(k, 2)))
s1("S1-411", ALL_K, known("alpha", "*" + A1), lambda k: known("alpha", "*" + A1, member(k, 2)))
s1("S1-412", ALL_K, known(A1, S(2)), lambda k: known(A1, S(2), member(k, 3)))
s2("S2-413", ALL_K, known(A1, S(4)), lambda k: known(A1, S(4), member(k, 2)))
s2("S2-414", ALL_K, "x = pick(" + S(1) + ", 12)", "x = pick(" + S(1) + ", 13)")

# M1: what stands directly in the brackets of an index
s1("S1-420", ALL_K, "x = table[[" + A1 + ", beta]]", lambda k: "x = table[[" + A1 + ", " + member(k, 2) + ", beta]]")
s1("S1-421", ALL_K, "x = table[(" + A1 + ", beta)]", lambda k: "x = table[(" + A1 + ", " + member(k, 2) + ", beta)]")
s1("S1-422", ALL_K, "x = table[[" + X_ID + ", beta]]", lambda k: "x = table[[" + X_ID + ", " + ids(k) + ", beta]]")
s2("S2-420", ALL_K, "x = table[pick([" + A1 + ", beta])]", lambda k: "x = table[pick([" + A1 + ", " + member(k, 2) + ", beta])]")
s2("S2-421", ALL_K, "x = table[pick([" + X_ID + ", beta])]", lambda k: "x = table[pick([" + X_ID + ", " + ids(k) + ", beta])]")

# M3: a NEW chain or a plain NEW_PACKET with the same receiver; M4: the depths of both kinds
s1("S1-430", ALL_K, known("alpha", P(1)), lambda k: known("alpha", P(1), member(k, 2)))
s1("S1-431", ALL_K, known("alpha", N(0, R)), lambda k: known("alpha", N(0, R), member(k, 1)))
s1("S1-432", ALL_K, known("alpha", N(0)), lambda k: known("alpha", N(0), member(k, 1, R)))
s1("S1-433", ALL_K, known("alpha", N(0, R)), lambda k: known("alpha", N(0, R), member(k, 2, R)))
s1("S1-434", ALL_K, known(A1, P(4)), lambda k: known(A1, P(4), member(k, 2)))
s2("S2-430", ALL_K, known("alpha", P(1), A1), lambda k: known("alpha", P(1), A1, member(k, 2)))
s2("S2-431", ALL_K, known("alpha", N(0, R)), lambda k: known("alpha", N(0, R), member(k, 1, R)))
s2("S2-432", ALL_K, known(A1, P(2)), lambda k: known(A1, P(2), member(k, 3)))
s2("S2-433", ALL_K, known(A1, P(3)), lambda k: known(A1, P(3), member(k, 2)))

# M5 and M6: one kind of quotes, two groups, and the id counts and not its quotes
s1("S1-440", ALL_K, "ids = ['HOS-NEW-A', " + X_ID + "]", lambda k: "ids = ['HOS-NEW-A', " + X_ID + ", " + ids(k) + "]")
s1("S1-441", WITH_PRODUCTS, "ids = ['HOS-PRD-B', " + X_ID + "]", lambda k: "ids = ['HOS-PRD-B', " + X_ID + ", " + ids(k) + "]")
s1("S1-442", WITH_PRODUCTS, IDS, lambda k: with_ids(ids(k - 1) + ", '" + PRODUCTS[k - 1] + "'"))
s1("S1-443", ALL_K, 'ids = ["HOS"]', lambda k: 'ids = ["HOS", ' + ids(k) + "]")
s2("S2-440", ALL_K, "ids = ['HOS-OLD-Y', " + X_ID + "]", lambda k: "ids = ['HOS-OLD-Y', " + X_ID + ", " + ids(k) + "]")
s2("S2-441", ALL_K, 'ids = ["PKT-7"]', lambda k: 'ids = ["PKT-7", ' + ids(k) + "]")

# M7: whose comma it is
PLAIN = "x = alpha, " + A1 + ","
NOTED = "known = [  # one,\n"
s1("S1-450", ALL_K, PLAIN + " ", lambda k: PLAIN + " " + member(k, 2) + ",", tail="", old_end="")
s1("S1-451", ALL_K, PLAIN + " # note", lambda k: PLAIN + " " + member(k, 2) + ",\n# note")
s1("S1-452", ALL_K, PLAIN + " y = rows", lambda k: PLAIN + " " + member(k, 2) + ",\ny = rows")
s1("S1-453", ALL_K, "x = " + X_ID + ", # note", lambda k: "x = " + X_ID + ", " + ids(k) + ",\n# note")
s1("S1-454", ALL_K, "x = alpha, " + A1 + ", beta", lambda k: "x = alpha,\n" + member(k, 2) + ", " + A1 + ", beta")
s1("S1-455", ALL_K, NOTED + "    " + A1 + ",\n]", lambda k: NOTED + "\n    " + member(k, 2) + ",\n    " + A1 + ",\n]")
s1("S1-456", ALL_K, NOTED + "    " + X_ID + ",\n]", lambda k: NOTED + "\n    " + ids(k) + ",\n    " + X_ID + ",\n]")
s2("S2-450", ALL_K, PLAIN, lambda k: PLAIN + " " + member(k, 2) + ",", tail="")
s2("S2-451", ALL_K, PLAIN + "\n# note", lambda k: PLAIN + " " + member(k, 2) + ",\n# note")
s2("S2-452", ALL_K, "known = [\n    alpha, " + A1 + ", ]", lambda k: "known = [\n    alpha, " + A1 + ", " + member(k, 2) + ",\n]")
s2("S2-453", ALL_K, "x = (alpha, " + A1 + ", )", lambda k: "x = (alpha, " + A1 + ", " + member(k, 2) + ",\n)")
s2("S2-454", ALL_K, "x = alpha,\n" + A1 + ", beta", lambda k: "x = alpha,\n" + member(k, 2) + ", " + A1 + ", beta")
s2("S2-455", ALL_K, NOTED + "    " + A1 + ",\n]", lambda k: NOTED + "    " + member(k, 2) + ",\n    " + A1 + ",\n]")
s2("S2-456", ALL_K, NOTED + "    " + X_ID + ",\n]", lambda k: NOTED + "    " + ids(k) + ",\n    " + X_ID + ",\n]")
s2("S2-457", ALL_K, "x = " + X_ID + ",\n# note", lambda k: "x = " + X_ID + ", " + ids(k) + ",\n# note")

# R5: the receiver of a bridge is one name, and not `successor`
for number, two_names in (("460", "alpha.beta."), ("461", "successor.alpha.")):
    s1("S1-" + number, ALL_K, "ok = packet == " + N(1, two_names), functools.partial(
        lambda k, names: "ok = packet " + bridge(k, 1, names), names=two_names))

# R8a: the old text is read too. `0or` is no Python, `1or` is, and [0, 1] is declared.
STEP = ((0, 1),)
s1("S1-470", ALL_K, "x = 0or y\n" + OK_OLD, lambda k: "x = 1or y\n" + ok(k), pairs=STEP, old_parses=False)
s1("S1-471", ALL_K, lambda k: "x = 0or y\n" + base(k), lambda k: "x = 1or y\n" + grown(k), pairs=STEP, old_parses=False)
s1("S1-472", ALL_K, "x = 0or y\n" + IDS, lambda k: "x = 1or y\n" + with_ids(ids(k)), pairs=STEP, old_parses=False)
s2("S2-470", ALL_K, "x = 0 or y\n" + OK_OLD, lambda k: "x = 1 or y\n" + ok(k), pairs=STEP)
s2("S2-471", ALL_K, lambda k: "x = 0 or y\n" + base(k), lambda k: "x = 1 or y\n" + grown(k), pairs=STEP)
s2("S2-472", ALL_K, "x = 0 or y\n" + IDS, lambda k: "x = 1 or y\n" + with_ids(ids(k)), pairs=STEP)
s1("S1-207", (0,), "x = {alpha: " + A1 + ": beta}", "x = {alpha: " + A1 + ", " + N(2) + ": beta}", old_parses=False)
s1("S1-208", (0,), 'x = {alpha: "HOS-OLD-X": beta}', 'x = {alpha: "HOS-OLD-X", "HOS-NEW-A": beta}', old_parses=False)
s1("S1-276", ALL_K, "for packet == " + A1 + ":", lambda k: "for packet " + bridge(k) + ":", below=BODY, old_parses=False)
for number, bad in enumerate((b"def broken(:\n", b'NOTE = "\x00"\n', b'NOTE = "\xff"\n',
                              b"NOTE = " + b"(" * 5000 + b")" * 5000 + b"\n")):
    s1("S1-48%d" % number, ALL_K, bad + OK_OLD.encode(), lambda k: "NOTE = 7\n" + ok(k), old_parses=False)

# R4: an old bridge that only gets deeper is no bridge of R5; one member may be added elsewhere
s2("S2-480", ALL_K, lambda k: ok(k) + "\n" + base(k), lambda k: "ok = packet " + bridge(k, 2) + "\n" + grown(k))
s2("S2-481", ALL_K, lambda k: IDS + "\n" + ok(k), lambda k: with_ids(ids(k)) + "\nok = packet " + bridge(k, 2))

# ---- the third page of the rule: more names in front, a star that multiplies, a star at a NEW chain ----
AB, B_ = "alpha.beta.", "beta."

s2("S2-500", ALL_K, "x = " + N(1, AB), "x = " + N(2, AB))
s2("S2-501", ALL_K, "x = " + N(1, "gamma." + AB), "x = " + N(2, "gamma." + AB))
s1("S1-500", ALL_K, "x = [" + P(1, AB) + "]", "x = [" + P(2, AB) + "]")
s1("S1-501", ALL_K, "x = " + N(1, AB), "x = " + N(3, AB))
s1("S1-502", ALL_K, "x = " + N(2, AB), "x = " + N(1, AB))
s1("S1-503", ALL_K, "x = " + N(0, AB), "x = " + N(1, AB))
s1("S1-504", ALL_K, "x = " + N(1, AB), "x = " + N(2, "gamma.beta."))
s1("S1-505", ALL_K, known("alpha", N(1, AB)), lambda k: known("alpha", N(1, AB), member(k, 2, AB)))
s1("S1-506", ALL_K, known("alpha", N(1, AB)), lambda k: known("alpha", N(1, AB), member(k, 2, B_)))
s1("S1-507", ALL_K, known(N(1, B_), N(2, AB)), lambda k: known(N(1, B_), N(2, AB), member(k, 3, B_)))
s2("S2-502", ALL_K, known("alpha", N(1, B_)), lambda k: known("alpha", N(1, B_), member(k, 2, B_)))
s2("S2-503", ALL_K, known(N(1, B_), N(4, AB)), lambda k: known(N(1, B_), N(4, AB), member(k, 2, B_)))

s2("S2-510", ALL_K, "x = 2 " + P(1), "x = 2 " + P(2))
s2("S2-511", ALL_K, "x = 2 " + P(1, R), "x = 2 " + P(2, R))
s2("S2-512", ALL_K, known(A1, "2 " + P(4)), lambda k: known(A1, "2 " + P(4), member(k, 2)))
s2("S2-513", ALL_K, "x = 2 * " + S(1) + " + 12", "x = 2 * " + S(1) + " + 13")
s1("S1-510", ALL_K, "x = 2 * " + S(1), "x = 2 * " + S(2))
s1("S1-511", ALL_K, "x = 2 " + P(1), "x = 2 " + P(3))
s1("S1-512", ALL_K, "x = 2 " + P(2), "x = 2 " + P(1))
s1("S1-513", ALL_K, "x = 2 " + P(0), "x = 2 " + P(1))
s1("S1-514", WITH_PRODUCTS, base, lambda k: known("alpha", member(k), N(2), "2 " + P(2)))
s1("S1-515", ALL_K, known(A1, "2 " + P(2)), lambda k: known(A1, "2 " + P(2), member(k, 3)))

s2("S2-520", ALL_K, "x = [*" + N(1) + "]", "x = [*" + N(2) + "]")
s2("S2-521", ALL_K, "x = [*" + N(1, R) + "]", "x = [*" + N(2, R) + "]")
s2("S2-522", ALL_K, known(A1, "*" + N(4)), lambda k: known(A1, "*" + N(4), member(k, 2)))
s1("S1-520", ALL_K, "x = [*" + N(1) + "]", "x = [*" + N(3) + "]")
s1("S1-521", ALL_K, "x = [*" + N(2) + "]", "x = [*" + N(1) + "]")
s1("S1-522", ALL_K, "x = [*" + N(0) + "]", "x = [*" + N(1) + "]")
s1("S1-523", ALL_K, known(A1, "*" + N(2)), lambda k: known(A1, "*" + N(2), member(k, 3)))

# ---- the fourth page: a dot in front of a digit belongs to the number, in every file ----
TEXT = dict(path="docs/x.txt", parses=False)
DOT_PYTHON = ("x = pick( .@)", "x = pick(-.@)", "x = [.@]", 'x = "v.@"', 'x = ".@"', 'x = "1.2.@"', "x = total  # v.@",
              'x = "1..@"')
DOT_TEXT = ("see the .@ there", "see the -.@ there", "see the (.@)", "see the [.@]", "see the v.@",
            'see the ".@"', "see the 3.@", "see the 1.2.@", "see the ..@")
for first, lines, more in (("53", DOT_PYTHON, {}), ("54", DOT_TEXT, TEXT)):
    for number, line in enumerate(lines):
        one, other = line.replace("@", "12"), line.replace("@", "13")
        s1("S1-%s%d" % (first, number), ALL_K, one, other, **more)
        s2("S2-%s%d" % (first, number), ALL_K, one + "\ny = 12", one + "\ny = 13", **more)
for first, lines, more in (("55", ("x = pick( @)", "x = pick(-@)", "x = [@]", 'x = "v @"', 'x = "@"', 'x = "v. @"'), {}),
                           ("56", ("see the @ there", "see the -@ there", "see the (@)", "see the [@]", 'see the "@"',
                                   "see the v. @", "see the @."), TEXT)):
    for number, line in enumerate(lines):
        s2("S2-%s%d" % (first, number), ALL_K, line.replace("@", "12"), line.replace("@", "13"), **more)
s1("S1-550", ALL_K, "x = pick(.12, 12)", "x = pick(.13, 13)")
s1("S1-551", ALL_K, "see v.12 and 12", "see v.13 and 13", **TEXT)
s1("S1-552", ALL_K, "x = pick(12, .40)", "x = pick(13, .42)")
s1("S1-553", ALL_K, "see 12.5 there", "see 13.5 there", **TEXT)
s2("S2-570", ALL_K, "x = pick(12, .12, 40)", "x = pick(13, .12, 42)")
s2("S2-571", ALL_K, "see 12, v.12 and 40", "see 13, v.12 and 42", **TEXT)

# ---- M1: an index, and a star in the arguments of a call ----
INDEX = ("x = table[*@]", "x = table[@, alpha]", "x = table[@:alpha]", "x = table[alpha:@]", "x = table[::@]",
         "x = table[@ if ready else alpha]", "x = table[alpha if ready else @]", "x = table[row := @]",
         "x = table[alpha, (row := @ if ready else alpha)]", "x = table[alpha:(beta, @)]", "x = table[*(@ if ready else rows)]")
STAR = ("x = pick(*@)", "x = pick(alpha, *@)", "x = pick(*(@ if ready else rows))", "x = pick(*(rows if ready else @))",
        "x = pick(*(row := @))", "x = pick(*(*@, alpha))", "x = pick(*((*@, alpha) if ready else rows))", "x = table[pick(*@)]",
        "class Row(*@):", "class Row(alpha, *(@ if ready else rows)):")
COUNTS = ("x = table[[alpha, @]]", "x = table[pick(@), alpha]", "x = table[alpha:pick(@)]", "x = table[pick(@) if ready else alpha]",
          "x = pick(@)", "x = pick(alpha, @)", "x = pick(row=@)", "x = pick(*rows, @)", "x = pick(*load(@))",
          "x = pick(*[alpha, @])", "x = [*@, alpha]", "x = (row := @)", "x = @ if ready else rows", "class Row(@):",
          "class Row(pick(@)):", "x = table[alpha][0] + pick(@)")


def body(line):
    return "    size = 1\n" if line.startswith("class") else ""


def filled(line, box, k=None):
    """The line with a list, a tuple or a set in place of @: the old one, or for a K the new one with its member."""
    more = [] if k is None else [ids(k) if "X" in box else member(k, 2)]
    inside = ", ".join([X_ID if "X" in box else A1] + more + ["beta"])
    return line.replace("@", box[0] + inside + box[-1])


for first, table, lines in ((600, OTHER, INDEX), (620, OTHER, STAR), (600, CASCADE, COUNTS)):
    for number, line in enumerate(lines):
        add(table, "S%d-%d" % (1 if table is OTHER else 2, first + number), ALL_K, filled(line, "[]"),
            functools.partial(filled, line, "[]"), below=body(line))
for number, (line, box) in enumerate(((INDEX[1], "()"), (INDEX[2], "()"), (INDEX[5], "()"), (INDEX[0], "{}"), (STAR[0], "()"),
                                      (STAR[0], "{}"), (STAR[2], "()"), (INDEX[3], "[X]"), (STAR[0], "[X]"), (STAR[8], "[X]"))):
    s1("S1-%d" % (640 + number), ALL_K, filled(line, box), functools.partial(filled, line, box), below=body(line))
for number, (line, box) in enumerate(((COUNTS[0], "()"), (COUNTS[0], "{}"), (COUNTS[1], "()"), (COUNTS[4], "()"), (COUNTS[4], "{}"),
                                      (COUNTS[8], "()"), (COUNTS[0], "[X]"), (COUNTS[4], "[X]"), (COUNTS[13], "[X]"))):
    s2("S2-%d" % (620 + number), ALL_K, filled(line, box), functools.partial(filled, line, box), below=body(line))
s1("S1-635", ALL_K, "class Row(" + A1 + ", beta):", lambda k: "class Row(" + A1 + ", " + member(k, 2) + ", beta):", below=body("class"))
s1("S1-636", ALL_K, "class Row(" + X_ID + ", beta):", lambda k: "class Row(" + X_ID + ", " + ids(k) + ", beta):", below=body("class"))

# ---- R1: the cut, with remarks and with a line of nothing but a backslash beside the statement ----
BESIDE = (dict(above="# one, two,\n"), dict(below="# one, two,\n"), dict(behind="  # one, two,"), dict(above="\\\n"),
          dict(below="\\\n"), dict(above="# one,\n\\\n", below="\\\n", behind="  # two,"))
KEPT = (("x = alpha, " + A1, lambda k: "x = alpha, " + A1 + ", " + member(k, 2)),
        (PLAIN, lambda k: PLAIN + " " + member(k, 2) + ","),
        (A1 + ", beta", lambda k: member(k, 2) + ", " + A1 + ", beta"),
        (tall(A1), lambda k: tall(A1, member(k, 2))),
        (OK_OLD, ok),
        ("x = " + X_ID + ", alpha", lambda k: "x = " + X_ID + ", " + ids(k) + ", alpha"))
LOST = ((OK_OLD, lambda k: ok(k, " or True")),
        ("x = " + A1, lambda k: "x = " + A1 + ", " + member(k, 2)),
        ("x = alpha, " + A1, lambda k: "x  = alpha, " + A1 + ", " + member(k, 2)),
        (tall(A1), lambda k: tall(A1, member(k, 2), "beta")))


def beside(table, first, edits):
    """Each edit beside each of these lines; gives the numbers of the cases."""
    cases = []
    for number, (more, (old, new)) in enumerate((b, e) for b in BESIDE for e in edits):
        behind = more.get("behind", "")
        cases.append("S%d-%d" % (1 if table is OTHER else 2, first + number))
        add(table, cases[-1], ALL_K, old + behind, functools.partial(lambda k, new, behind: new(k) + behind, new=new, behind=behind),
            above=more.get("above", ""), below=more.get("below", ""))
    return " " + " ".join(cases)


BESIDE_OTHER, BESIDE_CASCADE = beside(OTHER, 650, LOST), beside(CASCADE, 650, KEPT)
s1("S1-680", ALL_K, A1 + ", beta", lambda k: "\n" + member(k, 2) + ", " + A1 + ", beta", above="# one,\n")
s1("S1-681", ALL_K, "\\\n" + OK_OLD, ok)
s2("S2-690", ALL_K, "    x = alpha, " + A1, lambda k: "    x = alpha, " + A1 + ", " + member(k, 2), above=IN_IF + "        # deep, one,\n",
   below="  # less, two,\n")

# ---- R7: which remark names the encoding ----
LATIN, NONE_SUCH = "# -*- coding: latin-1 -*-\n", "# coding: no-such-name\n"
s1("S1-690", ALL_K, OK_OLD, ok, head="# one\n" + LATIN + HEAD)
s1("S1-691", ALL_K, base, grown, head="# one\n" + LATIN + HEAD)
s1("S1-692", ALL_K, IDS, lambda k: with_ids(ids(k)), head="\n" + LATIN + HEAD)
s1("S1-693", ALL_K, OK_OLD, ok, head="# one\n" + NONE_SUCH + HEAD, parses=False)
s2("S2-691", ALL_K, OK_OLD, ok, head="# one\n# two\n" + LATIN + HEAD)
s2("S2-692", ALL_K, base, grown, head="# one\n# two\n" + LATIN + HEAD)
s2("S2-693", ALL_K, IDS, lambda k: with_ids(ids(k)), head="# one\n# two\n" + NONE_SUCH + HEAD)
s2("S2-694", ALL_K, OK_OLD, ok, below=LATIN)
s2("S2-695", ALL_K, base, grown, head=HEAD + LATIN)
s2("S2-696", ALL_K, OK_OLD, ok, head='NOTE = "# coding: latin-1"\n' + HEAD)
s2("S2-697", ALL_K, OK_OLD, ok, head="# one\n# -*- coding: utf-8 -*-\n" + HEAD)


# R7, which files: a bridge or a member is "other" there (S1), a number or a deeper chain "cascade" (S2)
FILES = {
    "text": dict(path="docs/x.txt"),
    "stub": dict(path="scripts/x.pyi"),
    "broken": dict(above="def broken(:\n", parses=False),
    "zero": dict(above=b'NOTE = "\x00"\n', parses=False),
    "deep": dict(above="DEEP = " + "(" * 5000 + ")" * 5000 + "\n", parses=False),
    "bytes": dict(above=b'NOTE = "\xff"\n', parses=False),
    "mark": dict(head=b"\xef\xbb\xbf" + HEAD.encode()),
    "latin": dict(head="# -*- coding: latin-1 -*-\n" + HEAD),
}
for number, kind in enumerate(FILES):
    more = FILES[kind]
    s1("S1-30%d" % number, ALL_K, OK_OLD, ok, **more)
    s1("S1-31%d" % number, ALL_K, base, grown, **more)
    s1("S1-32%d" % number, ALL_K, IDS, lambda k: with_ids(ids(k)), **more)
    s2("S2-90%d" % number, ALL_K, "count = 12", "count = 13", **more)
    s2("S2-91%d" % number, ALL_K, "x = " + N(1), "x = " + N(2), **more)
s2("S2-920", ALL_K, OK_OLD, ok, head="# -*- coding: utf-8 -*-\n" + HEAD)


def _sorted(*tables):
    return [pytest.param(p, id=p.name) for table in tables for p in table.values()]


# ---- S0: the pairs themselves ----

def _parses(raw):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ast.parse(raw)
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return False
    return True


@pytest.mark.parametrize("pair", _sorted(OTHER, CASCADE))
def test_s0_both_files_parse(pair):
    check(_parses(pair.new) == pair.parses, "%s: this pair is wrong, its new file must %sparse"
          % (pair.name, "" if pair.parses else "not "))
    check(_parses(pair.old) == pair.old_parses, "%s: this pair is wrong, its old file must %sparse"
          % (pair.name, "" if pair.old_parses else "not "))


# ---- S1 and S2 ----

@pytest.mark.parametrize("pair", _sorted(OTHER))
def test_s1_v26_calls_it_other(pair):
    answer = pair.ask_v26()
    check(answer == "other", "%s: v2.6 says %s, the rule says other" % (pair.name, answer))


@pytest.mark.parametrize("pair", _sorted(CASCADE))
def test_s2_v26_keeps_cascade(pair):
    answer = pair.ask_v26()
    check(answer == "cascade", "%s: v2.6 says %s, the rule says cascade" % (pair.name, answer))


SAME_IN_EACH_CUT = {
    "other": ("S1-01 S1-07 S1-23 S1-54 S1-63 S1-68 S1-71 S1-76 S1-77 S1-96 S1-120 S1-123 S1-132 S1-150 S1-163 S1-200"
              " S1-202 S1-215 S1-220 S1-225 S1-230 S1-89 S1-91 S1-250 S1-270 S1-290 S1-100"
              " S1-401 S1-420 S1-430 S1-440 S1-450 S1-451 S1-452 S1-454 S1-455 S1-460 S1-470 S1-471" + BESIDE_OTHER),
    "cascade": ("S2-01 S2-03 S2-04 S2-12 S2-20 S2-24 S2-25 S2-26 S2-28 S2-40 S2-41 S2-46 S2-47 S2-48 S2-52 S2-53 S2-55"
                " S2-56 S2-62 S2-64 S2-70 S2-81 S2-85"
                " S2-411 S2-432 S2-450 S2-451 S2-452 S2-453 S2-454 S2-455 S2-470 S2-480" + BESIDE_CASCADE)}


def _cuts(word, table):
    for case in SAME_IN_EACH_CUT[word].split():
        for pair in table.values():
            if pair.case == case:
                for cut in CUTS:
                    yield pytest.param(pair, cut, id="%s-%s" % (pair.name, cut))


@pytest.mark.parametrize("pair, cut", _cuts("other", OTHER))
def test_s1_the_cut_does_not_matter(pair, cut):
    answer = pair.ask_v26(cut)
    check(answer == "other", "%s: cut as %s v2.6 says %s, the rule says other" % (pair.name, cut, answer))


@pytest.mark.parametrize("pair, cut", _cuts("cascade", CASCADE))
def test_s2_the_cut_does_not_matter(pair, cut):
    answer = pair.ask_v26(cut)
    check(answer == "cascade", "%s: cut as %s v2.6 says %s, the rule says cascade" % (pair.name, cut, answer))


@pytest.mark.parametrize("k", ALL_K)
def test_s1_330_a_very_long_sum_gives_an_answer(k):
    """Whether Python can parse such a file is not said here; that an answer comes is."""
    more = dict(head=HEAD, above="LONG = " + "1 + " * 3000 + "1\n", below="", tail=TAIL, path=PATH, parses=True, crlf=False,
                old_parses=True)
    pair = Pair("S1-330", k, OK_OLD + "\n", ok(k) + "\n", "shown", DECLARED, **more)
    answer = pair.ask_v26()
    check(answer in ("cascade", "other"), "S1-330: v2.6 says %s, that is no word for an edit" % (answer,))


# ---- S3: what v2.5 answers, measured on the program before v2.6 came ----
# The pairs of S1 that v2.5 calls cascade and the pairs of S2 that it calls other, with their K. All other pairs of S1
# are "other" and all other pairs of S2 "cascade".
V25_CASCADE = {"S1-%s" % number: ks for ks, numbers in {
    "0": "01 02 03 04 05 06 07 08 09 10 11 12 13 14 15 53 62 67 69 80 207 208 209 217 480 481 482 483"
         " 650 651 652 654 655 656 658 659 660 662 663 664 666 667 668 670 671 672 681",
    "124": "23 24 31 32 33 34 35 48 252 253 254 255 260 261 262 441",
    "0124": "20 21 22 38 55 56 57 58 59 63 68 89 117 118 120 121 122 123 124 125 126 127 128 129 130 132 140 141 142 143"
            " 150 151 152 153 154 155 156 157 160 161 162 163 164 200 201 202 203 204 205 206 210 215 216"
            " 220 221 222 223 224 225 230 231 232 233 234 235 240 250 251 270 271 272 273 274 275 276"
            " 290 291 292 293 294 295 296 300 301 302 303 304 305 306 307 310 311 312 313 314 315 316 317"
            " 320 321 322 323 324 325 326 327 400 401 402 403 404 405 407 411 412 420 421 422 430 431 432"
            " 433 434 440 443 450 451 452 453 454 455 456 470 471 472 500 501 503 506 507 510 511 513 515 520 522 523"
            " 530 531 532 533 534 535 536 537 540 541 542 543 544 545 546 547 548 550 551 552 553"
            " 600 601 602 603 604 605 606 607 608 609 610 620 621 622 623 624 625 626 627 628 629 635 636"
            " 640 641 642 643 644 645 646 647 648 649 680 690 691 692 693"}.items() for number in numbers.split()}
V25_OTHER = dict.fromkeys(("S2-34", "S2-650", "S2-656", "S2-662", "S2-668", "S2-674", "S2-680", "S2-690"), "124")


def v25_word(pair):
    if pair.name in OTHER:
        return "cascade" if str(pair.k) in V25_CASCADE.get(pair.case, "") else "other"
    return "other" if str(pair.k) in V25_OTHER.get(pair.case, "") else "cascade"


@pytest.mark.parametrize("pair", _sorted(OTHER, CASCADE))
def test_s3_v25_answers_as_before(pair):
    answer, word = pair.ask(checkpoint().classify_v25), v25_word(pair)
    check(answer == word, "%s: v2.5 says %s, it said %s before" % (pair.name, answer, word))


@pytest.mark.parametrize("name", ["%s-k%d" % (c, k) for c in ("S1-01", "S2-20", "S2-40") for k in ALL_K])
def test_s2_asking_v26_leaves_v25_and_the_context_alone(name):
    pair = OTHER.get(name) or CASCADE.get(name)
    v26, v25 = held("classify_v26", name), checkpoint().classify_v25
    ctx = pair.context()
    kept = copy.deepcopy(ctx)
    before = pair.ask(v25, ctx)
    pair.ask(v26, ctx)
    check(ctx == kept, "%s: v2.6 changed the context" % name)
    check(pair.ask(v25, ctx) == before, "%s: v2.5 answers otherwise after v2.6 was asked" % name)


# ---- S4: the slot border ----

HOME = "architecture/chain-checkpoint/hunk-classes/"
AUTHORITY = "architecture/made-up-authority.json"
FOREIGN = "FOREIGN"


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def rule_digest(rule, case):
    if rule == FOREIGN:
        return _digest(b"a rule that nobody holds")
    return held("RULE_%s_SHA256" % rule, case)


def attached(case, slot, rule, pair, recorded="cascade", name=None, bend=None):
    """The authority with its class record attached, as the program gives it back, for one edit."""
    k = pair.k
    side = {"authorityPath": AUTHORITY,
            "hunkClassVocabulary": ["bridge", "cascade", "other", "record", "register"],
            "hunkClassRuleSha256": rule_digest(rule, case),
            "hunkClassContext": {"newPacket": NEW_ID, "prevValidator": "scripts/before_validator.py",
                                 "prevTest": "tests/before_test.py", "steps": [1, 1 + k], "countPairs": []},
            "classes": {PATH: [recorded]},
            "outcomeStatements": []}
    if bend:
        bend(side)
    file_name = HOME + (name or "%d.json" % slot)
    digest = _digest(json.dumps(side, sort_keys=True).encode())
    authority = {
        "authorityPacket": NEW_ID,
        "baselinePackets": {"HOS-BASE-%d" % i: {} for i in range(5)},
        "productPackets": {p: {} for p in PRODUCTS[:k]},
        "newFiles": {file_name: digest},
        "changedFiles": {PATH: {
            "beforeSha256": _digest(pair.old), "afterSha256": _digest(pair.new),
            "reverseHunks": [{"at": pair.at, "removeBase64": base64.b64encode(pair.remove).decode(),
                              "insertBase64": base64.b64encode(pair.insert).decode()}]}}}
    return authority, checkpoint().attach_classes(AUTHORITY, authority, {file_name: (digest, side)}, slot)


def reasons_of(answer):
    """The reason of attach_classes and the reason of bind_context."""
    return answer.get("hunkClassBinding"), checkpoint().bind_context(AUTHORITY, answer)


def is_sound(case, slot, rule, pair):
    given, answer = attached(case, slot, rule, pair)
    first, second = reasons_of(answer)
    check("hunkClassBinding" not in answer, "%s: slot %d with %s must be sound, attach_classes says: %s"
          % (case, slot, rule, first))
    check(second is None, "%s: slot %d with %s must be sound, bind_context says: %s" % (case, slot, rule, second))
    check(all(answer.get(key) == given[key] for key in ("authorityPacket", "baselinePackets", "productPackets",
                                                        "newFiles")) and set(answer["changedFiles"]) == {PATH},
          "%s: attach_classes does not give the authority back" % case)


def is_not_sound(case, slot, rule, pair, either=False, **more):
    first, second = reasons_of(attached(case, slot, rule, pair, **more)[1])
    reason = first or second if either else first
    check(isinstance(reason, str) and reason.strip(),
          "%s: slot %d with %s must not be sound, and no reason was given" % (case, slot, rule))


SOUND = [("S4-01", 323, "V26"), ("S4-02", 324, "V26"), ("S4-03", 400, "V26"), ("S4-09", 322, "V25"),
         ("S4-10", 288, "V25"), ("S4-26", 287, "V24"), ("S4-27", 286, "V24")]
NOT_SOUND = [("S4-04", 323, "V25"), ("S4-05", 324, "V25"), ("S4-06", 400, "V25"), ("S4-07", 323, "V24"),
             ("S4-08", 400, "V24"), ("S4-11", 322, "V26"), ("S4-12", 288, "V26"), ("S4-13", 322, "V24"),
             ("S4-14", 288, "V24"), ("S4-15", 287, "V25"), ("S4-16", 287, "V26")] + [
             ("S4-17", slot, FOREIGN) for slot in (288, 322, 323, 324, 400)]


def _rows(rows):
    return [pytest.param(*row, id="%s-%d" % row[:2]) for row in rows]


@pytest.mark.parametrize("case, slot, rule", _rows(SOUND))
def test_s4_the_rule_of_the_slot_is_sound(case, slot, rule):
    is_sound(case, slot, rule, CASCADE["S2-20-k1"])


@pytest.mark.parametrize("k", ALL_K)
def test_s4_25_v26_is_sound_for_each_k(k):
    is_sound("S4-25-k%d" % k, 323, "V26", CASCADE["S2-20-k%d" % k])


@pytest.mark.parametrize("case, slot, rule", _rows(NOT_SOUND))
def test_s4_another_rule_is_not_sound(case, slot, rule):
    is_not_sound(case, slot, rule, CASCADE["S2-20-k1"])


def _older_form(side):
    """The members and the context keys that a record had before v2.4."""
    side.pop("outcomeStatements")
    side["hunkClassContext"].pop("countPairs")


@pytest.mark.parametrize("slot", [287, 288, 322, 323, 400])
def test_s4_28_foreign_digest_in_the_older_form(slot):
    is_not_sound("S4-28", slot, FOREIGN, CASCADE["S2-20-k1"], either=slot < 288, bend=_older_form)


def test_s4_18_foreign_digest_before_the_older_border():
    is_not_sound("S4-18", 287, FOREIGN, CASCADE["S2-20-k1"], either=True)


@pytest.mark.parametrize("case, slot, rule, name", [
    pytest.param("S4-19", 323, "V26", "324.json", id="S4-19"),
    pytest.param("S4-20", 322, "V25", "323.json", id="S4-20")])
def test_s4_a_wrong_file_name_is_not_sound(case, slot, rule, name):
    is_not_sound(case, slot, rule, CASCADE["S2-20-k1"], name=name)


BENDS = {"S4-21": lambda side: side.update(surplus=1),
         "S4-22": lambda side: side.pop("outcomeStatements"),
         "S4-23": lambda side: side.update(hunkClassVocabulary=["bridge", "cascade", "mechanical", "other"]),
         "S4-24": lambda side: side["hunkClassContext"].pop("countPairs")}


@pytest.mark.parametrize("slot, rule", [pytest.param(322, "V25", id="322"), pytest.param(323, "V26", id="323")])
@pytest.mark.parametrize("case", sorted(BENDS))
def test_s4_v26_has_the_same_members_words_and_keys(case, slot, rule):
    pair = CASCADE["S2-20-k1"]
    is_sound(case, slot, rule, pair)
    is_not_sound(case, slot, rule, pair, either=True, bend=BENDS[case])


JUST_CASCADE, BOTH = frozenset({"cascade"}), frozenset({"cascade", "other"})
JUDGED = [("S4-30", 322, "V25", "S1-120", "cascade", JUST_CASCADE, True),
          ("S4-31", 323, "V26", "S1-120", "cascade", JUST_CASCADE, False),
          ("S4-32", 323, "V26", "S1-120", "other", BOTH, True),
          ("S4-33", 323, "V26", "S1-120", "other", JUST_CASCADE, False),
          ("S4-34", 323, "V26", "S2-20", "cascade", JUST_CASCADE, True),
          ("S4-35", 322, "V25", "S2-20", "cascade", JUST_CASCADE, True),
          ("S4-36", 323, "V26", "S2-20", "other", BOTH, False),
          ("S4-37", 322, "V25", "S1-01", "cascade", JUST_CASCADE, True),
          ("S4-38", 323, "V26", "S1-01", "cascade", JUST_CASCADE, False),
          ("S4-39", 400, "V26", "S1-120", "cascade", JUST_CASCADE, False)]


def _judged():
    for case, slot, rule, of, recorded, taken, back in JUDGED:
        for k in ALL_K:
            pair = OTHER.get("%s-k%d" % (of, k)) or CASCADE.get("%s-k%d" % (of, k))
            if case == "S4-37" and v25_word(pair) != "cascade":
                continue          # v2.5 does not call the edit mechanical at this K
            name = "%s-k%d" % (case, k)
            yield pytest.param(name, slot, rule, pair, recorded, taken, back, id=name)


@pytest.mark.parametrize("case, slot, rule, pair, recorded, taken, back", _judged())
def test_s4_the_rule_that_is_named_judges(case, slot, rule, pair, recorded, taken, back):
    answer = attached(case, slot, rule, pair, recorded=recorded)[1]
    check("hunkClassBinding" not in answer, "%s: the record at slot %d must be sound, attach_classes says: %s"
          % (case, slot, answer.get("hunkClassBinding")))
    result = checkpoint().rebuild(PATH, pair.new, [(1, AUTHORITY, answer)], taken)
    if back:
        check(result[0] == pair.old and not result[2],
              "%s: the edit must be taken back at slot %d: %s" % (case, slot, result[2]))
    else:
        check(result[2], "%s: the edit recorded as %s must not be taken back at slot %d" % (case, recorded, slot))


# ---- S5: one test counts once ----

NODES = {"A": "tests/test_a.py::test_one", "B": "tests/test_b.py::test_two", "D": "tests/test_d.py::test_three",
         "p": "tests/test_a.py::test_one[a]", "q": "tests/test_a.py::test_one[b]",
         "f": "tests/test_a.py::test_same", "g": "tests/test_b.py::test_same"}
MARK = "PYTEST_DIAGNOSTIC="


def stream(plan):
    """One line for each letter of the plan. A letter of NODES: that test has passed. E: the end of the session.
    X: a line that is no record. x: a PASSED record of A with two times in place of three.
    n: A's PASSED record without the mark at the start of its line."""
    lines, seq, passed = [], 0, 0
    for letter in plan:
        if letter == "X":
            lines.append(MARK + "{broken")
            continue
        sound = letter in NODES or letter == "E"
        if letter == "E":
            body = {"event": "SESSION_END", "tUs": 1000 * (seq + 1), "exitCode": 0, "incomplete": False, "reasons": [],
                    "starts": 3 * passed, "ends": 3 * passed, "failed": 0, "skipped": 0, "dropped": 0}
        else:
            node = NODES.get(letter, NODES["A"])
            first = 1000 * (seq + 1)
            body = {"event": "PASSED", "node": _digest(node.encode()), "durationUs": [1, 2, 3],
                    "tUs": [first, first + 1, first + 2]}
            if letter == "x":
                body["durationUs"] = [1, 2]
        record = dict(body, v=3, seq=seq + 1)
        lines.append(("" if letter == "n" else MARK) + json.dumps(record, sort_keys=True))
        if sound:
            seq += 1
            passed += letter != "E"
    return ("\n".join(lines) + "\n").encode()


def summary(plan):
    return _load("pytest_diagnostics").summarize_nested(stream(plan))


def reasons_are(case, plan, wanted):
    answer = summary(plan)
    check(answer["incompleteReasons"] == wanted,
          "%s: the reasons are %s, the rule says %s" % (case, answer["incompleteReasons"], wanted))
    status = "INCOMPLETE" if wanted else "COMPLETE"
    check(answer["status"] == status, "%s: the status is %s, the rule says %s" % (case, answer["status"], status))


STREAMS = [("S5-01", "ABE", []), ("S5-02", "AE", []),
           ("S5-03", "AAE", ["REPEATED_TEST"]), ("S5-04", "ABAE", ["REPEATED_TEST"]),
           ("S5-05", "ABDAE", ["REPEATED_TEST"]), ("S5-06", "AAAE", ["REPEATED_TEST"]),
           ("S5-07", "ABABE", ["REPEATED_TEST"]),
           ("S5-08", "ABEA", ["AFTER_COMPLETION", "REPEATED_TEST"]),
           ("S5-09", "AA", ["NO_COMPLETION", "REPEATED_TEST"]),
           ("S5-10", "AXAE", ["MALFORMED_RECORD", "REPEATED_TEST"]),
           ("S5-11", "AxE", ["MALFORMED_RECORD"]), ("S5-12", "xAE", ["MALFORMED_RECORD"]),
           ("S5-13", "AxxE", ["MALFORMED_RECORD"]),
           ("S5-15", "pqE", []), ("S5-16", "fgE", []), ("S5-18", "AnE", [])]


@pytest.mark.parametrize("case, plan, wanted", [pytest.param(*row, id=row[0]) for row in STREAMS])
def test_s5_the_reasons_of_a_stream(case, plan, wanted):
    reasons_are(case, plan, wanted)


@pytest.mark.parametrize("plan, passed", [pytest.param("AAE", 2, id="S5-14-two"), pytest.param("ABAE", 3, id="S5-14-between"),
                                          pytest.param("AAAE", 3, id="S5-14-three")])
def test_s5_14_the_counts_are_not_corrected(plan, passed):
    answer = summary(plan)
    check((answer["passedTests"], answer["ends"]) == (passed, 3 * passed),
          "S5-14: passedTests and ends are %s and %s, the rule says %d and %d"
          % (answer["passedTests"], answer["ends"], passed, 3 * passed))


def test_s5_17_two_streams_are_not_one():
    reasons_are("S5-17, first call", "AE", [])
    reasons_are("S5-17, second call", "AE", [])


# ---- S6 and S7: programs that run in a process of their own ----
#
# S6  a session of pytest without the reader of the chain checkpoint: sentences P1 to P4
# S7  a packet runner that never waits for a pipe: sentences Q1 to Q5
#
# Each case builds a small tree of its own and starts the program there. The bytes come from _subject alone.
import importlib
import os
import re
import shlex
import signal
import subprocess
import sys
import xml.etree.ElementTree

_S67_TREE = Path(__file__).resolve().parents[1]
_S6_LIMIT = 60
_S7_LIMIT = 15


@functools.lru_cache(maxsize=None)
def _subject(path):
    """The bytes of a program as this slot has them. Only a tree without the head is read by hand."""
    if not os.path.lexists(_S67_TREE / "scripts" / "validate_met_perf_055.py"):
        return (_S67_TREE / path).read_bytes()
    sys.path.insert(0, str(_S67_TREE))
    try:
        return importlib.import_module("scripts.validate_met_perf_055")._verified(path)
    finally:
        sys.path.remove(str(_S67_TREE))


def _s67_start(argv, folder, environment, limit):
    """Exit code, output and error output; the code is None if the limit came first. Nothing stays behind."""
    out, err = folder / "out.txt", folder / "err.txt"
    with out.open("wb") as out_file, err.open("wb") as err_file:
        process = subprocess.Popen(argv, cwd=folder, env=environment, stdin=subprocess.DEVNULL, stdout=out_file,
                                   stderr=err_file, start_new_session=True)
        try:
            code = process.wait(timeout=limit)
        except subprocess.TimeoutExpired:
            code = None
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            process.wait()
    return code, out.read_text("utf-8", "replace"), err.read_text("utf-8", "replace")


# ---- S6 ----

_S6_VARIABLE = "PLANEON_PARALLEL_SUITE_SERIAL"
_S6_TRACE = """from pathlib import Path


def leave(word):
    with (Path(__file__).resolve().parents[1] / "trace.txt").open("a") as stream:
        stream.write(word + chr(10))


leave("loaded")
"""
_S6_READERS = {
    "sound": _S6_TRACE + """

class Reader:
    def __init__(self):
        leave("made")

    def start(self):
        leave("started")

    def report(self, nodeid, when, outcome, duration):
        leave("told")

    def finish(self):
        leave("finished")
        return "chain-checkpoint shadow: made up", {"made": "up"}
""",
    "raises": _S6_TRACE + "raise RuntimeError('a made-up reader that does not load')\n",
    "unparsable": "def broken(:\n",
    "missing": None,
}
# The starter notes it if Python is asked to compile the reader: a reader that cannot be parsed leaves no trace itself.
_S6_STARTER = """import os
import sys

TRACE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "trace.txt")


def look(event, arguments):
    if event == "compile" and os.fsdecode(arguments[1] or "").endswith("chain_checkpoint.py"):
        with open(TRACE, "a") as stream:
            stream.write("compiled" + chr(10))


sys.addaudithook(look)
import pytest
raise SystemExit(pytest.main(sys.argv[1:]))
"""
_S6_PASS = "def test_%s():\n    pass\n\n\n"
_S6_ONE = _S6_PASS % "zebra" + _S6_PASS % "apple"
# name: the second test file, the results in their order, the exit code of pytest
_S6_PLANS = {
    "pass": (_S6_PASS % "last", ["zebra passed", "apple passed", "last passed"], 0),
    "fail": ("def test_bad():\n    assert 1 == 2\n\n\n" + _S6_PASS % "last",
             ["zebra passed", "apple passed", "bad failure", "last passed"], 1),
    "skip": ("import pytest\n\n\ndef test_left():\n    pytest.skip('made up')\n\n\n" + _S6_PASS % "last",
             ["zebra passed", "apple passed", "left skipped", "last passed"], 0),
    "uncollected": ("import no_such_module_of_a_made_up_name\n", None, 2),
    "none": (None, [], 5),
}


def _s6_results(path):
    rows = []
    for case in xml.etree.ElementTree.parse(path).iter("testcase"):
        words = [child.tag for child in case if child.tag in ("failure", "error", "skipped")] or ["passed"]
        rows.append(" ".join([case.get("name").removeprefix("test_"), *words]))
    return rows


class _S6Session:
    def __init__(self, folder, reader, plan, value):
        self.name = "reader %s, tests %s, variable %s" % (reader, plan, "not set" if value is None else repr(value))
        second, self.wanted, self.wanted_code = _S6_PLANS[plan]
        files = {"conftest.py": _subject("conftest.py"),
                 "ci/pytest_diagnostics.py": _subject("ci/pytest_diagnostics.py"),
                 "pytest.ini": b"[pytest]\n", "start.py": _S6_STARTER.encode(),
                 "tests/test_one.py": b"VALUE = 1\n" if second is None else _S6_ONE.encode(),
                 "tests/test_two.py": (second or "VALUE = 2\n").encode()}
        if _S6_READERS[reader] is not None:
            files["ci/chain_checkpoint.py"] = _S6_READERS[reader].encode()
        for name, raw in files.items():
            (folder / name).parent.mkdir(exist_ok=True)
            (folder / name).write_bytes(raw)
        environment = {"PATH": os.defpath, "HOME": str(folder), "TMPDIR": str(folder),
                       "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
        if value is not None:
            environment[_S6_VARIABLE] = value
        self.code, self.out, self.err = _s67_start(
            [sys.executable, "-I", "-B", "start.py", "-p", "no:cacheprovider", "--junitxml=results.xml", "tests"],
            folder, environment, _S6_LIMIT)
        if self.code is None:
            pytest.fail("%s: the session did not end within %d seconds" % (self.name, _S6_LIMIT), pytrace=False)
        trace, results = folder / "trace.txt", folder / "results.xml"
        self.trace = trace.read_text().split() if trace.exists() else []
        self.results = _s6_results(results) if results.exists() else None

    def lines(self, start):
        return [line for line in (self.out + "\n" + self.err).splitlines() if line.startswith(start)]

    def told(self):
        return "\n%s\n%s" % (self.out[-1500:], self.err[-1500:])


@pytest.fixture(scope="module")
def s6_session(tmp_path_factory):
    """Each session runs once and is judged by several cases."""
    held_sessions = {}

    def session(reader, plan, value):
        key = (reader, plan, value)
        if key not in held_sessions:
            held_sessions[key] = _S6Session(tmp_path_factory.mktemp("s6"), reader, plan, value)
        return held_sessions[key]
    return session


_S6_VALUES = {"not-set": None, "one": "1", "empty": "", "zero": "0"}
_S6_ROWS = [pytest.param(reader, _S6_VALUES[word], id=reader + "-" + word) for reader, words in (
    ("sound", ("not-set", "one", "empty", "zero")), ("raises", ("not-set", "one")),
    ("unparsable", ("not-set", "one")), ("missing", ("not-set", "one"))) for word in words]
_S6_TWO = [pytest.param(None, id="not-set"), pytest.param("1", id="one")]


@pytest.mark.parametrize("reader, value", _S6_ROWS)
def test_s6_p1_no_line_of_the_reader(s6_session, reader, value):
    seen = s6_session(reader, "pass", value)
    lines = seen.lines("chain-checkpoint shadow")
    check(not lines, "P1, %s: the session prints %r" % (seen.name, lines))


@pytest.mark.parametrize("reader, value", _S6_ROWS)
def test_s6_p2_the_reader_is_not_loaded(s6_session, reader, value):
    seen = s6_session(reader, "pass", value)
    check(not seen.trace, "P2, %s: the reader left the trace %s" % (seen.name, " ".join(seen.trace)))
    check((seen.code, seen.results) == (seen.wanted_code, seen.wanted),
          "P2, %s: the session ends with %s and %s%s" % (seen.name, seen.code, seen.results, seen.told()))


@pytest.mark.parametrize("plan", sorted(_S6_PLANS))
def test_s6_p3_the_variable_changes_no_result(s6_session, plan):
    values = list(_S6_VALUES.values()) if plan == "pass" else [None, "1"]
    first, *others = [s6_session("sound", plan, value) for value in values]
    check(first.results is not None and first.code == first.wanted_code,
          "P3, %s: exit code %s, not %d%s" % (first.name, first.code, first.wanted_code, first.told()))
    check(first.wanted is None or first.results == first.wanted,
          "P3, %s: the results are %s, not %s" % (first.name, first.results, first.wanted))
    for other in others:
        check((other.code, other.results) == (first.code, first.results),
              "P3: %s gives %s and %s, but %s gives %s and %s"
              % (first.name, first.code, first.results, other.name, other.code, other.results))


@pytest.mark.parametrize("value", _S6_TWO)
@pytest.mark.parametrize("plan", ["pass", "fail", "skip"])
def test_s6_p4_the_diagnostics_stay(s6_session, plan, value):
    seen = s6_session("sound", plan, value)
    check(any(line.startswith("PYTEST_DIAGNOSTIC=") for line in seen.err.splitlines()),
          "P4, %s: no line of the diagnostics on the standard error output%s" % (seen.name, seen.told()))


# ---- S7 ----

# What a made-up command does. It is started by the made-up uv and make and by the made-up canary; plan.json says
# what each name has to do. Whatever waits here gives up by itself.
_S7_ACTOR = """import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLAN = json.loads((HERE / "plan.json").read_text())
PACKET = Path(PLAN["packet"])
NAME = Path(sys.argv[-1]).stem.removeprefix("validate_")


def note(log):
    with (HERE / log).open("a") as stream:
        stream.write(NAME + chr(10))


def put(kind):
    new = HERE / "new"
    if kind == "pipe":
        os.mkfifo(new)
    elif kind == "writer":
        new = HERE / "held"
    elif kind == "folder":
        PACKET.unlink()
        new.mkdir()
    elif kind == "device":
        os.symlink("/dev", new)
        os.replace(new, PACKET.parent)
        return
    elif kind == "link":
        os.mkfifo(HERE / "far")
        os.symlink(HERE / "far", new)
    elif kind == "loop":
        os.symlink(PACKET, new)
    elif kind == "gone":
        PACKET.unlink()
        return
    elif kind == "same":
        new.write_bytes(PACKET.read_bytes())
    elif kind == "other":
        new.write_bytes(PACKET.read_bytes() + b"# one line more" + bytes([10]))
    else:
        raise SystemExit("no such kind: " + kind)
    os.replace(new, PACKET)


def wait(ready, seconds):
    end = time.monotonic() + seconds
    while not ready():
        if time.monotonic() > end:
            return False
        time.sleep(0.02)
    return True


note("started.txt")
for word, value in PLAN["steps"].get(NAME, []):
    if word == "put":
        put(value)
    elif word == "mark":
        (HERE / value).touch()
    elif word == "wait":
        if not wait((HERE / value).exists, 8):
            raise SystemExit("nobody made " + value)
    elif word == "until refused":
        if wait(lambda: b" refused: " in (HERE / "out.txt").read_bytes(), 5):
            (HERE / value).touch()
    elif word == "say":
        print(value, flush=True)
    else:
        raise SystemExit("no such step: " + word)
note("ended.txt")
"""
_S7_CANARY = """import runpy
import sys

sys.argv = ["act.py", "canary"]
runpy.run_path(%r, run_name="__main__")
"""
_S7_OFFLINE = {"UV_OFFLINE": "1", "UV_FROZEN": "1", "UV_NO_SYNC": "1"}
_S7_EXECUTION = {
    "wrapperArgv": ["./ci/verify-offline.sh"], "packetPathEnvironment": "HARNESS_TASK_PACKET",
    "packetPathMode": "HASH_PINNED_READ_ONCE_NO_CHILD_PATH", "commandTransport": "ARGV_ARRAY_V1",
    "isolation": "OS_ENFORCED_DENY_ALL_OUTBOUND", "sessionScope": "SINGLE_PROCESS_TREE",
    "prefetchOutsideSession": False, "offlineEnvironment": _S7_OFFLINE}
_S7_PHASE = "offline-acceptance"
_S7_PREFETCH = "prefetch-local-cache-only"


def _s7_alone(name):
    return ["uv", "run", "--offline", "--frozen", "--no-sync", "python", "scripts/%s.py" % name]


def _s7_lane(name):
    return _s7_alone("validate_" + name)


class _S7Run:
    """One run of the runner. `first` is put into the packet's place before the start."""

    def __init__(self, case, folder, commands, steps=None, first=None, prefetch=False, padding=0):
        self.case, steps = case, dict(steps or {}, first=[["put", first]] if first else [])
        kinds = {value for row in steps.values() for word, value in row if word == "put"}
        for name in ("ci", "bin", "place"):
            (folder / name).mkdir()
        packet = folder / "place" / "packet.yaml"
        if "device" in kinds:
            # Nobody but root makes a device: the packet has the name of one, and the folder's link turns to /dev.
            os.symlink(folder / "place", folder / "box")
            packet = folder / "box" / "null"
        # The padding stands in front, so a runner that reads just a part of a large packet misses its commands.
        raw = b"# made up\n" * padding + "".join("%s: %s\n" % (field, json.dumps(value)) for field, value in (
            ("offlineExecution", _S7_EXECUTION), ("prefetchCommands", [["make", "prefetch"]] if prefetch else []),
            ("offlineAcceptanceCommands", commands))).encode()
        packet.write_bytes(raw)
        actor = folder / "act.py"
        actor.write_text(_S7_ACTOR)
        (folder / "plan.json").write_text(json.dumps({"packet": str(packet), "steps": steps}))
        (folder / "ci" / "run_packet_argv.py").write_bytes(_subject("ci/run_packet_argv.py"))
        (folder / "ci" / "network_canary.py").write_text(_S7_CANARY % str(actor))
        for name in ("uv", "make"):
            tool = folder / "bin" / name
            tool.write_text("#!/bin/sh\nexec %s -I -B %s \"$@\"\n"
                            % (shlex.quote(sys.executable), shlex.quote(str(actor))))
            tool.chmod(0o755)
        environment = dict(_S7_OFFLINE, PATH="%s:/usr/bin:/bin" % (folder / "bin"), HOME=str(folder),
                           TMPDIR=str(folder), HARNESS_OFFLINE_ENFORCED="1", HARNESS_OFFLINE_SESSION_ID="made-up",
                           HARNESS_TASK_PACKET=str(packet))
        writer = None
        try:
            if "writer" in kinds:
                # Open for both ways: that never waits, and the pipe has a writer until the run is over. The packet's
                # own bytes lie in it, so whoever reads the pipe finds nothing changed and then waits for more.
                os.mkfifo(folder / "held")
                writer = os.open(folder / "held", os.O_RDWR | os.O_NONBLOCK)
                os.write(writer, raw)
            if first:
                subprocess.run([sys.executable, "-I", "-B", str(actor), "first"], check=True, timeout=_S7_LIMIT)
                (folder / "started.txt").unlink()
                (folder / "ended.txt").unlink()
            self.code, self.out, self.err = _s67_start([sys.executable, "-I", "-B", "ci/run_packet_argv.py"], folder,
                                                       environment, _S7_LIMIT)
        finally:
            if writer is not None:
                os.close(writer)
        self.folder = folder
        self.started, self.ended = [self._log(name) for name in ("started.txt", "ended.txt")]
        if self.code is None:
            pytest.fail("%s: the runner did not end by itself within %d seconds%s"
                        % (case, _S7_LIMIT, self.told()), pytrace=False)

    def _log(self, name):
        path = self.folder / name
        return [word for word in path.read_text().split() if word != "canary"] if path.exists() else []

    def told(self):
        return "\n%s\n%s" % (self.out[-1500:], self.err[-1500:])

    def numbers(self, word, phase=_S7_PHASE):
        """The numbers of the lines `PHASE WORD: N ...`."""
        return [int(n) for n in re.findall(r"(?m)^%s %s: (\d+)\b" % (re.escape(phase), word), self.out)]

    def must(self, ok, message):
        check(ok, "%s: %s%s" % (self.case, message, "" if ok else self.told()))

    def nothing_started(self):
        self.must(self.code == 2, "the exit code is %s, not 2" % self.code)
        self.must(not self.started, "started, but nothing may start: %s" % self.started)
        self.must(not re.search(r"(?m)^\S+ start: ", self.out), "a line says that a command starts")

    def refused(self, started, phase=_S7_PHASE):
        """The packet counts as changed; just the commands `started` ran, each to its end, and each is printed."""
        self.must(self.code == 2, "the exit code is %s, not 2" % self.code)
        self.must(sorted(self.started) == sorted(started), "started: %s, not %s" % (self.started, started))
        self.must(sorted(self.ended) == sorted(started), "ended by themselves: %s, not %s" % (self.ended, started))
        numbers = [int(n) for n in re.findall(r"(?m)^%s refused: (\d+) PacketChanged$" % re.escape(phase), self.out)]
        self.must(numbers, "no line `refused: N PacketChanged`")
        ends = self.numbers("end", phase)
        self.must(sorted(ends) == list(range(1, len(started) + 1)), "the lines `end:` are for %s" % ends)
        self.must(set(numbers) <= set(ends), "refused: %s, but ended: %s" % (numbers, ends))
        self.must(re.search(r"(?m)^%s stopped: .*\bPacketTransportError\b" % re.escape(phase), self.out),
                  "no line `stopped:` that names PacketTransportError")
        return numbers

    def went_well(self, names):
        self.must(self.code == 0, "the exit code is %s, not 0" % self.code)
        self.must((sorted(self.started), sorted(self.ended)) == (sorted(names), sorted(names)),
                  "started %s and ended %s, not %s" % (self.started, self.ended, names))
        self.must(" refused: " not in self.out and " stopped: " not in self.out, "a sound run is refused")


_S7_KINDS = ["pipe", "writer", "folder", "device"]


@pytest.mark.parametrize("when", ["start", "command"])
@pytest.mark.parametrize("kind", ["link", "loop", "gone"])
def test_s7_q1_the_runner_ends_by_itself(tmp_path, kind, when):
    # Only the end is asked for here, and _S7Run fails if it does not come.
    case = "Q1, %s, %s" % (kind, when)
    if when == "start":
        _S7Run(case, tmp_path, [_s7_alone("a")], first=kind)
    else:
        run = _S7Run(case, tmp_path, [_s7_alone("a"), _s7_alone("b")], {"a": [["put", kind]]})
        run.must("a" in run.ended, "the made-up command did not do its work")


@pytest.mark.parametrize("kind", _S7_KINDS)
def test_s7_q2_refused_at_the_start(tmp_path, kind):
    _S7Run("Q2, " + kind, tmp_path, [_s7_alone("a"), _s7_lane("b")], first=kind).nothing_started()


@pytest.mark.parametrize("kind", _S7_KINDS)
def test_s7_q3_refused_after_a_command(tmp_path, kind):
    run = _S7Run("Q3, " + kind, tmp_path, [_s7_alone("a"), _s7_alone("b")], {"a": [["put", kind]]})
    run.refused(["a"])


@pytest.mark.parametrize("commands", [pytest.param([_s7_lane("a"), _s7_alone("b")], id="lane-then-alone"),
                                      pytest.param([_s7_alone("a"), _s7_lane("b")], id="alone-then-lane"),
                                      pytest.param([_s7_lane("a")], id="the-last-one")])
def test_s7_q3_a_pipe_after_each_form(tmp_path, commands):
    _S7Run("Q3, pipe, forms", tmp_path, commands, {"a": [["put", "pipe"]]}).refused(["a"])


def test_s7_q3_a_pipe_in_the_first_phase(tmp_path):
    run = _S7Run("Q3, pipe, prefetch", tmp_path, [_s7_alone("a")], {"prefetch": [["put", "pipe"]]}, prefetch=True)
    run.refused(["prefetch"], _S7_PREFETCH)
    run.must(not run.numbers("start"), "the second phase starts a command")


@pytest.mark.parametrize("kind", ["pipe", "folder"])
def test_s7_q3_the_command_beside_it_ends_by_itself(tmp_path, kind):
    run = _S7Run("Q3, beside, " + kind, tmp_path, [_s7_lane("a"), _s7_lane("b"), _s7_alone("c")], {
        "a": [["wait", "b-runs"], ["put", kind]],
        "b": [["mark", "b-runs"], ["until refused", "b-saw-it"], ["say", "words of b"]]})
    numbers = run.refused(["a", "b"])
    run.must("\nwords of b\n" in run.out, "the output of the command beside it is not printed")
    run.must(2 not in numbers or not (tmp_path / "b-saw-it").exists(), "refused: 2, but 2 was still running")


def test_s7_q3_the_number_is_of_a_command_that_had_ended(tmp_path):
    run = _S7Run("Q3, still running", tmp_path, [_s7_lane("a"), _s7_lane("b"), _s7_alone("c")], {
        "a": [["wait", "b-runs"], ["put", "pipe"], ["mark", "changed"], ["until refused", "a-saw-it"],
              ["say", "words of a"]],
        "b": [["mark", "b-runs"], ["wait", "changed"]]})
    numbers = run.refused(["a", "b"])
    run.must("\nwords of a\n" in run.out, "the output of the command beside it is not printed")
    run.must(1 not in numbers or not (tmp_path / "a-saw-it").exists(), "refused: 1, but 1 was still running")


@pytest.mark.parametrize("kind", _S7_KINDS)
def test_s7_q4_refused_after_the_canary(tmp_path, kind):
    run = _S7Run("Q4, " + kind, tmp_path, [_s7_alone("a"), _s7_lane("b")], {"canary": [["put", kind]]})
    run.nothing_started()


@pytest.mark.parametrize("padding", [pytest.param(0, id="small"), pytest.param(40000, id="large")])
def test_s7_q5_a_sound_packet_ends_with_0(tmp_path, padding):
    run = _S7Run("Q5, sound", tmp_path, [_s7_lane("a"), _s7_lane("b"), _s7_alone("c")], prefetch=True, padding=padding)
    run.went_well(["prefetch", "a", "b", "c"])


@pytest.mark.parametrize("form", [pytest.param(_s7_alone, id="alone"), pytest.param(_s7_lane, id="lane")])
def test_s7_q5_another_file_with_the_same_bytes(tmp_path, form):
    run = _S7Run("Q5, same bytes", tmp_path, [form("a"), _s7_alone("b")], {"a": [["put", "same"]]})
    run.went_well(["a", "b"])


def test_s7_q5_another_file_with_other_bytes_is_refused_as_before(tmp_path):
    run = _S7Run("Q5, other bytes", tmp_path, [_s7_alone("a"), _s7_alone("b")], {"a": [["put", "other"]]})
    run.refused(["a"])


# ---- S8: the checks of each guest in the head of slot 323 ----
#
# Each function of the head takes the true value and refuses it, by ValueError, with one member changed. Without the
# head every case misses. All that S8 knows of a guest is its row in _S8_GUESTS: without the row its cases are gone.
# The closed list's two pairs hang on the row of _S8_PAIR's second packet; its single and the named exception hang on
# _S8_SINGLE's row. A packet is read in _s8_raw and nowhere else; plans, records and the closed list are the bytes that
# the head's _verified gives. One guest's id begins with its comparator's, so an id counts only as a whole.
import typing


class _S8Guest(typing.NamedTuple):
    name: str
    comparator: str  # the last of its predecessors
    predecessors: int  # how many it has
    plan: str
    item: int  # its number in the plan
    other: str  # one more packet of its repository, neither the guest nor the comparator


_S8_HEAD = "scripts.validate_met_perf_055"
_S8_OWN = "MET-PERF-055"
_S8_GUESTS = (
    _S8Guest("KN-TRANSPORT-001A", "KN-TRANSPORT-001", 1, "07-mas-harness-knowledge-plane.md", 9, "KN-DATA-002"),
    _S8Guest("CTRL-SQL-FIX-001", "CTRL-EXIT-001", 6, "04-mas-harness-control-plane.md", 21, "CTRL-STATUS-HONEST-001"),
    _S8Guest("TRUST-SQL-FIX-001", "TRUST-SAFE-OPA-001", 2, "09-mas-harness-trust-plane.md", 12,
             "TRUST-SAFE-ADOPT-PINS-001"),
)
_S8_PAIR = ("CTRL-INTEGRATE-001", "CTRL-SQL-FIX-001")  # two closed findings name both
_S8_SINGLE = "KN-TRANSPORT-001A"  # one closed finding names this guest
_S8_UNLISTED = 162  # ownership findings of the checkpoint that name no guest
# ---- the end of the table ----

# One whole entry of contracts in the head's own packet, as long as _S8_SINGLE has a row. Its line numbers can move.
_S8_FORM = "Named exception to two rules on main"
_S8_EXCEPTION = _S8_FORM + (
    ": schemas/task-packet.schema.json, line 21, and docs/READINESS_INDEX.md, lines 358 and 359, ask that a "
    "predecessor's source is merged and its evidence passes. KN-TRANSPORT-001A names KN-TRANSPORT-001, sha256 "
    "0fce77329d9675ca6344973768dfadd22c34fb6fde0f2ca4ba5ac3e1279133ab, and it is not merged and never will be: its "
    "prefetch command cannot pass the installed verifier, and KN-TRANSPORT-001A takes its place. No evidence of "
    "KN-TRANSPORT-001 is used or claimed. This is no form for later packets.")

_S8_NAMES = tuple(guest.name for guest in _S8_GUESTS)
_S8_PAIRED = _S8_PAIR[1] in _S8_NAMES
_S8_SINGLED = _S8_SINGLE in _S8_NAMES
_S8_CLOSED = _S8_PAIR * _S8_PAIRED + (_S8_SINGLE,) * _S8_SINGLED  # the packets of the closed list
_S8_NEAR = "".join(guest.comparator for guest in _S8_GUESTS if guest.name == _S8_SINGLE)
_S8_OWNED = "product packet %s may not share bootstrap-owned %s"
_S8_MANY = len(_S8_GUESTS) > 1
_S8_PLANS = "docs/repositories/"
_S8_OWN_PLAN = _S8_PLANS + "00-harness-engineering.md"
_S8_RULE = "architecture/chain-product-packets/rule.json"
_S8_RECORDS = tuple("architecture/chain-inheritance/" + name for name in ("base-tie.json", "decisions.md", "rule.json"))
_S8_LIST = "architecture/checkpoint-off-guest-pairs.json"
_S8_COMMANDS = "offlineAcceptanceCommands"
_S8_FORTY = re.compile("(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])")


@functools.lru_cache(maxsize=None)
def _s8_raw(name):
    """The bytes of a packet. Its file never changes after its slot."""
    return (_S67_TREE / "task-packets" / (name + ".yaml")).read_bytes()


@functools.lru_cache(maxsize=None)
def _s8_parsed(head, name):
    return head.safe_load(_s8_raw(name))


# ---- S8: how a value is changed ----

def _s8_other(text):
    """The text with another last character."""
    return text[:-1] + ("1" if text[-1:] == "0" else "0")


def _s8_put(value, *path):
    """A copy of the value; the last word of the path stands where the words before it lead."""
    value = copy.deepcopy(value)
    spot = value
    for key in path[:-2]:
        spot = spot[key]
    spot[path[-2]] = path[-1]
    return value


def _s8_without(value, *path):
    """A copy of the value without the member to which the path leads."""
    value = copy.deepcopy(value)
    spot = value
    for key in path[:-1]:
        spot = spot[key]
    del spot[path[-1]]
    return value


def _s8_swapped(rows):
    """The rows with two neighbours in the other order, once for each two of them."""
    rows = list(rows)
    return [rows[:at] + [rows[at + 1], rows[at]] + rows[at + 2:] for at in range(len(rows) - 1)]


def _s8_renamed(line, name, other):
    """The line with another id wherever this one stands as a whole."""
    return re.sub(rb"(?<![A-Za-z0-9-])%s(?![A-Za-z0-9])" % re.escape(name.encode()), other.encode(), line)


def _s8_bytes(raw, first=0, end=None):
    """The bytes with one changed: the first, the middle or the last from `first` to `end`."""
    end = len(raw) if end is None else end
    return [raw[:at] + bytes([raw[at] ^ 1]) + raw[at + 1:] for at in (first, (first + end) // 2, end - 1)]


# ---- S8: how a case speaks with the head ----

class _S8Case:
    """One function of the head in one case. Every miss names the case and the function."""

    def __init__(self, head, name):
        self.head, self.name = head, name

    def of(self, function):
        """The case is about this function."""
        self.name += ", " + function
        self.must(not isinstance(self.head, str), self.head)
        self.function = getattr(self.head, function, None)
        self.must(callable(self.function), "the head has no such function")
        return self

    def must(self, ok, what):
        check(ok, "%s: %s" % (self.name, what))

    def given(self, what, function, *values):
        """What a function gives that is only the way to the true value."""
        try:
            return function(*values)
        except Exception as error:
            self.must(False, "no true value, %s: %s: %.200s" % (what, type(error).__name__, error))

    def raw(self, name):
        return self.given("packet " + name, _s8_raw, name)

    def packet(self, name):
        return copy.deepcopy(self.given("packet " + name, _s8_parsed, self.head, name))

    def packets(self):
        """The head's own packet, the guests and their comparators."""
        names = [_S8_OWN] + [guest.name for guest in _S8_GUESTS] + [guest.comparator for guest in _S8_GUESTS]
        return {name: self.packet(name) for name in names}

    def verified(self, path):
        return self.given(path, lambda: self.head._verified(path))

    def listed(self):
        """The closed list, parsed, once it holds what the rows ask for."""
        record = self.given(_S8_LIST, json.loads, self.verified(_S8_LIST))

        def shape():
            pairs = [sorted(packet["id"] for packet in entry["packets"]) for entry in record["pairs"]]
            singles = [(entry["message"], [(packet["id"], packet["sha256"]) for packet in entry["packets"]])
                       for entry in record["singles"]]
            return record["closes"], pairs, singles

        single = []
        if _S8_SINGLED:
            digest = hashlib.sha256(self.raw(_S8_SINGLE)).hexdigest()
            single = [(_S8_OWNED % (_S8_SINGLE, "Makefile"), [(_S8_SINGLE, digest)])]
        pairs = [sorted(_S8_PAIR)] * 2 * _S8_PAIRED
        self.must(self.given(_S8_LIST, shape) == (len(pairs + single), pairs, single),
                  "no true value: the closed list has not the entries that hang on the rows of S8")
        return record

    def findings(self):
        """The texts that the closed list closes."""
        record = self.listed() if _S8_CLOSED else {"pairs": [], "singles": []}
        return [entry["message"] for entry in record["pairs"] + record["singles"]]

    def comparators(self):
        return copy.deepcopy(self.given("authority()", lambda: self.head.authority()["productComparators"]))

    def item(self, raw, number, name):
        """The lines of a plan and the place of the one line with this item. No number stands for any."""
        lines = raw.split(b"\n")
        form = re.compile(r"%s\. `%s[-`]" % (number or "[0-9]+", re.escape(name)))
        places = [at for at, line in enumerate(lines) if form.match(line.decode("utf-8", "replace"))]
        self.must(len(places) == 1, "no true value: %d items of the plan are %s" % (len(places), name))
        return lines, places[0]

    def judge(self, change, true, changes):
        """The function takes the true values and refuses each row of changed ones."""
        before = repr(true)  # unlike ==, it sees the order of the keys
        try:
            answer = self.function(*true)
        except Exception as error:
            self.must(False, "the true value is refused: %s: %.200s" % (type(error).__name__, error))
        self.must(answer is None, "a check returns nothing, this one gave %.80r" % (answer,))
        if change == "true":
            return
        rows = changes[change]()
        self.must(rows, "there is nothing to change")
        for count, row in enumerate(rows, 1):
            self.must(repr(row) != before, "change %d of %d changes nothing" % (count, len(rows)))
            try:
                self.function(*row)
            except ValueError:
                continue
            except Exception as error:
                self.must(False, "change %d of %d: %s and not ValueError: %.200s" % (count, len(rows),
                                                                                     type(error).__name__, error))
            self.must(False, "change %d of %d is not refused" % (count, len(rows)))


@pytest.fixture(scope="module")
def s8_head():
    """The head, or the words that say why there is none."""
    sys.path.insert(0, str(_S67_TREE))
    try:
        try:
            head = importlib.import_module(_S8_HEAD)
        except Exception as error:
            head = "the head %s cannot be imported: %s: %.200s" % (_S8_HEAD, type(error).__name__, error)
        yield head
    finally:
        sys.path.remove(str(_S67_TREE))


@pytest.fixture
def s8(s8_head, request):
    return _S8Case(s8_head, request.node.name)


def _s8_rows(*changes, **more):
    """One case for each guest and change; `more` has changes that only some of the guests have."""
    return [pytest.param(guest, change, id=guest.name + "-" + change) for guest in _S8_GUESTS
            for change in ("true",) + changes + tuple(word for word in more if more[word](guest))]


# ---- S8: each guest by itself ----

@pytest.mark.parametrize("guest, change", _s8_rows("byte"))
def test_s8_product_bytes(s8, guest, change):
    case = s8.of("check_product_bytes")
    raw = case.raw(guest.name)
    case.judge(change, (guest.name, raw), {"byte": lambda: [(guest.name, bad) for bad in _s8_bytes(raw)]})


@pytest.mark.parametrize("guest, change", _s8_rows("id", "repository", "branch", "predecessor", "path", "command",
                                                   "prefetch", "warm", "reuse", "base"))
def test_s8_product_facts(s8, guest, change):
    case = s8.of("check_product_facts")
    packet = case.packet(guest.name)

    def single(key):
        return lambda: [(guest.name, _s8_put(packet, key, _s8_other(packet[key])))]

    def each(key):
        return lambda: [(guest.name, _s8_put(packet, key, at, _s8_other(text))) for at, text in enumerate(packet[key])]

    def more(key, *entries):
        return lambda: [(guest.name, _s8_put(packet, key, packet[key] + [entry])) for entry in entries]

    def words():
        return [(guest.name, _s8_put(packet, _S8_COMMANDS, at, place, _s8_other(word)))
                for at, command in enumerate(packet[_S8_COMMANDS]) for place, word in enumerate(command)]

    def base():
        names = [name for text in packet["contracts"] for name in _S8_FORTY.findall(text)]
        case.must(names, "the packet's contracts name no base: no name of exactly 40 digits 0-9a-f")
        zeros = [_S8_FORTY.sub(lambda found: "0" * 40 if found[0] == names[0] else found[0], text)
                 for text in packet["contracts"]]
        return [(guest.name, _s8_put(packet, "contracts", zeros))]

    case.judge(change, (guest.name, packet), {
        "id": single("id"), "repository": single("repository"), "branch": single("branch"),
        "predecessor": each("predecessors"), "path": each("allowedPaths"), "command": words,
        "prefetch": more("prefetchCommands", ["make", "prefetch"], ["make", "made-up"]),
        "warm": single("warmSourceAccess"), "reuse": more("sourceReuse", "made-up"), "base": base})


@pytest.mark.parametrize("guest, change", _s8_rows("order", "missing"))
def test_s8_key_order(s8, guest, change):
    case = s8.of("check_key_order")
    packet, comparator = case.packet(guest.name), case.packet(guest.comparator)
    case.judge(change, (packet, comparator), {
        "order": lambda: [(dict(rows), comparator) for rows in _s8_swapped(packet.items())],
        "missing": lambda: [(_s8_without(packet, key), comparator) for key in packet]})


@pytest.mark.parametrize("guest, change", _s8_rows("path"))
def test_s8_own_paths(s8, guest, change):
    case = s8.of("check_own_paths")
    own = case.packet(_S8_OWN)
    path, near = ["task-packets/%s.yaml" % name for name in (guest.name, guest.comparator)]
    rest = [entry for entry in own["allowedPaths"] if entry != path]
    case.judge(change, (own,), {"path": lambda: [
        (_s8_put(own, "allowedPaths", paths),) for paths in (rest, rest + [near])]})


@pytest.mark.parametrize("guest, change", _s8_rows("byte", "number", "up", "missing"))
def test_s8_plan(s8, guest, change):
    case = s8.of("check_plan")
    path = _S8_PLANS + guest.plan
    raw = case.verified(path)
    lines, at = case.item(raw, guest.item, guest.name)
    first = len(b"\n".join(lines[:at] + [b""]))

    def item(*instead):
        return b"\n".join(lines[:at] + list(instead) + lines[at + 1:])

    case.judge(change, (path, raw), {
        "byte": lambda: [(path, bad) for bad in _s8_bytes(raw, first, first + len(lines[at]))],
        "number": lambda: [(path, item(lines[at].replace(b"%d." % guest.item, b"%d." % number, 1)))
                           for number in (guest.item - 1, guest.item + 1)],
        "up": lambda: [(path, b"\n".join(lines[:at - 1] + [lines[at], lines[at - 1]] + lines[at + 1:]))],
        "missing": lambda: [(path, item())]})


@pytest.mark.parametrize("guest, change", _s8_rows("id"))
def test_s8_own_plan_item_of_a_guest(s8, guest, change):
    case = s8.of("check_own_plan_item")
    raw = case.verified(_S8_OWN_PLAN)
    lines, at = case.item(raw, None, _S8_OWN)
    case.judge(change, (raw,), {"id": lambda: [
        (b"\n".join(lines[:at] + [_s8_renamed(lines[at], guest.name, name)] + lines[at + 1:]),)
        for name in (_s8_other(guest.name), guest.comparator)]})


@pytest.mark.parametrize("guest, change", _s8_rows(repository=lambda guest: _S8_MANY))
def test_s8_one_per_repository(s8, guest, change):
    case = s8.of("check_one_per_repository")
    packets = case.packets()
    case.judge(change, (packets,), {"repository": lambda: [
        (_s8_put(packets, guest.name, "repository", packets[other.name]["repository"]),)
        for other in _S8_GUESTS if other != guest]})


@pytest.mark.parametrize("guest, change", _s8_rows("second", "another"))
def test_s8_branch_unique(s8, guest, change):
    case = s8.of("check_branch_unique")
    packets = case.packets()
    branch = packets[guest.name]["branch"]
    case.judge(change, (packets,), {
        "second": lambda: [(_s8_put(packets, name, "branch", branch),) for name in packets if name != guest.name],
        "another": lambda: [(_s8_put(packets, guest.name, "branch", _s8_other(branch)),)]})


@pytest.mark.parametrize("guest, change", _s8_rows("sha256", "packet", "missing"))
def test_s8_comparators_of_a_guest(s8, guest, change):
    case = s8.of("check_comparators")
    value = case.comparators()
    digest = hashlib.sha256(case.raw(guest.comparator)).hexdigest()
    case.must(value.get(guest.name) == {"packet": guest.comparator, "sha256": digest},
              "no true value: productComparators has not %s and its sha256" % guest.comparator)
    case.judge(change, (value,), {
        "sha256": lambda: [(_s8_put(value, guest.name, "sha256", _s8_other(value[guest.name]["sha256"])),)],
        "packet": lambda: [(_s8_put(value, guest.name, "packet", guest.other),)],
        "missing": lambda: [(_s8_without(value, guest.name),)]})


@pytest.mark.parametrize("guest, change", _s8_rows("another", "repository", "command", "order", "predecessor",
                                                   first=lambda guest: guest.predecessors > 1))
def test_s8_inheritance(s8, guest, change):
    case = s8.of("check_inheritance")
    packet, comparator = case.packet(guest.name), case.packet(guest.comparator)
    before, commands, inherited = packet["predecessors"], packet[_S8_COMMANDS], comparator[_S8_COMMANDS]
    case.must((len(before), before[-1]) == (guest.predecessors, guest.comparator), "the table of S8 is wrong")
    case.must(all(command in commands for command in inherited), "no true value: a command is not inherited")

    def against(value):
        return guest.name, packet, value

    def another():
        other = case.packet(guest.other)
        case.must(other["repository"] == packet["repository"], "the table of S8 is wrong: " + guest.other)
        others = [case.packet(row.comparator) for row in _S8_GUESTS if row != guest]
        return [against(wrong) for wrong in [other, _s8_put(comparator, "id", _s8_other(guest.comparator))] + others]

    def ordered():
        rows = []
        for one, two in zip(inherited, inherited[1:]):
            swap = {commands.index(one): two, commands.index(two): one}
            rows.append([swap.get(at, command) for at, command in enumerate(commands)])
        return [(guest.name, _s8_put(packet, _S8_COMMANDS, row), comparator) for row in rows]

    case.judge(change, against(comparator), {
        "another": another,
        "repository": lambda: [against(_s8_put(comparator, "repository", _s8_other(comparator["repository"])))],
        "command": lambda: [(guest.name, _s8_without(packet, _S8_COMMANDS, commands.index(command)), comparator)
                            for command in inherited],
        "order": ordered,
        "predecessor": lambda: [(guest.name, _s8_put(packet, "predecessors", at, _s8_other(name)), comparator)
                                for at, name in enumerate(before)],
        "first": lambda: [against(case.packet(before[0]))]})


# ---- S8: all guests together ----

@pytest.mark.parametrize("change", ["true", "more"] + ["order"] * _S8_MANY)
def test_s8_comparators(s8, change):
    case = s8.of("check_comparators")
    value = case.comparators()
    case.judge(change, (value,), {
        "order": lambda: [(dict(rows),) for rows in _s8_swapped(value.items())],
        "more": lambda: [(dict(value, **{"MADE-UP-001": copy.deepcopy(value[guest.name])}),) for guest in _S8_GUESTS]})


@pytest.mark.parametrize("change", ["true", "missing", "twice"])
def test_s8_own_plan_item(s8, change):
    case = s8.of("check_own_plan_item")
    raw = case.verified(_S8_OWN_PLAN)
    lines, at = case.item(raw, None, _S8_OWN)
    case.judge(change, (raw,), {
        "missing": lambda: [(b"\n".join(lines[:at] + lines[at + 1:]),)],
        "twice": lambda: [(b"\n".join(lines[:at] + [lines[at]] + lines[at:]),)]})


@pytest.mark.parametrize("change", ["true", "text"])
def test_s8_dispatch(s8, change):
    s8.of("check_dispatch").judge(change, ([],), {"text": lambda: [(["a made-up text"],)]})


@pytest.mark.parametrize("change", ["true", "R6", "base-tie.json", "decisions.md", "rule.json"])
def test_s8_rule_records(s8, change):
    case = s8.of("check_rule_records")
    rule = case.verified(_S8_RULE)
    records = {path: case.verified(path) for path in _S8_RECORDS}

    def without_r6():
        """Only the word goes, every other byte stays."""
        less = re.sub(rb'"R6"\s*,\s*|,\s*"R6"(?=\s*\])', b"", rule)
        old, new = json.loads(rule), json.loads(less)
        case.must("R6" in old["refusals"], "no true value: the rule has no R6 in refusals")
        case.must(new == dict(old, refusals=[word for word in old["refusals"] if word != "R6"]), "R6 does not go alone")
        return [(less, records)]

    def bent(path):
        return lambda: [(rule, _s8_put(records, path, bad)) for bad in _s8_bytes(records[path])]

    case.judge(change, (rule, records), {"R6": without_r6, **{path.split("/")[-1]: bent(path) for path in _S8_RECORDS}})


@pytest.mark.parametrize("change", ["true", "near", "more", "less"] + ["listed"] * bool(_S8_CLOSED) + list(_S8_NAMES))
def test_s8_ownership(s8, change):
    case = s8.of("check_ownership")
    listed = case.findings()
    made_up = ["made-up finding %d" % count for count in range(_S8_UNLISTED + 1)]
    true, extra = made_up[1:] + listed, made_up[0]

    def named(name):
        return ["made-up finding: %s and MADE-UP-001" % name, name]

    if change == "near":  # a comparator is no guest, also if a guest's id begins with its id
        near = [text for guest in _S8_GUESTS if guest.comparator not in _S8_NAMES for text in named(guest.comparator)]
        case.judge("true", (near + true[len(near):],), {})
        return
    case.judge(change, (true,), {
        "more": lambda: [(true + [extra],)],
        "less": lambda: [(true[1:],)],
        "listed": lambda: [([extra if text == gone else text for text in true],) for gone in listed]
        + [([twice] + true[1:],) for twice in listed],
        **{name: lambda: [([text] + true[1:],) for text in named(change)] for name in _S8_NAMES}})


@pytest.mark.parametrize("change", ["true"] + (["missing", "part", "twice", "word"] if _S8_SINGLED else ["entry"]))
def test_s8_named_exception(s8, change):
    case = s8.of("check_named_exception")
    own = case.packet(_S8_OWN)
    contracts, words = own["contracts"], _S8_EXCEPTION.split(" ")
    case.must([entry for entry in contracts if entry.startswith(_S8_FORM)] == [_S8_EXCEPTION] * _S8_SINGLED,
              "no true value: the head's own packet has not the named exception that hangs on the rows of S8")
    rest = [entry for entry in contracts if entry != _S8_EXCEPTION]

    def beside(*entries):
        return (_s8_put(own, "contracts", rest + list(entries)),)

    case.judge(change, (own,), {
        "missing": lambda: [beside()],
        "part": lambda: [beside(_S8_EXCEPTION + " Made up."), beside("Made up. " + _S8_EXCEPTION)],
        "twice": lambda: [beside(_S8_EXCEPTION, _S8_EXCEPTION)],
        "word": lambda: [beside(" ".join(words[:at] + [_s8_other(word)] + words[at + 1:]))
                         for at, word in enumerate(words)],
        "entry": lambda: [beside(text) for text in (_S8_EXCEPTION, _S8_FORM + ": made up.", _S8_FORM)]})


# ---- S8: the closed list, as long as one of its guests has a row ----

if _S8_CLOSED:
    @pytest.mark.parametrize("change", ["true", "closes"] + [
        "pairs-" + word for word in (("missing", "id", "sha256") if _S8_PAIRED else ("entry",))] + [
        "singles-" + word for word in (("missing", "second", "id", "sha256", "message", "text") if _S8_SINGLED
                                       else ("entry",))])
    def test_s8_pairs(s8, change):
        case = s8.of("check_pairs")
        record = case.listed()
        made_up = {"message": "made-up", "packets": [{"id": "MADE-UP-001", "sha256": "0" * 64}]}

        def entries(key, *lists):
            """The list with these entries, once with `closes` as it is and once as it fits them."""
            rows = [_s8_put(record, key, new) for new in lists]
            return [(row,) for row in rows] + [
                (_s8_put(row, "closes", len(row["pairs"] + row["singles"])),) for row in rows]

        def missing(key):
            return lambda: entries(key, *[record[key][:at] + record[key][at + 1:] for at in range(len(record[key]))])

        def member(key, word, *more):
            return lambda: [(_s8_put(record, key, at, "packets", place, word, new),)
                            for at, entry in enumerate(record[key]) for place, packet in enumerate(entry["packets"])
                            for new in (_s8_other(packet[word]),) + more]

        def foreign(key, message, *names):
            """An entry for a guest that has no row."""
            entry = {"message": message, "packets": [{"id": name, "sha256": "0" * 64} for name in names]}
            return lambda: entries(key, ["made-up"], [made_up], [entry])

        case.judge(change, (record,), {
            "closes": lambda: [(_s8_put(record, "closes", record["closes"] + 1),)],
            "pairs-missing": missing("pairs"), "pairs-id": member("pairs", "id"),
            "pairs-sha256": member("pairs", "sha256"), "pairs-entry": foreign("pairs", "made-up", *_S8_PAIR),
            "singles-missing": missing("singles"), "singles-id": member("singles", "id", _S8_NEAR),
            "singles-sha256": member("singles", "sha256"),
            "singles-second": lambda: entries("singles", record["singles"] * 2, record["singles"] + [made_up]),
            "singles-message": lambda: [(_s8_put(record, "singles", 0, "message", text),) for text in (
                "made-up", _S8_OWNED % (_S8_NEAR, "Makefile"), _S8_OWNED % (_S8_SINGLE, "Makefile.local"))],
            "singles-text": lambda: entries("singles", ["made-up"], [record["singles"][0]["message"]]),
            "singles-entry": foreign("singles", _S8_OWNED % (_S8_SINGLE, "Makefile"), _S8_SINGLE)})

    @pytest.mark.parametrize("change", ["true", "elsewhere", "missing", "twice", "again", *_S8_CLOSED])
    def test_s8_close(s8, change):
        """The closer never raises: it takes the listed away, or gives all back with one text more at the end."""
        case = s8.of("close_checkpoint_off_guest_findings")
        listed = case.findings()
        packets = {name: case.packet(name) for name in _S8_CLOSED}
        rest = ["made-up %d" % count for count in range(len(listed), -1, -1)]
        errors = [text for two in zip(rest, listed) for text in two] + rest[-1:]

        def close(packets, errors):
            try:
                return list(case.function(copy.deepcopy(packets), list(errors)))
            except Exception as error:
                case.must(False, "it raises %s: %.200s" % (type(error).__name__, error))

        def closes(errors, wanted):
            case.must(close(packets, errors) == wanted, "it does not give back the other texts in their order")

        def refuses(packets, errors):
            answer = close(packets, errors)
            case.must(answer[:-1] == errors, "refused, it has to give back all texts and one more at the end")
            case.must(isinstance(answer[-1], str) and answer[-1] not in errors + [""], "the last text says nothing")

        closes(errors, rest)
        if change == "elsewhere":
            other = []
            if _S8_PAIRED:
                one, two = listed[:2]
                # the two findings differ in their path alone
                at = next((at for at in range(len(one)) if one[at] != two[at:at + 1]), len(one))
                other += [text[:at] + "another-" + text[at:] for text in (one, two)]
                case.must(all(name in text for name in _S8_PAIR for text in other), "a pair names not both packets")
            if _S8_SINGLED:
                other += [_S8_OWNED % (_S8_SINGLE, path) for path in ("ci/verify-offline.sh", "Makefile.local")]
                other += [_S8_OWNED % (_S8_NEAR, "Makefile")]
            for text in other:
                closes([text] + errors, [text] + rest)
                closes(errors[:2] + [text] + errors[2:], rest[:1] + [text] + rest[1:])
        elif change == "missing":
            for gone in listed:
                refuses(packets, [text for text in errors if text != gone])
        elif change == "twice":
            for text in listed:
                refuses(packets, errors + [text])
        elif change == "again":
            refuses(packets, close(packets, errors))
        elif change in _S8_CLOSED:
            for key in ("objective", "rollback", "branch"):
                refuses(_s8_put(packets, change, key, _s8_other(packets[change][key])), errors)
