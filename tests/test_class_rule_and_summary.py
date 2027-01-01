"""Slot 323: the chain checkpoint's reader is off, class rule v2.6 is in force from slot 323 on, and the summary of the
diagnostics counts one test once. Every case is made up; the three files are read as they stand in the tree."""
import ast
import hashlib
import importlib.util
import json
import re
import warnings
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


R = _load("_slot323_chain_checkpoint", "ci/chain_checkpoint.py")
D = _load("_slot323_pytest_diagnostics", "ci/pytest_diagnostics.py")
A, B = b"successor.NEW_PACKET", b"successor.successor.NEW_PACKET"
C = b"*successor.successor.PRODUCT_PACKETS"
DEEP = b"successor." * 9
MARKS = (b"# ---- chainmech v2.6's class rule (hunk_class_v26.py;", b"# ---- end of chainmech v2.6's class rule ----\n")


@pytest.mark.parametrize("serial", [None, "1"])
def test_no_session_loads_the_reader(monkeypatch, serial):
    """With the serial variable and without it: the hook file holds no reader and no error of one, and can still load it."""
    monkeypatch.delenv(R.SERIAL_ENV, raising=False)
    if serial:
        monkeypatch.setenv(R.SERIAL_ENV, serial)
    hook = _load("_slot323_session_hook", "conftest.py")
    assert hook._OUTERMOST is (serial is None)
    assert hook._CHECKPOINT is None and hook._CHECKPOINT_ERROR is None
    assert hook._load_checkpoint_reader().RULE_V26_SHA256 == R.RULE_V26_SHA256


def test_the_block_of_v26_has_the_digest_that_the_reader_names():
    raw = (ROOT / "ci/chain_checkpoint.py").read_bytes()
    assert raw.count(MARKS[0]) == 1 and raw.count(MARKS[1]) == 1
    block = raw[raw.index(MARKS[0]):raw.index(MARKS[1]) + len(MARKS[1])]
    assert hashlib.sha256(block).hexdigest() == R.RULE_V26_SHA256
    assert R.RULES_BY_SHA[R.RULE_V26_SHA256] == (R.CLASSES, True)


@pytest.mark.parametrize("slot,rule", [(282, None), (287, None), (288, "V25"), (322, "V25"), (323, "V26"), (400, "V26")])
def test_each_slot_has_one_rule(slot, rule):
    for name in ("V25", "V26"):
        assert R._era_fault(getattr(R, "RULE_%s_SHA256" % name), slot) is (name != rule)
    assert R._era_fault(R.RULE_V24_SHA256, slot) is (rule is not None)
    assert R._era_fault([], slot) is (rule is not None)


def _judged(rule, before, after, products=(), path="scripts/x.py", above=b"def f(p, q):\n", below=None):
    """The answer for whole lines that stand in a whole file; the lines of an `if` get a body."""
    if below is None:
        below = b"        return 1\n    return 0\n" if after.lstrip().startswith(b"if ") else b"    return 0\n"
    context = {"prevValidator": "pv", "prevTest": "pt", "newPacket": "NEW-1", "products": list(products),
               "steps": [1, 1 + len(products)], "pairs": [[12, 13]], "newTests": []}
    return rule(path, above + after + below, len(above), after, before, context, set())


K1, K2, K4 = ("PRD-1",), ("PRD-1", "PRD-2"), ("PRD-1", "PRD-2", "PRD-3", "PRD-4")
P = b"*successor.PRODUCT_PACKETS"
RUN = {ids: b", ".join(b'"%s"' % i.encode() for i in ("NEW-1", *ids)) for ids in ((), K1, K2, K4)}
OLD_IF = b"    if p == " + A + b":\n"


def _chains(*depths):
    return b", ".join(b"successor." * d + b"NEW_PACKET" for d in depths)


CASCADE = [
    (OLD_IF, b"    if p in (" + A + b", " + B + b"):\n", ()),
    (b"    n = 12\n", b"    n = 13\n", ()),
    (b"    x = " + A + b"\n", b"    x = " + B + b"\n", ()),
    (b"    s = {" + A + b"}\n", b"    s = {" + A + b", " + B + b"}\n", ()),
    (b"    s = {" + A + b"}\n", b"    s = {" + B + b", " + A + b"}\n", ()),
    (b"    s = (" + A + b", q)\n", b"    s = (" + A + b", " + B + b", q)\n", ()),
    (b"    s = {q." + A + b"}\n", b"    s = {q." + A + b", q." + B + b"}\n", ()),
    (b"    s = {\n        " + A + b",\n    }\n", b"    s = {\n        " + A + b",\n        " + B + b",\n    }\n", ()),
    (b"    s = {" + A + b", p}\n", b"    s = {" + A + b",\n         " + B + b", p}\n", ()),
    (b'    s = ["PKT-1", "PKT-2"]\n', b'    s = ["PKT-1", "PKT-2", "NEW-1"]\n', ()),
    (b"    if p == " + DEEP + b"NEW_PACKET:\n",
     b"    if p in (" + DEEP + b"NEW_PACKET, " + DEEP + b"successor.NEW_PACKET):\n", ()),
    # S6: each chain of a list one step deeper; question 3: an old bridge beside a new one
    (b"    s = [" + _chains(1, 2, 3, 4) + b"]\n", b"    s = [" + _chains(2, 3, 4, 5) + b"]\n", ()),
    (b"    s = [" + _chains(*range(1, 60)) + b"]\n", b"    s = [" + _chains(*range(2, 61)) + b"]\n", ()),
    (b"    t = p in (" + A + b", " + B + b") or q == " + A + b"\n",
     b"    t = p in (" + A + b", " + B + b") or q in (" + A + b", " + B + b")\n", ()),
    (b"    s = {NEW_PACKET, p}\n", b"    s = {NEW_PACKET, " + A + b", p}\n", ()),
    (b"    s = {" + _chains(1, 3) + b"}\n", b"    s = {" + _chains(1, 2, 3) + b"}\n", ()),     # the gap is filled
    (b"    s = {" + B + b", p}\n", b"    s = {" + A + b", " + B + b", p}\n", ()),
    *((b"    s = ['PKT-1']\n", b"    s = ['PKT-1', " + RUN[ids].replace(b'"', b"'") + b"]\n", ids) for ids in RUN),
    *((OLD_IF, b"    if p in (" + A + b", " + B + b", " + C + b"):\n", ids) for ids in (K1, K2, K4)),
    *((OLD_IF.replace(A, b"q." + A), b"    if p in (q." + A + b", q." + B + b", *q." + C[1:] + b"):\n", ids) for ids in (K1, K2, K4)),
    *((b"    s = {" + A + b", " + P + b"}\n", b"    s = {" + A + b", " + P + b", " + B + b", " + C + b"}\n", ids) for ids in (K1, K2, K4)),
]


# A long text is no name for a case: the summary refuses names over 65,536 signs.
SHORT = {"ids": lambda value: "%d bytes" % len(value) if type(value) is bytes and len(value) > 99 else None}


@pytest.mark.parametrize("before,after,products", CASCADE, **SHORT)
def test_v26_keeps_the_mechanical_edits(before, after, products):
    assert _judged(R.classify_v26, before, after, products) == "cascade"


@pytest.mark.parametrize("member,products", [
    (b"    " + A + b",\n", ()), (b'    "NEW-1",\n', ()), (b"    " + A + b", " + P + b",\n", K1),
    (b'    "NEW-1",\n    "PRD-1",\n', K1), (b'    "NEW-1", "PRD-1",\n    "PRD-2",\n', K2)])
@pytest.mark.parametrize("behind", [b"]\n", b'    "PKT-3",\n]\n'])
def test_v26_takes_a_member_on_a_line_of_its_own(member, products, behind):
    """Cut as exactly its whole lines, the comma before the last member stands in a line that the edit does not touch."""
    head = b'x = [\n    NEW_PACKET,\n    "PKT-2",\n'
    assert _judged(R.classify_v26, b"", member, products, above=head, below=behind) == "cascade"
    assert _judged(R.classify_v26, b"", member + b"    g(),\n", products, above=head, below=behind) == "other"


OTHER = [
    (OLD_IF, b"    if p in  (" + A + b", " + B + b"):\n", (), "cascade"),
    (OLD_IF, b"    if p in(" + A + b", " + B + b"):\n", (), "cascade"),
    (OLD_IF, b"    if p in  (" + A + b", " + B + b", " + C + b"):\n", K1, "cascade"),
    (OLD_IF, b"    if p in (" + A + b", " + B + b", successor." + B + b"):\n", (), "other"),
    (OLD_IF, b"    if p in (" + A + b", " + B + b") or True:\n", (), "cascade"),
    (OLD_IF, b"    if p in (" + A + b", " + B + b") or f(1):\n", (), "cascade"),
    (OLD_IF, b"if p in (" + A + b", " + B + b"):\n", (), "cascade"),
    (b"        return x\n", b"    return x\n", (), "cascade"),
    (b"        n = 12\n", b"    n = 13\n", (), "cascade"),
    (b"    a = b\n", b"    a = b or True\n", (), "other"),
    (OLD_IF, b"    if p in (" + A + b", " + B + b", " + C + b") or True:\n", K1, "other"),
    (OLD_IF, b"    if p in (" + A + b", " + A + b"):\n", (), "cascade"),
    (OLD_IF, b"    if p in (" + A + b", successor." + B + b"):\n", (), "cascade"),
    (OLD_IF, b"    if p in (" + B + b", " + A + b"):\n", (), "cascade"),
    (OLD_IF, b"    if p in (" + A + b", " + B + b", " + C + b"):\n", (), "other"),
    (OLD_IF, b"    if p in (" + A + b", " + B + b"):\n", K1, "cascade"),
    (OLD_IF, b"    if p in (" + A + b", " + A + b", " + C + b"):\n", K1, "cascade"),
    (OLD_IF, b"    if p in (" + A + b", " + B + b", *successor.PRODUCT_PACKETS):\n", K1, "cascade"),
    (OLD_IF, b"    if p in (" + A + b", " + B + b", *successor." + C[1:] + b"):\n", K1, "cascade"),
    (OLD_IF, b"    if p in (" + A + b", " + B + b", *q." + C[1:] + b"):\n", K1, "cascade"),
    (OLD_IF, b"    if p in (" + A + b", " + B + b", " + C[1:] + b"):\n", K1, "other"),
    (OLD_IF, b"if p in (" + A + b", " + B + b", " + C + b"):\n", K1, "cascade"),
]


@pytest.mark.parametrize("before,after,products,older", OTHER)
def test_v26_calls_any_other_edit_other_and_v25_stays_as_it_was(before, after, products, older):
    assert _judged(R.classify_v26, before, after, products) == "other"
    assert _judged(R.classify_v25, before, after, products) == older


NO_MEMBER = [
    # the member is no element of anything (S1), at each K
    *((b"    assert g(p)\n", b"    assert " + m + b", g(p)\n", ids) for ids, m in (((), A), (K1, A + b", " + P), (K2, A + b", " + P), (K4, RUN[K4]))),
    *((b"    if (p):\n", b"    if (p, " + m + b"):\n", ids) for ids, m in (((), A), (K1, A + b", " + P), (K4, A + b", " + P))),
    (b"    x = p\n", b"    x = p, " + A + b"\n", ()),
    (b"    g(" + A + b" or q)\n", b"    g(" + A + b" or " + B + b", q)\n", ()),
    (b"    g(" + A + b" + q)\n", b"    g(" + A + b", " + B + b" + q)\n", ()),
    (b"    g(p.beta)\n", b"    g(p.b." + A + b", beta)\n", ()),
    (b'    assert "PKT-1" in p\n', b'    assert "NEW-1", "PKT-1" in p\n', ()),
    # a call, an index, a collection without its kind, a member that stands there already
    (b"    g(" + A + b")\n", b"    g(" + A + b", " + B + b")\n", ()),
    (b"    x = p[" + A + b", 1]\n", b"    x = p[" + A + b", " + B + b", 1]\n", ()),
    (b"    x = {p, q}\n", b"    x = {p, " + A + b", q}\n", ()),
    (b'    x = ["a", "b"]\n', b'    x = ["a", "b", "NEW-1"]\n', ()),
    (b"    x = {" + A + b", p}\n", b"    x = {" + A + b", " + A + b", p}\n", ()),
    (b'    x = ["PKT-1", "NEW-1"]\n', b'    x = ["PKT-1", "NEW-1", "NEW-1"]\n', ()),
    (b"    x = ['PKT-1']\n", b"    x = ['PKT-1', \"NEW-1\"]\n", ()),
    # another receiver than the chains beside it; a pair of two receivers or two depths
    (b"    x = {" + A + b"}\n", b"    x = {" + A + b", q." + B + b"}\n", ()),
    *((b"    x = {" + A + b", q." + A + b"}\n", b"    x = {" + A + b", q." + A + b", " + n + b", " + c + b"}\n", ids) for ids in (K1, K2, K4)
      for n, c in ((B, b"*q." + C[1:]), (b"q." + B, C), (B, P), (b"successor." + B, C))),
    # a chain that leaves a gap between the depths of its list, at each K; first: the old list has a gap already, and it stays
    (b"    x = {" + _chains(1, 3) + b"}\n", b"    x = {" + _chains(1, 3, 4) + b"}\n", ()),
    (b"    x = {" + _chains(1, 4) + b"}\n", b"    x = {" + _chains(1, 2, 4) + b"}\n", ()),
    (b"    x = {" + A + b"}\n", b"    x = {" + A + b", successor." + B + b"}\n", ()),
    (b"    x = {NEW_PACKET, p}\n", b"    x = {NEW_PACKET, " + B + b", p}\n", ()),
    (b"    x = {successor.successor." + B + b", p}\n", b"    x = {" + A + b", successor.successor." + B + b", p}\n", ()),
    *((b"    x = {" + A + b", " + P + b"}\n", b"    x = {" + A + b", " + P + b", successor." + B + b", *successor." + C[1:] + b"}\n", ids) for ids in (K1, K2, K4)),
    # brackets that held no tuple (B3), a member beside a bridge (B1, B4), a torn old bridge (B2)
    (b"    assert p in (" + A + b")\n", b"    assert p in (" + A + b", " + B + b", " + C + b")\n", K1),
    (b"    assert p == q." + A + b" and x == y\n", b"    assert p == q." + A + b" and x in (" + A + b", " + B + b"), y\n", ()),
    (b"    assert p in (" + A + b", " + A + b", " + P + b") and q == " + A + b" and x == y\n",
     b"    assert p in (" + A + b", " + A + b", " + P + b") and q == " + A + b" and x in (" + A + b", " + B + b", " + C + b"), " + P + b", y\n", K1),
    (b"    assert p in (NEW_PACKET, " + A + b", " + P + b")\n", b"    assert " + A + b", " + P + b", p in (" + A + b", " + B + b", " + C + b")\n", K1),
    (b"    t = {" + A + b"} if p == " + A + b" else 0\n", b"    t = {" + A + b", " + B + b"} if p in (" + A + b", " + B + b") else 0\n", ()),
    # white space and quotes: a lost indent (S2), a remark that runs, a forgotten comma (S4), a remark behind a member
    (b"    if q:\n        return p\n", b"    if q:\n        " + A + b",\n    return p\n", ()),
    (b"    # raise E(p)\n", b"    # " + A + b",\n    raise E(p)\n", ()),
    (b'    x = [\n        "PKT-1"\n        ]\n', b'    x = [\n        "PKT-1"\n        "NEW-1",\n        ]\n', ()),
    (b"    x = [" + A + b"  # c\n         ]\n", b"    x = [" + A + b"  # c, " + B + b"\n         ]\n", ()),
]


@pytest.mark.parametrize("before,after,products", NO_MEMBER)
def test_v26_takes_nothing_for_a_member_that_is_none(before, after, products):
    assert _judged(R.classify_v26, before, after, products) == "other"


@pytest.mark.parametrize("before,after,products", [
    # behind a name (S3), in front of another name, a chain's first step, two steps at once, one step back
    (b"    g(p)\n", b"    g(p.successor)\n", ()), (b"    p = q\n", b"    p.successor = q\n", ()), (b"    g(p)\n", b"    g(successor.p)\n", ()),
    (b"    x = NEW_PACKET\n", b"    x = " + A + b"\n", ()), (b"    x = " + A + b"\n", b"    x = successor." + B + b"\n", ()),
    (b"    x = " + B + b"\n", b"    x = " + A + b"\n", ()),
    # numbers are text (n1, S7)
    (b'    x = "012"\n', b'    x = "13"\n', ()), (b"    x = 13\n", b"    x = 12\n", ()), (b"    x = " + b"1" * 5000 + b"\n", b"    x = " + b"2" * 5000 + b"\n", ()),
    # a bridge on a part of the right side (S5), inside a longer comparison, one that says more than the old text
    (b"    x = p == " + A + b"[:3]\n", b"    x = p in (" + A + b", " + B + b")[:3]\n", ()),
    (b"    x = p == " + A + b" + q\n", b"    x = p in (" + A + b", " + B + b", " + C + b") + q\n", K2),
    (b"    x = p == " + A + b" == q\n", b"    x = p in (" + A + b", " + B + b") == q\n", ()),
    (OLD_IF, b"    if p in (" + B + b", successor." + B + b"):\n", ()),
    # "!=" is no "=="
    (b"    x = p != " + A + b"\n", b"    x = p in (" + A + b", " + B + b")\n", ()),
], **SHORT)
def test_v26_reads_chains_numbers_and_bridges_by_their_place(before, after, products):
    assert _judged(R.classify_v26, before, after, products) == "other"


@pytest.mark.parametrize("above,below", [(b"def f(:\n", None), (b"x = 1\x00\ndef f(p, q):\n", None), (b"def f(p, q):\n", b"    return 0\n  y\n"),
                                         (b"x = " + b"(" * 5000 + b"\ndef f(p, q):\n", None), (b"# coding: nowhere\ndef f(p, q):\n", None),
                                         (b"# coding: latin-1\ndef f(p, q):\n", None), (b"\xef\xbb\xbfdef f(p, q):\n", None),
                                         (b"# \xff\ndef f(p, q):\n", None), (b"x = " + b"-" * 200000 + b"1\ndef f(p, q):\n", None)], **SHORT)
def test_a_file_that_python_cannot_read_has_no_member_and_no_bridge(above, below):
    for before, after in ((b"    s = {" + A + b"}\n", b"    s = {" + A + b", " + B + b"}\n"), (b"    s = p == " + A + b"\n", b"    s = p in (" + A + b", " + B + b")\n")):
        assert _judged(R.classify_v26, before, after, above=above, below=below) == "other"
    assert _judged(R.classify_v26, b"    n = 12\n", b"    n = 13\n", above=above, below=below) == "cascade"


@pytest.mark.parametrize("before,after,answer", [
    (b'x = [\n    "PKT-1",\n    "PKT-2"\n]\n', b'x = [\n    "PKT-1","NEW-1", \n    "PKT-2"\n]\n', "other"),
    (b'x = [\n    "PKT-1",\n    "PKT-2"\n]\n', b'x = [\n    "PKT-1", "NEW-1",\n    "PKT-2"\n]\n', "cascade"),
    (b'x = [\n    "PKT-1",\n    "PKT-2",\n]\n', b'x = [\n    "PKT-1",\n    "PKT-2",\n    "NEW-1",\n]\n', "cascade"),
    (b'x = [\n    "PKT-1",\n\n\n    "PKT-2",\n]\n', b'x = [\n    "PKT-1",\n\n\n    "NEW-1",\n    "PKT-2",\n]\n', "cascade"),
    (b'x = [\n    "PKT-1",\n\n\n]\n', b'x = [\n    "PKT-1",\n    "NEW-1",\n\n\n]\n', "cascade"),
    (b"x = p == " + A + b"\n\n\ny = 12\n", b"x = p in (" + A + b", " + B + b")\n\n\ny = 13\n", "cascade"),
    (b"x = p == " + A + b"\ny = 1\n", b"x = p in (" + A + b", " + B + b")\n\ny = 1\n", "other"),
])
def test_v26_answers_the_same_for_each_cut_of_an_edit(before, after, answer):
    assert _cuts(before, after) == {answer}


def _cuts(before, after, products=()):
    """The answers for one edit of whole files, cut to its few bytes, to whole lines and as the whole file."""
    context = {"prevValidator": "pv", "prevTest": "pt", "newPacket": "NEW-1", "products": list(products),
               "steps": [1, 1 + len(products)], "pairs": [[12, 13]], "newTests": []}
    few = min(len(before), len(after))
    first = next((i for i in range(few) if before[i] != after[i]), few)
    last = next(i for i in range(few - first + 1) if i == few - first or before[len(before) - 1 - i] != after[len(after) - 1 - i])
    return {R.classify_v26("scripts/x.py", after, a, after[a:len(after) - z], before[a:len(before) - z], context, set())
            for a, z in ((first, last), (after.rfind(b"\n", 0, first) + 1, 0), (0, last), (0, 0))}


B3 = b"successor." + B
AP, BC = A + b", " + P, B + b", " + C
COMMA = [
    # the comma behind the member ends a statement
    (b"x = " + A + b", y()\n", b"x = " + A + b", " + B + b",\ny()\n", ()),
    (b"x = " + A + b", y()\n", b"x = " + A + b", " + B + b",\n\n\ny()\n", ()),
    (b"def f(a):\n    return " + A + b", g(a)\n", b"def f(a):\n    return " + A + b", " + B + b",\n    g(a)\n", ()),
    *((b"x = " + AP + b", y()\n", b"x = " + AP + b", " + BC + b",\ny()\n", ids) for ids in (K1, K2, K4)),
    *((b'x = "PKT-1", y()\n', b'x = "PKT-1", ' + RUN[ids] + b",\ny()\n", ids) for ids in RUN),
    # the comma in front of it ends the statement above
    (b"x = a, " + B + b", " + B3 + b"\n", b"x = a,\n" + A + b", " + B + b", " + B3 + b"\n", ()),
    *((b"x = a, " + BC + b"\n", b"x = a,\n" + AP + b", " + BC + b"\n", ids) for ids in (K1, K2, K4)),
    *((b'x = a, "PKT-1"\n', b"x = a,\n" + RUN[ids] + b', "PKT-1"\n', ids) for ids in RUN),
    # it stands in a remark
    *((b'x = [  # old, "PKT-1",\n    "PKT-2",\n]\n', b"x = [  # old,\n    " + RUN[ids] + b', "PKT-1",\n    "PKT-2",\n]\n', ids) for ids in RUN),
    (b"x = [  # old, " + B + b",\n    " + B3 + b",\n]\n", b"x = [  # old,\n    " + A + b", " + B + b",\n    " + B3 + b",\n]\n", ()),
]


@pytest.mark.parametrize("before,after,products", COMMA)
@pytest.mark.parametrize("off", [None, "_v26_own_comma", "_v26_alike"])
def test_a_comma_that_is_not_the_members_own_never_leaves(monkeypatch, before, after, products, off):
    """Two locks: the comma is the member's own, and the old lines' tree is the new one's without the member. Each holds alone."""
    if off:
        assert callable(getattr(R, off))
        monkeypatch.setattr(R, off, lambda *args: True)
    assert _cuts(before, after, products) == {"other"}


def test_a_comma_of_a_remark_stays_also_if_no_code_changes():
    assert _cuts(b'x = [ # r, # s\n    "PKT-1"]\n', b'x = [ # r,\n    "NEW-1", # s\n    "PKT-1"]\n') == {"other"}


@pytest.mark.parametrize("before,after,products", [
    (b"x = " + A + b",\n", b"x = " + A + b", " + B + b",\n", ()),
    (b"x = (" + A + b",)\n", b"x = (" + A + b", " + B + b",)\n", ()),
    (b"x = " + A + b", y\nz()\n", b"x = " + A + b", " + B + b", y\nz()\n", ()),
    (b"x = [\n    " + B + b",\n]\n", b"x = [\n    " + A + b", " + B + b",\n]\n", ()),
    (b"x = [  # old,\n    " + A + b",\n]\n", b"x = [  # old,\n    " + A + b",\n    " + B + b",\n]\n", ()),
    *((b"def f(a):\n    return " + AP + b", g(a)\n", b"def f(a):\n    return " + AP + b", " + BC + b", g(a)\n", ids) for ids in (K1, K2, K4)),
    (b"a = 1; x = {" + A + b", 'at 12'}; b = p == " + B + b"\n", b"a = 1; x = {" + A + b", " + B + b", 'at 13'}; b = p == " + B3 + b"\n", ()),
    (b"@g(12)\nclass E:\n    s = f'{a} 12', b'12', 12, 1.5, {" + A + b", None}\n",
     b"@g(13)\nclass E:\n    s = f'{a} 13', b'13', 13, 1.5, {" + A + b", " + B + b", None}\n", ()),
])
def test_the_members_own_comma_leaves(before, after, products):
    assert _cuts(before, after, products) == {"cascade"}


@pytest.mark.parametrize("number", [b"12_000", b"12e5", b"12j", b"12.5", b".12", b"1.12", b"1e-12", b"12e-3", b"0x12", b"012", b"12_"])
def test_a_part_of_a_number_is_no_number(number):
    assert _cuts(b"x = " + number + b"\n", b"x = " + number.replace(b"12", b"13") + b"\n") == {"other"}
    assert _cuts(b"x = '12.', 12, a[12:12], -12\n", b"x = '13.', 13, a[13:13], -13\n") == {"cascade"}


@pytest.mark.parametrize("ids", list(RUN))
def test_an_id_stands_there_already_in_the_other_quotes(ids):
    assert _cuts(b"x = ['NEW-1', y, \"PKT-1\"]\n", b"x = ['NEW-1', y, \"PKT-1\", " + RUN[ids] + b"]\n", ids) == {"other"}


@pytest.mark.parametrize("ids", [K1, K2, K4])
def test_the_receiver_of_a_bridge_is_one_name_and_never_successor(ids):
    for receiver, answer in ((b"q.", "cascade"), (b"successor.q.", "other"), (b"p.q.", "other")):
        new = b"x = a in (" + b", ".join((receiver + A, receiver + B, b"*" + receiver + C[1:])) + b")\n"
        assert _cuts(b"x = a == " + receiver + A + b"\n", new, ids) == {answer}


@pytest.mark.parametrize("ids", [(), K1, K2, K4])
def test_a_product_chain_has_its_star(ids):
    """Without the star a deeper product chain is a person's edit; with it, or untouched beside a tool's edit, it is none."""
    for old, new, answer in ((b"len(%s)", b"len(%s)", "other"), (b"[a, *%s]", b"[a, *%s]", "cascade"), (b"[a, *q.%s]", b"[a, *q.%s]", "cascade"),
                             (b"q.%s", b"q.%s", "other"), (b"'%s'", b"'%s'", "other")):
        assert _cuts(b"x = " + old % P[1:] + b"\n", b"x = " + new % C[1:] + b"\n", ids) == {answer}
    assert _cuts(b"x = 12, len(" + P[1:] + b")\n", b"x = 13, len(" + P[1:] + b")\n", ids) == {"cascade"}


C3 = b"*successor." + C[1:]


@pytest.mark.parametrize("ids", [K1, K2, K4])
def test_a_chain_needs_a_new_chain_beside_it(ids):
    assert _cuts(b"x = {a, " + P + b"}\n", b"x = {a, " + P + b", " + BC + b"}\n", ids) == {"other"}
    for other in (P[1:], b"*" + A):                          # no chain of the tool's: it neither helps nor leaves a gap
        assert _cuts(b"x = {" + other + b", a}\n", b"x = {" + other + b", a, " + BC + b"}\n", ids) == {"other"}
        assert _cuts(b"x = {" + other + b", " + B + b"}\n", b"x = {" + other + b", " + B + b", " + B3 + b", " + C3 + b"}\n", ids) == {"cascade"}
    assert _cuts(b"x = {a, q.NEW_PACKET}\n", b"x = {a, q.NEW_PACKET, q." + A + b", *q." + P[1:] + b"}\n", ids) == {"cascade"}


def test_what_an_id_is_and_an_index_holds():
    assert _cuts(b'x = ["HOS"]\n', b'x = ["HOS", "NEW-1"]\n') == {"other"}
    assert _cuts(b"x = ['PKT-1', a, \"PKT-2\"]\n", b"x = ['PKT-1', a, \"PKT-2\", \"NEW-1\", 'PRD-1']\n", K1) == {"other"}
    for old in (b"a[%s, b]", b"a[[%s, b]]", b"a[(%s, b)]"):
        assert _cuts(b"x = " + old % A + b"\n", b"x = " + old % (A + b", " + B) + b"\n") == {"other"}
    assert _cuts(b"x = a[f([%s])]\n" % A, b"x = a[f([%s, %s])]\n" % (A, B)) == {"cascade"}


def test_an_old_bridge_that_gets_deeper_is_none_of_this_step():
    old, new = b"x = p in (" + A + b", " + B + b"), {%s}\n", b"x = p in (" + B + b", " + B3 + b"), {%s}\n"
    assert _cuts(old % A, new % (A + b", " + B)) == {"cascade"}


def test_many_bridges_of_one_edit_are_found_in_one_walk(monkeypatch):
    walks, tops = [], R._v26_nodes
    monkeypatch.setattr(R, "_v26_nodes", lambda *args: walks.append(args) or tops(*args))
    before = b"".join(b"x = p == " + A + b"\n" for _ in range(200))
    assert _cuts(before, before.replace(b"== " + A, b"in (" + A + b", " + B + b")")) == {"cascade"}
    assert 0 < len(walks) <= 8


def test_members_and_bridges_stand_in_python_files_only():
    before, after = b"    s = {" + A + b"}\n", b"    s = {" + A + b", " + B + b"}\n"
    assert _judged(R.classify_v26, before, after) == "cascade"
    assert _judged(R.classify_v26, before, after, path="docs/x.md") == "other"
    assert _judged(R.classify_v26, OLD_IF, b"    if p in (" + A + b", " + B + b"):\n", path="docs/x.md") == "other"
    assert _judged(R.classify_v26, b"    n = 12\n", b"    n = 13\n", path="docs/x.md") == "cascade"


def test_the_reading_warns_of_nothing_and_counts_line_ends_as_python_does(recwarn):
    before, after = b"    s = {" + A + b"}\n", b"    s = {" + A + b", " + B + b"}\n"
    assert _judged(R.classify_v26, before, after, above=b'w = "\\d"\ndef f(p, q):\n') == "cascade" and not recwarn.list
    assert _judged(R.classify_v26, before, after, above=b"u = 1\rv = 2\r\ndef f(p, q):\n    # \xc3\xa9\x0c\n") == "cascade"


def test_v26_compares_by_place_and_never_searches_for_the_best_fit(monkeypatch):
    monkeypatch.setattr(R, "difflib", None)
    many = b", ".join([A] * 400)
    assert _judged(R.classify_v26, b"    s = [p, " + many + b", q]\n", b"    s = [q, " + many + b", p]\n") == "other"
    assert _judged(R.classify_v26, b"    s = [" + many + b"]\n", b"    s = [" + many.replace(A, B) + b"]\n") == "cascade"


@pytest.mark.parametrize("front", [b"yield", b"x = a if b else", b"x = a and", b"x = a in", b"x = 1 -", b"x = ", b"x = a[1:"])
def test_a_dot_in_front_of_a_digit_belongs_to_the_number(front):
    end = b"]\n" if b"[" in front else b"\n"
    assert _judged(R.classify_v26, b"    " + front + b".12" + end, b"    " + front + b".13" + end) == "other"
    assert _judged(R.classify_v26, b"    " + front + b" 12" + end, b"    " + front + b" 13" + end) == "cascade"


@pytest.mark.parametrize("path", ["ci/x.yml", "docs/x.md", "scripts/x.py"])
def test_a_dot_in_front_of_a_digit_belongs_to_the_number_in_every_file(path):
    for before in (b"# rel.12\n", b"# rel3.12\n", b"# (a).12\n", b"# a[0].12\n", b"# 2.12\n"):
        assert _judged(R.classify_v26, before, before.replace(b".12", b".13"), path=path) == "other"
    for before in (b"# at 12.\n", b"# 12 of 12, a. 12\n"):
        assert _judged(R.classify_v26, before, before.replace(b"12", b"13"), path=path) == "cascade"


@pytest.mark.parametrize("before,answer", [
    (b"x = '\\12'\n", "other"), (b"x = b'\\12'\n", "other"), (b"x = '1' '12'\n", "other"), (b"x = 'v' '12'\n", "other"), (b"x = 'v\\\n12'\n", "other"),
    (b"x = 12.\n", "other"), (b"x = 1.e-12\n", "other"),
    (b"x = 'v 12', '12', \"12\"\n", "cascade"), (b"x = f'{12} 12' % 12\n", "cascade"), (b"x = -12 # 12\n", "cascade"), (b"x = 'a ' '12'\n", "cascade"),
])
def test_an_edit_of_numbers_alone_passes_the_second_lock_too(monkeypatch, before, answer):
    after = before.replace(b"12", b"13")
    assert _cuts(before, after) == {answer}
    monkeypatch.setattr(R, "_v26_alike", lambda *args: True)
    assert _cuts(before, after) == {"cascade"}


def test_a_number_in_a_file_that_python_cannot_read_stands_for_itself():
    for before in (b"x = (12\n", b"# 12\n", b"x = 12 12\n"):
        assert _cuts(before, before.replace(b"12", b"13")) == {"cascade"}


INDEX = ["a[*%s]", "a[b, %s]", "a[%s, b]", "a[b, (c, %s)]", "a[%s:]", "a[:%s]", "a[b:c:%s]", "a[%s if b else c]", "a[b if c else %s]", "a[(z := %s)]", "a[b, *%s]", "a[*(b, %s)]",
         "f(*%s)", "f(*%s, b)", "f(b, *%s, c=d)", "f(*(%s if b else c))", "f(*(z := %s))", "a[b](*%s)", "a[%s + b]", "a[{b: %s}]", "a[{b, %s}]",
         "a[b if %s else c]", "a[b in %s]", "a[[b for b in %s]]", "a[%s[0]]", "a[b[%s]]", "a[%s.index(b)]", "a[not %s]", "a[b or %s]", "a[lambda: %s]", "f(*(b, %s))", "f(*(%s + b))",
         "f(*{b: %s})", "f(*(b for b in %s))", "f(*%s.copy())"]
PLAIN = ["a[f(%s)]", "a[[b, %s]]", "a[[b, %s + c]]", "a[f({b: %s})]", "f({b: %s})", "f(%s + b)", "%s.index(b)", "a.b(%s)[c]", "[b for b in %s]", "{b: %s}", "a[b.c(%s), d]", "f(%s)", "f(b, %s)", "f(c=%s)", "f(%s if b else c)", "f([*%s])", "[*%s]", "(b, *%s)", "(b, %s)", "%s[0]", "a[f(*b, c=%s)]",
         "f(*g(%s))", "f(*[b, [%s]])"]


@pytest.mark.parametrize("ids", [(), K1])
@pytest.mark.parametrize("form,answer", [(f, "other") for f in INDEX] + [(f, "cascade") for f in PLAIN])
def test_m1_an_index_and_unpacked_arguments_hold_no_member(form, answer, ids):
    more = b", " + (BC if ids else B)
    for one, two in ((b"[", b"]"), (b"(", b")")):
        inner = one + (AP if ids else A) + b", y" + two
        old = b"x = " + form.encode() % inner + b"\n"
        assert _cuts(old, old.replace(b", y" + two, more + b", y" + two), ids) == {answer}, old


def test_the_brackets_of_a_class_are_read_like_a_calls():
    old = b"class C(*[" + A + b", y]):\n    z = [" + A + b", y]\n"
    assert _cuts(old, old.replace(b", y]):", b", " + B + b", y]):")) == {"other"}
    assert _cuts(old, old.replace(b", y]\n", b", " + B + b", y]\n")) == {"cascade"}


NEAR = [b"# coding: see there\n", b"# transcoding = none\n", b"import a\n# coding: latin-1\n", b"\\\n", b"y = 1\n\\\n", b"y = 1; \\\n", b"# r \\\n", b"y = 1\\\n\n", b"\n\n", b"'''\n# coding: x\n''';", b"\x0c\n"]


@pytest.mark.parametrize("line", NEAR)
def test_what_stands_beside_the_statement_changes_no_answer(line):
    for old, new in ((b"x = [" + A + b"]\n", b"x = [" + A + b", " + B + b"]\n"), (b"x = p == " + A + b"\n", b"x = p in (" + A + b", " + B + b")\n"), (b"x = 12\n", b"x = 13\n"), (b"x = '12'\n", b"x = '13'\n")):
        for head, tail in ((b"import a\n\n" + line, b""), (b"import a\n\n" + line, b"z = 1\n"), (b"import a\n\n", line + b"z = 1\n"), (b"import a\n\n" + line, line + b"z = 1\n")):
            assert _cuts(head + old + tail, head + new + tail) == {"cascade"}, (head, tail)


def test_the_first_two_lines_name_the_encoding_of_both_files():
    old, new = b"x = [" + A + b"]\n", b"x = [" + A + b", " + B + b"]\n"
    for head in (b"# coding: utf-8\n", b"#!/bin/sh\n# coding: utf-8\n", b"# r\n\n# coding: latin-1\n"):
        assert _cuts(head + old, head + new) == {"cascade"}
    for head in (b"# coding: latin-1\n", b"# r\n# coding: latin-1\n"):
        assert _cuts(head + old, head + new) == {"other"}
    context = {"prevValidator": "pv", "prevTest": "pt", "newPacket": "NEW-1", "products": [], "steps": [1, 1], "pairs": [[7, 8]], "newTests": []}
    after = b"# coding: utf-8\nx = 1\n"                      # the old file was read as utf-7: not the same program
    assert R.classify_v26("scripts/x.py", after, 0, after, after.replace(b"8", b"7"), context, set()) == "other"


@pytest.mark.parametrize("old,new", [(b"x = [" + A + b"]", b"x = [" + A + b", " + B + b"]"), (b"x = p == " + A, b"x = p in (" + A + b", " + B + b")"), (b"x = '12'", b"x = '13'")])
def test_the_statements_of_the_second_lock_are_found_in_one_walk(monkeypatch, old, new):
    steps = []
    window, find = R._v26_window, R._v26_span
    monkeypatch.setattr(R, "_v26_span", lambda node: steps.append(1) or find(node))
    counts = []
    for n in (200, 800):
        rest = b';"""\n"""' * n + b"\n"
        after, before = new + rest, old + rest
        R.V26_READ.update(text=None)
        steps.clear()
        assert R.classify_v26("scripts/x.py", after, 0, new, old, {"prevValidator": "pv", "prevTest": "pt", "newPacket": "NEW-1", "products": [], "steps": [1, 1],
                                                                 "pairs": [[12, 13]], "newTests": []}, set()) == "cascade"
        counts.append(len(steps))
        first, last, tops = window(after, 0, 4)
        assert (first, last, len(tops)) == (0, len(after) - 1, n + 1)
    assert counts[1] < 5 * counts[0]


def _blind_spots(raw):
    """What the rule does not see in a Python file: its three known limits on numbers. Main has none of them."""
    found = ["a UTF-8 mark"] if raw.startswith(b"\xef\xbb\xbf") else []
    names = (re.match(rb"[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)", line) for line in re.split(rb"\r\n|\r|\n", raw, maxsplit=2)[:2])
    found += ["another encoding"] if any(name and name.group(1).lower() != b"utf-8" for name in names) else []
    return found + (["a sign by its name"] if b"\\" + b"N{" in raw else [])


def _readable(raw):
    """Python can read the file. In one that it cannot read, the rule judges a number by its form alone."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            ast.parse(raw)
        except (SyntaxError, ValueError, RecursionError):
            return False
    return True


def test_no_python_file_has_what_the_rule_does_not_see():
    # If a file ever needs one of the three, this is red: first the rule is repaired, then the file comes.
    # So is a file that Python cannot read: the rule's second lock asks the parser and has no answer there.
    assert _readable(b'if p == "\\12":\n    pass\n') and not _readable(b'if p == ("\\12":\n    pass\n')
    line = b"# cod" + b"ing: "
    for raw, found in ((b"x = 1\n", []), (line + b"utf-8\n", []), (b"\n\n" + line + b"latin-1\n", []), (b"x = 1\n\xef\xbb\xbf", []),
                       (b"\xef\xbb\xbfx = 1\n", ["a UTF-8 mark"]), (line + b"latin-1\n", ["another encoding"]),
                       (b"#!x\r" + line + b"UTF-8-SIG\r", ["another encoding"]), (b"x = '\\" + b"N{DIGIT ONE}'\n", ["a sign by its name"])):
        assert _blind_spots(raw) == found, raw
    seen, bad = 0, {}
    for path in ROOT.rglob("*.py"):     # by this pattern: a listing that could give a catalog file is for the frozen readers alone
        parts = path.relative_to(ROOT).parts
        if not any(part.startswith(".") or part in ("__pycache__", "node_modules") for part in parts[:-1]) and path.is_file():
            seen += 1
            raw = path.read_bytes()
            found = _blind_spots(raw) + ([] if _readable(raw) else ["Python cannot read it"])
            if found:
                bad["/".join(parts)] = found
    assert seen > 700 and bad == {}


def _stream(nodes):
    records = [{"event": "PASSED", "node": n, "durationUs": [1, 1, 1], "tUs": [i, i, i]} for i, n in enumerate(nodes)]
    records.append({"event": "SESSION_END", "tUs": len(nodes), "exitCode": 0, "incomplete": False, "reasons": [],
                    "starts": 3 * len(nodes), "ends": 3 * len(nodes), "failed": 0, "skipped": 0, "dropped": 0})
    return b"".join(D.PREFIX + json.dumps({"v": 3, "seq": i + 1, **x}).encode() + b"\n" for i, x in enumerate(records))


@pytest.mark.parametrize("nodes,status,reasons", [
    (("a" * 64, "b" * 64), "COMPLETE", []), (("a" * 64, "a" * 64), "INCOMPLETE", ["REPEATED_TEST"]),
    (("a" * 64, "b" * 64, "a" * 64), "INCOMPLETE", ["REPEATED_TEST"])])
def test_one_test_counts_once(nodes, status, reasons):
    summary = D.summarize_nested(_stream(nodes))
    assert (summary["status"], summary["incompleteReasons"], summary["passedTests"]) == (status, reasons, len(nodes))
