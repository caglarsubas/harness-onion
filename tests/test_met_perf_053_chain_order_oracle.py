"""Outside tests for the order of the chain: scripts/run_validator.py with scripts/chain_order.py beside it.

Each case has a made-up folder of its own below tmp_path, with copies of the two files and made-up scripts and modules,
and every start and every call runs in a process of its own. The number in a name is the number of the case.
A made-up module does its imports and then prints its own name; the made-up script is s.py and prints s.
"""
import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from textwrap import dedent
from typing import NamedTuple

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
FILES = ("run_validator.py", "chain_order.py")
REFUSED = "run_validator: refused: "
CHAIN = REFUSED + "the chain's module "
DEPTH = 400
LAST_LIMIT = 60
AT_ONCE = 4

# A file that must not be read: it holds a refused form, and it would show itself if it ran.
TRAP = b"from . import nothere\nprint('TRAP')\n"
GRAMMAR = b"def (\n"
ZERO = b"x = 1\n\0\n"
NO_TEXT = b"x = '\xff'\n"

# One small driver for all direct calls. It takes what to do as one word of JSON.
DRIVER = '''
import importlib
import json
import os
import sys

spec = json.loads(sys.argv[1])
folder = os.path.join(os.getcwd(), "scripts")
target = os.path.join(folder, "s.py")
sys.path[0] = folder
import chain_order

words = [spec["prefix"]] if "prefix" in spec else []
if spec.get("prefix"):
    sys.path[0] = os.getcwd()
say = {}
if "limit" in spec:
    sys.setrecursionlimit(spec["limit"])
try:
    if spec["do"] == "order":
        say["got"] = chain_order.order(target)
    elif spec["do"] == "successors":
        say["got"] = chain_order.successors(folder, spec["name"])
    else:
        chain_order.load(target, *words)
except chain_order.Unreadable:
    say["unreadable"] = True
if "then" in spec:
    print("back")
    sys.setrecursionlimit(spec["limit"])
    importlib.import_module(spec["then"])
    print("done")
say["list"] = isinstance(say.get("got"), list)
say["text"] = all(isinstance(name, str) for name in say.get("got") or ())
say["loaded"] = sorted(
    name for name, module in list(sys.modules.items())
    if os.path.dirname(getattr(module, "__file__", None) or "") == folder
    and name not in ("__main__", "chain_order", "scripts.chain_order")
)
print("DRIVER " + json.dumps(say))
'''

# What the starter did before it knew an order, for the words that Python itself says.
TODAY = '''
import os
import runpy
import sys

sys.setrecursionlimit(2000)
sys.path[0] = os.path.join(os.getcwd(), "scripts")
runpy.run_path(os.path.join(sys.path[0], sys.argv[1]), run_name="__main__")
'''

# The starter in a process that had a limit of its own before.
LIMIT_BEFORE = '''
import os
import runpy
import sys

sys.setrecursionlimit(int(sys.argv[1]))
sys.path[0] = os.path.join(os.getcwd(), "scripts")
sys.argv = ["scripts/run_validator.py", "scripts/s.py"]
runpy.run_path("scripts/run_validator.py", run_name="__main__")
'''

TURNED = '''

_first_order = order


def order(target):
    print("ORDER-TURNED")
    return list(reversed(_first_order(target)))
'''

TAKEN_OUT = '''


def order(target):
    print("ORDER-OUT")
    return []
'''

# The script's look at the loaded modules of its folder.
LOADED = '''
import os
import sys
here = os.path.dirname(os.path.abspath(__file__))
print(sorted(name for name, module in list(sys.modules.items())
             if os.path.dirname(getattr(module, "__file__", None) or "") == here
             and name not in ("__main__", "chain_order")))
'''


class Got(NamedTuple):
    code: object
    out: str
    err: str

    @property
    def lines(self):
        return self.out.splitlines()


def cut(text):
    shown = ascii(text)
    return shown if len(shown) <= 500 else shown[:150] + " ... " + shown[-320:]


class Box:
    """The made-up folder of one case, its processes and its message."""

    def __init__(self, root, number, rule=""):
        self.root = Path(os.path.realpath(root))
        self.folder = self.root / "scripts"
        self.number = number
        self.rule = rule

    def holds(self, rule):
        self.rule = rule
        self.folder.mkdir(parents=True)
        for name in FILES:
            if not (SCRIPTS / name).is_file():
                self.miss(f"what came is that scripts/{name} is not there")
            shutil.copyfile(SCRIPTS / name, self.folder / name)
        return self

    def sub(self, name):
        return Box(self.root / name, self.number).holds(self.rule)

    def miss(self, came):
        pytest.fail(f"{self.number} holds {self.rule}: {came}", pytrace=False)

    def need(self, truth, wanted, got):
        if not truth:
            code = f"no end within {LAST_LIMIT} seconds" if got.code is None else f"exit {got.code}"
            self.miss(f"wanted {wanted}, but what came is {code}, output {cut(got.out)}, errors {cut(got.err)}")

    def put(self, **files):
        for name, text in files.items():
            if isinstance(text, str):
                text = (dedent(text).strip("\n") + f"\nprint({name!r})\n").encode("ascii")
            (self.folder / f"{name}.py").write_bytes(text)
        return self

    def add_to_order(self, text):
        with open(self.folder / "chain_order.py", "a", encoding="utf-8") as copy:
            copy.write(text)

    def start(self, name="s", words=(), flags=(), cwd=None, **env):
        starter = "scripts/run_validator.py" if cwd is None else str(self.folder / "run_validator.py")
        return [sys.executable, *flags, starter, f"scripts/{name}.py", *words], cwd or self.root, env

    def file(self, name, text, *words):
        (self.root / name).write_text(text, encoding="ascii")
        return [sys.executable, name, *words], self.root, {}

    def today(self):
        return self.file("today.py", TODAY, "s.py")

    def call(self, do, **spec):
        return self.file("driver.py", DRIVER, json.dumps(dict(spec, do=do)))

    def one(self, job):
        args, cwd, env = job
        clean = {name: value for name, value in os.environ.items() if not name.startswith("PYTHON")}
        clean["PYTHONDONTWRITEBYTECODE"] = "1"
        clean.update(env)
        child = subprocess.Popen(
            args, cwd=cwd, env=clean, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        with open(self.root / "pids.txt", "a", encoding="ascii") as book:
            book.write(f"{child.pid}\n")
        try:
            out, err = child.communicate(timeout=LAST_LIMIT)
            code = child.returncode
        except subprocess.TimeoutExpired:
            child.kill()
            out, err = child.communicate()
            code = None
        return Got(code, out.decode("utf-8", "backslashreplace"), err.decode("utf-8", "backslashreplace"))

    def run(self, *jobs):
        with ThreadPoolExecutor(AT_ONCE) as pool:
            return list(pool.map(self.one, jobs))

    # What must come.

    def is_ok(self, got, *lines, err=""):
        self.need(
            got.code == 0 and got.lines == list(lines) and got.err == err,
            f"exit 0, the lines {cut(' '.join(lines))} and errors {cut(err)}", got,
        )

    def is_refused(self, got, names, lines=None):
        names = [names] if isinstance(names, str) else names
        found = re.fullmatch(re.escape(CHAIN) + r"([A-Za-z0-9_]+)(?![A-Za-z0-9_])(.*[A-Za-z].*)\n", got.err)
        wanted = f"exit 64, no output and one line that refuses the chain's module {' or '.join(names)}"
        self.need(got.code == 64 and got.out == "" and found and found.group(1) in names, wanted, got)
        if lines:
            numbers = [int(number) for number in re.findall(r"\b\d+\b", found.group(2))]
            self.need(
                any(lines[0] <= number <= lines[1] for number in numbers),
                f"{wanted} with a line number from {lines[0]} to {lines[1]}", got,
            )

    def is_python(self, got, today, words, *lines):
        """Exit 1 with Python's own last line, the same one as without an order."""
        last = (got.err.splitlines() or [""])[-1]
        before = (today.err.splitlines() or [""])[-1]
        self.need(
            got.code == 1 and got.lines == list(lines) and REFUSED not in got.err
            and last == before and all(word in last for word in words),
            f"exit 1, the lines {cut(' '.join(lines))} and Python's own last line {cut(before)}", got,
        )

    def is_error(self, got, last, *lines):
        self.need(
            got.code == 1 and got.lines == list(lines) and REFUSED not in got.err
            and (got.err.splitlines() or [""])[-1] == last,
            f"exit 1, the lines {cut(' '.join(lines))} and the last line {cut(last)}", got,
        )

    def said(self, got):
        """What the driver says, and the lines that came before."""
        lines = got.lines
        self.need(got.code == 0 and lines and lines[-1].startswith("DRIVER "), "an answer of the call", got)
        return json.loads(lines[-1][len("DRIVER "):]), lines[:-1]

    def is_order(self, got, names):
        say, before = self.said(got)
        self.need(
            say.get("got") == list(names) and not before and not say["loaded"],
            f"the list {cut(' '.join(names))} from the call, with nothing imported", got,
        )

    def is_unreadable(self, got):
        say, before = self.said(got)
        self.need(
            say.get("unreadable") is True and not before and not say["loaded"],
            "Unreadable from the call, with nothing imported", got,
        )

    def is_load(self, got, lines, loaded):
        say, before = self.said(got)
        self.need(
            "unreadable" not in say and before == list(lines) and say["loaded"] == sorted(loaded),
            f"from load the lines {cut(' '.join(lines))} and the modules {cut(' '.join(sorted(loaded)))}", got,
        )

    def check(self, order=None, start=None):
        """The usual case: what order gives, and the lines of a start."""
        jobs = [] if order is None else [self.call("order")]
        jobs += [] if start is None else [self.start()]
        came = self.run(*jobs)
        if order is not None:
            self.is_order(came[0], order)
        if start is not None:
            self.is_ok(came[-1], *start)

    def check_refused(self, names, lines=None):
        started, ordered = self.run(self.start(), self.call("order"))
        self.is_refused(started, names, lines)
        self.is_unreadable(ordered)


@pytest.fixture
def box(tmp_path, request):
    part, number = re.search(r"s([1-4])_(\d\d)_", request.node.name).groups()
    return Box(tmp_path, f"S{part}-{number}")


def table(rows):
    return pytest.mark.parametrize("row", [pytest.param(row[1:], id=row[0]) for row in rows])


# S1. The depth


def names_of_chain():
    return [f"m{number:03d}" for number in range(1, DEPTH + 1)]


def deep(box, form="import {0}"):
    """s imports m001, m001 imports m002, and so on to the newest."""
    names = names_of_chain()
    box.put(s=f"import {names[0]}")
    for name, newer in zip(names, names[1:]):
        box.put(**{name: form.format(newer)})
    box.put(**{names[-1]: ""})
    return names[::-1]


def test_s1_01_a_chain_of_400_starts(box):
    box.holds("rules 3 and 5, that 400 modules load one by one, the newest first, under the limit of 500")
    newest_first = deep(box)
    box.is_ok(box.run(box.start())[0], *newest_first, "s")


@table([
    ("s1_02_the_order_turned_round", "that 400 modules fail with the order turned round", TURNED, "ORDER-TURNED"),
    ("s1_03_the_order_taken_out", "that 400 modules do not start with the order taken out", TAKEN_OUT, "ORDER-OUT"),
])
def test_start_without_the_order(box, row):
    rule, text, mark = row
    box.holds(f"rule 5 and the part What the author calls, {rule}")
    deep(box)
    box.add_to_order(text)
    got = box.run(box.start())[0]
    box.need(
        got.code == 1 and mark in got.lines and "s" not in got.lines and "RecursionError" in got.err,
        f"exit 1 with RecursionError, the line {mark} and no line s", got,
    )


def test_s1_04_load_of_400_under_500(box):
    box.holds("rules 3 and 5, that load brings 400 modules in under 500 and the oldest is there afterwards")
    newest_first = deep(box)
    got = box.run(box.call("load", limit=500, then="m001"))[0]
    box.is_load(got, [*newest_first, "back", "done"], newest_first)


def test_s1_05_load_with_the_order_turned_round(box):
    box.holds("the part What the author calls, that load under 500 fails with the order turned round")
    deep(box)
    box.add_to_order(TURNED)
    got = box.run(box.call("load", limit=500, then="m001"))[0]
    box.need(
        got.code == 1 and "ORDER-TURNED" in got.lines and "back" not in got.lines and "RecursionError" in got.err,
        "a RecursionError out of load", got,
    )


def test_s1_06_load_with_the_order_taken_out(box):
    box.holds("the part What the author calls, that nothing is loaded with the order taken out and 500 is too low then")
    deep(box)
    box.add_to_order(TAKEN_OUT)
    got = box.run(box.call("load", limit=500, then="m001"))[0]
    box.need(
        got.code == 1 and got.lines == ["ORDER-OUT", "back"] and "RecursionError" in got.err,
        "load to come back with nothing imported and then a RecursionError from the oldest module", got,
    )


def test_s1_07_order_of_400_under_500(box):
    box.holds("rule 5, that 400 modules are read under the limit of 500")
    newest_first = deep(box)
    box.is_order(box.run(box.call("order", limit=500))[0], newest_first)


def test_s1_08_load_of_400_in_the_other_form(box):
    box.holds("rules 4 and 5, that load brings 400 modules in as scripts.NAME under 500")
    newest_first = deep(box, "if __package__:\n    from scripts import {0}\nelse:\n    import {0}")
    got = box.run(box.call("load", prefix="scripts.", limit=500, then="scripts.m001"))[0]
    box.is_load(got, [*newest_first, "back", "done"], ["scripts." + name for name in newest_first])


LIMIT_LINE = "import sys\nprint({0!r}, sys.getrecursionlimit())\n"


def test_s1_09_the_two_limits(box):
    box.holds("rule 5, that the limit is 500 for the modules and then 2,000 for the script")
    box.put(
        s=("import a\n" + LIMIT_LINE.format("s")).encode(),
        a=("import b\n" + LIMIT_LINE.format("a")).encode(),
        b=LIMIT_LINE.format("b").encode(),
    )
    box.is_ok(box.run(box.start())[0], "b 500", "a 500", "s 2000")


# S2. What is read

NOT_THERE = "try:\n    {0}\nexcept ImportError:\n    nothere = None"


@table([
    ("s2_01_import_a", "row 1, `import a` is the module a", dict(s="import a", a=""), ["a"], ["a", "s"]),
    ("s2_02_import_as_and_two", "row 1, `import a as b, c` is the modules a and c",
     dict(s="import a as b, c", a="", b=TRAP, c=""), ["a", "c"], ["a", "c", "s"]),
    ("s2_03_from_a_import_x", "row 1, `from a import x` is the module a",
     dict(s="from a import x", a="x = 1", x=TRAP), ["a"], ["a", "s"]),
    ("s2_04_from_scripts_import_a", "row 1, `from scripts import a` is the module a",
     dict(s="from scripts import a", a=""), ["a"], None),
    ("s2_05_from_scripts_a_import_x", "row 1, `from scripts.a import x` is the module a",
     dict(s="from scripts.a import x", a="x = 1", x=TRAP), ["a"], None),
    ("s2_06_import_scripts_a", "row 1, `import scripts.a` is the module a",
     dict(s="import scripts.a", a=""), ["a"], None),
    ("s2_08_names_from_outside", "row 1, a name from outside the folder is no module of the chain",
     dict(s="from __future__ import annotations\nimport json\nimport os.path\nfrom os import path", path=TRAP),
     [], ["s"]),
    ("s2_10_try_with_the_same_module_again", "row 3, an `except` may name the same module again",
     dict(s="try:\n    from scripts.a import x\nexcept ImportError:\n    from a import x", a="x = 1"),
     ["a"], ["a", "s"]),
    ("s2_11_a_further_try_in_an_except", "row 3, an `except` may hold a further `try`",
     dict(s="""
          try:
              from scripts import a
          except ImportError:
              try:
                  import a
              except ImportError:
                  a = None
          """, a=""), ["a"], ["a", "s"]),
    ("s2_12_a_try_with_two_modules", "row 3, the body of a `try` is read",
     dict(s="try:\n    import a\n    from b import x\nexcept ImportError:\n    import a", a="", b="x = 1"),
     ["a", "b"], ["a", "b", "s"]),
    ("s2_13_one_statement_with_json_and_a", "row 3 (answer 4), a statement with a module and json is the module",
     dict(s="try:\n    import json, a\nexcept ImportError:\n    pass", a=""), ["a"], ["a", "s"]),
    ("s2_14_json_in_an_except", "row 6, an `except` that names nothing of the folder is not refused",
     dict(s="try:\n    import a\nexcept ImportError:\n    import json", a=""), ["a"], ["a", "s"]),
    ("s2_15_a_try_with_names_from_outside", "row 3, a `try` with names from outside alone is not refused",
     dict(s="try:\n    import json\nexcept ImportError:\n    import csv"), [], ["s"]),
    ("s2_18_a_missing_name_in_a_module", "rule 7, a missing name alone in the `try` of a module is Python's",
     dict(s="import a", a=NOT_THERE.format("import nothere") + "\nimport b", b=""), None, ["b", "a", "s"]),
    ("s2_19_an_import_in_a_function", "row 5, an import inside a function stays where it is",
     dict(s="import a\ndef f():\n    import late\nprint('before')\nf()", a="", late=""),
     ["a"], ["a", "before", "late", "s"]),
    ("s2_20_functions_that_nobody_calls", "row 5, an import inside a function is not read",
     dict(s="import a", late=TRAP,
          a="async def f():\n    import late\ndef g():\n    def h():\n        import late\n    return h"),
     ["a"], ["a", "s"]),
    ("s2_21_the_order_of_the_lines", "rule 3, two modules of one file come in the order of its lines",
     dict(s="import b\nimport a", a="", b=""), ["b", "a"], ["b", "a", "s"]),
    ("s2_23_after_all_that_it_imports", "rule 3, a module comes after all that it imports, and once",
     dict(s="import b\nimport c", b="import d", c="import d\nimport e", d="", e=""),
     ["d", "b", "e", "c"], ["d", "b", "e", "c", "s"]),
    ("s2_24_needed_by_an_earlier_one", "rule 3, a module that an earlier one needs comes before it",
     dict(s="import c\nimport b", b="", c="import b"), ["b", "c"], ["b", "c", "s"]),
    ("s2_25_named_three_times", "rule 3, a module that one file names three times comes once",
     dict(s="import a\nfrom a import x\nimport a as z", a="x = 1"), ["a"], ["a", "s"]),
    ("s2_26_brackets_and_line_breaks", "rule 2, brackets, comments and line breaks need no rule",
     dict(s="from a import (\n    x,  # import trap1\n    y\n)\nimport \\\n    b", a="x = y = 1", b="", trap1=TRAP),
     ["a", "b"], ["a", "b", "s"]),
    ("s2_27_prose_that_looks_like_an_import", "rule 2, prose, comments and texts are no imports",
     dict(s='"""\nimport trap1\nfrom . import trap1\n"""\n# import trap1\nimport a',
          a='"""prose\nimport trap1\n"""\nx = """\nfrom . import trap1\nimport trap1\n"""\n# from . import trap1',
          trap1=TRAP), ["a"], ["a", "s"]),
    ("s2_28_a_coding_line_and_a_mark", "rule 2, a file is read as Python's own parser reads it",
     dict(s="import a\nimport b", a=b"# -*- coding: latin-1 -*-\nimport c\nx = '\xe9'\nprint('a')\n",
          b=b"\xef\xbb\xbfimport d\nprint('b')\n", c="", d=""), ["c", "a", "d", "b"], ["c", "a", "d", "b", "s"]),
    ("s2_36_from_a_import_star", "row 2 (answer 13), `from a import *` is the module a",
     dict(s="from a import *\nassert x", a="x = 1"), ["a"], ["a", "s"]),
    ("s2_39_a_try_in_the_body_of_a_try", "row 3 (answer 11), the body of a `try` may hold a further `try`",
     dict(s="""
          try:
              try:
                  from scripts import a
              except ImportError:
                  import a
          except ImportError:
              a = None
          """, a=""), ["a"], ["a", "s"]),
    ("s2_40_the_order_of_the_else_branch", "row 4 (answer 2), the order is that of the `else` branch",
     dict(s="if __package__:\n    from scripts import a, b\nelse:\n    import b, a", a="", b=""),
     ["b", "a"], ["b", "a", "s"]),
])
def test_read(box, row):
    rule, files, order, start = row
    box.holds(rule if rule.startswith("rule") else f"rule 2, {rule}")
    box.put(**files).check(order, start)


def test_s2_07_the_forms_with_scripts_in_a_chain(box):
    box.holds("rule 2, row 1, that the three forms with scripts are read in modules as well")
    box.put(s="import k1", k1="from scripts import k2", k2="import scripts.k3", k3="from scripts.k4 import x",
            k4="x = 1")
    got = box.run(box.call("load", prefix="scripts."))[0]
    box.is_load(got, ["k4", "k3", "k2", "k1"], ["scripts.k1", "scripts.k2", "scripts.k3", "scripts.k4"])


def test_s2_09_the_two_branches(box):
    box.holds("rule 2, row 4, that both branches of `if __package__:` name the same modules, each once")
    form = "if __package__:\n    from scripts import {0}\nelse:\n    import {0}"
    box.put(s=form.format("a"), a=form.format("b"), b="")
    ordered, started, loaded = box.run(box.call("order"), box.start(), box.call("load", prefix="scripts."))
    box.is_order(ordered, ["b", "a"])
    box.is_ok(started, "b", "a", "s")
    box.is_load(loaded, ["b", "a"], ["scripts.a", "scripts.b"])


def test_s2_16_a_missing_name_alone_in_a_try(box):
    box.holds("rule 7, that the script goes on after a missing name alone in a `try`")
    box.put(s="import a\n" + NOT_THERE.format("import nothere"), a="").check(start=["a", "s"])


def test_s2_17_a_missing_name_as_scripts_name(box):
    box.holds("rule 7, that the script goes on after a missing scripts.NAME alone in a `try`")
    forms = ("from scripts import nothere", "import scripts.nothere", "from scripts.nothere import x")
    box.put(a="", **{f"s{at}": "import a\n" + NOT_THERE.format(form) for at, form in enumerate(forms)})
    for at, got in enumerate(box.run(*(box.start(f"s{at}") for at in range(3)))):
        box.is_ok(got, "a", f"s{at}")


def test_s2_22_two_modules_on_one_line(box):
    box.holds("rule 3, that two modules on one line come as Python takes them")
    for at, text in enumerate(("import b, a", "import b; import a")):
        box.sub(f"r{at}").put(s=text, a="", b="").check(["b", "a"], ["b", "a", "s"])


def test_s2_29_files_that_nobody_imports(box):
    box.holds("rule 2, that only files that the chain imports are read")
    box.put(s="import a", a="", grammar=GRAMMAR, relative=TRAP, x1="import x2", x2="import x1")
    (box.folder / "link.py").symlink_to(box.folder / "a.py")
    box.check(["a"], ["a", "s"])


def test_s2_30_a_script_without_a_chain(box):
    box.holds("rule 3, that the script itself is not among the modules")
    for at, text in enumerate(("", "import json")):
        box.sub(f"r{at}").put(s=text).check([], ["s"])


def test_s2_31_load_leaves_the_script_out(box):
    box.holds("rule 3, that load imports the modules and not the script")
    box.put(s="import a", a="")
    box.is_load(box.run(box.call("load"))[0], ["a"], ["a"])


def test_s2_32_successors_of_one_file(box):
    box.holds("the part What the author calls, that successors gives what one file imports and nothing deeper")
    box.put(s="import a", a="import c\nimport b", b="import d", c="", d="")
    came = box.run(*(box.call("successors", name=name) for name in "abd"))
    for got, names in zip(came, (["c", "b"], ["d"], [])):
        box.is_order(got, names)


def test_s2_33_load_finds_order_at_each_call(box):
    box.holds("the part What the author calls, that load finds order by its name at each call")
    box.put(s="import a\nimport b", a="", b="")
    got = box.run(box.file("turns.py", """
import os
import sys
folder = os.path.join(os.getcwd(), "scripts")
sys.path[0] = folder
import chain_order
first = chain_order.order
chain_order.order = lambda target: []
chain_order.load(os.path.join(folder, "s.py"))
print("between")
chain_order.order = first
chain_order.load(os.path.join(folder, "s.py"))
"""))[0]
    box.is_ok(got, "between", "a", "b")


def test_s2_34_the_calls_speak_text(box):
    box.holds("the part What the author calls (answer 1), that the calls take and give text, and successors a list")
    box.put(s="import a", a="import b", b="")
    ordered, followed = box.run(box.call("order"), box.call("successors", name="a"))
    box.is_order(ordered, ["b", "a"])
    box.is_order(followed, ["b"])
    box.need(box.said(ordered)[0]["text"], "names that are text from order", ordered)
    box.need(box.said(followed)[0]["text"] and box.said(followed)[0]["list"], "a list of text", followed)


def test_s2_35_successors_gives_names_of_the_folder_once(box):
    box.holds("the part What the author calls (answer 1), that successors gives only names of the folder, each once")
    text = "import json\nimport c\nimport nothere\nimport b\nfrom c import x\nimport b"
    box.put(s="import a", a=text, b="", c="x = 1")
    box.is_order(box.run(box.call("successors", name="a"))[0], ["c", "b"])


def test_s2_37_a_name_below_a_module(box):
    box.holds("rule 2, row 2 (answer 13), that `import a.b` and `from a.b import x` are the module a")
    for at, text in enumerate(("import a.b", "from a.b import x")):
        box.sub(f"r{at}").put(s=text, a="", b=TRAP, x=TRAP).check(["a"])


def test_s2_38_import_scripts_alone(box):
    box.holds("rule 2, row 2 (answer 13), that `import scripts` alone names no module of the folder")
    box.put(s="import scripts", a=TRAP)
    ordered, started = box.run(box.call("order"), box.start(PYTHONPATH=str(box.root)))
    box.is_order(ordered, [])
    box.is_ok(started, "s")


@table([
    ("s2_41_a_method", "in a method", "class K:\n    def f(self):\n        import late"),
    ("s2_42_a_function_under_an_if", "in a function under another statement",
     "if True:\n    def f():\n        import late"),
    ("s2_43_a_relative_import_in_a_function", "as a relative one in a function",
     "def f():\n    from . import late\n    from .nothere import x"),
])
def test_not_read(box, row):
    where, text = row
    box.holds(f"rule 2, rows 5 and 8 (answer 8), that an import {where} is not read and not refused")
    box.put(s="import a", a=text, late=TRAP).check(["a"], ["a", "s"])


# S3. What is refused, and what is not


def with_form(text):
    """A module whose form begins on line 17."""
    return "# a line before the form\n" * 16 + dedent(text).strip("\n")


def usual_chain(box, bad):
    """s imports old; old imports the healthy n1 and then bad; t and u are healthy modules."""
    return box.put(s="import old", old="import n1\nimport bad", n1="", t="x = 1", u="", bad=bad)


@table([
    ("s3_01_an_if", "row 6, another `if`", 17, "if True: import t"),
    ("s3_02_an_if_with_scripts", "row 6, another `if` with `from scripts`", 17, "if True: from scripts import t"),
    ("s3_03_if_not_package", "row 6, `if not __package__:`", 20,
     "if not __package__:\n    import t\nelse:\n    from scripts import t"),
    ("s3_04_if_package_without_else", "row 4, `if __package__:` without `else:`", 17,
     "if __package__: from scripts import t"),
    ("s3_05_with", "row 6, a `with`", 17, "with open(__file__): import t"),
    ("s3_06_for", "row 6, a `for`", 17, "for i in (1,): import t"),
    ("s3_07_while", "row 6, any other statement such as `while`", 18, "while True:\n    import t\n    break"),
    ("s3_08_match", "row 6, a `match`", 19, "match 1:\n    case 1:\n        import t"),
    ("s3_09_class", "row 6, a class body", 17, "class K: import t"),
    ("s3_10_except_star", "row 6, an `except*`", 20, "try:\n    import t\nexcept* ImportError:\n    import t"),
    ("s3_11_else_of_a_try", "row 6, the `else` of a `try`", 22,
     "try:\n    pass\nexcept ImportError:\n    pass\nelse:\n    import t"),
    ("s3_12_finally_of_a_try", "row 6, the `finally` of a `try`", 20, "try:\n    pass\nfinally:\n    import t"),
    ("s3_13_another_module_in_an_except", "row 6, an `except` with another module", 20,
     "try:\n    import t\nexcept ImportError:\n    import u"),
    ("s3_14_a_module_after_a_missing_name", "row 6, an `except` with a module that the body does not name", 20,
     "try:\n    import nothere\nexcept ImportError:\n    import t"),
    ("s3_15_a_module_and_json", "row 7, a `try` with a module and then json", 19,
     "try:\n    import t\n    import json\nexcept ImportError:\n    pass"),
    ("s3_16_json_and_a_module", "row 7, a `try` with json and then a module", 19,
     "try:\n    import json\n    import t\nexcept ImportError:\n    pass"),
    ("s3_17_a_module_and_a_missing_name", "row 7 before rule 7, a `try` with a module and a missing name", 19,
     "try:\n    import t\n    import nothere\nexcept ImportError:\n    pass"),
    ("s3_18_a_module_and_a_missing_scripts_name", "row 7 before rule 7, a `try` with a module and no scripts.NAME",
     19, "try:\n    import t\n    from scripts import nothere\nexcept ImportError:\n    pass"),
    ("s3_19_a_relative_import", "row 8, a relative import", 17, "from . import t"),
    ("s3_20_other_relative_imports", "row 8, a relative import in its other forms", 17,
     "from .t import x", "from .. import t"),
    ("s3_21_a_relative_import_of_a_missing_name", "row 8, a relative import of a missing name", 17,
     "from . import nothere", "from .nothere import x"),
    ("s3_22_a_relative_import_alone_in_a_try", "row 8 before rule 7, a `try` with a relative import alone", 18,
     "try:\n    from . import nothere\nexcept ImportError:\n    pass"),
    ("s3_49_the_same_rows_for_a_try_in_a_try", "row 3 (answer 11), a `try` in a `try` that breaks row 7 or row 6", 21,
     "try:\n    try:\n        x = 1\n        import t\n        import json\n    finally: pass\nfinally:\n    pass",
     "try:\n    try:\n        pass\n    finally:\n        import t\nfinally:\n    pass"),
    ("s3_50_branches_with_different_modules", "row 4 (answer 2), branches that name different modules", 20,
     "if __package__:\n    from scripts import t\nelse:\n    import u",
     "if __package__:\n    from scripts import t, u\nelse:\n    import t",
     "if __package__:\n    from scripts import t\nelse:\n    import t, u"),
    ("s3_51_the_body_before_an_except_star", "row 6 (answer 11), the body of a `try` with `except*`", 18,
     "try:\n    import t\nexcept* ImportError:\n    pass"),
    ("s3_52_the_line_of_a_long_statement", "rule 6 (answer 5), a line from the statement's first to the import's", 19,
     "if True:\n    x = 1\n    import t\n    y = 1\n    z = 1"),
    ("s3_60_another_module_in_a_further_try", "row 6 (answer 11), a further `try` in an `except` with another one", 21,
     "try:\n    import t\nexcept ImportError:\n    try:\n        import u\n    except ImportError:\n        pass"),
])
def test_refused_form(box, row):
    rule, last, *texts = row
    box.holds(rule if rule.startswith("rule") else f"rule 2, {rule}, and rule 6")
    for at, text in enumerate(texts):
        usual_chain(box.sub(f"r{at}"), with_form(text)).check_refused("bad", (17, last))


@table([
    ("s3_23_a_link_in_the_folder", "that a link to a file of the folder is refused", "scripts/t.py"),
    ("s3_24_a_link_to_outside", "that a link to a file outside the folder is refused", "far.py"),
])
def test_link(box, row):
    rule, place = row
    box.holds(f"rule 6, {rule}")
    usual_chain(box, "")
    (box.root / "far.py").write_text("print('far')\n", encoding="ascii")
    (box.folder / "bad.py").unlink()
    (box.folder / "bad.py").symlink_to(box.root / place)
    box.check_refused("bad")


@table([
    ("s3_25_a_folder_and_a_package", "that a folder NAME.py is refused, also with a package NAME beside it", True),
    ("s3_53_a_folder", "(answer 6) that a folder NAME.py is refused", False),
])
def test_folder(box, row):
    rule, package = row
    box.holds(f"rule 6, {rule}")
    usual_chain(box, "")
    (box.folder / "bad.py").unlink()
    (box.folder / "bad.py").mkdir()
    if package:
        (box.folder / "bad").mkdir()
        (box.folder / "bad" / "__init__.py").write_text("print('bad')\n", encoding="ascii")
    box.check_refused("bad")


@table([
    ("s3_26_a_circle_of_two", "a circle of two modules", dict(s="import a", a="import b", b="import a"), "ab"),
    ("s3_27_a_module_that_names_itself", "a module that names itself", dict(s="import a", a="import a"), "a"),
    ("s3_28_a_circle_of_three", "a circle of three modules",
     dict(s="import a", a="import n1\nimport b", b="import c", c="import a", n1=""), "abc"),
    ("s3_29_a_circle_through_the_script", "a circle through the script's own file",
     dict(s="import a", a="import s"), "as"),
])
def test_circle(box, row):
    rule, files, names = row
    box.holds(f"rule 6 and difference b, that {rule} is refused")
    box.put(**files).check_refused(list(names))


def test_s3_30_a_form_in_the_script(box):
    box.holds("rule 6 (answer 5), that a form in the script is refused with the script's name before its first line")
    box.put(s="print('first')\n" + "# a line before the form\n" * 15 + "if True: import t", t="")
    box.check_refused("s", (17, 17))


def test_s3_31_the_main_block_of_the_script(box):
    box.holds("rule 2, row 6, that an import in the script's `if __name__` block is refused")
    box.put(s=with_form('if __name__ == "__main__": import t'), t="").check_refused("s", (17, 17))


def test_s3_32_a_form_at_either_end(box):
    box.holds("rule 6, that nothing runs when the oldest or the newest of 12 modules has a refused form")
    for bad in (1, 12):
        place = box.sub(f"r{bad}")
        for at in range(1, 13):
            text = f"import c{at + 1:02d}" if at < 12 else ""
            place.put(**{f"c{at:02d}": with_form("if True: import t") + "\n" + text if at == bad else text})
        place.put(s="import c01", t="")
        place.is_refused(place.run(place.start())[0], f"c{bad:02d}", (17, 17))


def test_s3_33_two_refused_forms(box):
    box.holds("rule 6, that two refused modules give one line")
    form = with_form("if True: import t")
    box.put(s="import x1\nimport x2", x1=form, x2=form, t="")
    box.is_refused(box.run(box.start())[0], ["x1", "x2"], (17, 17))


def test_s3_34_load_raises_unreadable(box):
    box.holds("the part What the author calls, that load raises Unreadable for each refusal and imports nothing")
    places = [box.sub(name) for name in ("form", "link", "circle")]
    usual_chain(places[0], with_form("if True: import t"))
    usual_chain(places[1], "")
    (places[1].folder / "bad.py").unlink()
    (places[1].folder / "bad.py").symlink_to(places[1].folder / "t.py")
    usual_chain(places[2], "import old")
    came = box.run(*(place.call("load", prefix=prefix) for place in places for prefix in ("", "scripts.")))
    for got in came:
        box.is_unreadable(got)


ANY_PLACE = """
if True:
    import json
with open(__file__):
    import json
for i in (1,):
    import json
class K:
    import json
try:
    pass
except ImportError:
    pass
else:
    import json
finally:
    import json
"""


def test_s3_35_json_at_any_place(box):
    box.holds("rule 2, row 6, that a name from outside is not refused in any statement")
    box.put(s="import a", a=ANY_PLACE).check(start=["a", "s"])


def test_s3_36_a_refused_form_behind_a_function(box):
    box.holds("rule 2, row 5, that a module that only a function names is not read")
    box.put(s="import a", a="def f():\n    import late", late=TRAP).check(start=["a", "s"])


def test_s3_37_a_circle_through_a_function(box):
    box.holds("rules 2 and 6, that an import inside a function makes no circle")
    box.put(s="import a\nimport b\nassert b.f() == 1", a="import b\nx = 1", b="def f():\n    import a\n    return a.x")
    box.check(["b", "a"], ["b", "a", "s"])


@table([
    ("s3_38_a_missing_name", "that a missing name ends in Python's own words after the newer modules",
     ["ModuleNotFoundError", "nothere"], ["import nothere"]),
    ("s3_39_a_missing_scripts_name", "that a missing scripts.NAME ends in Python's own words",
     ["ModuleNotFoundError"],
     ["from scripts import nothere", "import scripts.nothere", "from scripts.nothere import x"]),
    ("s3_40_a_missing_name_in_an_if", "that a missing name in an `if` is Python's",
     ["ModuleNotFoundError", "nothere"], ["if True:\n    import nothere"]),
    ("s3_41_a_fault_in_the_grammar", "that a fault in the grammar is Python's", ["SyntaxError"], [GRAMMAR]),
    ("s3_42_a_zero_byte", "that a zero byte is Python's", ["null bytes"], [ZERO]),
    ("s3_43_bytes_that_are_no_text", "that bytes that are no text are Python's", ["Error"], [NO_TEXT]),
])
def test_python_answers(box, row):
    rule, words, texts = row
    box.holds(f"rule 7, {rule}")
    for at, text in enumerate(texts):
        place = box.sub(f"r{at}")
        if isinstance(text, bytes):
            place.put(s="import a", a="import n1\nimport bad", n1="", bad=text)
        else:
            place.put(s="import a", a="import n1\n" + text, n1="")
        got, today = place.run(place.start(), place.today())
        place.is_python(got, today, words, "n1")


def test_s3_44_a_script_that_cannot_be_parsed(box):
    box.holds("rule 7, that a script that cannot be parsed ends in Python's own words")
    for at, text in enumerate((GRAMMAR, ZERO, NO_TEXT)):
        place = box.sub(f"r{at}").put(s=text)
        got, today = place.run(place.start(), place.today())
        place.is_python(got, today, ["Error"])


def test_s3_45_a_module_that_raises(box):
    box.holds("rule 7, that a module that raises ends the run with its error after the newer modules")
    box.put(s="import a", a="import n1\nimport bad", n1="", bad="print('bad')\nraise RuntimeError('made up')")
    box.is_error(box.run(box.start())[0], "RuntimeError: made up", "n1", "bad")


@table([
    ("s3_46_a_raise_inside_a_try", "a module that raises", "bad", "Exception",
     "raise RuntimeError('made up')", "RuntimeError: made up"),
    ("s3_47_an_import_error_inside_a_try", "a module that raises ImportError", "bad", "ImportError",
     "raise ImportError('made up')", "ImportError: made up"),
    ("s3_48_a_missing_name_behind_a_try", "a module that misses a name", "bad", "ImportError",
     "import nothere", "ModuleNotFoundError: No module named 'nothere'"),
])
def test_error_inside_a_try(box, row):
    rule, name, taken, text, last = row
    box.holds(f"rule 7 and difference a, that {rule} ends the run also inside a `try` that takes the error")
    box.put(s=f"try:\n    import {name}\nexcept {taken}:\n    pass", bad=text)
    box.is_error(box.run(box.start())[0], last)


def test_s3_54_a_package_without_a_file(box):
    box.holds("rule 6 (answer 6), that a folder NAME without a NAME.py is left to Python")
    box.put(s="import a\nimport pack", a="")
    (box.folder / "pack").mkdir()
    (box.folder / "pack" / "__init__.py").write_text("print('pack')\n", encoding="ascii")
    box.check(["a"], ["a", "pack", "s"])


def test_s3_55_a_refusal_goes_before_an_error(box):
    box.holds("rule 7 (answer 10), that a refusal goes before a missing name, a fault in the grammar and a raise")
    form = with_form("if True: import t")
    texts = ("import nothere", "import fault", "import raises")
    places = [box.sub(f"r{at}") for at in range(3)]
    for place, text in zip(places, texts):
        place.put(s=f"import n1\nimport a\n{text}\nimport bad", a=text, n1="", t="", bad=form, fault=GRAMMAR,
                  raises="raise RuntimeError('made up')")
    for got in box.run(*(place.start() for place in places)):
        box.is_refused(got, "bad", (17, 17))


def test_s3_56_what_only_an_unreadable_file_names(box):
    box.holds("rule 7 (answer 10), that what only a file with a fault in its grammar names is not read")
    box.put(s="import n1\nimport fault", n1="", fault=b"import bad\ndef (\n", bad=TRAP)
    got, today = box.run(box.start(), box.today())
    box.is_python(got, today, ["SyntaxError"], "n1")


def test_s3_57_a_file_with_a_fault_inside_a_try(box):
    box.holds("rule 7 and difference a (answer 9), that a file that cannot be parsed ends the run also inside a `try`")
    for at, text in enumerate((GRAMMAR, ZERO, NO_TEXT)):
        place = box.sub(f"r{at}").put(s="try:\n    import bad\nexcept Exception:\n    pass", bad=text)
        got = place.run(place.start())[0]
        place.need(
            got.code == 1 and got.out == "" and REFUSED not in got.err
            and re.match(r"(SyntaxError|ValueError|UnicodeDecodeError): ", (got.err.splitlines() or [""])[-1]),
            "exit 1, no line of the script and Python's own error", got,
        )


@table([
    ("s3_58_a_module_that_ends_the_run", "rule 7 (answer 7), that a module that ends the run gives its own exit code",
     "import bad"),
    ("s3_59_a_module_that_ends_the_run_in_a_try",
     "difference a (answer 7), that the exit code of a module also comes from inside a `try` that takes it",
     "try:\n    import bad\nexcept SystemExit:\n    pass"),
])
def test_system_exit(box, row):
    rule, text = row
    box.holds(rule)
    ends = (("3", 3, ""), ("0", 0, ""), ("'made up'", 1, "made up\n"))
    places = [box.sub(f"r{at}") for at in range(3)]
    for place, (word, _, _) in zip(places, ends):
        place.put(s="import n1\n" + text, n1="", bad=f"import sys\nprint('bad')\nsys.exit({word})")
    for got, (word, code, err) in zip(box.run(*(place.start() for place in places)), ends):
        box.need(got.code == code and got.lines == ["n1", "bad"] and got.err == err,
                 f"exit {code} from sys.exit({word}) and the lines n1 bad", got)


# S4. What stays equal


def six(box, script=""):
    """A chain of six with every usual form. f is named by two files, and each prints two lines."""
    return box.put(
        s="try:\n    from scripts import a\nexcept ImportError:\n    import a\nprint('s-1')\n" + script,
        a="if __package__:\n    from scripts import b\nelse:\n    import b\nprint('a-1')",
        b="try:\n    from scripts.c import x\nexcept ImportError:\n    from c import x\nprint('b-1')",
        c="import d\nimport e\nx = 1\nprint('c-1')", d="import f\nprint('d-1')", e="import f\nprint('e-1')",
        f="print('f-1')", nobody="",
    )


def test_s4_01_the_lines_of_a_chain(box):
    box.holds("rule 8, that a chain prints what it prints today, each module once and the newest first")
    six(box).check(start=[line for name in "fdecbas" for line in (f"{name}-1", name)])


def test_s4_02_the_words_of_the_script(box):
    box.holds("rules 1 and 8, that the script gets its words as they were given")
    words = ["--flag", "a b", "", "--", "-x=1", "\u00e9"]
    box.put(s="import a\nimport sys\nprint(ascii(sys.argv[1:]))", a="")
    box.is_ok(box.run(box.start(words=words))[0], "a", ascii(words), "s")


def test_s4_03_the_words_and_the_folder_for_a_module(box):
    box.holds("rule 1, that the words and the folder on the search path are set when the modules are imported")
    box.put(s="import a", a=f"import sys\nprint(sys.argv[1:], {str(box.folder)!r} in sys.path)")
    box.is_ok(box.run(box.start(words=["--flag", "a b"]))[0], "['--flag', 'a b'] True", "a", "s")


def test_s4_04_what_the_script_sees_of_itself(box):
    box.holds("rule 8, that the script sees the same path, the same folder and the same file as today")
    box.put(s="import a\nimport sys\nprint(sys.argv[0])\nprint(sys.path[0])\nprint(__file__)", a="")
    script = str(box.folder / "s.py")
    box.is_ok(box.run(box.start())[0], "a", script, str(box.folder), script, "s")


def test_s4_05_the_script_is_main_once(box):
    box.holds("rule 8, that the script runs as __main__, once")
    box.put(a="", s=f"""
import a
print(__name__)
with open({str(box.root / "runs.txt")!r}, "a") as book:
    book.write("run ")
if __name__ == "__main__":
    print("block")
""")
    got = box.run(box.start())[0]
    box.is_ok(got, "a", "__main__", "block", "s")
    box.need((box.root / "runs.txt").read_text(encoding="ascii") == "run ", "one run of the script", got)


def test_s4_06_the_exit_code(box):
    box.holds("rule 8, that the script's exit code stays")
    ends = (("", 0, ""), ("sys.exit(0)", 0, ""), ("sys.exit(3)", 3, ""), ("sys.exit('made up')", 1, "made up\n"),
            ("raise SystemExit(64)", 64, ""))
    box.put(a="", **{f"s{at}": f"import a\nimport sys\nprint('here')\n{end[0]}" for at, end in enumerate(ends)})
    came = box.run(*(box.start(f"s{at}") for at in range(len(ends))))
    for got, (text, code, err) in zip(came, ends):
        box.need(got.code == code and got.lines[:2] == ["a", "here"] and got.err == err,
                 f"exit {code} from a script that ends with {text or 'its last line'}", got)


def test_s4_07_an_error_of_the_script(box):
    box.holds("rule 8, that an error of the script ends it as today")
    box.put(s="import a\nprint('here')\nraise ValueError('made up')", a="")
    box.is_error(box.run(box.start())[0], "ValueError: made up", "a", "here")


def test_s4_08_the_error_output(box):
    box.holds("rule 8, that what a module and the script write to the error output stays")
    say = "import sys\nprint('from {0}', file=sys.stderr)"
    box.put(s="import a\n" + say.format("s"), a=say.format("a"))
    box.is_ok(box.run(box.start())[0], "a", "s", err="from a\nfrom s\n")


def test_s4_09_the_loaded_modules(box):
    box.holds("rule 8, that the loaded modules of the folder and their form stay, but for chain_order")
    got = six(box, LOADED).run(box.start())[0]
    box.need(got.code == 0 and got.lines[-2:] == [str(list("abcdef")), "s"], "the bare names a to f and no other", got)


def test_s4_10_one_form_for_the_run(box):
    box.holds("rule 4, that the names are bare from the starter and scripts.NAME if the caller asks for it")
    form = "if __package__:\n    from scripts import {0}\nelse:\n    import {0}\n"
    say = "print(__name__)\n"
    box.put(s=form.format("a").encode(), a=(form.format("b") + say).encode(), b=say.encode())
    started, asked, bare = box.run(box.start(), box.call("load", prefix="scripts."), box.call("load"))
    box.is_ok(started, "b", "a")
    box.is_load(asked, ["scripts.b", "scripts.a"], ["scripts.a", "scripts.b"])
    box.is_load(bare, ["b", "a"], ["a", "b"])


@table([
    ("s4_11_a_higher_limit_from_before", "that a higher limit from before stays for the script", "5000", "s 5000"),
    ("s4_12_a_lower_limit_from_before", "that the script gets 2,000 after a lower limit", "900", "s 2000"),
])
def test_limit_from_before(box, row):
    rule, before, line = row
    box.holds(f"rule 5, {rule}")
    box.put(s=("import a\n" + LIMIT_LINE.format("s")).encode(), a=LIMIT_LINE.format("a").encode())
    box.is_ok(box.run(box.file("before.py", LIMIT_BEFORE, before))[0], "a 500", line)


@table([
    ("s4_13_a_script_that_prints_first", "that the module's line comes before a script's first line",
     dict(s="print('first')\nimport a", a=""), ["a", "first", "s"]),
    ("s4_14_a_module_that_prints_first", "that the newer module's line comes before a module's first line",
     dict(s="import a", a="print('a-first')\nimport b", b=""), ["b", "a-first", "a", "s"]),
    ("s4_15_a_script_that_acts_first", "that a module is imported before the script acts",
     dict(s="import os\nos.environ['NA_MADE_UP'] = '1'\nimport a", a="import os\nprint('NA_MADE_UP' in os.environ)"),
     ["False", "a", "s"]),
])
def test_difference_c(box, row):
    rule, files, lines = row
    box.holds(f"rule 1 and difference c, {rule}")
    box.put(**files).check(start=lines)


def test_s4_16_the_first_word_for_a_module(box):
    box.holds("difference d, that a module sees the script's name as it was typed")
    box.put(s="import a", a="import sys\nprint(sys.argv[0])").check(start=["scripts/s.py", "a", "s"])


def test_s4_17_the_starters_own_refusals(box):
    box.holds("rule 1, that the starter's own refusals stay word for word")
    box.put(s="import a", a="")
    (box.folder / "link.py").symlink_to(box.folder / "s.py")
    (box.folder / "folder.py").mkdir()
    other = box.root / "other"
    (other / "scripts").mkdir(parents=True)
    (other / "scripts" / "s.py").write_text("print('other')\n", encoding="ascii")
    first_word = "the first word is not scripts/NAME.py"
    starter = [sys.executable, "scripts/run_validator.py"]
    wrong = ([], ["s.py"], ["./scripts/s.py"], [str(box.folder / "s.py")], ["scripts/S.py"], ["scripts/s"])
    cases = [((starter + words, box.root, {}), first_word) for words in wrong]
    cases += [
        (box.start("nothere"), "no such file"),
        (box.start("link"), "not a regular file"),
        (box.start("folder"), "not a regular file"),
        (box.start("run_validator"), "the starter does not start itself"),
        (box.start(cwd=other), "not started from the folder above scripts/"),
        (box.start(flags=["-P"]), "started without the script's folder on the search path"),
    ]
    for got, (_, words) in zip(box.run(*(job for job, _ in cases)), cases):
        box.need(got == Got(64, "", REFUSED + words + "\n"), f"exit 64 and the one line {words}", got)


def test_s4_18_the_starters_own_refusals_go_first(box):
    box.holds("rule 1, that the starter's own refusals go before those of the chain")
    usual_chain(box, with_form("if True: import t"))
    other = box.root / "other"
    (other / "scripts").mkdir(parents=True)
    (other / "scripts" / "s.py").write_text("print('other')\n", encoding="ascii")
    flagged, elsewhere = box.run(box.start(flags=["-P"]), box.start(cwd=other))
    words = "started without the script's folder on the search path"
    box.need(flagged == Got(64, "", REFUSED + words + "\n"), f"exit 64 and the one line {words}", flagged)
    words = "not started from the folder above scripts/"
    box.need(elsewhere == Got(64, "", REFUSED + words + "\n"), f"exit 64 and the one line {words}", elsewhere)


def test_s4_19_a_warning_of_the_parser(box):
    box.holds("rule 8, that a warning of Python's parser comes as often and with the same words as today")
    for name, files in (("script", dict(s='import a\nx = "\\d"', a="")), ("module", dict(s="import a", a='x = "\\d"'))):
        place = box.sub(name).put(**files)
        got, today = place.run(place.start(), place.today())
        place.is_ok(got, "a", "s", err=today.err)


def test_s4_20_a_long_sum(box):
    box.holds("rules 5 and 8, that a module with a sum of 300 terms runs as today")
    box.put(s="import a", a="x = 1\ny = (" + "\n     + ".join(["x"] * 300) + ")").check(start=["a", "s"])


def test_s4_21_a_module_from_another_folder(box):
    box.holds("rule 2, that a module of another folder is not read and runs as today")
    other = box.root / "other"
    other.mkdir()
    (other / "far.py").write_text("if True:\n    import a\nprint('far')\n", encoding="ascii")
    box.put(s=f"import sys\nsys.path.append({str(other)!r})\nimport far", a="").check([], ["a", "far", "s"])


def test_s4_22_a_module_in_both_forms(box):
    box.holds("difference e (answer 3), that a module named only as scripts.a loads as a and then as scripts.a")
    box.put(s="from scripts import a", a=b"print(__name__)\n")
    box.is_ok(box.run(box.start(PYTHONPATH=str(box.root)))[0], "a", "scripts.a", "s")


@table([
    ("s4_23_a_missing_name_earlier_in_the_statement", "a missing name earlier in the same statement",
     "try:\n    import nothere, a\nexcept ImportError:\n    pass"),
    ("s4_24_a_line_that_stops_the_body", "another line that stops the body",
     "try:\n    raise ImportError('made up')\n    import a\nexcept ImportError:\n    pass"),
])
def test_difference_f(box, row):
    rule, text = row
    box.holds(f"difference f (answer 4), that a module is loaded and the script goes on in spite of {rule}")
    box.put(s=text, a="").check(["a"], ["a", "s"])


def test_s4_25_a_limit_set_by_a_module(box):
    box.holds("difference g (answer 12), that the script runs under 2,000 whatever limit a module has set")
    box.put(s=("import a\n" + LIMIT_LINE.format("s")).encode(), a="import sys\nsys.setrecursionlimit(3000)")
    box.is_ok(box.run(box.start())[0], "a", "s 2000")


# S5. The real chain

# The oldest script and the second oldest: the way from them to the newest module is the longest one.
OLDEST = ["validate_credential_lifecycle", "validate_ci_performance"]
# Made-up modules in front of the oldest script: the first one imports it, each other one imports the one before.
IN_FRONT = [f"made_up_in_front_{number:03d}" for number in range(1, 101)]
# Why 300: today the chain needs about 150 frames. 100 modules more need at most about 100 more if they load one by one,
# so 300 is met; they need 600 or 800 more if each import waits inside the one before, so 300 is missed by far then.
# Nobody searches for the lowest limit that would do: it costs 20 seconds.
LIMIT_IN_FRONT = 300

# The driver of this section. What it found goes into files and never into the output, for a name may be closed.
REAL_DRIVER = '''
import importlib
import json
import os
import stat
import sys

spec = json.loads(sys.argv[1])
root = os.getcwd()
folder = os.path.join(root, "scripts")
sys.path[0] = folder
import chain_order

prefix = spec["prefix"]
if prefix:
    sys.path[0] = root
opened = []
if "note" in spec:
    sys.addaudithook(lambda event, args: opened.append(args[0]) if event == "open" else None)
step = error = ""
try:
    for name in spec["names"]:
        sys.setrecursionlimit(spec["limit"])
        step = "load"
        chain_order.load(os.path.join(folder, name + ".py"), *([prefix] if prefix else []))
        sys.setrecursionlimit(spec["limit"])
        step = "the import after load"
        importlib.import_module(prefix + name)
except BaseException as fault:
    error = type(fault).__name__
sys.setrecursionlimit(2000)


def in_tree(path):
    """The path below the tree, if a regular file is there, neither in scripts/ nor in Python's own folder."""
    path = os.path.join(root, os.fsdecode(path))
    path = os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))
    python = os.path.realpath(sys.prefix)
    closed = [folder] + [python] * python.startswith(root + os.sep)
    if not path.startswith(root + os.sep) or any(path.startswith(place + os.sep) for place in closed):
        return None
    return os.path.relpath(path, root) if os.path.lexists(path) and stat.S_ISREG(os.lstat(path).st_mode) else None


if "note" in spec:
    noted = {in_tree(path) for path in list(opened) if isinstance(path, (str, bytes))} - {None}
    with open(spec["note"], "w", encoding="utf-8") as file:
        json.dump(sorted(noted), file)
loaded = [name for name in spec["wanted"]
          if os.path.dirname(getattr(sys.modules.get(prefix + name), "__file__", None) or "") == folder]
with open(spec["answer"], "w", encoding="utf-8") as file:
    json.dump({"step": step, "error": error, "loaded": loaded}, file)
'''

REAL_STARTS = {
    "S5-01": dict(names=OLDEST, wanted=OLDEST, limit=500, prefix=""),
    "S5-02": dict(names=OLDEST, wanted=OLDEST, limit=500, prefix="scripts."),
    "S5-03": dict(names=IN_FRONT[-1:], wanted=IN_FRONT, limit=LIMIT_IN_FRONT, prefix=""),
    "S5-04": dict(names=IN_FRONT[-1:], wanted=IN_FRONT, limit=LIMIT_IN_FRONT, prefix="scripts."),
    "S5-05": dict(names=OLDEST[:1], wanted=OLDEST[:1], limit=500, prefix="", order="ORDER-OUT"),
    "S5-06": dict(names=OLDEST[:1], wanted=OLDEST[:1], limit=500, prefix="scripts.", order="ORDER-OUT"),
    "S5-07": dict(names=OLDEST[:1], wanted=OLDEST[:1], limit=500, prefix="", order="ORDER-TURNED"),
    "S5-08": dict(names=OLDEST[:1], wanted=OLDEST[:1], limit=500, prefix="scripts.", order="ORDER-TURNED"),
}


class RealChain:
    """The starts of this section, each one once, and what came of them.

    S5-01 and S5-02 run on the real files. The others run on one copy: scripts/ and the files that S5-01 opened.
    """

    def __init__(self, place):
        self.place = Path(os.path.realpath(place))
        self.copy = self.place / "copy"
        self.came = {}
        self.missing = [name for name in [*FILES, *(f"{name}.py" for name in OLDEST)] if not (SCRIPTS / name).is_file()]
        if self.missing:
            return
        (self.place / "real_driver.py").write_text(REAL_DRIVER, encoding="ascii")
        self.start(SCRIPTS.parent, "S5-01", "S5-02")
        note = self.place / "noted.json"
        self.no_copy = "" if note.is_file() else "the start of S5-01 has not noted its files"
        if not self.no_copy:
            try:
                self.make_copy(json.loads(note.read_text(encoding="utf-8")))
            except OSError as fault:
                self.no_copy = f"{type(fault).__name__} while the copy was made"
            note.unlink()
        if not self.no_copy:
            self.start(self.copy, *(number for number in REAL_STARTS if number not in self.came))

    def start(self, root, *numbers):
        jobs = []
        for number in numbers:
            spec = dict(REAL_STARTS[number], answer=str(self.place / f"{number}.json"))
            if number == "S5-01":
                spec["note"] = str(self.place / "noted.json")
            args = [sys.executable, str(self.place / "real_driver.py"), json.dumps(spec)]
            jobs.append((args, root, {"ORDER_OF_THE_COPY": spec.get("order", "")}))
        for number, got in zip(numbers, Box(self.place, "S5").run(*jobs)):
            answer = self.place / f"{number}.json"
            self.came[number] = got, json.loads(answer.read_text(encoding="utf-8")) if answer.is_file() else None

    def make_copy(self, noted):
        scripts = self.copy / "scripts"
        shutil.copytree(SCRIPTS, scripts, symlinks=True, ignore=shutil.ignore_patterns("__pycache__"))
        for name in noted:
            (self.copy / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(SCRIPTS.parent / name, self.copy / name)
        for name, older in zip(IN_FRONT, [OLDEST[0], *IN_FRONT]):
            text = f"try:\n    import {older}\nexcept ImportError:\n    from scripts import {older}\n"
            (scripts / f"{name}.py").write_text(text, encoding="ascii")
        # One more `def order(target):` at the end of the copied file, for the starts that ask for it.
        (scripts / "chain_order.py").chmod(0o644)
        with open(scripts / "chain_order.py", "a", encoding="utf-8") as file:
            for mark, text in (("ORDER-OUT", TAKEN_OUT), ("ORDER-TURNED", TURNED)):
                lines = text.replace("\n", "\n    ")
                file.write(f"\n\nif __import__('os').environ.get('ORDER_OF_THE_COPY') == '{mark}':{lines}\n")

    def case(self, number, rule, wanted, holds):
        """Nothing of the output comes into the message, for a name may be closed."""
        got, say = self.came.get(number, (None, None))
        if self.missing:
            came = f"scripts/{self.missing[0]} is not there"
        elif got is None:
            came = f"no start, for there is no copy: {self.no_copy}"
        elif got.code is None:
            came = f"no end within {LAST_LIMIT} seconds"
        elif say is None:
            came = f"exit {got.code} and no answer of the driver"
        elif holds(got, say):
            return
        else:
            came = f"{say['error']} out of {say['step']}" if say["error"] else "no error"
            came += f", {len(say['loaded'])} of {len(REAL_STARTS[number]['wanted'])} loaded"
            mark = REAL_STARTS[number].get("order")
            came += f", and {mark} {'was' if mark in got.lines else 'was not'} called" if mark else ""
            first = self.came["S5-01"][1]
            if number not in ("S5-01", "S5-02") and (first is None or first["error"]):
                came += ", on a copy that may lack files, for S5-01 has come to an error"
        pytest.fail(f"{number} holds {rule}: wanted {wanted}, but what came is {came}", pytrace=False)


@pytest.fixture(scope="module")
def real_chain(tmp_path_factory):
    chain = RealChain(tmp_path_factory.mktemp("s5"))
    yield chain
    shutil.rmtree(chain.copy, ignore_errors=True)


@table([
    ("s5_01_the_two_oldest", "S5-01", "that the two oldest scripts load under the limit of 500, bare"),
    ("s5_02_the_two_oldest_as_scripts", "S5-02",
     "that the two oldest scripts load under the limit of 500, as scripts.NAME"),
    ("s5_03_a_hundred_in_front", "S5-03",
     "that the last of 100 modules in front of the oldest script loads under the limit of 300, bare"),
    ("s5_04_a_hundred_in_front_as_scripts", "S5-04",
     "that the last of 100 modules in front of the oldest script loads under the limit of 300, as scripts.NAME"),
])
def test_the_real_chain_loads(real_chain, row):
    number, rule = row
    start = REAL_STARTS[number]
    real_chain.case(
        number, f"rules 3 to 5 on the real chain, {rule}",
        f"load and then the import under {start['limit']} without an error, {len(start['wanted'])} loaded",
        lambda got, say: got.code == 0 and not say["error"] and say["loaded"] == start["wanted"],
    )


@table([
    ("s5_05_the_order_taken_out", "S5-05", "with the order taken out, bare"),
    ("s5_06_the_order_taken_out_as_scripts", "S5-06", "with the order taken out, as scripts.NAME"),
    ("s5_07_the_order_turned_round", "S5-07", "with the order turned round, bare"),
    ("s5_08_the_order_turned_round_as_scripts", "S5-08", "with the order turned round, as scripts.NAME"),
])
def test_the_real_chain_without_the_order(real_chain, row):
    number, rule = row
    mark = REAL_STARTS[number]["order"]
    part = "the part What the author calls on the real chain"
    real_chain.case(
        number, f"{part}, that the oldest script does not load under 500 {rule}",
        f"RecursionError, the oldest script not loaded, and {mark} called",
        lambda got, say: say["error"] == "RecursionError" and not say["loaded"] and mark in got.lines,
    )


# S6. Each guest's checks


class Guest(NamedTuple):
    comparator: str
    plan: str
    item: int
    commit: str


# All that differs between the slots: the head, its packet, its guests in their order, and the three packets of the list
# of closed findings, first the two that overlap and then the one with the Makefile.
HEAD = "scripts.validate_met_perf_053"
OWN = "MET-PERF-053"
GUESTS = {
    "KN-TRANSPORT-001": Guest(
        "KN-DATA-002", "07-mas-harness-knowledge-plane.md", 8, "2056405d747f10bcea36f089fcd6f2de474b3ee5"
    ),
    "CTRL-STATUS-HONEST-001": Guest(
        "CTRL-SETUP-LATER-001", "04-mas-harness-control-plane.md", 19, "16f9255137f0876dafda4a28b8d55388b4fb7173"
    ),
    "TRUST-SAFE-OPA-001": Guest(
        "TRUST-SAFE-ADOPT-PINS-001", "09-mas-harness-trust-plane.md", 11, "932adb95a43c98ef7303e09223a8cd0e6d087266"
    ),
    "CON-PROTOCOL-002": Guest(
        "CON-PROTOCOL-001", "01-mas-harness-contracts.md", 12, "5b06b1d7a90fdf896a68fe44c5b4f6a6d9622367"
    ),
}
LISTED = ("CTRL-INTEGRATE-001", "CTRL-STATUS-HONEST-001", "KN-TRANSPORT-001")
# The end of what differs.

PLANS = "docs/repositories/"
OWN_PLAN = PLANS + "00-harness-engineering.md"
RULE = "architecture/chain-product-packets/rule.json"
RECORDS = [f"architecture/chain-inheritance/{name}" for name in ("base-tie.json", "decisions.md", "rule.json")]
CLOSED_LIST = "architecture/chain-order-guest-pairs.json"
CLOSING = "close_chain_order_guest_findings"
NO_GUEST = [f"made-up finding {number:03d}" for number in range(1, 153)]


class NotThere(Exception):
    """A value that lacks what the case wants to change; its words go into the message."""


class Side:
    """The head, what it reads, and what it says to a value. A change never touches the value that it starts from."""

    def __init__(self):
        from importlib import import_module

        self.head, self.problem, self.packets_read, self.said = None, "", {}, {}
        file = HEAD.replace(".", "/") + ".py"
        if not (SCRIPTS.parent / file).is_file():
            self.problem = f"{file} is not there"
            return
        try:
            self.head = import_module(HEAD)
        except (Exception, SystemExit) as fault:
            self.problem = f"{type(fault).__name__} while {file} was imported"

    def raw(self, name):
        return (SCRIPTS.parent / "task-packets" / f"{name}.yaml").read_bytes()

    def packet(self, name):
        if name not in self.packets_read:
            self.packets_read[name] = self.head.safe_load(self.raw(name))
        return self.packets_read[name]

    def packets(self):
        return {name: self.packet(name) for name in [OWN, *GUESTS, *(guest.comparator for guest in GUESTS.values())]}

    def closed_list(self):
        return json.loads(self.head._verified(CLOSED_LIST))

    def eleven(self):
        return [entry["message"] for kind in ("pairs", "singles") for entry in self.closed_list()[kind]]

    def call(self, function, args):
        """What comes back, and the error. Only the kind of an error goes into a message, never its words."""
        from copy import deepcopy

        try:
            return getattr(self.head, function)(*deepcopy(args)), None
        except (Exception, SystemExit) as fault:
            return None, fault

    def verdict(self, function, args):
        back, fault = self.call(function, args)
        if isinstance(fault, ValueError):
            return "refused"
        if fault is not None:
            return f"{type(fault).__name__}, which is no ValueError"
        return "taken" if back is None else f"a {type(back).__name__} came back"

    def true_value(self, function, guest):
        """The arguments with the true value, and what the head says to them; asked once."""
        if (function, guest) not in self.said:
            args = TRUE_VALUES[function](self, guest)
            self.said[function, guest] = args, self.verdict(function, args)
        return self.said[function, guest]


TRUE_VALUES = {
    "check_product_bytes": lambda side, guest: (guest, side.raw(guest)),
    "check_product_facts": lambda side, guest: (guest, side.packet(guest)),
    "check_key_order": lambda side, guest: (side.packet(guest), side.packet(GUESTS[guest].comparator)),
    "check_own_paths": lambda side, guest: (side.packet(OWN),),
    "check_plan": lambda side, guest: (PLANS + GUESTS[guest].plan, side.head._verified(PLANS + GUESTS[guest].plan)),
    "check_own_plan_item": lambda side, guest: (side.head._verified(OWN_PLAN),),
    "check_one_per_repository": lambda side, guest: (side.packets(),),
    "check_branch_unique": lambda side, guest: (side.packets(),),
    "check_comparators": lambda side, guest: (side.head.authority()["productComparators"],),
    "check_inheritance": lambda side, guest: (guest, side.packet(guest), side.packet(GUESTS[guest].comparator)),
    "check_dispatch": lambda side, guest: ([],),
    "check_rule_records": lambda side, guest: (
        side.head._verified(RULE), {path: side.head._verified(path) for path in RECORDS}
    ),
    "check_pairs": lambda side, guest: (side.closed_list(),),
    "check_ownership": lambda side, guest: ([*NO_GUEST[:151], *side.eleven()],),
}


# The changes. Each one takes the side, the guest and one value and gives all values with that one thing changed.


def changed(value):
    if isinstance(value, bool):
        return not value
    if isinstance(value, str):
        return value + "x"
    if isinstance(value, (int, float)):
        return value + 1
    if isinstance(value, list):
        return [*value[:-1], changed(value[-1])] if value else ["x"]
    if isinstance(value, dict):
        return {**value, list(value)[-1]: changed(list(value.values())[-1])} if value else {"x": "x"}
    return "x"


def instead(value, old, new):
    """The value with another text in the place of an old one, wherever it stands."""
    if isinstance(value, str):
        return value.replace(old, new)
    if isinstance(value, list):
        return [instead(entry, old, new) for entry in value]
    if isinstance(value, dict):
        return {instead(name, old, new): instead(entry, old, new) for name, entry in value.items()}
    return value


def with_entry(entries, at, *new):
    """The list with other entries, or none, in the place of one."""
    return [*entries[:at], *new, *entries[at + 1:]]


def turned(entries, one, two):
    entries = list(entries)
    entries[one], entries[two] = entries[two], entries[one]
    return entries


def byte_changed(raw, at):
    return raw[:at] + (b"y" if raw[at:at + 1] == b"x" else b"x") + raw[at + 1:]


def one_byte(side, guest, raw):
    return [byte_changed(raw, at) for at in (0, len(raw) // 2, len(raw) - 1)]


def another(key):
    return lambda side, guest, packet: [{**packet, key: changed(packet[key])}]


def each_entry(key):
    return lambda side, guest, packet: [
        {**packet, key: with_entry(packet[key], at, changed(entry))} for at, entry in enumerate(packet[key])
    ]


def each_word(side, guest, packet):
    key = "offlineAcceptanceCommands"
    for at, command in enumerate(packet[key]):
        words = command.split(" ") if isinstance(command, str) else command
        for place, word in enumerate(words):
            new = with_entry(words, place, changed(word))
            yield {**packet, key: with_entry(packet[key], at, " ".join(new) if isinstance(command, str) else new)}


def one_prefetch_command(side, guest, packet):
    return [{**packet, "prefetchCommands": [*packet["prefetchCommands"], packet["offlineAcceptanceCommands"][0]]}]


def one_source(side, guest, packet):
    return [{**packet, "sourceReuse": [*packet["sourceReuse"], "made-up"]}]


def without_the_commit(side, guest, packet):
    new = instead(packet["contracts"], GUESTS[guest].commit, "")
    return [{**packet, "contracts": new}] if new != packet["contracts"] else []


def keys_turned(side, guest, packet):
    return [dict(turned(packet.items(), at, at + 1)) for at in range(len(packet) - 1)]


def each_key_missing(side, guest, packet):
    return [{name: entry for name, entry in packet.items() if name != gone} for gone in packet]


def without_the_file(side, guest, packet):
    paths = packet["allowedPaths"]
    new = [path for path in paths if path != f"task-packets/{guest}.yaml"]
    return [{**packet, "allowedPaths": new}] if len(new) == len(paths) - 1 else []


def cut_out(raw, name, number=None):
    """What stands before an item of a plan, the item with the lines that hang on it, and what stands behind it."""
    lines = raw.splitlines(keepends=True)
    begins = {at: int(line.split(b".")[0]) for at, line in enumerate(lines) if re.match(rb"\s*\d+\.\s", line)}
    found = []
    for at, its_number in begins.items():
        end = at + 1
        while end < len(lines) and end not in begins and lines[end].strip() and not lines[end].startswith(b"#"):
            end += 1
        if number is None and b"`" + name.encode() + b"`" in lines[at]:
            found.append((at, end))
        if number == its_number and name.encode() in b"".join(lines[at:end]):
            found.append((at, end))
    if len(found) != 1:
        raise NotThere(f"the plan has {len(found)} items for {name}")
    at, end = found[0]
    return b"".join(lines[:at]), b"".join(lines[at:end]), b"".join(lines[end:])


def in_the_item(change):
    def values(side, guest, raw):
        before, item, after = cut_out(raw, guest, GUESTS[guest].item)
        return [new + after for new in change(before, item)]
    return values


def bytes_of_the_item(before, item):
    places = (item.index(b".") + 2, len(item) // 2, len(item.rstrip()) - 1)
    return [before + byte_changed(item, at) for at in places]


def number_of_the_item(before, item):
    return [before + re.sub(rb"\d+", lambda number: b"%d" % (int(number.group()) + 1), item, count=1)]


def item_further_up(before, item):
    lines = before.splitlines(keepends=True)
    return [b"".join(lines[:-1]) + item + lines[-1]]


def item_missing(before, item):
    return [before]


def in_the_own_item(change):
    def values(side, guest, raw):
        before, item, after = cut_out(raw, OWN)
        return [before + new + after for new in change(guest, item)]
    return values


def guest_in_the_own_item(guest, item):
    new = item.replace(guest.encode(), guest[:-1].encode() + b"9")
    return [new] if new != item else []


def in_one_packet(name, packets, key, value):
    return {**packets, name: {**packets[name], key: value}}


def repository_of_another_guest(side, guest, packets):
    return [
        in_one_packet(guest, packets, "repository", packets[other]["repository"]) for other in GUESTS if other != guest
    ]


def branch_on_a_second_packet(side, guest, packets):
    return [
        in_one_packet(other, packets, "branch", packets[guest]["branch"]) for other in packets if other != guest
    ]


def another_branch(side, guest, packets):
    return [in_one_packet(guest, packets, "branch", changed(packets[guest]["branch"]))]


def pieces(value):
    """The entries of the comparators as pairs of a place and an entry, for a list and for a mapping."""
    return list(value.items()) if isinstance(value, dict) else list(enumerate(value))


def whole(value, entries):
    return dict(entries) if isinstance(value, dict) else [entry for _, entry in entries]


def in_the_entry(change):
    def values(side, guest, value):
        entries = pieces(value)
        found = [at for at, entry in enumerate(entries) if guest in json.dumps(entry)]
        if len(found) != 1:
            raise NotThere(f"productComparators has {len(found)} entries with {guest}")
        place, entry = entries[found[0]]
        return [whole(value, with_entry(entries, found[0], *new)) for new in change(guest, place, entry)]
    return values


def digest_of_the_entry(guest, place, entry):
    digests = sorted(set(re.findall(r"\b[0-9a-f]{64}\b", json.dumps(entry))))
    return [[(place, instead(entry, digest, digest[::-1]))] for digest in digests]


def packet_of_the_entry(guest, place, entry):
    old = GUESTS[guest].comparator
    new = instead(entry, old, old[:-1] + "9")
    return [[(place, new)]] if new != entry else []


def entry_missing(guest, place, entry):
    return [[]]


def comparators_turned(side, guest, value):
    entries = pieces(value)
    return [whole(value, turned(entries, at, at + 1)) for at in range(len(entries) - 1)]


def one_more_comparator(side, guest, value):
    entries, last = pieces(value), list(GUESTS)[-1]
    place, entry = instead(list(entries[-1]), last, "MADE-UP-001")
    return [whole(value, [*entries, (place, entry)])]


def older_packet_of_the_repository(side, guest, comparator):
    """The nearest packet of the guest's repository that the comparator follows."""
    seen, rest = {guest, GUESTS[guest].comparator}, [comparator]
    while rest:
        for name in rest.pop(0)["predecessors"]:
            if name in seen or not (SCRIPTS.parent / "task-packets" / f"{name}.yaml").is_file():
                continue
            seen.add(name)
            if side.packet(name)["repository"] == comparator["repository"]:
                return [side.packet(name)]
            rest.append(side.packet(name))
    return []


def shared_commands(side, guest, packet):
    """The commands of the packet that are the comparator's, by their places."""
    theirs = side.packet(GUESTS[guest].comparator)["offlineAcceptanceCommands"]
    return packet["offlineAcceptanceCommands"], [
        at for at, command in enumerate(packet["offlineAcceptanceCommands"]) if command in theirs
    ]


def command_missing(side, guest, packet):
    commands, places = shared_commands(side, guest, packet)
    return [
        {**packet, "offlineAcceptanceCommands": [command for command in commands if command != commands[at]]}
        for at in places
    ]


def commands_turned(side, guest, packet):
    commands, places = shared_commands(side, guest, packet)
    return [{**packet, "offlineAcceptanceCommands": turned(commands, *two)} for two in zip(places, places[1:])]


def predecessors(*names):
    return lambda side, guest, packet: [{**packet, "predecessors": list(names)}]


def without_r6(side, guest, raw):
    rule = json.loads(raw)
    refusals = rule["refusals"]

    def is_r6(entry):
        return "R6" in entry.values() if isinstance(entry, dict) else re.match(r"R6\b", str(entry)) is not None

    if isinstance(refusals, dict):
        kept = {name: entry for name, entry in refusals.items() if name != "R6"}
    else:
        kept = [entry for entry in refusals if not is_r6(entry)]
    new = json.dumps({**rule, "refusals": kept}, indent=2, ensure_ascii=False) + "\n"
    return [new.encode("utf-8")] if len(kept) == len(refusals) - 1 else []


def byte_of_the_record(path):
    return lambda side, guest, records: [{**records, path: new} for new in one_byte(side, guest, records[path])]


def pair_missing(side, guest, record):
    return [{**record, "pairs": with_entry(record["pairs"], at)} for at in range(len(record["pairs"]))]


def in_the_single(key):
    def values(side, guest, record):
        entry = record["singles"][0]
        packet = entry["packets"][0]
        new = packet[key][::-1] if key == "sha256" else packet[key][:-1] + "9"
        return [{**record, "singles": [{**entry, "packets": [{**packet, key: new}]}]}]
    return values


def second_single(side, guest, record):
    from hashlib import sha256

    name = GUESTS[LISTED[2]].comparator
    entry = instead(record["singles"][0], LISTED[2], name)
    entry["packets"] = [{**entry["packets"][0], "sha256": sha256(side.raw(name)).hexdigest()}]
    return [{**record, "singles": [*record["singles"], entry]}]


def reason_with_the_guest(side, guest, record):
    for kind in ("pairs", "singles"):
        for at, entry in enumerate(record[kind]):
            for word in ("follows", "replaces"):
                new = {**entry, "reason": f"{guest} {word} its partner"}
                yield {**record, kind: with_entry(record[kind], at, new)}


def one_text_more(side, guest, texts):
    return [[*texts, NO_GUEST[151]], *([*texts, text] for text in texts[151:])]


def one_text_less(side, guest, texts):
    return [texts[1:], *(with_entry(texts, at) for at in range(151, len(texts)))]


def one_of_the_eleven_made_up(side, guest, texts):
    return [with_entry(texts, at, NO_GUEST[151]) for at in range(151, len(texts))]


def a_twelfth_with_the_guest(side, guest, texts):
    return [with_entry(texts, 0, f"made-up finding about {guest}")]


# Number, function, whose case it is, the place of the changed argument, the change, and the sentence. Without a change
# the sentence is that the true value is taken.
EACH, ALL = list(GUESTS), [""]
TRANSPORT = [name for name in GUESTS if name == "KN-TRANSPORT-001"]
SENTENCES = [
    ("01", "check_product_bytes", EACH, 0, None, ""),
    ("02", "check_product_bytes", EACH, 1, one_byte, "one byte changed"),
    ("03", "check_product_facts", EACH, 0, None, ""),
    ("04", "check_product_facts", EACH, 1, another("id"), "another id"),
    ("05", "check_product_facts", EACH, 1, another("repository"), "another repository"),
    ("06", "check_product_facts", EACH, 1, another("branch"), "another branch"),
    ("07", "check_product_facts", EACH, 1, each_entry("predecessors"), "one predecessor changed"),
    ("08", "check_product_facts", EACH, 1, each_entry("allowedPaths"), "one entry of allowedPaths changed"),
    ("09", "check_product_facts", EACH, 1, each_word, "one word of offlineAcceptanceCommands changed"),
    ("10", "check_product_facts", EACH, 1, one_prefetch_command, "an entry in prefetchCommands"),
    ("11", "check_product_facts", EACH, 1, another("warmSourceAccess"), "another warmSourceAccess"),
    ("12", "check_product_facts", EACH, 1, one_source, "an entry in sourceReuse"),
    ("13", "check_product_facts", EACH, 1, without_the_commit, "the guest's commit gone from contracts"),
    ("14", "check_key_order", EACH, 0, None, ""),
    ("15", "check_key_order", EACH, 0, keys_turned, "two keys that changed places"),
    ("16", "check_key_order", EACH, 0, each_key_missing, "one key missing"),
    ("17", "check_own_paths", ALL, 0, None, ""),
    ("18", "check_own_paths", EACH, 0, without_the_file, "the guest's file missing in allowedPaths"),
    ("19", "check_plan", EACH, 0, None, ""),
    ("20", "check_plan", EACH, 1, in_the_item(bytes_of_the_item), "one byte changed in the guest's item"),
    ("21", "check_plan", EACH, 1, in_the_item(number_of_the_item), "another number of the guest's item"),
    ("22", "check_plan", EACH, 1, in_the_item(item_further_up), "the guest's item one line further up"),
    ("23", "check_plan", EACH, 1, in_the_item(item_missing), "the guest's item missing"),
    ("24", "check_own_plan_item", ALL, 0, None, ""),
    ("25", "check_own_plan_item", EACH, 0, in_the_own_item(guest_in_the_own_item),
     "the guest's id changed in the head's own item"),
    ("26", "check_one_per_repository", ALL, 0, None, ""),
    ("27", "check_one_per_repository", EACH, 0, repository_of_another_guest, "the repository of another guest"),
    ("28", "check_branch_unique", ALL, 0, None, ""),
    ("29", "check_branch_unique", EACH, 0, branch_on_a_second_packet, "the guest's branch on a second packet"),
    ("30", "check_branch_unique", EACH, 0, another_branch, "the guest with another branch"),
    ("31", "check_comparators", ALL, 0, None, ""),
    ("32", "check_comparators", EACH, 0, in_the_entry(digest_of_the_entry), "the guest's entry with another sha256"),
    ("33", "check_comparators", EACH, 0, in_the_entry(packet_of_the_entry), "the guest's entry with another packet"),
    ("34", "check_comparators", EACH, 0, in_the_entry(entry_missing), "the guest's entry missing"),
    ("35", "check_inheritance", EACH, 0, None, ""),
    ("36", "check_inheritance", EACH, 2, older_packet_of_the_repository,
     "another packet of its repository as comparator"),
    ("37", "check_inheritance", EACH, 2, another("repository"), "a comparator with another repository"),
    ("38", "check_inheritance", EACH, 1, command_missing, "a command of the comparator missing"),
    ("39", "check_inheritance", EACH, 1, commands_turned, "two commands of the comparator in the other order"),
    ("40", "check_inheritance", EACH, 1, each_entry("predecessors"), "one predecessor changed"),
    ("41", "check_inheritance", TRANSPORT, 1, predecessors("KN-DOM-001", "KN-DATA-002"),
     "the predecessors KN-DOM-001 and KN-DATA-002"),
    ("42", "check_inheritance", TRANSPORT, 1, predecessors(), "no predecessor"),
    ("43", "check_comparators", ALL, 0, comparators_turned, "two guests in the other order"),
    ("44", "check_comparators", ALL, 0, one_more_comparator, "one entry more than there are guests"),
    ("45", "check_own_plan_item", ALL, 0, in_the_own_item(lambda guest, item: [b""]), "the head's item missing"),
    ("46", "check_own_plan_item", ALL, 0, in_the_own_item(lambda guest, item: [item + item]), "the head's item twice"),
    ("47", "check_dispatch", ALL, 0, None, ""),
    ("48", "check_dispatch", ALL, 0, lambda side, guest, closed: [["made-up"]], "a list with one text"),
    ("49", "check_rule_records", ALL, 0, None, ""),
    ("50", "check_rule_records", ALL, 0, without_r6, "the rule without R6 in its refusals"),
    ("51", "check_rule_records", ALL, 1, byte_of_the_record(RECORDS[0]), "one byte changed in base-tie.json"),
    ("52", "check_rule_records", ALL, 1, byte_of_the_record(RECORDS[1]), "one byte changed in decisions.md"),
    ("53", "check_rule_records", ALL, 1, byte_of_the_record(RECORDS[2]), "one byte changed in the inherited rule.json"),
    ("54", "check_pairs", ALL, 0, None, ""),
    ("55", "check_pairs", ALL, 0, pair_missing, "one pair missing"),
    ("56", "check_pairs", ALL, 0, another("closes"), "`closes` one higher"),
    ("57", "check_pairs", ALL, 0, in_the_single("id"), "another id in the single entry"),
    ("58", "check_pairs", ALL, 0, in_the_single("sha256"), "another sha256 in the single entry"),
    ("59", "check_pairs", ALL, 0, second_single, "a second single entry for another packet's Makefile"),
    ("60", "check_pairs", EACH, 0, reason_with_the_guest, "a reason that names the guest"),
    ("61", "check_ownership", ALL, 0, None, ""),
    ("62", "check_ownership", ALL, 0, one_text_more, "one text more"),
    ("63", "check_ownership", ALL, 0, one_text_less, "one text less"),
    ("64", "check_ownership", ALL, 0, one_of_the_eleven_made_up, "a made-up text in the place of one of the eleven"),
    ("65", "check_ownership", EACH, 0, a_twelfth_with_the_guest, "a twelfth that names the guest"),
]


@pytest.fixture(scope="module")
def side():
    with pytest.MonkeyPatch.context() as patch:
        patch.syspath_prepend(str(SCRIPTS.parent))
        yield Side()


def misses(number, function, sentence, came):
    pytest.fail(f"S6-{number} holds {function}, that {sentence}: what came is {came}", pytrace=False)


@pytest.mark.parametrize("sentence, guest", [
    pytest.param(row, guest, id=f"s6_{row[0]}_{row[1]}" + (f"_{guest}" if guest else ""))
    for row in SENTENCES for guest in row[2]
])
def test_a_check(side, sentence, guest):
    number, function, _, place, change, words = sentence
    rule = f"it refuses {words}" if change else "it takes the true value and returns nothing"
    rule += f" ({guest})" if guest else ""
    if side.problem:
        misses(number, function, rule, side.problem)
    if not hasattr(side.head, function):
        misses(number, function, rule, "that the head has no such function")
    try:
        args, said = side.true_value(function, guest)
        values = list(change(side, guest, args[place])) if change and said == "taken" else []
    except NotThere as fault:
        misses(number, function, rule, f"that {fault}")
    except (Exception, SystemExit) as fault:
        misses(number, function, rule, f"{type(fault).__name__} before the call, while the value was read or changed")
    if said != "taken":
        misses(number, function, rule, f"for the true value: {said}")
    if change and not values:
        misses(number, function, rule, "that the true value has nothing there that could be changed")
    for at, value in enumerate(values, 1):
        said = side.verdict(function, (*args[:place], value, *args[place + 1:]))
        if said != "refused":
            misses(number, function, rule, f"for change {at} of {len(values)}: {said}")


# The function that closes the eleven findings


class Findings:
    """The eleven among other texts, and the three packets that the list names."""

    def __init__(self, side):
        self.side = side
        self.eleven = side.eleven()
        self.packets = {name: side.packet(name) for name in LISTED}
        makefile = self.eleven[-1].replace(LISTED[2], GUESTS[LISTED[2]].comparator)
        paths = [re.sub(r"[\w.*-]+(/[\w.*-]+)+", "made-up/other.txt", text) for text in self.eleven[:-1]]
        self.other_makefile = makefile if makefile not in self.eleven else ""
        paths = [text for text in paths if text not in self.eleven and all(name in text for name in LISTED[:2])]
        self.other_paths = (paths or [self.eleven[0] + " and made-up.txt"])[0]
        self.errors = [NO_GUEST[0]]
        for at, text in enumerate(self.eleven, 1):
            self.errors += [text, NO_GUEST[at]]

    def closes(self, errors, wanted, packets=None):
        """What is wrong with the answer, or nothing."""
        back, fault = self.side.call(CLOSING, (self.packets if packets is None else packets, errors))
        if fault is not None:
            return f"{type(fault).__name__} instead of a list"
        if not isinstance(back, list):
            return f"a {type(back).__name__} instead of a list"
        return "" if back == wanted else f"a list of {len(back)} texts instead of the {len(wanted)} that stay"

    def refuses(self, errors, packets=None):
        back, fault = self.side.call(CLOSING, (self.packets if packets is None else packets, errors))
        if fault is not None:
            return f"{type(fault).__name__} instead of a list"
        if not isinstance(back, list):
            return f"a {type(back).__name__} instead of a list"
        if back[:-1] == errors and len(back) == len(errors) + 1 and isinstance(back[-1], str) and back[-1]:
            return ""
        return f"a list of {len(back)} texts instead of all {len(errors)} and one text more at the end"

    def rest(self):
        return [text for text in self.errors if text not in self.eleven]

    def takes_the_eleven(self):
        yield self.closes(self.errors, self.rest())
        yield self.closes(self.eleven, [])

    def leaves(self, text):
        yield "" if text else "that the list names the other packet's Makefile"
        yield self.closes([text, *self.errors], [text, *self.rest()])
        yield self.closes([*self.errors, text], [*self.rest(), text])

    def one_missing(self):
        yield self.closes(self.errors, self.rest())
        for text in self.eleven:
            yield self.refuses(with_entry(self.errors, self.errors.index(text)))

    def one_twice(self):
        yield self.closes(self.errors, self.rest())
        for text in self.eleven:
            yield self.refuses([*self.errors, text])
            yield self.refuses([text, *self.errors])

    def a_second_time(self):
        yield self.closes(self.errors, self.rest())
        yield self.refuses(self.rest())

    def another_packet(self, name):
        yield self.closes(self.errors, self.rest())
        for key, value in self.packets[name].items():
            yield self.refuses(self.errors, {**self.packets, name: {**self.packets[name], key: changed(value)}})

    def no_packets(self):
        yield self.closes(self.errors, self.rest())
        yield self.refuses(self.errors, {})
        for gone in LISTED:
            yield self.refuses(self.errors, {name: self.packets[name] for name in LISTED if name != gone})


CLOSING_SENTENCES = [
    ("66", "the eleven go and the others stay in their order", Findings.takes_the_eleven),
    ("67", "the Makefile finding of another packet stays", lambda findings: findings.leaves(findings.other_makefile)),
    ("68", "the two packets at other paths stay", lambda findings: findings.leaves(findings.other_paths)),
    ("69", "all stay, and one text more, if one of the eleven is missing", Findings.one_missing),
    ("70", "all stay, and one text more, if one of the eleven is there twice", Findings.one_twice),
    ("71", "all stay, and one text more, if it is called on its own result", Findings.a_second_time),
    *((str(number), f"all stay, and one text more, if a value of {name} is changed",
       lambda findings, name=name: findings.another_packet(name)) for number, name in enumerate(LISTED, 72)),
    ("75", "all stay, and one text more, if a listed packet is not in the mapping", Findings.no_packets),
]


@pytest.mark.parametrize("number, words, answers", [
    pytest.param(*row, id=f"s6_{row[0]}_{CLOSING}") for row in CLOSING_SENTENCES
])
def test_the_closed_findings(side, number, words, answers):
    if side.problem:
        misses(number, CLOSING, words, side.problem)
    if not hasattr(side.head, CLOSING):
        misses(number, CLOSING, words, "that the head has no such function")
    try:
        came = list(answers(Findings(side)))
    except (Exception, SystemExit) as fault:
        misses(number, CLOSING, words, f"{type(fault).__name__} before the call, while the value was read or changed")
    for at, wrong in enumerate(came, 1):
        if wrong:
            misses(number, CLOSING, words, f"for call {at} of {len(came)}: {wrong}")
