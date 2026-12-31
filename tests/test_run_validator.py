"""The starter scripts/run_validator.py (MET-036): its rules on made-up scripts, its own bytes, and the 64 commands that
every later packet of this repository keeps."""
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
STARTER = "scripts/run_validator.py"
ORDER = "scripts/chain_order.py"
STARTER_SHA256 = "56ff75f6c295e9a7ec35b6370490f16db3e3562d708e0b175e8d5e07a30055bc"
ORDER_SHA256 = "c6828308b31f64032fa18ec6c808905d3f2496bcf7f05a9189be6d0962793ebd"
STEP, OWN = "MET-036", "Harness-Engineering"
BEFORE_SHA256 = "b4b516c03e55031129070c135e36308b43cea15e8f9d49fb2f3eaf44c5921f47"
AFTER_SHA256 = "023acc114d43d3211f11ab42adf17bef58642da22877293d7df6f10c5a158466"
STARTED = frozenset({*range(3, 63), 64})     # numbers 1, 2 and 63 stay as they were

NAME = "the first word is not scripts/NAME.py"
TRACE = "from pathlib import Path\n\nPath('ran').write_text('', encoding='utf-8')\n"
DEEP = "def call(left):\n    return 0 if left == 0 else 1 + call(left - 1)\n\n\nprint(call(1200))\n"
TALK = ("import sys\n\nprint(sys.argv[1:])\nprint('to the error output', file=sys.stderr)\n"
        "raise SystemExit(int(sys.argv[1]))\n")


def _run(folder, *words, options=(), **more):
    """One Python process in the folder; no PYTHON variable of the caller reaches it."""
    env = {name: value for name, value in os.environ.items() if not name.startswith("PYTHON")}
    return subprocess.run([sys.executable, "-B", *options, *words], cwd=folder, env={**env, **more},
                          capture_output=True, text=True, timeout=60)


@pytest.fixture
def folder(tmp_path):
    (tmp_path / "scripts").mkdir()
    shutil.copyfile(ROOT / STARTER, tmp_path / STARTER)
    shutil.copyfile(ROOT / ORDER, tmp_path / ORDER)
    return tmp_path


def _script(folder, name, text):
    (folder / "scripts" / name).write_text(text, encoding="utf-8")
    return "scripts/" + name


def _alone_and_through(folder, *words):
    return _run(folder, *words), _run(folder, STARTER, *words)


def _refused(run, reason):
    return (run.returncode, run.stdout, run.stderr) == (64, "", "run_validator: refused: " + reason + "\n")


def test_the_starter_is_the_reviewed_text():
    # The verifier compares the commands and not this script; a starter that only ends with 0 would check nothing.
    assert hashlib.sha256((ROOT / STARTER).read_bytes()).hexdigest() == STARTER_SHA256
    assert hashlib.sha256((ROOT / ORDER).read_bytes()).hexdigest() == ORDER_SHA256


def test_the_repository_holds_the_order_beside_the_starter():
    # Without it the starter falls back to the old start and says nothing, so its loss has to be red here.
    order = ROOT / ORDER
    assert order.parent == (ROOT / STARTER).parent and stat.S_ISREG(order.lstat().st_mode)
    assert hashlib.sha256(order.read_bytes()).hexdigest() == ORDER_SHA256


def test_a_starter_without_the_order_beside_it_starts_as_before(folder):
    order = folder / ORDER
    order.unlink()
    words = ["3", "two words", ""]
    alone, through = _alone_and_through(folder, _script(folder, "talk.py", TALK), *words)
    assert (through.returncode, through.stdout, through.stderr) == (3, "%r\n" % words, "to the error output\n")
    assert (alone.returncode, alone.stdout, alone.stderr) == (through.returncode, through.stdout, through.stderr)
    show = _script(folder, "show.py", "import sys\n\nprint(sys.getrecursionlimit(), 'chain_order' in sys.modules)\n")
    raised = _script(folder, "raised.py", "import runpy\nimport sys\n\nsys.setrecursionlimit(3000)\nsys.argv.pop(0)\n"
                                          "runpy.run_path(sys.argv[0], run_name='__main__')\n")
    assert _run(folder, STARTER, show).stdout == "2000 False\n" and _run(folder, raised, STARTER, show).stdout == "3000 False\n"
    # Anything of that name is used, or the start fails: a lost or broken order is no old start.
    good = _script(folder, "good.py", TRACE)
    for put, code in ((lambda: order.symlink_to("nowhere.py"), 64), (order.mkdir, 64),
                      (lambda: order.write_text("def load(:\n", encoding="utf-8"), 1)):
        put()
        run = _run(folder, STARTER, good)
        assert run.returncode == code and "chain_order" in run.stderr and not (folder / "ran").exists()
        order.rmdir() if order.is_dir() else order.unlink()
    assert _run(folder, STARTER, good).returncode == 0 and (folder / "ran").is_file()


@pytest.mark.parametrize("beside", ["the order", "the order and a package", "a link to nothing", "a folder", "nothing"])
def test_the_order_beside_the_starter_is_loaded_and_no_other(folder, beside):
    # An import by name could take another file than the one that was looked at, and by then its first line has run.
    order, elsewhere, package = folder / ORDER, folder / "elsewhere", folder / "scripts/chain_order"
    foreign = ("from pathlib import Path\n\nPath('foreign').write_text('', encoding='utf-8')\nUnreadable = ValueError\n"
               "load = print\n")
    elsewhere.mkdir()
    (elsewhere / "chain_order.py").write_text(foreign, encoding="utf-8")
    if beside == "the order and a package":
        package.mkdir()
        (package / "__init__.py").write_text(foreign, encoding="utf-8")
    elif beside != "the order":
        order.unlink()
        if beside == "a link to nothing":
            order.symlink_to("nowhere.py")
        elif beside == "a folder":
            order.mkdir()
    show = _script(folder, "show.py", TRACE + "import os\nimport sys\n\norder = sys.modules.get('chain_order')\n"
                                              "print(order and os.path.samefile(order.__file__, %r))\n" % ORDER)
    run = _run(folder, STARTER, show, PYTHONPATH=str(elsewhere))
    assert not (folder / "foreign").exists()
    if beside in ("a link to nothing", "a folder"):
        assert _refused(run, "chain_order.py beside the starter is not a file") and not (folder / "ran").exists()
    else:
        assert (run.returncode, run.stdout, run.stderr) == (0, "None\n" if beside == "nothing" else "True\n", "")


def test_the_starter_imports_the_chain_in_order_before_the_script(folder):
    # Without the starter's call of the order the script's own import tells the same lines the other way round.
    tell = "import sys\n\nprint(%r, sys.getrecursionlimit())\n"
    for name, successor in (("one", "import two\n"), ("two", "import three\n"), ("three", "")):
        _script(folder, name + ".py", tell % name + successor)
    run = _run(folder, STARTER, _script(folder, "start.py", tell % "start" + "import one\n"))
    assert (run.returncode, run.stdout, run.stderr) == (0, "three 500\ntwo 500\none 500\nstart 2000\n", "")


def test_a_script_1200_calls_deep_passes_through_the_starter_only(folder):
    alone, through = _alone_and_through(folder, _script(folder, "deep.py", DEEP))
    assert alone.returncode == 1 and "RecursionError" in alone.stderr
    assert (through.returncode, through.stdout, through.stderr) == (0, "1200\n", "")


def test_200_nested_modules_pass_through_the_starter_only(folder):
    for number in range(200):
        _script(folder, "nested%d.py" % number, "import nested%d\n" % (number + 1) if number < 199 else "LAST = True\n")
    alone, through = _alone_and_through(folder, _script(folder, "nest.py", "import nested0\n\nprint('done')\n"))
    assert alone.returncode == 1 and "RecursionError" in alone.stderr
    assert (through.returncode, through.stdout, through.stderr) == (0, "done\n", "")


@pytest.mark.parametrize("code", [0, 1, 2, 64])
def test_words_outputs_and_exit_code_are_the_scripts_own(folder, code):
    words = [str(code), "two words", "--option=x", "", "."]
    alone, through = _alone_and_through(folder, _script(folder, "talk.py", TALK), *words)
    assert (through.returncode, through.stdout, through.stderr) == (code, "%r\n" % words, "to the error output\n")
    assert (alone.returncode, alone.stdout, alone.stderr) == (through.returncode, through.stdout, through.stderr)


def test_an_exception_that_nobody_catches_keeps_its_exit_code_and_last_line(folder):
    alone, through = _alone_and_through(folder, _script(folder, "fail.py", "raise ValueError('made up')\n"))
    assert (alone.returncode, alone.stdout) == (through.returncode, through.stdout) == (1, "")
    assert alone.stderr.splitlines()[-1] == through.stderr.splitlines()[-1] == "ValueError: made up"


@pytest.mark.parametrize("words,reason", [
    ([], NAME), ([""], NAME), (["{folder}/scripts/good.py"], NAME), (["scripts/../scripts/good.py"], NAME),
    (["../scripts/good.py"], NAME), (["other/good.py"], NAME), (["scripts/below/good.py"], NAME),
    (["./scripts/good.py"], NAME), (["good.py"], NAME), (["scripts/Good.py"], NAME), (["Scripts/good.py"], NAME),
    (["scripts/good.py\n"], NAME), (["scripts/go-od.py"], NAME), (["scripts/1good.py"], NAME), (["scripts/good"], NAME),
    (["scripts/link.py"], "not a regular file"), (["scripts/folder.py"], "not a regular file"),
    (["scripts/pipe.py"], "not a regular file"), (["scripts/missing.py"], "no such file"),
    ([STARTER, "scripts/good.py"], "the starter does not start itself"),
    (["scripts/second.py", "scripts/good.py"], "the starter does not start itself"),
])
def test_a_refused_word_starts_nothing(folder, words, reason):
    good = folder / _script(folder, "good.py", TRACE)
    for other in ("other", "scripts/below"):
        (folder / other).mkdir()
        shutil.copyfile(good, folder / other / "good.py")
    (folder / "scripts/folder.py").mkdir()
    (folder / "scripts/link.py").symlink_to("good.py")
    (folder / "scripts/second.py").hardlink_to(folder / STARTER)
    os.mkfifo(folder / "scripts/pipe.py")
    assert _refused(_run(folder, STARTER, *(word.format(folder=folder) for word in words)), reason)
    assert not list(folder.rglob("ran"))
    assert _run(folder, STARTER, "scripts/good.py").returncode == 0 and (folder / "ran").is_file()


@pytest.mark.parametrize("options,more", [(["-P"], {}), (["-I"], {}), ([], {"PYTHONSAFEPATH": "1"})])
def test_a_start_without_the_scripts_folder_on_the_search_path_is_refused(folder, options, more):
    run = _run(folder, STARTER, _script(folder, "good.py", TRACE), options=options, **more)
    assert _refused(run, "started without the script's folder on the search path") and not (folder / "ran").exists()


def test_the_call_comes_from_the_folder_above_scripts(folder):
    _script(folder, "good.py", TRACE)
    elsewhere, linked, empty = folder / "elsewhere", folder / "linked", folder / "empty"
    (elsewhere / "scripts").mkdir(parents=True)
    _script(elsewhere, "good.py", TRACE)
    empty.mkdir()
    linked.mkdir()
    (linked / "scripts").symlink_to(folder / "scripts")
    refused = "not started from the folder above scripts/"
    assert _refused(_run(elsewhere, str(folder / STARTER), "scripts/good.py"), refused)
    assert _refused(_run(empty, str(folder / STARTER), "scripts/good.py"), "no such file")
    assert not list(folder.rglob("ran"))
    # A folder whose scripts/ is a link to the real one holds the same file.
    assert _run(linked, STARTER, "scripts/good.py").returncode == 0 and (linked / "ran").is_file()


def test_a_higher_limit_is_not_lowered(folder):
    show = _script(folder, "show.py", "import sys\n\nprint(sys.getrecursionlimit())\n")
    outer = _script(folder, "outer.py", "import runpy\nimport sys\n\nsys.setrecursionlimit(int(sys.argv.pop(1)))\n"
                                        "sys.argv.pop(0)\nrunpy.run_path(sys.argv[0], run_name='__main__')\n")
    assert _run(folder, STARTER, show).stdout == "2000\n"
    seen = [_run(folder, outer, limit, STARTER, show).stdout for limit in ("900", "2000", "3000")]
    assert seen == ["2000\n", "2000\n", "3000\n"]


def test_the_script_sees_itself_as_in_a_direct_start(folder):
    text = "import sys\n\nprint(__name__, __file__, sys.path[0], sys.modules['__main__'].__file__, sep='\\n')\n"
    alone, through = _alone_and_through(folder, _script(folder, "see.py", text))
    assert (alone.returncode, alone.stderr) == (through.returncode, through.stderr) == (0, "")
    assert through.stdout == alone.stdout and through.stdout.startswith("__main__\n")


def test_the_limit_is_the_one_of_readiness_and_of_the_test_suite():
    # The early warning at 1,500 (test_release_lock_registration.py) speaks for readiness and conftest.py, which import the
    # old way: as scripts.NAME the need was 1,249 at slot 319 and grows by 8 a slot, so it fails at about slot 351, and
    # conftest.py at the latest at about slot 413. Then both go through chain_order. The starter's own warning is below.
    places = {STARTER: r"^LIMIT = (\d+)$",
              "scripts/validate_readiness.py": r"^sys\.setrecursionlimit\(max\(\w+, (\d+)\)\)$",
              "tests/conftest.py": r"^ +sys\.setrecursionlimit\(max\(limit, (\d+)\)\)$"}
    for path, line in places.items():
        assert re.findall(line, (ROOT / path).read_text(encoding="utf-8"), re.M) == ["2000"], path


@pytest.mark.parametrize("form", ["package", "bare"])
def test_the_ordered_chain_imports_under_the_starters_import_limit(form):
    # VIS-284-DEPTH as "Content lock, second half (roadmap visionary, 2026-12-28)" changed it: the chain's two oldest
    # entries, each module form, at 500 in a fresh interpreter. The case at 1,500 stays as it was. The 61 commands also
    # pass when the order is taken out, for the script's own imports run under 2,000. This case finds it if chain_order
    # loses it; test_the_starter_imports_the_chain_in_order_before_the_script finds it if the starter loses its call.
    prefix = "scripts." if form == "package" else ""
    code = ("import importlib, sys\nsys.path.insert(0, %r)\norder = importlib.import_module(%r)\nsys.setrecursionlimit(500)\n"
            "for name in ('validate_credential_lifecycle', 'validate_ci_performance'):\n"
            "    order.load('scripts/' + name + '.py', %r)\n    importlib.import_module(%r + name)\n"
            % ("" if prefix else "scripts", prefix + "chain_order", prefix, prefix))
    run = _run(ROOT, "-c", code)
    assert (run.returncode, run.stdout, run.stderr[-400:]) == (0, "", "")


@pytest.mark.parametrize("form", ["package", "bare"])
def test_every_module_of_the_ordered_chain_imports_under_500_by_itself(form):
    # The case above sets 500 once, so a module that raises the limit and does not give it back would hide a wrong order in
    # the modules after it. Here 500 is set again before each module, in the order that chain_order gives.
    prefix = "scripts." if form == "package" else ""
    code = ("import importlib, sys\nsys.path.insert(0, %r)\norder = importlib.import_module(%r)\n"
            "for name in ('validate_credential_lifecycle', 'validate_ci_performance'):\n"
            "    for module in [*order.order('scripts/' + name + '.py'), name]:\n"
            "        sys.setrecursionlimit(500)\n        importlib.import_module(%r + module)\n"
            % ("" if prefix else "scripts", prefix + "chain_order", prefix))
    run = _run(ROOT, "-c", code)
    assert (run.returncode, run.stdout, run.stderr[-400:]) == (0, "", "")


def test_the_order_can_read_every_script_of_the_folder():
    # A head whose import lines have another form is found here, before the push, and not by a refused command.
    from scripts import chain_order
    read = {path.stem: chain_order.successors(str(path.parent), path.stem) for path in (ROOT / "scripts").glob("*.py")}
    assert len(read) > 200 and read["validate_readiness"]


# The rule for the packets after slot 318's: each one of this repository holds the same 64 commands.
def _digest(commands):
    raw = json.dumps(commands, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(raw).hexdigest()


def _lines(path):
    """The packet's repository, its predecessors and its line of commands, each from exactly one line of the file."""
    text = path.read_text(encoding="utf-8")
    owner, before, commands = (re.findall(r"^%s: *(.*)$" % key, text, re.M)
                               for key in ("repository", "predecessors", "offlineAcceptanceCommands"))
    assert len(owner) == len(before) == 1 and re.fullmatch(r"\[.*\]", before[0]), path.name + ": its lines"
    return owner[0].strip('"'), set(re.findall(r"[A-Z0-9-]+", before[0])), commands


def _unlike_the_step(packets):
    """The packets of this repository, the step's own and those after it, whose commands are not the 64 of the step."""
    read = {path.stem: _lines(path) for path in sorted(packets.glob("*.yaml"))}
    after, size = {STEP} & set(read), -1
    while size != len(after):
        size = len(after)
        after |= {name for name, (_, before, _) in read.items() if before & after}
    own = sorted(name for name in after if read[name][0] == OWN)
    return [name for name in own if len(read[name][2]) != 1 or _digest(json.loads(read[name][2][0])) != AFTER_SHA256]


def _steps_commands():
    """The predecessor's 64 with the starter before the script, by their numbers."""
    before = json.loads(_lines(ROOT / "task-packets/MET-035.yaml")[2][0])
    assert len(before) == 64 and _digest(before) == BEFORE_SHA256
    after = [[*argv[:6], STARTER, *argv[6:]] if number in STARTED else argv for number, argv in enumerate(before, 1)]
    assert _digest(after) == AFTER_SHA256 and sum(STARTER in argv for argv in after) == 61
    return before, after


def _packet(folder, name, before, commands, repository=OWN):
    lines = {"id": name, "repository": repository, "predecessors": before, "offlineAcceptanceCommands": commands}
    text = "".join("%s: %s\n" % (key, json.dumps(value)) for key, value in lines.items())
    (folder / (name + ".yaml")).write_text(text, encoding="utf-8")


def test_every_later_packet_of_this_repository_keeps_the_steps_commands():
    assert _unlike_the_step(ROOT / "task-packets") == []


def test_a_follower_that_loses_a_starter_is_found(tmp_path):
    before, after = _steps_commands()
    _packet(tmp_path, "MET-035", ["MET-034"], before)
    _packet(tmp_path, STEP, ["MET-035"], after)
    _packet(tmp_path, "MET-901", [STEP], after)
    _packet(tmp_path, "MET-902", ["MET-901"], after)
    # A product's list is not this repository's list, also when it names the step.
    _packet(tmp_path, "IND-901", [STEP, "IND-900"], [["make", "test"]], repository="mas-harness-industry-packs")
    assert _unlike_the_step(tmp_path) == []
    for number in (18, 64):
        lost = [before[number - 1] if place == number else argv for place, argv in enumerate(after, 1)]
        _packet(tmp_path, "MET-902", ["MET-901"], lost)
        assert _unlike_the_step(tmp_path) == ["MET-902"]
    _packet(tmp_path, "MET-901", [STEP], before)
    assert _unlike_the_step(tmp_path) == ["MET-901", "MET-902"]
    _packet(tmp_path, "MET-901", [STEP], after[:-1])
    _packet(tmp_path, "MET-902", ["MET-901"], [*after, after[-1]])
    assert _unlike_the_step(tmp_path) == ["MET-901", "MET-902"]
    _packet(tmp_path, STEP, ["MET-035"], before)
    assert _unlike_the_step(tmp_path) == [STEP, "MET-901", "MET-902"]


def test_a_packet_whose_predecessors_cannot_be_read_stops_the_rule(tmp_path):
    (tmp_path / "MET-901.yaml").write_text('repository: "%s"\npredecessors:\n  - %s\n' % (OWN, STEP), encoding="utf-8")
    with pytest.raises(AssertionError, match="MET-901.yaml: its lines"):
        _unlike_the_step(tmp_path)
