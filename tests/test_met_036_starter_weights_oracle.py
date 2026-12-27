"""Outside tests for slot 318, written from the rule and not from the code.

S1: scripts/run_validator.py, the starter: it starts one other script of scripts/ in its own process.
S2: through_starter and check_commands of scripts/validate_met_036.py, over the list of 64 commands.
"""

import copy
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import uuid
from collections import namedtuple
from pathlib import Path

import pytest

STARTER = Path(__file__).resolve().parents[1] / "scripts" / "run_validator.py"
LIMIT_SECONDS = 30
Result = namedtuple("Result", "code out err pid")

# ---------------------------------------------------------------------------------------------------------------------
# S1: the starter
# ---------------------------------------------------------------------------------------------------------------------

FIRST_WORD = "the first word is not scripts/NAME.py"
NOT_REGULAR = "not a regular file"
MISSING = "no such file"
WRONG_FOLDER = "not started from the folder above scripts/"
ITSELF = "the starter does not start itself"
NO_SEARCH_PATH = "started without the script's folder on the search path"

# Leaves a file beside itself, so that a start cannot go unseen.
MARK = """\
from pathlib import Path
Path(__file__).with_name("started.txt").write_text("started")
print("started")
"""

QUIET = "print('ran')\n"

REPORT = """\
import json, os, sys
print(json.dumps({
    "name": __name__, "package": __package__, "file": __file__, "argv": sys.argv, "path": sys.path,
    "limit": sys.getrecursionlimit(), "pid": os.getpid(), "cwd": os.getcwd(), "environ": dict(os.environ),
}))
"""

# A sitecustomize.py: Python loads it before the starter. It notes what the process opens, changes and starts, and
# each read of the environment that comes from the starter's own lines.
WATCHER = """\
import atexit, json, os, sys

LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "seen.json")
PROCESS = ("subprocess.Popen", "os.fork", "os.forkpty", "os.posix_spawn", "os.exec", "os.spawn", "os.system",
           "pty.spawn")
CHANGE = ("os.remove", "os.rename", "os.mkdir", "os.rmdir", "os.link", "os.symlink", "os.truncate", "os.chmod",
          "os.chown", "os.utime", "shutil.copyfile", "shutil.move", "shutil.rmtree")
seen = {"process": [], "open": [], "change": [], "environ": []}
closed = []


def hook(event, args):
    if closed or not (event == "open" or event in PROCESS or event in CHANGE):
        return
    try:
        name = os.fsdecode(args[0])
    except (IndexError, TypeError):
        name = ""
    if event == "open":
        if name:
            seen["open"].append([name, str(args[1]), args[2] or 0])
    elif event in PROCESS:
        seen["process"].append([event, name])
    else:
        seen["change"].append([event, name])


def note():
    frame = sys._getframe(2)
    while frame and frame.f_globals.get("__name__") in ("os", "_collections_abc", __name__):
        frame = frame.f_back
    if frame and os.path.basename(frame.f_code.co_filename) == "run_validator.py":
        seen["environ"].append(["line", frame.f_lineno])


class Watched(type(os.environ)):
    def __getitem__(self, key):
        note()
        return super().__getitem__(key)

    def __iter__(self):
        note()
        return super().__iter__()

    def __len__(self):
        note()
        return super().__len__()


def watched(plain):
    result = Watched.__new__(Watched)
    result.__dict__.update(plain.__dict__)
    return result


def save():
    closed.append(True)
    with open(LOG, "w", encoding="utf-8") as stream:
        json.dump(seen, stream)


os.environ = watched(os.environ)
os.environb = watched(os.environb)
atexit.register(save)
sys.addaudithook(hook)
"""


def layout(tmp_path, scripts=None):
    """A made-up folder with a copy of the starter in scripts/ and the given scripts beside it."""
    root = tmp_path.resolve() / "world" / "repo"
    (root / "scripts").mkdir(parents=True)
    shutil.copyfile(STARTER, root / "scripts" / "run_validator.py")
    for name, text in (scripts or {}).items():
        put(root / "scripts" / name, text)
    return root


def put(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def before_python(tmp_path, text):
    """The variables that make Python run this text before the first script."""
    folder = tmp_path.resolve() / "before"
    put(folder / "sitecustomize.py", text)
    return {"PYTHONPATH": str(folder)}


def run(root, line, *, flags=(), extra=None, cwd=None):
    """Start Python with these words from the made-up folder; the caller's own variables never reach it.

    With -B Python itself writes no cache files, so that nothing is written outside tmp_path.
    """
    environ = {"PATH": os.defpath, "HOME": str(root.parent.parent), "LC_ALL": "C.UTF-8", **(extra or {})}
    process = subprocess.Popen(
        [sys.executable, "-B", *flags, *line], cwd=cwd or root, env=environ,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        out, err = process.communicate(timeout=LIMIT_SECONDS)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        pytest.fail(f"Each start must end by itself within {LIMIT_SECONDS} seconds, but {line!r} did not end.")
    return Result(process.returncode, out, err, process.pid)


def through(root, *words, **options):
    return run(root, ["scripts/run_validator.py", *words], **options)


def direct(root, *words, **options):
    return run(root, list(words), **options)


def came(result):
    return f"exit code {result.code}, normal output {result.out[:160]!r}, error output {result.err[-320:]!r}"


def tree(folder):
    found = {}
    for leaf in sorted(folder.rglob("*")):
        inode = leaf.lstat()
        content = leaf.read_bytes() if stat.S_ISREG(inode.st_mode) else b""
        found[str(leaf.relative_to(folder))] = (stat.S_IFMT(inode.st_mode), inode.st_size, inode.st_mtime_ns, content)
    return found


def assert_refused(root, rule, reasons, line=("scripts/run_validator.py",), words=(), **options):
    world = root.parent
    before = tree(world)
    result = run(root, [*line, *words], **options)
    after = tree(world)
    changed = sorted(name for name in before.keys() | after.keys() if before.get(name) != after.get(name))
    allowed = [f"run_validator: refused: {reason}\n".encode("ascii") for reason in reasons]
    good = result.code == 64 and result.out == b"" and result.err in allowed and not changed
    assert good, (
        f"The starter must refuse {rule} with exit code 64, an empty normal output, the one line "
        f"{' or '.join(repr(reason) for reason in reasons)} and no script started; "
        f"came {came(result)}, changed files {changed!r}."
    )


def report_of(result, rule):
    try:
        return json.loads(result.out)
    except ValueError:
        pytest.fail(f"{rule}, but the script gave no report: came {came(result)}.")


FIRST_WORDS = {
    "no_word": ([], "a call without a word"),
    "empty_word": ([""], "an empty first word"),
    "option": (["--help", "scripts/good.py"], "an option in front of the script, for it has no options,"),
    "absolute": (["{root}/scripts/good.py"], "an absolute path, even of a script in scripts/,"),
    "dots_back_into_scripts": (["scripts/../scripts/good.py"], "a path with '..' that comes back into scripts/"),
    "dots_out_of_scripts": (["scripts/../good.py"], "a path with '..' that leaves scripts/"),
    "dots_in_front": (["../repo/scripts/good.py"], "a path that begins with '..'"),
    "other_folder": (["other/good.py"], "a script of another folder"),
    "folder_below": (["scripts/below/good.py"], "a script of a folder below scripts/"),
    "dot_slash": (["./scripts/good.py"], "a path with './' in front"),
    "dot_inside": (["scripts/./good.py"], "a path with '/./' inside"),
    "two_slashes": (["scripts//good.py"], "a path with two slashes"),
    "bare_name": (["good.py"], "a bare name"),
    "capital_name": (["scripts/Upper.py"], "a name with a capital letter"),
    "capital_ending": (["scripts/ending.PY"], "an ending in capital letters"),
    "capital_folder": (["SCRIPTS/good.py"], "the folder's name in capital letters"),
    "line_end": (["scripts/good.py\n"], "a first word with a line end behind it"),
    "no_ending": (["scripts/good"], "a name without .py"),
    "other_ending": (["scripts/good.txt"], "a name with another ending"),
    "folder_only": (["scripts/"], "the folder scripts/ without a name"),
}


@pytest.mark.parametrize("case", FIRST_WORDS)
def test_s1_refuses_a_first_word_of_another_form(tmp_path, case):
    words, rule = FIRST_WORDS[case]
    # Every path named above is there, so that the form of the word is the only fault.
    names = ("good.py", "Upper.py", "ending.PY", "good.py\n", "good", "good.txt", "below/good.py")
    root = layout(tmp_path, {name: MARK for name in names})
    put(root / "good.py", MARK)
    put(root / "other" / "good.py", MARK)
    assert_refused(root, rule, [FIRST_WORD], words=[word.replace("{root}", str(root)) for word in words])


@pytest.mark.parametrize("case", ["link_inside", "link_outside", "folder", "pipe"])
def test_s1_refuses_what_is_not_a_regular_file(tmp_path, case):
    root = layout(tmp_path, {"good.py": MARK})
    target = root / "scripts" / "subject.py"
    if case == "link_inside":
        rule = "a link to another script of scripts/"
        target.symlink_to("good.py")
    elif case == "link_outside":
        rule = "a link to a script outside scripts/"
        put(root.parent / "outside" / "good.py", MARK)
        target.symlink_to(root.parent / "outside" / "good.py")
    elif case == "folder":
        rule = "a folder with the name of a script"
        put(target / "__main__.py", MARK)
    else:
        rule = "a named pipe with the name of a script"
        os.mkfifo(target)
    assert_refused(root, rule, [NOT_REGULAR], words=["scripts/subject.py"])


def test_s1_refuses_a_missing_file(tmp_path):
    root = layout(tmp_path, {"good.py": MARK})
    assert_refused(root, "a script that is not there", [MISSING], words=["scripts/absent.py"])


def test_s1_refuses_a_call_from_a_folder_with_another_file_of_that_name(tmp_path):
    root = layout(tmp_path, {"good.py": MARK})
    elsewhere = root.parent / "elsewhere"
    put(elsewhere / "scripts" / "good.py", MARK)
    rule = "a call from a folder whose scripts/NAME.py is another file, though with the same bytes,"
    line = [str(root / "scripts" / "run_validator.py")]
    assert_refused(root, rule, [WRONG_FOLDER], line=line, words=["scripts/good.py"], cwd=elsewhere)


SECOND_NAMES = {
    "own_name": ("scripts/run_validator.py", "scripts/run_validator.py", "to start itself"),
    "hard_link": ("scripts/run_validator.py", "scripts/second_name.py", "to start itself under a hard link's name"),
    "from_hard_link": ("scripts/second_name.py", "scripts/run_validator.py", "to start itself from a hard link"),
}


@pytest.mark.parametrize("case", SECOND_NAMES)
def test_s1_refuses_to_start_itself(tmp_path, case):
    first, second, rule = SECOND_NAMES[case]
    root = layout(tmp_path, {"good.py": MARK})
    os.link(root / "scripts" / "run_validator.py", root / "scripts" / "second_name.py")
    assert_refused(root, rule, [ITSELF], line=[first], words=[second, "scripts/good.py"])


SAFE_PATHS = {
    "flag_P": (["-P"], {}, "a start of Python with -P"),
    "flag_I": (["-I"], {}, "a start of Python with -I"),
    "variable_1": ([], {"PYTHONSAFEPATH": "1"}, "a start of Python with PYTHONSAFEPATH=1"),
    "variable_0": ([], {"PYTHONSAFEPATH": "0"}, "a start of Python with PYTHONSAFEPATH=0, which Python takes as set,"),
}


@pytest.mark.parametrize("case", SAFE_PATHS)
def test_s1_refuses_python_without_the_folder_on_the_search_path(tmp_path, case):
    flags, extra, rule = SAFE_PATHS[case]
    root = layout(tmp_path, {"good.py": MARK})
    assert_refused(root, rule, [NO_SEARCH_PATH], words=["scripts/good.py"], flags=flags, extra=extra)


@pytest.mark.parametrize("case", ["dangling_link", "link_to_starter", "missing_in_call_folder", "missing_in_scripts"])
def test_s1_refuses_where_two_reasons_fit(tmp_path, case):
    """The refusal is certain; which of the two reasons comes first is not said, so both are taken."""
    root = layout(tmp_path, {"good.py": MARK})
    line, cwd, word = ["scripts/run_validator.py"], root, "scripts/subject.py"
    if case == "dangling_link":
        rule, reasons = "a link to a file that is not there", [NOT_REGULAR, MISSING]
        (root / "scripts" / "subject.py").symlink_to("absent.py")
    elif case == "link_to_starter":
        rule, reasons = "a link to the starter", [NOT_REGULAR, ITSELF]
        (root / "scripts" / "subject.py").symlink_to("run_validator.py")
    else:
        cwd = root.parent / "elsewhere"
        cwd.mkdir()
        line = [str(root / "scripts" / "run_validator.py")]
        reasons = [WRONG_FOLDER, MISSING]
        if case == "missing_in_call_folder":
            rule, word = "a call from a folder that has no scripts/NAME.py", "scripts/good.py"
        else:
            rule = "a script that only the call's folder has, and not the starter's scripts/,"
            put(cwd / "scripts" / "subject.py", MARK)
    assert_refused(root, rule, reasons, line=line, words=[word], cwd=cwd)


SAFE_PATH_OFF = {
    "variable_ignored": (["-E"], "1", "Python with -E ignores PYTHONSAFEPATH=1 and the starter may not read it"),
    "variable_empty": ([], "", "an empty PYTHONSAFEPATH leaves the script's folder on the search path"),
}


@pytest.mark.parametrize("case", SAFE_PATH_OFF)
def test_s1_starts_when_the_folder_is_on_the_search_path(tmp_path, case):
    flags, value, rule = SAFE_PATH_OFF[case]
    root = layout(tmp_path, {"good.py": QUIET})
    result = through(root, "scripts/good.py", flags=flags, extra={"PYTHONSAFEPATH": value})
    assert result[:3] == (0, b"ran\n", b""), f"The script must be started, for {rule}; came {came(result)}."


NAMES_TO_START = {
    "never_seen_name": "made_up_" + uuid.uuid4().hex + ".py",
    "name_with_digits": "validate_i06_backend_profile.py",
    "name_with_a_digit_last": "validate_native_profile_v2.py",
    "name_without_validate": "zero_bill_scan.py",
    "name_of_number_2": "validate_readiness.py",
}


@pytest.mark.parametrize("case", NAMES_TO_START)
def test_s1_starts_any_script_of_the_folder(tmp_path, case):
    name = NAMES_TO_START[case]
    root = layout(tmp_path, {name: QUIET})
    result = through(root, "scripts/" + name)
    assert result[:3] == (0, b"ran\n", b""), (
        f"The starter holds no list of scripts and must start scripts/{name}; came {came(result)}."
    )


WORD_LISTS = {
    "none": [],
    "dot_of_number_64": ["."],
    "options": ["--help", "-h", "-P", "--", "-m", "pytest", "--flag=a b"],
    "paths_refused_as_first_word": ["scripts/run_validator.py", "../up.py", "/absolute.py", "./near.py"],
    "odd_texts": ["", " ", "two words", "line\nend", "caf\u00e9", "*", "$HOME", "'\""],
}


@pytest.mark.parametrize("case", WORD_LISTS)
def test_s1_gives_the_script_its_words_unchanged(tmp_path, case):
    words = WORD_LISTS[case]
    rule = f"The words behind the script must reach it unchanged, here {words!r}"
    root = layout(tmp_path, {"report.py": REPORT})
    got = report_of(through(root, "scripts/report.py", *words), rule)["argv"][1:]
    assert got == words, f"{rule}; came {got!r}."


@pytest.mark.parametrize("case", ["name", "package", "first_argument"])
def test_s1_runs_the_script_as_main(tmp_path, case):
    root = layout(tmp_path, {"report.py": REPORT})
    script = str(root / "scripts" / "report.py")
    key, expected, rule = {
        "name": ("name", "__main__", "The script must run as __main__"),
        "package": ("package", "", "The script must see an empty text as __package__"),
        "first_argument": ("argv", script, "sys.argv[0] must be the whole path of the script"),
    }[case]
    got = report_of(through(root, "scripts/report.py", "word"), rule)[key]
    got = got[0] if key == "argv" else got
    assert got == expected, f"{rule}, which is {expected!r}; came {got!r}."


@pytest.mark.parametrize("case", ["first_place", "other_places", "working_folder", "environment"])
def test_s1_script_sees_what_a_direct_start_gives(tmp_path, case):
    root = layout(tmp_path, {"report.py": REPORT})
    key, rule, choose = {
        "first_place": ("path", "scripts/ must be the first place of the search path", lambda value: value[0]),
        "other_places": ("path", "The search path must have the places of a direct start, in their order",
                         lambda value: list(dict.fromkeys(value))),
        "working_folder": ("cwd", "The working folder must be that of a direct start", str),
        "environment": ("environ", "The environment must be that of a direct start", dict),
    }[case]
    extra = {"MADE_UP_318": "value", "PYTHONPATH": str(root / "other")}
    expected = choose(report_of(direct(root, "scripts/report.py", extra=extra), rule)[key])
    got = choose(report_of(through(root, "scripts/report.py", extra=extra), rule)[key])
    if case == "first_place":
        assert expected == str(root / "scripts"), f"The test's own direct start gave {expected!r} as the first place."
    assert got == expected, f"{rule}, which is {expected!r}; came {got!r}."


def test_s1_script_imports_its_neighbour_first(tmp_path):
    root = layout(tmp_path, {"user.py": "import neighbour_318\nprint(neighbour_318.PLACE)\n"})
    put(root / "scripts" / "neighbour_318.py", "PLACE = 'scripts'\n")
    put(root / "neighbour_318.py", "PLACE = 'the folder above'\n")
    put(root / "other" / "neighbour_318.py", "PLACE = 'PYTHONPATH'\n")
    result = through(root, "scripts/user.py", extra={"PYTHONPATH": str(root / "other")})
    assert result[:3] == (0, b"scripts\n", b""), (
        f"A script must import its neighbour in scripts/ before any other of that name; came {came(result)}."
    )


@pytest.mark.parametrize("present, expected", [(None, 2000), (500, 2000), (1999, 2000), (2000, 2000), (2001, 2001),
                                               (5000, 5000)])
def test_s1_sets_the_larger_recursion_limit(tmp_path, present, expected):
    root = layout(tmp_path, {"report.py": REPORT})
    extra = before_python(tmp_path, f"import sys\nsys.setrecursionlimit({present})\n") if present else {}
    rule = f"The limit must be the larger of 2,000 and the present one ({present or 'the default'}), so {expected}"
    if present:
        plain = report_of(direct(root, "scripts/report.py", extra=extra), rule)["limit"]
        assert plain == present, f"The test's own set-up must give a present limit of {present}; came {plain}."
    got = report_of(through(root, "scripts/report.py", extra=extra), rule)["limit"]
    assert got == expected, f"{rule}; came {got}."


def test_s1_script_can_go_1500_calls_deep(tmp_path):
    text = "def down(n):\n    return 0 if n == 0 else 1 + down(n - 1)\n\n\nprint(down(1500))\n"
    root = layout(tmp_path, {"deep.py": text})
    result = through(root, "scripts/deep.py")
    assert result[:3] == (0, b"1500\n", b""), (
        f"With the limit of 2,000 a script must reach a depth of 1,500 calls; came {came(result)}."
    )


def test_s1_runs_the_script_in_the_same_process(tmp_path):
    root = layout(tmp_path, {"report.py": REPORT})
    rule = "The script must run in the starter's own process"
    result = through(root, "scripts/report.py")
    got = report_of(result, rule)["pid"]
    assert got == result.pid, f"{rule}, number {result.pid}; came process number {got}."


@pytest.mark.parametrize("way", ["started", "refused"])
@pytest.mark.parametrize("case", ["process", "open", "change", "environ"])
def test_s1_never_does_more_than_start_the_script(tmp_path, case, way):
    root = layout(tmp_path, {"quiet.py": QUIET})
    put(root.parent / "outside" / "quiet.py", QUIET)
    (root / "scripts" / "link.py").symlink_to(root.parent / "outside" / "quiet.py")
    extra = before_python(tmp_path, WATCHER)
    word, code = ("scripts/quiet.py", 0) if way == "started" else ("scripts/link.py", 64)
    before = tree(root.parent)
    result = through(root, word, extra=extra)
    log = tmp_path.resolve() / "before" / "seen.json"
    assert result.code == code and log.is_file(), (
        f"A watched start of {word} must end with exit code {code} and leave the watcher's notes; came {came(result)}."
    )
    changed = tree(root.parent) != before
    python = {sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix, os.path.dirname(os.__file__)}
    python |= {os.path.realpath(place) for place in python} | {str(log.parent)}

    def of_python(name):
        return any(name == place or name.startswith(place.rstrip("/") + "/") for place in python)

    seen = json.loads(log.read_text(encoding="utf-8"))
    own = {str(root / "scripts" / "run_validator.py")} | ({str(root / word)} if way == "started" else set())
    writing = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
    if case == "process":
        rule, bad = "start a second process", seen["process"]
    elif case == "open":
        rule = "read or write a file other than the script"
        bad = [
            [name, mode, bits] for name, mode, bits in seen["open"]
            if not of_python(os.path.join(root, name))
            and (os.path.join(root, name) not in own or bits & writing or set(mode) & set("wax+"))
        ]
    elif case == "change":
        rule = "make, change or remove a file"
        bad = [entry for entry in seen["change"] if not of_python(os.path.join(root, entry[1]))]
        bad += [["the made-up folder is not as before"]] if changed else []
    else:
        rule, bad = "read a variable of the environment", seen["environ"]
    assert not bad, f"The starter must never {rule}, here with a script that is {way}; came {bad!r}."


ENDINGS = {
    "end_of_script": ("print('ran')", "a script that ends by itself"),
    "exit_0": ("import sys; print('ran'); sys.exit(0)", "exit code 0"),
    "exit_1": ("import sys; print('ran'); sys.exit(1)", "exit code 1"),
    "exit_2": ("import sys; print('ran'); sys.exit(2)", "exit code 2"),
    "exit_3": ("import sys; print('ran'); sys.exit(3)", "exit code 3"),
    "exit_64": ("import sys; print('ran'); sys.exit(64)", "a script's own exit code 64"),
    "exit_255": ("import sys; print('ran'); sys.exit(255)", "exit code 255"),
    "exit_text": ("import sys; print('ran'); sys.exit('a finding')", "an exit with a text, which is code 1"),
    "exit_none": ("import sys; print('ran'); sys.exit(None)", "an exit without a code, which is code 0"),
    "exit_at_once": ("import os; print('ran', flush=True); os._exit(5)", "an exit without clean-up, with code 5"),
    "signal": ("import os, signal; print('ran', flush=True); os.kill(os.getpid(), signal.SIGTERM)",
               "an end by a signal"),
}


@pytest.mark.parametrize("case", ENDINGS)
def test_s1_keeps_the_exit_code(tmp_path, case):
    text, rule = ENDINGS[case]
    root = layout(tmp_path, {"ending.py": text + "\n"})
    expected = direct(root, "scripts/ending.py")
    got = through(root, "scripts/ending.py")
    assert got[:3] == expected[:3], (
        f"The starter must leave {rule} as it is in a direct start ({came(expected)}); came {came(got)}."
    )


OUTPUTS = {
    "bytes": (
        "import sys\nsys.stdout.buffer.write(bytes(range(256)) * 1024 + b'no line end')\n"
        "sys.stderr.buffer.write(bytes(range(255, -1, -1)) * 512 + b'no line end')\nsys.exit(2)\n",
        "every byte of both outputs, also without a line end,",
    ),
    "at_exit": (
        "import atexit, sys\nWORD = 'last'\n\n\ndef last():\n    print(WORD)\n    print(WORD, file=sys.stderr)\n\n\n"
        "atexit.register(last)\nprint('first')\n",
        "what a script writes at its exit",
    ),
}


@pytest.mark.parametrize("case", OUTPUTS)
def test_s1_keeps_the_outputs(tmp_path, case):
    text, rule = OUTPUTS[case]
    root = layout(tmp_path, {"output.py": text})
    expected = direct(root, "scripts/output.py")
    got = through(root, "scripts/output.py")
    assert got[:3] == expected[:3], (
        f"The starter must leave {rule} as in a direct start; came exit code {got.code} for {expected.code}, "
        f"{len(got.out)} bytes for {len(expected.out)} on the normal output and {len(got.err)} for "
        f"{len(expected.err)} on the error output, ending in {got.err[-160:]!r}."
    )


FAILURES = {
    "value_error": "print('ran')\nraise ValueError('a finding of the script')\n",
    "missing_file": "print('ran')\nopen('absent_318.txt')\n",
    "missing_module": "print('ran')\nimport absent_module_318\n",
    "syntax_error": "print('ran')\nraise = 1\n",
}


@pytest.mark.parametrize("part", ["result", "longer_text"])
@pytest.mark.parametrize("case", FAILURES)
def test_s1_leaves_an_exception_uncaught(tmp_path, case, part):
    root = layout(tmp_path, {"failure.py": FAILURES[case]})
    expected = direct(root, "scripts/failure.py")
    got = through(root, "scripts/failure.py")
    assert expected.code == 1 and expected.err, f"The test's own direct start must fail; came {came(expected)}."
    old, new = expected.err.splitlines(), got.err.splitlines()
    if part == "result":
        assert (got.code, got.out, new[-1:]) == (1, expected.out, old[-1:]), (
            f"An exception that nobody catches ({case}) must give exit code 1, the same normal output and the same "
            f"last line {old[-1]!r}; came {came(got)}."
        )
    else:
        assert len(new) > len(old) and b"run_validator.py" in got.err, (
            f"The error text of an uncaught exception ({case}) must be longer than the {len(old)} lines of a direct "
            f"start and name the starter's own calls; came {len(new)} lines, {came(got)}."
        )


# ---------------------------------------------------------------------------------------------------------------------
# S2: the list of 64 commands
# ---------------------------------------------------------------------------------------------------------------------

DIGEST_BEFORE = "b4b516c03e55031129070c135e36308b43cea15e8f9d49fb2f3eaf44c5921f47"
DIGEST_AFTER = "023acc114d43d3211f11ab42adf17bef58642da22877293d7df6f10c5a158466"
UV = ("uv", "run", "--offline", "--frozen", "--no-sync", "python")
NEW_WORD = "scripts/run_validator.py"

# Numbers 3 to 62 in their order; each is scripts/validate_<name>.py.
VALIDATORS = """
    reuse alpha2_readiness readiness_repairs linux_readiness linux_repair linux_test_ownership model_fixture_scope
    model_api_inventory live_backend_readiness packet_scalar_repair successor_inventory proxy_contract
    policy_observation custody_handoff ci_performance credential_lifecycle credential_ordering broker_handoff
    native_qualification conformance_performance conformance_performance_followup conformance_consumer_closure
    conformance_reference_measurement conformance_successor_checkpoint provider_adoption proxy_diagnostics
    canonical_repair_plan backend_timing local_acceptance conformance_publication conformance_completion
    research_adoption validation_performance completion_profiling document_repair_plan document_repair_execution
    benchmark_transport completion_integration factory_diagnostics guard_cost_repair accounting_scope guard_traversal
    observation_enforcement enforcement_integration catalog_traversal host_interface unified_roadmap
    ci_runner_admission packet_schema_performance linux_runner_contract owner_verifier linear_history_rechecks
    in_session_predecessor_proof portable_warm_snapshot_temp isolated_offline_runner isolated_network_canary
    dedicated_verifier_account host_interface_resolution native_profile_v2 i06_backend_profile
""".split()


def commands_before():
    tails = [["ci/measure_yaml_parsing.py"], ["scripts/validate_readiness.py"]]
    tails += [[f"scripts/validate_{name}.py"] for name in VALIDATORS]
    tails += [["-m", "pytest", "tests", "ci/test_offline_runner.py", "ci/test_warm_snapshot.py"]]
    tails += [["scripts/zero_bill_scan.py", "."]]
    return [[*UV, *tail] for tail in tails]


def commands_after():
    result = commands_before()
    for number in [*range(3, 63), 64]:
        result[number - 1].insert(len(UV), NEW_WORD)
    return result


def digest(commands):
    text = json.dumps(commands, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def head():
    from scripts import validate_met_036 as profile

    return profile


def tail(command):
    return command[len(UV):] if command[: len(UV)] == list(UV) else command


@pytest.mark.parametrize("make, expected", [(commands_before, DIGEST_BEFORE), (commands_after, DIGEST_AFTER)],
                         ids=["before", "after"])
def test_s2_annex_lists_have_their_digests(make, expected):
    commands = make()
    got = (len(commands), digest(commands))
    assert got == (64, expected), f"The test's own list must be the annex's, 64 commands with {expected}; came {got}."


def test_s2_through_starter_gives_the_pinned_list():
    got = digest(head().through_starter(commands_before()))
    assert got == DIGEST_AFTER, f"through_starter must make the list with the digest {DIGEST_AFTER}; came {got}."


NUMBERS = {
    1: "number 1, a file of ci/, must stay",
    2: "number 2, which raises the limit itself, must stay",
    3: "number 3, the first that changes, must get the new word before its script",
    18: "number 18, the rule's example, must get the new word before its script",
    62: "number 62 must get the new word before its script",
    63: "number 63, pytest, must stay",
    64: "number 64 must get the new word before its script and keep its word '.'",
}


@pytest.mark.parametrize("number", NUMBERS)
def test_s2_through_starter_command(number):
    got = head().through_starter(commands_before())
    got = got[number - 1] if len(got) == 64 else f"a list of {len(got)} commands"
    expected = commands_after()[number - 1]
    assert got == expected, f"In through_starter {NUMBERS[number]}, so {tail(expected)!r}; came {got!r}."


def test_s2_second_pass_changes_nothing():
    profile = head()
    once = profile.through_starter(commands_before())
    twice = profile.through_starter(copy.deepcopy(once))
    different = [number for number, (old, new) in enumerate(zip(once, twice), 1) if old != new]
    assert twice == once, f"A second pass of through_starter must change nothing; came other commands {different!r}."


def test_s2_pass_over_a_half_changed_list():
    mixed = commands_after()[:30] + commands_before()[30:]
    got = head().through_starter(mixed)
    different = [number for number, (new, old) in enumerate(zip(got, commands_after()), 1) if new != old]
    assert got == commands_after(), (
        f"A command that has the new word must keep one and a command without it must get one; "
        f"came {len(got)} commands, wrong are {different!r}."
    )


def test_s2_through_starter_leaves_its_input():
    given = commands_before()
    got = head().through_starter(given)
    assert given == commands_before() and got is not given, (
        f"through_starter must give a new list and leave the predecessor's as it was; came "
        f"{'the same list object' if got is given else 'a changed input'}."
    )


OTHER_PREDECESSORS = {
    "new_script": (10, ["scripts/a_new_name.py"], True, "a file of scripts/ that no list knows"),
    "new_script_at_1": (1, ["scripts/a_new_name.py"], True, "a file of scripts/ as number 1"),
    "script_with_words": (10, ["scripts/a_new_name.py", "scripts/other.py", "--flag"], True,
                          "a file of scripts/ with another such path among its words"),
    "file_of_ci": (10, ["ci/a_new_name.py"], False, "a file of ci/"),
    "script_as_a_word": (10, ["ci/a_new_name.py", "scripts/other.py"], False,
                         "a file of ci/ with a file of scripts/ as its word"),
    "module": (10, ["-m", "pytest", "scripts/other.py"], False, "a module with a file of scripts/ as its word"),
}


@pytest.mark.parametrize("case", OTHER_PREDECESSORS)
def test_s2_through_starter_on_another_predecessor(case):
    number, words, changes, what = OTHER_PREDECESSORS[case]
    given, expected = commands_before(), commands_after()
    given[number - 1] = [*UV, *words]
    expected[number - 1] = [*UV, NEW_WORD, *words] if changes else [*UV, *words]
    got = head().through_starter(given)
    came_here = tail(got[number - 1]) if len(got) == 64 else f"{len(got)} commands"
    assert got == expected, (
        f"through_starter must {'put one new word before' if changes else 'leave'} {what}, and change the others as "
        f"always; came {came_here!r} at number {number}."
    )


def answer(commands, expected):
    """What check_commands says: 'None', 'ValueError', or the name of whatever else came."""
    check = head().check_commands
    try:
        return repr(check(commands, expected))
    except Exception as error:
        return type(error).__name__


ACCEPTED = {
    "slot_318": (lambda: head().through_starter(commands_before()),
                 "slot 318 must accept the new list against through_starter of its predecessor's"),
    "later_head": (commands_after, "a later head must accept the new list against its predecessor's, the same one"),
}


@pytest.mark.parametrize("case", ACCEPTED)
def test_s2_check_commands_accepts(case):
    make, rule = ACCEPTED[case]
    commands, expected = commands_after(), make()
    got = answer(commands, expected)
    assert got == "None" and commands == commands_after() and expected == commands_after(), (
        f"In check_commands {rule}, with None and both lists left as they were; came {got}."
    )


def edit(number, change):
    def fault(commands):
        commands[number - 1] = change(commands[number - 1])
        return commands
    return fault


def with_new_word(command):
    return [*UV, NEW_WORD, *tail(command)]


def without_new_word(command):
    return [word for word in command if word != NEW_WORD]


def swapped(commands):
    commands[2], commands[3] = commands[3], commands[2]
    return commands


def moved_starter(commands):
    return edit(3, without_new_word)(edit(2, with_new_word)(commands))


WRONG_LISTS = {
    "no_command": (lambda commands: [], "an empty list"),
    "63_commands": (lambda commands: commands[:9] + commands[10:], "a list that lost number 10"),
    "65_commands": (lambda commands: [*commands, list(commands[0])], "a list with one command more"),
    "other_order": (swapped, "a list with numbers 3 and 4 in the other order"),
    "one_twice": (lambda commands: [*commands[:3], list(commands[2]), *commands[4:]], "a list with number 3 twice"),
    "no_starter_at_all": (lambda commands: commands_before(), "the old list without any starter"),
    "lost_starter": (edit(40, without_new_word), "a list whose number 40 lost its starter"),
    "starter_in_2": (edit(2, with_new_word), "a list with the starter in number 2 as well, so 62 of them,"),
    "moved_starter": (moved_starter, "a list with the starter in number 2 and not in number 3, so still 61,"),
    "starter_twice": (edit(5, with_new_word), "a list with the starter twice in number 5"),
    "starter_behind": (edit(5, lambda command: [*UV, *reversed(tail(command))]),
                       "a list with the starter behind the script in number 5"),
    "own_validator": (edit(62, lambda command: [*UV, NEW_WORD, "scripts/validate_met_036.py"]),
                      "a list with the head's own validator as number 62"),
    "other_script": (edit(18, lambda command: [*UV, NEW_WORD, "scripts/validate_credential_lifecycles.py"]),
                     "a list with one letter more in number 18"),
    "lost_word": (edit(64, lambda command: command[:-1]), "a list whose number 64 lost its word '.'"),
    "word_more": (edit(63, lambda command: [*command, "-q"]), "a list with one word more in number 63"),
    "lost_option": (edit(7, lambda command: [word for word in command if word != "--frozen"]),
                    "a list whose number 7 lost --frozen"),
    "empty_command": (edit(5, lambda command: []), "a list with an empty command as number 5"),
}
PLACES = {
    "commands": "in the commands alone, for they must be the expected ones",
    "expected": "in the expected list alone, for the commands must be the expected ones",
    "both": "in both lists, for the pin and the counts hold even if the predecessor had the same fault",
}


@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize("case", WRONG_LISTS)
def test_s2_check_commands_refuses(case, place):
    fault, what = WRONG_LISTS[case]
    commands = commands_after() if place == "expected" else fault(commands_after())
    expected = commands_after() if place == "commands" else fault(commands_after())
    got = answer(commands, expected)
    assert got == "ValueError", f"check_commands must refuse {what} {PLACES[place]}, by a ValueError; came {got}."


def test_s2_slot_318_refuses_the_unchanged_list():
    expected = head().through_starter(commands_before())
    got = answer(commands_before(), expected)
    assert got == "ValueError", (
        f"Slot 318 must refuse its predecessor's own list, which has no starter, by a ValueError; came {got}."
    )


# ---------------------------------------------------------------------------------------------------------------------
# S3: the suite's time limit and the table of weights
# ---------------------------------------------------------------------------------------------------------------------

S3_LIMIT_FILE = "ci/parallel_suite.py"
S3_PAGE_FILE = "docs/alpha-2/PARALLEL_SUITE_PERF035.md"
S3_TABLE_FILE = "ci/parallel_suite_weights.json"
S3_RECORD_FILE = "architecture/suite-weights-318-inputs.json"
S3_DRY_ROWS = "c013515987f81e3f42440c09934d26395844aa9964c4ce5a9391c3d487262695"
S3_RULE = (
    "ms[f] = c3Ms[f], or (c3Ms[f] + dryMs[f]) / 2 where the dry row counts; "
    "table[f] = max(round(ms[f] / 1000 * 0.25, 2), 0.01); round is Python 3's, half to even on the binary float. "
    "c3Ms and dryMs are whole numbers: the seconds in the last line that pytest prints for the row, times 1,000."
)

# Four made-up files: one number, a mean, a marked row, and a number so small that the least value holds.
S3_ONE = "tests/test_made_up_318_a.py"
S3_MEAN = "tests/test_made_up_318_b.py"
S3_MARKED = "ci/test_made_up_318_c.py"
S3_LEAST = "tests/test_made_up_318_d.py"
S3_ROWS = {S3_MEAN: (1000, 3000, False), S3_LEAST: (0, None, None), S3_MARKED: (500, 9000, True),
           S3_ONE: (1000, None, None)}
# Worked out by hand: 500 ms are 0.125, a tie, so 0.12; 1000 ms are 0.25; the mean of 1000 and 3000 gives 0.5.
S3_TABLE = b"""\
{
 "ci/test_made_up_318_c.py": 0.12,
 "tests/test_made_up_318_a.py": 0.25,
 "tests/test_made_up_318_b.py": 0.5,
 "tests/test_made_up_318_d.py": 0.01
}
"""


def s3_record(rows=None):
    """A made-up record; rows is {name: (c3 ms, dry ms or None, marked)}."""
    files = {}
    for number, (name, (first, second, marked)) in enumerate((rows or S3_ROWS).items(), 1):
        dry = None if second is None else {"row": number + 7, "ms": second, "marked": marked}
        files[name] = {"c3": {"row": number, "ms": first}, "dry": dry}
    commit = "0123456789abcdef0123456789abcdef01234567"
    return {
        "schemaVersion": "harness.planeon.ai/suite-weights-inputs/v1",
        "factor": 0.25,
        "rule": S3_RULE,
        "runs": {
            "c3": {"commit": commit, "tree": commit[::-1], "rowsSha256": "5e" * 32, "lanes": 12},
            "dry": {"commit": commit[::-1], "tree": commit, "rowsSha256": S3_DRY_ROWS, "lanes": 1},
        },
        "files": files,
    }


def s3_raw(value):
    return (json.dumps(value, indent=1, sort_keys=True) + "\n").encode("utf-8")


def s3_own_table(record):
    """The extract's formula, written here once more; the head's function is never asked for a number."""
    table = {}
    for name, entry in record["files"].items():
        ms, dry = entry["c3"]["ms"], entry["dry"]
        if dry is not None and not dry["marked"]:
            ms = (ms + dry["ms"]) / 2
        table[name] = max(round(ms / 1000 * 0.25, 2), 0.01)
    return s3_raw(table)


def s3_answer(table_raw, inputs_raw, files):
    """What check_weights says: 'None', 'ValueError' or the name of whatever else came; never its text."""
    check = head().check_weights
    try:
        given = check(table_raw, inputs_raw, files)
    except ValueError:
        return "ValueError"
    except Exception as error:
        return type(error).__name__
    return "None" if given is None else f"a {type(given).__name__}"


def assert_s3_refused(what, table_raw=S3_TABLE, inputs_raw=None, files=None):
    inputs_raw = s3_raw(s3_record()) if inputs_raw is None else inputs_raw
    got = s3_answer(table_raw, inputs_raw, frozenset(S3_ROWS) if files is None else files)
    assert got == "ValueError", f"check_weights must refuse {what} by a ValueError; came {got}."


S3_NUMBERS = {
    "one_number": ((1000, None, None), "0.25", "a file with a c3 row only has that number"),
    "mean": ((1000, 3000, False), "0.5", "a file with two rows that count has their mean, here 2000 ms"),
    "mean_of_an_odd_sum": ((500, 501, False), "0.13", "the mean keeps its half, here 500.5 ms, which is 0.125125"),
    "marked_row_larger": ((1000, 9000, True), "0.25", "a marked dry row does not count"),
    "marked_row_smaller": ((9000, 1000, True), "2.25", "a marked dry row does not count, also if it is smaller"),
    "tie_to_even_below": ((500, None, None), "0.12", "0.125 is a tie and goes to the even 0.12, not up to 0.13"),
    "tie_to_even_above": ((1500, None, None), "0.38", "0.375 is a tie and goes to the even 0.38"),
    "tie_from_a_mean": ((2000, 3000, False), "0.62", "a mean of 2500 ms is 0.625, a tie, and goes to the even 0.62"),
    "binary_float_below": ((4060, None, None), "1.01", "the binary float of 1.015 is below the tie, so not 1.02"),
    "binary_float_above": ((100, None, None), "0.03", "the binary float of 0.025 is above the tie, so not 0.02"),
    "least_for_zero": ((0, None, None), "0.01", "the least value is 0.01, also for 0 ms"),
    "least_for_little": ((19, None, None), "0.01", "the least value is 0.01, also where 0.00475 rounds to 0"),
    "least_for_a_mean": ((0, 2, False), "0.01", "the least value is 0.01, also for a mean of 1 ms"),
    "just_above_least": ((61, None, None), "0.02", "0.01525 rounds to 0.02"),
    "whole_number": ((8000, None, None), "2.0", "a whole weight is written as Python writes the float"),
    "large_number": ((1234567, None, None), "308.64", "a large number has two decimals as well"),
}


@pytest.mark.parametrize("case", S3_NUMBERS)
def test_s3_recomputed_gives_the_number(case):
    row, number, rule = S3_NUMBERS[case]
    expected = f'{{\n "{S3_ONE}": {number}\n}}\n'.encode("ascii")
    own = s3_own_table(s3_record({S3_ONE: row}))
    assert own == expected, f"The test's own formula must give the number worked out by hand, {number}; came {own!r}."
    got = head().recomputed(s3_record({S3_ONE: row}))
    assert got == expected, f"In recomputed {rule}, so {number}; came {got!r}."


def test_s3_recomputed_writes_the_table():
    record = s3_record()
    got = head().recomputed(record)
    assert got == S3_TABLE and s3_own_table(record) == S3_TABLE, (
        f"recomputed must write the table with an indent of 1, sorted names and one line end, {S3_TABLE!r}; "
        f"came {got!r}."
    )


@pytest.mark.parametrize("case", ["four_files", "each_number", "only_tests", "only_ci"])
def test_s3_check_weights_accepts(case):
    rows = {
        "four_files": S3_ROWS,
        "each_number": {f"tests/test_made_up_318_{name}.py": entry[0] for name, entry in S3_NUMBERS.items()},
        "only_tests": {S3_ONE: S3_ROWS[S3_ONE]},
        "only_ci": {S3_MARKED: S3_ROWS[S3_MARKED]},
    }[case]
    record = s3_record(rows)
    got = s3_answer(s3_own_table(record), s3_raw(record), frozenset(rows))
    assert got == "None", (
        f"check_weights must accept a record in its form with the table made from it and the same names ({case}), "
        f"by None; came {got}."
    )


# The places of the record that hold members, each with a way to it.
S3_PLACES = {
    "record": ((), "schemaVersion factor rule runs files"),
    "runs": (("runs",), "c3 dry"),
    "run_c3": (("runs", "c3"), "commit tree rowsSha256 lanes"),
    "run_dry": (("runs", "dry"), "commit tree rowsSha256 lanes"),
    "file": (("files", S3_ONE), "c3 dry"),
    "row_c3": (("files", S3_ONE, "c3"), "row ms"),
    "row_dry": (("files", S3_MARKED, "dry"), "row ms marked"),
}
S3_MISSING = [(place, member) for place, (_, members) in S3_PLACES.items() for member in members.split()]


def s3_place(record, way):
    for key in way:
        record = record[key]
    return record


@pytest.mark.parametrize("place, member", S3_MISSING, ids=[f"{place}-{member}" for place, member in S3_MISSING])
def test_s3_check_weights_refuses_a_missing_member(place, member):
    record = s3_record()
    del s3_place(record, S3_PLACES[place][0])[member]
    assert_s3_refused(f"a record without {member!r} in the place {place!r}", inputs_raw=s3_raw(record))


@pytest.mark.parametrize("place", S3_PLACES)
def test_s3_check_weights_refuses_an_added_member(place):
    record = s3_record()
    s3_place(record, S3_PLACES[place][0])["note"] = "made up"
    assert_s3_refused(f"a record with one more member in the place {place!r}", inputs_raw=s3_raw(record))


def s3_wrong_values():
    """Wrong values that leave the table as it is wherever that can be, so that only the form is at fault."""
    cases = {}

    def add(*way, **values):
        name = ".".join("file" if "/" in key else key for key in way)
        for kind, value in values.items():
            cases[f"{name}-{kind}"] = (way, value)

    below_one = {"zero": 0, "negative": -1, "true": True, "float": 1.0, "text": "1", "null": None}
    add("schemaVersion", other="harness.planeon.ai/suite-weights-inputs/v2", number=1, null=None)
    add("factor", other=0.5, text="0.25", list=[0.25], null=None)
    add("rule", line_end=S3_RULE + "\n", two_blanks=S3_RULE.replace("; ", ";  ", 1), quoted=f'"{S3_RULE}"',
        other_factor=S3_RULE.replace("0.25", "0.5"), empty="", null=None)
    add("runs", list=[], text="", null=None)
    add("files", list=[], text="", null=None)
    for run_name in ("c3", "dry"):
        add("runs", run_name, list=[], text="", null=None)
        add("runs", run_name, "lanes", **below_one)
        for member, size in (("commit", 40), ("tree", 40), ("rowsSha256", 64)):
            good = "a1" * (size // 2)
            add("runs", run_name, member, short=good[1:], long=good + "a", capitals=good.upper(), behind=good + "\n",
                other_letter=good[1:] + "g", other_digit=good[1:] + "\u0661", number=10 ** (size - 1), empty="",
                null=None)
    add("files", S3_ONE, list=[], number=1000, null=None)
    add("files", S3_ONE, "c3", list=[], number=1000, null=None)
    add("files", S3_ONE, "c3", "row", **below_one)
    add("files", S3_LEAST, "c3", "ms", negative=-1, true=True, false=False, float=0.0, text="0", null=None)
    add("files", S3_ONE, "dry", empty={}, list=[], number=0, false=False, text="")
    add("files", S3_MARKED, "dry", "row", **below_one)
    add("files", S3_MARKED, "dry", "ms", negative=-1, true=True, float=9000.0, text="9000", null=None)
    add("files", S3_MARKED, "dry", "marked", one=1, text="true")
    add("files", S3_MEAN, "dry", "marked", zero=0, empty="", null=None)
    return cases


S3_WRONG_VALUES = s3_wrong_values()


@pytest.mark.parametrize("case", S3_WRONG_VALUES)
def test_s3_check_weights_refuses_a_wrong_value(case):
    way, value = S3_WRONG_VALUES[case]
    record = s3_record()
    s3_place(record, way[:-1])[way[-1]] = value
    name = case.rpartition("-")[0]
    assert_s3_refused(f"a record whose {name!r} is {ascii(value)[:90]}", inputs_raw=s3_raw(record))


@pytest.mark.parametrize("name", ["docs/test_made_up_318.py", "test_made_up_318.py", "/tests/test_made_up_318.py"],
                         ids=["other_folder", "no_folder", "absolute"])
def test_s3_check_weights_refuses_a_name_outside_tests_and_ci(name):
    record = s3_record({**S3_ROWS, name: (1000, None, None)})
    assert_s3_refused(f"the name {name!r}, which begins neither with tests/ nor with ci/, though all three hold it",
                      s3_own_table(record), s3_raw(record), frozenset(record["files"]))


def s3_twice(raw, member):
    """The same bytes with this member, name and value, twice in a row; it must stand on one line."""
    lines = raw.decode("ascii").splitlines(keepends=True)
    at = next(number for number, line in enumerate(lines) if line.strip().startswith(f'"{member}": '))
    lines.insert(at, lines[at].rstrip(",\n") + ",\n")
    return "".join(lines).encode("ascii")


def s3_file_twice(raw):
    entry = json.dumps({S3_ONE: s3_record()["files"][S3_ONE]})[1:-1]
    return raw.replace(b'"files": {', b'"files": {' + entry.encode("ascii") + b",", 1)


S3_NO_JSON = {
    "empty": (lambda raw: b"", "no bytes at all"),
    "cut": (lambda raw: raw[:-3], "bytes that end too early"),
    "text_behind": (lambda raw: raw + b"x\n", "bytes with a letter behind the JSON"),
    "no_utf_8": (lambda raw: raw.replace(b"made_up", b"made\xffup", 1), "bytes that are no UTF-8"),
    "open_brackets": (lambda raw: b"[" * 100_000, "a hundred thousand open brackets"),
    "null": (lambda raw: b"null\n", "null in place of an object"),
    "list": (lambda raw: b"[]\n", "a list in place of an object"),
    "number": (lambda raw: b"5\n", "a number in place of an object"),
}
S3_RECORD_BYTES = {
    **S3_NO_JSON,
    "factor_twice": (lambda raw: s3_twice(raw, "factor"), "a member that stands twice at the top"),
    "lanes_twice": (lambda raw: s3_twice(raw, "lanes"), "a member that stands twice in a run"),
    "ms_twice": (lambda raw: s3_twice(raw, "ms"), "a member that stands twice in a row"),
    "file_twice": (s3_file_twice, "a file that stands twice"),
    "factor_nan": (lambda raw: raw.replace(b'"factor": 0.25', b'"factor": NaN'), "NaN as the factor"),
    "ms_nan": (lambda raw: raw.replace(b'"ms": 0', b'"ms": NaN'), "NaN as milliseconds"),
    "ms_infinity": (lambda raw: raw.replace(b'"ms": 0', b'"ms": Infinity'), "Infinity as milliseconds"),
    "ms_too_large": (lambda raw: raw.replace(b'"ms": 0', b'"ms": 1' + b"0" * 400),
                     "a number of 401 digits, for which no weight can be worked out,"),
}
S3_TABLE_BYTES = {
    **S3_NO_JSON,
    "file_twice": (lambda raw: s3_twice(raw, S3_ONE), "a file that stands twice"),
    "nan": (lambda raw: raw.replace(b"0.25", b"NaN"), "NaN as a weight"),
    "text": (lambda raw: raw.replace(b"0.25", b'"0.25"'), "a weight written as a text"),
    "more_digits": (lambda raw: raw.replace(b"0.25", b"0.250"), "the same number with one digit more"),
    "exponent": (lambda raw: raw.replace(b"0.25", b"25e-2"), "the same number with an exponent"),
    "one_more": (lambda raw: raw.replace(b"0.25", b"0.26"), "one changed number, 0.26 for 0.25,"),
    "one_less": (lambda raw: raw.replace(b"0.5", b"0.49"), "one changed number, 0.49 for 0.5,"),
    "tie_up": (lambda raw: raw.replace(b"0.12", b"0.13"), "one changed number, 0.13 for the tie 0.125,"),
    "below_least": (lambda raw: raw.replace(b"0.01", b"0.0"), "0.0 for the least value"),
    "no_line_end": (lambda raw: raw[:-1], "no line end"),
    "two_line_ends": (lambda raw: raw + b"\n", "two line ends"),
    "blank_line_ends": (lambda raw: raw.replace(b"\n", b"\r\n"), "line ends of another kind"),
    "indent_2": (lambda raw: raw.replace(b"\n ", b"\n  "), "an indent of 2"),
    "one_line": (lambda raw: json.dumps(json.loads(raw), sort_keys=True).encode("ascii") + b"\n", "one single line"),
    "other_order": (lambda raw: s3_unsorted(json.loads(raw)), "the names in another order"),
}


def s3_unsorted(table):
    return (json.dumps(dict(reversed(table.items())), indent=1) + "\n").encode("ascii")


@pytest.mark.parametrize("case", S3_RECORD_BYTES)
def test_s3_check_weights_refuses_these_record_bytes(case):
    change, what = S3_RECORD_BYTES[case]
    raw = s3_raw(s3_record())
    assert change(raw) != raw, "The test's own change must change the record's bytes; it changed none."
    assert_s3_refused(f"a record with {what}", inputs_raw=change(raw))


@pytest.mark.parametrize("case", S3_TABLE_BYTES)
def test_s3_check_weights_refuses_these_table_bytes(case):
    change, what = S3_TABLE_BYTES[case]
    assert change(S3_TABLE) != S3_TABLE, "The test's own change must change the table's bytes; it changed none."
    assert_s3_refused(f"a table with {what}", table_raw=change(S3_TABLE))


S3_CHANGED_NUMBERS = {
    "c3_number": ((S3_ONE, "c3", "ms"), 1040, "1040 ms for 1000 in a c3 row"),
    "dry_number": ((S3_MEAN, "dry", "ms"), 3080, "3080 ms for 3000 in a dry row that counts"),
    "mark_taken": ((S3_MARKED, "dry", "marked"), False, "a mark that was taken away"),
    "mark_set": ((S3_MEAN, "dry", "marked"), True, "a mark that was set"),
}


@pytest.mark.parametrize("case", S3_CHANGED_NUMBERS)
def test_s3_check_weights_refuses_a_changed_record(case):
    way, value, what = S3_CHANGED_NUMBERS[case]
    record = s3_record()
    s3_place(record["files"], way[:-1])[way[-1]] = value
    assert_s3_refused(f"a record with {what}, for the table is no longer made from it", inputs_raw=s3_raw(record))


S3_NAME_FAULTS = {
    "missing_in_table": ("table", "a table without a file that the record has"),
    "missing_in_record": ("record", "a record without a file that the table has"),
    "missing_in_both": ("table record", "a test file that has no row in the table or the record"),
    "missing_in_files": ("files", "a name in the table and the record that is no test file of the list"),
}


@pytest.mark.parametrize("name", [S3_ONE, S3_MARKED], ids=["in_tests", "in_ci"])
@pytest.mark.parametrize("case", S3_NAME_FAULTS)
def test_s3_check_weights_refuses_other_names(case, name):
    places, what = S3_NAME_FAULTS[case]
    fewer = s3_record({key: row for key, row in S3_ROWS.items() if key != name})
    whole = s3_record()
    assert_s3_refused(
        what,
        s3_own_table(fewer if "table" in places else whole),
        s3_raw(fewer if "record" in places else whole),
        frozenset(fewer["files"] if "files" in places else whole["files"]),
    )


S3_ARGUMENTS = {
    "table_none": (0, lambda: None, "None as the table"),
    "table_text": (0, lambda: S3_TABLE.decode("ascii"), "a text in place of the table's bytes"),
    "table_dict": (0, lambda: json.loads(S3_TABLE), "a dict in place of the table's bytes"),
    "table_number": (0, lambda: 5, "a number as the table"),
    "record_none": (1, lambda: None, "None as the record"),
    "record_text": (1, lambda: s3_raw(s3_record()).decode("ascii"), "a text in place of the record's bytes"),
    "record_dict": (1, s3_record, "a dict in place of the record's bytes"),
    "record_number": (1, lambda: 5, "a number as the record"),
    "files_none": (2, lambda: None, "None as the names"),
    "files_list": (2, lambda: sorted(S3_ROWS), "a list in place of the frozenset"),
    "files_tuple": (2, lambda: tuple(sorted(S3_ROWS)), "a tuple in place of the frozenset"),
    "files_dict": (2, lambda: dict(S3_ROWS), "a dict in place of the frozenset"),
    "files_text": (2, lambda: S3_ONE, "a text in place of the frozenset"),
    "files_number": (2, lambda: 4, "a number in place of the frozenset"),
    "files_with_none": (2, lambda: frozenset([*S3_ROWS, None]), "a frozenset that holds None beside the names"),
}


@pytest.mark.parametrize("case", S3_ARGUMENTS)
def test_s3_check_weights_refuses_an_argument_of_another_kind(case):
    at, make, what = S3_ARGUMENTS[case]
    arguments = [S3_TABLE, s3_raw(s3_record()), frozenset(S3_ROWS)]
    arguments[at] = make()
    got = s3_answer(*arguments)
    assert got == "ValueError", f"check_weights must refuse {what} by a ValueError; came {got}."


# The slot's own files. Some names in the record are closed to those who read the results: every question below gives
# back a number, a word or the name of an exception, so that no such name can stand in a message or a traceback.


def s3_ask(question):
    try:
        record_raw = head().reviewed_bytes(S3_RECORD_FILE)
        return question(json.loads(record_raw), head().reviewed_bytes(S3_TABLE_FILE), record_raw)
    except Exception as error:
        return f"an exception, {type(error).__name__}"


def s3_first_other_row(record, table_raw, record_raw):
    own = s3_own_table(record)
    if own == table_raw:
        return "none"
    pairs = list(zip(own.split(b"\n"), table_raw.split(b"\n")))
    return next((f"row {number}" for number, (one, two) in enumerate(pairs) if one != two), "the length")


def test_s3_slot_table_is_made_from_the_record():
    got = s3_ask(s3_first_other_row)
    good = got == "none"
    assert good, (
        f"The slot's table must be, byte for byte, the one that the formula gives from the slot's record; the first "
        f"difference, counted from 1 in the table's order, is {got}."
    )


S3_SLOT_NAMES = {
    "same_names": (lambda names: names, "None", "accept the slot's table and record with the record's names"),
    "one_added": (lambda names: names | {"tests/test_made_up_318_added.py"}, "ValueError",
                  "refuse the slot's files when one test file more must have a row"),
    "first_taken": (lambda names: names - {min(names)}, "ValueError",
                    "refuse the slot's files when the first name is no test file"),
    "last_taken": (lambda names: names - {max(names)}, "ValueError",
                   "refuse the slot's files when the last name is no test file"),
}


@pytest.mark.parametrize("case", S3_SLOT_NAMES)
def test_s3_slot_files_in_check_weights(case):
    change, expected, rule = S3_SLOT_NAMES[case]
    got = s3_ask(lambda record, table_raw, record_raw: s3_answer(
        table_raw, record_raw, change(frozenset(record["files"]))))
    good = got == expected
    assert good, f"check_weights must {rule}, so {expected}; came {got}."


S3_SLOT_FACTS = {
    "dry_rows": (lambda record: record["runs"]["dry"]["rowsSha256"] == S3_DRY_ROWS, True,
                 "The dry run's list of rows must be the one with the sha256 c0135159..."),
    "two_in_ci": (lambda record: sum(name.startswith("ci/") for name in record["files"]), 2,
                  "The record must have a row for each of the two test files in ci/"),
    "not_this_file": (lambda record: "tests/" + Path(__file__).name in record["files"], False,
                      "The slot's own test files have no row, so this file must not be in the record"),
}


@pytest.mark.parametrize("case", S3_SLOT_FACTS)
def test_s3_slot_record(case):
    look, expected, rule = S3_SLOT_FACTS[case]
    got = s3_ask(lambda record, table_raw, record_raw: look(record))
    good = got == expected
    assert good, f"{rule}, which gives {expected}; came {got}."


def s3_limit_settings(raw):
    """How often the module itself sets DEADLINE_SECONDS, and the value of its one plain line."""
    import ast

    module = ast.parse(raw)
    count, queue = 0, [module]
    while queue:
        node = queue.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        named = isinstance(node, ast.Name) and node.id == "DEADLINE_SECONDS"
        count += named and not isinstance(node.ctx, ast.Load)
        queue.extend(ast.iter_child_nodes(node))
    values = []
    for node in module.body:
        targets = node.targets if isinstance(node, ast.Assign) else [getattr(node, "target", None)]
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and [getattr(one, "id", "") for one in targets] == [
                "DEADLINE_SECONDS"]:
            values.append(repr(node.value.value) if isinstance(node.value, ast.Constant) else "no plain number")
    return count, values


def test_s3_limit_is_2100_seconds():
    try:
        got = s3_limit_settings(head().reviewed_bytes(S3_LIMIT_FILE))
    except (SyntaxError, ValueError) as error:
        got = type(error).__name__
    assert got == (1, ["2100"]), (
        f"{S3_LIMIT_FILE} must set DEADLINE_SECONDS once at the top level, to the whole number 2100; "
        f"came the count and the values {got!r}."
    )


@pytest.mark.parametrize("text, expected", [("2,100 s", 2), ("(MET-036; 1,800 s before)", 1)], ids=["new", "before"])
def test_s3_page_names_the_limit(text, expected):
    got = head().reviewed_bytes(S3_PAGE_FILE).decode("utf-8").count(text)
    assert got == expected, f"{S3_PAGE_FILE} must have {text!r} {expected} times; came {got}."


# ---------------------------------------------------------------------------------------------------------------------
# S4 and S5, what both use
# ---------------------------------------------------------------------------------------------------------------------
# Some paths in the slot's records are closed to those who read the results. A helper gives back "" or one sentence, and
# no sentence has such a path: a file is named by its row in the sorted list.

S45_KEPT = {}


def s45_kept(name, make):
    """The slot's data, read once; whoever changes it takes s45_copy."""
    if name not in S45_KEPT:
        failed = ""
        try:
            S45_KEPT[name] = make(head())
        except Exception as error:
            failed = type(error).__name__
        if failed:
            pytest.fail(f"The slot's {name} must be readable for the test; came {failed}.", pytrace=False)
    return S45_KEPT[name]


def s45_copy(name, make):
    return copy.deepcopy(s45_kept(name, make))


def s45_same(one, two):
    """Equal with the types and with the order of the keys, so that 1, 1.0 and true are three things."""
    if one is two:
        return True
    if type(one) is not type(two):
        return False
    if isinstance(one, dict):
        return list(one) == list(two) and all(s45_same(one[key], two[key]) for key in one)
    if isinstance(one, (list, tuple)):
        return len(one) == len(two) and all(s45_same(left, right) for left, right in zip(one, two))
    return one == two


def s45_outcome(call, arguments):
    try:
        given = call(*arguments)
    except ValueError as error:
        return "ValueError", str(error)
    except Exception as error:
        return type(error).__name__, ""
    return "None" if given is None else f"a {type(given).__name__}", ""


def s45_accepted(rule, call, *arguments):
    kind, _ = s45_outcome(call, arguments)
    return "" if kind == "None" else f"{rule} must be accepted with None; came {kind}."


def s45_refused(rule, call, good, broken, start=""):
    """Two steps: the broken data differ from the good ones, and the call refuses them with the text of the rule."""
    if s45_same(list(good), list(broken)):
        return f"The test's own change must change the data for this case: {rule}."
    kind, text = s45_outcome(call, broken)
    if kind == "ValueError" and text.startswith(start):
        return ""
    if kind == "ValueError":
        kind = f"a ValueError that begins with {text[:10]!r}" if text.startswith("MET-036 ") else "another ValueError"
    return f"{rule} must be refused by a ValueError{f' that begins with {start!r}' if start else ''}; came {kind}."


def s45_judge(*answers):
    __tracebackhide__ = True
    misses = [answer for answer in answers if answer]
    good = not misses
    assert good, " ".join(misses)


def s45_fact(good, sentence):
    return "" if good else sentence


def s45_put(data, way, value):
    """The data with another value at this place; only what lies on the way there is copied."""
    data = copy.copy(data)
    data[way[0]] = value if len(way) == 1 else s45_put(data[way[0]], way[1:], value)
    return data


def s45_drop(data, way):
    if len(way) > 1:
        return s45_put(data, way[:-1], s45_drop(s3_place(data, way[:-1]), way[-1:]))
    data = copy.copy(data)
    del data[way[0]]
    return data


def s45_exchanged(row, at):
    row = list(row)
    row[at], row[at + 1] = row[at + 1], row[at]
    return row


def s45_letter(raw, start, end):
    """The bytes with the last plain letter between start and end replaced by another one."""
    at = next(place for place in range(end - 1, start - 1, -1) if raw[place:place + 1].isalpha() and raw[place] < 128)
    return raw[:at] + (b"y" if raw[at:at + 1] == b"x" else b"x") + raw[at + 1:]


def s45_sha(raw):
    return hashlib.sha256(raw).hexdigest()


S45_KINDS = {"None": None, "a list": [], "a text": "made up", "a number": 5, "an empty dict": {}}

# ---------------------------------------------------------------------------------------------------------------------
# S4: the two products
# ---------------------------------------------------------------------------------------------------------------------

S4_BANK = "IND-BANK-003C"
S4_TRANSPORT = "CON-TRANSPORT-001"
S4_NAMES = (S4_BANK, S4_TRANSPORT)
S4_FACTS = {
    S4_BANK: {
        "repository": "mas-harness-industry-packs",
        "branch": "codex/ind-bank-003c-readiness-evaluator-contract",
        "predecessors": ["IND-BANK-003B"],
        "paths": 14,
        "commands": 16,
        "commit": "ec7e14294f5108fb3dcc6f1dbf04c7c82d8d9cf7",
        "comparator": "IND-BANK-003B",
        "digest": "f57e7c0bada6a1a0b1b8e6fde7fc84a5f3e4b2f2d369b6771609bf23f6ae63c3",
    },
    S4_TRANSPORT: {
        "repository": "mas-harness-contracts",
        "branch": "codex/con-transport-001-offline-transport",
        "predecessors": ["CON-MODEL-001"],
        "paths": 5,
        "commands": 3,
        "commit": "e9de8e53cf036a90a03b1e114eba08fc0ba89ae3",
        "comparator": "CON-MODEL-001",
        "digest": "d5f7ccf98a8dfa8862c204bd9be99cbfbc2307b98be00f0112f6e9dcb59abd9e",
    },
}
S4_COMMANDS = "offlineAcceptanceCommands"
S4_PLANS = {
    "plan_03": "docs/repositories/03-mas-harness-industry-packs.md",
    "plan_01": "docs/repositories/01-mas-harness-contracts.md",
}
S4_OWN_PLAN = "docs/repositories/00-harness-engineering.md"
S4_OWN_ITEM = b"192. `MET-036`: "
S5_PACKET = "task-packets/MET-036.yaml"


def s4_raw(name):
    return s45_kept(f"product {name}", lambda profile: profile._verified(profile.PRODUCT_PATHS[name]))


def s4_packet(name):
    return s45_copy(f"parsed product {name}", lambda profile: profile.safe_load(s4_raw(name)))


def s4_comparator_raw(name):
    path = f"task-packets/{S4_FACTS[name]['comparator']}.yaml"
    return s45_kept(f"comparator of {name}", lambda profile: profile._verified(path))


def s4_comparator(name):
    return s45_copy(f"parsed comparator of {name}", lambda profile: profile.safe_load(s4_comparator_raw(name)))


def s4_own():
    return s45_copy("packet MET-036", lambda profile: profile.safe_load(profile.reviewed_bytes(S5_PACKET)))


def s4_other(name):
    return S4_NAMES[1 - S4_NAMES.index(name)]


def test_s4_names_of_the_products():
    profile = head()
    paths = {name: profile.PRODUCT_PATHS[name] for name in S4_NAMES}
    s45_judge(
        s45_fact(profile.PRODUCT_PACKETS == S4_NAMES, "PRODUCT_PACKETS must be the two products in their order."),
        s45_fact(paths == {name: f"task-packets/{name}.yaml" for name in S4_NAMES},
                 "PRODUCT_PATHS must give task-packets/<name>.yaml for each product."),
    )


@pytest.mark.parametrize("name", S4_NAMES)
def test_s4_facts_stand_in_the_product(name):
    facts, packet = S4_FACTS[name], s4_packet(name)
    contracts = packet["contracts"]
    s45_judge(
        *[s45_fact(packet[key] == facts[key], f"The {key} of {name} must be {facts[key]!r}.")
          for key in ("repository", "branch", "predecessors")],
        s45_fact(packet["id"] == name, f"The id of {name} must be its name."),
        s45_fact(len(packet["allowedPaths"]) == facts["paths"] == len(set(packet["allowedPaths"])),
                 f"{name} must have {facts['paths']} paths, each once; came {len(packet['allowedPaths'])}."),
        s45_fact(len(packet[S4_COMMANDS]) == facts["commands"],
                 f"{name} must have {facts['commands']} commands; came {len(packet[S4_COMMANDS])}."),
        s45_fact(packet["prefetchCommands"] == [], f"{name} must have no prefetch command."),
        s45_fact(packet["warmSourceAccess"] == "PROHIBITED_DURING_IMPLEMENTATION",
                 f"The warmSourceAccess of {name} must be PROHIBITED_DURING_IMPLEMENTATION."),
        s45_fact(packet["sourceReuse"] == [], f"The sourceReuse of {name} must be an empty list."),
        s45_fact(any(facts["commit"] in line for line in contracts),
                 f"The contracts of {name} must have the commit {facts['commit']} in full."),
        s45_fact(s45_sha(s4_comparator_raw(name)) == facts["digest"],
                 f"The comparator of {name} must have the SHA-256 {facts['digest']}."),
    )


@pytest.mark.parametrize("name", S4_NAMES)
def test_s4_product_bytes(name):
    check, raw = head().check_product_bytes, s4_raw(name)
    broken = {
        "the other product's bytes": s4_raw(s4_other(name)),
        "one byte more": raw + b"\n",
        "one byte less": raw[:-1],
        "one letter changed": s45_letter(raw, 0, len(raw)),
        "no byte": b"",
        "a text in place of bytes": raw.decode("utf-8"),
        "None in place of bytes": None,
        "a list in place of bytes": [],
    }
    s45_judge(
        s45_accepted(f"In check_product_bytes the pinned bytes of {name}", check, name, raw),
        *[s45_refused(f"In check_product_bytes, for {name}, {what}", check, (name, raw), (name, value))
          for what, value in broken.items()],
        *[s45_refused(f"In check_product_bytes the name {other!r}, which is no product,", check, (name, raw),
                      (other, raw)) for other in ("MET-036", "", None)],
    )


@pytest.mark.parametrize("name", S4_NAMES)
def test_s4_product_facts_accept_the_product(name):
    s45_judge(s45_accepted(f"In check_product_facts the parsed {name}", head().check_product_facts, name,
                           s4_packet(name)))


def s4_changed_facts(name, key):
    """What stands in place of the fact, one change at a time."""
    other = S4_FACTS[s4_other(name)]
    packet = s4_packet(name)
    good = packet[key]
    if key == "contracts":
        commit = S4_FACTS[name]["commit"]
        digit = "0" if commit[-1] != "0" else "1"
        return {
            "the commit with another last digit": [line.replace(commit, commit[:-1] + digit) for line in good],
            "the commit cut to 39 digits": [line.replace(commit, commit[:-1] + " ") for line in good],
            "no line that has the commit": [line for line in good if commit not in line],
        }
    if key == "id":
        return {"the other product's name": s4_other(name), "one letter more": good + "x"}
    if key == "predecessors":
        return {"the other product's": other[key], "none": [], "one more": [*good, "MET-035"],
                "the same twice": [*good, *good], "a text": good[0]}
    if key == "prefetchCommands":
        return {"one command": [["make", "made-up"]], "a list with an empty one": [[]]}
    if key == "sourceReuse":
        return {"one entry": ["made up"], "an empty dict": {}}
    return {"another value": other.get(key, "ALLOWED"), "one letter less": good[:-1], "one letter more": good + "x",
            "an empty text": ""}


@pytest.mark.parametrize("key", ["repository", "branch", "predecessors", "prefetchCommands", "warmSourceAccess",
                                 "sourceReuse", "contracts", "id"])
@pytest.mark.parametrize("name", S4_NAMES)
def test_s4_product_facts_refuse_a_changed_fact(name, key):
    check, good = head().check_product_facts, s4_packet(name)
    changes = {**s4_changed_facts(name, key), "None": None}
    s45_judge(
        *[s45_refused(f"In check_product_facts {name} with {what} as its {key}", check, (name, good),
                      (name, s45_put(good, (key,), value))) for what, value in changes.items()],
        s45_refused(f"In check_product_facts {name} without its {key}", check, (name, good),
                    (name, s45_drop(good, (key,)))),
    )


@pytest.mark.parametrize("change", ["changed", "lost", "added", "exchanged", "other_kind"])
@pytest.mark.parametrize("key", ["allowedPaths", S4_COMMANDS])
@pytest.mark.parametrize("name", S4_NAMES)
def test_s4_product_facts_refuse_another_list(name, key, change):
    check, good = head().check_product_facts, s4_packet(name)
    row = good[key]
    paths = key == "allowedPaths"
    more = "docs/made-up-318.md" if paths else ["make", "made-up-318"]
    if change == "changed":
        lists = {f"number {at + 1} changed by one letter":
                 [*row[:at], one + "x" if paths else [*one[:-1], one[-1] + "x"], *row[at + 1:]]
                 for at, one in enumerate(row)}
    elif change == "lost":
        lists = {f"number {at + 1} lost": [*row[:at], *row[at + 1:]] for at in range(len(row))}
    elif change == "added":
        lists = {"one more in front": [more, *row], "one more behind": [*row, more],
                 "one more in the middle": [*row[:2], more, *row[2:]], "the last one twice": [*row, row[-1]]}
    elif change == "exchanged":
        lists = {f"numbers {at + 1} and {at + 2} exchanged": s45_exchanged(row, at) for at in range(len(row) - 1)}
    else:
        lists = {"None for the list": None, "an empty list": [], "a number for the list": len(row),
                 "None as number 1": [None, *row[1:]]}
    s45_judge(
        *[s45_refused(f"In check_product_facts {name} with {what} in its {key}", check, (name, good),
                      (name, s45_put(good, (key,), value))) for what, value in lists.items()],
        s45_refused(f"In check_product_facts {name} without its {key}", check, (name, good),
                    (name, s45_drop(good, (key,)))),
    )


@pytest.mark.parametrize("name", S4_NAMES)
def test_s4_product_facts_refuse_another_kind(name):
    check, good = head().check_product_facts, s4_packet(name)
    s45_judge(
        *[s45_refused(f"In check_product_facts {what} in place of {name}", check, (name, good), (name, value))
          for what, value in S45_KINDS.items()],
        s45_refused(f"In check_product_facts the other product under the name {name}", check, (name, good),
                    (name, s4_packet(s4_other(name)))),
        *[s45_refused(f"In check_product_facts the name {other!r}, which is no product,", check, (name, good),
                      (other, good)) for other in ("MET-036", None)],
    )


@pytest.mark.parametrize("name", S4_NAMES)
def test_s4_key_order(name):
    check, packet, older = head().check_key_order, s4_packet(name), s4_comparator(name)
    keys = list(packet)
    good = (packet, older)

    def ordered(source, names):
        return {key: source.get(key, "made up") for key in names}

    orders = {"one key more behind": [*keys, "madeUp"], "one key more in front": ["madeUp", *keys]}
    orders.update({f"key number {at + 1} less": [*keys[:at], *keys[at + 1:]] for at in range(len(keys))})
    orders.update({f"keys number {at + 1} and {at + 2} exchanged": s45_exchanged(keys, at)
                   for at in range(len(keys) - 1)})
    s45_judge(
        s45_accepted(f"In check_key_order {name} beside its comparator", check, packet, older),
        *[s45_refused(f"In check_key_order {name} with {what}", check, good, (ordered(packet, names), older))
          for what, names in orders.items()],
        *[s45_refused(f"In check_key_order the comparator of {name} with {what}", check, good,
                      (packet, ordered(older, names))) for what, names in orders.items()],
        *[s45_refused(f"In check_key_order {what} in place of {name}", check, good, (value, older))
          for what, value in S45_KINDS.items()],
        *[s45_refused(f"In check_key_order {what} in place of the comparator of {name}", check, good, (packet, value))
          for what, value in S45_KINDS.items()],
    )


def test_s4_own_paths():
    check, good = head().check_own_paths, s4_own()
    paths = good["allowedPaths"]
    files = {name: f"task-packets/{name}.yaml" for name in S4_NAMES}
    s45_judge(
        s45_accepted("In check_own_paths the packet MET-036", check, good),
        *[s45_refused(f"In check_own_paths a packet without the file of {name}", check, (good,),
                      (s45_put(good, ("allowedPaths",), [path for path in paths if path != file]),))
          for name, file in files.items()],
        *[s45_refused(f"In check_own_paths a packet with one letter more in the file of {name}", check, (good,),
                      (s45_put(good, ("allowedPaths",), [path + "x" if path == file else path for path in paths]),))
          for name, file in files.items()],
        s45_refused("In check_own_paths a packet without allowedPaths", check, (good,),
                    (s45_drop(good, ("allowedPaths",)),)),
        s45_refused("In check_own_paths a packet with None as allowedPaths", check, (good,),
                    (s45_put(good, ("allowedPaths",), None),)),
        *[s45_refused(f"In check_own_paths {what} in place of the packet", check, (good,), (value,))
          for what, value in S45_KINDS.items()],
    )


def s4_plan(path):
    """The plan's lines, those from before the slot, and the number of the one new line."""
    after = s45_kept(f"plan {path[18:20]}", lambda profile: profile._verified(path))
    before = s45_kept(f"older plan {path[18:20]}", lambda profile: profile._undo_this_layer(path, after))
    lines, older = after.splitlines(keepends=True), before.splitlines(keepends=True)
    at = next((at for at, (new, old) in enumerate(zip(lines, older)) if new != old), len(older))
    return lines, older, at


@pytest.mark.parametrize("plan", S4_PLANS)
def test_s4_plan_has_one_new_line(plan):
    lines, older, at = s4_plan(S4_PLANS[plan])
    s45_judge(s45_fact([*lines[:at], *lines[at + 1:]] == older and len(lines) == len(older) + 1,
                       f"The {plan} must be the plan from before the slot and exactly one new line; "
                       f"came {len(lines)} lines for {len(older)}."))


@pytest.mark.parametrize("plan", S4_PLANS)
def test_s4_plan(plan):
    check, path = head().check_plan, S4_PLANS[plan]
    lines, older, at = s4_plan(path)
    item, raw = lines[at], b"".join(lines)
    start = len(b"".join(lines[:at]))
    end = start + len(item)
    other_plan = b"".join(s4_plan(next(value for value in S4_PLANS.values() if value != path))[0])
    broken = {
        "the item twice in a row": [*lines[:at], item, item, *lines[at + 1:]],
        "the item once more at the end": [*lines, item],
        "no item": older,
        "one letter changed at the item's end": [s45_letter(raw, start, end)],
        "one letter changed in the item's first half": [s45_letter(raw, start, start + len(item) // 2)],
        "the item one line higher": [*older[:at - 1], item, *older[at - 1:]],
        "the item one line lower": [*older[:at + 1], item, *older[at + 1:]] if at < len(older) else [item, *older],
        "the item as the first line": [item, *older],
        "one letter changed in the first lines": [s45_letter(raw, 0, len(b"".join(lines[:3])))],
        "one letter changed before the item": [s45_letter(raw, 0, start)],
        "one byte more at the end": [raw, b"\n"],
        "one byte less at the end": [raw[:-1]],
        "the other plan's bytes": [other_plan],
    }
    s45_judge(
        s45_accepted(f"In check_plan the slot's {plan}", check, path, raw),
        *[s45_refused(f"In check_plan the {plan} with {what}", check, (path, raw), (path, b"".join(parts)))
          for what, parts in broken.items()],
        *[s45_refused(f"In check_plan {what} in place of the bytes of {plan}", check, (path, raw), (path, value))
          for what, value in S45_KINDS.items()],
        s45_refused(f"In check_plan the bytes of {plan} under the own plan's path", check, (path, raw),
                    (S4_OWN_PLAN, raw)),
    )


def test_s4_own_plan_item():
    check = head().check_own_plan_item
    raw = s45_kept("own plan", lambda profile: profile.reviewed_bytes(S4_OWN_PLAN))
    lines = raw.splitlines(keepends=True)
    places = [at for at, line in enumerate(lines) if line.startswith(S4_OWN_ITEM)]
    s45_judge(s45_fact(len(places) == 1, f"The own plan must have the item of MET-036 once; came {len(places)}."))
    at = places[0]
    item = lines[at]
    start = len(b"".join(lines[:at]))
    broken = {
        "the item twice": [*lines[:at], item, item, *lines[at + 1:]],
        "the item once more at the end": [*lines, item],
        "no item": [*lines[:at], *lines[at + 1:]],
        "one letter changed in the item": [s45_letter(raw, start, start + len(item))],
        "another number for the item": [*lines[:at], item.replace(b"192. ", b"193. ", 1), *lines[at + 1:]],
        "a blank in front of the item": [*lines[:at], b" ", item, *lines[at + 1:]],
        "a second item of that number with another text": [*lines, S4_OWN_ITEM + b"made up.\n"],
        "no byte": [],
        **{f"another name for {name} in the item": [*lines[:at], item.replace(name.encode("ascii"), b"MADE-UP-318"),
                                                    *lines[at + 1:]] for name in S4_NAMES},
    }
    s45_judge(
        *[s45_fact(name.encode("ascii") in item, f"The own plan's item must name {name}.") for name in S4_NAMES],
        s45_accepted("In check_own_plan_item the slot's own plan", check, raw),
        *[s45_refused(f"In check_own_plan_item the own plan with {what}", check, (raw,), (b"".join(parts),))
          for what, parts in broken.items()],
        *[s45_refused(f"In check_own_plan_item {what} in place of the bytes", check, (raw,), (value,))
          for what, value in S45_KINDS.items()],
    )


def test_s4_ownership():
    check = head().check_ownership
    good = [f"made up text number {number} on a made up test" for number in range(151)]
    broken = {
        "150 texts": good[:-1], "152 texts": [*good, "one more made up text"], "no text": [],
        **{f"{name} in text number {at + 1}": [*good[:at], f"{good[at]} of {name} here", *good[at + 1:]]
           for name in S4_NAMES for at in (0, 75, 150)},
        **{f"the file of {name} in a text": [*good[:-1], f"task-packets/{name}.yaml"] for name in S4_NAMES},
        "None as one of the texts": [*good[:-1], None], "a number as one of the texts": [5, *good[1:]],
        "a dict for the list": dict.fromkeys(good, ""), "one long text for the list": "x" * 151, "None": None,
    }
    s45_judge(
        s45_accepted("In check_ownership a list of 151 texts without a product", check, good),
        *[s45_refused(f"In check_ownership {what}", check, (good,), (value,)) for what, value in broken.items()],
    )


def test_s4_dispatch():
    check = head().check_dispatch
    broken = {"a list with one text": ["made up"], "a list with None": [None], "a list with an empty list": [[]],
              "None": None, "an empty dict": {}, "an empty text": "", "an empty tuple": (), "zero": 0, "false": False}
    s45_judge(
        s45_accepted("In check_dispatch an empty list", check, []),
        *[s45_refused(f"In check_dispatch {what}", check, ([],), (value,)) for what, value in broken.items()],
    )


def s4_three():
    return {"MET-036": s4_own(), **{name: s4_packet(name) for name in S4_NAMES}}


def test_s4_one_per_repository():
    check, good = head().check_one_per_repository, s4_three()
    broken = {
        **{f"another repository for {name}": s45_put(good, (name, "repository"), "made-up-318") for name in good},
        **{f"the own repository for {name}": s45_put(good, (name, "repository"), "Harness-Engineering")
           for name in S4_NAMES},
        **{f"no repository in {name}": s45_drop(good, (name, "repository")) for name in good},
        **{f"None as the repository of {name}": s45_put(good, (name, "repository"), None) for name in good},
        **{f"None in place of {name}": s45_put(good, (name,), None) for name in good},
        **{f"{name} missing": s45_drop(good, (name,)) for name in good},
        "the repositories of the products exchanged": s45_put(
            s45_put(good, (S4_BANK, "repository"), S4_FACTS[S4_TRANSPORT]["repository"]),
            (S4_TRANSPORT, "repository"), S4_FACTS[S4_BANK]["repository"]),
        **S45_KINDS,
    }
    s45_judge(
        s45_accepted("In check_one_per_repository MET-036 and the two products", check, good),
        *[s45_refused(f"In check_one_per_repository {what}", check, (good,), (value,))
          for what, value in broken.items()],
    )


@pytest.mark.parametrize("owner", ["MET-036", *S4_NAMES, "new_repository"])
def test_s4_one_per_repository_accepts_a_fourth_packet(owner):
    """The rule is for the three added packets; the catalog has others beside them, of any repository."""
    good = s4_three()
    repository = good[owner]["repository"] if owner in good else "made-up-318"
    fourth = {"id": "MADE-UP-318", "repository": repository, "branch": "codex/made-up-318"}
    s45_judge(s45_accepted(f"In check_one_per_repository a fourth packet with the repository {repository}",
                           head().check_one_per_repository, {**good, "MADE-UP-318": fourth}))


def test_s4_branch_unique():
    check = head().check_branch_unique
    beside = {f"MADE-UP-{number}": {"id": f"MADE-UP-{number}", "repository": "made-up",
                                    "branch": f"codex/made-up-{number}"} for number in range(3)}
    good = {**beside, **s4_three()}
    broken = dict(S45_KINDS)
    for name in S4_NAMES:
        branch = S4_FACTS[name]["branch"]
        taken = s45_put(good, ("MADE-UP-1", "branch"), branch)
        broken.update({
            f"a second packet with the branch of {name}": taken,
            f"another packet with the branch of {name} in its place": s45_put(taken, (name, "branch"), "codex/made-up"),
            f"another branch in {name}": s45_put(good, (name, "branch"), branch + "x"),
            f"no {name}": s45_drop(good, (name,)),
            f"no branch in {name}": s45_drop(good, (name, "branch")),
            f"None as the branch of {name}": s45_put(good, (name, "branch"), None),
            f"None in place of {name}": s45_put(good, (name,), None),
            f"the branch of {name} in MET-036": s45_put(good, ("MET-036", "branch"), branch),
        })
    s45_judge(
        s45_accepted("In check_branch_unique the products beside other packets", check, good),
        *[s45_refused(f"In check_branch_unique {what}", check, (good,), (value,)) for what, value in broken.items()],
    )


def test_s4_comparators():
    check = head().check_comparators
    good = {name: {"packet": S4_FACTS[name]["comparator"], "sha256": S4_FACTS[name]["digest"]} for name in S4_NAMES}
    authority = s45_copy("authority", lambda profile: profile.authority())
    broken = {
        "the two products in the other order": dict(reversed(good.items())),
        "a third product": {**good, "MADE-UP-318": {"packet": "MET-035", "sha256": "5e" * 32}},
        "a third product with the first one's comparator": {**good, "MADE-UP-318": dict(good[S4_BANK])},
        "the two comparators exchanged": {S4_BANK: good[S4_TRANSPORT], S4_TRANSPORT: good[S4_BANK]},
        **S45_KINDS,
    }
    for name in S4_NAMES:
        digest_of = good[name]["sha256"]
        broken.update({
            f"no {name}": s45_drop(good, (name,)),
            f"another comparator for {name}": s45_put(good, (name, "packet"), "MET-035"),
            f"another last digit in the digest for {name}": s45_put(
                good, (name, "sha256"), digest_of[:-1] + ("0" if digest_of[-1] != "0" else "1")),
            f"None as the digest for {name}": s45_put(good, (name, "sha256"), None),
            f"no digest for {name}": s45_drop(good, (name, "sha256")),
            f"no packet for {name}": s45_drop(good, (name, "packet")),
            f"one member more for {name}": s45_put(good, (name, "note"), "made up"),
            f"None in place of the entry of {name}": s45_put(good, (name,), None),
        })
    s45_judge(
        s45_fact(s45_same(authority["productComparators"], good),
                 "The authority's productComparators must be the two comparators with their digests, in order."),
        s45_accepted("In check_comparators the two comparators with their digests", check, good),
        *[s45_refused(f"In check_comparators {what}", check, (good,), (value,)) for what, value in broken.items()],
    )


@pytest.mark.parametrize("name", S4_NAMES)
def test_s4_inheritance_accepts(name):
    check, packet, older = head().check_inheritance, s4_packet(name), s4_comparator(name)
    row, more = packet[S4_COMMANDS], ["make", "made-up-318"]
    s45_judge(
        s45_accepted(f"In check_inheritance {name} with its comparator", check, name, packet, older),
        *[s45_accepted(f"In check_inheritance {name} with one command more at place {at + 1}", check, name,
                       s45_put(packet, (S4_COMMANDS,), [*row[:at], more, *row[at:]]), older)
          for at in range(len(row) + 1)],
    )


@pytest.mark.parametrize("name", S4_NAMES)
def test_s4_inheritance_refuses_other_commands(name):
    check, packet, older = head().check_inheritance, s4_packet(name), s4_comparator(name)
    row, old_row = packet[S4_COMMANDS], older[S4_COMMANDS]
    places = [at for at, one in enumerate(row) if one in old_row]
    good = (name, packet, older)
    lists = {"no command": []}
    for at in places:
        lists[f"the comparator's command at place {at + 1} lost"] = [*row[:at], *row[at + 1:]]
        lists[f"one letter more in the command at place {at + 1}"] = [
            *row[:at], [*row[at][:-1], row[at][-1] + "x"], *row[at + 1:]]
        lists[f"one word more in the command at place {at + 1}"] = [*row[:at], [*row[at], "x"], *row[at + 1:]]
        lists[f"the command at place {at + 1} as one single word"] = [*row[:at], [" ".join(row[at])], *row[at + 1:]]
    for one, two in zip(places, places[1:]):
        changed = list(row)
        changed[one], changed[two] = changed[two], changed[one]
        lists[f"the commands at places {one + 1} and {two + 1} exchanged"] = changed
    s45_judge(
        s45_fact(len(places) == len(old_row), f"Each command of the comparator must stand once in {name}."),
        *[s45_refused(f"In check_inheritance {name} with {what}", check, good,
                      (name, s45_put(packet, (S4_COMMANDS,), value), older)) for what, value in lists.items()],
        s45_refused(f"In check_inheritance a comparator of {name} with one command that the product has not", check,
                    good, (name, packet, s45_put(older, (S4_COMMANDS,), [*old_row, ["make", "made-up-318"]]))),
    )


@pytest.mark.parametrize("name", S4_NAMES)
def test_s4_inheritance_refuses_another_comparator(name):
    check, packet, older = head().check_inheritance, s4_packet(name), s4_comparator(name)
    good, other = (name, packet, older), s4_other(name)
    renamed = s45_put(older, ("id",), "MADE-UP-318")
    broken = {
        "a comparator of another repository": (packet, s45_put(older, ("repository",), "made-up-318")),
        "a comparator with another id": (packet, renamed),
        "another predecessor in the product": (s45_put(packet, ("predecessors",), ["MADE-UP-318"]), older),
        "a predecessor that is the comparator but not the pinned one": (
            s45_put(packet, ("predecessors",), ["MADE-UP-318"]), renamed),
        "a second predecessor in the product": (
            s45_put(packet, ("predecessors",), [*packet["predecessors"], "MADE-UP-318"]), older),
        "no predecessor in the product": (s45_put(packet, ("predecessors",), []), older),
        "another repository in the product": (s45_put(packet, ("repository",), "made-up-318"), older),
        "the other product's comparator": (packet, s4_comparator(other)),
        "the product as its own comparator": (packet, packet),
        "no commands in the product": (s45_drop(packet, (S4_COMMANDS,)), older),
        "no commands in the comparator": (packet, s45_drop(older, (S4_COMMANDS,))),
        "no predecessors in the product": (s45_drop(packet, ("predecessors",)), older),
        "no repository in the comparator": (packet, s45_drop(older, ("repository",))),
        **{f"{what} in place of the product": (value, older) for what, value in S45_KINDS.items()},
        **{f"{what} in place of the comparator": (packet, value) for what, value in S45_KINDS.items()},
    }
    s45_judge(
        *[s45_refused(f"In check_inheritance, for {name}, {what}", check, good, (name, *pair))
          for what, pair in broken.items()],
        s45_refused(f"In check_inheritance {name} and its comparator under the other product's name", check, good,
                    (other, packet, older)),
    )


@pytest.mark.parametrize("call", ["validate_products", "validate_plans", "validate_comparators"])
def test_s4_validate(call):
    s45_judge(s45_accepted(f"On the slot's own files {call}()", getattr(head(), call)))


# ---------------------------------------------------------------------------------------------------------------------
# S5: the chain layer
# ---------------------------------------------------------------------------------------------------------------------

S5_AUTHORITY_PATH = "architecture/starter-limit-weights-authority.json"
S5_BASE = "6bf1ac4ae9231ae85305fb24585f3ef9f544d9a7"
S5_WORDS = ["bridge", "cascade", "other", "record", "register"]
S5_CONTEXT = {
    "newPacket": "MET-036", "prevValidator": "scripts/validate_met_035.py", "prevTest": "tests/test_met_035.py",
    "steps": [1, 3], "countPairs": [],
}
S5_NAMED = (
    "ci/parallel_suite.py", "ci/parallel_suite_weights.json", "docs/alpha-2/PARALLEL_SUITE_PERF035.md",
    "docs/repositories/01-mas-harness-contracts.md", "docs/repositories/03-mas-harness-industry-packs.md",
    "task-packets/README.md", "tests/test_ci_performance.py", "tests/test_credential_lifecycle.py",
    "tests/test_parallel_suite.py",
)
S5_MEMBERS = {
    "schemaVersion", "authorityPacket", "acceptedBase", "baselinePackets", "packetSha256", "productPackets",
    "productComparators", "changedFiles", "newFiles", "validatorNormalizedSha256",
}
S5_SIDE_MEMBERS = {
    "authorityPath", "classes", "hunkClassContext", "hunkClassRuleSha256", "hunkClassVocabulary", "outcomeStatements",
}
S5_RIDER = "the registry differs from the base by exactly the MET-036 packet rider"


def s5_authority():
    return s45_copy("authority", lambda profile: profile.authority())


def s5_afters():
    changed = s45_kept("authority", lambda profile: profile.authority())["changedFiles"]
    return s45_copy("changed files", lambda profile: {
        path: profile._bound_read(path, entry["afterSha256"]) for path, entry in changed.items()})


def s5_befores():
    afters = s5_afters()
    return s45_copy("named files before the slot", lambda profile: {
        path: profile._undo_this_layer(path, afters[path]) for path in S5_NAMED})


def s5_side_raw():
    digest_of = s45_kept("authority", lambda profile: profile.authority())["newFiles"]
    return s45_kept("class record", lambda profile: profile._bound_read(
        profile.HUNK_RECORD_PATH, digest_of[profile.HUNK_RECORD_PATH]))


def s5_side():
    return s45_copy("parsed class record", lambda profile: json.loads(s5_side_raw()))


def s5_style(raw):
    """The way in which these JSON bytes were written, so that a changed copy differs in the change alone."""
    data = json.loads(raw)
    for indent in (1, 2, 4, None):
        for order in (True, False):
            for plain in (True, False):
                for marks in (None, (",", ":")):
                    for end in ("\n", ""):
                        style = {"indent": indent, "sort_keys": order, "ensure_ascii": plain, "separators": marks}
                        if (json.dumps(data, **style) + end).encode("utf-8") == raw:
                            return style, end
    return None


def s5_written(data, raw):
    style, end = s5_style(raw) or ({"indent": 1}, "\n")
    return (json.dumps(data, **style) + end).encode("utf-8")


def s5_rows(paths):
    """Row number to path, counted from 1 in the sorted list."""
    return dict(enumerate(sorted(paths), 1))


def test_s5_authority_members():
    record = s5_authority()
    packets = record["baselinePackets"]
    s45_judge(
        s45_fact(set(record) == S5_MEMBERS, "The authority must have exactly its ten members."),
        s45_fact(record["authorityPacket"] == "MET-036", "The authority's packet must be MET-036."),
        s45_fact(record["acceptedBase"] == S5_BASE, f"The accepted base must be {S5_BASE}."),
        s45_fact(len(packets) == 351, f"The authority must have 351 baseline packets; came {len(packets)}."),
        s45_fact("MET-035" in packets, "MET-035 must be a baseline packet."),
        *[s45_fact(name not in packets, f"{name} must not be a baseline packet.") for name in ("MET-036", *S4_NAMES)],
        s45_fact(record["packetSha256"] == s45_sha(head().reviewed_bytes(S5_PACKET)),
                 "packetSha256 must be the digest of the packet's file."),
        s45_fact(set(record["productPackets"]) == set(S4_NAMES), "productPackets must name the two products."),
        *[s45_fact(record["productPackets"].get(name) == s45_sha(s4_raw(name)),
                   f"productPackets must have the digest of {name}.") for name in S4_NAMES],
        s45_fact(not set(record["changedFiles"]) & set(record["newFiles"]),
                 "No file may be a changed and a new one."),
    )


def s5_undone(after, hunks):
    """The older bytes, made from the reverse hunks alone; None if a hunk does not fit."""
    parts, at = [], 0
    for hunk in hunks:
        removed = base64_bytes(hunk["removeBase64"])
        if type(hunk["at"]) is not int or hunk["at"] < at or after[hunk["at"]:hunk["at"] + len(removed)] != removed:
            return None
        parts += [after[at:hunk["at"]], base64_bytes(hunk["insertBase64"])]
        at = hunk["at"] + len(removed)
    return b"".join([*parts, after[at:]])


def base64_bytes(text):
    import base64

    return base64.b64decode(text, validate=True)


@pytest.mark.parametrize("way", ["members", "undo_this_layer", "reverse_hunks"])
def test_s5_changed_files_go_back(way):
    changed, afters, undo = s5_authority()["changedFiles"], s5_afters(), head()._undo_this_layer
    wrong = []
    for number, path in s5_rows(changed).items():
        entry = changed[path]
        if way == "members":
            starts = [hunk["at"] for hunk in entry["reverseHunks"]]
            good = set(entry) == {"afterSha256", "beforeSha256", "reverseHunks"} and starts == sorted(set(starts))
            good = good and bool(starts) and entry["afterSha256"] != entry["beforeSha256"] and all(
                set(hunk) == {"at", "removeBase64", "insertBase64"} for hunk in entry["reverseHunks"])
        elif way == "undo_this_layer":
            good = s45_sha(undo(path, afters[path])) == entry["beforeSha256"]
        else:
            older = s5_undone(afters[path], entry["reverseHunks"])
            good = older is not None and s45_sha(older) == entry["beforeSha256"]
        wrong += [] if good else [number]
    rule = {
        "members": "have its two digests and its reverse hunks in rising order",
        "undo_this_layer": "come back to its beforeSha256 by _undo_this_layer",
        "reverse_hunks": "come back to its beforeSha256 by its reverse hunks alone",
    }[way]
    s45_judge(s45_fact(not wrong, f"Each changed file must {rule}; wrong are rows {wrong!r} of changedFiles, sorted."))


def test_s5_packet():
    record, packet = s5_authority(), s4_own()
    expected = [*record["changedFiles"], *record["newFiles"], *[f"task-packets/{name}.yaml" for name in S4_NAMES],
                S5_PACKET, S5_AUTHORITY_PATH, "scripts/validate_met_036.py"]
    paths = packet["allowedPaths"]
    s45_judge(
        s45_fact(packet["repository"] == "Harness-Engineering", "The packet's repository must be Harness-Engineering."),
        s45_fact(packet["predecessors"] == ["MET-035"], "The packet's predecessors must be MET-035 alone."),
        s45_fact(packet["prefetchCommands"] == [], "The packet must have no prefetch command."),
        s45_fact(packet[S4_COMMANDS] == commands_after(),
                 "The packet's commands must be the 64 with the starter, word for word and in order."),
        s45_fact(len(paths) == len(set(paths)), "Each path of the packet must stand once."),
        s45_fact(len(expected) == len(set(expected)), "The changed, the new and the five other files must differ."),
        s45_fact(set(paths) == set(expected),
                 f"The packet's paths must be the changed, the new and the five other files; came {len(paths)} paths, "
                 f"{len(set(paths) - set(expected))} too many and {len(set(expected) - set(paths))} missing."),
    )


def test_s5_class_record_facts():
    side, changed = s5_side(), s5_authority()["changedFiles"]
    rows = s5_rows(changed)
    classes = side["classes"]
    counts = [number for number, path in rows.items()
              if len(classes.get(path, [])) != len(changed[path]["reverseHunks"])]
    by_hand = {path for path, words in classes.items() if "other" in words}
    s45_judge(
        s45_fact(head().HUNK_RECORD_PATH in s5_authority()["newFiles"], "The class record must be a new file."),
        s45_fact(set(side) == S5_SIDE_MEMBERS, "The class record must have exactly its six members."),
        s45_fact(side["authorityPath"] == S5_AUTHORITY_PATH, "The class record must name this slot's authority."),
        s45_fact(side["hunkClassVocabulary"] == S5_WORDS, "The vocabulary must be the five words in their order."),
        s45_fact(s45_same(dict(sorted(side["hunkClassContext"].items())), dict(sorted(S5_CONTEXT.items()))),
                 "The class record's context must be the one of the rule, with steps 1 and 3."),
        s45_fact(side["outcomeStatements"] == [], "The outcomeStatements must be an empty list."),
        s45_fact(set(classes) == set(changed), "The classes must be for exactly the changed files."),
        s45_fact(not counts, f"Each reverse hunk must have one word; wrong are rows {counts!r} of changedFiles."),
        s45_fact(all(word in S5_WORDS for words in classes.values() for word in words),
                 "Each word must be one of the vocabulary."),
        s45_fact(by_hand == set(S5_NAMED), "The word other must stand at the nine named files and nowhere else."),
    )


def s5_files(name):
    """The packet's files or the base files, path to bytes."""
    return s45_copy(name, lambda profile: {path: profile.reviewed_bytes(path) for path in getattr(profile, name)})


def s5_file_changes(good):
    """One change at a time in a dict of path to bytes, for each of its rows."""
    rows = s5_rows(good)
    broken = {"one file more": {**good, "docs/made-up-318.md": b"made up\n"}, "no file": {}, "None": None,
              "a list for the dict": sorted(good)}
    for number, path in rows.items():
        beside = rows[number % len(rows) + 1]
        broken.update({
            f"row {number} missing": s45_drop(good, (path,)),
            f"one byte more in row {number}": {**good, path: good[path] + b"\n"},
            f"the bytes of another file in row {number}": {**good, path: good[beside]},
            f"None in row {number}": {**good, path: None},
        })
    return broken


def test_s5_packet_files():
    profile, good, start = head(), s5_files("PACKET_FILES"), "MET-036 V1"
    check = profile.check_packet_files
    s45_judge(
        s45_fact(len(profile.PACKET_FILES) == len(good) == 11, f"There must be eleven packet files; came {len(good)}."),
        s45_accepted("In check_packet_files the slot's eleven files", check, good),
        *[s45_refused(f"In check_packet_files {what}", check, (good,), (value,), start)
          for what, value in s5_file_changes(good).items()],
    )


def test_s5_base_files():
    profile, good, start, record = head(), s5_files("BASE_FILES"), "MET-036 E2", s5_authority()
    check, changed, new = profile.check_base_files, record["changedFiles"], record["newFiles"]
    whole = (good, changed, new)
    entry = changed[S5_NAMED[0]]
    rows = s5_rows(good)
    s45_judge(
        s45_fact(len(profile.BASE_FILES) == len(good) == 36, f"There must be 36 base files; came {len(good)}."),
        s45_accepted("In check_base_files the slot's 36 files", check, *whole),
        *[s45_refused(f"In check_base_files {what}", check, whole, (value, changed, new), start)
          for what, value in s5_file_changes(good).items()],
        *[s45_refused(f"In check_base_files row {number} named as changed", check, whole,
                      (good, {**changed, path: entry}, new), start) for number, path in rows.items()],
        *[s45_refused(f"In check_base_files row {number} named as new", check, whole,
                      (good, changed, {**new, path: s45_sha(good[path])}), start) for number, path in rows.items()],
        s45_refused("In check_base_files None for the changed files", check, whole, (good, None, new), start),
        s45_refused("In check_base_files None for the new files", check, whole, (good, changed, None), start),
    )


def s5_errata():
    return s5_side()["classes"], s5_authority()["changedFiles"], s5_befores()


def test_s5_errata_accept_the_slot():
    s45_judge(s45_accepted("In check_errata the slot's classes", head().check_errata, *s5_errata()))


def test_s5_errata_refuse_other_at_a_file_that_is_not_named():
    check, good, start = head().check_errata, s5_errata(), "MET-036 E3"
    classes, changed, befores = good
    answers = [
        s45_refused(f"In check_errata the word other at row {number} of changedFiles, which is not named,", check, good,
                    (s45_put(classes, (path, 0), "other"), changed, befores), start)
        for number, path in s5_rows(changed).items() if path not in S5_NAMED
    ]
    s45_judge(s45_fact(bool(answers), "There must be a changed file that is not named, for this test."), *answers)


@pytest.mark.parametrize("path", S5_NAMED)
def test_s5_errata_refuse_a_changed_named_file(path):
    check, good, start = head().check_errata, s5_errata(), "MET-036 E3"
    classes, changed, befores = good
    places = [at for at, word in enumerate(classes[path]) if word == "other"]
    answers = [s45_fact(bool(places), f"{path} must have a place written by hand.")]
    answers += [
        s45_refused(f"In check_errata {path} with other at its hunk {at + 1}, which is at no fixed line,", check,
                    good, (s45_put(classes, (path, at), "other"), changed, befores), start)
        for at, word in enumerate(classes[path]) if word != "other"
    ]
    for at in places:
        answers.append(s45_refused(
            f"In check_errata {path} with record for other at its hunk {at + 1}", check, good,
            (s45_put(classes, (path, at), "record"), changed, befores), start))
        # Only the last hunk of a file can go without a change of the places behind it.
        if at == len(classes[path]) - 1:
            fewer = s45_drop(changed, (path, "reverseHunks", at))
            answers.append(s45_refused(
                f"In check_errata {path} without its last hunk and its word", check, good,
                (s45_drop(classes, (path, at)), fewer, befores), start))
    s45_judge(*answers)


def s5_moves_to_other_lines(path):
    """Each hunk written by hand with its way to the line above and below: (hunk, side, line, new line, new at)."""
    classes, changed, befores = s5_errata()
    older = befores[path]
    moves, shift = [], 0

    def line_of(place):
        return older.count(b"\n", 0, place) + 1

    for at, (word, hunk) in enumerate(zip(classes[path], changed[path]["reverseHunks"])):
        place = hunk["at"] + shift
        begin = older.rfind(b"\n", 0, place) + 1
        end = older.find(b"\n", place)
        # The middle of the other line, so that no byte more or less decides about the line.
        targets = {}
        if begin > 0:
            above = older.rfind(b"\n", 0, begin - 1) + 1
            targets["above"] = (above + begin - 1) // 2
        if end != -1 and end + 1 < len(older):
            below = older.find(b"\n", end + 1)
            targets["below"] = (end + 1 + (below if below != -1 else len(older))) // 2
        if word == "other":
            moves += [(at, side, line_of(place), line_of(target), target - shift) for side, target in targets.items()]
        shift += len(base64_bytes(hunk["insertBase64"])) - len(base64_bytes(hunk["removeBase64"]))
    return moves


@pytest.mark.parametrize("path", S5_NAMED)
def test_s5_errata_refuse_a_hunk_on_another_line(path):
    check, good, moves = head().check_errata, s5_errata(), s5_moves_to_other_lines(path)
    classes, changed, befores = good
    by_hand = {at for at, word in enumerate(classes[path]) if word == "other"}
    s45_judge(
        s45_fact(by_hand != set() and {move[0] for move in moves} == by_hand,
                 f"Each hunk of {path} that is written by hand must have a line above or below it."),
        *[s45_fact(line != new_line, f"The test must move hunk {at + 1} of {path} to another line than {line}.")
          for at, _, line, new_line, _ in moves],
    )
    s45_judge(*[
        s45_refused(f"In check_errata {path} with its hunk {at + 1} moved from line {line} to the line {side}, "
                    f"{new_line},", check, good,
                    (classes, s45_put(changed, (path, "reverseHunks", at, "at"), begin), befores), "MET-036 E3")
        for at, side, line, new_line, begin in moves
    ])


def test_s5_errata_refuse_another_kind():
    check, good, start = head().check_errata, s5_errata(), "MET-036 E3"
    path = S5_NAMED[0]
    broken = {
        "a named file missing in the classes": (s45_drop(good[0], (path,)), good[1], good[2]),
        "a named file missing in the changed files": (good[0], s45_drop(good[1], (path,)), good[2]),
        "a named file missing in the older bytes": (good[0], good[1], s45_drop(good[2], (path,))),
        "None for the words of a named file": (s45_put(good[0], (path,), None), good[1], good[2]),
        "None for the older bytes of a named file": (good[0], good[1], s45_put(good[2], (path,), None)),
        "None for the classes": (None, good[1], good[2]),
        "None for the changed files": (good[0], None, good[2]),
        "None for the older bytes": (good[0], good[1], None),
        "a list for the classes": ([], good[1], good[2]),
    }
    s45_judge(*[s45_refused(f"In check_errata {what}", check, good, value, start) for what, value in broken.items()])


def s5_hunk_check():
    """check_hunk_record as the page calls it, with the rule, the context and the digest already given."""
    record, side = s5_authority(), s5_side()
    rule = s45_kept("rule", lambda profile: profile._era_rule(profile.READER_PATH, profile.READER_NAME))
    context = s45_kept("context", lambda profile: profile._v24_context(record, side["hunkClassContext"]))
    check, rule_digest = head().check_hunk_record, side["hunkClassRuleSha256"]
    return lambda raw, changed, afters: check(raw, changed, afters, rule.classify, context, rule_digest)


def s5_side_changes(group):
    side = s5_side()
    classes = side["classes"]
    rows = s5_rows(classes)
    if group == "members":
        return {
            **{f"no {key}": s45_drop(side, (key,)) for key in sorted(S5_SIDE_MEMBERS)},
            **{f"None as {key}": s45_put(side, (key,), None) for key in sorted(S5_SIDE_MEMBERS)},
            "one member more": s45_put(side, ("madeUp",), []),
            "another authority path": s45_put(side, ("authorityPath",), "architecture/made-up-318-authority.json"),
            "an outcome statement": s45_put(side, ("outcomeStatements",), ["made up"]),
        }
    if group == "vocabulary":
        digest_of = side["hunkClassRuleSha256"]
        return {
            "one word more in the vocabulary": s45_put(side, ("hunkClassVocabulary",), [*S5_WORDS, "made-up"]),
            "one word less in the vocabulary": s45_put(side, ("hunkClassVocabulary",), S5_WORDS[:-1]),
            **{f"words {at + 1} and {at + 2} of the vocabulary exchanged": s45_put(
                side, ("hunkClassVocabulary",), s45_exchanged(S5_WORDS, at)) for at in range(4)},
            "another digest of the rule": s45_put(
                side, ("hunkClassRuleSha256",), digest_of[:-1] + ("0" if digest_of[-1] != "0" else "1")),
        }
    if group == "context":
        way = "hunkClassContext"
        return {
            **{f"the steps {what}": s45_put(side, (way, "steps"), steps) for what, steps in {
                "[true, 3]": [True, 3], "[1, 3.0]": [1, 3.0], "[1.0, 3]": [1.0, 3], "[1, 2]": [1, 2], "[3, 1]": [3, 1],
                "[1]": [1], "[1, 3, 3]": [1, 3, 3], "None": None}.items()},
            "another new packet": s45_put(side, (way, "newPacket"), "MET-037"),
            "another older validator": s45_put(side, (way, "prevValidator"), "scripts/validate_met_034.py"),
            "another older test": s45_put(side, (way, "prevTest"), "tests/test_met_034.py"),
            "a count pair": s45_put(side, (way, "countPairs"), [[1, 2]]),
            "one member more in the context": s45_put(side, (way, "madeUp"), 1),
            **{f"no {key} in the context": s45_drop(side, (way, key)) for key in S5_CONTEXT},
        }
    longest = max(rows, key=lambda number: len(classes[rows[number]]))
    changes = {"one path more in the classes": s45_put(side, ("classes", "docs/made-up-318.md"), ["record"])}
    if group == "files":
        for number in (1, len(rows) // 2, len(rows), longest):
            way = ("classes", rows[number])
            words = classes[rows[number]]
            changes.update({
                f"row {number} of changedFiles missing in the classes": s45_drop(side, way),
                f"one word less in row {number}": s45_put(side, way, words[:-1]),
                f"one word more in row {number}": s45_put(side, way, [*words, words[-1]]),
                f"None for the words of row {number}": s45_put(side, way, None),
            })
        return changes
    for at, word in enumerate(S5_WORDS):
        found = [(number, place) for number, path in rows.items() for place, one in enumerate(classes[path])
                 if one == word][:2]
        for number, place in found:
            for other in (S5_WORDS[(at + 1) % 5], "made-up"):
                changes[f"{other} for {word} at hunk {place + 1} of row {number}"] = s45_put(
                    side, ("classes", rows[number], place), other)
    return changes


def test_s5_hunk_record_accepts_the_slot():
    raw, changed, afters = s5_side_raw(), s5_authority()["changedFiles"], s5_afters()
    again = s5_written(s5_side(), raw)
    s45_judge(
        s45_accepted("In check_hunk_record the slot's class record", s5_hunk_check(), raw, changed, afters),
        s45_fact(again == raw, "The test must be able to write the class record again, byte for byte."),
    )


@pytest.mark.parametrize("group", ["members", "vocabulary", "context", "files", "words"])
def test_s5_hunk_record_refuses_a_changed_record(group):
    raw, changed, afters = s5_side_raw(), s5_authority()["changedFiles"], s5_afters()
    check, good = s5_hunk_check(), (raw, changed, afters)
    s45_judge(*[
        s45_refused(f"In check_hunk_record a class record with {what}", check, good,
                    (s5_written(value, raw), changed, afters), "MET-036 V6")
        for what, value in s5_side_changes(group).items()
    ])


def test_s5_hunk_record_refuses_other_files():
    raw, changed, afters = s5_side_raw(), s5_authority()["changedFiles"], s5_afters()
    check, good, start = s5_hunk_check(), (raw, changed, afters), "MET-036 V6"
    path = S5_NAMED[0]
    broken = {
        "a changed file less than the classes have": (raw, s45_drop(changed, (path,)), s45_drop(afters, (path,))),
        "a reverse hunk less than the words": (raw, s45_drop(changed, (path, "reverseHunks", 0)), afters),
        "None for the record": (None, changed, afters),
        "a text for the record": (raw.decode("utf-8"), changed, afters),
        "no byte for the record": (b"", changed, afters),
        "bytes that are no JSON": (raw[:-3], changed, afters),
        "a JSON list for the record": (b"[]\n", changed, afters),
        "None for the changed files": (raw, None, afters),
        "None for the slot's bytes": (raw, changed, None),
    }
    s45_judge(*[s45_refused(f"In check_hunk_record {what}", check, good, value, start)
                for what, value in broken.items()])


def s5_registry():
    """The registry's bytes, the piece that the slot put in, its place, and the brief."""
    raw = s45_kept("registry", lambda profile: profile.reviewed_bytes(profile.REGISTRY_PATH))
    older = s45_kept("older registry", lambda profile: profile._undo_this_layer(profile.REGISTRY_PATH, raw))
    briefs = s45_copy("brief", lambda profile: {profile.PACKET_BRIEF: profile.reviewed_bytes(profile.PACKET_BRIEF)})
    at = next((at for at, (new, old) in enumerate(zip(raw, older)) if new != old), len(older))
    piece = raw[at:at + len(raw) - len(older)]
    return raw, older, at, piece, briefs


def test_s5_registry_accepts_the_slot():
    raw, older, at, piece, briefs = s5_registry()
    s45_judge(
        s45_fact(older[:at] + piece + older[at:] == raw and piece != b"",
                 "The slot's registry must be the older one and one piece put in."),
        s45_accepted("In check_registry the slot's registry and brief", head().check_registry, raw, briefs),
    )


@pytest.mark.parametrize("group", ["rows", "members", "elsewhere", "brief"])
def test_s5_registry_refuses(group):
    import re

    raw, older, at, piece, briefs = s5_registry()
    check, good = head().check_registry, (raw, briefs)
    path = next(iter(briefs))

    def with_piece(new):
        return older[:at] + new + older[at:]

    def with_version(text):
        return with_piece(re.sub(rb'("?version"?\s*:\s*)1(?![0-9.])', rb"\g<1>" + text, piece))

    def other_digit(data, place):
        return data[:place] + (b"0" if data[place:place + 1] != b"0" else b"1") + data[place + 1:]

    digests = [match.start() for match in re.finditer(rb"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", older[:at])]
    if group == "rows":
        data = json.loads(raw)
        rows = data["briefs"]
        lists = {
            "the new row one place higher": s45_exchanged(rows, len(rows) - 2),
            "the new row in front": [rows[-1], *rows[:-1]],
            "another row behind the new one": [*rows, {**rows[0], "series": "MADE-UP-318/packet"}],
            "the first row lost": rows[1:],
            "two older rows exchanged": s45_exchanged(rows, 0),
            "None for the rows": None,
        }
        broken = {
            "no row for this packet": (older, briefs),
            "two rows for this packet": (with_piece(piece * 2), briefs),
            **{what: (s5_written({**data, "briefs": value}, raw), briefs) for what, value in lists.items()},
            "one more member beside the rows": (s5_written({**data, "madeUp": 1}, raw), briefs),
            "no rows": (s5_written(s45_drop(data, ("briefs",)), raw), briefs),
        }
        s45_judge(s45_fact(s5_written(data, raw) == raw, "The test must be able to write the registry again."))
    elif group == "members":
        texts = {
            "another kind": piece.replace(b"PACKET", b"REVIEW", 1),
            "another series": piece.replace(b"MET-036/packet", b"MET-036/packets", 1),
            "another path": piece.replace(path.encode("ascii"), b"docs/made-up-318.md"),
            "another digest": other_digit(piece, piece.find(s45_sha(briefs[path]).encode("ascii"))),
        }
        versions = {"true": b"true", "1.0": b"1.0", "2": b"2", "0": b"0", "a text": b'"1"'}
        broken = {
            **{f"{what} as the version": (with_version(text), briefs) for what, text in versions.items()},
            **{f"{what} in the row": (with_piece(text), briefs) for what, text in texts.items()},
        }
    elif group == "elsewhere":
        broken = {f"another digest in older row {what}": (other_digit(raw, digests[place]), briefs)
                  for what, place in {"1": 0, "in the middle": len(digests) // 2, "at the end": -1}.items()}
        broken["one byte more at the end"] = (raw + b"x", briefs)
    else:
        broken = {
            "a brief with one byte more": (raw, {path: briefs[path] + b"\n"}),
            "no brief": (raw, {}),
            "the brief under another path": (raw, {"docs/made-up-318.md": briefs[path]}),
            "None for the brief's bytes": (raw, {path: None}),
            "None for the briefs": (raw, None),
            "None for the registry": (None, briefs),
            "no byte for the registry": (b"", briefs),
            "a list for the registry": ([], briefs),
        }
    s45_judge(*[s45_refused(f"In check_registry {what}", check, good, value, S5_RIDER)
                for what, value in broken.items()])


def s5_rule_records():
    raw = s45_kept("rule of V2", lambda profile: profile.reviewed_bytes(profile.V2_RULE_PATH))
    records = s45_copy("records of V3", lambda profile: {
        path: profile.reviewed_bytes(path) for path in profile.V3_RECORDS})
    return raw, records


def s5_without_r6(refusals):
    if isinstance(refusals, dict):
        return {key: value for key, value in refusals.items() if key != "R6"}
    return [one for one in refusals if not (one == "R6" or isinstance(one, dict) and "R6" in one.values()
                                            or isinstance(one, str) and one.startswith("R6"))]


def test_s5_rule_records():
    raw, records = s5_rule_records()
    check, good, start = head().check_rule_records, (raw, records), "R6 stays listed"
    data = json.loads(raw)
    again = s5_written(data, raw)
    fewer = s5_without_r6(data["refusals"])
    s45_judge(
        s45_fact(len(records) == 3, f"There must be three records of V3; came {len(records)}."),
        s45_accepted("In check_rule_records the slot's rule and records", check, raw, records),
        s45_accepted("In check_rule_records the rule as the test writes it", check, again, records),
        s45_fact(len(fewer) == len(data["refusals"]) - 1, "The rule must list R6 once among its refusals."),
        s45_refused("In check_rule_records a rule without R6", check, good,
                    (s5_written({**data, "refusals": fewer}, raw), records), start),
        s45_refused("In check_rule_records a rule without refusals", check, good,
                    (s5_written(s45_drop(data, ("refusals",)), raw), records), start),
        s45_refused("In check_rule_records a rule with None as refusals", check, good,
                    (s5_written({**data, "refusals": None}, raw), records), start),
        *[s45_refused(f"In check_rule_records {what} in place of the rule's bytes", check, good, (value, records),
                      start) for what, value in {**S45_KINDS, "bytes that are no JSON": b"{"}.items()],
        *[s45_refused(f"In check_rule_records, among the records of V3, {what}", check, good, (raw, value), start)
          for what, value in s5_file_changes(records).items()],
    )


def test_s5_verified():
    profile, record = head(), s5_authority()
    verified = profile._verified
    products = all(s45_sha(verified(profile.PRODUCT_PATHS[name])) == record["productPackets"][name]
                   for name in S4_NAMES)
    kinds = {what: s45_outcome(verified, (path,))[0] for what, path in {
        "README.md, which exists but is not in the list,": "README.md",
        "a path that does not exist": "docs/made-up-318.md",
        "an empty path": "",
        "a product's path with a detour": "task-packets/../task-packets/IND-BANK-003C.yaml",
        "None": None,
    }.items()}
    s45_judge(
        s45_fact(products, "_verified must give the products' bytes with the digests of the authority."),
        *[s45_fact(kind == "ValueError", f"In _verified {what} must be refused by a ValueError; came {kind}.")
          for what, kind in kinds.items()],
    )


def test_s5_bound_read():
    profile, path = head(), S5_NAMED[0]
    read, digest_of = profile._bound_read, s5_authority()["changedFiles"][path]["afterSha256"]
    good = s45_sha(read(path, digest_of)) == digest_of
    kinds = {what: s45_outcome(read, (path, value))[0] for what, value in {
        "another file's digest": s45_sha(b"made up"),
        "a digest with another last digit": digest_of[:-1] + ("0" if digest_of[-1] != "0" else "1"),
        "a digest that is one digit short": digest_of[:-1],
        "64 letters that are no digits": "z" * 64,
        "an empty text for the digest": "",
        "None for the digest": None,
        "a number for the digest": 5,
    }.items()}
    s45_judge(
        s45_fact(good, "_bound_read must give the bytes that have the digest."),
        *[s45_fact(kind == "ValueError", f"In _bound_read {what} must be refused by a ValueError; came {kind}.")
          for what, kind in kinds.items()],
    )


@pytest.mark.parametrize("call", ["validate_packet_files", "validate_base_files", "validate_errata",
                                  "validate_hunk_record", "validate_registry", "validate_records"])
def test_s5_validate(call):
    s45_judge(s45_accepted(f"On the slot's own files {call}()", getattr(head(), call)))
