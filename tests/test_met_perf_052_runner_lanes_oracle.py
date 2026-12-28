"""Outside tests of the packet runner with four lanes, written from its rule and not from its code.

Each test starts the runner in a process group of its own, with made-up commands, and reads the log. A made-up command
waits ("holds") until the test opens a gate, so the tests wait for lines and not for times.
"""

from __future__ import annotations

import ast
import builtins
import hashlib
import json
import marshal
import os
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

PROGRAM = Path(__file__).resolve().parents[1] / "ci" / "run_packet_argv.py"
OFFLINE = "offline-acceptance"
PREFETCH = "prefetch-local-cache-only"
FORM = ["uv", "run", "--offline", "--frozen", "--no-sync", "python"]
STARTER = "scripts/run_validator.py"
MARK = "qzxmark"  # stands in the paths of the made-up programs and nowhere else
LIMIT = 30.0  # the last limit of every wait
SILENCE = 4.0  # a command runs so long and the log has no start line at all: the wait is given up
PAUSE = 0.4  # before a look at what must not have come; it can hide a fault, but not make a good runner fail
FIRST_FOUR = (1, 2, 3, 4)

DRIVER = """
import importlib.util, inspect, json, sys, traceback
from pathlib import Path
job = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
spec = importlib.util.spec_from_file_location("na320_program", job["program"])
program = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = program
spec.loader.exec_module(program)
report = {"codes": [], "error": None}
report["parameters"] = [[p.name, p.kind.name] for p in inspect.signature(program.run_commands).parameters.values()]
def leave(status):
    Path(job["report"]).write_text(json.dumps(report), encoding="utf-8")
    sys.exit(status)
try:
    for phase, commands in job["calls"]:
        code = program.run_commands(commands, environment=job["environment"], packet_path=Path(job["packet"]),
                                    packet_digest=job["digest"], phase=phase)
        report["codes"].append(code)
        if code != 0:
            break
except program.PacketTransportError as error:
    report["error"] = type(error).__name__
    leave(2)
except Exception as error:
    report["error"] = type(error).__name__
    traceback.print_exc()
    leave(1)
leave(report["codes"][-1])
"""

PLAY = """
import marshal, os, sys, time
KEY = os.path.basename(__file__)[:-3].rsplit("_c", 1)[1]
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PACKET = ROOT + "/packet.yaml"
NOTE = ROOT + "/notes/" + KEY
def write(fd, data):
    while data:
        data = data[os.write(fd, data):]
def add(target, data):
    fd = os.open(target, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
    write(fd, data)
    os.close(fd)
def diary(text):
    add(ROOT + "/diary.txt", (text + " " + KEY + chr(10)).encode())
def hold(name, beat=None):
    last = time.monotonic() + 60
    while not os.path.exists(ROOT + "/gates/" + name):
        if time.monotonic() > last:
            os._exit(99)
        if beat:
            add(beat, b".")
        time.sleep(0.02)
def swap(target, data, mode):
    add(NOTE + ".part", data)
    os.chmod(NOTE + ".part", mode)
    os.replace(NOTE + ".part", target)
def note():
    files = [[s.st_dev, s.st_ino, s.st_nlink, s.st_mode >> 12 == 8] for s in (os.fstat(1), os.fstat(2))]
    swap(NOTE + ".note", repr({"group": os.getpgrp(), "session": os.getsid(0), "files": files}).encode(), 0o644)
def packet(what):
    if what == "add":
        add(PACKET, b"# one more line" + bytes([10]))
    elif what == "same":
        with open(PACKET, "rb") as stream:
            swap(PACKET, stream.read(), 0o644)
    elif what == "gone":
        os.rename(PACKET, PACKET + ".moved")
    elif what == "closed":
        os.chmod(PACKET, 0)
def tool(what):
    if what == "gone":
        os.rename(PLAN["uv"], ROOT + "/uv.moved")
    elif what == "mode":
        swap(PLAN["uv"], b"exit 0", 0o644)
    elif what == "garbage":
        swap(PLAN["uv"], bytes([1, 2, 3, 4]) * 20, 0o755)
def child(text):
    if os.fork():
        return
    diary("child-begin")
    hold("child-say")
    write(1, text.encode())
    diary("child-said")
    hold("child-stop")
    os._exit(0)
def trap():
    import signal
    for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(number, lambda *_: diary("signal"))
with open(ROOT + "/plan.bin", "rb") as stream:
    PLAN = marshal.load(stream)
diary("begin")
code = 0
for step, *values in PLAN["plays"][int(KEY)]:
    if step == "say":
        write(1, values[0].encode("latin-1"))
    elif step == "error":
        write(2, values[0].encode("latin-1"))
    elif step == "big":
        write(1, (values[0] * values[1]).encode("latin-1"))
    elif step == "sleep":
        time.sleep(values[0])
    elif step == "beat":
        hold(values[0], NOTE + ".beat")
    elif step == "exit":
        code = values[0]
    elif step == "signal":
        diary("finish")
        os.kill(os.getpid(), values[0])
        time.sleep(30)
    else:
        {"hold": hold, "note": note, "packet": packet, "tool": tool, "child": child, "trap": trap,
         "diary": diary}[step](*values)
diary("finish")
sys.exit(code)
"""

NUMBER = r"\d+(?:\.\d+)?"
KINDS = {
    "start": re.compile(r"start: (\d+) (lane \d+|alone)"),
    "argv": re.compile(r"argv: (\[.*\])"),
    "end": re.compile(rf"end: (\d+) exit (-?\d+) seconds ({NUMBER}) cpu ({NUMBER})(?: bytes (\d+))?"),
    "refused": re.compile(r"refused: (\d+) ([A-Za-z]+)"),
    "stopped": re.compile(
        r"stopped: ((?:\d+ ended -?\d+(?:, \d+ ended -?\d+)*|[A-Za-z]+); (?:not run: \d+ to \d+|none left out))"
    ),
}


def lane(number: int) -> list[str]:
    return [*FORM, f"scripts/validate_c{number}.py"]


def alone(number: int) -> list[str]:
    return [*FORM, f"scripts/alone_c{number}.py"]


def listed(shape: str) -> list[list[str]]:
    return [lane(number) if kind == "L" else alone(number) for number, kind in enumerate(shape, 1)]


def line_of(number: int) -> str:
    return f"line of {number}\n"


class Run:
    """One run of the runner in a process group of its own; it ends that group when the test is over."""

    def __init__(self, root, case, rule, commands, plays=None, *, phase=OFFLINE, calls=None, quiet=False, pipe=False,
                 extra=None, words=()):
        self.root, self.case, self.rule, self.phase = root, case, rule, phase
        self.commands = listed(commands) if isinstance(commands, str) else commands
        self.calls = calls or [(phase, self.commands)]
        self.mask = b""
        for name in ("gates", "notes", "tmpdir", "folder/scripts", f"bin-{MARK}"):
            (root / name).mkdir(parents=True)
        self.uv = root / f"bin-{MARK}" / "uv"
        body = "exit 0\n" if quiet else (
            'while [ $# -gt 0 ] && [ "$1" != python ]; do shift; done\n'
            f'[ $# -gt 0 ] || exit 0\nshift\nexec "{sys.executable}" "$@"\n'
        )
        # "uv run ..." is "sh run ...": the shell reads the file "run". A new program file for each test would cost a
        # look of macOS at it, about a fifth of a second each.
        self.uv.symlink_to("/bin/sh")
        for name in ("run", "tool"):
            (root / "folder" / name).write_text(body, encoding="utf-8")
        amount = max(len(commands) for _, commands in self.calls)
        table = {number: [["say", line_of(number)]] for number in range(1, amount + 1)}
        table.update(plays or {})
        (root / "plan.bin").write_bytes(marshal.dumps({"uv": str(self.uv), "plays": table}))
        scripts = root / "folder" / "scripts"
        for number in range(1, amount + 1):
            for name in ("validate", "alone"):
                (scripts / f"{name}_c{number}.py").write_text(PLAY, encoding="utf-8")
        (scripts / "run_validator.py").write_text(
            'import runpy, sys\nrunpy.run_path(sys.argv[1], run_name="__main__")\n', encoding="utf-8"
        )
        packet = root / "packet.yaml"
        packet.write_bytes(b"made-up: packet\n")
        environment = {"PATH": str(self.uv.parent), "TMPDIR": str(root / "tmpdir"), "PYTHONDONTWRITEBYTECODE": "1"}
        environment.update(extra or {})
        job = {
            "program": str(PROGRAM), "calls": self.calls, "environment": environment, "packet": str(packet),
            "digest": hashlib.sha256(packet.read_bytes()).hexdigest(), "report": str(root / "report.json"),
        }
        (root / "job.json").write_text(json.dumps(job), encoding="utf-8")
        (root / "driver.py").write_text(DRIVER, encoding="utf-8")
        self.log = root / "log.txt"
        self.piped = bytearray()
        self.reader = None
        self.quiet_since = None
        with open(self.log, "wb") as out, open(root / "errors.txt", "wb") as errors:
            self.process = subprocess.Popen(
                [sys.executable, "-I", "-B", str(root / "driver.py"), str(root / "job.json"), *words],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE if pipe else out, stderr=errors,
                cwd=root / "folder", env={**environment, "PATH": "/usr/bin:/bin"}, start_new_session=True,
            )
        self.group = self.process.pid
        try:
            (root / "group.txt").write_text(str(self.group), encoding="utf-8")
            if pipe:
                self.reader = threading.Thread(target=self._drain, daemon=True)
                self.reader.start()
        except BaseException:
            self.kill()
            raise

    def _drain(self):
        while data := os.read(self.process.stdout.fileno(), 65536):
            self.piped += data

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.kill()
        if self.reader:
            self.reader.join(5)
            self.process.stdout.close()

    def kill(self):
        """End the group that this test made, by its number, and wait until it is empty."""
        for number in (signal.SIGKILL, 0):
            last = time.monotonic() + 10
            while True:
                try:
                    os.killpg(self.group, number)
                except (ProcessLookupError, PermissionError):
                    break
                finally:
                    self.process.poll()
                if number or time.monotonic() > last:
                    break
                time.sleep(0.02)
        self.process.wait(10)

    def group_lives(self):
        try:
            os.killpg(self.group, 0)
        except (ProcessLookupError, PermissionError):
            return False
        return True

    # What came.

    def raw(self):
        data = bytes(self.piped) if self.reader else self.log.read_bytes()
        return data.replace(self.mask, b"", 1) if self.mask else data

    def events(self):
        """The runner's own whole lines, in order: (kind, number or None, groups, phase)."""
        found = []
        for line in self.raw().split(b"\n")[:-1]:
            if not line.startswith((OFFLINE.encode(), PREFETCH.encode())):
                continue
            phase, _, rest = line.decode("latin-1").partition(" ")
            for kind, form in KINDS.items():
                if match := form.fullmatch(rest):
                    number = int(match[1]) if kind in ("start", "end", "refused") else None
                    found.append((kind, number, match.groups(), phase))
                    break
            else:
                found.append(("unknown", None, (rest,), phase))
        return found

    def starts(self):
        return [(number, groups[1]) for kind, number, groups, _ in self.events() if kind == "start"]

    def ends(self):
        return [(number, int(groups[1])) for kind, number, groups, _ in self.events() if kind == "end"]

    def refusals(self):
        return [(number, groups[1]) for kind, number, groups, _ in self.events() if kind == "refused"]

    def stops(self):
        return [groups[0] for kind, _, groups, _ in self.events() if kind == "stopped"]

    def counted(self, number):
        return next((groups[4] for kind, n, groups, _ in self.events() if kind == "end" and n == number), None)

    def before(self, first, second):
        """Both lines are there, and the first stands before the second; each is (kind, number)."""
        order = [event[:2] for event in self.events()]
        return first in order and second in order and order.index(first) < order.index(second)

    def argv_line(self, number):
        words = json.dumps(self.commands[number - 1], separators=(",", ":"))
        return f"{self.phase} argv: {words}\n".encode()

    def argv_order(self):
        """The numbers of the argv lines, in the order of the log."""
        lines = [line + b"\n" for line in self.raw().split(b"\n") if line.startswith(f"{self.phase} argv:".encode())]
        known = {self.argv_line(number): number for number in range(1, len(self.commands) + 1)}
        return [known.get(line, 0) for line in lines]

    def output(self, number):
        """What stands between the argv line and the end line of a command, or None."""
        data, head = self.raw(), self.argv_line(number)
        at = data.find(head)
        stop = data.find(f"{self.phase} end: {number} exit ".encode(), at)
        return None if at < 0 or stop < 0 else data[at + len(head) : stop]

    def diary(self):
        book = self.root / "diary.txt"
        lines = book.read_text(encoding="utf-8").split("\n")[:-1] if book.exists() else []
        return [(word, int(number)) for word, number in (line.split() for line in lines)]

    def begun(self):
        return sorted(number for word, number in self.diary() if word == "begin")

    def note(self, number):
        return ast.literal_eval((self.root / "notes" / f"{number}.note").read_text(encoding="utf-8"))

    def report(self):
        book = self.root / "report.json"
        return json.loads(book.read_text(encoding="utf-8")) if book.exists() else {}

    # What is asked.

    def need(self, truth, what):
        if truth:
            return
        lines = [(kind, *groups) for kind, _, groups, _ in self.events() if kind != "argv"]
        own = [" ".join(str(part) for part in line) for line in lines]
        came = f"{' / '.join(own)[-900:] or 'no line but argv lines'}; argv lines of {self.argv_order()}"
        state = f"status {self.process.poll()}, call {self.report().get('codes')} {self.report().get('error')}"
        pytest.fail(f"{self.case}: {self.rule} Wanted: {what}. Came: {came}; {state}.", pytrace=False)

    def wait(self, check, what, lines=True):
        last = time.monotonic() + LIMIT
        while True:
            over = self.process.poll() is not None
            if over and self.reader:
                self.reader.join(1)
            if check():
                return
            self.need(not over, f"{what}, but the runner had ended")
            now = time.monotonic()
            self.need(now < last, f"{what} within {LIMIT:.0f} s")
            if lines and self.diary() and not self.starts():
                self.quiet_since = self.quiet_since or now
                self.need(now < self.quiet_since + SILENCE, f"{what}; a command runs and no start line is there")
            time.sleep(0.02)

    def free(self, *gates):
        for gate in gates:
            (self.root / "gates" / gate).touch()

    def running(self, *numbers):
        for number in numbers:
            self.wait(lambda: number in [n for n, _ in self.starts()], f"the start line of {number}")
            self.wait(lambda: ("begin", number) in self.diary(), f"command {number} runs")

    def written(self, word, *numbers):
        for number in numbers:
            self.wait(lambda: (word, number) in self.diary(), f"'{word} {number}' from the made-up command")

    def ended(self, number, code):
        self.wait(lambda: number in [n for n, _ in self.ends()], f"at once the end line of {number}")
        self.need((number, code) in self.ends(), f"exit {code} for {number}")

    def refused(self, number, kind):
        self.wait(
            lambda: any(event[0] in ("refused", "unknown") for event in self.events()),
            f"at once 'refused: {number} {kind}'",
        )
        self.need(self.refusals() == [(number, kind)], f"'refused: {number} {kind}' and nothing more in the line")

    def usual(self):
        """What holds in every run."""
        events = self.events()
        kinds = [event[0] for event in events]
        others = [event[2] for event in events if event[0] == "unknown"]
        self.need(not others, f"only the five kinds of lines, not {others}")
        self.need(kinds.count("refused") <= 1, "at most one refused line")
        self.need(kinds.count("stopped") <= 1, "at most one stopped line")
        self.need("stopped" not in kinds[:-1], "nothing of the runner after the stopped line")
        for _, kind in self.refusals():
            known = getattr(builtins, kind, None)
            closed = kind in ("PacketChanged", "SystemExit") or (isinstance(known, type) and issubclass(known, OSError))
            self.need(closed, f"a kind of the closed list, not {kind}")

    def finish(self, status):
        self.wait(lambda: self.process.poll() is not None, "the end of the run", lines=False)
        if self.reader:
            self.reader.join(5)
        self.usual()
        self.need(self.process.returncode == status, f"the exit status {status}")

    def waits(self):
        """The runner is still there, some time later, and has not said that it stopped."""
        time.sleep(PAUSE)
        self.need(self.process.poll() is None, "a runner that still waits")
        self.need(not self.stops(), "no stopped line")
        self.usual()

    def not_begun(self, *numbers):
        there = set(self.begun()) | {number for number, _ in self.starts()}
        self.need(not there & set(numbers), f"no start of any of {numbers}")


def held(number, gate, *steps):
    """Begin, wait for the gate, write the line of this number, then the steps."""
    return [["hold", gate], ["say", line_of(number)], *steps]


# S1. Which command goes into a lane, and when it starts.

NAMES = ["a", "7", "_", "a1_b2", "0_", "abcdefghijklmnopqrstuvwxyz_0123456789"]
TARGET = "scripts/validate_a.py"
NEAR_SCRIPTS = [
    "scripts/validate_.py", "scripts/validate.py", "scripts/validate_A.py", "scripts/validate_aB.py",
    "scripts/validate_a-b.py", "scripts/validate_a.b.py", "scripts/validate_a b.py", "scripts/validate_a/b.py",
    "scripts/validate_a_py", "scripts/validate_axpy", "scripts/validate_a.pyc", "scripts/validate_a.PY",
    "scripts/validate_a", "scripts/validate_a.py\n", "scripts/validate_a.py ", " scripts/validate_a.py",
    "./scripts/validate_a.py", "/scripts/validate_a.py", "xscripts/validate_a.py", "scripts//validate_a.py",
    "scripts/sub/validate_a.py", "scripts/../scripts/validate_a.py", "Scripts/validate_a.py",
    "scripts/Validate_a.py", "scripts/xvalidate_a.py", "ci/validate_a.py", "scripts/validate_\u00e4.py",
    "scripts/validate_\u0663.py", "scripts/validate_\uff11.py",
]
NEAR_FORMS = [
    "uv run --frozen --no-sync python", "uv run --offline --no-sync python", "uv run --offline --frozen python",
    "uv run --frozen --offline --no-sync python", "uv run --offline --offline --frozen --no-sync python",
    "uv run --offline=true --frozen --no-sync python", "uv run --offline --frozen python --no-sync",
    "uv run --offline --frozen --no-sync python3", "uv run --offline --frozen --no-sync python3.12",
    "uv run --offline --frozen --no-sync Python", "uv run --offline --frozen --no-sync python -u",
    "uv run --offline --frozen --no-sync python -m", "uv tool run --offline --frozen --no-sync python",
    "uv run --quiet --offline --frozen --no-sync python",
]
NEAR_STARTERS = [
    [STARTER], [STARTER, STARTER, TARGET], [TARGET, STARTER], [f"./{STARTER}", TARGET], ["run_validator.py", TARGET],
    ["ci/run_validator.py", TARGET], ["scripts/run_validators.py", TARGET], [f"{STARTER}\n", TARGET],
    ["-u", STARTER, TARGET], [STARTER, "--", TARGET], [STARTER, "scripts/zero_bill_scan.py", "."],
]


def all_in_lanes(run):
    run.finish(0)
    wrong = [run.commands[n - 1] for n, where in run.starts() if where == "alone"]
    run.need(not wrong, f"a lane for {wrong}")
    run.need([n for n, _ in run.starts()] == list(range(1, len(run.commands) + 1)), "a start line for each command")


def all_alone(run):
    run.finish(0)
    wrong = [run.commands[n - 1][1:] for n, where in run.starts() if where != "alone"]
    run.need(not wrong, f"'alone' for {wrong}")
    run.need([n for n, _ in run.starts()] == list(range(1, len(run.commands) + 1)), "a start line for each command")


def test_s1_01_first_closed_form(tmp_path):
    commands = [[*FORM, f"scripts/validate_{name}.py"] for name in NAMES]
    with Run(tmp_path, "S1-01", "The first closed form goes into a lane.", commands, quiet=True) as run:
        all_in_lanes(run)


def test_s1_02_second_closed_form(tmp_path):
    commands = [[*FORM, STARTER, f"scripts/validate_{name}.py"] for name in NAMES]
    commands[2:2] = [[*FORM, "scripts/validate_first.py"]]
    with Run(tmp_path, "S1-02", "The form with the starter goes into a lane.", commands, quiet=True) as run:
        all_in_lanes(run)


def test_s1_03_near_misses_of_script(tmp_path):
    commands = [[*FORM, *before, script] for script in NEAR_SCRIPTS for before in ([], [STARTER])]
    with Run(tmp_path, "S1-03", "Only scripts/validate_NAME.py has a lane.", commands, quiet=True) as run:
        all_alone(run)


def test_s1_04_near_misses_before_script(tmp_path):
    commands = [[*form.split(), TARGET] for form in NEAR_FORMS]
    commands.append([str(tmp_path / f"bin-{MARK}" / "uv"), *FORM[1:], TARGET])
    commands.append([*FORM[:5], "", "python", TARGET])
    commands.append(["uv", "run", "--offline --frozen", "--no-sync", "python", TARGET])
    with Run(tmp_path, "S1-04", "The form is compared word for word.", commands, quiet=True) as run:
        all_alone(run)


def test_s1_05_something_follows(tmp_path):
    commands = [
        [*FORM, *before, TARGET, word]
        for word in (".", "--check", "", "scripts/validate_b.py", "--") for before in ([], [STARTER])
    ]
    with Run(tmp_path, "S1-05", "Nothing may follow SCRIPT.", commands, quiet=True) as run:
        all_alone(run)


def test_s1_06_near_misses_of_the_starter(tmp_path):
    commands = [[*FORM, *rest] for rest in NEAR_STARTERS]
    with Run(tmp_path, "S1-06", "The starter stands once, directly before SCRIPT.", commands, quiet=True) as run:
        all_alone(run)


def test_s1_07_the_three_named_ones(tmp_path):
    commands = [
        [*FORM, "ci/measure_yaml_parsing.py"], lane(2), lane(3),
        [*FORM, "-m", "pytest", "tests", "ci/test_offline_runner.py", "ci/test_warm_snapshot.py"],
        [*FORM, "scripts/zero_bill_scan.py", "."],
    ]
    with Run(tmp_path, "S1-07", "The three named commands run alone.", commands, quiet=True) as run:
        run.finish(0)
        run.need([n for n, where in run.starts() if where == "alone"] == [1, 4, 5], "1, 4 and 5 alone")
        run.need(len(run.starts()) == 5, "2 and 3 in lanes")


def test_s1_08_near_miss_is_alone_in_fact(tmp_path):
    commands = [lane(1), lane(2), [*lane(3), "."], lane(4), lane(5)]
    plays = {number: [["sleep", 0.15]] for number in range(1, 6)}
    with Run(tmp_path, "S1-08", "Nothing runs beside a command that runs alone.", commands, plays) as run:
        run.finish(0)
        run.need((3, "alone") in run.starts(), "'start: 3 alone'")
        book = run.diary()
        run.need(len(book) == 10, f"five that begin and finish, not {book}")
        first, last = book.index(("begin", 3)), book.index(("finish", 3))
        run.need(last == first + 1, f"nobody between begin and finish of 3 in {book}")
        run.need({n for word, n in book[:first] if word == "finish"} == {1, 2}, f"1 and 2 ended before 3 in {book}")


def test_s1_09_starts_follow_the_packet(tmp_path):
    plays = {number: [["sleep", (number * 7 % 5) / 20]] for number in range(1, 13)}
    with Run(tmp_path, "S1-09", "The starts follow the packet's order.", "LLLLLLALLALL", plays) as run:
        run.finish(0)
        run.need([n for n, _ in run.starts()] == list(range(1, 13)), "start lines 1 to 12 in this order")
        run.need([n for n, where in run.starts() if where == "alone"] == [7, 10], "only 7 and 10 alone")


def four_and_the_fifth(run):
    run.running(1, 2, 3, 4)
    time.sleep(PAUSE)
    run.not_begun(5, 6)
    run.free("two")
    run.running(5)
    run.need(sorted(n for word, n in run.diary() if word == "finish" and n < 5) == [2], "1, 3, 4 still run beside 5")
    run.free("rest")
    run.finish(0)
    run.need({n for _, n in run.diary()[:4]} == {1, 2, 3, 4}, "four that begin before one of them ends")


FOUR = {1: held(1, "rest"), 2: held(2, "two"), 3: held(3, "rest"), 4: held(4, "rest"), 5: held(5, "rest")}


def test_s1_10_four_run_and_the_fifth_waits(tmp_path):
    with Run(tmp_path, "S1-10", "Four run together and a fifth waits for a free lane.", "LLLLLL", FOUR) as run:
        four_and_the_fifth(run)


def test_s1_11_never_more_than_four(tmp_path):
    plays = {number: [["sleep", (number * 7 % 5) / 15]] for number in range(5, 15)}
    plays.update({number: held(number, "all") for number in FIRST_FOUR})
    with Run(tmp_path, "S1-11", "At most four run at one time.", "L" * 14, plays) as run:
        run.running(1, 2, 3, 4)
        run.free("all")
        run.finish(0)
        now = most = 0
        for word, _ in run.diary():
            now += 1 if word == "begin" else -1
            most = max(most, now)
        run.need(most == 4, f"four at the most, not {most}")


def test_s1_12_free_lane_is_used_at_once(tmp_path):
    rule = "A free lane is used at once, also while an earlier command still runs."
    with Run(tmp_path, "S1-12", rule, "L" * 8, {1: held(1, "one")}) as run:
        run.running(*range(1, 9))
        run.written("finish", *range(2, 9))
        time.sleep(PAUSE)
        run.need(run.ends() == [], "no end line while 1 runs and nothing has failed")
        run.free("one")
        run.finish(0)
        run.need(run.ends() == [(number, 0) for number in range(1, 9)], "end lines 1 to 8 in this order")


def test_s1_13_alone_waits_for_all_before_it(tmp_path):
    rule = "A command alone starts when all before it have ended and are printed."
    with Run(tmp_path, "S1-13", rule, "LLLA", {2: held(2, "two")}) as run:
        run.running(1, 2, 3)
        run.ended(1, 0)
        run.written("finish", 3)
        time.sleep(PAUSE)
        run.not_begun(4)
        run.free("two")
        run.finish(0)
        run.need((4, "alone") in run.starts(), "'start: 4 alone'")
        run.need(all(run.before(("end", n), ("start", 4)) for n in (1, 2, 3)), "1, 2, 3 printed before 4 starts")
        run.need(run.diary()[-2:] == [("begin", 4), ("finish", 4)], "4 begins after the others have ended")


def test_s1_14_nobody_overtakes(tmp_path):
    rule = "The next command is always the next in the packet, also if it has to wait."
    with Run(tmp_path, "S1-14", rule, "LALL", {1: held(1, "one")}) as run:
        run.running(1)
        time.sleep(PAUSE)
        run.not_begun(2, 3, 4)
        run.free("one")
        run.finish(0)
        run.need(run.before(("end", 1), ("start", 2)), "'start: 2' after 'end: 1'")
        run.need([n for n, _ in run.starts()] == [1, 2, 3, 4], "starts 1, 2, 3, 4")
        book = run.diary()
        run.need(len(book) == 8, f"four that begin and finish, not {book}")
        run.need(book.index(("finish", 2)) < min(book.index(("begin", 3)), book.index(("begin", 4))), "3, 4 after 2")


def test_s1_15_nothing_beside_alone(tmp_path):
    with Run(tmp_path, "S1-15", "Nothing starts beside a command alone.", "ALLLL", {1: held(1, "one")}) as run:
        run.running(1)
        time.sleep(PAUSE)
        run.not_begun(2, 3, 4, 5)
        run.free("one")
        run.finish(0)
        run.need([where == "alone" for _, where in run.starts()] == [True, False, False, False, False], "1 alone")
        run.need(run.before(("end", 1), ("start", 2)), "'start: 2' after 'end: 1'")


def test_s1_16_several_alone(tmp_path):
    plays = {number: [["sleep", 0.1]] for number in (1, 2, 3)}
    with Run(tmp_path, "S1-16", "Commands alone run one after the other.", "AAA", plays) as run:
        run.finish(0)
        run.need(run.diary() == [(word, n) for n in (1, 2, 3) for word in ("begin", "finish")], "one after the other")
        order = [event[:2] for event in run.events() if event[0] in ("start", "end")]
        run.need(order == [(kind, n) for n in (1, 2, 3) for kind in ("start", "end")], "start and end in turn")


@pytest.mark.parametrize("number", ["1", "9"])
def test_s1_17_no_variable_changes_the_four(tmp_path, number):
    names = ["LANES", "lanes", "RUNNER_LANES", "OFFLINE_LANES", "PACKET_LANES", "HARNESS_LANES", "MAX_LANES", "JOBS",
             "WORKERS", "PYTHON_CPU_COUNT", "PYTEST_XDIST_AUTO_NUM_WORKERS"]
    extra = dict.fromkeys(names, number)
    with Run(tmp_path, "S1-17", "No variable changes the four lanes.", "LLLLLL", FOUR, extra=extra) as run:
        four_and_the_fifth(run)


def test_s1_18_no_argument_changes_the_four(tmp_path):
    words = ["--lanes=9", "--lanes", "9", "-j9"]
    with Run(tmp_path, "S1-18", "No argument changes the four lanes.", "LLLLLL", FOUR, words=words) as run:
        four_and_the_fifth(run)
        wanted = [["commands", "POSITIONAL_OR_KEYWORD"]]
        wanted += [[name, "KEYWORD_ONLY"] for name in ("environment", "packet_path", "packet_digest", "phase")]
        run.need(run.report()["parameters"] == wanted, f"the call as today, not {run.report()['parameters']}")


def test_s1_19_prefetch_runs_alone(tmp_path):
    commands = [
        ["uv", "run", "--frozen", "python", "scripts/alone_c1.py"], ["uv", "run", "python", "scripts/alone_c2.py"],
        [sys.executable, "scripts/alone_c3.py"],
    ]
    plays = {number: [["sleep", 0.1]] for number in (1, 2, 3)}
    with Run(tmp_path, "S1-19", "Prefetch commands run alone.", commands, plays, phase=PREFETCH) as run:
        run.finish(0)
        run.need(run.starts() == [(1, "alone"), (2, "alone"), (3, "alone")], "three times 'alone'")
        run.need({event[3] for event in run.events()} == {PREFETCH}, f"only lines that begin with {PREFETCH}")
        run.need(run.diary() == [(word, n) for n in (1, 2, 3) for word in ("begin", "finish")], "one after the other")


def test_s1_20_lanes_of_running_commands_differ(tmp_path):
    plays = {1: held(1, "one"), **{number: held(number, "all") for number in (2, 3, 4)}}
    with Run(tmp_path, "S1-20", "Commands that run together have different lanes.", "L" * 14, plays) as run:
        run.running(1, 2, 3, 4)
        run.need(len({where for _, where in run.starts()[:4]}) == 4, "four different lanes")
        run.free("all")
        run.written("finish", 14)
        first, later = run.starts()[0][1], [where for _, where in run.starts()[1:]]
        run.need(first not in later, f"nobody else in '{first}' while 1 runs in it")
        run.free("one")
        run.finish(0)
        run.need(len({where for _, where in run.starts()}) == 4, "four lanes in the whole run")


@pytest.mark.parametrize("shape", ["L", "A", "LL"])
def test_s1_21_short_lists(tmp_path, shape):
    with Run(tmp_path, "S1-21", "Exit 0 if every command has started, ended with 0 and been printed.", shape) as run:
        run.finish(0)
        numbers = list(range(1, len(shape) + 1))
        run.need([n for n, _ in run.starts()] == numbers, "a start line for each")
        run.need(run.ends() == [(n, 0) for n in numbers] and not run.stops(), "an end line for each, no stopped line")


# S2. When something fails or hangs.


def broken(number, gate="fail", code=7):
    return held(number, gate, ["exit", code])


def one_fails(failing, code=7, others="rest"):
    plays = {number: held(number, others) for number in FIRST_FOUR}
    plays[failing] = broken(failing, code=code)
    return plays


@pytest.mark.parametrize("failing", FIRST_FOUR)
def test_s2_01_failure_in_each_lane(tmp_path, failing):
    rule = "After a failure nothing new starts, and the failed one is printed at once."
    with Run(tmp_path, "S2-01", rule, "LLLLLLA", one_fails(failing)) as run:
        run.running(1, 2, 3, 4)
        run.free("fail")
        run.ended(failing, 7)
        run.need(run.output(failing) == line_of(failing).encode(), "argv line, output and end line of the failed one")
        run.need(run.ends() == [(failing, 7)], "only this end line while the others run")
        run.free("rest")
        run.finish(7)
        run.not_begun(5, 6, 7)
        run.need(sorted(run.ends()) == [(n, 7 if n == failing else 0) for n in FIRST_FOUR], "the others end with 0")
        run.need(run.stops() == [f"{failing} ended 7; not run: 5 to 7"], "the stopped line with 5 to 7")


def test_s2_02_the_others_are_not_ended(tmp_path):
    plays = {n: [["trap"], *held(n, "rest", ["sleep", 0.5], ["say", "whole\n"])] for n in FIRST_FOUR}
    plays[2] = broken(2)
    with Run(tmp_path, "S2-02", "The others run to their end; the runner never kills.", "LLLLLLA", plays) as run:
        run.running(1, 2, 3, 4)
        run.free("fail")
        run.ended(2, 7)
        run.free("rest")
        run.finish(7)
        run.need(not [n for word, n in run.diary() if word == "signal"], "no signal to a running command")
        whole = [run.output(n) == (line_of(n) + "whole\n").encode() for n in (1, 3, 4)]
        run.need(all(whole) and sorted(run.ends())[2:] == [(3, 0), (4, 0)], "1, 3, 4 whole and with exit 0")


def test_s2_03_failure_further_down(tmp_path):
    plays = {6: broken(6, code=3), **{n: held(n, "rest") for n in (7, 8, 9)}}
    rule = "After a failure further down nothing new starts either."
    with Run(tmp_path, "S2-03", rule, "LLLLLLLLLAA", plays) as run:
        run.running(6, 7, 8, 9)
        run.free("fail")
        run.ended(6, 3)
        run.free("rest")
        run.finish(3)
        run.need(sorted(run.ends()) == [(n, 3 if n == 6 else 0) for n in range(1, 10)], "end lines 1 to 9")
        run.need(run.stops() == ["6 ended 3; not run: 10 to 11"], "'6 ended 3; not run: 10 to 11'")
        run.not_begun(10, 11)


def test_s2_04_none_left_out(tmp_path):
    with Run(tmp_path, "S2-04", "If all had started, none is left out.", "LLLL", one_fails(3, code=4)) as run:
        run.running(1, 2, 3, 4)
        run.free("fail", "rest")
        run.finish(4)
        run.need(run.stops() == ["3 ended 4; none left out"], "'3 ended 4; none left out'")


def test_s2_05_two_fail(tmp_path):
    plays = one_fails(3, code=9)
    plays[2] = broken(2, "second", 5)
    rule = "Each failed one is printed at once and named; the exit code is that of the first in the packet."
    with Run(tmp_path, "S2-05", rule, "LLLLLLA", plays) as run:
        run.running(1, 2, 3, 4)
        run.free("fail")
        run.ended(3, 9)
        run.free("second")
        run.ended(2, 5)
        run.need(run.output(3) == b"line of 3\n" and run.output(2) == b"line of 2\n", "both with their output")
        run.free("rest")
        run.finish(5)
        names, _, rest = (run.stops() or [""])[0].partition("; ")
        run.need(sorted(names.split(", ")) == ["2 ended 5", "3 ended 9"], "'2 ended 5' and '3 ended 9'")
        run.need(rest == "not run: 5 to 7", "'not run: 5 to 7'")


def test_s2_06_all_four_fail(tmp_path):
    plays = {number: broken(number, f"gate{number}", 10 + number) for number in FIRST_FOUR}
    rule = "All that failed are named; the exit code is that of the first in the packet."
    with Run(tmp_path, "S2-06", rule, "LLLLLL", plays) as run:
        run.running(1, 2, 3, 4)
        for number in (4, 3, 2, 1):
            run.free(f"gate{number}")
            run.ended(number, 10 + number)
        run.finish(11)
        names, _, rest = (run.stops() or [""])[0].partition("; ")
        run.need(sorted(names.split(", ")) == [f"{n} ended {10 + n}" for n in FIRST_FOUR], "all four in the line")
        run.need(rest == "not run: 5 to 6", "'not run: 5 to 6'")


@pytest.mark.parametrize(("number", "status"), [(9, 247), (15, 241)])
def test_s2_07_ended_by_a_signal(tmp_path, number, status):
    plays = {n: held(n, "rest") for n in FIRST_FOUR}
    plays[2] = [["hold", "fail"], ["signal", number]]
    rule = f"A command ended by signal {number} has the code -{number}."
    with Run(tmp_path, "S2-07", rule, "LLLLLL", plays) as run:
        run.running(1, 2, 3, 4)
        run.free("fail")
        run.ended(2, -number)
        run.free("rest")
        run.finish(status)
        run.need(run.stops() == [f"2 ended -{number}; not run: 5 to 6"], f"'2 ended -{number}'")
        run.need(run.report()["codes"] == [-number], f"-{number} from the call")


HANG = {3: held(3, "hang")}


def test_s2_08_hang_without_a_failure(tmp_path):
    rule = "Beside a hang the lanes go on, nothing behind it is printed, and the suite does not start."
    with Run(tmp_path, "S2-08", rule, "LLLLLLLLAA", HANG) as run:
        run.running(*range(1, 9))
        run.written("finish", 4, 5, 6, 7, 8)
        run.ended(2, 0)
        run.waits()
        run.need(run.ends() == [(1, 0), (2, 0)], "3 as the first number without an end line")
        run.need(not run.refusals(), "no refused line")
        run.not_begun(9, 10)


def test_s2_09_the_hang_ends_after_all(tmp_path):
    rule = "In a run that passes all is printed in the packet's order."
    with Run(tmp_path, "S2-09", rule, "LLLLLLLLAA", HANG) as run:
        run.running(*range(1, 9))
        run.written("finish", 8)
        run.free("hang")
        run.finish(0)
        run.need(run.ends() == [(n, 0) for n in range(1, 11)], "end lines 1 to 10 in this order")
        run.need(run.argv_order() == list(range(1, 11)) and not run.stops(), "argv lines 1 to 10 in this order")


def fails_beside_a_hang(run, hanging, failing):
    others = [n for n in FIRST_FOUR if n not in (hanging, failing)]
    run.running(1, 2, 3, 4)
    run.free("fail")
    run.ended(failing, 7)
    run.need(run.output(failing) == line_of(failing).encode(), "the output of the failed one")
    run.free("rest")
    for number in others:
        run.ended(number, 0)
    run.waits()
    run.need(hanging not in [n for n, _ in run.ends()], f"no end line of {hanging}")
    run.not_begun(5, 6, 7)


@pytest.mark.parametrize(("case", "hanging", "failing"), [("S2-10", 1, 3), ("S2-11", 4, 1)], ids=["s2_10", "s2_11"])
def test_s2_10_and_s2_11_failure_beside_a_hang(tmp_path, case, hanging, failing):
    plays = {**one_fails(failing), hanging: held(hanging, "hang")}
    rule = "Beside a hang a failure is printed at once, nothing new starts and the runner waits."
    with Run(tmp_path, case, rule, "LLLLLLA", plays) as run:
        fails_beside_a_hang(run, hanging, failing)


def test_s2_12_the_hang_beside_a_failure_ends(tmp_path):
    plays = {**one_fails(3), 1: held(1, "hang")}
    rule = "When the last one has ended, the stopped line comes."
    with Run(tmp_path, "S2-12", rule, "LLLLLLA", plays) as run:
        run.running(1, 2, 3, 4)
        run.free("fail")
        run.ended(3, 7)
        run.free("rest", "hang")
        run.finish(7)
        run.need(sorted(run.ends()) == [(1, 0), (2, 0), (3, 7), (4, 0)], "the end lines of 1 to 4, each once")
        run.need(run.stops() == ["3 ended 7; not run: 5 to 7"], "'3 ended 7; not run: 5 to 7'")


START_ERRORS = [("gone", "FileNotFoundError"), ("mode", "PermissionError"), ("garbage", "OSError")]


def no_start(what="gone", **others):
    plays = {number: held(number, "rest") for number in FIRST_FOUR}
    plays[1] = held(1, "break", ["tool", what])
    plays.update({int(name[1:]): steps for name, steps in others.items()})
    return plays


@pytest.mark.parametrize(("what", "kind"), START_ERRORS)
def test_s2_13_a_start_in_a_lane_fails(tmp_path, what, kind):
    rule = "A failed start is said at once, nothing new starts, and the error comes when the others have ended."
    with Run(tmp_path, "S2-13", rule, "LLLLLLA", no_start(what)) as run:
        run.running(1, 2, 3, 4)
        run.free("break")
        run.refused(5, kind)
        run.need(5 in [n for n, _ in run.starts()], "a start line of 5")
        run.need(run.before(("start", 5), ("refused", 5)), "the start line of 5 before the refused line")
        run.free("rest")
        run.finish(1)
        run.need(sorted(run.ends()) == [(n, 0) for n in FIRST_FOUR], "end lines of 1 to 4 and none of 5")
        run.need(sorted(run.argv_order()) == [1, 2, 3, 4], "no argv line of 5, which never ran")
        run.need(run.stops() == [f"{kind}; not run: 5 to 7"], f"'{kind}; not run: 5 to 7'")
        run.need(run.report()["error"] == kind, f"the error {kind} from the call")
        run.not_begun(6, 7)


@pytest.mark.parametrize("place", ["lane", "alone"])
def test_s2_14_the_refused_line_has_no_path(tmp_path, place):
    commands = [lane(1), lane(2), lane(3), lane(4), lane(5)] if place == "lane" else [[f"no-{MARK}"], lane(2)]
    plays = no_start() if place == "lane" else {}
    with Run(tmp_path, "S2-14", "The refused line has the kind and no path.", commands, plays) as run:
        if place == "lane":
            run.running(1, 2, 3, 4)
            run.free("break")
            run.refused(5, "FileNotFoundError")
        run.free("rest")
        run.finish(1)
        number = 5 if place == "lane" else 1
        lines = [line for line in run.raw().split(b"\n") if b" refused: " in line or b" stopped: " in line]
        run.need(len(lines) == 2, "a refused and a stopped line")
        run.need(lines[0] == f"{OFFLINE} refused: {number} FileNotFoundError".encode(), "the kind and nothing more")
        run.need(MARK.encode() not in b"".join(lines), "no path in the two lines")


def test_s2_15_no_start_beside_a_hang(tmp_path):
    rule = "Beside a hang a failed start is said at once and the runner waits."
    with Run(tmp_path, "S2-15", rule, "LLLLLLA", no_start(c2=held(2, "hang"))) as run:
        run.running(1, 2, 3, 4)
        run.free("break")
        run.refused(5, "FileNotFoundError")
        run.free("rest")
        run.ended(3, 0)
        run.ended(4, 0)
        run.waits()
        run.need(sorted(run.ends()) == [(1, 0), (3, 0), (4, 0)], "no end line of 2 and of 5")
        run.not_begun(6, 7)


def test_s2_16_no_start_and_a_failure(tmp_path):
    rule = "A failed start gives 1 also if a command failed; the stopped line then names the command."
    with Run(tmp_path, "S2-16", rule, "LLLLLLA", no_start(c3=broken(3))) as run:
        run.running(1, 2, 3, 4)
        run.free("break")
        run.refused(5, "FileNotFoundError")
        run.free("fail")
        run.ended(3, 7)
        run.free("rest")
        run.finish(1)
        run.need(run.stops() == ["3 ended 7; not run: 5 to 7"], "'3 ended 7; not run: 5 to 7'")


def changes(number, gate="change", what="add", *steps):
    return [["hold", gate], ["packet", what], ["say", line_of(number)], *steps]


def one_changes(number=2, what="add", *steps):
    plays = {n: held(n, "rest") for n in FIRST_FOUR}
    plays[number] = changes(number, "change", what, *steps)
    return plays


def test_s2_17_changed_packet_in_a_lane(tmp_path):
    rule = "A changed packet file is said at once, before the block of the ended command, and gives 2."
    with Run(tmp_path, "S2-17", rule, "LLLLLLA", one_changes()) as run:
        run.running(1, 2, 3, 4)
        run.free("change")
        run.refused(2, "PacketChanged")
        run.ended(2, 0)
        run.need(run.output(2) == b"line of 2\n", "argv line, output and end line of 2")
        order = [event[0] for event in run.events() if event[0] != "start"]
        run.need(order == ["refused", "argv", "end"], "the refused line before argv line, output and end line of 2")
        run.free("rest")
        run.finish(2)
        run.need(sorted(run.ends()) == [(n, 0) for n in FIRST_FOUR], "the end lines of 1 to 4")
        run.need(run.stops() == ["PacketTransportError; not run: 5 to 7"], "'PacketTransportError; not run: 5 to 7'")
        run.need(run.report()["error"] == "PacketTransportError", "today's error from the call")
        run.not_begun(5, 6, 7)


def test_s2_18_the_number_is_that_of_the_ended_command(tmp_path):
    plays = {n: held(n, "rest") for n in FIRST_FOUR}
    plays[1] = [["hold", "change"], ["packet", "add"], ["diary", "wrote"], *held(1, "rest")]
    plays[3] = held(3, "three")
    rule = "The refused line names the command after whose end the change was found."
    with Run(tmp_path, "S2-18", rule, "LLLLLL", plays) as run:
        run.running(1, 2, 3, 4)
        run.free("change")
        run.written("wrote", 1)
        run.free("three")
        run.refused(3, "PacketChanged")
        run.free("rest")
        run.finish(2)
        run.need(run.refusals() == [(3, "PacketChanged")], "no refused line of 1")
        run.not_begun(5, 6)


def test_s2_19_changed_packet_beside_a_hang(tmp_path):
    plays = {**one_changes(), 1: held(1, "hang")}
    rule = "Beside a hang a changed packet file is said at once and the runner waits."
    with Run(tmp_path, "S2-19", rule, "LLLLLLA", plays) as run:
        run.running(1, 2, 3, 4)
        run.free("change")
        run.refused(2, "PacketChanged")
        run.free("rest")
        for number in (2, 3, 4):
            run.ended(number, 0)
        run.waits()
        run.need(1 not in [n for n, _ in run.ends()], "no end line of 1")
        run.not_begun(5, 6, 7)


@pytest.mark.parametrize("order", ["change_first", "failure_first", "same_command"])
def test_s2_20_changed_packet_and_a_failure(tmp_path, order):
    plays = one_changes(2, "add", ["exit", 7]) if order == "same_command" else {**one_changes(), 3: broken(3)}
    rule = "A changed packet file gives 2 also if a command failed; the stopped line then names the command."
    with Run(tmp_path, "S2-20", rule, "LLLLLL", plays) as run:
        run.running(1, 2, 3, 4)
        if order == "failure_first":
            run.free("fail")
            run.ended(3, 7)
        run.free("change")
        run.refused(2, "PacketChanged")
        if order == "change_first":
            run.free("fail")
            run.ended(3, 7)
        run.free("rest")
        run.finish(2)
        failed = 2 if order == "same_command" else 3
        run.need((failed, 7) in run.ends(), f"exit 7 for {failed}")
        run.need(run.before(("refused", 2), ("end", 2)), "the refused line before the end line of 2")
        run.need(run.stops() == [f"{failed} ended 7; not run: 5 to 6"], f"'{failed} ended 7; not run: 5 to 6'")


def test_s2_21_the_first_refusal_decides(tmp_path):
    rule = "After a failed start a changed packet file gives no second refused line; the first decides."
    with Run(tmp_path, "S2-21", rule, "LLLLLLA", no_start(c3=changes(3))) as run:
        run.running(1, 2, 3, 4)
        run.free("break")
        run.refused(5, "FileNotFoundError")
        run.free("change")
        run.ended(3, 0)
        run.free("rest")
        run.finish(1)
        run.need(run.refusals() == [(5, "FileNotFoundError")], "only the refused line of 5")
        run.need(run.stops() == ["FileNotFoundError; not run: 5 to 7"], "'FileNotFoundError; not run: 5 to 7'")
        run.need(run.report()["error"] == "FileNotFoundError", "the first error from the call")


@pytest.mark.parametrize(("what", "kind"), START_ERRORS)
def test_s2_22_a_command_alone_cannot_start(tmp_path, what, kind):
    program = tmp_path / f"tool-{MARK}"
    if what != "gone":
        program.write_bytes(bytes([1, 2, 3, 4]) * 20)
        program.chmod(0o755 if what == "garbage" else 0o644)
    commands = listed("LLALL")
    commands[2] = [str(program), "word"]
    rule = "A command alone that cannot start is refused, and nothing after it starts."
    with Run(tmp_path, "S2-22", rule, commands) as run:
        run.finish(1)
        run.need(run.ends() == [(1, 0), (2, 0)], "end lines of 1 and 2 only")
        run.need(run.refusals() == [(3, kind)], f"'refused: 3 {kind}'")
        run.need(run.argv_order() == [1, 2, 3], "the argv line of 3")
        data = run.raw()
        run.need(data.index(run.argv_line(3)) < data.index(b" refused: 3 "), "its argv line before the refused line")
        run.need(run.stops() == [f"{kind}; not run: 3 to 5"], f"'{kind}; not run: 3 to 5'")
        run.need(run.report()["error"] == kind, f"the error {kind} from the call")
        run.not_begun(4, 5)


@pytest.mark.parametrize(
    ("shape", "number", "last", "code"),
    [("LLALL", 3, "not run: 4 to 5", 5), ("AAA", 1, "not run: 2 to 3", 5), ("LLA", 3, "none left out", 5),
     ("AAA", 1, "not run: 2 to 3", -9)],
    ids=["middle", "first", "last", "signal"],
)
def test_s2_23_a_command_alone_fails(tmp_path, shape, number, last, code):
    plays = {number: [["say", line_of(number)], ["exit", code] if code > 0 else ["signal", -code]]}
    with Run(tmp_path, "S2-23", "After a command alone that fails nothing starts.", shape, plays) as run:
        run.finish(code % 256)
        run.need(run.ends() == [*((n, 0) for n in range(1, number)), (number, code)], f"exit {code} for {number}")
        run.need(run.stops() == [f"{number} ended {code}; {last}"], f"'{number} ended {code}; {last}'")
        run.need(run.report()["codes"] == [code], f"{code} from the call")
        run.not_begun(*range(number + 1, len(shape) + 1))


@pytest.mark.parametrize("code", [0, 7])
def test_s2_24_a_command_alone_changes_the_packet(tmp_path, code):
    plays = {2: [["say", line_of(2)], ["packet", "add"], ["exit", code]]}
    rule = "After a command alone the change is said before its end line and gives 2."
    with Run(tmp_path, "S2-24", rule, "LALL", plays) as run:
        run.finish(2)
        data = run.raw()
        run.need(run.refusals() == [(2, "PacketChanged")] and (2, code) in run.ends(), "a refused and an end line of 2")
        places = [data.find(text) for text in (b"line of 2\n", b" refused: 2 ", b" end: 2 ", b" stopped: ")]
        whole = min(places) >= 0 and places == sorted(places)
        run.need(whole, "output, refused line, end line and stopped line in this order")
        first = "2 ended 7" if code else "PacketTransportError"
        run.need(run.stops() == [f"{first}; not run: 3 to 4"], f"'{first}; not run: 3 to 4'")
        run.not_begun(3, 4)


@pytest.mark.parametrize(("shape", "number"), [("LLA", 3), ("LL", 2)])
def test_s2_25_the_last_command_changes_the_packet(tmp_path, shape, number):
    plays = {number: changes(number)}
    rule = "The packet file is read again after the last command too."
    with Run(tmp_path, "S2-25", rule, shape, plays) as run:
        run.ended(1, 0)
        run.free("change")
        run.finish(2)
        run.need(run.refusals() == [(number, "PacketChanged")], f"'refused: {number} PacketChanged'")
        run.need(run.stops() == ["PacketTransportError; none left out"], "'PacketTransportError; none left out'")


def test_s2_26_the_same_bytes_are_no_change(tmp_path):
    plays = {1: [["packet", "same"]], 3: [["packet", "same"]]}
    rule = "A packet file written again with the same bytes is not changed."
    with Run(tmp_path, "S2-26", rule, "LLAL", plays) as run:
        run.finish(0)
        run.need(not run.refusals() and not run.stops(), "no refused and no stopped line")
        run.need(run.begun() == [1, 2, 3, 4], "all four commands")


@pytest.mark.parametrize(("shape", "phase"), [("LLA", OFFLINE), ("A", PREFETCH)])
def test_s2_27_no_group_of_its_own(tmp_path, shape, phase):
    plays = {number: [["note"]] for number in range(1, len(shape) + 1)}
    rule = "No command has a session or a process group of its own."
    with Run(tmp_path, "S2-27", rule, shape, plays, phase=phase) as run:
        run.finish(0)
        for number in range(1, len(shape) + 1):
            note = run.note(number)
            run.need(note["group"] == note["session"] == run.group, f"the runner's group and session for {number}")


@pytest.mark.parametrize("shape", ["LLLLLLLA", "LAA"])
def test_s2_28_the_group_is_killed(tmp_path, shape):
    held_ones = (3, 4, 5, 6) if shape[1] == "L" else (2,)
    plays = {number: [["say", line_of(number)], ["beat", "never"]] for number in held_ones}
    rule = "Who ends the runner's group ends all, and what was printed stays."
    with Run(tmp_path, "S2-28", rule, shape, plays) as run:
        run.running(*range(1, held_ones[-1] + 1))
        run.ended(held_ones[0] - 1, 0)
        before = run.raw()
        run.kill()
        run.need(run.process.returncode == -9, "a runner ended by signal 9")
        beats = [(tmp_path / "notes" / f"{number}.beat").stat().st_size for number in held_ones]
        time.sleep(PAUSE)
        run.need(run.raw() == before, "the log as it was before the kill")
        later = [(tmp_path / "notes" / f"{number}.beat").stat().st_size for number in held_ones]
        run.need(beats == later and not run.group_lives(), "no sign of life after the kill")
        run.need(run.ends() == [(n, 0) for n in range(1, held_ones[0])] and not run.stops(), "only what had ended")
        run.not_begun(held_ones[-1] + 1)


def test_s2_29_a_child_is_left_behind(tmp_path):
    plays = {1: [["say", line_of(1)], ["child", "late\n"]]}
    rule = "The runner does not wait for a child that a command left behind."
    with Run(tmp_path, "S2-29", rule, "LLAL", plays) as run:
        run.written("child-begin", 1)
        run.written("finish", 3, 4)
        run.finish(0)
        run.need(run.group_lives(), "a child that still sleeps when the run is over")
        run.need(line_of(1).encode() in run.raw(), "the output of 1")


def test_s2_30_what_the_child_writes_later_is_lost(tmp_path):
    plays = {1: [["say", line_of(1)], ["child", "late words\n"]], 2: held(2, "two")}
    rule = "What a child writes after its command has ended is lost."
    with Run(tmp_path, "S2-30", rule, "LLA", plays) as run:
        run.running(1, 2)
        run.written("child-begin", 1)
        run.ended(1, 0)
        run.free("child-say")
        run.written("child-said", 1)
        run.free("two")
        run.finish(0)
        run.need(b"late words" not in run.raw(), "nothing of the child in the log")
        run.need(run.output(1) == b"line of 1\n" and run.counted(1) == "10", "the line of 1 and 'bytes 10'")


@pytest.mark.parametrize("cause", ["failure", "changed_packet"])
def test_s2_31_after_a_failure_ended_ones_are_printed(tmp_path, cause):
    plays = {1: held(1, "hang"), 2: held(2, "two"), 4: held(4, "four")}
    plays[3] = broken(3) if cause == "failure" else changes(3, "fail")
    rule = "After a failure or a changed packet each ended command is printed at once, also behind a hang."
    with Run(tmp_path, "S2-31", rule, "LLLLLLA", plays) as run:
        run.running(1, 2, 3, 4)
        run.free("two")
        run.written("finish", 2)
        time.sleep(PAUSE)
        run.need(5 in [n for n, _ in run.starts()] and not run.ends(), "2 held back while nothing has failed")
        run.free("fail")
        run.ended(3, 7 if cause == "failure" else 0)
        run.ended(2, 0)
        run.free("four")
        run.ended(4, 0)
        run.waits()
        run.need(run.output(2) == b"line of 2\n" and run.output(4) == b"line of 4\n", "2 and 4 with their output")
        run.need(1 not in [n for n, _ in run.ends()], "no end line of 1")


@pytest.mark.parametrize("what", ["gone", "closed"])
def test_s2_32_a_packet_that_cannot_be_read_is_changed(tmp_path, what):
    rule = "A packet file that is gone or cannot be read counts as changed and gives 2."
    with Run(tmp_path, "S2-32", rule, "LLLLLL", one_changes(2, what)) as run:
        run.running(1, 2, 3, 4)
        run.free("change")
        run.refused(2, "PacketChanged")
        run.free("rest")
        run.finish(2)
        run.need(run.stops() == ["PacketTransportError; not run: 5 to 6"], "'PacketTransportError; not run: 5 to 6'")
        run.need(run.report()["error"] == "PacketTransportError", "today's error from the call")


@pytest.mark.parametrize("cause", ["failure", "refusal"])
def test_s2_33_one_command_is_left_out(tmp_path, cause):
    plays = one_fails(2) if cause == "failure" else no_start()
    rule = "If one command is left out, both numbers of the stopped line are its number."
    with Run(tmp_path, "S2-33", rule, "LLLLL", plays) as run:
        run.running(1, 2, 3, 4)
        run.free("fail", "break")
        run.wait(lambda: run.ends() or run.refusals(), "a line on the failure")
        run.free("rest")
        run.finish(7 if cause == "failure" else 1)
        first = "2 ended 7" if cause == "failure" else "FileNotFoundError"
        run.need(run.stops() == [f"{first}; not run: 5 to 5"], f"'{first}; not run: 5 to 5'")


def test_s2_34_held_back_output_after_a_refused_start(tmp_path):
    plays = {1: held(1, "hang"), 2: held(2, "break", ["tool", "gone"]), 3: held(3, "three"), 4: held(4, "rest")}
    rule = "After a refused start what was held back is printed at the latest when the next command has ended."
    with Run(tmp_path, "S2-34", rule, "LLLLLLA", plays) as run:
        run.running(1, 2, 3, 4)
        run.free("break")
        run.refused(5, "FileNotFoundError")
        run.free("three")
        run.ended(3, 0)
        run.ended(2, 0)
        run.waits()
        run.need(run.output(2) == b"line of 2\n" and run.output(3) == b"line of 3\n", "2 and 3 with their output")
        run.need(sorted(run.ends()) == [(2, 0), (3, 0)], "no end line of 1, 4 and 5")
        run.not_begun(6, 7)


# S3. Output, and the form of each line.


def says(*texts):
    return {number: [["say", text]] for number, text in enumerate(texts, 1)}


def same(run, number, text, added=""):
    """The output of a lane is the text, and B counts the text alone."""
    wanted = text.encode("latin-1")
    came = run.output(number)
    short = (came or b"")[:80]
    run.need(came == wanted + added.encode(), f"{wanted[:60]!r} and {added!r} for {number}, not {short!r}")
    count = run.counted(number)
    run.need(count == str(len(wanted)), f"'bytes {len(wanted)}' for {number}, not {count}")


def test_s3_01_large_outputs(tmp_path):
    lines = {number: f"{number}" * 63 + "\n" for number in range(1, 6)}
    plays = {number: [["hold", "all"], ["big", line, 81920]] for number, line in lines.items()}
    with Run(tmp_path, "S3-01", "A large output is printed byte for byte.", "LLLLA", plays) as run:
        run.running(1, 2, 3, 4)
        run.free("all")
        run.finish(0)
        data = run.raw()
        for number in FIRST_FOUR:
            head = run.argv_line(number)
            run.need(head in data, f"an argv line of {number}")
            at = data.index(head) + len(head)
            run.need(data[at : at + 5242880] == lines[number].encode() * 81920, f"5 MiB of {number} in one piece")
            behind = data[at + 5242880 : at + 5242980]
            run.need(behind.startswith(f"{OFFLINE} end: {number} exit 0 ".encode()), f"then 'end: {number}'")
            run.need(run.counted(number) == "5242880", f"'bytes 5242880' for {number}")
        run.need(lines[5].encode() * 81920 in data, "5 MiB of the command alone in one piece")


def test_s3_02_no_output(tmp_path):
    with Run(tmp_path, "S3-02", "A command without output has 0 bytes.", "LL", {1: [], 2: []}) as run:
        run.finish(0)
        for number in (1, 2):
            run.need(run.output(number) in (b"", b"\n"), f"nothing between argv line and end line of {number}")
            run.need(run.counted(number) == "0", f"'bytes 0' for {number}")


def test_s3_03_missing_line_end(tmp_path):
    plays = says("abc", "abc\n", "one\ntwo")
    with Run(tmp_path, "S3-03", "A missing line end is added and not counted.", "LLL", plays) as run:
        run.finish(0)
        same(run, 1, "abc", "\n")
        same(run, 2, "abc\n")
        same(run, 3, "one\ntwo", "\n")
        run.need(run.ends() == [(1, 0), (2, 0), (3, 0)], "each end line at the beginning of a line")


def test_s3_04_other_ends(tmp_path):
    with Run(tmp_path, "S3-04", "The bytes stay as they are.", "LLL", says("a\n\n\n", "a\r\n", "a\r")) as run:
        run.finish(0)
        same(run, 1, "a\n\n\n")
        same(run, 2, "a\r\n")
        same(run, 3, "a\r", "\n")


def test_s3_05_bytes_that_are_no_text(tmp_path):
    every = "".join(chr(number) for number in range(256)) + "\n"
    letters = "\u00e4\u20ac\n".encode().decode("latin-1")
    rule = "Bytes that are no text stay the same; B counts bytes."
    with Run(tmp_path, "S3-05", rule, "LL", says(every, letters)) as run:
        run.finish(0)
        same(run, 1, every)
        same(run, 2, letters)


def test_s3_06_output_and_errors_in_order(tmp_path):
    lines = [f"line {number}\n" for number in range(200)]
    plays = {1: [["error" if number % 2 else "say", line] for number, line in enumerate(lines)]}
    with Run(tmp_path, "S3-06", "Output and errors stand in the order written.", "L", plays) as run:
        run.finish(0)
        same(run, 1, "".join(lines))


def test_s3_07_one_file_without_a_name(tmp_path):
    plays = {number: [["note"], *held(number, "all")] for number in FIRST_FOUR}
    with Run(tmp_path, "S3-07", "Output and errors go into one file without a name.", "LLLL", plays) as run:
        run.running(1, 2, 3, 4)
        for number in FIRST_FOUR:
            run.wait((tmp_path / "notes" / f"{number}.note").exists, f"the note of {number}")
        notes = [run.note(number)["files"] for number in FIRST_FOUR]
        run.free("all")
        run.finish(0)
        run.need(all(output == errors for output, errors in notes), f"one file for both, not {notes}")
        run.need(all(output[2:] == [0, True] for output, _ in notes), f"a file with 0 names, not {notes}")
        run.need(len({tuple(output[:2]) for output, _ in notes}) == 4, f"four different files, not {notes}")


def test_s3_08_alone_writes_straight(tmp_path):
    plays = {1: [["note"], ["say", line_of(1)], ["hold", "one"]]}
    rule = "A command alone writes straight to the runner's own output."
    with Run(tmp_path, "S3-08", rule, "AL", plays) as run:
        run.wait(lambda: line_of(1).encode() in run.raw(), "the line of 1 while 1 still runs", lines=False)
        run.need(not run.ends() and ("finish", 1) not in run.diary(), "its line before its end")
        state = run.log.stat()
        run.need(run.note(1)["files"][0][:2] == [state.st_dev, state.st_ino], "the log itself as its output")
        run.free("one")
        run.finish(0)


def test_s3_09_lane_output_comes_with_its_block(tmp_path):
    plays = {1: [["say", line_of(1)], ["hold", "one"]]}
    rule = "The argv line and the output of a lane's command come when it is printed, not before."
    with Run(tmp_path, "S3-09", rule, "LL", plays) as run:
        run.running(1, 2)
        run.written("finish", 2)
        time.sleep(PAUSE)
        run.need([event[0] for event in run.events()] == ["start", "start"], "two start lines and no argv line")
        run.need(b"line of" not in run.raw(), "no output yet")
        run.free("one")
        run.finish(0)
        run.need(run.output(1) == b"line of 1\n" and run.output(2) == b"line of 2\n", "block 1 and block 2")
        run.need(run.argv_order() == [1, 2], "block 1 before block 2")


@pytest.mark.parametrize("last", ["\n", ""], ids=["line_end", "no_line_end"])
def test_s3_10_output_that_imitates_the_runner(tmp_path, last):
    text = (
        f"packet=0 phases=prefetch,offline session=x\n{OFFLINE} argv: [\"x\"]\n{OFFLINE} start: 9 alone\n"
        f"{OFFLINE} end: 1 exit 0 seconds 0 cpu 0 bytes 0\n{OFFLINE} end: 2 exit 1 seconds 0 cpu 0 bytes 0\n"
        f"{OFFLINE} refused: 3 OSError\n{OFFLINE} stopped: 1 ended 1; none left out"
    ) + last
    rule = "An output that looks like the runner's lines is printed as it is and changes nothing."
    with Run(tmp_path, "S3-10", rule, "LLLLLL", {2: [["say", text]]}) as run:
        run.wait(lambda: run.process.poll() is not None, "the end of the run", lines=False)
        whole = run.argv_line(2) + text.encode() + (b"" if last else b"\n") + f"{OFFLINE} end: 2 exit 0 ".encode()
        came = whole in run.raw()
        run.mask = text.encode()
        run.need(came, "the same bytes between the true argv line and the true end line of 2")
        run.finish(0)
        run.need(run.ends() == [(n, 0) for n in range(1, 7)], "end lines 1 to 6")
        run.need(run.counted(2) == str(len(text)), f"'bytes {len(text)}' for 2")


def test_s3_11_blocks_are_whole(tmp_path):
    texts = {n: "".join(f"{n} says {k}\n" for k in range(100)) for n in range(1, 15)}
    plays = {n: [["say", text[:300]], ["sleep", (n * 7 % 5) / 15], ["say", text[300:]]] for n, text in texts.items()}
    rule = "Nothing stands between the argv line, the output and the end line of a lane's command."
    with Run(tmp_path, "S3-11", rule, "L" * 14, plays) as run:
        run.finish(0)
        for number, text in texts.items():
            same(run, number, text)


def test_s3_12_the_order_of_a_run_that_passes(tmp_path):
    plays = {number: held(number, f"gate{number}") for number in FIRST_FOUR}
    rule = "In a run that passes the argv lines stand in the packet's order."
    with Run(tmp_path, "S3-12", rule, "LLLLA", plays) as run:
        run.running(1, 2, 3, 4)
        for number in (4, 3, 2):
            run.free(f"gate{number}")
            run.written("finish", number)
        time.sleep(PAUSE)
        run.need(run.argv_order() == [] and run.ends() == [], "nothing printed before 1 has ended")
        run.free("gate1")
        run.finish(0)
        run.need(run.argv_order() == [1, 2, 3, 4, 5], "argv lines 1 to 5 in this order")
        run.need(run.ends() == [(n, 0) for n in range(1, 6)], "end lines 1 to 5 in this order")


@pytest.mark.parametrize(("shape", "phase"), [("LAL", OFFLINE), ("AA", PREFETCH)])
def test_s3_13_the_start_lines(tmp_path, shape, phase):
    with Run(tmp_path, "S3-13", "A start line is 'PHASE start: N lane L' or '... N alone'.", shape, phase=phase) as run:
        run.finish(0)
        lines = [line for line in run.raw().decode().split("\n") if " start:" in line]
        run.need(len(lines) == len(shape), f"{len(shape)} start lines, not {lines}")
        for number, (kind, line) in enumerate(zip(shape, lines), 1):
            form = rf"{phase} start: {number} " + (r"lane \d+" if kind == "L" else "alone")
            run.need(re.fullmatch(form, line), f"the exact form for {number}, not {line!r}")


def test_s3_14_the_end_lines(tmp_path):
    rule = "An end line has exit, seconds and cpu, and bytes only for a lane."
    with Run(tmp_path, "S3-14", rule, "LALA", {4: [["say", line_of(4)], ["exit", 3]]}) as run:
        run.finish(3)
        lines = [line for line in run.raw().decode().split("\n") if " end:" in line]
        run.need(len(lines) == 4, f"four end lines, not {lines}")
        for number, line in enumerate(lines, 1):
            form = rf"{OFFLINE} end: {number} exit {3 if number == 4 else 0} seconds {NUMBER} cpu {NUMBER}"
            form += " bytes 10" if number % 2 else ""
            run.need(re.fullmatch(form, line), f"the exact form for {number}, not {line!r}")


def test_s3_15_the_seconds_of_a_command_alone(tmp_path):
    with Run(tmp_path, "S3-15", "S is the time of the command in seconds.", "A", {1: [["sleep", 1.5]]}) as run:
        run.finish(0)
        seconds = [float(groups[2]) for kind, _, groups, _ in run.events() if kind == "end"]
        run.need(len(seconds) == 1 and 1 <= seconds[0] < 60, f"at least 1 after a sleep of 1.5 s, not {seconds}")


def test_s3_16_the_argv_lines_have_todays_words(tmp_path):
    odd = ["", "a b", "it's", 'say "x"', "back\\slash", "tab\there", "\u00e9"]
    commands = [lane(1), [*FORM, STARTER, "scripts/validate_c2.py"], [*alone(3), *odd]]
    with Run(tmp_path, "S3-16", "The argv lines are today's, byte for byte.", commands) as run:
        run.finish(0)
        run.need(run.begun() == [1, 2, 3], "all three commands")
        run.need(run.argv_order() == [1, 2, 3], "for each command the line that main's program writes")


def test_s3_17_the_argv_line_of_a_command_alone(tmp_path):
    plays = {2: [["say", line_of(2)], ["hold", "two"]]}
    rule = "The argv line of a command alone stands directly before its start."
    with Run(tmp_path, "S3-17", rule, "LA", plays) as run:
        run.running(1, 2)
        run.wait(lambda: line_of(2).encode() in run.raw(), "the output of 2 while 2 runs")
        lines = run.raw().split(b"\n")
        run.need(lines.count(b"line of 2") == 1, "the output of 2 on a line of its own")
        at = lines.index(b"line of 2")
        wanted = {run.argv_line(2)[:-1], f"{OFFLINE} start: 2 alone".encode()}
        before = lines[at - 2 : at]
        run.need(set(before) == wanted, f"argv line and start line of 2, then its output, not {before}")
        run.need(lines[at - 3].startswith(f"{OFFLINE} end: 1 ".encode()), "both after the end line of 1")
        run.free("two")
        run.finish(0)


@pytest.mark.parametrize("cause", ["none", "failure", "refusal"])
def test_s3_18_the_stopped_line(tmp_path, cause):
    commands = listed("LAALL")
    plays = {2: broken(2, "now")} if cause == "failure" else {2: held(2, "now")}
    if cause == "refusal":
        commands[2] = [f"no-{MARK}"]
    rule = "The stopped line comes once, last, and only in a run that failed."
    with Run(tmp_path, "S3-18", rule, commands, plays) as run:
        run.free("now")
        run.finish({"none": 0, "failure": 7, "refusal": 1}[cause])
        run.need(run.ends()[:1] == [(1, 0)], "an end line of 1")
        text = run.raw().decode()
        wanted = {"failure": "2 ended 7; not run: 3 to 5", "refusal": "FileNotFoundError; not run: 3 to 5"}.get(cause)
        run.need(text.count(" stopped:") == (1 if wanted else 0), "one stopped line, or none in a run that passes")
        run.need(not wanted or text.endswith(f"\n{OFFLINE} stopped: {wanted}\n"), f"'{wanted}' as the last line")


@pytest.mark.parametrize("cause", ["failure", "refusal", "prefetch"])
def test_s3_19_only_the_argv_line_is_for_the_verifier(tmp_path, cause):
    commands, phase = listed("LLLLLLA"), OFFLINE
    plays, status, wanted = one_fails(2), 7, [1, 2, 3, 4]
    if cause == "refusal":
        plays, status = no_start(), 1
    if cause == "prefetch":
        commands, plays, phase, wanted = [alone(1), [f"no-{MARK}"], alone(3)], {}, PREFETCH, [1, 2]
        status = 1
    rule = "Only the argv line begins like a line that the verifier reads."
    with Run(tmp_path, "S3-19", rule, commands, plays, phase=phase) as run:
        if cause != "prefetch":
            run.running(1, 2, 3, 4)
            run.free("fail", "break")
            run.wait(lambda: run.ends() or run.refusals(), "a line on the failure")
        run.free("rest")
        run.finish(status)
        kinds = {event[0] for event in run.events()}
        run.need({"start", "argv", "end", "stopped"} <= kinds, "start, argv, end and stopped lines")
        heads = ("packet=", f"{OFFLINE} argv:", f"{PREFETCH} argv:")
        lines = sorted(line + "\n" for line in run.raw().decode().split("\n") if line.startswith(heads))
        run.need(lines == sorted(run.argv_line(n).decode() for n in wanted), f"the argv lines of {wanted} and no other")


def test_s3_20_numbers_count_within_the_list(tmp_path):
    calls = [(PREFETCH, listed("AA")), (OFFLINE, listed("LLA"))]
    with Run(tmp_path, "S3-20", "N counts from 1 within each list.", calls[1][1], calls=calls) as run:
        run.finish(0)
        for kind in ("start", "end"):
            came = [(event[3], event[1]) for event in run.events() if event[0] == kind]
            wanted = [(PREFETCH, 1), (PREFETCH, 2), (OFFLINE, 1), (OFFLINE, 2), (OFFLINE, 3)]
            run.need(came == wanted, f"1, 2 and then 1, 2, 3 in the {kind} lines")
        run.need(run.report()["codes"] == [0, 0], "0 from both calls")


@pytest.mark.parametrize("cause", ["none", "failure", "start", "packet"])
def test_s3_21_what_the_call_gives(tmp_path, cause):
    commands = listed("LA")
    plays = {"failure": {2: [["exit", 7]]}, "packet": {2: [["packet", "add"]]}}.get(cause)
    if cause == "start":
        commands[1] = [f"no-{MARK}"]
    status, codes, error = {
        "none": (0, [0], None), "failure": (7, [7], None), "start": (1, [], "FileNotFoundError"),
        "packet": (2, [], "PacketTransportError"),
    }[cause]
    rule = "The call gives the exit code or raises the error of the refused run."
    with Run(tmp_path, "S3-21", rule, commands, plays) as run:
        run.finish(status)
        run.need(run.report()["codes"] == codes and run.report()["error"] == error, f"{codes} and {error}")


@pytest.mark.parametrize("pipe", [False, True], ids=["file", "pipe"])
def test_s3_22_lines_are_there_at_once(tmp_path, pipe):
    plays = {**one_fails(2), 3: changes(3)}
    rule = "Start, end and refused lines are in the log at once, also in a pipe."
    with Run(tmp_path, "S3-22", rule, "LLLLLL", plays, pipe=pipe) as run:
        run.running(1, 2, 3, 4)
        run.free("fail")
        run.ended(2, 7)
        run.free("change")
        run.refused(3, "PacketChanged")
        run.need(("finish", 1) not in run.diary() and ("finish", 4) not in run.diary(), "both while 1 and 4 run")
        run.free("rest")
        run.finish(2)


def test_s3_23_nothing_is_added_for_a_command_alone(tmp_path):
    rule = "A command alone writes straight to the log, so no line end is added to its output."
    with Run(tmp_path, "S3-23", rule, "AL", {1: [["say", "abc"]]}) as run:
        run.finish(0)
        run.need(f"abc{OFFLINE} end: 1 exit 0 ".encode() in run.raw(), "the end line directly behind 'abc'")
