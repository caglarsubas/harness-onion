"""Outside tests of the packet runner: what may start after a failure, what is printed, and how a run ends.

Written from the runner's rule, not from its code. The runner always runs in a process of its own. Its commands are
made up: a small `uv`, `tool` and `make` in a folder of the test, which is the whole PATH. No case turns on a race:
- a command waits at a gate, a file that the test makes;
- the test takes a command as ended only when the system says so (it waits to be asked for, or it is gone);
- the runner is held busy by its own output: a command writes 4 MiB, far more than a pipe holds, and the test stops
  reading at the first line of it. The runner stands inside that printing until the test reads on.
"""

from __future__ import annotations

import ctypes
import errno
import functools
import hashlib
import json
import os
import re
import select
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

PROGRAM = Path(__file__).resolve().parents[1] / "ci" / "run_packet_argv.py"
OFFLINE = "offline-acceptance"
PREFETCH = "prefetch-local-cache-only"
LIMIT = 60.0
OFFLINE_WORDS = {"UV_OFFLINE": "1", "UV_FROZEN": "1", "UV_NO_SYNC": "1"}
EXECUTION = {
    "wrapperArgv": ["./ci/verify-offline.sh"],
    "packetPathEnvironment": "HARNESS_TASK_PACKET",
    "packetPathMode": "HASH_PINNED_READ_ONCE_NO_CHILD_PATH",
    "commandTransport": "ARGV_ARRAY_V1",
    "isolation": "OS_ENFORCED_DENY_ALL_OUTBOUND",
    "sessionScope": "SINGLE_PROCESS_TREE",
    "prefetchOutsideSession": False,
    "offlineEnvironment": OFFLINE_WORDS,
}

# The made-up command. Its steps come from a plan; every wait ends by itself after 25 seconds.
FAKE = r'''
import json, os, stat, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
BOX = os.path.join(HERE, "box")


def at(name):
    return os.path.join(BOX, name)


def put(name, value):
    with open(at("part-" + name), "w") as stream:
        json.dump(value, stream)
    os.rename(at("part-" + name), at(name))


def gate(name):
    last = time.monotonic() + 25
    while not os.path.exists(at(name)):
        if os.path.exists(at("stop")):
            os._exit(98)
        if time.monotonic() > last:
            os._exit(99)
        time.sleep(0.004)


def write(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def big(me):
    lines = ["<<big %s>>\n" % me]
    lines += [("%s own line %08d " % (me, n)).ljust(63, ".") + "\n" for n in range(65536)]
    return "".join(lines).encode()


def child_lines(me, turn):
    return "".join(("child %s turn %d line %06d " % (me, turn, n)).ljust(63, ".") + "\n" for n in range(1024)).encode()


def leave_child(me, turns):
    if os.fork() == 0:
        put("child-" + me, {"pid": os.getpid()})
        for turn in range(turns):
            gate("write-%s-%d" % (me, turn))
            write(1, child_lines(me, turn))
            put("wrote-%s-%d" % (me, turn), 1)
        gate("stop")
        os._exit(0)
    gate("child-" + me)


def change(packet, how):
    if how in ("text", "bytes"):
        with open(packet, "ab") as stream:
            stream.write(b"# changed\n" if how == "text" else b"# \xff\n")
        return
    os.unlink(packet)
    if how == "loop":
        os.symlink(packet, packet)
    elif how == "folder":
        os.mkdir(packet)
    elif how == "pipe":
        os.mkfifo(packet)
        os.open(packet, os.O_RDWR)
        if os.fork() == 0:
            put("child-pipe", {"pid": os.getpid()})
            gate("stop")
            os._exit(0)
        gate("child-pipe")


def look(fd):
    seen = os.fstat(fd)
    return [stat.S_ISREG(seen.st_mode), seen.st_nlink, seen.st_dev, seen.st_ino]


with open(os.path.join(HERE, "plan.json")) as stream:
    plan = json.load(stream)
rows = [row for row in plan["commands"] if row["argv"] == sys.argv[1:]]
if len(rows) != 1:
    put("unknown", sys.argv[1:])
    os._exit(97)
me = rows[0]["id"]
names = os.listdir(BOX)
put("start-" + me, {
    "pid": os.getpid(), "group": os.getpgid(0), "session": os.getsid(0), "out": look(1), "err": look(2),
    "canary": "canary" in names,
    "beside": sorted(n[6:] for n in names if n.startswith("start-") and "left-" + n[6:] not in names)})
code = 0
for step, *rest in rows[0]["steps"]:
    if step == "out":
        write(1, rest[0].encode("latin-1"))
    elif step == "err":
        write(2, rest[0].encode("latin-1"))
    elif step == "big":
        write(1, big(me))
    elif step == "gate":
        gate("go-" + me)
    elif step == "put":
        put(rest[0], 1)
    elif step == "packet":
        change(plan["packet"], rest[0])
    elif step == "child":
        leave_child(me, rest[0])
    elif step == "take uv away":
        os.unlink(plan["uv"])
    elif step == "exit":
        code = rest[0]
    elif step == "signal":
        put("left-" + me, 1)
        os.kill(os.getpid(), rest[0])
        time.sleep(20)
    else:
        code = 96
put("left-" + me, 1)
os._exit(code)
'''

# The helper process around the runner. It calls `run_commands`, or starts the program as a script, and can make the
# packet a file that opens and cannot be read: every way to open it gives a true descriptor that is open for writing
# only, so that every way to read from it gets its error from the system itself.
HELPER = r'''
import builtins, importlib.util, io, json, os, runpy, sys
from pathlib import Path

with open(sys.argv[1]) as stream:
    want = json.load(stream)
packet, box = want["packet"], want["box"]
real_os_open, real_open, real_code, RealFileIO = os.open, io.open, io.open_code, io.FileIO
seen = {"all": 0, "armed": 0, "last": "", "busy": False}


def is_packet(path):
    if isinstance(path, int):
        return False
    try:
        return os.path.basename(os.fsdecode(path)) == os.path.basename(packet)
    except TypeError:
        return False


def hook(event, args):
    if seen["busy"]:
        return
    if event != "open" or not is_packet(args[0]):
        seen["last"] = ""
        return
    kind = "low" if args[1] is None else "high"
    if kind == "low" and seen["last"] == "high":
        seen["last"] = ""
        return
    seen["last"] = kind
    seen["all"] += 1
    if want.get("change at") and os.path.exists(os.path.join(box, "arm-change")):
        seen["armed"] += 1
        if seen["armed"] == want["change at"]:
            seen["busy"] = True
            with real_open(packet, "ab") as stream:
                stream.write(b"# changed\n")
            seen["busy"] = False


def closed():
    how = want.get("unreadable")
    return how == "always" or (how == "armed" and os.path.exists(os.path.join(box, "arm-unreadable")))


def write_only(path, flags, mode=0o777, *, dir_fd=None):
    return real_os_open(path, (flags & ~os.O_ACCMODE) | os.O_WRONLY, mode, dir_fd=dir_fd)


def os_open(path, flags, mode=0o777, *, dir_fd=None):
    if is_packet(path) and (flags & os.O_ACCMODE) != os.O_WRONLY and closed():
        return write_only(path, flags, mode, dir_fd=dir_fd)
    return real_os_open(path, flags, mode, dir_fd=dir_fd)


def any_open(file, mode="r", buffering=-1, encoding=None, errors=None, newline=None, closefd=True, opener=None):
    if is_packet(file) and "r" in mode and closed():
        opener = write_only
    return real_open(file, mode, buffering, encoding, errors, newline, closefd, opener)


class AnyFileIO(RealFileIO):
    def __init__(self, file, mode="r", closefd=True, opener=None):
        if is_packet(file) and "r" in mode and closed():
            opener = write_only
        super().__init__(file, mode, closefd, opener)


def open_code(path):
    return any_open(path, "rb") if is_packet(path) else real_code(path)


if want.get("unreadable"):
    os.open, io.open, builtins.open, io.FileIO, io.open_code = os_open, any_open, any_open, AnyFileIO, open_code
if want["way"] == "program":
    sys.argv = [want["program"]]
    runpy.run_path(want["program"], run_name="__main__")
    raise SystemExit(0)

answer = {}
if want["way"] == "probe":
    import mmap

    def by_descriptor(read):
        fd = os.open(packet, os.O_RDONLY)
        try:
            return read(fd)
        finally:
            os.close(fd)

    ways = {
        "open": lambda: open(packet, "rb").read(),
        "open text": lambda: open(packet).read(),
        "open lines": lambda: list(open(packet)),
        "open raw": lambda: open(packet, "rb", buffering=0).readall(),
        "Path bytes": lambda: Path(packet).read_bytes(),
        "Path text": lambda: Path(packet).read_text(),
        "FileIO": lambda: io.FileIO(packet).readall(),
        "open_code": lambda: io.open_code(packet).read(),
        "os.read": lambda: by_descriptor(lambda fd: os.read(fd, 10)),
        "os.pread": lambda: by_descriptor(lambda fd: os.pread(fd, 10, 0)),
        "os.readv": lambda: by_descriptor(lambda fd: os.readv(fd, [bytearray(10)])),
        "fdopen": lambda: by_descriptor(lambda fd: os.fdopen(fd, "rb", closefd=False).read()),
        "mmap": lambda: by_descriptor(lambda fd: mmap.mmap(fd, 0, access=mmap.ACCESS_READ)[:]),
    }
    for name, way in ways.items():
        try:
            way()
            answer[name] = "read"
        except OSError:
            answer[name] = "OSError"
else:
    sys.addaudithook(hook)
    spec = importlib.util.spec_from_file_location("runner_under_test", want["program"])
    module = importlib.util.module_from_spec(spec)
    sys.modules["runner_under_test"] = module
    spec.loader.exec_module(module)
    answer["LANES"] = module.LANES
    if want.get("inherit"):
        os.set_inheritable(os.open(os.devnull, os.O_RDONLY), True)
    try:
        code = module.run_commands(want["commands"], environment=want["environment"], packet_path=Path(packet),
                                   packet_digest=want["digest"], phase=want["phase"])
        answer["code"] = code if type(code) is int else repr(code)
    except BaseException as error:
        answer["raised"] = type(error).__name__
    sys.stdout.flush()
    answer["openings"] = seen["all"]
seen["busy"] = True
with real_open(want["answer"], "w") as stream:
    json.dump(answer, stream)
'''

CANARY = """import pathlib
(pathlib.Path(__file__).resolve().parents[1] / "box" / "canary").write_text("1")
"""


# ---- what the system says about a process ----

def _state_darwin(pid: int) -> str | None:
    row = (ctypes.c_uint32 * 34)()
    call = ctypes.CDLL(None, use_errno=True).proc_pidinfo
    size = call(ctypes.c_int(pid), ctypes.c_int(3), ctypes.c_uint64(1), row, ctypes.c_int(136))
    if size == 136 and row[3] == pid:
        return "ended" if row[1] == 5 else "runs"
    return "gone" if ctypes.get_errno() == errno.ESRCH else None


def state(pid: int) -> str:
    """`runs`, `ended` (it waits for its parent to ask for it) or `gone`."""

    if sys.platform == "darwin":
        known = _state_darwin(pid)
        if known:
            return known
    elif os.path.exists("/proc/self/stat"):
        try:
            text = Path(f"/proc/{pid}/stat").read_text(errors="replace")
        except (FileNotFoundError, ProcessLookupError):
            return "gone"
        return "ended" if text.rpartition(")")[2].split()[0] in "ZX" else "runs"
    word = subprocess.run(["/bin/ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return "gone" if not word else "ended" if word.startswith("Z") else "runs"


# ---- commands and what they write ----

BIG, WAIT = ["big"], ["gate"]
CHILD_TAIL = re.compile(
    rb"(?:[a-z0-9 .]{0,63}\n)?(?:child \d+ turn \d line \d{6} \.+\n)*(?:[a-z0-9 .]{0,63}\n?)?")


@functools.lru_cache(maxsize=8)
def big(me: str) -> bytes:
    lines = [f"<<big {me}>>\n"]
    lines += [f"{me} own line {n:08d} ".ljust(63, ".") + "\n" for n in range(65536)]
    return "".join(lines).encode()


def out(data: str | bytes) -> list[str]:
    return ["out", data if isinstance(data, str) else data.decode("latin-1")]


def lane(n: object, *steps: list) -> tuple[list[str], list]:
    return ["uv", "run", "--offline", "--frozen", "--no-sync", "python", f"scripts/validate_c{n}.py"], list(steps)


def alone(n: object, *steps: list) -> tuple[list[str], list]:
    return ["tool", f"c{n}"], list(steps)


def lanes(total: int, **steps: list) -> list:
    """Commands 1 to total for the lanes; `_2=[...]` gives the steps of command 2."""

    return [lane(n, *steps.get(f"_{n}", [])) for n in range(1, total + 1)]


def line(kind: str, rest: str = "", phase: str = OFFLINE) -> bytes:
    return rf"(?m)^{phase} {kind}: {rest}".encode()


class Run:
    def __init__(self, folder: Path, commands: list, *, way: str = "run", prefetch: list | None = None,
                 more: dict[str, str] | None = None, pass_fds: tuple[int, ...] = (), **options: object) -> None:
        self.folder, self.box, self.way = folder, folder / "box", way
        self.log, self.eof = bytearray(), False
        self.lists = {OFFLINE: commands, PREFETCH: prefetch or []}
        self.packet = folder / "packet-under-test.yaml"
        (folder / "ci").mkdir(parents=True)
        (folder / "bin").mkdir()
        self.box.mkdir()
        rows = []
        for phase, letter in ((OFFLINE, ""), (PREFETCH, "p")):
            for n, (argv, steps) in enumerate(self.lists[phase], 1):
                if not any(step[0] in ("out", "err", "big") for step in steps):
                    steps.insert(0, out(f"this is {letter}{n}\n"))
                rows.append({"id": f"{letter}{n}", "argv": argv, "steps": steps})
        (folder / "fake.py").write_text(FAKE)
        # One starter for the whole file, for macOS looks at every new executable file when it runs the first time.
        starter = folder.parents[1] / "made-up-starter"
        if not starter.exists():
            starter.write_text(f"#!/bin/sh\nexec {shlex.quote(sys.executable)} -I -S -B -X utf8 "
                               '"${0%/*}/../fake.py" "${0##*/}" "$@"\n')
            starter.chmod(0o755)
        for name in ("uv", "tool", "make"):
            (folder / "bin" / name).symlink_to(starter)
        (folder / "plan.json").write_text(json.dumps(
            {"packet": str(self.packet), "uv": str(folder / "bin" / "uv"), "commands": rows}))
        self.packet.write_text("".join(f"{name}: {json.dumps(value)}\n" for name, value in (
            ("offlineExecution", EXECUTION),
            ("prefetchCommands", [argv for argv, _ in self.lists[PREFETCH]]),
            ("offlineAcceptanceCommands", [argv for argv, _ in commands]))))
        self.packet.chmod(0o600)
        program = folder / "ci" / "run_packet_argv.py"
        program.write_bytes(PROGRAM.read_bytes())
        (folder / "ci" / "network_canary.py").write_text(CANARY)
        environment = {**os.environ, **OFFLINE_WORDS, "PATH": str(folder / "bin"), "HARNESS_OFFLINE_ENFORCED": "1",
                       "HARNESS_TASK_PACKET": str(self.packet), **(more or {})}
        call = [sys.executable, "-B", str(program)]
        if way != "program" or options:
            (folder / "helper.py").write_text(HELPER)
            (folder / "want.json").write_text(json.dumps({
                "way": way, "program": str(program), "packet": str(self.packet), "box": str(self.box),
                "answer": str(folder / "answer.json"), "commands": [argv for argv, _ in commands], "phase": OFFLINE,
                "digest": hashlib.sha256(self.packet.read_bytes()).hexdigest(),
                "environment": {"PATH": str(folder / "bin"), **(more or {})}, **options}))
            call = [sys.executable, "-I", "-B", str(folder / "helper.py"), str(folder / "want.json")]
        self.last = time.monotonic() + LIMIT
        self.pipe, end = os.pipe()
        try:
            self.process = subprocess.Popen(call, stdin=subprocess.DEVNULL, stdout=end, stderr=subprocess.STDOUT,
                                            env=environment, cwd=folder, pass_fds=pass_fds)
        finally:
            os.close(end)

    # -- the runner's output --

    def _more(self, size: int, wait: float = 0.02) -> bool:
        if self.eof or not select.select([self.pipe], [], [], wait)[0]:
            return False
        data = os.read(self.pipe, size)
        self.eof = not data
        self.log += data
        return bool(data)

    def tail(self) -> str:
        return "\n--- the end of the runner's output ---\n" + bytes(self.log[-1500:]).decode("utf-8", "replace")

    def read_to(self, pattern: bytes, what: str, size: int = 65536) -> None:
        """Read on until the pattern has come, and not much further."""

        begin = 0
        while not re.compile(pattern).search(self.log, begin):
            begin = max(0, self.log.rfind(b"\n", 0, max(0, len(self.log) - 4096)) + 1)
            if not self._more(size):
                if self.eof or self.process.poll() is not None:
                    if not self._more(size, 0):
                        pytest.fail(f"the runner ended, and this never came: {what}{self.tail()}")
                assert time.monotonic() < self.last, f"60 seconds are over, and this did not come: {what}{self.tail()}"

    def read_bytes(self, count: int) -> None:
        goal = len(self.log) + count
        while len(self.log) < goal and not self.eof:
            self._more(min(65536, goal - len(self.log)))
            assert time.monotonic() < self.last, f"60 seconds are over while the output was read{self.tail()}"

    def hold(self, n: int) -> None:
        """Stop reading at the first line of the 4 MiB of command n: the runner stands inside this printing."""

        self.read_to(rf"(?m)^<<big {n}>>$".encode(), f"the output of command {n}", 2048)

    def finish(self) -> None:
        while True:
            if self._more(65536):
                continue
            if self.eof or self.process.poll() is not None:
                while self._more(65536, 0):
                    pass
                break
            assert time.monotonic() < self.last, f"the runner has not ended within 60 seconds{self.tail()}"
        self.process.wait(timeout=max(1.0, self.last - time.monotonic()))

    # -- the commands --

    def note(self, name: str) -> dict | None:
        try:
            return json.loads((self.box / name).read_text())
        except FileNotFoundError:
            return None

    def wait_note(self, name: str) -> dict:
        while (found := self.note(name)) is None:
            assert self.process.poll() is None, f"the runner ended before {name} was there{self.tail()}"
            assert time.monotonic() < self.last, f"60 seconds are over, and {name} is not there{self.tail()}"
            time.sleep(0.003)
        return found

    def go(self, *numbers: object) -> None:
        for n in numbers:
            (self.box / f"go-{n}").touch()

    def wait_started(self, *numbers: object) -> None:
        for n in numbers:
            self.wait_note(f"start-{n}")

    def wait_ended(self, *numbers: object) -> None:
        """Until the system says that these have ended; a word of the command itself does not count."""

        for n in numbers:
            pid = self.wait_note(f"start-{n}")["pid"]
            while state(pid) == "runs":
                assert time.monotonic() < self.last, f"60 seconds are over, and command {n} still runs"
                time.sleep(0.003)

    def end_one_by_one(self, *numbers: object) -> None:
        for n in numbers:
            self.go(n)
            self.wait_ended(n)

    def runs(self, *numbers: object) -> bool:
        """These still run. If not, what the test waited for came only after the end of a hanging command."""

        over = [n for n in numbers if state(self.wait_note(f"start-{n}")["pid"]) != "runs"]
        if over:
            pytest.fail(f"it came too late: the hanging commands {over} have ended before it{self.tail()}")
        return True

    def close(self) -> None:
        (self.box / "stop").touch()
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()
        os.close(self.pipe)
        notes = [self.note(p.name) for p in self.box.iterdir() if p.name.startswith(("start-", "child-"))]
        last = time.monotonic() + 5
        for pid in [note["pid"] for note in notes if note]:
            while state(pid) == "runs":
                if time.monotonic() > last:
                    os.kill(pid, signal.SIGKILL)
                    break
                time.sleep(0.003)

    # -- what the log says --

    def events(self, phase: str = OFFLINE) -> list[tuple[str, str, int, int]]:
        found = re.finditer(rb"(?m)^" + phase.encode() + rb" ([a-z]+): ?(.*)$", self.log)
        return [(m[1].decode(), m[2].decode(), m.start(), m.end()) for m in found]

    def numbers(self, kind: str, phase: str = OFFLINE) -> list[int]:
        return [int(text.split()[0]) for k, text, _, _ in self.events(phase) if k == kind]

    def printed(self, n: int, phase: str = OFFLINE) -> bytes:
        """The output of command n that ran in a lane: from its argv line to its end line, held against B."""

        events = self.events(phase)
        at = next(i for i, (kind, text, _, _) in enumerate(events) if kind == "end" and text.split()[0] == str(n))
        kind, text, _, begin = events[at - 1]
        assert kind == "argv" and json.loads(text) == self.lists[phase][n - 1][0], (
            f"the line before the output of {n} is not its argv line{self.tail()}")
        size = int(re.fullmatch(r".* bytes (\d+)", events[at][1])[1])
        body = bytes(self.log[begin + 1:events[at][2]])
        added = len(body) == size + 1 and body.endswith(b"\n") and (size == 0 or body[-2:-1] != b"\n")
        assert added or (len(body) == size and (not body or body.endswith(b"\n"))), (
            f"command {n}: the end line says bytes {size}, and {len(body)} bytes stand there")
        return body[:-1] if added else body


FORMS = {
    "start": r"\d+ (alone|lane \d+)",
    "argv": r"\[.*\]",
    "end": r"\d+ exit -?\d+ seconds [0-9.e+-]+ cpu [0-9.e+-]+( bytes \d+)?",
    "refused": r"\d+ [A-Za-z]+",
    "stopped": r"(\d+ ended -?\d+(, \d+ ended -?\d+)*|[A-Za-z]+); (not run: \d+ to \d+|none left out)",
}


def settle(run: Run, ended: dict[int, int], refused: tuple[set[int], str] | None = None, *, phase: str = OFFLINE,
           children: tuple[int, ...] = ()) -> None:
    """Let the run end and hold all of it against the rule. `ended` has every command that may start, with its code."""

    run.finish()
    commands, letter = run.lists[phase], "p" if phase == PREFETCH else ""
    events, everyone = run.events(phase), range(1, len(commands) + 1)
    failed = {n: code for n, code in ended.items() if code}
    left = [n for n in everyone if n not in ended]
    ran = {n for n in everyone if run.note(f"start-{letter}{n}")}
    tried = refused[0] if refused and refused[1] != "PacketChanged" else set()
    wrong = sorted(n for n in left if n in ran or (n in run.numbers("start", phase) and n not in tried))
    assert not wrong, f"these started, and nothing may start any more: {wrong}{run.tail()}"
    assert ran == set(ended), f"these ran: {sorted(ran)}, and these have to: {sorted(ended)}{run.tail()}"

    refusals = [text for kind, text, _, _ in events if kind == "refused"]
    if refused:
        assert len(refusals) == 1, f"one line `refused:` has to stand there, and there are {refusals}{run.tail()}"
        number, kind = refusals[0].split(" ", 1)
        assert int(number) in refused[0] and kind == refused[1], f"refused: {refusals[0]}, wanted {refused}"
    else:
        assert not refusals, f"nothing was refused, and the log says {refusals}{run.tail()}"

    for kind, text, _, _ in events:
        assert kind in FORMS and re.fullmatch(FORMS[kind], text), f"no line of the rule: {kind}: {text}"
    starts = run.numbers("start", phase)
    assert starts == sorted(set(starts)) and set(starts) >= set(ended), f"start lines: {starts}{run.tail()}"
    codes = [(int(text.split()[0]), int(text.split()[2])) for kind, text, _, _ in events if kind == "end"]
    assert sorted(codes) == sorted(ended.items()), f"end lines: {codes}, wanted {ended}{run.tail()}"
    if not failed and not refused:
        assert [n for n, _ in codes] == list(everyone), f"not in the packet's order: {codes}"

    stops = [text for kind, text, _, _ in events if kind == "stopped"]
    if failed or refused:
        assert len(stops) == 1, f"one line `stopped:` has to stand there, and there are {stops}{run.tail()}"
        assert events[-1][0] == "stopped", f"lines stand behind `stopped:`{run.tail()}"
        why, rest = stops[0].split("; ")
        if failed:
            assert sorted(why.split(", ")) == sorted(f"{n} ended {c}" for n, c in failed.items()), stops[0]
        else:
            assert why == ("PacketTransportError" if refused[1] == "PacketChanged" else refused[1]), stops[0]
        assert rest == (f"not run: {left[0]} to {left[-1]}" if left else "none left out"), stops[0]
    else:
        assert not stops, f"the run passed, and the log says {stops}"

    in_lane = {int(text.split()[0]) for kind, text, _, _ in events if kind == "start" and "lane" in text}
    for n in sorted(ended):
        end_text, end_at = next((t, a) for k, t, a, _ in events if k == "end" and t.split()[0] == str(n))
        assert (" bytes " in end_text) == (n in in_lane), f"`bytes` is for lanes only: {end_text}"
        if refused and refused[1] == "PacketChanged" and refusals[0].split()[0] == str(n):
            refused_at = next(at for kind, _, at, _ in events if kind == "refused")
            argv = json.dumps(commands[n - 1][0])
            first = [a for k, t, a, _ in events if n in in_lane and k == "argv" and json.dumps(json.loads(t)) == argv]
            assert refused_at < min(first + [end_at]), f"`refused:` has to come before the argv and end line of {n}"
        if n not in in_lane:
            continue
        own = b"".join(big(f"{letter}{n}") if s[0] == "big" else s[1].encode("latin-1")
                       for s in commands[n - 1][1] if s[0] in ("out", "err", "big"))
        body = run.printed(n, phase) if n not in children else None
        if body is None:
            begin = max(e for k, _, _, e in events if k == "argv" and e < end_at) + 1
            body = bytes(run.log[begin:end_at])
            if not body.startswith(own):
                good = next((i for i, (a, b) in enumerate(zip(own, body)) if a != b), min(len(own), len(body)))
                pytest.fail(f"command {n} wrote {len(own)} bytes; what is printed is wrong from byte {good} on")
            tail = run.printed(n, phase)[len(own):]
            assert CHILD_TAIL.fullmatch(tail), f"behind the output of {n} stands what no child wrote: {tail[:99]}"
        else:
            assert body == own, f"the output of {n} is not what it wrote: {len(body)} bytes for {len(own)}"

    first_failed = failed[min(failed)] if failed else 0
    if run.way == "program":
        status = {None: first_failed % 256, "PacketChanged": 2}.get(refused[1] if refused else None, 1)
        assert run.process.returncode == status, f"exit status {run.process.returncode}, wanted {status}{run.tail()}"
        return
    assert (run.folder / "answer.json").exists(), f"the helper ended without an answer{run.tail()}"
    answer = json.loads((run.folder / "answer.json").read_text())
    if refused:
        name = "PacketTransportError" if refused[1] == "PacketChanged" else refused[1]
        assert answer.get("raised") == name, f"run_commands has to raise {name}: {answer}"
    else:
        code = answer.get("code")
        assert type(code) is int, f"run_commands gives no exit code: {answer}"
        assert bool(code) == bool(first_failed) and code % 256 == first_failed % 256, (
            f"run_commands gives {code}, wanted {first_failed}")


@pytest.fixture
def bench(tmp_path):
    started: list[Run] = []

    def start(commands: list, **options: object) -> Run:
        run = Run(tmp_path / f"r{len(started)}", commands, **options)
        started.append(run)
        return run

    yield start
    for run in started:
        run.close()


def no_stop_yet(run: Run) -> None:
    assert b" stopped: " not in run.log, "`stopped:` stands there, and a command still runs"


CHANGE = ["packet", "text"]
CHANGED = "PacketChanged"
GOOD4 = {1: 0, 2: 0, 3: 0, 4: 0}


# ---- S1: the look before each start ----

@pytest.mark.parametrize("order, number, code", [
    pytest.param((3, 2, 4), 3, 3, id="s1_01_first"),
    pytest.param((2, 4, 3), 4, 4, id="s1_02_second"),
    pytest.param((3, 4, 2), 2, 5, id="s1_03_last"),
])
def test_s1_one_of_three_ended_ones_has_failed(bench, order, number, code):
    steps = {f"_{n}": [WAIT] + ([["exit", code]] if n == number else []) for n in (2, 3, 4)}
    run = bench(lanes(8, _1=[BIG], **steps))
    run.hold(1)
    run.end_one_by_one(*order)
    settle(run, {**GOOD4, number: code})


def test_s1_04_first_good_second_failed_while_the_first_is_printed(bench):
    run = bench(lanes(8, _1=[BIG], _2=[WAIT, ["exit", 3]], _3=[WAIT], _4=[WAIT]))
    run.hold(1)
    run.end_one_by_one(2)
    run.read_to(line("end", "2 exit 3 "), "the end line of 2")
    assert run.runs(3, 4)
    no_stop_yet(run)
    run.go(3, 4)
    settle(run, {**GOOD4, 2: 3})


def test_s1_05_two_failures_one_by_a_signal(bench):
    run = bench(lanes(8, _1=[BIG], _2=[WAIT, ["signal", 9]], _3=[WAIT], _4=[WAIT, ["exit", 7]]))
    run.hold(1)
    run.end_one_by_one(4, 2, 3)
    settle(run, {**GOOD4, 2: -9, 4: 7})


def test_s1_06_failure_beside_a_hanging_command(bench):
    run = bench(lanes(8, _1=[BIG], _2=[WAIT, out("the end of 2\n")], _3=[WAIT], _4=[WAIT, ["exit", 6]]))
    run.hold(1)
    run.end_one_by_one(3, 4)
    run.read_to(line("end", "3 exit 0 "), "the end line of 3 while 2 hangs")
    run.read_to(line("end", "4 exit 6 "), "the end line of 4 while 2 hangs")
    assert run.runs(2)
    no_stop_yet(run)
    run.go(2)
    settle(run, {**GOOD4, 4: 6})


@pytest.mark.parametrize("changer", [
    pytest.param(3, id="s1_07_first"), pytest.param(2, id="s1_08_second"), pytest.param(4, id="s1_09_last")])
def test_s1_one_of_three_ended_ones_has_changed_the_packet(bench, changer):
    run = bench(lanes(8, _1=[BIG], **{f"_{n}": [WAIT] + ([CHANGE] if n == changer else []) for n in (2, 3, 4)}))
    run.hold(1)
    run.end_one_by_one(3, 2, 4)
    settle(run, GOOD4, ({2, 3, 4}, CHANGED))


def test_s1_10_changed_packet_beside_a_hanging_command(bench):
    run = bench(lanes(8, _1=[BIG], _2=[WAIT], _3=[WAIT], _4=[WAIT, CHANGE]))
    run.hold(1)
    run.end_one_by_one(3, 4)
    run.read_to(line("refused", f"[34] {CHANGED}$"), "the line `refused:` while 2 hangs")
    run.read_to(line("end", "3 exit 0 "), "the end line of 3 while 2 hangs")
    run.read_to(line("end", "4 exit 0 "), "the end line of 4 while 2 hangs")
    assert run.runs(2)
    no_stop_yet(run)
    run.go(2)
    settle(run, GOOD4, ({3, 4}, CHANGED))


def test_s1_11_failure_and_changed_packet_in_the_whole_program(bench):
    run = bench(lanes(8, _1=[BIG], _2=[WAIT, ["exit", 3]], _3=[WAIT, CHANGE], _4=[WAIT]), way="program")
    run.hold(1)
    run.end_one_by_one(2, 3, 4)
    settle(run, {**GOOD4, 2: 3}, ({2, 3, 4}, CHANGED))


def test_s1_12_packet_changed_between_the_readings_after_two_ended_ones(bench):
    run = bench(lanes(8, _1=[BIG], _2=[WAIT], _3=[WAIT], _4=[WAIT]), **{"change at": 2})
    run.hold(1)
    run.end_one_by_one(2, 3, 4)
    (run.box / "arm-change").touch()
    settle(run, GOOD4, ({2, 3, 4}, CHANGED))


@pytest.mark.parametrize("last, code", [
    pytest.param(["exit", 3], 3, id="s1_13_failure"), pytest.param(CHANGE, 0, id="s1_14_changed_packet")])
def test_s1_second_look_after_the_printing_of_a_look(bench, last, code):
    run = bench(lanes(8, _1=[BIG], _2=[WAIT, BIG], _3=[WAIT, last], _4=[WAIT]))
    run.hold(1)
    run.end_one_by_one(2)
    run.hold(2)
    assert run.runs(3, 4)
    run.end_one_by_one(3)
    run.read_to(line("end", f"3 exit {code} "), "the end line of 3")
    assert run.runs(4)
    run.go(4)
    settle(run, {**GOOD4, 3: code}, None if code else ({3}, CHANGED))


def test_s1_15_third_look_after_two_printings(bench):
    run = bench(lanes(8, _1=[BIG], _2=[WAIT, BIG], _3=[WAIT, BIG], _4=[WAIT, ["exit", 4]]))
    for n in (1, 2, 3):
        run.hold(n)
        run.end_one_by_one(n + 1)
    settle(run, {**GOOD4, 4: 4})


def test_s1_16_failure_in_the_whole_program(bench):
    run = bench(lanes(8, _1=[BIG], _2=[WAIT], _3=[WAIT], _4=[WAIT, ["exit", 4]]), way="program")
    run.hold(1)
    run.end_one_by_one(2, 4, 3)
    settle(run, {**GOOD4, 4: 4})


# ---- S2: the packet that cannot be read, the word that cannot be encoded, the child left behind ----

ARM = ["put", "arm-unreadable"]


def test_s2_00_the_made_up_error_meets_every_way_to_read(bench):
    run = bench([lane(1)], way="probe", unreadable="always")
    run.finish()
    answer = json.loads((run.folder / "answer.json").read_text())
    assert len(answer) == 13 and set(answer.values()) == {"OSError"}, answer


def test_s2_01_packet_that_cannot_be_read_at_the_first_reading(bench):
    run = bench([lane(1), alone(2)], prefetch=[(["make", "prefetch"], [])], way="program", unreadable="always")
    run.finish()
    assert run.process.returncode == 2, f"exit status {run.process.returncode}, wanted 2{run.tail()}"
    assert not [p.name for p in run.box.iterdir() if p.name.startswith("start-")], "a command has started"
    assert not run.events() and not run.events(PREFETCH), run.tail()


@pytest.mark.parametrize("code", [pytest.param(0, id="s2_02"), pytest.param(3, id="s2_05_failed_as_well")])
def test_s2_packet_that_cannot_be_read_again_after_a_lane(bench, code):
    run = bench(lanes(8, _1=[WAIT, ARM, ["exit", code]], _2=[WAIT], _3=[WAIT], _4=[WAIT]), way="program",
                unreadable="armed")
    run.wait_started(1, 2, 3, 4)
    run.go(1)
    run.read_to(line("refused", f"1 {CHANGED}$"), "refused: 1 PacketChanged, while 2 to 4 run")
    run.read_to(line("end", f"1 exit {code} "), "the end line of 1, while 2 to 4 run")
    assert run.runs(2, 3, 4)
    run.go(2, 3, 4)
    settle(run, {**GOOD4, 1: code}, ({1}, CHANGED))


def test_s2_03_packet_that_cannot_be_read_again_after_a_command_alone(bench):
    run = bench([alone(1, ARM), alone(2), lane(3)], way="program", unreadable="armed")
    settle(run, {1: 0}, ({1}, CHANGED))


def test_s2_04_packet_that_cannot_be_read_again_after_the_last_command(bench):
    run = bench([lane(1, ARM)], way="program", unreadable="armed")
    settle(run, {1: 0}, ({1}, CHANGED))


def test_s2_06_cannot_be_read_is_treated_as_cannot_be_opened(bench):
    shut = bench([alone(1, ["packet", "loop"]), lane(2)])
    settle(shut, {1: 0}, ({1}, CHANGED))
    run = bench([alone(1, ARM), lane(2)], unreadable="armed")
    settle(run, {1: 0}, ({1}, CHANGED))


@pytest.mark.parametrize("half", [
    pytest.param("\ud83d", id="s2_07_high_half"), pytest.param("\udc00", id="s2_07_low_half")])
def test_s2_word_that_cannot_be_encoded(bench, half):
    run = bench([(["tool", "c1", f"a{half}b"], []), *lanes(6)[1:]], way="program")
    settle(run, {}, ({1}, "UnicodeEncodeError"))


def test_s2_08_program_name_that_cannot_be_encoded(bench):
    run = bench([lane(1), lane(2), lane(3), (["tool\ud83d", "c4"], []), lane(5), lane(6)], way="program")
    settle(run, {1: 0, 2: 0, 3: 0}, ({4}, "UnicodeEncodeError"))


def test_s2_09_word_that_cannot_be_encoded_behind_lanes_that_still_run(bench):
    run = bench([lane(1, WAIT), lane(2, WAIT), (["tool", "\ud83d"], [])])
    run.wait_started(1, 2)
    run.go(1, 2)
    settle(run, {1: 0, 2: 0}, ({3}, "UnicodeEncodeError"))
    events = run.events()
    refused_at = next(at for kind, _, at, _ in events if kind == "refused")
    assert all(at < refused_at for kind, _, at, _ in events if kind == "end"), run.tail()


def child_writes_while_the_output_is_printed(run: Run) -> None:
    run.hold(1)
    run.wait_ended(1)
    for turn in range(3):
        (run.box / f"write-1-{turn}").touch()
        run.wait_note(f"wrote-1-{turn}")
        run.read_bytes(256 * 1024)
    assert state(run.note("child-1")["pid"]) == "runs"


def test_s2_10_child_left_behind_writes_while_the_output_is_printed(bench):
    run = bench([lane(1, BIG, ["child", 3])])
    child_writes_while_the_output_is_printed(run)
    settle(run, {1: 0}, children=(1,))


def test_s2_11_the_same_after_a_failure_and_without_a_last_line_end(bench):
    run = bench([lane(1, BIG, out("no line end"), ["child", 3], ["exit", 3]), lane(2)])
    child_writes_while_the_output_is_printed(run)
    settle(run, {1: 3, 2: 0}, children=(1,))


# ---- S3: the last command ----

BOTH_WAYS = pytest.mark.parametrize("way", ["run", "program"])


@BOTH_WAYS
def test_s3_01_last_lane_fails_and_ends_last(bench, way):
    run = bench(lanes(6, _6=[WAIT, ["exit", 3]]), way=way)
    run.wait_ended(1, 2, 3, 4, 5)
    run.go(6)
    settle(run, {1: 0, 2: 0, 3: 0, 4: 0, 5: 0, 6: 3})


@BOTH_WAYS
def test_s3_02_last_lane_fails_and_ends_first(bench, way):
    run = bench(lanes(3, _1=[WAIT], _2=[WAIT], _3=[WAIT, ["exit", 3]]), way=way)
    run.wait_started(1, 2, 3)
    run.go(3)
    run.read_to(line("end", "3 exit 3 "), "the end line of 3 while 1 and 2 run")
    assert run.runs(1, 2)
    run.go(1, 2)
    settle(run, {1: 0, 2: 0, 3: 3})


@BOTH_WAYS
@pytest.mark.parametrize("commands, ended", [
    pytest.param([lane(1), lane(2), alone(3, ["exit", 4])], {1: 0, 2: 0, 3: 4}, id="s3_03_alone"),
    pytest.param([lane(1, ["exit", 5])], {1: 5}, id="s3_04_only_one_lane"),
    pytest.param([alone(1, ["exit", 6])], {1: 6}, id="s3_05_only_one_alone"),
    pytest.param([lane(1), lane(2, ["signal", 9])], {1: 0, 2: -9}, id="s3_06_lane_signal"),
    pytest.param([lane(1), alone(2, ["signal", 15])], {1: 0, 2: -15}, id="s3_07_alone_signal"),
])
def test_s3_last_command_fails(bench, way, commands, ended):
    run = bench([(argv, list(steps)) for argv, steps in commands], way=way)
    settle(run, ended)


def test_s3_08_last_prefetch_command_fails(bench):
    run = bench([lane(1), alone(2)], prefetch=[(["make", "prefetch"], [["exit", 3]])], way="program")
    settle(run, {1: 3}, phase=PREFETCH)
    assert not run.events() and not run.note("start-1") and not run.note("start-2"), run.tail()


# ---- S4: what stays ----

def test_s4_01_a_run_that_passes_prints_in_the_packets_order(bench):
    run = bench(lanes(6, _1=[WAIT], _2=[WAIT], _3=[WAIT], _4=[WAIT]))
    run.wait_started(1, 2, 3, 4)
    run.end_one_by_one(4, 3, 2, 1)
    settle(run, {n: 0 for n in range(1, 7)})


def test_s4_02_good_ones_that_ended_while_the_runner_was_busy(bench):
    run = bench(lanes(8, _1=[BIG], _2=[WAIT], _3=[WAIT], _4=[WAIT]))
    run.hold(1)
    run.end_one_by_one(4, 2, 3)
    settle(run, {n: 0 for n in range(1, 9)})


FORM = ["uv", "run", "--offline", "--frozen", "--no-sync", "python"]
STARTER = "scripts/run_validator.py"


def test_s4_03_the_closed_forms_go_into_lanes(bench):
    argvs = [FORM + ["scripts/validate_a0_z.py"], FORM + [STARTER, "scripts/validate_a0_z.py"],
             FORM + ["scripts/validate_7.py"], FORM + [STARTER, "scripts/validate__.py"]]
    run = bench([(argv, []) for argv in argvs])
    settle(run, GOOD4)
    assert all("lane" in text for kind, text, _, _ in run.events() if kind == "start"), run.tail()


def test_s4_04_every_other_command_runs_alone(bench):
    script = "scripts/validate_a.py"
    argvs = [
        FORM + [script, "more"], FORM + [STARTER, script, "more"], FORM + [STARTER], FORM + [STARTER, STARTER, script],
        FORM[:4] + ["python", script], ["uv", "run", "--frozen", "--offline", "--no-sync", "python", script],
        FORM[:5] + ["python3", script], FORM + ["scripts/validate_.py"], FORM + ["scripts/validate_A.py"],
        FORM + ["scripts/validate_a-b.py"], FORM + ["scripts/validate_\u0663.py"], FORM + [script + "\n"],
        FORM + ["scripts/x/validate_a.py"], FORM + ["./" + script], FORM + ["scripts/check_a.py"], ["tool", script],
    ]
    run = bench([(argv, []) for argv in argvs])
    settle(run, {n: 0 for n in range(1, len(argvs) + 1)})
    assert all("alone" in text for kind, text, _, _ in run.events() if kind == "start"), run.tail()
    assert not any(run.note(f"start-{n}")["beside"] for n in range(1, len(argvs) + 1))


def test_s4_05_four_lanes_whatever_the_environment_says(bench):
    waits = {f"_{n}": [WAIT] for n in range(1, 5)}
    runs = [bench(lanes(6, **waits), more={"LANES": word}) for word in ("8", "1")]
    for run in runs:
        run.wait_started(1, 2, 3, 4)
    time.sleep(1.0)
    for run in runs:
        assert run.runs(1, 2, 3, 4) and not run.note("start-5"), "a fifth command runs beside four"
        run.go(1, 2, 3, 4)
        settle(run, {n: 0 for n in range(1, 7)})
        assert json.loads((run.folder / "answer.json").read_text())["LANES"] == 4


def test_s4_06_what_runs_beside_a_command_alone(bench):
    run = bench([lane(1), lane(2), alone(3), alone(4), lane(5), lane(6)])
    settle(run, {n: 0 for n in range(1, 7)})
    order = [(kind, int(text.split()[0])) for kind, text, _, _ in run.events() if kind in ("start", "end")]
    for before, number in ((1, 3), (2, 3), (3, 4), (4, 5), (4, 6)):
        assert order.index(("end", before)) < order.index(("start", number)), order
    assert run.note("start-3")["beside"] == run.note("start-4")["beside"] == []


def test_s4_07_the_lines_of_the_whole_program(bench):
    commands = [lane(1), (["tool", "c2", "a b", "\u00e4", '"q"'], []), lane(3)]
    run = bench(commands, prefetch=[(["make", "prefetch"], [])], way="program")
    settle(run, {1: 0}, phase=PREFETCH)
    settle(run, {1: 0, 2: 0, 3: 0})
    assert run.note("start-p1")["canary"], "the canary has not run before the commands"
    words = [m[1] for m in re.finditer(
        rb"(?m)^(packet=|offline-acceptance argv:|prefetch-local-cache-only argv:)", run.log)]
    assert words == [b"packet=", b"prefetch-local-cache-only argv:"] + [b"offline-acceptance argv:"] * 3, words
    for phase, wanted in ((PREFETCH, [["make", "prefetch"]]), (OFFLINE, [argv for argv, _ in commands])):
        texts = [text for kind, text, _, _ in run.events(phase) if kind == "argv"]
        assert [json.loads(text) for text in texts] == wanted
        for text, argv in zip(texts, wanted):
            assert text in [json.dumps(argv, separators=(",", ":"), ensure_ascii=e) for e in (True, False)], text


def test_s4_08_the_same_bytes_in_the_order_written(bench):
    mixed = [out(b"one\n"), ["err", "two\r\n"], out(b"\x00\xff\xfe three"), ["err", "\u00e9\n"], out(b"five\n")]
    run = bench([lane(1, *mixed), lane(2, out("no line end")), lane(3, out("")), lane(4, out("\n"))])
    settle(run, GOOD4)
    sizes = [int(text.rsplit(" ", 1)[1]) for kind, text, _, _ in run.events() if kind == "end"]
    assert sizes == [4 + 5 + 9 + 2 + 5, 11, 0, 1], sizes


def test_s4_09_a_lane_writes_into_one_file_without_a_name(bench):
    run = bench([lane(1)])
    settle(run, {1: 0})
    note = run.note("start-1")
    assert note["out"] == note["err"] and note["out"][:2] == [True, 0], note


def test_s4_10_a_command_alone_writes_straight_to_the_output(bench):
    run = bench([alone(1, out("while it runs\n"), WAIT), lane(2)])
    run.read_to(rb"(?m)^while it runs$", "the output of a command alone while it runs")
    assert run.runs(1)
    run.go(1)
    settle(run, {1: 0, 2: 0})


def test_s4_11_no_session_and_no_group_of_its_own(bench):
    run = bench([lane(1, WAIT), alone(2, WAIT)])
    group, session = os.getpgid(run.process.pid), os.getsid(run.process.pid)
    run.go(1, 2)
    settle(run, {1: 0, 2: 0})
    for n in (1, 2):
        note = run.note(f"start-{n}")
        assert (note["group"], note["session"]) == (group, session), note


def test_s4_12_the_packet_is_read_again_once_for_each_command(bench):
    run = bench([*lanes(5), alone(6)])
    settle(run, {n: 0 for n in range(1, 7)})
    assert json.loads((run.folder / "answer.json").read_text())["openings"] == 6


@pytest.mark.parametrize("how", ["text", "gone", "loop", "folder", "pipe", "bytes"])
def test_s4_13_what_counts_as_a_changed_packet(bench, how):
    change = ["packet", how]
    run = bench([alone(1, change), lane(2), lane(3)], way="program")
    settle(run, {1: 0}, ({1}, CHANGED))


@pytest.mark.parametrize("last, code", [
    pytest.param(["exit", 3], 3, id="s4_14_failure"), pytest.param(CHANGE, 0, id="s4_15_changed_packet")])
def test_s4_a_hang_hides_nothing_and_is_waited_for(bench, last, code):
    run = bench(lanes(8, _1=[WAIT, out("the end of 1\n")], _2=[WAIT], _3=[WAIT, last], _4=[WAIT], _5=[WAIT]))
    run.wait_started(1, 2, 3, 4)
    run.go(2)
    run.wait_started(5)
    assert b" end: " not in run.log
    run.go(3)
    if not code:
        run.read_to(line("refused", f"3 {CHANGED}$"), "refused: 3 PacketChanged while 1 hangs")
    run.read_to(line("end", "2 exit 0 "), "the end line of 2 while 1 hangs")
    run.read_to(line("end", f"3 exit {code} "), "the end line of 3 while 1 hangs")
    assert run.runs(1, 4, 5)
    run.go(4, 5)
    time.sleep(2.0 if code else 0.0)
    assert run.runs(1) and run.process.poll() is None, "the runner has not waited for the hanging command"
    no_stop_yet(run)
    run.go(1)
    settle(run, {1: 0, 2: 0, 3: code, 4: 0, 5: 0}, None if code else ({3}, CHANGED))


def test_s4_16_one_hangs_and_nothing_fails(bench):
    run = bench([lane(1, WAIT), *lanes(7)[1:], alone(8)])
    run.wait_ended(2, 3, 4, 5, 6, 7)
    run.read_to(line("start", "7 lane "), "the start line of 7 while 1 hangs")
    assert run.runs(1) and not run.note("start-8")
    assert run.numbers("start") == [1, 2, 3, 4, 5, 6, 7] and b" argv: " not in run.log and b" end: " not in run.log
    run.go(1)
    settle(run, {n: 0 for n in range(1, 9)})
    order = [(kind, int(text.split()[0])) for kind, text, _, _ in run.events() if kind in ("start", "end")]
    assert order.index(("end", 7)) < order.index(("start", 8)), order


def test_s4_17_the_code_of_the_first_failed_one_in_the_packets_order(bench):
    run = bench(lanes(6, _1=[WAIT], _2=[WAIT, ["exit", 7]], _3=[WAIT], _4=[WAIT, ["exit", 4]]))
    run.wait_started(1, 2, 3, 4)
    run.go(4)
    run.read_to(line("end", "4 exit 4 "), "the end line of 4")
    run.end_one_by_one(2)
    run.go(1, 3)
    settle(run, {1: 0, 2: 7, 3: 0, 4: 4})


@pytest.mark.parametrize("rest", [1, 2])
def test_s4_18_no_command_alone_starts_after_a_failure(bench, rest):
    run = bench([lane(1, ["exit", 9]), alone(2), lane(3)][:1 + rest])
    settle(run, {1: 9})


@pytest.mark.parametrize("kind", ["FileNotFoundError", "PermissionError", "OSError"])
def test_s4_19_the_kinds_of_a_failed_start(bench, tmp_path, kind):
    program = tmp_path / kind
    if kind != "FileNotFoundError":
        program.write_bytes(b"\x00\x01 no known form\n")
        program.chmod(0o755 if kind == "OSError" else 0o644)
    run = bench([lane(1), ([str(program), "c2"], [])] + ([lane(3)] if kind == "OSError" else []), way="program")
    settle(run, {1: 0}, ({2}, kind))


def test_s4_20_a_file_that_a_child_would_inherit(bench):
    run = bench([lane(1), lane(2)], inherit=True)
    settle(run, {}, ({1}, "SystemExit"))
    fd = os.open(os.devnull, os.O_RDONLY)
    try:
        whole = bench([lane(1), lane(2)], way="program", pass_fds=(fd,))
    finally:
        os.close(fd)
    settle(whole, {}, ({1}, "SystemExit"))


def failed_start_beside_three(bench, first: list, way: str) -> Run:
    run = bench(lanes(8, _1=[WAIT, *first], _2=[WAIT, ["take uv away"]], _3=[WAIT], _4=[WAIT]), way=way)
    run.wait_started(1, 2, 3, 4)
    run.go(2)
    run.read_to(line("refused", "5 FileNotFoundError$"), "refused: 5 FileNotFoundError while 1, 3 and 4 run")
    assert run.runs(1, 3, 4)
    run.go(3)
    run.read_to(line("end", "2 exit 0 "), "the end line of 2 when the next one has ended")
    run.read_to(line("end", "3 exit 0 "), "the end line of 3 when it has ended")
    assert run.runs(1, 4)
    no_stop_yet(run)
    return run


def test_s4_21_a_failed_start_in_a_lane(bench):
    run = failed_start_beside_three(bench, [], "run")
    run.go(4, 1)
    settle(run, GOOD4, ({5}, "FileNotFoundError"))


def test_s4_22_the_first_of_a_failed_start_and_a_changed_packet_decides(bench):
    run = failed_start_beside_three(bench, [CHANGE, ["exit", 3]], "program")
    run.go(1, 4)
    settle(run, {**GOOD4, 1: 3}, ({5}, "FileNotFoundError"))


def test_s4_23_the_runner_does_not_wait_for_a_child_left_behind(bench):
    run = bench([lane(1, ["child", 0]), alone(2, ["child", 0])])
    settle(run, {1: 0, 2: 0}, children=(1,))
    assert all(state(run.note(f"child-{n}")["pid"]) == "runs" for n in (1, 2)), "a child has not outlived the run"


def test_s4_24_a_child_that_writes_before_the_printing(bench):
    run = bench([lane(1, WAIT), lane(2, out("the bytes of 2\n"), ["child", 1])])
    run.wait_ended(2)
    (run.box / "write-2-0").touch()
    run.wait_note("wrote-2-0")
    run.go(1)
    settle(run, {1: 0, 2: 0}, children=(2,))


@pytest.mark.parametrize("why", ["changed", "no start"])
def test_s4_25_no_offline_command_after_a_refused_prefetch_list(bench, tmp_path, why):
    steps = [CHANGE] if why == "changed" else []
    if why == "changed":
        run = bench([lane(1), alone(2)], prefetch=[(["make", "prefetch"], steps)], way="program")
        settle(run, {1: 0}, ({1}, CHANGED), phase=PREFETCH)
    else:
        empty = tmp_path / "empty"
        empty.mkdir()
        run = bench([lane(1), alone(2)], prefetch=[(["make", "prefetch"], steps)], way="program",
                    more={"PATH": str(empty)})
        settle(run, {}, ({1}, "FileNotFoundError"), phase=PREFETCH)
    assert not run.events() and not run.note("start-1") and not run.note("start-2"), run.tail()


def test_s4_26_a_word_with_a_zero_character_is_refused_before_anything_starts(bench):
    run = bench([lane(1), (["tool", "a\x00b"], [])], way="program")
    run.finish()
    assert run.process.returncode == 2, run.tail()
    assert not run.events() and not run.note("start-1"), run.tail()


# S5: each guest's checks. The slot's head has one function for each of them. It takes the true value and refuses it,
# by a ValueError, with one member changed. Written from the sentences about the head, not from its code. The head
# comes in inside a fixture, so S1 to S4 run without it. All that S5 knows of the slot stands in one table: with a row
# taken out, all other cases stand and none names that guest.

import copy as s5_copy  # noqa: E402
import importlib as s5_importlib  # noqa: E402
from typing import NamedTuple as S5NamedTuple  # noqa: E402


class S5Guest(S5NamedTuple):
    name: str  # its packet is task-packets/NAME.yaml
    comparator: str  # the last of its predecessors
    predecessors: int  # how many it has
    repository: str
    plan: str
    item: int  # its number in the plan
    named: str  # what its contracts name in full
    unbuilt: str  # a predecessor that is not built, or nothing


# S5 table: begin
S5_HEAD = "scripts.validate_met_perf_054"
S5_OWN = "MET-PERF-054"
S5_GUESTS = (
    S5Guest("CTRL-EXIT-001", "CTRL-STATUS-HONEST-001", 5, "mas-harness-control-plane",
            "docs/repositories/04-mas-harness-control-plane.md", 20,
            "ad2146b7886deeefa7b1190f25510f36777cf6fb", ""),
    S5Guest("OP-VERIFIER-JOB-001", "OP-002A", 2, "mas-harness-operator",
            "docs/repositories/10-mas-harness-operator.md", 9,
            "5bfcec11028f3da12e41ebefbb845cd4c9512af1", "OP-007"),
    S5Guest("CON-REPO-WORDS-001", "CON-PROTOCOL-002", 1, "mas-harness-contracts",
            "docs/repositories/01-mas-harness-contracts.md", 13,
            "e88c6a60495e223ff3a11bb754f754463c3585e3", ""),
)
# S5 table: end

S5_TREE = Path(__file__).resolve().parents[1]
S5_OWN_PLAN = "docs/repositories/00-harness-engineering.md"
S5_RULE = "architecture/chain-product-packets/rule.json"
S5_RECORDS = tuple(f"architecture/chain-inheritance/{name}" for name in ("base-tie.json", "decisions.md", "rule.json"))
S5_FINDINGS = 162
S5_NOBODY = "MADE-UP-001"
S5_ODD = tuple(guest for guest in S5_GUESTS if guest.unbuilt)
S5_MARK = "Named exception"
S5_ALONE = (
    "Named exception to two rules on main: schemas/task-packet.schema.json, line 21, and docs/READINESS_INDEX.md, "
    "lines 358 and 359, ask that a predecessor's source is merged and its evidence passes. {0} names {1}, and it is "
    "not built: it is named for the order of shared paths only. Nothing of {1} is used, proved or claimed. This is no "
    "form for later packets."
)
S5_SENTENCE = (
    "Named exception to two rules on main: schemas/task-packet.schema.json, line 21, and docs/READINESS_INDEX.md, "
    "lines 358 and 359, ask that a predecessor's source is merged and its evidence passes. {0} names {1} and {2} names "
    "{3}, and neither of these two is built: they are named for the order of shared paths only. Nothing of {1} or {3} "
    "is used, proved or claimed. This is no form for later packets."
)


class S5Case:
    """One case: the head, the true values that it gives, and the two questions put to one of its functions."""

    def __init__(self, name, module, why):
        self.name, self.module, self.why = name, module, why

    def miss(self, text):
        pytest.fail(f"{self.name}: {text}", pytrace=False)

    def function(self, name):
        if self.module is None:
            self.miss(f"the head {S5_HEAD} does not come in, so nothing is known of {name} ({self.why})")
        found = getattr(self.module, name, None)
        if not callable(found):
            self.miss(f"the head {S5_HEAD} has no function {name}")
        return found

    def given(self, name, *values):
        function = self.function(name)
        try:
            return function(*values)
        except Exception as error:
            self.miss(f"{name} of the head gives no true value: {type(error).__name__}: {str(error)[:200]}")

    def raw_packet(self, name):
        path = S5_TREE / "task-packets" / f"{name}.yaml"
        if not path.is_file():
            self.miss(f"task-packets/{name}.yaml is not in the tree")
        return path.read_bytes()

    def packet(self, name):
        self.function("safe_load")
        return self.given("safe_load", self.raw_packet(name))

    def packets(self):
        """The own packet, the guests and the comparators: those of the table, and those that the head itself has."""
        pairs = [(guest.name, guest.comparator) for guest in S5_GUESTS]
        pairs += [(name, entry["packet"]) for name, entry in self.comparators().items()]
        return {name: self.packet(name) for name in (S5_OWN, *(name for pair in pairs for name in pair))}

    def comparators(self):
        return s5_copy.deepcopy(self.given("authority")["productComparators"])

    def item(self, raw, name, number=None):
        """The lines of a plan, and the place of the one that holds the name in backticks behind its number."""
        form = re.compile(rb"([0-9]+)\. `" + re.escape(name).encode() + rb"(?![0-9A-Za-z])")
        lines = raw.split(b"\n")
        found = [(at, int(match.group(1))) for at, match in enumerate(map(form.match, lines)) if match]
        if len(found) != 1 or number not in (None, found[0][1]):
            numbers = [seen for _, seen in found]
            self.miss(f"the plan holds {name} behind the numbers {numbers}, not once behind its own")
        return lines, found[0][0]

    def takes(self, name, *values):
        function = self.function(name)
        try:
            answer = function(*s5_copy.deepcopy(values))
        except Exception as error:
            self.miss(f"{name} does not take the true value: {type(error).__name__}: {str(error)[:200]}")
        if answer is not None:
            self.miss(f"{name} takes the true value and gives back {type(answer).__name__}, not nothing")

    def refuses(self, name, true, changes):
        """Each change is a label and the values of one call; true is the values that they were made from."""
        function = self.function(name)
        if not changes:
            self.miss(f"there is nothing to change for {name}")
        shown, missed = repr(true), []
        for label, values in changes:
            if repr(values) == shown:
                self.miss(f"the change for {name} changes nothing: {label}")
            try:
                function(*s5_copy.deepcopy(values))
            except ValueError:
                continue
            except Exception as error:
                missed.append(f"{label}: raises {type(error).__name__}, not ValueError")
            else:
                missed.append(f"{label}: taken")
        if missed:
            self.miss(f"{name} does not refuse {len(missed)} of {len(changes)} changes: " + "; ".join(missed[:6]))


@pytest.fixture(scope="module")
def s5_module():
    place = str(S5_TREE)
    sys.path.insert(0, place)
    try:
        found = s5_importlib.import_module(S5_HEAD), ""
    except (Exception, SystemExit) as error:
        found = None, f"{type(error).__name__}: {error}"
    yield found
    if place in sys.path:
        sys.path.remove(place)


@pytest.fixture
def s5(s5_module, request):
    return S5Case(request.node.name, *s5_module)


def s5_for(guests):
    return pytest.mark.parametrize("guest", [pytest.param(guest, id=guest.name) for guest in guests])


s5_each_guest = s5_for(S5_GUESTS)


def s5_put(value, keys, new):
    """A copy of the value in which the member at the keys is another one."""
    changed = s5_copy.deepcopy(value)
    place = changed
    for key in keys[:-1]:
        place = place[key]
    place[keys[-1]] = new
    return changed


def s5_without(value, key):
    changed = s5_copy.deepcopy(value)
    del changed[key]
    return changed


def s5_swapped(values, one, two):
    changed = list(values)
    changed[one], changed[two] = changed[two], changed[one]
    return changed


def s5_one_byte(raw, begin=0):
    """The bytes with one letter or digit changed: the first one from begin on, one in the middle, the last one."""
    places = [at for at in range(begin, len(raw)) if raw[at:at + 1].isalnum()]
    changes = []
    for at in sorted({places[0], places[len(places) // 2], places[-1]}):
        new = raw[at] - 1 if raw[at:at + 1] in b"9Zz" else raw[at] + 1
        changes.append((f"byte {at}", raw[:at] + bytes([new]) + raw[at + 1:]))
    return changes


# One guest's packet file


@s5_each_guest
def test_s5_check_product_bytes_takes_the_file(s5, guest):
    s5.function("check_product_bytes")
    s5.takes("check_product_bytes", guest.name, s5.raw_packet(guest.name))


@s5_each_guest
def test_s5_check_product_bytes_refuses_one_byte_changed(s5, guest):
    s5.function("check_product_bytes")
    raw = s5.raw_packet(guest.name)
    s5.refuses("check_product_bytes", (guest.name, raw),
               [(label, (guest.name, changed)) for label, changed in s5_one_byte(raw)])


S5_FACTS = ("id", "repository", "branch", "predecessors", "allowedPaths", "offlineAcceptanceCommands",
            "prefetchCommands", "warmSourceAccess", "sourceReuse", "contracts")


def s5_fact_changes(guest, packet, member):
    """The packet with this one member changed, in each place where it can be."""
    value = packet[member]
    if member in ("id", "repository", "branch", "warmSourceAccess"):
        return [(f"{member} {new!r}", s5_put(packet, [member], new)) for new in (value + "x", value[:-1], "made-up")]
    if member == "predecessors":
        return [(f"predecessor {at + 1}", s5_put(packet, [member, at], S5_NOBODY)) for at in range(len(value))]
    if member == "allowedPaths":
        return [(f"path {at + 1}", s5_put(packet, [member, at], path + "x")) for at, path in enumerate(value)]
    if member == "offlineAcceptanceCommands":
        return [(f"command {at + 1}, word {n + 1}", s5_put(packet, [member, at, n], word + "x"))
                for at, command in enumerate(value) for n, word in enumerate(command)]
    if member == "prefetchCommands":
        return [("a command to fetch", s5_put(packet, [member], [*value, ["make", "prefetch"]]))]
    if member == "sourceReuse":
        return [("a text", s5_put(packet, [member], [*value, "made-up"])),
                ("a mapping", s5_put(packet, [member], [*value, {"repository": "made-up"}]))]
    other = guest.named[:-1] + ("0" if guest.named[-1] != "0" else "1")
    return [(label, s5_put(packet, [member], [text.replace(guest.named, new) for text in value]))
            for label, new in (("the name gone", ""), ("the name cut", guest.named[:12]), ("another name", other))]


@s5_each_guest
def test_s5_check_product_facts_takes_the_packet(s5, guest):
    s5.function("check_product_facts")
    packet = s5.packet(guest.name)
    seen = (packet["id"], packet["repository"], len(packet["predecessors"]), packet["predecessors"][-1])
    told = (guest.name, guest.repository, guest.predecessors, guest.comparator)
    if seen != told:
        s5.miss(f"the packet and the table of S5 are not at one: {seen}, {told}")
    if not any(guest.named in text for text in packet["contracts"]):
        s5.miss(f"no entry of the packet's contracts names {guest.named}")
    s5.takes("check_product_facts", guest.name, packet)


@pytest.mark.parametrize("member", S5_FACTS)
@s5_each_guest
def test_s5_check_product_facts_refuses_another(s5, guest, member):
    s5.function("check_product_facts")
    packet = s5.packet(guest.name)
    s5.refuses("check_product_facts", (guest.name, packet),
               [(label, (guest.name, changed)) for label, changed in s5_fact_changes(guest, packet, member)])


@s5_each_guest
def test_s5_check_key_order_takes_the_packet(s5, guest):
    s5.function("check_key_order")
    s5.takes("check_key_order", s5.packet(guest.name), s5.packet(guest.comparator))


@pytest.mark.parametrize("how", ["two keys that changed places", "one key missing"])
@s5_each_guest
def test_s5_check_key_order_refuses(s5, guest, how):
    s5.function("check_key_order")
    packet, comparator = s5.packet(guest.name), s5.packet(guest.comparator)
    keys = list(packet)
    if how == "one key missing":
        orders = [(f"without {key}", [other for other in keys if other != key]) for key in keys]
    else:
        pairs = [(at, at + 1) for at in range(len(keys) - 1)] + [(0, len(keys) - 1)]
        orders = [(f"{keys[one]} and {keys[two]}", s5_swapped(keys, one, two)) for one, two in pairs]
    s5.refuses("check_key_order", (packet, comparator),
               [(label, ({key: packet[key] for key in order}, comparator)) for label, order in orders])


# One guest against its comparator


@s5_each_guest
def test_s5_check_inheritance_takes_the_packet(s5, guest):
    s5.function("check_inheritance")
    s5.takes("check_inheritance", guest.name, s5.packet(guest.name), s5.packet(guest.comparator))


@pytest.mark.parametrize("how", ["another packet of its repository", "another repository"])
@s5_each_guest
def test_s5_check_inheritance_refuses_as_comparator(s5, guest, how):
    s5.function("check_inheritance")
    packet, comparator = s5.packet(guest.name), s5.packet(guest.comparator)
    if how == "another repository":
        others = [(repr(new), s5_put(comparator, ["repository"], new)) for new in ("made-up", guest.repository + "x")]
    else:
        others = [("the comparator under another id", s5_put(comparator, ["id"], S5_NOBODY))]
        for name in dict.fromkeys([*packet["predecessors"], *comparator["predecessors"]]):
            if name != guest.comparator and (S5_TREE / "task-packets" / f"{name}.yaml").is_file():
                other = s5.packet(name)
                if other["repository"] == guest.repository:
                    others.append((name, other))
    s5.refuses("check_inheritance", (guest.name, packet, comparator),
               [(label, (guest.name, packet, other)) for label, other in others])


@s5_for([guest for guest in S5_GUESTS if guest.predecessors > 1])
def test_s5_check_inheritance_refuses_the_first_predecessor_as_comparator(s5, guest):
    s5.function("check_inheritance")
    packet, comparator = s5.packet(guest.name), s5.packet(guest.comparator)
    first = packet["predecessors"][0]
    s5.refuses("check_inheritance", (guest.name, packet, comparator), [(first, (guest.name, packet, s5.packet(first)))])


@pytest.mark.parametrize("how", ["a command missing", "two commands in the other order", "one predecessor changed"])
@s5_each_guest
def test_s5_check_inheritance_refuses_the_packet_with(s5, guest, how):
    s5.function("check_inheritance")
    packet, comparator = s5.packet(guest.name), s5.packet(guest.comparator)
    member = "offlineAcceptanceCommands"
    commands = packet[member]
    places = [at for at, command in enumerate(commands) if command in comparator[member]]
    if how == "a command missing":
        changes = [(" ".join(command), s5_put(packet, [member], [other for other in commands if other != command]))
                   for command in (commands[at] for at in places)]
    elif how == "two commands in the other order":
        changes = [(f"commands {one + 1} and {two + 1}", s5_put(packet, [member], s5_swapped(commands, one, two)))
                   for one, two in zip(places, places[1:])]
    else:
        changes = s5_fact_changes(guest, packet, "predecessors")
    s5.refuses("check_inheritance", (guest.name, packet, comparator),
               [(label, (guest.name, changed, comparator)) for label, changed in changes])


@pytest.mark.parametrize("how", ["another sha256", "another packet", "the entry missing"])
@s5_each_guest
def test_s5_check_comparators_refuses(s5, guest, how):
    s5.function("check_comparators")
    value = s5.comparators()
    if guest.name not in value:
        s5.miss("productComparators of the head has no entry for the guest")
    if how == "another sha256":
        digest = value[guest.name]["sha256"]
        changes = [(label, s5_put(value, [guest.name, "sha256"], changed.decode()))
                   for label, changed in s5_one_byte(digest.encode())]
        changes.append(("only zeros", s5_put(value, [guest.name, "sha256"], "0" * 64)))
    elif how == "another packet":
        changes = [(new, s5_put(value, [guest.name, "packet"], new)) for new in (S5_NOBODY, guest.name)]
        for other in S5_GUESTS:
            if other is not guest and other.name in value:
                changes.append((other.comparator, s5_put(value, [guest.name, "packet"], other.comparator)))
                changes.append((f"all of {other.comparator}", s5_put(value, [guest.name], value[other.name])))
    else:
        changes = [("no entry", s5_without(value, guest.name))]
    s5.refuses("check_comparators", (value,), [(label, (changed,)) for label, changed in changes])


# One guest in its plan


@s5_each_guest
def test_s5_check_plan_takes_the_plan(s5, guest):
    s5.function("check_plan")
    raw = s5.given("_verified", guest.plan)
    s5.item(raw, guest.name, guest.item)
    s5.takes("check_plan", guest.plan, raw)


@pytest.mark.parametrize("how", ["one byte changed", "another number", "one line further up", "missing"])
@s5_each_guest
def test_s5_check_plan_refuses_the_item(s5, guest, how):
    s5.function("check_plan")
    raw = s5.given("_verified", guest.plan)
    lines, at = s5.item(raw, guest.name, guest.item)
    behind = len(str(guest.item))
    if how == "one byte changed":
        changes = [(label, [*lines[:at], line, *lines[at + 1:]]) for label, line in s5_one_byte(lines[at], behind)]
    elif how == "another number":
        changes = [(str(number), [*lines[:at], str(number).encode() + lines[at][behind:], *lines[at + 1:]])
                   for number in (guest.item - 1, guest.item + 1, guest.item + 100)]
    elif how == "missing":
        changes = [("no item", [*lines[:at], *lines[at + 1:]])]
    else:
        changes = [("before the line above it", s5_swapped(lines, at - 1, at))]
    s5.refuses("check_plan", (guest.plan, raw), [(label, (guest.plan, b"\n".join(new))) for label, new in changes])


# One guest in the head's own packet and plan


def test_s5_check_own_paths_takes_the_own_packet(s5):
    s5.function("check_own_paths")
    s5.takes("check_own_paths", s5.packet(S5_OWN))


@s5_each_guest
def test_s5_check_own_paths_refuses_without_the_file_of(s5, guest):
    s5.function("check_own_paths")
    own, path = s5.packet(S5_OWN), f"task-packets/{guest.name}.yaml"
    if path not in own["allowedPaths"]:
        s5.miss(f"allowedPaths of {S5_OWN} does not hold {path}")
    kept = [other for other in own["allowedPaths"] if other != path]
    s5.refuses("check_own_paths", (own,), [(f"without {path}", (s5_put(own, ["allowedPaths"], kept),))])


def test_s5_check_own_plan_item_takes_the_plan(s5):
    s5.function("check_own_plan_item")
    raw = s5.given("_verified", S5_OWN_PLAN)
    s5.item(raw, S5_OWN)
    s5.takes("check_own_plan_item", raw)


@s5_each_guest
def test_s5_check_own_plan_item_refuses_another_id_for(s5, guest):
    s5.function("check_own_plan_item")
    raw = s5.given("_verified", S5_OWN_PLAN)
    lines, at = s5.item(raw, S5_OWN)
    name = guest.name.encode()
    if name not in lines[at]:
        s5.miss(f"the item of {S5_OWN} does not name the guest")
    changes = []
    for new in (guest.name[:-1] + "9", guest.name + "1", S5_NOBODY):
        changed = [*lines[:at], lines[at].replace(name, new.encode()), *lines[at + 1:]]
        changes.append((new, (b"\n".join(changed),)))
    s5.refuses("check_own_plan_item", (raw,), changes)


@pytest.mark.parametrize("how", ["missing", "twice"])
def test_s5_check_own_plan_item_refuses_the_item(s5, how):
    s5.function("check_own_plan_item")
    raw = s5.given("_verified", S5_OWN_PLAN)
    lines, at = s5.item(raw, S5_OWN)
    if how == "missing":
        changes = [("no item", [*lines[:at], *lines[at + 1:]])]
    else:
        changes = [("one behind the other", [*lines[:at], lines[at], *lines[at:]]),
                   ("the second one at the end", [*lines, lines[at], b""])]
    s5.refuses("check_own_plan_item", (raw,), [(label, (b"\n".join(new),)) for label, new in changes])


# The guests side by side


def test_s5_check_one_per_repository_takes_the_packets(s5):
    s5.function("check_one_per_repository")
    s5.takes("check_one_per_repository", s5.packets())


@s5_for(S5_GUESTS if len(S5_GUESTS) > 1 else ())
def test_s5_check_one_per_repository_refuses_the_repository_of_another_guest_for(s5, guest):
    s5.function("check_one_per_repository")
    packets = s5.packets()
    s5.refuses("check_one_per_repository", (packets,),
               [(other.repository, (s5_put(packets, [guest.name, "repository"], packets[other.name]["repository"]),))
                for other in S5_GUESTS if other is not guest])


def test_s5_check_branch_unique_takes_the_packets(s5):
    s5.function("check_branch_unique")
    s5.takes("check_branch_unique", s5.packets())


@pytest.mark.parametrize("how", ["its branch on a second packet", "another branch"])
@s5_each_guest
def test_s5_check_branch_unique_refuses(s5, guest, how):
    s5.function("check_branch_unique")
    packets = s5.packets()
    branch = packets[guest.name]["branch"]
    if how == "another branch":
        changes = [(new, s5_put(packets, [guest.name, "branch"], new)) for new in (branch + "x", "codex/made-up")]
    else:
        changes = [(name, s5_put(packets, [name, "branch"], branch)) for name in packets if name != guest.name]
        second = {**packets[guest.comparator], "id": S5_NOBODY, "branch": branch}
        changes.append((S5_NOBODY, {**packets, S5_NOBODY: second}))
    s5.refuses("check_branch_unique", (packets,), [(label, (changed,)) for label, changed in changes])


def test_s5_check_comparators_takes_the_heads_own_record(s5):
    s5.function("check_comparators")
    value = s5.comparators()
    told = {guest.name: guest.comparator for guest in S5_GUESTS}
    seen = {name: entry["packet"] for name, entry in value.items()}
    if seen != told:
        s5.miss(f"productComparators of the head and the table of S5 are not at one: {seen}, {told}")
    for guest in S5_GUESTS:
        if value[guest.name]["sha256"] != hashlib.sha256(s5.raw_packet(guest.comparator)).hexdigest():
            s5.miss(f"productComparators of the head has another sha256 than the file of {guest.comparator}")
    s5.takes("check_comparators", value)


@pytest.mark.parametrize("how", ["two guests in the other order", "one entry more"])
def test_s5_check_comparators_refuses_with(s5, how):
    s5.function("check_comparators")
    value = s5.comparators()
    names = list(value)
    if how == "one entry more":
        more = {S5_NOBODY: value[names[-1]]}
        changes = [("behind the others", {**value, **more}), ("before the others", {**more, **value})]
    else:
        if len(names) < 2:
            pytest.skip("one guest alone has no order")
        changes = [(f"{names[one]} and {names[two]}", {name: value[name] for name in s5_swapped(names, one, two)})
                   for one in range(len(names)) for two in range(one + 1, len(names))]
    s5.refuses("check_comparators", (value,), [(label, (changed,)) for label, changed in changes])


# The slot as a whole


def test_s5_check_dispatch_takes_an_empty_list(s5):
    s5.takes("check_dispatch", [])


def test_s5_check_dispatch_refuses_a_list_with_one_text(s5):
    s5.refuses("check_dispatch", ([],), [(text, ([text],)) for text in ("made-up", S5_NOBODY)])


def s5_rule_records(s5):
    s5.function("check_rule_records")
    return s5.given("_verified", S5_RULE), {path: s5.given("_verified", path) for path in S5_RECORDS}


def test_s5_check_rule_records_takes_the_records(s5):
    s5.takes("check_rule_records", *s5_rule_records(s5))


def test_s5_check_rule_records_refuses_the_rule_without_r6(s5):
    rule, records = s5_rule_records(s5)
    value = json.loads(rule)
    refusals = value["refusals"]
    if isinstance(refusals, dict):
        kept = {key: entry for key, entry in refusals.items() if key != "R6"}
    else:
        kept = [entry for entry in refusals
                if not (entry.startswith("R6") if isinstance(entry, str) else "R6" in entry.values())]
    if len(kept) != len(refusals) - 1:
        s5.miss(f"refusals of the rule holds R6 {len(refusals) - len(kept)} times, not once")
    changed = json.dumps({**value, "refusals": kept}, indent=2).encode() + b"\n"
    s5.refuses("check_rule_records", (rule, records), [("without R6", (changed, records))])


@pytest.mark.parametrize("path", S5_RECORDS)
def test_s5_check_rule_records_refuses_one_byte_changed_in(s5, path):
    rule, records = s5_rule_records(s5)
    s5.refuses("check_rule_records", (rule, records),
               [(label, (rule, {**records, path: changed})) for label, changed in s5_one_byte(records[path])])


def s5_findings(count):
    return [f"made-up finding {number:03d}: the path made-up/{number:03d} has two owners" for number in range(count)]


def test_s5_check_ownership_takes_the_made_up_texts(s5):
    s5.takes("check_ownership", s5_findings(S5_FINDINGS))


@pytest.mark.parametrize("more", [1, -1], ids=["one more", "one less"])
def test_s5_check_ownership_refuses(s5, more):
    s5.refuses("check_ownership", (s5_findings(S5_FINDINGS),), [(str(more), (s5_findings(S5_FINDINGS + more),))])


@s5_each_guest
def test_s5_check_ownership_refuses_a_text_that_names(s5, guest):
    true = s5_findings(S5_FINDINGS)
    texts = (guest.name, f"made-up finding: {guest.name} has two owners", f"task-packets/{guest.name}.yaml: made-up")
    s5.refuses("check_ownership", (true,),
               [(f"text {at + 1}, {text}", (s5_put(true, [at], text),))
                for at in (0, S5_FINDINGS // 2, S5_FINDINGS - 1) for text in texts])


# The named exception


def s5_exception(s5, contracts):
    """The place of the entry that holds the named exception, and its sentence, for one guest or for two."""
    holding = [at for at, text in enumerate(contracts) if S5_MARK in text]
    if len(holding) != 1:
        s5.miss(f"{len(holding)} entries of the own packet's contracts hold the words {S5_MARK!r}, not one")
    text = contracts[holding[0]]
    if len(S5_ODD) == 2:
        one, two = S5_ODD
        sentence = S5_SENTENCE.format(one.name, one.unbuilt, two.name, two.unbuilt)
    else:
        alone, = S5_ODD
        sentence = S5_ALONE.format(alone.name, alone.unbuilt)
    if text.count(sentence) != 1:
        s5.miss(f"the entry with the words {S5_MARK!r} holds the sentence {text.count(sentence)} times, not once")
    return holding[0], sentence


def s5_exception_changes(how, guest, contracts, at, sentence):
    def entry(new):
        return [*contracts[:at], contracts[at].replace(sentence, new), *contracts[at + 1:]]

    if how == "missing":
        return [("cut out of its entry", entry("")), ("its entry gone", [*contracts[:at], *contracts[at + 1:]])]
    if how == "one word changed":
        words = sentence.split(" ")
        return [(f"word {n + 1}, {word!r}", entry(" ".join([*words[:n], "made-up", *words[n + 1:]])))
                for n, word in enumerate(words)]
    if how == "in two entries":
        changes = [("an entry more", [*contracts, sentence])]
        other = next((n for n in range(len(contracts)) if n != at), None)
        if other is not None:
            both = f"{contracts[other]} {sentence}"
            changes.append(("behind the text of another entry", s5_put(contracts, [other], both)))
        return changes
    if how == "twice in one entry":
        return [("one behind the other", entry(sentence + " " + sentence))]
    if how == "for two guests":
        true, made_up = (guest.name, guest.unbuilt), (S5_NOBODY, "MADE-UP-002")
        return [("a made-up second guest", entry(S5_SENTENCE.format(*true, *made_up))),
                ("a made-up first guest", entry(S5_SENTENCE.format(*made_up, *true)))]
    cut = sentence
    for clause in (f"{guest.name} names {guest.unbuilt} and ", f" and {guest.name} names {guest.unbuilt}"):
        cut = cut.replace(clause, "")
    changes = [("its id cut out", entry(sentence.replace(guest.name + " ", "")))]
    return changes + ([("its clause cut out", entry(cut))] if cut != sentence else [])


S5_EXCEPTION = [pytest.param(how, None, id=how)
                for how in ("missing", "one word changed", "in two entries", "twice in one entry")]
S5_EXCEPTION += [pytest.param("taken out", guest, id=f"without {guest.name}") for guest in S5_ODD]
if len(S5_ODD) == 1:
    S5_EXCEPTION.append(pytest.param("for two guests", S5_ODD[0], id="in the form for two guests"))


def test_s5_check_named_exception_takes_the_own_packet(s5):
    s5.function("check_named_exception")
    own = s5.packet(S5_OWN)
    if S5_ODD:
        s5_exception(s5, own["contracts"])
    elif any(S5_MARK in text for text in own["contracts"]):
        s5.miss(f"an entry of the own packet's contracts holds the words {S5_MARK!r}, and no guest asks for them")
    s5.takes("check_named_exception", own)


if S5_ODD:
    @pytest.mark.parametrize("how, guest", S5_EXCEPTION)
    def test_s5_check_named_exception_refuses_the_sentence(s5, how, guest):
        s5.function("check_named_exception")
        own = s5.packet(S5_OWN)
        at, sentence = s5_exception(s5, own["contracts"])
        s5.refuses("check_named_exception", (own,),
                   [(label, ({**own, "contracts": changed},))
                    for label, changed in s5_exception_changes(how, guest, own["contracts"], at, sentence)])
else:
    def test_s5_check_named_exception_refuses_the_words_when_no_guest_asks_for_them(s5):
        s5.function("check_named_exception")
        own = s5.packet(S5_OWN)
        contracts = own["contracts"]
        changes = [("an entry more", [*contracts, f"{S5_MARK} to two rules on main: made-up."]),
                   ("the words alone", [*contracts, S5_MARK]),
                   ("behind the first entry", s5_put(contracts, [0], f"{contracts[0]} {S5_MARK}: made-up."))]
        s5.refuses("check_named_exception", (own,),
                   [(label, ({**own, "contracts": changed},)) for label, changed in changes])
