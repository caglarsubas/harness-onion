#!/usr/bin/env python3
"""Execute task-packet command argv without a shell or YAML object construction."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from collections import deque
from pathlib import Path
from typing import Any, BinaryIO

PACKET_ENVIRONMENT = "HARNESS_TASK_PACKET"
OFFLINE_ENVIRONMENT = {
    "UV_OFFLINE": "1",
    "UV_FROZEN": "1",
    "UV_NO_SYNC": "1",
}
EXPECTED_EXECUTION = {
    "wrapperArgv": ["./ci/verify-offline.sh"],
    "packetPathEnvironment": PACKET_ENVIRONMENT,
    "packetPathMode": "HASH_PINNED_READ_ONCE_NO_CHILD_PATH",
    "commandTransport": "ARGV_ARRAY_V1",
    "isolation": "OS_ENFORCED_DENY_ALL_OUTBOUND",
    "sessionScope": "SINGLE_PROCESS_TREE",
    "prefetchOutsideSession": False,
    "offlineEnvironment": OFFLINE_ENVIRONMENT,
}
FORBIDDEN_OFFLINE_TOKENS = {
    "curl",
    "wget",
    "npx",
    "prefetch",
    "fetch",
    "download",
    "install",
    "sync",
    "add",
    "pull",
}
# K6: the closed forms of the single validators. LANES is a constant; nothing in the environment changes it.
LANES = 4
LANE_PREFIX = ["uv", "run", "--offline", "--frozen", "--no-sync", "python"]
LANE_STARTER = "scripts/run_validator.py"
LANE_SCRIPT = re.compile(r"scripts/validate_[a-z0-9_]+\.py")
FORBIDDEN_EXECUTABLE_BASENAMES = {"sh", "bash", "zsh", "dash", "env"}
CHILD_ENVIRONMENT_ALLOWLIST = {
    "CI",
    "GITHUB_ACTIONS",
    "GITHUB_WORKSPACE",
    "HARNESS_OFFLINE_BACKEND",
    "HARNESS_OFFLINE_ENFORCED",
    "HARNESS_OFFLINE_SESSION_ID",
    "HOME",
    "LANG",
    "LC_ALL",
    "LOGNAME",
    "PATH",
    "PYTHONDONTWRITEBYTECODE",
    "TMPDIR",
    "USER",
    "UV_CACHE_DIR",
    "UV_FROZEN",
    "UV_NO_SYNC",
    "UV_OFFLINE",
    "UV_PROJECT_ENVIRONMENT",
    "UV_PYTHON_DOWNLOADS",
    "VIRTUAL_ENV",
}


class PacketTransportError(ValueError):
    """The hash-pinned packet transport is malformed or unsafe."""


def read_packet_bytes(path: Path) -> tuple[bytes, str, str]:
    """Read the packet once; return its bytes, their strict UTF-8 text and the sha256 of exactly those bytes."""

    flags = os.O_RDONLY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):   # a named pipe without a writer: the open returns, and the check below refuses it
        flags |= os.O_NONBLOCK
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise PacketTransportError("packet cannot be opened") from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise PacketTransportError("HARNESS_TASK_PACKET must name a regular file")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read()
    except OSError as exc:
        raise PacketTransportError("packet cannot be read") from exc
    finally:
        try:
            os.close(descriptor)
        except OSError as exc:   # refused like a packet that cannot be read, so the runner's own lines still come
            raise PacketTransportError("packet cannot be closed") from exc
    if raw.startswith(b"\xef\xbb\xbf"):
        raise PacketTransportError("packet starts with a UTF-8 byte order mark")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise PacketTransportError("packet is not strict UTF-8") from exc
    if b"\r\n" in raw:
        raise PacketTransportError("packet has CRLF line endings")
    if b"\r" in raw:
        raise PacketTransportError("packet has a bare carriage return")
    return raw, text, hashlib.sha256(raw).hexdigest()


def read_packet_text(path: Path) -> tuple[str, str]:
    _, text, digest = read_packet_bytes(path)
    return text, digest


def verify_packet_digest(path: Path, expected_digest: str) -> None:
    """Fail if a child replaced or changed the packet authority."""

    _, actual_digest = read_packet_text(path)
    if actual_digest != expected_digest:
        raise PacketTransportError("packet authority changed during execution")


def load_json_field(packet_text: str, field: str) -> Any:
    prefix = f"{field}:"
    matches = [line[len(prefix) :].strip() for line in packet_text.splitlines() if line.startswith(prefix)]
    if len(matches) != 1 or not matches[0]:
        raise PacketTransportError(f"packet must contain one inline JSON {field} field")
    try:
        return json.loads(matches[0])
    except json.JSONDecodeError as exc:
        raise PacketTransportError(f"packet {field} is not inline JSON") from exc


def load_command_field(packet_text: str, field: str) -> list[list[str]]:
    value = load_json_field(packet_text, field)
    if not isinstance(value, list):
        raise PacketTransportError(f"packet {field} must be an array")
    commands: list[list[str]] = []
    for index, command in enumerate(value):
        if not isinstance(command, list) or not command:
            raise PacketTransportError(f"packet {field}[{index}] must be a non-empty argv array")
        if not all(isinstance(argument, str) and argument and "\x00" not in argument for argument in command):
            raise PacketTransportError(f"packet {field}[{index}] has an invalid argv value")
        commands.append(command)
    return commands


def validate_direct_argv(command: list[str]) -> None:
    if Path(command[0]).name in FORBIDDEN_EXECUTABLE_BASENAMES:
        raise PacketTransportError(f"shell/environment executable is forbidden: {command[0]}")


def validate_offline_argv(command: list[str]) -> None:
    validate_direct_argv(command)
    folded = {argument.casefold() for argument in command}
    overlap = sorted(folded & FORBIDDEN_OFFLINE_TOKENS)
    if overlap:
        raise PacketTransportError(f"network/prefetch token is forbidden offline: {overlap[0]}")
    if command[:2] == ["make", "verify-offline"]:
        raise PacketTransportError("recursive make verify-offline is forbidden")
    if command[0] == "uv":
        missing = [flag for flag in ("--offline", "--frozen", "--no-sync") if flag not in command]
        if missing:
            raise PacketTransportError(f"offline uv argv is missing {', '.join(missing)}")


def validate_execution_contract(packet_text: str) -> None:
    actual = load_json_field(packet_text, "offlineExecution")
    if actual != EXPECTED_EXECUTION:
        raise PacketTransportError("packet offlineExecution does not match ARGV_ARRAY_V1 contract")


def scrub_environment(environment: dict[str, str]) -> dict[str, str]:
    return {
        name: value
        for name, value in environment.items()
        if name in CHILD_ENVIRONMENT_ALLOWLIST
    }


def _no_inheritable_fds() -> None:
    for name in os.listdir("/dev/fd"):
        fd = int(name)
        if fd > 2:
            try:
                inheritable = os.get_inheritable(fd)
            except OSError:
                continue
            if inheritable:
                raise SystemExit(f"packet runner refused: descriptor {fd} is inheritable")


def runs_in_lane(command: list[str]) -> bool:
    """Only the two closed forms of a single validator run beside others; every other command runs alone."""

    words = command[len(LANE_PREFIX) :] if command[: len(LANE_PREFIX)] == LANE_PREFIX else []
    if words[:1] == [LANE_STARTER]:
        words = words[1:]
    return len(words) == 1 and LANE_SCRIPT.fullmatch(words[0]) is not None


def _start(command: list[str], environment: dict[str, str], output: BinaryIO | None) -> subprocess.Popen[bytes]:
    # MET-007 [PC-5]: posix_spawn, not fork+exec (about 50 s of argv 63 under 12 workers, slot 288 BISECT2): an absolute
    # executable and close_fds=False let CPython take its posix_spawn path; PEP 446 keeps this process's own descriptors
    # non-inheritable, and _no_inheritable_fds() refuses the run if any descriptor above 2 is inheritable. No session and
    # no process group of its own: whoever ends the runner's group ends every lane.
    _no_inheritable_fds()
    executable = shutil.which(command[0], path=environment.get("PATH")) or command[0]
    return subprocess.Popen([executable, *command[1:]], env=environment, shell=False, close_fds=False, stdout=output,
                            stderr=None if output is None else subprocess.STDOUT)


def run_commands(
    commands: list[list[str]],
    *,
    environment: dict[str, str],
    packet_path: Path,
    packet_digest: str,
    phase: str,
) -> int:
    """Run every command and print each one's argv line and output in the packet's order.

    Commands of the two closed forms run in LANES lanes, each into a file without a name. Any other command starts when
    all before it have ended and been printed, runs alone and writes straight to this process's output. After a command
    that ends other than 0, a changed packet or a failed start nothing more starts; the running ones end by themselves,
    and from then on each output is printed as soon as its command has ended. A failed start and a changed packet have a
    line of their own at once, so that a hang cannot hide any of the three. Before each start every command that
    has ended is taken, and printed as soon as the order allows, until a look finds no further one (issue 315); one
    that fails after that look can still be followed by one start."""

    def say(text: str) -> None:
        print(f"{phase} {text}", flush=True)

    def say_argv(command: list[str]) -> None:
        say("argv: " + json.dumps(command, separators=(",", ":")))

    def show(number: int) -> None:
        code, seconds, cpu, output = ended[number]
        size = ""
        if output is not None:
            say_argv(commands[number - 1])
            # A child that a command left behind shares the file's position: read by place and never move it.
            length, place, last = os.fstat(output.fileno()).st_size, 0, b""
            while place < length and (piece := os.pread(output.fileno(), min(1 << 20, length - place), place)):
                sys.stdout.buffer.write(piece)
                place, last = place + len(piece), piece[-1:]
            output.close()
            if last not in (b"", b"\n"):
                sys.stdout.buffer.write(b"\n")
            size = f" bytes {place}"
        say(f"end: {number} exit {code} seconds {seconds:.2f} cpu {cpu:.2f}{size}")

    waiting = deque(enumerate(commands, 1))
    running: dict[int, tuple[int, int, float, BinaryIO | None, subprocess.Popen[bytes]]] = {}
    ended: dict[int, tuple[int, float, float, BinaryIO | None]] = {}
    printed: set[int] = set()
    refusal: BaseException | None = None

    def broken() -> bool:
        return refusal is not None or any(code for code, _, _, _ in ended.values())

    def take(pid: int, status: int, usage: Any) -> None:
        nonlocal refusal
        number, _, began, output, process = running.pop(pid)
        process.returncode = os.waitstatus_to_exitcode(status)
        ended[number] = (process.returncode, time.monotonic() - began, usage.ru_utime + usage.ru_stime, output)
        try:
            verify_packet_digest(packet_path, packet_digest)
        except PacketTransportError as exc:
            if refusal is None:
                refusal = exc
                say(f"refused: {number} PacketChanged")

    def settle() -> None:
        while True:
            for pid in list(running):
                done, status, usage = os.wait4(pid, os.WNOHANG)
                if done:
                    take(pid, status, usage)
            due = sorted(set(ended) - printed)
            if not broken():
                due = [number for place, number in enumerate(due, len(printed) + 1) if number == place]
            if not due:
                return
            for number in due:
                printed.add(number)
                show(number)

    while True:
        settle()
        while waiting and not broken():
            number, command = waiting[0]
            together = runs_in_lane(command)
            if running and (not together or len(running) >= LANES or any(row[3] is None for row in running.values())):
                break
            lane = min(set(range(1, LANES + 1)) - {row[1] for row in running.values()})
            try:
                output = tempfile.TemporaryFile() if together else None
                say(f"start: {number} " + (f"lane {lane}" if together else "alone"))
                if not together:
                    say_argv(command)
                process = _start(command, environment, output)
            except (OSError, UnicodeError, SystemExit) as exc:
                refusal = exc
                say(f"refused: {number} {type(exc).__name__}")
                break
            waiting.popleft()
            running[process.pid] = (number, lane, time.monotonic(), output, process)
            settle()
        if not running:
            break
        pid, status, usage = os.wait4(next(iter(running)) if len(running) == 1 else -1, 0)
        if pid in running:
            take(pid, status, usage)
    failed = [number for number in sorted(ended) if ended[number][0] != 0]
    if failed or refusal is not None:
        rest = f"not run: {waiting[0][0]} to {waiting[-1][0]}" if waiting else "none left out"
        why = ", ".join(f"{number} ended {ended[number][0]}" for number in failed) or type(refusal).__name__
        say(f"stopped: {why}; {rest}")
    if refusal is not None:
        raise refusal
    if failed:
        return ended[failed[0]][0]
    if len(printed) != len(commands):
        raise SystemExit("packet runner refused: not every command was run and printed")
    return 0


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    return parser.parse_args()


def main() -> int:
    parse_arguments()
    raw_path = os.environ.get(PACKET_ENVIRONMENT)
    if not raw_path:
        raise PacketTransportError(f"{PACKET_ENVIRONMENT} is required")
    packet_path = Path(raw_path)
    packet_text, packet_digest = read_packet_text(packet_path)
    validate_execution_contract(packet_text)
    prefetch_commands = load_command_field(packet_text, "prefetchCommands")
    offline_commands = load_command_field(packet_text, "offlineAcceptanceCommands")
    for command in prefetch_commands + offline_commands:
        validate_direct_argv(command)
    for command in prefetch_commands:
        if command != ["make", "prefetch"]:
            raise PacketTransportError(
                f"prefetch argv is not the local-cache-only entry point: {command}"
            )
    for command in offline_commands:
        validate_offline_argv(command)

    environment = scrub_environment(os.environ.copy())
    if environment.get("HARNESS_OFFLINE_ENFORCED") != "1":
        raise PacketTransportError("packet execution requires OS egress isolation")
    for name, value in OFFLINE_ENVIRONMENT.items():
        if environment.get(name) != value:
            raise PacketTransportError(f"offline environment requires {name}={value}")
    canary = Path(__file__).with_name("network_canary.py")
    result = subprocess.run(
        [sys.executable, "-I", str(canary)],
        env=environment,
        shell=False,
        check=False,
    )
    if result.returncode != 0:
        return result.returncode
    verify_packet_digest(packet_path, packet_digest)

    print(
        f"packet={packet_digest} phases=prefetch,offline "
        f"session={environment.get('HARNESS_OFFLINE_SESSION_ID', 'missing')}",
        flush=True,
    )
    prefetch_result = run_commands(
        prefetch_commands,
        environment=environment,
        packet_path=packet_path,
        packet_digest=packet_digest,
        phase="prefetch-local-cache-only",
    )
    if prefetch_result != 0:
        return prefetch_result
    return run_commands(
        offline_commands,
        environment=environment,
        packet_path=packet_path,
        packet_digest=packet_digest,
        phase="offline-acceptance",
    )


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except PacketTransportError as exc:
        print(f"packet transport refused: {exc}", file=sys.stderr)
        raise SystemExit(2)
