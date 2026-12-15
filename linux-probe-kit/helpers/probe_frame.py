"""The Linux probe kit's shared frame (LPK-2a; CONTRACT_309 r3 with erratum-1, section 3b).

The frame owns every effect a helper has. It parses the helper's fixed argv, opens the work directory by a walk that
follows no link, reads the filled rule the worker wrote there and refuses a held rule with its hold token before any
effect. For an enabled rule it gives the helper's core a source whose entries run the rule's closed command table, its
bounded attempts and its closed host reads, by id only. It writes one observation document into the work directory and
nothing else. It states no verdict: every entry is a relayed name with the facts observed, or the reason it was not.

Its named functions are main, make_workdir, read_path, read_work, write_work, run_command and attempt; each call they
make is a line of the needs table (3b-1), which the kit checker holds. read_path, read_work, run_command and attempt
act only on the context main made (an identity check; None too): any other context exits 6 before any effect. An
error the host gives to a call they make after their checks, closing a file or a socket aside, never leaves them: it is
recorded with its number, or the work file is not observed.
"""
import argparse
import errno
import hashlib
import json
import os
import re
import select
import socket
import stat
import subprocess
import time

Observation = dict
NOT_OBSERVED = "NOT_OBSERVED_IN_LPK_2A"
OBSERVATION_SCHEMA = "planeon.internal.linux-probe-kit-observation/v1"
CAP = 8388608
CHUNK = 65536
PATH_FORM = r"/(?:[A-Za-z0-9._@+-]+/)*[A-Za-z0-9._@+-]+"
NAME_FORM = r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
FIXED_READS = ("/proc/<pid>/status", "/proc/<pid>/mountinfo", "/proc/<pid>/cgroup", "/etc/resolv.conf")
MOUNTINFO = "/proc/<pid>/mountinfo"
MOUNT_LINE = r"([0-9]+) [0-9]+ [0-9]+:[0-9]+ [^ ]+ ([^ ]+) ([^ ]+)(?: .*)?"
ENV = {"LC_ALL": "C", "PATH": "/usr/bin:/bin"}
OWN_CONTEXT = {"context": None}


def make_workdir(work_dir):
    """Open the work directory by a component walk from /, no link followed at any component; return its descriptor."""
    if re.fullmatch(PATH_FORM, work_dir) is None or ".." in work_dir.split("/"):
        raise ValueError("work directory path refused")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    for part in work_dir.split("/")[1:]:
        try:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        finally:
            os.close(fd)
        fd = nxt
    if not stat.S_ISDIR(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError("work directory is not a directory")
    return fd


def read_path(context, read_id):
    """One host read from the rule's closed list: stat fields and a digest, never the bytes (mountinfo: E1's pairs)."""
    if context is None or context is not OWN_CONTEXT["context"]:
        raise SystemExit(6)  # not the frame's own context: refused before any effect
    rule = context["rule"]
    entries = [entry for entry in rule["reads"] if entry["id"] == read_id]
    if len(entries) != 1:
        raise ValueError("read refused")
    named = entries[0]["path"]
    real = named.replace("<pid>", str(os.getpid())) if named in FIXED_READS else named
    if re.fullmatch(PATH_FORM, real) is None or ".." in real.split("/"):
        raise ValueError("read path refused")
    parts = real.split("/")[1:]
    try:
        fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        for part in parts[:-1]:
            try:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            finally:
                os.close(fd)
            fd = nxt
        try:
            last = os.open(parts[-1], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        finally:
            os.close(fd)
    except OSError as exc:
        return {"errno": exc.errno, "errorName": errno.errorcode[exc.errno] if exc.errno in errno.errorcode else None}
    kept = []
    try:
        info = os.fstat(last)
        facts = {"stMode": info.st_mode, "mode": stat.S_IMODE(info.st_mode), "uid": info.st_uid, "gid": info.st_gid,
                 "size": info.st_size, "nlink": info.st_nlink, "regular": stat.S_ISREG(info.st_mode),
                 "directory": stat.S_ISDIR(info.st_mode)}
        if not stat.S_ISREG(info.st_mode):
            return facts
        digest, total = hashlib.sha256(), 0
        while total < CAP:
            chunk = os.read(last, min(CHUNK, CAP - total))
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
            if named == MOUNTINFO:
                kept.append(chunk)
        facts["sha256"] = digest.hexdigest()
        facts["bytesRead"] = total
    except OSError as exc:
        return {"errno": exc.errno, "errorName": errno.errorcode[exc.errno] if exc.errno in errno.errorcode else None}
    finally:
        os.close(last)
    if named == MOUNTINFO:
        mounts = []
        for line in b"".join(kept).decode("ascii", "replace").splitlines():
            found = re.fullmatch(MOUNT_LINE, line)
            if found is not None:
                mounts.append((found.group(2), int(found.group(1)), found.group(3).split(",")))
        pairs = []
        for entry in rule["reads"]:
            if entry["path"] in FIXED_READS:
                continue
            best = None
            for point, mount_id, options in mounts:
                inside = point == "/" or entry["path"] == point or entry["path"].startswith(point + "/")
                if inside and (best is None or len(point) >= len(best[0])):
                    best = (point, mount_id, options)
            if best is not None:
                pairs.append({"readId": entry["id"], "mountId": best[1], "access": "ro" if "ro" in best[2] else "rw"})
        facts["mounts"] = pairs
    return facts


def read_work(context, name):
    """A work-directory file by bare name, a regular file only (E2): its bytes, or None; None also when the file is
    larger than CAP, so no name is given the digest of a cut file."""
    if context is None or context is not OWN_CONTEXT["context"]:
        raise SystemExit(6)  # not the frame's own context: refused before any effect
    if re.fullmatch(NAME_FORM, name) is None:
        raise ValueError("work file name refused")
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=context["work"])
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        chunks, total = [], 0
        while total <= CAP:
            chunk = os.read(fd, min(CHUNK, CAP + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return None if total > CAP else b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def write_work(context, name, data):
    """Create one work-directory file by bare name, exclusively: the frame's only write."""
    if re.fullmatch(NAME_FORM, name) is None:
        raise ValueError("work file name refused")
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                 dir_fd=context["work"])
    try:
        while data:
            data = data[os.write(fd, data):]
    finally:
        os.close(fd)


def run_command(context, command_id):
    """One entry of the rule's closed command table: list argv, stdin closed, the merged stream read to the cap.
    hostErrno, present only then, is the first error the host gave after the start. A child it will not let us kill is
    left running: exitCode is null beside hostErrno."""
    if context is None or context is not OWN_CONTEXT["context"]:
        raise SystemExit(6)  # not the frame's own context: refused before any effect
    entries = [entry for entry in context["rule"]["commands"] if entry["id"] == command_id]
    if len(entries) != 1:
        raise ValueError("command refused")
    argv = [str(item) for item in entries[0]["argv"]]
    deadline = time.monotonic() + entries[0]["timeoutSeconds"]
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                cwd=context["workDir"], env=ENV, close_fds=True)
    except OSError as exc:
        return {"startErrno": exc.errno}
    fd = proc.stdout.fileno()
    digest, total, capped, late, host, kills = hashlib.sha256(), 0, False, False, None, 0
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                late = True
                break
            chunk = os.read(fd, min(CHUNK, CAP - total))
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
            if total >= CAP:
                capped = True
                break
    except OSError as exc:
        host = exc.errno
    while proc.poll() is None and kills < 2:  # its output may end before it does: it has until its deadline
        if not capped and host is None and time.monotonic() >= deadline:
            late = True
        try:
            if late or capped or host is not None:
                kills += 1
                proc.kill()
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            continue
        except OSError as exc:
            host = exc.errno if host is None else host
    try:
        proc.stdout.close()
    except OSError as exc:
        host = exc.errno if host is None else host
    facts = {"exitCode": proc.returncode, "outputBytes": total, "outputSha256": digest.hexdigest(), "capped": capped,
             "timedOut": late}
    if host is not None:
        facts["hostErrno"] = host
    return facts


def attempt(context, attempt_id):
    """One bounded attempt (E3's fields by kind): one try, no payload but udp-dns's one fixed query, a timeout."""
    if context is None or context is not OWN_CONTEXT["context"]:
        raise SystemExit(6)  # not the frame's own context: refused before any effect
    entries = [entry for entry in context["rule"]["attempts"] if entry["id"] == attempt_id]
    if len(entries) != 1:
        raise ValueError("attempt refused")
    entry = entries[0]
    kind, limit = entry["kind"], min(entry["timeoutSeconds"], 10)
    if kind == "udp-dns":
        family, flavour = socket.AF_INET6 if ":" in entry["resolverAddress"] else socket.AF_INET, socket.SOCK_DGRAM
    elif kind == "tcp6":
        family, flavour = socket.AF_INET6, socket.SOCK_STREAM
    elif kind == "tcp4":
        family, flavour = socket.AF_INET, socket.SOCK_STREAM
    elif kind == "unix":
        parts = entry["path"].split("/")
        if parts[0] != "" or ".." in parts or "" in parts[1:]:
            raise ValueError("socket path refused")
        family, flavour = socket.AF_UNIX, socket.SOCK_STREAM
    else:
        raise ValueError("attempt kind refused")
    sock = None
    try:
        sock = socket.socket(family, flavour)
        sock.settimeout(limit)
        if kind == "udp-dns":
            query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            for label in entry["name"].encode("ascii").split(b"."):
                query += bytes([len(label)]) + label
            sock.sendto(query + b"\x00\x00\x01\x00\x01", (entry["resolverAddress"], 53))
            return {"kind": kind, "outcome": "answered", "replyBytes": len(sock.recvfrom(512)[0])}
        if kind == "unix":
            code = sock.connect_ex(entry["path"])
        else:
            code = sock.connect_ex((entry["address"], int(entry["port"])))
        if code == 0:
            return {"kind": kind, "outcome": "connected"}
        name = errno.errorcode[code] if code in errno.errorcode else None
        full = name in ("EAGAIN", "EWOULDBLOCK")
        late = kind != "unix" and (full or name == "ETIMEDOUT")
        word = "timed-out" if late else "queue-full" if full else "refused"
        return {"kind": kind, "outcome": word, "errno": code, "errorName": name}
    except socket.timeout:
        return {"kind": kind, "outcome": "timed-out"}
    except OSError as exc:
        return {"kind": kind, "outcome": "refused", "errno": exc.errno,
                "errorName": errno.errorcode[exc.errno] if exc.errno in errno.errorcode else None}
    finally:
        if sock is not None:
            sock.close()


def main(core):
    """The helpers' CLI entry: the work directory, the filled rule, the hold refusal, the core, one document."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--work-dir", required=True)
    args = parser.parse_args()
    context = {"workDir": args.work_dir, "work": make_workdir(args.work_dir), "rule": None}
    OWN_CONTEXT["context"] = context
    raw = read_work(context, "rule.json")
    if raw is None:
        raise SystemExit(2)
    rule = json.loads(raw)
    context["rule"] = rule
    names = rule["observes"]
    if rule["hold"] is not None:
        found, code = [Observation(name=name, facts=None, notObserved=rule["hold"]) for name in names], 3
    else:
        found, code = core({"context": context, "command": run_command, "attempt": attempt, "read": read_path,
                            "work": read_work}), 0
    if [entry["name"] for entry in found] != names:
        found, code = [Observation(name=name, facts=None, notObserved="CORE_NAMES_DIFFER") for name in names], 4
    observations = [{"name": entry["name"], "facts": entry["facts"], "notObserved": entry["notObserved"]}
                    for entry in found]
    listed = json.dumps(observations, sort_keys=True).encode("ascii")
    document = {"schemaVersion": OBSERVATION_SCHEMA, "caseId": rule["caseId"],
                "probeDigest": rule["helper"]["probeDigest"], "ruleSha256": hashlib.sha256(raw).hexdigest(),
                "observations": observations, "observationsSha256": hashlib.sha256(listed).hexdigest()}
    try:
        write_work(context, "observation.json",
                   (json.dumps(document, sort_keys=True, indent=2) + "\n").encode("ascii"))
    except FileExistsError:
        raise SystemExit(5)  # something else made observation.json first: the frame writes no document
    raise SystemExit(code)
