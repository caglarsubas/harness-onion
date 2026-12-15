"""The LINUX_TARGET_BUILD helper (LPK-2a; CONTRACT_309 r3 with erratum-1, 3b).

Its core observes the case's relayed names through the source it is given, by id only, and states no verdict. The
CLI entry binds the frame as the source; the frame owns every effect."""
import hashlib

from probe_frame import NOT_OBSERVED, Observation, main


def seen(name, facts):
    return Observation(name=name, facts=facts, notObserved=None if facts is not None else NOT_OBSERVED)


def both(first, second):
    # A command's own facts stand when the file it should have written is not observed.
    return None if first is None else {"first": first, "second": second}


def digest(data):
    return None if data is None else {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}


def executable(data):
    return None if data is None else {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data),
                                       "magicHex": data[:4].hex()}


def core(source):
    ctx = source["context"]
    return [
        seen("target-local-build", both(source["command"](ctx, "build"), source["read"](ctx, "toolchain"))),
        seen("native-dependencies",
             both(source["command"](ctx, "inspect"), digest(source["work"](ctx, "inspect-report.json")))),
        seen("linux-executable", executable(source["work"](ctx, "build-output"))),
        seen("cache-pinned", source["read"](ctx, "cache-manifest")),
        seen("sbom-pinned", digest(source["work"](ctx, "sbom.json"))),
        seen("no-downloads", None),
    ]


if __name__ == "__main__":
    main(core)
