"""The HOST_ISOLATION_NEGATIVES helper (LPK-2a; CONTRACT_309 r3 with erratum-1, 3b).

Its core observes the case's relayed names through the source it is given, by id only, and states no verdict. The
CLI entry binds the frame as the source; the frame owns every effect."""
import hashlib

from probe_frame import NOT_OBSERVED, Observation, main


def seen(name, facts):
    return Observation(name=name, facts=facts, notObserved=None if facts is not None else NOT_OBSERVED)


def both(first, second):
    return None if first is None or second is None else {"first": first, "second": second}


def digest(data):
    return None if data is None else {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}


def executable(data):
    return None if data is None else {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data),
                                       "magicHex": data[:4].hex()}


def core(source):
    ctx = source["context"]
    return [
        seen("ipv4-denied", source["attempt"](ctx, "ipv4")),
        seen("ipv6-denied", source["attempt"](ctx, "ipv6")),
        seen("dns-denied", source["attempt"](ctx, "dns")),
        seen("loopback-denied", source["attempt"](ctx, "loopback")),
        seen("descendants-denied", source["command"](ctx, "spawn-descendant")),
        seen("warm-roots-hidden", source["read"](ctx, "warm-root")),
        seen("credentials-hidden", source["read"](ctx, "credential")),
        seen("sockets-denied", source["attempt"](ctx, "unix-socket")),
        seen("packet-immutable", both(source["read"](ctx, "packet"), source["read"](ctx, "proc-mountinfo"))),
    ]


if __name__ == "__main__":
    main(core)
