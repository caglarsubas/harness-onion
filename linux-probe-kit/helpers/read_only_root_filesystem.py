"""The READ_ONLY_ROOT_FILESYSTEM helper (LPK-2a; CONTRACT_309 r3 with erratum-1, 3b).

The rule is held (DEFERRED_LABEL): the frame refuses it with the hold token before any effect, so this core runs only on
fixtures until the packet that enables the case. Its cluster observations come through the KAP leg, which is not in
this packet, and its query ids are named here only. It states no verdict."""
from probe_frame import NOT_OBSERVED, Observation, main


def seen(name, facts):
    return Observation(name=name, facts=facts, notObserved=None if facts is not None else NOT_OBSERVED)


def core(source):
    ctx = source["context"]
    return [
        seen("root-read-only", source["cluster"](ctx, "root-filesystem")),
        seen("declared-volumes-only", source["cluster"](ctx, "volumes")),
        seen("no-privilege-escalation", source["cluster"](ctx, "privilege-escalation")),
    ]


if __name__ == "__main__":
    main(core)
