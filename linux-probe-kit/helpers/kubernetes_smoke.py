"""The KUBERNETES_SMOKE helper (LPK-2a; CONTRACT_309 r3 with erratum-1, 3b).

The rule is held (DEFERRED_KAP): the frame refuses it with the hold token before any effect, so this core runs only on
fixtures until the packet that enables the case. Its cluster observations come through the KAP leg, which is not in
this packet, and its query ids are named here only. It states no verdict."""
from probe_frame import NOT_OBSERVED, Observation, main


def seen(name, facts):
    return Observation(name=name, facts=facts, notObserved=None if facts is not None else NOT_OBSERVED)


def core(source):
    ctx = source["context"]
    return [
        seen("namespace-pinned", source["cluster"](ctx, "namespace")),
        seen("quota-pinned", source["cluster"](ctx, "quota")),
        seen("admission-enforced", source["cluster"](ctx, "admission")),
        seen("readiness-passed", source["cluster"](ctx, "readiness")),
        seen("run-labelled-cleanup", source["cluster"](ctx, "cleanup")),
    ]


if __name__ == "__main__":
    main(core)
