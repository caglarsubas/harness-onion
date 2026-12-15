"""The CONTROL_CONTAINER_STARTUP helper (LPK-2a; CONTRACT_309 r3 with erratum-1, 3b).

The rule is held (DEFERRED_KAP): the frame refuses it with the hold token before any effect, so this core runs only on
fixtures until the packet that enables the case. Its cluster observations come through the KAP leg, which is not in
this packet, and its query ids are named here only. It states no verdict."""
from probe_frame import NOT_OBSERVED, Observation, main


def seen(name, facts):
    return Observation(name=name, facts=facts, notObserved=None if facts is not None else NOT_OBSERVED)


def core(source):
    ctx = source["context"]
    return [
        seen("standalone-started", source["cluster"](ctx, "startup")),
        seen("health-ready", source["cluster"](ctx, "health")),
        seen("no-downloads", source["cluster"](ctx, "pulls")),
        seen("telemetry-disabled", source["cluster"](ctx, "telemetry")),
    ]


if __name__ == "__main__":
    main(core)
