#!/usr/bin/env python3
"""I05 broker-gate channel v5: the v4 model with several cases under one run nonce.

DATA_CHECK_ONLY reference model for the private interface between the capacity broker and the effect gate. It is the
successor of `i05_gate_channel_v4` (adopted and frozen) and starts from its text. The rules stand in
`architecture/i05-gate-channel-v5/README.md`; "README" in a comment below names a section of that file. The wire is
unchanged: frames keep the v3 schema and version (`planeon.internal.effect-gate-frame/v3`). v5 changes this:

- a run nonce binds once for each of its cases, no longer once; all its cases bind in one generation (README 3);
- the configuration lists the cases of each nonce and is refused in a fixed order (README 2);
- once the end of a run's time is recorded, no further case of its nonce binds (README 4);
- a start on a journal that is already there compares each record with the configuration, counts all actions of the
  generation, and takes a record of any other form than README 6 has as torn (README 5 and 6).

- `decode_frame` and `check_frame` check one frame: canonical duplicate-free bytes, exact builtins, the closed schema
  and the envelope bounds.
- `render_request` derives the one I04 request an armed action permits (method, path, query, headers and body).
- `Gate` replays a transcript of broker frames, I04 connection events, upstream events and failures, and returns every
  gate decision: response payloads, fatal channel closures, forwarding decisions with the refusal reason, the I07 drain
  answer, and the resulting generation state. Every state change the gate relies on after a restart is a durable journal
  record; a failed record also writes a failure marker on a separate failure domain, and a restart rebuilds the gate's
  actions from the journal and the marker alone.
- `replay` runs one transcript; `start_on_journal` is a start on a journal that is already there.
- `whole_record` says whether an entry of a journal is a whole record.
- `convert_v3_config` (v4's own, unchanged) and `convert_v4_config` bring older configurations into v5's form.
- `check_agreement` applies the ACTION_OUTCOME to RESOURCE_RESULT mapping table.

The gate observes the worker that a BIND names as in v4: `cgroup.procs` of the probe-worker cgroup, `pidfd_open`, the
start time in `/proc/<pid>/stat`, `cgroup.procs` again, and the pidfd at the end. Each failure is the one wire answer
WORKER_NOT_OBSERVED; its cause stays in the local log `Gate.observations`.

None of it opens a socket, forwards a request or grants authority. A gate response is an observation of gate-owned
state, never a capability.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
from typing import Any

FRAME_VERSION = "planeon.internal.effect-gate-frame/v3"
TEMPLATE_VERSION = "planeon.internal.effect-gate-template/v1"   # the action template is unchanged from v1
MODEL_VERSION = "planeon.internal.effect-gate-model/v5"            # the gate model; the wire stays v3
# The broker's probe-worker cgroup (resolved W01 4.2; SELinux matrix v5 planeon_cgroup_worker_t), relative to the
# cgroup2 root.
PROBE_WORKER_CGROUP = "/planeon.slice/planeon-capacity-broker.service/probe-worker"
OBSERVATION_STEPS = ("CGROUP_PROCS", "PIDFD_OPEN", "STAT", "CGROUP_RECHECK", "PIDFD_ALIVE")
# The local diagnostic causes of a refused observation; the frame answer is always WORKER_NOT_OBSERVED (Q-I5-2).
READ_FAILURES = {"CGROUP_PROCS": "CGROUP_PROCS_UNREADABLE", "PIDFD_OPEN": "PIDFD_OPEN_FAILED", "STAT": "STAT_UNREADABLE",
                 "CGROUP_RECHECK": "CGROUP_RECHECK_UNREADABLE", "PIDFD_ALIVE": "PIDFD_POLL_FAILED"}
OBSERVATION_CAUSES = tuple(READ_FAILURES.values()) + ("NOT_A_MEMBER", "PROCESS_GONE", "START_MISMATCH",
                                                      "NOT_IN_PROBE_WORKER_CGROUP", "PIDFD_EXITED")
# Every (failing step, local cause) the observation can give.
OBSERVATION_OUTCOMES = (("CGROUP_PROCS", "CGROUP_PROCS_UNREADABLE"), ("CGROUP_PROCS", "NOT_A_MEMBER"),
                        ("PIDFD_OPEN", "PIDFD_OPEN_FAILED"), ("PIDFD_OPEN", "PROCESS_GONE"),
                        ("STAT", "STAT_UNREADABLE"), ("STAT", "PROCESS_GONE"), ("STAT", "START_MISMATCH"),
                        ("CGROUP_RECHECK", "CGROUP_RECHECK_UNREADABLE"), ("CGROUP_RECHECK", "NOT_IN_PROBE_WORKER_CGROUP"),
                        ("PIDFD_ALIVE", "PIDFD_POLL_FAILED"), ("PIDFD_ALIVE", "PIDFD_EXITED"))
# Test inputs only: the kernel changes between the gate's reads (closed shapes).
KERNEL_EVENTS = {"KERNEL_SPAWN": {"type", "pid", "startTicks", "cgroup"}, "KERNEL_EXIT": {"type", "pid"},
                 "KERNEL_MOVE": {"type", "pid", "cgroup"}}
OPERATIONS = ("GENERATION_STATUS", "BIND_EXECUTION", "ARM_ACTION", "ACTION_OUTCOME", "CLOSE_GENERATION")
STATES = ("INSPECTING", "ACTIVE", "DRAINING", "CLOSED", "INVALIDATED", "HELD")
CLOSE_REASONS = ("NORMAL_DRAIN", "REVOCATION", "EXPIRY", "PEER_FAILURE", "STORAGE_FAILURE", "OBSERVATION_FAILURE",
                 "RECONCILIATION_REQUIRED")
CLASSIFICATIONS = ("NOT_FORWARDED", "DELIVERED_RESULT", "IO_AMBIGUOUS")
# The I07 drain answer: PENDING (wait), OPEN (the A3 fence holds; a policy write may begin), HELD (no write).
DRAIN_ANSWERS = ("PENDING", "OPEN", "HELD")
# Refusals no reachable interleaving produces in this model; the gate still checks them (defence in depth).
UNREACHABLE_REFUSALS = ("STAMP_MISMATCH", "ALREADY_CONSUMED")
CORRELATION_REFUSALS = ("STAMP_NONE", "CERTIFICATE_MISMATCH", "REQUEST_MISMATCH") + UNREACHABLE_REFUSALS
PLURALS = {"Pod": "pods", "ConfigMap": "configmaps", "Service": "services"}
MAX_FRAME_BYTES = 16384
MAX_DEPTH = 16
MAX_SEQUENCE = 2147483647
ZERO_DIGEST = "sha256:" + "0" * 64
# v5: the closed members of a run and of a case (README 2), and the text of a start that the comparison ends (5.2).
RUN_MEMBERS = {"bindingDigest", "serverCertificateDigest", "cases"}
CASE_MEMBERS = {"requestDigest", "manifests"}
DOES_NOT_FIT = "a journal record does not fit the signed configuration"


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def refuse_for(message: str, alternatives: list) -> None:
    """A refusal that can have several grounds. Its text is the one argument, as everywhere; the letters of the grounds
    that hold hang on the exception for the checker only."""
    if alternatives:
        error = ValueError(message)
        error.alternatives = list(alternatives)
        raise error


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def sha(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def frame_digest(frame: dict) -> str:
    return sha(canonical(frame))


def identity_of(manifest: dict) -> str:
    """A manifest's object identity: kind, namespace and name (the API server's uniqueness key)."""
    return "%s/%s/%s" % (manifest["kind"], manifest["namespace"], manifest["name"])


def template_digest(verb: str, api_version: str, kind: str, namespace: str, name: str, uid: str | None,
                    manifest_digest: str) -> str:
    """The ARM_ACTION request template: the canonical identity of one permitted action."""
    return sha(canonical({"schemaVersion": TEMPLATE_VERSION, "verb": verb, "apiVersion": api_version, "kind": kind,
                          "namespace": namespace, "name": name, "uid": uid, "manifestDigest": manifest_digest}))


def delete_options(uid: str) -> bytes:
    """The only DeleteOptions body a DELETE may carry: the recorded-UID precondition."""
    return canonical({"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": uid}})


def render_request(verb: str, manifest: dict, uid: str | None, endpoint: str) -> dict:
    """The exact I04 request an armed action permits: the request-head bytes and the body digest. A1
    requires the received head bytes and body to equal them byte for byte, and the gate forwards these
    rendered bytes. Any other method, target, query parameter (dryRun, watch, gracePeriodSeconds, ...),
    version, header field, name case, order, duplicate, folding, transfer-coding or body is refused."""
    base = "/api/v1/namespaces/%s/%s" % (manifest["namespace"], PLURALS[manifest["kind"]])
    if verb == "CREATE":
        body_digest, body_length, method, target = manifest["digest"], manifest["size"], "POST", base
    elif verb == "DELETE":
        body = delete_options(uid)
        body_digest, body_length, method, target = sha(body), len(body), "DELETE", base + "/" + manifest["name"]
    else:
        body_digest, body_length, method, target = None, 0, "GET", base + "/" + manifest["name"]
    head = "%s %s HTTP/1.1\r\nHost: %s\r\nAccept: application/json\r\n" % (method, target, endpoint)
    if body_digest is not None:
        head += "Content-Type: application/json\r\nContent-Length: %d\r\n" % body_length
    return {"head": head + "\r\n", "bodyDigest": body_digest}


def outcome_is_final(verb: str, status: int) -> bool:
    """Whether a delivered response settles a mutation. GET never mutates. A CREATE is settled by 201 or a
    rejection (4xx other than 408); a DELETE by 200, 202, 404 or a rejection. Any other status (5xx, 408,
    1xx, 3xx, another 2xx) leaves the outcome unknown: the gate classifies it IO_AMBIGUOUS (Kubernetes API
    conventions: 500 means the outcome is unknown, and a timed-out request may still persist)."""
    if verb == "GET":
        return True
    rejected = 400 <= status <= 499 and status != 408
    return rejected or (status == 201 if verb == "CREATE" else status in (200, 202, 404))


# ---------------------------------------------------------------- frames

def _strict_pairs(pairs: list) -> dict:
    result = {}
    for key, value in pairs:
        require(key not in result, "F05 duplicate key")
        result[key] = value
    return result


def _reject_constant(token: str) -> Any:
    raise ValueError("F03 frame contains a non-integer number")


def _depth(value: Any) -> int:
    """Nesting depth, computed without recursion (a scalar is 0, an empty object or array 1)."""
    deepest, stack = 0, [(value, 0)]
    while stack:
        node, level = stack.pop()
        if isinstance(node, dict):
            children = list(node.values())
        elif isinstance(node, list):
            children = list(node)
        else:
            continue
        deepest = max(deepest, level + 1)
        stack.extend((child, level + 1) for child in children)
    return deepest


def _walk(value: Any):
    """Every value and object key, without recursion."""
    stack = [value]
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, dict):
            for key, child in node.items():
                yield key
                stack.append(child)
        elif isinstance(node, list):
            stack.extend(node)


def check_frame(frame: Any, schema: dict) -> None:
    """Depth first (so no later check recurses into an unbounded value), then exact builtins,
    newline-safe strings, the closed schema and the canonical size."""
    import jsonschema
    require(_depth(frame) <= MAX_DEPTH, "F01 frame deeper than 16")
    require(not any(type(v) is float for v in _walk(frame)), "F03 frame contains a non-integer number")
    # jsonschema's Python patterns let '$' match before a trailing newline; ECMA-262 does not.
    require(not any(type(v) is str and any(ord(c) < 32 or ord(c) == 127 for c in v) for v in _walk(frame)),
            "F04 frame string contains a control character")
    require(not list(jsonschema.Draft202012Validator(schema).iter_errors(frame)), "F00 frame outside the closed schema")
    require(len(canonical(frame)) <= MAX_FRAME_BYTES, "F02 frame larger than 16 KiB")


def decode_frame(raw: Any, schema: dict) -> dict:
    """Bytes as received: a byte string of at most 16 KiB, UTF-8, duplicate-free, no NaN or Infinity, and
    exactly the canonical encoding, so the next frame's previousDigest is the digest of these very bytes."""
    require(type(raw) is bytes, "F07 frame is not a byte string")
    require(len(raw) <= MAX_FRAME_BYTES, "F02 frame larger than 16 KiB")
    try:
        frame = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_pairs, parse_constant=_reject_constant)
        encoded = canonical(frame)
    except RecursionError as exc:   # nesting beyond the decoder's recursion limit is far deeper than 16
        raise ValueError("F01 frame deeper than 16") from exc
    except ValueError as exc:       # also JSONDecodeError, UnicodeDecodeError and over-long integers
        if str(exc).startswith(("F03 ", "F05 ")):
            raise
        raise ValueError("F06 frame is not canonical JSON") from exc
    except UnicodeEncodeError as exc:  # a lone surrogate escape
        raise ValueError("F06 frame is not canonical JSON") from exc
    # Canonical form: sorted keys, no whitespace, UTF-8; for this schema (ASCII strings, integers only) it
    # coincides with RFC 8785.
    require(encoded == raw, "F06 frame is not canonical JSON")
    check_frame(frame, schema)
    return frame


# ---------------------------------------------------------------- outcome mapping

def _row_status(row: dict, status: int | None, exact: bool) -> bool:
    rule = row["httpStatus"]
    if status is None or rule is None:
        return status is None and rule is None
    if exact:
        return type(rule) is int and rule == status
    low, high = {"4xx": (400, 499), "5xx": (500, 599)}.get(rule, (0, -1))
    return type(rule) is str and low <= status <= high and status not in row["excludeStatus"]


def _decode_object(data: Any) -> dict | None:
    """Strict decode of RESOURCE_RESULT objectBase64: valid base64, duplicate-free JSON, no NaN or
    Infinity, depth at most 16, an object. None when any of that fails."""
    try:
        raw = base64.b64decode(data, validate=True)
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_pairs, parse_constant=_reject_constant)
    except (ValueError, TypeError, RecursionError, UnicodeDecodeError):
        return None
    if not isinstance(value, dict) or _depth(value) > MAX_DEPTH:
        return None
    return value


def check_agreement(mapping: dict, verb: str, identity: dict, outcome: Any, result: Any) -> str | None:
    """None when the gate's ACTION_OUTCOME and the server's RESOURCE_RESULT agree; otherwise the refusal.
    `identity` is the armed template's apiVersion, kind, namespace and name. The broker treats any
    refusal as sticky disagreement and holds the generation HELD."""
    if type(outcome) is not dict or outcome.get("result") != "OK":
        return "M00 no usable ACTION_OUTCOME"
    if type(result) is not dict or result.get("actionId") != outcome.get("actionId"):
        return "M01 action identifiers differ"
    status = outcome.get("httpStatus")
    rows = [row for row in mapping["rows"] if row["verb"] in (verb, "*") and row["classification"] == outcome.get("classification")]
    exact = [row for row in rows if _row_status(row, status, True)]
    matched = exact or [row for row in rows if _row_status(row, status, False)]
    if len(matched) != 1:
        return "M02 no mapping row for this outcome"
    row = matched[0]
    if result.get("outcome") not in row["resourceResults"]:
        return "M03 resource result outside the mapped outcomes"
    data = result.get("objectBase64")
    if row["object"] == "NULL" and data is not None:
        return "M04 object reported where the mapping requires none"
    if row["object"] == "DELETE_BODY_IF_PRESENT" and data is not None and mapping["deleteResponseBody"][identity["kind"]] == "STATUS":
        # Registries that do not return the deleted object answer with a v1 Status (details.kind is the resource).
        # A deletion that is not immediate (finalizers) returns the object instead: refused here, so HELD.
        value = _decode_object(data)
        details = value.get("details") if value is not None and isinstance(value.get("details"), dict) else None
        if value is None or details is None or (value.get("kind"), value.get("status")) != ("Status", "Success"):
            return "M05 reported object missing or not strictly decodable"
        if (details.get("name"), details.get("kind")) != (identity["name"], PLURALS[identity["kind"]]):
            return "M06 reported object identity differs from the armed action"
        if details.get("uid") != outcome.get("observedUid") or outcome.get("observedResourceVersion") is not None:
            return "M07 reported object UID or resourceVersion differs from the gate's observation"
        return None
    if row["object"] in ("IDENTITY_MATCH", "DELETE_BODY_IF_PRESENT") and (row["object"] == "IDENTITY_MATCH" or data is not None):
        value = _decode_object(data) if data is not None else None
        if value is None:
            return "M05 reported object missing or not strictly decodable"
        meta = value.get("metadata") if isinstance(value.get("metadata"), dict) else {}
        if (value.get("apiVersion"), value.get("kind"), meta.get("namespace"), meta.get("name")) != (
                identity["apiVersion"], identity["kind"], identity["namespace"], identity["name"]):
            return "M06 reported object identity differs from the armed action"
        if meta.get("uid") != outcome.get("observedUid") or meta.get("resourceVersion") != outcome.get("observedResourceVersion"):
            return "M07 reported object UID or resourceVersion differs from the gate's observation"
    return None


# ---------------------------------------------------------------- journal records (README 6)

def _text(pattern: str):
    return lambda value: type(value) is str and re.fullmatch(pattern, value) is not None


def _number(low: int, high: int):
    # A whole number and nothing else: the type is asked before the value, so neither true nor 1.0 is one.
    return lambda value: type(value) is int and low <= value <= high


def _list_of(form: str):
    return lambda value: type(value) is list and all(FORMS[form](member) for member in value)


def _or_null(form: str):
    return lambda value: value is None or FORMS[form](value)


def _is_prior(value: Any) -> bool:
    return value is None or (type(value) is dict and set(value) == {"projectionDigest", "resourceVersion", "uid"}
                             and FORMS["a digest"](value["projectionDigest"])
                             and FORMS["a version"](value["resourceVersion"]) and FORMS["a UID"](value["uid"]))


FORMS = {
    "an execution ID": _text("[0-9a-f]{64}"),
    "a generation": _text("[0-9a-f]{64}"),
    "a nonce": _text("[a-z0-9][a-z0-9.-]{0,62}"),
    "a digest": _text("sha256:[0-9a-f]{64}"),
    "an identity": _text("(Pod|ConfigMap|Service)/[^/]+/[^/]+"),
    "a UID": _text("[A-Za-z0-9-]{1,128}"),
    "a version": _text("[A-Za-z0-9]{1,64}"),
    "an action number": _number(1, 256),
    "a write number": _number(1, 256),
    "a whole number, 0 to 256": _number(0, 256),
    "a status": _number(100, 599),
    "true or false": lambda value: type(value) is bool,
    "a text": lambda value: type(value) is str,
    "a text or null": _or_null("a text"),
    "a UID or null": _or_null("a UID"),
    "a version or null": _or_null("a version"),
    "a list of digests": _list_of("a digest"),
    "a list of identities": _list_of("an identity"),
    "a list of write numbers": _list_of("a write number"),
    "null or a prior object": _is_prior,
    "one of the four objects": lambda value: type(value) is dict,       # which one: see _belong_together
}
# Every kind with its members in order, each with its form: a name of FORMS, or the words that are allowed.
RECORD_KINDS = {
    "BIND": (("executionId", "an execution ID"), ("runNonce", "a nonce"), ("reservationDigest", "a digest"),
             ("manifest digests", "a list of digests"), ("manifest identities", "a list of identities")),
    "ARM": (("actionId", "an action number"), ("verb", ("CREATE", "GET", "DELETE")), ("manifestDigest", "a digest"),
            ("recordedUid", "a UID or null"), ("template digest", "a digest")),
    "CONSUMED": (("actionId", "an action number"),),
    "TERMINAL": (("actionId", "an action number"), ("classification", ("DELIVERED_RESULT", "IO_AMBIGUOUS")),
                 ("admittedBeforeInvalidation", "true or false"), ("details", "one of the four objects")),
    "SEALED": (("actionId", "an action number"),
               ("classification", ("NOT_FORWARDED", "DELIVERED_RESULT", "IO_AMBIGUOUS")),
               ("admittedBeforeInvalidation", "true or false")),
    "DENIED": (("actionId", "an action number"),),
    "INVALIDATED": (("reason", "a text"), ("state", "a text")),         # the pairs: INVALIDATED_PAIRS
    "CLOSED": (("reason", ("NORMAL_DRAIN",)), ("state", ("CLOSED", "HELD"))),
    "DRAIN_STARTED": (),
    "DRAINED": (("state", ("CLOSED", "INVALIDATED", "HELD")),),
    "CHANNEL_ENDED": (("how", ("BEFORE_FIRST_FRAME", "ORDERLY")),),
    "EXPIRED": (("executionId", "an execution ID"),),
    "LATE_UPSTREAM": (("actionId", "an action number"),),
    "RESTARTED": (("state", ("CLOSED", "INVALIDATED", "HELD")),),
    # The policy writer's (I07), in the same journal.
    "MAINT_REQUESTED": (("generation", "a generation"),),
    "MAINT_OPEN": (("state", ("CLOSED", "INVALIDATED")),),
    "MAINT_HELD": (("state", ("HELD",)),),
    "WRITE_FORWARDED": (("writeId", "a write number"), ("operation", ("CREATE", "UPDATE", "DELETE")),
                        ("apiVersion", "a text"), ("kind", "a text"), ("namespace", "a text or null"),
                        ("name", "a text"), ("requestDigest", "a digest"), ("prior", "null or a prior object")),
    "WRITE_TERMINAL": (("writeId", "a write number"), ("classification", ("DELIVERED_RESULT", "IO_AMBIGUOUS")),
                       ("details", "one of the four objects")),
    "MAINT_ENDED": (("reason", ("WRITE_END", "SESSION_ENDED", "SESSION_FATAL")), ("writes", "a whole number, 0 to 256"),
                    ("ambiguousWriteIds", "a list of write numbers")),
    "WRITER_SESSION_ENDED": (("how", ("ENDED", "FATAL")),),
    "WRITE_LATE_UPSTREAM": (("writeId", "a write number"),),
}
INVALIDATED_PAIRS = tuple((reason, "INVALIDATED") for reason in (
    "REVOCATION", "EXPIRY", "PEER_FAILURE", "OBSERVATION_FAILURE", "STORAGE_FAILURE")) + tuple(
    (reason, "HELD") for reason in (
        "STORAGE_FAILURE", "RECONCILIATION_REQUIRED", "PEER_LOST", "PEER_CHANGED", "PEER_QUALIFICATION_MISMATCH",
        "WRITER_PEER_DEVIATION", "RESPONSE_OUT_OF_BOUNDS", "ANSWER_LATE", "DIRECTION", "CHAIN_BROKEN",
        "GENERATION_MISMATCH", "OPENING_FRAME_REQUIRED", "CHALLENGE_MISMATCH", "F00_INVALID_FRAME", "F01_INVALID_FRAME",
        "F02_INVALID_FRAME", "F03_INVALID_FRAME", "F04_INVALID_FRAME", "F05_INVALID_FRAME", "F06_INVALID_FRAME",
        "F07_INVALID_FRAME"))
ABORTED = {"TERMINAL": ("UPSTREAM_TIMEOUT",),
           "WRITE_TERMINAL": ("WRITER_CHANNEL_LOST", "WRITER_PEER_DEVIATION", "WRITER_PROTOCOL_FAILURE",
                              "UPSTREAM_TIMEOUT")}


def _whole_details(kind: str, classification: str, details: dict) -> bool:
    """The four objects: a delivered answer, a lost one (empty), an unknown outcome, an exchange that was aborted."""
    if classification == "DELIVERED_RESULT":
        return (set(details) == {"httpStatus", "resultDigest", "observedUid", "observedResourceVersion"}
                and FORMS["a status"](details["httpStatus"]) and FORMS["a digest"](details["resultDigest"])
                and FORMS["a UID or null"](details["observedUid"])
                and FORMS["a version or null"](details["observedResourceVersion"]))
    if set(details) == {"httpStatus", "resultDigest"}:
        status = details["httpStatus"]
        return (FORMS["a status"](status) and (status == 408 or not 400 <= status <= 499)
                and FORMS["a digest"](details["resultDigest"]))
    return details == {} or (set(details) == {"aborted"} and type(details["aborted"]) is str
                             and details["aborted"] in ABORTED[kind])


def _belong_together(kind: str, members: list) -> bool:
    """What a table of single members cannot say."""
    if kind == "ARM":
        return (members[1] == "DELETE") == (members[3] is not None)
    if kind == "INVALIDATED":
        return tuple(members) in INVALIDATED_PAIRS
    if kind in ("TERMINAL", "WRITE_TERMINAL"):
        return _whole_details(kind, members[1], members[-1])
    if kind == "MAINT_ENDED":
        return all(a < b for a, b in zip(members[2], members[2][1:]))   # rising, each once
    return True


def whole_record(entry: Any) -> list | None:
    """The record that an entry of a journal holds, or None when the entry counts as torn. An entry is the record itself
    (a list), or {"text": ...} with the characters that stand in the journal, which must be the canonical ones.
    README 5.3: "A malformed record counts as torn." The table is closed, so whatever differs from it is malformed."""
    record = entry
    try:
        if type(entry) is dict:
            if set(entry) != {"text"} or type(entry["text"]) is not str:
                return None
            record = json.loads(entry["text"], object_pairs_hook=_strict_pairs, parse_constant=_reject_constant)
            if canonical(record) != entry["text"].encode("utf-8"):
                return None     # another spelling of the same content
        canonical(record)       # a record is canonical JSON in UTF-8: what has no such form is none
    except (ValueError, TypeError, RecursionError):
        return None
    if type(record) is not list or not record or type(record[0]) is not str or record[0] not in RECORD_KINDS:
        return None             # an unknown kind; also the sign ["TORN"] that the models write
    kind, members = record[0], record[1:]
    forms = [form for _, form in RECORD_KINDS[kind]]
    if len(members) != len(forms):
        return None
    for form, member in zip(forms, members):
        if not (type(member) is str and member in form if type(form) is tuple else FORMS[form](member)):
            return None
    return record if _belong_together(kind, members) else None


def _copy(value: Any) -> Any:
    """A copy without recursion: a torn entry of a journal may be nested to any depth."""
    top = [None]
    stack = [(top, 0, value)]
    while stack:
        parent, place, node = stack.pop()
        if type(node) is dict:
            parent[place] = dict.fromkeys(node)
            stack.extend((parent[place], key, child) for key, child in node.items())
        elif type(node) is list:
            parent[place] = [None] * len(node)
            stack.extend((parent[place], index, child) for index, child in enumerate(node))
        else:
            parent[place] = node
    return top[0]


# ---------------------------------------------------------------- configuration (README 2)

def _in_byte_order(names: Any) -> list:
    return sorted(names, key=lambda name: name.encode("utf-8", "surrogatepass"))


def check_runs(runs: dict) -> None:
    """Step 5 of README 2: the five rows from top to bottom for one nonce, then for the next.
    README 2: "The nonces come in the order of their bytes, and so do the cases inside a nonce. The first fault in this
    order gives the text." """
    for nonce in _in_byte_order(runs):
        run = runs[nonce]
        require(type(run) is dict and set(run) == RUN_MEMBERS and type(run["bindingDigest"]) is str
                and type(run["serverCertificateDigest"]) is str
                and type(run["cases"]) is dict and len(run["cases"]) >= 1, "a run is not a closed v5 run")
        cases = [run["cases"][case_id] for case_id in _in_byte_order(run["cases"])]
        for case in cases:
            require(type(case) is dict and set(case) == CASE_MEMBERS and type(case["requestDigest"]) is str
                    and type(case["manifests"]) is list and all(type(digest) is str for digest in case["manifests"]),
                    "a case is not a closed v5 case")
        requests = [case["requestDigest"] for case in cases]
        require(len(requests) == len(set(requests)), "a request digest belongs to more than one case")
        require(len(cases) == 1 or all(case["manifests"] for case in cases),
                "a run with several cases has a case without a manifest")
        digests = [digest for case in cases for digest in set(case["manifests"])]   # twice in one case: step 7
        require(len(digests) == len(set(digests)), "a manifest digest belongs to more than one case")


# ---------------------------------------------------------------- gate model

class Gate:
    """Deterministic model of the gate's decisions for one generation and its single I05 channel."""

    def __init__(self, config: dict):
        self.generation = config["generation"]
        self.state = config["state"]
        self.peer = config["peerQualificationDigest"]
        self.endpoint = config["endpoint"]
        self.manifests = config["manifests"]
        # The configuration is refused in the order of README 2; each step looks at the whole of it before the next.
        # Steps 1 to 3, as in v4. The kernel's process table as the gate can observe it: pid -> start ticks, cgroup, and a serial that stands
        # for the process itself, so that a reused PID is a different process. There is no static worker list.
        require("observedWorkers" not in config,
                "v4 observes the kernel; a static observedWorkers list is refused (convert_v3_config)")
        kernel = config.get("kernel")
        require(type(kernel) is dict and set(kernel) == {"processes"} and type(kernel["processes"]) is list,
                "a closed kernel process table")
        self.kernel: dict[int, dict] = {}
        self._serial = 0
        for proc in kernel["processes"]:
            require(type(proc) is dict and set(proc) == {"pid", "startTicks", "cgroup"}, "a closed kernel process")
            self._spawn(proc["pid"], proc["startTicks"], proc["cgroup"])
        self.observation_fails: list[str] = []   # test injection: the next observation's read at that step fails
        self.observation_races: list[dict] = []  # test injection: a kernel event right after a step of the next observation
        self.observations: list[dict] = []       # local diagnostic log (not durable, not in the snapshot)
        # Step 4. README 2: "`runs` itself that is no object gets the gate program's text of today"; an absent one too.
        require(type(config.get("runs")) is dict, "configuration field runs is not an object")
        self.runs = config["runs"]
        check_runs(self.runs)                   # step 5
        # Steps 6 to 8: a manifest digest or a manifest identity (kind, namespace, name) belongs to one case only (I02:
        # signed names are never reused). Only manifests that stand in a case are looked at.
        cases = [case for run in self.runs.values() for case in run["cases"].values()]
        manifests = [d for case in cases for d in case["manifests"]]
        require(all(d in self.manifests for d in manifests), "a run manifest is not in the signed profile")
        of_runs = [d for run in self.runs.values()
                   for d in {d for case in run["cases"].values() for d in case["manifests"]}]
        grounds = {"7a": len(of_runs) != len(set(of_runs)),
                   "7b": any(len(case["manifests"]) != len(set(case["manifests"])) for case in cases)}
        refuse_for("a manifest digest resolves to more than one run", [letter for letter in grounds if grounds[letter]])
        identities = [identity_of(self.manifests[d]) for d in manifests]
        require(len(identities) == len(set(identities)), "a manifest identity resolves to more than one manifest")
        # Bindings of earlier generations stay in the durable journal: their executionIds and run nonces are
        # never bound again, and their manifest digests and identities never belong to a later run.
        prior = config.get("priorBindings")     # step 9; an absent one is an incomplete one
        require(type(prior) is dict and set(prior) == {"executionIds", "runNonces", "manifestDigests", "manifestIdentities"}
                and all(type(prior[key]) is list for key in prior), "an incomplete priorBindings record")
        self.prior_ids, self.prior_nonces = set(prior["executionIds"]), set(prior["runNonces"])
        self.prior_digests, self.prior_identities = set(prior["manifestDigests"]), set(prior["manifestIdentities"])
        self._failing = False
        self.drain_pending = False
        self.channel = "UNOPENED"          # UNOPENED, OPEN, CLOSED
        self.challenge = None
        self.next_sequence = 1
        self.last_digest = ZERO_DIGEST
        self.bound = None                  # {"executionId", "runNonce", "caseId"}; after a restart without the case
        self.bound_ids: list[str] = []
        self.bound_cases: list[tuple] = []      # v5: the pairs of run nonce and case that this generation has bound
        self.expired_nonces: set[str] = set()   # v5: the nonces for which EXPIRED is recorded
        self.alternatives: list[dict] = []      # v5: local list for the checker: which grounds held at a refused BIND
        self.expired = False
        self.actions: dict[int, dict] = {}
        self.mutation_keys: set[tuple] = set()
        self.created_uids: dict[str, set] = {}
        self.backlog: list[str] = []
        self.connections: dict[str, dict] = {}
        self.storage_fails: list[bool] = []   # pending journal write failures; True leaves a torn record
        self._fail_after: int | None = None    # test injection: the record attempt after this many attempts fails
        self.marker_fails = 0
        self.counters = {"stampsIssued": 0, "consumptions": 0, "correlationRefusals": 0, "flushClosures": 0}
        self.journal: list[list] = []
        self.marker: list[list] = []          # the failure marker store (separate failure domain)

    # -- the kernel as the gate observes it (v4)
    def _spawn(self, pid: Any, start: Any, cgroup: Any) -> None:
        require(type(pid) is int and pid > 0 and type(start) is int and start >= 0 and type(cgroup) is str
                and cgroup.startswith("/") and pid not in self.kernel, "a closed kernel process")
        self._serial += 1
        self.kernel[pid] = {"startTicks": start, "cgroup": cgroup, "serial": self._serial}

    def _kernel_event(self, event: Any) -> None:
        """A kernel change the gate does not see directly (test input: the kernel moves on between reads)."""
        require(type(event) is dict and set(event) == KERNEL_EVENTS.get(event.get("type")), "a closed kernel event")
        kind = event["type"]
        if kind == "KERNEL_SPAWN":
            self._spawn(event["pid"], event["startTicks"], event["cgroup"])
        elif kind == "KERNEL_EXIT":
            require(event["pid"] in self.kernel, "exit of an unknown process")
            del self.kernel[event["pid"]]
        else:
            require(event["pid"] in self.kernel and type(event["cgroup"]) is str and event["cgroup"].startswith("/"),
                    "a move of an unknown process or to a malformed cgroup")
            self.kernel[event["pid"]]["cgroup"] = event["cgroup"]

    def _after(self, step: str) -> None:
        """Apply the pending race injections for this step: kernel events between this read and the next."""
        pending = [race for race in self.observation_races if race["after"] == step]
        self.observation_races = [race for race in self.observation_races if race["after"] != step]
        for race in pending:
            self._kernel_event(race["event"])

    def _read_fails(self, step: str) -> bool:
        if step in self.observation_fails:
            self.observation_fails.remove(step)
            return True
        return False

    def _observe_worker(self, pid: Any, start: Any) -> tuple | None:
        """The gate's observation of the worker a BIND names (Q-I5-1 and Q-I5-3): None when observed, else the failing
        step and its cause. KERNEL_EXIT stands for exit and reap together: a zombie stays visible to pidfd_open and
        /proc/<pid>/stat on a real kernel, so the local cause can differ there (v4's README, rule 1); the wire answer does not."""
        if self._read_fails("CGROUP_PROCS"):
            return "CGROUP_PROCS", READ_FAILURES["CGROUP_PROCS"]
        members = sorted(p for p, proc in self.kernel.items() if proc["cgroup"] == PROBE_WORKER_CGROUP)
        self._after("CGROUP_PROCS")
        if pid not in members:
            return "CGROUP_PROCS", "NOT_A_MEMBER"
        if self._read_fails("PIDFD_OPEN"):
            return "PIDFD_OPEN", READ_FAILURES["PIDFD_OPEN"]
        if pid not in self.kernel:
            return "PIDFD_OPEN", "PROCESS_GONE"  # pidfd_open: ESRCH
        held = self.kernel[pid]["serial"]
        self._after("PIDFD_OPEN")
        if self._read_fails("STAT"):
            return "STAT", READ_FAILURES["STAT"]
        if pid not in self.kernel:
            return "STAT", "PROCESS_GONE"
        if self.kernel[pid]["startTicks"] != start:
            return "STAT", "START_MISMATCH"
        self._after("STAT")
        if self._read_fails("CGROUP_RECHECK"):
            return "CGROUP_RECHECK", READ_FAILURES["CGROUP_RECHECK"]
        if pid not in [p for p, proc in self.kernel.items() if proc["cgroup"] == PROBE_WORKER_CGROUP]:
            # No longer listed: moved out, or exited and not reused there.
            return "CGROUP_RECHECK", "NOT_IN_PROBE_WORKER_CGROUP"
        self._after("CGROUP_RECHECK")
        if self._read_fails("PIDFD_ALIVE"):
            return "PIDFD_ALIVE", READ_FAILURES["PIDFD_ALIVE"]
        if self.kernel.get(pid, {}).get("serial") != held:
            return "PIDFD_ALIVE", "PIDFD_EXITED"  # the held process exited; a later reuse of the PID does not count
        return None

    # -- durable journal and failure marker
    def _record(self, *entry: Any) -> bool:
        """fsync and read back one journal record. A failed write is an urgent STORAGE_FAILURE: the failure
        marker is written, A1 closes, the generation is HELD, an armed action is denied and an in-flight one
        is marked admitted before invalidation; the caller then refuses or reports what it was doing. A
        write that fails may leave a torn record, which fails its own digest at restart."""
        if self._fail_after is not None:
            if self._fail_after == 0:
                self._fail_after = None
                self.storage_fails.append(False)
            else:
                self._fail_after -= 1
        if self.storage_fails:
            if self.storage_fails.pop(0):
                self.journal.append(["TORN"])
            self._storage_failure()
            return False
        self.journal.append(list(entry))
        return True

    def _mark(self, reason: str) -> bool:
        """The failure marker: one record for this generation in a store on a failure domain separate from
        the journal's (another device and file system), written with fsync and read back. Once present it
        is never removed for this generation, and a restart reads it before the journal."""
        if self.marker:
            return True
        if self.marker_fails:
            self.marker_fails -= 1
            return False
        self.marker.append([self.generation, reason])
        return True

    def _storage_failure(self) -> None:
        if self._failing:
            return
        self._failing = True
        self.state = "HELD"
        in_flight = self._in_flight()
        if in_flight is not None:
            in_flight["afterInvalidation"] = True
        self._mark("STORAGE_FAILURE")
        self._record("INVALIDATED", "STORAGE_FAILURE", "HELD")
        self._deny_armed()
        self._failing = False

    def _lists_of(self, case: dict) -> tuple[list, list]:
        """What the BIND record says of a case: its manifest digests and their identities, each sorted on its own."""
        return sorted(case["manifests"]), sorted(identity_of(self.manifests[d]) for d in case["manifests"])

    def _misfits(self, records: list) -> list[str]:
        """Which rows of the comparison the records of the present generation break; none if all fit. README 5.2: "a
        record of the present generation that does not fit the signed configuration refuses the start", with the row
        BIND. It asks one thing: does each record lead to exactly one case of the signed configuration?"""
        found, last, ids, bound = [], None, [], []
        for record in records:
            if record[0] == "BIND":
                run = self.runs.get(record[2], {"cases": {}})
                cases = [(record[2], case_id) for case_id, case in run["cases"].items()
                         if self._lists_of(case) == (record[4], record[5])]
                if len(cases) != 1:
                    found.append("Ba")
                elif cases[0] in bound:
                    found.append("Bb")
                if record[1] in ids:
                    found.append("Bc")
                last = record
                ids.append(record[1])
                bound.extend(cases)
            elif record[0] == "ARM" and (last is None or record[3] not in last[4]):
                found.append("ARM")
            elif record[0] == "EXPIRED" and (last is None or record[1] != last[1]):
                found.append("EXPIRED")
        return sorted(set(found))

    def _rebuild(self) -> str:
        """Restart: what the gate knows is what the durable journal says, nothing more (README 5). Returns the state the
        gate restarts in, or refuses the start when a record does not fit the configuration."""
        records = [whole_record(entry) for entry in self.journal]
        torn = any(record is None for record in records)
        if not torn:                            # a journal with a torn record is not compared; it restarts HELD
            # README 5.2: "a record of the present generation that does not fit ... refuses the start"; no record is
            # written and no marker is set before it.
            refuse_for(DOES_NOT_FIT, self._misfits(records))
        self.bound, self.expired = None, False
        actions: dict[tuple, dict] = {}         # an action is known by its BIND and its number (README 5.4)
        writes: dict[int, bool] = {}            # the policy writer's: write number -> ambiguous
        state, bind, without_arm = None, 0, False
        for record in records:
            if record is None:
                continue
            kind = record[0]
            if kind == "BIND":
                bind += 1
                self.bound, self.expired = {"executionId": record[1], "runNonce": record[2]}, False
            elif kind == "EXPIRED":
                self.expired = self.expired or (self.bound is not None and self.bound["executionId"] == record[1])
            elif kind == "ARM":                 # a second ARM with the number begins the action anew
                actions[bind, record[1]] = {"last": record, "sealed": False}
            elif kind in ("CONSUMED", "TERMINAL", "DENIED", "SEALED"):
                if (bind, record[1]) not in actions:
                    without_arm = True
                    continue
                action = actions[bind, record[1]]
                action.update(last=record, sealed=action["sealed"] or kind == "SEALED")
            elif kind in ("WRITE_FORWARDED", "WRITE_TERMINAL"):
                writes[record[1]] = kind == "WRITE_FORWARDED" or record[2] == "IO_AMBIGUOUS"
            elif kind in ("INVALIDATED", "CLOSED"):
                state = record[2]
            elif kind in ("DRAINED", "RESTARTED"):
                state = record[1]
        clean = True                            # over all actions of the generation, not only the last BIND's
        self.actions = {}
        for (its_bind, number), action in actions.items():
            kind = action["last"][0]
            # The last record of an action decides, a DENIED too (README 5.6).
            if kind in ("TERMINAL", "SEALED"):
                classification, admitted = action["last"][2], action["last"][3]
            else:
                classification, admitted = ("IO_AMBIGUOUS", True) if kind == "CONSUMED" else ("NOT_FORWARDED", False)
            clean = clean and kind not in ("ARM", "CONSUMED") and action["sealed"] and classification != "IO_AMBIGUOUS"
            if its_bind == bind:                # the list shows the actions since the last BIND
                self.actions[number] = {"actionId": number, "status": "TERMINAL", "classification": classification,
                                        "afterInvalidation": admitted and classification != "NOT_FORWARDED",
                                        "sealed": action["sealed"]}
        if self.marker or torn or not clean or without_arm or any(writes.values()):
            return "HELD"
        return state if state in ("CLOSED", "INVALIDATED") else "HELD"

    def _restart(self) -> None:
        """Deny-first restart: no channel, no stamps, no connections, no pending drain (the I07 session does not survive
        a restart either); actions and state come from the failure marker and the journal."""
        self.state = self._rebuild()
        for conn in self.connections.values():
            conn["state"] = "CLOSED"
        self.backlog = []
        self.channel = "CLOSED"
        self.drain_pending = False
        # The restart's own record: a store that still fails makes the restart HELD (and writes the marker).
        self._record("RESTARTED", self.state)

    # -- helpers
    def _armed(self) -> dict | None:
        return next((a for a in self.actions.values() if a["status"] == "ARMED"), None)

    def _in_flight(self) -> dict | None:
        return next((a for a in self.actions.values() if a["status"] == "CONSUMED"), None)

    def _armed_ids(self) -> list[int]:
        return [a["actionId"] for a in self.actions.values() if a["status"] == "ARMED"]

    def _denied_since(self, armed: list[int]) -> list[int]:
        """The actions armed when an operation began that it denied, by whichever path: the operation's
        own deny or the storage-failure path of a record that failed during it."""
        return [action_id for action_id in armed if self.actions[action_id]["status"] == "TERMINAL"]

    def _stamp_of(self, action: dict) -> dict:
        return {"executionId": self.bound["executionId"], "actionId": action["actionId"]}

    def _close_connections(self, predicate) -> int:
        closed = 0
        for conn in self.connections.values():
            if conn["state"] == "OPEN" and predicate(conn):
                conn["state"] = "CLOSED"
                closed += 1
        self.counters["flushClosures"] += closed
        return closed

    def _deny_armed(self) -> list[int]:
        """Deny every armed, unconsumed action: its stamped connections close, then NOT_FORWARDED is
        recorded. The deny holds in memory even if the record fails (the generation is then HELD)."""
        denied = []
        for action in self.actions.values():
            if action["status"] == "ARMED":
                stamp = self._stamp_of(action)
                self._close_connections(lambda c, s=stamp: c["stamp"] == s and not c["consumed"])
                action.update(status="TERMINAL", classification="NOT_FORWARDED")
                self._record("DENIED", action["actionId"])
                denied.append(action["actionId"])
        return denied

    def _urgent(self, state: str, reason: str) -> list[int]:
        """A4: close A1 first (in memory, independent of storage), record the invalidation, deny
        unconsumed actions, keep consumed actions recorded."""
        if self.state != "HELD":
            self.state = state
        in_flight = self._in_flight()
        if in_flight is not None:
            in_flight["afterInvalidation"] = True
        self._record("INVALIDATED", reason, self.state)
        return self._deny_armed()

    def _fatal(self, reason: str) -> dict:
        self.channel = "CLOSED"
        self._urgent("HELD", reason)
        self.state = "HELD"
        return {"fatal": reason}

    def _orderly(self) -> bool:
        return (self.state in ("CLOSED", "INVALIDATED") and self._in_flight() is None
                and all(a["status"] == "TERMINAL" and a["sealed"] for a in self.actions.values()))

    def fence(self) -> str:
        """The A3 fence for an I07 write, from gate state only: HELD when the generation is HELD; OPEN when it
        is CLOSED or INVALIDATED and no consumed action lacks a terminal record; otherwise PENDING."""
        if self.state == "HELD":
            return "HELD"
        if self.state not in ("CLOSED", "INVALIDATED") or self._in_flight() is not None:
            return "PENDING"
        return "OPEN"

    def snapshot(self) -> dict:
        return {"state": self.state, "drainPending": self.drain_pending, "channel": self.channel,
                "boundExecutionId": self.bound["executionId"] if self.bound else None,
                "actions": {str(k): {"status": v["status"], "classification": v.get("classification"),
                                     "admittedBeforeInvalidation": v.get("afterInvalidation", False),
                                     "sealed": v["sealed"]}
                            for k, v in sorted(self.actions.items())},
                "connections": {k: v["state"] for k, v in sorted(self.connections.items())},
                "counters": dict(self.counters), "journal": _copy(self.journal),
                "failureMarker": copy.deepcopy(self.marker)}

    # -- events
    def handle(self, event: dict, schema: dict) -> dict:
        """One event. A pending I07 drain is settled after every event; the event that settles it carries
        the answer (`drain`: OPEN or HELD)."""
        out = self._dispatch(event, schema)
        answer = self._settle_drain()
        if answer is not None:
            out = dict(out, drain=answer)
        return out

    def _dispatch(self, event: dict, schema: dict) -> dict:
        kind = event["type"]
        if kind == "FRAME":
            return self._frame(event["frame"], schema)
        if kind == "BACKLOG":
            self.backlog.append(event["conn"])
            return {}
        if kind == "ACCEPT":
            return self._accept(event["conn"])
        if kind == "REQUEST":
            return self._request(event)
        if kind == "UPSTREAM_RESPONSE":
            return self._upstream(event, lost=False)
        if kind == "UPSTREAM_LOST":
            return self._upstream(event, lost=True)
        if kind == "UPSTREAM_TIMEOUT":
            return self._timeout(event)
        if kind == "STORAGE_FAIL_NEXT":
            self.storage_fails.append(event.get("torn", False) is True)
            return {}
        if kind == "MARKER_FAIL_NEXT":
            self.marker_fails += 1
            return {}
        if kind == "STORAGE_FAIL_AFTER":
            # Test injection only (v2 review V1): the (after+1)-th record attempted from now fails. Attempts are counted,
            # failed ones and those inside the storage-failure path included; one injection is pending at a time.
            self._fail_after = event["after"]
            return {}
        if kind == "DRAIN_REQUEST":
            return self._drain()
        if kind == "EXPIRE":
            return self._expire()
        if kind == "CHANNEL_LOST":
            if self.channel == "UNOPENED":      # a connection that ends before its first frame uses the channel
                self.channel = "CLOSED"
                self._record("CHANNEL_ENDED", "BEFORE_FIRST_FRAME")
                return {"channelEnd": "UNUSED"}
            if self.channel != "OPEN":
                return {}
            if self._orderly():
                self.channel = "CLOSED"
                self._record("CHANNEL_ENDED", "ORDERLY")
                return {"channelEnd": "ORDERLY"}
            return self._fatal("PEER_LOST")
        if kind == "SECOND_CHANNEL":
            require(self.channel != "UNOPENED", "second channel before the first")
            return {"refusedChannel": "CHANNEL_EXISTS" if self.channel == "OPEN" else "GENERATION_CHANNEL_USED"}
        if kind == "PEER_CHANGED":
            return self._fatal("PEER_CHANGED") if self.channel == "OPEN" else {}
        if kind in KERNEL_EVENTS:
            self._kernel_event(event)
            return {}
        if kind == "OBSERVATION_FAIL_NEXT":
            # Test injection (v4): the next observation that reaches this step fails its read there (EACCES, EIO or
            # malformed content).
            require(set(event) == {"type", "step"} and event["step"] in OBSERVATION_STEPS, "unknown observation step")
            self.observation_fails.append(event["step"])
            return {}
        if kind == "OBSERVATION_RACE_NEXT":
            # Test injection (v4): a kernel event lands right after this step of the next observation that completes it.
            require(set(event) == {"type", "after", "event"} and event["after"] in OBSERVATION_STEPS[:-1]
                    and type(event["event"]) is dict and set(event["event"]) == KERNEL_EVENTS.get(event["event"].get("type")),
                    "unknown observation race")
            self.observation_races.append({"after": event["after"], "event": event["event"]})
            return {}
        require(kind == "GATE_RESTART", "unknown event")
        self._restart()
        return {"restartState": self.state}

    def _expire(self) -> dict:
        """The bound execution's signed lifetime ended: as with the EXPIRY close for that execution, an
        in-flight action is reported admitted before invalidation and an armed one is denied."""
        if self.bound is None or self.expired:
            return {"denied": []}
        armed = self._armed_ids()
        self.expired = True
        in_flight = self._in_flight()
        if in_flight is not None:
            in_flight["afterInvalidation"] = True
        if self._record("EXPIRED", self.bound["executionId"]):
            # README 4: "Once EXPIRED is recorded for one case, every further case of the nonce gets UNKNOWN_BINDING."
            self.expired_nonces.add(self.bound["runNonce"])
        self._deny_armed()
        return {"denied": self._denied_since(armed)}

    def _accept(self, conn: str) -> dict:
        require(conn in self.backlog, "accept outside the backlog")
        self.backlog.remove(conn)
        armed = self._armed()
        stamp = self._stamp_of(armed) if armed is not None else None  # C3: gate state, never client data
        self.connections[conn] = {"stamp": stamp, "state": "OPEN", "requests": 0, "consumed": False}
        if stamp is not None:
            self.counters["stampsIssued"] += 1
        return {"stamp": stamp}

    def _request(self, event: dict) -> dict:
        conn = self.connections.get(event["conn"])
        require(conn is not None, "request on an unaccepted connection")

        def refuse(reason: str) -> dict:
            if conn["state"] == "OPEN":
                conn["state"] = "CLOSED"
            if reason in CORRELATION_REFUSALS:
                self.counters["correlationRefusals"] += 1
            return {"decision": "CLOSE", "reason": reason}

        conn["requests"] += 1
        if conn["state"] != "OPEN":
            return refuse("CONNECTION_CLOSED")
        if conn["requests"] > 1:
            return refuse("PROTOCOL_VIOLATION")          # C1: one request per connection
        # The observed policy generation is current exactly while the generation is ACTIVE with no
        # pending drain: I07 is the only policy writer, and any write first drains the generation.
        if self.state != "ACTIVE" or self.drain_pending or self.channel != "OPEN" or self.bound is None:
            return refuse("NOT_ACTIVE")
        if self.expired:
            return refuse("EXECUTION_EXPIRED")
        if conn["stamp"] is None:
            return refuse("STAMP_NONE")                   # C5: a 'none' stamp never forwards
        if conn["stamp"]["executionId"] != self.bound["executionId"]:
            return refuse("STAMP_MISMATCH")
        action = self.actions.get(conn["stamp"]["actionId"])
        if action is None or action["status"] != "ARMED":
            return refuse("ALREADY_CONSUMED" if action is not None else "STAMP_MISMATCH")
        run = self.runs[self.bound["runNonce"]]
        if event["certificateDigest"] != run["serverCertificateDigest"]:
            return refuse("CERTIFICATE_MISMATCH")
        manifest = self.manifests[action["manifestDigest"]]
        if {"head": event["head"], "bodyDigest": event["bodyDigest"]} != render_request(
                action["verb"], manifest, action["uid"], self.endpoint):
            return refuse("REQUEST_MISMATCH")             # C4: exact bytes, not a reduction
        # A1: consume exactly once, fsync and read back, then the first byte goes upstream.
        if not self._record("CONSUMED", action["actionId"]):
            return refuse("STORAGE_FAILURE")
        action.update(status="CONSUMED", conn=event["conn"], afterInvalidation=False)
        conn["consumed"] = True
        self.counters["consumptions"] += 1
        stamp = self._stamp_of(action)
        self._close_connections(lambda c: c["stamp"] == stamp and not c["consumed"])   # C5
        return {"decision": "FORWARD", "actionId": action["actionId"]}

    def _upstream(self, event: dict, lost: bool) -> dict:
        action = next((a for a in self.actions.values() if a.get("conn") == event["conn"] and a["status"] != "ARMED"), None)
        require(action is not None, "upstream event without a forwarded action")
        if action["status"] == "TERMINAL":
            # The seal aborted this exchange: a late response is never relayed and never changes the seal.
            self._record("LATE_UPSTREAM", action["actionId"])
            return {"lateUpstream": "NOT_RELAYED"}
        reconciliation = {}
        if lost:
            classification, details = "IO_AMBIGUOUS", {}
        elif not outcome_is_final(action["verb"], event["httpStatus"]):
            # Unknown mutation outcome: ambiguous; status and digest are kept for reconciliation only.
            classification, details = "IO_AMBIGUOUS", {}
            reconciliation = {"httpStatus": event["httpStatus"], "resultDigest": event["bodyDigest"]}
        else:
            classification = "DELIVERED_RESULT"
            details = {"httpStatus": event["httpStatus"], "resultDigest": event["bodyDigest"], "observedUid": event["uid"],
                       "observedResourceVersion": event["resourceVersion"]}
        after = action.get("afterInvalidation", False)
        # The terminal record, qualifier included, is durable before any response byte is relayed.
        recorded = self._record("TERMINAL", action["actionId"], classification, after, details or reconciliation)
        if not recorded:
            classification, details = "IO_AMBIGUOUS", {}
        action.update(status="TERMINAL", classification=classification, **details)
        if classification == "IO_AMBIGUOUS":
            self.state = "HELD"
        elif action["verb"] == "CREATE" and details["httpStatus"] == 201 and details["observedUid"] is not None:
            # Only this execution's own created objects may be deleted (I02: server-recorded created UIDs).
            self.created_uids.setdefault(action["manifestDigest"], set()).add(details["observedUid"])
        self.connections[event["conn"]]["state"] = "CLOSED"  # one response per connection, then close
        # A response is relayed only after its terminal record is durable; a lost exchange relays nothing.
        return {"classification": classification, "relayed": recorded and not lost}

    def _timeout(self, event: dict) -> dict:
        """The gate bounds a forwarded exchange by the 900-second limit, counted from its consumption (v2 review V4);
        the end of the signed lifetime does not abort it (EXPIRE, Decision 9). On expiry the gate aborts the
        exchange and closes the server connection: the action is
        TERMINAL IO_AMBIGUOUS {aborted: UPSTREAM_TIMEOUT} and the generation is HELD; nothing is relayed, and a
        later upstream response is a late response. A pending drain then settles HELD."""
        action = next((a for a in self.actions.values() if a.get("conn") == event["conn"] and a["status"] == "CONSUMED"), None)
        require(action is not None, "timeout without an outstanding exchange")
        after = action.get("afterInvalidation", False)
        self._record("TERMINAL", action["actionId"], "IO_AMBIGUOUS", after, {"aborted": "UPSTREAM_TIMEOUT"})
        action.update(status="TERMINAL", classification="IO_AMBIGUOUS")
        self.state = "HELD"
        self.connections[event["conn"]]["state"] = "CLOSED"
        return {"classification": "IO_AMBIGUOUS", "relayed": False, "aborted": "UPSTREAM_TIMEOUT"}

    def _drain(self) -> dict:
        """I07 WRITE_BEGIN, in any state. From ACTIVE or INSPECTING it is the gate's own normal drain
        (DRAINING); in every state it denies an armed action and waits for the A3 fence. The answer is
        PENDING until the fence is decided, then OPEN or HELD (see `_settle_drain`)."""
        armed = self._armed_ids()
        if self.state in ("ACTIVE", "INSPECTING"):
            self.state = "DRAINING"
        if not self.drain_pending:
            self.drain_pending = True
            self._record("DRAIN_STARTED")
        self._deny_armed()
        answer = self._settle_drain()
        return {"denied": self._denied_since(armed), "drain": answer or "PENDING"}

    def _settle_drain(self) -> str | None:
        """A pending drain settles once its fence is decided: a DRAINING generation with nothing in flight
        becomes CLOSED (HELD if an action is ambiguous); then the fence is OPEN or HELD. The DRAINED record
        is written, drainPending clears and the answer goes to I07. A failed DRAINED record holds the
        generation, so the answer is then HELD."""
        if not self.drain_pending:
            return None
        if self.state == "DRAINING" and self._in_flight() is None:
            ambiguous = any(a.get("classification") == "IO_AMBIGUOUS" for a in self.actions.values())
            self.state = "HELD" if ambiguous else "CLOSED"
        if self.fence() == "PENDING":
            return None
        self.drain_pending = False
        self._record("DRAINED", self.state)
        return self.fence()

    # -- I05 frames
    def _frame(self, frame: Any, schema: dict) -> dict:
        if self.channel == "CLOSED":
            return {"refusedChannel": "GENERATION_CHANNEL_USED"}
        try:
            check_frame(frame, schema)
        except ValueError as exc:
            return self._fatal(str(exc).split(" ", 1)[0] + "_INVALID_FRAME")
        if frame["direction"] != "BROKER_TO_GATE" or frame["sequence"] % 2 != 1:
            return self._fatal("DIRECTION")
        if frame["sequence"] != self.next_sequence or frame["previousDigest"] != self.last_digest:
            return self._fatal("CHAIN_BROKEN")
        if frame["generation"] != self.generation:
            return self._fatal("GENERATION_MISMATCH")
        if self.channel == "UNOPENED":
            if frame["operation"] != "GENERATION_STATUS":
                return self._fatal("OPENING_FRAME_REQUIRED")
            self.channel, self.challenge = "OPEN", frame["challenge"]
        elif frame["challenge"] != self.challenge:
            return self._fatal("CHALLENGE_MISMATCH")
        payload = getattr(self, "_op_" + frame["operation"].lower())(frame["payload"])
        if payload.get("fatal"):
            return payload
        response = {"schemaVersion": FRAME_VERSION, "generation": self.generation, "challenge": self.challenge,
                    "sequence": frame["sequence"] + 1, "previousDigest": frame_digest(frame),
                    "direction": "GATE_TO_BROKER", "operation": frame["operation"], "payload": payload}
        check_frame(response, schema)
        self.next_sequence = frame["sequence"] + 2
        self.last_digest = frame_digest(response)
        return {"response": payload}

    def _refused(self, reason: str) -> dict:
        return {"result": "REFUSED", "reason": reason}

    def _holds(self, step: int, alternatives: dict) -> bool:
        """Whether a step of README 3 answers the BIND. The letters that hold go to the local list, into no answer."""
        letters = [letter for letter, holds in alternatives.items() if holds]
        if letters:
            self.alternatives.append({"step": step, "holds": letters})
        return bool(letters)

    def _op_generation_status(self, payload: dict) -> dict:
        armed, in_flight = self._armed(), self._in_flight()
        return {"result": "OK", "state": self.state, "drainPending": self.drain_pending,
                "boundExecutionId": self.bound["executionId"] if self.bound else None,
                "armedActionId": armed["actionId"] if armed else None,
                "inFlightActionId": in_flight["actionId"] if in_flight else None,
                "counters": dict(self.counters), "journalDigest": sha(canonical(self.journal))}

    def _op_bind_execution(self, p: dict) -> dict:
        if p["peerQualificationDigest"] != self.peer:
            return self._fatal("PEER_QUALIFICATION_MISMATCH")
        if self.state != "ACTIVE":
            return self._refused("NOT_ACTIVE")
        if any(a["status"] != "TERMINAL" or not a["sealed"] for a in self.actions.values()):
            return self._refused("ACTION_OUTSTANDING")
        # Step 4, durable across generations. A pair of run nonce and case binds once; a later generation refuses the
        # nonce whole.
        if self._holds(4, {"4a": p["executionId"] in self.bound_ids or p["executionId"] in self.prior_ids,
                           "4b": (p["runNonce"], p["caseId"]) in self.bound_cases,
                           "4c": p["runNonce"] in self.prior_nonces}):
            return self._refused("EXECUTION_REPLAY")
        if p["dispatchGeneration"] != self.generation:
            return self._refused("GENERATION_MISMATCH")
        run = self.runs.get(p["runNonce"])
        case = run["cases"].get(p["caseId"]) if run is not None else None
        if self._holds(6, {"6a": run is None,
                           "6b": run is not None and run["bindingDigest"] != p["bindingDigest"],
                           "6c": run is not None and case is None,
                           "6d": case is not None and case["requestDigest"] != p["requestDigest"],
                           # README 4: "Once EXPIRED is recorded for one case, every further case of the nonce gets
                           # UNKNOWN_BINDING."
                           "6e": p["runNonce"] in self.expired_nonces}):
            return self._refused("UNKNOWN_BINDING")
        if p["serverCertificateDigest"] != run["serverCertificateDigest"]:
            return self._refused("CERTIFICATE_MISMATCH")
        digests, identities = self._lists_of(case)
        others = [self._lists_of(other) for case_id, other in run["cases"].items() if case_id != p["caseId"]]
        # Step 8 looks at the whole nonce: a run that cannot be finished should not begin.
        if self._holds(8, {"8a": any(d in self.prior_digests for d in digests),
                           "8b": any(i in self.prior_identities for i in identities),
                           "8c": any(d in self.prior_digests for other, _ in others for d in other),
                           "8d": any(i in self.prior_identities for _, other in others for i in other)}):
            return self._refused("MANIFEST_REUSED")
        failed = self._observe_worker(p["workerPid"], p["workerStartTicks"])
        self.observations.append({"workerPid": p["workerPid"], "workerStartTicks": p["workerStartTicks"],
                                  "result": "OBSERVED" if failed is None else failed[1],
                                  "step": None if failed is None else failed[0]})
        if failed is not None:
            return self._refused("WORKER_NOT_OBSERVED")   # Q-I5-2: one wire answer; the cause stays local
        if not self._record("BIND", p["executionId"], p["runNonce"], p["reservationDigest"], digests, identities):
            return self._refused("STORAGE_FAILURE")
        self.bound = {"executionId": p["executionId"], "runNonce": p["runNonce"], "caseId": p["caseId"]}
        self.expired, self.actions, self.mutation_keys, self.created_uids = False, {}, set(), {}
        self.bound_ids.append(p["executionId"])
        self.bound_cases.append((p["runNonce"], p["caseId"]))
        return {"result": "OK", "executionId": p["executionId"], "caseManifestSetDigest": sha(canonical(digests))}

    def _op_arm_action(self, p: dict) -> dict:
        if self.state != "ACTIVE":
            return self._refused("DRAIN_PENDING" if self.state == "DRAINING" else "NOT_ACTIVE")
        if self.bound is None or p["executionId"] != self.bound["executionId"]:
            return self._refused("EXECUTION_NOT_BOUND")
        if self.expired:
            return self._refused("EXECUTION_EXPIRED")
        if any(a["status"] != "TERMINAL" or not a["sealed"] for a in self.actions.values()):
            return self._refused("ACTION_OUTSTANDING")
        if p["actionId"] != len(self.actions) + 1:
            return self._refused("ACTION_ID_OUT_OF_ORDER")
        case = self.runs[self.bound["runNonce"]]["cases"][self.bound["caseId"]]
        manifest = self.manifests.get(p["manifestDigest"])
        if manifest is None or p["manifestDigest"] not in case["manifests"]:
            return self._refused("MANIFEST_OUTSIDE_CASE")
        if (p["verb"] == "DELETE") != (p["recordedUid"] is not None):
            return self._refused("UID_RULE")              # only DELETE carries the recorded-UID precondition
        if p["verb"] == "DELETE" and p["recordedUid"] not in self.created_uids.get(p["manifestDigest"], set()):
            return self._refused("UID_NOT_CREATED")       # the UID must come from this execution's own CREATE 201
        expected = template_digest(p["verb"], manifest["apiVersion"], manifest["kind"], manifest["namespace"],
                                   manifest["name"], p["recordedUid"], p["manifestDigest"])
        if p["requestTemplateDigest"] != expected:
            return self._refused("TEMPLATE_MISMATCH")
        key = ("CREATE", p["manifestDigest"]) if p["verb"] == "CREATE" else ("DELETE", p["recordedUid"]) \
            if p["verb"] == "DELETE" else None
        if key is not None and key in self.mutation_keys:
            return self._refused("MUTATION_KEY_REUSED")   # C7
        # C2: close every unconsumed connection and drain the listen backlog before recording ARM.
        flushed = self._close_connections(lambda c: not c["consumed"])
        for conn in self.backlog:
            self.connections[conn] = {"stamp": None, "state": "CLOSED", "requests": 0, "consumed": False}
        flushed += len(self.backlog)
        self.counters["flushClosures"] += len(self.backlog)
        self.backlog = []
        if not self._record("ARM", p["actionId"], p["verb"], p["manifestDigest"], p["recordedUid"], expected):
            return self._refused("STORAGE_FAILURE")
        if key is not None:
            self.mutation_keys.add(key)
        self.actions[p["actionId"]] = {"actionId": p["actionId"], "verb": p["verb"], "manifestDigest": p["manifestDigest"],
                                       "uid": p["recordedUid"], "templateDigest": expected, "status": "ARMED",
                                       "sealed": False}
        return {"result": "OK", "actionId": p["actionId"], "flushedConnections": flushed}

    def _op_action_outcome(self, p: dict) -> dict:
        if self.bound is None or p["executionId"] != self.bound["executionId"]:
            return self._refused("EXECUTION_NOT_BOUND")
        action = self.actions.get(p["actionId"])
        if action is None:
            return self._refused("UNKNOWN_ACTION")
        if not action["sealed"]:
            # Sealing: from here on the action can never be consumed, and its classification never changes.
            if action["status"] == "ARMED":
                stamp = self._stamp_of(action)
                self._close_connections(lambda c: c["stamp"] == stamp and not c["consumed"])
                action.update(status="TERMINAL", classification="NOT_FORWARDED")
            elif action["status"] == "CONSUMED":
                # Still in flight: the gate aborts the upstream exchange and closes the server connection.
                self.connections[action["conn"]]["state"] = "CLOSED"
                action.update(status="TERMINAL", classification="IO_AMBIGUOUS")
                self.state = "HELD"
            if not self._record("SEALED", action["actionId"], action["classification"], action.get("afterInvalidation", False)):
                return self._refused("STORAGE_FAILURE")
            action["sealed"] = True
        delivered = action["classification"] == "DELIVERED_RESULT"
        return {"result": "OK", "actionId": action["actionId"], "classification": action["classification"],
                "admittedBeforeInvalidation": action.get("afterInvalidation", False) and action["classification"] != "NOT_FORWARDED",
                "httpStatus": action.get("httpStatus") if delivered else None,
                "resultDigest": action.get("resultDigest") if delivered else None,
                "observedUid": action.get("observedUid") if delivered else None,
                "observedResourceVersion": action.get("observedResourceVersion") if delivered else None}

    def _op_close_generation(self, p: dict) -> dict:
        reason = p["reason"]
        armed = self._armed_ids()
        if self.state in ("CLOSED", "INVALIDATED", "HELD"):
            if reason == "RECONCILIATION_REQUIRED" and self.state != "HELD":
                self.state = "HELD"
                self._record("INVALIDATED", reason, "HELD")
            self._deny_armed()
            return {"result": "OK", "state": self.state, "deniedActionIds": self._denied_since(armed)}
        if reason == "NORMAL_DRAIN":
            if self._in_flight() is not None:
                return self._refused("ACTION_IN_FLIGHT")
            ambiguous = any(a.get("classification") == "IO_AMBIGUOUS" for a in self.actions.values())
            self.state = "HELD" if ambiguous else "CLOSED"
            self._record("CLOSED", reason, self.state)
            self._deny_armed()
            return {"result": "OK", "state": self.state, "deniedActionIds": self._denied_since(armed)}
        # The broker's own disagreement or missing outcome ends the gate's generation HELD as well.
        self._urgent("HELD" if reason == "RECONCILIATION_REQUIRED" else "INVALIDATED", reason)
        return {"result": "OK", "state": self.state, "deniedActionIds": self._denied_since(armed)}


def _apply(value: Any, ops: list) -> Any:
    value = copy.deepcopy(value)
    for op in ops:
        *parents, last = op["path"]
        node = value
        for key in parents:
            node = node[key]
        if op["op"] == "set":
            node[last] = copy.deepcopy(op["value"])
        else:
            require(op["op"] == "delete", "closed mutation operation")
            del node[last]
    return value


def convert_v3_config(config: dict) -> dict:
    """A v3 configuration as v4 sees it: each observedWorkers entry becomes a live member of the probe-worker cgroup."""
    converted = copy.deepcopy(config)
    workers = converted.pop("observedWorkers")
    converted["kernel"] = {"processes": [{"pid": pid, "startTicks": start, "cgroup": PROBE_WORKER_CGROUP}
                                         for pid, start in workers]}
    return converted


def convert_v4_config(config: dict) -> dict:
    """A v4 configuration as v5 sees it: each nonce gets one case with the run's caseId, request digest and manifests.
    Nothing else changes. It sorts, drops and repairs nothing, so what v4 refuses is refused with the same text. A v3
    configuration goes through `convert_v3_config` first."""
    converted = copy.deepcopy(config)
    for run in converted["runs"].values():
        case = {"requestDigest": run.pop("requestDigest"), "manifests": run.pop("manifests")}
        run["cases"] = {run.pop("caseId"): case}
    return converted


def start_on_journal(config: dict, journal: list, marker: bool) -> dict:
    """A start on a journal that is already there: always a restart, also on an empty journal (README 5.1). `journal` is
    the list of its entries (see `whole_record`), `marker` says whether the failure marker is there. Returns the end
    state, whose journal is the given one with the RESTARTED record after it, or refuses with a ValueError. The order is
    README's: first the configuration, then the records. Bindings of earlier generations enter by `priorBindings`."""
    gate = Gate(copy.deepcopy(config))
    require(type(journal) is list and type(marker) is bool, "a start takes a list of records and a yes or no")
    gate.journal = _copy(journal)
    gate.marker = [[gate.generation, "STORAGE_FAILURE"]] if marker else []
    gate._restart()
    return gate.snapshot()


def replay_observed(config: dict, events: list, schema: dict) -> tuple[list, dict, list]:
    """`replay`, also returning the local observation log."""
    gate, outputs = _run(config, events, schema)
    return outputs, gate.snapshot(), copy.deepcopy(gate.observations)


def replay(config: dict, events: list, schema: dict) -> tuple[list, dict]:
    """Replay one transcript; returns every event's output and the final snapshot. A FRAME event
    names the broker's operation and payload; the replay builds the envelope a correct broker
    would send next (sequence, previous digest, generation and channel challenge) and then
    applies the event's mutations, so invalid frames are exact deviations from a valid one."""
    gate, outputs = _run(config, events, schema)
    return outputs, gate.snapshot()


def _run(config: dict, events: list, schema: dict) -> tuple[Gate, list]:
    gate = Gate(copy.deepcopy(config))
    outputs = []
    for event in events:
        event = copy.deepcopy(event)
        if event["type"] == "FRAME":
            frame = {"schemaVersion": FRAME_VERSION, "generation": config["generation"],
                     "challenge": config["brokerChallenge"], "sequence": gate.next_sequence,
                     "previousDigest": gate.last_digest, "direction": "BROKER_TO_GATE",
                     "operation": event["operation"], "payload": event["payload"]}
            event = {"type": "FRAME", "frame": _apply(frame, event.get("mutate", []))}
        outputs.append(gate.handle(event, schema))
    return gate, outputs
