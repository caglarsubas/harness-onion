#!/usr/bin/env python3
"""DISCLOSURE-DATA-001 (MET-024, slot 306): the reference model of the disclosure data.

The schema is architecture/disclosure-data/schema.json, the vectors architecture/disclosure-data/vectors.json and the
record architecture/disclosure-data/record.json. Two values with rules, no state model: each stream line's origin
(`lineOrigin`: PERSON, AGENT or SYSTEM; set by the server, never by a client) and the session's AI-notice record
(`notice`: NOT_DELIVERED or DELIVERED, one move; when DELIVERED, the time and the wording's version, a bounded label
and the sha256 of the exact wording bytes, never the text). No field of the two values can hold a wording, a prompt
or an output: every object is closed and every string is an enum or a bounded pattern.

- check_session(session, disabled=()): the check unit {notices, lines}, the notice record as the server wrote it
  (oldest first, the last the current record) and the stream's lines. The first refusal in CODES order, as
  {"refuse": CODE, "pointer": "/..."}, or {"accept": True, "flags": [...]}: one AGENT_BEFORE_NOTICE flag per AGENT
  line written before the notice was delivered, in document order. A refusal precedes the flag: a refused session
  carries no flag.
- check_client_body(body, disabled=()): a client-writable request body (CONTRACTS-CHANNEL-ROUTES-001's POST sessions,
  POST sessions/{id}/tasks and POST tasks/{id}/input): refused when it carries `lineOrigin` or `notice`, else
  {"accept": True, "flags": []}. Otherwise open: it defines none of the bodies' fields.
- replay(case): (ok, got) for one vector, through the check its `check` names.
Under one code the pointer is the first refusal in document order: a depth-first walk, each object's fields in the
schema's order (a missing field refused at its own pointer), then its extra members in the input's order, array
items by index. A code or flag in `disabled` is skipped (the isolation cases). Every pattern is applied with
re.fullmatch, never re.match or re.search, so a value with a trailing newline is refused. The dates compare as their
fixed-width strings. The model reads no file and holds no digest; the sources bind through the record's pins, which
the checker holds against the current bytes.
"""
from __future__ import annotations

import re

SCHEMA_ID = "harness.planeon.ai/disclosure-data/v1"
ORIGINS = ("PERSON", "AGENT", "SYSTEM")
NOTICE_STATES = ("NOT_DELIVERED", "DELIVERED")
CODES = ("SHAPE", "ORIGIN_CLIENT_SET", "NOTICE_CLIENT_SET", "ORIGIN_MISSING", "NOTICE_PAIR", "NOTICE_MOVE")
FLAGS = ("AGENT_BEFORE_NOTICE",)
CHECKS = ("SESSION", "CLIENT_BODY")
SESSION_FIELDS = ("notices", "lines")
NOTICE_FIELDS = ("state", "deliveredAt", "wordingVersion")
WORDING_FIELDS = ("id", "digest")
LINE_FIELDS = ("seq", "at", "lineOrigin")
SEQ_MAX = 2147483647
DATE_TIME = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"
ID_PATTERN = r"^[a-z0-9][a-z0-9-]{0,31}/[1-9][0-9]{0,5}$"
DIGEST_PATTERN = r"^sha256:[0-9a-f]{64}$"


def _pointer(*parts) -> str:
    return "".join("/" + str(part).replace("~", "~0").replace("/", "~1") for part in parts)


def _matches(pattern: str, value) -> bool:
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _extra(value: dict, fields, parts):
    for key in value:
        if key not in fields:
            yield _pointer(*parts, key)


def _wording(value, parts):
    if type(value) is not dict:
        yield _pointer(*parts)
        return
    for field in WORDING_FIELDS:
        if field not in value:
            yield _pointer(*parts, field)
        elif not _matches(ID_PATTERN if field == "id" else DIGEST_PATTERN, value[field]):
            yield _pointer(*parts, field)
    yield from _extra(value, WORDING_FIELDS, parts)


def _notice(value, parts):
    if type(value) is not dict:
        yield _pointer(*parts)
        return
    for field in NOTICE_FIELDS:
        at = parts + (field,)
        if field not in value:
            yield _pointer(*at)
            continue
        item = value[field]
        if field == "state":
            if not (type(item) is str and item in NOTICE_STATES):
                yield _pointer(*at)
        elif field == "deliveredAt":
            if not (item is None or _matches(DATE_TIME, item)):
                yield _pointer(*at)
        elif item is not None:
            yield from _wording(item, at)
    yield from _extra(value, NOTICE_FIELDS, parts)


def _line(value, parts):
    if type(value) is not dict:
        yield _pointer(*parts)
        return
    for field in LINE_FIELDS:
        at = parts + (field,)
        if field not in value:
            if field != "lineOrigin":                   # a missing origin is ORIGIN_MISSING's, not SHAPE's
                yield _pointer(*at)
            continue
        item = value[field]
        if field == "seq":
            ok = type(item) is int and 1 <= item <= SEQ_MAX
        elif field == "at":
            ok = _matches(DATE_TIME, item)
        else:
            ok = type(item) is str and item in ORIGINS
        if not ok:
            yield _pointer(*at)
    yield from _extra(value, LINE_FIELDS, parts)


def _shape(session):
    """Every schema refusal of a session but a missing lineOrigin, as JSON pointers in document order."""
    if type(session) is not dict:
        yield ""
        return
    for field in SESSION_FIELDS:
        if field not in session:
            yield _pointer(field)
            continue
        value = session[field]
        if type(value) is not list or (field == "notices" and not value):
            yield _pointer(field)
            continue
        for index, item in enumerate(value):
            yield from (_notice if field == "notices" else _line)(item, (field, index))
    yield from _extra(session, SESSION_FIELDS, ())


def _items(session, field):
    value = session.get(field) if type(session) is dict else None
    if type(value) is not list:
        return []
    return [(index, item) for index, item in enumerate(value) if type(item) is dict]


def _origin_missing(session):
    for index, line in _items(session, "lines"):
        if "lineOrigin" not in line:
            yield _pointer("lines", index)


def _notice_pair(session):
    for index, notice in _items(session, "notices"):
        state = notice.get("state")
        if state not in NOTICE_STATES:
            continue
        delivered = state == "DELIVERED"
        if (notice.get("deliveredAt") is None) == delivered:
            yield _pointer("notices", index, "deliveredAt")
        elif (notice.get("wordingVersion") is None) == delivered:
            yield _pointer("notices", index, "wordingVersion")


def _notice_move(session):
    """A record moving DELIVERED back to NOT_DELIVERED, or a DELIVERED record followed by a different DELIVERED
    record (a second delivery with another time or wording); two equal consecutive records are no move."""
    notices = _items(session, "notices")
    for (_, before), (index, after) in zip(notices, notices[1:]):
        if before.get("state") != "DELIVERED":
            continue
        if after.get("state") == "NOT_DELIVERED" or (after.get("state") == "DELIVERED" and after != before):
            yield _pointer("notices", index)


def _agent_before_notice(session):
    """The AGENT lines written before the current record's delivery: every AGENT line while the last record is
    NOT_DELIVERED, else those whose `at` is before its deliveredAt; a line at the same instant is not flagged."""
    notices = _items(session, "notices")
    if not notices:
        return
    current = notices[-1][1]
    state, delivered = current.get("state"), current.get("deliveredAt")
    for index, line in _items(session, "lines"):
        if line.get("lineOrigin") != "AGENT":
            continue
        at = line.get("at")
        if state == "NOT_DELIVERED" or (state == "DELIVERED" and type(delivered) is str and type(at) is str
                                        and at < delivered):
            yield _pointer("lines", index)


def _body_shape(body):
    if type(body) is not dict:
        yield ""


def _origin_client_set(body):
    if type(body) is dict and "lineOrigin" in body:
        yield _pointer("lineOrigin")


def _notice_client_set(body):
    if type(body) is dict and "notice" in body:
        yield _pointer("notice")


SESSION_RULES = {"SHAPE": _shape, "ORIGIN_MISSING": _origin_missing, "NOTICE_PAIR": _notice_pair,
                 "NOTICE_MOVE": _notice_move}
BODY_RULES = {"SHAPE": _body_shape, "ORIGIN_CLIENT_SET": _origin_client_set,
              "NOTICE_CLIENT_SET": _notice_client_set}
FLAG_RULES = {"AGENT_BEFORE_NOTICE": _agent_before_notice}


def _first_refusal(rules, value, disabled):
    for code in CODES:
        if code in disabled or code not in rules:
            continue
        for pointer in rules[code](value):
            return {"refuse": code, "pointer": pointer}
    return None


def check_session(session, disabled=()) -> dict:
    """The first refusal in CODES order with its first pointer in document order; else accept with the flags."""
    refusal = _first_refusal(SESSION_RULES, session, disabled)
    if refusal is not None:
        return refusal
    flags = [{"flag": flag, "pointer": pointer} for flag in FLAGS if flag not in disabled
             for pointer in FLAG_RULES[flag](session)]
    return {"accept": True, "flags": flags}


def check_client_body(body, disabled=()) -> dict:
    """A client body is refused when it carries lineOrigin or notice; it has no flag."""
    refusal = _first_refusal(BODY_RULES, body, disabled)
    return refusal if refusal is not None else {"accept": True, "flags": []}


def replay(case: dict):
    """(ok, got): whether the case's expectation holds, and what the model gave through the check it names."""
    check = check_session if case["check"] == "SESSION" else check_client_body
    got = check(case["input"])
    return got == case["expect"], got
