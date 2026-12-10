#!/usr/bin/env python3
"""PLATFORM-HEALTH-READ-001 (MET-023, slot 305): the reference model of the content-free platform health read.

The schema is architecture/platform-health/schema.json, the vectors architecture/platform-health/vectors.json and the
record architecture/platform-health/record.json. The read is one response of a stateless projection: per service of
the service catalogue (catalogVersion 1.1.0) its observed state, its running release (version and digest), the
time of the last confirmation and one error class with its count; the organisation only by its id and name, set by
the server, or null in the platform-wide read. No field can hold a prompt, an output, a document or a customer
identifier: every object is closed and every string but the organisation's name is a const, an enum or a bounded
pattern.

- check_read(read, disabled=()): the first refusal in CODES order, as {"refuse": CODE, "pointer": "/..."}, or
  {"accept": True}. Under one code the pointer is the first refusal in document order: a depth-first walk of the
  read, each object's fields in the schema's order (a missing field refused at its own pointer), then its extra
  members in the read's order, array items by index. A code in `disabled` is skipped (the isolation cases).
- error_pair(counts): the read's one error class from the errors since the previous confirmation: the class with the
  most errors, a tie to the earlier class in ERROR_CLASSES, NONE with 0 when there was none.
- replay(case): (ok, got) for one vector.
Every pattern is applied with re.fullmatch, never re.match or re.search, so a value with a trailing newline is
refused. The dates compare as their fixed-width strings. The model reads no file and holds no digest; the catalogue
binds through the record's pin, which the checker holds against the current bytes.
"""
from __future__ import annotations

import re

SCHEMA_VERSION = "harness.planeon.ai/platform-health/v1"
SERVICES = ("bundle-verifier", "otel-collector", "operator", "policy-decision", "sandbox-runner", "fleet-sync-agent",
            "guardrail-service", "usage-ledger", "governance-service", "domain-service", "registry-service",
            "inference-api", "connector-controller", "memory-service", "control-web", "ingest-worker",
            "retrieval-service", "protocol-gateway", "evidence-service", "profile-compiler-worker", "index-worker",
            "orchestration-api", "decision-service", "assurance-worker", "tool-broker", "orchestration-worker",
            "ai-gateway", "experience-gateway")
STATES = ("UNKNOWN", "ABSENT", "PENDING", "STARTING", "READY", "DEGRADED", "BLOCKED", "STOPPING", "FAILED")
ERROR_CLASSES = ("NONE", "DEPENDENCY", "ARTIFACT", "CONFIGURATION", "RESOURCE", "TIMEOUT", "INTERNAL")
CODES = ("SHAPE", "UNKNOWN_SERVICE", "DUPLICATE_SERVICE", "RELEASE_PAIR", "CONFIRMATION_TIME", "ERROR_COUNT")
READ_FIELDS = ("schemaVersion", "organization", "projectedAt", "services")
ORGANIZATION_FIELDS = ("id", "name")
SERVICE_FIELDS = ("service", "state", "version", "digest", "lastConfirmed", "errors")
ERRORS_FIELDS = ("class", "count")
RELEASE_NULL_STATES = ("UNKNOWN", "ABSENT")
CONFIRMATION_NULL_STATES = ("UNKNOWN",)
MAX_SERVICES = len(SERVICES)
VERSION_MAX = 64
NAME_MAX = 128
COUNT_MAX = 2147483647
VERSION_PATTERN = (r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
                   r"(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?"
                   r"(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$")
ORGANIZATION_ID = r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$"
ORGANIZATION_NAME = r"^[^\u0000-\u001f\u007f]+$"
DATE_TIME = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"
DIGEST = r"^sha256:[0-9a-f]{64}$"


def _pointer(*parts) -> str:
    return "".join("/" + str(part).replace("~", "~0").replace("/", "~1") for part in parts)


def _matches(pattern: str, value) -> bool:
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _extra(value: dict, fields, parts):
    for key in value:
        if key not in fields:
            yield _pointer(*parts, key)


def _organization(value, parts):
    if value is None:
        return
    if type(value) is not dict:
        yield _pointer(*parts)
        return
    for field in ORGANIZATION_FIELDS:
        if field not in value:
            yield _pointer(*parts, field)
        elif field == "id" and not _matches(ORGANIZATION_ID, value[field]):
            yield _pointer(*parts, field)
        elif field == "name" and not (_matches(ORGANIZATION_NAME, value[field]) and len(value[field]) <= NAME_MAX):
            yield _pointer(*parts, field)
    yield from _extra(value, ORGANIZATION_FIELDS, parts)


def _errors(value, parts):
    if type(value) is not dict:
        yield _pointer(*parts)
        return
    for field in ERRORS_FIELDS:
        if field not in value:
            yield _pointer(*parts, field)
        elif field == "class" and not (type(value[field]) is str and value[field] in ERROR_CLASSES):
            yield _pointer(*parts, field)
        elif field == "count" and not (type(value[field]) is int and 0 <= value[field] <= COUNT_MAX):
            yield _pointer(*parts, field)
    yield from _extra(value, ERRORS_FIELDS, parts)


def _entry(value, parts):
    if type(value) is not dict:
        yield _pointer(*parts)
        return
    for field in SERVICE_FIELDS:
        at = parts + (field,)
        if field not in value:
            yield _pointer(*at)
            continue
        item = value[field]
        if field == "service":
            continue                                   # its enum is UNKNOWN_SERVICE's, not SHAPE's
        if field == "errors":
            yield from _errors(item, at)
            continue
        if field == "state":
            ok = type(item) is str and item in STATES
        elif field == "version":
            ok = item is None or (_matches(VERSION_PATTERN, item) and len(item) <= VERSION_MAX)
        elif field == "digest":
            ok = item is None or _matches(DIGEST, item)
        else:
            ok = item is None or _matches(DATE_TIME, item)
        if not ok:
            yield _pointer(*at)
    yield from _extra(value, SERVICE_FIELDS, parts)


def _shape(read):
    """Every schema refusal but the service enum, as JSON pointers in document order."""
    if type(read) is not dict:
        yield ""
        return
    for field in READ_FIELDS:
        if field not in read:
            yield _pointer(field)
            continue
        value = read[field]
        if field == "schemaVersion":
            if not (type(value) is str and value == SCHEMA_VERSION):
                yield _pointer(field)
        elif field == "organization":
            yield from _organization(value, (field,))
        elif field == "projectedAt":
            if not _matches(DATE_TIME, value):
                yield _pointer(field)
        elif type(value) is not list or not 1 <= len(value) <= MAX_SERVICES:
            yield _pointer(field)
        else:
            for index, entry in enumerate(value):
                yield from _entry(entry, (field, index))
    yield from _extra(read, READ_FIELDS, ())


def _entries(read):
    services = read.get("services") if type(read) is dict else None
    if type(services) is not list:
        return []
    return [(index, entry) for index, entry in enumerate(services) if type(entry) is dict]


def _unknown_service(read):
    for index, entry in _entries(read):
        if not (type(entry.get("service")) is str and entry.get("service") in SERVICES):
            yield _pointer("services", index, "service")


def _duplicate_service(read):
    seen = set()
    for index, entry in _entries(read):
        service = entry.get("service")
        if type(service) is not str:
            continue
        if service in seen:
            yield _pointer("services", index, "service")
        seen.add(service)


def _release_pair(read):
    for index, entry in _entries(read):
        version, digest = entry.get("version"), entry.get("digest")
        nullable = entry.get("state") in RELEASE_NULL_STATES
        if version is None and (digest is not None or not nullable):
            yield _pointer("services", index, "version")
        elif digest is None and (version is not None or not nullable):
            yield _pointer("services", index, "digest")


def _confirmation_time(read):
    projected = read.get("projectedAt") if type(read) is dict else None
    for index, entry in _entries(read):
        confirmed = entry.get("lastConfirmed")
        if confirmed is None:
            if entry.get("state") not in CONFIRMATION_NULL_STATES:
                yield _pointer("services", index, "lastConfirmed")
        elif type(confirmed) is str and type(projected) is str and confirmed > projected:
            yield _pointer("services", index, "lastConfirmed")


def _error_count(read):
    for index, entry in _entries(read):
        errors = entry.get("errors")
        if type(errors) is not dict:
            continue
        if (errors.get("class") == "NONE") != (errors.get("count") == 0):
            yield _pointer("services", index, "errors")


RULES = {"SHAPE": _shape, "UNKNOWN_SERVICE": _unknown_service, "DUPLICATE_SERVICE": _duplicate_service,
         "RELEASE_PAIR": _release_pair, "CONFIRMATION_TIME": _confirmation_time, "ERROR_COUNT": _error_count}


def check_read(read, disabled=()) -> dict:
    """The first refusal in CODES order, with the first pointer in document order under that code; else accept."""
    for code in CODES:
        if code in disabled:
            continue
        for pointer in RULES[code](read):
            return {"refuse": code, "pointer": pointer}
    return {"accept": True}


def error_pair(counts: dict) -> dict:
    """The class with the most errors since the previous confirmation (a tie to the earlier class), or NONE with 0."""
    for cls, count in counts.items():
        if cls not in ERROR_CLASSES[1:] or type(count) is not int or count < 0:
            raise ValueError("an error count is a class other than NONE with a count of 0 or more")
    best, most = "NONE", 0
    for cls in ERROR_CLASSES[1:]:
        if counts.get(cls, 0) > most:
            best, most = cls, counts[cls]
    return {"class": best, "count": most}


def replay(case: dict):
    """(ok, got): whether the case's expectation holds, and what the model gave."""
    got = check_read(case["input"])
    return got == case["expect"], got
