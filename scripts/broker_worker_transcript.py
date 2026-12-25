#!/usr/bin/env python3
"""The broker's channel to its worker, FD3: the DATA model of one run (EDGE-V14, MET-034).

replay(vector, shared, schema) replays one vector of architecture/broker-worker-channel/vectors.json and answers with
three values: the verdict (ACCEPTED, REFUSED or OPEN), the number of the first check that fails (1 to 18) and its place
(0 is START, n is message n, one more than the messages is the end of the channel). The README of that folder gives the
18 checks, the fields of a vector and of a recipe, and the special cases. shared is the file's caseResourceDigests;
schema is the parsed channel.schema.json.

The case's list and the sender of a message are inputs of this model and no bytes of the channel. replay reads start,
messages or recipe, ends and caseResourceDigests; what a vector states about its own verdict is compared by the checker
(scripts/validate_edge_record_v14.py). A value that is no vector at all raises ValueError.

START has one home, $defs.workerStart of architecture/broker-handoff-inputs-v2/channel.schema.json, and the channel's
schema does not define it. This module gets only the channel's schema, so it holds START's form as START_FORM; the
checker refuses unless that equals its home. canonical, digest, parse and _bounded come from validate_proxy_contract.
A model of data only: it opens no socket, starts no process and enforces nothing.
"""
from __future__ import annotations

import base64

import jsonschema

try:
    from validate_proxy_contract import canonical, digest, parse, _bounded
except ImportError:
    from scripts.validate_proxy_contract import canonical, digest, parse, _bounded

LABEL = "planeon.internal.broker-worker/v1"
CASES = ("HOST_ISOLATION_NEGATIVES", "LINUX_TARGET_BUILD", "FULL_PREDECESSOR_REGRESSION", "CONTROL_CONTAINER_STARTUP",
         "POSTGRES_MIGRATION_AND_RLS", "DURABLE_RESTART", "ARBITRARY_NON_ROOT_UID", "READ_ONLY_ROOT_FILESYSTEM",
         "KUBERNETES_SMOKE", "DEFAULT_DENY_NETWORK")
HEX = {"type": "string", "minLength": 1, "maxLength": 64, "pattern": "^[0-9a-f]{64}$"}
DIGEST = {"type": "string", "minLength": 1, "maxLength": 71, "pattern": "^sha256:[0-9a-f]{64}$"}
START_FORM = {
    "type": "object", "additionalProperties": False,
    "required": ["schemaVersion", "operation", "executionId", "bindingDigest", "caseId", "requestDigest", "generation"],
    "properties": {"schemaVersion": {"const": LABEL}, "operation": {"const": "START"}, "executionId": HEX,
                   "bindingDigest": DIGEST, "caseId": {"enum": list(CASES)}, "requestDigest": DIGEST,
                   "generation": HEX},
}
LIST_FORM = {"type": "array", "items": DIGEST, "maxItems": 32, "minItems": 0, "uniqueItems": True}
SHARED_FORM = {"type": "object", "additionalProperties": False, "required": list(CASES),
               "properties": {case: LIST_FORM for case in CASES}}
VECTOR_FIELDS = ("id", "start", "messages", "recipe", "ends", "verdict", "check", "place", "caseResourceDigests")
RECIPE_FIELDS = ("fill", "fullChunks", "lastSize", "end", "receiptDigest", "lastMessageDigest")
SENDER_OF = {"WORKER_TO_BROKER": "WORKER", "BROKER_TO_WORKER": "BROKER"}
MESSAGE_LIMIT = 65536
CHUNK_LIMIT = 24576
OBJECT_LIMIT = 16384
RECEIPT_LIMIT = 4194304
MAX_WORKER_MESSAGES = 428
ALLOWED = {"READY": ("RESOURCE_ACTION", "RECEIPT_CHUNK"), "WAITING": ("RESOURCE_RESULT",),
           "RECEIPT": ("RECEIPT_CHUNK", "RECEIPT_END"), "ENDED": ()}
OUTCOMES = {"CREATE": ("CREATED",), "GET": ("PRESENT", "ABSENT"), "DELETE": ("DELETED",)}
ALWAYS = ("DENIED", "AMBIGUOUS")
WITH_OBJECT = ("CREATED", "PRESENT")


class _Refusal(Exception):
    """A check failed; its number is the only argument."""


def _need(ok, number):
    if not ok:
        raise _Refusal(number)


def _form(ok, message):
    if not ok:
        raise ValueError("no vector: " + message)


def _valid(value, form):
    return jsonschema.Draft202012Validator(form).is_valid(value)


def sha(raw):
    return "sha256:" + digest(raw)


def _canonical_value(raw, number):
    """What the bytes say, if they are its canonical form."""
    try:
        value = parse(raw)
        same = canonical(value) == raw
    except (ValueError, RecursionError):
        raise _Refusal(number) from None
    _need(same, number)
    return value


def _one_spelling(text):
    """The bytes a base64 text holds, if it is their one spelling (check 6)."""
    try:
        raw = base64.b64decode(text, validate=True)
    except ValueError:
        raise _Refusal(6) from None
    _need(base64.b64encode(raw).decode() == text, 6)
    return raw


def _start(text):
    """Check 1: START's bytes are the canonical form of a valid START."""
    raw = text.encode()
    _need(len(raw) <= MESSAGE_LIMIT, 1)
    value = _canonical_value(raw, 1)
    _need(_valid(value, START_FORM), 1)
    return value, sha(raw)


def _list_form(value):
    _form(_valid(value, SHARED_FORM), "caseResourceDigests has the ten cases, each with 0 to 32 manifest digests")
    return value


def _whole(value, low, high):
    return type(value) is int and low <= value <= high


def check_vector(vector):
    """The form of a vector, as far as replay reads it; the type of a number is looked at before its value."""
    _form(type(vector) is dict and set(vector) <= set(VECTOR_FIELDS), "its fields are not a vector's")
    _form("start" in vector and "ends" in vector and ("messages" in vector) != ("recipe" in vector),
          "start, ends, and one of messages and recipe")
    _form(type(vector["start"]) is str and vector["start"] != "", "start is a text")
    _form(type(vector["ends"]) is bool, "ends is true or false")
    for key in ("check", "place"):
        _form(vector.get(key) is None or type(vector[key]) is int, key + " is null or a whole number")
    if "caseResourceDigests" in vector:
        _list_form(vector["caseResourceDigests"])
    if "recipe" in vector:
        recipe = vector["recipe"]
        _form(type(recipe) is dict and set(recipe) == set(RECIPE_FIELDS), "a recipe has exactly its six fields")
        _form(_whole(recipe["fill"], 0, 255) and _whole(recipe["fullChunks"], 0, MAX_WORKER_MESSAGES)
              and _whole(recipe["lastSize"], 0, CHUNK_LIMIT) and recipe["fullChunks"] + recipe["lastSize"] > 0
              and type(recipe["end"]) is bool, "a recipe's fill, counts and end")
        _form(_valid(recipe["receiptDigest"], DIGEST) and _valid(recipe["lastMessageDigest"], DIGEST),
              "a recipe's digests")
        return
    _form(type(vector["messages"]) is list, "messages is a list")
    for row in vector["messages"]:
        _form(type(row) is dict and set(row) == {"sender", "text"}, "a message has exactly sender and text")
        _form(type(row["sender"]) is str and row["sender"] in SENDER_OF.values(), "the sender is BROKER or WORKER")
        _form(type(row["text"]) is str and row["text"] != "", "a message is a text, never an empty one")


def recipe_messages(start, recipe):
    """The worker's messages a recipe stands for, and the digests of the receipt and of the last message."""
    opened, previous = _start(start)
    sizes = [CHUNK_LIMIT] * recipe["fullChunks"] + [recipe["lastSize"]] * (recipe["lastSize"] > 0)
    receipt, texts = bytearray(), []

    def add(kind, payload):
        nonlocal previous
        raw = canonical({"schemaVersion": LABEL, "executionId": opened["executionId"], "direction": "WORKER_TO_BROKER",
                         "sequence": len(texts) + 1, "previousDigest": previous, "kind": kind, "payload": payload})
        previous = sha(raw)
        texts.append(raw.decode())
    for index, size in enumerate(sizes):
        chunk = bytes([recipe["fill"]]) * size
        receipt += chunk
        add("RECEIPT_CHUNK", {"index": index, "dataBase64": base64.b64encode(chunk).decode()})
    if recipe["end"]:
        add("RECEIPT_END", {"chunkCount": len(sizes), "receiptSize": len(receipt),
                            "receiptDigest": sha(bytes(receipt))})
    return [{"sender": "WORKER", "text": text} for text in texts], sha(bytes(receipt)), previous


class _Run:
    """The state of one run after START."""

    def __init__(self, opened, first, manifests, schema):
        self.execution, self.manifests = opened["executionId"], manifests
        self.validator = jsonschema.Draft202012Validator(schema)
        self.count = {"WORKER": 0, "BROKER": 0}
        self.last = {"WORKER": first, "BROKER": first}
        self.state, self.used, self.open_action = "READY", set(), None
        self.chunks, self.receipt = 0, bytearray()

    def take(self, sender, text):
        """Checks 2 to 17 on one message, in this order."""
        raw = text.encode()
        _need(len(raw) <= MESSAGE_LIMIT, 2)
        value = _canonical_value(raw, 3)
        _need(self.validator.is_valid(value), 4)
        try:
            _bounded(value)
        except ValueError:
            raise _Refusal(5) from None
        kind, payload = value["kind"], value["payload"]
        held = None
        if kind == "RECEIPT_CHUNK":
            held = _one_spelling(payload["dataBase64"])
            _need(1 <= len(held) <= CHUNK_LIMIT, 6)
        elif kind == "RESOURCE_RESULT" and payload["objectBase64"] is not None:
            held = _one_spelling(payload["objectBase64"])
            _need(len(held) <= OBJECT_LIMIT, 6)
            _canonical_value(held, 6)
        _need(SENDER_OF[value["direction"]] == sender, 7)
        _need(value["executionId"] == self.execution, 8)
        _need(value["sequence"] == self.count[sender] + 1, 9)
        _need(value["previousDigest"] == self.last[sender], 10)
        _need(kind in ALLOWED[self.state], 11)
        getattr(self, "_" + kind.lower())(payload, held)
        self.count[sender] += 1
        self.last[sender] = sha(raw)

    def _resource_action(self, payload, _held):
        _need(payload["actionId"] not in self.used, 12)
        _need(payload["manifestDigest"] in self.manifests, 13)
        self.used.add(payload["actionId"])
        self.open_action, self.state = payload, "WAITING"

    def _resource_result(self, payload, held):
        _need(payload["actionId"] == self.open_action["actionId"], 12)
        _need(payload["outcome"] in OUTCOMES[self.open_action["verb"]] + ALWAYS, 14)
        _need((held is not None) == (payload["outcome"] in WITH_OBJECT), 14)
        self.open_action, self.state = None, "READY"

    def _receipt_chunk(self, payload, held):
        _need(payload["index"] == self.chunks, 15)
        _need(len(self.receipt) + len(held) <= RECEIPT_LIMIT, 16)
        self.chunks += 1
        self.receipt += held
        self.state = "RECEIPT"

    def _receipt_end(self, payload, _held):
        _need(payload["chunkCount"] == self.chunks and payload["receiptSize"] == len(self.receipt)
              and payload["receiptDigest"] == sha(bytes(self.receipt)), 17)
        self.state = "ENDED"


def replay(vector, shared, schema):
    """(verdict, check, place) of one vector; ValueError if it is no vector."""
    check_vector(vector)
    lists = _list_form(vector.get("caseResourceDigests", shared))
    place = 0
    try:
        opened, first = _start(vector["start"])
        messages = vector.get("messages")
        if messages is None:
            messages, receipt, last = recipe_messages(vector["start"], vector["recipe"])
            _form((receipt, last) == (vector["recipe"]["receiptDigest"], vector["recipe"]["lastMessageDigest"]),
                  "the recipe's bytes do not have its digests")
        run = _Run(opened, first, lists[opened["caseId"]], schema)
        for place, row in enumerate(messages, 1):
            run.take(row["sender"], row["text"])
        if not vector["ends"]:
            return "OPEN", None, None
        place = len(messages) + 1
        _need(run.state == "ENDED", 18)
    except _Refusal as refusal:
        return "REFUSED", refusal.args[0], place
    return "ACCEPTED", None, None
