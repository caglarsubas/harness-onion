#!/usr/bin/env python3
"""Durable parity (architecture/durable-parity/record.json, PI-DURABLE-PARITY-001): the judge of the vectors.

judge(vector, limit) plays one vector, a recorded trace {id, family, title, refs, replay, scope, setup, steps, expect},
against a small model of H10's published behaviour and returns "ACCEPT" or {"refuse": code}. A step is {op, in, saw}:
`in` is what a driver does to the executor, `saw` is what must be visible after it. The judge works out what must be
visible itself and compares; it reads neither the vector's expectation nor its family to reach a verdict.

What is visible, and nothing else. A member that a step does not state is stated to be unchanged (a standing member) or
empty (a member of one step), so an omission is judged too:
- standing: tasks (public state by task), target (by call key: times it took the call, times applied), journal (the
  executor's own note by call key: INTENDED, DONE or NO_EFFECT), fired (by timer: times fired), handlers (by task:
  times its cancel handler finished), outbox (rows; only where the setup asks for them), applied and dropped (platform
  outbox);
- of one step: runs (runs of a definition begun), calls (each that its target took, as FIRST or FRESH_EXECUTION; an
  answer from the record is no call and is left out), lookups, reviews, canceled (tasks, in the order of their ends),
  answer, sent (platform outbox).
UNSTATED marks what no rule settles: a public state while an approval is awaited and between a decision, an input or a
release and the next run, the runs of a task that waits, a timer between its deadline and the end of the margin, the
lookups of a call whose target gives no answer. The judge asks for the mark exactly there. A driver does not compare
such a value but holds it within bounds; the record's `driver` rows give them (UNSTATED) and say how a driver plays the
ops.

The loss limit is a parameter: a count is written N-1, N or N+1 and bound to `limit` (2 or more) here.
Refusal codes, one a family (DP-1 to DP-10): the code names the rule the judge was applying where the trace first
differs. What the judge recognises as malformed raises ValueError (it is not a code); malformed input that it does not
look for, such as a node in a definition or in `asks` that is no object, can end in another error. A trace that the
judge takes to be outside this set raises ValueError too. The record's `outOfScope` and `openPoints` name cases that no
rule settles; not every such refusal has a row there, and in some of the cases the judge answers all the same
(LEFT-OUT-BY-A-LATER-RUN is one). Standard library only; it enforces nothing.
"""
from __future__ import annotations

import copy
import json

CODES = ("DP_EFFECT_RECORD", "DP_RERUN", "DP_LOSS_LIMIT", "DP_REPEATED_REQUEST", "DP_CALL_KEY", "DP_CANCEL", "DP_TIMER",
         "DP_COMMIT", "DP_LEASE", "DP_OUTBOX")
FAMILIES = tuple("DP-%d" % n for n in range(1, 11))
CODE_OF_FAMILY = dict(zip(FAMILIES, CODES))
REPLAYS = ("FRESH_EXECUTION", "RECORDED_RESULT_REPLAY", "STATE_MACHINE_REPLAY", "NO_REPLAY")
SCOPES = ("EXECUTOR", "PLATFORM_OUTBOX")
CAUSES = ("RESTART_LIMIT", "OUTCOME_UNKNOWN", "REPLAY_DIVERGED")
COUNTS = {"N-1": -1, "N": 0, "N+1": 1}
VECTOR_MEMBERS = ("id", "family", "title", "refs", "replay", "scope", "setup", "steps", "expect")
SUBMITTED, WORKING, INPUT, COMPLETED, CANCELED = (
    "TASK_STATE_" + s for s in ("SUBMITTED", "WORKING", "INPUT_REQUIRED", "COMPLETED", "CANCELED"))
UNSTATED = "UNSTATED"
KEYED = ("NATIVE", "RECEIPT_KEY")
# data-correctness's tool effect classes, each with the idempotency that its operationIds bind to it
EFFECT_CLASSES = {"READ": ("NONE",), "IDEMPOTENT_WRITE": ("NATIVE",), "NON_IDEMPOTENT": ("NONE", "RECEIPT_KEY"),
                  "IRREVERSIBLE": ("NONE", "RECEIPT_KEY")}
# op: (required members of `in`, optional members of `in`)
EXECUTOR_OPS = {
    "submit": (("key", "payload", "definition", "reply"), ()),
    "start": (("task", "until"), ("definition", "asks")),
    "go": (("task", "until"), ()),
    "cycle": (("task", "end", "times"), ("checkpoint", "at")),
    "lose": (("task",), ()),
    "stop": (("task",), ()),
    "lapse": (("task",), ()),
    "late": (("task", "act"), ()),
    "release": (("task",), ()),
    "approve": (("approval",), ()),
    "input": (("task", "event"), ()),
    "policy": (("tool", "idempotency"), ()),
    "cancel": (("task", "until"), ()),
    "clock": (("to",), ()),
    "deliver": ((), ()),
}
OUTBOX_OPS = {
    "receive": (("event",), ()),
    "effect": (("kind", "key"), ()),
    "enqueue": (("message", "conversation"), ()),
    "pump": ((), ("answers",)),
}
OPS = {"EXECUTOR": EXECUTOR_OPS, "PLATFORM_OUTBOX": OUTBOX_OPS}
# member: (standing, empty value, code when no step rule names one); compared in this order
EXECUTOR_SAW = {
    "fired": (True, {}, "DP_TIMER"),
    "canceled": (False, [], "DP_CANCEL"),
    "handlers": (True, {}, "DP_CANCEL"),
    "calls": (False, [], "DP_RERUN"),
    "target": (True, {}, "DP_RERUN"),
    "lookups": (False, [], "DP_EFFECT_RECORD"),
    "journal": (True, {}, "DP_EFFECT_RECORD"),
    "reviews": (False, [], "DP_EFFECT_RECORD"),
    "answer": (False, None, "DP_REPEATED_REQUEST"),
    "runs": (False, {}, "DP_LOSS_LIMIT"),
    "outbox": (True, {}, "DP_COMMIT"),
    "tasks": (True, {}, "DP_COMMIT"),
}
OUTBOX_SAW = {"sent": (False, [], "DP_OUTBOX"), "applied": (True, {}, "DP_OUTBOX"), "dropped": (True, {}, "DP_OUTBOX")}
SAW = {"EXECUTOR": EXECUTOR_SAW, "PLATFORM_OUTBOX": OUTBOX_SAW}
STOPPED_CHILD = ("what a parent shows and does while its child waits or is parked, or after a cancel of the child"
                 " alone, finished or not, is outside this set (PARENT-OF-A-STOPPED-CHILD)")


def _need(ok, message):
    if not ok:
        raise ValueError(message)


def _closed(value, required, optional, where):
    _need(type(value) is dict and set(required) <= set(value) <= set(required) | set(optional),
          "%s is closed to %s" % (where, ", ".join(tuple(required) + tuple(optional)) or "nothing"))


def _word(value, where):
    _need(type(value) is str and value != "", where + " is a non-empty string")
    return value


def _count(value, limit):
    if type(value) is str:
        _need(value in COUNTS, "a count is an integer, N-1, N or N+1")
        return limit + COUNTS[value]
    _need(type(value) is int and value >= 0, "a count is an integer, N-1, N or N+1")
    return value


def _typed(member, value, empty):
    """Whether a stated member has its type: `answer` may be an object, `runs` and `lookups` may be UNSTATED."""
    return (type(value) is type(empty) or (member == "answer" and type(value) is dict)
            or (member in ("runs", "lookups") and value == UNSTATED))


def _check_shape(vector):
    _closed(vector, VECTOR_MEMBERS, (), "a vector")
    for member in ("id", "title"):
        _word(vector[member], "a vector's " + member)
    _need(vector["family"] in FAMILIES, "a vector's family is DP-1 to DP-10")
    _need(type(vector["refs"]) is list and vector["refs"], "a vector names its rules")
    _need(vector["replay"] in REPLAYS, "a vector names its replay kind")
    _need(vector["scope"] in SCOPES, "a vector names its scope")
    expect = vector["expect"]
    _need(expect == "ACCEPT" or (type(expect) is dict and tuple(expect) == ("refuse",) and expect["refuse"] in CODES),
          "expect is ACCEPT or {refuse: <code>}")
    _need(type(vector["steps"]) is list and vector["steps"], "steps is a non-empty list")
    ops, seen = OPS[vector["scope"]], SAW[vector["scope"]]
    for step in vector["steps"]:
        _closed(step, ("op", "in", "saw"), (), "a step")
        _need(type(step["op"]) is str and step["op"] in ops, "a step names an op of its scope")
        _closed(step["in"], ops[step["op"]][0], ops[step["op"]][1], "the `in` of " + step["op"])
        _need(all(type(step["in"].get(member, "")) is str for member in ("task", "tool", "definition")),
              "a step names its task, tool and definition by strings")
        _need(type(step["in"].get("asks", [])) is list, "asks is a list")
        _closed(step["saw"], (), tuple(seen), "`saw`")
        for member, value in step["saw"].items():
            _need(_typed(member, value, seen[member][1]), "`saw`.%s has its type" % member)


class _Hold(Exception):
    """The worker has reached the point the driver asked for and holds there."""


class _Wait(Exception):
    """The run cannot go on: it waits for an approval, an input or a timer, or a person has to look at it."""


class _Executor:
    def __init__(self, setup, limit):
        _closed(setup, ("tools", "definitions", "tasks"), ("outbox", "marginSeconds"), "an EXECUTOR setup")
        self.tools, self.definitions, self.limit = copy.deepcopy(setup["tools"]), setup["definitions"], limit
        for tool in self.tools.values():
            _closed(tool, ("effectClass", "idempotency", "lookup"), ("undo",), "a tool")
            _need(tool["effectClass"] in EFFECT_CLASSES and tool["lookup"] in ("ANSWERS", "NO_ANSWER"),
                  "a tool's vocabulary")
            _need(tool["idempotency"] in EFFECT_CLASSES[tool["effectClass"]], "an effect class binds its idempotency")
            _need(tool.get("undo", next(iter(self.tools))) in self.tools, "a tool's undo is a tool")
        self.rows, self.margin = setup.get("outbox", False), setup.get("marginSeconds")
        _need(type(self.rows) is bool, "setup.outbox is a boolean")
        _need(self.margin is None or (type(self.margin) is int and self.margin > 0), "a margin is a number of seconds")
        self.saw = {member: copy.deepcopy(row[1]) for member, row in EXECUTOR_SAW.items()}
        self.tasks, self.records, self.keys, self.approvals, self.timers = {}, {}, {}, set(), {}
        self.now, self.until, self.reached, self.context = 0, None, False, None
        for name, definition in setup["tasks"].items():
            self._create(name, definition, None)

    def play(self, op, given):
        self.context = None
        waited = any(task["waiting"] for task in self.tasks.values())
        getattr(self, op)(**given)
        for name, task in self.tasks.items():
            _need(not (task["parent"] and self._stopped(name) and self._open(task["parent"])), STOPPED_CHILD)
        if waited:  # no rule says whether a waiting task keeps its worker, so none says how many runs that takes
            self.saw["runs"] = UNSTATED
        for key, timer in self.timers.items():
            certain = timer["fired"] or timer["over"] or self.now < timer["due"]
            self.saw["fired"][key] = timer["fired"] if certain else UNSTATED

    # state
    def _create(self, name, definition, parent):
        _need(definition in self.definitions and name not in self.tasks, "a new task with a known definition")
        self.tasks[name] = {"definition": definition, "parent": parent, "live": False, "late": None, "losses": 0,
                            "unruled": 0, "parked": None, "canceling": False, "open": False, "waiting": None,
                            "hand": {}, "asked": {}, "cursor": {}, "inputs": [], "taken": 0}
        self.saw["tasks"][name] = SUBMITTED  # no row: H10 does not say that a creation is a state change

    def _state(self, name, state):
        if self.saw["tasks"].get(name) == state:
            return
        self.saw["tasks"][name] = state
        if self.rows:  # one transaction: the state and its row
            _need(state != UNSTATED, "a vector with outbox rows has no unstated state")
            row = "%s#%d" % (name, 1 + sum(r.startswith(name + "#") for r in self.saw["outbox"]))
            self.saw["outbox"][row] = {"state": state, "sent": False}

    def _tree(self, name):
        """The task and every task below it, the deepest first."""
        below = [n for child, t in self.tasks.items() if t["parent"] == name for n in self._tree(child)]
        return below + [name]

    def _task(self, name):
        _need(type(name) is str and name in self.tasks, "a step names a known task")
        return self.tasks[name]

    def _stopped(self, name):
        """No run goes on with it: it is parked, or a cancel of it is committed (its handler has ended, or not yet). A
        cancel that came after the task had completed stops nothing."""
        task = self.tasks[name]
        return bool(task["parked"] or (task["canceling"] and self.saw["tasks"][name] != COMPLETED))

    def _open(self, name):
        """It has not ended, it is not stopped, and the judge would state what it shows or that a worker has it."""
        return not (self._ended(name) or self._stopped(name)
                    or (self.saw["tasks"][name] == UNSTATED and not self.tasks[name]["live"]))

    def _ended(self, name):
        return self.saw["tasks"][name] in (COMPLETED, CANCELED)

    def _at(self, point):
        if self.until == point:
            self.reached = True
            raise _Hold

    def _review(self, name, cause):
        self.tasks[name].update(parked=cause, live=False, hand={})
        self.saw["reviews"].append({"task": name, "cause": cause})
        self._state(name, INPUT)

    # a run
    def _drive(self, until, work):
        self.until, self.reached = _word(until, "until"), False
        try:
            work()
        except _Hold:
            return
        except _Wait:
            pass
        _need(until == "END", "the point %s is never reached" % until)

    def _begin(self, name):
        task = self.tasks[name]
        _need(not any(self._stopped(each) for each in self._tree(name)), STOPPED_CHILD)
        self.saw["runs"][name] = self.saw["runs"].get(name, 0) + 1
        task["live"] = True
        self._state(name, WORKING)
        self._at(name + ":BEGIN")

    def _work(self, name, asks=None):
        task = self.tasks[name]
        task["cursor"], task["taken"] = {}, 0
        for node in asks if asks is not None else self.definitions[task["definition"]]:
            self._node(name, name, node)
        self._all_asked(name, name)
        self._at(name + ":BEFORE_COMMIT")
        self._state(name, COMPLETED)
        self._at(name + ":AFTER_COMMIT")
        self._at(name + ":COMMIT_UNANSWERED")
        task["live"] = False

    def _all_asked(self, name, scope):
        task = self.tasks[name]
        if task["cursor"].get(scope, 0) < len(task["asked"].get(scope, [])):
            self._diverged(name)

    def _diverged(self, name):
        self.context = "DP_CALL_KEY"
        self._review(name, "REPLAY_DIVERGED")
        raise _Wait

    def _node(self, name, scope, node):
        if "call" in node:
            _closed(node, ("call", "tool", "input"), ("inner",), "a call")
            self._call(name, scope, node)
        elif "wait" in node:
            _closed(node, ("wait", "seconds"), (), "a wait")
            _need(self.margin, "a timer needs a declared margin")
            timer = self.timers.setdefault(scope + "/" + node["wait"], {
                "task": name, "due": self.now + node["seconds"], "fired": 0, "over": False})
            self._fire()
            _need(timer["fired"] or self.now < timer["due"], "a run inside a timer's margin is outside this set")
            self._pause(name, timer["fired"], None, lambda: timer["fired"] or self.now >= timer["due"])
        elif "approval" in node:
            _closed(node, ("approval",), (), "an approval")
            self._pause(name, node["approval"] in self.approvals, UNSTATED, lambda: node["approval"] in self.approvals)
        elif "input" in node:
            _closed(node, ("input",), (), "an input")
            task = self.tasks[name]
            task["taken"] += 1
            taken = task["taken"]
            self._pause(name, taken <= len(task["inputs"]), INPUT, lambda: taken <= len(task["inputs"]))
        else:
            _closed(node, ("child", "definition"), (), "a child")
            self._child(name, node)

    def _pause(self, name, over, state, may_be_over):
        """A wait: over, so the run goes on, or not, so the task waits (with or without a worker). `waiting` holds the
        question that later steps ask: whether the wait is over by now, or may be, inside a timer's margin."""
        self.tasks[name]["waiting"] = None if over else may_be_over
        if not over:
            _need(self.tasks[name]["parent"] is None, STOPPED_CHILD)
            if state is not None:
                self._state(name, state)
            raise _Wait
        self._state(name, WORKING)

    def _child(self, name, node):
        child = node["child"]
        if child not in self.tasks:
            self._create(child, node["definition"], name)
        _need(self.tasks[child]["parent"] == name, "a child has one parent")
        _need(not self._stopped(child), STOPPED_CHILD)
        if not self._ended(child):
            if not self.tasks[child]["live"]:
                self._begin(child)
            self._work(child)

    def _call(self, name, scope, node):
        task, key = self.tasks[name], scope + "/" + node["call"]
        ask, asked = [key, node["tool"], node["input"]], task["asked"].setdefault(scope, [])
        _need(node["tool"] in self.tools, "a call names a known tool")
        place = task["cursor"].get(scope, 0)
        if place < len(asked) and asked[place] != ask:
            self._diverged(name)
        task["cursor"][scope] = place + 1
        if place == len(asked):
            _need(key not in self.records, "a call key is new")
            asked.append(ask)
            self.records[key] = {"tool": node["tool"], "input": node["input"], "stored": dict(self.tools[node["tool"]])}
            self.saw["journal"][key] = "INTENDED"
            task["hand"][key] = "INTENT"
            self._at(key + ":INTENT")
        if self.saw["journal"][key] == "DONE":
            return  # answered from the record: the target does not take it, so it is no call
        if task["hand"].get(key) == "INTENT":
            self._send(key, "FIRST")
        elif key not in task["hand"]:  # an earlier run was interrupted between the intent and the outcome
            if not self._rerun_allowed(key):
                self._look_up(name, key, node)
                return
            self._send(key, "FRESH_EXECUTION")
        task["hand"][key] = "EFFECT"
        self._at(key + ":EFFECT")
        for inner in node.get("inner", []):
            self._node(name, key, inner)
        self._all_asked(name, key)
        self._done(name, key)
        self._at(key + ":OUTCOME")

    def _rerun_allowed(self, key):
        """The policy stored with the intent and the current one both allow it; no key allows an irreversible one."""
        record = self.records[key]
        return all(p["effectClass"] == "READ" or (p["effectClass"] != "IRREVERSIBLE" and p["idempotency"] in KEYED)
                   for p in (record["stored"], self.tools[record["tool"]]))

    def _look_up(self, name, key, node):
        _need("inner" not in node, "a looked-up call has no inner call here")
        if self.tools[node["tool"]]["lookup"] == "NO_ANSWER":
            self.saw["lookups"] = UNSTATED  # none is declared, or it is silent: the end is the same, a person
            self._review(name, "OUTCOME_UNKNOWN")
            raise _Wait
        self.saw["lookups"].append(key)
        if not self.saw["target"].get(key, {}).get("applied"):  # evidence of no effect: kept, and no second attempt
            self.saw["journal"][key] = "NO_EFFECT"
            self._review(name, "OUTCOME_UNKNOWN")
            raise _Wait
        self._done(name, key)
        self._at(key + ":OUTCOME")

    def _send(self, key, how):
        tool = self.tools[self.records[key]["tool"]]
        row = self.saw["target"].setdefault(key, {"reached": 0, "applied": 0})
        row["reached"] += 1
        if tool["effectClass"] != "READ" and not (tool["idempotency"] in KEYED and row["applied"]):
            row["applied"] += 1
        self.saw["calls"].append({"key": key, "input": self.records[key]["input"], "as": how})

    def _done(self, name, key):
        self.saw["journal"][key] = "DONE"
        self.tasks[name]["hand"].pop(key, None)
        self.tasks[name].update(losses=0, unruled=0)  # progress: a new committed checkpoint

    def _fire(self):
        """A timer has fired for certain once its margin is over too and a worker may take its task."""
        for timer in self.timers.values():
            if (self.tasks[timer["task"]]["live"] and not timer["over"] and not timer["fired"]
                    and self.now >= timer["due"] + self.margin):
                timer["fired"] += 1

    # the end of a run
    def _drop(self, name, counts):
        gone = [n for n in self._tree(name) if self.tasks[n]["live"]]
        _need(gone, "no worker to take from the task (a second loss in a cancel handler is open point D9)")
        for each in gone:
            task = self.tasks[each]
            _need(counts or not task["hand"], "a clean stop leaves no call in flight")
            task.update(live=False, hand={})
            if counts and not self._ended(each) and not task["canceling"]:
                if not task["waiting"]:
                    task["losses"] += 1
                elif task["waiting"]():  # whether this one counts is not ruled; the judge goes on while it is the same
                    task["unruled"] += 1
                if task["losses"] >= self.limit:
                    self.context = "DP_LOSS_LIMIT"
                    self._review(each, "RESTART_LIMIT")
                _need(task["parked"] or task["losses"] + task["unruled"] < self.limit,
                      "whether a loss counts after a wait and before the task goes on is not ruled (LOSS-COUNT-CASES)")

    # cancellation
    def _handlers(self, name):
        for each in self._tree(name):
            if self._ended(each):
                continue
            task, mine = self.tasks[each], [k for k in self.records if k.startswith(each + "/")]
            self._at(each + ":HANDLER")
            for key, hand in sorted(task["hand"].items()):
                _need(hand == "EFFECT", "a call at its intent is not cancelled here")
                self._done(each, key)
            _need(task["open"] or all(self.saw["journal"][k] == "DONE" for k in mine),
                  "a cancel over an interrupted call that nobody reviews yet is open point D10")
            undone = [k for k in mine if self.saw["journal"][k] == "DONE"
                      and self.tools[self.records[k]["tool"]].get("undo")]
            _need(len(undone) <= 1, "the order of two compensations is outside this set")
            for key in undone:
                undo = key + "/undo"
                self.records[undo] = {"tool": self.tools[self.records[key]["tool"]]["undo"],
                                      "input": self.records[key]["input"]}
                self._send(undo, "FIRST")
                self.saw["journal"][undo] = "DONE"
            self.saw["handlers"][each] = self.saw["handlers"].get(each, 0) + 1
            self._state(each, CANCELED)
            self.saw["canceled"].append(each)
            task["live"] = False

    # the driver's ops
    def _gate(self, name):
        """Whether a worker may run the task now; the rule that says no is the step's rule."""
        task = self._task(name)
        if task["canceling"]:
            self.context = "DP_CANCEL"
        elif task["parked"]:
            self.context = "DP_LOSS_LIMIT" if task["parked"] == "RESTART_LIMIT" else "DP_EFFECT_RECORD"
        elif task["live"]:
            _need(not (task["waiting"] and task["waiting"]()), "a start after a wait, where the task may have kept its"
                  " worker, is not ruled; it goes on by `go` (WORKER-IN-A-WAIT)")
            self.context = "DP_CALL_KEY"
        return not (task["canceling"] or task["parked"] or task["live"] or self._ended(name))

    def submit(self, key, payload, definition, reply):
        self.context = "DP_REPEATED_REQUEST"
        _need(reply in ("DELIVERED", "LOST"), "a reply is DELIVERED or LOST")
        known = self.keys.get(_word(key, "a request key"))
        if known is None:
            name = "t%d" % (1 + len(self.keys))
            self._create(name, definition, None)
            known = self.keys[key] = (name, [payload, definition])
        answer = {"task": known[0]} if known[1] == [payload, definition] else {"refused": "KEY_REUSED"}
        self.saw["answer"] = answer if reply == "DELIVERED" else None

    def start(self, task, until, definition=None, asks=None):
        if definition is not None and definition != self._task(task)["definition"]:
            _need(definition in self.definitions, "a known definition")
            self.context = "DP_CALL_KEY"
            self.saw["answer"] = {"refused": "DEFINITION_NOT_PINNED"}
            return
        if self._gate(task):
            self._drive(until, lambda: (self._begin(task), self._work(task, asks)))
        elif self.tasks[task]["canceling"] and not self._ended(task):
            self._drive(until, lambda: self._handlers(task))

    def go(self, task, until):
        _need(self._task(task)["live"], "a worker holds the task")
        _need(not self.tasks[task]["canceling"], "a cancel is not gone on with here")
        if self._ended(task):
            self.context = "DP_COMMIT"
            self.tasks[task]["live"] = False
        else:
            self._drive(until, lambda: self._work(task))

    def cycle(self, task, end, times, checkpoint="NONE", at="BEGIN"):
        self.context = "DP_LOSS_LIMIT"
        _need(end in ("LOST", "STOPPED") and checkpoint in ("NONE", "SAME") and at in ("BEGIN", "WAIT"),
              "a cycle's vocabulary")
        for _ in range(_count(times, self.limit)):
            if self._gate(task):
                if at == "BEGIN":
                    self._drive(task + ":BEGIN", lambda: self._begin(task))
                else:
                    self._drive("END", lambda: (self._begin(task), self._work(task)))
                    _need(self.tasks[task]["waiting"], "a cycle at WAIT reaches a wait")
                self._drop(task, end == "LOST")
        self.context = "DP_LOSS_LIMIT"

    def lose(self, task):
        self._task(task)
        self._drop(task, True)

    def stop(self, task):
        self._task(task)
        self._drop(task, False)

    def lapse(self, task):
        self.context = "DP_LEASE"
        now = self._task(task)
        now["late"] = dict(now["hand"])
        self._drop(task, True)

    def late(self, task, act):
        self.context = "DP_LEASE"
        hand = self._task(task)["late"]
        _need(hand is not None and act in ("REPORT", "SEND"), "a paused worker lost its lease before")
        _need(("INTENT" if act == "SEND" else "EFFECT") in hand.values(), "a late worker does what it was about to do")
        self.saw["answer"] = {"refused": "STALE_LEASE"}

    def release(self, task):
        self.context = "DP_LOSS_LIMIT"
        _need(self._task(task)["parked"] == "RESTART_LIMIT", "a release is for a task parked at the limit")
        self.tasks[task].update(parked=None, losses=0, unruled=0)
        self._state(task, UNSTATED)

    def approve(self, approval):
        self.context = "DP_REPEATED_REQUEST"
        self.approvals.add(_word(approval, "an approval"))  # by its name: a repeat changes nothing

    def input(self, task, event):
        self.context = "DP_REPEATED_REQUEST"
        _need(self._task(task)["waiting"], "an input is for a task that waits")
        if event not in self.tasks[task]["inputs"]:
            self.tasks[task]["inputs"].append(_word(event, "an input event"))
            self._state(task, UNSTATED)

    def policy(self, tool, idempotency):
        _need(tool in self.tools and idempotency in EFFECT_CLASSES[self.tools[tool]["effectClass"]],
              "a known tool and an idempotency of its class")
        self.tools[tool]["idempotency"] = idempotency

    def cancel(self, task, until):
        self.context = "DP_CANCEL"
        self._task(task)
        tree = self._tree(task)
        for each in tree:
            now = self.tasks[each]
            now.update(open=now["open"] or now["parked"] == "OUTCOME_UNKNOWN", canceling=True, parked=None,
                       waiting=None)
        for timer in self.timers.values():
            if timer["task"] in tree and not timer["fired"]:
                _need(self.now < timer["due"], "a cancel inside a timer's margin is outside this set")
                timer["over"] = True
        self._drive(until, lambda: self._handlers(task))

    def clock(self, to):
        self.context = "DP_TIMER"
        _need(type(to) is int and to > self.now, "the clock moves forward")
        self.now = to
        self._fire()

    def deliver(self):
        self.context = "DP_COMMIT"
        _need(self.rows, "the setup asks for outbox rows")
        for row in self.saw["outbox"].values():
            row["sent"] = True


class _Outbox:
    def __init__(self, setup, limit):
        _closed(setup, (), (), "a PLATFORM_OUTBOX setup")
        self.saw = {member: copy.deepcopy(row[1]) for member, row in OUTBOX_SAW.items()}
        self.queue, self.context = [], "DP_OUTBOX"

    def play(self, op, given):
        getattr(self, op)(**given)

    def receive(self, event):
        self.saw["applied"][_word(event, "an event")] = 1  # by event ID: a repeat changes nothing

    def effect(self, kind, key):
        row = ("%s/%s" % (_word(kind, "an effect kind"), _word(key, "an effect key")), None)
        if row not in self.queue:
            self.queue.append(row)

    def enqueue(self, message, conversation):
        row = (_word(message, "a message"), _word(conversation, "a conversation"))
        _need(row not in self.queue, "a message is queued once here")
        self.queue.append(row)

    def pump(self, answers=None):
        answers, held, left = answers or {}, set(), []
        _need(set(answers) <= {slot for slot, _ in self.queue}, "an answer names a waiting row")
        for slot, conversation in self.queue:
            answer = answers.get(slot)
            if conversation in held:
                left.append((slot, conversation))
            elif answer is None:
                self.saw["sent"].append(slot)
            elif answer == "LATER":
                _need(conversation is not None, "only a message is put off here")
                held.add(conversation)
                left.append((slot, conversation))
            else:
                self.saw["dropped"][slot] = _word(answer, "a drop's reason")
        self.queue = left


def _same(left, right):
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def judge(vector, limit):
    """The vector's verdict at this loss limit: "ACCEPT", or {"refuse": code} at the first step that differs."""
    _need(type(limit) is int and limit >= 2, "the loss limit is an integer of 2 or more")
    _check_shape(vector)
    table = SAW[vector["scope"]]
    model = (_Executor if vector["scope"] == "EXECUTOR" else _Outbox)(vector["setup"], limit)
    seen = copy.deepcopy(model.saw)
    for step in vector["steps"]:
        for member, (standing, empty, _) in table.items():
            if not standing:
                model.saw[member], seen[member] = copy.deepcopy(empty), copy.deepcopy(empty)
        model.play(step["op"], step["in"])
        seen.update(copy.deepcopy(step["saw"]))
        if type(seen.get("runs")) is dict:
            seen["runs"] = {name: _count(value, limit) for name, value in seen["runs"].items()}
        for member, (_, _, code) in table.items():
            if not _same(seen[member], model.saw[member]):
                return {"refuse": model.context or code}
    return "ACCEPT"
