"""Mock-only diagnostic regressions; no pytest invocation, subprocess or sleep."""
from contextlib import contextmanager
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[1]


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


diagnostics = _load("_met_perf_021_mock_diagnostics", ROOT / "ci/pytest_diagnostics.py")
hooks = _load("_met_perf_021_mock_hooks", ROOT / "conftest.py")
NODE = "tests/test_example.py::test_example[PRIVATE_PARAMETER]"


class Clock:
    def __init__(self):
        self.value = 100.0

    def __call__(self):
        self.value += 0.125
        return self.value


class Sink:
    def __init__(self):
        self.lines = []

    def __call__(self, line):
        self.lines.append(line)
        return len(line)


@pytest.fixture
def observed():
    sink, clock = Sink(), Clock()
    return diagnostics.Diagnostics(sink, clock), sink, clock


def _records(sink):
    return [json.loads(line[len(diagnostics.PREFIX):]) for line in sink.lines]


def _phase(state, phase="call", outcome="passed", *, node=NODE, xfail=False):
    state.start(node, phase)
    state.end(node, phase, outcome, 0.25, xfail=xfail)


def _wire(records):
    return b"".join(diagnostics.PREFIX + json.dumps(record).encode() + b"\n" for record in records)


def test_phase_order_outcomes_and_microseconds_are_recorded(observed):
    state, sink, _ = observed
    for phase in diagnostics.PHASES:
        _phase(state, phase)
    assert state.finish(0) == 0
    records = _records(sink)
    assert [record["event"] for record in records] == ["PASSED", "SESSION_END"]
    assert [record["seq"] for record in records] == [1, 2]
    assert all(record["v"] == 3 for record in records)
    assert records[0]["durationUs"] == [250_000] * 3
    assert not any("label" in record for record in records)
    # The first start reads the clock first (origin 0); each phase ends one tick after its start.
    assert records[0]["tUs"] == [125_000, 375_000, 625_000]
    assert records[-1]["starts"] == records[-1]["ends"] == 3
    assert not records[-1]["incomplete"]


@pytest.mark.parametrize("node", [
    "tests/test_example.py::test_example[PRIVATE_PARAMETER]",
    "tests/test_example.py::Example::test_example[PRIVATE_PARAMETER::nested]",
    "/PRIVATE_DIRECTORY/test_example.py::test_example",
    "tests/../PRIVATE_DIRECTORY/test_example.py::test_example",
    "tests/test_example.py::test_example[PRIVATE_PARAMETER\nENV=PRIVATE_ENV]",
    "tests/test_example.py::test_example[\ud800]",
])
def test_labels_redact_parameters_absolute_paths_and_controls(node):
    identity = diagnostics.node_identity(node)
    assert identity["node"] == sha256(node.encode("utf-8", errors="surrogatepass")).hexdigest()
    assert "PRIVATE" not in identity["label"]
    assert "[" not in identity["label"] and "\n" not in identity["label"]
    assert len(identity["label"]) <= 70


def test_distinct_parameter_ids_have_distinct_complete_digests():
    first = diagnostics.node_identity("tests/test_x.py::test_x[first]")
    second = diagnostics.node_identity("tests/test_x.py::test_x[second]")
    assert first["label"] == second["label"]
    assert first["node"] != second["node"]


@pytest.mark.parametrize("node", [None, b"node", "", "x" * 65_537],
                         ids=["none", "bytes", "empty", "oversized"])
def test_invalid_node_latches_incomplete_without_rendering_input(observed, node):
    state, sink, _ = observed
    state.start(node, "call")
    assert state.finish(0) == 1
    assert "INVALID_NODE" in state.reasons
    assert all(len(line) <= diagnostics.MAX_RECORD_BYTES for line in sink.lines)


def test_v3_second_finish_with_zero_gives_one(observed):
    """A second finish is an error of its own: 0 becomes 1, after an incomplete run and after a complete one."""
    state, _, _ = observed
    state.start(NODE, "setup")
    assert state.finish(0) == 1 and state.finish(0) == 1
    whole = diagnostics.Diagnostics(Sink(), Clock())
    for phase in diagnostics.PHASES:
        _phase(whole, phase)
    assert whole.finish(0) == 0 and not whole.incomplete
    assert whole.finish(0) == 1 and whole.reasons == {"PHASE_ORDER"}


@pytest.mark.parametrize("phase", ["setup", "call", "teardown"])
def test_failed_phase_remains_failed_with_identity(observed, phase):
    state, sink, _ = observed
    _phase(state, phase, "failed")
    assert state.finish(1) == 1
    summary = diagnostics.summarize_nested(b"".join(sink.lines))
    assert summary["status"] == "COMPLETE"  # Complete diagnostics, NOT acceptance.
    assert summary["acceptance"] is False
    assert summary["failed"] == 1
    assert summary["failures"][0]["phase"] == phase
    assert summary["failures"][0]["label"] == diagnostics.node_identity(NODE)["label"]
    assert summary["sessionEnd"]["exitCode"] == 1


@pytest.mark.parametrize("outcome,xfail", [("skipped", False), ("skipped", True), ("passed", True)])
def test_skip_xfail_xpass_reports_are_not_reinterpreted(observed, outcome, xfail):
    state, sink, _ = observed
    _phase(state, "call", outcome, xfail=xfail)
    assert state.finish(0) == 0
    end = _records(sink)[0]
    assert end["outcome"] == outcome and end["xfail"] is xfail
    assert ("label" in end) is (outcome != "passed")


def test_unfinished_phase_is_not_synthesized_as_pass(observed):
    state, sink, _ = observed
    state.start(NODE, "call")
    assert not sink.lines
    before_finish = diagnostics.summarize_nested(b"".join(sink.lines))
    assert before_finish["latestActive"] is None
    assert before_finish["ends"] == 0
    assert not before_finish["completionSeen"]
    assert state.finish(0) == 1
    after_finish = diagnostics.summarize_nested(b"".join(sink.lines))
    assert after_finish["latestActive"]["phase"] == "call"
    assert after_finish["ends"] == 0
    assert "UNFINISHED_PHASE" in after_finish["incompleteReasons"]
    assert after_finish["status"] == "INCOMPLETE"


@pytest.mark.parametrize("prior_status", [1, 2, 3, 4, 5])
def test_incomplete_diagnostics_preserve_existing_nonzero_status(observed, prior_status):
    state, _, _ = observed
    state.start(NODE, "call")
    assert state.finish(prior_status) == prior_status


@pytest.mark.parametrize("failure", [OSError("PRIVATE_ERROR"), ValueError("PRIVATE_ERROR")])
def test_sink_failure_is_not_retried_or_rendered(failure):
    calls = []

    def sink(line):
        calls.append(line)
        raise failure

    state = diagnostics.Diagnostics(sink, Clock())
    _phase(state)
    assert state.finish(0) == 1
    assert len(calls) == 1
    assert state.reasons == {"SINK"}
    assert "PRIVATE_ERROR" not in repr(calls)


@pytest.mark.parametrize("written", [0, None, True, -1, 1])
def test_short_or_invalid_sink_write_is_incomplete(written):
    state = diagnostics.Diagnostics(lambda _: written, Clock())
    _phase(state)
    assert state.finish(0) == 1
    assert "SINK" in state.reasons


def test_interruption_is_not_swallowed_by_diagnostics():
    interruption = KeyboardInterrupt("PRIVATE_INTERRUPTION")

    def sink(_):
        raise interruption

    state = diagnostics.Diagnostics(sink, Clock())
    state.start(NODE, "call")  # v2: START writes nothing, so the sink is first reached by END.
    with pytest.raises(KeyboardInterrupt) as raised:
        state.end(NODE, "call", "passed", 0.25)
    assert raised.value is interruption


@pytest.mark.parametrize("clock_value", [float("nan"), float("inf"), True, "PRIVATE_CLOCK"])
def test_bad_clock_latches_redacted_failure(clock_value):
    sink = Sink()
    state = diagnostics.Diagnostics(sink, lambda: clock_value)
    _phase(state)
    assert state.finish(0) == 1
    assert "CLOCK" in state.reasons
    assert b"PRIVATE_CLOCK" not in b"".join(sink.lines)


def test_backwards_clock_is_incomplete(observed):
    state, _, clock = observed
    state.start(NODE, "call")
    clock.value = -100
    state.end(NODE, "call", "passed", 0)
    assert state.finish(0) == 1


@pytest.mark.parametrize("duration", [float("nan"), -1, True, "PRIVATE_DURATION"])
def test_invalid_duration_cannot_be_published_as_success(observed, duration):
    state, sink, _ = observed
    state.start(NODE, "call")
    state.end(NODE, "call", "passed", duration)
    assert state.finish(0) == 1
    assert not any(record["event"] == "END" for record in _records(sink))


@pytest.mark.parametrize("kind", ["phase", "outcome", "mismatch", "overlap"])
def test_protocol_errors_latch_incomplete(observed, kind):
    state, _, _ = observed
    if kind == "phase":
        state.start(NODE, "PRIVATE_PHASE")
    elif kind == "outcome":
        state.start(NODE, "call")
        state.end(NODE, "call", "PRIVATE_OUTCOME", 0)
    elif kind == "mismatch":
        state.start(NODE, "call")
        state.end(NODE, "teardown", "passed", 0)
    else:
        state.start(NODE, "setup")
        state.start(NODE, "call")
    assert state.finish(0) == 1


@pytest.mark.parametrize("limit_kind", ["bytes", "events"])
def test_output_limits_reserve_explicit_error_and_terminal_records(limit_kind):
    sink = Sink()
    options = {"byte_limit": 3072} if limit_kind == "bytes" else {"event_limit": 5}
    state = diagnostics.Diagnostics(sink, Clock(), **options)
    for _ in range(30):
        _phase(state)
    assert state.finish(0) == 1
    records = _records(sink)
    assert sum(map(len, sink.lines)) <= state.byte_limit
    assert len(records) <= state.event_limit
    assert len([r for r in records if r["event"] == "ERROR"]) == 1
    assert records[-1]["event"] == "SESSION_END" and records[-1]["incomplete"]
    assert state.dropped > 0


@pytest.mark.parametrize("options", [
    {"byte_limit": 1024}, {"byte_limit": True},
    {"byte_limit": diagnostics.MAX_PROCESS_BYTES + 1},
    {"event_limit": 2}, {"event_limit": diagnostics.MAX_EVENTS + 1},
])
def test_limits_cannot_be_expanded_or_mistyped(options):
    with pytest.raises(ValueError):
        diagnostics.Diagnostics(Sink(), Clock(), **options)


def test_encoding_failure_is_latched_without_recursive_sink_retry(monkeypatch):
    sink = Sink()
    state = diagnostics.Diagnostics(sink, Clock())
    monkeypatch.setattr(diagnostics, "_dumps", lambda *a, **k: (_ for _ in ()).throw(ValueError("PRIVATE_ENCODER")))
    _phase(state)
    assert state.finish(0) == 1
    assert not sink.lines and "ENCODING" in state.reasons


def test_nested_summary_none_or_ordinary_stderr_is_not_success():
    absent = diagnostics.summarize_nested(None)
    assert absent["status"] == "ABSENT" and not absent["available"]
    unknown = diagnostics.summarize_nested(b"PRIVATE_RAW_STDERR\n")
    assert unknown["status"] == "INCOMPLETE" and unknown["records"] == 0
    assert "PRIVATE_RAW_STDERR" not in json.dumps(unknown)


def test_nested_summary_accepts_text_without_claiming_live_delivery(observed):
    state, sink, _ = observed
    _phase(state)
    state.finish(0)
    summary = diagnostics.summarize_nested(b"".join(sink.lines).decode())
    assert summary["status"] == "COMPLETE" and summary["completionSeen"]
    assert summary["buffered"] is True and summary["acceptance"] is False


def test_nested_failure_ledger_keeps_failures_between_head_and_tail(observed):
    state, sink, _ = observed
    for _ in range(200):
        _phase(state)
    _phase(state, outcome="failed")
    for _ in range(200):
        _phase(state)
    state.finish(1)
    raw = b"".join(sink.lines)
    failure_marker = b'"outcome":"failed"'
    failure_offset = raw.index(failure_marker)
    assert 32_768 < failure_offset < len(raw) - 32_768
    assert failure_marker not in raw[:32_768] + raw[-32_768:]
    summary = diagnostics.summarize_nested(raw)
    assert summary["failed"] == 1 and len(summary["failures"]) == 1
    assert summary["latestActive"] is None


def test_nested_failure_detail_limit_has_exact_omitted_count(observed):
    state, sink, _ = observed
    for _ in range(19):
        _phase(state, outcome="failed")
    state.finish(1)
    summary = diagnostics.summarize_nested(b"".join(sink.lines))
    assert summary["failed"] == 19 and len(summary["failures"]) == 16
    assert summary["failuresOmitted"] == 3
    assert summary["status"] == "INCOMPLETE"
    assert len(json.dumps(summary).encode()) < 16 * 1024


@pytest.mark.parametrize("bad", [
    b'{"v":3,"v":3}', b'{"PRIVATE_EXCEPTION":',
    b'{"v":true,"seq":1,"event":"ERROR","reason":"SINK","incomplete":true}',
    b'{"v":3,"seq":1,"event":"ERROR","reason":["PRIVATE_REASON"],"incomplete":true}',
    b"x" * 1200,
])
def test_malformed_nested_records_are_bounded_and_redacted(bad):
    summary = diagnostics.summarize_nested(diagnostics.PREFIX + bad + b"\n")
    assert summary["malformed"] == 1 and summary["status"] == "INCOMPLETE"
    assert "PRIVATE" not in json.dumps(summary)


def test_partial_nested_line_is_explicitly_incomplete(observed):
    state, sink, _ = observed
    _phase(state)
    summary = diagnostics.summarize_nested(sink.lines[0][:-1])
    assert "PARTIAL_LINE" in summary["incompleteReasons"]
    assert not summary["completionSeen"]


@pytest.mark.parametrize("tamper", ["sequence", "time", "count", "after", "unknown"])
def test_nested_order_counts_and_closed_schema_are_verified(observed, tamper):
    state, sink, _ = observed
    _phase(state)
    state.finish(0)
    records = _records(sink)
    if tamper == "sequence":
        records[0]["seq"] = 8
    elif tamper == "time":
        records[0]["tUs"] = records[1]["tUs"] + 1
    elif tamper == "count":
        records[1]["ends"] = 100
    elif tamper == "after":
        records.append(records[0])
    else:
        records[0]["PRIVATE_EXTRA"] = "PRIVATE_VALUE"
    summary = diagnostics.summarize_nested(_wire(records))
    assert summary["status"] == "INCOMPLETE"
    expected = {"sequence": "SEQUENCE_GAP", "time": "TIME_ORDER", "count": "COUNT_MISMATCH",
                "after": "AFTER_COMPLETION", "unknown": "MALFORMED_RECORD"}[tamper]
    assert expected in summary["incompleteReasons"]
    assert "PRIVATE" not in json.dumps(summary)


def test_nested_scan_and_line_limits_are_explicit(monkeypatch, observed):
    state, sink, _ = observed
    _phase(state)
    state.finish(0)
    raw = b"".join(sink.lines)
    monkeypatch.setattr(diagnostics, "MAX_SCAN_BYTES", len(raw) - 1)
    summary = diagnostics.summarize_nested(raw)
    assert summary["inputTruncatedBytes"] > 0
    assert "INPUT_LIMIT" in summary["incompleteReasons"]
    monkeypatch.setattr(diagnostics, "MAX_SCAN_BYTES", len(raw) + 1)
    monkeypatch.setattr(diagnostics, "MAX_SCAN_LINES", 1)
    summary = diagnostics.summarize_nested(raw)
    assert "SCAN_LIMIT" in summary["incompleteReasons"]


class CaptureManager:
    def __init__(self):
        self.disabled = False
        self.entries = 0

    @contextmanager
    def global_and_fixture_disabled(self):
        assert not self.disabled
        self.disabled = True
        self.entries += 1
        try:
            yield
        finally:
            self.disabled = False


def _configured(monkeypatch, *, manager=True, writer=None):
    capture = CaptureManager() if manager else None
    lines = []

    def write(fd, value):
        assert fd == 2 and capture.disabled
        if writer is not None:
            return writer(value, lines)
        lines.append(value)
        return len(value)

    monkeypatch.setattr(hooks, "_write", write)
    monkeypatch.setattr(hooks, "_monotonic", Clock())
    config = SimpleNamespace(pluginmanager=SimpleNamespace(getplugin=lambda name: capture))
    hooks.pytest_configure(config)
    return config, capture, lines


def test_root_sink_completes_partial_writes_with_capture_restored(monkeypatch):
    calls = []

    def partial(value, lines):
        chunk = value[:7]
        calls.append(len(value))
        lines.append(chunk)
        return len(chunk)

    config, capture, lines = _configured(monkeypatch, writer=partial)
    state = getattr(config, hooks._STATE_KEY)
    _phase(state)
    assert state.finish(0) == 0
    assert len(calls) > 3 and capture.entries == 2
    assert not capture.disabled
    summary = diagnostics.summarize_nested(b"".join(lines))
    assert summary["status"] == "COMPLETE" and summary["records"] == 2


def test_root_sink_partial_then_error_is_not_retried_and_restores_capture(monkeypatch):
    calls = []

    def partial_then_error(value, lines):
        calls.append(len(value))
        if len(calls) == 1:
            lines.append(value[:7])
            return 7
        raise OSError("PRIVATE_WRITE_ERROR")

    config, capture, lines = _configured(monkeypatch, writer=partial_then_error)
    state = getattr(config, hooks._STATE_KEY)
    _phase(state)
    assert state.finish(0) == 1
    assert len(calls) == 2 and capture.entries == 1
    assert not capture.disabled and state.reasons == {"SINK"}
    assert b"PRIVATE_WRITE_ERROR" not in b"".join(lines)
    summary = diagnostics.summarize_nested(b"".join(lines))
    assert summary["status"] == "INCOMPLETE" and not summary["completionSeen"]


@pytest.mark.parametrize("result", [0, -1, None, True, "oversized"])
def test_root_sink_rejects_invalid_or_oversized_write_returns(monkeypatch, result):
    calls = []

    def invalid(value, lines):
        calls.append(len(value))
        return len(value) + 1 if result == "oversized" else result

    config, capture, lines = _configured(monkeypatch, writer=invalid)
    state = getattr(config, hooks._STATE_KEY)
    _phase(state)
    assert state.finish(0) == 1
    assert len(calls) == 1 and capture.entries == 1
    assert not capture.disabled and not lines
    assert state.reasons == {"SINK"}


def _complete(generator, value=None):
    with pytest.raises(StopIteration) as completed:
        generator.send(value)
    return completed.value.value


@pytest.mark.parametrize("phase", ["setup", "call", "teardown"])
def test_hook_wrappers_preserve_results_and_use_disabled_capture(monkeypatch, phase):
    config, capture, lines = _configured(monkeypatch)
    item = SimpleNamespace(config=config, nodeid=NODE)
    wrapper = getattr(hooks, "pytest_runtest_" + phase)(item)
    next(wrapper)
    # v2: the phase wrapper's start() keeps the phase in memory and writes nothing.
    assert not capture.disabled and not lines and capture.entries == 0
    sentinel = object()
    assert _complete(wrapper, sentinel) is sentinel
    report = SimpleNamespace(when=phase, outcome="passed", duration=0.1)
    observer = hooks.pytest_runtest_makereport(item, None)
    next(observer)
    assert _complete(observer, report) is report
    if phase == "setup":
        # v3: a plain setup is held until its test goes on or the session ends.
        assert capture.entries == 0 and not lines
        assert getattr(config, hooks._STATE_KEY).finish(0) == 0
        assert capture.entries == 2 and not capture.disabled and len(lines) == 2
    else:
        assert capture.entries == 1 and not capture.disabled and len(lines) == 1


def test_phase_hook_preserves_same_original_interruption(monkeypatch):
    config, capture, _ = _configured(monkeypatch)
    wrapper = hooks.pytest_runtest_call(SimpleNamespace(config=config, nodeid=NODE))
    next(wrapper)
    original = KeyboardInterrupt("PRIVATE_INTERRUPTION")
    with pytest.raises(KeyboardInterrupt) as raised:
        wrapper.throw(original)
    assert raised.value is original and not capture.disabled


def test_report_hook_does_not_read_exception_or_xfail_reason(monkeypatch):
    config, _, lines = _configured(monkeypatch)
    item = SimpleNamespace(config=config, nodeid=NODE)
    wrapper = hooks.pytest_runtest_call(item)
    next(wrapper)
    _complete(wrapper)
    report = SimpleNamespace(when="call", outcome="skipped", duration=0.1,
                             wasxfail="PRIVATE_REASON", longrepr="PRIVATE_EXCEPTION")
    observer = hooks.pytest_runtest_makereport(item, SimpleNamespace(excinfo="PRIVATE_EXCEPTION"))
    next(observer)
    assert _complete(observer, report) is report
    assert b"PRIVATE" not in b"".join(lines)


def test_bound_hook_dependencies_survive_later_module_monkeypatch(monkeypatch):
    config, _, lines = _configured(monkeypatch)
    monkeypatch.setattr(hooks, "_write", lambda *a: pytest.fail("bound sink changed"))
    monkeypatch.setattr(hooks, "_monotonic", lambda: pytest.fail("bound clock changed"))
    state = getattr(config, hooks._STATE_KEY)
    _phase(state)
    assert state.finish(0) == 0 and lines


def test_missing_capture_manager_cannot_allow_success(monkeypatch):
    config, _, _ = _configured(monkeypatch, manager=False)
    state = getattr(config, hooks._STATE_KEY)
    _phase(state)
    session = SimpleNamespace(config=config, exitstatus=0)
    wrapper = hooks.pytest_sessionfinish(session, 0)
    next(wrapper)
    assert _complete(wrapper, "original-result") == "original-result"
    assert session.exitstatus == 1


def test_session_wrapper_preserves_prior_failure_and_return_value(monkeypatch):
    config, _, _ = _configured(monkeypatch)
    state = getattr(config, hooks._STATE_KEY)
    state.start(NODE, "call")
    session = SimpleNamespace(config=config, exitstatus=2)
    wrapper = hooks.pytest_sessionfinish(session, 2)
    next(wrapper)
    sentinel = object()
    assert _complete(wrapper, sentinel) is sentinel
    assert session.exitstatus == 2


# MET-PERF-043: END records (label exactly when not passed) and their reader. The tests keep their names; MET-PERF-051
# moved them to version 3.
IDENTITY = diagnostics.node_identity(NODE)
END_MEMBERS = {"v", "seq", "event", "node", "phase", "tUs", "outcome", "durationUs", "xfail"}


def _end(seq=1, outcome="passed", **changes):
    record = {"v": 3, "seq": seq, "event": "END", "node": IDENTITY["node"], "phase": "call", "tUs": 10,
              "outcome": outcome, "durationUs": 5, "xfail": False}
    if outcome != "passed":
        record["label"] = IDENTITY["label"]
    record.update(changes)
    return record


def _unfinished(seq=1, **changes):
    record = {"v": 3, "seq": seq, "event": "ERROR", "reason": "UNFINISHED_PHASE", "incomplete": True,
              "node": IDENTITY["node"], "phase": "call", "label": IDENTITY["label"]}
    record.update(changes)
    return record


def _session_end(seq, **changes):
    record = {"v": 3, "seq": seq, "event": "SESSION_END", "tUs": 20, "exitCode": 0, "incomplete": False,
              "reasons": [], "starts": 1, "ends": 1, "failed": 0, "skipped": 0, "dropped": 0}
    record.update(changes)
    return record


def _without(record, key):
    return {name: value for name, value in record.items() if name != key}


def _initial(**changes):
    summary = {"schemaVersion": "planeon.pytest-diagnostic-summary/v3", "buffered": True,
               "acceptance": False, "available": True, "status": "INCOMPLETE", "inputBytes": 0,
               "scannedBytes": 0, "inputTruncatedBytes": 0, "records": 0, "malformed": 0,
               "nonDiagnosticLines": 0, "completionSeen": False, "latestActive": None,
               "lastPhase": None, "failures": [], "failuresOmitted": 0, "starts": 0, "ends": 0,
               "failed": 0, "skipped": 0, "passedTests": 0, "sessionEnd": None, "incompleteReasons": []}
    summary.update(changes)
    return summary


class _Text(str):
    pass


class _Bytes(bytes):
    pass


@pytest.mark.parametrize("phase", diagnostics.PHASES)
@pytest.mark.parametrize("outcome,xfail", [("passed", False), ("passed", True), ("failed", False),
                                           ("skipped", False), ("skipped", True)])
def test_v2_end_label_is_present_exactly_when_outcome_is_not_passed(observed, phase, outcome, xfail):
    state, sink, _ = observed
    _phase(state, phase, outcome, xfail=xfail)
    assert state.finish(int(outcome == "failed")) == int(outcome == "failed")
    end = _records(sink)[0]
    assert end["event"] == "END" and end["v"] == 3 and end["outcome"] == outcome
    if outcome == "passed":
        # v3: a plain setup alone is written late, by finish.
        assert set(end) == END_MEMBERS | ({"held"} if phase == "setup" and not xfail else set())
    else:
        assert set(end) == END_MEMBERS | {"label"} and end["label"] == IDENTITY["label"]
    summary = diagnostics.summarize_nested(b"".join(sink.lines))
    assert summary["status"] == "COMPLETE" and summary["lastPhase"]["event"] == "END"
    assert ("label" in summary["lastPhase"]) is (outcome != "passed")


def test_v2_end_label_is_the_end_nodes_own_redacted_label(observed):
    state, sink, _ = observed
    _phase(state, "call", "failed", node="/PRIVATE_DIRECTORY/test_example.py::test_example")
    _phase(state, "call", "failed")
    assert state.finish(1) == 1
    assert [record.get("label") for record in _records(sink)] == ["<redacted-node>", IDENTITY["label"], None]
    assert b"PRIVATE" not in b"".join(sink.lines)
    summary = diagnostics.summarize_nested(b"".join(sink.lines))
    assert [item["label"] for item in summary["failures"]] == ["<redacted-node>", IDENTITY["label"]]
    assert summary["status"] == "COMPLETE"


@pytest.mark.parametrize("phase", diagnostics.PHASES)
def test_v2_unfinished_phase_error_names_active_node_phase_and_label(observed, phase):
    state, sink, _ = observed
    state.start(NODE, phase)
    assert state.finish(0) == 1
    records = _records(sink)
    assert [record["event"] for record in records] == ["ERROR", "SESSION_END"]
    assert records[0] == {"v": 3, "seq": 1, "event": "ERROR", "reason": "UNFINISHED_PHASE", "incomplete": True,
                          "node": IDENTITY["node"], "phase": phase, "label": IDENTITY["label"]}
    assert (records[1]["starts"], records[1]["ends"], records[1]["reasons"]) == (1, 0, ["UNFINISHED_PHASE"])
    summary = diagnostics.summarize_nested(b"".join(sink.lines))
    assert summary["latestActive"] == {"node": IDENTITY["node"], "phase": phase, "label": IDENTITY["label"]}
    assert (summary["starts"], summary["ends"]) == (1, 0)
    # A graceful finish with an open phase also gives COUNT_MISMATCH; never PHASE_ORDER.
    assert summary["incompleteReasons"] == ["COUNT_MISMATCH", "PRODUCER_INCOMPLETE", "UNFINISHED_PHASE"]


def test_v2_unfinished_phase_error_keeps_a_hostile_node_redacted(observed):
    state, sink, _ = observed
    state.start("/PRIVATE_DIRECTORY/test_example.py::test_example", "teardown")
    assert state.finish(0) == 1
    assert _records(sink)[0]["label"] == "<redacted-node>"
    assert b"PRIVATE" not in b"".join(sink.lines)
    summary = diagnostics.summarize_nested(b"".join(sink.lines))
    assert summary["latestActive"]["label"] == "<redacted-node>"
    assert summary["latestActive"]["phase"] == "teardown"


def test_v2_one_error_per_stream_leaves_latest_active_unset(observed):
    state, sink, _ = observed
    state.start(NODE, "call")
    state.start(NODE, "PRIVATE_PHASE")
    assert state.finish(0) == 1
    records = _records(sink)
    assert [record["event"] for record in records] == ["ERROR", "SESSION_END"]
    assert set(records[0]) == {"v", "seq", "event", "reason", "incomplete"}
    assert records[0]["reason"] == "INVALID_PHASE"
    assert records[1]["reasons"] == ["INVALID_PHASE", "UNFINISHED_PHASE"]
    summary = diagnostics.summarize_nested(b"".join(sink.lines))
    # UNFINISHED_PHASE comes from SESSION_END's reasons; no ERROR record names the phase.
    assert summary["latestActive"] is None
    assert summary["incompleteReasons"] == ["COUNT_MISMATCH", "PRODUCER_INCOMPLETE", "UNFINISHED_PHASE"]
    assert b"PRIVATE" not in b"".join(sink.lines)


@pytest.mark.parametrize("starts", [0, 1, 2])
def test_v2_count_mismatch_compares_session_end_starts_with_its_ends(starts):
    summary = diagnostics.summarize_nested(_wire([_end(1), _session_end(2, starts=starts)]))
    assert summary["starts"] == starts  # copied from SESSION_END, never counted
    assert (summary["records"], summary["malformed"], summary["ends"]) == (2, 0, 1)
    assert summary["incompleteReasons"] == ([] if starts == 1 else ["COUNT_MISMATCH"])


def test_v2_reader_pairs_nothing_and_never_reports_phase_order():
    alone = diagnostics.summarize_nested(_wire([_end(1)]))
    assert (alone["starts"], alone["ends"], alone["incompleteReasons"]) == (0, 1, ["NO_COMPLETION"])
    records = [_end(1), _end(2, tUs=11), _end(3, "failed", tUs=12, phase="setup"),
               _session_end(4, starts=3, ends=3, failed=1)]
    summary = diagnostics.summarize_nested(_wire(records))
    assert summary["status"] == "COMPLETE" and summary["incompleteReasons"] == []
    assert summary["failures"][0]["label"] == IDENTITY["label"] and summary["failures"][0]["phase"] == "setup"


VALID_LABELS = [IDENTITY["label"], "<redacted-node>", "a" * 32 + "::test_" + "b" * 31, "x::test_",
                "a.b-c_d::test_X9"]


@pytest.mark.parametrize("label", VALID_LABELS)
def test_v2_valid_labels_are_accepted_and_reported(label):
    records = [_end(1, "failed", label=label), _unfinished(2, label=label, phase="teardown"),
               _session_end(3, starts=2, ends=1, failed=1, incomplete=True, dropped=1,
                            reasons=["UNFINISHED_PHASE", "UNFINISHED_PHASE"])]
    summary = diagnostics.summarize_nested(_wire(records))
    assert (summary["records"], summary["malformed"]) == (3, 0)
    assert summary["failures"][0]["label"] == label and summary["lastPhase"]["label"] == label
    assert summary["latestActive"] == {"node": IDENTITY["node"], "phase": "teardown", "label": label}
    assert summary["incompleteReasons"] == ["COUNT_MISMATCH", "PRODUCER_INCOMPLETE", "UNFINISHED_PHASE"]


HOSTILE = {
    "label": ["PRIVATE_LABEL", "tests/test_x.py::test_x", "test_x.py::test_x[PRIVATE]", "x" * 33 + "::test_x",
              "test_x.py::test_" + "a" * 32, "a" * 32 + "::test_" + "b" * 32, "test_x.py::PRIVATE",
              "test_x.py::test_x\n", "<redacted-node> ", "", 7, None, True, ["PRIVATE"], {"PRIVATE": 1}],
    "node": ["A" * 64, "a" * 63, "a" * 65, "g" * 64, IDENTITY["node"] + "\n", "PRIVATE", 7, None, ["PRIVATE"]],
    "phase": ["PRIVATE_PHASE", "Call", "", " call", 1, None, ["call"]],
}
HOSTILE_CASES = [(member, value) for member, values in HOSTILE.items() for value in values]


@pytest.mark.parametrize("kind", ["end", "error"])
@pytest.mark.parametrize("member,value", HOSTILE_CASES,
                         ids=[member + str(index) for index, (member, _) in enumerate(HOSTILE_CASES)])
def test_v2_hostile_label_node_and_phase_values_are_malformed(kind, member, value):
    record = _end(outcome="failed") if kind == "end" else _unfinished()
    record[member] = value
    summary = diagnostics.summarize_nested(_wire([record]))
    assert (summary["records"], summary["malformed"]) == (0, 1)
    assert "MALFORMED_RECORD" in summary["incompleteReasons"]
    assert summary["latestActive"] is None and summary["lastPhase"] is None and summary["failures"] == []
    assert "PRIVATE" not in json.dumps(summary)


START_RECORD = {"v": 3, "seq": 1, "event": "START", "node": IDENTITY["node"], "phase": "call", "tUs": 0,
                "label": IDENTITY["label"]}
PRESENCE_CASES = {
    "passed_end_with_label": _end(label=IDENTITY["label"]),
    "xpass_end_with_label": _end(xfail=True, label=IDENTITY["label"]),
    "failed_end_without_label": _without(_end(outcome="failed"), "label"),
    "skipped_end_without_label": _without(_end(outcome="skipped", xfail=True), "label"),
    "unknown_outcome": _end(outcome="PRIVATE_OUTCOME", label=IDENTITY["label"]),
    "extra_end_member": _end(PRIVATE_EXTRA="PRIVATE_VALUE"),
    "version_1": _end(v=1),
    "version_2": _end(v=2),
    "version_4": _end(v=4),
    "version_float": _end(v=3.0),
    "version_true": _end(v=True),
    "start_v3": START_RECORD,
    "start_v1": {**START_RECORD, "v": 1},
    "unfinished_without_members": _without(_without(_without(_unfinished(), "node"), "phase"), "label"),
    "unfinished_without_label": _without(_unfinished(), "label"),
    "unfinished_without_node": _without(_unfinished(), "node"),
    "unfinished_without_phase": _without(_unfinished(), "phase"),
    "unfinished_extra_member": _unfinished(tUs=0),
    "unfinished_not_incomplete": _unfinished(incomplete=False),
    "other_reason_with_members": _unfinished(reason="SINK"),
    "unknown_reason": _without(_without(_without(_unfinished(reason="PRIVATE_REASON"), "node"), "phase"), "label"),
    "session_end_unknown_reason": _session_end(1, reasons=["PRIVATE_REASON"]),
}


@pytest.mark.parametrize("case", sorted(PRESENCE_CASES))
def test_v2_member_presence_rules_are_closed(case):
    summary = diagnostics.summarize_nested(_wire([PRESENCE_CASES[case]]))
    assert (summary["records"], summary["malformed"]) == (0, 1)
    assert "MALFORMED_RECORD" in summary["incompleteReasons"]
    assert summary["latestActive"] is None and summary["lastPhase"] is None
    assert "PRIVATE" not in json.dumps(summary)


def test_v2_summary_members_and_initial_values():
    assert diagnostics.summarize_nested(None) == _initial(available=False, status="ABSENT",
                                                          incompleteReasons=["NO_DIAGNOSTICS"])
    for invalid in (bytearray(b"x\n"), memoryview(b"x\n"), _Text("x\n"), _Bytes(b"x\n"), 7):
        assert diagnostics.summarize_nested(invalid) == _initial(incompleteReasons=["INVALID_INPUT"])
    for empty in (b"", ""):
        assert diagnostics.summarize_nested(empty) == _initial(incompleteReasons=["NO_COMPLETION", "NO_DIAGNOSTICS"])


def test_v2_complete_stream_summary_members(observed):
    state, sink, _ = observed
    _phase(state, "setup")
    _phase(state, "call", "failed")
    _phase(state, "teardown")
    assert state.finish(1) == 1
    raw = b"".join(sink.lines)
    common = {"node": IDENTITY["node"], "durationUs": 250_000, "xfail": False}
    assert diagnostics.summarize_nested(raw) == _initial(
        status="COMPLETE", inputBytes=len(raw), scannedBytes=len(raw), records=4, completionSeen=True,
        lastPhase={**common, "event": "END", "phase": "teardown", "tUs": 625_000, "outcome": "passed"},
        failures=[{**common, "phase": "call", "tUs": 375_000, "outcome": "failed", "label": IDENTITY["label"]}],
        starts=3, ends=3, failed=1, sessionEnd={"exitCode": 1, "incomplete": False, "reasons": [], "dropped": 0})


@pytest.mark.parametrize("unpaired", ["end_without_start", "double_start"])
def test_v2_unpaired_producer_phase_is_never_complete(observed, unpaired):
    """MET-PERF-043 CONTRACT r1 NOTE C1-2: an unpaired phase fails closed in the producer (PHASE_ORDER, errata E2)."""
    state, sink, _clock = observed
    if unpaired == "end_without_start":
        state.end(NODE, "call", "passed", 0.25)
    else:
        state.start(NODE, "setup")
        state.start(NODE, "call")
        state.end(NODE, "call", "passed", 0.25)
    state.finish(0)
    records = _records(sink)
    assert "START" not in {record["event"] for record in records}
    assert [record["reason"] for record in records if record["event"] == "ERROR"] == ["PHASE_ORDER"]
    assert records[-1]["event"] == "SESSION_END" and records[-1]["incomplete"] is True
    assert "PHASE_ORDER" in records[-1]["reasons"]
    summary = diagnostics.summarize_nested(b"".join(sink.lines))
    assert summary["status"] == "INCOMPLETE" and "PRODUCER_INCOMPLETE" in summary["incompleteReasons"]
    assert "PHASE_ORDER" not in summary["incompleteReasons"]


# MET-PERF-051: v3 records (one PASSED for each passed test) and the v3 reader. The outside author's cases are in
# a file of their own; these are the module's own.
PASS = (("setup", "passed", False), ("call", "passed", False), ("teardown", "passed", False))
SKIP = (("setup", "skipped", False), ("teardown", "passed", False))
FAIL = (("setup", "passed", False), ("call", "failed", False), ("teardown", "passed", False))


def _node(name):
    return "tests/test_example.py::test_" + name


def _digest(name):
    return diagnostics.node_identity(_node(name))["node"]


def _steps(state, name, steps):
    for phase, outcome, xfail in steps:
        _phase(state, phase, outcome, node=_node(name), xfail=xfail)


def _shape(records):
    """(event, phase, held) of each record; the phase of a PASSED, ERROR or SESSION_END is None."""
    return [(record["event"], record.get("phase") if record["event"] == "END" else None, "held" in record)
            for record in records]


def _phases(records):
    """The phases a v3 stream tells: node, phase, outcome, xfail, durationUs, tUs."""
    found = []
    for record in records:
        if record["event"] == "PASSED":
            found += [(record["node"], phase, "passed", False, duration, stamp) for phase, duration, stamp
                      in zip(diagnostics.PHASES, record["durationUs"], record["tUs"])]
        elif record["event"] == "END":
            found.append(tuple(record[key] for key in ("node", "phase", "outcome", "xfail", "durationUs", "tUs")))
    return found


def _merges(rows):
    """Every order of the names that keeps each name's own number of steps."""
    if not any(rows.values()):
        yield ()
        return
    for name, left in rows.items():
        if left:
            for rest in _merges({**rows, name: left - 1}):
                yield (name, *rest)


def _hold_two(state):
    """Test a holds setup and call, test b holds setup: three phases."""
    _steps(state, "a", PASS[:2])
    _steps(state, "b", PASS[:1])


HELD_THREE = [("END", "setup", True), ("END", "call", True), ("END", "setup", True)]


def test_v3_passed_test_is_one_exact_record(observed):
    state, sink, _ = observed
    for phase, duration in zip(diagnostics.PHASES, (0.5, 1.25, 0.0)):
        state.start(NODE, phase)
        state.end(NODE, phase, "passed", duration)
        assert len(sink.lines) == (phase == "teardown")
    assert _records(sink) == [{"v": 3, "seq": 1, "event": "PASSED", "node": IDENTITY["node"],
                               "durationUs": [500_000, 1_250_000, 0], "tUs": [125_000, 375_000, 625_000]}]
    assert state.finish(0) == 0
    summary = diagnostics.summarize_nested(b"".join(sink.lines))
    assert summary["status"] == "COMPLETE" and summary["passedTests"] == 1
    assert (summary["records"], summary["starts"], summary["ends"]) == (2, 3, 3)
    assert summary["lastPhase"] == {"node": IDENTITY["node"], "phase": "teardown", "tUs": 625_000,
                                    "outcome": "passed", "durationUs": 0, "xfail": False, "event": "PASSED"}


@pytest.mark.parametrize("steps,shape", [
    (SKIP, [("END", "setup", False), ("END", "teardown", False)]),
    (FAIL, [("END", "setup", True), ("END", "call", False), ("END", "teardown", False)]),
    ((PASS[0], ("call", "passed", True), PASS[2]),
     [("END", "setup", True), ("END", "call", False), ("END", "teardown", False)]),
    ((PASS[0], ("call", "skipped", True), PASS[2]),
     [("END", "setup", True), ("END", "call", False), ("END", "teardown", False)]),
    ((*PASS[:2], ("teardown", "failed", False)),
     [("END", "setup", True), ("END", "call", True), ("END", "teardown", False)]),
    ((("setup", "failed", False), PASS[2]), [("END", "setup", False), ("END", "teardown", False)]),
    ((("setup", "passed", True), *PASS[1:]),
     [("END", "setup", False), ("END", "call", False), ("END", "teardown", False)]),
    ((PASS[0], PASS[2]), [("END", "setup", True), ("END", "teardown", False)]),
    (PASS[1:], [("END", "call", False), ("END", "teardown", False)]),
    (PASS[2:], [("END", "teardown", False)]),
    ((PASS[0], *PASS), [("END", "setup", True), ("END", "setup", False), ("END", "call", False),
                        ("END", "teardown", False)]),
    ((("setup", "failed", False), *PASS), [("END", "setup", False), ("END", "setup", False), ("END", "call", False),
                                           ("END", "teardown", False)]),
    ((*FAIL, *PASS), [("END", "setup", True), ("END", "call", False), ("END", "teardown", False),
                      ("PASSED", None, False)]),
    ((*PASS, *PASS), [("PASSED", None, False), ("PASSED", None, False)]),
], ids=["skip", "fail", "xpass", "xfail", "teardown_error", "setup_error", "setup_xfail", "no_call", "no_setup",
        "teardown_only", "setup_twice", "setup_again_after_error", "again_after_failure", "again_after_pass"])
def test_v3_each_kind_of_test_gets_its_records(observed, steps, shape):
    state, sink, _ = observed
    _steps(state, "a", steps)
    assert state.finish(0) == 0
    records = _records(sink)
    assert _shape(records) == [*shape, ("SESSION_END", None, False)]
    assert all(record["held"] is True for record in records if "held" in record)
    assert [found[1:4] for found in _phases(records)] == list(steps)
    summary = diagnostics.summarize_nested(b"".join(sink.lines))
    # Since slot 323 one test counts once: a second PASSED record of it makes the summary INCOMPLETE.
    twice = shape.count(("PASSED", None, False)) > 1
    assert summary["status"] == ("INCOMPLETE" if twice else "COMPLETE") and summary["ends"] == len(steps)
    assert summary["incompleteReasons"] == (["REPEATED_TEST"] if twice else [])


def test_v3_mixed_tests_keep_their_own_records_and_every_phase():
    kinds = {"a": PASS, "b": SKIP, "c": FAIL}
    orders = list(_merges({name: len(steps) for name, steps in kinds.items()}))
    assert len(orders) == 560
    for order in orders:
        sink = Sink()
        state = diagnostics.Diagnostics(sink, Clock())
        left, put_in = {name: iter(steps) for name, steps in kinds.items()}, []
        for index, name in enumerate(order):
            phase, outcome, xfail = next(left[name])
            state.start(_node(name), phase)
            state.end(_node(name), phase, outcome, index * 0.25, xfail=xfail)
            put_in.append((_digest(name), phase, outcome, xfail, index * 250_000, (2 * index + 1) * 125_000))
        assert state.finish(0) == 0
        records = _records(sink)
        assert [record["seq"] for record in records] == list(range(1, 8))
        assert [record["node"] for record in records if record["event"] == "PASSED"] == [_digest("a")]
        assert sorted(_phases(records), key=lambda found: found[-1]) == put_in
        assert diagnostics.summarize_nested(b"".join(sink.lines))["status"] == "COMPLETE"


def test_v3_sixty_fifth_open_test_is_written_directly(observed):
    state, sink, _ = observed
    names = ["n%d" % index for index in range(diagnostics.MAX_HELD_TESTS + 1)]
    assert len(names) == 65
    for name in names[:-1]:
        _steps(state, name, PASS[:1])
    assert not sink.lines
    _steps(state, names[-1], PASS[:1])
    assert _shape(_records(sink)) == [("END", "setup", False)]
    for name in names:
        _steps(state, name, PASS[1:])
    assert state.finish(0) == 0 and state.dropped == 0
    records = _records(sink)
    assert [record["node"] for record in records if record["event"] == "PASSED"] == [_digest(n) for n in names[:-1]]
    assert [record["node"] for record in records if record["event"] == "END"] == [_digest(names[-1])] * 3
    summary = diagnostics.summarize_nested(b"".join(sink.lines))
    assert summary["status"] == "COMPLETE" and (summary["passedTests"], summary["ends"]) == (64, 195)


def test_v3_finish_writes_held_phases_in_the_order_the_tests_began(observed):
    state, sink, _ = observed
    _steps(state, "b", PASS[:1])
    _steps(state, "a", PASS[:1])
    _steps(state, "b", PASS[1:2])
    assert not sink.lines and state.finish(0) == 0
    records = _records(sink)
    assert _shape(records) == [*HELD_THREE, ("SESSION_END", None, False)]
    assert [record["node"] for record in records[:-1]] == [_digest("b"), _digest("b"), _digest("a")]
    assert [record["tUs"] for record in records[:-1]] == [125_000, 625_000, 375_000]
    summary = diagnostics.summarize_nested(b"".join(sink.lines))
    assert summary["status"] == "COMPLETE" and summary["passedTests"] == 0


def _other_error(state, clock, kind):
    """The first error of each kind that does not come from writing."""
    if kind == "INVALID_NODE":
        state.start("", "setup")
    elif kind == "INVALID_PHASE":
        state.start(_node("c"), "PRIVATE_PHASE")
    elif kind == "CLOCK":
        kept, clock.value = clock.value, -100.0
        state.start(_node("c"), "setup")
        clock.value = kept
    elif kind == "PHASE_ORDER":
        state.end(_node("c"), "setup", "passed", 0)
    else:
        state.start(_node("c"), "setup")
        if kind == "INVALID_REPORT":
            state.end(_node("c"), "setup", "PRIVATE_OUTCOME", 0)


@pytest.mark.parametrize("exit_code", range(6))
@pytest.mark.parametrize("kind,dropped", [
    ("INVALID_NODE", 1), ("INVALID_PHASE", 1), ("CLOCK", 1), ("PHASE_ORDER", 2), ("UNFINISHED_PHASE", 1),
    # The refused end leaves its phase active, so finish adds UNFINISHED_PHASE.
    ("INVALID_REPORT", 2)])
def test_v3_held_phases_are_written_before_another_error(observed, kind, dropped, exit_code):
    state, sink, clock = observed
    _hold_two(state)
    _other_error(state, clock, kind)
    assert state.finish(exit_code) == (exit_code or 1)
    records = _records(sink)
    assert _shape(records) == [*HELD_THREE, ("ERROR", None, False), ("SESSION_END", None, False)]
    assert records[3]["reason"] == kind
    assert state.dropped == records[4]["dropped"] == dropped
    assert records[4]["reasons"] == sorted({kind, "UNFINISHED_PHASE"} if kind == "INVALID_REPORT" else {kind})
    summary = diagnostics.summarize_nested(b"".join(sink.lines))
    assert summary["status"] == "INCOMPLETE" and summary["malformed"] == 0 and summary["completionSeen"]


@pytest.mark.parametrize("kind", ["EVENT_LIMIT", "OUTPUT_LIMIT", "RECORD_LIMIT", "ENCODING", "SINK"])
def test_v3_held_phases_are_dropped_by_an_error_from_writing(monkeypatch, kind):
    lines, real = [], diagnostics._dumps

    def sink(line):
        if kind == "SINK":
            raise OSError("PRIVATE_ERROR")
        lines.append(line)
        return len(line)

    def dumps(record, **options):
        if kind == "ENCODING" and record.get("outcome") == "failed":
            raise ValueError("PRIVATE_ENCODER")
        return real(record, **options)

    monkeypatch.setattr(diagnostics, "_dumps", dumps)
    if kind == "RECORD_LIMIT":
        # Between SESSION_END's length and that of an END with its label.
        monkeypatch.setattr(diagnostics, "MAX_RECORD_BYTES", 215)
    limits = {"EVENT_LIMIT": {"event_limit": 5}, "OUTPUT_LIMIT": {"byte_limit": 3072}}.get(kind, {})
    state = diagnostics.Diagnostics(sink, Clock(), **limits)
    _hold_two(state)
    while not state.incomplete:
        _phase(state, "call", "failed")
    assert state.reasons == {kind} and state.dropped == 1 + 3
    assert state.finish(0) == 1
    records = [json.loads(line[len(diagnostics.PREFIX):]) for line in lines]
    assert not any("held" in record for record in records)
    if kind == "SINK":
        assert not records and state.dropped == 1 + 3 + 1  # the last one is SESSION_END
        return
    assert [record["event"] for record in records[-2:]] == ["ERROR", "SESSION_END"]
    assert records[-2]["reason"] == kind and records[-1]["dropped"] == 4
    assert sum(map(len, lines)) <= state.byte_limit and len(records) <= state.event_limit


def test_v3_error_while_held_phases_are_written_becomes_the_error_record():
    sink = Sink()
    state = diagnostics.Diagnostics(sink, Clock(), event_limit=4)  # two records and the reserve
    _hold_two(state)
    state.start("", "setup")
    assert state.finish(0) == 1
    records = _records(sink)
    assert _shape(records) == [*HELD_THREE[:2], ("ERROR", None, False), ("SESSION_END", None, False)]
    assert records[2]["reason"] == "EVENT_LIMIT"
    assert records[3]["reasons"] == ["EVENT_LIMIT", "INVALID_NODE"]
    assert records[3]["dropped"] == 2  # the third held phase, and the refused start


@pytest.mark.parametrize("broken", [False, True], ids=["does_not_fit", "sink_breaks"])
def test_v3_lost_passed_record_counts_three_phases(broken):
    lines = []

    def sink(line):
        if broken and lines:
            raise OSError("PRIVATE_ERROR")
        lines.append(line)
        return len(line)

    state = diagnostics.Diagnostics(sink, Clock(), event_limit=9 if broken else 3)
    _steps(state, "a", PASS)
    _steps(state, "b", PASS)
    assert state.dropped == 3 and state.reasons == {"SINK" if broken else "EVENT_LIMIT"}
    assert state.finish(0) == 1
    assert len(lines) == (1 if broken else 3) and state.dropped == (4 if broken else 3)


def test_v3_sink_that_breaks_at_finish_counts_the_held_phases_and_the_end_record():
    def sink(_):
        raise OSError("PRIVATE_ERROR")

    state = diagnostics.Diagnostics(sink, Clock())
    _hold_two(state)
    assert state.finish(0) == 1
    assert state.dropped == 3 + 1 and state.reasons == {"SINK"}


def test_v3_phase_limit_has_two_sides():
    for tests, complete in ((4, True), (5, False)):
        sink = Sink()
        state = diagnostics.Diagnostics(sink, Clock(), event_limit=6)  # 12 phases
        for index in range(tests):
            _steps(state, "n%d" % index, PASS)
        assert state.finish(0) == (0 if complete else 1)
        summary = diagnostics.summarize_nested(b"".join(sink.lines))
        assert summary["passedTests"] == 4 and summary["malformed"] == 0 and summary["completionSeen"]
        assert (summary["status"] == "COMPLETE") is complete


def test_v3_refused_phase_leaves_the_held_setup_and_a_readable_end(monkeypatch):
    monkeypatch.setattr(diagnostics, "MAX_EVENTS", 8)
    sink = Sink()
    state = diagnostics.Diagnostics(sink, Clock(), event_limit=8)  # 16 phases: five tests and one setup
    for index in range(5):
        _steps(state, "n%d" % index, PASS)
    _steps(state, "last", PASS[:1])
    assert not state.incomplete
    state.start(_node("last"), "call")
    assert state.active is None and state.starts == 16 and state.reasons == {"EVENT_LIMIT"} and state.dropped == 1
    state.end(_node("last"), "call", "passed", 0)
    assert state.reasons == {"EVENT_LIMIT", "PHASE_ORDER"} and state.dropped == 3
    for index in range(10):
        _steps(state, "later%d" % index, PASS)
    # Not asked again: each later phase is counted, active and dropped once.
    assert (state.starts, state.ends, state.dropped) == (46, 47, 33)
    assert state.finish(0) == 1
    records = _records(sink)
    assert _shape(records) == [("PASSED", None, False)] * 5 + [
        ("END", "setup", True), ("ERROR", None, False), ("SESSION_END", None, False)]
    assert records[5]["node"] == _digest("last") and records[6]["reason"] == "EVENT_LIMIT"
    assert records[7]["reasons"] == ["EVENT_LIMIT", "PHASE_ORDER"]
    assert [records[7][key] for key in ("starts", "ends", "failed", "skipped", "dropped")] == [16, 16, 0, 0, 16]
    summary = diagnostics.summarize_nested(b"".join(sink.lines))
    assert (summary["records"], summary["malformed"], summary["completionSeen"]) == (8, 0, True)
    assert summary["status"] == "INCOMPLETE" and "PRODUCER_INCOMPLETE" in summary["incompleteReasons"]


def test_v3_stream_cut_after_any_record_is_never_complete(observed):
    state, sink, _ = observed
    _steps(state, "a", PASS[:1])
    _steps(state, "b", FAIL)
    _steps(state, "c", PASS)
    _steps(state, "a", PASS[1:])
    _steps(state, "d", PASS[:2])
    assert state.finish(1) == 1
    assert len(sink.lines) == 8
    for cut in range(8):
        summary = diagnostics.summarize_nested(b"".join(sink.lines[:cut]))
        assert summary["status"] == "INCOMPLETE" and "NO_COMPLETION" in summary["incompleteReasons"]
    assert diagnostics.summarize_nested(b"".join(sink.lines))["status"] == "COMPLETE"


def _passed(seq=1, **changes):
    record = {"v": 3, "seq": seq, "event": "PASSED", "node": IDENTITY["node"], "durationUs": [1, 2, 3],
              "tUs": [5, 8, 10]}
    record.update(changes)
    return record


REFUSED = {
    "version_2": _passed(v=2), "version_true": _passed(v=True), "version_float": _passed(v=3.0),
    "version_string": _passed(v="3"),
    "no_node": _without(_passed(), "node"), "no_duration": _without(_passed(), "durationUs"),
    "no_time": _without(_passed(), "tUs"), "node_upper": _passed(node="A" * 64), "node_short": _passed(node="a" * 63),
    "label": _passed(label=IDENTITY["label"]), "outcome": _passed(outcome="passed"), "phase": _passed(phase="call"),
    "xfail": _passed(xfail=False), "held_passed": _passed(held=True),
    **{"%s_%s" % (key, name): _passed(**{key: value}) for key in ("durationUs", "tUs") for name, value in {
        "two": [1, 2], "four": [1, 2, 3, 4], "number": 5, "none": None, "object": {"0": 1}, "true": [True, 2, 3],
        "float": [1.0, 2, 3], "negative": [-1, 2, 3], "large": [1, 2, 10 ** 15 + 1]}.items()},
    "time_falls_first": _passed(tUs=[9, 8, 10]), "time_falls_last": _passed(tUs=[5, 11, 10]),
    "held_false": _end(phase="setup", held=False), "held_one": _end(phase="setup", held=1),
    "held_none": _end(phase="setup", held=None), "held_teardown": _end(phase="teardown", held=True),
    "held_failed": _end(outcome="failed", held=True), "held_skipped": _end(outcome="skipped", held=True),
    "held_xfail": _end(xfail=True, held=True), "held_session_end": _session_end(1, held=True),
    "held_error": _unfinished(held=True),
}


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_v3_reader_refuses_each_bad_passed_or_held_record(case):
    summary = diagnostics.summarize_nested(_wire([REFUSED[case]]))
    assert (summary["records"], summary["malformed"], summary["passedTests"]) == (0, 1, 0)
    assert "MALFORMED_RECORD" in summary["incompleteReasons"] and summary["lastPhase"] is None


def test_v3_reader_accepts_good_passed_and_held_records_and_edge_times():
    records = [_passed(1, tUs=[0, 0, 0], durationUs=[0, 10 ** 15, 0]), _end(2, phase="setup", held=True),
               _end(3, phase="call", held=True), _session_end(4, starts=5, ends=5)]
    summary = diagnostics.summarize_nested(_wire(records))
    assert summary["status"] == "COMPLETE" and (summary["passedTests"], summary["ends"]) == (1, 5)
    assert summary["lastPhase"]["phase"] == "call" and "held" not in summary["lastPhase"]


@pytest.mark.parametrize("held,stamp,expected", [(True, 7, []), (False, 7, ["TIME_ORDER"]),
                                                 (True, 30, ["TIME_ORDER"])],
                         ids=["held_and_older", "older", "held_and_newer_than_the_next"])
def test_v3_only_a_held_phase_may_be_older(held, stamp, expected):
    late = _end(2, phase="setup", tUs=stamp, **({"held": True} if held else {}))
    summary = diagnostics.summarize_nested(_wire([_passed(1), late, _session_end(3, starts=4, ends=4)]))
    assert (summary["records"], summary["malformed"]) == (3, 0)
    assert summary["incompleteReasons"] == expected


def test_v3_older_held_phase_does_not_lower_the_highest_time():
    records = [_passed(1), _end(2, phase="setup", tUs=3, held=True), _end(3, "failed", tUs=9),
               _session_end(4, starts=5, ends=5, failed=1)]
    assert diagnostics.summarize_nested(_wire(records))["incompleteReasons"] == ["TIME_ORDER"]


@pytest.mark.parametrize("records,expected", [
    ([_end(1, phase="teardown", tUs=11), _passed(2), _session_end(3, starts=4, ends=4)], ["TIME_ORDER"]),
    ([_end(1, phase="teardown", tUs=9), _passed(2), _session_end(3, starts=4, ends=4)], []),
    ([_passed(1), _session_end(2, tUs=10, starts=3, ends=3), _passed(3, node="b" * 64)], ["AFTER_COMPLETION"]),
], ids=["older", "only_its_first_two_times_are_older", "after_session_end"])
def test_v3_passed_record_is_held_to_time_and_completion(records, expected):
    summary = diagnostics.summarize_nested(_wire(records))
    assert (summary["records"], summary["malformed"]) == (3, 0)
    assert summary["incompleteReasons"] == expected


@pytest.mark.parametrize("missing", [0, 1], ids=["fits", "one_byte_short"])
def test_v3_passed_record_keeps_the_byte_reserve(observed, missing):
    free, wide, _ = observed
    sink = Sink()
    for index in range(8):
        _steps(free, "n%d" % index, PASS)
    limit = sum(map(len, wide.lines)) + 2 * diagnostics.MAX_RECORD_BYTES - missing
    state = diagnostics.Diagnostics(sink, Clock(), byte_limit=limit)
    for index in range(8):
        _steps(state, "n%d" % index, PASS)
    assert state.finish(0) == missing and state.dropped == 3 * missing
    assert sink.lines[:8 - missing] == wide.lines[:8 - missing] and sum(map(len, sink.lines)) <= limit
    rest = _records(sink)[8 - missing:]
    assert [record["event"] for record in rest] == ["ERROR"] * missing + ["SESSION_END"]
    assert rest[-1]["reasons"] == ["OUTPUT_LIMIT"] * missing


def test_v3_after_an_error_no_phase_is_held_and_no_test_is_written(observed):
    state, sink, _ = observed
    state.start("", "setup")
    for count, phase in enumerate((*PASS, PASS[0]), 2):
        _steps(state, "a", (phase,))
        assert state.dropped == count  # at once, not at the teardown or at finish
    assert state.finish(0) == 1
    records = _records(sink)
    assert _shape(records) == [("ERROR", None, False), ("SESSION_END", None, False)]
    assert records[0]["reason"] == "INVALID_NODE" and records[1]["dropped"] == 5


@pytest.mark.parametrize("outcome", ["failed", "skipped"])
def test_v3_every_count_in_session_end_is_bounded_by_twice_max_events(monkeypatch, outcome):
    monkeypatch.setattr(diagnostics, "MAX_EVENTS", 4)
    sink = Sink()
    state = diagnostics.Diagnostics(sink, Clock(), event_limit=3)  # its double is 6, the bound is 8
    for _ in range(10):
        _phase(state, "call", outcome)
    assert (state.starts, state.ends, state.failures + state.skips, state.dropped) == (10, 10, 10, 9)
    assert state.finish(0) == 1
    last = _records(sink)[-1]
    counts = {"starts": 8, "ends": 8, "failed": 0, "skipped": 0, "dropped": 8, outcome: 8}
    assert {key: last[key] for key in counts} == counts
    summary = diagnostics.summarize_nested(b"".join(sink.lines))
    assert summary["malformed"] == 0 and summary["completionSeen"] and summary["status"] == "INCOMPLETE"
