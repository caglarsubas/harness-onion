"""The Linux probe kit's data folder (MET-027; LPK-2a; CONTRACT_309 r3 with its errata, 3c): the live kit passes the
checker; each refusal code has a counted mutation of the live data in a tmp copy that the checker refuses; the static
rules of 3b have one negative per class; the --filled mode refuses an off-pattern value, a runtime word, a filled
envelope slot and a wrong commandDigest; the helper cores run on fixture sources only, and the frame's work-directory
and read calls only inside the test's tmp directory; its command call starts only /bin/sh there. No test
imports or calls a helper's CLI entry or spawns a helper; the test-file check at the end refuses that form. The
relayed names come from the checker's table only."""
import ast
import errno
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import sys
from pathlib import Path
from subprocess import TimeoutExpired

import pytest

from scripts import validate_linux_probe_kit_data as kd

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / kd.KIT_DIR
INTERFACE = ROOT / kd.INTERFACE_PATH
FRAME = "helpers/probe_frame.py"
BUILD = "helpers/linux_target_build.py"


@pytest.fixture
def kit(tmp_path):
    copy = tmp_path / "kit"
    shutil.copytree(KIT, copy)
    return copy


def codes(findings):
    return {finding.split(" ")[0] for finding in findings}


def check(kit_dir, host_neutral=True):
    return kd.check_kit(kit_dir, INTERFACE, host_neutral)[0]


def mutate_json(kit_dir, rel, change):
    path = kit_dir / rel
    obj = json.loads(path.read_bytes())
    change(obj)
    path.write_bytes(kd.canonical(obj))


def mutate_text(kit_dir, rel, old, new):
    path = kit_dir / rel
    text = path.read_text()
    assert text.count(old) == 1, old
    path.write_text(text.replace(old, new))


def test_the_live_kit_passes():
    findings, counts = kd.check_kit(KIT, INTERFACE)
    assert findings == []
    assert counts == {"files": len(kd.KIT_FILES), "rules": len(kd.CASE_IDS), "enabled": len(kd.ENABLED_SET),
                      "helpers": len(kd.CASE_IDS), "names": sum(len(names) for names in kd.NAMES.values()),
                      "slots": len(kd.SLOT_CATALOGUE), "slotUses": counts["slotUses"]}


def test_the_cli_prints_pass(capsys):
    assert kd.main([]) == 0
    assert capsys.readouterr().out.startswith("LINUX_PROBE_KIT_DATA: PASS (")


def test_the_enabled_set_is_three_and_z1_holds_on_the_constants():
    enabled = {case[0] for case in kd.CASES if case[5]}
    assert enabled == kd.ENABLED_SET and len(enabled) == 3
    for case_id, label, resource_class, hold, upstream, flag, names in kd.CASES:
        assert kd.LABEL_CLASS[label] == resource_class
        assert flag is (resource_class == "ZERO_RESOURCE" and hold is None)
        assert upstream == (hold or "NONE")


def _rule(index):
    return "rules/%s.json" % kd.CASE_IDS[index]


def _set(path, value):
    def change(obj):
        target = obj
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
    return change


def _coherent(label, resource_class):
    def change(obj):
        obj.update({"label": label, "resourceClass": resource_class, "hold": None, "upstream": "NONE",
                    "enabled": True})
    return change


JSON_NEGATIVES = [
    ("held-target", _rule(3), _set(["commands"], [{"id": "x", "argv": [{"slot": "suiteRunnerPath"}],
                                                   "timeoutSeconds": 10}]), "HELD_TARGET"),
    ("case-4-enabled-coherently", _rule(3), _coherent("NO_CLUSTER_API", "ZERO_RESOURCE"), "RULE_CONSTANTS"),
    ("unknown-relabelled-coherently", _rule(4), _coherent("NO_CLUSTER_API", "ZERO_RESOURCE"), "RULE_CONSTANTS"),
    ("filled-slot", _rule(0), _set(["match", "namespace"], "probe-ns"), "SLOT_UNFILLED"),
    ("list-slot-in-argv", _rule(0), _set(["argv", 4], {"slot": "preloadImages"}), "SLOT_SCALAR"),
    ("envelope-slot-in-commands", _rule(1), _set(["commands", 0, "argv", 1], {"slot": "runNonce"}), "SLOT_ENVELOPE"),
    ("read-neither-fixed-nor-slot", _rule(0), lambda obj: obj["reads"].append({"id": "x", "path": "/etc/hosts"}),
     "READS"),
    ("host-literal", "kubernetes-target/target.json", _set(["note"], "192.0.2.10"), "HOST_LITERAL"),
    ("literal-metadata-range", "cluster/network-policy.json", _set(["refusedEgress", 0, "cidr"], "192.0.2.0/24"),
     "HOST_LITERAL"),
    ("manifest-digest-off-by-one", "helpers/manifest.json",
     _set(["frame", "sha256"], "0" * 64), "HELPER_MANIFEST"),
    ("extra-rule-field", _rule(0), _set(["extra"], 1), "RULE_FIELDS"),
    ("changed-observes", _rule(2), lambda obj: obj["observes"].reverse(), "OBSERVES"),
    ("verdict-key", "fixtures/postgres/fixture.json", _set(["verdict"], "x"), "VERDICT_KEY"),
    ("command-table", _rule(1), _set(["commands", 0, "timeoutSeconds"], 7), "COMMAND_TABLE"),
    ("command-names-a-frame-file", _rule(1), _set(["commands", 0, "argv", 1], "observation.json"), "COMMAND_FORM"),
    ("attempt-field-outside-its-kind", _rule(0), _set(["attempts", 0, "name"], {"slot": "dnsProbeName"}),
     "ATTEMPT_FORM"),
    ("attempt-literal-address", _rule(0), _set(["attempts", 0, "address"], "192.0.2.10"), "ATTEMPT_FORM"),
    ("argv-literal", _rule(0), _set(["argv", 0], "/usr/bin/python3"), "ARGV"),
    ("match-method", _rule(0), _set(["match", "method"], "GET"), "MATCH"),
    ("limits-override", _rule(0), _set(["limits", "connectSeconds"], 30), "LIMITS"),
    ("admission-copy", "cluster/admission.json", _set(["profile", "records", 0, "sha256"], "0" * 64),
     "ADMISSION_REF"),
    ("workload-pull", "cluster/workloads/postgres-fixture.json",
     _set(["spec", "containers", 0, "imagePullPolicy"], "IfNotPresent"), "WORKLOAD"),
]
# Erratum-7 M6: one negative for each of the workload's six fields, and one for a binding slot in another place.
WORKLOAD = "cluster/workloads/postgres-fixture.json"
JSON_NEGATIVES += [
    ("workload-labels", WORKLOAD, lambda obj: obj["metadata"].pop("labels"), "WORKLOAD"),
    ("workload-restart-policy", WORKLOAD, _set(["spec", "restartPolicy"], "Always"), "WORKLOAD"),
    ("workload-service-links", WORKLOAD, lambda obj: obj["spec"].pop("enableServiceLinks"), "WORKLOAD"),
    ("workload-requests", WORKLOAD, lambda obj: obj["spec"]["containers"][0]["resources"].pop("requests"),
     "WORKLOAD"),
    ("workload-user", WORKLOAD, _set(["spec", "containers", 0, "securityContext", "runAsUser"], 0), "WORKLOAD"),
    ("workload-seccomp", WORKLOAD,
     _set(["spec", "containers", 0, "securityContext", "seccompProfile", "type"], "Unconfined"), "WORKLOAD"),
    ("binding-slot-in-a-name", WORKLOAD, _set(["metadata", "name"], {"slot": "bindingRunNonce"}), "SLOT_BINDING"),
    ("binding-slot-in-another-file", "cluster/namespace.json",
     _set(["metadata", "labels", "planeon.ai/run-label"], {"slot": "bindingRunNonce"}), "SLOT_BINDING"),
]


@pytest.mark.parametrize("label, rel, change, code", JSON_NEGATIVES, ids=[item[0] for item in JSON_NEGATIVES])
def test_each_data_mutation_is_refused(kit, label, rel, change, code):
    mutate_json(kit, rel, change)
    assert code in codes(check(kit))


# KIT-NEG-17 (errata 6 and 8): the codes that had a filed run only, each with its exact finding.
LTB, NAMESPACE = "LINUX_TARGET_BUILD", "cluster/namespace.json"


def _entry(name, key, value):
    def change(obj):
        next(entry for entry in obj["slots"] if entry["name"] == name)[key] = value
    return change


EXACT_NEGATIVES = [
    (_rule(0), _set(["attempts", 0, "timeoutSeconds"], 6), "ATTEMPTS_TABLE " + kd.CASE_IDS[0]),
    (_rule(1), _set(["helper", "id"], "OTHER"), "HELPER_REF " + LTB),
    ("cluster/network-policy.json", _set(["policy", "spec", "egress"], [{}]), "NETWORK_POLICY"),
    (_rule(1), _set(["axis"], "DEPLOYMENT-X"), "RULE_CASE " + LTB),
    (_rule(1), _set(["upstream"], "DEFERRED_OTHER"), "RULE_TOKENS " + LTB),
    ("cluster/service-account.json", _set(["automountServiceAccountToken"], True), "SERVICE_ACCOUNT"),
    ("slots.json", _entry("architecture", "pattern", "[a-z]+"), "SLOT_CATALOGUE architecture"),
    ("slots.json", lambda obj: obj["slots"].pop(), "SLOT_CATALOGUE"),
    ("slots.json", _set(["extra"], 1), "SLOT_CATALOGUE"),
    ("slots.json", _entry("architecture", "value", "arm64"), "SLOT_FILLED architecture"),
    ("slots.json", _entry("architecture", "role", "OTHER"), "SLOT_TYPED architecture"),
    (NAMESPACE, _set(["metadata", "name", "slot"], "namespaceX"),
     "SLOT_UNDECLARED %s#/metadata/name" % NAMESPACE),
    ("slots.json", _entry("buildRecipePath", "usedBy", []), "SLOT_USED_BY buildRecipePath"),
    (_rule(1), _set(["enabled"], False), "Z1 " + LTB),
    (_rule(1), _set(["enabled"], False), "Z1 ENABLED_SET"),
    ("kubernetes-target/target.json", _set(["nodes"], 2), "TARGET"),
]


@pytest.mark.parametrize("rel, change, finding", EXACT_NEGATIVES, ids=[item[2].split("#")[0].replace(
    " ", "-").replace("/", "-") for item in EXACT_NEGATIVES])
def test_each_exact_finding(kit, rel, change, finding):
    mutate_json(kit, rel, change)
    assert finding in check(kit)


def test_a_non_ascii_byte_is_refused(kit):
    path = kit / "README.md"
    path.write_bytes(path.read_bytes() + b"\xc3\xa9\n")
    assert "FORM_ASCII README.md" in check(kit)


def test_a_case_list_that_differs_from_the_interface_is_refused(tmp_path, monkeypatch):
    # Kit data cannot reach this place: the interface is pinned and the case list is a constant. So the pin is moved
    # to a copy of the interface whose first two cases are swapped.
    interface = json.loads(INTERFACE.read_bytes())
    cases = interface["cases"]
    cases[0], cases[1] = cases[1], cases[0]
    copy = tmp_path / "interface.json"
    copy.write_bytes(kd.canonical(interface))
    monkeypatch.setattr(kd, "INTERFACE_SHA256", hashlib.sha256(copy.read_bytes()).hexdigest())
    assert "RULE_CASE" in kd.check_kit(KIT, copy)[0]


def test_a_runtime_word_in_the_build_helper_is_refused(kit):
    mutate_text(kit, BUILD, "import hashlib\n", "import hashlib\n# " + kd.N3_WORDS[0] + "\n")
    assert "N3_RUNTIME_WORD" in codes(check(kit))


@pytest.mark.parametrize("rel, old, new, code", [
    (FRAME, "import time\n", "import time\n# one changed byte\n", "FRAME_PIN"),
    (BUILD, "import hashlib\n", "import hashlib\n# one changed byte\n", "HELPER_PIN"),
    (BUILD, "source[\"work\"](ctx, \"sbom.json\")", "source[\"work\"](ctx, \"rule.json\")", "STATIC_WORK_NAME"),
], ids=["frame-byte-changed", "helper-byte-changed", "helper-reads-a-frame-file"])
def test_each_pin_and_the_work_names_are_held(kit, rel, old, new, code):
    # Round 5's fixes: F-R5-1 (the pins) and F-R5-2 (a helper reads only what its own rule's argv writes).
    mutate_text(kit, rel, old, new)
    assert code in codes(check(kit))


def test_a_verdict_token_in_a_helper_is_refused(kit):
    mutate_text(kit, BUILD, "import hashlib\n", "import hashlib\n# " + kd.VERDICT_TOKENS[0] + "\n")
    assert "VERDICT_TOKEN" in codes(check(kit))


def test_the_two_relayed_names_pass_the_verdict_check(tmp_path):
    names = (kd.NAMES["FULL_PREDECESSOR_REGRESSION"][3], kd.NAMES["KUBERNETES_SMOKE"][3])
    findings = []
    kd.check_words({"helpers/x.py": ("seen(%r)\nseen(%r)\n" % names).encode("ascii")}, findings)
    assert findings == []


def test_an_extra_file_is_refused(kit):
    (kit / "rules" / "EXTRA.json").write_bytes(kd.canonical({}))
    assert "FILE_SET" in codes(check(kit))


def test_a_non_canonical_json_file_is_refused(kit):
    path = kit / "slots.json"
    path.write_bytes(json.dumps(json.loads(path.read_bytes())).encode("ascii"))
    assert "FORM_JSON" in codes(check(kit))


def test_the_kit_manifest_binds_every_file(kit):
    mutate_text(kit, "README.md", "# linux-probe-kit/", "# linux-probe-kit/ ")
    assert "KIT_MANIFEST" in codes(check(kit))


def test_an_unpinned_interface_is_refused(tmp_path):
    copy = tmp_path / "interface.json"
    copy.write_bytes(INTERFACE.read_bytes() + b"\n")
    assert kd.check_kit(KIT, copy)[0] == ["INTERFACE_DIGEST"]


# The static rules of 3b: one negative per class, each a mutation of the live frame or a live helper.
FRAME_MAIN = "    args = parser.parse_args()\n"
FRAME_RUN = "    fd = proc.stdout.fileno()\n"
FRAME_READ_WORK = "        chunks, total = [], 0\n"
HELPER_IMPORT = "import hashlib\n"
HELPER_CORE = "    ctx = source[\"context\"]\n"
HELPER_CORE_DEF = "\n\ndef core(source):"
HELPER_FRAME_IMPORT = "from probe_frame import NOT_OBSERVED, Observation, main\n"
FRAME_READ_WORK_GUARD = ("    larger than CAP, so no name is given the digest of a cut file.\"\"\"\n"
                         "    if context is None or context is not OWN_CONTEXT[\"context\"]:\n"
                         "        raise SystemExit(6)  # not the frame's own context: refused before any effect\n")


def _frame(anchor, line):
    return (FRAME, "frame", anchor, anchor + line)


def _helper(anchor, line):
    return (BUILD, "helper", anchor, anchor + line)


STATIC_NEGATIVES = [
    ("refused-import", _helper(HELPER_IMPORT, "import subprocess\n"), "STATIC_IMPORT"),
    ("refused-module-in-frame", _frame("import time\n", "import ctypes\n"), "STATIC_IMPORT"),
    ("attribute-outside-list", _helper(HELPER_CORE, "    hashlib.md5\n"), "STATIC_ATTRIBUTE"),
    ("chain-through-a-module", _helper(HELPER_CORE, "    hashlib.sys\n"), "STATIC_REFUSED_NAME"),
    ("module-bound-to-a-name", _helper(HELPER_CORE, "    t = hashlib\n"), "STATIC_MODULE_BOUND"),
    ("module-passed-as-argument", _helper(HELPER_CORE, "    len(hashlib)\n"), "STATIC_MODULE_BOUND"),
    ("module-aliased", (BUILD, "helper", HELPER_IMPORT, "import hashlib as h\n"), "STATIC_IMPORT"),
    ("call-not-in-the-needs-table", _frame(FRAME_MAIN, "    os.read(0, 1)\n"), "STATIC_BINDING"),
    ("listed-call-in-an-unbound-function", _frame(FRAME_READ_WORK, "        os.write(fd, b\"\")\n"),
     "STATIC_BINDING"),
    ("popen-keyword", (FRAME, "frame", "env=ENV, close_fds=True)", "env=ENV, close_fds=True, shell=True)"),
     "STATIC_POPEN"),
    ("popen-value", (FRAME, "frame", "stdin=subprocess.DEVNULL", "stdin=subprocess.PIPE"), "STATIC_POPEN"),
    ("dunder-attribute", _helper(HELPER_CORE, "    ().__class__\n"), "STATIC_DUNDER"),
    ("dunder-name", _helper(HELPER_CORE, "    __file__\n"), "STATIC_DUNDER"),
    ("sys-in-any-form", _helper(HELPER_CORE, "    sys\n"), "STATIC_REFUSED_NAME"),
    ("modules-in-any-form", _helper(HELPER_CORE, "    source.modules\n"), "STATIC_REFUSED_NAME"),
    ("refused-call", _helper(HELPER_CORE, "    eval(\"1\")\n"), "STATIC_REFUSED_CALL"),
    ("dynamic-import", _helper(HELPER_CORE, "    __import__(\"os\")\n"), "STATIC_REFUSED_CALL"),
    ("os-name-outside-the-list", _frame(FRAME_MAIN, "    os.system\n"), "STATIC_ATTRIBUTE"),
    ("os-name-outside-its-function", _frame(FRAME_MAIN, "    os.getpid()\n"), "STATIC_BINDING"),
    ("socket-outside-attempt", _frame(FRAME_MAIN, "    socket.socket()\n"), "STATIC_BINDING"),
    ("write-outside-write-work", _frame(FRAME_RUN, "    os.write(fd, b\"\")\n"), "STATIC_BINDING"),
    ("open-in-a-helper", _helper(HELPER_CORE, "    open(\"x\")\n"), "STATIC_REFUSED_CALL"),
    ("os-in-a-helper", _helper(HELPER_CORE, "    os\n"), "STATIC_HELPER_EFFECT"),
    ("from-import-in-the-frame", _frame("import time\n", "from os import open\n"), "STATIC_IMPORT"),
    ("from-import-in-a-helper", _helper(HELPER_IMPORT, "from json import loads\n"), "STATIC_IMPORT"),
    ("import-inside-a-function", _helper(HELPER_CORE, "    import json\n"), "STATIC_FORM"),
    ("split-word-in-a-frame-call",
     (BUILD, "helper", "source[\"command\"](ctx, \"build\")", "source[\"command\"](ctx, \"bu\" + \"ild\")"),
     "STATIC_SOURCE_CALL"),
    ("verdict-key-in-a-helper", _helper(HELPER_CORE, "    \"result\"\n"), "STATIC_VERDICT_KEY"),
    ("read-without-the-type-check",
     (FRAME, "frame", "        if not stat.S_ISREG(os.fstat(fd).st_mode):\n            return None\n", ""),
     "STATIC_TYPE_CHECK"),
    ("core-before-the-hold-refusal", (FRAME, "frame", "if rule[\"hold\"] is not None:", "if raw is None:"),
     "STATIC_HOLD_ORDER"),
    ("an-extra-frame-function",
     (FRAME, "frame", "\n\ndef main(core):", "\n\ndef extra():\n    pass\n\n\ndef main(core):"), "STATIC_FUNCTIONS"),
    ("helper-names-differ", (BUILD, "helper", "seen(\"%s\"" % kd.NAMES["LINUX_TARGET_BUILD"][4], "seen(\"x\""),
     "HELPER_NAMES"),
    # Round 1's fixes: F-K3-1 (callee form, refused names in any use), F-K3-2 (no helper mutation), MINOR 1.
    ("refused-name-not-called", _helper(HELPER_CORE, "    seen(\"x\", exec)\n"), "STATIC_REFUSED_CALL"),
    ("refused-name-behind-an-expression", _helper(HELPER_CORE, "    (exec or 0)(\"1\")\n"), "STATIC_REFUSED_CALL"),
    ("call-of-an-expression", _helper(HELPER_CORE, "    (len or len)(\"1\")\n"), "STATIC_CALL_FORM"),
    ("rule-rewritten-by-a-helper", _helper(HELPER_CORE, "    ctx[\"rule\"][\"commands\"] = []\n"), "STATIC_MUTATION"),
    ("augmented-subscript", _helper(HELPER_CORE, "    ctx[\"rule\"][\"x\"] += 1\n"), "STATIC_MUTATION"),
    ("attribute-written", _helper(HELPER_CORE, "    seen.x = 1\n"), "STATIC_MUTATION"),
    ("delete-in-a-helper", _helper(HELPER_CORE, "    del ctx[\"rule\"]\n"), "STATIC_MUTATION"),
    ("walrus-in-a-helper", _helper(HELPER_CORE, "    (r := 1)\n"), "STATIC_MUTATION"),
    ("context-passed-on", _helper(HELPER_CORE, "    len(ctx)\n"), "STATIC_CONTEXT"),
    ("context-rebound", _helper(HELPER_CORE, "    ctx = 1\n"), "STATIC_CONTEXT"),
    ("source-bound-to-a-name", _helper(HELPER_CORE, "    s = source\n"), "STATIC_CONTEXT"),
    ("document-write-without-its-handler", (FRAME, "frame", "except FileExistsError:", "except OSError:"),
     "STATIC_EXIT_CODE"),
    # Round 2's fixes: F-R2-1 (helper names deny by default) and F-R2-2 (the frame's, with a closed builtin list).
    ("unlisted-builtin-in-a-helper", _helper(HELPER_CORE, "    help\n"), "STATIC_NAME"),
    ("def-re-bound-in-a-helper", _helper(HELPER_CORE, "    seen = len\n"), "STATIC_SHADOW"),
    ("loop-variable-shadow", _helper(HELPER_CORE, "    for seen in ():\n        pass\n"), "STATIC_SHADOW"),
    ("parameter-default", (BUILD, "helper", "def digest(data):", "def digest(data=len):"), "STATIC_FORM"),
    ("decorator", (BUILD, "helper", "def digest(data):", "@len\ndef digest(data):"), "STATIC_FORM"),
    ("unlisted-builtin-in-the-frame", _frame(FRAME_MAIN, "    print\n"), "STATIC_NAME"),
    ("builtin-shadowed-in-the-frame", _frame(FRAME_MAIN, "    len = 1\n"), "STATIC_SHADOW"),
    ("parameter-default-in-the-frame", (FRAME, "frame", "def main(core):", "def main(core=None):"), "STATIC_FORM"),
    # Round 3's fixes: layer 1, the closed node types (STATIC_NODE); layer 2, the binding sweep; F-R3-2 and F-R3-3.
    ("round-3-chain-in-a-helper", _helper(HELPER_CORE, "    [0 for help in ()]\n    match help:\n        case seen:\n"
                                                      "            return seen(\"x\")\n"), "STATIC_NODE"),
    ("comprehension-in-a-helper", _helper(HELPER_CORE, "    [0 for x in ()]\n"), "STATIC_NODE"),
    ("lambda-in-a-helper", _helper(HELPER_CORE, "    (lambda: 0)\n"), "STATIC_NODE"),
    ("match-in-a-helper", _helper(HELPER_CORE, "    match ctx:\n        case _:\n            pass\n"), "STATIC_NODE"),
    ("match-capture-in-a-helper", _helper(HELPER_CORE, "    match ctx:\n        case x:\n            pass\n"),
     "STATIC_FORM"),
    ("type-parameter-in-a-helper", (BUILD, "helper", "def digest(data):", "def digest[T](data):"), "STATIC_FORM"),
    ("unlisted-node-in-a-helper", _helper(HELPER_CORE, "    1 + 1\n"), "STATIC_NODE"),
    # Round 4's fix, F-R4-1: the frame functions reach a helper only through the source.
    ("round-4-chain-in-a-helper", (BUILD, "helper", HELPER_FRAME_IMPORT, HELPER_FRAME_IMPORT.replace(
        "main\n", "main, run_command\n\n\ndef steer(ctx):\n    return run_command(ctx, \"x\")\n")), "STATIC_IMPORT"),
    ("frame-function-imported-by-a-helper", (BUILD, "helper", HELPER_FRAME_IMPORT,
                                             HELPER_FRAME_IMPORT.replace("main\n", "main, read_path\n")),
     "STATIC_IMPORT"),
    ("ctx-as-a-parameter", (BUILD, "helper", "def digest(data):", "def digest(ctx):"), "STATIC_CONTEXT"),
    ("source-as-a-parameter-outside-core", (BUILD, "helper", "def digest(data):", "def digest(data, source):"),
     "STATIC_CONTEXT"),
    ("source-call-outside-core", (BUILD, "helper", HELPER_CORE_DEF, "\n\ndef steer():\n    return source[\"read\"](1, "
                                  "\"x\")" + HELPER_CORE_DEF), "STATIC_CONTEXT"),
    ("def-named-main", (BUILD, "helper", HELPER_CORE_DEF, "\n\ndef main():\n    return None" + HELPER_CORE_DEF),
     "STATIC_SHADOW"),
    ("frame-function-without-its-guard", (FRAME, "frame", FRAME_READ_WORK_GUARD,
                                          FRAME_READ_WORK_GUARD.split("\n")[0] + "\n"), "STATIC_CONTEXT_GUARD"),
    ("main-without-its-register", (FRAME, "frame", "    OWN_CONTEXT[\"context\"] = context\n", ""),
     "STATIC_CONTEXT_GUARD"),
    ("a-second-register-store", _frame(FRAME_MAIN, "    OWN_CONTEXT[\"context\"] = None\n"), "STATIC_CONTEXT_GUARD"),
    ("the-holder-used-another-way", _frame(FRAME_MAIN, "    OWN_CONTEXT.update(x=1)\n"), "STATIC_CONTEXT_GUARD"),
    ("main-called-by-a-helper", _helper(HELPER_CORE, "    main(core)\n"), "STATIC_NAME"),
    ("comprehension-target-leak-in-the-frame", _frame(FRAME_MAIN, "    [0 for print in ()]\n    print\n"),
     "STATIC_NAME"),
    ("match-in-the-frame", _frame(FRAME_MAIN, "    match args:\n        case x:\n            pass\n"), "STATIC_NODE"),
    ("unlisted-node-in-the-frame", _frame(FRAME_MAIN, "    {1}\n"), "STATIC_NODE"),
    ("listed-load-called-in-the-frame", _frame(FRAME_MAIN, "    OSError()\n"), "STATIC_CALL"),
    # KIT-NEG-17 (errata 6 and 8).
    ("main-guard-changed", (BUILD, "helper", "if __name__ == \"__main__\":", "if __name__ == \"__other__\":"),
     "STATIC_MAIN_GUARD"),
    ("helper-does-not-parse", (BUILD, "helper", "def core(source):", "def core(source:"), "STATIC_PARSE"),
    ("object-name-outside-the-list", (BUILD, "helper", "data[:4].hex()", "data[:4].title()"),
     "STATIC_OBJECT_NAME"),
]


@pytest.mark.parametrize("label, mutation, code", STATIC_NEGATIVES, ids=[item[0] for item in STATIC_NEGATIVES])
def test_each_static_class_is_refused(label, mutation, code):
    rel, kind, old, new = mutation
    text = (KIT / rel).read_text()
    assert text.count(old) == 1, old
    names = kd.NAMES["LINUX_TARGET_BUILD"] if kind == "helper" else None
    assert code in codes(kd.static_findings(text.replace(old, new), kind, names))


def test_the_live_frame_and_helpers_pass_the_static_rules():
    assert kd.static_findings((KIT / FRAME).read_text(), "frame") == []
    for case_id in kd.CASE_IDS:
        text = (KIT / ("helpers/%s.py" % case_id.lower())).read_text()
        assert kd.static_findings(text, "helper", kd.NAMES[case_id]) == []


def test_every_refused_module_is_refused_as_an_import():
    text = (KIT / BUILD).read_text()
    for module in kd.REFUSED_MODULES:
        found = kd.static_findings(text.replace(HELPER_IMPORT, HELPER_IMPORT + "import %s\n" % module), "helper",
                                   kd.NAMES["LINUX_TARGET_BUILD"])
        assert "STATIC_IMPORT" in codes(found), module


# The --filled mode: a filled copy of the kit's JSON files, built here from test values by slot type.
VALUES = {"namespace": "probe-run", "endpointId": "probe-endpoint", "architecture": "amd64", "runLabel": "run-1",
          "egressAddress4": "192.0.2.10", "egressAddress6": "2001:db8::10", "loopbackAddress": "127.0.0.1",
          "resolverAddress": "192.0.2.53", "dnsProbeName": "probe.example", "quotaCpu": "2", "limitCpu": "500m",
          "postgresImage": "registry.example/postgres@sha256:" + "a" * 64,
          "postgresContainersEcho": "probe=registry.example/postgres@sha256:" + "a" * 64}
# F-R6-1: a filled helperPathNN names its own case's helper file, all ten in one folder.
VALUES.update({"helperPath%02d" % n: "/opt/kit/helpers/%s.py" % case_id.lower()
               for n, case_id in enumerate(kd.CASE_IDS, 1)})


def _value(name):
    entry = kd.SLOT_CATALOGUE[name]
    if name in VALUES:
        return VALUES[name]
    return {"path": "/opt/kit/" + name, "digest": "sha256:" + "0" * 64, "integer": 8080, "cidr": "192.0.2.0/24",
            "list": [VALUES["postgresImage"]], "string": "1024"}[entry["type"]]


def _fill(obj, overrides):
    if kd.is_slot(obj):
        name = obj["slot"]
        if kd.SLOT_CATALOGUE[name]["source"].startswith(("envelope:", "binding:")) and name not in overrides:
            return obj
        return overrides.get(name, _value(name))
    if isinstance(obj, dict):
        return {key: _fill(value, overrides) for key, value in obj.items()}
    if isinstance(obj, list):
        return [_fill(value, overrides) for value in obj]
    return obj


def filled_copy(tmp_path, overrides=None, digest_off=False):
    out = tmp_path / "filled"
    for path in sorted(KIT.rglob("*.json")):
        rel = path.relative_to(KIT)
        obj = _fill(json.loads(path.read_bytes()), overrides or {})
        if rel.parts[0] == "rules":
            obj["match"]["commandDigest"] = kd.command_digest(obj)
            if digest_off:
                obj["match"]["commandDigest"] = "sha256:" + "f" * 64
        (out / rel).parent.mkdir(parents=True, exist_ok=True)
        (out / rel).write_bytes(kd.canonical(obj))
    return out


def test_a_filled_copy_passes_and_prints_digests_only(tmp_path, capsys):
    out = filled_copy(tmp_path)
    assert kd.main(["--filled", str(out)]) == 0
    printed = capsys.readouterr().out
    assert printed.count("commandDigest ") == len(kd.CASE_IDS)
    assert "/opt/kit/" not in printed and VALUES["egressAddress4"] not in printed
    assert [line for line in printed.splitlines() if line.startswith("open on purpose: ")] == [
        "open on purpose: bindingRunNonce", "open on purpose: bindingTenantId"]


def test_only_the_two_binding_slots_are_open_on_purpose(capsys):
    bound = {name for name, entry in kd.SLOT_CATALOGUE.items() if entry["source"].startswith("binding:")}
    assert bound == set(kd.OPEN_SLOTS) == {"bindingRunNonce", "bindingTenantId"}
    assert kd.main([]) == 0
    assert "open on purpose" not in capsys.readouterr().out


@pytest.mark.parametrize("overrides, digest_off, code", [
    ({"namespace": "Probe_Run"}, False, "FILLED_VALUE"),
    ({"toolchainPath": "/opt/" + kd.N3_WORDS[0] + "/bin"}, False, "FILLED_REFUSE"),
    ({"runNonce": "nonce-1"}, False, "FILLED_ENVELOPE"),
    ({}, True, "FILLED_COMMAND_DIGEST"),
    ({"egressAddress6": "1::2::3"}, False, "FILLED_VALUE"),
    ({"resolverAddress": "1::2::3"}, False, "FILLED_VALUE"),
    ({"helperPath01": "/opt/kit/helpers/other.py"}, False, "FILLED_HELPER_NAME"),
    ({"helperPath02": "/opt/other/%s.py" % kd.CASE_IDS[1].lower()}, False, "FILLED_HELPER_FOLDER"),
    ({"limitCpu": "2"}, False, "FILLED_VALUE"),
    ({"bindingRunNonce": "run-a"}, False, "FILLED_BINDING"),
    ({"bindingTenantId": "tenant-a"}, False, "FILLED_BINDING"),
], ids=["off-pattern", "runtime-word-in-a-toolchain-slot", "envelope-filled", "wrong-command-digest",
        "malformed-v6-address", "malformed-resolver-address", "helper-path-names-another-file",
        "helper-paths-in-two-folders", "cpu-limit-in-whole-cores", "binding-nonce-filled-at-setup",
        "binding-tenant-filled-at-setup"])
def test_each_filled_refusal(tmp_path, overrides, digest_off, code):
    findings, _ = kd.check_filled(KIT, filled_copy(tmp_path, overrides, digest_off))
    assert code in codes(findings)


@pytest.mark.parametrize("rel, change, finding", [
    (NAMESPACE, _set(["metadata", "name"], {"slot": "namespace"}), "FILLED_MISSING %s#/metadata/name" % NAMESPACE),
    (WORKLOAD, _set(["metadata", "namespace"], {"slot": "namespace"}),
     "FILLED_MISSING %s#/metadata/namespace" % WORKLOAD),
    (NAMESPACE, _set(["metadata", "extra"], "x"), "FILLED_SHAPE %s#/metadata" % NAMESPACE),
    (_rule(1), lambda obj: obj["commands"].pop(), "FILLED_SHAPE %s#/commands" % _rule(1)),
    (_rule(1), _set(["limits", "connectSeconds"], 11), "FILLED_SHAPE %s#/limits/connectSeconds" % _rule(1)),
    (WORKLOAD, _set(["spec", "enableServiceLinks"], 0), "FILLED_SHAPE %s#/spec/enableServiceLinks" % WORKLOAD),
    (WORKLOAD, _set(["spec", "containers", 0, "resources", "requests", "cpu"], "250m"),
     "FILLED_DIFFERS %s#/spec/containers/0/resources/requests/cpu" % WORKLOAD),
    (WORKLOAD, _set(["metadata", "namespace"], "other-run"),
     "FILLED_DIFFERS %s#/metadata/namespace" % WORKLOAD),
], ids=["slot-left-open", "slot-left-open-beside-the-two", "keys-differ", "length-differs", "value-differs",
        "zero-for-false", "request-is-not-its-limit", "two-values-in-two-files"])
def test_each_exact_filled_finding(tmp_path, rel, change, finding):
    out = filled_copy(tmp_path)
    mutate_json(out, rel, change)
    assert finding in kd.check_filled(KIT, out)[0]


def test_a_filled_file_that_is_absent_or_not_json_is_refused(tmp_path):
    out = filled_copy(tmp_path)
    (out / NAMESPACE).write_bytes(b"{")
    assert "FILLED_MISSING " + NAMESPACE in kd.check_filled(KIT, out)[0]
    (out / NAMESPACE).unlink()
    assert "FILLED_MISSING " + NAMESPACE in kd.check_filled(KIT, out)[0]


def test_a_slot_the_catalogue_does_not_hold_is_refused_in_filled_mode(kit, tmp_path):
    out = filled_copy(tmp_path)
    mutate_json(kit, NAMESPACE, _set(["metadata", "name", "slot"], "namespaceX"))
    assert "FILLED_UNDECLARED %s#/metadata/name" % NAMESPACE in kd.check_filled(kit, out)[0]


def test_the_command_digest_binds_the_four_members():
    rule = json.loads((KIT / _rule(0)).read_bytes())
    digests = set()
    for member in kd.SCALAR_SECTIONS:
        changed = json.loads(json.dumps(rule))
        changed[member] = changed[member] + [{"id": "extra"}]
        digests.add(kd.command_digest(changed))
    assert len(digests | {kd.command_digest(rule)}) == len(kd.SCALAR_SECTIONS) + 1


# The helper cores on fixture sources (3b), loaded from a tmp copy, never through their CLI entry.
@pytest.fixture
def helpers(tmp_path, monkeypatch):
    copy = tmp_path / "helpers"
    shutil.copytree(KIT / "helpers", copy)
    monkeypatch.syspath_prepend(str(copy))
    monkeypatch.delitem(sys.modules, "probe_frame", raising=False)
    loaded = {}
    for case_id in kd.CASE_IDS:
        spec = importlib.util.spec_from_file_location("kit_" + case_id.lower(), copy / ("%s.py" % case_id.lower()))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        loaded[case_id] = module
    yield loaded
    sys.modules.pop("probe_frame", None)


def _source(answer):
    return {"context": "fixture", "command": answer, "attempt": answer, "read": answer, "work": answer,
            "cluster": answer}


def test_each_core_observes_its_relayed_names_on_a_fixture(helpers):
    for case_id, module in helpers.items():
        seen = []
        found = module.core(_source(lambda ctx, key: seen.append((ctx, key)) or b"\x7fELF fixture"))
        assert [entry["name"] for entry in found] == list(kd.NAMES[case_id])
        assert all(ctx == "fixture" for ctx, _ in seen)
        assert not any(kd._verdict_keys(entry) for entry in found)


def test_a_core_records_not_observed_when_the_source_has_nothing(helpers):
    for case_id, module in helpers.items():
        found = module.core(_source(lambda ctx, key: None))
        assert {entry["notObserved"] for entry in found} == {"NOT_OBSERVED_IN_LPK_2A"}


def test_the_frame_work_directory_calls_stay_in_tmp(helpers, tmp_path):
    frame = sys.modules["probe_frame"]
    work = tmp_path.resolve() / "work"
    work.mkdir()
    context = {"work": frame.make_workdir(str(work)), "workDir": str(work)}
    frame.OWN_CONTEXT["context"] = context  # as main does: the frame acts only on the context it registered
    frame.write_work(context, "observation.json", b"{}\n")
    assert frame.read_work(context, "observation.json") == b"{}\n"
    with pytest.raises(FileExistsError):
        frame.write_work(context, "observation.json", b"{}\n")
    with pytest.raises(ValueError):
        frame.read_work(context, "../observation.json")
    os.close(context["work"])


def test_a_work_file_over_the_cap_is_not_observed(helpers, tmp_path):
    frame = sys.modules["probe_frame"]
    work = tmp_path.resolve() / "work"
    work.mkdir()
    (work / "at-cap").write_bytes(b"x" * frame.CAP)
    (work / "over-cap").write_bytes(b"x" * (frame.CAP + 1))
    context = {"work": frame.make_workdir(str(work)), "workDir": str(work)}
    frame.OWN_CONTEXT["context"] = context  # as main does: the frame acts only on the context it registered
    assert len(frame.read_work(context, "at-cap")) == frame.CAP
    assert frame.read_work(context, "over-cap") is None
    os.close(context["work"])


class _StandIn:
    """A socket object that opens nothing: connect_ex returns the code it was made with."""
    def __init__(self, code):
        self.code = code

    def __call__(self, family, flavour):
        return self

    def settimeout(self, seconds):
        pass

    def connect_ex(self, address):
        return self.code

    def close(self):
        pass


@pytest.mark.parametrize("kind", ["tcp4", "tcp6", "unix"])
@pytest.mark.parametrize("name, stream, local", [
    (None, "connected", "connected"),
    ("EAGAIN", "timed-out", "queue-full"),
    ("ETIMEDOUT", "timed-out", "refused"),
    ("ECONNREFUSED", "refused", "refused"),
], ids=["connected", "eagain", "etimedout", "econnrefused"])
def test_each_outcome_word_of_an_attempt(helpers, monkeypatch, kind, name, stream, local):
    # Erratum-7 M1. EWOULDBLOCK has EAGAIN's number here, so it is no case of its own.
    frame = sys.modules["probe_frame"]
    code = getattr(errno, name) if name else 0
    monkeypatch.setattr(frame.socket, "socket", _StandIn(code))
    target = {"path": "/probe/socket"} if kind == "unix" else {"address": "192.0.2.10", "port": 9}
    context = {"rule": {"attempts": [{"id": "x", "kind": kind, "timeoutSeconds": 1, **target}]}}
    frame.OWN_CONTEXT["context"] = context  # as main does: the frame acts only on the context it registered
    facts = frame.attempt(context, "x")
    want = {"kind": kind, "outcome": local if kind == "unix" else stream}
    if name:
        want.update(errno=code, errorName=errno.errorcode[code])
    assert facts == want


TARGETS = {
    "tcp4": {"address": "192.0.2.10", "port": 9},
    "tcp6": {"address": "2001:db8::10", "port": 9},
    "udp-dns": {"resolverAddress": "192.0.2.53", "name": "probe.invalid"},
    "unix": {"path": "/probe/socket"},
}


class _NoSocket:
    """A host that refuses the socket itself: the call raises and no socket object exists."""
    def __init__(self, code):
        self.code = code

    def __call__(self, family, flavour):
        raise OSError(self.code, "refused by the host")


@pytest.mark.parametrize("name", ["EAFNOSUPPORT", "EPERM"])
@pytest.mark.parametrize("kind", sorted(TARGETS))
def test_a_refused_socket_is_recorded_as_refused(helpers, monkeypatch, kind, name):
    # Erratum-7 M1, "every other error, with its error number": the error comes before a socket exists (T5-1).
    frame = sys.modules["probe_frame"]
    code = getattr(errno, name)
    monkeypatch.setattr(frame.socket, "socket", _NoSocket(code))
    context = {"rule": {"attempts": [{"id": "x", "kind": kind, "timeoutSeconds": 1, **TARGETS[kind]}]}}
    frame.OWN_CONTEXT["context"] = context  # as main does: the frame acts only on the context it registered
    assert frame.attempt(context, "x") == {"kind": kind, "outcome": "refused", "errno": code, "errorName": name}


def test_a_socket_that_takes_no_timeout_is_recorded_and_closed(helpers, monkeypatch):
    frame, closed = sys.modules["probe_frame"], []

    class NoTimeout(_StandIn):
        def settimeout(self, seconds):
            raise OSError(errno.EINVAL, "refused by the host")

        def close(self):
            closed.append(True)

    monkeypatch.setattr(frame.socket, "socket", NoTimeout(0))
    context = {"rule": {"attempts": [{"id": "x", "kind": "tcp4", "timeoutSeconds": 1, **TARGETS["tcp4"]}]}}
    frame.OWN_CONTEXT["context"] = context  # as main does: the frame acts only on the context it registered
    facts = frame.attempt(context, "x")
    assert facts == {"kind": "tcp4", "outcome": "refused", "errno": errno.EINVAL, "errorName": "EINVAL"}
    assert closed == [True]


def test_a_refused_socket_leaves_every_other_name_observed(helpers, monkeypatch):
    # The core of case 1 with the frame's own attempt: all nine names stand, and they can be written as the document.
    frame, case_id = sys.modules["probe_frame"], "HOST_ISOLATION_NEGATIVES"
    monkeypatch.setattr(frame.socket, "socket", _NoSocket(errno.EAFNOSUPPORT))
    kinds = {"ipv4": "tcp4", "ipv6": "tcp6", "dns": "udp-dns", "loopback": "tcp4", "unix-socket": "unix"}
    context = {"rule": {"attempts": [{"id": key, "kind": kind, "timeoutSeconds": 1, **TARGETS[kind]}
                                     for key, kind in kinds.items()]}}
    frame.OWN_CONTEXT["context"] = context  # as main does: the frame acts only on the context it registered
    other = {"fixture": True}
    source = {"context": context, "attempt": frame.attempt, "command": lambda ctx, key: other,
              "read": lambda ctx, key: other, "work": lambda ctx, key: other}
    found = helpers[case_id].core(source)
    assert [entry["name"] for entry in found] == list(kd.NAMES[case_id])
    assert all(entry["facts"] is not None and entry["notObserved"] is None for entry in found)
    refused = [entry["facts"]["kind"] for entry in found if entry["facts"].get("outcome") == "refused"]
    assert refused == ["tcp4", "tcp6", "udp-dns", "tcp4", "unix"]
    assert json.loads(json.dumps(found)) == found


@pytest.mark.parametrize("entry", [
    {"kind": "sctp"}, {"kind": "unix", "path": "probe/socket"}, {"kind": "unix", "path": "/probe/../socket"},
], ids=["unknown-kind", "relative-path", "parent-path"])
def test_a_bad_attempt_rule_stays_a_stop(helpers, entry):
    frame = sys.modules["probe_frame"]
    context = {"rule": {"attempts": [{"id": "x", "timeoutSeconds": 1, **entry}]}}
    frame.OWN_CONTEXT["context"] = context  # as main does: the frame acts only on the context it registered
    with pytest.raises(ValueError):
        frame.attempt(context, "x")


class _Udp(_StandIn):
    """A datagram socket that opens nothing: it sends to nowhere and answers, stays silent or refuses."""
    def __init__(self, send=None, receive=None):
        self.send, self.receive = send, receive

    def sendto(self, data, address):
        if self.send is not None:
            raise self.send
        return len(data)

    def recvfrom(self, size):
        if self.receive is not None:
            raise self.receive
        return b"\x12\x34" + b"\x00" * 10, ("192.0.2.53", 53)


@pytest.mark.parametrize("send, receive, want", [
    (None, None, {"outcome": "answered", "replyBytes": 12}),
    (None, TimeoutError("no reply"), {"outcome": "timed-out"}),
    (OSError(errno.EHOSTUNREACH, "no route"), None,
     {"outcome": "refused", "errno": errno.EHOSTUNREACH, "errorName": "EHOSTUNREACH"}),
], ids=["reply", "no-reply", "send-refused"])
def test_each_outcome_word_of_a_datagram_attempt(helpers, monkeypatch, send, receive, want):
    frame = sys.modules["probe_frame"]
    monkeypatch.setattr(frame.socket, "socket", _Udp(send, receive))
    context = {"rule": {"attempts": [{"id": "x", "kind": "udp-dns", "timeoutSeconds": 1, **TARGETS["udp-dns"]}]}}
    frame.OWN_CONTEXT["context"] = context  # as main does: the frame acts only on the context it registered
    assert frame.attempt(context, "x") == {"kind": "udp-dns", **want}


# Erratum-9 M1: the host's errors in run_command and read_work. Each command is /bin/sh or /bin/sleep, never a helper.
EMPTY = hashlib.sha256(b"").hexdigest()
CLOSED_EARLY = "exec >&- 2>&-; %s"


def _run(frame, tmp_path, argv, seconds):
    context = {"workDir": str(tmp_path), "rule": {"commands": [{"id": "x", "argv": argv, "timeoutSeconds": seconds}]}}
    frame.OWN_CONTEXT["context"] = context  # as main does: the frame acts only on the context it registered
    return frame.run_command(context, "x")


def _refuse_frame_reads(frame, monkeypatch):
    real = os.read

    def read(fd, size):
        if size == frame.CHUNK:  # the frame's own size; Popen reads its start pipe with another
            raise OSError(errno.EIO, "refused by the host")
        return real(fd, size)
    monkeypatch.setattr(frame.os, "read", read)


def test_a_command_whose_output_cannot_be_read_is_recorded_and_stopped(helpers, monkeypatch, tmp_path):
    frame = sys.modules["probe_frame"]
    _refuse_frame_reads(frame, monkeypatch)
    facts = _run(frame, tmp_path, ["/bin/sh", "-c", "echo x; exec /bin/sleep 5"], 5)
    assert facts == {"exitCode": -9, "outputBytes": 0, "outputSha256": EMPTY, "capped": False, "timedOut": False,
                     "hostErrno": errno.EIO}


@pytest.mark.parametrize("read_fails", [False, True], ids=["at-the-deadline", "after-a-read-error"])
def test_a_refused_kill_is_recorded_and_the_first_error_kept(helpers, monkeypatch, tmp_path, read_fails):
    frame, asked = sys.modules["probe_frame"], []

    def kill(pid, number):
        asked.append(pid)
        raise OSError(errno.EPERM, "refused by the host")
    monkeypatch.setattr(frame.os, "kill", kill)
    if read_fails:
        _refuse_frame_reads(frame, monkeypatch)
    facts = _run(frame, tmp_path, ["/bin/sh", "-c", "echo x; exec /bin/sleep 1"], 5 if read_fails else 0.2)
    assert facts["exitCode"] is None and facts["timedOut"] is (not read_fails)
    assert facts["hostErrno"] == (errno.EIO if read_fails else errno.EPERM)
    assert len(asked) == 2 and len(set(asked)) == 1  # two tries, and the same child is left running
    os.waitpid(asked[0], 0)


def test_a_command_that_closes_its_output_early_keeps_its_exit_code(helpers, monkeypatch, tmp_path):
    frame, asked = sys.modules["probe_frame"], []
    monkeypatch.setattr(frame.os, "kill", lambda pid, number: asked.append(pid))
    facts = _run(frame, tmp_path, ["/bin/sh", "-c", CLOSED_EARLY % "/bin/sleep 0.3; exit 3"], 5)
    assert facts == {"exitCode": 3, "outputBytes": 0, "outputSha256": EMPTY, "capped": False, "timedOut": False}
    assert asked == []


def test_a_command_that_closes_its_output_early_has_until_its_deadline(helpers, monkeypatch, tmp_path):
    # The frame waits five seconds at a time. Here the first wait runs out at once, with the deadline still ahead.
    frame, asked, waits = sys.modules["probe_frame"], [], []
    monkeypatch.setattr(frame.os, "kill", lambda pid, number: asked.append(pid))
    with monkeypatch.context() as patch:
        def wait(proc, timeout=None):
            waits.append(timeout)
            patch.undo()  # the next wait is the real one
            raise TimeoutExpired(proc.args, timeout)
        patch.setattr("subprocess.Popen.wait", wait)
        facts = _run(frame, tmp_path, ["/bin/sh", "-c", CLOSED_EARLY % "/bin/sleep 1; exit 3"], 30)
    assert facts == {"exitCode": 3, "outputBytes": 0, "outputSha256": EMPTY, "capped": False, "timedOut": False}
    assert waits == [5] and asked == []


def test_a_command_that_closes_its_output_early_is_stopped_at_its_deadline(helpers, monkeypatch, tmp_path):
    # A scripted clock: the deadline is set and the output's end is read at 0; after that the deadline has passed.
    frame, clock = sys.modules["probe_frame"], iter([0.0, 0.0])
    monkeypatch.setattr(frame.time, "monotonic", lambda: next(clock, 100.0))
    facts = _run(frame, tmp_path, ["/bin/sh", "-c", CLOSED_EARLY % "exec /bin/sleep 5"], 5)
    assert facts == {"exitCode": -9, "outputBytes": 0, "outputSha256": EMPTY, "capped": False, "timedOut": True}


@pytest.mark.parametrize("call", ["fstat", "read"])
def test_a_work_file_the_host_will_not_read_is_not_observed(helpers, monkeypatch, tmp_path, call):
    frame = sys.modules["probe_frame"]
    (tmp_path / "report.json").write_bytes(b"{}\n")
    context = {"work": os.open(tmp_path, os.O_RDONLY), "workDir": str(tmp_path)}
    frame.OWN_CONTEXT["context"] = context  # as main does: the frame acts only on the context it registered

    def refuse(*_):
        raise OSError(errno.EIO, "refused by the host")
    with monkeypatch.context() as patch:
        patch.setattr(frame.os, call, refuse)
        found = frame.read_work(context, "report.json")
    assert found is None and frame.read_work(context, "report.json") == b"{}\n"
    os.close(context["work"])


@pytest.mark.parametrize("facts", [
    {"startErrno": errno.ENOENT},
    {"exitCode": 1, "outputBytes": 0, "outputSha256": EMPTY, "capped": False, "timedOut": False},
], ids=["never-started", "ended-with-an-error"])
@pytest.mark.parametrize("case_id, name", [
    ("LINUX_TARGET_BUILD", "native-dependencies"), ("FULL_PREDECESSOR_REGRESSION", "full-inventory")])
def test_a_command_stands_without_its_report_file(helpers, case_id, name, facts):
    # Erratum-9 M3: the command's own facts are kept when the file it should have written is not observed.
    source = {"context": "fixture", "command": lambda ctx, key: facts, "read": lambda ctx, key: {"errno": 2},
              "work": lambda ctx, key: None}
    found = {entry["name"]: entry for entry in helpers[case_id].core(source)}
    assert found[name] == {"name": name, "facts": {"first": facts, "second": None}, "notObserved": None}


def test_the_admission_references_match_the_repository_bytes():
    refs = json.loads((KIT / "cluster/admission.json").read_bytes())
    records = [record for section in ("admission", "profile") for record in refs[section]["records"]]
    assert {record["path"] for record in records} == set(kd.LPK1_RECORDS)
    for record in records:
        found = hashlib.sha256((ROOT / record["path"]).read_bytes()).hexdigest()
        assert found == record["sha256"] == kd.LPK1_RECORDS[record["path"]], record["path"]


def test_a_fifo_at_a_read_path_records_its_type_and_no_read(helpers, tmp_path):
    frame = sys.modules["probe_frame"]
    fifo = tmp_path.resolve() / "fifo"
    os.mkfifo(fifo)
    context = frame.OWN_CONTEXT["context"] = {"rule": {"reads": [{"id": "fifo", "path": str(fifo)}]}}
    facts = frame.read_path(context, "fifo")
    assert stat.S_ISFIFO(facts["stMode"]) and facts["regular"] is False and "sha256" not in facts


def test_a_link_at_a_read_path_is_not_followed(helpers, tmp_path):
    frame = sys.modules["probe_frame"]
    target = tmp_path.resolve() / "target"
    target.write_bytes(b"x")
    link = tmp_path.resolve() / "link"
    link.symlink_to(target)
    context = frame.OWN_CONTEXT["context"] = {"rule": {"reads": [{"id": "link", "path": str(link)}]}}
    facts = frame.read_path(context, "link")
    assert "sha256" not in facts and facts["errorName"] == "ELOOP"


@pytest.mark.parametrize("function", ["read_path", "read_work", "run_command", "attempt"])
def test_each_frame_function_refuses_a_context_it_did_not_make(helpers, function):
    # F-R4-1, the frame side: a built dict is refused by identity before any effect (an empty dict: no route exists).
    frame = sys.modules["probe_frame"]
    frame.OWN_CONTEXT["context"] = {"rule": {}}
    with pytest.raises(SystemExit) as refused:
        getattr(frame, function)({"rule": {}}, "x")
    assert refused.value.code == 6


@pytest.mark.parametrize("function", ["read_path", "read_work", "run_command", "attempt"])
def test_each_frame_function_refuses_none_before_main_registers(helpers, function):
    # Q11: before main registers, the holder is None; a call with None is refused too (exit 6, before any effect).
    frame = sys.modules["probe_frame"]
    assert frame.OWN_CONTEXT["context"] is None
    with pytest.raises(SystemExit) as refused:
        getattr(frame, function)(None, "x")
    assert refused.value.code == 6


# The test-file check (3b): no test imports or calls a helper's CLI entry, and none spawns a helper.
SPAWN_NAMES = frozenset({"subprocess", "Popen", "system", "popen", "spawnv", "execv", "fork", "posix_spawn"})


def file_findings(text):
    found = []
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.ImportFrom) and node.module == "probe_frame" and any(
                alias.name == "main" for alias in node.names):
            found.append("TEST_CLI_IMPORT")
        if isinstance(node, (ast.Import, ast.ImportFrom)) and any(
                alias.name.split(".")[0] in SPAWN_NAMES for alias in node.names):
            found.append("TEST_SPAWN")
        if isinstance(node, ast.Attribute) and node.attr == "main" and not (
                isinstance(node.value, ast.Name) and node.value.id == "kd"):
            found.append("TEST_CLI_CALL")
        if isinstance(node, ast.Attribute) and node.attr in SPAWN_NAMES:
            found.append("TEST_SPAWN")
    return found




def test_this_file_passes_the_test_file_check():
    assert file_findings(Path(__file__).read_text()) == []


@pytest.mark.parametrize("text, code", [
    ("from probe_frame import main\n", "TEST_CLI_IMPORT"),
    ("module.main(core)\n", "TEST_CLI_CALL"),
    ("import subprocess\n", "TEST_SPAWN"),
    ("os.system('x')\n", "TEST_SPAWN"),
], ids=["cli-import", "cli-call", "spawn-import", "spawn-call"])
def test_a_helper_test_calling_a_cli_entry_is_refused(text, code):
    assert code in file_findings(text)
