"""R8 clause 2's successor from slot 299 (MET-017; CONTRACT_299 r4 section 3c, Q-C298-5 (a)), beside its record
`architecture/repository-registration/rule-299.json`, in the 288 module's form.

The 284 and 288 modules (`scripts/repository_registration.py`, `scripts/repository_registration_288.py`) and their
records (`rule.json`, `rule-288.json`) stay byte-equal. This module pins the 288 module by REGISTRATION_288_SHA256
(`pin_288`, as the 288 module pins the 284 one), checks that rule-299.json's `extends` names rule-288.json's, the 288
module's and this module's own bytes by sha256 (as the 288 module checks its record), and answers, by delegation to the
288 module (which delegates to the 284 module):
- `allowed_names(m288, base, record, record_288, base_record, ext, slot)`: the 288 answer (rule.json's names, R13 from
  284, R14 from 288) plus this record's additions from its fromSlot on (R15 mas-harness-frontend from 299);
- `check_products(m288, base, ext, products, read_packet, safe_load, chain_packets, v2, record, record_288,
  base_record)`: R8 clause 2 by each product's slot, the 288 module's check_products over slots before 299 with its
  own records and over slots from 299 with rule-288.json's additions and this record's together;
- `check(m288, base, record_raw, record_288_raw, base_record_raw, base_module_raw, module_288_raw, module_raw, ext,
  slot)`: a head's one call (pin_288, the 288 module's own check, load, then allowed_names), so a chain layer reaches
  R8 clause 2 through one name.

R15 mas-harness-frontend is kind product in its row of the successor registry record, and its bootstrap packet
(UI-REPO-BOOTSTRAP-R15, slot 299) is a product packet; allowedNames reads only the name. Standard library only: the
caller passes the 288 module, the 284 module and the bytes this module pins.
"""
import hashlib
import json

REGISTRATION_288_NAME = "repository_registration_288.py"
REGISTRATION_288_SHA256 = "6aff2571fa8db90c52d26124d74289021877f6347fe6f60bdf5f9348b1fb5d4f"
RECORD_PATH = "architecture/repository-registration/rule-299.json"
RECORD_288_PATH = "architecture/repository-registration/rule-288.json"
MODULE_288_PATH = "scripts/repository_registration_288.py"
MODULE_PATH = "scripts/repository_registration_299.py"
SCHEMA = "harness.planeon.ai/repository-registration-rule/v1"
PACKET = "MET-017"
FROM_SLOT = 299


class Refused(ValueError):
    """A refusal of the successor rule, in the 284 module's message form."""


def need(ok, clause, detail):
    if not ok:
        raise Refused("registration %s: %s" % (clause, detail))


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin_288(m288, raw):
    """Bind the 288 module: the caller's bytes must hash to REGISTRATION_288_SHA256 and the module be its file."""
    need(type(raw) is bytes and _sha(raw) == REGISTRATION_288_SHA256, "model",
         "repository_registration_288.py is not the pinned 288 module (%s)" % REGISTRATION_288_SHA256[:8])
    need(str(getattr(m288, "__file__", "")).replace("\\", "/").rsplit("/", 1)[-1] == REGISTRATION_288_NAME, "model",
         "the module is not repository_registration_288.py")
    return m288


def load(record_raw, record_288_raw, module_288_raw, module_raw):
    """The record, checked: its schema, its `extends` digests (rule-288.json's, the 288 module's and this module's)
    and its one slot split from 299."""
    try:
        record = json.loads(record_raw.decode("utf-8"))
    except (AttributeError, UnicodeDecodeError, ValueError):
        record = None
    need(type(record) is dict and record.get("schemaVersion") == SCHEMA and record.get("packet") == PACKET, "record",
         "the slot-299 repository-registration record")
    need(type(module_288_raw) is bytes and _sha(module_288_raw) == REGISTRATION_288_SHA256, "extends",
         "the 288 module is not the pinned one")
    need(record.get("extends") == [
        {"path": RECORD_288_PATH, "sha256": _sha(record_288_raw), "clause": "allowedNames from slot 288"},
        {"path": MODULE_288_PATH, "sha256": REGISTRATION_288_SHA256, "clause": "R8 clause 2 from slot 288"},
        {"path": MODULE_PATH, "sha256": _sha(module_raw), "clause": "R8 clause 2 from slot 299"},
    ], "extends", "the record does not extend rule-288.json, the 288 module and this module by their sha256")
    split = record.get("allowedNames")
    need(type(split) is list and len(split) == 1 and type(split[0]) is dict
         and set(split[0]) == {"fromSlot", "add"} and split[0]["fromSlot"] == FROM_SLOT
         and type(split[0]["add"]) is list and split[0]["add"]
         and all(type(n) is str and n for n in split[0]["add"]), "record", "one slot split of added names from 299")
    return record


def allowed_names(m288, base, record, record_288, base_record, ext, slot):
    """The 288 module's names at slot, plus this record's additions from its fromSlot on."""
    names = list(m288.allowed_names(base, record_288, base_record, ext, slot))
    entry = record["allowedNames"][0]
    if slot >= entry["fromSlot"]:
        names += [n for n in entry["add"] if n not in names]
    need(ext["productRepository"]["refusedName"] not in names, "record", "the refused name is not allowed")
    return names


def check(m288, base, record_raw, record_288_raw, base_record_raw, base_module_raw, module_288_raw, module_raw, ext,
          slot):
    """The allowed names at slot through the three records, the head's one call: pin_288, the 288 module's own pin and
    load, this record's load, then allowed_names."""
    pin_288(m288, module_288_raw)
    m288.pin_284(base, base_module_raw)
    record_288 = m288.load(record_288_raw, base_record_raw, base_module_raw, module_288_raw)
    record = load(record_raw, record_288_raw, module_288_raw, module_raw)
    return allowed_names(m288, base, record, record_288, json.loads(base_record_raw.decode("utf-8")), ext, slot)


def check_products(m288, base, ext, products, read_packet, safe_load, chain_packets, v2, record, record_288,
                   base_record):
    """The 288 module's check_products, by slot: before 299 with its own records, from 299 with rule-288.json's
    additions and this record's together."""
    cut = record["allowedNames"][0]["fromSlot"]
    before = {s: ids for s, ids in products.items() if s < cut}
    later = {s: ids for s, ids in products.items() if s >= cut}
    count = 0
    if before:
        count += m288.check_products(base, ext, before, read_packet, safe_load, chain_packets, v2, record_288,
                                     base_record)
    if later:
        entry = record_288["allowedNames"][0]
        merged = dict(record_288, allowedNames=[{"fromSlot": entry["fromSlot"], "add": list(entry["add"]) + [
            n for n in record["allowedNames"][0]["add"] if n not in entry["add"]]}])
        count += m288.check_products(base, ext, later, read_packet, safe_load, chain_packets, v2, merged, base_record)
    return count
