# linux-probe-kit/: the Linux probe kit's data folder (LPK-2a)

This folder is the data half of the Linux probe kit: one proxy rule per case (`rules/`), one hash-pinned helper per
case and their shared frame (`helpers/`), the cluster data (`cluster/`), the fixture spec (`fixtures/postgres/`),
the target spec (`kubernetes-target/`), the typed slot catalogue (`slots.json`) and the kit manifest
(`kit-manifest.json`).
`scripts/validate_linux_probe_kit_data.py` checks it, and `tests/test_linux_probe_kit_data.py` tests it on fixtures.

## The slot rule

No file here holds a run-plan value. Each such value is a typed slot, written as `{"slot": "<name>"}` and declared in
`slots.json` with its type, its role (WORKER, CLUSTER, REGISTRY or PLAN; a role names what a value is for, never a
host), its source and where it is used. The operator fills the slots at setup, and the filled copy is frozen with the
host inventory at runbook step 9. A value sourced from the request envelope is compared by the proxy and never
written anywhere else. Two slots stay open at setup, `bindingRunNonce` and `bindingTenantId`: the creator of the
Pod fills them from the signed run profile's binding.

## What this folder does not do

- It installs nothing, starts nothing and names no host, host name or address.
- Its helpers write observations only: each relayed name with the facts observed, or the reason it was not observed.
  No file here states a verdict, a status or a count rule.
- Two names may rest on the same evidence, such as one report's digest. The document then holds the same facts
  under each name; no helper parses a report's counts.
- A held rule is data only: the frame refuses it before any effect, with its hold token.
- The proxy service, the worker entry, the receipt candidates, the admission module, the UID ledger and the record
  inspector are not here (LPK-2b).
- What a command's own children do is bounded by the host recipe, not by this folder.
