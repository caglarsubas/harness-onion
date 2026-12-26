# Artifact edge registry: v15 operator record (the gate channel I05 v5)

Review rounds and adoption are recorded in MET-035's packet records, not here. The v1 to v14 operator records and EDGE-2
stay byte-identical. v1's first rule applies: "a new file, or another version of a listed file, needs a new registry
record (a harness-onion meta packet) before any consumer packet uses it". HE-003A4 vendors two files of the gate channel
I05 v5, so they need this record first.

## `operator-harness-engineering-v15.json` (operator -> harness-engineering, buildArtifact)

`planeon.internal.artifact-edge-registry/v2`: edge record v14's 85 artefacts, unchanged and in order, statuses included,
plus 2 new rows, each BYTE_IDENTICAL, REGISTERED_BEFORE_USE, mode 100644, consumer HE-003A4: 87 rows in all.
`supersedes` binds v14 (`architecture/artifact-edges/operator-harness-engineering-v14.json`, MET-034) by SHA-256:
`sha256:a1e5d7d0b872de322cb5fa69872e01cf0d0071f850af37a68c7e1e71cebcdd69`. Each new row binds its file's bytes by
`sha256` alone; the byte counts below are for reading.

| Provider path | SHA-256 | Bytes | Provider commit | Provider packet | Consumer packet | Consumer path | Status |
|---|---|---|---|---|---|---|---|
| `architecture/i05-gate-channel-v5/README.md` | `1c301d53ae03…` | 27,538 | none | MET-035 | HE-003A4 | `host-enforcement/contracts/i05-v5/README.md` | REGISTERED_BEFORE_USE |
| `architecture/i05-gate-channel-v5/vectors.json` | `5ef9725e6331…` | 980,237 | none | MET-035 | HE-003A4 | `host-enforcement/contracts/i05-v5/vectors.json` | REGISTERED_BEFORE_USE |

**Commits.** Edge record v10's provenance rule for files published in the same packet applies: both files are new in
MET-035, so their rows carry `providerPacket` MET-035 and `providerCommit` null.

**What the two files are.** `README.md` holds the rules of I05 v5: the gate channel with several cases under one run
nonce, the start on a journal and the table of the record kinds. `vectors.json` holds the cases with their stated
answers and tells its own form. The folder's other two files, `status.json` and `coverage.json`, have no row: they speak
of this repository's checks, and no consumer needs them.

**Consumer.** HE-003A4 vendors both files byte-identical under `host-enforcement/contracts/i05-v5/`. v3's schema and
outcome table stay in force, and their rows stay as they are, like those of I05 v1 to v4 and of the v3 supplement: v5
adds a version and replaces no file. No R10 file changes in this packet.

**Replay scope.** DATA_CHECK_ONLY. The checker `scripts/validate_edge_record_v15.py` and its test
`tests/test_edge_record_v15.py` check the files and the rows. The rules, the vectors and the model of I05 v5 have a
checker of their own, `scripts/validate_i05_gate_channel_v5.py`. No enforcement and no live result is claimed.

**Schema.** No key or status is added, so the record keeps schema v2. `ownerDecision`, `rules`, `notArtifacts`,
`statuses` and `ownerDecisions` are carried from v14 unchanged; `artifact`, `supersedes` and `notes` are this record's
own.

The boundary rule holds: the files are data contracts, not implementation source. `harness-engineering` consumes no
repository in any graph of `architecture/repositories.yaml`, so this edge cannot close a cycle. `repositories.yaml` is
unchanged.
