# Artifact edge registry: v14 operator record (the broker's channel to its worker)

Review rounds and adoption are recorded in MET-034's packet records, not here. The v1 to v13 operator records and EDGE-2
stay byte-identical. v1's first rule applies: "a new file, or another version of a listed file, needs a new registry
record (a harness-onion meta packet) before any consumer packet uses it". HE-005D vendors the two files of the channel
between the broker and its worker (FD3), so they need this record first.

## `operator-harness-engineering-v14.json` (operator -> harness-engineering, buildArtifact)

`planeon.internal.artifact-edge-registry/v2`: edge record v13's 83 artefacts, unchanged and in order, statuses included,
plus 2 new rows, each BYTE_IDENTICAL, REGISTERED_BEFORE_USE, mode 100644, consumer HE-005D: 85 rows in all. `supersedes`
binds v13 (`architecture/artifact-edges/operator-harness-engineering-v13.json`, MET-014) by SHA-256:
`sha256:4f1b77aa3c0ae93307d2b793d92de2416af8630c27688f925745350c7cbd1226`. Each new row binds its file's bytes by
`sha256` alone; the byte counts below are for reading.

| Provider path | SHA-256 | Bytes | Provider commit | Provider packet | Consumer packet | Consumer path | Status |
|---|---|---|---|---|---|---|---|
| `architecture/broker-worker-channel/channel.schema.json` | `80426050c22f…` | 7,087 | none | MET-034 | HE-005D | `host-enforcement/contracts/broker-worker-v1/channel.schema.json` | REGISTERED_BEFORE_USE |
| `architecture/broker-worker-channel/vectors.json` | `96aeb3afb159…` | 169,001 | none | MET-034 | HE-005D | `host-enforcement/contracts/broker-worker-v1/vectors.json` | REGISTERED_BEFORE_USE |

**Commits.** Edge record v10's provenance rule for files published in the same packet applies: both files are new in
MET-034, so their rows carry `providerPacket` MET-034 and `providerCommit` null.

**What the two files are.** `channel.schema.json` holds the four messages that follow START on FD3: RESOURCE_ACTION,
RESOURCE_RESULT, RECEIPT_CHUNK and RECEIPT_END. The payloads of the first three equal those of the broker handoff inputs
v2, which v13's rows bind. START is not copied: it keeps its one home in that file. `vectors.json` holds 4 good runs and
50 refused ones. Each refused one names the first of 18 checks that fails and its place, and two long runs stand as
recipes. The folder's README gives the rules, the checks and the form of a vector.

**Consumer.** HE-005D vendors both files byte-identical under `host-enforcement/contracts/broker-worker-v1/`. The files
of the broker handoff v1 and v2 folders and their rows stay as they are. No R10 file changes in this packet.

**Replay scope.** DATA_CHECK_ONLY. The model `scripts/broker_worker_transcript.py` replays every vector. The checker
`scripts/validate_edge_record_v14.py` and its test `tests/test_edge_record_v14.py` check the files, the rows, the
schema, the vectors and the model. No enforcement, no live result and no use of FD3 is claimed.

**Schema.** No key or status is added, so the record keeps schema v2. `ownerDecision`, `rules`, `notArtifacts`,
`statuses` and `ownerDecisions` are carried from v13 unchanged; `artifact`, `supersedes` and `notes` are this record's
own.

The boundary rule holds: the files are data contracts, not implementation source. `harness-engineering` consumes no
repository in any graph of `architecture/repositories.yaml`, so this edge cannot close a cycle. `repositories.yaml` is
unchanged.
