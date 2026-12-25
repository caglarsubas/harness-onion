# The broker's channel to its worker (FD3)

Status: **PUBLISHED as data** with MET-034, 2026-12-25; `status.json` governs. DATA_CHECK_ONLY: no socket was opened, no
worker was started, and nothing here is enforced. Edge record v14
(`architecture/artifact-edges/operator-harness-engineering-v14.json`) registers `channel.schema.json` and `vectors.json`
for R10's HE-005D.

The broker starts one worker and talks to it over one private socket, FD3: one end of an AF_UNIX SOCK_SEQPACKET pair
that the broker makes and never passes on. fd 4, the worker's script, carries no messages.

| File | What it is |
|---|---|
| `channel.schema.json` | the four messages that follow START |
| `vectors.json` | 4 good runs and 50 refused ones |
| `status.json` | the states |
| `scripts/broker_worker_transcript.py` | the model: replays a run and names the first check that fails |
| `scripts/validate_edge_record_v14.py`, `tests/test_edge_record_v14.py` | the checker and its test |

## 1. START
START is the first message, from the broker to the worker. It keeps its one home, `$defs.workerStart` of
`architecture/broker-handoff-inputs-v2/channel.schema.json`, and this folder's schema does not define it. The model gets
only this folder's schema, so it holds START's form as a constant; the checker refuses unless that equals its home.

## 2. The four messages
Every message is one datagram: canonical JSON (sorted keys, no spaces, UTF-8) with exactly these seven fields:

| Field | Value |
|---|---|
| schemaVersion | `planeon.internal.broker-worker/v1` |
| executionId | equal to START's |
| direction | WORKER_TO_BROKER or BROKER_TO_WORKER |
| sequence | counts from 1 in each direction |
| previousDigest | see section 3 |
| kind, payload | one of the four below |

| Kind | Direction | Payload | Largest message |
|---|---|---|---|
| RESOURCE_ACTION | worker to broker | as on the broker's channel to the server (I02): actionId 1 to 256, verb, manifestDigest | 430 bytes |
| RESOURCE_RESULT | broker to worker | as on I02: actionId, outcome, objectBase64 | 22,209 bytes; the schema alone allows 22,211 |
| RECEIPT_CHUNK | worker to broker | as on I02: index 0 to 170, dataBase64 | 33,102 bytes |
| RECEIPT_END | worker to broker | chunkCount 1 to 171, receiptSize 1 to 4,194,304, receiptDigest | 433 bytes |

- The three payloads "as on I02" equal their originals in `architecture/broker-handoff-inputs-v2/channel.schema.json`.
- The 22,211 bytes need AMBIGUOUS with an object, which check 14 refuses.
- The schema ties each kind to its direction, so no kind can claim the other one. It does not catch a message that is
  sent back to its sender: that message keeps its own kind and direction, and as the first one it would pass the chain
  too, because both chains start alike. Check 7 catches it.
- There is no message for an abort, a refusal or a failure. A worker that cannot go on exits.

## 3. The two chains
- START's digest is "sha256:" and the SHA-256 of START's bytes as sent.
- The first message of each direction carries START's digest as previousDigest. Every later one carries the digest of
  the message before it in the same direction.
- The worker sends at most 428 messages: 256 actions, 171 chunks and 1 end. The broker sends at most 256.

## 4. The order of a run
| State | The worker may send | The broker may send | The channel ends here |
|---|---|---|---|
| READY (after START) | RESOURCE_ACTION; RECEIPT_CHUNK 0 | nothing | failure |
| WAITING (an action is open) | nothing | RESOURCE_RESULT with the same actionId | failure |
| RECEIPT (at least one chunk) | the next RECEIPT_CHUNK; RECEIPT_END | nothing | failure |
| ENDED (after RECEIPT_END) | nothing | nothing | the good end |

- An actionId is used once in a run. The manifest must be one of the case's own.
- The outcome must fit the verb: CREATE gives CREATED; GET gives PRESENT or ABSENT; DELETE gives DELETED; any verb may
  give DENIED or AMBIGUOUS. An object comes with CREATED and PRESENT, and only with them.
- After DENIED or AMBIGUOUS the worker may go on, as on I02. The run can then no longer end as COMPLETED.
- No action after the first chunk, as on I02.
- Any other message, in any state, is a fault, and a fault ends the run.

## 5. The rules
- **R1.** The broker builds every I02 message from its own state. It never forwards FD3 bytes.
- **R2.** Every message names its direction (section 2).
- **R3.** The two chains and the order of a run (sections 3 and 4).
- **R4.** The worker reads START as one datagram and refuses it unless its bytes are the canonical form of what they
  say.
- **R5.** RECEIPT_END is a claim, not proof. The broker counts chunks and bytes and computes the digest itself, and
  compares all three. The digest equals that of I02's TERMINAL.
- **R6.** No worker message for a failure. Diagnostics go into the receipt.
- **R7.** RECEIPT_END with no chunk is refused. A worker with nothing to deliver exits without it, and the broker
  reports size 0. RECEIPT_END always says "here is a receipt".
- **R8.** At most 428 messages from the worker and 256 from the broker.
- **R9.** A receipt has at most 171 chunks and at most 4,194,304 bytes. 171 full chunks would be 4,202,496 bytes and are
  refused.
- **R10.** The originals of the three payloads are those of the broker handoff inputs v2.
- **R11.** The worker keeps no clock on an answer. The API may answer late, and the broker may freeze the worker before
  it replies. The run's deadline is the broker's.
- **R12.** Whole numbers only: `1.0` passes the canonical comparison and JSON Schema's "integer", and is refused all the
  same.
- **R13.** One spelling of base64: decoding and encoding again gives the same text. A chunk holds 1 to 24,576 bytes, an
  object at most 16,384 bytes in canonical JSON.
- **R14.** Nobody else holds the worker's end. The broker closes its own copy once the worker has its own; if it kept
  one, it would never see the channel end.
- **R15.** No empty datagram. Reading zero bytes means "the channel has ended", whatever caused it.

**Faults that are no data** stand outside the checks below: a passed descriptor, a cut message, an empty datagram. The
broker reads with `recvmsg` and refuses any ancillary data and a cut message. The worker uses `read` and `write` on fd 3
only. **The limit of `read`:** it cannot show that a descriptor was sent along. By the author's reading of the kernel it
then drops the descriptor, so nothing reaches the worker, and the sender is the broker, which sends none. That is not
tested here; T04 follows it up.

## 6. The checks
One closed list. On a message they run in the order 2 to 17, and the first failure counts. 1 is for START alone, 18 for
the end of the channel alone.

| No. | Check | It refuses, for example |
|---|---|---|
| 1 | START is canonical and valid | START with a space in it |
| 2 | size: at most 65,536 bytes | 65,537 bytes |
| 3 | the bytes are the canonical form of what they say | a space in the JSON; a key twice |
| 4 | the schema: fields, kind with its direction, limits | an extra field; an unknown kind; an I02 message; an empty chunk; sequence 429 from the worker, 257 from the broker |
| 5 | whole numbers only (R12) | `1.0` |
| 6 | what the base64 holds (R13): one spelling; a chunk of 1 to 24,576 bytes; an object of at most 16,384 bytes in canonical JSON | "AB=="; an object that is not canonical JSON; one of 16,385 bytes |
| 7 | the sender: the direction names the end that sent it | a message sent back to its sender, as the first one and as a later one |
| 8 | executionId is START's | another executionId |
| 9 | sequence is the next one in its direction | one skipped; one repeated |
| 10 | previousDigest (section 3) | a first message not tied to START; a wrong digest later |
| 11 | the kind is allowed in this state (section 4) | a second action while one is open; a chunk or RECEIPT_END while one is open; an action after a chunk; a result with no action; RECEIPT_END with no chunk; a message after RECEIPT_END; RECEIPT_END twice |
| 12 | actionId: new in an action, the open one's in a result | an actionId used twice; a result with another actionId |
| 13 | the manifest is on the case's list | a manifest outside the case |
| 14 | the outcome fits the verb; an object comes with CREATED and PRESENT and only with them | ABSENT after CREATE; an object with DELETED |
| 15 | the chunk's index is the next one | one skipped; one repeated |
| 16 | all chunks together: at most 4,194,304 bytes (R9) | 171 full chunks |
| 17 | RECEIPT_END's count, size and digest are the broker's own (R5) | each of the three wrong |
| 18 | the channel ends in the state ENDED only | the end in READY, in WAITING, in RECEIPT |

## 7. The file vectors.json
| Field | Value |
|---|---|
| evidenceClass, nativeAcceptance, tenantAcceptance | `DATA_CHECK_ONLY`, false, false, as in the published vectors of I02 |
| caseResourceDigests | one object with the ten case ids; for each a list of 0 to 32 manifest digests, as in I02's binding |
| vectors | a list of vectors |

**The list of manifests and the sender of a message are inputs of the model, not bytes of the channel.** On a host the
broker has the list from I02's binding, and each end knows the sender, because it reads only what the other end sent.
The model does not compare START's `bindingDigest` with the list: the whole binding is I02's, and the broker has checked
it there.

### A vector
It has exactly these fields, and one of `messages` and `recipe`:

| Field | Value |
|---|---|
| id | a short text, used once in the file |
| start | START as sent, one text |
| messages | a list; each entry has exactly `sender` and `text` (the message as sent) |
| recipe | see below, in place of `messages` |
| ends | true if the channel ends after the last message, else false |
| verdict | `ACCEPTED` or `REFUSED` |
| check | null if accepted; else the number, 1 to 18, of the first check that fails |
| place | null if accepted; else where it fails, section 8 |
| caseResourceDigests | may be left out; if it is there, it replaces the file's own for this vector |

- **sender** is `BROKER` or `WORKER`: the end that really sent the message. The message's own `direction` may say
  something else; that is what check 7 looks for.
- The list that counts is the one under the `caseId` of START.
- Compare `check` and `place` too, never the verdict alone.
- Numbers are whole numbers by type: `true` and `1.0` are refused in `check`, in `place` and in a recipe.

### A recipe
A recipe stands for a run of RECEIPT_CHUNK messages from the worker, too long to store. It has exactly these fields:

| Field | Value |
|---|---|
| fill | the byte that every chunk is filled with, 0 to 255 |
| fullChunks | how many chunks of 24,576 bytes come first |
| lastSize | the size of one more chunk after them, 1 to 24,576; 0 means that there is none |
| end | true if RECEIPT_END follows, with the true count, size and digest |
| receiptDigest | the digest of all chunk bytes together |
| lastMessageDigest | the digest of the last message as sent |

- The messages are built by sections 2 and 3: START's executionId, sequence from 1, index from 0, each previousDigest
  from the message before. So `lastMessageDigest` covers every message of the run.
- The two recipes: 170 full chunks, lastSize 16,384, end true (exactly 4,194,304 bytes, accepted); 171 full chunks,
  lastSize 0, end false (4,202,496 bytes, refused by check 16 at place 171).

## 8. What replay(vector, shared, schema) answers
It returns three values: verdict, check, place. `shared` is the file's `caseResourceDigests`; `schema` is the parsed
`channel.schema.json`.

| Case | verdict | check | place |
|---|---|---|---|
| no check fails and the channel ends in ENDED | `ACCEPTED` | null | null |
| START fails | `REFUSED` | 1 | 0 |
| message n fails; the first message is 1 | `REFUSED` | 2 to 17 | n |
| no message fails, but the channel ends in another state than ENDED | `REFUSED` | 18 | the number of messages plus 1 |
| no check fails and `ends` is false | `OPEN` | null | null |

- The place counts the messages of both senders together, in the order of the list.
- The first failure counts. What comes after it is not read, `ends` included.
- `OPEN` is not a pass. It says that nothing is wrong so far and that the run is not over; also after RECEIPT_END,
  because the good end needs the end of the channel. It is an answer only: the file holds no vector with it, and the
  checker refuses an accepted vector whose `ends` is false.
- `replay` reads `start`, `messages` or `recipe`, `ends` and `caseResourceDigests`. The checker compares its answer with
  the vector's own `verdict`, `check` and `place`.
- What is no vector at all raises ValueError: another field, a wrong type, an empty text for a message, or a recipe
  whose bytes do not have its two digests.
- `replay` does not ask for `id`, `verdict`, `check` or `place`, and it does not look at the type of `id` and `verdict`.
  The checker does both for every vector of the file.

## 9. Not claimed
No enforcement, no live result and no use of FD3. A worker that must be killed after RECEIPT_END ends FAILED, never
COMPLETED: that is a rule of the broker's outcome table (HE-005D), not of these files. These cannot be shown as data and
stay with R10's own tests and T04: a passed descriptor, a cut message, R14, R15 and the freeze.
