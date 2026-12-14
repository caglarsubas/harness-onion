# Model weights record v2 (MODEL-WEIGHTS-POLICY-001A, MET-017)

Weights v2 sits beside 297's pinned v1 files (`architecture/model-weights/`, `scripts/validate_model_weights.py`,
`tests/test_model_weights.py`), which stay byte-equal. The checker is `scripts/validate_model_weights_v2.py`; the test
is `tests/test_model_weights_v2.py`. The record holds v1's twelve rows; since MET-026 it is record version 3 and
carries the weights values, which v1 does not.

## What v2 adds

- **#268, the review triggers on DEFAULT_ALLOWED** (the weights policy owner's table, the (a) choices of Q-268-1 to
  Q-268-7): T1 `useRestrictions.flowDown` true; T1b `useRestrictions.list` not `[]`; T3, T4, T5
  `licensorPowers.revocation`, `.update`, `.remoteRestriction` not in NO_TERM; T6 `acceptance.byRegistration` true; T7
  `thresholds.users`, `.revenue` or `.duty` not in NO_TERM; T8 `acceptance.byUse` true; T8b `acceptance.byClick` true;
  T9 `governingLaw` not in NO_TERM; B `attribution.displayOrNamingDuty` not in NO_TERM. NO_TERM is the closed tokens
  `NONE` and `NOT_STATED`, compared byte for byte (`none` is a stated term). A barred row is refused under MW_CLASS
  ("declare OPTIONAL_EXPLICIT_REVIEW"); the checker never re-classes it. ALLOWED_EXCEPTION takes T1, T1b, T3, T4, T5,
  T6, T8, T8b and T9, not T7 or B (its own duty is a display that may depend on thresholds). The bars are one-way: a
  review row needs none of them, and an approved review row keeps its path.
- **#269:** any cycle in the combined `derivedFrom` and `quantization.baseRow` graph is a derivation error
  (MW_DERIVED). The missing-parent, self-reference and more-permissive-child refusals stay; an acyclic chain of any
  length with a valid root passes.
- **#270:** each weights file path appears once within a release (MW_IDENTITY). An exact duplicate entry is refused
  too; distinct paths may share a digest.
- **O-1:** every W-1 and W-2a licence text carries `licenceId`: `Apache-2.0`, `MIT` (the amendment's
  `defaultAllowed.texts`) or null. Null is a schema null, meaning "the pinned text is none of the default-allowed
  texts"; it is not listed in `nullValues`. Other rules' texts carry no `licenceId`. Under W-1 and W-2a,
  DEFAULT_ALLOWED needs a `licenceId` in `defaultAllowed.texts`, as W-3 needs its metadata tag. An id never allows on
  its own: the #268 bars still apply. Record values: qwen3-8b `Apache-2.0`, deepseek-r1 `MIT`, kimi-k2-instruct null
  (a modified MIT text; its exception comes from its restriction fields), and every W-1 row null.

## Values written by MET-026

- `quantization.outputDigest` is the sha256 of the weights file that the quantization produced, the file the row
  lists in `weights.files`. For qwen3-8b-gguf-cpu it is the GGUF file's sha256, as the repository declares it at the
  pinned commit.
- `quantization.inputDigest` stays null, kind READ_NOT_STATED: the model card names the base model and no input
  digest. The checker asks 64 hex of a set digest and does not compare outputDigest with the listed file.
- Each `weights.files` entry's `sha256` and `bytes` are the values its repository declares for the file at the row's
  pinned commit (`release.commit`).
- mistral-small-3.2-24b-instruct-2506 and mistral-large-instruct-2411 publish their weights in two layouts,
  consolidated files and sharded model files; `weights.files` lists both layouts whole.

## Gaps stated

- **T2 (licensor termination) has no bar.** Telling termination on breach or on patent suit from a licensor's
  discretionary termination needs the free text; discretionary ending is caught structurally by T3 (revocation).
- **T10 (indemnity) has no bar.** The overlay has no indemnity field, so the guard is the DEFAULT text gate (W-1,
  W-2a, W-3). A structured member would be a schema change in a successor overlay.
- **gemma-3-4b-it: `modelCard.sha256`, `trainingDataStatement`, `languages` and `contextTokens` are UNREAD.** The
  model card is gated: reading it needs its terms accepted with an account, which is the owner's act. Kept empty on
  the owner's answer.
- **nvidia-nemotron-nano-9b-v2: `licence.restrictions.useRestrictions` is UNREAD.** Its terms stand on a linked page,
  and that page was not read. Kept empty on the owner's answer.
- **mistral-small-3.2-24b-instruct-2506: the eight `licence.restrictions` fields are UNREAD.** The repository holds
  no licence file, a licence tag only. Kept empty on the owner's answer.

An empty value is never cleared: a null restriction field yields no allowing outcome, and a served row holds no null
(the schema's candidateNullRule).
