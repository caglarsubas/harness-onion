# Model weights record v2 (MODEL-WEIGHTS-POLICY-001A, MET-017)

Weights v2 sits beside 297's pinned v1 files (`architecture/model-weights/`, `scripts/validate_model_weights.py`,
`tests/test_model_weights.py`), which stay byte-equal. The checker is `scripts/validate_model_weights_v2.py`; the test
is `tests/test_model_weights_v2.py`. The record is v1's twelve rows in record version 2.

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

## Gaps stated

- **T2 (licensor termination) has no bar.** Telling termination on breach or on patent suit from a licensor's
  discretionary termination needs the free text; discretionary ending is caught structurally by T3 (revocation).
- **T10 (indemnity) has no bar.** The overlay has no indemnity field, so the guard is the DEFAULT text gate (W-1,
  W-2a, W-3). A structured member would be a schema change in a successor overlay.
