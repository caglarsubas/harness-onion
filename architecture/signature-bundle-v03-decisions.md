# MET-028 decisions (slot 310: OP-002A and DIST-005B, K = 2)

This record holds the slot-310 decisions CONTRACT_310 names (e6febd1f point 2). It sits beside the head's
authority, `architecture/signature-bundle-v03-authority.json`, which pins it as a new file. The four records of
`architecture/chain-inheritance/` and `scripts/chain_identity_v3.py` stay byte-identical (Q-C310-R4-1 (a),
87d0b513); the scoped base-tie item's record is a fifth file, `architecture/chain-inheritance/base-tie.json`.
Each fenced block below is CONTRACT_310 r7e1's text, verbatim, except one local path in section 2 cut to its
digest: its rulings in force (section 2), what DIST-005B's comment lines held (section 3c), the scoped R13 item
(section 4d) and the closed count (section 4h, E1). The last two sections are counted from the tree.

## The rulings in force

```text
- The owner, 7fd77d28: Q1 A (the two packets published together at 310), Q2 A, Q3 A (the member), Q4 A.
- The hub, 1dba17e5: count, tier and bases; F1 (a); F2, F3 and F5 to the contract; N2.
- The hub, cb8c9185: OP-002A r3 (c412d965) is the text; its predecessors ["OP-002"] are ruled.
- **The hub, af719ffd:** Q-C310-1 (a), DIST-005B published without its comment lines; Q-C310-2 (a), no rewrite for the
  scope pointer; Q-C310-3 (a), one exact closer for 2 pairs and 12 diagnostics, outermost; Q-C310-4, the head MET-028
  and its authority record `architecture/signature-bundle-v03-authority.json`; Q-C310-5 (a), r1's content.
- **The hub, 10a53837:** Q-C310-2 amended for one cause: DIST-005B r10 replaces r9 as the text for slot 310, published
  without its comment lines; D2 becomes the same rule after r10; two facts from the comments are kept here (3c).
- **The hub, e6febd1f:** CONTRACT_310 r1 accepted; Q-C310-R1-1 (a): R10's read first, then r4 and one scoped R13 rule
  item, FULL, recorded in architecture/chain-inheritance/, OP-002 pinned in productComparators; Q-C310-R1-2 (a): the
  pair list, the closer and the decisions record by the names of 4c; DIST-005B r10 (bf4cfabd) accepted; D2 one rule.
- **The hub, 1b1f1afc:** R10 read that OP-002's four commands still run at 126c3a46, their meaning unchanged; R10
  writes r4. **ORC-310-CONTRACT-R2-GO:** r4 is filed; r2 carries the item, checks r4 against R13 by reading, and says
  whether R13 or any validator compares prefetch lists.
- **The hub, 1242472c:** CONTRACT_310 r2 accepted; Q-C310-R2-1 (a): R10's r5 adds only the allowed path
  `ci/targets/op-002.json`, no thirteenth closer message; Q-C310-R2-2 (a): the record is
  `architecture/chain-inheritance/base-tie.json`; a run of my own script is named a RUN. **ORC-310-CONTRACT-R3-GO:**
  r5 is filed; r3 maps r5 and changes nothing else.
- **The hub, 3a5b8251:** round 1 CHANGES_REQUIRED accepted, its record filed. F-C3-1 (a): the scoped item is the pinned
  base order rule.json's knownLimit waits for, so r4 names I-base-tie and base-tie.json carries its input as a passing
  vector; the l.86 limit is recorded as superseded for covered products and kept for every base tie without a pin; l.205
  corrected. F-C3-2 (a): failing vectors (a) to (e) with v3's refusal texts; the routine applies v3's steps as written.
  F-C3-3: the choice among tied base YAMLs rests on cb8c9185. F-C2-1: pathspec line 4 is closed of record; my counts ran
  with it out of force (a slip); r4 re-derives every count. The other MINORs as the reviewer proposed; F-C7-1: the
  Makefile sentence dropped.
- **The hub, 87d0b513:** slot A for round 2; Q-C310-R4-1 (a): the supersession lives in base-tie.json and in
  architecture/signature-bundle-v03-decisions.md; architecture/chain-inheritance/decisions.md stays byte-identical, so
  no pin moves. **The hub, 4b499d5b:** round 2 PASS_FOR_CONTRACT accepted, its record filed; r5 folds F-R3-1, N-R3-1
  and N-R4-1 without a new round; nothing else moves.
- **The build of r5, and its rulings:** c1 fdb52607 and c2 6cf2ce39 were built on the hub's words. **797ec1ae:** the C19
  round on c2 passed (PASS_FOR_B3); its F3, "V4" for P4 in two docstrings, is text debt and 311's head maker writes P4.
  **95444062:** B3 once; Q2, test_packet_ownership is no file at 6cf2ce39, a0941840 or c12d0134, so r5 8c's name is
  text debt. B3 ran red (R00-310-B3-RED). **5577cf92:** two contract defects; c2 is kept, never pushed.
- **The hub, 5cbe4802 (F-B3-2):** R10's repository has a task-packets/ folder holding only its HE packets; item 8 came
  from that practice and does not fit the OP line. R10 writes OP-002A r6 without it; l.10 "adds exactly 6" made 5
  (ci/targets/op-002.json stays byte-identical); l.32 "2 M and 6 A" made "2 M and 5 A". A plan-tree root is refused.
  **ORC-310-OP002A-R6-ACCEPTED:** r6 b5d638b5 (11148 B), diff f60f8115; allowedPaths 03a5015d; dossier r5 2139037a.
- **The hub, 7cc81043 (the route):** B3-DEFECTS-310 r0 accepted as the basis; F-B3-1 by O1 (O2 and O3 refused, no
  head's bytes move); the route is this r6, then one C19 round scoped to r5..r6 (cat 1), then a hub ruling; then c1,
  c1's light, dry-c2, c2, light, C19 and B3, each on its own word, tools named by digest and diff. Every new value is
  measured, never typed. R00's two unnamed RUNs are a slip; nothing is re-run. No owner ask (7fd77d28 stands; the
  owner's head approval covers r6's products).
- **The hub, ORC-310-R6-Q-RULED:** R00's correction of r0 accepted (r0 took 004's and 005's bridges from afebb72b,
  not from c2's bytes; r6's census uses c2's bytes only). Q-R6-1 (a): test_met_sector_004 and 005 do not change;
  test_met_verify_006 gains a by-name _era_packets() in 4 hunks; whether 006 takes the generic bridge is carried to
  311, decided only on a measured run. Q-R6-2 (a): r6 states the measured values as expectations; c1's light record
  quotes the measured values; c2's maker reads them from that record; a difference is a STOP to the hub.
- **The hub, 1c1c6e0e (ORC-310-CR6-ROUND3-RULED):** round 3 (r5..r6) PASS_FOR_CONTRACT accepted, its record filed
  (d6bfd45c). r7 folds F-C1-1, F-C4-1 and F-C6-1 and the NOTEs N-C1-2,
  N-C2-1, N-C3-1, N-C4-1, N-C4-2 and N-C7-1 with no new round. N-C1-1 (c3's pre-check gains the census files, 8c) is
  confirmed; N-C5-1 needs nothing; nothing else moves. Then the c1 makers and c1's light wrapper, named by digest
  and diff, and the ask for c1.
- FACTORY-CONVENTIONS a79cebe9: C14 FULL (l.45); C25 (1), R00 checks, attests and publishes (l.133-134); C17.
```

## DIST-005B's comment lines and the two facts kept

```text
- r10's comment lines hold: the revision history (r4 to r10), why the packet exists, the provisional id, the tier, the
  base of its line references (a60de413, "unchanged at 33923b92"), the closure of Q-005B-1 to 6, each naming the
  contracts line that holds its rule. The hub records R11's confirmation that no other rule is lost (10a53837).
- **Kept 1, the tier:** FULL, recorded in section 1.
- **Kept 2, an open point the hub holds:** who signs the revocation manifest is defined before the first signing.
  The published contracts[7] keeps "Who signs the revocation manifest: NOT RECORDED"; the hub's hold lived only in the
  comments: "Lane-Orchestration holds it as a point to define before the first signing" (r10 l.62-63). Recorded here
  as the hub's open point; this contract decides nothing on it.
```

## The scoped base-tie item (S-310-R13)

```text
- **The item, as ruled (e6febd1f point 1):** when every earlier YAML of a product's repository ties in the base, its
  comparator is its one named predecessor, pinned in productComparators. Written exactly: the candidates of step 2
  are more than one and all in the base (first slot -1); the product names exactly one predecessor, and it is one of
  them. Then v3's steps 4 to 6 (l.294-311) apply as written with that comparator. A tie the item does not cover (no
  named predecessor, two, or one that is not among the candidates) still refuses at step 3, as Q278-5 ruled; for a
  covered product the item replaces that refusal (F-C3-1, 3a5b8251 point 2).
- **Its record** (FULL, C14's chain readers and class rules): a fifth file,
  `architecture/chain-inheritance/base-tie.json` (Q-C310-R2-2 (a), 1242472c), holding the item's text, the rule it
  extends (rule.json at ed2a4d41, step 3), the rulings (e6febd1f, 1b1f1afc, 1242472c, and 310's decisions record), its
  first use (OP-002A at slot 310), its limits (below), and its vectors (below).
- **General, not pinned to a slot:** as ruled, the item covers any later product of a base-tied repository (the eight
  Q278-5 named, and the operator). 291's annex is pinned to slot 291 by its test; this item is not, and its record
  names its first use.
```

## The l.86 limit and the item's limits

```text
- **Q278-5's own vector, I-base-tie** (vectors.json l.718-749): repository mas-harness-runtime-plane, RUN-A and RUN-B
  both in the base, RUN-X at slot 278 naming the one predecessor RUN-A, pinned to RUN-A, its commands kept; expect
  refuse, "ambiguous comparator". That input meets every condition of the item, so under the item it passes. rule.json
  l.30 keeps the refusal "until a pinned base order is ruled (Q278-5)"; the item is that ruling (3a5b8251 point 2).
  So base-tie.json carries I-base-tie's exact input as a passing vector, and vectors.json keeps it as v3's unchanged
  judgement by check_inheritance alone; base-tie.json says so.
- **The l.86 limit** (decisions.md l.86, "R13 refuses its product (ambiguous comparator)") is recorded as superseded
  for the products the item covers and kept for a tie the item does not cover (N-R3-1, 4b499d5b point 2): a covered
  product with no pin refuses at step 4 (missing comparator pin, vector (a)), not with l.86's refusal. It is recorded
  in base-tie.json and in 310's decisions record; architecture/chain-inheritance/decisions.md stays byte-identical
  (Q-C310-R4-1 (a), 87d0b513).
- **Its limit, the choice among tied base YAMLs** (F-C3-3): base YAMLs have no slot order, so the rule cannot see
  whether a product names its repository's newest or an older, weaker YAML. That choice rests on the hub's ruling of
  each product's predecessors; for OP-002A, ORC-310-OP002A-R3-RULED cb8c9185 (predecessors ["OP-002"], read at
  a0941840). base-tie.json and 310's decisions record state this limit.
```

## The closed count (E1)

```text
- **The closed count (E1):** test_conformance_successor_checkpoint.py l.190 is measured on c2's tree once the head,
  the closer and the cascade are in place, never at c1: there every catalog-pinned closer refuses once the two
  packets are added (close_dispatch_errors requires its validate_additions to be empty), and c1's light measured 152,
  the raw list plus the refusal text (E1). On c2's live catalog the measuring step calls
  validate_conformance_successor_checkpoint's close_dispatch_errors on validate_packet_ownership's result. Expected:
  143 closed (the closer closes its own 8 retired messages and leaves the 12); the closed list equals the raw list
  less close_dispatch_errors' 8 named retired messages, in order, and its last line is not its refusal text
  (N-C7-1); c2's raw list equals c1's record (151, the 12's sha256). Where and how it is measured: Q-E1-1 (11). Its
  record quotes the measured value; the reader edit reads it from that record. A measured value that differs
  from an expectation here is a STOP to the hub, never adopted silently.
```

## The exact-pair list

The closer's list, `architecture/signature-bundle-v03-pairs.json`, has sha256
`ee40532f5bcbba08efb8dcfa4c992a94b5496df2077b9d6fb07bb81bd781b811`: 12 pairs, 11 DIST-005 x DIST-005B and
1 OP-002A x OP-007, each keyed by both packets' id and sha256. The head's authority pins the pairs record by
sha256 in newFiles. The closer, close_signature_bundle_v03_overlaps, carries no predecessor meaning
(Q-C310-3 (a)).

## Known debt

At the base `a0941840ab0b96d1e668c9413faee6e63717f568`, `validate_packet_ownership` returns 139 diagnostics on the
catalog. The dispatch chain closes all 139. They stay known debt, unchanged by this step. The two products add
exactly the 12 listed messages (151), and the closer removes exactly those 12.
