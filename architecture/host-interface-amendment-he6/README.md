# Amendment HE6 to the W01 host-interface specification

Status: **PUBLISHED as a text** with MET-034, 2026-12-25. Nothing is enforced and nothing has run on a host;
`status.json` governs. Design label `HOST-INTERFACE-DRAFT-002-HE6`.

HE6 is applied to the effective text of amendment HE5
(`architecture/host-interface-amendment-he5/HOST_INTERFACE_SPEC.md`). That text, its record and every text beneath them
stay byte-identical. HE6 installs nothing and proves no enforcement obligation: E01 to E12 stay OPEN_UNPROVEN.

**Until the later packets exist, none of this runs.** Three must come first: the record version with two parts, the
SELinux rows for the new step and for what containment reads, and the contract of containment's configuration. Item D1
says that S5a, M3a and M6 allow nothing until the first of them is published.

## Why the text changes

A run on the test host needs files that only its own boot can give: the boot part of the record, the envelope and the
capacity authorization. HE5 had no place for them, because everything on the host is sealed before the boot. It also
counted the planned restart after maintenance as an accident, which would have ended every generation before its first
run. The owner agreed to four additions, to H1, H4 and H5 on 2026-12-17 and to H2 on 2026-12-25:

- **H1:** after the seal, one step writes the signed files of this boot into memory. The gate, the observer, the broker
  and the server wait for it; the API server does not (5.2 S5a and S6, 5.5).
- **H2:** before a host's first enrolled boot, one datastore prepared off the host may be installed, and never later
  (2.2, 2.6, 5.5 M6).
- **H4:** a generation sealed before the boot is fresh for exactly the one enrolled boot that its boot part names
  (1 D3, 2.4, 5.5 M3a and M4).
- **H5:** the planned first restart does not count as an unplanned reboot (5.5 M2a).

HE6 also brings the text in line with files that were adopted later, and it carries two answers of the owner.

## Files

| File | What it is |
|---|---|
| `HOST_INTERFACE_SPEC.md` | the effective text: HE5's with the 29 items applied, and section 15 |
| `amendment.json` | the record, form v3: every item with its old words, new words and source; the 35 endpoint rules; the steps; the two superseded clauses; seven residuals; nine obligations |
| `status.json` | the states |
| `scripts/host_interface_amendment_v5.py` | the model: builds the text from HE5's bytes and the record, and takes it back |
| `scripts/validate_host_interface_he6.py` | the checker |
| `tests/test_host_interface_he6.py` | its test |

The record has a new form because HE5's model lets an item touch section 5.4 only and knows two kinds. Form v3 has four,
and each names its source in a closed way:

| Kind | Items | The source |
|---|---|---|
| AGREED | H1a, H1b, H1c, H2a to H2d, H4a to H4d, H5, C2; D1 | the owner's decision of 2026-12-17, for H2 that of 2026-12-25: its date, the sha256 of the answer's file, its point, if it has one. The basis says where a sentence only explains the rule or follows from it, so that the text does not claim more agreement than there was. D1 defines the words the rules need and rests on two rulings of the lane |
| ALIGNED | A1, A2, A3, A4a, A4b, A4c, A5, R1, D2, D2a | an adopted file with its sha256, and the exact words that decided the point |
| ANSWERED | W1, Q3a | the owner's answer: its date, the sha256 of the answer's file, its point, if it has one |
| EDITORIAL | E1, E2, C1 | nothing else |

The rulings and answers themselves are local files and are not published.

## Changes in plain words

| Item | Where | What changes |
|---|---|---|
| H1a, H1b, H1c | 5.2, 5.5 | the new step S5a, who waits for it, and which files it may write: the boot part, the envelope and the capacity authorization, each signed, each written once |
| H2a to H2d | 2.2, 2.6, 5.5 | M6: one prepared datastore, checked and pinned by digest, only before the first enrolled boot |
| H4a to H4d | 1, 2.4, 5.5 | M3a: one boot for a generation; what that means for a policy write |
| H5 | 5.5 | M2a: the first restart into the enrolled entry is planned |
| D1 | 4.1 | the words "stable part", "boot part" and "drop folder" |
| D2, D2a | 5.2 | the policy digest is taken from the kernel's own image, by the readiness text's rule, and only after S4's commit |
| A1 | 5.2 S3 | containment measures fs-verity before its call filter is installed, and enables it nowhere |
| A2, A3 | 5.2 S4, S5 | both switches in one commit; the fixed settings are checked before it |
| A4a, A4b, A4c | 5.1, 5.3 | containment relabels nothing; the policy's path rules give the labels |
| A5 | 5.3 | the worker's bounding set may be any subset of the broker's (owner decision D5) |
| R1 | 5.1 | what the seven programs of each role admit; one enrolled boot serves one run |
| W1 | 5.3 | the policy writer's bounding set may be any set, so that a root login can start it |
| Q3a | 5.2 S3 | containment reads one signed configuration: addresses, limits and the list of the enrolled files |
| C1, C2 | 9 | counterexamples 29 to 31 |
| E1, E2 | title, head | they name HE6 |

## What the checker asks for

`check(read)` refuses unless:

1. HE5's text and record and the six adopted files have their published sha256;
2. the record is closed: 29 items in a fixed order, each with its kind, its section and its source, each old text
   exactly once in HE5, no two overlapping. A number is checked by its type first, so `true` and `1.0` are refused;
3. HE5's bytes, the items and section 15, which is rendered from the record, give the published bytes, and taking the
   items back gives HE5's bytes;
4. every item lies in the section, step or table row it names, and nothing outside the items differs but section 15;
5. the steps are exactly S1 to S5, S5a, S6 and M1, M2, M2a, M3, M3a, M4, M5, M6;
6. the 20 cells of the table in 5.1 say what the record's 35 rules say, one for each role and hook, and none allows UDP;
7. the words behind each ALIGNED item and the two superseded clauses stand in their files;
8. no mark of an open point is left in the four files of this folder, and the status claims no enforcement.

## Superseded clauses

Both files stay byte-identical; HE6 governs, and the next version of each adopts it.

- `architecture/seccomp-allowlists-v5/allowlists.json`: "S3: enable fs-verity on artifacts" (A1). The ioctl rule of that
  row is unused from now on.
- `architecture/selinux-matrix-v4/README.md`: "issuance and datastore restore" (H2d). The prepared datastore of M6 is
  the only one that may be installed, and only before the host's first enrolled boot.

## What stays open

The seven residuals stand in section 15 of the text with their follow-ups. Three of them name what no check on the host
can see: that only one boot part is ever signed for a stable part, that no second datastore is prepared for a host, and
that containment's configuration fits the run's record. The signer answers for all three, and HE-008 has to show it.
