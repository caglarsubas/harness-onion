# Linux release condition

Status: a rule of order, not Linux execution evidence. No Linux PASS is
recorded. It is the reviewed successor of one section of
[LINUX_READINESS.md](LINUX_READINESS.md), "Fail-closed runtime coding gate",
lines 27 to 34. That file keeps its published bytes, sha256
`ce9c3dfbc7265735b5f41874c82d18b64260f6e3f8f44e623c6b623dbf9bf171`, because
later authorities bind them. Every other line of it stands, read as the list
below says.

## The rule

Before the release of CTRL-INTEGRATE-001, MODEL-001, EXEC-001 or RUN-001,
require both merged source prerequisites and independently verified
CONF-LINUX-001 native Linux AMD64 PASS. Dispatch, coding and merge of these four
packets no longer wait for that PASS. Their other prerequisites stay as they are.

The same holds for a published packet that takes the place of one of the four
and names CONF-LINUX-001 as a predecessor, and for the packets that wait for
CONF-LINUX-001 only through one of these.

A test installation without real tenant data is no release.

For CONF-LINUX-001 as a predecessor this is the general rule of
[task-packet.schema.json](../../schemas/task-packet.schema.json): merged source
and passing offline evidence are required, and NOT_RUN_ENV_UNAVAILABLE can
unblock later coding but never satisfies a release or production gate.

## What a result proves

A result counts as proven on Linux only after its own Linux run. Every public
text says so. Code that is written or merged before that run carries no Linux
claim, whatever its tests on another system show.

- The early PASS covers only the pinned baseline that it tested. Each later
  artifact earns its own Linux evidence.
- A PASS is current only within 168 hours of observation and against the exact
  tested inputs. The PASS for a release must be current on the day of that release.
- CONF-A2-001 keeps CONF-LINUX-001 among its inherited predecessors.
- Missing Linux capacity stays NOT_RUN_ENV_UNAVAILABLE. It is never a PASS.

## Published sentences to read with this page

These texts keep their bytes. Where they ask for the native Linux PASS before
runtime dispatch, coding or implementation, read "before the release":

- LINUX_READINESS.md, the table under "Ordered work and gates";
- LINUX_READINESS_REPAIRS.md, the table under "Ordered, single-packet work": the
  rows of CTRL-INTEGRATE-001 and of MODEL-001, EXEC-001 and RUN-001, and its
  section on acceptance, limitations and rollback;
- the expectedEvidence of CONF-LINUX-001, CTRL-INTEGRATE-001, MODEL-001,
  EXEC-001 and RUN-001, and the MET-LINUX-001 deliverable on the early gate;
- task-packets/README.md, "Early Linux runtime coding gate";
- the repository plans 04, 05, 06, 08 and 12, "Early Linux implementation gate";
- READINESS_INDEX.md, "Early Linux readiness publication"; DEVELOPMENT_STATUS.md
  and MASTER_DEVELOPMENT_PLAN.md, wherever they name the fresh Linux gate;
- TRUSTED_LIVE_CAMPAIGN_RUNNER_CONTRACT.md, "Early Linux evidence subset", and
  ADR 0004, "Approved early Linux amendment";
- MODEL_PREREQUISITES.md, "Linux release prerequisite"; READINESS_REPAIRS.md and
  LINUX_TEST_OWNERSHIP_REPAIR.md, wherever they name the runtime-coding gate.

The list holds what was found by January 1, 2027. The rule above counts for a
published sentence of the same kind that is not on it.

scripts/validate_linux_readiness.py still requires these packets to name
CONF-LINUX-001 and to keep their published sentence. That check binds the texts
and the order of the release; it does not hold back coding.

## What this page does not do

It gives no Linux PASS, capacity, spend, credential, installation, push, merge
or release. It changes no contract, test, evidence binding or signing authority.
