# ADR 0012: The language of the four request-path services

Status: Accepted (owner LANG-DECISION, 2026-12-23). It decides LANG-HOTPATH-DECISION-001 for `ai-gateway`,
`experience-gateway`, `protocol-gateway` and `tool-broker`, and for no other deployable.
Owner: Harness-Engineering (R00). Packet: `MET-032`.

## Context

ADR 0010 left four deployables pending: their plans said Python, and the owner's language policy (LANG-D2) makes Go
the default for gateways, protocol mediation and tool dispatch. On 2026-11-20 the owner asked for a measurement before
the decision (LANG-D3). None of the four services existed, so two skeletons, one for single calls and one for streams,
were written in each language and run at seven reference points on Linux, each held to 2 vCPU and 2 GiB. The rule for
reading the results was fixed before the run.

## Decision

1. **Go is recorded for all four services.** In the words of the decision paper:

   > Go remains the owner's default for all four services. The skeleton comparison gave Go 28 passes, three fails and
   > six open lines of 37. Two of the six were passes that a later reading withdrew, both at the experience-gateway:
   > Go's skeleton closed a resumed stream that Python's held, and the memory trial held a tenth or less of the frames
   > its line means. No service met its complete budget, so none is confirmed. No Python configuration qualifies for an
   > exception. Three services were compared. At the tool-broker Python gave no result, and Go is the standing default
   > there without a comparison.

2. **Nine lines are named, and each becomes a test at its service** (the table below). None of them is waived.
3. **There is no Python exception,** so this record holds no exception row.
4. **A skeleton is not the service.** The nine lines are settled at the gates below.

## The comparison

| Service | Lines | Go: pass | Go: fail | Go: open | Python |
|---|---|---|---|---|---|
| `ai-gateway` | 11 | 8 | 3 | 0 | fails 3 or 4 lines, by configuration |
| `experience-gateway` | 12 | 9 | 0 | 3 | fails B11, its cold start, in both configurations |
| `protocol-gateway` | 7 | 5 | 0 | 2 | fails 2 lines |
| `tool-broker` | 7 | 6 | 0 | 1 | no valid trial: no comparison took place |
| all | 37 | 28 | 3 | 6 | qualifies for an exception nowhere |

An open line is neither a pass nor a fail. Python ran in two configurations, with one worker and with two; its soak ran
with two only.
Not established: the cause of Python's transport errors at the two single-call points where it has no valid trial, and
why the overload line fails in every configuration.

## The nine lines

R05 is `mas-harness-runtime-plane`, R08 is `mas-harness-execution-plane`, and the lab is the reference lab that ran
the comparison.

| Line | What it asks | State | Owner | Gate |
|---|---|---|---|---|
| A7 | `ai-gateway`: a request over the limit is refused in time, at p99 | fail, in every configuration | R05 proposes, the owner decides | the budget, before `RUN-GW-001` or its successor |
| A10 | `ai-gateway`: memory for each open stream | fail, in every configuration | R05 proposes, the owner decides | the budget, before `RUN-GW-002` or its successor |
| A11 | `ai-gateway`: memory growth over a 60-minute soak | Go fails, Python passes | R05 with the lab | the cause, before `RUN-GW-002` or its successor; the proof, in that packet's soak |
| B7 | `experience-gateway`: a stalled stream is closed and can resume | open: pass withdrawn | R05 with the lab | `RUN-EXP-001` or its successor |
| B9 | `experience-gateway`: memory under load | open: pass withdrawn | R05 with the lab | `RUN-EXP-001` or its successor, with the replay buffers filled |
| B10 | `experience-gateway`: memory growth over a 60-minute soak | open: not measured | R05 with the lab | `RUN-EXP-001` or its successor |
| PG-T1 | `protocol-gateway`: sustained calls within a CPU ceiling | open | R08 | `EXEC-PROT-001` or its successor |
| PG-R1 | `protocol-gateway`: memory at its load points | open | R08 | `EXEC-PROT-001` or its successor |
| TB-T1 | `tool-broker`: sustained executions within a CPU ceiling | open: not measured | R08 | a run on the built image beside `EXEC-TOOL-001` or its successor, with the lab, before the service is accepted |

- **B7.** Go's skeleton closed the resumed stream again in 5 of 5 sessions; Python's held in 10 of 10. The likely cause
  is an order of two steps in this skeleton; it is not shown to be a property of Go. The test at the service reads how
  the resumed stream ended, with the buffer still full.
- **B9.** The trial held about 11 MiB of frames where the line means 110 to 308. Python's pass has the same weakness.
- **Two notes ride with the lines.** At the `protocol-gateway`'s call overhead (PG-L1, a pass), the time to send the
  request body is hidden by the method. The `experience-gateway`'s cancel line (B5, a pass) shows a round trip, not the
  cancel of running work.

**Budgets.** The lines are read against starting values that the owner approved on 2026-11-20 (LANG-D3). This record
sets no number and names the lines without their limits. SLO-MODEL-001's objective register does not exist yet. It will
hold the limits in public, each UNSPECIFIED until it is measured on the real service (SLO-D1).

## A later exception

No exception exists today. A later one is a decision of its own and needs all of these:
- Python passes every measured line of that service, and its saturation point is at least half of Go's (LANG-D5);
- the service's repository writes an exception paper that names the ecosystem or engineering-cost reason;
- the owner decides, and ADR 0010's exceptions table takes the row, with its owner, evidence and review trigger.
A comparison alone never chooses Python.

## Already decided, and only recorded here

Nothing in this section is decided anew.

**Responsibility boundaries (LANG-D3).**
- `ai-gateway`: admission (token check, signed route resolution, capability check), the budget reservation call at the
  route's ceiling, and the short-window limits. It is a thin integration at the upstream's extension points and builds
  no second general-purpose proxy. Model adapters stay in `inference-api` (R06), and prompt and guardrail processing
  in `guardrail-service` (R09).
- `experience-gateway`: sessions, the event stream with replay from a durable cursor, cancellation, backpressure and
  approval presentation. It is never a tool authority.
- `protocol-gateway`: endpoint registry lookup, capability projection, transport handling for MCP and A2A (the OpenAPI
  and AsyncAPI adapters of its packet stand), auth brokering, message validation, tenant and correlation propagation,
  cancellation and timeout mapping, and its inbox and outbox. It grants no authority, executes no tool and is not a
  second policy or routing authority.
- `tool-broker`: registry lookup, schema validation, side-effect classification, plan and authorization records, scoped
  credential references, idempotency, signed receipts, compensation and the review of unknown outcomes. Policy is
  `policy-decision`'s, approvals are `governance-service`'s, isolation is `sandbox-runner`'s.
- No deployable is added.

**The authority table of `runtime.ai-gateway` (TECH-D1, refined by ROUTE-D1, STORE-D1 and LANG-D3).**

| Concern | One authority | Decision |
|---|---|---|
| network proxying and connection management | Envoy and Agent Router | TECH-D1 |
| tenant authorization | the trust plane (`policy-decision`) | TECH-D1 |
| budget reservation and accounting; committed budgets | `usage-ledger` | TECH-D1, STORE-D1 |
| signed logical route activation | the platform's gateway policy | TECH-D1 |
| backend traffic: connections, retries, failover between `inference-api` replicas, inside the approved routes | Agent Router | TECH-D1, ROUTE-D1 |
| model selection: model, serving configuration, reasoning budget | `inference-api`'s resolver (MODEL-ROUTING-001) | ROUTE-D1 |
| agent task admission | `orchestration-api` | TECH-D1 |
| context assembly | `orchestration-worker` | TECH-D1 |
| short-window limits (requests and tokens per window) and the per-route concurrency limit | the first-party `ai-gateway` layer; Agent Router keeps connection-level protection only | LANG-D3 (OQ-L3) |

An upstream's ability to reach hosted providers never implies permission (TECH-D1).

**Reference points (LANG-D3, OQ-L4).** The load points are per-replica reference points, not capacity promises.

## The libraries for MCP and A2A (H9): facts, no selection

H9's planned baselines are the two Python libraries. With Go recorded for `protocol-gateway`, the public pages of the Go
libraries were read once, on 2026-12-23, with the owner's approval.

| Repository | Commit read | Licence tag | Latest release | Protocol named |
|---|---|---|---|---|
| `modelcontextprotocol/go-sdk` | `efaaa89e081427590ed1b6bb085666495a83c148` | NOASSERTION | v1.9.1, 2026-12-07 | MCP 2026-07-28 |
| `a2aproject/a2a-go` | `1f826801fc882c45a65dc83cc4f0e1253dfb8206` | Apache-2.0 | v2.9.0, 2026-11-17 | A2A 1.0 |
| `modelcontextprotocol/python-sdk` | `528341bdd3b0a60b68823050865b18243e6c49ac` | MIT | v2.4.1, 2026-12-21 | MCP 2026-07-28 |
| `a2aproject/a2a-python` | `b0a9bde5d50840d72147b729830fc09628fb84a7` | Apache-2.0 | v1.4.1, 2026-12-08 | A2A 1.0 |

Official Go libraries for MCP and for A2A exist, are kept up (both were pushed to on 2026-12-22), and name the same
protocol revisions as the planned Python ones. No pin, no selection and no adoption follows from this: that stays with
EXEC-PROTO-ADOPT-001, and H9's planning target does not change here. Open for that packet:
- the MCP Go library's licence is mixed: Apache-2.0, some older parts MIT, documentation CC-BY-4.0;
- `a2a-go`'s `go.mod` also requires its own older module;
- README and `go.mod` were read at the head commit, not at the release.

## Consequences

- Plans 05 and 08 state Go 1.26.7 for the four services. ADR 0010's register and tables follow (its amendment 2).
- Each service's own packet chooses its Go libraries (those for MCP and A2A: `EXEC-PROTO-ADOPT-001`), with exact
  versions frozen in each service's own `go.mod` and `go.sum`. This record names none.
- A Go service generates its internal contract bindings in its own build, from the pinned `mas-harness-contracts`
  snapshot, without waiting for SDK-GO-CLIENT-001. This is an earlier owner decision (LANG-D2, 2026-10-25).
- Protocol contracts, vectors and campaigns are the same whatever the language (ADR 0010, LANG-D2 (g)).
- Published packets that were planned for Python (`RUN-001`, `EXEC-001`, `EXEC-PROT-001`) are not changed here; any
  successor is its lane's work. No published packet names the tests of the nine lines today: the packet or run that
  carries a gate must name them.
- Nothing is implemented here. The health-only bootstrap shells stay as they are and fix no language.

## Review triggers

- a named line's result at its gate that the lane cannot bring inside its budget;
- a lane's exception paper;
- EXEC-PROTO-ADOPT-001's choice of the protocol libraries.
