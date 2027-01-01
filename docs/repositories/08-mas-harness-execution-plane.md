# Repository Plan: `mas-harness-execution-plane`

## Current research-led implementation direction — MET-ADOPT-002

[Harness / paper / upstream repository map](../alpha-2/HARNESS_PAPER_REPOSITORY_MAP.md)
is the current reuse-first planning amendment. It covers all16 canonical harnesses
and preserves the four planes and13 repository owners. Catalog:166 packet specifications;
all165 predecessor YAML remain byte-immutable. Proposed provider-adoption work is
non-dispatchable until exact successor packets, contracts and offline locks are published.
Require **at least one qualified baseline for every released harness capability** at the first enterprise release.
META source publication is not OSS provider implementation or qualification.
Alpha2 ONGOING: MET-ADOPT-002 ONGOING; CONF-FIX-007 PAUSED_RESEARCH_AMENDMENT.
CONF-LIVE-004 WAITING_PREDECESSOR_CORRECTION; completion C1-C7 and all independent
source gates remain mandatory. No native/tenant promotion or budget reset; effort NOT_DUE.

Repository R08 retains its existing accountable ownership. Planned owner packets: `EXEC-PROTO-ADOPT-001` (H9), `EXEC-TEMPORAL-001` (H10), `EXEC-SANDBOX-ADOPT-001` (H11), `EXEC-ML-ADOPT-001` (H12).
No new repository, source import or cross-repository implementation is authorized here.

## Retained implementation specifications and historical checkpoints

## Current adoption roadmap — MET-ADOPT-001

[Product/provider and multi-repository policy](../alpha-2/PROVIDER_ADOPTION_ROADMAP.md) is the current planning amendment.
Catalog:156 executable packet specifications (155 retained plus this meta packet);
seven extension backlog specifications remain non-dispatchable pending exact
packet/path/argv and accepted predecessor release-lock publication.
Require **at least one qualified baseline for every released harness capability** at the first enterprise release.
Alpha2 remains ONGOING. CONF-LIVE-003 draft is incomplete; native Linux is
NOT_RUN_ENV_UNAVAILABLE. Source, CI, merge, artifact and tenant acceptance differ.
The linked ownership table and machine ledger are normative for provider work;
existing public schemas, service ownership and prerequisite gates remain intact.

## Retained plan and historical publication checkpoints

## Purpose and boundaries

This repository owns four independently selectable harnesses: `execution.protocol-interoperability`, `execution.orchestration`, `execution.tool-skill-sandbox`, and `execution.ml-decision`. It implements protocol translation, durable tasks/checkpoints, governed tool plans/receipts, isolated execution, and deterministic ML/optimization decisions.

Non-goals:

- No tenant setup UI, model hosting, retrieval/index ownership, policy authoring, evidence acceptance, cluster reconciliation, or arbitrary code execution without an approved isolation provider.
- A protocol adapter never grants authority; every tool/agent call still passes trust policy and identity checks.
- Multi-agent execution is not the default; deterministic workflow, then one agent, then multiple agents only with explicit measured benefit.

## Repository structure and exact tree

This tree projects the current task-packet `allowedPaths`. Directory entries do not authorize edits beyond the packet executed in a coding run.

```text
mas-harness-execution-plane/
├── .github/workflows/verify.yml
├── .gitignore
├── AGENTS.md
├── CONTRIBUTING.md
├── LICENSE
├── NOTICE
├── README.md
├── SECURITY.md
├── PORTING.yaml
├── Makefile
├── pyproject.toml
├── uv.lock
├── ci/
├── contract-mocks/
├── src/planeon_execution/
│   ├── common/
│   ├── protocol/
│   ├── orchestration/
│   ├── tools/
│   ├── sandbox/{capabilities.py}
│   └── decision/
├── services/
│   ├── protocol-gateway/
│   ├── orchestration-api/
│   ├── orchestration-worker/
│   ├── tool-broker/
│   └── decision-service/
├── migrations/
│   ├── protocol/
│   ├── orchestration/
│   ├── tools/
│   └── decision/
├── providers/{gvisor,kata,kubernetes-job,onnxruntime,ortools,scikit-learn,wasmtime}/
├── deploy/helm/
│   ├── protocol-gateway/
│   ├── orchestration-api/
│   ├── orchestration-worker/
│   ├── tool-broker/
│   ├── sandbox/
│   └── decision-service/
├── fixtures/{decision,failures,orchestration,protocol,sandbox,sandbox-native,tools}/
├── scripts/run_failure_campaign.py
├── docs/
│   ├── native-sandbox.md
│   └── runbooks/
├── adoption/
│   └── temporal/{PROVIDER.json,SBOM.cdx.json,NOTICE.md}
└── tests/{adoption,airgap,common,decision,orchestration,protocol,resilience,sandbox,sandbox-native,security,tools}/
```

## Deployables and toolchain

- Python 3.12.14, FastAPI, Pydantic v2, psycopg 3, jsonschema, cryptography, HTTPX, OpenTelemetry, MCP SDK compatible with 2026-07-28 plus 2025-11-25, and A2A v1; exact versions frozen in `uv.lock`.
- Deployables: `protocol-gateway`, `orchestration-api`, `orchestration-worker`, `tool-broker`, ephemeral `sandbox-runner` Jobs, and `decision-service`.
- Of these, `protocol-gateway` and `tool-broker` are Go 1.26.7 with OpenTelemetry, not Python ([ADR 0012](../adr/0012-hot-path-language.md)); `protocol-gateway` keeps the protocol revisions MCP 2026-07-28 plus 2025-11-25 and A2A v1. Their packets choose the Go libraries (those for MCP and A2A: `EXEC-PROTO-ADOPT-001`), with exact versions frozen in each service's own `go.mod` and `go.sum`, and the build generates the internal contract bindings from the pinned `mas-harness-contracts` snapshot.
- Baseline durable executor uses PostgreSQL leases/outbox. Temporal is a separate optional provider module; it cannot change public task semantics, and it is selectable only with a catalog record, a repository packet and conformance evidence.
- Sandbox providers: restricted Kubernetes Jobs for trusted actions, Wasmtime for untrusted WASM, gVisor/Kata for untrusted native code. Missing required provider makes compilation fail.

## Owned APIs, events, and stores

```text
/runtime/v1/tasks
/runtime/v1/tasks/{id}
/runtime/v1/tasks/{id}/cancel
/runtime/v1/tasks/{id}/input
/runtime/v1/tools
/runtime/v1/tools/{id}:plan
/runtime/v1/tools/{id}:execute
/runtime/v1/decisions
/runtime/v1/decisions/{id}
/mcp
/.well-known/agent-card.json
```

Task states use canonical A2A values; internal compensation is represented as task metadata plus tool execution states. Long mutations return operations/task IDs. Input/resume and cancel are idempotent. Tool executions require a plan digest, policy decision, approval where required, scoped credential reference, idempotency key, and receipt.

Owned PostgreSQL schemas/tables:

- `protocol`: capability registry/cache, negotiated versions, inbox/outbox.
- `orchestration`: task, task_event, checkpoint, lease, pending_input, retry, budget, idempotency.
- `tools`: tool_catalog, action_plan, authorization, execution, receipt, compensation, outcome_review.
- `decision`: model/artifact reference, request, result, feature/provenance references.

Emits task, approval request, tool plan/execution/receipt, compensation, protocol negotiation, decision, and evidence events. Consumes route/context references, approvals, policy decisions, model responses, and bundle revocations.

## Task-command ownership

The bootstrap packet is the sole current owner of `Makefile` and installs the
closed `ci/run_make_target.py` direct-argv dispatcher. Each later Make-using
packet owns only `ci/targets/<lowercase-packet-id>.json`, which registers its
exact targets, closed variable values, and packet-local handlers. The dispatcher
validates descriptors and executes every applicable handler cumulatively in
lexical packet order; missing, ambiguous, duplicate, undeclared-variable, or
shell-based handlers fail closed. Later packets never edit `Makefile`. The only
exception is the generic `campaign`, `evidence-verify`, and
`acceptance-package` dispatch owned and tested by `CONF-001` for conformance
campaign packets.

The same bootstrap packet is the only current owner of `PORTING.yaml` and
seeds a closed `NO_AUTHORIZATION` ledger. Reference/discovery-only packets cannot
edit it; a future copy transaction requires a revised `PORT_CANDIDATE` packet.

## Dependencies

- Upstream: contracts, SDK, trust APIs, knowledge APIs, model API, PostgreSQL, Kubernetes API only for sandbox controller, OTel.
- Downstream: runtime gateways, external MCP/A2A clients/agents, conformance labs.
- OPA/trust loss fails closed for delegation/tools/state mutation. PostgreSQL loss rejects state changes. Model/knowledge failures follow task retry policy without losing checkpoint authority.

## Warm-source mapping

Public source provenance is recorded only in `architecture/reuse-map.yaml`, `architecture/reuse-path-index.yaml`, and packet `sourceReuse` entries. Non-public planning inputs have already been distilled into independent public contracts and acceptance criteria; their repository names, commits, paths, and object IDs are deliberately omitted. They are not mounted or required during implementation. No source is copy-authorized.

## PR packets

1. `EXEC-001-foundation`: common kernel, DB roles/RLS, outbox/inbox, task/event contracts, images, and state-model tests.
2. `EXEC-PROT-001`: stateless MCP, compatibility adapter, A2A v1, OpenAPI/AsyncAPI adapters, capability negotiation, auth propagation, and denial tests.
3. `EXEC-ORCH-001`: PostgreSQL tasks, leases, checkpoints, retries, input/resume/cancel, budgets, deterministic/one-agent selection, and crash recovery.
4. `EXEC-TOOL-001`: catalog, side-effect classification, plans, policy/approval, scoped credentials, receipts, idempotency, `OUTCOME_UNKNOWN`, and compensation.
5. `EXEC-SBX-001`: restricted Job and Wasmtime providers, profiles, default-deny network, resource/time limits, cleanup, and escape tests.
6. `EXEC-SBX-002`: gVisor/Kata provider manifests/capability probes; unavailable environment yields explicit non-certification.
7. `EXEC-ML-001`: scikit-learn/ONNX/OR-Tools adapters, signed artifact/provenance input, deterministic result, and evidence.
8. `EXEC-002-resilience`: duplicate/out-of-order events, crashes around commits/receipts, dependency outages, multi-tenant isolation, and air-gap campaign.
9. `PLANE-BOOTSTRAP-R08-health-shell`: Bootstrap R08 mas-harness-execution-plane as a health-only shell over its empty initial commit (owner PA-D1 (D1a), the KN-001 pattern): exact CPython 3.12.14, standard library only, one health module with its unittest, and harness-onion's four offline transport files at verifier bundle v9's pins; no image, database, deployment, hosted workflow, model server, Makefile, porting ledger or runtime code (published by MET-009). It precedes EXEC-001 by harness-onion's plane-shell ordering annex and is verifiable only once the owner installs verifier bundle v9.
10. `EXEC-TEMPORAL-PINS-001-provider-dossier`: G1 and G2 for H10's optional Temporal provider (ADR 0011 decision 2): an upstream dossier (provider record, CycloneDX SBOM of the pinned Linux AMD64 closure, licence and notice review) for the upstream server release binary (owner OQ-3) and the Python SDK closure for CPython 3.12 on manylinux x86_64 (abi3 wheels built for cp311 and cp310, and pure-Python wheels), with a stdlib consistency test. No runtime code, no dependency in pyproject.toml, no provider module and nothing selectable; the PostgreSQL executor stays H10's baseline and single side-effect authority. Published by MET-012 at slot 294 (K = 3); it follows PLANE-BOOTSTRAP-R08 by harness-onion's plane-shell ordering annex.
11. `EXEC-ML-ADOPT-PINS-001-provider-dossiers`: G1 and G2 for H12's baseline upstreams (owner OW-D3): upstream dossiers (provider records, CycloneDX SBOMs of the pinned CPython 3.12 manylinux x86_64 closures, licence and notice reviews) for scikit-learn (planeon.sklearn) and ONNX Runtime (planeon.onnx), plus the safe artifact-format record (owner OQ-5), with a stdlib consistency test. No runtime code, no dependency in pyproject.toml, nothing selectable; the provider modules and adapters stay EXEC-ML-001's. Published by MET-015 at slot 297 (K = 1); it follows PLANE-BOOTSTRAP-R08 by harness-onion's plane-shell ordering annex and EXEC-TEMPORAL-PINS-001, its predecessors.
12. `EXEC-ORCH-PG-001-task-service`: over EXEC-ML-ADOPT-PINS-001, the first task service over PostgreSQL: a caller submits one task, a worker runs its steps, stores them and goes on after a crash, and one kind of step answers a question from the knowledge service's passages with the model service, and shows nothing without the knowledge service's last check. It is for one organization. Mutual TLS, the signed permission before each step, the proof of the person by a token and the database's full role check are not in it; each must come before a release. The official check proves nothing about the store, a crash, a port or TLS. It shares paths with EXEC-001, EXEC-002 and EXEC-ORCH-001, which are not built; the shared paths are closed by name.

## Testing, verification, and acceptance

The `EXEC-001` bootstrap packet declares
`prefetchCommands: [["make","prefetch"]]` and ordered
`offlineAcceptanceCommands:
[["make","state-model"],["make","security"]]`.
Later packets add lint, type, coverage, parity, contract, local integration,
sandbox, zero-bill, and reproducibility checks as direct argv arrays. The
executor supplies the hash-pinned packet through `HARNESS_TASK_PACKET` and
invokes only `offlineExecution.wrapperArgv: ["./ci/verify-offline.sh"]` for the
complete ordered list.

Acceptance: a read-only task retrieves cited context and uses a local model; a write action pauses for approval, resumes exactly once, records a signed receipt, and compensates when supported. Crashes at every state/receipt boundary recover without double side effect. Cross-tenant task/tool access, unauthorized protocol capability, sandbox escape, undeclared egress, and unbounded loops are denied.

## Release and rollback

- Each harness/provider image has its own digest and compatibility range. Task public semantics do not vary by orchestration provider.
- Workers use rolling, lease-aware shutdown. Upgrade must read the previous release's checkpoints/receipts.
- Rollback selects previous images; DB is expand/contract. Running tasks stay on their admitted workflow/module revision. No destructive rollback or automatic retry of `OUTCOME_UNKNOWN`.

## Zero-bill rules

- No managed workflow/queue/sandbox/optimization service, hosted agent, or remote code executor.
- Baseline PostgreSQL, local Kubernetes Jobs, Wasmtime, scikit-learn, ONNX Runtime, and OR-Tools are open-source/local. Optional providers are bundled only when license/platform checks pass.
- Self-hosted offline CI only; no cloud runners, scheduled agents, GitHub storage/Packages, API keys, public callbacks, or external telemetry.

## Early Linux implementation gate

EXEC-001 retains all original prerequisites and adds CONF-LINUX-001. Require
fresh native Linux AMD64 baseline PASS before runtime coding. Build Linux-native
workers and dependencies from pinned local inputs; prove process lifecycle,
restart/replay, tenant isolation and denied undeclared egress for each deployed
artifact. Later sandbox/agent tooling must not inherit workstation or raw
container-control privileges.

Detailed steps, cases, evidence bindings and rollback:
[Linux readiness](../alpha-2/LINUX_READINESS.md). Full Alpha-4 enterprise
certification and tenant acceptance remain independent.
