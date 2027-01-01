# Repository Plan: `mas-harness-trust-plane`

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

Repository R09 retains its existing accountable ownership. Planned owner packets: `TRUST-SAFE-ADOPT-001` (H13), `TRUST-GOV-ADOPT-001` (H14), `TRUST-OBS-ADOPT-001` (H15), `TRUST-EVAL-ADOPT-001` (H16).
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

This repository owns four independently selectable trust/lifecycle harnesses: `trust.security-safety`, `trust.governance-agentops`, `trust.observability-finops`, and `trust.evaluation-assurance`. It provides policy decisions, guardrails, approvals/waivers, module/agent registry and promotion, evidence status, bounded evaluations, usage accounting, and local observability configuration.

Non-goals:

- No identity provider implementation in core, model serving, orchestration, retrieval, setup portal, Kubernetes apply, billing/payment, or claim that telemetry alone is certification.
- Security/guardrails, governance/oversight, AgentOps, observability/usage, and evaluation/evidence remain independently selectable sub-capabilities.
- LLM-as-judge is optional and local; deterministic evaluation is always available.

## Repository structure and exact tree

This tree projects the current task-packet `allowedPaths`. Directory entries do not authorize edits beyond the packet executed in a coding run.

```text
mas-harness-trust-plane/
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
├── src/planeon_trust/
│   ├── common/
│   ├── evaluation/
│   ├── governance/
│   ├── guardrails/
│   ├── registry/
│   └── usage/
├── services/
│   ├── policy-decision/
│   ├── guardrail-service/
│   ├── governance-service/
│   ├── registry-service/
│   ├── evidence-service/
│   └── {assurance-worker,usage-ledger}/
├── migrations/{policy,guardrails,governance,registry,evidence,evaluation,usage}/
├── modules/{otel-collector,prometheus,jaeger}/
├── deploy/helm/{policy-decision,guardrail-service,governance-service,registry-service,evidence-service,assurance-worker,usage-ledger}/
├── fixtures/{attacks,evidence,evaluation,governance,guardrails,policy,registry,usage}/
├── scripts/run_failure_campaign.py
├── docs/runbooks/
├── adoption/{opa,presidio-analyzer}/{PROVIDER.json,SBOM.cdx.json,NOTICE.md}
└── tests/{airgap,evidence,evaluation,foundation,governance,guardrails,observability,registry,resilience,security}/
```

## Deployables and toolchain

- The repository target stack is Python 3.12.14, FastAPI, Pydantic v2,
  psycopg 3, cryptography, HTTPX, OpenTelemetry, jsonschema, and pytest; every
  admitted dependency must be exact and frozen in `uv.lock`.
- `TRUST-001` deliberately starts with a dependency-minimal ASGI service core
  and the exact offline closure `planeon-harness-sdk==0.1.0`,
  `cryptography==49.0.0`, `cffi==2.1.0`, and `pycparser==3.0`. FastAPI,
  Pydantic, HTTPX, psycopg, OpenTelemetry, an OPA binary, and a PostgreSQL
  server are not silently pulled into the bootstrap packet. Later packets must
  admit their exact local wheel/image closure and add live integration evidence
  without weakening the same core contracts.
- Deployables: `policy-decision` with OPA, `guardrail-service`, `governance-service`, `registry-service`, `evidence-service`, `assurance-worker`, and `usage-ledger`. OTel Collector/Prometheus/Jaeger are upstream pinned images/config modules, not reimplemented.
- Baseline identity uses tenant-supplied OIDC/Keycloak. OpenBao and SPIRE are optional modules.

## Owned APIs, events, and stores

```text
/trust/v1/policy:decide
/trust/v1/guardrails:evaluate
/trust/v1/approvals
/trust/v1/approvals/{id}/decision
/trust/v1/waivers
/trust/v1/registry/modules
/trust/v1/registry/agents
/trust/v1/releases
/trust/v1/promotions
/trust/v1/evidence
/trust/v1/evidence/{id}
/trust/v1/assurance/campaigns
/trust/v1/usage
/trust/v1/budgets
```

Owned PostgreSQL schemas/tables:

- `policy`: signed bundle metadata, activation, decision audit/cache metadata.
- `governance`: approval, reviewer, waiver, autonomy level, exception, tamper-evident audit chain.
- `registry`: module/agent/release versions, certification, promotion, deprecation/revocation.
- `evidence`: evidence record, control mapping, collection attempt, status, staleness, waiver link.
- `usage`: immutable usage entries, reservations, budgets, aggregates.

Evidence state is `MISSING|COLLECTING|PASS|WARN|FAIL|STALE|WAIVED`. Source, CI, merge, artifact, signature, deployment, runtime, security/evaluation, and tenant acceptance are distinct axes. Waiver requires control, approver, justification, compensating control, and expiry.

Emits approval, policy denial, waiver, release, promotion/revocation, evidence, budget, and assurance events. Consumes observations from all planes and bundle/operator/conformance evidence. It never accepts an observation as pass without control-specific validation.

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

- Upstream: contracts, SDK, PostgreSQL, OPA, tenant OIDC, local OTel/Prometheus/Jaeger, model plane only for explicitly configured local judge, and immutable signed artifacts.
- Downstream: all request/data/execution planes call policy/guardrail; control uses approval/evidence; distribution/operator use registry/admission; conformance submits evidence.
- Policy/OPA loss fails closed for tools, mutations, route changes, memory writes, and promotion. Evidence/telemetry can buffer within bounded local limits but cannot be silently dropped.

## Warm-source mapping

Public source provenance is recorded in the meta repository through the exact
five-source reuse map and path index. The last three repositories entered that
authority only through signed metadata-only tree observations; product
implementation identities cannot mount or read a warm checkout. No source path
is copy-authorized.

## PR packets

1. `TRUST-001-foundation`: tenant OIDC admission, DB roles/RLS, signed policy bundle activation, OPA decision API, audit/outbox, and fail-closed tests.
2. `TRUST-002-guardrails`: input/output/runtime profiles, streaming evaluation, detector interface, redaction, evidence, and SDK conformance.
3. `TRUST-GOV-001`: approvals, N-of-M, autonomy, waivers/expiry, exceptions, tamper-evident audit chain, and policy linkage.
4. `TRUST-REG-001`: module/agent/release registry, certification axes, promotion, deprecation, revocation, and signed release admission.
5. `TRUST-OBS-001`: source-only OTel collector and external Prometheus/Jaeger backend contracts, usage ledger, atomic reservations/budgets, content-free telemetry, tenant isolation, and non-destructive retention evidence.
6. `TRUST-FIX-001-package-markers`: post-certification ownership correction and inert-marker regression for the root source and test packages.
7. `TRUST-FIX-002-provenance-guard`: exact SDK-003 commit correction and public-fork pre-scheduling guard for the self-hosted verifier.
8. `TRUST-EVAL-001`: deterministic evaluators, campaigns, trace/evidence ingestion, local-model judge opt-in, calibration, staleness, and reproducibility.
9. `TRUST-003-resilience-security`: OPA/DB/collector outages, audit buffer exhaustion, forged evidence, waiver expiry, cross-tenant denial, and air-gap startup.
10. `TRUST-SAFE-ADOPT-PINS-001-provider-dossiers`: G1, and G2 without its signature part, for H13's baseline upstreams: upstream dossiers (provider records, CycloneDX SBOMs, licence and notice reviews) for Open Policy Agent v1.23.3 (external.opa-engine; the image index by digest, linux/amd64) and presidio-analyzer 2.2.366 (planeon.presidio; its CPython 3.12 Linux x86_64 closure), with a stdlib consistency test. Digests only: the files enter the owner's mirror with the packet that installs them. The analyzer's default model stays outside, with G2 not claimed for it. No signature was verified, and the records say so. No runtime code, no dependency in pyproject.toml, nothing selectable. It also replaces R09's older transport files with harness-onion's exact copies and removes the GitHub workflow, so that the owner-operated verifier can run this packet. Published by MET-031 at slot 313 (K = 1); it follows TRUST-FIX-002, its predecessor. TRUST-SAFE-ADOPT-001 stays open: the adapter and gates G3 to G8 are later packets.
11. `TRUST-SAFE-OPA-001-engine-adapter`: the policy half of H13's safety baseline over TRUST-SAFE-ADOPT-PINS-001 (published by MET-PERF-053): Open Policy Agent 1.23.3 as a second program beside policy-decision, with an adapter that takes an answer only from the active policy, a maker that turns one verified policy into the engine's one bundle, and the chart's start line and bundle volume; the pinned linux/amd64 file was tried once against 109 sealed cases and passed them all, and the cases, the record and a program that reads it again are published under fixtures/policy/engine/. One mode of three, the sidecar, and one organization per policy-decision pod. No image, mirror, signature check, pod or cluster evidence; the engine stays off by default and nothing becomes selectable. TRUST-SAFE-ADOPT-001 stays open.
12. `TRUST-SQL-FIX-001-migrations`: the trust plane's three migrations in place over TRUST-SAFE-OPA-001, before any installation holds them: every key begins with the organization, a record that belongs to another names all shared parts, a revoked policy or guardrail profile stays revoked, and each file runs whole or not at all; with the files' order, seven source checks and a file of 259 calls. No driver, store, installer or runner of the calls; no service writes to a database yet.
13. `TRUST-ACCESS-START-001-start-of-policy-decision`: over TRUST-SQL-FIX-001, policy-decision can be started as a program: it answers policy:decide for one person, one organization and one action, and policy:decideList for one known calling program that asks for a person; it takes calls with TLS 1.3, or without TLS on 127.0.0.1 alone, and has a port of its own for health. It keeps its records in memory: for trying out the working path, not for an installation. No pod, image, chart or store that outlives the program. The running program was tried by hand on one developer's Mac, never by the official check and never on Linux.
14. `TRUST-PERSON-TOKEN-001-persons-token`: over TRUST-ACCESS-START-001, policy-decision checks a person's token as sign-in services make them: claims that it does not use refuse nothing, nbf and jti may be missing, a token that is bound to a key or to a list of things is refused, and an answer never outlives the token that asked. Its registry file has a new version, and the old one is refused. Two migrations gain one line each. guardrail-service and usage-ledger keep their older check. No real sign-in service was asked with these files, and nothing was tried on Linux.

## Testing, verification, and acceptance

The `TRUST-001` bootstrap packet declares
`prefetchCommands: [["make","prefetch"]]` and ordered
`offlineAcceptanceCommands:
[["make","policy-vectors"],["make","security"]]`.
Later packets add lint, type, coverage, parity, policy, contract, local
integration, evidence, zero-bill, and reproducibility checks as direct argv
arrays. The executor supplies the hash-pinned packet through
`HARNESS_TASK_PACKET` and invokes only `offlineExecution.wrapperArgv:
["./ci/verify-offline.sh"]` for the complete ordered list.

Acceptance: unauthorized/malformed tenant contexts and mutations are denied; OPA outage fails closed; guardrails handle streaming; approvals/waivers enforce reviewer/expiry policy; forged/stale evidence cannot promote; usage/budget is replay-safe; each evidence axis remains independent; local deterministic campaign works with egress denied; content/secrets never enter default telemetry.

### Coding-ready `TRUST-001` slice

The bootstrap is bound to contracts commit
`2146278a95344cd2a8e22596b2f315b46edffc88`, release-manifest SHA-256
`c5dd4c39d1c69d07f8d8de3d1a09584bb906172fee2d5ac20ad25ff344b0db79`,
CON-006 mapping SHA-256
`81cc6d9ed39099534b61e45830f95af6bb215854f43dc21c37dd8080055445a3`,
and the reproducible SDK-003 wheel from commit
`a083d04fb2c0f32a1ce8373a6251e703226380c8` at SHA-256
`5a4fa30c64432622083d8a0eeb32cf3ae67fa9975795eb2f0b5a209bd76d56a5`.
No contract or SDK checkout is mounted during implementation or acceptance.

The service route is `POST /trust/v1/policy:decide`. Authentication derives
the organization and subject from a locally configured, signature-verified
OIDC token; the request body cannot carry tenant identity. RS256, ES256, and
EdDSA are supported from a closed public JWKS. Discovery and symmetric JWT
algorithms are excluded. The OPA adapter accepts only the same-pod loopback
endpoint `http://127.0.0.1:8181/v1/data/planeon/authz/decision` (or an exact
loopback equivalent) and fails closed on every transport or result error.

Signed policy artifacts are verified and staged before one atomic active-policy
switch. The immediately previous verified non-revoked policy is the only
last-known-good candidate; revocation and expiry always override rollback.
The decision cache is tenant-keyed, metadata-only, bounded to 1,024 entries and
30 seconds, excludes denials and mutations, and is cleared on every trust-state
change. An allow is returned only after decision metadata plus redacted audit
and outbox classification commit atomically.

`migrations/policy/001_foundation.sql` is the PostgreSQL authority for distinct
owner/migrator/runtime/audit-writer roles, `ENABLE` plus `FORCE ROW LEVEL
SECURITY`, transaction-local tenant context, least privilege, and append-only
audit/outbox. Offline tests validate the migration contract; they do not claim
that PostgreSQL, OPA, OIDC, Helm, Kubernetes, or OpenShift ran. Those axes remain
`NOT_RUN_ENV_UNAVAILABLE` until their separately authorized environment tests.

The Helm chart is install-inert until an operator supplies immutable image
digests and existing Secret references. It provisions no IdP, database,
registry, storage, key, credential, namespace, or cloud resource. OPA is an
optional same-pod sidecar; all images are digest-only, mutable tags are absent,
and OpenShift-compatible non-root restrictions remain mandatory.

Bootstrap acceptance is exactly `make prefetch`, `make policy-vectors`, `make
security`, the full `unittest` discovery for `tests/foundation`, and `make
zero-bill`, all through the signed hash-pinned deny-all-outbound launcher. The
packet enumerates the positive and negative identity, policy, OPA, storage,
cache, API/client, SQL, Helm, dispatcher, porting, billing, and evidence-axis
vectors that must pass before merge.

### Coding-ready `TRUST-002` slice

TRUST-002 is bound to the same contracts commit and release manifest as
TRUST-001 and specifically pins EvidenceRecord SHA-256
`05ea50ee0ad9fb74414871c8c3fa572e9f1a22bbc667194f911834f26b829674`.
It consumes the reproducible SDK-006 wheel from commit
`a181302f81bf6a83760cfae3890551ace89f51e4` at SHA-256
`9b85d01b7079fe27c189d70b7fba46614c3df647d6f44e9270fe4683d7337fa4`.
The packet evolves the frozen local wheelhouse from `trust-001` to
`trust-002`; the SDK distribution version remains `0.1.0`, so the new prefetch
handler must verify the guardrail symbols and exact wheel digest rather than
accept the version string alone. SDK/contracts source and upstream fixtures are
not mounted in implementation or acceptance.

The service owns authenticated unary evaluation plus explicit stream create,
push, and finish routes. OIDC verification derives the organization; request
bodies cannot supply it. Unary callers submit exactly `profileId` and
`content`. Stream creation submits only `profileId`; each push submits a
monotonic `sequence` and non-empty chunk; finish submits only the next
`sequence`. The active signed profile supplies the stage and limit. The
response extends the SDK result only with content-free decision, profile,
content-digest, byte-count, time, release, and RECEIVED EvidenceRecord fields.

Profiles are tenant-bound Ed25519 artifacts signed for
`GUARDRAIL_PROFILE`. Activation validates their exact embedded SDK profile,
detector configuration, digest, validity, version, and predecessor before one
atomic switch. The prior verified, unexpired, non-revoked profile is the sole
rollback candidate; revocation always wins. INPUT and RUNTIME require
`FAIL_CLOSED`. OUTPUT and STREAMING may explicitly use `FAIL_OPEN`, but
`ERROR_FAIL_OPEN` remains degraded and non-releasing. Only `ALLOW` and
`REDACT` results set `released=true`.

The deployable admits only closed, synchronous, deterministic local detector
implementations. They perform no I/O, network, subprocess, model, dynamic
plugin, runtime download, or telemetry operation. The SDK handles duplicate,
missing, throwing, and malformed detector results with its stable fail-mode
contract. Arbitrary regular expressions, remote moderation, Presidio packaging,
and untrusted in-process extensions are outside this packet.

Streaming keeps complete bounded content only in tenant-keyed volatile memory
so matches split across chunks remain detectable. Each tenant is limited to
128 open sessions with a 60-second idle TTL and a 1,048,576-byte profile ceiling.
States are `OPEN`, `TERMINATED`, `FINISHED`, and `EXPIRED`. Denial, quarantine,
fail-closed error, finish, expiry, and eviction clear content; replay,
out-of-order access, and cross-tenant access return stable content-free errors.

Each successful evaluation atomically appends content-free decision/audit
metadata and an EvidenceRecord intake candidate. The record is always
`RECEIVED` on axis `SECURITY`, is never campaign-generated, maps `ALLOW` to
`PASS`, `REDACT` to `WARN`, and every other outcome to `FAIL`, and binds its
evidence/provenance digests to a content-free envelope and the signed profile.
TRUST-002 cannot advance that record to `VERIFIED`, certify a control, emit a
new lifecycle CloudEvent type absent from the pinned contracts, make a
governance decision, or establish tenant acceptance. Raw and redacted content
are never persisted or logged; redacted content exists only in the immediate
REDACT response.

The guardrail migration is metadata-only, forces tenant RLS, separates owner,
migrator, runtime, and evidence-writer roles, and makes decision/evidence rows
append-only. The chart is install-inert, digest-only, deny-egress by default,
uses existing Secret references, and retains OpenShift-compatible non-root
defaults. Offline SQL/chart checks leave PostgreSQL, image build, Kubernetes,
OpenShift, deployment, runtime, and tenant acceptance explicitly
`NOT_RUN_ENV_UNAVAILABLE`.

Acceptance is exactly `make prefetch`, `make guardrail-vectors`, `make
streaming-failure-matrix`, `make security`, and `make zero-bill` through the
signed hash-pinned deny-all-outbound launcher. TRUST-002 owns only its
packet-local cumulative Make descriptor, prefetch handler, and toolchain lock;
it also owns the exact bootstrap dispatcher inventory test solely to extend its
expected generated target union while retaining every negative assertion. It
does not edit the bootstrap Makefile or dispatcher. Independent product
fixtures must not copy SDK-006 vectors and must cover signature/profile
lifecycle, every SDK outcome, Unicode redaction, UTF-8 bounds, streaming state,
tenant isolation, atomic failure, evidence closure, content leakage, SQL/Helm
security, closed dispatch, and zero-bill behavior.

### Coding-ready `TRUST-OBS-001` slice

TRUST-OBS-001 explicitly follows TRUST-002 so its one authorized cumulative
dispatch-inventory edit is ordered and so the existing SDK wheel/toolchain
binding is part of its predecessor closure. It retains the dependency-minimal
repository closure and pins the
public contracts release at commit
`2146278a95344cd2a8e22596b2f315b46edffc88`, including the exact
ExecutionBudget, BudgetConsumption, runtime-common, CloudEvent, and valid-budget
vector digests named by the task packet. It also pins SDK-002 merge commit
`92a8ebf8e705eb2bf7a4e5be89edc5e8aa062c08`, its three Python telemetry
module digests, and the golden span-vector digest. Those three modules are
byte-identical in the already admitted SDK wheel at SHA-256
`9b85d01b7079fe27c189d70b7fba46614c3df647d6f44e9270fe4683d7337fa4`.
No contracts, SDK, or warm-source checkout is mounted during implementation;
`pyproject.toml` and `uv.lock` are outside the packet boundary and unchanged.

The ledger accepts eleven closed integer dimensions. It preserves the exact
five public ExecutionBudget dimensions and maxima while adding packet-local
model-call, input/output-token, CPU/GPU-second, and storage-byte attribution.
Budgets have one of four scopes, fixed UTC windows, exact HARD or ADVISORY
enforcement, bounded warning thresholds, and reservation TTLs clipped to their
window. HARD oversubscription, suspended budgets, state/storage/reconciliation
failure, clock regression, tenant mismatch, and idempotency conflict deny.
ADVISORY exhaustion records the discrepancy but cannot override a separately
required public `REQUIRED`/`BLOCK` ExecutionBudget.

Every reservation has exactly one terminal transition. Reserve idempotency
binds the complete tenant/budget/scope/operation/request digest; commit and
release use independent transition idempotency. Successful mutations atomically
append reservation, transition, usage, aggregate, audit, and outbox state.
Commit cannot exceed reserved dimensions. Expiry releases capacity through an
immutable transition. Reconciliation recomputes derived counters and emits a
finding on mismatch; it never silently repairs authoritative history.

Retention is deliberately non-destructive in this packet. The service computes
stable cutoffs and `RETENTION_DUE` findings bound to aggregate/history digests,
but it does not delete, compact, truncate, mutate, or hide usage/audit history.
A future purge requires a tenant-authorized governance contract and separate
packet. This resolves the destructive-data boundary without pretending that a
source-only check proves a production retention job.

Usage routes derive organization and subject through the TRUST-001 OIDC
boundary. Mutation bodies cannot contain identity, content, credentials,
pricing, currency, or endpoints; queries are always tenant-filtered. The ASGI
surface is bounded to 65,536-byte closed JSON and non-echoing stable errors.
Offline tests cover concurrency, all states/scopes/dimensions, retry conflicts,
window edges, expiry, atomic failure, aggregate reconciliation, retention,
dependency readiness, cross-tenant denial, and content leakage.

The OTel path contains only a closed source configuration contract and
install-inert example. Prometheus and Jaeger paths are tenant-attestation and
content-free query contracts for catalog entry `external.otel-backend`; they
do not package or install those external prerequisites. URL literals, public
hosts, remote write, external exporters, payload capture, arbitrary labels,
inline secrets, API keys, mutable images, and runtime downloads fail source
validation. Buffer count/byte/age and cardinality bounds are mandatory;
audit-required saturation degrades readiness instead of dropping evidence.

The PostgreSQL migration is append-only, tenant-RLS enforced, role-separated,
and idempotency constrained. The usage-ledger chart is disabled and digest-only
until existing PostgreSQL/OIDC/policy/collector references are supplied; it
provisions no database, backend, PVC, Secret, key, credential, namespace, or
cloud resource. PostgreSQL, actual collector/backends, images, Kubernetes,
OpenShift, deployment, runtime, live security, assurance, and tenant acceptance
remain `NOT_RUN_ENV_UNAVAILABLE` or pending after offline acceptance.

Acceptance runs fixed local-cache-only `make prefetch` first, then exactly
`make usage-vectors`, `make observability-smoke`, `make security`, and `make
zero-bill` through the same signed hash-pinned deny-all-outbound launcher
process tree. The packet adds only its descriptor and packet-owned tests/code.
Its single predecessor-owned test edit extends the generated target/owner
inventory while retaining every negative dispatch and no-porting assertion.

### Coding-ready `TRUST-FIX-001` slice

The Phase-0 completion audit found that TRUST-001 pull request 1 introduced the
root source and test package markers even though the packet authorized only the
`src/planeon_trust/common/` and `tests/foundation/` subtrees. The correction does
not rewrite history or retroactively broaden TRUST-001. It starts from exact
TRUST-OBS-001 main, follows the completed Alpha-1 campaign, and takes current
ownership of only those two marker files plus a packet-local regression test,
descriptor, and the additive dispatch-inventory assertion.

The source marker remains limited to a fixed docstring, version constant, and
explicit export of that version. The test marker remains docstring-only. An AST
test rejects imports, calls, discovery, registration, I/O, environment access,
and any additional statement. The packet adds one unique
`authority-boundary` target and one cumulative `security` handler without
editing the bootstrap Makefile, dispatcher, workflow, locks, services,
migrations, charts, fixtures, public routes, or tenant state.

Acceptance runs `make prefetch`, then exactly `make authority-boundary`, `make
security`, and `make zero-bill` through the hash-pinned signed deny-all-outbound
launcher. It creates source, unit, PR-check, merge, and exact-main evidence only;
artifact, release, deployment, runtime, certification, assurance, and tenant
acceptance remain absent or `NOT_RUN_ENV_UNAVAILABLE`.

## Release and rollback

- Each sub-capability/deployable has independent image/module digest and compatibility range. Policy/evaluator bundles are separately versioned and signed.
- Policy activation is verify/stage/atomic-switch with previous bundle retained. Revocation overrides rollback.
- DB migrations use expand/contract. Audit, usage, evidence, approvals, and revocations are append-only; rollback never deletes them or changes previous decisions.

## Zero-bill rules

- No metered observability, remote judge, hosted IdP requirement, payment system, cloud key manager, external policy service, or phone-home.
- Local judge is bounded by `ExecutionBudget`; deterministic evaluators remain the default. No external provider API key is accepted in any configuration.
- Self-hosted offline CI only; no GitHub storage/cache/Packages, scheduled campaigns, external coverage/security upload, or cloud runners.
