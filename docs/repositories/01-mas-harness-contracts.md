# Repository Plan: `mas-harness-contracts`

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

Repository R01 retains its existing accountable ownership. Shared responsibility: publish provider/binding/qualification interfaces before consumers.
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

This repository owns every public wire contract, the non-executable questionnaire rule DSL, the module/provider catalog model, deterministic profile compiler, compatibility adapters, event envelopes, and cross-language golden vectors under `harness.planeon.ai/v1alpha1`.

Non-goals:

- No UI, database, network client, Kubernetes reconciliation, bundle construction, model execution, or industry-specific answer content.
- No provider implementation and no service-owned table schema.
- No implicit prerequisite activation: prerequisites are proposed and require tenant acceptance.

## Repository structure and exact tree

This tree projects the current task-packet `allowedPaths`. Directory entries do not authorize edits beyond the packet executed in a coding run.

```text
mas-harness-contracts/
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
├── contracts/{catalog.lock.json,release-manifest.json,regression-inputs,model-inputs.lock.json,model-inputs}
├── src/planeon_harness_contracts/
│   ├── canonical.py
│   ├── cli.py
│   ├── commands/{validate.json,catalog.json,verify-determinism.json,compatibility.json}
│   ├── compiler.py
│   ├── errors.py
│   ├── events.py
│   ├── graph.py
│   ├── models.py
│   ├── questionnaire.py
│   ├── registry.py
│   ├── rules.py
│   ├── state_machine.py
│   ├── validation.py
│   └── generated/
├── schemas/v1alpha1/
│   ├── taxonomy/
│   ├── guidance/
│   ├── readiness/
│   ├── composition/
│   ├── lifecycle/
│   ├── status/
│   ├── events/
│   ├── model/
│   └── runtime/
├── openapi/
├── asyncapi/
├── catalog/
│   ├── harnesses/
│   └── providers/
├── compatibility/data-harness-v1/
├── generated/
├── scripts/{generate_contracts.py,check_generated.py}
├── docs/
│   ├── compiler.md
│   ├── guidance-dsl.md
│   ├── lifecycle.md
│   ├── runtime-admission.md
│   ├── regression-policy.md
│   ├── model-api.md
│   ├── model-usage-compatibility.md
│   ├── status-projections.md
│   ├── taxonomy.md
│   └── migrations/data-harness-v1.md
└── tests/
    ├── unit/
    ├── contract/{test_guidance.py,test_taxonomy.py}
    ├── model/
    ├── model_api/
    ├── property/test_compiler.py
    ├── compatibility/
    ├── determinism/
    ├── golden/
    ├── runtime/
    └── fixtures/{compiler,guidance,taxonomy,lifecycle,status,compatibility,runtime}/
```

## Package, toolchain, and public interfaces

- Distribution/import: `planeon-harness-contracts` / `planeon_harness_contracts`.
- Toolchain: Python 3.12.14, `uv` 0.12.7, Hatchling, jsonschema 4.x, PyYAML 6.x, Hypothesis, pytest, Ruff, and mypy; exact versions are frozen in `uv.lock`.
- CLI: `harnessctl validate|compile|explain|catalog lock|verify-determinism|evidence validate|zero-bill scan`.
- Canonical resource groups: catalog, guidance, readiness, composition, lifecycle, events, and runtime admission.
- Public kinds: `HarnessClassDefinition`, `HarnessModuleDefinition`, `FrameworkProviderDefinition`, `ModuleRelease`, `ReleaseSet`, `QuestionnaireDefinition`, `QuestionnaireSession`, `QuestionnaireAnswerSet`, `GuidanceRule`, `BusinessContext`, `DataSourceDeclaration`, `DataReadinessAssessment`, `IntegrationDeclaration`, `ControlRequirement`, `ReadinessFinding`, `TenantDemand`, `HarnessProfile`, `BillOfMaterials`, `InstallPlan`, `EvidencePlan`, `ExecutionBudget`, `Operation`, `BundleRelease`, `HarnessInstallation`, `ApprovalRequest`, `PolicyBundle`, `EvidenceRecord`, `HarnessCloudEvent`, `RuntimeTrustBundle`, `SignedAdmissionEnvelope`, `RuntimeAdmissionReceipt`, `ReplayRecord`, and `BudgetConsumption`.
- Runtime admission signatures use RFC 8785 JCS over a closed I-JSON/ASCII-key subset and Ed25519. Contracts contain public keys and deterministic interoperability signatures only; private-key custody and cryptographic implementation remain outside this repository.
- Rule operators are exactly `all`, `any`, `not`, `eq`, `in`, `exists`, `gte`, and `lte`; schemas reject executable expressions and unknown operators.
- APIs are described, not hosted, by five existing OpenAPI documents and the planned additive model API document. CloudEvents 1.0 event schemas are the event interface.
- Stores: none.

Compiler output is exactly `profile.json`, `bom.json`, `install-plan.json`, `evidence-plan.json`, `explanation.md`, and `profile.sha256`. It validates, normalizes, enforces closed capability roles, evaluates rules, reports readiness, proposes prerequisites and compatible provider selectors, computes closure only after tenant acceptance, resolves exactly one accepted selector per active exclusive group, rejects inactive selectors/cycles/conflicts, creates installation waves, canonicalizes JSON, hashes outputs, and explains every decision. Ranking produces recommendations only and cannot mutate a profile. A missing selector returns `NEEDS_INPUT`; multiple accepted selectors return `AMBIGUOUS_PROVIDER`.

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

`CON-001` also owns the generic `harnessctl` loader. Closed command
registrations are owned exactly by `CON-002` (`validate`, `catalog`), `CON-004`
(`verify-determinism`), and `CON-006` (`compatibility`) under
`src/planeon_harness_contracts/commands/`. A later packet may consume a command
only when its owner is in predecessor closure. The loader rejects unknown or
duplicate command names, owner/filename mismatch, shell strings, and a handler
outside the owning packet's paths.

## Dependencies

- Upstream: only the meta taxonomy/reuse policy and Python standard/library dependencies in the lock.
- Downstream: all 11 other product repositories pin a released wheel, schema archive, and catalog digest.
- Compatibility: additive optional fields remain compatible within `v1alpha1`; breaking changes require a new API version and dual-read/dual-write vectors for one minor release.

## Warm-source mapping

Public source provenance is recorded only in `architecture/reuse-map.yaml`, `architecture/reuse-path-index.yaml`, and packet `sourceReuse` entries. Non-public planning inputs have already been distilled into independent public contracts and acceptance criteria; their repository names, commits, paths, and object IDs are deliberately omitted. They are not mounted or required during implementation. No source is copy-authorized.

## PR packets

1. `CON-001-bootstrap`: package, CLI shell, schema registry, validation errors, canonical JSON, and valid/invalid fixture harness.
2. `CON-002-catalog`: sixteen harness classes, provider/module/release schemas, dependency graph, platform/resources/license constraints, and catalog lock.
3. `CON-003-guidance`: questionnaire, answer, business/readiness schemas and sandboxed rule evaluator.
4. `CON-004-compiler`: deterministic closure, prerequisite acceptance, capability-role admission, recommendation-only provider filtering, explicit tenant selector acceptance, subject-aware conditional closure, ambiguity handling, installation waves, and explanations.
5. `CON-005-lifecycle-events`: lifecycle state and tenant harness-status projection schemas, closed aggregation/freshness semantics, OpenAPI/AsyncAPI, CloudEvents envelope, compatibility policy, and imported golden vectors.
6. `CON-006-compat`: `data.harness/v1` conversion, round-trip fixtures, deprecation metadata, and migration guide.
7. `CON-007-runtime-admission-contracts`: tenant-bound signed admission envelopes, trust rotation, receipts, replay/idempotency state, budget consumption, closed denial reasons, and canonical interoperability vectors.
8. `CON-FIX-001-cumulative-regression`: after the MET-REPAIR-002 authority amendment, repair generated-output inventory, cumulative registry tests and additive release assertions; restore documented blocked-selection precedence only in `aggregate_status`; pin the predecessor manifest, publish independent status vectors and run the complete contracts suite.
9. `CON-MODEL-001-api-usage`: model API/usage schemas, additive release manifest, source-free input locks, explicit usage-field compatibility dispositions and independently authored conformance vectors after the approved structural observation and MET-REPAIR-005 fixture-scope and MET-REPAIR-006 inventory-scope publications.
10. `CON-TRANSPORT-001-offline-transport`: over CON-MODEL-001, adopt harness-onion's four offline transport files byte for byte and record their four digests in the predecessor-source test; no change to schemas, generated contracts, the workflow file or a public contract, and no provider, runtime or release claim. It starts only after MET-036 is merged and the installed verifier serves this repository.
11. `CON-PROTOCOL-001-gateway-contracts`: over CON-TRANSPORT-001, publish the source contracts of the protocol gateway between agents and remote MCP and A2A servers: eleven closed schemas and one event schema, an OpenAPI and an AsyncAPI document, 82 numbered rules in docs/protocol-api.md and a standard-library checker with 1,008 vectors; the generator and three older tests change as the packet names them, and every predecessor schema stays. No gateway, client, dependency, make target or offline transport file, and no provider, runtime, protocol-conformance or release claim. It starts only after the publication of its packet is merged.
12. `CON-PROTOCOL-002-protocol-pairs`: over CON-PROTOCOL-001, publish how the protocol gateway speaks to MCP 2026-07-28, MCP 2025-11-25 and A2A 1.0: 42 numbered rules in docs/protocol-pairs.md, three closed tables with 166 rows and a standard-library checker with 1,039 conversations; the generator and one older test change as the packet names them, and every predecessor schema stays. No gateway, client, server, dependency, make target or offline transport file, and no provider, runtime, protocol-conformance or release claim. It starts only after the publication of its packet is merged.
13. `CON-REPO-WORDS-001-verifier-words`: over CON-PROTOCOL-002, remove the workflow of the former runner, let the zero-bill scan refuse every workflow, and correct AGENTS.md, CONTRIBUTING.md, README.md and the two tests that pin these files; no change to a schema, a generated contract, the release manifest, a dependency, a make target or an offline transport file, and no provider, runtime or release claim. It starts only after the publication of its packet is merged.
14. `CON-RETRIEVAL-001-retrieval-contracts`: over CON-REPO-WORDS-001, the source contracts of the word search over a tenant's documents: the outcome of a search, the reference to a passage and the way an answer ends, with their API, rules, vectors and a checker; every released predecessor contract stays. No running search, index, store, client or call and no new dependency. The PASS of CONF-LINUX-001 is required before the release that holds it, and it does not claim it.

## Testing, verification, and acceptance

The `CON-001` bootstrap packet declares
`prefetchCommands: [["make","prefetch"]]` and ordered
`offlineAcceptanceCommands:
[["uv","build","--offline","--frozen","--no-sync"],["make","zero-bill"]]`.
Later packets add the lint, type, unit, coverage, catalog, determinism, and
zero-bill checks as direct argv arrays. The executor supplies the hash-pinned
packet through `HARNESS_TASK_PACKET` and invokes only
`offlineExecution.wrapperArgv: ["./ci/verify-offline.sh"]` for the complete
ordered list.

Determinism compiles every fixture twice in clean temporary directories and byte-compares all six outputs. Property tests cover arbitrary DAGs, cycles, capability-role violations, inactive/missing/multiple selectors, recommendation acceptance, subject-capability closure, local-judge backend input, ordering, integer resource bounds, and rule evaluation. Every lifecycle fixture proves allowed and forbidden transitions. Status golden/property tests cover every closed selection, installation, evidence and freshness state; deterministic worst-child precedence; waiver-without-pass; required immutable bindings; and exclusion of unselected harnesses from health. Runtime-contract tests additionally cover valid canonical payloads plus malformed, forged, revoked, expired, wrong-tenant, replayed, idempotency-conflict, digest-mismatch, and over-budget outcomes. They prove source-contract interoperability only and never claim a live runtime decision.

## Release and rollback

The approved correction changes only blocked-selection precedence inside
`aggregate_status`. Pin the original module digest and require byte identity
outside that function; retain freshness classification, lifecycle rules, enums,
command registry, CLI and descriptors unchanged. Record real before/after module
digests as the sole implementation-entry exception. Every predecessor wire and
compatibility byte remains immutable. Explicit empty-registry fixtures do not
replace the mandatory current-registry and restricted-owner rejection tests.

- SemVer tags and offline-signed wheel/schema/catalog digests; generated artifacts must be reproducible.
- A release publishes one immutable compatibility matrix and catalog digest. Consumers never read unreleased schemas from Git.
- Rollback pins the previous compatible contract release. Schema removal is forbidden within an API version; adapters are retired only at a documented major-version boundary.

## Zero-bill rules

- Compiler and validation perform no network calls and accept no provider credentials.
- Catalog rejects mutable OCI tags, external paid-provider requirements, runtime downloads, and modules without redistributable license disposition.
- Self-hosted CI only; no GitHub storage features, Packages, cloud CLIs, hosted runners, scheduled workflows, external telemetry, or remote caches.

## Exact model fixture-copy exception

The [MET-REPAIR-005 amendment](../alpha-2/MODEL_FIXTURE_SCOPE_REPAIR.md) permits
CON-MODEL-001 to edit only _copy_generation_inputs inside the pinned legacy
generator test, adding the two model directories and one lock-file copy.
All assertions and other file bytes remain unchanged. New model tests verify
the exact transformation and all 758 predecessor test IDs; no reduced suite,
optional-input generator fallback or source/native acceptance promotion.

## Exact additive API inventory exception

The [MET-REPAIR-006 amendment](../alpha-2/MODEL_API_INVENTORY_REPAIR.md) adds only
tests/model/test_lifecycle_contracts.py and its named required-five inventory
predicate. Preserve the original test ID, every other byte and every discovered
API's existing safety checks. The fixture-copy exception is unchanged.
Resume draft PR 9 only after authority closure, retain all 758 predecessor test
identities, add independent missing-API/added-API safety vectors, finish normal
model-contract completeness review, and rerun every acceptance command.
