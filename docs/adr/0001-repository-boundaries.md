# ADR 0001: Repository and Harness Boundaries

- Status: Accepted
- Date: 2026-08-30
- Decision owner: Harness Engineering maintainers
- Packet: `MET-001`

## Context

The platform needs independently selectable harness capabilities without turning
every capability into an independently versioned repository. It must also
support SaaS, tenant-public-cloud, self-managed, and air-gapped operation without
making a public cloud, hosted control plane, paid API, or mutable source checkout
a runtime prerequisite.

The architecture therefore needs two different boundary types:

- a harness is a tenant-visible capability, configuration, policy, dependency,
  status, evidence, and lifecycle boundary;
- a repository is an engineering ownership, compatibility, release, and
  vulnerability-response boundary.

Conflating those boundaries would either force sixteen tightly coupled releases
or hide tenant-selectable capabilities inside one undifferentiated product.

## Decision

The canonical architecture contains exactly sixteen harness IDs across four
planes and exactly sixteen repositories. `Harness-Engineering` owns the
architecture authorities and execution packets but contains no tenant runtime
service. The twelve product `mas-harness-*` repositories own product contracts, SDKs,
industry guidance, plane services, installation, distribution, and conformance.
`mas-harness-research-lab` (R13) and `mas-harness-reference-lab` (R14, slot 288) are, like
`Harness-Engineering`, of kind meta: R13 holds the Research-Lab's research records only, no other session
writes there, and the lab reads other repositories only through exports; R14 holds the Reference-Lab's
synthetic reference estates. `mas-harness-frontend` (R15, slot 299) is of kind product: it holds the UI
packages (the component library, the types and mocks generated from published contracts, the console screen packages)
and no deployable; R04's control-web pins its packages by exact version and sha512. Their rows live in the successor
registry record `architecture/repository-registration/repositories.json`, read with the
registry's thirteen rows through one composition reader; `architecture/repositories.yaml`
itself keeps the thirteen.

Harness-to-repository ownership is declared only in
`architecture/taxonomy.yaml`. Deployable-to-service ownership is declared in
`architecture/services.yaml`, and provider/module packaging is declared in
`architecture/providers.yaml`. A repository name or directory layout does not
implicitly create another harness.

Repository dependencies are typed and directed from consumer to provider:

- `contractSource` describes compile-time contract coupling;
- `buildArtifact` describes immutable build/test inputs;
- `releaseSet` describes digest-pinned release assembly;
- `runtimeIntegration` describes deployed interfaces.

Every unconditional graph must remain acyclic. Only an explicitly typed
`subjectUnderEvaluation` runtime callback may be excluded from repository
acyclicity, because it is selected by an immutable assurance campaign rather
than used as a source, build, or install dependency. Git submodules, runtime Git
dependencies, mutable `main` references, and handwritten cross-repository
contract copies are forbidden.

The operator and distribution reciprocal relationship is split into ordered
phases: the operator is built first, distribution assembles already released
artifacts, and the installed operator later consumes the verified bundle. It is
not a source or build cycle.

Warm-start repositories are not members of the fifteen-repository product
graph. They remain immutable reference-only provenance. Implementation runs may
not mount or read them, and no direct copy is authorized by this decision.

## Consequences

- A tenant can select any valid harness combination without receiving unrelated
  modules; dependency closure remains explicit and machine-verifiable.
- Several harnesses can share a plane repository while retaining distinct
  configuration, state, failure, evidence, and lifecycle contracts.
- Cross-repository changes must begin at the owning contract authority and flow
  through immutable versions and digests.
- A repository split or merge requires a new ADR, an updated taxonomy and graph,
  migration and compatibility evidence, and a packet that owns every changed
  authority.
- Source success, CI success, merge, artifact publication, deployment, runtime,
  assurance, and tenant acceptance remain separate evidence states.

## Rejected alternatives

- One repository per harness: rejected because it creates unnecessary release
  coordination and duplicates plane-level service and policy foundations.
- One monorepository for all product code: rejected because it weakens release,
  ownership, blast-radius, and air-gap distribution boundaries.
- Runtime Git composition: rejected because it is mutable, network-dependent,
  and incompatible with deterministic offline installation.

## Amendment 1: four planes; `management-plane` is a label

- Status: Accepted
- Owner decision: PA-D7 (D7a), 2026-10-19
- Packet: `MET-030` (ADR-AMEND-0001-0002)

The architecture has exactly four planes: runtime, execution, knowledge and trust. `architecture/taxonomy.yaml`
places the sixteen harness IDs in them, four in each.

`management-plane`, which `architecture/services.yaml` sets in the field `harness` of the deployables
`control-web` and `profile-compiler-worker`, is a label inside the four planes. It is not a fifth plane and not a
harness ID: it names no plane, adds no harness and draws no plane boundary.

Evolution is a cross-plane loop, not a fifth plane.

This amendment changes no harness ID, plane, repository row, service row or dependency of this record.
