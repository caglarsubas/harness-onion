# Repository Plan: `mas-harness-control-plane`

## Sector direction — MET-SECTOR-001

Owner decision SECTOR-D1 (October 7, 2026): banking replaces white goods as the first and only release
sector from Alpha 2 through the first enterprise release; [sector direction](../alpha-2/SECTOR_DIRECTION.md)
gives every disposition. The banking pack release becomes the intake acceptance baseline and the
guided-session end-to-end journey moves to banking through the unpublished proposal `CTRL-BANK-001`; the
white-goods baseline, spec and make target in `CTRL-002` and `CTRL-006` are historical. White-goods material
below records what was specified or built; it is historical, not current direction.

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

Repository R04 retains its existing accountable ownership. Shared responsibility: Next.js/TypeScript questionnaire and onion status projections; consume trust registry without duplicating it.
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

This repository implements the guided setup portal, authenticated control API, questionnaire sessions, readiness review, tenant demand/profile lifecycle, compilation job worker, approvals, operations, immutable bundle requests, tenant organization harness overview, and separately authorized platform-operator portfolio. It is an asynchronous management plane and is never on a synchronous agent/model/tool request path.

Non-goals:

- No model inference, retrieval, memory, orchestration, tool execution, policy decision service, Kubernetes apply, artifact signing, or cloud provisioning.
- It cannot install an unlocked profile, store secret values, or silently accept compiler-proposed prerequisites.
- No Stripe, email SaaS, hosted LLM, analytics, remote font, or phone-home dependency.

## Repository structure and exact tree

This tree projects the current task-packet `allowedPaths`. Directory entries do not authorize edits beyond the packet executed in a coding run.

```text
mas-harness-control-plane/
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
├── package.json
├── package-lock.json
├── pyproject.toml
├── uv.lock
├── ci/
├── apps/control-web/
│   └── src/
│       ├── app/api/v1alpha1/{approvals,bundles,demands,harnesses,operations,organizations,overview,planes,profiles,questionnaires,sessions}/
│       ├── app/{demands,harnesses,organizations,overview,planes,profiles,questionnaires}/
│       ├── components/harness-overview/
│       └── lib/{demands,harness-status,operations,profiles,questionnaire}/
├── contracts/{status-regression,status-integration}/
├── workers/profile-compiler/
├── packages/db/
│   └── migrations/{compiler-jobs,demand,harness-status,profile-lock,questionnaire}/
├── prisma/
├── deploy/helm/control-plane/
├── scripts/audit_dependencies.py
├── docs/security/
├── e2e/
│   ├── compiler-operation.spec.ts
│   ├── demand-approval.spec.ts
│   ├── harness-overview.spec.ts
│   ├── profile-lock.spec.ts
│   ├── questionnaire.spec.ts
│   ├── white-goods.spec.ts
│   └── security/
├── evidence/closure/
├── ports/
└── tests/{bootstrap,compiler-worker,demands,harness-status,profiles,questionnaire,security}/
```
## Deployables and toolchain
- `control-web`: Node 24.20.0 LTS, Next.js 16.3.3 Active LTS with the App Router, React 19.2, TypeScript 5, Prisma 6.19.3, PostgreSQL, AJV 8.20.0, Vitest, and Playwright. `package-lock.json` is canonical; runtime dependencies with release-blocking vulnerabilities are upgraded in a dedicated packet before Alpha 1 release.
- `profile-compiler-worker`: Python 3.12.14, `uv` 0.12.7, and no HTTP listener. `CTRL-001` is a standard-library-only inert worker with no job or database adapter; `CTRL-004` owns the exact `planeon-harness-contracts` wheel, psycopg closure, leases, compilation, and publication.
- Two separate non-root images and one chart; either deployable can scale independently.
- Every first-party browser route is TypeScript. Assets, fonts, icons, maps, and
  visualization code are bundled locally; Vercel services, hosted analytics,
  remote fonts, CDNs, runtime npm downloads, and provider-specific deployment
  adapters are prohibited. The same standalone Node image runs behind a
  tenant-controlled reverse proxy on Kubernetes, OpenShift, K3s, or an air-gapped
  cluster.

## Owned APIs, events, and stores

REST prefix `/api/v1alpha1`:

```text
GET  /questionnaires
POST /sessions
GET  /sessions/{id}
PUT  /sessions/{id}/answers
POST /sessions/{id}/review
POST /demands
GET  /demands/{id}
POST /demands/{id}/validate
POST /demands/{id}/approve
POST /demands/{id}/compile
GET  /profiles/{id}
POST /profiles/{id}/approve
POST /profiles/{id}/lock
GET  /profiles/{id}/explanation
GET  /operations/{id}
POST /bundles
GET  /approvals/{id}
POST /approvals/{id}/decision
GET  /overview
GET  /planes/{planeId}
GET  /harnesses/{harnessId}
GET  /organizations
GET  /organizations/{organizationId}/overview
```

Mutations require `Idempotency-Key`; updates require `If-Match`; long operations return `202` plus an `Operation`. Authenticated OIDC identity determines tenant and actor. Caller-supplied tenant headers are ignored/rejected.

`/overview`, `/planes/{planeId}`, and `/harnesses/{harnessId}` always derive the
organization from the authenticated tenant session. `/organizations` and
`/organizations/{organizationId}/overview` require the independent
`organization:portfolio:view` platform-operator policy, cursor pagination, and
audited organization scope. Unauthorized organization identifiers receive an
indistinguishable not-found response.

Owned PostgreSQL tables in `control` schema: `tenant`, `questionnaire_session`, `answer_revision`, `readiness_finding`, `demand`, `profile`, `profile_revision`, `prerequisite_decision`, `approval`, `operation`, `compilation_job`, `bundle_request`, `tenant_harness_status_projection`, `tenant_plane_status_projection`, `tenant_overview_projection`, `status_projection_cursor`, `status_projection_finding`, `audit_event`, `idempotency_record`, `event_outbox`, and `event_inbox`. Every tenant row has RLS, immutable tenant ID, version, timestamps, and audit linkage. Worker claims use `FOR UPDATE SKIP LOCKED` and leases. Projection ingestors are ordered and idempotent; reads bind organization, profile, bundle, release, observed generation, freshness window, and authenticated source cursors.

Emits: `demand.validated.v1`, `profile.compilation.requested.v1`, `profile.proposed.v1`, `profile.locked.v1`, `approval.requested.v1`, and operation-state events. Consumes signed `bundle.signed.v1` plus authenticated profile, distribution, installation, runtime, security, assurance, and tenant-acceptance summaries into local projections; the browser never fans out across product planes. Events contain IDs/digests only.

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

- Upstream: contracts, SDK TypeScript/Python packages, signed industry-pack artifacts, OIDC provider, PostgreSQL.
- Build artifact from R15 (`mas-harness-frontend`): control-web pins each R15 screen package at an exact version under its
  scoped name, with the tarball's sha512 in its lock, and pins R15's release record in its own consumer packet
  (R04-R15-PKG-R; `docs/repositories/15-mas-harness-frontend.md`). The edge is buildArtifact, so `dependsOn` is unchanged.
- Downstream: distribution consumes locked bundle requests; operator consumes released bundle/profile artifacts, never the live control API; conformance tests the journey.
- Trust decisions are requested through the trust API. A trust outage blocks approvals and profile locking but not read-only viewing of the last verified projection, which must be explicitly stale or source-unavailable.
- Operator/install and evidence summaries are asynchronous projection inputs, not synchronous browser dependencies. Source loss cannot fabricate current health and does not place the control plane on a runtime request path.

## Warm-source mapping

Public source provenance is recorded only in `architecture/reuse-map.yaml`, `architecture/reuse-path-index.yaml`, and packet `sourceReuse` entries. Non-public planning inputs have already been distilled into independent public contracts and acceptance criteria; their repository names, commits, paths, and object IDs are deliberately omitted. They are not mounted or required during implementation. No source is copy-authorized.

## PR packets

1. `CTRL-001-bootstrap-auth`: web/worker scaffold, OIDC session, tenant derivation, PostgreSQL/RLS, health/readiness, and non-root images.
2. `CTRL-FIX-001-bootstrap-lineage`: one-time correction that admits later descendant PR merge refs and additive packet-pinned dependencies while preserving every bootstrap pin.
3. `CTRL-002-questionnaire`: signed pack intake, session/answer revisions, eight-stage UI, readiness findings, ETag/idempotency, and audit.
4. `CTRL-003-demand-approval`: demand validation, prerequisite accept/reject, approval workflow, N-of-M policy hook, and lifecycle guards.
5. `CTRL-004-compiler-worker`: job/outbox schema, lease/claim, compiler invocation, atomic profile outputs, retries/dead-letter, and operation API.
6. `CTRL-005-profile-lock-bundle`: profile review/explanation, offline approval, lock digest, bundle request, and signed-bundle status.
7. `CTRL-006-security-e2e`: RLS denial, CSRF/session, tenant isolation, tamper evidence, accessibility, Playwright journey, and dependency remediation.
8. `CTRL-007-tenant-harness-overview`: ordered status projections, RLS APIs, platform-operator portfolio, tenant overview, plane/harness drill-down, interactive onion plus accessible list, stale-source behavior, WCAG 2.2 AA, and zero-public-browser-request evidence. The coding brief is [`TENANT_HARNESS_OVERVIEW.md`](../TENANT_HARNESS_OVERVIEW.md).
9. `CTRL-FIX-002-phase0-ui-security`: native-link onion semantics, explicit full-digest access, light/dark theme closure, stripe-free status treatment, and tenant-versus-platform audit-table regression coverage.

10. `CTRL-FIX-003-status-consistency`: clock-aware materialization for detail and portfolio, canonical aggregation parity using pinned CON-FIX-001 vectors, and cumulative control regressions; production policies remain denied.
11. `CTRL-INTEGRATE-001-production-overview`: explicit authenticated production composition and durable tenant projection/policy adapters, additive database migration, real route/browser tests and isolated PostgreSQL acceptance. Missing local capacity remains NOT_RUN_ENV_UNAVAILABLE; CONF-A2-001 separately certifies installed behavior.
12. `CTRL-TRANSPORT-001-verifier-bootstrap`: one-time closed transport correction that adopts harness-onion's offline transport byte for byte, retires the hosted workflow, passes NEXT_TELEMETRY_DISABLED=1 to dispatched children and installs the pinned npm closure in-session; verifiable only once VERIFIER-EXT-R04-R11 is installed.
13. `CTRL-FIX-004-page-not-found-status`: page destinations return HTTP 404 for unknown or unauthorized ids by deciding existence before any loading boundary streams; per-page Suspense keeps the loading labels, a structural test guards the rule, and API routes stay unchanged.
14. `CTRL-TRANSPORT-002-raw-byte-runner`: closed transport re-copy of harness-onion's corrected offline runner (MET-VERIFY-007) so the hash-pinned packet digest covers raw bytes and CRLF, bare-CR, byte-order-mark and invalid UTF-8 packets are refused; one stdlib regression test and its own make target; verifiable only once the verifier bundle carrying MET-VERIFY-007's transport pins is installed.
15. `CTRL-TRANSPORT-002A-runner-v9`: transport successor of CTRL-TRANSPORT-002 (published by MET-009): re-copy harness-onion's offline runner ci/run_packet_argv.py at verifier bundle v9's pin byte for byte (283's raw-byte digest and refusals, plus slot 288's posix_spawn child start and its inheritable-descriptor refusal), without changing any other transport file, test, descriptor, make target, product source, dependency, dispatch rule or public contract. Verifiable only once the owner installs verifier bundle v9.
16. `CTRL-CLOSURE-001-verified-reruns`: verified re-runs over CTRL-TRANSPORT-002A (published by MET-018): re-run, under the owner-operated verifier (the installed verifier bundle) on R04's route and at one head, the offline acceptance targets of CTRL-003, CTRL-004, CTRL-005, CTRL-006, CTRL-007, CTRL-FIX-002 and CTRL-FIX-003 (merged before the verifier existed), and commit a declaration of them, so that R00 can record a verified source.mainPin for control-plane.control-web and control-plane.profile-compiler-worker, without changing any product source, test, descriptor, make target, handler, transport file, dependency, dispatch rule or public contract.
17. `CTRL-CONSOLE-HONEST-001-auth-first-console`: auth-first console over CTRL-CLOSURE-001 (published by MET-019): make every control-web mutation authenticate before it parses the request body, make the questionnaire stage page return HTTP 404 for an unknown, other-tenant or signed-out session, make the console honest about what this release cannot do (no enabled write control without a session, no 404 console destination, every unavailable state naming what it waits for), rename the open approval state PENDING to REQUESTED, apply the walkthrough findings J-1, J-2, J-4, J-5 and J-6, and pin the packet runner's refusal messages, without changing the runner, any SQL migration, dependency, dispatch rule or other public contract.
18. `CTRL-SETUP-LATER-001-closed-setup`: closed setup over CTRL-CONSOLE-HONEST-001 (published by MET-PERF-052): close the guided setup part of control-web for the first release: its four pages (questionnaire catalogue, questionnaire stage, demands, profiles) say "Not in this release", its 21 API routes answer 404 NOT_IN_THIS_RELEASE before they read a session, an id or a body, no page links to a closed page, and no shared cache keeps one of these pages; the setup part's own code, components and tests stay, and one constant in the source opens its pages and routes again; no change to sign-in, settings, stores, the status pages' data, a SQL migration, a dependency, a dispatch rule or a public contract.
19. `CTRL-STATUS-HONEST-001-not-known`: status pages without example data over CTRL-SETUP-LATER-001: remove the synthetic example data from everything the running control-web serves: /overview, the plane pages and the harness pages name the 4 planes and 16 harnesses, each "Not known", and say why; /organizations says "Not in this release" and every organization id answers 404; the route store starts empty with source admission denied; no shared cache keeps one of these pages, and the waiting and error texts are plain; the examples stay available to tests and to the local browser preview; no change to a status route, sign-in, settings, stores, a SQL migration, a dependency, a dispatch rule or a public contract.
20. `CTRL-EXIT-001-exit-evidence`: exit evidence over CTRL-STATUS-HONEST-001: commit one record for each control-plane deployable, control-web and profile-compiler-worker, under evidence/exit/, naming its offline acceptance targets, the last verified run and the open limits, and re-run all 27 targets at one head under the installed verifier; the records hold expectations, never results, and claim neither readiness nor the twelve console reads; no change to a product source, a test, a descriptor, a transport file, a dependency or a public contract.
21. `CTRL-SQL-FIX-001-migrations-that-run`: migrations that a real PostgreSQL accepts over CTRL-EXIT-001: three merged files that no installation holds are repaired in place, the order of all six is written down in one place and held by a test, approvals are stored as REQUESTED, a job whose third lease ran out no longer stops the queue, a policy answer of NULL returns no row, the rules for digests, event fields and lists take no empty value, and unique rules stay within one organization; no new migration, table, role, grant, page, route, database connection, dependency, dispatch rule or public contract changes.
22. `CTRL-ASK-PAGE-001-question-page`: over CTRL-SQL-FIX-001, one page of the console, /ask: a person signs in, asks one question and reads one answer with its source and the source's own words, or plain words about why there is none, and signs out. The token stays in the server's memory, and a restart signs everybody out. No check of a token, no roles, no session in a database or on two replicas, no image and no chart. The runs in a browser and with the other services were made on one developer's Mac, outside the official check, and never on Linux.
23. `CTRL-CONSOLE-TRUE-001-status-pages`: over CTRL-ASK-PAGE-001, the status pages stand behind the sign-in of /ask and show what the console really knows of the installation: six programs, the loaded documents and the questions as numbers; whatever it cannot know says 'Not known' and why. A program's state is what the program says itself, over plain HTTP. No check of a token, no state for a plane or a harness, no new service, database or library, no image and no chart. The runs in a browser and with the other services were made on one developer's Mac, outside the official check, and never on Linux. It shares four paths with CTRL-INTEGRATE-001, which is not built; they are closed by name.

Clarification of `task-packets/CTRL-STATUS-HONEST-001.yaml`, sha256 `04d938aac1444e8cabda4a750257d7c58909d8b1ae107934eab8018ebf54e503`: in `excluded`, "components other than the new one" means every component except the new `StatusNotKnown.tsx` and the existing `StatusBoundary.tsx`, in which only the loading and error texts change. The packet's bytes, allowed paths and commands stay as published. "A store" in the same line means a new store or a database store; the route store in `runtime.ts` changes as the contract on `runtime.ts` says.

## `CTRL-001` bootstrap authority

`CTRL-001` starts only from the exact empty public control-plane commit
`fbd3d21da70167b0819caa1dfc017e7c673a1cbe`. It binds SDK-002 neutral
telemetry, the IND-001 common journey, and MET-003 zero-bill policy by exact
public commits and raw digests, without installing or copying predecessor source.
The packet creates only the control foundation: offline OIDC admission/session
primitives, server-derived tenant context, health/readiness, an inert compiler
worker, the first additive PostgreSQL/RLS source contract, two source-only
Containerfiles, an inert Helm chart, and closed offline dispatch.

OIDC uses a regular local issuer registry with inline asymmetric public JWKS.
Remote discovery, token/userinfo calls, client secrets, symmetric keys, passwords,
and caller-selected tenants are forbidden. Authorization state, nonce, PKCE
verifier, session cookie, subject, and token identifiers are retained only as
bounded SHA-256 digests. The opaque `__Host-planeon_session` cookie is secure,
HttpOnly, SameSite=Lax, and server-side; tenant context comes from the selected
issuer binding and cannot be supplied by a body, query, header, cookie payload,
or environment default. Session revisions are append-only `ACTIVE`, `REVOKED`,
or `EXPIRED` records with atomic audit behavior.

The web surface contains only `GET /health/live` and `GET /health/ready` in this
packet. Required issuer-registry, entropy, store, audit, tenant-transaction, and
contract-lock probes must all be ready; optional telemetry can degrade without
authorizing work. The separate worker exposes only command-line health and one-
shot `IDLE_BOOTSTRAP` behavior. Questionnaire, demand, profile, compilation,
bundle, overview, plane, harness, and operator endpoints remain owned by later
packets.

The initial `control` schema contains only tenant, authorization-attempt,
session, session-revision, audit, idempotency, inbox, and outbox tables. Four
NOLOGIN roles, forced RLS, transaction-local organization context, append-only
audit/outbox triggers, and least privilege are mandatory. Static SQL and an
independent in-memory isolation model are source/contract evidence only. Actual
PostgreSQL is `NOT_RUN_ENV_UNAVAILABLE` unless acceptance receives a disposable,
credential-free local cluster; a shared host database is never mutated.

The exact Node, npm, Next.js, React, TypeScript, Prisma, AJV, Vitest, Python, and
uv versions are packet-locked. npm may populate `node_modules` only from a
preprovisioned local cache under the same deny-all-outbound launcher; no install
script, registry lookup, remote font/asset, Vercel service, hosted analytics,
image build, deployment, or retained generated artifact is permitted. Both
source-only images require external digest references, and both Helm components
are independently scalable but disabled by default.

## `CTRL-FIX-001` bootstrap-lineage correction authority

The merged CTRL-001 scaffold exposed two bootstrap-only assumptions that would
otherwise block every later packet: its prefetch gate required `HEAD^1` to be the
empty repository commit, and it required the root dependency maps to equal the
bootstrap maps byte-for-byte. A pull-request merge ref after CTRL-001 necessarily
has current `main` as first parent, and later packets may need dependencies that
their own authority and offline cache pin.

`CTRL-FIX-001` is the sole predecessor-handler correction. It keeps
`fbd3d21da70167b0819caa1dfc017e7c673a1cbe` as the one exact empty history root,
requires full non-shallow ancestry from that root, rejects Git replace/graft
authority, and retains every exact CTRL-001 runtime/dev dependency as a mandatory
subset. Additive dependencies are admitted only when a later packet pins them in
its package lock, packet-local tests, signed root-owned cache inventory, and
offline acceptance. The correction cannot edit the Makefile, dispatcher,
transport, workflow, PORTING ledger, public API, tenant state, or deployment.

## `CTRL-TRANSPORT-001` transport-correction authority

The owner-operated verifier admits a control-plane head only when the head
carries harness-onion's offline transport byte for byte and no hosted workflow,
and `next build` must not attempt telemetry under deny-all outbound isolation.
The merged CTRL-001 transport, workflow and dispatcher predate both rules.

`CTRL-TRANSPORT-001` is the sole, one-time transport correction over
CTRL-001-owned files. Its authority is exactly its 11 allowedPaths: the four
transport files `ci/verify-offline.sh`, `ci/warm-source-isolation.sh`,
`ci/network_canary.py` and `ci/run_packet_argv.py`, equal in bytes and git mode
to harness-onion main `57bb1033e4a68cbb38610987060aedd8e879c7e6`; the deletion
of `.github/workflows/verify.yml`; `ci/zero_bill_scan.py`, which then refuses
any file under `.github/workflows/`; the single `subprocess.run` line of
`ci/run_make_target.py`, which passes `NEXT_TELEMETRY_DISABLED=1` to dispatched
children; its own descriptor `ci/targets/ctrl-transport-001.json`; and the
three new tests `tests/bootstrap/test_no_workflow.py`,
`tests/bootstrap/test_dispatch_child_env.py` and
`tests/bootstrap/test_node_closure.py`. The correction cannot edit the Makefile,
`ci/handlers/**`, any predecessor `ci/targets` descriptor, `PORTING.yaml`,
product source, dependencies or any evidence axis, and the closed dispatcher's
rule loading, matching, ordering and argv rendering stay unchanged. Every later
packet keeps the bootstrap/Makefile/dispatcher/workflow/PORTING exclusion. The
packet is verifiable only once VERIFIER-EXT-R04-R11 is installed.

## `CTRL-TRANSPORT-002` transport re-copy authority

harness-onion MET-VERIFY-007 corrects the shared offline runner
`ci/run_packet_argv.py`. The hash-pinned packet digest becomes the sha256 of
the packet's raw bytes, and packets with CRLF line endings, a bare carriage
return, a UTF-8 byte order mark or invalid UTF-8 are refused. R04 carries the
runner as an exact copy (R04 issue 13, ACCEPT), so the fix reaches R04 only by
re-copying the corrected file.

`CTRL-TRANSPORT-002` is a second closed transport correction over
CTRL-001-owned files. Its authority is exactly its 3 allowedPaths:
- `ci/run_packet_argv.py`, equal in bytes and git mode to the corrected runner
  as published by harness-onion slot 283;
- the one new test `tests/bootstrap/test_packet_raw_digest.py`;
- its own descriptor `ci/targets/ctrl-transport-002.json`.

`ci/verify-offline.sh`, `ci/warm-source-isolation.sh` and
`ci/network_canary.py` stay at their `CTRL-TRANSPORT-001` pins. The correction
cannot edit the Makefile, `ci/run_make_target.py`, `ci/handlers/**`, any
predecessor `ci/targets` descriptor, `ci/zero_bill_scan.py`, `PORTING.yaml`,
product source, dependencies or any evidence axis. The packet adds no
`.github` path.

`CTRL-TRANSPORT-001`'s published packet and historical pins stay as recorded.
Every later packet keeps the bootstrap/Makefile/dispatcher/workflow/PORTING
exclusion and, unless a packet names a new transport authority, the transport
files at this packet's pins. The packet is verifiable only once the verifier
bundle carrying MET-VERIFY-007's transport pins is installed.

## `CTRL-002` questionnaire authority

CTRL-002 consumes the exact merged CTRL-001/CTRL-FIX-001 line, the contracts
release at `2146278a95344cd2a8e22596b2f315b46edffc88`, and the white-goods
certification source at `c6513d71535d56c71869bf889169d798c7b80c9c`. The task
packet pins the questionnaire schema, contract release, pack, journey,
certification lock, artifact manifest, and accepted-pilot bytes independently.
The upstream artifact is currently unsigned and `NOT_RETAINED`; it is provenance
and cannot be presented as an admitted release.

Production intake is local-only and fail closed. A bounded gzip/tar archive,
certification lock/manifest, and Ed25519 release signature are admitted against a
local purpose/validity/revocation trust registry. Identity, archive, index, lock,
contract, journey, and resource digests must agree before YAML or questionnaire
data becomes visible. Tar paths, file kinds/modes/sizes/counts, UTF-8, duplicate
keys, aliases, custom tags, and executable content are closed. The only added
runtime package is exact `yaml` 2.9.0 (ISC, zero dependencies); Node implements
gzip, tar, digest, signature, and canonicalization from its standard library.

The eight stage IDs and order are immutable. Session creation is DRAFT revision
1, the first save starts IN_PROGRESS, review produces deterministic append-only
findings and either BLOCKED or READY_FOR_COMPILATION, and SUPERSEDED remains a
terminal state without a CTRL-002 mutation. Every mutation requires server-
derived OIDC tenant context, CSRF, and idempotency; updates also require a strong
ETag. Exact replay returns the stored response, divergent replay is 409, missing
precondition is 428, stale precondition is 412, and unknown/cross-tenant IDs share
one 404 representation. PostgreSQL source creates only questionnaire_session,
answer_revision, and readiness_finding with forced RLS and append-only history;
without a disposable credential-free local cluster its runtime axis is
`NOT_RUN_ENV_UNAVAILABLE`.

The App Router exposes a responsive `/questionnaires` entry and stable
`/questionnaires/{sessionId}/{stageId}` steps with all eight named stages,
save/resume/review, findings, and accessible loading/empty/error semantics. Full
browser/WCAG certification remains owned by CTRL-006, and the tenant onion/
portfolio overview remains owned by CTRL-007.

## Testing, verification, and acceptance

The `CTRL-001` bootstrap packet declares
`prefetchCommands: [["make","prefetch"]]` and ordered
`offlineAcceptanceCommands:
[["make","bootstrap-e2e"],["make","zero-bill"]]`.
Later packets add lint, type, unit, integration, contract, local E2E, security,
and reproducibility checks as direct argv arrays. The executor supplies the
hash-pinned packet through `HARNESS_TASK_PACKET` and invokes only
`offlineExecution.wrapperArgv: ["./ci/verify-offline.sh"]` for the complete
ordered list.

Acceptance: a local OIDC fixture user completes a white-goods session, sees missing readiness evidence, explicitly accepts prerequisites, approves and locks a deterministic profile, requests a bundle, then sees the selected foundation status in the organization overview and navigates to its plane and harness details. Unselected harnesses remain neutral. Cross-tenant reads/writes return indistinguishable not-found responses; authorized operator portfolio reads are explicit and audited. Stale/source-unavailable summaries serve only the last verified projection with visible freshness loss. Onion/list semantics, keyboard navigation, reflow, reduced motion, and browser traffic pass their accessibility and zero-public-network assertions. Crashing the worker after commit but before publish does not lose or duplicate the operation/event.

## Release and rollback

- Web and worker images share a release version but have independent digests. Database migrations use expand/contract and remain compatible with the previous ready release.
- Rollback deploys previous images and uses only backward-compatible schema. Automatic destructive migration rollback is prohibited.
- Questionnaire/profile revisions are append-only; lifecycle correction creates a superseding revision.

## Zero-bill rules

- Local assets only; no email/SMS/analytics/payment/hosted-model calls. OIDC and PostgreSQL are tenant/operator supplied.
- CI and builds use self-hosted runners and locked local npm/uv inputs; every
  packet-declared uv argv carries `--offline`, `--frozen`, and `--no-sync`.
  There is no Actions storage/cache/Packages, scheduled workflow, or remote
  browser service.
- Bundle request cannot include cloud provisioning or paid-provider requirements; static and runtime egress tests enforce the rule.

## Early Linux implementation gate

CTRL-FIX-003 remains the next source-only status correction. CTRL-INTEGRATE-001
requires fresh CONF-LINUX-001 native Linux AMD64 baseline PASS before runtime
coding. Build Next.js standalone output and native Node dependencies in the
pinned Linux target; never copy workstation .next/node_modules. Verify container
startup, arbitrary non-root UID, read-only filesystem, PostgreSQL migration/RLS
and restart with real evidence. The overview's status model must keep Linux
qualification distinct from source, installation and tenant acceptance.

Detailed steps, cases, evidence bindings and rollback:
[Linux readiness](../alpha-2/LINUX_READINESS.md). Full Alpha-4 enterprise
certification and tenant acceptance remain independent.
