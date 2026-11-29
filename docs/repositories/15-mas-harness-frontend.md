# Repository Plan: `mas-harness-frontend`

## Purpose and boundaries

R15 is the programme's UI repository (kind product). It holds:
- the component library: the shell and the core components, built from Design-UX's tokens;
- the mocks and types generated from the published contracts;
- the screen packages of the three consoles: tenant-admin and tenant-client, which R04's `control-web` mounts under
  PRODUCT-SHELL-001's role-based shell; the platform console's screens; and the Channel package, which `control-web`
  mounts as a panel and which is also the Reference channel client (FT-SD-005).

Non-goals:
- No server code, route handler, database, image or deployment. The deployables stay in R04 (and R05 for the experience
  gateway). R15 writes no page in another repository.
- Packages import no Next.js, so the channel package embeds in any React host. No store library, CSS framework or
  run-time styling library.
- No hand-written mock. A mock is generated only from a published contract at a pinned digest. A screen whose contract
  is not published is built as static states only.
- No personal data, customer data or session content in any fixture. Sessions are shown without their content.
- No remote asset at run time: no CDN, remote font, hosted analytics or phone-home.

## Repository structure and exact tree

This tree projects the current task-packet `allowedPaths`: those of UI-REPO-BOOTSTRAP-R15 (slot 299), the first
packet naming this repository. LICENSE, the owner's initial commit, is no packet's path.

```text
mas-harness-frontend/
├── .gitignore
├── README.md
├── SECURITY.md
├── NOTICE
├── .node-version
├── package.json
├── ci/
│   ├── verify-offline.sh
│   ├── warm-source-isolation.sh
│   ├── network_canary.py
│   └── run_packet_argv.py
├── tokens/
│   └── source/
├── tools/
│   ├── token-export.mjs
│   └── css-media.mjs
├── packages/
│   └── tokens/
│       └── dist/
└── tests/
    └── tokens.test.mjs
```

That packet (under "## PR packets") lays down these first files in R15 itself, beside the owner's LICENSE:
- `LICENSE` (the owner's initial commit 0bb2499e, kept byte for byte), `README.md`, `SECURITY.md`, `NOTICE`,
  `.gitignore`, `.node-version` (24.20.0) and `package.json` (private, type module, engines node 24.20.0, no
  dependencies);
- `ci/`: the offline transport files that the verifier row names, byte for byte;
- `tokens/source/`: `tokens.json` (Design-UX's `design/tokens/tokens.json`, byte for byte) and `PROVENANCE.json`
  (schema id, bridge path, sourceSha256, bridgeCommit, token count);
- `tools/token-export.mjs` and `tools/css-media.mjs`, standard library only (the second resolves named breakpoint
  conditions);
- `packages/tokens/dist/`: `tokens.css`, `tokens.js`, `tokens.d.ts` and `MANIFEST.json`;
- `tests/tokens.test.mjs` (node:test, checks X1 to X11 of R15-TOKEN-EXPORT r4; X12 to X15 join with the library's
  CSS).

Planned roots, each added by its own R15 PR:
- `packages/ui/`: the shell (W1) and the components, starting with DUX-C1-SPEC's six;
- `packages/contracts-types/` and `packages/mocks/`: generated only, each file carrying its contract's digest;
- `packages/screens-console/`, `packages/screens-channel/`, `packages/screens-platform/`;
- `gallery/`: Vite. Every component state is a page;
- `e2e/`: Playwright over the gallery, with axe-core injected.

## Deployables and toolchain

- No deployable. The outputs are packages.
- Toolchain: Node 24.20.0 LTS (the bootstrap's exact pin); the packages are written in TypeScript.
- Every package version is UI-FOUNDATION-PINS-001's pin. That dossier follows this record, and this plan names no version
  of its own.
  - Part 1, records of pins already on file: TypeScript, React and React DOM, Vite, Vitest, AJV, fast-check, Playwright's
    test runner, and three type packages.
  - Part 2, after the owner's two-part fetch: react-aria-components, TanStack Query, MSW, openapi-typescript, axe-core,
    the Linux natives and a Linux browser.
  - Then AG-UI and CopilotKit, at RUN-UI-ADOPT-PINS-001's pins.
- The cap is 15 direct dependencies plus 3 type packages. A 16th needs a dossier amendment and the owner's word.
- Installs are offline, from a preprovisioned cache or the owner-held mirror by digest, with install scripts off.
- Every package is at least 7 days old at its fetch.
- Browser tests drive a browser already on the machine. Playwright's own download is not used.

## Owned APIs, events, and stores

None. R15 consumes the contracts that R01 publishes. Each is pinned by its file's sha256 plus R01's commit. Today the pin is
R01 `mas-harness-contracts` at `e9de8e53cf036a90a03b1e114eba08fc0ba89ae3`.

| contract | file | sha256 | what it covers |
|---|---|---|---|
| control-web lifecycle | `openapi/control-plane.openapi.json` (info.version 0.1.0) | `a44f594bc80d32499160cbee23e18af315b0e5ace7cdf3945c730a853bf619b2` | `/api/v1alpha1/approvals/{approvalId}`, `.../decision`, `/api/v1alpha1/operations/{operationId}` |
| tenant status | `openapi/status.openapi.json` (info.version 0.1.0) | `2046769e26ce55012ecbacb979de70cd004790b549995b83afcdb327f98dde13` | `/api/v1alpha1/overview`, `/planes/{planeId}`, `/harnesses/{harnessId}`, `/organizations`, `/organizations/{organizationId}/overview` |
| events | `asyncapi/harness-events.asyncapi.json` (AsyncAPI 3.0.0, info.version 0.1.0) | `f9627bd4c91fab2a14fefbf3c7757d048d958c3ffe5763ba53ea94a6405caa5e` | the harness event channels |
| the experience gateway's `/experience/v1` | none published yet | at pinned digests when published | the channel's routes |
| control-web's other routes (questionnaires, sessions, demands, profiles, bundles) | none published yet | at pinned digests when published | the set-up screens |
| channel wire | AG-UI events | RUN-UI-ADOPT-PINS-001's pin | the channel's event stream |

- R15 changes none of them. A missing read is a request to R00 (R15-SCREEN-CONTRACT CR-1 to CR-5).
- Contract files are never copied into R15. Generated types and mocks are R15's own output, from the pinned file. Each
  generated file carries the contract's file sha256 and R01 commit.

## Dependencies

- **Contract and source:**
  - R01's OpenAPI and AsyncAPI documents, at pinned digests;
  - Design-UX's `design/tokens/tokens.json`, at a pinned digest;
  - R02's TypeScript client, when it ships. Until then, types only are generated here.
- **Build artifacts:** UI-FOUNDATION-PINS-001's pins.
- **Downstream:**
  - R04's `control-web` mounts the console and channel screen packages;
  - R04's platform console deployable (PLATFORM-CONSOLE-001) mounts the platform screens;
  - the Reference channel client is the channel package.
- **Graph edges** (FRONTEND-OPENING section 4; consumer to provider):
  - R15 from the contracts (R01) and R15 from the SDKs (R02): contractSource edges, R15's `dependsOn` in the successor
    registry (`architecture/repository-registration/repositories.json`);
  - the control plane (R04) from R15: a buildArtifact edge (control-web consumes R15's packed packages), so R04's
    `dependsOn` is unchanged. Its line is in R04's plan, under "## Dependencies".
- **The experience web module** (`provider.planeon.experience-web`): R15 is its intended owner. The move lands in its
  own later step (roadmap item UI-MODULE-OWNER-R15, with its own pin census); until then the module stays registered
  where it is today, with R05. After the move:
  - its install unit is R15's channel screen package, which is also the Reference channel client (FT-SD-005), no
    longer R05's `reference-channel-ui`;
  - R05 hosts no UI (owner ADOPT-D1) and keeps `module.runtime.experience.experience-gateway` and
    `provider.planeon.experience-agui`.
  - The module's intent is unchanged: local assets, CSP, a base path, OIDC with PKCE, and explicit feature flags.
  - The page that embeds the package (R04's `control-web`, or a bank's own React host) supplies the origin, the
    sign-in and the CSP. The package adds no network call of its own.
  - The bootstrap (UI-REPO-BOOTSTRAP-R15) does not wait for the move.

**Delivery to R04** (decision, with R04's conditions R04-R15-PKG-R):
- **The release.** Each R15 package release is an `npm pack` tarball under its scoped package name. R15 publishes a
  release record per package: name, exact version, sha512 and sha256. R00 publishes the record (C25).
- **The pin.** R04's `control-web` pins each R15 package at an **exact version under its scoped name**, with the
  tarball's sha512 as the integrity in its lock. A `file:…tgz` spec is refused. R04 pins the release record in its own
  consumer packet.
- **The bytes.** The tarball comes from the owner-held mirror by sha512, then from control-web's held offline npm cache.
  There is no registry lookup.
- **The install.** Only `npm ci --offline --ignore-scripts`.
- **R04's CI checks:**
  - the lock's sha512 equals the release record;
  - no consumed package has `hasInstallScript`;
  - the react and react-dom peer ranges of each R15 package admit 19.2.0;
  - full integrity is kept in the lock.
- **The first delivery.** R04 runs one offline experiment on the hub's word, to show that an exact-version spec resolves
  from the held cache with no network. If it fails, an R04 packet decides the fallback.
- **Change.** An upgrade or a rollback is a new R04 packet that changes the pin. A new R15 release reaches R04 only that
  way.
- control-web's placement record does not change. The edge R15 to control-web goes in R04's plan, under
  "## Dependencies".
- R15's package manifests declare react and react-dom as peers, not dependencies. Development tools (msw, Vitest,
  Playwright, axe-core, openapi-typescript) are never a dependency of a release, so R04 consumes none of them.

## Warm-source mapping

None. The repository holds no warm source and no reuse index entry. The current platform's navigation is a coverage
checklist only (owner, 11-24). Nothing is copied from it.

## PR packets

One harness-onion packet names R15 as its repository: `UI-REPO-BOOTSTRAP-R15` (slot 299). As the first, it
removed the three registered-without-packet exemptions (tests/test_task_packets.py,
tests/test_packet_declaration_consistency.py and scripts/validate_readiness.py). R15 is registered by MET-017 (kind
product, with no releaseSet member).

R15's PRs, in R15's repository, in order:
- UI-REPO-BOOTSTRAP-R15, the packet above: a source-only shell from the exact owner-created commit
  `0bb2499ee7081bd3ffd791012067fa8809c0d428`. It has:
  - exact Node 24.20.0 and no third-party dependency;
  - the token source and its export;
  - one check of the export with Node's built-in test runner;
  - no image and no deployment.
  Verifier bundle v10 carries its row and is installed before slot 299's verify; it becomes verifiable in R15's
  repository only after slot 299 merges.
- UI-FOUNDATION-001, in Design-UX's order:
  - tokens T1 (motion), T2 (target size) and the breakpoints, which the owner approved on 2026-11-24. The token source
    pinned is the T4 lock's source of record: 132 tokens, `tokens.json` sha256
    `94c838bb10f06356e54cbf6a3b234cb1a241ddbae2a8a24e7b241fbbc8ed716c` at bridge commit
    `e2b2a8baa3dc5a41b588ff66f5f77b8620fc4650`;
  - then DUX-C1-SPEC's six components (drawer, stat-tile, time-range, term, layout-switch, node-table), each with its
    numbered checks;
  - then W1, the shell, as the library's first deliverable.
  Design-UX passes or fails it with its page matrix.
- Screen packages, one PR per screen group. Tenant overview (FT-CO-006) and the Approval screen (FT-CH-009) come
  first, then the platform console's opening view (incidents and health).

UI-FOUNDATION-PINS-001, the dossier, is a harness-onion packet that R00 publishes. It is not an R15 PR.

## Testing, verification, and acceptance

- **Bootstrap:**
  - `prefetchCommands: []`;
  - ordered `offlineAcceptanceCommands: [["node","--test","tests/tokens.test.mjs"]]`;
  - the executor supplies the hash-pinned packet through `HARNESS_TASK_PACKET` and invokes only
    `offlineExecution.wrapperArgv: ["./ci/verify-offline.sh"]`.
- **Later packets add, as direct argv arrays:**
  - the type check;
  - unit tests (Node's runner, or Vitest's Node environment);
  - generated-file drift checks, against each contract's digest;
  - contract tests at each join, with TECH-CONTRACT-PARITY-001's vectors;
  - gallery browser tests with Playwright and axe-core: WCAG 2.2 AA, keyboard-only approval, 375 to 1280 px, light and
    dark, reduced motion.
- Unit and browser runs are heavy class: one at a time, none during a verify.
- Every screen reports one state: static, mocked, integrated or evidenced. Only USER-PATH-CHECK-001's evidence on the real
  service makes a screen done.

## Release and rollback

- A merge publishes the source. A package release is an `npm pack` tarball with a release record (name, exact version,
  sha512, sha256), and a consumer pins its exact version and sha512.
- Rollback is the consumer's new packet pinning the previous release record, or the revert of the PR.
- Generated files are never edited by hand. They are regenerated from a new contract or token digest in the same packet.
- Under the owner's release-model answer "Inside, expected later (Recommended)", R15's row is not yet expected in a
  release lock.

## Zero-bill rules

- No file under `.github/`. No hosted runner, Actions cache, artifact or package. The owner's verifier is the only CI.
- No network in acceptance.
- Fonts (Poppins, Inter) are bundled only after a licence read, and are never fetched at run time.
- No analytics, CDN or hosted service.
