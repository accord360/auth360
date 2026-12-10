# CI and delivery

Auth360 follows the checked FinSnap/Portfolio convention: branch CI, manual
native Linux builds, GHCR publication and a reviewed proposal to the companion
`accord360/accord360-infra` repository's `dev` branch for review and promotion through `qa` to `main`. Auth360 activation is separately
manual because its generated workloads require private runtime configuration,
independent identity keys and measured-capacity acceptance.

The workflows are in the **hidden** `.github/workflows` directory:

| File | Responsibility |
| --- | --- |
| `ci.yml` | Branch pushes, pull requests and merge queue verification; never publishes/deploys |
| `cd.yml` | Manual image publication, optionally proposing an infra `dev` PR |

## Continuous integration

Existing Rust/PostgreSQL and SSR/frontend/contract/browser checks remain intact.
Cargo uses the lockfile with warnings denied. Frontend tools use the pinned
Vite+/Node/pnpm setup; fixture databases are disposable and need CREATEDB.
There is no frontend Rust/WASM requirement for Auth360's React/Start consoles.
The Rust job omits dev/test debug symbols to keep the workspace and separate
product fixture dependency graphs within hosted-runner disk capacity. Debug
assertions and all test suites remain enabled; its cache is isolated from the
former debug-symbol builds.
Its 45-minute bound includes a cold workspace build, both product database
fixture suites and the final cache save; the full tests previously completed
just inside 30 minutes before cache cleanup exceeded the former job limit.

CI now covers branch pushes as FinSnap/Portfolio do, while preserving PR/fork and
merge-queue checks. It validates the portable renderer and release-proposal
failure cases offline, and builds all seven production deliverables without
pushing. Hardened platform targets are `kubernetes-api` / `kubernetes-worker`.
Retired API/web images are no longer built. Maintained production browser checks
cover platform and Customer Identity routes, English/Hindi persistence and browser-zone
display with disposable API fixtures. Native authentication guards and consent have
current UI regression tests; legacy managed/standalone TLS rehearsals are historical.
No live credentials or deployment are needed for CI.

## Manual publication

Run **CD** from the intended source branch. It is the only manually runnable
workflow; CI runs automatically. By default CD publishes the six core images
only. Enable `include_examples` to publish all publishable examples (currently
Sales Genie), and `propose_deployment` to request the separate infrastructure review PR.
Use GitHub's built-in **Use workflow from** selector to choose the branch or tag.
CD checks out the exact event commit (`github.sha`) from that selection, resolves
it once and checks out that immutable commit for every matrix job. Tags and OCI
revision labels identify that same commit.

All builds run native `linux/amd64` on GitHub's Ubuntu runners:

| Component | Repository suffix | Build |
| --- | --- | --- |
| Platform API | platform-api | apps/auth360-api/Dockerfile, kubernetes-api |
| Worker | worker | apps/auth360-api/Dockerfile, kubernetes-worker |
| Platform UI | platform-ui | apps/auth360-ui/Dockerfile |
| Customer API | customer-api | apps/customer-identity-api/Dockerfile |
| Customer UI | customer-ui | apps/customer-identity-ui/Dockerfile |
| Sales Genie (opt-in) | sales-genie | apps/examples/sales-genie/Dockerfile |
| Bootstrap | bootstrap | infra/platform/bootstrap/Dockerfile, kubernetes context/target |

Repository names are `ghcr.io/<owner>/<repo>-<suffix>`. Tags are
`sha-<full-built-commit>`; deployment references use the returned manifest digests.
BuildKit supplies SBOM/provenance. `GITHUB_TOKEN` needs package write permission;
there is no SMTP/KMS credential in the build. Package visibility/pull access and
fresh release vulnerability review must be verified before runtime use.

The `auth360-k0s-release` artifact contains six core immutable pins (seven when
Sales Genie is selected) in `release.json`
and the resolved source identity in `source.json`. PostgreSQL is separately
operator-reviewed and is not built by this workflow. The prior two-image legacy
release/semver publisher is replaced by this manual platform flow; publishing a
GitHub release does not implicitly deploy the new platform.

GitHub requires manual workflow registration on the default branch before it can
be dispatched. Updating only the source branch does not register a new workflow.
All source resolution, image builds, artifact assembly and the optional proposal
run within `cd.yml`; there is no separate publisher workflow. The proposal waits
for the complete release artifact and uses the same resolved source commit.

## Optional infra proposal

The default `propose_deployment=false` publishes artifacts only. Opting in also
requires `INFRA_REPO_TOKEN` available to the `production` environment. Scope that
token to contents/pull requests for `accord360/accord360-infra`, and protect the
production environment with reviewers before enabling proposals.

CD has exactly two checkboxes: **Also publish examples** and **Open or update a
infra dev review PR for promotion through qa to main**. GitHub's built-in workflow selector
chooses the source; no source or PostgreSQL text input is needed.

For proposals only, the helper reads the checked-out infra `dev` Auth360
`release.json` (when present), CNPG Cluster `spec.imageName` values and worker
`postgres_image` in `k8s/argocd/workloads/auth360/base/resources.json`. Existing
non-placeholder pins must agree and take precedence over any environment value.
A digest is the SHA-256 identity of the exact image content; PostgreSQL also keeps
its numeric version tag so CNPG can validate upgrades. Conflicting or mutable
production pins fail instead of being replaced.

Before the first proposal, infrastructure currently has zero-digest placeholders
and no approved PostgreSQL release pin. Configure the **production environment
variable `AUTH360_POSTGRES_IMAGE`** once with a reviewed CNPG-compatible
`image:version@sha256:<64 hex characters>` reference. Missing/zero/mutable pins
fail before proposal writes. The observed older 16.4 candidate is unreviewed and
is not used. No registry lookup or automatic database upgrade is performed.
After a real pin is promoted into infra `dev`, subsequent proposals reuse it.
Image-only publishing requires neither that variable nor infra credentials.

The proposal job checks out the exact built application source and the workflow's
reviewed tooling separately, downloads this run's source/pin artifacts, and calls
`scripts/prepare-k0s-deployment.py`. It rejects missing/foreign/mutable/zero pins,
source mismatches, automatic Auth360 registration and approved activation flags
before writes. The canonical renderer produces review manifests, then the normal
portable sync exports only Auth360 workload files. No static Secrets are emitted.

A run-specific branch opens a review PR against Accord360 Infra
**dev**, using a normal push that
cannot overwrite an existing reviewed branch. It does not modify root Argo
registration, DNS, other applications or live cluster state. Review manifests
still have example runtime IDs, false DNS/secret/capacity gates and Sales Genie
disabled. The PR explicitly says it is not deployable approval. Review and promote the infra PR through `dev` → `qa` → `main`, complete private
configuration/preflight and live acceptance, then authorize manual Argo sync; an image PR alone cannot activate
Auth360. Dev/QA promotions validate without deploying. A qualifying merge to
infra `main` can automatically reconcile shared production infrastructure; review
that workflow effect before merging even though Auth360 activation stays manual.
Workforce remains unavailable.

## Local pipeline checks

```sh
python3 scripts/test-k0s-delivery.py
python3 infra/kubernetes/test_render.py
uv run ruff check scripts/prepare-k0s-deployment.py scripts/test-k0s-delivery.py
uv run ruff format --check scripts/prepare-k0s-deployment.py scripts/test-k0s-delivery.py
actionlint .github/workflows/ci.yml .github/workflows/cd.yml
```

Full source checks and actual image/release limitations are in the
[verification record](../openspec/changes/deploy-auth360-on-k0s/verification.md),
[security checkpoint](security/commit-readiness-2026-11-15.md) and
[Kubernetes runbook](../infra/kubernetes/README.md). Changing workflow/tooling does
not retrospectively establish a native build, passing remote CI or a production
acceptance result.
