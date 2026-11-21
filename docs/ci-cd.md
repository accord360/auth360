# CI and delivery

Auth360 follows the checked FinSnap/Portfolio convention: branch CI, manual
native Linux builds, GHCR publication and a reviewed proposal to the companion
infra repository's `dev` branch. Branch promotion does not create a dev cluster;
production remains the only live environment. Auth360 activation is separately
manual because its generated workloads require private runtime configuration,
independent identity keys and measured-capacity acceptance.

The workflows are in the **hidden** `.github/workflows` directory:

| File | Responsibility |
| --- | --- |
| `ci.yml` | Branch pushes, pull requests and merge queue verification; never publishes/deploys |
| `cd.yml` | Manual seven-image delivery, optionally proposing an infra `dev` PR |
| `publish-k0s.yml` | Shared native image publisher, callable from CD or run directly |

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
The two legacy API/web build checks and web runtime verification remain as
regression coverage. No live credentials or deployment are needed for CI.

## Manual publication

Run **Build, Push & Propose Auth360 Images** from the intended source branch.
`source_ref` may select an exact reviewed commit; empty uses the selected workflow
revision. The shared publisher resolves it once and checks out that immutable
commit for every matrix job. Tags and OCI revision labels identify the **built**
commit, including when it differs from the workflow's own revision.

All builds run native `linux/amd64` on GitHub's Ubuntu runners:

| Component | Repository suffix | Build |
| --- | --- | --- |
| Platform API | platform-api | apps/auth360-api/Dockerfile, kubernetes-api |
| Worker | worker | apps/auth360-api/Dockerfile, kubernetes-worker |
| Platform UI | platform-ui | apps/auth360-ui/Dockerfile |
| Customer API | customer-api | apps/customer-identity-api/Dockerfile |
| Customer UI | customer-ui | apps/customer-identity-ui/Dockerfile |
| Sales Genie | sales-genie | apps/examples/sales-genie/Dockerfile |
| Bootstrap | bootstrap | infra/platform/bootstrap/Dockerfile, kubernetes context/target |

Repository names are `ghcr.io/<owner>/<repo>-<suffix>`. Tags are
`sha-<full-built-commit>`; deployment references use the returned manifest digests.
BuildKit supplies SBOM/provenance. `GITHUB_TOKEN` needs package write permission;
there is no SMTP/KMS credential in the build. Package visibility/pull access and
fresh release vulnerability review must be verified before runtime use.

The `auth360-k0s-release` artifact contains seven immutable pins in `release.json`
and the resolved source identity in `source.json`. PostgreSQL is separately
operator-reviewed and is not built by this workflow. The prior two-image legacy
release/semver publisher is replaced by this manual platform flow; publishing a
GitHub release does not implicitly deploy the new platform.

GitHub requires manual workflow registration on the default branch before it can
be dispatched. Updating only the source branch does not register a new workflow.
The existing `cd.yml` entry point avoids introducing another delivery entry point;
its reusable publisher and helper must be present in the chosen workflow revision.

## Optional infra proposal

The default `propose_deployment=false` publishes artifacts only. Opting in also
requires a reviewed `postgres_image` with an immutable SHA-256 digest and
`INFRA_REPO_TOKEN` available to the `production` environment. Scope that token to
contents/pull requests for `awwwkshay-org/awwwkshay-infra`, and protect the
production environment with reviewers before enabling proposals.

The proposal job checks out the exact built application source and the workflow's
reviewed tooling separately, downloads this run's source/pin artifacts, and calls
`scripts/prepare-k0s-deployment.py`. It rejects missing/foreign/mutable/zero pins,
source mismatches, automatic Auth360 registration and approved activation flags
before writes. The canonical renderer produces review manifests, then the normal
portable sync exports only Auth360 workload files. No static Secrets are emitted.

A run-specific branch opens a PR against infra **dev**, using a normal push that
cannot overwrite an existing reviewed branch. It does not modify root Argo
registration, DNS, other applications or live cluster state. Review manifests
still have example runtime IDs, false DNS/secret/capacity gates and Sales Genie
disabled. The PR explicitly says it is not deployable approval. Promote reviewed
infra changes to `main`, complete private configuration/preflight and live
acceptance, then authorize manual Argo sync; an image PR alone cannot activate
Auth360. Workforce remains unavailable.

## Local pipeline checks

```sh
python3 scripts/test-k0s-delivery.py
python3 infra/kubernetes/test_render.py
uv run ruff check scripts/prepare-k0s-deployment.py scripts/test-k0s-delivery.py
uv run ruff format --check scripts/prepare-k0s-deployment.py scripts/test-k0s-delivery.py
actionlint .github/workflows/ci.yml .github/workflows/cd.yml .github/workflows/publish-k0s.yml
```

Full source checks and actual image/release limitations are in the
[verification record](../openspec/changes/deploy-auth360-on-k0s/verification.md),
[security checkpoint](security/commit-readiness-2026-11-15.md) and
[Kubernetes runbook](../infra/kubernetes/README.md). Changing workflow/tooling does
not retrospectively establish a native build, passing remote CI or a production
acceptance result.

Frontend tool updates must keep the Vite+ CLI, aliased Vite core and bundled
Vitest versions aligned in the workspace overrides and container/CI setup.
TypeScript remains on the API generator-supported 5.9 series while
openapi-typescript declares its `^5.x` peer requirement.
