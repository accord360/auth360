# UI migration runbook

The replacement is `apps/auth360-web` (TanStack Start with SSR). The Rust API,
domain behavior, and database remain authoritative. The retired Dioxus source was removed after production/rollback verification,
as explicitly requested on 2026-10-20. Its tested image remains available for
image-based rollback.

## Development

The installed global `vp` delegates project commands to the pinned local Vite+.
Node is pinned in `.node-version`, pnpm in `package.json`, and dependencies in
`pnpm-lock.yaml`. Do not replace this workflow with direct pnpm commands.

```sh
vp install --frozen-lockfile
vp dev
vp check
vp run typecheck
vp test run
vp run contracts:generate
vp run contracts:check
vp build
```

The web server uses port 3002 for local development. Copy the new app's
`.env.example` for local development. Production images require explicit
`ENVIRONMENT`, `API_URL`, deployment mode, trusted public UI origin, and secure
cookies. `API_URL` is never a public browser environment variable.

Every visible React form field uses shadcn `Field`, `FieldLabel`, and where
applicable `FieldDescription`/`FieldError`, grouped with `FieldGroup` or `FieldSet`.
Interactive forms retain TanStack Form + Zod; do not introduce React Hook Form or
the shadcn `Form` wrapper. Non-hydrated authentication documents use the same
Field presentation with ordinary server-submitted HTML forms.

For a production-build browser check against a running API:

```sh
WEB_TEST_URL=http://localhost:3005 API_URL=http://127.0.0.1:3101 \
  AUTH360_E2E_API_LOG=/path/to/isolated-api.log vp run test:e2e
```

Playwright starts the production SSR output. Install its browser through
`vp exec playwright install chromium` if needed. Run `vp build` first.
The opt-in real-API case creates synthetic fixtures and covers signup, verification,
Tenant detail/Realm creation, direct reloads, inaccessible Tenant handling, login,
and logout. Without `AUTH360_E2E_API_LOG`, that case is explicitly skipped.

## Python automation

All files under `scripts/` are Python. Standard-library scripts run with Python
3.11 or newer. Install `uv` to run scripts with pinned isolated dependencies:

```sh
python3 scripts/migration-inventory.py --check
vp run contracts:check
AUTH360_E2E_API_URL=http://127.0.0.1:3101 \
  python3 scripts/identity-plane-journeys.py /path/to/isolated-api.log
AUTH360_E2E_API_URL=http://127.0.0.1:3101 AUTH360_E2E_BASE_URL=http://localhost:3005 \
  python3 scripts/identity-plane-security-checks.py /path/to/isolated-api.log
AUTH360_E2E_API_URL=http://127.0.0.1:3101 \
  python3 scripts/realm-oauth-onboarding-journey.py /path/to/isolated-api.log
```

These HTTP journeys need a disposable local API with local communication delivery
and `AUTH360_SIGNING_BACKEND=local_dev`. Its development signing encryption key
must differ from its client-secret key. They use public API operations for signing
keys and Client setup; no direct database seeding is needed. The onboarding script
starts and stops its own Rust example resource server on port 4111.

`uv run scripts/principal-identity-browser-e2e.py` preserves the historical browser
scenarios but still requires retired operator-role fixtures. It has been converted
and syntax/lint checked, not executed against those unavailable fixtures. Current
Start UI coverage lives in `apps/auth360-web/tests`; the retained utility does not
prove those scenarios pass on Start. Archived OpenSpec evidence keeps its historical
script names unchanged.

## Parity and contract coverage

`ui-parity.json` maps 55 maintained page routes (including dedicated Client/Resource Server editors,
Scope/Permission pages and Tenant/Realm directories) to replacement URLs and
acceptance journeys. Its `server_routes` section preserves separate auth/form
routes, and `accepted_specs` records the behavior baseline. Each feature must
also cover mutation success, validation, permission denial, not-found, and
upstream failure where applicable; a route existing alone does not prove parity.

`api-operations.json` is independently extracted from mounted API router
composition, including shared prefix-based OAuth administration route factories:
126 explicit managed method/path pairs and 84 standalone pairs. Regenerate/check
both inventories with `python3 scripts/migration-inventory.py [--check]`.

The API-owned OpenAPI exporter covers **126/126 managed operations** and
**84/84 standalone operations**, including management/Realm administration,
self-service authentication, OAuth/OIDC, discovery/JWKS and health/readiness.
`vp run contracts:check` validates all references, checks generated drift and
requires complete independent route coverage. `vp run contracts:coverage` is an
explicit alias for that same completeness gate. Run
`uv run scripts/test-api-contracts.py` for dangling-reference regression tests.

## Verification order and cutover

### Reproducible production verification

Run the complete browser suite against disposable databases using a PostgreSQL
administrative connection with `CREATEDB`:

```sh
DATABASE_URL=postgres://postgres:postgres@127.0.0.1:55432/postgres \
  uv run scripts/web-browser-journey.py --verify-build-secrets
```

The runner creates randomly named databases, provisions management and Realm
fixtures, runs both production-built deployment modes, and drops only its own
databases. It checks existing links, expired/revoked sessions, onboarding, hosted
PKCE consent, management/Realm authorization changes, palettes, responsive
layout, and server-only canaries in published files/maps, UI responses, browser
storage/caches and captured logs. It also runs an unavailable-upstream phase.
The optional disabled-signing browser scenario requires its separately
documented deployment fixture and is reported as skipped by the default run.

```sh
docker build -f apps/auth360-web/Dockerfile -t auth360-web-migration-check .
python3 scripts/web-runtime-checks.py
```

The runtime check uses a local TLS reverse proxy with a certificate trusted only
by its process, a synthetic upstream, and task-owned containers. It verifies
SSR, exact public-origin handling, Secure/HttpOnly cookies, cross-site rejection,
request correlation, configuration failures, and SIGTERM draining in both modes.
The image uses a 25-second shutdown timeout; Compose allows 30 seconds, longer
than the 10-second upstream timeout. This local rehearsal does not deploy a
public service or change system certificate trust.

### Transition deployment configuration

Use `docker compose --profile apps up --build` (or `web`) for managed Start,
`full`/`full-web` to include the Rust test services, and `standalone` or
`standalone-web` for the separately configured standalone deployment. Every UI
profile builds `apps/auth360-web/Dockerfile`; no profile builds the retired UI.
Set `AUTH360_UI_STANDALONE_REALM_ID` to the existing standalone Realm ID.

In production, supply explicit `ENVIRONMENT=prod`, private `API_URL`,
`AUTH360_UI_ACCESS_MODE`, trusted HTTPS `AUTH360_PUBLIC_UI_ORIGIN` and
`AUTH360_UI_SECURE_COOKIES=true`. TLS terminates at the proxy, which preserves
Origin/cookies; forwarded Host does not establish trust. Keep the protocol issuer
stable. Complete the API's existing bootstrap/signing prerequisites through the
operator workflow; never bypass readiness. The 25-second Node shutdown timeout
fits the 30-second Compose grace period and 10-second upstream timeout.

CI builds API and Start images and runs Rust, frontend, complete-contract,
production-browser and TLS/runtime gates. CD publishes `-api` and `-web` images,
with provenance and SBOM attestations. GitOps proposals use the Start image by
default while retaining the existing UI workload/image alias setting. There is no
`UI_RUNTIME` toggle or Dioxus build dependency after source retirement.

### Retained rollback artifact and rehearsal

Before source retirement, the Dioxus image was built and retained locally as
`auth360-dioxus-rollback-check:2026-10-20` (image ID
`sha256:9a1b32ad0bb682569ec8f703d6cbc0d327ea40e792e47bac3b12fc4ad2e066bc`).
This is a local image ID, not a published registry digest. Export/publish and
record an immutable registry reference before relying on it in another environment.

`uv run scripts/web-browser-journey.py --verify-rollback` rehearses both UI
images against newly created real API databases. It uses one fixed public
origin and explicitly changes its proxy target, verifies sessions issued by
either implementation across Start → Dioxus → Start and the reverse, and opens
API-issued recovery links through both versions. Both managed and standalone
rehearsals passed before deleting source. It requires that retained image plus
`auth360-web-migration-check`; it never builds the retired frontend. API keys,
issuer, schema and domain state remain unchanged during the switch.

A live rollback uses the retained image with the same private API URL, public
origin, mode, standalone Realm ID and cookie policy. Route an entire browser
consistently to one implementation. Verify readiness, authenticated deep links,
verification/recovery and hosted OAuth before returning general traffic.

### Release status and observation

The user explicitly approved finishing this change at verified repository/Compose
cutover on 2026-10-20, with production rollout tracked separately. All 52 migration
tasks are complete. The repository and every maintained UI Compose profile use
Start; no external deployment, publication or public traffic switch was performed.

Local observation covers the completed production-built browser suites in both
modes, contract and secret guards, TLS/runtime checks, image startup and graceful
shutdown. The fixed-origin rollback rehearsal verifies consistent routing and
cross-version sessions/recovery against unchanged API/database state. Retain the
local rollback image without automatic deletion; before a production rollout,
record its durable immutable reference and an environment-specific retention and
observation window in the [production rollout checklist](production-rollout.md).
Existing-customer status and external hostnames are inputs to that separate work.

Verify managed signup/login and one full application-integration journey first,
then the same shared Realm features in standalone mode, then remaining
administration, recovery, isolation, and visual cases. Both modes and every
accepted capability remain required for migration completion.
