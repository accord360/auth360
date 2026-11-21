## Why

Auth360 needs a platform for individuals and organizations to operate distinct identity products, rather than extending the legacy Realm console. Customer Identity is now independently deployable and provides both the first usable product and the authentication service for Auth360 itself.

## What Changes

- **BREAKING repository layout:** preserve `apps/auth360-api` as `apps/auth360-api-old` and `apps/auth360-web` as `apps/auth360-web-old`; create new `apps/auth360-api` and `apps/auth360-ui`. Preserve legacy runtime behavior, data, migrations and separately runnable build targets; do not migrate legacy accounts automatically.
- Build a clean-architecture platform API and SSR UI using existing identity-core mechanisms, identity-core-ui controls/themes, generated contracts and the independent Customer Identity product. Product persistence remains behind product APIs.
- Declare a dedicated Customer Identity API/UI/database stack in the root `docker-compose.yml` under `app_deps` for platform signup, login and recovery. Compose starts its containers and a one-shot bootstrap container independently of Auth360; authenticate platform users by trusted OIDC issuer/subject, not email or shared cookies.
- Provide personal/team workspaces, Owner, Admin, Developer, Business Analyst and Viewer roles, invitations, ownership protection and workspace-scoped audit/deployment operations.
- Publish a product catalog: Customer Identity is available; Workforce Identity is visible as coming soon and cannot be provisioned.
- Creating a Customer Identity deployment adds isolated services to the same root Docker Compose project and starts a local Docker stack containing the existing customer API, customer UI and PostgreSQL, with separate credentials, network, volume and stable endpoints. Durable jobs reconcile requested and observed state and support retry, stop/start and non-destructive retirement.
- Provide a usable product handoff with one-time native administrator credential delivery and mandatory rotation, truthful readiness, customer console links and an end-to-end authentication rehearsal.
- Add platform-specific contracts, migrations, configuration, Docker delivery, telemetry, documentation and acceptance evidence.

Non-goals: implementing Workforce Identity; cloud or remote-host provisioning; billing; legacy data conversion; automatic platform-to-product administrator SSO; arbitrary images/Compose files; in-place product upgrades; per-deployment destructive volume purge; migrating unfinished live-provider acceptance work into a completion claim.

## Capabilities

### New Capabilities

- `platform-foundation`: fresh platform boundaries, legacy preservation, independent persistence and generated contracts.
- `platform-authentication`: dedicated Customer Identity authentication, trusted principal mapping, server-owned sessions and independent bootstrap/recovery.
- `platform-workspaces`: personal/team ownership, invitations, current role checks and atomic audit.
- `platform-product-catalog`: available Customer Identity and non-provisionable Workforce Identity catalog entry.
- `platform-local-provisioning`: isolated local Docker provisioning, durable reconciliation, lifecycle, retention and credential handling.
- `platform-console`: SSR platform journeys, product handoff, shared presentation and operational acceptance.

### Modified Capabilities

- `customer-application-access`: add explicit opt-in verified-directory-member admission for OIDC-only clients so Auth360 signup works without manual assignments; retain assigned-only defaults and existing scope ceilings.

Other customer and legacy behavioral specs remain applicable to their independent products. Legacy path references will be documented as historical ownership rather than silently reinterpreted as the new API.

## Impact

New platform-owned Rust domain/application/adapters packages, platform API executable, TanStack Start UI, generated platform API client and isolated PostgreSQL schema. Existing customer binaries/packages are reused and rebuilt as necessary, not renamed or copied. Root Cargo/Node manifests, lockfiles, scripts, CI, image names, Compose targets, contributor guidance and README links need explicit legacy/new ownership updates.

The root Compose configuration, including an automatically loaded generated override for managed services and volumes, owns every local platform resource. Plain `docker compose down -v` is the explicitly destructive full reset: platform data, platform-auth data and all managed customer data are discarded. No separate project, external volume or unregistered container may escape that reset. Terraform deployment is future work; versioned runtime images and configuration must not require host Python.

Docker access belongs to a dedicated provisioning worker with a fixed template and operator-controlled image allowlist, not the browser or web/API request process. Operator-managed secret files and durable protected credentials are required. Bootstrap authentication infrastructure must be protected from customer lifecycle operations. Tests must cover concurrent provisioning, cross-workspace denial, restart/recovery and operation of product deployments while Auth360 is unavailable.

Design basis: [identity products and control plane](../../../docs/design/identity-products-and-control-plane.md) and [identity core](../../../docs/design/identity-core.md). The user selected local Docker provisioning and self-hosted Customer Identity for Auth360 authentication.

Appearance preferences use a shared, non-credential browser preference across the platform and product UIs, including Customer Identity hosted pages. Workforce remains catalog-only and adopts the same shared UI contract when implemented.

Local readiness remains container-only: Colima can hide a native macOS port collision from the worker network. Document this accepted limitation; do not add a host agent.

Managed product browser URLs move behind an independent root Compose gateway at the platform origin. Each Customer Identity UI uses `/customer-identity/<deployment-id>`; `/` remains the landing page and Workforce remains catalog-only. Product sessions remain independent. Existing API issuers are preserved during this UI routing migration.

The dedicated platform-authentication UI is an explicit exception to shared-origin routing: it stays root-mounted at `http://localhost:3112`, with admin access at `/admin/login`. Its hosted login, email links and callbacks use port 3112. The gateway does not expose `/customer-identity/platform-auth`. Managed customer deployment routes remain on port 3000.

Hosted consent gains a branded, responsive authorization card with readable permissions, explicit Allow access/Cancel actions and expandable technical request details.

Authenticated platform pages share one persistent dashboard layout; workspace selection, settings, reports, creation and handoff occupy its right content pane.

## Agreed platform experience refinements

- Keep the dedicated platform authentication UI and admin console on port 3112; managed customer consoles use platform-host deployment routes on port 3000.
- Keep every authenticated platform page inside a consistent dashboard, with navigation on the left and content on the right. The public landing and independent hosted authentication remain separate.
- Use compact, readable interface density at normal browser zoom, one viewport-sized shell, internal scrolling and Appearance in the existing header.
- Provide guided onboarding and contextual next actions comparable to the Customer Identity console, rather than simply adding sidebar links. Explain workspace versus product administrator authority.
- Group meaningful existing navigation, add icons and active states, and expose actions according to role. Workforce remains catalog-only.
- Present native consent in an Auth360-branded card inspired by the clarity of established consent screens, with readable permissions, explicit Allow access/Cancel, and expandable technical details.

The platform sidebar includes an SSR workspace selector with current selection, role-aware choices, bounded pagination fallback and full navigation on switching to discard prior workspace state.

The public landing reflects validated platform session status: signed-out users see Sign in, signed-in users see Open console. Public hydration receives only the session-status boolean, not workspace data. Mobile dashboard content must scroll within one viewport, and production SSR stylesheet links must resolve to CSS.

Dashboard sign-out uses an accessible confirmation modal and native POST. Direct/no-JavaScript sign-out retains a themed native fallback, with Cancel and no GET mutation.

Follow-up acceptance fixes include preserving appearance on every native platform
and Customer Identity failure/cancellation page, distinguishing denied consent
from outages, and showing hosted login options for each explicit platform sign-in
rather than silently reusing the previous directory browser session after logout.
