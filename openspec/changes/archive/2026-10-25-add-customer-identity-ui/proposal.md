## Why

The customer identity API is implemented, but operators and customers currently have only Scalar and test fixtures. A production UI is needed to administer the product and complete hosted authentication and account workflows without the Auth360 platform.

## What Changes

- Add `apps/customer-identity-ui`, one independently built TanStack Start/React/TypeScript SSR application containing both `/admin/*` and directory-scoped customer screens. Share presentation, not identities or authorization.
- Deliver administrator authentication/rotation/recovery, deployment administration, directory/customer management, organizations, groups, resources/scopes, roles, client access, providers, signing keys and directory audit screens.
- Deliver customer signup/login/activation/verification/recovery/invitations, profile/password/sessions, external identity linking, organizations and hosted OAuth login/consent.
- Keep administrator and directory-customer cookies, sessions, server functions and request caches separate. The Rust API remains the authorization authority; the UI never accesses its database or imports Rust crates.
- Add narrowly scoped API integration contracts for safe authentication options, own security/authorization presentation, and an opt-in hosted external callback mode. Existing direct API callers retain their behavior. External bearer results must be consumed by the UI server, never rendered as browser JSON.
- Use the generated customer API client, shadcn Field/controls, Tailwind semantic tokens, Lucide, TanStack Form and Zod for interactive non-secret forms; sensitive workflows use native non-hydrated server forms.
- Ship an independent UI image and optional customer Compose UI service, runtime configuration, health/readiness, safe telemetry and real API/browser acceptance journeys.

Non-goals: workforce UI/backend, Auth360 control-plane provisioning/billing, migrating or replacing `auth360-web`, database access from the UI, a customer-as-administrator shortcut, new authentication protocols, or promoting the test fixture into a production UI. The existing product design's placeholder `customer-web` name is resolved to the user-selected `customer-identity-ui` for this change.

## Capabilities

### New Capabilities

- `customer-ui-shell`: Independent SSR app, shared visual system, request/context isolation and accessible navigation.
- `customer-ui-administration`: Administrator authentication and complete supported product administration screens.
- `customer-ui-self-service`: Directory customer onboarding, account security and organization screens.
- `customer-ui-hosted-authentication`: Native hosted login/consent and external sign-in/linking with browser binding.
- `customer-ui-api-integration`: Additive API presentation contracts and opt-in hosted callback integration, preserving API authority.
- `customer-ui-delivery`: Independent containers, configuration, telemetry, documented operations and acceptance evidence.

### Modified Capabilities

None of the accepted legacy platform UI specs change. These customer-specific additions depend on the implemented `complete-customer-identity-api` and `add-customer-backend-foundation` changes (currently complete but not archived); they do not reopen or silently rewrite their artifacts. Backend additions are specified under the new `customer-ui-api-integration` capability.

## Impact

- New app: `apps/customer-identity-ui`; targeted root workspace/scripts/lockfile changes using existing pinned frontend dependencies.
- Reuse `packages/customer-identity-api-client`; extend customer-owned Rust application/adapters and generated contracts only for the explicit integration gaps. Preserve clean architecture and SOLID. No UI-owned identity tables; persist callback selection within the API's existing encrypted transaction state where compatible, otherwise add a forward migration.
- Extend `infra/customer/compose.yml` without altering API-only startup or existing root/platform Compose edits. Add customer UI runtime variables and configure the API's existing trusted UI origin.
- Preserve `apps/auth360-api`, `apps/auth360-web`, their migrations/contracts and identity planes. Shared presentation extraction must not require a legacy UI migration in this change.
- Rollout risks: cookies and callback origins, email-link paths already emitted by the API, stale permissions/context, secret-bearing hydration, API version compatibility and multi-replica session consistency. The design and acceptance tests address these explicitly.
