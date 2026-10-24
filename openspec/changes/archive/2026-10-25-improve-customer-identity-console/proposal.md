## Why

The current Customer Identity admin UI exposes API-shaped records and generic forms rather than clear management workflows. Self-hosted operators need the same coherent experience that Auth360 customers will use to manage their deployments on the managed platform.

## What Changes

- Replace generic administration rendering with a responsive console, directory switcher, task-oriented navigation, contextual account menu and unobtrusive appearance preferences.
- Add compact searchable collections, clear create/edit flows, meaningful detail pages and explicit destructive-action confirmation.
- Give each directory an overview with real setup/readiness guidance, relevant audit activity and direct customer-login access.
- Organize management around Customers, Organizations, Applications, Authentication, Authorization, Security and Settings, retaining all supported operations.
- Extract shared visual primitives and reusable customer-management presentation into packages. Keep API transport, server sessions and runtime configuration in the app.
- Preserve independent self-hosting and prepare presentation for future managed-platform composition. Platform customers are deployment administrators only through explicit authorized grants, never email equality or customer sessions.
- Verify workflows visually and through real-API browser tests; close documented release gaps before deployment acceptance.

Non-goals: implementing the Auth360 platform UI/API, billing, provisioning, platform-to-deployment SSO/grant issuance, workforce functionality, changing the authentication model, redesigning end-user hosted login screens, introducing analytics without backend support, or migrating the legacy Auth360 web app. These are separate changes. The shared package makes future reuse possible; it does not claim managed hosting is implemented.

## Capabilities

### New Capabilities

- `customer-management-experience`: Product-oriented admin workflows, reusable presentation, managed/self-hosted boundaries and verified visual delivery.

### Modified Capabilities

None of the accepted specs change. This adds experience requirements on top of the unarchived `add-customer-identity-ui` dependency and preserves its complete operation/security inventory.

## Impact

- `apps/customer-identity-ui`, new `packages/identity-console-ui` and `packages/customer-identity-console`, workspace/lockfile, UI Docker build, browser tests and documentation.
- No database migrations, public API changes, session format changes or new identity runtime secrets. The optional observability overlay requires an independent Grafana administrator password. Use existing generated customer API operations; a missing contract requires an explicit design/spec revision before implementation.
- Existing deep links and native security workflows remain compatible. Shared packages cannot import app server modules, credentials, database access or platform authority.
- Release risks include stale contexts/permissions, actions lost during restructuring, inaccessible dialogs and stale CSS after upgrades. Acceptance covers these and the pending original release checks; do not archive the dependency prematurely.

## Approved observability scope

Add an optional customer Compose observability overlay: OpenTelemetry Collector, Jaeger, Prometheus, Loki and Grafana, with provisioned data sources/dashboard and persisted logs/metrics. Collect structured API/UI stdout asynchronously, export existing API metrics, and derive clearly labeled UI request metrics from spans. Verify real request correlation, backend queries, bounded failure behavior and API-only compatibility. Grafana has its own operator-supplied administrator password; no identity credentials are changed.

## Product polish

Refine deployment/directory navigation hierarchy, readable singleton page titles, contextual empty states, search recovery and dismissible save feedback. Preserve current routes, permissions, credential isolation and pagination scope. Verify and redeploy the UI.

Include a directory-local authentication testing guide for customer sign-in, organization membership and application authorization, with expected outcomes and session separation.

## Guided provider setup

Make provider setup a complete journey: registration guidance, automatic navigation to the created provider, explicit write-only client-secret entry, exact hosted callback URL, enablement and sign-in testing. Treat prerequisites, next steps and verified state as a UI convention for setup workflows.

Add Customer Identity favicon and contextual browser titles, a clearer directory switcher and immediate light/dark toggle plus accent selection.

Extract reusable secret, appearance and directory controls. Add hidden-by-default secret visibility toggles to native credential forms without React hydration, and verify eligible providers appear in customer login after setup.

## External sign-in failure recovery

Fix the reported Google sign-in loop: preserve directory enrollment policy, explain that first-time external registration requires open signup, and display safe actionable callback errors instead of silently returning to login. Apply the explicitly requested Finsnap open-signup configuration through the management UI. Rebuild and deploy after regression verification.

## Customer self-service workspace

Extend the polished shared shell to customer profile, organizations/members/invitations, linked identities, security and sessions. Keep customer authority separate, native credentials unchanged, and use explicit workflow ownership, confirmation and meaningful empty states. Verify desktop/mobile themes and real customer journeys, then deploy.

Google sign-in uses official pre-approved button artwork on hosted customer login, identified by safe provider kind metadata. Native POST and CSRF protections remain unchanged.

Polish hosted signup labels, descriptions and title; offer eligible Google and other providers on both login and open signup.

Customer organization creation controls must follow the directory policy; disabled creation shows invitation guidance.

Polish list filtering: hide filters for empty lists, separate the icon from the input and describe loaded-result scope clearly.

Keep Scope catalog available in directory navigation after visiting it.

Add evidence-based admin readiness checks and setup guidance for signing keys and applications.
