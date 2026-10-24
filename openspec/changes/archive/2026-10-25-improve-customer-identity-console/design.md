## Context

See [proposal.md](proposal.md). Commit `6105adc` contains the independent UI/API integration. The current shared console maps API fields and operations to cards/accordions; route proximity incorrectly places child creation on directory rows. The existing feature wrappers share a renderer but do not constitute reusable product workflows. `add-customer-identity-ui` remains unarchived with task 8.5 open.

## Goals / Non-Goals

**Goals:** Preserve the full existing operation inventory while replacing generic presentation with clear workflows; separate reusable presentation from host-owned sessions and API orchestration; validate visual quality as well as behavior.

**Non-Goals:** No platform backend, provisioning, account federation or automatic owner-grant implementation. No migration of legacy UI. No UI-owned authorization logic. The platform's future customers will administer explicitly assigned deployments, but this change does not connect their platform login to deployment sessions.

## Decisions

### 1. Separate host, product features and presentation

```text
packages/identity-console-ui/
  src/                       # Shell, navigation, tables, dialogs, Field, badges, theme primitives
packages/customer-identity-console/
  src/index.tsx              # Directory, customer, organization, application and security views
  src/models.ts              # Safe presentation contracts, host callbacks, action descriptors
  src/workflows.ts           # Explicit operation ownership and labels
  src/form.tsx               # Callback-driven forms with safe validation
apps/customer-identity-ui/
  src/routes/                # Existing deep links and thin loaders
  src/server/                # Existing sessions, CSRF, runtime config, generated API transport
  src/features/hosted/       # Native credential/consent documents stay app-owned
```

The generic package depends only on visual libraries. The product package depends on the generic package and pure safe models; host adapters supply reads/mutations, navigation and native credential URLs. Neither package imports `apps/*`, database clients or server credentials. The app maps generated API DTOs into view models. Keep session checks and mutations in existing server-only boundaries. Use narrowly scoped feature props rather than a giant service interface. Demonstrate reuse in a test host, not a second deployable.

Alternative: only restyling the generic renderer would retain confusing workflow placement. Importing current app internals from the platform would couple runtime authentication and break independent deployment. A single universal CRUD component is rejected; share controls, not business workflows that differ.

### 2. Information architecture

Deployment navigation: Directories and Administrators. Account/profile, sessions, appearance and sign out live in a compact account area. Selecting a directory exposes:

| Section | Destination / contents |
| --- | --- |
| Overview | Directory name/status, signup policy, setup guidance, recent permitted audit, customer-login link |
| Customers | Searchable list, invitations, profile, identifiers, credentials, sessions, lifecycle |
| Organizations | List, members, invitations, ownership and lifecycle |
| Applications | Client registration, configuration, access assignments, effective-authority preview and credentials |
| Authentication | Identity providers and directory signup/login policies |
| Authorization | Groups/members, roles/mappings, resource servers/scopes, resource sets and assignments |
| Security | Signing keys/readiness and audit log |
| Settings | Directory configuration, lifecycle and technical metadata |

Use existing routes and permission filtering, grouping links rather than conflating scopes. Resource details have local tabs/subnavigation; global navigation does not grow for every nested operation. Header includes breadcrumbs and selected context. A keyboard-operable directory selector uses a bounded list with a link to all directories; it must not imply the first page is exhaustive. Full document context navigation is acceptable and preserves current isolation.

### 3. Layout and interaction hierarchy

Use a fixed-width desktop sidebar around 240px with a compact top bar; main content fills remaining space with bounded readable forms. At mobile widths the sidebar becomes an accessible navigation drawer. Semantic tokens preserve light/dark and four palettes. Small consistent icons, status badges, typography and spacing establish hierarchy; avoid decorative metrics or charts without evidence.

Directory and entity collections use tables with names, status and a few resource-specific fields. Row names open details; a clearly labeled page action creates the relevant resource. Search is explicitly "Search this page" unless the API supports a server filter. Maintain cursors, filter context and separate no-results/empty/error states. Do not infer total counts from one page.

Use dialogs for short edits and confirmations; use dedicated full-page forms for complex application/provider configuration. TanStack Form/Zod and shadcn Field retain accessible labels/errors. Save success refreshes authoritative data and gives visible feedback. Revision conflicts retain safe input and offer reload; ambiguous failures never auto-retry. Native sensitive links remain normal navigation with secrets excluded from all hydrated props.

### 4. Explicit screen models and action ownership

Replace runtime API-route proximity as the presentation decision with explicit feature configuration mapping supported operation IDs to collection, detail, contextual or native actions. Generated contracts remain the typed transport boundary. Preserve the operation inventory in the dependency's coverage matrix; every operation maps to a named reachable workflow. Directory list rows cannot create applications, invite admins, or bind child IDs from the directory ID. Lifecycle controls reflect current state but the API remains authoritative.

Directory overview composes bounded permission-checked existing reads: directory/settings, client/key/provider metadata as authorized, and recent audit page. Do not infer overall protocol readiness solely from existence of a key. Use the API's current readiness/discovery contract where available and distinguish unknown/unavailable/forbidden from incomplete. Missing backend information is shown honestly; additional public contracts require revising this plan.

Application setup groups name/type, redirect URLs, grant choices, PKCE and access assignment with explanatory labels. Preserve all supported client configurations and validation; no invented templates that weaken security defaults. Show existing public issuer/discovery/client metadata with shared CopyValue and precise integration guidance. Branding configuration is not added because the current backend does not own that capability.

### 5. Future managed-platform fit

A solo founder or organization signs up on the future Auth360 control plane, owns deployments and delegates management. The eventual provisioning/access layer must explicitly establish scoped deployment authority and revocation. The same presentation can receive a managed workspace/deployment selector from its host. Local mode supplies a locally authenticated administrator. No platform cookie is accepted by this app merely because the shell is shared, and directory end users remain a separate identity plane.

Do not add empty billing/provisioning buttons or pretend managed SSO exists. This change delivers the management experience and reuse boundary; a later platform change specifies credential exchange, grant issuance, tenant isolation and ownership lifecycle.

## Risks / Trade-offs

- Broad feature migration can hide operations → Maintain an explicit old-operation-to-new-screen coverage map; test both allowed and denied actions.
- Overview fan-out can increase latency → Permission-check before reads, bound lists, use existing deadlines and show per-panel unavailable states.
- New shared packages can become coupled → Import-boundary checks and alternate-host component tests; host owns navigation and mutations.
- Dialog refactor can weaken native security → Preserve sensitive routes unchanged; inspect hydration/storage and rerun native acceptance.
- Current stylesheet has an immutable stable URL → Use a consistent versioned asset name across SSR/client or verified revalidation headers; test an upgrade with warm cache.
- Existing PostgreSQL rerun failed `administrator_invitations_grants_recovery_and_final_owner` at postgres.rs:6503 → Diagnose and record resolution before release acceptance; do not represent older green runs as current proof.

## Migration Plan

1. Resolve prerequisite release failures and map every existing operation before replacing screens. Preserve the baseline commit for rollback.
2. Build shared primitives and the directory/list/overview vertical slice; inspect actual production-rendered screenshots before expanding to other features.
3. Migrate remaining administrator workflows through the same package boundary. Keep end-user routes and API contracts compatible.
4. Run typecheck, lint, build, boundary/component tests, real-API browser suites and native security regressions. Verify light/dark palettes, keyboard focus, narrow layouts, empty/error/scoped views and asset cache behavior.
5. Update READMEs and deployment guides; build and start the UI container against the existing API, preserving configuration and persistent data. Roll back by restoring the prior UI image without changing API issuer, database or keyring.
6. Finish the original release acceptance with its own evidence. Archive dependency changes in order only when requested; creating this plan does not complete them.

## Optional observability deployment

Use `infra/customer/observability.yml` with the base Compose file. The overlay enables API/UI traces to an internal Collector OTLP HTTP receiver and API native metrics. Docker's asynchronous Fluent Forward logging driver sends structured stdout to a loopback-published Collector receiver without mounting the Docker socket or container filesystem. The collector sets `service.name` from the fixed Docker logging tag, removes container metadata, and forwards logs via OTLP to Loki. Logging buffers and exporter queues are bounded and may drop telemetry during outages; authentication never depends on telemetry availability.

The Collector forwards traces to Jaeger, exposes native metrics and span-derived request/error/duration metrics to Prometheus, and routes logs to Loki. UI metrics are explicitly span-derived and depend on trace delivery; API native instruments remain independent of sampling. Local observability uses full trace sampling for reproducible correlation. Grafana provisions all three data sources, log-to-trace links and a service overview dashboard. Jaeger remains bounded ephemeral trace storage; Loki and Prometheus use independent named volumes with seven-day retention. Grafana persists settings. All published observability ports bind loopback; internal receivers are unauthenticated only on the trusted Compose network. Production needs authenticated TLS ingress, storage capacity/retention and access policy chosen by the operator.

Verification must generate real UI-to-API requests, query Jaeger for both services in one trace, find each service's structured log with that trace ID in Loki, and query nonzero native API and span-derived UI metrics in Prometheus. Verify Grafana provisioning and links, secret-canary absence and continued health with the collector stopped. Base API-only Compose remains usable without this overlay or telemetry dependencies.

Compatibility verification found Jaeger 2.21/2.22 removed the legacy query API used by Grafana 13.2.4. Pin the optional overlay to Jaeger 2.20.0; keep the base version unchanged and require Grafana data-source health/correlation checks before upgrading this pair.

## Form control audit correction

Publish missing enumeration metadata on API request schemas without changing wire behavior. Regenerate the shared catalog and use its scalar/item enums for select/multi-select controls and Zod validation on both sides. Keep UUID references and custom resource scopes as user-supplied values rather than inventing static choices. Centralize presentation labels and action-specific descriptions; distinguish an Edit trigger from the Save changes submit action. Verify real persistence in disposable browser fixtures before rebuilding the deployed UI.

## Product polish decisions

Separate Deployment links from Directory workspace links. Use workflow titles for unnamed singleton screens while preserving entity names. Empty collections use resource-specific guidance and only already-authorized actions; filtered empty results offer Clear search. Success feedback is dismissible. Use matching resource icons, readable policy labels and consistent spacing without introducing analytics or changing backend behavior.

The overview includes a visible expandable authentication guide. Its steps adapt onboarding copy to signup policy, link only to supplied management navigation, provide the host customer login URL for a private session, and distinguish customer authentication from organization membership and OAuth application authorization. No automatic test identities, permission grants or live-test success claims are introduced.

## Provider onboarding

Creation returns only a validated provider ID to presentation, which opens its detail screen. Registration remains disabled until explicit configuration; no automatic enablement or login-success claim. Detail displays secret presence (never value), copyable callback from trusted public UI origin, and permitted actions. Secret entry stays in the native non-hydrated form with specific labels and returns to that provider. Provider-specific instructions link to official Google/Microsoft documentation; Microsoft uses an explicit tenant UUID issuer. Creation explains why the secret and provider-specific redirect URL follow registration.

Appearance controls use a native POST toggle and an auto-submitting accent select, preserving CSRF and current same-origin console location. Host-supplied validated theme state keeps SSR and controls aligned. The directory switcher retains native keyboard navigation and full-document context isolation, with a clear directory label and consistent sizing. SVG favicon and route-aware titles apply to both hydrated and native documents.

Secret input presentation lives in identity-console-ui. Native documents remain non-hydrated; a minimal hash-authorized script only toggles input type and accessible button state, never reading, copying, logging or persisting field values. It is included only for secret-bearing inputs. Without JavaScript, credential submission still works and inputs remain masked. Setup and appearance/directory components live in customer-identity-console with host data/URLs, while credential submission and CSP remain app-owned. Provider login buttons remain API-eligibility-driven; disabled providers are absent.

## Callback recovery

The reported deployment has closed signup and no linked external identities, which blocks new Google enrollment. Do not bypass signature, nonce, browser binding, replay protection, identity linking or directory policy. Open signup only in the requested Finsnap deployment using the existing authorized management operation. Callback redirects carry only a fixed local error code, never upstream error text, authorization codes, state or tokens. Native login renders an accessible error and policy-aware next steps. Distinguish cancellation, invalid/expired flows and temporary upstream failures; rejected identity evidence remains generic to avoid account enumeration. Keep provider setup guidance explicit about open signup and linking existing accounts. Test closed-policy rejection followed by successful fresh sign-in after explicit policy change, and cancellation/replay/browser-binding errors.

## Customer workspace

Add customer-specific presentation in customer-identity-console, backed by the existing host and API operations. Reuse ConsoleShell, tables, panels, action dialogs and AppearanceControls, with a customer label and directory-bound theme context. Persistent customer navigation is Profile, Organizations, Linked identities, Security and Sessions; organization detail tabs retain role-filtered membership/invitation access. Explicit customer workflow maps replace route-proximity action inference. Password enrollment/change, unlink and logout remain native non-hydrated routes. Destructive hydrated mutations require accessible confirmation. No administrator links, credentials or grants enter the customer workspace. Profile emphasizes name/email; revision/IDs belong in collapsed technical details. Security uses API facts, never fabricated MFA or device metadata. Tests cover profile editing, organization invitation/ownership permissions, external linking, sessions, independent themes and narrow layouts.

The reported administrator invitation failure is `delivery_unavailable`: running configuration has no mail transport or delivery encryption key. Map this existing API code to a fixed configuration message, not a generic transient error. Do not send a retry or invent SMTP credentials. Email delivery setup remains an operator prerequisite.

### Google sign-in presentation
Expose provider kind alongside eligible public provider id/name, without registration secrets. Render Google’s unmodified pre-approved light/dark PNG button assets from the same origin inside a native POST button. This avoids loading third-party scripts or changing the existing authorization-code flow. Other providers keep their configured labels.

### Hosted signup guidance
Use presentation-only signup field overrides without changing API field names or validation. Share the approved Google sign-in artwork and native external POST on login and signup; the same flow signs in existing customers or enrolls new customers when permitted. Closed/invite-only signup remains blocked before rendering providers. Add a return-to-login link.

### Organization creation eligibility
Expose the existing allow_organization_creation flag in safe directory options. Resolve it before customer actions, fail closed unless explicitly true, and omit organization_customer_create otherwise. Show invitation guidance on the organization list. API policy enforcement remains authoritative, including stale forms after policy changes. No live policy changes or migrations.

List filters use a non-overlapping icon/input layout and the label Filter loaded results. Hide the filter when the loaded list is empty; filtering remains local to the loaded page and never implies a global server search. Apply to admin and customer tables.

Scope catalog is an explicit permission-filtered directory navigation entry, independent of the current route, using consistent capitalization and a catalog icon.

### Readiness setup guidance
Discovery remains authoritative for issuing capabilities. Use existing permission-checked key/application list reads to explain missing active keys and missing/enabled applications. Bounded pages must not be mistaken for a complete inventory: report review-needed when more results exist. Distinguish forbidden/unavailable reads from missing setup, do not expose credentials, and link only to permitted setup screens. Registered active keys do not prove custody works; enabled registrations do not prove protocol eligibility. Include signing activation, public/confidential authentication, callback URLs, authorization code/PKCE, openid and machine scope guidance.
