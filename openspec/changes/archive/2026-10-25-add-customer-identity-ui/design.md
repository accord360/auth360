## Context

See [proposal.md](proposal.md) for motivation and scope. The independent customer API and generated `packages/customer-identity-api-client` exist; a production frontend does not. The API's email links and authorization interactions already prescribe browser entry paths. The current external callback returns a bearer result as JSON, which requires an additive hosted integration before a production UI can safely use it.

The existing product design in `docs/design/identity-products-and-control-plane.md` separates customer identity, workforce identity and the Auth360 control plane. This app belongs only to customer identity. The two completed backend changes are dependencies, not artifacts to rewrite during UI planning.

## Goals / Non-Goals

**Goals:** One independently deployable SSR application with shared presentation, explicit administrator/customer trust boundaries, complete supported workflows and API-enforced authority. Keep API integration testable through small server modules and generated contracts. Support replicas without process-local authentication state.

**Non-Goals:** A new identity store, frontend authorization engine, generic API proxy, workforce console, platform console or migration of the legacy UI. Do not introduce frontend Rust crates or share product authentication code through a generic visual library.

## Decisions

### 1. One deployable with explicit feature boundaries

Use the existing workspace's pinned TanStack Start, React, TypeScript, TanStack Query/Form, Zod, shadcn, Tailwind and Lucide versions. Name the package `@auth360/customer-identity-ui`.

```text
apps/customer-identity-ui/
  src/
    routes/                 # Thin route loaders, pages and native handlers
    features/
      admin/                # Administrator screens and non-secret view models
      customer/             # Directory customer and organization screens
      hosted/               # Login, consent and callback presentation
    components/ui/          # Shared accessible presentation primitives
    lib/                    # Pure validation, formatting and theme values
    server/
      api/                  # Generated-client transport and error translation
      admin/                # Administrator cookie/session operations
      customer/             # Directory-scoped cookie/session operations
      hosted/               # Interaction, email and federation orchestration
      security/             # CSRF, sealed cookies, safe redirects and headers
      config/               # Validated server-only runtime configuration
    styles/
  Dockerfile
  .env.example
  README.md
```

Routes compose feature modules; server modules depend on narrow transport interfaces so tests can substitute the API. Browser modules cannot import server configuration, credentials or session transport. Domain rules remain in the Rust API's domain/application layers; HTTP DTOs and provider transport belong to adapters, runtime wiring to the server. Any new Rust behavior follows those existing dependencies and uses focused ports rather than a UI-specific god service.

Alternative: separate admin/customer apps would duplicate deployment and visual setup. One app meets the requested topology while explicit server/session boundaries preserve separation. Avoid importing legacy app internals; a future pure presentation package is optional and must not expand this change into a legacy migration.

### 2. Screen inventory is an implementation and acceptance contract

Resolve exact operation IDs against the generated client during implementation. Each row needs a working allowed flow and a denied/error flow; navigation or a placeholder alone does not complete it. Mutations use the API's current authorization and revision rules, with bounded pagination and conflict refetch rather than blind retries.

| Area / route family | Screens and actions | API authority / contract family |
| --- | --- | --- |
| `/admin/login`, `/admin/recovery` | Login, recovery request, forced credential rotation | Administrator authentication and recovery |
| `/admin/administrator_invitation`, `/admin/administrator_recovery` | Accept invitation, complete recovery | Existing administrator email proofs |
| `/admin/account` | Profile, password, own sessions, revoke and logout | Own administrator identity/session |
| `/admin/administrators` | Administrators, invitations, grants, lifecycle | Deployment administrator permissions; last-owner safeguards |
| `/admin/identity-directories` | List, create, detail, settings, lifecycle | Directory management permissions |
| `/admin/identity-directories/$id/users` | Customer list/detail, identifiers, credentials, sessions, invitations, lifecycle | Directory user management permissions |
| `/admin/identity-directories/$id/organizations` | Organization list/detail, members, invitations, roles and lifecycle | Directory organization administration |
| `/admin/identity-directories/$id/groups` | Groups and memberships | Directory group permissions |
| `/admin/identity-directories/$id/resource-servers` | Resources and scopes | Resource/scope management |
| `/admin/identity-directories/$id/roles` | Roles, resource sets, assignments and effective authorization | API permission resolution and grant constraints |
| `/admin/identity-directories/$id/clients` | Clients, configuration, access, credentials and lifecycle | Client permissions and one-time credential issuance |
| `/admin/identity-directories/$id/identity-providers` | External providers, configuration, secret replacement and lifecycle | Provider permissions; stored secrets never retrievable |
| `/admin/identity-directories/$id/signing-keys` | Key metadata, activation/rotation/retirement | Key management permissions and readiness constraints |
| `/admin/identity-directories/$id/audit-events` | Bounded audit browsing and event details | Audit read permission; safe API projections |
| `/identity-directories/$id/login`, `/signup` | Directory login, signup and external provider choices | Public eligible authentication options and directory policy |
| `/identity-directories/$id/{purpose}` | Activation, verification/resend, recovery, customer invitation | Existing native proof workflows |
| `/identity-directories/$id/account` | Profile, password creation/change, sessions, linked identities | Own-customer security capabilities and recent authentication |
| `/identity-directories/$id/organizations` | List/create/detail, membership/invitations, role changes, ownership transfer and lifecycle | Current organization role; solo accounts remain supported |
| `/identity-directories/$id/organization_invitation` | Sign in as recipient, inspect and accept invitation | Verified recipient and organization invitation policy |
| `/authorize` and directory consent routes | Hosted interaction, login, organization context, approve/deny | API-owned interaction, scopes and validated RP redirect |
| `/v1/identity-directories/$id/auth/external/$provider/callback` on UI origin | Native external sign-in/link callback | Browser-bound API federation transaction |

The shorthand `/signup` in the table is directory-prefixed. Email purposes must match emitted API links exactly: customer `activation`, `verification`, `recovery`, `invitation`, `organization_invitation`; administrator `administrator_invitation`, `administrator_recovery`. No customer screen grants administrator authority, even for the same email address.

### 3. SSR, native sensitive forms and isolated state

Render meaningful initial HTML. Interactive non-secret forms use TanStack Form/Zod and shadcn Field with labels, descriptions and accessible errors. Use semantic color tokens, visible keyboard focus, responsive layouts, light/dark and emerald/indigo/amber/slate palettes. Sensitive pages render their theme on the server and work with JavaScript disabled.

Passwords, proof tokens, bearer sessions and consent submissions use native server forms and no hydration. Initial email-link GETs seal a short-lived proof context and redirect to a clean local URL; they never consume the proof. A CSRF-protected POST performs consumption. Hosted interaction entry follows the same clean-URL pattern. Responses use no-store, restrictive security headers and no-referrer; access logging excludes sensitive queries and request bodies.

Create router/QueryClient state per SSR request. Browser cache keys include plane, directory and actor. On identity/directory change, cancel requests, clear caches and unmount prior content before rendering the new context; discard late responses from the previous context. UI permission projections control presentation only: every operation is authorized again by the API.

One-time client credentials require an explicitly requested native, non-hydrated no-store result document. It may offer manual selection/copy instructions; do not put the value in React state or a hydrated CopyValue component. Navigating away or reloading cannot retrieve it. Use shared CopyValue presentation for permitted non-secret identifiers and URLs.

Alternative: hydrating all forms would simplify client code but expose credential-bearing state unnecessarily and violate the existing UI conventions.

### 4. Stateless server sessions with separate namespaces

Seal API bearer sessions in authenticated encrypted HttpOnly cookies using a server-only runtime keyring and standard supported Node cryptography. Include version, key identifier, plane, directory when applicable, expiry and browser binding in the authenticated context. Use distinct administrator and directory-customer cookie names and explicit selection of the expected cookie; never search for any usable session. Bound expiry by the API session expiry. Cookie contents never enter client DTOs, serialized errors or telemetry.

Use host-only Secure cookies in production and SameSite=Lax. Administrator cookies can be scoped to `/admin`; customer cookie paths must also cover native hosted callbacks, so use `/` with directory-bound names and authenticated directory context. Cookie paths are not authorization boundaries. Bound the number and size of concurrent directory sessions; handle the bound explicitly rather than silently authenticating with another directory. All replicas share the configured keyring; no sticky sessions or in-memory identity store is required. Retain previous keys only for a bounded rotation window.

The API remains responsible for revocation, credential rotation and expiry. Logout revokes the API session and clears its cookie; expired/revoked responses clear the matching context. Provider linking checks the initiating customer's current session and browser context again at completion. Clear matching pending flows on logout or identity switch.

For native mutations validate exact trusted Origin and a session/browser-bound CSRF token, bounded content type/body and destination. External provider GET callbacks use the transaction's one-use state/browser proof instead of assuming a same-origin request. UI-local return paths are allowlisted; RP redirects come only from a successful API-owned interaction, never unchecked form/query input. Enforce upstream deadlines and safe errors; never retry a non-idempotent mutation after an ambiguous timeout.

Alternative: a UI session database adds operational state and duplicates lifecycle concerns. Sealed cookies keep the app independently replicable; size limits and key management are the trade-off.

### 5. Narrow additive API integration

Introduce API-owned OpenAPI contracts and regenerate the customer client for:

1. Public directory authentication options: eligible signup/login methods, directory display context and safe enabled provider IDs/display labels. Do not expose secrets, disabled configuration, user existence or administrative settings.
2. Own organization role and bounded manager-visible invitation metadata complete the existing organization screens without inferring authority from a partial member list. These are read projections over existing membership/invitation policy.
3. Own customer security projection: whether password enrollment/change and linking actions are available, including recent-authentication requirements. Never expose verifiers or stored secrets.
4. Own administrator authorization/security projection: forced-rotation state and current scoped permissions. A pre-rotation session may read only the minimal rotation projection; this does not bypass the existing rotation gate for other operations.
5. Hosted interaction organization display context when organization-bound, derived from the persisted interaction and authorized projection. The UI cannot silently replace its bound organization.
6. Optional hosted callback mode on external sign-in and linking start, and typed provider-error completion with validated transaction cancellation.

Use focused read models/application operations rather than deriving authorization from management lists or accepting frontend capability claims. These additions preserve existing direct API behavior. The UI must fail clearly against an incompatible API contract, never fall back to an unsafe browser bearer flow. Prefer existing encrypted transaction storage; if schema changes are necessary, use a new forward migration with the repository's timestamp conventions.

### 6. Hosted interaction and federation flow

The API already redirects hosted authorization to `{UI_ORIGIN}/authorize?identity_directory_id=...&interaction=...`. Support that exact entry. Seal the interaction proof, redirect to a clean page, and call interaction read/authenticate/consent server-side using the exact configured UI Origin and `X-Interaction-Proof`. Render API-projected client, scopes and organization; preserve PKCE, state, nonce and the final API-validated RP destination. Customer login does not implicitly approve consent.

For external providers, add `callback_mode: hosted_ui` as an opt-in start parameter; omission retains the current direct API callback. The API derives the callback URI from its trusted configured UI origin and the existing callback path, never from an arbitrary submitted URI. Store the exact selected URI/mode within encrypted transaction state and reuse it for upstream code exchange. Previously started direct transactions remain readable; reject incompatible origin/configuration drift instead of substituting a redirect URI.

1. A CSRF-protected UI start calls the API with the requested mode and appropriate customer bearer for linking.
2. The UI accepts only the expected transaction binding cookie from the API, validates its name/path/attributes, and sets it on the UI host with suitable Secure settings. It also seals bounded directory/provider/intent/browser/initiating-session/return-interaction context. No generic Set-Cookie relay is permitted.
3. The provider redirects to the same callback path on the UI origin. This is a native server endpoint, not a browser API client or general proxy.
4. The UI validates local flow context and current initiating identity for linking, then forwards only the expected proof cookie and bounded callback parameters to the API callback over the internal API connection.
5. The API validates and consumes its transaction, exchanges the code using the persisted callback URI, and enforces provider/link/session policy. A provider denial also validates state/proof and cancels the transaction without authentication.
6. The UI consumes the bearer JSON only on the server, sets the appropriate sealed customer session, clears transaction cookies, and redirects to a clean local continuation. Linking retains the current identity; email equality never merges accounts.

Alternative: teaching the browser to consume existing callback JSON exposes bearer material. A separate handoff ticket service would add persistence and protocol machinery; the opt-in server callback reuses existing one-use federation transactions.

### 7. Independent delivery and operations

Ship a non-root production image with the built SSR server, bounded shutdown and runtime configuration. Use port `3012` for local UI examples, leaving customer API `3002` and platform ports unchanged. Server-only `API_URL` addresses the internal API; public UI/API origins are separate validated values. Configure the API's trusted UI origin to match the UI. Configure a persistent UI session keyring through environment/file secrets, never build arguments or public frontend variables. Production rejects insecure/invalid origins, absent keys and incompatible cookie settings; local HTTP is an explicit development configuration.

Add an optional `customer-ui` Compose profile/service under `infra/customer/compose.yml`. Document startup with both `--profile customer --profile customer-ui`; preserve API-only startup and root Compose. Keep the API's issuer/public origin stable. Register the additional UI callback with each external provider before enabling hosted mode.

Liveness reports process health; readiness checks configuration and bounded API reachability without credential-bearing responses. API outages produce retryable safe pages without substituting an identity. Propagate trace context through SSR/native server calls and API requests to the existing OTLP/Jaeger setup. Exclude cookies, tokens, passwords, proof/query values and personal identifiers from logs/spans; use route templates, status and bounded operation labels. The UI does not manage Jaeger or require it for authentication.

### 8. Acceptance evidence

Test the production build against the real customer API with two directories, different administrator permissions, customer-only identities, solo accounts and organization roles. Each screen inventory row gets positive and denied/error evidence. Verify simultaneous SSR requests, directory/identity switching with late responses, revocation, forced rotation, pagination and revision conflicts.

Run native onboarding/email/recovery/login/consent with JavaScript disabled. Inspect HTML, hydration payloads, logs and telemetry for secrets. Cover cross-plane/directory cookie substitution, CSRF, unsafe return URLs and expired/replayed proofs. Exercise external login and linking through a controllable provider, wrong-browser and identity-switch rejection, provider denial, direct-mode compatibility and organization-bound RP authorization with PKCE. Use a real RP fixture for protocol verification; fixtures remain test infrastructure.

Validate generated contracts, frontend checks/build, focused API tests for additive behavior, container startup/readiness/shutdown, multi-replica session compatibility, keyboard/accessibility and responsive/theme rendering. Record exact commands and results rather than claiming unsupported coverage.

## Risks / Trade-offs

- Broad screen inventory → Track each operation family with explicit tests; do not call a shell or CRUD subset complete.
- Shared origin increases consequences of a UI compromise → Server-only secrets, separate namespaces, strict headers, native sensitive pages and API authorization on every request.
- Stale permission projections → Refetch after mutations/context changes; API authorization and revisions remain authoritative.
- Callback origin changes disrupt providers → Opt-in mode, explicit registration, stored exact callback and direct-mode regression tests.
- Stateless cookie key loss logs users out → Persistent managed keyring, bounded rotation and startup validation; never bypass API authentication.
- Ambiguous mutation timeout → Explain uncertainty and refetch state; do not automatically replay destructive operations.
- Backend dependencies are complete but unarchived → Preserve their artifacts; later archive them in dependency order before this UI change.

## Migration Plan

1. Implement and validate additive API contracts first, preserving existing direct clients and callbacks. Apply any required forward migration normally.
2. Build and verify the independent UI and configure persistent server secrets, internal API URL, trusted public UI origin and optional OTLP endpoint.
3. Enable email/hosted interaction paths and register UI callback URLs with external providers; enable hosted mode only after registration and end-to-end checks.
4. Deploy UI replicas with matching keyrings and run production-build acceptance journeys. Document standalone and Compose startup and administrator/customer entry points.
5. Roll back the UI deployment independently if needed. Keep the additive API and forward schema; do not change the issuer or downgrade migrations. Pending hosted flows may fail safely and restart; existing direct API integrations remain usable.

### Delivered browser navigation and telemetry

Native password, proof and secret documents keep `script-src none` and `form-action self`. After a successful provider start or consent decision, a no-store native handoff document navigates to the API-validated HTTP(S) destination using a meta refresh with a manual anchor fallback. This avoids browser enforcement of the originating form CSP blocking a cross-origin 303, without widening the credential form destination policy. Destinations never come from an arbitrary return URL.

The UI exports OTLP HTTP JSON spans with a bounded queue, two-second exporter timeout and allowlisted route/method labels. Its locally owned W3C trace context propagates to the API; structured diagnostics include trace/span IDs, route template, status and method only. No browser baggage, query strings, cookies or bodies are recorded. Authentication does not depend on collector availability. Full-page context navigation discards the old document and per-request query/router state; mutations never retry automatically after an ambiguous failure.

### Acceptance-discovered rate-limit retention correction

Native login acceptance exposed cleanup comparing minute-based `customer_authentication_attempts.window_start` against an epoch-seconds cutoff. Keep the existing one-day retention policy but compare in minutes, and assert cleanup preserves a current exhausted bucket while deleting an expired one. This restores the existing rate-limit contract; it introduces no new auth policy or schema.
