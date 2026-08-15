# Add Auth360 Admin Console

## Why

Auth360 now has a realm-scoped authorization kernel, a Dioxus administration console for its implemented resources, an operator-access backend with Authorization Code plus PKCE, revocable Sessions, explicit permissions, and first-operator handoff, and a Realm Principal/User identity substrate with administrative User lifecycle and password credentials. Production console use is still blocked because the UI BFF has no login/callback/logout integration or durable server-side session bridge, so the next phase must connect that backend without exposing management credentials to the browser.

## What Changes

- Replace the Todo presentation slice in `auth360-ui` with a desktop-first, realm-aware Auth360 administration console built with Rust, Dioxus 0.7, and official Dioxus Components primitives.
- Provide a public Auth360 landing page at `/` with a clear entry into the administration console, while keeping the privileged console dashboard and shell under `/console` and the existing canonical Realm routes. The public page does not load operator context or management data.
- Add a strongly typed route hierarchy, application shell, realm switcher, permission-aware navigation, server-backed list/detail/form patterns, loading/empty/error/forbidden states, notifications, and consequence-aware destructive-action flows.
- Make the Dioxus server a narrow same-origin BFF for the management API. The browser never connects to PostgreSQL, evaluates authorization policy, or retains bootstrap credentials or management bearer credentials in browser storage.
- Derive new Realm issuers from the BFF's configured Auth360 API base and the operator-provided slug, displaying the exact derived value read-only rather than asking operators to re-enter deployment topology.
- Integrate the implemented operator authentication and action-level administration authorization as the production console path. Add an API-owned BFF session vault that binds an opaque browser cookie handle to the console's confidential Client, keeps recoverable OAuth credentials out of the UI and browser, and preserves the existing bootstrap bearer only for a bounded first-operator transition.
- Present authentication actions according to the actual access state: unauthenticated visitors may sign in, authenticated operator Sessions may sign out and revoke the Session, and development-bootstrap access may leave the console without claiming that a browser Session was revoked.
- Provide incremental administration experiences for the currently implemented realm, OAuth client, redirect URI, client credential, resource server, scope, client-scope, signing-key, OAuth metadata, and JWKS capabilities. Add the collection, pagination, filtering, safe audit-query, permission, and capability-discovery API contracts those screens require; do not assume they already exist.
- Consume the validated `establish-principal-identity` capability to provide capability- and permission-gated Realm User collection, creation, profile, identifier, lifecycle, password-credential, activity, and safe raw-data experiences through the existing BFF.
- Define later, backend-gated console experiences for Services, Workload Identities, application User Sessions, User authorization/Agent extensions, Roles, Grants, Policies, Relationships, authorization checks/explanations, authorization decisions, Agents, Agent Definitions, Agent Instances, Delegations, Approvals, identity-provider connections, and credential-provider connections. These views SHALL not fabricate data or perform policy evaluation in the browser while their domain APIs are absent.
- Add explainability-focused Auth360 components for effective access, authorization decision traces, permission matrices, identity ownership, agent execution lineage, and delegation chains/graphs, always with accessible structured-text or table fallbacks.
- Add security and developer workflows for key rotation, token/security policy inspection, audit exploration, supported OAuth/OIDC metadata, public JWKS inspection, copy-safe integration details, and Rust/Dioxus-oriented client quickstarts. Only implemented endpoints and settings are shown as available.
- Define server-side pagination/filtering for operational collections, bounded graph rendering, cross-entity deep links, deterministic event explanations, global search that respects operator permissions, keyboard navigation, accessibility, responsive inspection/revocation, and security-focused UI tests.
- Explicit non-goals are adding general-user OAuth/OIDC flows beyond the implemented operator profile, inventing missing identity/authorization/agent domain semantics, creating a frontend policy engine or policy DSL, exposing persisted access-token browsing, storing long-lived secrets in the browser, adding a JavaScript UI framework or graph framework, and delivering every future-domain screen before its separately approved backend capability exists.

## Capabilities

### New Capabilities

- `admin-console-core`: Realm-aware Dioxus shell, typed routes, official component usage, shared operational UI states, accessible tables/forms, global search, and safe navigation across Auth360 entities.
- `admin-console-control-access`: Operator authentication, bootstrap transition, permission-aware UI behavior, BFF security, and mandatory backend action-level authorization for console operations.
- `admin-console-identity-oauth`: Realm, principal, OAuth client, resource/scope, and session administration experiences, including management-API query dependencies and safe secret lifecycle behavior.
- `admin-console-authorization`: Roles, grants, policies, relationships, effective-access explanation, and server-authoritative Authorization Explorer/decision-trace experiences.
- `admin-console-agent-access`: Distinct Agent Definition, Agent principal, Agent Instance, Workload Identity, delegation, approval, execution-lineage, and provider-connection administration experiences.
- `admin-console-security-observability`: Signing-key and supported security-policy workflows plus paginated audit, authentication-event, and authorization-decision inspection with deterministic explanations.
- `admin-console-developer-experience`: Supported OAuth/OIDC metadata, public JWKS, integration quickstarts, and bounded management/API exploration without implying unavailable protocol capabilities.

### Modified Capabilities

None. The console consumes the completed `establish-auth-kernel` and `establish-operator-access` changes without redefining their security invariants; the BFF vault and console behavior remain specified by this change's new capabilities.

## Impact

- **UI boundary:** `apps/auth360-ui` contains the public Auth360 landing page and administration console rather than the Todo presentation. It retains Dioxus fullstack SSR/hydration and separate `server` and `wasm32` builds, typed public/protected layouts, accessible component source, and presentation models separated from shared transport contracts; privileged management data remains confined to the console layout and BFF.
- **API and shared contracts:** `apps/auth360-api` and `packages/shared` retain the implemented operator-authentication/authorization, Principal/User, capability, collection, audit-query, and management contracts and add a narrowly scoped console-session vault contract. Existing management operations remain authoritative and compatible. Future-domain screens remain dependency-gated rather than backed by speculative routes or browser-side logic.
- **Database:** the browser and UI server never query PostgreSQL directly. The API adds forward-only storage for verifier-backed console BFF session handles bound to the existing operator Session and confidential console Client; no access token, refresh token, browser cookie, or Client secret is stored in recoverable form. Service/Workload identity, application User Session, authorization, and agent schemas still require their own approved changes.
- **Configuration/deployment:** the UI server needs the management/public API bases, confidential console Client configuration, exact callback and post-login route allowlists, secure cookie settings, CSP and framing policy, and a documented bootstrap handoff. The API must be deployed with the additive session-vault migration and operator access enabled before the console switches from development bootstrap to normal login.
- **Dependencies:** Dioxus remains pinned at 0.7.9. The official Dioxus Components catalog is preferred for accessible primitives (`sidebar`, `navbar`, `combobox`, `dialog`, `alert_dialog`, `tabs`, `form`, `pagination`, `virtual_list`, `skeleton`, `toast`, and related controls). Any additional Rust crate or custom SVG/CSS visualization requires focused review; no React or JavaScript component system is introduced.
- **Rollout and risk:** deliver in backend-readiness order. The next milestone is the operator-login and session-vault vertical slice, followed only by capabilities whose backends exist. Primary risks include session fixation, cookie or Client-credential theft, cross-realm mutation, privilege confusion, bootstrap leakage, one-time-secret exposure, stale authorization state, and misleading unsupported controls. The console must fail closed, preserve request/correlation evidence, and keep security enforcement in the API.
