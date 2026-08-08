# Add Auth360 Admin Console

## Why

Auth360 now has an initial realm-scoped authorization kernel, but operators can manage it only through bootstrap-authenticated HTTP calls and cannot safely inspect or follow the identity and authority graph that the platform is intended to own. A Rust/Dioxus administration console is needed to make implemented control-plane capabilities usable now and to provide a coherent, permission-aware surface for identity, authorization, and agent capabilities as their backends become available.

## What Changes

- Replace the Todo presentation slice in `auth360-ui` with a desktop-first, realm-aware Auth360 administration console built with Rust, Dioxus 0.7, and official Dioxus Components primitives.
- Add a strongly typed route hierarchy, application shell, realm switcher, permission-aware navigation, server-backed list/detail/form patterns, loading/empty/error/forbidden states, notifications, and consequence-aware destructive-action flows.
- Make the Dioxus server a narrow same-origin BFF for the management API. The browser never connects to PostgreSQL, evaluates authorization policy, or retains bootstrap credentials or durable bearer credentials in browser storage.
- Derive new Realm issuers from the BFF's configured Auth360 API base and the operator-provided slug, displaying the exact derived value read-only rather than asking operators to re-enter deployment topology.
- Introduce normal operator authentication and action-level administration authorization as a prerequisite to production console use. Preserve the existing bootstrap bearer mechanism only for a bounded first-operator/bootstrap transition, not as ordinary browser authentication and not as an `is_admin` shortcut.
- Provide incremental administration experiences for the currently implemented realm, OAuth client, redirect URI, client credential, resource server, scope, client-scope, signing-key, OAuth metadata, and JWKS capabilities. Add the collection, pagination, filtering, safe audit-query, permission, and capability-discovery API contracts those screens require; do not assume they already exist.
- Define later, backend-gated console experiences for Users, Services, Workload Identities, Sessions, Roles, Grants, Policies, Relationships, authorization checks/explanations, authorization decisions, Agents, Agent Definitions, Agent Instances, Delegations, Approvals, identity-provider connections, and credential-provider connections. These views SHALL not fabricate data or perform policy evaluation in the browser while their domain APIs are absent.
- Add explainability-focused Auth360 components for effective access, authorization decision traces, permission matrices, identity ownership, agent execution lineage, and delegation chains/graphs, always with accessible structured-text or table fallbacks.
- Add security and developer workflows for key rotation, token/security policy inspection, audit exploration, supported OAuth/OIDC metadata, public JWKS inspection, copy-safe integration details, and Rust/Dioxus-oriented client quickstarts. Only implemented endpoints and settings are shown as available.
- Define server-side pagination/filtering for operational collections, bounded graph rendering, cross-entity deep links, deterministic event explanations, global search that respects operator permissions, keyboard navigation, accessibility, responsive inspection/revocation, and security-focused UI tests.
- Explicit non-goals are implementing OAuth/OIDC protocol flows, inventing missing identity/authorization/agent domain semantics, creating a frontend policy engine or policy DSL, exposing persisted access-token browsing, storing long-lived secrets in the browser, adding a JavaScript UI framework or graph framework, and delivering every future-domain screen before its separately approved backend capability exists.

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

None. The console consumes the completed `establish-auth-kernel` change without redefining its security invariants; new collection/query/operator-access contracts are specified as console capabilities until the kernel deltas are synced and any overlap is reconciled during implementation planning.

## Impact

- **UI boundary:** `apps/auth360-ui` changes from the Todo template into the administration console. It retains Dioxus fullstack SSR/hydration and separate `server` and `wasm32` builds, adds typed routing and official Dioxus Components source through the normal `dx components add` workflow, and organizes presentation models separately from shared transport contracts.
- **API and shared contracts:** `apps/auth360-api` and `packages/shared` require narrowly scoped operator-authentication/authorization, capability-discovery, collection, pagination, filtering, audit-query, search, and management DTOs. Existing point operations remain authoritative and compatible. Future-domain screens are dependency-gated rather than backed by speculative routes or browser-side logic.
- **Database:** initial console work needs no direct browser/database access. Backend additions may require additive indexes, operator-role/grant state, login/session state, pagination support, and query projections; future identity, authorization, and agent schemas require their own approved changes before corresponding screens become active.
- **Configuration/deployment:** the UI server needs a management API base that is also suitable as the public Realm issuer origin, operator-auth configuration, secure session/cookie settings, CSP and framing policy, and a documented bootstrap handoff. Production enablement is blocked until Auth360 can authenticate operators and authorize each API action without the development bootstrap bearer.
- **Dependencies:** Dioxus remains pinned at 0.7.9. The official Dioxus Components catalog is preferred for accessible primitives (`sidebar`, `navbar`, `combobox`, `dialog`, `alert_dialog`, `tabs`, `form`, `pagination`, `virtual_list`, `skeleton`, `toast`, and related controls). Any additional Rust crate or custom SVG/CSS visualization requires focused review; no React or JavaScript component system is introduced.
- **Rollout and risk:** deliver in backend-readiness order, beginning with console foundation and implemented auth-kernel resources. Primary risks are cross-realm mutation, privilege confusion, bootstrap credential leakage, one-time-secret exposure, stale optimistic updates, misleading unsupported controls, and inaccessible authority visualizations. The console must fail closed, preserve request/correlation evidence, and keep security enforcement in the API.
