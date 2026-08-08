# Auth360 Admin Console Design

## Context

See `proposal.md` for motivation and the seven delta specs for the behavioral contract.

The repository is currently a three-crate Rust 2024 workspace. `auth360-api` owns Axum routes, SQLx persistence, domain rules, and migrations; `auth360-ui` is a Dioxus 0.7.9 fullstack application with SSR, hydration, and a small server-function BFF; `auth360-shared` contains transport-safe types. The UI is still the Todo template, uses one handwritten CSS file, has no typed routes, no installed Dioxus Components, and has no application authentication or permission context.

The completed but not yet archived `establish-auth-kernel` change supplies a narrow backend surface:

| Domain | Implemented now | Required for the console but absent |
| --- | --- | --- |
| Realm | create, get, revision-checked update | list/search, environment/health projections, counts, delete semantics |
| OAuth Client | create, get, update | paginated list, activity/session projections, full allowed-scope query |
| Redirect URI | list, add, remove | no critical collection gap |
| Client credential | create once, list metadata, revoke | no secret recovery by design; last-use population depends on future token endpoint |
| Resource Server | create, get, update | paginated list, access/decision projections, explicit resource type |
| Scope | list by resource, create, assign/remove from client | scope detail/query, allowed-client/principal/delegation usage projections |
| Signing key | generate staged, activate, retire | list/get management endpoints, production custody backend |
| Public protocol | RFC 8414 issuer/JWKS metadata and public JWKS | authorization/token/revocation/introspection/OIDC endpoints |
| Audit | append-only mutation rows in PostgreSQL | permission-enforced paginated query API and richer actor/subject correlations |
| Control access | optional static bootstrap bearer for the entire `/v1` router | principals, login/session, operator roles/grants, action-level authorization |

Users, Service Accounts, Workload Identities, Sessions, Roles, Grants, Policies, Relationships, authorization check/explain, stored Authorization Decisions, Agents, Agent Definitions/Versions/Instances, Delegations, Approvals, runtime termination, identity-provider connections, and credential-provider connections do not exist yet. Their console routes are target architecture, not evidence that their APIs exist.

The current OpenSpec source specs cover only Todo and service health. The auth-kernel change must be synced/archived or otherwise reconciled before this change modifies overlapping backend contracts. This proposal adds console capabilities rather than silently editing the completed change.

The official Dioxus 0.7.9 component registry was inspected with `dx components list`. It currently includes `accordion`, `alert_dialog`, `avatar`, `badge`, `button`, `calendar`, `checkbox`, `collapsible`, `combobox`, `context_menu`, `date_picker`, `dialog`, `dropdown_menu`, `form`, `hover_card`, `input`, `label`, `menubar`, `navbar`, `pagination`, `popover`, `progress`, `radio_group`, `scroll_area`, `select`, `separator`, `sheet`, `sidebar`, `skeleton`, `switch`, `tabs`, `tag_group`, `textarea`, `toast`, `toggle`, `toggle_group`, `toolbar`, `tooltip`, and `virtual_list`, among others. None is installed in this repository today.

## Goals / Non-Goals

**Goals:**

- Establish a maintainable, typed Dioxus console architecture inside the existing workspace and deployment topology.
- Make current auth-kernel resources usable through an accessible, realm-safe interface while adding only the management query contracts those screens concretely require.
- Define a production-safe transition from the existing bootstrap bearer to Auth360-authenticated, permission-scoped operator sessions.
- Make backend capability readiness explicit so UI routes never fabricate unsupported identity, authorization, or agent behavior.
- Provide consistent table, form, error, confirmation, raw-data, and cross-link behavior suitable for operational datasets.
- Preserve exact Auth360 domain boundaries and keep policy evaluation, permission enforcement, lifecycle rules, and secret handling server-side.
- Establish explainability and lineage presentation patterns that can grow with later authorization and agent backends.

**Non-Goals:**

- Implement the missing OAuth/OIDC login/token protocol, identity store, authorization engine, agent registry/runtime, delegation engine, approval engine, or credential broker inside this console change.
- Make the development bootstrap bearer a production browser login.
- Create a new generic design-system crate or duplicate accessible Dioxus primitives.
- Add React, TypeScript, a JavaScript state framework, a JavaScript graph library, or frontend policy evaluation.
- Guarantee full native/mobile feature parity. The initial product is a desktop-first web console; existing feature-separated Dioxus builds remain healthy.
- Browse stored JWT plaintext or recover previously issued client/provider credentials.

## Decisions

### 1. Replace the Todo UI in `apps/auth360-ui`; do not add a fourth deployable

`apps/auth360-ui` becomes the Auth360 Admin Console and keeps the package name `auth360-ui`. The Todo view, Todo server functions, and Todo CSS are removed only when the replacement shell and health behavior are working. Feature modules live below the UI crate, for example:

```text
apps/auth360-ui/src/
├── main.rs
├── route.rs
├── app_shell.rs
├── auth/
├── api/
├── state/
├── components/
│   ├── primitives/       # source added from official registry
│   ├── compositions/     # thin reusable Auth360 compositions
│   └── authority/        # complex domain visualizations
└── features/
    ├── realms/
    ├── clients/
    ├── resources/
    ├── security/
    ├── audit/
    ├── authorization/
    └── agents/
```

This preserves the documented browser → Dioxus BFF → Axum API boundary, existing container topology, SSR, and separate `server`/`web` compilation. A separate `admin-web` app would duplicate server/session/configuration concerns before another product UI exists.

Alternative considered: create `apps/admin-web`. Rejected for this change because `auth360-ui` has no retained product behavior beyond the removable template, and repository guidance favors few deployables.

### 2. Use typed Dioxus routes with realm identity in every realm-owned path

Use Dioxus Router derives and typed route parameters. Platform routes and realm routes are separate layouts. The target route tree includes:

```text
/realms
/realms/:realm_id
/realms/:realm_id/users/:user_id
/realms/:realm_id/agents/:agent_id
/realms/:realm_id/agent-instances/:instance_id
/realms/:realm_id/clients/:client_id
/realms/:realm_id/resources/:resource_id
/realms/:realm_id/authorization/{roles,grants,policies,relationships,explorer}
/realms/:realm_id/delegations/:delegation_id
/realms/:realm_id/approvals
/realms/:realm_id/sessions
/realms/:realm_id/security/{keys,token-policy}
/realms/:realm_id/{audit,authorization-decisions,developer}
```

The realm shell groups those routes semantically rather than presenting a flat CRUD menu:

| Navigation group | Destinations, enabled only with matching capability and read permission |
| --- | --- |
| Overview | realm operational overview and recent supported activity |
| Identities | Users, Agents, Services, Workloads |
| Applications | OAuth Clients, Sessions |
| Resources | Resource Servers/APIs, MCP Servers when modeled, scopes/actions |
| Authorization | Roles, Grants, Policies, Relationships, Authorization Explorer |
| Agent Access | Delegations, Approvals, Agent Instances/executions |
| Connections | Identity Providers, Credential Providers |
| Security | Signing Keys, Token Policy, Login Policy, Client Security |
| Observability | Audit Log, Authentication Events, Authorization Decisions |
| Developer | OAuth/OIDC Metadata, JWKS, integration setup, safe API exploration |
| Settings | realm configuration and lifecycle |

The platform layout separately owns Realms, operator/platform access, and future global platform configuration. Unsupported children remain explicit capability gaps; their conceptual location does not enable their route or API.

Collections use the corresponding parent routes. The route realm is the source for BFF calls, cache keys, links, and mutation confirmations. Returned entities must match it. Realm switching navigates rather than mutating an ambient realm variable in place, preventing stale forms from changing targets.

The current IDs are prefixed opaque `String` fields. Shared transport types remain compatible; UI-only route and presentation newtypes prevent passing a client ID where a realm or resource ID is expected. Moving canonical typed IDs into `auth360-shared` is deferred until more than one boundary needs them consistently.

Alternative considered: store selected realm only in local state. Rejected because deep links, browser history, cache isolation, and security review all benefit from explicit route context.

### 3. Keep the Dioxus server as a narrow management BFF

The browser calls same-origin typed server functions. The BFF owns secure operator session resolution, CSRF validation, forwarding of short-lived management credentials, API base configuration, response size limits, and transport-error normalization. It does not query PostgreSQL, implement domain rules, broaden permissions, or evaluate authorization.

`auth360-shared` contains versioned management request/response DTOs, pagination envelopes, capability and permission representations, and small typed enums. API-private database rows, secret verifiers, policy evaluators, and credential material remain private. UI feature modules map transport DTOs into presentation models when formatting, grouping, or visual state differs from the wire contract.

Alternative considered: have WASM call `auth360-api` directly. Rejected because it would expose bearer-token lifecycle and cross-origin security to browser code and would bypass the established BFF boundary.

For Realm creation, the BFF exposes a safe, non-secret issuer base derived from its configured Auth360 management API URL. The UI appends `/realms/{slug}`, displays the exact result as a read-only field, and submits it through the existing Realm contract. The browser request Host and forwarded headers are never inputs. The BFF validates and normalizes the configured URL, removes a trailing slash, and fails closed when it cannot provide a valid issuer base. Deployments must therefore configure the API URL with the public origin intended for issued Realm identifiers rather than a private container-only hostname.

Alternative considered: derive the issuer from `window.location` or the incoming request Host. Rejected because the console and API may use different hosts and untrusted proxy headers must not define a durable trust identifier.

### 4. Treat normal operator authentication as a production prerequisite

The current backend cannot authenticate an operator because it has no User, Session, authorization endpoint, token endpoint, or privileged authorization model. Therefore:

- development phase: the UI BFF may hold the existing bootstrap bearer in server-only environment configuration and forward it to the API; the value never enters browser data, URLs, logs, or local storage;
- production phase: disabled until a separately approved authentication change delivers Auth360 operator login, secure server-side console sessions, and short-lived management credentials;
- first operator: provision through an explicit CLI/control-plane bootstrap procedure using the existing credential, assign normal Platform Administrator authority, verify login, then disable bootstrap. A general browser bootstrap login is not introduced by this change.

Once the authorization server exists, the console is a confidential web/BFF OAuth Client using Authorization Code plus PKCE according to the implemented profile. The BFF stores the resulting operator session in a Secure, HttpOnly, SameSite cookie and retains refresh/access credentials server-side. Redirect targets are allowlisted local routes.

Alternative considered: paste the bootstrap bearer into the UI. Rejected because it creates a durable privileged browser secret and normalizes an intentionally temporary mechanism.

### 5. Add explicit operator permissions and role composition in the API

Frontend visibility is a usability affordance only. Every API handler authorizes the authenticated operator, action, target realm, and target object. The initial permission vocabulary follows the requested domain split (`realm.read/manage`, `user.read/manage`, `agent.read/manage`, `service.read/manage`, `workload.read/manage`, `client.read/manage`, `resource.read/manage`, `role.read/manage`, `grant.read/manage`, `policy.read/manage`, `relationship.read/manage`, `delegation.read/manage/revoke`, `approval.read/manage`, `session.read/revoke`, `audit.read`, `authorization_decision.read`, `keys.read/rotate`, `connection.read/manage`, and `platform.manage`).

Roles are compositions of permissions and realm assignments, not special booleans:

| Role | Intended composition |
| --- | --- |
| Platform Administrator | platform and all realm management, including high-risk platform operations |
| Realm Administrator | broad management within explicitly assigned realms, excluding reserved platform operations |
| Security Administrator | authorization objects, Delegations, connections, keys/security policy, audit and decision evidence |
| Developer | Clients, resources, integration settings, supported simulations, and read-oriented debugging |
| Agent Operator | Agents, Instances, Workloads, Delegations, Approvals, and runtime operations |
| Auditor | read-only identity, authorization, security, and audit/decision evidence |

Exact permission-to-role mappings are seeded/versioned server-side and can later become managed policy. A `/v1/operator/context`-style contract returns operator identity, realm assignments, effective console permissions, and server capability flags. It never replaces per-request checks.

Alternative considered: `is_admin`. Rejected because it cannot express realm isolation, read-only auditors, or separation of key, agent, and application duties.

### 6. Introduce a capability/readiness contract and gate routes explicitly

The BFF obtains server capabilities at session/realm load. A capability means the typed API and lifecycle semantics are implemented, not merely that a conceptual navigation item exists. Routes can be:

- available and authorized;
- available but forbidden;
- unavailable because the backend capability is absent;
- temporarily failed.

This is distinct from feature flags. Capability discovery prevents the initial console from calling nonexistent User, Agent, Session, Delegation, audit-query, token, or OIDC endpoints. A route never generates fake empty data for an absent capability.

Alternative considered: compile future pages behind frontend flags. Rejected as the only mechanism because a deployed UI and API can be version-skewed and permissions remain dynamic.

### 7. Add only the concrete management API contracts needed by available screens

The first usable vertical slice adds:

- paginated Realm list;
- paginated OAuth Client list per realm;
- paginated Resource Server list per realm;
- Signing Key list/get per realm;
- Client allowed-scope list;
- safe paginated audit query over fields actually stored today;
- server capability discovery;
- structured pagination, validation, conflict, forbidden, and correlation responses.

Use cursor pagination for audit/event streams and other append-heavy datasets, ordered by `(occurred_at, id)`. Stable ordinary collections may use cursor or bounded page contracts, but one convention should be selected during contract implementation and reused. Filters are allowlisted and realm predicates are mandatory. List responses contain the small projections needed for tables, not every detail object.

No API is added merely to make a disabled navigation item look populated. Users/Sessions, authorization objects, Agents/Delegations/Approvals, connections, decisions, and global multi-entity search each require their domain change before their console feature tasks unblock.

### 8. Build the component layer in three explicit tiers

**Official Dioxus Components used directly:** add source through `dx components add` for accessible interaction primitives. Initial candidates are `button`, `input`, `label`, `form`, `select`, `combobox`, `checkbox`, `switch`, `badge`, `sidebar`, `navbar`, `dropdown_menu`, `tabs`, `dialog`, `alert_dialog`, `popover`, `tooltip`, `toast`, `skeleton`, `pagination`, `scroll_area`, `separator`, and `virtual_list`. Adopt a primitive only after reviewing its generated source, keyboard behavior, SSR/hydration behavior, license, and wasm build.

**Thin Auth360 compositions:** `AppShell`, `RealmSwitcher`, `EnvironmentBadge`, `IdentityBadge`, `PrincipalAvatar`, `PrincipalPicker`, `ResourcePicker`, `ScopePicker`, `AuthorizationDecisionBadge`, `AgentStatus`, `AgentInstanceStatus`, `CredentialHealth`, `SecurityEventRow`, `CodeSnippet`, `JsonInspector`, `CopyField`, `DestructiveActionDialog`, `EmptyState`, and `ErrorState`. These compose official primitives and encode domain formatting or safeguards without becoming generic replacements.

**Complex domain-specific visualizations:** `PermissionMatrix`, `EffectiveAccessSummary`, `AuthorizationDecisionTrace`, `DelegationGraph`, `DelegationChain`, and execution/relationship lineage. Implement these with Rust/Dioxus plus bounded semantic HTML, CSS, and SVG where useful. Every graph has an equivalent ordered list/tree/table; external JavaScript graphing is not a default dependency.

Alternative considered: hand-build all primitives for exact visual control. Rejected because accessible focus, dialog, menu, combobox, and keyboard behavior are costly and already supplied by the official registry.

### 9. Use a calm, information-dense visual language without a new design-system package

Keep CSS in the UI crate, replacing the marketing-style Todo card with tokenized color, spacing, typography, border, focus, and status variables. The shell is desktop-first with a persistent realm-aware sidebar/top bar, dense tables, narrow readable forms, restrained surfaces, and explicit IDs. Dark/light behavior follows system preference initially if contrast can be validated; a persisted theme preference can come later without storing security data.

Large tablet keeps inspection and revocation usable with a collapsible sidebar. Small screens prioritize reading, search, and critical revoke/deny operations; large matrices and graphs use their structured fallback instead of compressing into unreadable visuals.

### 10. Separate route context, operator context, query state, and form state

Top-level contexts are limited to immutable or broadly shared state:

- `OperatorContext`: authenticated operator summary, realm assignments, effective UI permissions, capability revisions;
- `RealmContext`: route-derived selected realm summary and environment/status;
- `NotificationContext`: bounded non-sensitive toast queue.

Each route owns async resources keyed by realm, entity, filters, and server revision. Avoid a global clone of all entities. Forms use typed local state, backend constraint errors, submit state, and revision/ETag where supported. Security mutations do not use optimistic success. Safe idempotent associations can update locally only after the server confirms.

Heavy tabs load lazily. Returning to a recently visited list may reuse short-lived in-memory data keyed by operator, realm, filters, and capability/config revision; permission denial or realm switching invalidates it. No durable sensitive cache is stored in the browser.

Alternative considered: add a generic frontend query/state library immediately. Rejected until Dioxus resources/signals prove insufficient for a concrete cache or invalidation problem.

### 11. Make errors and non-disclosure behavior consistent across boundaries

Extend structured errors to include stable code, safe message, request ID, field errors when appropriate, and current revision for conflicts. The BFF preserves status semantics but redacts upstream details. The UI distinguishes validation, conflict, unauthenticated, forbidden, not found, unavailable capability, and transient failure.

Whether forbidden and not-found are distinguishable is decided by the API's information-disclosure policy. The UI does not infer existence from old cache entries. A realm mismatch or operator-context loss clears mutation state and forces fresh server resolution.

### 12. Keep security controls server-enforced and browser-minimal

The UI server sets CSP, `frame-ancestors`/framing protection, referrer policy, content-type protections, secure cookies, request/body limits, and cache controls for authenticated pages. Cookie-authenticated mutations use same-origin enforcement plus a CSRF token bound to the server session. Secrets never enter query strings, route params, analytics, traces, toast text, or generic raw inspectors.

One-time secret disclosure is a dedicated response path marked non-cacheable. The value exists only in the immediate browser component state, has an explicit copy action, is not included in SSR/hydration serialization, and is cleared on navigation/acknowledgment. Private key material and provider refresh credentials are never transport fields.

Cross-realm mutations show realm name/environment and exact object ID in confirmation. Typed confirmation is required for broad or difficult-to-recover actions. Backend audit attributes the authenticated operator and correlation context transactionally.

### 13. Make explainability deterministic and revision-aware

The browser renders evidence supplied by typed backend explanation contracts. It does not download roles, grants, policies, or Delegations and recompute a decision. Explanation records reference immutable Policy revisions and historical identifiers where available. Unknown trace/event step kinds render as neutral structured data, not guessed prose.

Authority visualizations are bounded by node/depth limits and use server-backed expansion. Delegation edges show permission/resource subset, constraints, expiry, and status. Execution lineage and Delegation lineage remain separate. Revoking authorization and terminating compute remain different API commands and confirmations.

### 14. Test at contract, component, integration, browser, and security layers

- shared/API contract tests cover serialization, page cursors, filters, permissions, capability discovery, field errors, and secret-redacting `Debug` behavior;
- SQLx tests cover realm predicates, permission/action enforcement, pagination stability, audit filters, optimistic conflicts, and transactional audit;
- Dioxus unit/component tests cover formatting, capability/permission rendering, forms, decision traces, Delegation fallback trees, confirmation wording, and secret lifecycle;
- BFF integration tests cover session resolution, CSRF, status/error mapping, no credential serialization, and capability gating;
- browser end-to-end tests cover realm selection/creation, Client and Resource/Scope management, one-time secret handling, key rotation safeguards, audit filtering, forbidden behavior, and—only after their backends exist—Users, Sessions, authorization explanation, Agents, Delegations, and Approvals;
- accessibility tests combine automated checks with keyboard/focus and screen-reader-oriented manual cases for dialogs, tables, navigation, and graphs;
- existing server-feature and `wasm32-unknown-unknown` checks remain mandatory, along with container and image validation for changed deployables.

Browser automation tooling is selected during implementation based on repository fit; adding Node solely for tests requires explicit review. The tests must invoke real API authorization, not just assert hidden buttons.

### 15. Deliver in backend-readiness phases

1. **Foundation:** reconcile the completed auth-kernel change; replace Todo UI; add typed routing, shell, official primitives, BFF error/security foundation, realm context, capabilities, and development-only server-held bootstrap forwarding.
2. **Current kernel administration:** add missing bounded list/query contracts and implement Realms, OAuth Clients, redirect URIs, credentials, Resources, scopes, Signing Keys, metadata, JWKS, and current-schema audit views.
3. **Production operator access:** land the separately approved User/authentication/session and administration-authorization backend; make Auth360 login, operator context, permissions, and bootstrap retirement the production path.
4. **Conventional identity/security:** after User/Service/Workload/Session backends exist, add their list/detail/revocation views and supported login/token/client security policy.
5. **Authorization:** after Roles, Grants, Policies, Relationships, check/explain, and decision persistence exist, add management, effective access, Explorer, and decision traces.
6. **Agent access:** after Agent registry, Instances, Workloads, Delegations, Approvals, and runtime control exist, add their distinct views, lineage, revocation, and approval flows.
7. **Connections and advanced developer tooling:** after identity/credential provider backends and additional protocol endpoints exist, add connection administration, expanded quickstarts, safe API exploration, and permission-filtered global search.

Phases 3–7 are blocked by their named backend capabilities and are not implemented as mock CRUD. This order allows a useful development console early without claiming the full Auth360 platform already exists.

## Risks / Trade-offs

- **[Scope spans current and future platform stages]** → Tasks use explicit capability gates and backend prerequisites; implementation can stop at a reviewable phase without speculative pages.
- **[Completed auth-kernel change is still active]** → Sync/archive or explicitly reconcile it before adding overlapping list/query deltas; do not edit its completed artifacts implicitly.
- **[Bootstrap credential could become normalized]** → Permit server-held forwarding only in explicit development/bootstrap configuration; block production console rollout until normal operator authentication and authorization exist.
- **[Frontend permission state becomes stale]** → API checks every action; refresh context on denial/revision change; never report optimistic success for security mutations.
- **[Cross-realm stale state causes mutation]** → Derive realm from typed route, include it in every query/cache key, validate response ownership, and repeat realm/environment in destructive confirmation.
- **[Official component source changes or lacks required behavior]** → Pin/review generated source at apply time and wrap only where needed; keep semantic HTML fallback and focused accessibility tests.
- **[Custom graphs become inaccessible or slow]** → Bound nodes/depth, lazy-expand from server, use SVG/CSS only where valuable, and always provide complete structured fallbacks.
- **[One-time secret leaks through SSR, logs, or clipboard UX]** → Use non-cacheable dedicated responses, browser-only ephemeral state, redacted types, and lifecycle/security tests.
- **[Large event datasets overload API or browser]** → Cursor paginate, index allowed filters, lazy-load detail, virtualize only after measurement, and cap raw payload rendering.
- **[UI/API version skew exposes dead routes]** → Use capability discovery and versioned shared contracts; unsupported routes render unavailable rather than guessing.

## Migration Plan

1. Reconcile `establish-auth-kernel` with OpenSpec source specs and verify its migrations/contracts are the baseline.
2. Add additive management query/capability contracts and indexes before enabling corresponding console routes.
3. Introduce the new shell alongside the existing UI health endpoint, then remove Todo presentation/server functions after replacement tests pass. The additive Todo table/API can remain until a separate cleanup change.
4. Enable only foundation and current-kernel routes in development. Keep the bootstrap credential in BFF server configuration, never browser configuration.
5. Deploy API before or with the console so capability discovery prevents calls to unavailable endpoints. Roll back the UI independently; additive API/database changes remain compatible.
6. Do not enable production operator access until normal Auth360 authentication, secure console sessions, explicit permissions, and first-operator provisioning are implemented and reviewed.
7. Add each later route group only with its backend capability, contract tests, permission checks, security audit coverage, and end-to-end journey.

Rollback of a UI phase uses the previous UI image. Forward-only database additions remain in place. Disabling a capability or console route must not delete domain state.
