# Auth360 Admin Console Implementation Tasks

## 1. Baseline and Component Foundation

- [x] 1.1 Reconcile the completed `establish-auth-kernel` artifacts and implementation so their realm, client, resource/scope, signing-key, discovery, and audit contracts are the baseline before overlapping API work begins, without requiring the change directory to be archived.
- [x] 1.2 Reconfirm the pinned Dioxus/Dioxus CLI version and inspect the official component registry source, licenses, SSR/hydration behavior, keyboard behavior, and wasm compatibility for the selected primitives.
- [x] 1.3 Add the minimum official Dioxus Components with `dx components add` for shell navigation, forms, status, loading, notifications, pagination, and confirmation; record their pinned source and avoid unused primitives.
- [x] 1.4 Replace the Todo-oriented CSS with documented UI tokens and desktop-first shell styles covering light/dark contrast, visible focus, dense tables, forms, reduced motion, and responsive inspection/revocation.
- [x] 1.5 Create the UI feature/module boundaries for routes, shell, BFF API, auth/session, shared state, primitive components, Auth360 compositions, authority visualizations, and feature pages without adding an API-crate dependency.
- [x] 1.6 Add component-level tests for the selected official primitives' critical keyboard/focus behavior and run both Dioxus server and wasm feature checks.

## 2. Management Contracts and Capability Discovery

- [x] 2.1 Define transport-safe pagination, filter, structured field-error, conflict-revision, capability, operator-context, and permission DTOs in `auth360-shared`, including serialization and redaction tests.
- [x] 2.2 Define the initial server capability vocabulary for implemented point APIs, new kernel collections, public metadata/JWKS, audit queries, and unavailable future domains without treating feature flags as permissions.
- [x] 2.3 Add a capability-discovery endpoint and typed UI server function that reports deployable API readiness without advertising nonexistent Users, Sessions, authorization, Agent, Delegation, Approval, connection, or decision capabilities.
- [x] 2.4 Extend structured API/BFF errors to preserve safe codes, request IDs, field errors, current revisions, forbidden/not-found policy, unavailable-capability state, and upstream transport failures.
- [x] 2.5 Add contract and HTTP tests proving capability/version skew fails closed, unknown fields do not broaden behavior, and secrets never enter errors or `Debug` output.

## 3. Current-Kernel Collection and Audit APIs

- [x] 3.1 Add bounded, deterministically ordered Realm collection queries and indexes/projections required by the realm list, excluding unsupported aggregate counts and environment fields until modeled.
- [x] 3.2 Add realm-scoped bounded OAuth Client collection queries with allowlisted filters and non-enumerating cross-realm behavior.
- [x] 3.3 Add realm-scoped bounded Resource Server collection queries plus Client allowed-scope queries needed by current Client and Resource details.
- [x] 3.4 Add realm-scoped Signing Key list/get operations that return public metadata only and preserve staged/active/retiring/retired lifecycle semantics.
- [x] 3.5 Add cursor-paginated audit queries over only the fields stored by the current schema, ordered by `(occurred_at, id)`, with allowlisted filters and immutable results.
- [x] 3.6 Add SQLx and HTTP tests for page stability, filter validation, same-realm predicates, foreign-realm non-disclosure, empty results, public-key-only output, and audit redaction.
- [x] 3.7 Add management API documentation for every new query, cursor/filter contract, capability flag, permission prerequisite, and unsupported projection.

## 4. Secure BFF and Development Bootstrap Mode

- [x] 4.1 Replace Todo server functions with a typed management BFF client that centralizes API URL configuration, bounded response handling, status/error mapping, request correlation, and server-only credential forwarding.
- [x] 4.2 Add an explicitly development/bootstrap-only BFF configuration that reads the existing bootstrap bearer on the server and never serializes it into SSR data, hydration state, URLs, logs, or browser storage.
- [x] 4.3 Add authenticated-page cache controls, CSP, framing protection, referrer/content-type policies, request limits, and secure response headers compatible with Dioxus SSR/hydration and selected components.
- [x] 4.4 Add same-origin and CSRF enforcement for cookie-authenticated server functions, with test-only session fixtures until normal Auth360 operator sessions become available.
- [x] 4.5 Add integration tests proving missing/unsafe bootstrap configuration fails closed, browser payloads contain no bearer credential, cross-site mutations fail, and safe request IDs survive BFF errors.
- [x] 4.6 Document that development bootstrap forwarding is not production authentication and provide the CLI/control-plane first-operator handoff and bootstrap-disable runbook dependency.

## 5. Typed Routes, Shell, and Shared Operational UI

- [x] 5.1 Add strongly typed platform and realm route enums with nested layouts, canonical deep links, route-parameter newtypes, not-found handling, and SSR/hydration tests.
- [x] 5.2 Implement `AppShell`, platform/realm navigation, `RealmSwitcher`, environment/status display, operator area, capability-aware navigation, and responsive sidebar behavior using official primitives.
- [x] 5.3 Implement route-derived `RealmContext`, capability context, notification context, realm-keyed query state, stale-response ownership checks, and safe invalidation on realm or permission changes.
- [x] 5.4 Implement shared `LoadingState`, `EmptyState`, `ErrorState`, forbidden/unavailable states, `CopyField`, `JsonInspector`, `CodeSnippet`, badges/status components, and request-ID presentation.
- [x] 5.5 Implement the reusable server-backed collection pattern with URL-persisted supported filters/sort/page state, stable IDs, pagination, skeletons, bounded results, and accessible table semantics.
- [x] 5.6 Implement typed form state, backend field errors, dirty-form navigation protection, revision-conflict handling, disabled/submitting states, and non-optimistic security mutation completion.
- [x] 5.7 Implement `DestructiveActionDialog` and high-impact typed confirmation with explicit realm, environment, target ID, downstream consequence, focus management, and permission-aware action rendering.
- [x] 5.8 Add component/integration tests for keyboard navigation, focus return, realm switching with dirty state, stale realm data, capability gating, forbidden actions, URL filter restoration, and responsive critical operations.
- [x] 5.9 Add a public `/` Auth360 landing route outside `AppShell`, move the platform dashboard to `/console`, retain canonical `/realms/...` deep links, and provide an accessible `Open console` action without loading management state on the public route.
- [x] 5.10 Render authentication actions by access mode: unauthenticated console visitors receive `Sign in`, operator Sessions receive CSRF-protected `Sign out`, and development bootstrap receives `Leave console` without invoking logout; add focused route, SSR/hydration, and state-mapping tests.

## 6. Realm Administration Vertical Slice

- [x] 6.1 Implement the platform-authorized Realm list with bounded API data, issuer/status/revision metadata, honest unavailable aggregates, creation access, and operational empty/error states.
- [x] 6.2 Implement the intentionally small Realm creation workflow using existing validated slug, issuer, name, and supported initial security configuration contracts.
- [x] 6.3 Implement Realm overview/configuration/security/raw views with revision-safe update, trusted issuer metadata, supported token-policy fields, and no invented health or protocol capability.
- [x] 6.4 Add tests for valid creation, duplicate/invalid issuer errors, stale revision conflicts, disabled realms, cross-realm state isolation, and forbidden platform operations.
- [x] 6.5 Derive Realm creation issuers from the BFF's validated Auth360 API base and slug, render the exact value read-only, reject invalid base configuration, and test normalization plus browser-host independence.

## 7. OAuth Client and Credential Vertical Slice

- [x] 7.1 Implement the paginated OAuth Client list with type, lifecycle, grant, authentication method, PKCE/DPoP posture, stable IDs, and supported filters.
- [x] 7.2 Implement Client detail tabs for overview, OAuth settings, exact redirect URIs, authentication, allowed scopes/resources, credential metadata, supported activity placeholders, and raw safe data.
- [x] 7.3 Implement public/confidential Client creation and update forms that enforce current grant/auth-method combinations and never offer secrets for public clients.
- [x] 7.4 Implement exact redirect URI add/remove with no normalization, wildcard implication, or unsupported native-loopback exception.
- [x] 7.5 Implement one-time confidential Client secret creation/copy/acknowledgment and individual credential revocation with non-cacheable ephemeral browser state and no later recovery path.
- [x] 7.6 Add tests for Client validation, exact redirect differences, permission denial, one-time secret disappearance, no secret in SSR/log/error/raw output, overlapping credentials, and targeted revocation.

## 8. Resource, Scope, Key, Audit, and Developer Vertical Slices

- [x] 8.1 Implement Resource Server list/detail/create/update flows with audience, lifecycle, JWT profile, DPoP policy, owned scopes, and supported client-scope relationships.
- [x] 8.2 Implement Scope create/list and Client allowed-scope assign/remove flows with same-realm enforcement, resource grouping, stable links, and no MCP/tool relabeling before those models exist.
- [x] 8.3 Implement Signing Key collection/detail, public JWK inspection, staged generation, activation, and retirement confirmations explaining signing, JWKS, and verification-overlap effects.
- [x] 8.4 Implement current-schema Audit list/detail with cursor pagination, URL filters, deterministic known-event renderers, neutral unknown-event fallback, raw safe JSON, and no mutation controls.
- [x] 8.5 Implement Developer metadata and JWKS views that derive only trusted advertised fields, render valid empty JWKS, preserve exact copy values, and mark unavailable OAuth/OIDC endpoints explicitly.
- [x] 8.6 Implement capability-accurate Client quickstart guidance limited to currently implemented endpoints and Rust/Dioxus configuration, with placeholders rather than recoverable secrets.
- [x] 8.7 Add end-to-end tests for creating/selecting a Realm, creating a Client, managing exact redirects and one-time credentials, creating a Resource/Scope, assigning access, rotating keys safely, filtering audit, and inspecting metadata/JWKS.

## 9. Production Operator Login and BFF Session Vault

- [x] 9.1 Confirm `establish-operator-access` implements the bounded operator principal, Authorization Code plus S256 PKCE, revocable operator Sessions, explicit role/Realm assignments, action-level management authorization, operator context, auditable first-operator provisioning, and irreversible bootstrap disablement required by this phase.
- [x] 9.2 Define transport-safe pending-login and console-session vault contracts plus fail-closed API/UI configuration for the confidential console Client, exact callback, allowlisted local return routes, cookie policy, session lifetime, keyed handle verification, and authenticated pending-PKCE encryption, with serialization and configuration tests.
- [x] 9.3 Add a forward-only API migration for expiring, revocable pending-login and console-session vault records bound to the confidential console Client and existing operator Session; store established handles only as keyed verifiers, store pending PKCE material only as short-lived authenticated ciphertext, and add SQLx tests for uniqueness, expiry lookup, binding, one-time consumption/deletion, revocation, and secret exclusion.
- [x] 9.4 Implement confidential-Client-authenticated vault start, callback completion, resolution, and revocation operations that enforce single-use state and PKCE material, current operator/Session/authorization revisions, bounded lifetimes, non-enumerating errors, request limits, and safe audit evidence without accepting the cookie handle as a management bearer.
- [x] 9.5 Register/configure the console as an exact-redirect confidential BFF Client and implement allowlisted login, interaction authentication, callback, and logout routes with Secure/HttpOnly/SameSite cookie rotation, session-bound CSRF protection, no-store responses, and no protocol credential serialization into SSR or hydration data.
- [x] 9.6 Resolve every protected render and typed server function through the API-owned vault using confidential Client authentication, hold any short-lived management credential only for the upstream request, clear failed sessions, and remove production fallback to development bootstrap or UI-process memory.
- [x] 9.7 Load `OperatorContext` after session resolution and make realm discovery, navigation, read-only presentation, mutation controls, capability revisions, authorization revisions, and Session revisions react to current server evidence while preserving API enforcement for every action.
- [x] 9.8 Add shared/API/BFF/UI tests for callback state mismatch and replay, PKCE failure, cookie theft without Client authentication, fixation resistance, CSRF, expiry, logout, exact/all Session revocation, operator disablement, stale authorization, vault outage, restart behavior, cross-realm denial, and absence of tokens or secrets from logs, errors, browser storage, SSR, and raw inspectors.
- [ ] 9.9 Run browser end-to-end journeys for first operator login, allowed and denied role behavior, context refresh after permission revocation, attributed mutation, logout, and the one-way bootstrap handoff; prove the former bootstrap bearer and former cookie handle fail afterward.
- [x] 9.10 Update architecture, development, deployment, operator-access, threat-model, and admin-console documentation plus redacted API/UI example configuration for vault rollout, confidential Client rotation, incident revocation, rollback before and after bootstrap disablement, and multi-replica operation.
- [x] 9.11 Run formatting, strict locked Clippy for API/shared and both UI features, PostgreSQL-backed workspace tests, the `wasm32-unknown-unknown` UI check, isolated Compose tests, all maintained Compose profiles, both container builds, secret scanning, security review, and `openspec validate add-auth360-admin-console --strict`, reporting every skipped environment-dependent check honestly.

## 10. Conventional Identity and Session UI Dependency Gate

- [x] 10.1 Confirm `establish-principal-identity` implements the Realm Principal/User profile, email identifier, active/disabled lifecycle, administrative password-credential metadata/lifecycle, granular permission/capability, audit, and non-disclosure APIs required for the User-only slice.
- [x] 10.2 Implement the permission-filtered, capability-gated User collection/create flow and User detail Overview, Identifiers, Credentials, Activity, and safe Raw sections, including profile, identifier, password, disable, and enable mutations through the BFF.
- [x] 10.3 Add authenticated browser and security evidence for Realm Administrator User lifecycle, Auditor read-only denial, Security Administrator credential-only behavior, cross-Realm non-disclosure, attributed audit, and password/hash exclusion from browser and response surfaces.
- [ ] 10.4 Confirm separately approved Service Account and Workload Identity Principal lifecycles exist before enabling their routes, then implement distinct collection/detail experiences without treating either as an OAuth Client or Agent.
- [x] 10.5 Confirm the separately approved application User Session APIs exist, then implement bounded Session collection/detail and exact one/all Session revocation without presenting Sessions as access tokens or inventing a JWT browser.
- [ ] 10.5a Confirm separately approved OAuth/OIDC refresh-family APIs exist before adding refresh-family inspection or revocation consequences; `establish-user-authentication` intentionally does not supply them.
- [ ] 10.6 After Roles, Grants, effective access, Relationships, application Sessions, Agents, and Delegations exist, extend User 360 with only their backed server-derived sections and canonical links.
- [ ] 10.7 Add end-to-end and security tests for the future User authorization/Agent extensions, Service/Workload management, effective-access links, Session revocation consequences, and unsupported field/capability behavior as each backend becomes available.

## 11. Authorization Administration and Explainability Dependency Gate

- [ ] 11.1 Confirm separately approved Role, Grant, Policy revision, Relationship, effective-access, authorization check/explain, Approval obligation, and stored-decision contracts exist before enabling this phase.
- [ ] 11.2 Implement separate Role, Grant, Policy, and Relationship list/detail/manage experiences, using read/explain-only Policy presentation when safe editing is not supported.
- [ ] 11.3 Implement `PrincipalPicker`, `ResourcePicker`, `ScopePicker`, grouped `EffectiveAccessSummary`, and bounded `PermissionMatrix` from typed server evidence with accessible structured fallbacks.
- [ ] 11.4 Implement Authorization Explorer inputs and server-authoritative ALLOW/DENY/APPROVAL_REQUIRED results without browser-side policy evaluation or sensitive context in URLs/logs.
- [ ] 11.5 Implement deterministic `AuthorizationDecisionTrace` and stored decision list/detail with Policy/Delegation revisions, partial-evidence labeling, historical/current distinction, and related-object links.
- [ ] 11.6 Add tests for role/grant/relationship distinction, Policy edit gating, denied and approval-required traces, unknown trace steps, partial explanations, bounded matrices, and API-enforced simulation permissions.
- [ ] 11.7 Add end-to-end journeys for assigning/revoking access, inspecting effective authority, evaluating an authorization question, and comparing a historical decision with a current check.

## 12. Agent Identity, Delegation, Approval, and Connection Dependency Gates

- [ ] 12.1 Confirm separately approved Agent Definition/Version/principal, Agent Instance, Workload, execution lineage, Delegation, Approval, runtime termination, identity-provider, and credential-provider APIs exist before enabling each corresponding route group.
- [ ] 12.2 Implement distinct Agent collection/detail, Agent Version, Agent Instance, and Workload views with owner, lifecycle, declared tools, server-derived authority, execution lineage, and safe raw metadata.
- [ ] 12.3 Implement separate revoke-authority and terminate-execution flows with independent permissions, consequences, states, and audit evidence.
- [ ] 12.4 Implement Delegation collection/detail, parent/child structured chain, bounded SVG/CSS graph enhancement, subset-invariant communication, constraints/expiry/depth, and consequence-aware revocation.
- [ ] 12.5 Implement Approval queue/detail and approve/deny workflows bound to canonical payload/revision, offering only backend-supported approval scopes.
- [ ] 12.6 Implement separate Identity Provider and Credential Provider connection lists/details with health, safe scope/principal/Agent metadata, reconnect/revoke actions, and no long-lived credential exposure.
- [ ] 12.7 Add component/property tests for Delegation chain/graph parity, Agent/Client/Workload distinctions, declared-tool versus effective-authority labeling, payload-change rejection, bounded graph expansion, and textual fallbacks.
- [ ] 12.8 Add end-to-end journeys for Agent inspection, Instance lineage, authority revocation versus termination, Delegation lineage/revocation, Approval approve/deny, and connection inspection once each backend exists.

## 13. Global Search, Advanced Developer Tools, and Scale

- [ ] 13.1 Confirm a separately approved permission-filtered, realm-aware multi-entity search API exists before enabling global search across typed IDs, names, and emails.
- [ ] 13.2 Implement keyboard-first grouped global search/command navigation with canonical links, realm preservation, platform-scope permission checks, bounded results, and no action authorization bypass.
- [ ] 13.3 Add a safe management/API explorer only for documented advertised operations, reusing domain confirmations for mutations and excluding credentials and secret payloads from history.
- [ ] 13.4 Profile large audit/decision pages and authority graphs; add virtualization, lazy detail tabs, bounded raw JSON, cache revisions, and server-backed expansion only where measurement justifies them.
- [ ] 13.5 Test efficient realm switching, stale-cache invalidation, cursor traversal under concurrent inserts, bounded graph rendering, and responsive shell readiness with representative operational data volumes.

## 14. Documentation, Accessibility, and Release Validation

- [x] 14.1 Update architecture, development, deployment, threat-model, standards/capability, bootstrap, operator-auth, permission, key-rotation, and console runbook documentation with redacted example configuration.
- [x] 14.2 Document the final typed route map, backend readiness matrix, Dioxus primitive/composition/visualization tiers, management API contracts, permission-role mapping, and unsupported feature behavior.
- [x] 14.3 Run automated and manual accessibility checks for keyboard-only navigation, focus visibility/return, semantic tables, accessible names, status descriptions, dialogs, reduced motion, contrast, and graph/list parity.
- [x] 14.4 Run `cargo fmt --all --check`, strict locked Clippy for API/shared and both UI server/web feature builds, PostgreSQL-backed focused and workspace tests, and `wasm32-unknown-unknown` validation.
- [x] 14.5 Run the container test profile, validate every maintained Compose profile, build both API and UI images, and exercise the enabled browser end-to-end journeys against real services.
- [x] 14.6 Run secret-scanning/security regression checks, inspect SSR/hydration payloads and browser storage/logs, verify action-level denial and cross-realm safeguards, and record all environment-dependent checks honestly.
- [x] 14.7 Run `openspec validate add-auth360-admin-console --strict`, reconcile implementation and documentation drift, and leave every backend-gated task incomplete until its separately approved capability and validation evidence exist.
- [x] 14.8 Document and validate the public landing, `/console` dashboard, retained Realm deep links, and access-state-specific console actions.
