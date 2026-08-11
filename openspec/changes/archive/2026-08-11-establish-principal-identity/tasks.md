## 1. Identity Boundary and Database Foundation

- [x] 1.1 Add a forward-only SQLx migration for `principals` with `usr_` IDs, Realm ownership, `user` kind, active/disabled status, revision, timestamps, lifecycle checks, immutable identity fields, and non-cascading Realm references.
- [x] 1.2 Add the `users` subtype table keyed by `principal_id`, with redundant Realm/kind fields, same-Realm composite constraints, and a deferrable commit-time constraint proving every User Principal has exactly one subtype.
- [x] 1.3 Add `user_identifiers` with `uid_` IDs, display and normalized values, email kind, primary/verification/lifecycle fields, and same-Realm composite Principal references.
- [x] 1.4 Add named partial unique indexes for active Realm/kind/normalized identifier uniqueness and at-most-one active primary plus a deferrable commit-time constraint requiring exactly one active primary per User, and add list/detail lookup indexes.
- [x] 1.5 Add `user_password_credentials` with `upc_` IDs, API-private hash storage, status/timestamps, same-Realm references, non-destructive history, and a named one-active-password partial unique index.
- [x] 1.6 Extend the migration's permission seed/composition with `user_credentials_manage`, activate `user_read` and `user_manage` in the agreed built-in roles, and advance authorization-state revision.
- [x] 1.7 Add SQLx migration tests for Realm FK enforcement, immutable Principal fields, subtype/kind mismatch, invalid lifecycle/revision state, and prohibited cascade/deletion behavior.
- [x] 1.8 Add concurrent SQLx tests proving same-Realm normalized email uniqueness, cross-Realm email reuse, one-active-primary, and one-active-password constraints.

## 2. Shared Identity Contracts

- [x] 2.1 Add safe Principal/User ID validation consistent with existing prefixed-ID contracts and add `PrincipalKind::User` plus active/disabled status serialization tests without unsupported future kinds.
- [x] 2.2 Add safe User summary/detail and identifier summary DTOs with display name, Realm, stable identity, status, revision, timestamps, primary/verification state, and no persistence-only fields.
- [x] 2.3 Add create/update/lifecycle and identifier add/update/remove request DTOs with expected revision and unknown-field behavior matching current management contracts.
- [x] 2.4 Add bounded `UserCollectionQuery` and cursor page DTOs for status and exact-email filters using the existing collection envelope.
- [x] 2.5 Add safe password credential status/summary DTOs and set/revoke request DTOs with no hash, salt, verifier, Argon2 parameter, or speculative last-used field.
- [x] 2.6 Add or reuse a secret wrapper/manual `Debug` implementation for optional initial and set-password inputs, with tests proving JSON responses and `Debug` output cannot reveal a sentinel password.
- [x] 2.7 Add `user_credentials_manage` and granular User read/management/password capability values to shared authorization/capability enums with stable snake-case serialization tests.

## 3. API-Private Password and Identifier Utilities

- [x] 3.1 Extract the existing Operator Argon2id implementation into an API-private password utility without changing Operator credential persistence, parameters, pepper use, or authentication behavior.
- [x] 3.2 Add User password hashing through that utility with the separate `AUTH360_USER_CREDENTIAL_PEPPER`, existing length bounds, startup/readiness validation, and no hash-bearing public type.
- [x] 3.3 Add focused unit tests for valid/invalid User password bounds, random salted hashes, correct and incorrect verification, separate peppers, redacted errors, and unchanged Operator hashing behavior.
- [x] 3.4 Implement the documented email normalization/validation utility: ASCII trim, conservative bounded ASCII syntax, whole-address lowercase comparison, preserved display form, and no provider-specific alias rules.
- [x] 3.5 Add normalization tests for whitespace/case, plus and dot preservation, malformed input, multiple `@`, boundary lengths, internationalized rejection, and deterministic exact-filter reuse.

## 4. User Domain and Persistence

- [x] 4.1 Add a focused API realm-identity module with private database row types and mapping functions that cannot expose password hashes or cross Realm boundaries.
- [x] 4.2 Implement transaction-time helper checks for active Realm, route-Realm Operator authorization, User ownership, expected Principal revision, and established non-disclosure mapping.
- [x] 4.3 Implement transactional User creation for Principal, User, primary email, optional authorized initial password, and `user.created` audit evidence with complete rollback on any failure.
- [x] 4.4 Implement bounded User list/detail queries with explicit Realm predicates, active primary email join, `(created_at, id)` cursor ordering, status/exact-email filters, and safe counts/cursors.
- [x] 4.5 Implement display-name update with `user_manage`, optimistic revision, allowlisted `user.updated` audit metadata, and no implicit identifier or credential changes.
- [x] 4.6 Implement identifier add and display-value update with normalization, database conflict mapping, one Principal revision increment, and `user.identifier.added`/`updated` audit events.
- [x] 4.7 Implement atomic primary promotion and soft identifier removal while preserving exactly one active primary, revision safety, and `primary_changed`/`removed` audit evidence.
- [x] 4.8 Implement explicit disable and enable transitions with active/disabled invariants, revision conflict handling, preserved history, and `user.disabled`/`enabled` audit events.
- [x] 4.9 Implement password credential metadata reads and first set, transactional replace, and explicit revoke with row locking, one-active enforcement, User revision advancement, and set/replaced/revoked audit events.
- [x] 4.10 Add safe named-constraint-to-domain-error mapping for identifier/password races without leaking a foreign User or normalized identifier.
- [x] 4.11 Add structured tracing for operation/result/latency, request ID, Realm ID, and stable User ID while prohibiting email, password-bearing DTOs, hashes, and high-cardinality labels.

## 5. Domain, Authorization, Audit, and Capability Tests

- [x] 5.1 Add SQLx tests for complete User creation with and without password, rollback on identifier/credential/audit failure, and absence of orphan Principal/subtype rows.
- [x] 5.2 Add repository tests for bounded deterministic pagination, status and normalized exact-email filters, invalid/unknown filters, stable cursors, and no fuzzy search path.
- [x] 5.3 Add cross-Realm tests for every User, identifier, and credential read/mutation, including foreign valid IDs and duplicate-email non-disclosure.
- [x] 5.4 Add revision/lifecycle tests for profile, identifier, primary, disable/enable, password set/replace/revoke, stale writers, invalid transitions, and no hard-delete operation.
- [x] 5.5 Add concurrent domain tests proving duplicate User identifiers and concurrent password resets cannot produce partial state or multiple active records.
- [x] 5.6 Add permission matrix tests for Platform Administrator, Realm Administrator, Security Administrator, Auditor, Developer, and Agent Operator in platform and assigned-Realm scopes.
- [x] 5.7 Add audit tests for all User/identifier/password event names, `object_type = user`, User object filtering, actor/request attribution, resulting revision, transactionality, and absence of email/password/hash values.
- [x] 5.8 Add capability tests for feature-disabled, schema/config-ready, missing-pepper, forbidden Operator, API-unavailable, and unsupported future Principal-kind states; keep coarse Principal and future-domain capabilities unadvertised.

## 6. Axum Management API

- [x] 6.1 Register feature-gated User collection/create and detail/update routes under `/v1/realms/{realm_id}/users` with existing request IDs, body limits, error envelopes, and content rules.
- [x] 6.2 Add explicit disable and enable endpoints with expected revision, `user_manage`, deterministic conflicts, Realm non-disclosure, and no application-Session claims.
- [x] 6.3 Add identifier add/update/promote/remove endpoints with explicit DTOs, `user_manage`, normalized conflicts, and no generic merge-patch behavior.
- [x] 6.4 Add credential metadata, set/replace password, and revoke endpoints with `user_credentials_manage`, revision requirements, protected request handling, and safe response DTOs.
- [x] 6.5 Add API tests for happy-path create/list/read/update/identifier/lifecycle/credential behavior and structured invalid identifier, password, cursor, field, and revision errors.
- [x] 6.6 Add API tests for forbidden Operators, disabled or foreign Realms, foreign Users/children, bounded bodies, duplicate races, request correlation, and capability discovery.
- [x] 6.7 Add sentinel-secret tests proving passwords and hashes never appear in HTTP responses, error bodies, audit payloads, tracing output, or formatted request/domain types.
- [x] 6.8 Confirm route inventory contains no general-user authorize/token/UserInfo/Session/recovery endpoint and no generic Service, Agent, or Workload Principal creation path.

## 7. Dioxus BFF and UI State

- [x] 7.1 Add typed User route IDs and canonical `/realms/:realm_id/users` and `/users/:user_id` routes without changing existing Realm shell or unrelated future route behavior.
- [x] 7.2 Add BFF API-client methods and typed server functions for User collection/detail/profile/identifier/lifecycle operations with short-lived Operator authority and preserved safe API errors.
- [x] 7.3 Add password set/replace/revoke server functions that forward a secret once, never return it, never log the request DTO, and clear owned buffers after terminal handling.
- [x] 7.4 Apply existing CSRF/origin protection to every User mutation and add fail-closed route/response Realm validation before rendering or caching User data.
- [x] 7.5 Add User collection/detail state and action modules using existing loading, empty, error, forbidden, unavailable, pagination, field-error, and revision-conflict patterns.
- [x] 7.6 Add BFF tests for status/error preservation, permission denial, Realm mismatch, CSRF rejection, unavailable API, safe password forwarding, and no password in server-function responses or logs.
- [x] 7.7 Add server/wasm compile-time or focused tests proving server-only API dependencies stay behind the `server` feature and browser code has no database/API-crate dependency.

## 8. Admin Console User Experience

- [x] 8.1 Gate the Users navigation and routes on granular User read capability plus current-Realm `user_read`, distinguishing absent, forbidden, unavailable, failed, and empty states.
- [x] 8.2 Implement the Users table with display name, primary email, copyable `usr_` ID, status, created/updated timestamps, canonical links, bounded server pagination, and URL-persisted allowlisted filters.
- [x] 8.3 Implement focused User creation with clear Realm context, display name, email, optional permission/capability-gated initial password, backend field errors, secret-safe toasts, and navigation to created detail.
- [x] 8.4 Implement User Overview and safe Raw sections with identity/status/revision/timestamps and guarantee that `JsonInspector` receives only the public response model.
- [x] 8.5 Implement Identifiers with actual email display/primary/verification/lifecycle data and only backed add, update, promote, and remove actions.
- [x] 8.6 Implement display-name update plus disable/re-enable actions using expected revisions and existing conflict recovery patterns.
- [x] 8.7 Implement `DestructiveActionDialog` copy for User disablement that shows Realm/User/ID, preserves audit history, and accurately states that no application Sessions exist to revoke.
- [x] 8.8 Implement Credentials with safe metadata, set/replace form, explicit revoke confirmation, no fabricated last-used/sign-in state, and no optimistic success or secret redisplay.
- [x] 8.9 Implement Activity using current Realm audit pagination filtered by User object ID with a canonical audit-route link and no identifier/password values.
- [x] 8.10 Verify the detail page has no fake Roles, Grants, Effective Access, Sessions, Agents, Delegations, Services, or Workloads tabs and does not unlock their navigation.
- [x] 8.11 Add component/state tests for list, filters, creation field errors, permission gates, lifecycle confirmation/conflict, credential forms, forbidden/unavailable states, Activity, and secret-free Raw/SSR output.

## 9. End-to-End and Security Validation

- [x] 9.1 Add a real-Operator browser flow for Realm Administrator login, User creation, list/detail, profile update, identifier management, password set/replace/non-recoverability, disable/enable, and attributed audit inspection.
- [x] 9.2 Add browser coverage proving Auditor/read-only mutation denial and Security Administrator credential-only behavior in the UI and on crafted server-function/API requests.
- [x] 9.3 Add browser/API coverage proving cross-Realm User, identifier, credential, audit-link, and cached-response access is denied with established non-disclosure.
- [x] 9.4 Inspect rendered HTML, hydration payloads, browser storage, URLs, network responses, structured logs, audit rows, Raw view, errors, and toasts for sentinel password/hash absence.
- [x] 9.5 Re-run existing Operator initialization/login/PKCE/token/refresh/Session/logout and current admin-console smoke coverage to prove the separate control-plane identity boundary remains intact.

## 10. Documentation, Rollout, and Final Validation

- [x] 10.1 Update architecture/security documentation with Principal/User/Operator boundaries, normalized schema, ID strategy, Realm isolation, lifecycle, future authentication/authorization/Agent extension points, and explicit non-goals.
- [x] 10.2 Document management API contracts, identifier normalization and uniqueness, password lifecycle/secrecy, permissions and built-in roles, audit events, granular capabilities, and console routes without claiming User OAuth/OIDC.
- [x] 10.3 Update example configuration and development/deployment docs for the disabled-by-default identity flag, separate User pepper, migration-first rollout, readiness behavior, and non-destructive capability rollback.
- [x] 10.4 Run `openspec validate establish-principal-identity --strict` and reconcile any implementation discovery through `openspec-update-change` before changing accepted requirements.
- [x] 10.5 Run `cargo fmt --all --check`, locked workspace tests, targeted SQLx database tests, Clippy with warnings denied, Dioxus server build, `wasm32-unknown-unknown` build/check, and relevant container image checks according to the validation skill; record every skipped check and reason.
- [x] 10.6 Run the complete authenticated browser suite against PostgreSQL, API, UI, and app dependencies and preserve evidence for authorized, forbidden, unavailable, cross-Realm, lifecycle, audit, and secret-safety cases.
- [x] 10.7 Use the OpenSpec update workflow to reconcile only the validated User-specific dependency gates in `add-auth360-admin-console`; leave Sessions, Roles, Grants, effective access, Services, Workloads, Agents, and Delegations incomplete.
- [x] 10.8 Re-read proposal, specs, design, tasks, documentation, route inventory, schema, contracts, and UI together; confirm every acceptance criterion and explicit non-goal before syncing and archiving through the normal reviewed workflow.

### Validation record (2026-08-11)

- Passed strict OpenSpec validation.
- Passed `cargo fmt --all --check` and warning-denied Clippy for the API/shared
  workspace, Dioxus server feature, and wasm32 web feature.
- Passed the locked PostgreSQL workspace suite: 40 API tests and 8 shared tests,
  including the 5 focused Principal identity SQLx/API tests.
- Passed 53 Dioxus server/component tests and a full `dx build --web --package
  auth360-ui` SSR plus WebAssembly bundle.
- Passed Compose configuration for `apps`, `test`, `app_deps`, and `full`; built
  both release validation container images.
- The WebAssembly `cargo test` runner was skipped because the UI test dependency
  graph enables Tokio/mio networking, which is unsupported on
  `wasm32-unknown-unknown`; the required wasm check, Clippy, and Dioxus client
  release build passed instead.
- Passed the dependency-free headless Chrome suite in
  `scripts/principal-identity-browser-e2e.mjs` against PostgreSQL, the
  operator-enabled API, and the Dioxus UI. It covered the Realm Administrator
  User lifecycle, Auditor read-only and crafted mutation denial, Security
  Administrator credential-only behavior, cross-Realm non-disclosure, and
  browser/response/storage/log secret-surface inspection.
- Inspected the resulting attributed audit rows for the browser-created User:
  all nine lifecycle events used allowlisted IDs, status, revision, and safe
  name metadata; identifier values, passwords, and password-derived material
  were absent. Live structured API logs contained request routes, stable IDs,
  operations, results, and latency only, without User password material.
- The browser run exposed and validated a compatibility repair in the console
  login bridge: API-issued opaque protocol handles use a dot delimiter
  (`cla.…`, `int.…`, `cod.…`, `cbs.…`, and `csrf.…`), so the BFF now validates
  that actual format instead of the previously assumed underscore delimiter.
