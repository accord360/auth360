## 1. Shared Contracts

- [x] 1.1 Replace Account, Workspace, Workspace User, and Realm subject identifiers with distinct `UserId`, `GroupId`, `TenantId`, `TenantUserMappingId`, `RealmUserId`, and `RealmGroupId` types without cross-plane conversions.
- [x] 1.2 Add separate management User identifier, credential, session, authentication, lifecycle, and security-summary contracts with secret-safe `Debug` behavior.
- [x] 1.3 Add Tenant, Tenant User mapping, invitation, management Group, Group User mapping, selected-Tenant context, role, permission, and resource-set contracts.
- [x] 1.4 Add Realm User, Realm Group, identifier, credential, session, Client access, application role, permission, and claim contracts.
- [x] 1.5 Add hosted authorization interaction, login, consent, authorization-code, token, OAuth error, deployment-mode, bootstrap-state, and readiness contracts.
- [ ] 1.6 Rename management routes and serialized Workspace fields to Tenant vocabulary and update capability declarations.
      **Deferred to 12.2 by design.** `design.md` Migration Plan step 1 lands new
      contracts "without routing production traffic to them", and the rename is
      breaking at the contract boundary, so it must land atomically with the API,
      BFF, SSR, and UI switch rather than ahead of them. The new contracts
      already use Tenant vocabulary; the legacy Account/Workspace types remain
      until cutover and are removed by 12.7.
- [x] 1.7 Add serialization, parsing, ID-separation, and secret-redaction tests for every new contract family.

## 2. Shared Authentication Mechanics

All mechanics live in the API-private `auth_mechanics` module and are covered by
28 tests. **The mechanics exist and are proven; the existing `unified_identity.rs`
call sites still use their own inlined copies.** Rewiring them requires the module
split, so it lands with 5.1/5.4 and the plane repositories in 6.1 and 7.2. The
module carries a `cfg(not(test))` `expect(dead_code)` that fails the build once
the last mechanic has a real caller, so the suppression cannot outlive its reason.

- [x] 2.1 Extract identifier normalization and bounded lookup behavior from `unified_identity.rs` into API-private authentication utilities with non-enumeration tests.
      `identifier.rs`: `NormalizedIdentifier` plus `BoundedLookup`, whose
      `require` never short-circuits so unknown identifier, wrong credential,
      disabled User, missing credential, and throttled attempt all produce one
      byte-identical failure. Tested by comparing the rendered errors.
- [x] 2.2 Reuse password policy, Argon2 hashing, dummy verification, and concurrency bounds through plane-neutral mechanics and concrete management and Realm repositories.
      `credential.rs`: `PasswordMechanics` always performs exactly one Argon2
      verification, falling back to a per-plane dummy hash on a miss, and holds
      the semaphore across it. Proven that a management credential does not verify
      under the Realm pepper. Concrete repositories are 6.1 and 7.2.
- [x] 2.3 Extract verifier generation, keyed digest comparison, expiry, revocation, and one-time consumption mechanics with replay and timing-safe comparison tests.
      `verifier.rs`: handles are 256-bit and stored only as HMAC-SHA256 verifiers
      domain-separated by plane *and* purpose; comparison is `subtle::ct_eq`;
      `SecretLifecycle` reports replay ahead of expiry so a leaked refresh token
      still revokes its family.
- [x] 2.4 Extract throttling and bounded failure shaping while retaining separate management and Realm attempt stores.
      `throttle.rs`: owns the policy and the keyed bucket only. The previous
      implementation chose its table with `format!("INSERT INTO {table}…")`; per
      design decision 4 no mechanic takes a runtime table name, so each plane
      keeps one literal query against its own attempts table.
- [x] 2.5 Define separate management and Realm session-cookie, CSRF, expiry, and revocation policies and prove their handles and middleware contexts are not interchangeable.
      `session_policy.rs`: separated three independent ways — distinct cookie
      names, distinct keyed verifiers for identical handle bytes, and distinct
      non-convertible handle types. CSRF is required for management only;
      `SessionState` fails closed on revocation, expiry, and security-revision
      change. Middleware contexts themselves are 5.2/5.5.

## 3. Expand Schema

Four forward-only migrations, additive throughout. No published migration is modified, and no
legacy table is read differently: `accounts`, `workspace_users`, and the Workspace authorization
tables stay authoritative until the gate advances at 12.1.

- `20260817000001_expand_management_identity.sql` — 19 tables (3.1–3.4)
- `20260817000002_expand_realm_identity.sql` — 16 tables (3.5–3.7)
- `20260817000003_expand_oauth_protocol.sql` — 6 tables (3.9)
- `20260817000004_expand_migration_control.sql` — 5 tables (3.10)

- [x] 3.1 Add a forward-only migration creating management `users`, identifiers, credentials, sessions, and authentication attempts without modifying published migrations.
      Management identifiers are globally unique via a partial index over verified, enabled rows.
      `security_revision` is separate from `revision` so a credential or lifecycle change
      invalidates every existing session without having to find its rows.
- [x] 3.2 Create `tenants`, `tenant_user_mappings`, Tenant-owned `groups`, and `group_user_mappings` with lifecycle, uniqueness, and same-Tenant constraints.
      The same-Tenant rule is a composite foreign key to `tenant_user_mappings(tenant_id, user_id)`,
      so adding a foreign User is unrepresentable rather than handler-checked.
- [x] 3.3 Create `tenant_realm_mappings` with exactly one Tenant owner per managed Realm while permitting the standalone Realm to have no Tenant.
      `UNIQUE (realm_id)` gives exactly one owner; a standalone Realm simply has no row.
- [x] 3.4 Create management resource sets, roles, permissions, and User and Group role mappings, including built-in platform-operator and Realm-administrator roles.
      All six built-in roles are seeded and their permission counts (42/41/18/13/5/10) are asserted
      against `BuiltInRole::permissions()` by test, so the SQL seed cannot drift from the contract.
      `user_role_mappings` carries two mutually exclusive shapes — Tenant + resource set, or a
      direct Realm mapping for the standalone administrator (9.5) — rather than a second table.
- [x] 3.5 Create Realm Users, identifiers, credentials, sessions, and attempts with Realm-local uniqueness and composite foreign keys.
      Identifier uniqueness is `(realm_id, kind, normalized_value)`, so one address is independent
      per Realm. Attempts are bucketed per Realm as well.
- [x] 3.6 Create Realm Groups, Realm Group User mappings, direct Client User mappings, and Client Group mappings with structural Realm isolation.
      Every satellite keys on `realm_users(realm_id, id)` / `realm_groups(realm_id, id)`, so both
      sides of a membership must agree on the Realm.
- [x] 3.7 Create Realm application roles, permissions, User role mappings, and Group role mappings with same-Realm constraints.
      `realm_permissions` carries a CHECK reserving the entire Auth360 management vocabulary; a
      test asserts every `ConsolePermission` canonical code is rejected.
- [x] 3.8 Replace every physical many-to-many relationship with a `*_mappings` table, including role permissions, Client scopes, Client access, and resource-set resources.
      New tables created: `role_permission_mappings`, `client_scope_mappings`,
      `client_user_mappings`, `client_group_mappings`, `resource_set_resource_mappings`, plus the
      Tenant/Group/Realm mapping families. The superseded `client_allowed_scopes`,
      `management_role_permissions`, `workspace_group_members`, and `*_assignments` tables are
      still present by design and are dropped by the cleanup migration at 12.6.
- [x] 3.9 Create authorization interactions, consent decisions, authorization codes, refresh families, refresh tokens, and issued-token evidence using verifier-only secret storage and replay constraints.
      No code, token, or handle is stored — only 32-byte keyed digests. `code_challenge_method` is
      constrained to `S256`, so a PKCE downgrade is unrepresentable. A partial unique index gives a
      refresh family at most one live token, which is what makes rotation safe under concurrency;
      consumed rows are retained so replay is detectable rather than looking merely expired.
- [x] 3.10 Create singleton bootstrap state, migration gates, parity reports, identity provenance, and separate-plane audit attribution.
      `bootstrap_state` uses a `singleton BOOLEAN PRIMARY KEY CHECK (singleton)` guard, so
      concurrent first starts race on one primary key and exactly one wins. `plane_audit_events`
      enforces by CHECK that an actor is management or application or absent — never hybrid.
      `identity_plane_parity_reports` enforces `passed = (expected = actual)`, so a backfill cannot
      record a passing metric while the counts disagree.
- [x] 3.11 Add SQLx tests for uniqueness, mapping-pair validity, and cross-Tenant, cross-Realm, and cross-plane constraint failures.
      `apps/auth360-api/tests/identity_plane_schema.rs`, 15 tests, all provoking a violation and
      requiring the database to reject it.
- [x] 3.12 Add a migration-history fixture that applies every published migration unchanged before the expand migration.
      Asserts all 16 published versions applied, that the 4 expand versions sort after them, and
      that no two migrations share a checksum — so editing a published file is detectable.
      Separately verified by a clean install of all 20 migrations into an empty database.

## 4. Backfill And Parity

- [ ] 4.1 Backfill Accounts and their identifiers, credentials, sessions, attempts, signup state, and invitations into management Users with lifecycle parity.
- [ ] 4.2 Backfill Workspaces to Tenants and Workspace Users to Tenant User mappings without duplicating identity records or credentials.
- [ ] 4.3 Backfill Workspace management Groups, resource sets, roles, permissions, and authority into Tenant-owned entities and mappings without widening permissions.
- [ ] 4.4 Backfill Realm subjects into stable `claim_required` Realm Users that cannot authenticate before verified credential recovery.
- [ ] 4.5 Backfill application Groups and direct or Group-derived Client access into Realm Groups and Realm access mappings without management identity references.
- [ ] 4.6 Backfill Realm ownership into Tenant Realm mappings while preserving ownerless standalone initialization.
- [ ] 4.7 Preserve Operator, Account, Workspace User, Principal, Realm subject, session, and audit provenance through durable mappings.
- [ ] 4.8 Record bounded count, uniqueness, lifecycle, authority, access, and audit-attribution parity metrics without logging identifiers or secrets.
- [ ] 4.9 Add representative migration fixtures proving effective management authority and Client access remain equal before and after backfill.
- [ ] 4.10 Prevent the migration gate from advancing when any required parity metric fails.

## 5. API Boundaries

- [ ] 5.1 Split `unified_identity.rs` into management identity, Tenant onboarding, Tenant directory, Realm identity, Realm Group, application authorization, and Client access modules.
- [ ] 5.2 Introduce separate immutable management and Realm request contexts carrying only their plane's identity, session, ownership, and revision data.
- [ ] 5.3 Put Realm administration behavior behind application services shared by standalone and managed handlers.
- [ ] 5.4 Remove control-plane SQL paths that bypass Realm services for Realm-owned identities, Groups, access, login, consent, or protocol state.
- [ ] 5.5 Add compile-time and request tests proving management middleware cannot resolve Realm sessions and Realm middleware cannot resolve management sessions.

## 6. Management Identity And Tenants

- [ ] 6.1 Implement management User creation, identifier verification, credential rotation, lifecycle, authentication, throttling, session resolution, and logout.
- [ ] 6.2 Implement managed signup as one transaction creating a management User, Tenant, Tenant User mapping, owner role mapping, and audit evidence without creating a Realm User.
- [ ] 6.3 Implement Tenant invitations, exact-email activation, expiry, resend, revocation, and existing-User attachment without credential duplication.
- [ ] 6.4 Implement Tenant listing, selection, bounded context, and mapping lifecycle so revocation removes only the affected Tenant authority.
- [ ] 6.5 Implement Tenant Group CRUD and Group User mappings with active Tenant mapping checks and foreign-User non-disclosure.
- [ ] 6.6 Implement Tenant-owned Realm creation and immutable ownership through Tenant Realm mappings.
- [ ] 6.7 Implement resource sets for exact and kind-wide Tenant resources with revision-safe resolution.
- [ ] 6.8 Implement immutable built-in roles, bounded Tenant custom roles, and direct User and Group role mappings over resource sets.
- [ ] 6.9 Resolve management permissions as the union of direct and active Group-derived mappings with transaction-time revision rechecks.
- [ ] 6.10 Reject role, mapping, and resource-set mutations that grant authority the acting User does not hold.
- [ ] 6.11 Add SQLx and API tests for multi-Tenant Users, revocation, Group authority, stale revisions, escalation, foreign resources, and onboarding non-enumeration.

## 7. Realm Identity And Application Authorization

- [ ] 7.1 Implement Realm User directory operations, Realm-local identifiers, credential recovery, lifecycle, and bounded responses.
- [ ] 7.2 Implement Realm authentication attempts, password verification, sessions, revocation, and non-enumerating failures.
- [ ] 7.3 Enforce `claim_required` recovery and revoke or reject sessions when Realm User, credential, session, or Realm lifecycle becomes invalid.
- [ ] 7.4 Implement Realm Group CRUD and Realm Group User mappings with active-User and same-Realm checks.
- [ ] 7.5 Implement direct Realm User and Realm Group Client access mappings with revisions and audit evidence.
- [ ] 7.6 Resolve direct and Group-derived Client access separately without creating synthetic or management identities.
- [ ] 7.7 Implement Realm application roles, permissions, User mappings, Group mappings, and unioned effective application authority.
- [ ] 7.8 Ensure Realm roles reject management permissions and management roles produce no application role or permission claim.
- [ ] 7.9 Add SQLx and API tests for Realm-local uniqueness, foreign credentials, cross-Realm references, Group access, roles, recovery, revocation, and plane separation.

## 8. OAuth, Hosted Login, And Consent

- [ ] 8.1 Resolve authorization requests from trusted issuer routing and bind one Realm, active Client, exact redirect URI, requested scopes, state, S256 challenge, and expiry.
- [ ] 8.2 Validate Client eligibility, exact redirects, allowed scopes, Client access, and mandatory S256 PKCE before creating an interaction.
- [ ] 8.3 Implement hosted Realm login using only the interaction handle and Realm credentials, with bounded failures for management and foreign-Realm credentials.
- [ ] 8.4 Bind successful login and consent to server-controlled interaction state without trusting browser replacements.
- [ ] 8.5 Implement display-safe consent views and single-use approval or denial for exactly the bound Client and scopes.
- [ ] 8.6 Issue and consume single-use authorization codes with exact Client, redirect, S256 verifier, Realm, session, expiry, and replay validation.
- [ ] 8.7 Issue short-lived Realm-signed JWT access tokens containing only approved Realm, subject, Client, audience, scope, application role, and permission claims.
- [ ] 8.8 Implement opaque refresh-token rotation, replay-triggered family revocation, and Realm User, session, and lifecycle rechecks.
- [ ] 8.9 Persist token evidence and audit events without storing plaintext codes, access tokens, or refresh tokens.
- [ ] 8.10 Return bounded OAuth errors and exact-redirect denials without reflecting untrusted redirects or internal details.
- [ ] 8.11 Advertise authorization, token, code, refresh, S256, and configured Client authentication methods only when issuance is ready; keep OIDC unavailable.
- [ ] 8.12 Add protocol tests for malformed requests, redirect substitution, scope escalation, PKCE mismatch, replay, consent denial, revocation, foreign credentials, and unavailable signing.

## 9. Bootstrap, Modes, And Health

- [ ] 9.1 Replace legacy enable flags with validated `standalone` and `managed` modes and reject missing or contradictory configuration.
- [ ] 9.2 Parse bootstrap identifier and Argon2 verifier from direct or `_FILE` inputs, reject conflicts, and redact all configuration output.
- [ ] 9.3 Bootstrap atomically under a singleton guard and make concurrent or repeated starts idempotent without credential reset.
- [ ] 9.4 Give managed bootstrap Users built-in platform-operator authority without creating a customer Tenant.
- [ ] 9.5 Give standalone bootstrap Users direct built-in Realm-administrator authority over the one Realm without a Tenant or resource set.
- [ ] 9.6 Restrict bootstrap Users to credential rotation and bounded recovery until the initial credential is replaced.
- [ ] 9.7 Reject mutations that would leave the deployment with no effective administrator.
- [ ] 9.8 Compose the shared Realm administration and protocol router into both modes; add Tenant and multi-Realm routes only in managed mode.
- [ ] 9.9 Configure exactly one standalone Realm and hide Tenant, billing, Realm-list, and runtime provisioning operations.
- [ ] 9.10 Make readiness depend on migrations, cutover gate, mode, bootstrap, Realm count, issuer, signing backend, and protocol dependencies while preserving liveness.
- [ ] 9.11 Add configuration, bootstrap concurrency, authority, route-surface, isolation, restart, and readiness tests.

## 10. Audit

- [ ] 10.1 Implement an allowlisted audit writer that records plane, actor kind, target, outcome, safe correlation, and authorization revision inside mutation transactions.
- [ ] 10.2 Route Tenant, Realm, Client, credential, scope, mapping, session, consent, token, and signing-key mutations through atomic audit writes.
- [ ] 10.3 Attribute management mutations to management User and Tenant while recording Realm identities only as targets.
- [ ] 10.4 Attribute Realm login, consent, authorization, and token events only to Realm User and Realm.
- [ ] 10.5 Present stable historical attribution and authorized provenance without rewriting original events.
- [ ] 10.6 Add rollback and allowlist tests excluding credentials, verifiers, codes, tokens, cookies, headers, bootstrap inputs, and key material.

## 11. Dioxus UI And BFF

- [ ] 11.1 Replace Account and Workspace BFF functions, sessions, routes, state, and copy with management User and Tenant equivalents.
- [ ] 11.2 Implement Tenant selection that discards prior Tenant and Realm state and reloads server-derived capabilities and permissions.
- [ ] 11.3 Build separate management User and Tenant Group directory screens with mappings, roles, lifecycle, and attributed activity.
- [ ] 11.4 Refactor Realm administration screens into self-contained feature modules receiving a resolved Realm context and capability set.
- [ ] 11.5 Add Realm User and Realm Group screens for identifiers, credentials, recovery, sessions, memberships, Client access, roles, and lifecycle.
- [ ] 11.6 Show direct and Group-derived application access and role authority separately and route inherited removal to the relevant mapping.
- [ ] 11.7 Add management role controls requiring a resource set and previewing covered resources.
- [ ] 11.8 Render the shared Realm screens inside the managed Tenant/Realm shell and directly in standalone mode without fleet navigation.
- [ ] 11.9 Add public hosted-login and consent routes whose SSR and hydration data contain only opaque handles and display-safe Client/scope data.
- [ ] 11.10 Preserve opaque HttpOnly management sessions, same-origin CSRF protection, and exclusion of credentials, tokens, verifiers, and bootstrap inputs from browser state.
- [ ] 11.11 Add UI tests for Tenant switching, standalone navigation, directory separation, recovery, inherited authority, and SSR/hydration secret exclusion.

## 12. Cutover And Cleanup

- [ ] 12.1 Add a forward-only cutover migration that rechecks every parity metric before advancing the migration gate.
- [ ] 12.2 Atomically switch API queries, routes, BFF functions, contracts, UI state, and copy from Account/Workspace compatibility paths to the new model.
- [ ] 12.3 Stop writes to legacy Account, Workspace User, Workspace Group, Realm subject, assignment, and compatibility tables.
- [ ] 12.4 Activate authorization, token, and issuance-capable discovery only after protocol readiness passes.
- [ ] 12.5 Add cutover fixtures proving new code grants no authority or application access beyond parity.
- [ ] 12.6 Add a separate forward-only cleanup migration after supported readers are absent, retaining audit history, parity reports, and provenance.
- [ ] 12.7 Remove compatibility IDs, SQL branches, routes, flags, and migration-only code after cleanup validation.
- [ ] 12.8 Add clean-install and full published-history upgrade tests through expand, backfill, cutover, and cleanup.

## 13. Documentation And Configuration

- [ ] 13.1 Rewrite architecture and management authorization docs around the two identity planes, Tenants, mappings, Realm boundaries, and shared services.
- [ ] 13.2 Replace unified-identity migration docs with the expand, backfill, parity, cutover, corrective-forward, and cleanup procedure.
- [ ] 13.3 Update onboarding, admin console, Realm directory, Groups, roles, application claims, OAuth, consent, and revocation documentation.
- [ ] 13.4 Update the threat model for plane confusion, cross-boundary references, replay, bootstrap leakage, SSR leakage, and final-admin loss.
- [ ] 13.5 Document standalone and managed modes, bootstrap direct and `_FILE` inputs, secret generation, rotation, and readiness diagnostics.
- [ ] 13.6 Update `.env.example`, Docker Compose profiles, container health checks, Dockerfiles, and deployment examples without usable secrets.
- [ ] 13.7 Replace unified-identity scripts with management/Tenant, standalone Realm, OAuth, cross-plane, replay, and secret-leak journeys.

## 14. Validation

- [ ] 14.1 Run `openspec validate separate-management-and-realm-identities --strict`.
- [ ] 14.2 Run focused shared-contract, authentication, configuration, router, UI, migration, authorization, and OAuth tests for each slice.
- [ ] 14.3 Run PostgreSQL migration-history, parity, constraint, bootstrap-concurrency, Realm identity, OAuth, and cleanup SQLx tests.
- [ ] 14.4 Run `cargo fmt --all --check`.
- [ ] 14.5 Run `cargo clippy --locked --workspace --exclude auth360-ui --all-targets -- -D warnings`.
- [ ] 14.6 Run `DATABASE_URL=postgres://postgres:postgres@localhost:5432/auth360 cargo test --locked --workspace --exclude auth360-ui`.
- [ ] 14.7 Run Auth360 UI server tests and clippy with `--no-default-features --features server`.
- [ ] 14.8 Run Auth360 UI WebAssembly clippy for `wasm32-unknown-unknown` with `--no-default-features --features web`.
- [ ] 14.9 Validate maintained Compose profiles and build the API and UI images.
- [ ] 14.10 Run managed and standalone end-to-end journeys for bootstrap, rotation, isolation, login, consent, code exchange, refresh, revocation, restart, and security failures.
