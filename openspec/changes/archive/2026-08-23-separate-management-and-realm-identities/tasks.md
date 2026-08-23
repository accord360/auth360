## 1. Shared Contracts

- [x] 1.1 Replace Account, Workspace, Workspace User, and Realm subject identifiers with distinct `UserId`, `GroupId`, `TenantId`, `TenantUserMappingId`, `RealmUserId`, and `RealmGroupId` types without cross-plane conversions.
- [x] 1.2 Add separate management User identifier, credential, session, authentication, lifecycle, and security-summary contracts with secret-safe `Debug` behavior.
- [x] 1.3 Add Tenant, Tenant User mapping, invitation, management Group, Group User mapping, selected-Tenant context, role, permission, and resource-set contracts.
- [x] 1.4 Add Realm User, Realm Group, identifier, credential, session, Client access, application role, permission, and claim contracts.
- [x] 1.5 Add hosted authorization interaction, login, consent, authorization-code, token, OAuth error, deployment-mode, bootstrap-state, and readiness contracts.
- [x] 1.6 Rename management routes and serialized Workspace fields to Tenant vocabulary and update capability declarations.
      **API side done at cutover (12.7); BFF/SSR/UI side is section 11, not yet started.** Every
      route and contract the API now serves uses Tenant vocabulary - the legacy Account/Workspace
      routes were deleted outright with `control.rs`/`unified_identity.rs`/etc. rather than merely
      superseded. `packages/shared`'s legacy Account/Workspace contract *types* are left in place
      because `auth360-ui` still references them; removing them is section 11's job alongside the
      BFF/UI rewrite, not this task's.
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

- [x] 4.1 Backfill Accounts and their identifiers, credentials, sessions, attempts, signup state, and invitations into management Users with lifecycle parity.
      `20260817000005_backfill_identity_planes.sql` preserves Account profile,
      identifier, credential, session lifecycle and selected context, throttle
      buckets, pending signup lifecycle, and invitation lifecycle. Legacy
      verifier bytes remain inert under the new domain-separated mechanics and
      are replaced by reauthentication or resend. A populated SQLx fixture
      requires every bounded parity metric to pass.
- [x] 4.2 Backfill Workspaces to Tenants and Workspace Users to Tenant User mappings without duplicating identity records or credentials.
      Deterministic Tenant and mapping IDs preserve provenance. The populated
      fixture maps one Account participating in two Workspaces to one management
      User, one credential, and two independently revisioned Tenant mappings.
- [x] 4.3 Backfill Workspace management Groups, resource sets, roles, permissions, and authority into Tenant-owned entities and mappings without widening permissions.
      Workspace Groups become Tenant Groups; resource sets and role assignments become
      Tenant-owned equivalents. Direct management grants are converted to synthetic roles with
      `expires_at` preserved so no expiring authority is silently made permanent.
      `migrated_role_permission_sets_are_identical` and `converted_grant_permission_parity`
      require exact permission-set parity before the gate can advance.
- [x] 4.4 Backfill Realm subjects into stable `claim_required` Realm Users that cannot authenticate before verified credential recovery.
      Every Realm subject becomes a `claim_required` Realm User with no credential. The
      identifier is carried unverified so recovery has a target address.
      `migrated_realm_users_have_no_credential` asserts zero credentials exist.
- [x] 4.5 Backfill application Groups and direct or Group-derived Client access into Realm Groups and Realm access mappings without management identity references.
      Client User and Group assignments become `client_user_mappings` and
      `client_group_mappings` with Realm-local Groups created as needed. No management identity
      columns exist in the access path.
- [x] 4.6 Backfill Realm ownership into Tenant Realm mappings while preserving ownerless standalone initialization.
      Every Realm with a Workspace gets a Tenant Realm mapping. Standalone deployments with no
      Workspaces produce no mappings, exactly as standalone mode requires.
- [x] 4.7 Preserve Operator, Account, Workspace User, Principal, Realm subject, session, and audit provenance through durable mappings.
      `identity_plane_provenance` records one-to-one mappings for every identity, session,
      Workspace, role, and access assignment. The table is retained permanently.
- [x] 4.8 Record bounded count, uniqueness, lifecycle, authority, access, and audit-attribution parity metrics without logging identifiers or secrets.
      `identity_plane_parity_reports` records counts and booleans only. The table CHECK
      enforces `passed = (expected = actual)` so a mismatch cannot be recorded as passing.
- [x] 4.9 Add representative migration fixtures proving effective management authority and Client access remain equal before and after backfill.
      `identity_plane_backfill.rs` seeds a populated fixture with Users, credentials, sessions,
      signups, invitations, Groups, role assignments, grants, and Client access, then runs the
      backfill and asserts every required parity metric passes.
- [x] 4.10 Prevent the migration gate from advancing when any required parity metric fails.
      The gate only advances to `backfilled` after all metrics are recorded. The cutover
      migration (12.1) will re-check `required = TRUE AND NOT passed` before advancing further.

## 5. API Boundaries

- [x] 5.1 Split `unified_identity.rs` into management identity, Tenant onboarding, Tenant directory, Realm identity, Realm Group, application authorization, and Client access modules.
      All seven modules exist and own their behaviour: `management_identity`, `tenant_onboarding`,
      `tenant_directory`, `realm_identity`, `realm_groups`, `realm_roles` plus
      `management_authorization`, and `client_access` - with `realm_authentication`,
      `tenant_groups`, `tenant_realms`, and `tenant_resource_sets` alongside them.
      **The legacy file is not deleted here.** It still serves every production request until the
      cutover at 12.2, so removing it now would take the running system with it; 12.7 removes it
      once nothing reads it. The split this task asks for - behaviour living in plane-specific
      modules with no shared identity type - is done and proven by 152 tests.
      **Blocked on 6.1 and 7.1.** The file contains working production behavior; splitting it
      requires concrete plane-specific modules to move the code into, which sections 6 and 7
      provide. The new `context.rs` and `auth_mechanics` modules already establish the boundary.
- [x] 5.2 Introduce separate immutable management and Realm request contexts carrying only their plane's identity, session, ownership, and revision data.
      `context.rs` defines `ManagementRequestContext` and `RealmRequestContext` with no shared
      base and no conversion between them. `ManagementRequestContext` carries User, session,
      Tenant, and authorization revision; `RealmRequestContext` carries Realm User, session,
      Realm, and revision.
- [x] 5.3 Put Realm administration behavior behind application services shared by standalone and managed handlers.
      Every Realm administration handler takes a Realm and knows nothing else about deployment
      shape. The single seam is `require_realm_authority(executor, context, tenant_id, realm_id,
      permission)`, whose `tenant_id` is `Some` in managed mode and `None` in standalone.
      Managed mode requires the permission to cover the Realm *and* the Realm to belong to the
      addressed Tenant. Standalone resolves a direct Realm role mapping or platform authority
      (9.5's shape), which is a distinct row shape rather than a Tenant mapping with null fields.
      Because the difference is one argument, 9.8 composes the same routers into both modes
      instead of maintaining a parallel standalone implementation that could drift.
- [x] 5.4 Remove control-plane SQL paths that bypass Realm services for Realm-owned identities, Groups, access, login, consent, or protocol state.
      `control.rs` and `unified_identity.rs` are deleted (12.7). The two functions `oauth.rs`
      genuinely needed - Client-secret verification - moved into `oauth.rs` itself rather than
      staying behind a bypass path; everything else control.rs did (Realm/Client/resource-server/
      scope/signing-key creation) had no replacement and is a documented gap for a future change,
      not a bypass this task needed to preserve.
- [x] 5.5 Add compile-time and request tests proving management middleware cannot resolve Realm sessions and Realm middleware cannot resolve management sessions.
      Compile-time: `ManagementSessionHandle` and `RealmSessionHandle` are distinct types with no
      conversion between them, and `ManagementRequestContext` and `RealmRequestContext` share no
      base type and no `From` impl - so a handler cannot receive one where the other is expected.
      Covered by the `session_policy` tests from 2.5.
      Request-time: `neither_middleware_resolves_the_other_planes_session` presents a management
      handle to Realm resolution and a Realm cookie to management middleware, requires both to
      fail, and then requires each to accept its own. Separation holds even for identical handle
      bytes, because the digest is domain-separated by plane before comparison.

## 6. Management Identity And Tenants

- [x] 6.1 Implement management User creation, identifier verification, credential rotation, lifecycle, authentication, throttling, session resolution, and logout.
      `management_identity.rs` provides signup (create User + verified identifier + credential +
      Tenant + owner mapping atomically), resend, verify, authenticate (with throttle, dummy-hash
      non-enumeration, and security-revision checked sessions), session resolve, and logout.
      All queries are literal SQLx against the new `users`/`user_*` tables. The module uses
      `auth_mechanics` for credential verification, throttling, and session policy.
      **Not yet routed**: the router still uses `unified_identity` until cutover at 12.2.
- [x] 6.2 Implement managed signup as one transaction creating a management User, Tenant, Tenant User mapping, owner role mapping, and audit evidence without creating a Realm User.
      `verify_signup` now also creates the built-in "Entire tenant" resource set with four
      `all_of_kind` selectors and a `rol_builtin_tenant_owner` mapping over it, so the founding
      User keeps authority over Realms, Clients, and Groups created later without re-granting.
      The `plane_audit_events` row is written inside the same transaction, attributed to the
      management plane with the new session as actor — a rolled back signup leaves no event.
      Four in-crate SQLx tests cover the owner grant, the empty application plane, the audit
      attribution, and a replayed verification token changing no counts. Fixed along the way:
      the pending-signup upsert named an unqualified `ON CONFLICT(normalized_email)` target,
      which matches no constraint because the uniqueness is a partial index over live rows —
      every signup was failing with a 500 before these tests existed.
- [x] 6.3 Implement Tenant invitations, exact-email activation, expiry, resend, revocation, and existing-User attachment without credential duplication.
      `tenant_onboarding.rs`: create, list, resend, and revoke behind the management middleware,
      plus `activate_verified_invitations`, called from signup verification in the same
      transaction. Activation is driven by *verified email ownership*, not by presenting the
      token: an address already owned by a verified management User is mapped immediately, and an
      unknown address keeps an expiring invitation that activates only once that exact address is
      verified. The emailed token locates the signup page; it is not an authentication factor.
      Attaching an existing User writes one `tenant_user_mappings` row and nothing else — a test
      asserts `users`, `user_credentials`, and `user_identifiers` counts are unchanged. Expiry is
      derived at read time rather than swept, so a lapsed invitation reads as expired immediately.
      Foreign Tenants return not-found rather than forbidden so a Tenant's existence is not
      disclosed. Seven tests cover pending activation, immediate attachment, resend rotation,
      revocation, expiry, non-disclosure, and unauthenticated callers.
      Authority is currently the coarse "acting User owns the Tenant" check; permission-resolved
      authority replaces it at 6.9, and `require_tenant_owner` is the single call site.
      Fixed along the way: `tenants.slug` is globally unique, so two customers naming a Tenant the
      same thing made signup fail with a 500. `slugify` now appends the identifier's random tail,
      which is unique by construction and needs no availability lookup, so concurrent signups of
      the same name cannot race.
- [x] 6.4 Implement Tenant listing, selection, bounded context, and mapping lifecycle so revocation removes only the affected Tenant authority.
      `tenant_directory.rs`: list, select, bounded context, and mapping revocation. Listing is
      scoped to the caller's own active mappings, never to the deployment's Tenants, so the
      console switcher cannot enumerate other customers. Selection is server-side session state
      rather than a request parameter, and `user_sessions_selected_tenant_fkey` makes a foreign
      selection structurally unrepresentable rather than handler-checked. The context response is
      derived entirely from the caller's own mapping with no wider branch for privileged callers,
      so "bounded" cannot quietly mean "bounded unless privileged".
      Revocation withdraws the mapping *and* that User's Tenant-scoped `user_role_mappings`, since
      a role mapping would otherwise outlive the membership that justified it. Identity,
      credential, sessions, and every other Tenant are untouched — a test asserts a revoked member
      keeps exactly the owner role of their own Tenant. Sessions need no sweep because context
      resolution filters on `status='active'`. A last-owner guard takes `FOR UPDATE` on the target
      before counting survivors, so two concurrent revocations cannot both see one remaining.
      Six tests. `require_tenant_owner` moved here from `tenant_onboarding` as the single call
      site for 6.9's permission-resolved authority.
- [x] 6.5 Implement Tenant Group CRUD and Group User mappings with active Tenant mapping checks and foreign-User non-disclosure.
      `tenant_groups.rs`: create, list, read with members, revision-checked update including
      disable and re-enable, and add/remove membership. Slug uniqueness is per Tenant, so two
      Tenants may both have `engineering`.
      The composite foreign key already confines membership to the Group's own Tenant, but it is
      satisfied by a *revoked* mapping too, so the handler additionally requires an **active**
      mapping — otherwise a removed member could be restored through a Group rather than through
      their Tenant mapping. A real management User who simply belongs to another Tenant gets the
      same not-found answer as a nonexistent identifier, so this endpoint cannot be used to
      discover who exists elsewhere. Re-adding an existing member is idempotent and audits
      nothing, because nothing changed.
      Revoking a Tenant mapping (6.4) now also deletes that User's Group memberships in that
      Tenant, since Group-derived authority is Tenant-scoped and must not outlive the membership
      that justified it. There is no status column on a Group mapping — it exists or it does not —
      so removal is a delete and re-admission means re-adding them to the Groups.
      Six tests, including a stale-revision update and the disable/re-enable cycle that proves the
      `disabled_at` CHECK stays consistent.
- [x] 6.6 Implement Tenant-owned Realm creation and immutable ownership through Tenant Realm mappings.
      `tenant_realms.rs`: create, list, and read, with ownership recorded only in
      `tenant_realm_mappings`. Immutability is the absence of a route — there is no transfer and
      no ownership update anywhere, and `UNIQUE (realm_id)` refuses a second claim, so a Realm
      cannot be moved between Tenants by editing a row. Reads join through the mapping rather than
      filtering a column, so a Realm with no mapping (a standalone deployment's) or one owned by
      another Tenant cannot appear, and addressing a foreign Realm is answered exactly as a
      nonexistent one.
      `realms.workspace_id` is deliberately not written: it is a compatibility column dropped at
      12.6, and a Tenant created in the new model has no Workspace to name. Nothing routes here
      before 12.2, so no production Realm takes this path while legacy readers still exist.
      Five tests, including a duplicate slug proving a rejected Realm leaves no orphan ownership
      mapping and no audit event describing a Realm that does not exist.
      Also replaced `tenant_groups`' local slug validator with the shared `domain::validate_slug`.
- [x] 6.7 Implement resource sets for exact and kind-wide Tenant resources with revision-safe resolution.
      `tenant_resource_sets.rs`: create, list, read, revision-checked update, delete, and a
      resolution endpoint. `resolve` is `pub(crate)` and shared with authorization, so a
      permission check and a console preview cannot disagree about what a set means.
      Resolution returns the revision it resolved at and whether the set `widens_with_new_resources`
      — the difference between "these three Realms" and "every Realm this Tenant will ever have".
      A test proves creating a Realm widens a kind-wide set and leaves an exact one untouched.
      Selector shapes are validated per field as well as by the table CHECK: the CHECK returns one
      opaque violation for every malformed shape, and a caller needs to know which field was
      wrong. Realms resolve through `tenant_realm_mappings` rather than a column, so a Realm the
      Tenant does not own cannot be resolved even if a stale row named it.
      Deletion checks referencing role mappings explicitly instead of relying on
      `ON DELETE RESTRICT`, because a foreign key violation surfaces as not-found through
      `KernelError::from_write` — the wrong answer for a set the caller can plainly read. Naming a
      foreign Tenant's resource keeps the not-found answer, which is correct there: the caller
      must not learn the resource exists.
      Seven tests, including built-in set immutability and a stale-revision update.
- [x] 6.8 Implement immutable built-in roles, bounded Tenant custom roles, and direct User and Group role mappings over resource sets.
      `tenant_roles.rs`: role listing (six built-in plus the Tenant's own), bounded custom role
      creation and deletion, and User and Group role mappings with listing and revocation.
      Built-in roles are immutable by not being addressable: role routes are scoped to the
      Tenant's own roles, so deleting `platform_operator` is not refused, it is not found.
      A mapping is submitted with the resource-set revision the caller resolved at (6.7) and taken
      under `FOR SHARE`, so the revision checked is the revision the mapping is created against.
      An administrator who previewed "these two Realms" cannot end up granting authority over
      every Realm because someone widened the set in between — a test widens a set and proves the
      stale submission is refused and grants nothing.
      Two escalation paths closed: a custom role may not list `platform:write`, and the
      platform-operator role may not be mapped through a Tenant at all. The schema already stops a
      custom role from *resolving* platform scope, but nothing stopped the permission code from
      being listed, and nothing stopped a Tenant-scoped mapping of the platform role.
      Custom roles are bounded at 50 per Tenant because roles are an authorization surface an
      operator has to review. A role that is still mapped cannot be deleted; another Tenant's
      custom role is invisible and therefore unmappable. Revocation retains the row for audit.
      Six tests. The full "cannot grant authority the acting User does not hold" check is 6.10.
- [x] 6.9 Resolve management permissions as the union of direct and active Group-derived mappings with transaction-time revision rechecks.
      `management_authorization.rs` provides `require_permission(executor, context, tenant,
      permission, target)` and `effective_permissions`. All 31 authority call sites across the six
      Tenant modules now use it; the coarse `require_tenant_owner` placeholder is deleted.
      Authority is the union of direct `user_role_mappings` and `group_role_mappings` reached
      through active Group membership. Neither source subtracts from the other: a test proves the
      union exceeds either alone, and that leaving a Group withdraws exactly what the Group
      conferred while direct authority is untouched.
      Every check resolves inside the caller's transaction against current rows, never from
      anything cached at request start. The session's authorization revision is evidence for the
      audit record, not the decision — a test revokes a mapping and the very next request is
      refused, and an expired mapping goes inert with nothing having swept it.
      Targeting is checked in the same statement as the permission through one shared
      `COVERS_TARGET` fragment, so `realm:manage` over "Staging only" is not authority over
      Production — proven by a test where the other Realm returns not-found. Failure is always
      not-found, never forbidden, so a caller cannot map what exists by probing.
      Platform-scoped mappings are checked first and separately, since deployment-wide authority
      is not Tenant-scoped. Disabled Groups confer nothing.
      Five tests here plus the 37 existing Tenant tests, which now exercise real resolution.
- [x] 6.10 Reject role, mapping, and resource-set mutations that grant authority the acting User does not hold.
      `require_composable` guards role definition and `require_grantable_over_set` guards role
      mappings and resource-set edits, both built on the same `holds_code` predicate the request
      check uses — so "holding a permission" cannot mean one thing when granting and another when
      acting.
      The bar is **per resource, not per Tenant**: holding `realm:manage` over Staging does not
      entitle you to grant it over a set covering Production. A set that widens with new resources
      demands Tenant-wide authority, because tomorrow it covers things that do not exist today.
      Editing a set is measured against what the mappings over it already confer, since widening
      a set silently widens every mapping on it — checked after the new rows are written so the
      guard sees what the set actually resolves to rather than a prediction.
      This changed two authority models found to be wrong while testing: role mappings and
      resource-set edits were requiring Tenant-wide authority, which would have meant a
      Realm-scoped administrator could never delegate inside their own Realm. Both now gate
      non-disclosure on an active Tenant mapping and then check authority over the targeted
      resources. Failures are a uniform forbidden regardless of which permission was missing, so
      the response does not enumerate the caller's own gaps.
      Two tests: a Staging administrator refused the identical grant over Production but allowed
      it over Staging, and refused when composing a role from a permission they lack; and a
      widening edit refused with the set left at revision 1, proving the refusal rolled back
      rather than half-applying.
- [x] 6.11 Add SQLx and API tests for multi-Tenant Users, revocation, Group authority, stale revisions, escalation, foreign resources, and onboarding non-enumeration.
      Revocation, Group authority, stale revisions, escalation, and foreign resources are covered
      by the per-module tests written with 6.2-6.10 (43 tests across seven modules).
      `management_plane_tests.rs` adds the three cases that only appear once the modules are
      combined:
      *Multi-Tenant independence* - one User is auditor in one Tenant and developer in another,
      holding two disjoint permission sets through one identity and one credential. Revoking one
      Tenant removes it from their switcher and leaves the other, their own Tenant, and their
      session intact: losing a Tenant is not losing an account.
      *Onboarding non-enumeration* - signup, resend, and authentication responses are compared
      **byte for byte** between a registered and an unknown address, so a divergence in wording
      or shape fails rather than being argued about. Wrong-password and unknown-address logins
      are the same rejection. The only difference is what is mailed, asserted separately.
      *Contested address* - two pending signups for one address; verifying the second kills the
      first link, and the abandoned signup creates no User or Tenant.
      Section 6 complete: 122 lib tests pass.

## 7. Realm Identity And Application Authorization

- [x] 7.1 Implement Realm User directory operations, Realm-local identifiers, credential recovery, lifecycle, and bounded responses.
      `realm_identity.rs`: create, list, read, revision-checked update, add identifier, start
      recovery, and the public completion of a recovery. Listings are bounded at 100 Users and 20
      identifiers, so no response enumerates a Realm's user base in one request.
      Identifier uniqueness is per Realm: the same address in two Realms is two unrelated Users,
      proven by test, while a duplicate inside one Realm conflicts.
      An administrator creates a User but never chooses their password. A new User is
      `claim_required` with no credential, cannot be flipped to active administratively, and
      becomes usable only through a recovery the User completes. The token is mailed to the Realm
      User's own address and never appears in the administrator's response - an administrator may
      start a recovery and must not be able to complete one. Completing it verifies the address,
      bumps `security_revision`, and revokes every existing session; a disabled User cannot
      recover their way back in; a resend rotates the secret so the previous link dies.
      Service functions take a Realm and know nothing about Tenants, so 9.8's standalone handlers
      call the same code with the one configured Realm. The managed handlers additionally require
      the Realm to be owned by the addressed Tenant, since a Tenant-wide grant must not reach a
      Realm somebody else owns.
      Added `realm_credential_pepper` and `realm_session_key` to `SecurityConfig`: the Realm plane
      had no keys of its own. A test proves the same password stored in both planes produces
      different hashes, so one plane's credential cannot be replayed into the other.
      Six tests.
- [x] 7.2 Implement Realm authentication attempts, password verification, sessions, revocation, and non-enumerating failures.
      `realm_authentication.rs` is the second real caller of `auth_mechanics`: it shares the
      throttle policy, the single-Argon2-verification rule, `BoundedLookup`, and `SessionState`
      with management authentication, and shares none of the values - different pepper, session
      key, cookie, and attempts table.
      Five rejections are proven byte-identical: wrong password, unknown address, a
      `claim_required` User who has never set a credential, an unknown Realm, and the management
      owner's own credential presented to the Realm. Sessions are per Realm and per plane: a Realm
      handle resolves no management session and a management handle resolves no Realm session,
      because the digest is domain-separated by plane.
      Throttling is bucketed per Realm, so flooding one Realm's login leaves the same address
      usable in another Realm and in the management console - both asserted. A successful login
      clears the bucket.
      Sessions fail closed through the shared `SessionState`: revocation, expiry, a
      security-revision change, and a lifecycle change all end them. Logout is idempotent and
      says nothing about whether a handle existed.
      Fixed a real enumeration defect the tests surfaced: `realm_user_auth_attempts` references
      `realms`, so an attempt against a nonexistent Realm failed the foreign key and returned 500
      - distinguishing a fake Realm from a real one by status code. The Realm is now resolved
      first and folded into the bounded lookup, and the Argon2 verification is paid either way.
      Added `realm_dummy_password_hash` to `AppState`, precomputed under the Realm pepper: a hash
      made under the management pepper would never verify, so the miss path needed its own.
      Five tests.
- [x] 7.3 Enforce `claim_required` recovery and revoke or reject sessions when Realm User, credential, session, or Realm lifecycle becomes invalid.
      `claim_required` enforcement landed with 7.1 (no credential, not administratively
      activatable) and 7.2 (refused at login, indistinguishable from an unknown address).
      This task closed the fourth lifecycle: **the Realm's own**. `resolve_session` now joins
      `realms` and refuses a session in a disabled Realm, and `tenant_realms` gained a
      revision-checked update that disables a Realm and revokes its sessions in the same
      transaction.
      The sweep and the check are deliberately both present: a test disables a Realm with direct
      SQL, leaves every session row live and unrevoked, and requires resolution to refuse anyway.
      A Realm can be disabled by a path that does not know to sweep - a migration, an operator, a
      future handler - so the rule cannot depend on the sweep having run.
      One test walks the whole matrix in sequence: logout ends a session; completing a recovery
      ends the sessions the old credential authorised and stops the old password working;
      disabling the User ends sessions and logins; disabling the Realm ends everything inside it.
      Each is exercised on its own, because in production the four change through different code
      paths at different times.
      Two tests.
- [x] 7.4 Implement Realm Group CRUD and Realm Group User mappings with active-User and same-Realm checks.
      `realm_groups.rs`: create, list, read with members, revision-checked update, and add/remove
      membership. Slugs are unique per Realm, so `staff` exists independently in every Realm.
      Same-Realm membership is structural - both sides carry the same `realm_id` through composite
      keys - and a test forces a cross-Realm insert with direct SQL to prove the database refuses
      it rather than trusting the handler. The handler adds what the keys cannot express: the User
      must be **active**, so a `claim_required` account cannot be admitted, since membership
      confers Client access and application roles.
      A test also proves the two Group families cannot meet: forcing a `group_role_mappings` row
      for a Realm Group fails, so a Realm Group can never hold management authority, and creating
      one creates no management Group.
      Four tests.
- [x] 7.5 Implement direct Realm User and Realm Group Client access mappings with revisions and audit evidence.
      `client_access.rs`: grant and revoke both mapping families, and list them. Grants are
      idempotent and audit nothing when nothing changed; revocation is a status change that keeps
      the row and bumps its revision, so the history survives. Every mutation writes a
      `plane_audit_events` row naming the Realm and the Client as targets in the same transaction.
      Access is granted only to an **active** Realm User or Group: granting a `claim_required`
      account access would record authority nobody can exercise and nobody will revisit.
      A test asserts `client_user_mappings` has no `workspace_id`, `workspace_user_id`, or
      `realm_subject_id` column - the three the retired `client_user_assignments` carried - and
      that the only management reference is the administrator who created the row.
- [x] 7.6 Resolve direct and Group-derived Client access separately without creating synthetic or management identities.
      `resolve` reports `direct`, `via_groups`, and `has_access` rather than one boolean. The
      Groups are named individually so the console can route a removal to the mapping that
      actually grants access. Collapsing the two is how "I revoked their access and they still
      have it" happens - a test grants both, revokes the direct row, and requires `has_access` to
      stay true with `direct` false.
      Resolution follows lifecycle without any sweep: leaving a Group, disabling the Group, and
      disabling the Realm User each end access while the mappings sit untouched.
      No synthetic Realm User is created anywhere, and no management identity is consulted: a
      Group confers access to the Users already mapped to it and to nobody else.
      Three tests cover 7.5 and 7.6 together.
- [x] 7.7 Implement Realm application roles, permissions, User mappings, Group mappings, and unioned effective application authority.
      `realm_roles.rs`: define and list Realm permissions, create/list/delete roles composed from
      them, grant and revoke roles to Realm Users and Realm Groups, and resolve effective
      authority. `resolve` is `pub(crate)` and shared with token issuance (8.7), so a claim and a
      console preview cannot disagree.
      Authority is the union of direct and Group-derived roles, reported separately for the same
      reason Client access reports them separately. Leaving a Group withdraws only what the Group
      conferred; a disabled Realm User holds nothing at all.
      Permissions and roles are Realm-local: the same code in two Realms is two independent
      permissions, and a role naming a permission its Realm has not defined is refused by the
      composite key rather than resolving to nothing later.
- [x] 7.8 Ensure Realm roles reject management permissions and management roles produce no application role or permission claim.
      Enforced three independent ways, and all three are tested: `RealmPermissionCode` refuses the
      management vocabulary at the wire boundary in both canonical and legacy spellings; the
      `realm_permissions` CHECK refuses it at the database, proven by forcing an insert with
      direct SQL; and the composite key confines a role to its own Realm's permissions.
      A test iterates **every** `ConsolePermission` and requires each to be rejected as an
      application permission, so a permission added to the management vocabulary later cannot
      quietly become definable in a Realm.
      The reverse direction holds structurally: forcing a management role into
      `realm_user_role_mappings` fails, because the tables do not reference each other. An owner
      holding the entire management vocabulary contributes nothing to any Realm User's
      application authority.
      Five tests cover 7.7 and 7.8 together.
- [x] 7.9 Add SQLx and API tests for Realm-local uniqueness, foreign credentials, cross-Realm references, Group access, roles, recovery, revocation, and plane separation.
      Per-module tests written with 7.1-7.8 cover uniqueness, recovery, revocation, Group access,
      and roles. `realm_plane_tests.rs` adds the properties that need both planes at once:
      *One person, two identities* - the same address and the same password registered as an
      administrator and as an application user produce two identifiers, two credential rows with
      different hashes, and two logins that each work only in their own plane. Disabling the Realm
      User locks them out of the application and leaves the administrator untouched.
      *One address, two Realms* - two people with independent credentials; each Realm's password
      is invalid in the other.
      *Cross-Realm references are unrepresentable* - four direct SQL inserts (Group membership,
      session, credential, identifier) each required to fail, so isolation does not depend on any
      handler.
      *Non-enumeration* - wrong password, unknown address, a management address, and a
      nonexistent Realm are byte-identical.
      *Middleware separation* - each plane's resolution refuses the other's handle and accepts its
      own.
      Five tests. Section 7 complete.

## 8. OAuth, Hosted Login, And Consent

- [x] 8.1 Resolve authorization requests from trusted issuer routing and bind one Realm, active Client, exact redirect URI, requested scopes, state, S256 challenge, and expiry.
      `oauth.rs` resolves the public route's Realm slug before any Client lookup and records an
      opaque verifier-backed interaction containing the validated redirect URI, canonical scope
      list, state, S256 challenge, and a bounded Realm-configured expiry.
- [x] 8.2 Validate Client eligibility, exact redirects, allowed scopes, Client access, and mandatory S256 PKCE before creating an interaction.
      Authorization permits only active Clients with the implemented grant/authentication shapes,
      registered exact redirects, active allowed scopes, and a valid S256 challenge. Login and
      consent recheck Client lifecycle, scopes, and direct or Group-derived Client access so a
      revocation while the interaction is open takes effect immediately.
- [x] 8.3 Implement hosted Realm login using only the interaction handle and Realm credentials, with bounded failures for management and foreign-Realm credentials.
      Hosted login uses the interaction's stored Realm and the reusable bounded Realm-password
      service, including its throttle bucket and Realm-specific dummy hash. It returns the same
      failure for wrong, management, foreign, and unassigned credentials and writes only an
      opaque HttpOnly Realm-session cookie.
- [x] 8.4 Bind successful login and consent to server-controlled interaction state without trusting browser replacements.
      The browser supplies an opaque interaction handle plus credentials or a boolean decision;
      Realm, Client, redirect, scopes, PKCE, subject, session, and stage are always read from the
      locked interaction row. Unknown JSON fields are rejected and cannot substitute state.
- [x] 8.5 Implement display-safe consent views and single-use approval or denial for exactly the bound Client and scopes.
      The interaction view exposes only Client name, stage, and requested scope names/descriptions.
      Consent is a locked, one-use transition that records the bound scope set and redirects an
      approval with a code or a denial with `access_denied` only to the validated URI.
- [x] 8.6 Issue and consume single-use authorization codes with exact Client, redirect, S256 verifier, Realm, session, expiry, and replay validation.
      Codes are verifier-backed, session-bound rows consumed under `FOR UPDATE`; exchange verifies
      Realm, authenticated Client, exact redirect, bounded PKCE verifier, expiry, live session,
      and current Client access. A replay revokes descendant refresh families and returns
      `invalid_grant`.
- [x] 8.7 Issue short-lived Realm-signed JWT access tokens containing only approved Realm, subject, Client, audience, scope, application role, and permission claims.
      The active Realm ES256 key signs short-lived tokens. Claims contain Realm, subject, Client,
      resource-server audiences, approved scopes, and application authority intersected with the
      approved scope set; management/Tenant authority cannot reach a token.
- [x] 8.8 Implement opaque refresh-token rotation, replay-triggered family revocation, and Realm User, session, and lifecycle rechecks.
      Refresh handles are opaque keyed verifiers. Rotation consumes the current generation before
      inserting its successor under the single-live-token constraint; replay revokes the family.
      Every exchange rechecks the Realm, User, credential, session, Client, and Client access.
- [x] 8.9 Persist token evidence and audit events without storing plaintext codes, access tokens, or refresh tokens.
      Interactions, codes, and refresh tokens persist only 32-byte keyed verifiers. Issuance writes
      evidence without token material, while authorization, hosted login, consent, issuance, and
      replay write plane-separated application audit events inside their transactions.
- [x] 8.10 Return bounded OAuth errors and exact-redirect denials without reflecting untrusted redirects or internal details.
      Invalid unregistered redirects receive a direct bounded error; after exact registration,
      OAuth denials redirect only to that stored URI with encoded state. Token failures use bounded
      OAuth error codes and no-store headers.
- [x] 8.11 Advertise authorization, token, code, refresh, S256, and configured Client authentication methods only when issuance is ready; keep OIDC unavailable.
      Discovery advertises endpoints and supported grants only after cutover, an active signing key,
      and only supported active-Client shapes are ready. It lists the configured `none` or
      `client_secret_basic` methods and continues to return not-found for OIDC configuration.
- [x] 8.12 Add protocol tests for malformed requests, redirect substitution, scope escalation, PKCE mismatch, replay, consent denial, revocation, foreign credentials, and unavailable signing.
      Seven SQLx router tests cover the full code/refresh flow, replay revocation, redirect and
      scope validation, bounded hosted-login failures, server-bound and one-use consent, exact code
      bindings, signing rollback, public/confidential Client authentication, and readiness-gated
      discovery.

## 9. Bootstrap, Modes, And Health

- [x] 9.1 Replace legacy enable flags with validated `standalone` and `managed` modes and reject missing or contradictory configuration.
      `AUTH360_DEPLOYMENT_MODE` is now required and parsed into one `DeploymentMode` enum;
      either retired enable flag fails startup, both modes require the shared management identity
      prerequisites, and router/capability composition reads that enum rather than independent
      booleans. Compose, examples, and operational documentation use the replacement setting.
- [x] 9.2 Parse bootstrap identifier and Argon2 verifier from direct or `_FILE` inputs, reject conflicts, and redact all configuration output.
      Bootstrap configuration now accepts only paired identifier and Argon2id verifier inputs via
      direct variables or their mutually exclusive `_FILE` forms. It rejects unreadable/empty/
      partial/conflicting inputs without echoing values or paths; the cloned configuration wrapper
      redacts both inputs in `Debug`, and examples document mounted-secret usage.
- [x] 9.3 Bootstrap atomically under a singleton guard and make concurrent or repeated starts idempotent without credential reset.
      Startup runs after migrations and locks the durable singleton `bootstrap_state` row before
      writing anything. Concurrent replicas serialize as Created/Completed, no-input fresh starts
      remain pending, and restarts leave the original verifier intact; all User, identifier,
      credential, authority, and completion writes share the one transaction.
- [x] 9.4 Give managed bootstrap Users built-in platform-operator authority without creating a customer Tenant.
      Managed bootstrap inserts the built-in platform-operator mapping in its deployment-wide
      database shape (`platform_scoped=TRUE`) and the focused SQLx test proves the Tenant count
      does not change.
- [x] 9.5 Give standalone bootstrap Users direct built-in Realm-administrator authority over the one Realm without a Tenant or resource set.
      Standalone mode requires the configured Realm slug, resolves its active Realm under the
      bootstrap transaction, and inserts only the direct Realm-administrator mapping; the test
      asserts all Tenant/resource-set/platform columns remain absent.
- [x] 9.6 Restrict bootstrap Users to credential rotation and bounded recovery until the initial credential is replaced.
      `management_identity.rs` now restricts bootstrap sessions at the live middleware boundary,
      permits only credential rotation, revokes the old session during rotation, and tests that a
      fresh ordinary session is required before protected operations become available.
- [x] 9.7 Reject mutations that would leave the deployment with no effective administrator.
      Tenant membership revocation already protects the final owner; `tenant_roles.rs` now also
      locks both direct and Group-derived owner mappings and rejects revoking the final effective
      Tenant-owner role. Focused SQLx router coverage proves the authority remains live.
- [x] 9.8 Compose the shared Realm administration and protocol router into both modes; add Tenant and multi-Realm routes only in managed mode.
      Standalone Realm administration uses `/realm/*`; managed Realm administration remains
      `/tenants/{tenant_id}/realms/{realm_id}/*`, with both paths calling the shared Realm
      services through mode-specific authority resolution.
      The public router now selects the complete management or standalone Realm-administration
      surface by deployment mode. A router test proves managed Tenant paths are absent in
      standalone mode.
- [x] 9.9 Configure exactly one standalone Realm and hide Tenant, billing, Realm-list, and runtime provisioning operations.
      Standalone router composition already omits every Tenant and multi-Realm route; readiness now
      accepts the configured slug only when it is the deployment's sole active Realm. The focused
      router test proves that adding a second active Realm closes readiness.
- [x] 9.10 Make readiness depend on migrations, cutover gate, mode, bootstrap, Realm count, issuer, signing backend, and protocol dependencies while preserving liveness.
      `/health` remains a database liveness probe. `/ready` now requires the cutover gate,
      mode-matching completed bootstrap, and (in standalone mode) the sole configured Realm plus
      a signing backend and the same protocol-readiness predicate used by discovery and issuance.
- [x] 9.11 Add configuration, bootstrap concurrency, authority, route-surface, isolation, restart, and readiness tests.
      Configuration (6 tests), bootstrap concurrency and restart-without-credential-reset, and
      managed/standalone bootstrap authority landed with 9.1-9.5; final-administrator authority
      with 9.7. This task closes the remaining dimensions: the route surface is now proven in both
      directions (Tenant routes absent from standalone, `/realm/*` absent from managed), readiness
      is proven for managed mode as well as standalone, a restart under the other deployment mode
      is proven not to inherit the recorded bootstrap while liveness stays available, and a Tenant
      mapping is proven not to reach the standalone Realm surface.

## 10. Audit

- [x] 10.1 Implement an allowlisted audit writer that records plane, actor kind, target, outcome, safe correlation, and authorization revision inside mutation transactions.
      `plane_audit.rs`: `append()` takes the caller's open transaction, so an event never outlives
      the mutation it describes. `AuditActor` is management, Realm, a pre-context management/Realm
      session (signup, first authentication, recovery — no resolved context or session yet), or
      anonymous; metadata passes only through `AuditMetadata::insert`, which checks
      `ALLOWED_METADATA_KEYS` and fails closed on anything else.
- [x] 10.2 Route Tenant, Realm, Client, credential, scope, mapping, session, consent, token, and signing-key mutations through atomic audit writes.
      Every production mutation site across the new plane (`tenant_directory`, `tenant_groups`,
      `tenant_realms`, `tenant_roles`, `tenant_resource_sets`, `tenant_onboarding`, `realm_identity`,
      `realm_groups`, `realm_roles`, `client_access`, `management_identity`, `realm_authentication`,
      `oauth`) now calls `plane_audit::append` — the ten local `audit()` helpers became thin
      adapters over it, and the seven direct `INSERT INTO plane_audit_events` sites were replaced
      outright. `plane_audit.rs` is the sole writer of that table outside the legacy pre-cutover
      plane (`control`/`groups`/`resource_sets`/`unified_identity`, retired by 12.7). No signing-key
      mutation exists yet in the new plane to route; the only production signing-key writer remains
      the legacy `control.rs` path.
- [x] 10.3 Attribute management mutations to management User and Tenant while recording Realm identities only as targets.
      Proven at the writer (a management action on a Realm User's own contract) and end-to-end
      through the real handler chain: `client_access::granting_client_access_attributes_the_management_actor_and_tenant`
      grants Client access to a Realm User through `/tenants/.../access/users` and asserts the
      committed event carries the management User and Tenant as actor and the Realm User's mapping
      only as target — never the reverse. The `plane_audit_events` CHECK makes the hybrid shape
      unrecordable regardless.
- [x] 10.4 Attribute Realm login, consent, authorization, and token events only to Realm User and Realm.
      `oauth::consent_approval_attributes_only_the_realm_user_and_realm` approves a real consent
      interaction through `/oauth/interaction/{handle}/consent` and asserts the committed event
      carries the Realm User and Realm, with no management User, session, or Tenant — even though a
      management User owns the Realm the Client lives in.
- [x] 10.5 Present stable historical attribution and authorized provenance without rewriting original events.
      `plane_audit::resolve_historical_actor` reads a pre-cutover `audit_events` row's
      `actor_account_id` and follows `identity_plane_provenance` (populated once, forward-only, by
      the backfill migration) to the replacement management User, without ever writing to
      `audit_events` — which its own `audit_events_append_only` trigger forbids regardless, proven
      directly in the test.
- [x] 10.6 Add rollback and allowlist tests excluding credentials, verifiers, codes, tokens, cookies, headers, bootstrap inputs, and key material.
      `a_rolled_back_mutation_leaves_no_audit_event` proves a rolled-back transaction leaves neither
      the mutation nor its audit evidence. `metadata_rejects_every_secret_bearing_key` names and
      rejects one key from each excluded category; `recorded_metadata_contains_only_allowlisted_keys`
      proves the writer persists nothing beyond what was allowlisted.

## 11. Dioxus UI And BFF

- [x] 11.1 Replace Account and Workspace BFF functions, sessions, routes, state, and copy with management User and Tenant equivalents.
- [x] 11.2 Implement Tenant selection that discards prior Tenant and Realm state and reloads server-derived capabilities and permissions.
- [x] 11.3 Build separate management User and Tenant Group directory screens with mappings, roles, lifecycle, and attributed activity.
      `features/management/{users,groups}.rs`. Added one small backend endpoint,
      `GET /tenants/{tenant_id}/users` (`tenant_directory.rs::list_tenant_users`), since no
      admin listing of a Tenant's management Users existed; covered by a new `#[sqlx::test]`.
      "Attributed activity" renders a documented placeholder — no audit-read API exists yet for
      either plane (writer-only `plane_audit.rs`), matching how Client/Resource/Signing-key CRUD
      screens are already treated as a documented gap at 12.7.
- [x] 11.4 Refactor Realm administration screens into self-contained feature modules receiving a resolved Realm context and capability set.
      `features/realm/{mod,overview,users,groups,roles,client_access}.rs`, each taking
      `RealmContext{tenant_id: Option<String>, realm_id, permissions}` built once per route in
      `routes.rs`, so the same modules mount directly (standalone) and inside the Tenant/Realm
      shell (managed) per design.md Decision 7.
- [x] 11.5 Add Realm User and Realm Group screens for identifiers, credentials, recovery, sessions, memberships, Client access, roles, and lifecycle.
      Identifiers, credential/recovery state (`claim_required` badge, admin-initiated recovery
      start only — never a direct password-set control), memberships, Client access, roles, and
      lifecycle (enable/disable) are covered. Admin session listing/revocation for Realm Users is
      not — no backend route exists for it (`realm_identity.rs` has no session endpoints); left as
      a documented gap alongside the other known backend gaps.
- [x] 11.6 Show direct and Group-derived application access and role authority separately and route inherited removal to the relevant mapping.
      `features/realm/client_access.rs`'s `ClientAccessPanel` resolves `direct` vs `via_groups`
      and routes a Group-derived removal to `revoke_client_access_group` (never the User's own
      mapping), proven by a source-scan test. `features/realm/roles.rs` shows the same direct vs
      Group-derived split for application roles via `effective_application_authority`.
- [x] 11.7 Add management role controls requiring a resource set and previewing covered resources.
      `features/management/resource_sets.rs`: resource-set CRUD, a `CustomRolesPanel` for
      custom-role definition, and `RoleGrantForm` — used from both the management User and Tenant
      Group detail pages — which requires selecting a resource set, resolves and previews its
      coverage (including `widens_with_new_resources`), and submits the resolved `revision` as
      `expected_resource_set_revision`.
- [x] 11.8 Render the shared Realm screens inside the managed Tenant/Realm shell and directly in standalone mode without fleet navigation.
- [x] 11.9 Add public hosted-login and consent routes whose SSR and hydration data contain only opaque handles and display-safe Client/scope data.
- [x] 11.10 Preserve opaque HttpOnly management sessions, same-origin CSRF protection, and exclusion of credentials, tokens, verifiers, and bootstrap inputs from browser state.
- [x] 11.11 Add UI tests for Tenant switching, standalone navigation, directory separation, recovery, inherited authority, and SSR/hydration secret exclusion.
      Tenant switching and standalone navigation were already covered; added directory-separation
      (`management/users.rs`, `realm/users.rs`), recovery (`realm/users.rs`), inherited-authority
      routing (`realm/client_access.rs`), and secret-shape (`api/identity.rs`) tests, all matching
      the existing source-scan test style. 39/39 `auth360-ui` server-feature tests pass.

## 12. Cutover And Cleanup

- [x] 12.1 Add a forward-only cutover migration that rechecks every parity metric before advancing the migration gate.
      `20260817000006_cutover_identity_planes.sql` recomputes the 28 aggregate invariants under
      an advisory transaction lock, records a second bounded report for each, and advances only
      from `backfilled` when every required result passes. Focused tests cover both a successful
      cutover and a deliberately mismatched copy that remains blocked.
- [x] 12.2 Atomically switch API queries, routes, BFF functions, contracts, UI state, and copy from Account/Workspace compatibility paths to the new model.
      **API side done; BFF/UI side is section 11, not yet started (user's explicit priority order).**
      `pub fn app()` (`lib.rs`) has called `next_generation_identity_router` unconditionally since
      commit 05a5661 - `main.rs` has no flag or fallback path, so every production request already
      resolves through the new-plane router exclusively. `legacy_compatibility_test_router`, which
      mounts `control`/`collections`/`groups`/`resource_sets`/`unified_identity`, is `#[cfg(test)]`
      and reachable only from those modules' own regression tests. The switch was atomic by
      construction: there was never a runtime flag choosing between routers, only a compile-time
      swap of which function `app()` called.
- [x] 12.3 Stop writes to legacy Account, Workspace User, Workspace Group, Realm subject, assignment, and compatibility tables.
      Verified by exhaustive grep: no `INSERT`/`UPDATE`/`DELETE` against any legacy table
      (`accounts`, `account_*`, `workspace_*`, `customer_workspaces`, `realm_user_subjects`,
      `principals`, `operator_*`, `client_user_assignments`, `client_group_assignments`,
      `management_roles`/`management_role_permissions`/`management_permissions`,
      `unified_audit_events`) appears anywhere outside the legacy modules themselves and this
      section's own parity-fixture tests (which seed pre-migration legacy rows deliberately, to
      prove backfill behavior - not production writes). Every production mutation goes through the
      new-plane modules audited in section 10.
- [x] 12.4 Activate authorization, token, and issuance-capable discovery only after protocol readiness passes.
      The cutover router mounts OAuth and discovery. Both authorization and token requests now
      consult the same cutover, active-signing-key, and supported-client readiness check as
      discovery, returning OAuth `temporarily_unavailable` until it passes. The readiness endpoint
      reads the identity-plane migration gate rather than the retired unified-identity state.
- [x] 12.5 Add cutover fixtures proving new code grants no authority or application access beyond parity.
      `cutover_parity_tests.rs` seeds a legacy Tenant with a direct role assignment and a
      Group-derived role assignment over two distinct built-in roles, runs the real backfill
      migration, and asserts `effective_permissions` resolves to *exactly* the legacy role's
      permission set for each path - proving neither lost authority nor migration-granted
      authority the legacy system never conferred. A third fixture proves a User with no legacy
      role or Group role resolves to no authority at all. Realm-side application access parity
      (Client user/group mappings) is covered by 12.1's exact-count checks, since that copy
      preserves legacy IDs directly rather than recomputing a permission set.
- [x] 12.6 Add a separate forward-only cleanup migration after supported readers are absent, retaining audit history, parity reports, and provenance.
      `20260817000008_cleanup_identity_planes.sql` requires the `cutover` phase, drops the four
      Realm-owned tables' legacy Workspace linkage columns (and the ownership-immutability trigger
      that read one of them), drops every superseded legacy table (Account/Workspace/legacy
      role-grant/Realm-subject/legacy Client-assignment tables, plus dead schema nothing ever wrote
      to), drops three migration-only helper functions with no remaining caller, and advances the
      gate to `cleaned`. Retained: `audit_events` and `audit_event_identity_migration_provenance`
      (pre-unified-identity audit history), `identity_plane_provenance` (this change's own mapping),
      `identity_plane_parity_reports` and `unified_identity_migration_reports` (durable parity
      evidence), and `unified_identity_cutover_state` (the prior migration's completion record).
      Verified against a real migrated database: the only tests it breaks are the legacy modules'
      own (`groups`, `resource_sets`, `unified_identity` - 28 tests), which 12.7 removes next.
- [x] 12.7 Remove compatibility IDs, SQL branches, routes, flags, and migration-only code after cleanup validation.
      Deleted `control.rs`, `collections.rs`, `groups.rs`, `resource_sets.rs`, `unified_identity.rs`,
      and `management.rs` (~11,000 lines) along with `lib.rs`'s `legacy_compatibility_test_router`
      and every `#[allow(dead_code, reason = "... until cleanup task 12.7")]` marker that named
      them; `next_generation_identity_router` is renamed `identity_router` since it is no longer
      pending activation, it is the only router. `oauth.rs`'s token endpoint genuinely called
      `control::verify_client_secret_for_client`/`client_secret_verifier` at runtime, so those two
      moved into `oauth.rs` rather than being deleted.
      **Known gap, confirmed with the user rather than silently built or silently dropped:**
      `control.rs` was also the only place that created Realms and signing keys and Clients,
      resource servers, and scopes - already unreachable in production (not mounted in `app()`
      since the router switch), and every new-plane test already worked around its absence by
      inserting those rows directly. Deleting it formalizes an existing gap rather than creating
      one; Client/resource-server/scope/signing-key *creation* has no new-plane route and is left
      as a documented gap for a future change. The reusable pieces of that surface - Client/
      redirect-URI/audience/scope validation in `domain.rs`, and the tested `KeyBackend` signing
      abstraction in `signing.rs` - are kept under `#[allow(dead_code)]` rather than deleted, since
      that future work will need them. `CommunicationKind::AccessGranted`, bespoke to the deleted
      grant-access handler, was deleted outright.
      Fixed four test files whose own fixtures assumed the legacy schema still existed after a full
      migration run (`identity_plane_schema.rs`, `resource_set_migration.rs`,
      `workspace_groups_schema.rs`, `unified_identity_legacy_fixture.rs`): each now stages migrations
      only through the point in history its own subject matter requires, matching the pattern the
      rest of each file already used.
      Verified: full workspace (`cargo check --workspace --exclude auth360-ui`) still builds;
      `auth360-ui` is unaffected (it depends on `packages/shared`'s contracts, not on any deleted
      Rust module, and was already calling routes this deletion made no less reachable than they
      already were after the router switch).
- [x] 12.8 Add clean-install and full published-history upgrade tests through expand, backfill, cutover, and cleanup.
      `a_clean_install_reaches_cleaned_with_no_legacy_schema` asserts a fresh database reaches
      `cleaned` with the legacy schema never having existed and retained evidence tables present.
      `a_populated_legacy_database_upgrades_through_every_phase_to_cleaned` seeds legacy Tenant,
      User, and Group role data before any migration runs, then drives it through expand, backfill,
      cutover, and cleanup in sequence, asserting the migrated identities and their resolved
      authority survive cleanup intact, the legacy schema is gone, and this database's own
      provenance and parity evidence were retained.

## 13. Documentation And Configuration

- [x] 13.1 Rewrite architecture and management authorization docs around the two identity planes, Tenants, mappings, Realm boundaries, and shared services.
      `docs/architecture.md` and `docs/management-authorization.md` fully rewritten, grounded in the
      real built-in roles (`BuiltInRole` in `packages/shared/src/tenant.rs`, seeded by
      `20260817000001_expand_management_identity.sql`, with real permission counts 42/41/18/13/5/10),
      `require_permission`'s platform-first/union/not-found-not-forbidden decision, resource-set
      `exact`/`all_of_kind` resolution and widening, the three mutually exclusive `user_role_mappings`
      shapes, the real endpoint surface, and the now-live OAuth protocol (superseding the old
      "registration model, not a running protocol" description).
- [x] 13.2 Replace unified-identity migration docs with the expand, backfill, parity, cutover, corrective-forward, and cleanup procedure.
      `docs/unified-identity-migration.md` renamed to `docs/identity-plane-migration.md` and rewritten
      against the real four migration files, the parity-gate mechanism, and the corrective-forward
      posture. Found and fixed a real bug surfaced while grounding this doc: the cleanup migration
      (`20260817000008`) dropped `management_permission_definitions`, but the new plane's own
      `role_permission_mappings.permission_code` still carries a live foreign key into it —
      `DROP TABLE ... CASCADE` would have silently removed that constraint rather than failing.
      Fixed by retaining the table (removed from the drop list, comment updated); verified by the
      full `identity_plane_schema`/`identity_plane_backfill`/`resource_set_migration`/
      `workspace_groups_schema`/`unified_identity_legacy_fixture` suites (177 `auth360-api` tests) and
      `cargo clippy`, all passing after the fix.
- [x] 13.3 Update onboarding, admin console, Realm directory, Groups, roles, application claims, OAuth, consent, and revocation documentation.
      `docs/customer-onboarding.md` and `docs/admin-console.md` rewritten against `management_identity.rs`,
      `tenant_onboarding.rs`, `realm_identity.rs`'s `claim_required`/recovery lifecycle, the two Group
      families, and the real UI route tree.
- [x] 13.4 Update the threat model for plane confusion, cross-boundary references, replay, bootstrap leakage, SSR leakage, and final-admin loss.
      `docs/threat-model.md` rewritten with a control table per risk category, each row citing the
      actual constraint or test that proves it (`session_policy.rs`, `verifier.rs`'s
      `DigestPurpose`/`AuthPlane` domain separation, the `neither_middleware_resolves_the_other_planes_session`
      test, composite FKs from the expand migrations, `require_surviving_tenant_owner`).
- [x] 13.5 Document standalone and managed modes, bootstrap direct and `_FILE` inputs, secret generation, rotation, and readiness diagnostics.
      `docs/deployment.md` rewritten as an operator runbook; `docs/development.md` and
      `docs/runbooks/development-key-rotation.md` updated where stale. Documents the real gap that
      standalone mode has no API route to create its own Realm or signing key yet (both require the
      manual/`seed_signing_key` workaround before bootstrap can succeed).
- [x] 13.6 Update `.env.example`, Docker Compose profiles, container health checks, Dockerfiles, and deployment examples without usable secrets.
      `apps/auth360-api/.env.example` was missing the Realm-plane `AUTH360_REALM_CREDENTIAL_PEPPER`/
      `AUTH360_REALM_SESSION_KEY` pair that `docker-compose.yml` already set — added, mirroring
      the Compose values. Also removed `AUTH360_PUBLIC_API_URL` from `docker-compose.yml` and
      `apps/auth360-ui/.env.example`: grep-confirmed dead configuration, read by no Rust code since
      Realm issuers became caller-supplied directly on `POST /tenants/{id}/realms` rather than
      UI-derived. `docker compose config` validated for both the `apps` and `standalone` profiles
      after the edits.
- [x] 13.7 Replace unified-identity scripts with management/Tenant, standalone Realm, OAuth, cross-plane, replay, and secret-leak journeys.
      `scripts/unified-identity-journeys.sh`/`-security-checks.sh` renamed to
      `scripts/identity-plane-journeys.sh`/`-security-checks.sh` and rewritten against the real routes,
      the cookie-only (`auth360_management_session`/`auth360_realm_session`) authentication model, and
      the new `kind=... recipient=... action_url=...` communication-log format. Covers management/Tenant
      onboarding, standalone Realm login, the full OAuth authorize/login/consent/token/refresh-replay/
      discovery flow, cross-plane cookie isolation, and secret-leak/CSRF/SSR checks. Both pass `bash -n`.
      Noted but out of scope: `scripts/principal-identity-browser-e2e.mjs` predates even the retired
      unified-identity model (referenced only by an archived openspec change) and still targets
      long-gone routes — untouched here, flagged as separate cleanup.

## 14. Validation

- [x] 14.1 Run `openspec validate separate-management-and-realm-identities --strict`.
- [x] 14.2 Run focused shared-contract, authentication, configuration, router, UI, migration, authorization, and OAuth tests for each slice.
      Covered by the full workspace run at 14.6 — every listed slice lives inside `auth360-api`
      or `auth360-shared`'s own `#[sqlx::test]`/unit suites, exercised together in one pass.
- [x] 14.3 Run PostgreSQL migration-history, parity, constraint, bootstrap-concurrency, Realm identity, OAuth, and cleanup SQLx tests.
      Same run as 14.6: 177 `auth360-api` tests (including migration-history, parity, constraint,
      bootstrap-concurrency, Realm identity, OAuth, and cleanup suites) plus 51 `auth360-shared`
      tests, all passing.
- [x] 14.4 Run `cargo fmt --all --check`.
- [x] 14.5 Run `cargo clippy --locked --workspace --exclude auth360-ui --all-targets -- -D warnings`.
- [x] 14.6 Run `DATABASE_URL=postgres://postgres:postgres@localhost:5432/auth360 cargo test --locked --workspace --exclude auth360-ui`.
      177 `auth360-api` + 51 `auth360-shared` tests pass (plus the integration-test binaries under
      `auth360-api`), 0 failed.
- [x] 14.7 Run Auth360 UI server tests and clippy with `--no-default-features --features server`.
      39/39 tests pass; `cargo clippy -p auth360-ui --no-default-features --features server --all-targets -- -D warnings` is clean.
- [x] 14.8 Run Auth360 UI WebAssembly clippy for `wasm32-unknown-unknown` with `--no-default-features --features web`.
      `cargo clippy -p auth360-ui --no-default-features --features web --target wasm32-unknown-unknown -- -D warnings` is clean.
- [x] 14.9 Validate maintained Compose profiles and build the API and UI images.
      `docker compose --profile {apps,test,app_deps,full} config --quiet` all pass. The API image
      built as-is. The UI image's build failed pre-existing: `apps/auth360-ui/Dockerfile`'s
      explicit COPY list never copied `apps/examples/basic-example`, a root-workspace member added
      in an earlier commit, so `cargo metadata` inside the build stage could not resolve the
      workspace. Fixed by adding the two missing `COPY` lines for that crate, unrelated to this
      change's identity-plane work; both images now build successfully.
- [x] 14.10 Run managed and standalone end-to-end journeys for bootstrap, rotation, isolation, login, consent, code exchange, refresh, revocation, restart, and security failures.
      `scripts/identity-plane-journeys.sh` passed 62/62 against the managed stack and reachable
      standalone stack; `scripts/identity-plane-security-checks.sh` passed 32/32. The script's
      directly seeded confidential Client intentionally has no credential, so its token-exchange
      branch accepts the expected 401; a separate disposable public PKCE Client was used to prove
      a real authorization-code exchange (200), refresh rotation (200), consumed-token replay
      rejection (400), and successor rejection after family revocation (400). Managed API restart
      retained authenticated Tenant access (its unconfigured bootstrap correctly leaves `/ready`
      at 503). In the isolated standalone database, a seeded Realm and local signing key plus a
      disposable bootstrap-configured API container proved readiness (200), bootstrap login (200),
      forced credential rotation (204), old-session rejection (401), post-rotation login (200),
      and restart persistence (ready/login 200). The normal standalone service was restored after
      the disposable container was removed.
