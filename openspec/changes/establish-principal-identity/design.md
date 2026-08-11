## Context

See `proposal.md` for motivation. Auth360 currently has two established identity boundaries: Realm-owned resources in the authorization kernel and global `operator_principals` used only for control-plane administration. Operator access already provides Argon2id password verification, permission evaluation, assigned-Realm scope, revocable Sessions, and the console session vault. It does not provide application Users.

The API uses prefixed UUIDv7 IDs, redundant `realm_id` columns with same-Realm composite foreign keys, optimistic revisions, cursor collections, transactionally appended audit events, and foreign-object non-disclosure. The shared package contains JSON contracts only. The Dioxus server is a short-lived-authority BFF; browser code consumes server functions and must continue compiling separately for `wasm32-unknown-unknown`.

The active `add-auth360-admin-console` change already renders future identity entries as capability-gated unavailable routes. This change supplies only the User backend and corresponding User vertical slice. It must not reinterpret those placeholders as evidence that Sessions, authorization objects, Agents, Services, or Workloads exist.

## Goals / Non-Goals

**Goals:**

- Establish one Realm-owned Principal namespace that later authentication and authorization can reference without changing User identity.
- Deliver a complete, permissioned, audited User administration slice across PostgreSQL, shared contracts, Axum, BFF, and Dioxus.
- Reuse proven API-private password cryptography while keeping User and Operator persistence, lifecycle, configuration, and security boundaries separate.
- Make identifier normalization, concurrency, lifecycle, capability rollout, SSR handling, and failure semantics explicit before implementation.

**Non-Goals:**

- Migrating, linking, or generalizing existing Operator Principals.
- Authenticating Users or issuing any User Session, authorization code, access token, refresh token, or ID token.
- Supporting identifier verification, recovery, delivery, usernames, phones, internationalized email, MFA, passkeys, external identities, account linking, or self-service credential changes.
- Creating Service, Agent, or Workload subtype behavior, or any role/grant/policy/relationship model.
- Hard-deleting identity or credential history.

## Decisions

### 1. Keep control-plane Operators and Realm Principals separate

`operator_principals` remains the global subject model for administering Auth360. New Realm identities live under `principals`; the first subtype is `users`. No database foreign key or automatic linkage joins the two domains.

This preserves existing trust boundaries: Realm lifecycle cannot disable a platform administrator, equal email-shaped values do not merge identities, and Operator protocol/session behavior is untouched. A future explicit account-linking change can add a relationship if a concrete need appears.

**Alternatives considered:** Generalizing Operators into `principals` would require migrating global scope, credentials, assignments, tokens, and Sessions while changing a working security boundary. Storing Users in `operator_principals` would make Realm ownership and deletion semantics unsafe. Both are rejected.

### 2. Use a normalized base/subtype schema and make User ID equal Principal ID

The forward-only migration introduces these conceptual tables, using repository naming and timestamp types during implementation:

| Table | Key data and role |
| --- | --- |
| `principals` | `id`, `realm_id`, `kind`, `status`, `revision`, `created_at`, `updated_at`, `disabled_at` |
| `users` | `principal_id` as PK/FK, redundant `realm_id`, fixed `principal_kind = 'user'`, `display_name` |
| `user_identifiers` | `id`, `realm_id`, `principal_id`, `kind`, display `value`, `normalized_value`, `is_primary`, `verified_at`, timestamps, `disabled_at` |
| `user_password_credentials` | `id`, `realm_id`, `principal_id`, `password_hash`, active/revoked status, `created_at`, `revoked_at` |

`principals.id` is generated as `usr_<UUIDv7-simple>` through the existing API ID helper. It is also the public `UserId`; the subtype has no second identity. Identifier and credential records use `uid_` and `upc_` respectively. IDs contain no Realm or user-selected material.

The base contains only data common to future Principal kinds. User-specific `display_name` stays in `users`; email and credentials remain independent lifecycle records. Future `services`, `agents`, and `workloads` can use their own subtype tables without nullable columns on `principals`.

Database invariants include:

- unique `(realm_id, id, kind)` on `principals` and composite subtype/child foreign keys that carry `realm_id`;
- immutable Principal `realm_id`, `id`, and `kind`, enforced with constraints plus the repository's trigger pattern where SQL constraints cannot compare old and new rows;
- exactly one `users` row for every committed User Principal, enforced at transaction commit with a deferrable constraint trigger while the subtype PK prevents duplicates;
- exactly one active primary identifier for every committed User, enforced at transaction commit with a deferrable constraint trigger while the partial unique index prevents multiple primaries;
- status checks for `active` and `disabled`, positive revisions, and timestamp/status consistency;
- no cascading delete path from Realm, Principal, User, identifier, or credential that can erase security history.

**Alternatives considered:** A single nullable identity table couples future subtype schemas. A separate User ID adds no semantics and complicates later `Grant.subject_principal_id`. Encoding the Realm in the ID leaks tenancy and conflicts with current opaque-ID conventions. All are rejected.

### 3. Expose only `user` as a supported Principal kind

The safe contract defines `PrincipalKind::User` and `PrincipalStatus::{Active, Disabled}`. Future enum variants are not reserved in serialized output yet. Rust's unknown-enum handling therefore fails closed if a newer server returns a kind an older client cannot understand. Capability discovery, not enum vocabulary, determines available lifecycle behavior.

The existing coarse `PrincipalManagement` capability enum placeholder remains source-compatible but unadvertised. This change adds concrete capability values `UserRead`, `UserManagement`, and `UserPasswordCredentials`, serialized with the existing snake-case convention. The capability manifest revision advances. It advertises the first two only when the feature is enabled and the schema is ready; password capability additionally requires valid password configuration.

**Alternatives considered:** Predeclaring Service, Agent, and Workload values makes unsupported concepts look real and creates UI ambiguity. A single identity boolean cannot distinguish reading, mutation, and credential readiness. Both are rejected.

### 4. Use email-only lifecycle-managed identifiers with a deliberately narrow normalization policy

The initial `UserIdentifierKind` contains `Email` only. Every User starts with exactly one active primary email and may later have active secondary emails. Identifier mutation advances the owning Principal revision. Removing means setting `disabled_at`; values are not hard-deleted. A transaction that promotes another identifier clears and sets the primary flags atomically. The final active primary cannot be removed.

Normalization is server-owned and shared internally by validation and lookup:

1. trim leading and trailing ASCII whitespace;
2. enforce documented byte bounds and a conservative ASCII address syntax with one non-empty local part, one `@`, and a non-empty domain meeting the chosen validator's explicit rules;
3. lowercase the complete trimmed value for comparison;
4. preserve the trimmed submitted value for display;
5. perform no Unicode, delivery, DNS, Gmail dot, or plus-tag interpretation.

The migration adds a partial unique index over `(realm_id, kind, normalized_value)` for active identifiers and a partial unique index over `(realm_id, principal_id)` where the identifier is active and primary. Application validation provides field-friendly errors; the database constraint is authoritative under races. Constraint errors map to the existing safe conflict envelope without revealing another User. The exact-email list filter runs the same normalization and always includes `realm_id`.

**Alternatives considered:** A mutable `users.email` prevents multi-identifier lifecycle and future account linking. PostgreSQL `lower(email)` alone leaves whitespace and accepted syntax undefined. Provider-specific alias handling changes mailbox semantics and can merge unrelated accounts. Internationalized email is deferred until normalization and dependency policy are approved.

### 5. Keep User lifecycle small, revision-safe, and non-destructive

Principals support `active` and `disabled`. Create starts at revision `1`. Profile, identifier, lifecycle, and password mutations require `expected_revision`, lock or conditionally update the Principal, and increment its revision once per successful management transaction. Only `display_name` is directly profile-mutable.

Disable and enable are explicit action routes. Disable sets Principal status and `disabled_at`; enable clears it. There is no `DELETE User` endpoint. Later authentication must require `principal.status = active`, but this change does not claim to revoke application Sessions or tokens because none exist.

Lists use the existing opaque cursor codec with stable ascending `(created_at, id)` ordering and bounded limits. Supported filters are status and exact email only. User detail/list SQL joins the active primary identifier with explicit Realm predicates. There is no fuzzy directory search.

**Alternatives considered:** Multiple speculative states create unclear transitions. Hard deletion conflicts with append-only audit and future authorization references. Offset pagination is inconsistent with current collection guarantees. These are rejected.

### 6. Reuse cryptography through an API-private utility, not shared persistence

The current Operator password code is extracted into an API-private password module accepting a caller-provided pepper. It retains the established Argon2id parameters (19,456 KiB memory, 2 iterations, parallelism 1), random 16-byte salt, and 12–1024-byte password bounds unless validation proves a deliberate security update is needed. Operator access continues using its existing pepper and tables; Users use a separate `AUTH360_USER_CREDENTIAL_PEPPER` of at least 32 bytes.

`user_password_credentials` preserves credential history. A partial unique index permits at most one active credential per User. Set with no active record inserts one. Set with an active record locks the Principal/current credential, revokes it, inserts a replacement, advances revision, and emits `user.password.replaced` in one transaction. Explicit revoke marks the active record revoked. Password hashes are never updated in place.

Hashing occurs only after authorization, Realm ownership, request bounds, and revision checks. A final transaction check handles races. Hash strings, salts, pepper, and parameters stay in API-private row types; only safe lifecycle metadata crosses the HTTP boundary. No `last_used_at` field is introduced because this change has no authentication path that could truthfully maintain it; a later authentication migration may add it with real write semantics.

**Alternatives considered:** Copying Operator hashing risks configuration drift. Sharing credential tables couples unrelated security domains. Updating hashes in place destroys lifecycle evidence. Multiple active passwords have no present use case. All are rejected.

### 7. Define transport contracts that are safe by construction

`packages/shared` gains route-safe value types only where the package already uses them consistently; otherwise IDs remain validated string fields matching current contracts. The public types are conceptually:

- `PrincipalKind`, `PrincipalStatus`, `UserIdentifierKind`, and credential status;
- `UserSummary`, `UserDetail`, `UserIdentifierSummary`, and `PasswordCredentialSummary`;
- `CreateUserRequest`, `UpdateUserRequest`, lifecycle and identifier mutation requests;
- `UserCollectionQuery` and `UserCollectionPage` using the existing cursor envelope;
- `SetUserPasswordRequest` and credential revoke/revision requests.

Secret inputs use the existing redacting wrapper/manual `Debug` pattern. They deny unknown fields according to current management DTO conventions. No response type contains a password-shaped property or a database hash. Contract tests inspect serialized JSON and `Debug` output.

**Alternatives considered:** API-local duplicate DTOs invite UI drift. Putting database rows or SQL types in shared violates the repository boundary. Making password a normal derived-`Debug` string risks incidental logging.

### 8. Add Realm-scoped management routes with uniform authorization and errors

Routes follow the existing `/v1/realms/{realm_id}` management shape:

```text
GET    /users
POST   /users
GET    /users/{user_id}
PATCH  /users/{user_id}
POST   /users/{user_id}/disable
POST   /users/{user_id}/enable
POST   /users/{user_id}/identifiers
PATCH  /users/{user_id}/identifiers/{identifier_id}
DELETE /users/{user_id}/identifiers/{identifier_id}
GET    /users/{user_id}/credentials
POST   /users/{user_id}/password
DELETE /users/{user_id}/credentials/{credential_id}
```

The identifier PATCH supports display-value replacement and atomic primary promotion through explicit fields; it is not an open-ended merge patch. Every mutation has existing management body limits, request ID propagation, transaction-time permission checking, the route Realm in all SQL predicates, structured field/conflict errors, and append-only audit. A valid ID from another Realm resolves through the established non-disclosing not-found response.

Creation with optional password requires `user_manage`; including a password additionally requires `user_credentials_manage`. Reads require `user_read`. Profile, identifier, disable, and enable require `user_manage`. Credential metadata and lifecycle require `user_credentials_manage` plus the minimum safe User lookup scope defined by the endpoint. API policy, never button visibility, is authoritative.

**Alternatives considered:** A generic `/principals` creation API would imply unsupported kinds. A BFF-owned domain endpoint duplicates authorization and lifecycle rules. Credential operations embedded in profile PATCH obscure security-sensitive intent. These are rejected.

### 9. Extend built-in role composition without broadening unrelated roles

The existing `user_read` and `user_manage` permission variants become active; `user_credentials_manage` is added. The migration updates built-in role compositions and increments the existing authorization-state revision so live Operator Sessions refresh their effective permissions through established behavior:

| Built-in role | User permissions |
| --- | --- |
| Platform Administrator | read, manage, credentials manage |
| Realm Administrator | read, manage, credentials manage in assigned Realms |
| Security Administrator | read, credentials manage |
| Auditor | read |
| Developer | none |
| Agent Operator | none |

Platform-scoped assignment behavior remains as currently implemented. Realm routes still require an allowed Realm. No broad `identity_admin` permission is introduced.

### 10. Keep audit data allowlisted and query all User activity through the User object

Mutations use existing event naming and `AuditMetadata` allowlisting:

```text
user.created              user.updated
user.disabled             user.enabled
user.identifier.added     user.identifier.updated
user.identifier.primary_changed
user.identifier.removed
user.password.set         user.password.replaced
user.password.revoked
```

Every event uses `object_type = user` and `object_id = usr_…`, including identifier and credential operations, so current object-filtered audit queries power the Activity section. Safe child record IDs and kind may use the existing related-ID/allowlisted metadata fields. Email values, password material, hashes, and request bodies are forbidden. Audit insertion is inside the domain mutation transaction; failure rolls back the mutation.

Current structured tracing records request ID, Realm ID, stable User ID, operation, result class, latency, and authorization denial. It does not record email or password-bearing DTOs. No metrics crate is currently established, so this change adds trace-compatible instrumentation points and does not introduce a new telemetry dependency merely for counters.

### 11. Keep the Dioxus server a BFF and keep secrets out of SSR/hydration

The UI adds typed `UserId` routing at `/realms/:realm_id/users` and `/realms/:realm_id/users/:user_id`, server functions that call the API with short-lived Operator authority, and state/actions following current Realm/Client/Scope collection patterns. The BFF preserves API status/error semantics, enforces existing origin/CSRF behavior for mutations, and fails closed if a response Realm differs from the route Realm. It never queries PostgreSQL or reimplements normalization, hashing, lifecycle, or permission decisions.

The list includes only contract-backed columns. Creation supports display name, email, and an optional initial password when capability and permission allow. Detail renders Overview, Identifiers, Credentials, Activity, and safe Raw sections; absent future domains do not become placeholder tabs. Disable uses `DestructiveActionDialog` and accurately states current consequences. Activity links to the existing audit route filtered by User object ID.

Password signal state exists only in the hydrated browser event handler. It is not fetched by `use_server_future`, written to URL/local storage, returned by a server function, included in a loader, or passed to `JsonInspector`. Form state clears after any terminal response. Server-function and API error logging operate on redacted types.

**Alternatives considered:** SSR-rendering a password form state risks serialization. Direct browser-to-API calls bypass the console vault/BFF. UI-side normalization creates client/server disagreement. A console redesign would expand scope and conflict with existing reusable patterns.

### 12. Roll out behind readiness and reconcile the existing console plan only after evidence

`AUTH360_PRINCIPAL_IDENTITY_ENABLED` defaults to false. When false, User routes are not mounted or return the established unavailable response, new capabilities are not advertised, and current UI behavior remains unchanged. When true, schema readiness is required; password management additionally requires the separate valid pepper. Prefer startup failure over a partially advertised credential capability.

The active `add-auth360-admin-console` change is not edited as part of proposal creation. After implementation, strict validation, and real browser evidence, use the OpenSpec update workflow to reconcile only its dependency-gated User collection/create/detail/lifecycle/credential/activity work. Sessions, Roles, Grants, effective access, Services, Workloads, Agents, and Delegations remain gated.

### 13. Preserve clean extension points for later authentication and authorization

Future User authentication resolves an identifier within a Realm, loads its stable Principal, verifies an independently stored credential, requires `status = active`, and creates a separate future User Session. OIDC subjects and authorization grants can reference the Principal ID without using email as identity.

Future authorization and domain tables can reference `principal_id` for subjects, relationship actors, delegators, Session owners, or Agent owners. Future Service, Agent, and Workload subtype tables attach to `principals` with their own lifecycle and capabilities. OAuth Clients remain protocol clients rather than Principals. This design demonstrates those joins but adds none of the future tables or behavior now.

## Risks / Trade-offs

- **[Whole-address ASCII lowercase is narrower than full email semantics]** → Document it as Auth360's initial login-identifier comparison policy, preserve submitted display form, reject unsupported internationalized input, and require a future migration plan before changing normalization.
- **[Partial unique indexes can surface race-time database errors]** → Retain friendly prevalidation but map named constraint violations deterministically to safe conflicts and add concurrent SQLx tests.
- **[Base and subtype rows can drift if bypassed]** → Expose no generic Principal writer, create them in one API transaction, enforce composite FKs/checks, and test direct invalid database states.
- **[Password data may leak through incidental formatting]** → Use redacting wrappers/manual `Debug`, prohibit DTO/body tracing, keep hashes API-private, inspect serialized/SSR output in tests, and audit only allowlisted metadata.
- **[Separate User and Operator password stores duplicate some lifecycle code]** → Share only the cryptographic utility; accept separate repositories as the cost of preserving trust boundaries.
- **[Role composition changes affect existing Operators]** → Update built-ins explicitly, advance authorization revision, test every role, and rely on current Session permission refresh/revocation behavior.
- **[Feature flag and UI deployments can be temporarily mismatched]** → Capabilities remain authoritative; deploy migration/API first and UI second, and render unavailable distinctly from forbidden or empty.
- **[No hard delete limits immediate compliance workflows]** → Prefer evidence-preserving disablement now; design erasure/anonymization separately with audit and reference semantics.
- **[No authentication means credential consequences are limited]** → UI copy states only current facts; later authentication must consume Principal status and credential lifecycle explicitly.

## Migration Plan

1. Add one forward-only migration for Principal, User, identifier, and credential tables, constraints, indexes, permission composition, and authorization revision. Run migration and SQLx constraint tests while the feature flag remains off.
2. Add shared safe contracts, API-private password utility refactor, User repository/domain transactions, authorization, audit, routes, and granular capability publication. Verify existing Operator password/session behavior remains unchanged.
3. Configure a separate User credential pepper, enable the API feature in a non-production environment, and verify readiness, collection bounds, Realm isolation, race handling, and secret-safe logs.
4. Deploy BFF server functions and capability-gated Dioxus User routes. Run server, WASM, browser, and container validation with real Operator authentication and role variants.
5. Enable the feature per environment only after the migrated API is healthy. Capability discovery then unlocks User navigation for permitted Operators.
6. Reconcile only the validated User-specific dependency gates in `add-auth360-admin-console`, update documentation, sync accepted specs, and archive this change through the normal OpenSpec workflow after review.

Rollback is operational rather than destructive: turn off `AUTH360_PRINCIPAL_IDENTITY_ENABLED`, which hides capabilities and User UI and rejects new operations, while preserving all identity and audit rows. Do not reverse or delete the additive schema. Restore the API/UI version as needed after the capability is disabled.
