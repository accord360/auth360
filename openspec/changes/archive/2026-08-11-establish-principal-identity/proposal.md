## Why

Auth360 can administer realms and authenticate global control-plane operators, but it has no realm-owned subject model for application identities. Establishing a canonical Principal and the first human User subtype now gives later authentication, authorization, Agent, Service, and Workload changes a stable realm-scoped identity foundation without weakening or conflating the existing operator boundary.

## What Changes

- Add a realm-scoped `Principal` abstraction whose opaque ID, immutable kind, lifecycle, revision, and Realm ownership form the future authorization subject namespace. The only implemented kind is `User`; Service, Agent, and Workload remain unavailable.
- Add the human User subtype with display metadata, deterministic Realm-scoped email identifiers, revision-safe create/read/list/update/disable/enable and identifier lifecycle operations, and no hard-delete operation.
- Make the User ID the Principal ID using the repository's prefixed UUIDv7 convention (`usr_…`), while preserving `operator_principals` as a separate global control-plane identity model with no implicit migration or linkage.
- Add API-private Argon2id User password credentials with optional initial provisioning plus set/replace/revoke administration. Passwords and hashes never enter responses, audit metadata, logs, raw inspectors, SSR/hydration data, or browser storage, and this change adds no general-user authentication protocol.
- Add additive forward-only PostgreSQL schema, same-Realm constraints, concurrency-safe normalized-identifier uniqueness, one-active-password enforcement, transaction-time management authorization, and mutation-plus-audit transactions.
- Add transport-safe User, identifier, credential-metadata, pagination/filter, lifecycle, and secret-bearing request contracts to `auth360-shared`; database rows and password hashes remain API-private.
- Extend management authorization with a distinct `user_credentials_manage` permission while activating the already-reserved `user_read` and `user_manage` permissions. Seed built-in roles deliberately: Platform Administrator receives all three, Realm Administrator receives all three in assigned Realms, Security Administrator receives read and credential management, Auditor receives read only, and Developer and Agent Operator receive none.
- Advertise granular User read, management, and password-credential capabilities only when the identity feature is enabled and ready. The existing coarse `PrincipalManagement` placeholder remains unadvertised for compatibility; capability discovery does not imply Service, Agent, Workload, Session, or authentication support.
- Add Realm-safe `/v1/realms/{realm_id}/users` management operations, identifier and password-credential subresources, structured validation/conflict errors, bounded exact-identifier filtering, and non-disclosing foreign-Realm behavior.
- Enable only the backed Dioxus User routes: collection, focused creation, Overview, Identifiers, Credentials, Activity, and safe Raw views. Reuse the existing typed Realm routes, BFF, operator context, pagination, form/error state, capability gates, CSRF protection, and destructive confirmation components without redesigning the console.
- Reconcile the User-specific portion of the active `add-auth360-admin-console` dependency gate after implementation and validation; its Session, Role, Grant, effective-access, Service, Workload, Agent, and Delegation tasks remain incomplete.
- Explicitly defer hosted login, general-user Authorization Code/OIDC, User Sessions, application tokens, refresh families, consent, password recovery, verification delivery, MFA, passkeys, external identity providers, account linking, Service/Workload/Agent lifecycles, authorization objects/checks, Delegations, Approvals, SCIM, SAML, and credential brokering.

## Capabilities

### New Capabilities

- `principal-identity-core`: Realm-scoped Principal ownership, opaque IDs, immutable subtype identity, lifecycle/revision invariants, non-disclosure, and future Principal-kind compatibility.
- `human-user-lifecycle`: User profiles, email identifiers, Realm-scoped uniqueness/normalization, bounded collection and detail management, disable/enable behavior, and transactionally attributed audit evidence.
- `user-password-credentials`: API-private Argon2id password storage and administrative set/replace/revoke lifecycle with strict secrecy, concurrency, authorization, and audit requirements, but no User login.
- `admin-console-users`: Capability- and permission-gated Dioxus User collection, creation, detail, identifier, lifecycle, credential, activity, and safe raw-data experiences through the existing BFF.

### Modified Capabilities

None. Existing management-authorization and security-audit requirements already require explicit per-action authorization, Realm scope, transactional evidence, and secret allowlisting; this change adds conforming User operations rather than changing those contracts.

## Impact

- **API:** `apps/auth360-api` gains a focused realm-identity feature module, management routes/queries, validation and email normalization, API-private reusable password hashing shared internally with operator access, capability publication, permission routing, audit event production, and SQLx/HTTP tests. Existing operator tables, protocol routes, sessions, and console vault remain separate and compatible.
- **Database:** one additive migration introduces normalized Principal, User, identifier, and User password-credential tables plus Realm/subtype/uniqueness/revision indexes and constraints; it updates seeded permission descriptions/compositions and advances authorization revision. Rollback hides the capability and preserves rows rather than reversing the migration.
- **Shared contracts:** `packages/shared` gains safe User-domain DTOs and one new management permission. It gains no SQLx, Axum, Dioxus, password hash, verifier, or general authentication types.
- **UI/BFF:** `apps/auth360-ui` gains typed `usr_…` routes, server functions, User pages, password-safe mutation handling, audit links, and capability-aware navigation. Password input remains browser-ephemeral and is never rendered by SSR or raw inspectors.
- **Configuration/deployment:** a disabled-by-default principal-identity readiness switch and a separate 32-byte User credential pepper are required before password management is advertised. API deployment and migration precede UI enablement; existing API/UI behavior continues while disabled.
- **Compatibility and risk:** primary risks are cross-Realm enumeration, identifier-normalization surprises, duplicate races, stale-revision overwrite, password leakage, accidental operator/User coupling, and misleading future-domain UI. Database constraints, exact Realm predicates, explicit normalization, redacting contracts, granular capabilities, and transaction-time authorization/audit address them.
