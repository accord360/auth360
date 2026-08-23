## Context

See `proposal.md` for motivation. The shipped schema first created Realm-owned
Users and then replaced them with global Accounts, Workspace Users, and
credential-free Realm subjects. The current `unified_identity.rs` consequently
contains management login, Workspace selection, directory behavior,
invitations, Realm subjects, Client access, sessions, and migration compatibility
in one module.

The change must preserve published forward migrations and historical audit
evidence. It also crosses shared contracts, the Axum API, PostgreSQL, Dioxus SSR
and hydration, Docker configuration, and the public OAuth protocol boundary.

## Goals / Non-Goals

**Goals:**

- Make the management and application identity planes explicit in names,
  persistence, contracts, sessions, middleware contexts, and authorization.
- Keep authentication mechanics reusable without creating a generic identity
  table or allowing identities to cross planes.
- Make the Realm core independently deployable as a complete single-Realm IdP.
- Use the same Realm behavior and UI modules in managed Auth360.
- Preserve data and audit attribution through a parity-checked forward cutover.
- Establish one consistent `*_mappings` naming rule for physical many-to-many
  tables.

**Non-Goals:**

- A microservice split between control plane and Realm runtime in this change.
- Account linking between management and Realm identities.
- Cross-Realm application Users, guest Users, or shared Realm credentials.
- OIDC, social login, enterprise federation, MFA, passkeys, services, or agents.
- Commercial edition gating or a licensing decision.

## Decisions

### 1. Keep two concrete identity roots

The management plane uses unprefixed names:

```text
users
user_identifiers
user_credentials
user_sessions
user_auth_attempts

groups
group_user_mappings
```

The application plane uses Realm-prefixed names:

```text
realm_users
realm_user_identifiers
realm_user_credentials
realm_user_sessions
realm_user_auth_attempts

realm_groups
realm_group_user_mappings
```

Management `users` are global to an Auth360 deployment. In managed mode they
participate in any number of Tenants through `tenant_user_mappings`. Realm Users
belong to exactly one Realm and never reference `users` or
`tenant_user_mappings`. Matching identifiers do not link identities.

This preserves the product distinction the unified Account model erased. A
single polymorphic identity table was rejected because its shared uniqueness,
lifecycle, authorization, privacy, and session semantics would weaken the plane
boundary. A separate management Realm was rejected because Auth360 management
Users are not application subjects of an OAuth authorization server.

### 2. Keep the Tenant control plane thin

Managed mode adds:

```text
tenants
tenant_user_mappings
groups                         -- each management Group has tenant_id
group_user_mappings
tenant_realm_mappings
resource_sets
resource_set_resource_mappings
roles                          -- built-in or Tenant-owned management roles
role_permission_mappings
user_role_mappings
group_role_mappings
```

`tenant_user_mappings` is the membership and lifecycle relationship between a
global management User and a Tenant. It does not own identifiers, credentials,
or sessions. Management Groups are Tenant-owned and a database constraint must
ensure each Group member has an active or historically valid mapping to the same
Tenant. Standalone mode has no Tenant or management Group operations; its first
administrator receives a direct built-in Realm-administrator mapping over its
one Realm without creating a Tenant or resource set. Managed bootstrap instead
creates a platform operator whose live-checked authority can create and recover
Tenants; ordinary managed Users receive only Tenant-derived authority.

`tenant_realm_mappings` is retained as an explicit mapping table, rather than a
`tenant_id` column on `realms`, because Tenant ownership belongs to the optional
managed control plane and must not be required by the standalone Realm schema.
The mapping is constrained so a managed Realm has exactly one Tenant owner.

Putting credentials on `tenant_user_mappings` was rejected because it would
force a User who manages multiple Tenants to maintain duplicate logins.

### 3. Use `*_mappings` for every many-to-many table

Any physical table whose primary purpose is associating independently owned
entity sets ends in `_mappings`. This includes User/Tenant, Group/User,
Role/Permission, User/Role, Group/Role, Client/Scope, Client/User, Client/Group,
ResourceSet/Resource, and Realm equivalents.

One-to-many child collections, event tables, credential tables, and lifecycle
records are not mappings. Mapping tables use a unique or primary key over the
mapped pair plus any dimensions that make a relationship distinct, and carry
relationship lifecycle or attribution only when behavior requires it.

The existing mix of `_assignments`, `_members`, `_bindings`, and implicit join
names was rejected because table names no longer reveal whether a row is an
entity or an association.

### 4. Share authentication mechanics, not identity persistence

API-private services provide reusable mechanics for:

- identifier normalization and safe lookup results;
- password policy, Argon2 hashing, and bounded verification;
- attempt throttling and non-enumerating failure shaping;
- random verifier generation, digest comparison, expiry, and revocation;
- session cookie and CSRF policy;
- one-time interaction consumption.

Management and Realm modules each provide concrete repositories, IDs, database
queries, transaction boundaries, session types, and authorization contexts.
There is no runtime table-name abstraction and no generic SQL repository that
accepts identity-plane names. This keeps SQLx queries statically reviewable and
prevents an accidental management-to-Realm lookup.

Copying authentication flows was rejected because it recreates the current
drift. Sharing persistence or authorization was rejected because those are the
parts that intentionally differ.

### 5. Treat Realm as the complete OAuth authorization server

A Realm owns issuer configuration, signing keys, Clients, redirect URIs,
resource servers, scopes, Realm Users, Realm Groups, credentials, sessions,
authorization interactions, consent, authorization codes, refresh families,
and issued-token evidence. All protocol resolution starts from the configured
issuer or trusted route binding and carries one immutable Realm context.

Management permissions remain Auth360-defined and live-checked for each
operation. Application scopes and roles are Realm-defined and may be represented
in tokens until expiry. A management User does not become a Realm User by
administering a Realm, and a Realm User never receives management permission.

Realm application authorization uses `realm_roles`,
`realm_role_permission_mappings`, `realm_user_role_mappings`, and
`realm_group_role_mappings`. Effective application permissions are the union of
active direct and Realm Group-derived role mappings. Access tokens carry the
resolved Realm role and permission claims bounded by the requested and approved
OAuth scopes; management role or permission codes are never token claims.

Authorization Code requests require S256 PKCE. Public Clients use no Client
secret at the token endpoint; confidential Clients authenticate using one of the
explicitly configured supported methods. Access tokens are short-lived signed
JWTs using the Realm's active signing key. Refresh tokens are opaque verifier
handles rotated on every use; replay revokes the entire refresh family. Exact
lifetimes remain bounded Realm configuration rather than compile-time constants.

### 6. Compose standalone and managed modes from the same modules

The first implementation remains a modular monolith. Router and UI composition
make the product boundary explicit without adding a network hop:

```text
Realm core
  Realm administration API
  Realm Users and Groups
  OAuth protocol and hosted login/consent
  reusable Realm administration screens

Standalone mode
  management login and direct role mappings
  exactly one configured Realm
  Realm core

Managed mode
  management login
  Tenants, mappings, invitations, resource sets, billing extension points
  multi-Realm shell and Realm selector
  Realm core for every managed Realm
```

Control-plane handlers call the same Realm application services used by the
standalone administration API; they do not issue ad hoc SQL against Realm-owned
tables. If deployment scale later requires separate services, those service
boundaries can become authenticated internal APIs without changing Realm
behavior.

A service split now was rejected because it adds provisioning, credentials,
retries, and distributed transactions before a concrete scaling need exists.

Standalone Realm administration uses the unambiguous `/realm/*` API prefix.
Managed Realm administration remains nested beneath
`/tenants/{tenant_id}/realms/{realm_id}/*`. This prevents a standalone caller
from supplying a Tenant identifier and makes Tenant-only operations absent from
the standalone route surface, while both bindings invoke the same Realm services
with mode-specific authority resolution.

### 7. Reuse Realm UI screens inside an optional managed shell

Realm Users, Realm Groups, Clients, resource servers, scopes, keys, and Realm
audit screens are self-contained Dioxus feature modules that receive a resolved
Realm context and capability set. Standalone mode renders them directly for its
one Realm. Managed mode wraps the same screens in Tenant and Realm selection,
management User/Group administration, invitations, and future billing.

Hosted login and consent are separate public routes and state from management
login. Their SSR and hydration payloads contain only opaque interaction handles
and display-safe Client/scope data. Management and Realm credentials, tokens,
session verifiers, and bootstrap inputs never enter serialized hydration state.

Separate Realm and managed UI implementations were rejected because they would
drift and would let managed mode depend on behavior unavailable to self-hosters.

### 8. Bootstrap a real management User exactly once

Fresh deployments accept a bootstrap identifier and Argon2 verifier through
direct environment variables or `_FILE` variants. A direct and file value for
the same setting is an error. Startup reads secrets after migrations, executes a
single transaction guarded by a singleton bootstrap row, creates the first
management User and direct administration role mapping, and records completion.
In standalone mode that mapping is the built-in Realm-administrator role over
the configured Realm. In managed mode it is the built-in platform-operator role;
bootstrap does not create a customer Tenant.

On later starts, configured bootstrap inputs neither create Users nor reset
credentials. The initial User must rotate the bootstrap credential before
ordinary management. Removing or disabling authority is rejected when it would
leave no effective administrator.

Plaintext password environment variables and a network-exposed first-run wizard
were rejected because environment inspection and first-request races make them
unsafe. A magic administrator bypass was rejected because it would remain a
permanent backdoor.

### 9. Separate API contracts and authorization contexts

`packages/shared` exposes distinct IDs and contracts: `UserId`, `GroupId`,
`TenantId`, `TenantUserMappingId`, `RealmUserId`, and `RealmGroupId`. It does not
expose a common human ID or a conversion between management and Realm IDs.

Workspace routes become Tenant routes. Management authentication and context
routes remain separate from issuer-based OAuth and Realm User routes. HTTP error
shapes remain bounded and non-disclosing across both planes, but session cookies
and middleware extractors are not interchangeable.

### 10. Migrate forward through explicit parity gates

No published migration is edited. New migrations use four phases:

1. **Expand:** create Tenant, management User, Realm User, Realm Group, mapping,
   OAuth interaction, consent, and bootstrap structures alongside current data.
2. **Backfill:** copy Accounts to management Users, Workspaces to Tenants,
   Workspace Users to Tenant User mappings, Realm subjects to Realm Users, and
   existing application Groups/access to Realm equivalents. Realm subjects whose
   independent credentials were removed become `claim_required` Realm Users and
   cannot authenticate until a verified reset establishes a Realm credential.
   Preserve stable IDs where prefixes and constraints allow; otherwise record
   durable provenance.
3. **Cut over:** deploy contracts and code that read/write only the new model,
   activate issuer endpoints, and verify count, uniqueness, authority, and audit
   parity before advancing a recorded migration gate.
4. **Cleanup:** remove compatibility columns and superseded tables only after no
   running version reads them and parity fixtures pass.

Because the public contract and identity semantics are breaking, application
rollback after cutover is forward-only: deploy a corrective migration/build
rather than reverting the database. Before cutover, the previous application
can continue using old tables while expand/backfill structures remain unused.

## Risks / Trade-offs

- **Two identity table families evolve separately** -> centralize mechanics and
  add parity tests for shared security behavior while preserving separate SQL.
- **The change reverses a recently completed migration** -> keep historical
  migrations immutable, use migration fixtures, and require before/after parity
  counts and attribution checks.
- **Atomic Workspace-to-Tenant contract rename disrupts clients** -> version the
  rollout as one breaking release and update API, BFF, SSR, hydration, and docs
  together; do not maintain speculative aliases.
- **Standalone and managed behavior may drift** -> route both through the same
  Realm services and render the same Realm Dioxus feature modules.
- **Incorrect mapping constraints could cross Tenant or Realm boundaries** -> use
  composite foreign keys and direct database tests for every cross-boundary
  rejection.
- **Bootstrap secrets may leak through operations tooling** -> prefer `_FILE`,
  accept only verifiers, redact configuration/debug output, and force rotation.
- **OAuth issuance expands the attack surface materially** -> gate readiness on
  issuer/signing configuration and add protocol, redirect, PKCE, replay, CSRF,
  and non-enumeration tests before advertising endpoints.

## Migration Plan

1. Land shared authentication mechanics and new contracts without routing
   production traffic to them.
2. Apply expand and backfill migrations; record bounded parity reports.
3. Implement management identity and Tenant authorization against the new model.
4. Implement Realm identity, Group, login, consent, and OAuth issuance paths.
5. Compose and validate standalone and managed API/UI modes.
6. Run a cutover release that switches contracts, routes, and UI atomically.
7. Observe authorization, authentication, OAuth, and audit metrics; correct
   forward if defects appear.
8. Apply cleanup migrations only after compatibility readers are absent and all
   parity gates pass.
