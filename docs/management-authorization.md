# Management authorization

This document describes how Auth360 decides whether a caller may perform a
**management** operation — administering Tenants, Realms, Clients, Groups, and
other management Users. It is one of two independent authorization
vocabularies in Auth360; see [`architecture.md`](architecture.md) for why the
management and Realm planes never share identity, and "Relationship to OAuth"
below for the other vocabulary, which governs what a customer's own
application users may do inside that customer's Realm.

## The unit of privilege

The smallest unit of management privilege is a row in
`management_permission_definitions`:

```sql
CREATE TABLE management_permission_definitions (
    code TEXT PRIMARY KEY CHECK (code ~ '^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*$'),
    description TEXT NOT NULL
);
```

A code is `noun:verb` — `realm:read`, `client:write`, `group:read`. The set is
fixed and seeded by migration; it is not customer-extensible.
`ConsolePermission` in `apps/auth360-api/src/contracts/permissions.rs` mirrors
it. The API owns permission resolution and exposes its results through generated
HTTP contracts; every database comparison uses `canonical_code()`.

A permission code names a verb over a *kind* of resource. It does not name
*which* resource. So a permission is never granted on its own — it is always
half of a pair, joined through a role mapping:

```text
which verb                    which resources
role_permission_mappings  ×  resource_set_resource_mappings
```

## Roles

`roles` is a named bundle of permission codes, joined through
`role_permission_mappings(role_id, permission_code)`. `tenant_id` distinguishes
the two kinds of role:

- `NULL` — a built-in role, deployment-wide and immutable. `built_in=TRUE`.
- set — a custom role owned by one Tenant, unique per `(tenant_id, code)`.
  Two Tenants may both define `billing_admin`.

### Built-in roles

Seeded directly by
`20260817000001_expand_management_identity.sql` (`rol_builtin_*` IDs) and
mirrored by `BuiltInRole` in `apps/auth360-api/src/contracts/permissions.rs`, whose
`permissions()` the seed migration must stay identical to — a test asserts
each role's permission count against the migration's seeded rows.

| Role | Code | Permissions | Boundary |
| --- | --- | --- | --- |
| Platform Operator | `platform_operator` | 42 (all) | Deployment-wide; the only role with `permits_platform_scope`. Managed bootstrap's role (9.4); creates no Tenant. |
| Tenant Owner | `tenant_owner` | 41 (all except `platform:write`) | Every permission over its own Tenant; the founding User's role from signup (6.2). |
| Realm Administrator | `realm_administrator` | 18 | Realm, Client, User (incl. credentials/sessions), Resource, Group, Role, key-read, audit. Standalone bootstrap's role (9.5), held as a direct Realm mapping with no Tenant. |
| Security Administrator | `security_administrator` | 13 | Realm-read, User credentials/sessions, role, session, audit, key rotation. |
| Developer | `developer` | 5 | Realm-read, Client, Resource. |
| Auditor | `auditor` | 10 | Read-only evidence across Realm, User, Client, Resource, Role, Group, session, audit, keys. |

A management Group, a direct User mapping, or a standalone bootstrap User can
hold any of these; only `platform_operator` is reachable outside a Tenant, and
only through the platform-scoped mapping shape below.

### Custom roles

`POST /tenants/{tenant_id}/roles` composes a Tenant-owned role from permission
codes, bounded at `MAX_CUSTOM_ROLES = 50` per Tenant because a role list is an
authorization surface someone has to be able to review. The composer must
already hold every permission the role would carry — checked inside the
mutation transaction against current rows, not at request validation, where a
concurrent revocation could slip past (`require_composable` in
`tenant_roles.rs`). A custom role may never name `platform:write`: the schema
stops it from *resolving* platform scope, and the handler additionally
refuses to let the code even be listed. Every refusal is the same forbidden
answer, so the response cannot be used to enumerate which permissions the
caller lacks. A role that is still mapped to anyone cannot be deleted; another
Tenant's custom role is invisible and therefore unmappable.

The console exposes the same fixed management-permission vocabulary through a
descriptive catalog (`GET /tenants/{tenant_id}/permission-catalog`). Each entry
has a code, title, description, and a `composable` flag. `composable=false`
means the signed-in administrator does not currently hold that permission over
the Tenant; it remains visible for review but cannot be added to a custom Role.
Management permissions are administrative authority — they are **not OAuth
scopes**, application permissions, or token claims.

## Resource sets

A resource set is the "which resources" half. `resource_sets` is a named,
Tenant-owned collection; `resource_set_resource_mappings` records what it
covers. Each mapping carries a `resource_kind` (`tenant`, `realm`, `client`,
`group`) and a `selector`:

| selector | meaning |
| --- | --- |
| `exact` | one named Realm, Client, Group, or the Tenant itself |
| `all_of_kind` | every resource of that kind in the Tenant, **including ones created later** |

`GET /tenants/{tenant_id}/resource-sets/{id}/resolution` resolves a set to its
concrete coverage and reports the revision it resolved at and whether the set
`widens_with_new_resources` — the difference between "these three Realms" and
"every Realm this Tenant will ever have". This is the same code path
(`tenant_resource_sets::resolve`) both the mutation handlers and the console's
role-assignment preview call, so a permission check and a preview cannot
disagree. Every Tenant gets one built-in "Entire tenant" resource set (created
alongside the founding owner mapping at signup, 6.2) with four `all_of_kind`
mappings; it is immutable.

Two consequences worth stating plainly:

- An `all_of_kind` set widens on its own. Creating a Realm can widen an
  existing mapping without anyone editing it.
- A mapping is submitted with the resource-set revision the caller resolved
  at. If the set changed in between, the mapping is refused rather than
  silently applied to a set that now means something else — an administrator
  who previewed "these two Realms" cannot end up granting authority over
  every Realm because someone widened the set meanwhile (proven by a test
  that widens a set mid-flight and requires the stale submission to be
  refused and grant nothing).

## Console composition and safe lifecycle

The managed console follows one reviewable sequence:

1. Create a **Resource Set** to define coverage.
2. Create or update a custom management **Role** by choosing described
   management permissions.
3. Open a Management User or Management Group and assign that Role over the
   selected Resource Set. The console resolves and shows the set's current
   coverage and revision before it submits the mapping.

The top-bar Tenant selector is the single selected-Tenant control. A switch is
committed to the API before navigation, so the next screen is rooted in the
new Tenant boundary.

Lifecycle actions preserve authority explicitly:

- A custom management Role cannot be updated or deleted while it has an active
  User or Group mapping.
- A Tenant Group cannot be deleted while it has members or active Role
  mappings.
- A Realm Group cannot be deleted while it has members, active Realm-Role
  mappings, or active Client access.
- Realm Roles cannot be updated or deleted while active User or Group mappings
  reference them.
- Managed Realms and Groups use optimistic revisions for rename/lifecycle
  changes. Realms are disabled rather than physically deleted; management and
  Realm Users keep their existing revoke/disable/recovery lifecycle.

The UI asks for confirmation before each deletion. A conflict leaves the
current view in place and explains that the referencing relationship must be
revoked or removed first; it never silently cascades active authority.

## Mappings

`user_role_mappings` and `group_role_mappings` bind a role and a resource set
to a person or a Tenant-owned Group. `user_role_mappings` has exactly three
mutually exclusive shapes, enforced by a table `CHECK`:

```text
platform_scoped=TRUE,  tenant_id=NULL,     resource_set_id=NULL,     realm_id=NULL
platform_scoped=FALSE, tenant_id=<tenant>, resource_set_id=<set>,    realm_id=NULL
platform_scoped=FALSE, tenant_id=NULL,     resource_set_id=NULL,     realm_id=<realm>
```

The first is the platform-operator mapping bootstrap creates in managed mode.
The second is the ordinary Tenant-scoped shape: a role over a resource set the
same Tenant owns (enforced by a composite foreign key against
`resource_sets(tenant_id, id)`). The third is the standalone bootstrap User's
direct Realm-administrator mapping (9.5) — no Tenant or resource set exists in
standalone mode at all. A composite foreign key against
`tenant_user_mappings(tenant_id, user_id)` also means a role can only be
mapped to a User who already has an active mapping to that Tenant.

Granting or editing a mapping requires the acting User to already hold, over
the resource set's own current resolution, every permission the mapping would
confer (`require_grantable_over_set`) — checked **per resource, not per
Tenant**: holding `realm:write` over Staging does not entitle you to grant it
over a set covering Production. A set that widens with new resources demands
Tenant-wide authority, because tomorrow it covers resources that do not exist
today.

## The decision

Every management request resolves through one function,
`require_permission(executor, context, tenant_id, permission, target)` in
`management_authorization.rs`. A caller is permitted if:

1. **Platform authority** — checked first and separately, since it is
   deployment-wide and not Tenant-scoped: an active `platform_scoped`
   `user_role_mappings` row carries the permission; or
2. **Direct or Group-derived Tenant authority** — the union of active direct
   `user_role_mappings` and `group_role_mappings` reached through active
   membership of an active Group, where the mapped role carries the
   permission and the mapped resource set's resolution covers the request's
   target (the shared `COVERS_TARGET` SQL fragment). Neither source subtracts
   from the other: leaving a Group withdraws exactly what the Group conferred
   while direct authority is untouched.

Four properties hold across the whole check:

- **Every check resolves inside the caller's own mutation transaction**,
  never from anything cached at request start. A session's authorization
  revision is evidence recorded on the audit event, not the decision — a
  mapping revoked a moment ago fails the very next request, and an expired
  mapping goes inert with nothing having swept it.
- **Failure is always not-found, never forbidden.** A caller with no active
  Tenant mapping learns nothing beyond "no such Tenant" — not that the
  Tenant, Realm, Client, or Group they tried to reach actually exists
  (`require_tenant_mapping` is the non-disclosure gate every check starts
  from).
- **Targeting and permission are checked in one statement**, so
  `realm:write` over "Staging only" can never resolve as authority over
  Production.
- **Revocation is immediate.** Nothing is cached in the credential or the
  session; the query reads current rows every time.

## Endpoint surface

Every route below is mounted under `require_permission` with the listed
permission (or, for realm-scoped routes reached through `require_realm_authority`,
the equivalent Realm-authority check described in `architecture.md`).

| Area | Routes | Module |
| --- | --- | --- |
| Signup, session, credential rotation | `POST /signup/start`, `/signup/resend`, `/signup/verify`, `/authenticate`, `/session/resolve`, `/session/logout`, `/credentials/rotate` | `management_identity.rs` |
| Tenant directory and membership | `GET /tenants`, `/tenants/{id}/select`, `/tenants/{id}/context`, `/tenants/{id}/users`, `.../users/{user_id}/revoke` | `tenant_directory.rs` |
| Tenant invitations | `/tenants/{id}/invitations` (list/create/resend/revoke) | `tenant_onboarding.rs` |
| Tenant management Groups | `/tenants/{id}/groups` and membership routes | `tenant_groups.rs` |
| Tenant-owned Realms | `/tenants/{id}/realms` (create/list/read) | `tenant_realms.rs` |
| Resource sets | `/tenants/{id}/resource-sets`, `.../resolution` | `tenant_resource_sets.rs` |
| Roles and role mappings | `/tenants/{id}/roles`, `/tenants/{id}/role-mappings/users`, `/role-mappings/groups` | `tenant_roles.rs` |
| Effective permission listing | `GET /tenants/{id}/permissions` | `management_authorization.rs` |
| Client access (direct + Group) | `/tenants/{id}/realms/{r}/clients/{c}/access/...` and the standalone `/realm/{r}/clients/{c}/access/...` mirror | `client_access.rs` |
| Realm application roles | `/tenants/{id}/realms/{r}/roles/...`, `/permissions`, `/effective-authority`, and the standalone `/realm/{r}/...` mirror | `realm_roles.rs` |
| Realm User/Group directory | `/tenants/{id}/realms/{r}/users`, `/groups`, and the standalone `/realm/{r}/...` mirror | `realm_identity.rs`, `realm_groups.rs` |
| Realm OAuth administration | `/tenants/{id}/realms/{r}/oauth-clients` (create/list/update, redirect URIs, credentials), `.../resources` (create/list/update/delete, scopes), `.../signing-keys` (rotate), `.../security` (update), and the standalone `/realm/{r}/...` mirror | `realm_oauth_admin.rs` |
| OAuth protocol (issued, not management-gated — a Realm's own Users/Clients) | `/realms/{slug}/oauth/authorize`, `/oauth/token`, `/oauth/revoke`, `/oauth/introspect`, `/oidc/userinfo`, `/oidc/logout`, `/oauth/interaction/{handle}` (+ `/login`, `/consent`) | `oauth.rs` |
| Discovery | `/.well-known/oauth-authorization-server/realms/{slug}`, `/realms/{slug}/jwks.json`, `/realms/{slug}/.well-known/openid-configuration` | `discovery.rs` |

Every managed route under `/tenants/{tenant_id}/...` and every standalone
route under `/realm/...` calls the same Realm application services with a
mode-specific authority resolution — see `architecture.md`'s "Standalone and
managed modes share one Realm core".

## Inviting management Users

The Management User directory's **Invite Management User** action creates a
Tenant invitation for an email, optional display name, and intended `member`
or `owner` membership role. Existing verified management Users receive an
active Tenant mapping immediately; unknown addresses receive a verification
invitation. In both cases Auth360 preserves one global management identity and
does not create a Realm User. Removing someone from this directory revokes only
their mapping to the current Tenant; it is not a global User deletion.

## Authentication

Management callers hold an opaque `HttpOnly` session cookie, never a bearer
token or JWT with claims. `management_identity.rs`'s `resolve_session` hashes
the cookie to a verifier and resolves `user_sessions.handle_verifier`,
yielding the management User and the session's `security_revision`. Sessions
are created by `POST /authenticate` (a single Argon2id verification against
`user_credentials`, falling back to a per-plane dummy hash so a missing User
and a wrong password cost the same time) and end at `/session/logout`, on
revocation, on expiry, or when `security_revision` changes (a credential
rotation or a lifecycle change invalidates every existing session without the
caller having to find its rows).

The UI server holds the cookie and forwards it; the browser never sees a
management credential or session verifier. `AUTH360_UI_ACCESS_MODE` selects
`management` or `standalone` — see [`deployment.md`](deployment.md).

## Realm-plane authorization

Realm application authorization is the same shape one level down, entirely
separate from management permissions: `realm_permissions`,
`realm_role_permission_mappings`, `realm_user_role_mappings`, and
`realm_group_role_mappings`, all Realm-local. A Realm application role is
composed only from that Realm's own defined permissions — the
`realm_permissions` table `CHECK`s reject the entire management vocabulary at
the database, and `RealmPermissionCode` rejects it again at the wire boundary,
both in canonical and legacy spellings, so a permission added to the
management vocabulary later cannot quietly become definable inside a Realm.

Effective application authority is the union of active direct and
Realm-Group-derived role mappings (`realm_roles::resolve`), reported as
`direct` and `via_groups` separately rather than collapsed into one boolean —
the same reason Client access below reports them separately. This is the same
function issued access tokens read from at token issuance (8.7), so a console
preview and an issued token can never disagree.

`client_access.rs` resolves direct and Group-derived Client access the same
way (`direct`, `via_groups`, `has_access`), naming which Group grants
inherited access so a revoke routes to the mapping that actually confers it
rather than a no-op against a User's own, nonexistent, direct mapping.

## Relationship to OAuth

Auth360 has two deliberately separate authorization vocabularies that are
never expressed in terms of each other:

```text
management permissions          →  who may administer Tenants/Realms/Clients
Realm roles/permissions + scopes →  what a Realm's own application users may do
```

```text
resource_servers (audience, token_profile, require_dpop)
  → scopes (name)
      → client_scope_mappings (client_id, scope_id)
```

Scopes are Realm-scoped, customer-defined, arbitrary strings describing what a
Client may request against a resource server. `INTRINSIC_OIDC_SCOPES` (the
standard OIDC scopes intrinsic to the authorization server itself) never need
a `client_scope_mappings` row.

Unlike the retired unified-identity model, **OAuth issuance is a running
protocol, not a registration model**: `/realms/{slug}/oauth/authorize`,
`/oauth/interaction/{handle}/login`, `/consent`, `/realms/{slug}/oauth/token`,
`/revoke`, and `/introspect` are live (`oauth.rs`), and
`/.well-known/oauth-authorization-server/realms/{slug}` and
`/realms/{slug}/jwks.json` advertise endpoints once protocol readiness passes
(`discovery.rs`) — see `architecture.md`'s "OAuth 2.1 / OIDC is issued, not
just registered". API scopes are qualified by Resource Server slug. Delegated
issuance intersects the User's effective Realm Role scope entitlements, the
Client's allowed access and requested/consented scopes. Management permissions
and Tenant mappings never become application identity claims. Ready OIDC-enabled
Realms publish configuration and issue ID tokens for `openid`, with UserInfo and
logout support; see [protocol standards](standards.md). Online lifecycle checks
and offline JWT expiry limits are documented in the [lifecycle runbook](runbooks/identity-lifecycle.md).

## Known gaps

- **No production-grade signing-key backend exists.** `realm_oauth_admin.rs`
  does create Clients, resource servers, scopes, and signing keys through
  real, permission-gated management routes (see "Endpoint surface" above),
  but signing-key generation only works through the `local_dev` `KeyBackend`
  (`signing.rs`), which the API refuses outside `ENVIRONMENT=local`. A
  KMS/Vault/HSM-backed `KeyBackend` is a documented gap for a future change —
  see [`deployment.md`](deployment.md#secret-generation-and-rotation).

Authorized activity reads and Realm User session listing/revocation are supplied
by `console_operations.rs` in both modes. These use current resource permissions
and plane-specific attribution; see [console operations](console-operations.md).
