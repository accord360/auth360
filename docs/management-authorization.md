# Management authorization

This document describes how Auth360 decides whether a caller may perform a
management operation. It covers the console/management plane only. Access by a
customer's end users to a customer's own application is a separate mechanism —
see the Application access section at the end.

## The unit of privilege

The smallest unit of privilege is a row in `management_permission_definitions`:

```sql
CREATE TABLE management_permission_definitions (
    code TEXT PRIMARY KEY CHECK (code ~ '^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*$'),
    description TEXT NOT NULL
);
```

A code is `noun:verb` — `realm:read`, `client:write`, `group:read`. The set is
fixed and seeded by migration; it is not customer-extensible. `ConsolePermission`
in `packages/shared/src/lib.rs` mirrors it so the API and UI cannot disagree
about which codes exist.

A permission code names a verb over a *kind* of resource. It does not name
*which* resources. So a permission is never granted on its own — it is always
half of a pair:

```text
which verbs                  which resources
management_role_permissions  ×  workspace_resource_set_bindings
```

The join of those two is what an assignment grants.

### Legacy and canonical codes

The codes were renamed once. The original snake_case form (`realm_read`,
`client_manage`) was seeded by the operator migration and rewritten to the
canonical `noun:verb` form during the unified-identity migration. Only the
canonical form is stored. `ConsolePermission` keeps both accessors —
`code()` returns `realm_read`, `canonical_code()` returns `realm:read` — and
`from_compatible_code()` accepts either, so older callers still parse. Every
database comparison uses `canonical_code()`.

These codes are **not** OAuth scopes and are not carried in any token. See
"Relationship to OAuth" below.

## Roles

`management_roles` is a named bundle of permission codes, joined through
`management_role_permissions(role_id, permission_code)`.

`workspace_id` distinguishes the two kinds of role:

- `NULL` — a built-in role, globally defined, enforced unique by the partial
  index `management_roles_builtin_code_uq`.
- set — a custom role owned by one Workspace, unique per
  `(workspace_id, code)`. Two Workspaces may both define `billing_admin`.

`management_roles_ownership_ck` forbids a built-in role from being
Workspace-owned.

### Built-in roles

| Role ID | Code | Boundary |
| --- | --- | --- |
| `rol_platform_administrator` | `platform_administrator` | every permission; the only role with `permits_platform_scope` |
| `rol_workspace_owner` | `workspace_owner` | every permission except `platform:write` |
| `rol_realm_administrator` | `realm_administrator` | Realm, Client, Resource/Scope, key-read, audit |
| `rol_security_administrator` | `security_administrator` | role, session, audit, key rotation |
| `rol_developer` | `developer` | Client and Resource/Scope integration work |
| `rol_client_administrator` | `client_admin` | `client:read`/`client:write` plus the reads needed to use them |
| `rol_group_administrator` | `group_admin` | `group:read`/`group:write` plus `user:read` |
| `rol_auditor` | `auditor` | read-only evidence |
| `rol_agent_operator` | `agent_operator` | Realm read plus Agent permissions |

`agent_operator` is inert: the Agent permissions it carries have no routes. It
is retained because the codes are still defined, not because the capability
exists.

### Custom roles

`POST /v1/workspaces/{workspace}/roles` composes a Workspace-owned role from
permission codes. The composer must already hold every permission the role
carries, checked inside the mutation transaction against the caller's current
authorization revision — not at request validation, where a concurrent
revocation could slip past. Every refusal is an identical `403`, so the response
cannot be used to enumerate which authority the caller lacks
(`resource_sets.rs:585-600`).

## Resource sets

A resource set is the "which resources" half. `workspace_resource_sets` is a
named, Workspace-owned collection; `workspace_resource_set_bindings` records
what it covers.

Each binding carries a `target_type` (`workspace`, `realm`, `client`, `group`)
and a `selector`:

| selector | meaning |
| --- | --- |
| `exact` | one named Realm, Client, or Group |
| `all` | every resource of that kind in the Workspace, **including ones created later** |

A `CHECK` constraint permits exactly the columns a selector needs and no others,
so an `all` binding cannot carry a stale `realm_id` that a later query might
silently honour. Composite foreign keys — `(workspace_id, realm_id)`,
`(workspace_id, realm_id, client_id)`, `(workspace_id, group_id)` — make a
binding to another Workspace's resource unrepresentable rather than merely
rejected.

Every Workspace has one built-in "Entire workspace" set with `all` bindings for
all four kinds. It is immutable: every Workspace-scoped assignment resolves
through it, so rebinding it would silently redefine what all of them grant.

Two consequences worth stating plainly:

- An `all` binding widens on its own. Creating a Realm can widen an existing
  assignment without anyone editing it.
- Editing a set requires `role:write` at Workspace scope, not authority over
  what the set currently covers. Otherwise a caller who could edit a
  partially-controlled set could widen it to reach resources they never had
  authority over.

## Assignments

`workspace_user_role_assignments` binds the two halves to a person:

```text
workspace_user_id → role_id → resource_set_id
```

Platform authority is the one shape that is not set-based. The
`platform_scoped` boolean marks it and the reserved `wsp_legacy_platform`
Workspace is its only source. A database trigger,
`validate_workspace_user_role_scope()`, enforces that `platform_scoped` and the
role's `permits_platform_scope` agree in both directions.

`workspace_user_management_grants` is a parallel, narrower path: a direct grant
of individual permission codes to one User over a single target, with an
optional `expires_at`. It is resolved alongside role assignments, not instead of
them.

## The decision

Every management request resolves through one query —
`require_canonical_permission_in_transaction` in `apps/auth360-api/src/management.rs`.
A caller is permitted if **any** of these holds:

1. the selected `workspace_users` row has `membership_role='owner'`, and the
   requested permission is not `platform:write`;
2. an active `workspace_user_role_assignments` row grants a role carrying the
   permission, **and** its resource set has a binding covering the request's
   Realm/Client;
3. an active, unexpired `workspace_user_management_grants` row carries the
   permission for a matching target;
4. the assignment is `platform_scoped` and the Workspace is the reserved
   platform Workspace.

Three properties hold across all four paths:

- **The whole query is gated on `authorization_state.revision`** matching the
  revision recorded when the caller's context was resolved. Any role,
  assignment, set, grant, Group-membership, or lifecycle change advances that
  revision, so a context resolved before the change fails closed.
- **Permissions are read from the database on every request**, never carried in
  the credential. Revocation is therefore immediate.
- **Mutations repeat the check inside their own transaction**, so a concurrent
  revocation cannot be raced.

## Endpoint permission matrix

Realm-owned routes are authorized twice: once by path in `authorize_path`, then
again inside the handler's transaction.

| Operation | Permission |
| --- | --- |
| `GET /v1/capabilities` | none beyond an authenticated context |
| `GET /v1/realms` | `realm:read` over any set |
| `POST /v1/realms` | `realm:write` |
| Realm read / update | `realm:read` / `realm:write` |
| Client read / mutate | `client:read` / `client:write` |
| Resource server and scope read / mutate | `resource:read` / `resource:write` |
| Signing-key read / rotate | `keys:read` / `keys:rotate` |
| Audit list and get | `audit:read` |
| Workspace User read / mutate | `user:read` / `user:write` |
| Realm subject creation | `user:write` |
| Role assign / revoke | `role:write` |
| Management grant put / revoke | `grant:write` |
| Invitation create / list | `user:write` / `user:read` |
| Account enable / disable | `platform:write` |
| Group list / get | `group:read` |
| Group create, update, enable, disable, membership | `group:write` |
| Client access listing and Group assignments (read) | `client:read` |
| Client Group assignment create / revoke | `client:write` |
| Resource set list, get, resolve | `role:read` |
| Resource set create / update | `role:write` |
| Role catalog list | `role:read` |
| Custom role create | `role:write` plus every permission being composed |

Non-Realm routes (`/v1/workspaces/...`) are not covered by `authorize_path` —
it returns `403` for any path whose first segment is not `realms`. Those routers
are mounted behind `require_account_management` instead and authorize
internally. Both entry points exist today; a new non-Realm surface must
authorize itself, because the path-based matrix will not do it.

## Authentication

Management callers present an opaque handle with an `acs.` prefix as a bearer
token. `resolve_access` hashes it to a verifier and resolves
`account_sessions.handle_verifier`, yielding the Account, the selected
Workspace and Workspace User, and the authorization revision.

There is no JWT, no audience, and no scope claim on this path. The handle is a
lookup key, not a bearer of claims.

Sessions are created by `POST /account/authenticate` (Argon2id against
`account_password_credentials`, with a peppered dummy hash so a missing Account
and a wrong password cost the same). `POST /account/session/resolve` exchanges
the handle for current context; `POST /account/session/logout` revokes it.

The UI server holds the handle in an `HttpOnly` cookie and forwards it; the
browser never sees a management credential. `AUTH360_UI_ACCESS_MODE` must be
`account` — it is the only accepted value, and any other fails closed.

## Relationship to OAuth

Auth360 has a second, unrelated permission vocabulary: OAuth scopes.

```text
resource_servers (audience, token_profile, require_dpop)
  → scopes (name)
      → client_allowed_scopes (client_id, scope_id)
```

These are realm-scoped, tenant-defined, arbitrary strings that describe what a
*customer's* application may request against a *customer's* API. Auth360 stores
and administers them but does not interpret them.

The two vocabularies are deliberately separate and neither is expressed in the
other. Management permissions are not scopes; scopes confer no management
authority.

**There is currently no OAuth flow that consumes a scope.** `discovery.rs`
returns `authorization_endpoint: None` and `token_endpoint: None` with empty
`grant_types_supported`. The `oauth_authorization_codes` and
`oauth_authorization_interactions` tables were dropped by
`20260815000003_finalize_unified_identity_cutover.sql` when the Operator model
was retired, and no replacement issuance path has been built. OAuth in Auth360
today is a **registration model, not a running protocol**: clients, resource
servers, scopes, redirect URIs, and signing keys are administrable, and JWKS and
metadata are published, but nothing issues a token against them.
`openspec/specs/oauth-authorization-code/` still specifies the flow.

## Application access

Whether a person may use a customer's registered Client is tracked separately
from management authority, and deliberately so: neither implies the other.

Effective access is the union of two paths:

- an active `client_user_assignments` row naming the Workspace User, whose
  `realm_subject_id` still points at an active `realm_user_subjects` row; and
- active membership of an active Group holding an active
  `client_group_assignments` row for that Client.

`GET /v1/workspaces/{id}/clients/{id}/access` returns one entry per path with
the identifier to revoke for each, because a User may hold both at once and
removing the direct assignment does not remove what a Group still confers.

## Known gap: Group role assignments

`workspace_group_role_assignments` exists in the schema, with its indexes and
composite foreign keys, added by `20260816000003_add_resource_sets.sql`.

**No code reads or writes it.** The table appears only in that migration; there
are no matching queries in `apps/auth360-api`. The permission query in
`management.rs` joins `workspace_user_role_assignments` and
`workspace_user_management_grants` only, with no path through
`workspace_group_members`.

So Groups confer application access but **not** management authority, even
though `openspec/specs/resource-set-authorization/spec.md` requires that "every
active member of that Group resolves the role's permissions over that set". The
schema is ready for it; the resolver is not. Anyone extending the permission
query should treat this as the next step rather than assuming it already works.
