# Architecture

This template favors a small number of clear deployables: a domain API and a
Dioxus full-stack UI server. PostgreSQL is the only supporting service.

```text
web browser ── SSR/hydration ──► apps/auth360-ui server ── HTTP/JSON ──► apps/auth360-api ──► PostgreSQL
native app  ── server functions ─────▲

apps/auth360-ui  ───────► packages/shared ◄────── apps/auth360-api
```

## Dependency rules

- `shared` contains serializable API contracts and small domain value types.
- `shared` must not depend on Axum, Dioxus, a database driver, or platform APIs.
- `api` owns domain HTTP routes, persistence, and database migrations.
- `ui` owns presentation plus an independent Dioxus server for SSR and server functions.
- The UI never imports the API crate. The shared contract is their only compile-time coupling.
- The UI server acts as a small backend-for-frontend (BFF); it forwards typed
  management operations to the API without exposing server credentials.

## Admin-console vertical slice

The current console uses this flow:

```text
Dioxus page → typed server function → UI server → Axum API → SQLx/PostgreSQL
            ←── transport-safe management contracts ──────────
```

The realm-aware UI exposes only capabilities advertised by the API. Current
collections cover realms, Workspace Users, Groups, resource sets, clients,
resource servers, signing keys, and audit events; public developer views cover
metadata and JWKS. Human identity is unified: see the Realm identity plane
below. OAuth/OIDC token issuance, authorization-policy, and agent domains
remain visibly unavailable.

Console login is a BFF slice over Account password authentication. The browser
holds only an opaque `HttpOnly` session cookie; the UI server forwards it to the
API, which resolves it against a verifier-only `account_sessions` record. No
OAuth flow is involved and no token plaintext exists in the UI process or the
browser. See `docs/admin-console.md` for the readiness and query matrix and
`docs/management-authorization.md` for the permission model.

## Growing the template

Prefer feature modules over horizontal folders once the API grows. A feature
can own its handlers, service logic, repository, and tests. Put only types that
cross the HTTP boundary in `shared`; database rows and internal entities should
remain server-side.

`AppState` owns a cloneable SQLx connection pool. Queries stay inside the API,
and migrations are embedded in the binary and applied on startup. Start with
concrete query functions; introduce repository traits only when you have a real
second implementation or need a sharper testing boundary.

The containerized UI is the Dioxus-generated server executable plus its `public`
assets. It does not rely on the API binary to host or render the frontend. The UI
server needs the API only for domain data, just as a native client needs a remote
backend.

## Authorization kernel

The API hosts the authorization-platform kernel as three router surfaces in the
same modular-monolith process:

```text
browser ── opaque HttpOnly cookie ─► console BFF ── acs. handle ─► /v1 management routes ──► PostgreSQL
anyone ────────────────────────────────────────► public account routes ──────────────────► PostgreSQL
standards client ──────────────────────────────► metadata/JWKS routes ───────────────────► PostgreSQL
```

The public surface is `/account/*`: signup, verification, authentication,
session resolve/logout, and application-access resolution. `/v1` is everything
management. `AUTH360_DEPLOYMENT_MODE` makes the product boundary explicit:
`managed` composes the control plane, while `standalone` is reserved for the
single-Realm IdP surface. Missing, invalid, or legacy toggle configuration fails
startup rather than exposing a partially enabled deployment.

Feature modules in `auth360-api` own realm, OAuth client, resource/scope,
signing-key, discovery, and audit behavior. Database rows, credential verifiers,
encrypted development key material, and signing interfaces remain API-private.
Only transport-safe administration contracts are shared.

A realm is the trust boundary. Realm-owned queries include realm context, and
security relationships also use same-realm database foreign keys. Control
mutations and their allowlisted audit events commit in one transaction.

Management, public-account, and discovery routers have distinct middleware so
they can be deployed separately later. Management handlers resolve explicit
permissions and repeat authorization inside mutation transactions. Public
metadata derives from configured issuers, never request host headers, and
advertises only implemented behavior. Management access uses opaque
verifier-backed session handles, so it does not depend on the local ES256
signing backend; that backend remains development/test-only. See
[`management-authorization.md`](management-authorization.md) for the permission,
role, resource-set, and endpoint model.

Session state lives in PostgreSQL rather than UI-process memory. API replicas
must share the same `AUTH360_ACCOUNT_SESSION_KEY` so a handle issued by one
resolves on another. Established browser sessions survive UI/API restarts and
replica changes.

### OAuth is registered, not issued

`oauth_clients`, `resource_servers`, `scopes`, `client_allowed_scopes`,
`client_redirect_uris`, and `signing_keys` are fully administrable, and
discovery and JWKS are published. Nothing issues a token against them:
`discovery.rs` reports `authorization_endpoint: None` and `token_endpoint: None`
with empty `grant_types_supported`, and the authorization-code tables were
dropped when the Operator model was retired. OAuth here is a registration model
awaiting an issuance path; `openspec/specs/oauth-authorization-code/` still
specifies one.

## Realm identity plane

A Realm is an issuer boundary, not an authentication boundary. There is one
human identity model: an `accounts` row holds global sign-in credentials and
verified identifiers, and a `workspace_users` row holds the person's membership,
profile, and lifecycle in one Workspace. A Realm names that person through a
credential-free `realm_user_subjects` link, which preserves the original `usr_`
identifier so previously emitted audit and protocol references stay meaningful.

Humans therefore authenticate once against their Account; no per-Realm password
login exists. Application access is an explicit `client_user_assignments`
relationship, independent of management authority in both directions. Same-
Workspace composite constraints, route predicates, transaction-time
authorization, optimistic revisions, and append-only audit preserve the trust
boundary. See [`unified-identity-migration.md`](unified-identity-migration.md)
for the migration from the retired Operator and Realm-owned User models.

## Resource sets and administration roles

An administration role is granted over a `workspace_resource_sets` row rather than a single
resource. `workspace_resource_set_bindings` records what the set covers: `selector='exact'` names
one resource, `selector='all'` covers every resource of a kind in the Workspace.

`workspace_user_role_assignments` carries `resource_set_id`, so a User's effective permissions are
their direct assignments applied over each set's resolved resources, unioned with any direct
`workspace_user_management_grants`.

`workspace_group_role_assignments` carries `resource_set_id` too, but no code reads it yet — see
"Known gap" below.

An `all` binding covers resources that do not exist yet. That is what makes a standing "administer
this workspace" grant expressible without re-editing the set as Realms are added — and it means
creating a Realm can widen an existing assignment. The console states this where a kind-wide
selector is chosen rather than leaving it to be discovered.

Three rules bound how far this can be stretched:

- Composing a custom role requires already holding every permission it carries, checked inside the
  mutation transaction against the caller's current authorization revision. Every refusal is
  identical, so it cannot be used to enumerate what authority the caller lacks.
- Editing a set requires role administration at Workspace scope, not over what the set currently
  covers. Otherwise a caller who could edit a partially-controlled set could widen it to reach
  resources they never had authority over.
- The built-in "Entire workspace" set is immutable. Every workspace-scoped assignment resolves
  through it, so rebinding it would silently redefine what all of them grant.

`management_roles.workspace_id` is `NULL` for built-in roles and set for custom ones, with partial
unique indexes so built-in codes stay globally unique while two Workspaces may both define
`billing_admin`.

Platform authority is the one shape that is not set-based:
`workspace_user_role_assignments.platform_scoped` marks it, and the reserved platform Workspace
remains its only source.

Changing a set's bindings, or any assignment, advances `authorization_state.revision`, so contexts
resolved before the change fail closed.

## Workspace Groups

A `workspace_groups` row bundles Workspace Users so a Client can be granted to a
whole team at once. `workspace_group_members` records membership and
`client_group_assignments` records the grant; both are owned by exactly one
Workspace.

Cross-Workspace containment is structural rather than procedural. Both tables
carry composite foreign keys — `(workspace_id, group_id)` and
`(workspace_id, workspace_user_id)` — so a foreign member or a foreign Client
assignment is unrepresentable, the same technique `realm_user_subjects` uses.
Isolation therefore does not depend on every future query remembering a
predicate.

Effective Client access is the union of two paths:

- an active `client_user_assignments` row naming the User, whose recorded
  `realm_subject_id` must still point at an active subject, and
- active membership of an active Group holding an active
  `client_group_assignments` row for that Client.

Membership is present or absent rather than active or revoked: removing a member
deletes the row, so the resolver never carries a status predicate on that table.
Removing a member, disabling a Group, and revoking a Group's assignment each
advance `authorization_state.revision`, so contexts resolved before the change
fail closed instead of retaining access.

Group-derived access has no assignment row to carry a Realm subject, so
`require_active_client_assignment` creates or resolves one inside the authorizing
transaction. It inserts with `ON CONFLICT DO NOTHING` and then re-reads requiring
`status='active'`: the unique constraint on
`(workspace_id, realm_id, workspace_user_id)` makes concurrent first
authorizations converge on one subject, and a subject an administrator disabled
stays disabled rather than being reactivated by Group membership.

### Known gap: Groups confer Client access only

The permission query in `management.rs` reads `workspace_user_role_assignments`
and `workspace_user_management_grants` and joins no Group table, so a Group
cannot currently grant a management permission.

`add-resource-set-authorization` added the `workspace_group_role_assignments`
table for exactly this, but the resolver was never extended: the table appears
only in `20260816000003_add_resource_sets.sql` and has no reads or writes
anywhere in `apps/auth360-api`. `openspec/specs/resource-set-authorization/spec.md`
specifies the behavior, so the spec and the implementation disagree here. The
schema is ready; the resolver is the remaining work.

Access held through a Group is revoked by editing the Group, not the User. A
User may hold both paths at once, so
`GET /v1/workspaces/{id}/clients/{id}/access` returns one entry per path with the
identifier to revoke for each; removing a direct assignment does not remove
access a Group still confers.
