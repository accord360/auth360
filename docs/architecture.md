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
  operations to the API without exposing server credentials.

## Two identity planes, not one

Auth360 has two independent identity planes that are never substituted for
one another:

- **Management plane**: global management Users authenticate to administer
  Tenants and Realms. `users`, `user_identifiers`, `user_credentials`, and
  `user_sessions` hold this identity. In managed mode, `tenant_user_mappings`
  gives one management User authority in zero or more Tenants without
  duplicating their identifier or credential per Tenant; `groups` and
  `group_user_mappings` are Tenant-scoped management Groups.
- **Realm plane**: application Users authenticate to one Realm's OAuth
  Clients. `realm_users`, `realm_user_identifiers`, `realm_user_credentials`,
  and `realm_user_sessions` hold this identity, all Realm-local — the same
  email in two Realms is two unrelated Realm Users with independent
  credentials. `realm_groups` and `realm_group_user_mappings` are Realm-local
  application Groups, used only for Client access and application
  authorization.

Neither plane's identity, session, or permission model is ever visible to the
other. A management User administering a Realm has no application identity in
it; a Realm User has no management authority anywhere. See
[`management-authorization.md`](management-authorization.md) for how each
plane's authorization resolves.

## The Realm is the complete authorization-server boundary

A Realm owns everything an OAuth 2.1 authorization server needs: its issuer,
signing keys, Clients, resource servers and scopes, Realm Users, Realm
Groups, credentials, sessions, hosted login and consent, and token issuance.
Every Realm-owned table carries `realm_id` and every Realm-scoped route and
query filters by it; composite foreign keys (`(realm_id, ...)`) make a
cross-Realm reference structurally unrepresentable rather than merely
checked.

## Standalone and managed modes share one Realm core

```text
Realm core
  Realm administration API, Realm Users and Groups, OAuth protocol and
  hosted login/consent, and the shared Realm administration UI

Standalone mode = management login + exactly one configured Realm + Realm core
Managed mode    = management login + Tenants, mappings, invitations,
                  resource sets + multi-Realm shell + Realm core per Realm
```

`AUTH360_DEPLOYMENT_MODE` selects `standalone` or `managed` and is required;
missing, invalid, or a retired flag (`AUTH360_CONTROL_ENABLED`,
`AUTH360_UNIFIED_IDENTITY_ENABLED`) fails startup rather than exposing a
partially enabled deployment. Standalone Realm administration is served under
`/realm/*`; managed Realm administration is served under
`/tenants/{tenant_id}/realms/{realm_id}/*`. Both bindings call the same Realm
application services (`realm_identity.rs`, `realm_groups.rs`,
`realm_roles.rs`, `client_access.rs`), so standalone and managed behavior
cannot drift into two Realm implementations. See
[`deployment.md`](deployment.md) for the exact environment contract and
[`standalone-idp-deployment`](../openspec/specs/standalone-idp-deployment/spec.md)
for the capability's full requirements.

The Dioxus UI mirrors this: Realm screens
(`apps/auth360-ui/src/features/realm/*`) are self-contained feature modules
that take a resolved `RealmContext { tenant_id: Option<String>, realm_id,
permissions }` rather than deriving standalone-vs-managed branching
themselves. `IdentityShell` mounts them directly for standalone and inside
the Tenant/Realm shell (`features/management/*` plus Tenant/Realm
navigation) for managed — one set of screens, two mount points.

## Bootstrap

`initialize_bootstrap` runs once at API startup. With no
`AUTH360_BOOTSTRAP_ADMIN_IDENTIFIER`/`_PASSWORD_VERIFIER` (or their `_FILE`
variants) configured, it is a no-op — managed mode's normal path is
self-service signup (`POST /signup/start`), which creates a management User,
a Tenant, and an owner `tenant_user_mappings` row in one transaction. When
bootstrap credentials are set, a managed deployment gets a
platform-operator-scoped administrator with no customer Tenant; a standalone
deployment gets an administrator with direct `Realm-administrator` authority
over its one configured Realm — but only if that Realm's row already exists
(`AUTH360_STANDALONE_REALM_SLUG` selects an existing Realm, it does not
create one). Bootstrap is guarded by a singleton `bootstrap_state` row under
`FOR UPDATE`, so concurrent or repeated starts are idempotent and never reset
an established credential.

## Authorization kernel

Management authorization is resource-set scoped: a role is never mapped to a
Tenant User or Tenant Group without naming exactly one resource set, and a
resource set's bindings are either `exact` (one specific Realm, Client,
Group, or the Tenant itself) or `all_of_kind` (every current *and future*
resource of that kind in the Tenant). `tenant_resource_sets.rs`'s
`/resolution` endpoint resolves a set to its concrete coverage — including
whether it silently widens — so both the API's mutation path and the
console's role-assignment preview resolve through the same code
(`management_authorization.rs`). Composing or granting a custom role
requires already holding every permission it would carry, checked inside the
mutation transaction against the caller's current authorization revision, so
escalation is rejected before any row changes and every refusal reads
identically.

Realm-plane authorization is the same shape, one level down: a Realm
application role is composed only from that Realm's own defined permissions
(never a management `ConsolePermission`), mapped directly to Realm Users or
Realm Groups, and resolved as the union of active direct and Group-derived
mappings (`realm_roles.rs::resolve`) — the same function issued access
tokens read from, so a console preview and an issued token cannot disagree.
Client access follows the identical direct/Group-derived split
(`client_access.rs::resolve`), and it reports which Group confers inherited
access so a revoke can target the mapping that actually grants it rather than
a no-op on the User's own (nonexistent) direct mapping. See
[`management-authorization.md`](management-authorization.md) for the full
permission, role, resource-set, and endpoint model.

Every mutation across both planes commits its allowlisted audit event in the
same transaction as the change it describes (`plane_audit.rs`); a rolled-back
mutation leaves neither the change nor its audit evidence. Management
mutations attribute to the management User and Tenant; Realm-plane events
(login, consent, authorization, token issuance) attribute only to the Realm
User and Realm — the two attribution paths never cross.

## OAuth 2.1 / OIDC is issued, not just registered

Each Realm's `/oauth/authorize`, hosted login/consent
(`hosted-login-consent` capability), `/oauth/token`, revocation, and
introspection are live. Authorization requests bind one Realm, an active
Client, an exact registered redirect URI, requested scopes, `state`, and a
mandatory S256 PKCE challenge into a server-controlled interaction; hosted
login and consent authenticate only against that Realm's own Realm Users and
preserve the original request rather than trusting anything the browser
resubmits. Access tokens are short-lived Realm-signed JWTs carrying only
approved Realm, subject, Client, audience, scope, and resolved application
role/permission claims — never a Tenant mapping or a management permission.
Refresh tokens are opaque, rotate on use, and a replayed refresh revokes the
whole token family. Authorization-server metadata activates only after
protocol readiness (an active Realm, a usable signing key, a supported Client
configuration) passes; until then discovery reports the Realm as not ready
to issue rather than advertising endpoints it cannot serve.

## Growing the template

Prefer feature modules over horizontal folders once the API grows. A feature
can own its handlers, service logic, repository, and tests. Put only types
that cross the HTTP boundary in `shared`; database rows and internal
entities should remain server-side. In practice, most request/response
contracts for the identity-plane API are declared locally inside their
owning handler module (e.g. `realm_identity::RealmUserSummary`) rather than
in `packages/shared` — `shared` still holds the smaller, genuinely
cross-cutting pieces: `ConsolePermission`, ID newtypes, `SecretInput`, OAuth
error shapes, and similar transport-safe value types.

`AppState` owns a cloneable SQLx connection pool. Queries stay inside the
API, and migrations are embedded in the binary and applied on startup. Start
with concrete query functions; introduce repository traits only when you
have a real second implementation or need a sharper testing boundary.

The containerized UI is the Dioxus-generated server executable plus its
`public` assets. It does not rely on the API binary to host or render the
frontend. The UI server needs the API only for domain data, just as a native
client needs a remote backend.
