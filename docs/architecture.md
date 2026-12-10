> Historical Realm references below describe retired applications. For maintained setup, use the root README and current app guides; paths to retired apps are records, not runnable instructions.

# Architecture

The new Auth360 platform runs from `apps/auth360-api` and `apps/auth360-ui`.
Its [runtime guide](../infra/platform/README.md) documents the shared PostgreSQL
schemas, dedicated Customer Identity issuer, five workspace roles, trusted worker
and unified root Compose reset. Its [API inventory](platform-api.md) is independent
of both product and legacy contracts. The detailed Realm-based material below
continues to describe `apps/auth360-api-old` and `apps/auth360-web-old` unless
explicitly marked as a platform section.

Customer Identity passkeys use shared `identity-core-domain` ceremony/evidence
values, `identity-core-application` orchestration and a maintained WebAuthn adapter.
Customer libraries own scoped PostgreSQL state, email/code recovery and policy;
`customer-identity-api` composes custody/RP configuration and
`customer-identity-ui` retains grants in its server/BFF boundary. Only public
options and transient authenticator responses reach the isolated non-hydrated
browser controller. Product administrator and platform/workforce sessions are
independent. See [passkey boundaries](customer-passkeys.md).

## Historical Realm application architecture

The former Realm application had two deployables: a Rust/Axum domain API and a TanStack Start
React/TypeScript SSR web server. PostgreSQL is the supporting datastore.
The [API README](../apps/auth360-api-old/README.md),
[web README](../apps/auth360-web-old/README.md) and
[contract package README](../packages/api-client/README.md) contain focused
setup, ownership and verification instructions.

See [API entity relationships](entity-relationships.md) for diagrams of the
objects, their mapping tables and cardinalities.

```text
browser -> apps/auth360-web-old (Node SSR/BFF) -> apps/auth360-api-old -> PostgreSQL
API-owned DTO annotations -> OpenAPI -> packages/api-client -> typed Start functions
```

## Dependency rules

- The API owns cross-cutting Rust contracts and value types in `src/contracts`,
  grouped by errors, secrets, permissions, Realm settings, OAuth/discovery and
  onboarding. The separate `packages/identity-core` crates provide shared domain
  values and application use cases, but are not yet integrated with this API.
- The API owns HTTP/domain rules, persistence and forward-only migrations.
- The web app owns presentation, SSR/hydration and a server-only BFF. It imports
  generated TypeScript contracts, never the API crate or database code.
- Handler-local DTOs stay local. Utoipa exports deterministic OpenAPI for all
  mounted managed/standalone operations without a running database.
- Start functions validate input with Zod and forward typed calls using private
  `API_URL`. The API remains the identity and authorization authority.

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

The Start UI shares `apps/auth360-web-old/src/features/realm/*` across thin routes
under `/realm/:realm_id` and `/tenants/:tenant_id/realms/:realm_id`. Server loaders
resolve trusted context and permission evidence. The console shell keeps
Management navigation separate from Realm resources, Clients, Users, Groups and
roles. Router/QueryClient instances are request-scoped; context changes unmount
old forms and transient values, cancel queries, clear caches and navigate to a
fresh server-resolved context.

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
application Role bundles Resource Server scope IDs from the same Realm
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
approved Realm, subject, Client, audience and qualified scope claims, plus
`authz_model: "resource_scopes_v1"` — never a Tenant mapping or management
authority. Roles establish User entitlements; Client scope grants and consent
constrain delegation. The separate Application Permissions catalog and token
`roles`/`permissions` claims are retired. Resource Server slugs and local scope
names are immutable; OAuth names use `<resource-slug>:<local-name>`. Existing
databases require the [reviewed scope cutover](migrations/scope-entitlements.md)
before issuance readiness, with explicit mappings and fresh consent.
Refresh tokens are opaque, rotate on use, and a replayed refresh revokes the
whole token family. Authorization-server metadata activates only after
protocol readiness (an active Realm, a usable signing key, a supported Client
configuration) passes; until then discovery reports the Realm as not ready
to issue rather than advertising endpoints it cannot serve.

## Growing the template

Prefer feature modules over horizontal folders once the API grows. A feature
can own its handlers, domain logic, SQLx queries, and tests. Most request/response
contracts stay in their owning handler module (e.g.
`realm_identity::RealmUserSummary`). Cross-cutting definitions live in the API's
`src/contracts` modules: permission vocabularies and built-in roles, redacted
`SecretInput`, error envelopes, Realm security defaults, OAuth/discovery wire
types and safe onboarding projections. Database rows and internal entities stay
in their owning API features. The web boundary is OpenAPI and generated
TypeScript; no frontend package imports Rust implementation code.

`AppState` owns a cloneable SQLx connection pool. Queries stay inside the
API, and migrations are embedded in the binary and applied on startup. Start
with concrete query functions; introduce repository traits only when you
have a real second implementation or need a sharper testing boundary.

The UI container runs Node with Start's production `.output` server/assets,
independently of the API binary. Its build needs no Rust/WASM frontend tooling.
It validates runtime mode, API URL, trusted public origin and secure-cookie
configuration. Liveness/readiness, bounded upstream calls, request correlation
and graceful shutdown are covered by the production runtime checks.

## Operational projections and notification delivery

`console_operations.rs` owns permission-filtered overview, audit, session and inbox
DTOs and queries. It uses the existing management/Realm authority resolvers in
both deployment modes. Account sessions remain owner-only. Realm session
revocation serializes with OAuth issuance and commits refresh-family invalidation,
audit and notification-outbox effects in the same transaction.

An additive audit insert trigger writes event IDs to the notification outbox.
Bounded on-demand delivery locks pending rows with `SKIP LOCKED`, resolves current
recipients, and deduplicates by recipient/source. Inbox reads recheck source access
before including records in lists, counts or read mutations. Setup notices reconcile
current protocol readiness. The Start BFF consumes generated contracts; SSR includes
initial summaries and unread metadata, with visible-console polling every 30 seconds.
See [console operations](console-operations.md) for the runtime contract and rollout.

## Identity lifecycle integrity

OAuth session references bind Realm and User; refresh successors bind Realm and
family, and issued token references preserve key/subject context. Session and User
lifecycle mutations serialize with issuance and invalidate refresh families in the
same transaction. Online introspection and UserInfo recheck current authority.
Offline JWT verification observes revocation at expiry.

`lifecycle.rs` owns a disabled-by-default cleanup worker and operator-only progress
metadata. Advisory locking, bounded transactions and whole-family retention preserve
live authorization, replay evidence, audit and migration provenance. See the
[lifecycle runbook](runbooks/identity-lifecycle.md).

## Production custody boundary

The API owns an asynchronous KeyBackend and internal SecretStore. AWS KMS keeps
ES256 signing private keys outside the database and wraps per-version AES-GCM data
keys for recoverable external credentials. Immutable ownership and purpose are
authenticated context. Administrative API responses and SSR loaders expose metadata
only; credential entry uses native documents. See [production custody](production-custody.md).

## Upstream federation

The `federation` API modules share OIDC verification but keep providers, external
identities, transactions and session evidence in separate management/Realm tables.
Current method evidence drives session validation, discovery readiness and all
online Realm token operations. Provider disable and unlink invalidate sessions
transactionally. Native Start forms handle account linking and optional password
enrollment; Realm reminder recipients never cross into management notifications.
See [federated authentication](federated-authentication.md) for the exact boundaries.

## Independent customer identity API

The [customer identity API](../apps/customer-identity-api/README.md) implements
independent product administration, directory-local customers, organizations,
groups/roles/client access, OAuth/OIDC and external identity linking. Its Rust
libraries use inward dependencies: domain policy, focused application ports,
infrastructure adapters, and a thin executable composition root. Domain/application
import no HTTP, SQL or telemetry dependencies. Shared authentication mechanisms
and method-aware evidence live in identity-core.

Every owned table carries database-maintained timestamps. Security mutations and
scoped audits commit together. Explicit custody, encrypted SMTP outboxes, bounded
workers and readiness are independent of platform/workforce services. The hosted
production UI remains a separate application; a native-form fixture verifies its
integration contract. Existing platform runtime code and migrations are unchanged.
See the [library guide](../packages/customer-identity/README.md) for checks and
[operation inventory](customer-identity-api.md) for the implemented boundary.


## Independent customer identity UI

`apps/customer-identity-ui` is the customer product's independent SSR deployable.
Administrator and directory-customer areas share presentation but use separate sealed
session cookies and API authorization contexts. Its generated client comes from
`packages/customer-identity/customer-identity-api-client`; it imports neither Rust nor the legacy web app.
Native credential, proof, consent and external callback routes run only on the UI server.
See the [customer UI guide](../apps/customer-identity-ui/README.md) for deployment and checks.

### Customer provider authorization boundary

Customer Identity brokers provider-defined permissions to authenticated confidential backends.
The product adapters own app/customer grants and transactional audit; shared identity-core owns
scope-set policy and renewable encrypted custody. Provider API tools execute in the consuming
application. No connector action resource or permission alias is generated. First-party API scope
resolution remains independent. See [provider authorization](customer-provider-authorization.md)
for custody, revocation and migration details.

## Customer Connected app configuration hierarchy

Customer Identity stores directory-owned Connected app parents in
`customer_connected_apps`. OAuth credential configurations remain in
`customer_connector_registrations`, with an immutable `connected_app_id` relationship
enforced by a composite directory/parent/adapter-kind foreign key. The parent is a
catalog/configuration entity, not a customer identity or grant. Protocol adapters
and local artwork remain code-backed; the UI reads app entities and configuration
counts from authorized API projections. Existing customer connections, custody,
agent bindings and approvals continue to reference the unchanged configuration ID.
System/workload-owned provider authorization is outside this customer-delegated model.

### Independent transactional email handoff

Customer Identity and platform invitation outboxes can select the shared Relay360 API client in `identity-core-adapters::relay_mail`. Products retain their encrypted queues, templates and Auth360 link authority. Relay360 validates a tenant-scoped service key and independently persists/dispatches without Auth360 or dashboard callbacks. SMTP is retained as an explicit transport. See [mail ownership and configuration](relay360-mail.md).
