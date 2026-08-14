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
collections cover realms, Users, clients, resource servers, signing keys, and
audit events; public developer views cover metadata and JWKS. Realm Users use
the separate Principal identity plane documented in
[`principal-identity.md`](principal-identity.md). Realm User password
authentication and application Sessions are a separate, capability-gated plane
documented in [`user-authentication.md`](user-authentication.md). OAuth/OIDC,
authorization-policy, and agent domains remain visibly unavailable. Production
console login is now a complete BFF slice: the browser holds only opaque
pending-login and console-session cookies, while the API owns encrypted pending
PKCE, verifier-only session records, operator Session binding, and request-local
management-token issuance. See `docs/admin-console.md` for the readiness and
query matrix.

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

The API hosts the authorization-platform kernel as three separate router
surfaces in the same modular-monolith process:

```text
operator/BFF ── opaque management token ──► /v1 control routes ──► PostgreSQL
console BFF ── Authorization Code + PKCE ─► Realm OAuth routes ──► PostgreSQL
browser ── opaque HttpOnly handle ─► console BFF ── Client auth + handle ─► API vault
standards client ─────────────────────────► metadata/JWKS routes ──► PostgreSQL
initializer ── one-time bootstrap bearer ► initialization route ─► PostgreSQL
```

Feature modules in `auth360-api` own realm, OAuth client, resource/scope,
signing-key, discovery, and audit behavior. Database rows, credential verifiers,
encrypted development key material, and signing interfaces remain API-private.
Only transport-safe administration contracts are shared.

A realm is the trust boundary. Realm-owned queries include realm context, and
security relationships also use same-realm database foreign keys. Control
mutations and their allowlisted audit events commit in one transaction.

Control, OAuth protocol, initialization, and public-discovery routers have
distinct middleware so they can be deployed separately later. Management
handlers resolve explicit platform/Realm permissions and repeat authorization
inside mutation transactions. Public metadata derives from configured issuers,
never request host headers, and advertises only implemented behavior. Operator
access uses opaque verifier-backed tokens, so it does not depend on the local
ES256 signing backend. That signing backend remains development/test-only for
other protocol work. See [`operator-access.md`](operator-access.md) for the
session, role, bootstrap, and endpoint-permission model.

The session vault lives in PostgreSQL rather than UI-process memory. Every UI
replica authenticates as the same registered confidential console Client and
resolves a cookie handle through the API. API replicas must share the same
verifier and vault-encryption keys. Established browser sessions survive UI/API
restarts and replica changes; no OAuth token plaintext is stored in the UI
process or browser.

## Realm identity plane

Realm-owned application subjects do not reuse control-plane Operators. The
canonical `principals` table owns immutable Realm and kind plus lifecycle and
revision; the `users` subtype owns human profile data, while identifiers and
password credentials have independent lifecycle tables. The User ID is the
Principal ID. Same-Realm constraints, route predicates, transaction-time
authorization, optimistic revisions, and append-only audit preserve the trust
boundary. See [`principal-identity.md`](principal-identity.md) for the schema,
API, permissions, console, rollout, and explicit protocol non-goals.

## Realm User authentication plane

Realm User authentication does not reuse Operator, Operator Session, or console
vault persistence. The API owns opaque, single-use authentication interactions,
Argon2id password verification, verifier-only `uss_` Session records, live Realm/
Principal/credential revalidation, idle and absolute expiry, and audit. The
Dioxus hosted-login route presents API-trusted Realm data and stores the rotated
Session handle only in an HttpOnly/SameSite browser cookie. No OAuth code, token,
ID token, UserInfo response, or refresh token is issued by this capability.
