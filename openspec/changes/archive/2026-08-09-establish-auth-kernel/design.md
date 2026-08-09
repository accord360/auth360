## Context

The current repository is a three-crate Rust workspace: an Axum/SQLx API owns
domain behavior and PostgreSQL persistence, a Dioxus application owns UI and a
server-function BFF, and `auth360-shared` owns transport-safe contracts. The
only implemented product slice is Todo management. See `proposal.md` for why the
auth kernel is being introduced and the delta specs for its behavioral
contract.

This change establishes security-sensitive state and public standards metadata
without implementing authentication or token issuance. It therefore needs
strong realm isolation, safe secret/key handling, transactional audit evidence,
and metadata that does not imply the server already supports OAuth/OIDC flows.

## Goals / Non-Goals

**Goals:**

- Fit the auth kernel into the existing workspace without coupling the Dioxus UI
  to the API crate or prematurely splitting deployables.
- Keep protocol parsing, application orchestration, domain invariants, and
  infrastructure adapters independently testable.
- Make cross-realm references structurally difficult and verify them with
  database-backed negative tests.
- Establish interfaces that can later support KMS signing, authorization and
  token endpoints without migrating public control-plane contracts.
- Ensure every security mutation has redacted, transactionally durable audit
  evidence.

**Non-Goals:**

- A login or administration UI, SSR changes, or browser hydration work.
- OAuth authorization, token, revocation, introspection, UserInfo, or usable
  OpenID Provider behavior.
- Production-ready local private-key custody. The local backend is explicitly a
  development/test facility; production signing requires a later KMS/Vault
  adapter.
- A generic repository framework, policy language, microservice split, Redis,
  worker process, or audit export pipeline.

## Decisions

### 1. Extend `auth360-api` as a modular monolith

Add feature modules under the API crate for realms, clients, resources, keys,
discovery, control-plane authentication, and audit. Each feature owns its HTTP
handlers, application service, domain types/invariants, SQLx queries, and focused
tests. Framework and SQL types remain outside invariant-heavy domain code.

The API binary exposes two router branches:

- `/v1/...` for authenticated control-plane operations;
- public, unversioned realm metadata/JWKS routes for the protocol plane.

They share process and database infrastructure but have separate state/services
and middleware stacks so they can be split later without changing contracts.

Only JSON request/response contracts genuinely consumed outside the API move to
`auth360-shared`. Database rows, private-key representations, secret hashes,
repository types, and signing interfaces remain API-private. The UI crate is not
changed in this slice.

Alternative considered: create the many apps/packages from the canonical
long-term repository sketch now. Rejected because the existing architecture
explicitly favors a small number of deployables and no concrete scaling or
isolation need yet justifies the extra dependency and deployment boundaries.

### 2. Resolve realms from trusted route context and configured issuers

Public endpoints resolve the realm from a canonical slug in the route, then load
the configured issuer. Generated metadata is anchored to that issuer and never
to `Host` or forwarded headers supplied by the request. Control routes use an
explicit realm identifier in the resource path and apply it to every query.

For a path-based issuer such as `https://auth.example/realms/acme`, the router
supports the standards-derived locations:

- OAuth AS metadata: `/.well-known/oauth-authorization-server/realms/acme`
- future OIDC discovery: `/realms/acme/.well-known/openid-configuration`
- JWKS: `/realms/acme/jwks.json`

Realm slug and issuer are immutable in this slice after creation. Other security
configuration is updated with `expected_revision`; SQL updates include the
current revision in the predicate and atomically increment it.

Alternative considered: derive a realm from an unverified token claim or request
host. Rejected because both permit attacker-controlled trust-context selection.

### 3. Use opaque typed IDs and redundant realm ownership constraints

Domain and shared contracts use distinct ID newtypes and external text forms
with type prefixes. IDs contain random/time-sortable opaque values and embed no
realm or sensitive information. Every realm-owned table also stores `realm_id`.

Security-sensitive relationships use same-realm composite foreign keys where
practical, backed by unique `(realm_id, id)` constraints. Queries still include
the realm predicate even when IDs are globally unique. Cross-realm lookup errors
are normalized so callers cannot enumerate foreign objects.

Alternative considered: rely only on globally unique IDs plus application
checks. Rejected because an accidental missing predicate would become a tenant
boundary bypass with no database defense.

### 4. Use normalized kernel tables and forward-only migrations

The initial migration set adds normalized tables for:

- realms;
- OAuth clients, redirect URIs, and client credentials;
- resource servers, scopes, and client allowed scopes;
- signing-key metadata and encrypted local-development key payloads;
- append-only audit events/outbox records.

Enum-like security values use constrained text/check constraints initially so
adding a supported method does not require risky PostgreSQL enum rewrites.
Unique constraints enforce issuer, slug, same-realm audience, scope namespace,
redirect, and key-state invariants. Partial unique indexes ensure at most one
active signing key per realm/algorithm and at most one live equivalent mapping.

The migration is additive and preserves Todo tables/routes. Rollback is by
deploying the previous binary while leaving the unused additive schema in place;
shared migrations are never edited or reversed destructively.

### 5. Treat client secrets as split, high-entropy credentials

A generated client secret has a public credential identifier and an independently
random secret component. The public part selects one row; only a versioned,
keyed cryptographic verifier of the secret is stored. Verification uses a
constant-time comparison. The server-wide verification key is supplied through
secret configuration and is never stored in the database or logged.

The creation response is the only response containing the full credential.
Metadata responses contain only ID, status, timestamps, and optional expiry.
Overlapping active credentials permit rotation, and revocation targets one
credential.

Alternative considered: reversible encryption. Rejected because client-secret
verification never needs plaintext recovery. A password-hardening function is
also unnecessary for server-generated high-entropy values and would add token
endpoint denial-of-service cost later; password credentials will use Argon2id in
their own future change.

### 6. Isolate signing behind a narrow backend port

The application layer depends on a signer/key-custody port that can generate a
key, obtain its public JWK, sign bytes in future changes, and destroy or retire
backend material by reference. Domain/key services never accept raw private-key
bytes.

The initial backend supports ES256 only and is enabled solely by an explicit
local-development/test profile. It uses a mature elliptic-curve/JOSE library and
authenticated encryption to store recoverable key material encrypted under a
separately configured development master key. The database stores ciphertext,
nonce/version metadata, public JWK, and an opaque backend reference. Startup
fails if this backend is requested without valid key configuration, and any
non-development profile refuses it. No insecure fallback is permitted.

The key state transition service locks the realm/algorithm key set, activates a
staged key, and moves the prior active key to retiring in one transaction. The
retiring key remains in JWKS until `verify_until`; later cleanup/retirement may
be manual in this slice. `kid` is unique within a realm and stable.

Alternative considered: store a PEM private key in plaintext configuration or
PostgreSQL. Rejected because it makes accidental disclosure and production reuse
too easy. Production KMS/Vault support stays behind the same port.

### 7. Generate metadata from one capability model

Realm configuration plus registered route capabilities produce a single
internal metadata model used by both route handlers and tests. OAuth metadata
initially exposes the exact issuer and `jwks_uri`; it omits authorization/token
endpoints, grants, response types, PKCE methods, and OIDC features until their
implementations are enabled.

OIDC discovery returns not found in this change. This is intentional: a partial
document cannot satisfy the mandatory OpenID Provider discovery contract and
would violate the rule against advertising unimplemented behavior. The route
and model extension point exist for the later OIDC slice.

Metadata/JWKS responses include cache headers and a validator derived from realm
configuration revision plus public-key-set revision. Disabled and unknown realms
use the same not-found shape. An active realm with no publishable key returns a
valid empty JWKS and emits a metric/structured operational event.

Alternative considered: publish placeholder authorization/token endpoints.
Rejected because standards clients would treat advertised endpoints as usable.

### 8. Bootstrap administration is explicit and development-limited

The `/v1` router is disabled unless control-plane authentication is configured.
For this slice, a bootstrap bearer credential supplied through secret
configuration protects all control routes. The stored/configured comparison is
constant-time, authorization headers are redacted before tracing, and responses
use a uniform unauthorized result.

The bootstrap mode is allowed for local development and controlled internal
bootstrapping, but deployment configuration must explicitly opt in. It is not a
substitute for the later privileged admin principal/session model. Documentation
and example configuration label this limitation, and a production profile
cannot silently expose unauthenticated routes.

Alternative considered: leave initial admin routes unauthenticated behind a
network boundary. Rejected because network location is insufficient protection
for trust-root mutations.

### 9. Couple mutations and append-only audit with one transaction

Application services receive a SQLx transaction and write both security state
and an allowlisted audit event/outbox row before commit. Audit insertion failure
fails the mutation. Event fields include realm, operation, safe object IDs,
outcome, timestamp, and request/trace identifiers where available. Secret
values, verifiers, key ciphertext, raw headers, and arbitrary request JSON are
not accepted by the audit metadata type.

The control API exposes no update/delete audit operations. Database privileges
for the runtime should deny changes to committed audit rows when deployment
roles are introduced. A later worker can export outbox/event rows to immutable
storage without changing mutation semantics.

Alternative considered: emit logs after commit. Rejected because crashes or log
pipeline loss could leave a security mutation without durable lineage.

### 10. Map errors deliberately and fail closed

Domain errors map to stable control API codes and HTTP statuses: validation,
unauthorized, not found, conflict/revision conflict, and internal dependency
failure. Public discovery uses not found for unknown/disabled realms. No error
contains database details, verifier data, key backend details, or foreign-realm
existence hints.

Database unavailability prevents reads/mutations and public metadata regeneration;
already cached public documents may remain usable at the edge according to cache
headers. Key-backend unavailability prevents generation and future signing but
does not prevent serving public JWKs already stored in PostgreSQL. Audit failure
prevents mutation commit.

## Risks / Trade-offs

- **[Bootstrap credential is weaker than first-class admin identity]** → Keep the
  control router disabled by default, require explicit secret configuration,
  document the limitation, and replace it before broad production administration.
- **[Development private-key storage may be copied into production]** → Gate it
  by profile, fail closed outside development/test, and expose no automatic
  fallback when a production backend is absent.
- **[Composite realm constraints increase schema/query verbosity]** → Centralize
  typed query inputs and accept the verbosity as defense in depth for a primary
  trust boundary.
- **[Prefixed text IDs use larger indexes than UUID columns]** → Keep identifiers
  bounded and indexed; correctness and type clarity outweigh negligible kernel
  scale cost, and this can be benchmarked before high-volume token tables exist.
- **[Public metadata is intentionally sparse]** → Add conformance fixtures now and
  extend the shared capability model only alongside each implemented protocol
  slice.
- **[Single binary still couples deployment cadence]** → Separate routers and
  service boundaries preserve a future split while avoiding premature distributed
  failure modes.

## Migration Plan

1. Add the new dependencies and typed modules without routing public endpoints.
2. Apply additive auth-kernel and audit migrations; keep existing Todo and health
   behavior operational.
3. Configure the development master key and bootstrap administrator credential
   only in local/example environments.
4. Enable control routes, create a development realm, then generate and activate
   its first ES256 key through the authenticated API.
5. Enable public OAuth metadata and JWKS routes after integration tests confirm
   issuer anchoring, realm isolation, and publication overlap.
6. Update architecture, development, example configuration, standards manifest,
   and threat-model documentation with the exact implemented surface and
   explicit non-conformance/non-production limitations.

Rollback deploys the previous binary and disables the new routes/configuration.
The additive tables remain in place for forward recovery; no migration or audit
history is deleted. If public metadata has already been consumed, keep the
issuer reserved and do not reuse it for another trust domain.
