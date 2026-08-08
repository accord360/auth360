## Why

The repository currently contains only the Todo example and has no identity or
authorization trust kernel. Establishing realm isolation, registered OAuth
clients and resources, and trustworthy signing-key publication is the smallest
secure foundation on which later OAuth, OIDC, human identity, and agent
delegation flows can be built.

## What Changes

- Introduce realms as independent logical authorization-server trust boundaries
  with unique issuers, lifecycle state, and versioned security configuration.
- Add control-plane operations for registering public and confidential OAuth
  clients, exact redirect URIs, allowed grants, and rotatable hashed client
  secrets.
- Add resource-server, scope, and client-to-scope registration so later token
  issuance has an explicit audience and permission catalog.
- Introduce an abstract signing service, a development-only local ES256 backend,
  and signing-key lifecycle metadata suitable for a future KMS/Vault backend.
- Publish realm-specific OAuth authorization-server metadata, OIDC discovery
  metadata, and JWKS containing only the capabilities and verification keys the
  realm currently supports.
- Add PostgreSQL constraints and integration tests that enforce realm isolation,
  issuer uniqueness, exact redirect matching, secret hashing, algorithm
  allowlisting, and safe JWKS overlap during key rotation.
- Replace the Todo example only where it conflicts with the new control and
  protocol surfaces; removing all example UI behavior is not required by this
  change.
- Explicit non-goals are user authentication, sessions, authorization codes,
  token issuance, refresh tokens, consent, agent identity/delegation, production
  KMS integration, a complete administration UI, and claiming OAuth/OIDC
  conformance before those protocol flows exist.

## Capabilities

### New Capabilities

- `realm-management`: Create, inspect, and update isolated authorization-server
  realms with unique issuers and revisioned security settings.
- `oauth-client-management`: Register and manage OAuth clients, exact redirect
  URIs, allowed grants, and rotatable client authentication credentials.
- `resource-scope-management`: Register protected resource audiences and scopes,
  and constrain which scopes each client may request.
- `signing-key-management`: Manage per-realm ES256 signing-key lifecycle and
  verification-key overlap without exposing private material.
- `authorization-server-discovery`: Publish realm-specific OAuth/OIDC metadata
  and JWKS that accurately advertise the implemented auth-kernel surface.
- `security-audit`: Record every auth-kernel mutation as an append-only,
  redacted audit event committed atomically with the security state change.

### Modified Capabilities

None.

## Impact

- **Runtime boundaries:** `apps/auth360-api` gains the security domain modules,
  control-plane routes, public discovery routes, SQLx persistence, and migrations.
  `packages/shared` gains only serialized control-plane request/response types
  needed by API consumers. No API-crate dependency is introduced into the UI.
- **Public contracts:** New versioned control-plane endpoints under `/v1` and
  unversioned, realm-specific standards endpoints are added. Existing health and
  Todo endpoints remain compatible unless a later approved change removes them.
- **Database:** Forward-only PostgreSQL migrations add realm, client, redirect,
  credential, resource, scope, client-scope, signing-key metadata, and audit
  outbox tables with explicit realm-integrity constraints.
- **Dependencies and configuration:** Mature JOSE/elliptic-curve, secret-hashing,
  and secret-handling libraries will be selected during implementation review.
  Development key encryption/configuration must be explicit and must never be
  treated as production-safe. Production signing remains blocked until a
  KMS/Vault backend is implemented.
- **Deployment and rollout:** The API remains a modular monolith backed by
  PostgreSQL. Schema migrations must be applied before enabling the new routes.
  Discovery responses may be cached, but durable security state remains in
  PostgreSQL.
- **Risk:** Realm routing, redirect URI comparison, credential storage, signing
  algorithms, and JWKS rotation are security-critical. The implementation must
  fail closed for ambiguous realm/client inputs and must not advertise
  unimplemented OAuth/OIDC capabilities.
