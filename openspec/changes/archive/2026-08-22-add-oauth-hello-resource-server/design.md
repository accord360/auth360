## Context

See [proposal.md](proposal.md). Auth360 emits ES256 JWT access tokens and publishes Realm JWKS,
but the current coverage is primarily inside the Auth360 API process. The fixture must remain an
independent workspace binary so it exercises the public OAuth and JWKS boundary.

## Goals / Non-Goals

**Goals:**

- Provide one small Axum binary at `apps/examples/basic-example`.
- Verify access tokens locally before invoking the one application handler.
- Keep configuration explicit and avoid any database, Auth360 crate, or UI dependency.

**Non-Goals:**

- It is not an OAuth client, token introspection service, production JWKS-cache implementation,
  or a general authorization middleware crate.
- It does not add application-specific roles, persistence, additional endpoints, or changes to
  Auth360 token issuance.

## Decisions

### Fetch and verify JWKS locally

The example fetches configured JWKS at request time, selects the matching `kid`, and verifies the
compact JWT's ES256 signature over the original header/payload. It subsequently checks issuer,
audience, expiration, and optional scope.

This demonstrates the relying-party trust model and catches mistakes that an introspection call or
an unverified JSON decode would hide. Per-request fetching is intentionally simple and makes key
rotation immediately visible. A cached key set with HTTP cache semantics was rejected because it
would obscure the core integration example.

### Reuse workspace primitives rather than an Auth360 dependency

The crate uses Axum, reqwest, base64url parsing, serde, and ring from workspace dependencies. It
does not import `auth360-api` or `shared`, preserving a genuine external-client boundary. A JWT
framework dependency was rejected for this small fixture because the explicit algorithm and JWK
checks are part of the behavior the example is meant to make understandable.

### Keep the application surface to one route

`GET /hello/:name` validates a Bearer token and returns text. There are no diagnostics or
unprotected helper routes, so a failed validation cannot accidentally disclose protected output.

## Risks / Trade-offs

- [JWKS fetch availability affects each request] → map fetch failures to service-unavailable;
  production applications should cache by the Realm key-set revision and honor cache headers.
- [Example configuration could point at an insecure endpoint] → documentation uses local HTTP
  only for development and calls out HTTPS for deployed issuer and JWKS URLs.
- [Manually implemented JWT validation can drift] → focused tests cover parsing and the example
  remains constrained to Auth360's documented ES256/JWKS format.

## Migration Plan

Add the workspace member and README without modifying existing services. Remove the example by
deleting its workspace member and directory; it stores no data and has no runtime migration.
