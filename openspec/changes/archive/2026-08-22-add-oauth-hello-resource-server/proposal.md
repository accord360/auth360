## Why

OAuth behavior is currently exercised primarily through Auth360's internal router tests. A
minimal, separately compiled Rust resource server gives developers a concrete relying party to
run against a Realm and proves that issued access tokens work outside the Auth360 process.

## What Changes

- Add `apps/examples/basic-example`, a standalone Rust/Axum resource-server example.
- Expose exactly one application route: `GET /hello/:name`, returning `Hello, {name}` only for a
  valid Auth360 OAuth access token.
- Verify ES256 tokens locally against the configured Realm JWKS, including algorithm, key id,
  signature, issuer, audience, and expiration checks; support an optional required scope.
- Document local configuration and the authorization-code exchange needed to call the example.

## Capabilities

### New Capabilities

- `oauth-resource-server-example`: A minimal Rust relying party that demonstrates safe local
  validation of Auth360 OAuth access tokens.

### Modified Capabilities

- None.

## Impact

- Adds a Cargo workspace member under `apps/examples/basic-example` and uses existing Rust
  runtime dependencies for Axum, HTTP, JSON, base64url, and ES256 verification.
- Adds no Auth360 API routes, database schema, persistent data, or shared transport contracts.
- The example is deliberately not production infrastructure: it fetches JWKS per request for
  transparency, while production applications should cache keys and use HTTPS.
