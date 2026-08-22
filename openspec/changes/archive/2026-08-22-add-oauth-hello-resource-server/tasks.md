## 1. Workspace Example

- [x] 1.1 Add `apps/examples/basic-example` as an independently compiled Cargo workspace member and verify `cargo check --locked -p auth360-hello-resource-server` succeeds.
- [x] 1.2 Add explicit example configuration and a README covering the issuer, JWKS URL, audience, optional required scope, authorization-code exchange, and hello request; verify no Auth360 credential or token is committed.

## 2. Protected Hello API

- [x] 2.1 Implement the single `GET /hello/:name` Axum route and verify a validated request returns plain `Hello, {name}`.
- [x] 2.2 Parse Bearer authentication and compact JWT segments defensively, rejecting missing, malformed, unsigned, or unsupported-algorithm tokens; verify focused unit tests cover each bounded failure shape.
- [x] 2.3 Fetch configured Realm JWKS and verify ES256 signing key, signature, issuer, audience, and expiration locally before invoking the hello handler; verify invalid key, signature, issuer, audience, and expiry tests reject access.
- [x] 2.4 Enforce the optional configured required scope and verify a valid token without that scope is denied while a token with it is accepted.

## 3. Validation

- [x] 3.1 Run `cargo fmt --all --check` and `cargo clippy --locked -p auth360-hello-resource-server --all-targets -- -D warnings`.
- [x] 3.2 Run `cargo test --locked -p auth360-hello-resource-server` and document the local end-to-end OAuth prerequisite.
- [x] 3.3 Add a development-only, direct-database fixture utility for the disposable `hello-e2e` Realm; use it to exchange a code at the running Auth360 token endpoint and call `/hello/Ada` successfully. The utility must not create a token-minting HTTP route and must warn against shared or production use.
