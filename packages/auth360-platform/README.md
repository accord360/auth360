# Auth360 platform packages

- `auth360-platform-domain`: five workspace roles and lifecycle rules.
- `auth360-platform-application`: authorization use-case boundary.
- `auth360-platform-adapters`: platform-only PostgreSQL migrations, OIDC/session
  adapters, BFF HTTP contracts, workspace/invitation operations, durable jobs and
  the trusted local Compose provisioner.

The domain imports no transport or persistence. Adapters reuse identity-core
cryptography without importing Customer Identity storage. Applications compose
these packages in [auth360-api](../../apps/auth360-api/README.md).

Run `cargo test --locked -p auth360-platform-domain` and the adapter PostgreSQL
checks documented in the API README. The generated transport contract lives in
`packages/auth360-platform-api-client`.
