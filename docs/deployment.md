# Containers and deployment

## Images

Both Dockerfiles use the repository root as their build context because both
apps depend on `packages/shared`.

```sh
docker build -f apps/auth360-api/Dockerfile -t auth360-api .
docker build -f apps/auth360-ui/Dockerfile -t auth360-ui .
```

The API image expects `DATABASE_URL` at runtime. Optional settings are `HOST`,
`PORT`, and `RUST_LOG`. Enabling the production control plane additionally
requires the fail-closed operator configuration and staged first-operator
handoff in [`operator-access.md`](operator-access.md).

The UI image contains the Dioxus SSR server executable and its web assets.
`API_URL` is runtime configuration for the UI server:

```sh
docker run --rm -p 3000:3000 \
  -e API_URL=https://api.example.com \
  auth360-ui
```

Web browsers call same-origin Dioxus server functions. Those functions forward
domain operations to `API_URL`, so the API service is not responsible for SSR,
frontend assets, or hydration.

Production UI instances also require `AUTH360_UI_ACCESS_MODE=operator`, the
confidential console Client ID/secret, its exact public callback URL, and the
operator Realm slug. The API requires its vault flag and a separate 32-byte
pending-login encryption key. Complete redacted examples are committed in both
application `.env.example` files.

The console also derives new Realm issuers as `{issuer base}/realms/{slug}`. The
issuer base is `AUTH360_PUBLIC_API_URL` when set and `API_URL` otherwise, and
must be a valid HTTP(S) URL whose host is suitable for durable issuer
identifiers.

When the UI server reaches the API over a private network, these two values
differ and both must be set. The `apps` Compose profile is the reference case:
the UI calls `API_URL=http://api:3001` inside the Compose network but publishes
`AUTH360_PUBLIC_API_URL=http://localhost:3001`, the origin operators and relying
parties actually resolve. Leaving only a private hostname configured makes Realm
creation fail closed — the API rejects a non-HTTPS, non-loopback issuer — rather
than minting an issuer nobody can discover.

## Local stack

```sh
docker compose --profile apps up --build
```

Compose persists development data in the `postgres-data` volume. To stop the
stack without deleting data:

```sh
docker compose down
```

To intentionally remove the development database too:

```sh
docker compose down --volumes
```

## Production notes

- Supply secrets through the deployment platform, never through committed env files.
- Use managed PostgreSQL or back up the database volume.
- Terminate TLS at a load balancer or ingress.
- Point native clients at the public UI server using `SERVER_URL` during their build.
- Keep the domain API private to the UI server when no third-party client needs it.
- Add an explicit, allowlisted CORS policy only if browsers must call the domain API directly.
- Run at least two API replicas only after migrations are safe to execute concurrently.
- Deploy the digest-pinned images produced by the release workflow; see
  [`ci-cd.md`](ci-cd.md) for registry and GitOps configuration.
- Do not enable `AUTH360_LEGACY_BOOTSTRAP_ENABLED`; production startup rejects
  it. Verify normal login and an attributed mutation before irreversibly
  disabling bootstrap, and never use rollback to restore the old bearer.
- Apply the additive Principal identity migration before setting
  `AUTH360_PRINCIPAL_IDENTITY_ENABLED=true`. Supply
  `AUTH360_USER_CREDENTIAL_PEPPER` from secret storage as a distinct 32-byte
  value. To withdraw the capability, disable the flag and preserve all identity
  and audit rows; do not use destructive schema rollback. See
  [`principal-identity.md`](principal-identity.md).
- Enable `AUTH360_USER_AUTHENTICATION_ENABLED` only after the additive Session
  migration is live on every API replica and Principal identity is ready. Keep
  `AUTH360_USER_SESSION_KEY` distinct from every pepper/encryption key, use one
  value across API replicas, and configure `AUTH360_HOSTED_LOGIN_BASE` as the
  trusted public HTTPS `/login` route. Disable the flag to withdraw routes and
  capabilities while preserving Session/audit evidence. See
  [`user-authentication.md`](user-authentication.md).
- Rotate the User Session verifier key as an incident-revocation action: all
  outstanding handles become unusable. Prefer exact or per-User all-Session
  revocation for ordinary response so unaffected Users retain Sessions.
- Keep the console Client credential in deployment secret storage. The browser
  receives only verifier-backed HttpOnly handles; OAuth codes, PKCE material,
  access tokens, and refresh tokens must not enter browser storage, SSR payloads,
  or container logs.
- All UI replicas must use the same confidential Client configuration. All API
  replicas must use the same `AUTH360_CLIENT_SECRET_KEY` and
  `AUTH360_CONSOLE_SESSION_KEY` and share PostgreSQL. Rolling restarts preserve
  established sessions. Rotate the console Client with overlapping credentials;
  drain the short pending-login TTL before replacing the vault encryption key.
