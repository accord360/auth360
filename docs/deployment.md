# Containers and deployment

## Images

Both Dockerfiles use the repository root as their build context because both
apps depend on `packages/shared`.

```sh
docker build -f apps/auth360-api/Dockerfile -t auth360-api .
docker build -f apps/auth360-ui/Dockerfile -t auth360-ui .
```

The API image expects `DATABASE_URL` and `AUTH360_DEPLOYMENT_MODE` at runtime.
The mode is either `standalone` or `managed`; the retired
`AUTH360_CONTROL_ENABLED` and `AUTH360_UNIFIED_IDENTITY_ENABLED` flags are
rejected. Optional settings are `HOST`, `PORT`, and `RUST_LOG`. Both modes
require their fail-closed key material — `AUTH360_CLIENT_SECRET_KEY`,
`AUTH360_ACCOUNT_CREDENTIAL_PEPPER`, and `AUTH360_ACCOUNT_SESSION_KEY`, each a
distinct unpadded base64url 32-byte value. Startup refuses a partial
configuration. See
[`management-authorization.md`](management-authorization.md).

Standalone mode additionally requires `AUTH360_STANDALONE_REALM_SLUG`, which
selects the active Realm that its administrator manages. Managed mode rejects
that setting rather than silently treating it as a second configuration path.

On a fresh database, provide both `AUTH360_BOOTSTRAP_ADMIN_IDENTIFIER` and
`AUTH360_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER`, or their respective mutually
exclusive `_FILE` variants. The password input is an externally generated
Argon2id verifier, not plaintext; mounted secret files are preferred. Auth360
rejects partial inputs or direct-and-file conflicts, and redacts both values
from configuration output.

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

Production UI instances also require `AUTH360_UI_ACCESS_MODE=management` and
`AUTH360_UI_SECURE_COOKIES=true`. All API replicas must share the same
`AUTH360_ACCOUNT_SESSION_KEY` and `AUTH360_CLIENT_SECRET_KEY`, or a session
handle issued by one replica will not resolve on another. Complete redacted
examples are committed in both application `.env.example` files.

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
- Human identity is selected through `AUTH360_DEPLOYMENT_MODE`. `/ready` fails
  closed until the cutover migrations report complete. Supply
  `AUTH360_ACCOUNT_CREDENTIAL_PEPPER`
  and `AUTH360_ACCOUNT_SESSION_KEY` from secret storage as distinct 32-byte
  values, using one value for each across API replicas. See
  [`unified-identity-migration.md`](unified-identity-migration.md).
- Rotate the Account Session verifier key as an incident-revocation action: all
  outstanding handles become unusable. Prefer exact or per-Account session
  revocation for ordinary response so unaffected Accounts retain sessions.
- The browser receives only a verifier-backed `HttpOnly` session handle. Handles,
  credential verifiers, and Client secrets must not enter browser storage, SSR
  payloads, or container logs.
- All API replicas must use the same `AUTH360_CLIENT_SECRET_KEY` and
  `AUTH360_ACCOUNT_SESSION_KEY` and share PostgreSQL. Rolling restarts preserve
  established sessions.
- Rotating `AUTH360_ACCOUNT_CREDENTIAL_PEPPER` invalidates every stored password
  verifier and requires a planned credential-reprovisioning path. It is not an
  online recovery action.
