# Customer identity UI

One independent TanStack Start SSR application contains product administrator screens,
directory-scoped customer accounts/organizations, and native hosted authentication.
It calls the customer identity API through a server-only generated client and never
accesses PostgreSQL. It does not require Auth360 platform or workforce services.

## Run locally

From the repository root:

```sh
vp install --frozen-lockfile
cp apps/customer-identity-ui/.env.example apps/customer-identity-ui/.env
# Fill in a persistent random 32-byte base64url session key and the actual origins.
# Export these settings into your shell; development startup does not load .env automatically.
vp run --filter @auth360/customer-identity-ui dev
```

Use `http://localhost:3012/admin/login` for administration and
`/identity-directories/<directory-id>/login` for customers. A bootstrap administrator
must rotate their initial password. The landing page deliberately does not enumerate
customer directories. Signup, invitations and recovery require the API's configured SMTP.

`API_URL` is the private runtime API address. `CUSTOMER_UI_PUBLIC_ORIGIN` is the canonical
browser origin; set the API's `CUSTOMER_AUTH_UI_ORIGIN` to exactly the same origin.
The API issuer/public origin remains unchanged. Native external callbacks use
`<UI origin>/v1/identity-directories/<directory-id>/auth/external/<provider-id>/callback`;
register that additional URI at the provider before enabling the UI flow.
Omitted callback mode preserves existing direct API clients.

## Docker

```sh
docker compose --env-file apps/customer-identity-api/.env \
  -f infra/customer/compose.yml --profile customer --profile customer-ui \
  up --build -d
```

The UI uses its own ignored `.env` (override with `CUSTOMER_UI_ENV_FILE`). The API
and database use their existing independent configuration. Published UI port defaults
to loopback `3012`; override with `CUSTOMER_UI_HOST_PORT`. API-only startup remains
`--profile customer`. Never remove the database volume to upgrade the UI.

Production needs HTTPS public origins and a trusted TLS reverse proxy. Keep the
internal API and PostgreSQL network private. The API also needs its public OAuth/OIDC
address. Keep session keys and API secrets out of build arguments and frontend variables.

## Runtime settings

| Setting | Contract |
| --- | --- |
| `API_URL` | Required HTTP(S) origin, server-only internal API address |
| `CUSTOMER_UI_PUBLIC_ORIGIN` | Required canonical HTTPS origin; explicit local mode permits loopback HTTP |
| `CUSTOMER_UI_ENVIRONMENT` | `local` enables loopback HTTP; other values retain production security |
| `CUSTOMER_UI_SESSION_KEYS` | Required comma-separated unpadded base64url 32-byte keys, current first, at most three |
| `CUSTOMER_UI_SESSION_KEYS_FILE` | Alternative file source; cannot coexist with direct key setting |
| `CUSTOMER_UI_TELEMETRY_ENABLED` | Optional `true` or `false`, default false |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | Required full HTTP(S) `/v1/traces` endpoint when telemetry is enabled |
| `HOST`, `PORT` | Runtime listener; image defaults `0.0.0.0:3012` |

All replicas share the keyring. Old keys should be removed after the maximum session
lifetime (one hour) during rotation. At most four directory sessions are retained in
one browser; sign out of an unused directory before opening another. Administrator
cookies are separate. API revocation and current policy remain authoritative.

`/health/live` checks the process; `/health/ready` makes a bounded API readiness request.
The image validates configuration before opening its listener and drains requests on
termination. Traces use OTLP HTTP JSON with bounded in-memory export and no request
queries, credentials or PII. Collector failure drops telemetry without changing auth.
For customer Compose Jaeger use `http://customer-jaeger:4318/v1/traces` and enable the
`customer-observability` profile. Jaeger is not durable audit storage.

## Ownership and checks

Routes are thin. `features/admin`, `features/customer`, and `features/hosted` own
presentation; `server` owns authentication, CSRF, runtime settings and API calls.
Sensitive pages are non-hydrated server-rendered React documents. Shared visual
components never import server credentials. API-owned field contracts and the closed
operation dispatcher are generated with `python3 scripts/customer-ui-catalog.py`.
After API changes run customer contract generation first, then regenerate this catalog.

```sh
vp run customer-contracts:generate
python3 scripts/customer-ui-catalog.py
vp run --filter @auth360/customer-identity-ui typecheck
vp test run --project customer-ui
vp run --filter @auth360/customer-identity-ui build
cargo build -p customer-identity-api-server --bin customer-identity-api
uv run scripts/customer-ui-smoke.py
```

The browser harness uses production-built UI, disposable randomly named PostgreSQL
databases, SMTP sink, a controlled ES256 OIDC provider and an independent validating RP.
It defaults to local `auth360-postgres-1`/5432; override `CUSTOMER_TEST_POSTGRES_CONTAINER`
and `CUSTOMER_TEST_POSTGRES_PORT` together. It never drops customer deployment data.
See [shared validation guidance](../../.agents/skills/validate-fullstack-project/SKILL.md).

## Rollout and rollback

Deploy the compatible API first, then configure matching UI/API trusted origins and
register the hosted callback at each enabled external provider. Build and start the UI
profile and verify both health endpoints, administrator login and a directory login.
Keep SMTP configured for invitations, verification and recovery; readiness alone does
not prove mail delivery. Existing direct API federation clients retain their callback.

Retain the previous UI image tag and keyring. Roll back by selecting that image and
recreating only `customer-ui`; preserve the customer database volume and API issuer.
If removing hosted UI entirely, restore the previous `CUSTOMER_AUTH_UI_ORIGIN` and
provider registrations as part of the same rollout. In-flight hosted transactions
are short-lived and fail closed if their trusted callback changes.

For trace verification with an existing local Jaeger:

```sh
CUSTOMER_UI_TEST_TRACE_ENDPOINT=http://127.0.0.1:4318/v1/traces \
CUSTOMER_UI_TEST_JAEGER_URL=http://127.0.0.1:16686 \
uv run scripts/customer-ui-smoke.py
```

The harness also checks a fresh UI process accepts an existing sealed session,
collector outage, API outage/recovery, missing production keys, and sensitive-value
absence from logs and browser assets. External provider interoperability is verified
with the controlled OIDC fixture; tenant-specific vendor configuration still needs
an operator smoke test before production rollout.
