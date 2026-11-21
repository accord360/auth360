# Containers and deployment

The new Auth360 platform runs from `apps/auth360-api` and `apps/auth360-ui`.
Its [runtime guide](../infra/platform/README.md) documents the shared PostgreSQL
schemas, dedicated Customer Identity issuer, five workspace roles, trusted worker
and unified root Compose reset. Its [API inventory](platform-api.md) is independent
of both product and legacy contracts. The detailed Realm-based material below
continues to describe `apps/auth360-api-old` and `apps/auth360-web-old` unless
explicitly marked as a platform section.

The [API](../apps/auth360-api-old/README.md) and
[web](../apps/auth360-web-old/README.md) READMEs describe each deployable. This guide
owns environment, bootstrap, readiness and deployment procedures; see the
[docs index](README.md) for other operational references.

## Images

Use the repository root as the build context. The Start SSR image is independent
of Rust/WASM frontend tooling; the Dioxus image remains a rollback artifact
during the migration window.

```sh
docker build -f apps/auth360-api-old/Dockerfile -t auth360-api-old .
docker build -f apps/auth360-web-old/Dockerfile -t auth360-web .
```

The current Compose profiles are described under Local stack below. Standalone
runtime mode remains supported by the API, but the root Compose file no longer
includes standalone or test services. See the
[migration runbook](migrations/ui-migration.md#transition-deployment-configuration)
for exact runtime configuration, bootstrap/readiness requirements, TLS/origin
handling, graceful shutdown, request correlation, and the release/rollback gate.
The local TLS/image rehearsal is `python3 scripts/web-runtime-checks.py` after
building `auth360-web-migration-check` from the Start Dockerfile.

## Deployment modes

`AUTH360_DEPLOYMENT_MODE` is required and must be exactly `standalone` or
`managed` (`config.rs::parse_deployment_mode`); anything else, and the retired
`AUTH360_CONTROL_ENABLED`/`AUTH360_UNIFIED_IDENTITY_ENABLED` flags, fail
startup rather than expose a partially enabled deployment. See
[`architecture.md`](architecture.md#standalone-and-managed-modes-share-one-realm-core)
for the conceptual model — this section is the operational how-to.

Both modes require the same fail-closed key material:

| Variable | Purpose |
| --- | --- |
| `AUTH360_CLIENT_SECRET_KEY` | Keys HMAC verifiers for OAuth Client secrets; plaintext secrets are not stored |
| `AUTH360_ACCOUNT_CREDENTIAL_PEPPER` | Management-plane password pepper |
| `AUTH360_ACCOUNT_SESSION_KEY` | Management-plane session verifier key |
| `AUTH360_REALM_CREDENTIAL_PEPPER` | Realm-plane password pepper |
| `AUTH360_REALM_SESSION_KEY` | Realm-plane session verifier key |
| `AUTH360_PUBLIC_UI_ORIGIN` | Trusted HTTPS origin (or loopback HTTP in `local`) the UI is served from |
| `AUTH360_PUBLIC_PROTOCOL_ORIGIN` | Trusted HTTPS origin (or loopback HTTP in `local`) that serves or reverse-proxies OAuth, JWKS, and discovery traffic to the API |

Each `*_KEY`/`*_PEPPER` value is a distinct unpadded base64url encoding of
exactly 32 bytes (`SecretKey::decode`). The management and Realm pairs must
never share a value — an identical password in both planes must not produce a
verifiable hash in the other, and an identical session handle byte string
must not digest to the same verifier (`config.rs::SecurityConfig::validate`).
Startup also requires a non-`disabled` communication delivery outside
`local`, and refuses a `public_ui_origin` carrying a path, query, fragment, or
credentials.

`AUTH360_PUBLIC_PROTOCOL_ORIGIN` is separate from `AUTH360_PUBLIC_UI_ORIGIN`.
Every Realm issuer is derived as `<protocol-origin>/realms/<realm-slug>` and
therefore its OAuth, JWKS, and discovery URLs must reach the API. In the local
compose stack this is `http://localhost:3001`, while the console remains on
`http://localhost:3000`. A production deployment may use one shared origin
only when its reverse proxy forwards the public protocol paths to the API.

### Standalone

Additionally requires `AUTH360_STANDALONE_REALM_SLUG`. Managed mode rejects
that setting rather than silently treating it as a second configuration path.

**The Realm row must already exist before you can bootstrap or reach
`/ready`.** There is currently no API route that creates a Realm outside a
Tenant (`tenant_realms.rs` only exposes Tenant-owned creation in managed
mode — the standalone Realm-creation surface was a documented gap left by the
legacy `control.rs` deletion at cutover, task 12.7). To bring up a fresh
standalone deployment today:

1. Run the API once so migrations apply, then insert the Realm row directly:
   ```sql
   INSERT INTO realms (id, slug, name, issuer, security_config)
   VALUES ('rlm_standalone', 'standalone', 'Standalone', 'http://localhost:3011/realms/standalone', '{}');
   ```
   The slug must match `AUTH360_STANDALONE_REALM_SLUG`, and `/ready` requires
   this to be the deployment's **only** active Realm.
2. Give it a signing key. Once an administrator can sign in (step 3 below),
   the console's "Generate signing key" action
   (`POST {realm-prefix}/signing-keys` — `realm_oauth_admin.rs::rotate_signing_key`,
   gated by `ConsolePermission::KeysRotate`) generates and activates one
   through the configured `KeyBackend`. The only `KeyBackend` implementation
   today is `signing.rs`'s `LocalDevelopmentKeyBackend`
   (`AUTH360_SIGNING_BACKEND=local_dev`), which is refused outside
   `ENVIRONMENT=local` — there is no KMS/Vault-backed implementation yet, so
   this remains a local/development-only path regardless of which surface
   drives it. For headless or scripted setup (no interactive console
   session), seed a key directly with the same one-off helper the E2E
   scripts use instead:
   ```sh
   AUTH360_SIGNING_BACKEND=local_dev AUTH360_DEV_KEY_ENCRYPTION_KEY=<key> \
     DATABASE_URL=<url> cargo run -p auth360-api-old --bin seed_signing_key -- rlm_standalone
   ```
   This binary is explicitly not for production use (see its module doc);
   deploy a KMS/Vault-backed `KeyBackend` before a real standalone key exists
   through a supported path.
3. Only now set `AUTH360_BOOTSTRAP_ADMIN_IDENTIFIER`/`_PASSWORD_VERIFIER` (or
   their `_FILE` forms) and restart — bootstrap resolves the Realm by slug
   under `FOR KEY SHARE` and fails closed if it is missing (`bootstrap.rs`).

### Managed

Rejects `AUTH360_STANDALONE_REALM_SLUG`. Managed mode's ordinary path to a
first Tenant is **self-service signup** (`POST /signup/start`, or the UI's
`/register` page) — not bootstrap. Signup creates a management User, a
Tenant, an owner `tenant_user_mappings` row, and the Tenant's built-in
"Entire tenant" resource set in one transaction (task 6.2); it needs no
configuration beyond the shared key material above.

Set `AUTH360_BOOTSTRAP_ADMIN_IDENTIFIER`/`_PASSWORD_VERIFIER` only if you
additionally want a platform-operator administrator with deployment-wide
authority and no customer Tenant (task 9.4) — useful for an operator account
that manages the deployment itself, not for a first customer.

## Bootstrap

On a fresh database, provide both `AUTH360_BOOTSTRAP_ADMIN_IDENTIFIER` and
`AUTH360_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER`, or their respective mutually
exclusive `_FILE` variants (`<name>_FILE` pointing at a mounted secret file).
Setting both the direct and `_FILE` form of the same variable is rejected, as
is an empty value from either source. The password input is an externally
generated **Argon2id verifier**, not a plaintext password — generate it out
of band with `argon2` matching the deployment's credential pepper. Auth360
never sees or accepts a plaintext bootstrap password.

`bootstrap::ensure` runs once at API startup, after migrations, and locks the
singleton `bootstrap_state` row under `FOR UPDATE` before writing anything:

- **No credentials configured** → stays `pending`. This is the ordinary
  managed-mode state; self-service signup is unaffected.
- **Already `completed`** → returns without inspecting or changing the
  configured secret values. A restart, or a second replica starting
  concurrently, is idempotent and **never resets an established
  credential**, even if the original bootstrap environment variables remain
  mounted.
- **First successful run** → creates the management User, a verified
  identifier, and the credential (with `rotation_required=TRUE`) in one
  transaction, plus:
  - **managed**: a `platform_scoped=TRUE` mapping to the built-in
    `rol_builtin_platform_operator` role — no Tenant is created.
  - **standalone**: a direct mapping (`tenant_id`/`resource_set_id` both
    `NULL`) to the built-in `rol_builtin_realm_administrator` role over the
    configured Realm.

The bootstrap User is restricted to credential rotation and bounded recovery
until the initial credential is replaced (task 9.6) — sign in, then rotate
immediately via the credential-rotation flow before doing anything else.
Removing or disabling authority anywhere in the system is rejected when it
would leave no effective administrator (task 9.7).

## Readiness diagnostics

`/health` is liveness only — `SELECT 1` against the database. `/ready`
(`lib.rs::ready`) additionally requires, **in order**:

1. **Cutover complete** — `identity_plane_migration_gate.phase` is `cutover`
   or `cleaned`. A database still mid-expand/backfill stays closed.
2. **Bootstrap complete for this mode** — `bootstrap_state.state='completed'`
   **and** `bootstrap_state.deployment_mode` matches the running process's
   `AUTH360_DEPLOYMENT_MODE`. Restarting the same database under the other
   mode does not inherit a prior bootstrap; the process starts un-ready.
3. **Standalone only** — the configured `AUTH360_STANDALONE_REALM_SLUG`
   names an active Realm with a non-empty issuer, and it is the
   deployment's **only** active Realm (a second active Realm closes
   readiness — see the "Standalone" steps above for how the row gets
   created); a signing backend is configured; and
   `discovery::protocol_issuance_ready` passes for it.

Managed mode's `/ready` does **not** gate on any individual Tenant Realm's
protocol readiness — each Realm's own
`/.well-known/oauth-authorization-server/realms/{slug}` reports that
independently, since a managed deployment can have Realms in varying states
of readiness at once.

## Local stack

| Profile | Services |
| --- | --- |
| `persistence` | PostgreSQL |
| `observability` | Jaeger |
| `app_deps` | PostgreSQL and Jaeger |
| `api` | PostgreSQL and API |
| `web`, `apps` | PostgreSQL, API and web |
| `full` | PostgreSQL, API, web and Jaeger |

```sh
docker compose --profile app_deps up -d
docker compose --profile apps up --build
docker compose --profile full up --build
```

The managed API listens on port 3001, web on 3000 and PostgreSQL on 5432.
Jaeger's UI is loopback-only on port 16686, with OTLP HTTP on 4318.
The root Compose file does not define standalone or test services. For a
standalone installation, run separately configured images using the standalone
runtime and bootstrap instructions above.

Compose persists development database data in `postgres-data`. Removing unused
volume declarations does not delete previously created Docker volumes.
Stop without deleting data with `docker compose --profile full down`; add
`--volumes` only when intentionally deleting the current development database.

## Secret generation and rotation

Generate each key as 32 random bytes, unpadded base64url-encoded — e.g.
`python3 -c 'import secrets; print(secrets.token_urlsafe(32))'`. Never reuse a value
across the management/Realm pair or across environments.

| Rotating this... | ...does this |
| --- | --- |
| `AUTH360_ACCOUNT_SESSION_KEY` | Invalidates every outstanding management session handle deployment-wide. Prefer exact per-User session revocation for an ordinary incident response; treat a full key rotation as a blunt, deployment-wide action. |
| `AUTH360_REALM_SESSION_KEY` | Same, scoped to Realm-plane application sessions only — management sessions are unaffected, and vice versa. |
| `AUTH360_ACCOUNT_CREDENTIAL_PEPPER` / `AUTH360_REALM_CREDENTIAL_PEPPER` | Invalidates every stored password verifier in that plane. This is not an online recovery action — it requires a planned credential-reprovisioning path for every affected User. |
| `AUTH360_CLIENT_SECRET_KEY` | Invalidates stored Client-secret HMAC verifiers. Requires reissuing Client secrets. |
| `AUTH360_DEV_KEY_ENCRYPTION_KEY` | Local-only. If lost, every `local_dev`-encrypted signing key becomes unrecoverable — generate and seed a new one (see "Standalone" above); do not change or reuse the Realm's issuer while doing so. |

All API replicas sharing one database must use identical values for every
key above, or a session/verifier issued by one replica will not resolve on
another. Rolling restarts with unchanged keys preserve established sessions.

**Production signing uses AWS KMS.** The permission-gated signing-key activation
route imports a pre-provisioned P-256 public key and keeps private signing in KMS.
Rotation preserves verification overlap for old tokens. See the
[production custody runbook](production-custody.md) for configuration, IAM and
lifecycle operations. The [local rotation runbook](runbooks/development-key-rotation.md)
remains limited to local development.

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
- `/ready` fails closed until the identity-plane cutover and this process's
  own bootstrap both report complete — see "Readiness diagnostics" above.
- Authentication gives the browser a verifier-backed `HttpOnly` session cookie for
  whichever plane it authenticated against. Session handles, credential
  verifiers, and Client secrets must never enter browser storage, SSR
  payloads, or container logs.
- The management console also uses `auth360-console-context`, a non-authorizing
  HttpOnly, SameSite=Lax preference cookie. It contains a user ID and at most 16
  Tenant/Realm ID selections, expires after 30 days and follows
  `AUTH360_UI_SECURE_COOKIES`. SSR validates restored selections through the API;
  the cookie contains no credentials and never substitutes for a session.
- Production UI instances require `AUTH360_UI_ACCESS_MODE=management` (or
  `standalone`, matching the API's deployment mode) and
  `AUTH360_UI_SECURE_COOKIES=true`. See
  [`management-authorization.md`](management-authorization.md) for how the
  session cookie is resolved and authorized, and
  [`architecture.md`](architecture.md) for the console UI's shared Realm
  screens.

The UI repository cutover is complete. Track external deployment and observation
with the [production rollout checklist](migrations/production-rollout.md).

## Resource scope entitlement upgrade

Upgraded Realms fail protocol readiness until their reviewed scope entitlement
cutover completes. Drain old issuers, coordinate downstream model-marker
validation, preserve existing assignments and require fresh consent using the
[scope entitlement migration procedure](migrations/scope-entitlements.md).
Preparation is automatic on startup; destructive finalization is a separate
operator action after all Realms are migrated.

## Console operations rollout

The operations dashboard adds an embedded additive migration and PostgreSQL
notification outbox; no queue service, worker process or environment variables are
required. Deploy API and UI together after migrations are applied. Inbox reads drain
bounded outbox batches, so delivery timing follows console activity rather than a
background push service. Leave additive schema in place on application rollback.
See [operations rollout](console-operations.md#rollout-and-verification).

## Identity lifecycle maintenance

Before deploying the lifecycle integrity migration, run the candidate release
preflight against existing data and rehearse DDL lock duration on a restore.
The API cleanup worker defaults to disabled. Enable dry-run before apply;
configuration bounds, batch metrics, backup/restore, replica locking and forward-only
rollback are in the [lifecycle runbook](runbooks/identity-lifecycle.md).
SIGINT and SIGTERM shut down HTTP service and cancel the cleanup worker.

## AWS KMS custody

For production signing, configure the AWS KMS adapter and workload credentials
using the [custody runbook](production-custody.md). It covers least privilege,
forward-only migration, readiness, key overlap and credential rewrapping.

## Federated login deployment

Register exact callbacks using `AUTH360_PUBLIC_UI_ORIGIN` and configure encrypted
provider client secrets through custody. Outbound provider traffic requires public
HTTPS DNS endpoints; private providers and proxy forwarding are unsupported.
Provider records start disabled with signup closed. Follow the
[federation rollout and setup guide](federated-authentication.md) for both modes.

## Independent customer product

The customer API uses its own [Compose file](../infra/customer/compose.yml), database
and secrets. Follow the [customer deployment, backup and recovery guide](../apps/customer-identity-api/README.md#independent-docker-deployment). It does not require
platform/workforce services. Its hosted production UI is a separate deployment;
the included native-form fixture exists only for acceptance testing.


## Independent customer UI and API

Use the [customer UI deployment guide](../apps/customer-identity-ui/README.md#docker)
for the optional `customer-ui` Compose profile. Both UI and API are separate images;
PostgreSQL remains private. Configure matching trusted UI origins, persistent UI keys,
SMTP for email workflows and registered hosted provider callbacks. The Auth360 platform
and workforce services are not dependencies. Deploy additive API contracts before the
UI. Roll back the UI image independently; do not downgrade database migrations or change
the API's persisted issuer origin.

The customer UI management console includes directory-scoped customer-login links and
application setup. Its image bundles both shared presentation packages. UI assets use
versioned CSS filenames; recreate the UI service after building to publish the matching
HTML and assets. Existing keyrings, API issuer and database volumes must be preserved.

## Customer logs, traces and metrics

The optional [customer observability overlay](../infra/customer/observability/README.md) adds Collector, Jaeger, Prometheus, Loki and Grafana to the independent customer Compose deployment. Follow its startup, credentials, retention and verification instructions. Base API-only deployment stays independent; observability never gates authentication/readiness.

## Same-host managed product routing

Managed UIs use `/customer-identity/<deployment-id>` on the platform origin.
Set UI `CUSTOMER_UI_BASE_PATH` and API `CUSTOMER_AUTH_UI_BASE_PATH` to the same
validated mount, keeping both public-origin settings origin-only. Standalone
deployments leave those paths empty. See the [gateway and migration procedure](../infra/platform/README.md#same-host-managed-product-routing)
for cookie isolation, runtime asset materialization, existing provider callbacks
and data-preserving image-pin updates.

### Customer provider authorization upgrade

The broker is a breaking replacement for connector action execution. Back up customer data and
independent custody keys, stop executor-dependent runtimes, deploy compatible API/UI together,
and obtain new application-bound provider consent. Legacy grants remain historical and never
authorize token export. Follow [the migration procedure](customer-provider-authorization.md#upgrade-from-action-execution);
this repository change does not automatically update managed image pins or live databases.

## Public k0s deployment

The [k0s/Argo runbook](../infra/kubernetes/README.md) owns the optional public platform, dynamic Kubernetes Customer Identity stacks, OVH custody profiles and Sales Genie delivery. Its example is blocked by offline preflight until immutable image pins, scoped credentials and measured capacity are approved. Existing Compose installations and localhost passkeys are preserved; there is no automatic migration or live rollout.
