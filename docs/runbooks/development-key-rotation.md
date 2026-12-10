> Historical Realm references below describe retired applications. For maintained setup, use the root README and current app guides; paths to retired apps are records, not runnable instructions.

# Development key rotation runbook

This runbook applies only to the local `local_dev` signing backend
(`signing.rs::LocalDevelopmentKeyBackend`). Unlike the retired
control-plane model, signing keys are now **actively used**: `/oauth/token`
signs every issued access token with a Realm's active key, so a Realm with no
active key cannot issue (`discovery::protocol_issuance_ready` reports it not
ready — see [`architecture.md`](../architecture.md)).

## Current gap: no production-grade backend

The console has a real, authenticated rotation route —
`POST {realm-prefix}/signing-keys` (`realm_oauth_admin.rs::rotate_signing_key`,
gated by `ConsolePermission::KeysRotate`, reachable from the Realm Overview
page's "Generate signing key" action). It retires the Realm's current active
key (`status='retiring'`, `verify_until` set 24 hours out so in-flight token
verification keeps working) and activates a freshly generated one through the
configured `KeyBackend`, in one transaction. What's still missing is a
**production-grade `KeyBackend` implementation**: the only one wired up today
is `signing.rs`'s `LocalDevelopmentKeyBackend`
(`AUTH360_SIGNING_BACKEND=local_dev`), which the API refuses to start with
outside `ENVIRONMENT=local`. A KMS/Vault/HSM-backed `KeyBackend` is a
documented gap for a future change — until one exists, this whole rotation
path (route included) only runs in local/development environments.

## Seeding a key for local/E2E testing

For an interactive session, sign in as an administrator with
`ConsolePermission::KeysRotate` and use the console's "Generate signing key"
action — it calls the real rotation route above and needs nothing extra
beyond `AUTH360_SIGNING_BACKEND=local_dev` being configured.

For headless or scripted setup (no interactive console session, e.g. before
any administrator can sign in), seed a key directly instead:

```sh
AUTH360_SIGNING_BACKEND=local_dev AUTH360_DEV_KEY_ENCRYPTION_KEY=<key> \
  DATABASE_URL=<url> cargo run -p auth360-api-old --bin seed_signing_key -- <realm_id>
```

This inserts one `active` ES256 key for the named Realm (see the binary's own
module doc). It is explicitly **not for production use** — it exists to
unblock a Realm before an administrator exists to reach the console route,
and for scripted E2E setup. Prefer the console action once an administrator
can sign in.

If the development encryption key (`AUTH360_DEV_KEY_ENCRYPTION_KEY`) is
lost, every key encrypted under it is unrecoverable. Seed a new key after
restoring access; do not change or reuse the Realm's issuer while doing so.

## Incident response

For credential exposure: rotate the affected environment secret, restart
every API instance, and inspect `plane_audit_events` for the affected Realm
and Client. Rotating `AUTH360_REALM_SESSION_KEY` invalidates every
outstanding Realm-plane session handle deployment-wide; rotating
`AUTH360_ACCOUNT_SESSION_KEY` does the same for management sessions. Prefer
exact per-User or per-Realm-User session revocation for an ordinary
response — a full key rotation is a blunt, deployment-wide action. See
[`deployment.md`](../deployment.md#secret-generation-and-rotation) for the
full key inventory and blast radius of each.

Production use of `local_dev` is prohibited — it is refused outside
`ENVIRONMENT=local` at startup. Deploy a KMS/Vault/HSM-backed `KeyBackend`,
and build an admin surface to drive it, before treating signing-key rotation
as production-ready.
