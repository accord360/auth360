# Development key rotation runbook

This runbook applies only to the local `local_dev` signing backend
(`signing.rs::LocalDevelopmentKeyBackend`). Unlike the retired
control-plane model, signing keys are now **actively used**: `/oauth/token`
signs every issued access token with a Realm's active key, so a Realm with no
active key cannot issue (`discovery::protocol_issuance_ready` reports it not
ready — see [`architecture.md`](../architecture.md)).

## Current gap: no admin route

There is currently **no authenticated endpoint** to stage, activate, or
retire a Realm's signing key. The legacy `control.rs` handlers that did this
were deleted at cutover (task 12.7) without replacement — a documented gap
for a future change. The `KeyBackend` trait and `LocalDevelopmentKeyBackend`
are kept, tested, and reachable only from `#[cfg(test)]` fixtures and the
one-off `apps/auth360-api/src/bin/seed_signing_key.rs` binary.

## Seeding a key for local/E2E testing

```sh
AUTH360_SIGNING_BACKEND=local_dev AUTH360_DEV_KEY_ENCRYPTION_KEY=<key> \
  DATABASE_URL=<url> cargo run -p auth360-api --bin seed_signing_key -- <realm_id>
```

This inserts one `active` ES256 key for the named Realm (see the binary's own
module doc). It is explicitly **not for production use** — it exists only to
unblock manual and end-to-end testing of a Realm created through the
console, since no admin API can do this yet. Delete it once a real
signing-key management surface exists.

There is no rotation path either: to replace a key today you must insert a
new `active` `signing_keys` row and mark the previous one `retired` directly
in SQL (see `oauth.rs`'s test fixtures for the exact shape — `status`,
`public_jwk`, `encrypted_private_key`, `encryption_nonce`, `backend_ref`,
`not_before`). Retiring a key without an active replacement makes the Realm
stop issuing immediately; requests already in flight that need to verify a
signature made under the retired key still succeed within its stored
validity, since JWKS continues to publish retired-but-not-expired public
keys.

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
