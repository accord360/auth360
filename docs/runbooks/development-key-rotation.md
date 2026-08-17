# Development key rotation runbook

This runbook applies only to the local development/test signing backend.

Signing keys are administered but not yet used to issue tokens: there is no
`/authorize` or `/token` endpoint. Rotation therefore affects what JWKS
publishes, not any live signature verification.

1. Configure distinct random client-secret and development-key encryption keys.
2. Enable the control plane and `local_dev` signing only in development/test,
   and sign in as an Account holding `keys:rotate` over the target Realm.
3. Create a staged ES256 key through the authenticated realm endpoint.
4. Activate it. A prior active key becomes retiring atomically and remains in
   JWKS through its verification window.
5. Confirm JWKS contains the new key and all still-valid retiring public keys.
6. Retire an old key only after `verify_until`; earlier requests are rejected.

If the development encryption key is lost, encrypted local keys cannot be
recovered. Generate and activate a new key after restoring control access. Do
not change or reuse the realm issuer during recovery.

For credential exposure, rotate the affected environment secret, restart all API
instances, and inspect append-only audit events. Rotating
`AUTH360_ACCOUNT_SESSION_KEY` invalidates every outstanding session handle;
prefer exact per-Account session revocation for ordinary response. Production
use of `local_dev` is prohibited; deploy a KMS/Vault-backed change before
defining a production key recovery procedure.

## Console workflow

The Realm signing-key screen exposes public metadata only. Generate an ES256
key in `STAGED`, inspect its `kid` and public JWK, then use the dedicated
activation confirmation. Activation changes the key used for new signatures;
the previous active key becomes retiring and remains in JWKS through its
verification overlap window. Retirement is a separate confirmed operation.

Never paste private key material into the console. A production deployment must
replace `local_dev` custody with an approved KMS, Vault, or HSM-backed signing
implementation before key rotation is treated as production-ready.
