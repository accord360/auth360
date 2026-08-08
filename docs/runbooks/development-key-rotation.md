# Development key rotation and bootstrap runbook

This runbook applies only to the local development/test signing backend.

1. Configure distinct random client-secret and development-key encryption keys,
   plus an administrator token of at least 32 bytes.
2. Enable the control plane and `local_dev` signing only in development/test.
3. Create a staged ES256 key through the authenticated realm endpoint.
4. Activate it. A prior active key becomes retiring atomically and remains in
   JWKS through its verification window.
5. Confirm JWKS contains the new key and all still-valid retiring public keys.
6. Retire an old key only after `verify_until`; earlier requests are rejected.

If the development encryption key is lost, encrypted local keys cannot be
recovered. Generate and activate a new key after restoring control access. Do
not change or reuse the realm issuer during recovery.

For bootstrap credential exposure, rotate the environment secret, restart all
API instances, and inspect append-only audit events. Production use is
prohibited; deploy a KMS/Vault-backed change before defining a production key
recovery procedure.
