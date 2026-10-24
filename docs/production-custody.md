# Production key and credential custody

Auth360 supports `AUTH360_SIGNING_BACKEND=aws_kms` in managed and standalone
mode. The runtime uses pre-provisioned AWS KMS keys; it does not create cloud
resources, export signing private keys, or delete remote keys. Local development
signing remains available only with `ENVIRONMENT=local`. `none` keeps signing
unavailable; a configured production backend never falls back to local signing.

## Configuration and permissions

Set these API-only variables through deployment configuration:

```dotenv
AUTH360_SIGNING_BACKEND=aws_kms
AUTH360_KMS_REGION=us-east-1
AUTH360_KMS_SIGNING_KEY_ARNS=arn:aws:kms:us-east-1:123456789012:key/REPLACE_WITH_SIGNING_KEY_ID
AUTH360_KMS_WRAPPING_KEY_ARNS=arn:aws:kms:us-east-1:123456789012:key/REPLACE_WITH_WRAPPING_KEY_ID
```

Use immutable key ARNs, not aliases, in the configured region. Comma-separated
lists must be distinct and contain at most 256 entries. Signing keys must be
`ECC_NIST_P256` with `SIGN_VERIFY` usage; wrapping keys must be
`SYMMETRIC_DEFAULT` with `ENCRYPT_DECRYPT` usage. The two lists cannot overlap.
The first wrapping key is current; retain older references while their envelopes
are needed. The signing list is a pool: activation takes the first never-used
key, and a key cannot be shared across Realms or reused under another `kid`.

Use the standard AWS SDK credential provider chain, preferably a workload role.
Do not place AWS credentials in web environment variables or browser configuration.
Restrict the role and KMS key policies to the specific configured key ARNs:

| Key purpose | Runtime permissions |
| --- | --- |
| Signing | `kms:DescribeKey`, `kms:GetPublicKey`, `kms:Sign` |
| Wrapping | `kms:DescribeKey`, `kms:Encrypt`, `kms:Decrypt`, `kms:ReEncryptFrom`, `kms:ReEncryptTo` |

Provisioning, changing key policy, disabling keys and scheduling deletion belong
to separate operator privileges. The runtime needs none of those permissions.
Use encryption-context policy conditions where appropriate; the application sends
`auth360_plane`, `auth360_realm`, `auth360_purpose`, `auth360_record` and
`auth360_version`. These identifiers are metadata, not secrets, and may appear in
AWS audit logs. Do not put credential values in labels or identifiers.

The adapter uses [AWS KMS Sign](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html)
with a SHA-256 digest and ECDSA SHA-256, converts the DER signature to JOSE's
64-byte encoding, and derives public JWK coordinates from the returned SPKI key.

## Storage and console access

Migration `20261021000007_production_key_and_secret_custody.sql` retains existing
local ciphertext and adds backend metadata. The forward follow-up
`20261021000008_bind_secret_versions_to_owning_plane.sql` adds explicit plane/Realm
columns and composite ownership foreign keys on each encrypted version. Remote signing rows have no private
key bytes or encryption nonce. Apply migrations before starting new readers;
never edit this migration after deployment.

Recoverable external credentials use a fresh random AES-256-GCM data key and
nonce per version. KMS wraps the data key. Both layers authenticate the immutable
plane, Realm, purpose, record ID and version. Context changes or copied/tampered
envelopes cannot decrypt. Decrypted buffers and data keys are zeroized on drop;
there is no plaintext cache. Passwords, management/Realm sessions and Auth360-issued
refresh-token verifiers remain one-way and are not migrated into this store.

The Realm overview links to **Keys and Credentials**. The same pages exist under
both deployment prefixes. Access requires the existing `keys:rotate` permission
in the target Realm; a union permission in another resource set is insufficient.
The directory and details return metadata only. Creating/replacing values uses
native server forms with same-origin checks, bounded bodies and no-store responses;
values never enter hydrated React state or loader data. No administrative endpoint
returns stored plaintext or encrypted envelopes. The internal SecretStore interface
is for authorized server operations; this change does not expose a token broker.

API paths are `/tenants/{tenant_id}/realms/{realm_id}` in managed mode and
`/realm/{realm_id}` in standalone mode:

| Operation | Suffix |
| --- | --- |
| Read backend and signing-key metadata | `GET /custody` |
| List metadata (limit 1–100, ID cursor) / store credential | `GET /secrets`, `POST /secrets` |
| Read metadata / replace value | `GET /secrets/{secret_id}`, `PATCH /secrets/{secret_id}` |
| Rewrap current version / retire | `POST /secrets/{secret_id}/rewrap`, `POST /secrets/{secret_id}/retire` |

Creation accepts `label`, `purpose`, and `value` (1–65536 bytes). Purposes are
`provider_client_secret`, `oauth_refresh_token`, `api_key`, `bearer_token`,
`basic_auth`, and `mfa_seed`. Replacement accepts `value` and `expected_revision`;
rewrap/retirement accept `expected_revision`. A stale revision returns 409.
Each successful mutation advances the revision, while only replacement advances
the active value version. Concurrent workers must reload metadata after a conflict,
not retry their old value against a new revision. All lifecycle audit/outbox writes
commit with the mutation and contain only allowlisted metadata.

## Rotation and outage runbook

1. Provision a new signing key outside Auth360 and append its immutable ARN to
   the signing list. Restart the API to validate the configuration.
2. Choose **Rotate Signing Key** for the Realm. Existing active keys become
   retiring, while the new key becomes the sole signing key. Old public keys stay
   in JWKS for at least 24 hours and through recorded access-token expiry.
3. Keep old remote keys available until their overlap and operator retention
   obligations finish. Auth360 never schedules deletion as part of rotation.
4. For wrapping-key rotation, put the new key first and retain old keys in the
   list. Rewrap each active credential using its current revision. This changes
   only the wrapped data key, not its credential value/version or payload ciphertext.
5. Old superseded versions are retained as encrypted evidence. Rewrap operates on
   the current version only. Do not disable/delete old wrapping keys while retained
   historical versions must remain recoverable under your retention policy.

AWS calls allow at most two attempts, with a 2-second attempt timeout and a
5-second operation timeout. Credential-chain initialization is bounded to 5 seconds;
initial custody validation is bounded to 30 seconds. `/ready` bounds custody checks
to 6 seconds. KMS failures produce a generic safe unavailable category. Token
issuance fails without consuming refresh authority when its transaction rolls back.
Investigate AWS connectivity, credentials, key state, permissions and configured
references; do not enable a local fallback to mask an outage.

Rollback uses compatible application configuration and forward fixes. Do not
restore replaced values, re-enable retired credentials, reverse migrations or
restore revoked authority. Existing local records remain readable only by their
local development backend; moving to KMS requires activating a remote key before
issuance with that backend.

## Verification

The automated transport fixtures cover known-message ES256/JWKS verification,
KMS failure, envelope context/tamper rejection, rewrap, metadata redaction,
foreign ownership, concurrent replacement and migration compatibility. Native
form tests verify non-hydration, rejection redaction and cross-origin protection.
Cloud account provisioning and a live AWS smoke test are separate deployment
checks, requiring an explicitly supplied isolated test account. Automated local
validation does not claim to validate customer IAM or KMS key policies.

### Local provider development

With `ENVIRONMENT=local` and `AUTH360_SIGNING_BACKEND=local_dev`, the API also
initializes encrypted secret envelopes using `AUTH360_DEV_KEY_ENCRYPTION_KEY`.
This lets local Google/OIDC providers retain their client secrets across restarts.
Keep that key stable: replacing it makes existing local envelopes unreadable.
Authenticated wrapping binds each secret to its plane, Realm, purpose, record,
and version with a separate local-envelope domain. No plaintext secret is stored.
This backend is never selected when AWS KMS is configured, and is forbidden
outside the local environment. Local envelopes are not portable to KMS; recreate
provider credentials when changing custody backends.
