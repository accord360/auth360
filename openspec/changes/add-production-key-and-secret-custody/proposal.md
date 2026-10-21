## Why

The only signing backend is local development, and external OAuth refresh tokens or API keys will need recoverable encrypted storage. Production custody must precede rollout of the expanded identity and connection platform.

## What Changes

- Add production ES256 signing with protected private-key custody and public-JWK publication.
- Add an envelope-encrypted secret store for provider client secrets, refresh tokens, static credentials and MFA seeds.
- Version secret material and wrapping keys, support replacement and rewrapping, and audit safe lifecycle metadata.
- Keep existing password/verifier storage and local-development behavior distinct from recoverable external secrets.
- Non-goals: Deploying customer cloud resources, supporting every KMS/HSM vendor initially, returning stored secret values to management pages, and changing the existing JWT algorithm allowlist.

## Capabilities

### New Capabilities

- `production-secret-custody`: Production signing and recoverable external-secret custody.

### Modified Capabilities

None. Existing behavior remains applicable unless the new capability explicitly adds an authorized operation.

## Impact

- API/contracts: Administrative APIs expose key/secret metadata, replacement inputs and lifecycle actions only. Runtime consumers receive decrypted values only through authorized internal services or the credential broker. Extend signing backend configuration and health readiness; regenerate OpenAPI only for metadata operations.
- Database: Add encrypted_secret_versions with owning plane/context/purpose, ciphertext, nonce, encrypted data key, wrapping-key reference, version and lifecycle. Extend signing-key records with backend-specific public metadata and opaque references without requiring local encrypted private-key bytes for remote keys.
- Web: extend the full-width shell and list/detail/new/edit pattern through typed Start server functions; retain native sensitive documents and safe SSR projections.
- Deployment: additive migrations/configuration and managed/standalone parity; no external deployment is performed by this proposal.

## Delivery Order and Dependencies

Implement after [harden-identity-data-and-lifecycle](../archive/2026-10-21-harden-identity-data-and-lifecycle/proposal.md). These dependencies are cross-change delivery gates, not evidence of implementation approval. The UI redesign remains the first milestone.
