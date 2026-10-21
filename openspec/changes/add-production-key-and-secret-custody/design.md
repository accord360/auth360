## Context

See [proposal.md](proposal.md) for motivation and scope. This change follows [harden-identity-data-and-lifecycle](../archive/2026-10-21-harden-identity-data-and-lifecycle/proposal.md). It is a cross-cutting API/persistence/console change; no application implementation is included in these planning artifacts.

## Goals / Non-Goals

**Goals:** Production signing and recoverable external-secret custody, through API-owned authorization and contracts with managed/standalone parity.

**Non-Goals:** Deploying customer cloud resources, supporting every KMS/HSM vendor initially, returning stored secret values to management pages, and changing the existing JWT algorithm allowlist.

## Decisions

1. Use AWS KMS as the first production adapter, with the KeyBackend and SecretStore interfaces independent of that adapter. ES256 private keys stay in KMS; publish public P-256 JWKs and convert KMS ECDSA DER signatures to JOSE fixed-width form. This is a planning default, not permission to provision cloud resources.

2. Use envelope encryption for recoverable credentials: random per-secret AES-256-GCM data keys wrapped by KMS, authenticated context containing plane/Realm/purpose/record/version, and no plaintext persistence. Passwords and Auth360-issued opaque token verifiers remain one-way hashes/HMACs; do not migrate them into this vault.

3. Separate key generation/signing from encrypt/decrypt capabilities and least-privilege runtime credentials. Fail closed on unavailable configured custody; no local fallback outside local environments. Bound timeouts and secret cache lifetime and never include plaintext in logs or exceptions.

4. Version secrets and use compare-and-swap replacement so a refresh rotation cannot overwrite a newer credential. Support wrapping-key rewrap without changing the underlying API key. Retire old signing keys only after the verification overlap window; remote-key deletion is an explicit privileged operation, not a normal rotation side effect.

5. Test through an injectable KMS transport and local fixtures; optionally run isolated cloud smoke tests with explicitly supplied test credentials. No browser loader or admin metadata endpoint can read stored values.

### Interfaces and persistence

Administrative APIs expose key/secret metadata, replacement inputs and lifecycle actions only. Runtime consumers receive decrypted values only through authorized internal services or the credential broker. Extend signing backend configuration and health readiness; regenerate OpenAPI only for metadata operations.

Add encrypted_secret_versions with owning plane/context/purpose, ciphertext, nonce, encrypted data key, wrapping-key reference, version and lifecycle. Extend signing-key records with backend-specific public metadata and opaque references without requiring local encrypted private-key bytes for remote keys.

### Runtime boundaries

Owning Axum handlers keep DTOs, concrete SQLx queries and domain authorization together. Export both OpenAPI modes and consume generated TypeScript through server-only Start functions. Thin routes use the dashboard resource-page compositions. UI loaders return safe display projections only; credential-bearing forms remain native, no-store and non-hydrated. Security mutations and their audit/outbox records commit together. API errors preserve non-disclosure and safe request correlation.

## Risks / Trade-offs

- KMS outage blocks signing/decryption; bounded retries and fail-closed readiness expose availability without insecure fallback.
- Existing local-key columns may be non-null; use additive backend-aware migration and retain old rows for local compatibility.
- Additive configuration and schema increase rollout complexity; validate old rows and defaults, stage migrations before new readers and fail closed on unavailable required capabilities.

## Migration Plan

1. Complete and validate prerequisite changes, then introduce additive schema/contracts and runtime configuration.
2. Backfill only derivable metadata; do not infer identities or authorizations from matching email addresses. Verify constraints and existing password/OAuth journeys before enabling new entry points.
3. Enable the API and dashboard slice together after focused fixtures and production-built browser tests pass. Preserve both deployment modes and document environment/operational settings.
4. Roll back feature exposure using configuration and compatible application versions; shared database migrations are forward-only. Never reverse credential rotation or restore revoked authority as a rollback mechanism.

## Validation

- Migration fixtures cover existing local keys, remote references and context-authentication failures.
- Known-message tests verify DER-to-JOSE conversion, issuer JWKS and failure handling.
- Tamper, wrong-context, concurrent-version and redaction tests pass.
- Local/non-local startup tests prove no fallback and documented least-privilege settings match implementation.
