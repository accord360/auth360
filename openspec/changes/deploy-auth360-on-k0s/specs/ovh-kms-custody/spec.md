## Purpose

Protect production Customer Identity signing authority and recoverable connected-service credentials using OVH KMS with scoped authentication and explicit remote key ownership.

## ADDED Requirements

### Requirement: Explicit remote custody without fallback

OVH custody SHALL use an explicitly configured HTTPS regional endpoint, KMS domain, immutable key identifiers and scoped authentication. Signing, signing-material wrapping and connected-service custody SHALL have distinct approved keys. Missing/mixed settings, forbidden references, inactive keys or invalid public material SHALL fail closed without local or AWS fallback. Runtime identities SHALL not create or delete remote keys.

#### Scenario: Valid remote key
- **WHEN** a configured active non-extractable P-256 signing key is admitted
- **THEN** public JWKS and issued ES256 signatures verify while the private key remains in OVH KMS

#### Scenario: Invalid reference or outage
- **WHEN** custody is unavailable, a response is malformed or a key outside the configured profile is requested
- **THEN** no signing/decryption authority or secret-bearing error is returned

### Requirement: Authenticated owner context and bounded transport

Protected secrets SHALL bind installation/plane/directory/subject/purpose/record context and versioned key identity. Cross-context, tampered, oversized or mismatched ciphertext SHALL fail. Transport SHALL verify TLS, reject redirects, enforce time/body bounds and keep access credentials, plaintext and provider responses out of logs and errors. Existing AWS/local formats SHALL remain distinguishable and compatible.

#### Scenario: Round trip and foreign context
- **WHEN** protected material is recovered under the original or a different owner context
- **THEN** only the original exact context can recover it and failed recovery emits no plaintext

#### Scenario: Restart and retirement
- **WHEN** runtime restarts or serving resources retire
- **THEN** retained configuration and remote key references preserve recoverability without key rotation or remote deletion
