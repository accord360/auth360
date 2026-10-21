# Production secret custody

## Purpose

Provide production Realm signing and recoverable external-credential custody with authenticated ownership, safe lifecycle operations, and metadata-only administrative reads. This foundation supports expanded identity and connection features without exposing stored secrets.

## Requirements

### Requirement: Provide production signing without local fallback
Auth360 SHALL sign and publish approved Realm keys through a configured production backend and SHALL fail closed when that backend is unavailable or misconfigured.

#### Scenario: Production signing succeeds
- **WHEN** an active Realm uses a usable production key
- **THEN** issued JWTs verify against its public JWKS without exposing private key material

#### Scenario: Backend unavailable
- **WHEN** the configured production signing operation fails
- **THEN** issuance returns a bounded failure and never uses local development signing

### Requirement: Encrypt recoverable secrets with owning context
Recoverable external credentials SHALL be encrypted at rest with authenticated ownership and purpose context; administrative reads SHALL expose only metadata.

#### Scenario: Inspect a connection secret
- **WHEN** an authorized administrator opens credential metadata
- **THEN** no stored plaintext, decryptable envelope or verifier is returned

#### Scenario: Ciphertext copied across contexts
- **WHEN** a secret envelope is presented under another Realm or purpose
- **THEN** decryption is rejected

### Requirement: Rotate keys and secrets without stale overwrite
Secret replacement SHALL enforce an expected version and signing-key rotation SHALL preserve public verification overlap for issued tokens.

#### Scenario: Concurrent replacement
- **WHEN** two workers replace the same secret version
- **THEN** only one wins and the other cannot overwrite the new version

#### Scenario: Signing key rotates
- **WHEN** a new signing key activates while old tokens remain valid
- **THEN** JWKS retains the old verification key through its required overlap

### Requirement: Keep secret failures and audit evidence safe
Custody operations SHALL emit allowlisted lifecycle audit metadata and SHALL omit plaintext secrets, encrypted envelopes and private material from logs, errors and browser state.

#### Scenario: Provider secret rejected
- **WHEN** secret validation or decryption fails
- **THEN** the response identifies a safe failure category without echoing the submitted value

#### Scenario: Rewrap succeeds
- **WHEN** a stored credential is rewrapped with a new wrapping key
- **THEN** its authorized usage still works and the audit records only safe version metadata
