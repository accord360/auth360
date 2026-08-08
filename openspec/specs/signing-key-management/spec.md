# Signing Key Management Specification

## Purpose

Defines safe per-realm signing-key lifecycle and public verification-key publication needed by future signed OAuth and OpenID Connect tokens.

## Requirements

### Requirement: Generate an allowlisted realm signing key
The control plane SHALL generate signing keys only through a configured signing
backend, SHALL allow only configured asymmetric algorithms, and SHALL never
return private key material through APIs, logs, or audit metadata.

#### Scenario: Generate a development ES256 key
- **WHEN** an authenticated administrator requests a signing key for a local-development realm using ES256
- **THEN** the system creates staged key metadata and returns only its identifier, public JWK, algorithm, and lifecycle fields

#### Scenario: Request a disallowed algorithm
- **WHEN** an administrator requests an algorithm outside the configured allowlist or requests `none`
- **THEN** the system rejects the request and creates no signing key

#### Scenario: Production signing backend is unavailable
- **WHEN** a non-development realm has no supported production signing backend available
- **THEN** the system fails closed and does not generate or activate an insecure local fallback key

### Requirement: Transition signing-key lifecycle safely
The control plane SHALL support staged, active, retiring, and retired signing
key states and SHALL maintain at most one active signing key for a realm and
algorithm at a time.

#### Scenario: Activate a staged key
- **WHEN** an administrator activates a staged key for a realm and algorithm
- **THEN** the key becomes active and the previously active key becomes retiring in one atomic operation

#### Scenario: Attempt an invalid transition
- **WHEN** an administrator requests a lifecycle transition not allowed from the key's current state
- **THEN** the system returns a conflict response and leaves the current key states unchanged

#### Scenario: Retire a verification key too early
- **WHEN** an administrator attempts to remove a retiring key before its verification safety window ends
- **THEN** the system rejects the transition and continues publishing its public key

### Requirement: Preserve verification overlap
The public key set SHALL contain active and still-valid retiring verification
keys for the resolved realm and SHALL exclude private, foreign-realm, staged,
expired-retired, or unsupported key material.

#### Scenario: Publish during rotation
- **WHEN** a realm has a newly active key and a prior key still within its verification window
- **THEN** the public key set contains both public JWKs with distinct key identifiers

#### Scenario: Publish after the safety window
- **WHEN** a retiring key's verification window has elapsed and it is retired
- **THEN** the public key set no longer contains that key
