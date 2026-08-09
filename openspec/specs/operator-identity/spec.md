# Operator Identity Specification

## Purpose

Defines the human operator identity, credential, and revocable session behavior required to administer Auth360 without a permanent bootstrap bearer.

## Requirements

### Requirement: Maintain distinct operator principals
Auth360 SHALL represent console operators as lifecycle-managed human principals
with opaque identifiers and SHALL NOT treat OAuth Clients or bootstrap
credentials as operator identities.

#### Scenario: Provision the first operator
- **WHEN** the enabled bootstrap procedure submits a valid unique operator identity and credential
- **THEN** Auth360 creates an active operator principal with safe credential metadata and no recoverable credential value

#### Scenario: Disabled operator authenticates
- **WHEN** a disabled operator presents an otherwise valid credential
- **THEN** authentication fails without revealing whether the identity or credential caused the denial

### Requirement: Verify operator credentials safely
Operator credentials SHALL be stored as one-way, resource-hardened verifiers,
rate-limited during authentication, and excluded from responses, logs, errors,
debug output, and audit metadata.

#### Scenario: Correct credential is presented
- **WHEN** an active operator presents a valid current credential through an approved authentication interaction
- **THEN** Auth360 authenticates the operator without returning the credential or verifier

#### Scenario: Repeated invalid credentials are presented
- **WHEN** authentication attempts exceed the configured bounded rate
- **THEN** Auth360 throttles further attempts and returns a non-enumerating error

### Requirement: Maintain revocable operator sessions
Auth360 SHALL create opaque, expiring operator sessions after authentication,
rotate the session identifier when privilege state changes, and support exact
session and all-sessions revocation.

#### Scenario: Authentication completes
- **WHEN** an operator successfully completes authentication
- **THEN** Auth360 creates a new session that is not derived from any pre-authentication session identifier

#### Scenario: Session is revoked
- **WHEN** an authorized request revokes an operator session
- **THEN** subsequent use of that session fails and does not revive its refresh family

### Requirement: Rotate refresh-token families
Refresh tokens SHALL be opaque one-time values stored only as verifiers, rotated
on use, and bound to one operator session and OAuth Client.

#### Scenario: Refresh succeeds
- **WHEN** a valid current refresh token is exchanged by its bound confidential client
- **THEN** Auth360 invalidates that token and returns a new access token and refresh token in the same family

#### Scenario: Consumed refresh token is replayed
- **WHEN** a previously consumed refresh token is presented again
- **THEN** Auth360 revokes the affected refresh family and rejects the exchange

### Requirement: End operator access predictably
Logout and lifecycle changes SHALL revoke the affected server-side session state
without requiring persisted access-token plaintext.

#### Scenario: Operator logs out
- **WHEN** an authenticated operator completes logout for the current session
- **THEN** Auth360 revokes the current session and refresh family and returns an allowlisted post-logout result

#### Scenario: Operator is disabled
- **WHEN** an operator principal is disabled
- **THEN** Auth360 rejects new authentication and revokes or invalidates all active sessions for that operator
