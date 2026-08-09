# Security Audit Specification

## Purpose

Defines durable, append-only, and safely redacted evidence for every security-sensitive mutation performed by the initial authorization-platform control plane.

## Requirements

### Requirement: Record security mutations atomically
Every successful auth-kernel control-plane mutation SHALL persist a security
audit event or transactional outbox record in the same database transaction as
the mutated security state, including the authenticated operator and safe
session/request correlation when normal operator access is used.

#### Scenario: Commit a successful mutation
- **WHEN** a realm, client, credential, redirect URI, resource, scope, assignment, operator-access, session-revocation, or signing-key mutation commits
- **THEN** a corresponding audit record with realm, operation, outcome, authenticated operator when available, request correlation, and safe object identifiers commits atomically

#### Scenario: Audit persistence fails
- **WHEN** the system cannot persist the required audit record or outbox entry
- **THEN** the security mutation is rolled back and the caller receives an error

#### Scenario: Mutation validation fails
- **WHEN** a requested mutation fails validation or authorization before changing security state
- **THEN** no success audit event is emitted and any recorded failure event is clearly marked as a failure and excludes credential input

### Requirement: Exclude secrets from audit data
Audit event fields and metadata SHALL use an explicit allowlist and SHALL never
contain plaintext client or operator secrets, credential verifiers,
authorization codes, access or refresh tokens, private signing keys, encrypted
secret payloads, raw cookies, or raw authorization headers.

#### Scenario: Create a client secret
- **WHEN** credential creation succeeds
- **THEN** the audit event identifies the realm when applicable, principal or client, credential identifier, operation, and actor context without containing the returned secret or verification material

#### Scenario: Create an operator credential
- **WHEN** an operator credential is provisioned or replaced
- **THEN** the audit event identifies the operator, credential identifier, operation, and actor context without containing the credential or verifier

#### Scenario: Generate a signing key
- **WHEN** signing-key generation succeeds
- **THEN** the audit event contains safe key lifecycle metadata but no private key material, ciphertext, wrapping material, or development master key

#### Scenario: Authentication or token exchange fails
- **WHEN** an authentication, authorization-code, or refresh-token request fails
- **THEN** any security event records only allowlisted identity, client, reason, and correlation fields and contains no presented credential or token material

### Requirement: Preserve append-only history
Normal application database permissions SHALL permit insertion and reading of
audit records but SHALL not permit in-place update or deletion through the
control API.

#### Scenario: Attempt to alter an audit event through the control API
- **WHEN** a caller attempts to update or delete a recorded audit event
- **THEN** the system rejects the operation and leaves the audit history unchanged
