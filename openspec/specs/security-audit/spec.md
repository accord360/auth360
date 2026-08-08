# Security Audit Specification

## Purpose

Defines durable, append-only, and safely redacted evidence for every security-sensitive mutation performed by the initial authorization-platform control plane.

## Requirements

### Requirement: Record security mutations atomically
Every successful auth-kernel control-plane mutation SHALL persist a security
audit event or transactional outbox record in the same database transaction as
the mutated security state.

#### Scenario: Commit a successful mutation
- **WHEN** a realm, client, credential, redirect URI, resource, scope, assignment, or signing-key mutation commits
- **THEN** a corresponding audit record with realm, operation, outcome, request correlation, and safe object identifiers commits atomically

#### Scenario: Audit persistence fails
- **WHEN** the system cannot persist the required audit record or outbox entry
- **THEN** the security mutation is rolled back and the caller receives an error

#### Scenario: Mutation validation fails
- **WHEN** a requested mutation fails validation before changing security state
- **THEN** no success audit event is emitted and any recorded failure event is clearly marked as a failure

### Requirement: Exclude secrets from audit data
Audit event fields and metadata SHALL use an explicit allowlist and SHALL never
contain plaintext client secrets, administrator credentials, private signing
keys, encrypted secret payloads, or raw authorization headers.

#### Scenario: Create a client secret
- **WHEN** a client secret creation succeeds
- **THEN** the audit event identifies the realm, client, credential, operation, and actor context without containing the returned secret or its verification material

#### Scenario: Generate a signing key
- **WHEN** signing-key generation succeeds
- **THEN** the audit event contains safe key lifecycle metadata but no private key material, ciphertext, wrapping material, or development master key

### Requirement: Preserve append-only history
Normal application database permissions SHALL permit insertion and reading of
audit records but SHALL not permit in-place update or deletion through the
control API.

#### Scenario: Attempt to alter an audit event through the control API
- **WHEN** a caller attempts to update or delete a recorded audit event
- **THEN** the system rejects the operation and leaves the audit history unchanged
