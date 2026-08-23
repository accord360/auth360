# Security Audit Specification

## Purpose

Defines durable, append-only, and safely redacted evidence for every security-sensitive mutation performed by the initial authorization-platform control plane.

## Requirements

### Requirement: Record security mutations atomically
Every successful management-plane or Realm-plane security mutation SHALL persist an audit event or transactional outbox entry in the same transaction, with explicit actor kind and safe session/request correlation.

#### Scenario: Commit a successful mutation
- **WHEN** a Tenant, Realm, Client, credential, scope, mapping, session, or signing-key mutation commits
- **THEN** a corresponding audit event with plane, actor kind, target, outcome, correlation, and safe identifiers commits atomically

#### Scenario: Audit persistence fails
- **WHEN** Auth360 cannot persist required audit evidence
- **THEN** it rolls back the security mutation and returns an error

#### Scenario: Mutation validation fails
- **WHEN** validation or authorization fails before changing state
- **THEN** no success event is emitted and any failure event excludes credentials

### Requirement: Exclude secrets from audit data
Audit fields SHALL use an allowlist and SHALL never contain plaintext management or Realm credentials, credential verifiers, codes, tokens, private keys, encrypted secret payloads, cookies, authorization headers, or bootstrap inputs.

#### Scenario: Create a client secret
- **WHEN** Client credential creation succeeds
- **THEN** audit identifies the Realm, Client, credential, operation, and management actor without the returned secret

#### Scenario: Create an operator credential
- **WHEN** a management credential is provisioned or replaced
- **THEN** audit identifies the management User and credential without credential material

#### Scenario: Generate a signing key
- **WHEN** signing-key generation succeeds
- **THEN** audit contains safe lifecycle metadata and no private or wrapping material

#### Scenario: Authentication or token exchange fails
- **WHEN** management authentication, Realm authentication, authorization-code, or refresh exchange fails
- **THEN** any event contains only allowlisted identity, Realm, Client, reason, and correlation fields

### Requirement: Preserve append-only history
Normal application database permissions SHALL permit insertion and reading of
audit records but SHALL not permit in-place update or deletion through the
control API.

#### Scenario: Attempt to alter an audit event through the control API
- **WHEN** a caller attempts to update or delete a recorded audit event
- **THEN** the system rejects the operation and leaves the audit history unchanged

### Requirement: Attribute unified human actions
Human audit events SHALL distinguish a management User acting through Tenant authority from a Realm User acting in the application plane and SHALL never infer one identity from the other.

#### Scenario: User changes a Client assignment
- **WHEN** a management User changes a Realm User or Realm Group Client access mapping
- **THEN** the mutation records the management User and Tenant as actor context and the Realm identity only as the target

#### Scenario: Realm User completes consent
- **WHEN** a Realm User approves or denies an authorization interaction
- **THEN** the event attributes that Realm User and Realm without creating management attribution

### Requirement: Preserve migration provenance
Identity migration SHALL retain durable evidence linking legacy Operators, Accounts, Workspace Users, Principals, and Realm subjects to replacement management Users, Tenant User mappings, or Realm Users without exposing mappings through unauthorized APIs.

#### Scenario: Historical Operator event is inspected
- **WHEN** an authorized auditor reads a pre-migration event
- **THEN** Auth360 presents stable historical attribution and safe replacement references without rewriting the original event
