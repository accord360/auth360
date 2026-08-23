# realm-user-directory Specification

## Purpose
Defines application users whose identity, identifiers, credentials, sessions, and lifecycle are owned by exactly one OAuth authorization-server Realm.

## Requirements

### Requirement: Own every application User through one Realm
Every Realm User SHALL belong to exactly one Realm and SHALL have no management User, Tenant mapping, or cross-Realm identity implied by matching profile or identifier data.

#### Scenario: Same email exists in two Realms
- **WHEN** the same normalized email is registered independently in two Realms
- **THEN** Auth360 stores two unrelated Realm Users with independent credentials and lifecycle

#### Scenario: Cross-Realm User reference is submitted
- **WHEN** an operation in one Realm references a Realm User owned by another Realm
- **THEN** Auth360 returns a non-disclosing not-found or validation response and changes no state

### Requirement: Scope identifiers and credentials to a Realm User
Realm User identifiers and credentials SHALL resolve only within their owning Realm, and identifier uniqueness SHALL be enforced within that Realm rather than across Auth360.

#### Scenario: Authenticate with a Realm-local identifier
- **WHEN** an active Realm User presents a valid identifier and credential at its Realm issuer
- **THEN** Auth360 authenticates only the User resolved inside that Realm

#### Scenario: Credential from another Realm is presented
- **WHEN** credentials valid in one Realm are presented to another Realm
- **THEN** Auth360 returns a bounded authentication failure and creates no session

### Requirement: Maintain Realm-local sessions and lifecycle
Realm User sessions SHALL be bound to one Realm and User, SHALL be revocable, and SHALL fail closed when the User or credential security state changes.

#### Scenario: Realm User is disabled
- **WHEN** an authorized Realm administrator disables a Realm User
- **THEN** Auth360 prevents new login and rejects or revokes that User's active Realm sessions according to the documented revocation policy

### Requirement: Require credential recovery for migrated Realm subjects
Realm subjects whose independent credentials are unavailable during migration SHALL become `claim_required` Realm Users and SHALL NOT authenticate until an authorized, verified recovery flow establishes a new Realm credential.

#### Scenario: Migrated Realm User attempts login before recovery
- **WHEN** a `claim_required` Realm User presents any credential before completing verified recovery
- **THEN** Auth360 returns the same bounded failure as invalid credentials and creates no session

#### Scenario: Migrated Realm User completes verified recovery
- **WHEN** the approved recovery flow verifies control of a Realm-local identifier and establishes a valid credential
- **THEN** Auth360 activates the Realm User and permits subsequent Realm-local authentication
