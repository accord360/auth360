## Purpose

Defines collision-safe mapping and explicit account linking between immutable provider identities and canonical Realm User Principals.

## ADDED Requirements

### Requirement: Identify external accounts by issuer and subject
An external identity link SHALL be unique within its Realm and Connection/provider issuer by immutable provider subject, independent of mutable email or display claims.

#### Scenario: Existing link signs in
- **WHEN** a verified provider issuer and subject match an active link
- **THEN** Auth360 authenticates the linked canonical User subject to current lifecycle checks

#### Scenario: Same subject is linked concurrently
- **WHEN** concurrent requests attempt to link one provider identity to different Users
- **THEN** database-enforced uniqueness permits at most one canonical link and all other attempts fail safely

### Requirement: Never silently merge by email
The system SHALL NOT link an external identity to an existing User solely because provider email equals a User identifier.

#### Scenario: Provider email matches an existing User
- **WHEN** a new provider subject presents an email already used in the Realm
- **THEN** Auth360 requires an explicit authenticated linking proof or rejects/provisions according to Realm policy without silently merging

### Requirement: Provision Users only through explicit Realm policy
First-login User provisioning SHALL be disabled or governed by an explicit Realm policy defining required provider assurance, permitted Connections, identifier handling, and default lifecycle.

#### Scenario: Provisioning is disabled
- **WHEN** an unlinked valid external identity authenticates in a Realm with provisioning disabled
- **THEN** login fails safely and no User or link is created

#### Scenario: Provisioning is enabled
- **WHEN** an eligible unlinked identity satisfies the Realm policy
- **THEN** Principal, User, identifier evidence, external link, Session, and audit evidence are committed consistently

### Requirement: Unlink without orphaning access unexpectedly
Unlink operations SHALL require explicit permission and SHALL prevent removal when it would violate configured account-recovery or authentication-method safety policy.

#### Scenario: Last authentication method would be removed
- **WHEN** an operator or User attempts to remove the final usable authentication method and policy forbids orphaning
- **THEN** unlinking is rejected with a safe conflict

#### Scenario: Link is removed safely
- **WHEN** unlinking is permitted
- **THEN** future login through that provider subject stops while the canonical User and audit history remain

