## Purpose

Defines revocable, Realm-scoped application User Sessions that remain separate from OAuth Clients, access tokens, and control-plane Operator Sessions.

## ADDED Requirements

### Requirement: Create a bounded User Session after authentication
The system SHALL create a User Session only after successful User authentication and SHALL bind it to the Realm, Principal, authentication method, creation time, last activity, absolute expiry, and current security state.

#### Scenario: Password authentication succeeds
- **WHEN** a valid password interaction completes
- **THEN** one active User Session is created with opaque identifiers and safe authentication-context metadata

#### Scenario: Session creation fails
- **WHEN** Session persistence or audit evidence cannot be committed
- **THEN** authentication completion fails atomically and no usable Session exists

### Requirement: Resolve only current active Sessions
Session resolution SHALL require an unexpired, unrevoked Session whose Realm and Principal remain active and whose security state satisfies current revocation rules.

#### Scenario: Active Session resolves
- **WHEN** a valid Session handle is presented before idle and absolute expiry and its Principal remains active
- **THEN** the system resolves the stable Realm and Principal authentication context

#### Scenario: Principal is disabled after login
- **WHEN** a Session is presented after its Principal is disabled
- **THEN** resolution fails even if the Session record itself has not expired

### Requirement: List Session metadata safely
Authorized management callers SHALL be able to list bounded User Session metadata without receiving handles, cookies, access tokens, refresh tokens, verifiers, or high-risk raw network fingerprints.

#### Scenario: Administrator lists one User's Sessions
- **WHEN** an authorized operator requests Sessions for a User in an allowed Realm
- **THEN** the system returns bounded status, timestamps, authentication method, Client reference when later modeled, and safe device/network summaries

#### Scenario: Foreign-Realm Session is requested
- **WHEN** an operator requests a Session through a Realm that does not own it
- **THEN** the system applies established non-disclosure behavior

### Requirement: Revoke exact or all User Sessions
The system SHALL support exact Session revocation and all-Session revocation for one User with explicit permissions, transactional audit evidence, and idempotent safe outcomes.

#### Scenario: Revoke one active Session
- **WHEN** an authorized caller revokes a specific active User Session
- **THEN** that Session becomes unusable while the User's other Sessions remain unchanged

#### Scenario: Revoke all Sessions
- **WHEN** an authorized caller revokes all Sessions for a User
- **THEN** every current Session for that User becomes unusable and future Sessions require new authentication

