## Purpose

Defines capability- and permission-gated User Session inspection and revocation in the existing Auth360 administration console.

## ADDED Requirements

### Requirement: Show only supported User Session evidence
The console SHALL show User Session metadata only when the backend advertises the capability and the operator has the required Realm permission.

#### Scenario: Session capability is available
- **WHEN** an authorized operator opens a User's Session section
- **THEN** the console displays server-returned bounded Session metadata and exact status without rendering a token browser

#### Scenario: Capability or permission is absent
- **WHEN** the capability is unavailable or the operator lacks permission
- **THEN** the console distinguishes unavailable from forbidden and does not issue an unauthorized Session query

### Requirement: Confirm Session revocation consequences
The console SHALL use explicit confirmation for exact and all-Session revocation, identify the Realm and User, and update only after the API confirms success.

#### Scenario: Revoke one Session
- **WHEN** an authorized operator confirms one Session revocation
- **THEN** the console submits the stable Session ID and refreshes server evidence after success

#### Scenario: Revoke all Sessions
- **WHEN** an authorized operator confirms all-Session revocation
- **THEN** the confirmation states that all current application Sessions for that User will require reauthentication

