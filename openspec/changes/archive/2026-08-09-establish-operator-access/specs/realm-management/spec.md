## MODIFIED Requirements

### Requirement: Protect the bootstrap control plane
All `/v1` control-plane operations SHALL require either a current authenticated
operator with the exact action and scope permission or the narrowly defined
first-operator bootstrap capability. Missing, invalid, stale, or insufficient
credentials SHALL be rejected and no credential SHALL appear in logs or
responses.

#### Scenario: Call the control plane without a credential
- **WHEN** a caller requests a control-plane operation without a valid operator session or allowed initialization credential
- **THEN** the system rejects the request without performing or disclosing the protected operation

#### Scenario: Operator lacks realm permission
- **WHEN** an authenticated operator requests a realm operation outside their assigned permissions
- **THEN** the API denies or normalizes the request according to the non-disclosure policy and changes no state

#### Scenario: Start without safe administration configuration
- **WHEN** the control plane is enabled outside local development without operator authentication, management authorization, and safe bootstrap state
- **THEN** the API refuses to enable the control-plane routes

#### Scenario: Bootstrap has been disabled
- **WHEN** a caller presents the former bootstrap credential after the first-operator handoff is disabled
- **THEN** the API rejects it without revealing bootstrap or operator state
