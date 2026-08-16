## ADDED Requirements

### Requirement: Manage Client User assignments
Authorized Workspace Users SHALL be able to manage explicit assignments between Users and Clients in the same Workspace with bounded collection, revision, non-disclosure, and audit behavior.

#### Scenario: Assign a User to a Client
- **WHEN** an administrator with the required Client assignment permission selects an active User in the same Workspace
- **THEN** Auth360 creates or reactivates the exact Client assignment and returns safe metadata

#### Scenario: Assignment references a foreign User
- **WHEN** the supplied User does not belong to the Client's Workspace
- **THEN** Auth360 returns a non-disclosing not-found or validation response

