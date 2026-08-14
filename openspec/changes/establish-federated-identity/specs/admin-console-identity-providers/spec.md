## Purpose

Defines capability- and permission-gated administration of external provider Connections and User identity links without disclosing provider secrets or tokens.

## ADDED Requirements

### Requirement: Administer Connection lifecycle safely
The console SHALL provide provider-specific Connection forms, safe status, exact callback guidance, credential rotation, testing, enablement, and disablement only when backed by advertised capabilities and operator permissions.

#### Scenario: Configure a provider secret
- **WHEN** an authorized operator submits a new provider credential
- **THEN** the console sends it through a protected mutation, clears it after the terminal response, and never displays it again

#### Scenario: Test a Connection
- **WHEN** an authorized operator requests a Connection test
- **THEN** the console displays only bounded server-derived readiness and correlation evidence

### Requirement: Show User links as identity evidence
The console SHALL show provider type, Connection, immutable external subject reference, safe claims metadata, link status, and timestamps without displaying provider tokens or treating provider email as the User ID.

#### Scenario: Inspect a User's linked identities
- **WHEN** an authorized operator opens the User identity section
- **THEN** each link is visibly distinct from Auth360 identifiers, credentials, and Sessions

### Requirement: Confirm disabling and unlinking consequences
The console SHALL use explicit Realm- and target-aware confirmation for Connection disablement and identity unlinking and SHALL state only backend-supported consequences.

#### Scenario: Disable a Connection
- **WHEN** an operator confirms disablement
- **THEN** the dialog states that new login through the Connection stops while canonical Users and links are preserved

