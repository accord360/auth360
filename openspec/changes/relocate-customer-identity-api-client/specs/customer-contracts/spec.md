# Spec Delta

## ADDED Requirements

### Requirement: Stable relocated Customer Identity contracts
The repository SHALL discover the generated Customer Identity client at packages/customer-identity/customer-identity-api-client while preserving the @auth360/customer-identity-api-client package name, public imports and contract artifacts.

#### Scenario: Build and generate after relocation
- **WHEN** a maintained UI or contract generation command resolves the Customer Identity client
- **THEN** it resolves the nested package with identical generated contracts and no active dependency on the former path

#### Scenario: Existing local and historical work
- **WHEN** the package is moved in a dirty checkout
- **THEN** its local contents are preserved and intentionally historical archived records remain intact
