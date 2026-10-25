## ADDED Requirements

### Requirement: Separate connection credential purposes
Shared cryptographic adapters SHALL protect upstream connection credentials and connection transactions using distinct authenticated purposes while preserving existing context encodings. Shared mechanisms SHALL NOT confer authority to use credentials or merge customer and workforce identity state. Product deployments SHALL select independent custody material.

#### Scenario: Purpose substitution
- **WHEN** protected upstream refresh material is used as a local refresh verifier, access credential, connector secret or connection transaction
- **THEN** the incompatible context is rejected

#### Scenario: Existing protected records
- **WHEN** support for the new purposes is introduced
- **THEN** existing supported encrypted records and verifiers remain readable/verifiable under their original unchanged context encodings

#### Scenario: Separate product deployment
- **WHEN** another product reuses the shared adapters with its own custody and persistence
- **THEN** it gains no access to customer connections, grants or identity state

### Requirement: Explicit product and deployment custody namespace
New vault purpose contexts SHALL bind a trusted product namespace, immutable deployment identity, directory, owner, connection and credential generation. Existing purpose encodings SHALL remain unchanged. Namespace selection SHALL come from trusted composition rather than request fields, and products SHALL use independent custody material and persistence.

#### Scenario: Cross-product ciphertext substitution
- **WHEN** protected material is presented under another product or deployment namespace
- **THEN** authentication fails even if directory and owner identifiers coincide

#### Scenario: Compatibility fixtures
- **WHEN** new context versions are introduced
- **THEN** regression fixtures verify existing purpose discriminants and encoded contexts remain compatible
