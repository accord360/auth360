## ADDED Requirements

### Requirement: Maintain verified operator email identity
Auth360 SHALL associate a self-service Operator with one globally unique normalized verified email while preserving legacy login names and keeping Operator identity distinct from Realm User identity.

#### Scenario: Verified customer authenticates by email
- **WHEN** an active operator presents a verified email and correct current credential through the operator interaction
- **THEN** Auth360 authenticates the same Operator subject used for management authorization

#### Scenario: Legacy operator authenticates by login name
- **WHEN** an existing bootstrap-provisioned operator presents its login name and correct current credential
- **THEN** Auth360 preserves the existing login behavior without requiring a fabricated verified email

#### Scenario: Realm User email matches an Operator email
- **WHEN** a Realm User identifier has the same normalized value as an Operator email
- **THEN** Auth360 keeps the subjects, credentials, Sessions, permissions, and protocol tokens separate

### Requirement: Keep signup secrets out of persistent public surfaces
Pending-signup passwords SHALL be stored only as resource-hardened verifiers, and verification secrets SHALL be stored only as keyed verifiers and excluded from responses, normal logs, errors, audit metadata, SSR, hydration, and browser persistence.

#### Scenario: Inspect pending signup state
- **WHEN** pending signup metadata is read internally or through supported administration
- **THEN** no password, password verifier, verification secret, or secret-bearing URL is returned

