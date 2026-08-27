## MODIFIED Requirements

### Requirement: Read and update realm configuration
The Realm administration API SHALL return the resolved Realm and apply authorized valid updates using optimistic revision checks in both standalone and managed modes, and SHALL successfully read a Realm whose stored security configuration is minimal, legacy-shaped, or missing fields introduced by a later change, applying the same documented defaults every other consumer of that configuration uses.

#### Scenario: Read an existing realm
- **WHEN** an authorized administrator requests the resolved Realm
- **THEN** Auth360 returns its lifecycle, issuer, security configuration, and revision

#### Scenario: Read an unknown realm
- **WHEN** an administrator requests an unavailable Realm identifier
- **THEN** Auth360 returns a non-disclosing not-found response

#### Scenario: Update the current revision
- **WHEN** an authorized administrator submits a valid update at the current revision
- **THEN** Auth360 applies it atomically and increments the revision

#### Scenario: Reject a stale update
- **WHEN** an administrator submits an older revision
- **THEN** Auth360 returns a conflict without overwriting current configuration

#### Scenario: Read a realm with minimal stored security configuration
- **WHEN** an authorized administrator requests a Realm whose stored security configuration omits fields added by a later change (for example a freshly bootstrapped Realm seeded with an empty configuration object)
- **THEN** Auth360 returns the Realm using documented default values for the missing fields rather than failing the request
