## ADDED Requirements

### Requirement: Configure complete Realm token policy
The Realm security configuration SHALL define validated lifetimes for access tokens, refresh tokens, agent tokens, and authorization codes, require refresh-token rotation, and retain the Realm DPoP and supported OIDC policy. Existing Realms SHALL retain the current secure default of a fourteen-day refresh-token lifetime unless an administrator changes it.

#### Scenario: Read mandatory security defaults
- **WHEN** an administrator opens a Realm overview
- **THEN** the console shows the effective access-token and refresh-token lifetimes as mandatory settings and summarizes the remaining advanced policy

#### Scenario: Open advanced security settings
- **WHEN** an authorized administrator chooses to customize Realm security
- **THEN** the console shows every supported policy with its effective value, sensible default, allowed range, and security consequence

#### Scenario: Save valid policy
- **WHEN** an administrator submits supported policy values against the current Realm revision
- **THEN** Auth360 applies all values atomically, increments the revision, and uses them for subsequent protocol operations

#### Scenario: Submit unsafe policy
- **WHEN** an administrator submits a lifetime outside its server-enforced range, disables mandatory refresh rotation, or enables an unsupported capability
- **THEN** Auth360 returns a validation error and leaves the Realm policy unchanged

#### Scenario: Submit a stale Realm revision
- **WHEN** an administrator saves policy using an older Realm revision
- **THEN** Auth360 returns a conflict and preserves the newer policy

