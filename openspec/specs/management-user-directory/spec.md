# management-user-directory Specification

## Purpose
Defines Auth360 management identities that authenticate to administer Tenants and Realms without becoming application users of those Realms.

## Requirements

### Requirement: Maintain global management Users
Auth360 SHALL represent each management identity as one global User whose identifiers, credentials, sessions, profile, and lifecycle are independent of every Realm User.

#### Scenario: User administers multiple Tenants
- **WHEN** one authenticated User has active mappings to two Tenants
- **THEN** Auth360 preserves one management identity and separate authorization context for each Tenant

#### Scenario: Realm identifier matches a management identifier
- **WHEN** a Realm User identifier equals a management User identifier
- **THEN** Auth360 treats them as unrelated identities and performs no automatic linking

### Requirement: Protect management authentication
Auth360 SHALL store only approved credential verifiers, rate-limit authentication attempts, issue revocable server-side sessions, and return non-enumerating authentication failures.

#### Scenario: Management login succeeds
- **WHEN** an active User presents a verified identifier and valid active credential
- **THEN** Auth360 creates a bounded management session without exposing credential or session verifiers

#### Scenario: Management login fails
- **WHEN** a caller presents an unknown identifier, incorrect credential, disabled User, or throttled attempt
- **THEN** Auth360 returns the same bounded public failure shape and creates no session

### Requirement: Keep management and application authorization separate
Management Users SHALL receive authority only through management permissions and SHALL NOT receive application OAuth scopes or Client access by virtue of managing a Tenant or Realm.

#### Scenario: Realm administrator lacks application identity
- **WHEN** a User may administer a Realm but has no Realm User in that Realm
- **THEN** Auth360 permits authorized management operations and denies application login as that management User
