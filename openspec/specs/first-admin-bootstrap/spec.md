# first-admin-bootstrap Specification

## Purpose
Defines secure, one-time provisioning of the initial management administrator for fresh Docker and orchestrated Auth360 deployments.

## Requirements

### Requirement: Bootstrap the first administrator out of band
On an uninitialized deployment, Auth360 SHALL accept the initial management identifier and Argon2 password verifier from documented environment variables or mutually exclusive `_FILE` secret inputs.

#### Scenario: Bootstrap from mounted secrets
- **WHEN** a fresh deployment starts with valid identifier and password-verifier files
- **THEN** Auth360 creates the first active management User and the mode-appropriate administration mapping without logging either secret

#### Scenario: Managed bootstrap completes
- **WHEN** a fresh managed deployment bootstraps successfully
- **THEN** the first User receives platform-operator authority and no customer Tenant is created

#### Scenario: Standalone bootstrap completes
- **WHEN** a fresh standalone deployment bootstraps successfully
- **THEN** the first User receives direct built-in Realm-administrator authority over the one configured Realm without a Tenant

#### Scenario: Direct and file inputs conflict
- **WHEN** both a direct value and `_FILE` value are configured for the same bootstrap setting
- **THEN** startup fails closed without creating a partial administrator

### Requirement: Complete bootstrap exactly once
Bootstrap SHALL execute atomically only while no completed bootstrap exists and SHALL permanently ignore or reject bootstrap credentials after successful initialization.

#### Scenario: Initialized container restarts
- **WHEN** a deployment with completed bootstrap restarts while the original bootstrap inputs remain configured
- **THEN** Auth360 creates no User, resets no credential, and preserves current administrator state

#### Scenario: Concurrent first starts occur
- **WHEN** two instances attempt bootstrap concurrently against the same fresh database
- **THEN** exactly one initial administrator is committed and the other instance observes completed bootstrap

### Requirement: Replace bootstrap credentials safely
The bootstrap administrator SHALL be required to replace the initial credential before ordinary administration, and Auth360 SHALL prevent disabling or removing the final effective administrator.

#### Scenario: Bootstrap administrator first signs in
- **WHEN** the initial administrator authenticates with the bootstrap credential
- **THEN** Auth360 permits only credential replacement and bounded account recovery operations until rotation succeeds

#### Scenario: Final administrator is removed
- **WHEN** an operation would leave the deployment with no effective administrator
- **THEN** Auth360 rejects the operation and preserves administrative access
