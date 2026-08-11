# user-password-credentials Specification

## Purpose

Defines API-private administrative password credential storage and lifecycle for Realm Users while preserving password secrecy and deliberately excluding general-user authentication.

## Requirements

### Requirement: Store User passwords only as API-private Argon2id credentials
Auth360 SHALL hash User passwords with the API's reviewed Argon2id implementation, deployment-specific User credential pepper, random salt, and established password bounds, and SHALL keep password values, hashes, salts, and verifiers out of shared response contracts and presentation state.

#### Scenario: Set a valid password
- **WHEN** an authorized operator submits a valid password over a protected management request
- **THEN** the API stores only an Argon2id password hash and lifecycle metadata and returns a safe credential summary

#### Scenario: Reuse the operator hashing implementation
- **WHEN** User credential support is implemented
- **THEN** operator and User password operations call one API-private hashing utility while using separate persistence and separately configured peppers

#### Scenario: User credential pepper is unavailable
- **WHEN** principal identity is enabled without a valid User credential pepper
- **THEN** the API fails readiness or startup rather than advertising or accepting password management

### Requirement: Redact password-bearing management requests
Every shared password-bearing request type SHALL redact its secret from `Debug`, SHALL reject unknown fields according to existing contract policy, and SHALL never serialize the password into a response, URL, audit record, structured log, correlation field, SSR output, hydration payload, raw inspector, or browser persistence.

#### Scenario: Format a password request for debugging
- **WHEN** a password-bearing create or set request is formatted with `Debug`
- **THEN** the output contains a redaction marker and does not contain the supplied password

#### Scenario: Management request fails validation
- **WHEN** password validation or another operation step fails
- **THEN** the structured error identifies the safe field or rule without echoing the value or request body

#### Scenario: Inspect a User as raw JSON
- **WHEN** the console renders the safe public User representation
- **THEN** neither a password field nor password-derived material is present

### Requirement: Maintain at most one active password credential per User
Auth360 SHALL enforce at the database layer that a User has at most one active password credential and SHALL serialize concurrent set, replace, and revoke operations safely within the requested Realm.

#### Scenario: Set the first password
- **WHEN** an authorized operator sets a password for a User with no active credential at the current User revision
- **THEN** Auth360 creates one active credential, advances the User revision, and emits `user.password.set`

#### Scenario: Race two first-password requests
- **WHEN** two valid requests concurrently attempt to set a first password for the same User
- **THEN** at most one commits at the submitted revision and no state with multiple active credentials is observable

#### Scenario: Address a foreign-Realm User
- **WHEN** a credential request uses a valid User ID belonging to another Realm
- **THEN** Auth360 returns the established non-disclosing response and performs no hash or credential mutation

### Requirement: Replace passwords through explicit credential lifecycle
Setting a password for a User that already has an active password credential SHALL revoke the old credential and create a new credential in one transaction rather than overwriting historical credential state.

#### Scenario: Replace an active password
- **WHEN** an authorized operator submits a new valid password at the current User revision
- **THEN** Auth360 locks the current state, revokes the prior credential, creates a new active credential, advances the User revision, and emits `user.password.replaced`

#### Scenario: Replacement audit persistence fails
- **WHEN** the password replacement audit event cannot be committed
- **THEN** both the old credential and User revision remain unchanged and no new credential remains

#### Scenario: Submit a stale User revision
- **WHEN** a password mutation supplies a revision older than the current User revision
- **THEN** Auth360 returns a conflict before changing credential state

### Requirement: Revoke password credentials explicitly
Auth360 SHALL allow an authorized operator to revoke the current active password credential without deleting its historical record and SHALL NOT claim that revocation terminates application Sessions or tokens that do not exist in this change.

#### Scenario: Revoke an active credential
- **WHEN** an operator with `user_credentials_manage` revokes the named active credential at the current User revision
- **THEN** Auth360 marks it revoked, advances the User revision, emits `user.password.revoked`, and returns no replacement secret

#### Scenario: Revoke an inactive credential
- **WHEN** an operator attempts to revoke an already revoked or superseded credential
- **THEN** Auth360 returns a conflict and leaves the User revision and credential history unchanged

#### Scenario: Describe revocation in the console
- **WHEN** the console asks for confirmation
- **THEN** it states that the password credential will be removed and does not promise sign-in, Session, or token effects that are not implemented

### Requirement: Return only safe password credential metadata
Credential read operations SHALL return stable credential ID, status, creation time, and replacement or revocation time when applicable; they SHALL omit last-used data until a later authentication capability records actual use and SHALL never return a password, hash, salt, verifier, or hashing parameters.

#### Scenario: Read the current credential
- **WHEN** an authorized operator opens a User's Credentials section
- **THEN** Auth360 returns safe lifecycle metadata for the active or historical password credential records

#### Scenario: Credential has never authenticated
- **WHEN** no general-user authentication has used the credential
- **THEN** no `last_used_at` field exists in this change's credential contract and the UI does not invent a last-used value

### Requirement: Authorize and audit every password mutation
Password set, replacement, and revocation SHALL require `user_credentials_manage` in the route Realm and SHALL commit an attributed allowlisted audit event with the User as object in the same transaction.

#### Scenario: Unauthorized operator attempts a reset
- **WHEN** an operator without `user_credentials_manage` submits a password mutation
- **THEN** the API denies it before hashing or changing state and records the established denied-operation evidence without secret material

#### Scenario: Password mutation succeeds
- **WHEN** a password lifecycle transaction commits
- **THEN** its audit record includes Realm, User ID, safe credential ID, operator actor, request correlation, event type, and resulting revision but no password-derived material

### Requirement: Exclude User authentication from credential administration
The presence of a User password credential SHALL NOT expose hosted login, a general-user authorization endpoint, token issuance, User Sessions, password recovery, self-service password change, MFA, passkeys, or verification delivery in this change.

#### Scenario: Password credential exists
- **WHEN** an administrator creates or replaces a User password credential
- **THEN** capability discovery reports only administrative identity and credential support and no general-user authentication capability or route becomes available
