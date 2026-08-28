# realm-user-directory Specification

## Purpose
Defines application users whose identity, identifiers, credentials, sessions, and lifecycle are owned by exactly one OAuth authorization-server Realm.

## Requirements

### Requirement: Own every application User through one Realm
Every Realm User SHALL belong to exactly one Realm and SHALL have no management User, Tenant mapping, or cross-Realm identity implied by matching profile or identifier data.

#### Scenario: Same email exists in two Realms
- **WHEN** the same normalized email is registered independently in two Realms
- **THEN** Auth360 stores two unrelated Realm Users with independent credentials and lifecycle

#### Scenario: Cross-Realm User reference is submitted
- **WHEN** an operation in one Realm references a Realm User owned by another Realm
- **THEN** Auth360 returns a non-disclosing not-found or validation response and changes no state

### Requirement: Scope identifiers and credentials to a Realm User
Realm User identifiers and credentials SHALL resolve only within their owning Realm, and identifier uniqueness SHALL be enforced within that Realm rather than across Auth360.

#### Scenario: Authenticate with a Realm-local identifier
- **WHEN** an active Realm User presents a valid identifier and credential at its Realm issuer
- **THEN** Auth360 authenticates only the User resolved inside that Realm

#### Scenario: Credential from another Realm is presented
- **WHEN** credentials valid in one Realm are presented to another Realm
- **THEN** Auth360 returns a bounded authentication failure and creates no session

### Requirement: Maintain Realm-local sessions and lifecycle
Realm User sessions SHALL be bound to one Realm and User, SHALL be revocable, and SHALL fail closed when the User or credential security state changes.

#### Scenario: Realm User is disabled
- **WHEN** an authorized Realm administrator disables a Realm User
- **THEN** Auth360 prevents new login and rejects or revokes that User's active Realm sessions according to the documented revocation policy

### Requirement: Require credential recovery for migrated Realm subjects
Realm subjects whose independent credentials are unavailable during migration SHALL become `claim_required` Realm Users and SHALL NOT authenticate until an authorized, verified recovery flow establishes a new Realm credential.

#### Scenario: Migrated Realm User attempts login before recovery
- **WHEN** a `claim_required` Realm User presents any credential before completing verified recovery
- **THEN** Auth360 returns the same bounded failure as invalid credentials and creates no session

#### Scenario: Migrated Realm User completes verified recovery
- **WHEN** the approved recovery flow verifies control of a Realm-local identifier and establishes a valid credential
- **THEN** Auth360 activates the Realm User and permits subsequent Realm-local authentication

### Requirement: Provision a distinct Realm User from a management User
An authorized administrator SHALL be able to select themselves or another management User visible in the owning Tenant and provision a separate Realm User using that management User's verified primary email and display name as initial profile data. Provisioning SHALL NOT share identifiers, credentials, sessions, lifecycle, or permissions between the two identity planes.

#### Scenario: Administrator provisions themselves for testing
- **WHEN** an authorized management User selects themselves in a Realm's test-user setup
- **THEN** Auth360 creates a claim-required Realm User in that Realm and sends a Realm-specific activation link to the verified email

#### Scenario: Administrator provisions another management User
- **WHEN** an authorized administrator selects another management User visible in the same Tenant
- **THEN** Auth360 creates a separate Realm User without granting the selected management User any Realm administration permission

#### Scenario: Selected management email is unverified
- **WHEN** the selected management User has no verified primary email
- **THEN** Auth360 rejects provisioning without creating a Realm identity or sending a link

#### Scenario: Realm already owns that email
- **WHEN** a Realm User already owns the selected normalized email
- **THEN** Auth360 reports the existing Realm-local identity without merging it with or overwriting it from the management User

#### Scenario: Selected management User is outside the Tenant
- **WHEN** provisioning references a management User not visible in the Realm's owning Tenant
- **THEN** Auth360 returns a non-disclosing not-found response and changes no identity

#### Scenario: Provisioning is reachable in standalone mode
- **WHEN** an authorized administrator of a standalone deployment opens the Realm's Users setup step
- **THEN** the console offers a Realm User list-and-create screen equivalent to managed mode's, without requiring an already-known Realm User identifier to reach it

### Requirement: Activate the provisioned Realm credential by email
The activation link SHALL be single-use, time-bounded, Realm-bound, and delivered through the configured communication sink. Completing it SHALL establish an independent Realm credential and activate only the provisioned Realm User.

#### Scenario: Recipient completes activation
- **WHEN** the recipient follows a valid activation link and establishes a supported Realm credential
- **THEN** Auth360 activates the Realm User and permits Realm-local authentication without changing the management credential or session

#### Scenario: Activation link is invalid or replayed
- **WHEN** a malformed, expired, consumed, or wrong-Realm activation token is submitted
- **THEN** Auth360 returns one bounded failure, creates no session, and exposes no token state

#### Scenario: Activation is issued locally
- **WHEN** `ENVIRONMENT=local` and provisioning succeeds
- **THEN** Auth360 prints the recipient and activation URL through the explicit `[auth360-development-communication]` console sink and does not require an email provider

#### Scenario: Activation is issued outside local development
- **WHEN** the environment is not local
- **THEN** Auth360 uses the configured communication provider and never falls back to logging the activation URL

#### Scenario: Activation delivery fails after the Realm User is created
- **WHEN** provisioning has already created the claim-required Realm User and the subsequent activation-link delivery fails
- **THEN** Auth360 reports the created identity with its delivery outcome instead of a request failure, and permits an authorized administrator to resend the activation link to the same Realm User without hitting a duplicate-identity conflict
