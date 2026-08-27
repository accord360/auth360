## ADDED Requirements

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
- **THEN** the console offers the same self- or other-administrator provisioning action available in managed mode, without requiring an already-known Realm User identifier to reach it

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

