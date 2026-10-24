# federated-authentication Specification

## Purpose

Both identity planes currently assume password credentials, including Realm OAuth session validation. Users need Google, Microsoft and custom OIDC sign-in without mandatory local passwords, while retaining secure password login and account recovery.

## Requirements

### Requirement: Authenticate without mandatory local passwords
Both identity planes SHALL support existing password login and enabled OIDC login, including accounts with no local password, and SHALL preserve their independent identities and sessions.

#### Scenario: External-only Realm login
- **WHEN** a permitted external-only Realm User completes valid OIDC login
- **THEN** their Realm session can complete consent, token issuance and refresh without a password credential

#### Scenario: Cross-plane identity
- **WHEN** the same upstream account is used in management and Realm login
- **THEN** each flow resolves only its explicitly linked identity in that plane

### Requirement: Validate federated transactions and account links
OIDC callbacks SHALL validate server-bound state, nonce, issuer, audience, signature, timing and callback context. Linking SHALL require verified control of both accounts and SHALL NOT merge identities from matching email alone.

#### Scenario: Email collision
- **WHEN** an unlinked external identity has the email of an existing account
- **THEN** Auth360 requires an authenticated linking flow and grants no existing account access

#### Scenario: Callback replay
- **WHEN** a consumed or mismatched authorization transaction is submitted
- **THEN** the flow fails safely without creating a session or identity link

### Requirement: Recommend permitted password setup persistently
An authenticated User lacking a local password SHALL receive a persistent non-blocking setup reminder when local-password policy permits it; successful enrollment SHALL resolve the reminder without exposing the password to hydrated state.

#### Scenario: Reminder survives navigation
- **WHEN** a passwordless User signs in and moves across their account surfaces
- **THEN** the setup reminder remains available until enrollment succeeds

#### Scenario: Enterprise SSO forbids passwords
- **WHEN** effective policy disallows local passwords
- **THEN** no setup reminder is shown and password enrollment/login cannot bypass the policy

### Requirement: Preserve account lifecycle and recovery
Federated login SHALL respect current lifecycle, signup/invitation eligibility and session security revisions; unlinking SHALL NOT silently remove the final usable authentication/recovery route.

#### Scenario: Disabled User signs in externally
- **WHEN** a disabled User authenticates successfully with the upstream provider
- **THEN** Auth360 refuses to establish an active local session

#### Scenario: Remove final method
- **WHEN** a User tries to unlink their only permitted authentication method without a recovery path
- **THEN** Auth360 refuses and explains the required recovery or replacement step

### Requirement: Apply method evidence throughout online session validation
Federated sessions SHALL use current permitted authentication-method evidence consistently in session resolution, consent, code exchange, refresh, introspection and UserInfo while preserving lifecycle and revocation checks.

#### Scenario: External-only online token use
- **WHEN** an active external-only Realm User has a valid session and delegated token family
- **THEN** introspection and UserInfo accept the token without requiring a password credential

#### Scenario: Federated method revoked
- **WHEN** the method supporting a federated session is revoked or disabled
- **THEN** affected session and online token operations fail without weakening existing User, Realm or family revocation

#### Scenario: Realm password reminder
- **WHEN** a Realm User needs permitted password setup
- **THEN** the persistent reminder belongs to that Realm identity and creates no management notification recipient
