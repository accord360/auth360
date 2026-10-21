## Purpose

Applications and agents need one API that obtains authorized third-party credentials or returns a user-authorization URL, without each developer building a token vault or refresh coordinator. Background delegation must survive ordinary browser-session expiry while remaining explicitly scoped and revocable.

## ADDED Requirements

### Requirement: Require explicit workload and subject authority
Credential retrieval SHALL require an authenticated permitted workload and applicable connection grant; personal retrieval SHALL also bind a verified Realm or trusted external subject without inferring identity from caller-supplied IDs or email.

#### Scenario: Verified external user
- **WHEN** an allowed workload presents valid configured-issuer subject proof and a matching grant
- **THEN** the broker resolves only that subject's authorized connection

#### Scenario: Forged subject
- **WHEN** a caller submits another user's ID without valid subject proof or delegation
- **THEN** the broker refuses without exposing credentials or connection metadata

### Requirement: Return credentials or actionable authorization state
The broker SHALL return a typed usable credential when authorization is sufficient, an authorization URL when interactive OAuth is needed, pending state while consent is incomplete, or configuration_required when static credentials are missing.

#### Scenario: Expired access token with valid refresh
- **WHEN** an authorized request finds a refreshable provider connection
- **THEN** Auth360 refreshes internally and returns the provider-issued access token without user consent

#### Scenario: Static key missing
- **WHEN** a permitted request references an unconfigured static connection
- **THEN** the response requires configuration and does not fabricate a consent URL

### Requirement: Support revocable offline delegation
Explicit user delegation SHALL allow permitted background access without a live browser session, bounded by delegation expiry, current local lifecycle/policy and provider authorization; revocation SHALL prevent new retrieval immediately.

#### Scenario: Browser session expires
- **WHEN** a valid approved offline grant remains active after the originating browser session expires
- **THEN** the authorized workload can continue retrieving permitted credentials

#### Scenario: Grant revoked
- **WHEN** the User or authorized administrator revokes the delegated grant
- **THEN** subsequent broker calls fail even if an upstream refresh token remains valid

#### Scenario: Session-bound OAuth remains expired
- **WHEN** an offline broker delegation remains valid after its originating browser session expires
- **THEN** broker retrieval uses that independent grant while ordinary OAuth refresh and online session checks continue rejecting the expired session

#### Scenario: Credential released before revocation
- **WHEN** a broker grant is revoked after a provider credential was returned
- **THEN** new retrieval is denied and the documented provider expiry/revocation boundary governs the already-released credential

### Requirement: Bound released credentials to approved authority
The broker SHALL release only credentials whose effective authority fits the current grant, SHALL report actual scopes/expiry where available and SHALL never return provider refresh tokens.

#### Scenario: Provider token too broad
- **WHEN** a cached token exceeds the workload's approved scope set and cannot be downscoped
- **THEN** the broker refuses to release it

#### Scenario: Personal request has no connection
- **WHEN** a personal request has no matching authorization while a shared account is available
- **THEN** the broker requires personal authorization rather than returning shared credentials

### Requirement: Protect authorization continuations and transient failures
Authorization completion SHALL verify the originating User/workload and registered return destination, and outages SHALL remain retryable errors rather than unnecessary consent requests.

#### Scenario: Wrong completion user
- **WHEN** a different user follows a valid authorization URL
- **THEN** the connection/grant is not attached to the original user's context

#### Scenario: Provider outage
- **WHEN** the provider is temporarily unavailable during credential retrieval
- **THEN** the broker returns a safe retryable error and does not revoke consent solely for that reason
