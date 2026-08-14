## Purpose

Defines Realm User Authorization Code + S256 PKCE behavior for registered applications using authenticated User Sessions and exact protocol bindings.

## ADDED Requirements

### Requirement: Validate User authorization requests exactly
The authorization endpoint SHALL accept only active Realm Clients, exact registered redirect URIs, supported response types, allowlisted scopes, unpredictable state, and S256 PKCE.

#### Scenario: Valid public-client request
- **WHEN** an active public Client requests `code` with an exact redirect URI, allowed scopes, state, and S256 challenge
- **THEN** Auth360 begins or resumes a User authorization interaction bound to those exact values

#### Scenario: Redirect or PKCE is invalid
- **WHEN** the redirect is unregistered or PKCE is absent or weaker than S256
- **THEN** Auth360 rejects the request without sending secrets or unsafe error details to an untrusted URI

### Requirement: Bind authorization to a current User Session
Authorization completion SHALL require a current active User Session and SHALL bind the code to its stable Principal, Session, Client, Realm, redirect URI, scopes, nonce when present, and authorization request state.

#### Scenario: Existing Session is valid
- **WHEN** a User has a current Session satisfying the request
- **THEN** Auth360 can continue authorization without re-collecting credentials unless Realm policy requires reauthentication

#### Scenario: Session becomes invalid
- **WHEN** the Session or Principal is revoked, disabled, or expired before code issuance
- **THEN** no code is issued and the interaction requires restart or authentication

### Requirement: Apply explicit consent or trusted-client policy
The system SHALL issue authorization only after the User grants requested scopes or an explicit Realm policy marks that Client and scope set as trusted.

#### Scenario: New consent is required
- **WHEN** an untrusted Client requests scopes not covered by existing valid consent
- **THEN** the User sees the Client identity and exact requested scopes and can allow or deny them

#### Scenario: Consent is denied
- **WHEN** the User denies authorization
- **THEN** no code is issued and a standards-safe denial is returned only to the validated redirect URI

### Requirement: Issue single-use authorization codes
Authorization codes SHALL be short-lived, opaque, verifier-only at rest, single-use, and atomically consumed with exact Client, redirect, and PKCE validation.

#### Scenario: Valid code exchange
- **WHEN** the bound Client submits the unexpired code, exact redirect URI, and matching PKCE verifier
- **THEN** Auth360 consumes the code once and returns the tokens authorized by the grant

#### Scenario: Code is replayed
- **WHEN** a consumed or expired code is submitted
- **THEN** Auth360 returns a safe OAuth error and no tokens

