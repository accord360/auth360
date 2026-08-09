# OAuth Authorization Code Specification

## Purpose

Defines the realm-scoped OAuth Authorization Code and token behavior needed for a confidential console backend to authenticate operators safely.

## Requirements

### Requirement: Validate authorization requests exactly
The authorization endpoint SHALL accept only registered active clients, exact
redirect URIs, supported response types and scopes, an unpredictable state
value, and an S256 PKCE challenge.

#### Scenario: Valid console authorization request
- **WHEN** the registered console client submits an exact redirect URI, `code` response type, supported scopes, state, and S256 challenge
- **THEN** Auth360 begins or resumes an operator authentication interaction bound to those exact values

#### Scenario: Redirect URI differs
- **WHEN** an authorization request uses an unregistered or normalized variant of a redirect URI
- **THEN** Auth360 rejects the request without redirecting secrets or error details to that URI

#### Scenario: PKCE is missing or weak
- **WHEN** an authorization request omits PKCE or uses a method other than S256
- **THEN** Auth360 rejects the request and issues no authorization code

### Requirement: Issue single-use authorization codes
Authorization codes SHALL be short-lived, opaque, single-use, bound to the
operator, session, client, exact redirect URI, scopes, and PKCE challenge, and
stored only as verifiers.

#### Scenario: Operator approves a valid interaction
- **WHEN** an authenticated authorized operator completes the pending interaction
- **THEN** Auth360 returns one short-lived code to the exact registered redirect URI with the original state

#### Scenario: Authorization code is replayed
- **WHEN** a consumed or expired authorization code is exchanged
- **THEN** Auth360 rejects the exchange and returns no tokens

### Requirement: Exchange codes through an authenticated token endpoint
The token endpoint SHALL authenticate the confidential console client, verify
the exact redirect URI and PKCE verifier, and issue bounded tokens only for the
code's operator, realm assignments, and scopes.

#### Scenario: Valid code exchange
- **WHEN** the bound confidential client exchanges an unexpired code with the exact redirect URI and matching verifier
- **THEN** Auth360 consumes the code atomically and issues a short-lived access token plus a rotatable refresh token

#### Scenario: Client, redirect, or verifier does not match
- **WHEN** any token request binding differs from the authorization interaction
- **THEN** Auth360 rejects the request, consumes no valid grant for another client, and discloses no credential detail

### Requirement: Bind management tokens to current authorization
Management access tokens SHALL be opaque, audience-bound, short-lived values
stored only as verifiers and bound to the minimum stable subject, session,
client, realm-assignment revision, and permission revision state needed by the
management API.

#### Scenario: Token is valid
- **WHEN** the management API receives a valid unexpired token for its audience and an active session
- **THEN** it resolves current operator authorization before performing the requested action

#### Scenario: Session or authorization revision is stale
- **WHEN** a token references a revoked session or obsolete authorization revision
- **THEN** the management API rejects it and requires refreshed operator context

### Requirement: Return standards-safe protocol errors
Authorization and token endpoints SHALL use bounded OAuth error responses and
SHALL NOT include credentials, verifiers, codes, tokens, internal database
errors, or untrusted redirect targets.

#### Scenario: Token request is invalid
- **WHEN** the token endpoint rejects malformed, expired, replayed, or mismatched grant input
- **THEN** it returns a safe protocol error and no token material
