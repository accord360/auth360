# OAuth Authorization Code Specification

## Purpose

Defines the realm-scoped OAuth Authorization Code and token behavior needed for a confidential console backend to authenticate operators safely.

## Requirements

### Requirement: Return standards-safe protocol errors
Authorization and token endpoints SHALL use bounded OAuth error responses and
SHALL NOT include credentials, verifiers, codes, tokens, internal database
errors, or untrusted redirect targets.

#### Scenario: Token request is invalid
- **WHEN** the token endpoint rejects malformed, expired, replayed, or mismatched grant input
- **THEN** it returns a safe protocol error and no token material

### Requirement: Authenticate the console through an Account
The application authorization flow SHALL authenticate an active Realm User from the authorization request's Realm, require S256 PKCE, bind authorization codes and tokens to its revocable Realm session, and resolve only Client access, approved scopes, and application authorization from that Realm. Management Users and Tenant authority SHALL not participate in this flow.

#### Scenario: Account completes console authorization
- **WHEN** an active Realm User completes a valid Client authorization interaction with S256 PKCE
- **THEN** Auth360 issues a single-use code bound to that Realm User session and returns it only to the exact registered redirect URI

#### Scenario: Selected Workspace membership becomes inactive
- **WHEN** a token or refresh operation resolves a disabled Realm User or revoked Realm session
- **THEN** Auth360 rejects the operation according to the documented revocation policy and issues no new token material

#### Scenario: Management User presents management credentials
- **WHEN** management credentials are presented to the application authorization flow
- **THEN** Auth360 treats them as invalid Realm credentials and grants no application authority

### Requirement: Issue and rotate Realm token material
Auth360 SHALL issue short-lived Realm-signed access tokens and opaque refresh tokens, rotate refresh tokens on every successful use, revoke the refresh family when a consumed token is replayed, and SHALL enforce DPoP proof-of-possession identically across every token grant whenever the Client, Realm, or resource requires it.

#### Scenario: Authorization code is exchanged
- **WHEN** the exact Client presents an unexpired single-use code, matching redirect URI, and valid S256 verifier
- **THEN** Auth360 consumes the code and issues bounded token material for that Realm User and approved authority

#### Scenario: Refresh token is replayed
- **WHEN** a previously consumed refresh token is presented again
- **THEN** Auth360 revokes its refresh family and issues no token material

#### Scenario: DPoP is required for an interactive grant
- **WHEN** the Client, the Realm's DPoP policy, or a requested resource requires DPoP and an authorization-code exchange or refresh request omits or fails a valid DPoP proof
- **THEN** Auth360 rejects the request and issues no token material, exactly as it already does for the client-credentials grant

#### Scenario: DPoP-bound token is issued through authorization code or refresh
- **WHEN** a DPoP proof is required and valid for an authorization-code exchange or refresh request
- **THEN** the issued access token is bound to the proof key via its confirmation claim, matching the client-credentials grant's binding behavior
