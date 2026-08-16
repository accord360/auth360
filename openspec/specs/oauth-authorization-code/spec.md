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
The console authorization flow SHALL authenticate an active Account, bind the authorization code and tokens to its revocable session, and resolve management authority from the selected Workspace User.

#### Scenario: Account completes console authorization
- **WHEN** an active Account completes a valid confidential Client authorization interaction with S256 PKCE
- **THEN** Auth360 issues a single-use code bound to the Account session and returns to the exact registered redirect URI

#### Scenario: Selected Workspace membership becomes inactive
- **WHEN** a management token resolves a disabled or removed Workspace User membership
- **THEN** the management API rejects Workspace operations and requires refreshed context

