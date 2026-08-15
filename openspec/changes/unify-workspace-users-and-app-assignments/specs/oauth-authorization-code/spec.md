## ADDED Requirements

### Requirement: Authenticate the console through an Account
The console authorization flow SHALL authenticate an active Account, bind the authorization code and tokens to its revocable session, and resolve management authority from the selected Workspace User.

#### Scenario: Account completes console authorization
- **WHEN** an active Account completes a valid confidential Client authorization interaction with S256 PKCE
- **THEN** Auth360 issues a single-use code bound to the Account session and returns to the exact registered redirect URI

#### Scenario: Selected Workspace membership becomes inactive
- **WHEN** a management token resolves a disabled or removed Workspace User membership
- **THEN** the management API rejects Workspace operations and requires refreshed context

## REMOVED Requirements

### Requirement: Validate authorization requests exactly
**Reason**: The protocol constraints remain but the interaction authenticates Accounts instead of Operators.
**Migration**: Preserve exact Client, redirect, state, scope, and S256 PKCE validation in the replacement Account flow.

### Requirement: Issue single-use authorization codes
**Reason**: Codes bind to Account sessions rather than Operator sessions.
**Migration**: Invalidate outstanding Operator codes during cutover.

### Requirement: Exchange codes through an authenticated token endpoint
**Reason**: Token subject and authority context change to Account and selected Workspace User.
**Migration**: Preserve confidential Client, redirect, and verifier checks.

### Requirement: Bind management tokens to current authorization
**Reason**: Management tokens now bind to Account session and Workspace User authorization revision.
**Migration**: Revoke or expire Operator-era tokens before enabling unified routes.

