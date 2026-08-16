# workspace-user-directory Specification

## Purpose
Defines one secure Auth360 login account with isolated Workspace User memberships, profiles, roles, and lifecycle state across customer Workspaces.
## Requirements
### Requirement: Maintain one global Account per verified login identity
Auth360 SHALL store sign-in credentials and verified identifiers on a global Account and SHALL permit that Account to join multiple Workspaces without creating another password account.

#### Scenario: Verified Account joins another Workspace
- **WHEN** an invitation for the Account's verified email becomes active
- **THEN** Auth360 creates a Workspace User membership for the existing Account and preserves its existing credentials

#### Scenario: Email alone appears to match another identity
- **WHEN** an unverified or Realm-local identifier equals an Account email
- **THEN** Auth360 does not merge or link the identities without proof of control

### Requirement: Maintain one User per Account and Workspace
Auth360 SHALL represent a human inside a Workspace with one Workspace-owned User containing lifecycle, profile, membership, and revision state.

#### Scenario: Account enters a Workspace
- **WHEN** an authenticated Account selects a Workspace where it has an active User membership
- **THEN** Auth360 establishes current context for exactly that Workspace User

#### Scenario: Account lacks membership
- **WHEN** an Account selects an unknown, inactive, or foreign Workspace
- **THEN** Auth360 returns a non-disclosing denial and reveals no Workspace data

### Requirement: Protect Account credentials and sessions
Auth360 SHALL store password verifiers and session handles only in API-private form, apply bounded credential and session lifecycle rules, and never return a password, verifier, raw session token, or refresh token in management responses.

#### Scenario: Account authenticates successfully
- **WHEN** an active Account presents a valid password under allowed rate limits
- **THEN** Auth360 creates a revocable Account session without exposing recoverable credential material

#### Scenario: Login fails
- **WHEN** the email, password, Account state, or rate limit prevents authentication
- **THEN** Auth360 returns a generic bounded failure that does not identify which condition failed

### Requirement: Isolate Workspace User visibility
Every Workspace User lookup, collection, mutation, role, invitation, and assignment operation SHALL be constrained by the current Workspace and effective management permissions.

#### Scenario: User identifier belongs to another Workspace
- **WHEN** a caller supplies a valid User identifier through a different Workspace context
- **THEN** Auth360 does not reveal whether that User exists

### Requirement: Apply lifecycle changes immediately
Disabling an Account SHALL prevent all sign-in and revoke its active sessions, while disabling one Workspace User SHALL remove access only to that Workspace and its Realms and Clients.

#### Scenario: Workspace User is disabled
- **WHEN** an authorized administrator disables a Workspace User
- **THEN** Auth360 invalidates that User's Workspace context, Realm subjects, and Client assignments without disabling the global Account in other Workspaces

