## Purpose

Defines public Account signup, verification, login, Workspace creation, invitations, and activation without exposing identity or invitation state.

## ADDED Requirements

### Requirement: Create the first Workspace atomically
Auth360 SHALL complete verified signup by atomically creating an active Account, verified identifier, personal Workspace, Workspace User, and owner administration assignment.

#### Scenario: Verification succeeds
- **WHEN** a pending signup presents its current unexpired one-time verification secret
- **THEN** Auth360 creates all onboarding records once and directs the Account to its Workspace console

#### Scenario: Verification is invalid or consumed
- **WHEN** a verification secret is invalid, expired, replaced, or already consumed
- **THEN** Auth360 returns a safe failure and creates no partial Account or Workspace

### Requirement: Keep public signup and login non-enumerating
Public signup, resend, invitation, and authentication responses SHALL not disclose whether an email belongs to an Account, pending signup, invitation, or Workspace User.

#### Scenario: Existing email is submitted to signup
- **WHEN** a caller submits an email already claimed by an Account
- **THEN** Auth360 returns the same public response shape used for an acceptable new submission

### Requirement: Activate Workspace invitations safely
Auth360 SHALL bind an invitation to one normalized email, target Workspace, inviter, intended role or permissions, expiry, and lifecycle state.

#### Scenario: Existing verified Account is invited
- **WHEN** an authorized User invites an email already verified by an active Account
- **THEN** Auth360 creates or updates the Workspace User membership immediately and makes it visible in that Account's console

#### Scenario: Unknown email is invited
- **WHEN** no verified Account owns the normalized email
- **THEN** Auth360 retains an expiring invitation and activates it only after that exact email is verified

### Requirement: Keep communication delivery replaceable
Auth360 SHALL emit verification and invitation messages through a communication boundary, permit link logging only in explicit development/test mode, and fail closed when production delivery is unavailable.

#### Scenario: Development logging is enabled
- **WHEN** a local signup or invitation requires delivery
- **THEN** Auth360 logs the bounded one-time link to the selected development sink without logging passwords or stored verifiers

