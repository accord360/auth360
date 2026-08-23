# customer-account-onboarding Specification

## Purpose
Defines public Account signup, verification, login, Workspace creation, invitations, and activation without exposing identity or invitation state.

## Requirements

### Requirement: Create the first Workspace atomically
Auth360 SHALL complete verified managed signup by atomically creating an active management User, verified management identifier, Tenant, Tenant User mapping, and owner administration mapping, without creating a Realm User or Realm.

#### Scenario: Verification succeeds
- **WHEN** a pending signup presents its current unexpired one-time verification secret
- **THEN** Auth360 creates all management onboarding records once and directs the User to its Tenant console

#### Scenario: Verification is invalid or consumed
- **WHEN** a verification secret is invalid, expired, replaced, or already consumed
- **THEN** Auth360 returns a safe failure and creates no partial User, Tenant, or mapping

### Requirement: Keep public signup and login non-enumerating
Public management signup, resend, invitation, and authentication responses SHALL not disclose whether an email belongs to a management User, pending signup, invitation, or Tenant User mapping.

#### Scenario: Existing email is submitted to signup
- **WHEN** a caller submits an email already claimed by a management User
- **THEN** Auth360 returns the same public response shape used for an acceptable new submission

### Requirement: Activate Workspace invitations safely
Auth360 SHALL bind a management invitation to one normalized email, target Tenant, inviter, intended role or permissions, expiry, and lifecycle state.

#### Scenario: Existing verified Account is invited
- **WHEN** an authorized User invites an email already verified by an active management User
- **THEN** Auth360 creates or updates the Tenant User mapping immediately and makes it visible in that User's console

#### Scenario: Unknown email is invited
- **WHEN** no verified management User owns the normalized email
- **THEN** Auth360 retains an expiring invitation and activates it only after that exact email is verified

### Requirement: Present a spent or invalid verification link as a recoverable page
A one-time management verification link SHALL succeed at most once. When the console receives a link it cannot exercise, it SHALL render a signed-out page that states the link is unusable and offers sign-in and resend without distinguishing whether the link was consumed, expired, malformed, or associated with an existing User.

#### Scenario: Verification link is opened a second time
- **WHEN** a User reopens a verification link whose token was already consumed
- **THEN** the console renders the recoverable page and creates no additional User, Tenant, mapping, or session

#### Scenario: Verification link has expired
- **WHEN** a User opens a verification link after its expiry
- **THEN** the console renders the same page with the same wording used for a consumed link

#### Scenario: Verification link is malformed
- **WHEN** a request carries a missing or malformed verification token
- **THEN** the console renders the same page without revealing whether any token value exists

### Requirement: Keep communication delivery replaceable
Auth360 SHALL emit verification and invitation messages through a communication boundary, permit link logging only in explicit development/test mode, and fail closed when production delivery is unavailable.

#### Scenario: Development logging is enabled
- **WHEN** a local signup or invitation requires delivery
- **THEN** Auth360 logs the bounded one-time link to the selected development sink without logging passwords or stored verifiers
