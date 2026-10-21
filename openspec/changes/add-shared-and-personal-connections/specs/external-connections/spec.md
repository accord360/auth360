## Purpose

Background automation needs configured shared credentials, while user-facing applications need each user's authorized account. Both modes must work for the same provider without confusing ownership with OAuth, API-key, bearer or Basic authentication.

## ADDED Requirements

### Requirement: Separate ownership from authentication method
A supported provider SHALL allow shared and personal connection ownership independently of its supported authentication methods, with each connection representing a specific external account and context.

#### Scenario: Shared API key
- **WHEN** an administrator configures a shared API-key connection
- **THEN** authorized automation can later use that static credential without OAuth consent or refresh

#### Scenario: Two accounts
- **WHEN** a User connects two Salesforce orgs under one provider configuration
- **THEN** both remain independently identifiable and require explicit selection when ambiguous

### Requirement: Bind interactive authorization to the originating subject
OAuth authorization sessions SHALL bind provider, connection, Realm, initiating verified application subject and registered continuation, and SHALL complete only once for the same originating subject.

#### Scenario: Forwarded URL
- **WHEN** another application user completes a forwarded authorization URL
- **THEN** Auth360 does not attach that provider authorization to the original user

#### Scenario: Provider email differs
- **WHEN** the intended initiating user authorizes a provider account with another email
- **THEN** session binding uses verified application identity rather than requiring email equality

### Requirement: Maintain secrets and refresh lifecycle safely
Connection secrets SHALL remain encrypted and absent from administrative reads; OAuth refresh SHALL serialize updates, preserve rotated versions and distinguish invalid authorization from transient provider failures.

#### Scenario: Refresh races
- **WHEN** two replicas request fresh credentials for one connection
- **THEN** one serialized refresh updates the current version without stale overwrite

#### Scenario: Provider times out
- **WHEN** a provider request fails temporarily
- **THEN** the connection reports a retryable failure without requiring consent solely because of the outage

#### Scenario: Credential reference crosses context
- **WHEN** a connection references a secret with another Realm, owner binding or credential purpose
- **THEN** the connection service rejects use without decrypting or returning the value

### Requirement: Disconnect and reconnect explicitly
Disconnect SHALL immediately deny local credential retrieval, revoke local grants and track remote revocation separately; missing personal access SHALL NOT fall back to a shared connection.

#### Scenario: Personal connection missing
- **WHEN** an application requests a User's personal Salesforce access while a shared connection exists
- **THEN** the flow requests personal setup/consent and returns no shared credential

#### Scenario: Remote revoke fails
- **WHEN** disconnect succeeds locally but the provider is unavailable
- **THEN** local access remains denied and remote revocation is reported pending or failed
