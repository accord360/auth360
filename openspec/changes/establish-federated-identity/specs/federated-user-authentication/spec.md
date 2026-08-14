## Purpose

Defines state-bound external login through Google OpenID Connect and Meta OAuth that resolves to canonical Realm Users and Auth360 User Sessions.

## ADDED Requirements

### Requirement: Bind external login to the original Auth360 interaction
Federated login SHALL use unpredictable, single-use, expiring state and provider-appropriate nonce and PKCE values bound to the Realm, Connection, hosted-login interaction, and exact callback.

#### Scenario: Valid external callback
- **WHEN** the provider returns a valid callback matching the pending interaction
- **THEN** Auth360 validates every binding before resolving an external identity

#### Scenario: State, nonce, or callback is replayed or mismatched
- **WHEN** any callback binding is missing, consumed, expired, replayed, or belongs to another Realm or Connection
- **THEN** authentication fails and no User link or Session is created

### Requirement: Authenticate Google through OpenID Connect
Google login SHALL verify the configured issuer, Client audience, signature, nonce, times, subject, and required claims against trusted provider metadata.

#### Scenario: Valid Google ID Token
- **WHEN** Google returns a correctly bound and signed ID Token from the configured issuer
- **THEN** Auth360 resolves identity using the immutable issuer and subject, not email as identity

#### Scenario: Google audience or issuer differs
- **WHEN** the ID Token names another Client or issuer
- **THEN** Auth360 rejects it without provisioning or linking a User

### Requirement: Authenticate Meta through an explicit OAuth adapter
Meta login SHALL exchange and validate provider credentials through the configured Meta endpoints and SHALL NOT claim generic OpenID Connect guarantees that the provider flow does not supply.

#### Scenario: Valid Meta identity response
- **WHEN** the callback code, token exchange, app binding, and provider identity lookup validate
- **THEN** Auth360 resolves the immutable provider subject and permitted profile claims

#### Scenario: Provider token is invalid
- **WHEN** token exchange or provider identity validation fails
- **THEN** Auth360 creates no link or Session and returns a generic external-login failure

### Requirement: Discard login-only provider tokens
Provider access and refresh tokens SHALL be discarded after identity resolution unless a separately approved capability explicitly requires retention.

#### Scenario: Login completes
- **WHEN** provider identity has been verified and mapped to a User
- **THEN** Auth360 creates its own User Session without returning or persisting provider token plaintext

