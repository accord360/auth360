## Purpose

Defines safe administration of User Session and refresh-family metadata after general-user OAuth/OIDC token issuance is enabled.

## ADDED Requirements

### Requirement: Inspect token-family metadata without tokens
The console SHALL display only safe refresh-family and Session metadata returned by authorized APIs and SHALL never provide raw authorization codes, access tokens, refresh tokens, ID Tokens, or verifiers.

#### Scenario: Inspect a User Session
- **WHEN** an authorized operator opens token state for a User Session
- **THEN** the console shows Client, scopes, audiences, family status, creation, rotation, expiry, and revocation metadata when available

### Requirement: Revoke exact token state explicitly
The console SHALL require consequence-aware confirmation before revoking a refresh family or its parent Session and SHALL refresh only after server-confirmed success.

#### Scenario: Revoke a refresh family
- **WHEN** an authorized operator confirms exact family revocation
- **THEN** that family is submitted by stable ID and the console does not claim unrelated Sessions were revoked

