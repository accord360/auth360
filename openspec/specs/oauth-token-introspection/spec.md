# OAuth Token Introspection Specification

## Purpose

Lets an authorized resource server or client check a token's real-time state per RFC 7662, giving relying parties a way to see revocation and grant state that a self-contained access token's own claims cannot express.

## Requirements

### Requirement: Introspect a token's state
The protocol plane SHALL serve `POST /realms/{slug}/oauth/introspect`, authenticated as a registered client or resource server of that realm, and SHALL return `active: true` with the token's claims (`scope`, `client_id`, `sub`, `exp`, `iat`, `aud`) when the presented token is a currently valid, unrevoked, unexpired token for that realm, or `active: false` otherwise.

#### Scenario: Introspect a live access token
- **WHEN** an authenticated resource server submits a valid, unexpired, unrevoked access token issued for its realm
- **THEN** the system returns `active: true` along with the token's scope, client id, subject, and expiration

#### Scenario: Introspect an expired or revoked token
- **WHEN** an authenticated caller submits a token that has expired or whose refresh-token family was revoked
- **THEN** the system returns `active: false` without further claims

### Requirement: Authenticate and authorize the introspection caller
Introspection SHALL require the caller to authenticate as a client or resource server belonging to the same realm as the token, and SHALL reject callers from a different realm without revealing whether the token exists.

#### Scenario: Caller from a different realm
- **WHEN** an authenticated client or resource server from realm A submits a token issued by realm B
- **THEN** the system returns `active: false` rather than any information about the token

#### Scenario: Unauthenticated introspection request
- **WHEN** a caller submits an introspection request without valid client or resource-server credentials
- **THEN** the system rejects the request before evaluating the token
