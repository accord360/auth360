# OAuth Token Revocation Specification

## Purpose

Lets a client explicitly revoke a refresh token per RFC 7009, so a compromised or no-longer-needed grant can be terminated before it would otherwise expire, rather than relying on TTL alone.

## Requirements

### Requirement: Revoke a refresh token
The protocol plane SHALL serve `POST /realms/{slug}/oauth/revoke`, authenticated as the client that owns the token, and SHALL revoke the presented refresh token and every other refresh token in its rotation family when the token is valid and owned by the authenticated client.

#### Scenario: Client revokes its own refresh token
- **WHEN** an authenticated client submits a refresh token it owns to the revocation endpoint
- **THEN** the system revokes that token and every token in its rotation family, and subsequent use of any of them is rejected

#### Scenario: Client submits a token it does not own
- **WHEN** an authenticated client submits a refresh token belonging to a different client
- **THEN** the system does not revoke the token

### Requirement: Do not signal token validity through revocation responses
Per RFC 7009 section 2.2, the revocation endpoint SHALL return a success response whether the submitted token was valid, already revoked, expired, or malformed, so the endpoint cannot be used to probe token validity.

#### Scenario: Revoke an already-revoked or unknown token
- **WHEN** a client submits a token that is already revoked, expired, or not recognized
- **THEN** the system returns the same success response as a live revocation, without indicating which case occurred

### Requirement: Advertise the actual scope of revocation
Because Auth360 access tokens are self-contained signed JWTs verified locally by resource servers, revoking a refresh token SHALL NOT retroactively invalidate access tokens already issued under that grant; those access tokens remain valid until their own expiration unless a resource server checks `oauth-token-introspection`.

#### Scenario: Access token issued before revocation
- **WHEN** a refresh token is revoked after an access token was already issued from that grant
- **THEN** the previously issued access token continues to verify successfully against the realm's JWKS until it expires
