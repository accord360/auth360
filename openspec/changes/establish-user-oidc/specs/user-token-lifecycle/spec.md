## Purpose

Defines audience-bound access tokens and rotating refresh-token families tied to current User, Session, Client, scope, and Realm security state.

## ADDED Requirements

### Requirement: Issue audience-bound signed access tokens
The system SHALL issue short-lived signed access tokens only for Resource Server audiences and scopes allowed to the Client and authorized by the User grant.

#### Scenario: One Resource Server is authorized
- **WHEN** a valid grant contains scopes owned by one Resource Server
- **THEN** the access token contains that exact audience, stable subject, bounded scopes, issuer, times, token identifier, and approved claims

#### Scenario: Audience is not authorized
- **WHEN** a Client requests an audience or scope outside its allowed associations
- **THEN** token issuance fails without broadening the grant

### Requirement: Bind token validity to security lifecycle
Token verification and protected-resource guidance SHALL require valid signature, issuer, audience, time, and current lifecycle inputs defined by the revocation model.

#### Scenario: Principal or Session is revoked
- **WHEN** a resource performs an online current-state check supported by policy after the Principal or Session is revoked
- **THEN** the token is rejected even if its cryptographic expiry has not elapsed

#### Scenario: Offline JWT validation is used
- **WHEN** a Resource Server validates a JWT without online state
- **THEN** revocation latency is bounded by the advertised short access-token lifetime and key policy

### Requirement: Rotate opaque refresh-token families
Refresh tokens SHALL be opaque, verifier-only at rest, single-use per generation, bound to the User Session and Client, and rotated on every successful refresh.

#### Scenario: Valid refresh
- **WHEN** a current refresh token is presented by its bound Client and Session remains valid
- **THEN** Auth360 consumes it atomically and returns a new access token and next refresh-token generation

#### Scenario: Refresh token is replayed
- **WHEN** a consumed refresh token is presented again
- **THEN** Auth360 revokes the affected family, returns no tokens, and emits safe security evidence

### Requirement: Revoke bounded token state
Authorized lifecycle actions SHALL support revoking an exact refresh family and all refresh families rooted in a User Session without exposing token plaintext.

#### Scenario: Revoke one family
- **WHEN** an authorized caller revokes one refresh family
- **THEN** future refresh for that family fails while unrelated User Sessions remain unchanged

