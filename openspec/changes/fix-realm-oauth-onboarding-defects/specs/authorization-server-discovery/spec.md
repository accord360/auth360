## MODIFIED Requirements

### Requirement: Publish authorization-server metadata per realm
Each ready Realm SHALL publish OAuth authorization-server metadata derived from its issuer and SHALL advertise the implemented authorization endpoint, token endpoint, authorization-code and refresh grants, `code` response type, S256 PKCE, and supported Client authentication methods. Realm-wide readiness SHALL use exactly the same grant-type, PKCE, and Client-type/authentication-method validity rules enforced at Client configuration time, so that a Client configuration accepted by Client validation can never independently disqualify the Realm's readiness.

#### Scenario: Discover an active realm
- **WHEN** a caller requests metadata for an active Realm with usable signing and authorization configuration
- **THEN** Auth360 returns the exact issuer, JWKS URI, authorization endpoint, token endpoint, supported grants, response type, PKCE method, and Client authentication methods

#### Scenario: Discover a realm with revocation and introspection implemented
- **WHEN** a caller requests metadata for an active Realm where token revocation and introspection are implemented and enabled
- **THEN** the metadata additionally includes `revocation_endpoint` and `introspection_endpoint`

#### Scenario: Discover a disabled realm
- **WHEN** a caller requests metadata for a disabled or unknown Realm
- **THEN** Auth360 returns not-found without exposing configuration

#### Scenario: Capability is not implemented
- **WHEN** authorization, token, or signing behavior is unavailable for the Realm
- **THEN** Auth360 fails Realm readiness and does not publish metadata that claims the Realm can issue

#### Scenario: A realm's scope catalog changes
- **WHEN** a Realm's active resource servers add, remove, or change scopes
- **THEN** subsequent metadata requests reflect the updated `scopes_supported` list and use a changed cache validator

#### Scenario: A legally configured Client does not degrade Realm readiness
- **WHEN** an active Client is configured with `authorization_code` and mandatory PKCE but without `refresh_token`, a combination Client validation accepts
- **THEN** Auth360 does not disqualify the Realm's readiness because of that Client
