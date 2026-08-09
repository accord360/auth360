## MODIFIED Requirements

### Requirement: Publish authorization-server metadata per realm
The protocol plane SHALL publish OAuth authorization-server metadata at the URI
derived from each active realm issuer and SHALL advertise authorization, token,
PKCE, grant, response-type, and client-authentication behavior only when that
behavior is implemented and enabled for the realm.

#### Scenario: Discover an active realm
- **WHEN** a caller requests authorization-server metadata for an active realm whose Authorization Code capability is enabled
- **THEN** the system returns the exact issuer, JWKS URI, authorization endpoint, token endpoint, supported `code` response type, authorization-code and refresh grants, S256 PKCE method, and supported token-endpoint authentication methods

#### Scenario: Discover a disabled realm
- **WHEN** a caller requests metadata for a disabled or unknown realm
- **THEN** the system returns a not-found response without exposing realm configuration

#### Scenario: Capability is not implemented
- **WHEN** authorization, token, refresh, or another protocol behavior is not implemented or enabled
- **THEN** the metadata does not advertise that endpoint, grant, response type, or feature as supported
