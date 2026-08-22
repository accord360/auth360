## MODIFIED Requirements

### Requirement: Publish authorization-server metadata per realm
The protocol plane SHALL publish OAuth authorization-server metadata at the URI
derived from each active realm issuer and SHALL advertise authorization, token,
PKCE, grant, response-type, scope, response-mode, client-authentication, revocation, and
introspection behavior only when that behavior is implemented and enabled for the realm.

#### Scenario: Discover an active realm
- **WHEN** a caller requests authorization-server metadata for an active realm whose Authorization Code capability is enabled
- **THEN** the system returns the exact issuer, JWKS URI, authorization endpoint, token endpoint, supported `code` response type, supported response modes, authorization-code and refresh grants, S256 PKCE method, supported token-endpoint authentication methods, and `scopes_supported` listing every scope defined by an active resource server in that realm

#### Scenario: Discover a realm with revocation and introspection implemented
- **WHEN** a caller requests metadata for an active realm where token revocation and introspection are implemented and enabled
- **THEN** the metadata additionally includes `revocation_endpoint` and `introspection_endpoint`

#### Scenario: Discover a disabled realm
- **WHEN** a caller requests metadata for a disabled or unknown realm
- **THEN** the system returns a not-found response without exposing realm configuration

#### Scenario: Capability is not implemented
- **WHEN** authorization, token, refresh, revocation, introspection, or another protocol behavior is not implemented or enabled
- **THEN** the metadata does not advertise that endpoint, grant, response type, scope, or feature as supported

#### Scenario: A realm's scope catalog changes
- **WHEN** a realm's active resource servers add, remove, or change scopes
- **THEN** subsequent metadata requests reflect the updated `scopes_supported` list and use a changed cache validator
