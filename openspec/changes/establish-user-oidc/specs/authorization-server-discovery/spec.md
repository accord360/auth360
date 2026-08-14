## MODIFIED Requirements

### Requirement: Publish authorization-server metadata per realm
The protocol plane SHALL publish OAuth authorization-server metadata at the URI derived from each active Realm issuer and SHALL advertise operator or general-user authorization, token, PKCE, grant, response-type, scope, and Client-authentication behavior only when the corresponding complete profile is implemented and enabled for that Realm.

#### Scenario: Discover an active realm
- **WHEN** a caller requests authorization-server metadata for an active Realm whose User Authorization Code capability is enabled
- **THEN** the system returns the exact issuer, JWKS URI, authorization endpoint, token endpoint, supported `code` response type, authorization-code and refresh grants, S256 PKCE method, supported scopes, and supported token-endpoint Client-authentication methods

#### Scenario: Discover the control-plane operator profile
- **WHEN** the configured control Realm exposes only the existing operator-console Authorization Code profile
- **THEN** metadata advertises only that implemented profile and does not imply Realm User authentication or OIDC

#### Scenario: Discover a disabled realm
- **WHEN** a caller requests metadata for a disabled or unknown Realm
- **THEN** the system returns a not-found response without exposing Realm configuration

#### Scenario: Capability is not implemented
- **WHEN** authorization, token, refresh, or another protocol behavior is not implemented or enabled
- **THEN** metadata does not advertise that endpoint, grant, response type, scope, or feature

### Requirement: Gate OpenID Provider discovery until usable
The protocol plane SHALL publish OpenID Provider discovery only when the Realm is enabled for OIDC and every mandatory advertised OpenID Provider capability, including User authentication, authorization, token, signing, ID Token, and UserInfo behavior, is implemented and ready.

#### Scenario: OIDC is not yet usable
- **WHEN** a caller requests OpenID Provider discovery before the Realm has a usable OIDC implementation
- **THEN** the system returns a not-found response rather than a misleading partial provider configuration

#### Scenario: OIDC becomes usable in a later change
- **WHEN** a Realm satisfies the mandatory OIDC discovery contract and OIDC is enabled
- **THEN** discovery is generated from the same issuer, endpoint, algorithm, subject, scope, and claim configuration used by the protocol plane
