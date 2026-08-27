# Authorization Server Discovery Specification

## Purpose

Defines realm-specific standards metadata and verification-key discovery without advertising OAuth or OpenID Connect behavior that is not yet implemented.

## Requirements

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

### Requirement: Gate OpenID Provider discovery until usable
The protocol plane SHALL publish OpenID Provider discovery only when the realm
is enabled for OIDC and every mandatory advertised OpenID Provider capability is
implemented and configured.

#### Scenario: OIDC is not yet usable
- **WHEN** a caller requests OpenID Provider discovery before the realm has a usable OIDC implementation
- **THEN** the system returns a not-found response rather than a misleading partial provider configuration

#### Scenario: OIDC becomes usable in a later change
- **WHEN** a realm satisfies the mandatory OIDC discovery contract and OIDC is enabled
- **THEN** the discovery document is generated from the same issuer, endpoint, algorithm, and capability configuration used by the protocol plane

### Requirement: Publish realm JWKS
The protocol plane SHALL publish a realm's currently valid public verification
keys at the `jwks_uri` declared by that realm's metadata.

#### Scenario: Fetch JWKS for an active realm
- **WHEN** a caller requests the JWKS URI for an active realm
- **THEN** the system returns the realm's publishable public JWKs and cache metadata without authentication

#### Scenario: No publishable verification key exists
- **WHEN** an active realm has no key eligible for verification publication
- **THEN** the system returns a valid empty key set and emits an operational signal without leaking key metadata

### Requirement: Keep discovery internally consistent
Discovery responses SHALL use the externally configured issuer and endpoint
base rather than untrusted request host headers, and their cache validators
SHALL change when relevant realm configuration or public key material changes.

#### Scenario: Request uses an unexpected Host header
- **WHEN** a metadata request contains a host value different from the configured external issuer
- **THEN** generated issuer and endpoint URIs remain anchored to the configured realm issuer

#### Scenario: Rotate a published key
- **WHEN** the realm's publishable key set changes
- **THEN** subsequent JWKS responses use a changed cache validator and contain the new publishable set
