# OpenID Connect Discovery Specification

## Purpose

Provides the OpenID Connect authentication layer on top of Auth360's OAuth authorization server: a real discovery document, ID token issuance for the `openid` scope, and a UserInfo endpoint, so standard OIDC client libraries can authenticate against a realm.

## Requirements

### Requirement: Publish an OpenID Provider discovery document
Once a realm satisfies OIDC readiness (an active signing key, ID token issuance enabled, and UserInfo implemented), the protocol plane SHALL serve a discovery document at `/realms/{slug}/.well-known/openid-configuration` containing the realm's issuer, `jwks_uri`, `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `scopes_supported` (including `openid`), `response_types_supported`, `subject_types_supported: ["public"]`, and `id_token_signing_alg_values_supported: ["ES256"]`.

#### Scenario: Discover an OIDC-ready realm
- **WHEN** a caller requests OpenID Provider discovery for an active realm with OIDC readiness satisfied
- **THEN** the system returns a discovery document containing the realm's issuer, JWKS URI, authorization endpoint, token endpoint, UserInfo endpoint, supported scopes, subject type, and ID token signing algorithm

#### Scenario: Realm is not yet OIDC-ready
- **WHEN** a caller requests OpenID Provider discovery for a realm that has not satisfied OIDC readiness
- **THEN** the system returns a not-found response rather than a partial or misleading document

### Requirement: Issue an ID token for the openid scope
When an authorization-code or refresh-token grant includes the `openid` scope, the token endpoint SHALL issue an ID token alongside the access token, containing at minimum `iss`, `sub` (the realm user identifier), `aud` (the client id), `exp`, `iat`, and `auth_time`, signed with the realm's active ES256 signing key.

#### Scenario: Authorization-code grant requests the openid scope
- **WHEN** a client completes an authorization-code grant with `openid` among the approved scopes
- **THEN** the token response includes an `id_token` whose claims identify the realm user, the client as audience, and the authentication time

#### Scenario: Grant does not request the openid scope
- **WHEN** a client completes a grant without the `openid` scope
- **THEN** the token response does not include an `id_token`

#### Scenario: Refresh grant renews an OIDC session
- **WHEN** a client redeems a refresh token whose original grant included `openid`
- **THEN** the token response includes a freshly issued `id_token` reflecting current user and client state

### Requirement: Publish authenticated user claims at a UserInfo endpoint
The protocol plane SHALL serve `GET /realms/{slug}/oidc/userinfo`, returning claims for the subject of a valid, unexpired access token that includes the `openid` scope, filtered to the claims permitted by that token's granted scopes (for example `email` only when the `email` scope was granted).

#### Scenario: Valid bearer token requests claims
- **WHEN** a caller presents a valid access token containing the `openid` scope to the UserInfo endpoint
- **THEN** the system returns the `sub` claim and any additional claims permitted by the token's other granted scopes

#### Scenario: Token lacks the openid scope
- **WHEN** a caller presents a valid access token that does not include the `openid` scope
- **THEN** the system rejects the request rather than returning user claims

#### Scenario: Token is missing, expired, or invalid
- **WHEN** a caller presents no bearer token, an expired token, or a token that fails signature verification
- **THEN** the system returns an unauthorized response with a `WWW-Authenticate` challenge and no claims
