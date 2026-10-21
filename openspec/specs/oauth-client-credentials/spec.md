# oauth-client-credentials Specification

## Purpose
Defines confidential machine-to-machine token issuance so agents, services, daemons, and CLIs can obtain Realm access tokens without impersonating a Realm User.

## Requirements

### Requirement: Issue machine access tokens with Client credentials
The Realm token endpoint SHALL accept `grant_type=client_credentials` only from an active confidential Client configured for that grant and authenticated with an active supported credential. Successful issuance SHALL return a Realm-signed access token and SHALL NOT create a Realm User session, refresh-token family, refresh token, or ID token.

#### Scenario: Active machine Client requests allowed scopes
- **WHEN** an active confidential Client authenticates at its Realm token endpoint and requests only its allowed active scopes
- **THEN** Auth360 returns a Bearer access token whose subject and Client identity are the authenticated Client and whose issuer, audience, scope, and expiry are derived from that Realm configuration

#### Scenario: Machine Client omits scope
- **WHEN** an authenticated machine Client omits the scope parameter
- **THEN** Auth360 issues a token only if the resulting audience and authority are unambiguous under the documented Client configuration; otherwise it returns `invalid_scope`

#### Scenario: Client requests a disallowed scope
- **WHEN** a Client requests a scope not actively assigned to it or owned by another Realm
- **THEN** Auth360 returns a bounded `invalid_scope` response and issues no token

#### Scenario: Public Client requests Client credentials
- **WHEN** a public Client or a Client not configured for `client_credentials` requests a machine token
- **THEN** Auth360 returns a bounded OAuth Client or grant error and issues no token

#### Scenario: Client credential is invalid
- **WHEN** the supplied credential is unknown, expired, disabled, or revoked
- **THEN** Auth360 returns the same bounded `invalid_client` response and discloses no credential state

### Requirement: Bind machine authority to Client and resource configuration
Machine access tokens SHALL contain no Realm User, management User, Tenant role, human Role or permission claims. They SHALL include `authz_model: "resource_scopes_v1"` and exact qualified scope names from explicit Client-to-scope grants; User Role membership and consent SHALL NOT participate. Their audiences SHALL be the resource servers owning the approved scopes, and their lifetime and proof-of-possession policy SHALL follow the Realm, Client, and resource configuration.

#### Scenario: Machine token is inspected
- **WHEN** a resource server validates or introspects a machine access token
- **THEN** the token identifies the Client subject, contains only approved scopes and corresponding audiences, and contains no human identity or management authority

#### Scenario: DPoP is required
- **WHEN** Realm, Client, or selected resource policy requires DPoP and a token request lacks valid proof
- **THEN** Auth360 rejects issuance with a bounded OAuth error and issues no bearer-only fallback

### Requirement: Audit machine-token issuance without secrets
Every successful or denied client-credentials issuance against a resolved Client SHALL produce Realm-plane audit evidence attributed to that Client without recording the plaintext credential, DPoP proof, or issued token. A request whose `client_id` does not resolve to a Client in the Realm SHALL NOT produce a Realm-plane audit event, since there is no Client to attribute it to.

#### Scenario: Machine token is issued
- **WHEN** a Client successfully obtains an access token
- **THEN** the committed audit event identifies the Realm, Client, grant, scopes, audiences, and outcome without containing secret or token material

#### Scenario: Machine token is denied for a resolved Client
- **WHEN** a request for a resolved, active Client is denied for an invalid credential, disallowed scope, unconfigured grant, or missing DPoP proof
- **THEN** the committed audit event identifies the Realm, Client, grant, and denial reason without containing secret or token material

#### Scenario: Client identifier does not resolve
- **WHEN** a client-credentials request's `client_id` does not resolve to any Client in the Realm
- **THEN** Auth360 returns the bounded `invalid_client` response and records no Realm-plane audit event for the attempt

### Requirement: Resolve machine scopes by exact Resource Server identity
Client-credentials issuance SHALL resolve only explicitly granted scope IDs and their owning active Resource Servers. It SHALL NOT resolve an unqualified local name or add another audience merely because a different API has an identical local name.

#### Scenario: Two APIs expose read
- **WHEN** a machine Client allowed only `billing:read` requests `billing:read` while another Resource Server defines `reports:read`
- **THEN** the token carries only Billing scope and audience and no Reports authority

#### Scenario: Machine has no human Role
- **WHEN** a valid confidential Client has explicit API scope grants but no Realm User or Role assignment
- **THEN** Auth360 can issue its machine token without creating or resolving a human subject
