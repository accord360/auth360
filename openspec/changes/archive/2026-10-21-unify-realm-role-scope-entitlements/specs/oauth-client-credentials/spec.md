## MODIFIED Requirements

### Requirement: Bind machine authority to Client and resource configuration
Machine access tokens SHALL contain no Realm User, management User, Tenant role, human Role or permission claims. They SHALL include `authz_model: "resource_scopes_v1"` and exact qualified scope names from explicit Client-to-scope grants; User Role membership and consent SHALL NOT participate. Their audiences SHALL be the resource servers owning the approved scopes, and their lifetime and proof-of-possession policy SHALL follow the Realm, Client, and resource configuration.

#### Scenario: Machine token is inspected
- **WHEN** a resource server validates or introspects a machine access token
- **THEN** the token identifies the Client subject, contains only approved scopes and corresponding audiences, and contains no human identity or management authority

#### Scenario: DPoP is required
- **WHEN** Realm, Client, or selected resource policy requires DPoP and a token request lacks valid proof
- **THEN** Auth360 rejects issuance with a bounded OAuth error and issues no bearer-only fallback

## ADDED Requirements

### Requirement: Resolve machine scopes by exact Resource Server identity
Client-credentials issuance SHALL resolve only explicitly granted scope IDs and their owning active Resource Servers. It SHALL NOT resolve an unqualified local name or add another audience merely because a different API has an identical local name.

#### Scenario: Two APIs expose read
- **WHEN** a machine Client allowed only `billing:read` requests `billing:read` while another Resource Server defines `reports:read`
- **THEN** the token carries only Billing scope and audience and no Reports authority

#### Scenario: Machine has no human Role
- **WHEN** a valid confidential Client has explicit API scope grants but no Realm User or Role assignment
- **THEN** Auth360 can issue its machine token without creating or resolving a human subject

