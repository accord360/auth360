## MODIFIED Requirements

### Requirement: Issue and rotate Realm token material
Auth360 SHALL issue short-lived Realm-signed access tokens and opaque refresh tokens, rotate refresh tokens on every successful use, revoke the refresh family when a consumed token is replayed, and SHALL enforce DPoP proof-of-possession identically across every token grant whenever the Client, Realm, or resource requires it.

#### Scenario: Authorization code is exchanged
- **WHEN** the exact Client presents an unexpired single-use code, matching redirect URI, and valid S256 verifier
- **THEN** Auth360 consumes the code and issues bounded token material for that Realm User and approved authority

#### Scenario: Refresh token is replayed
- **WHEN** a previously consumed refresh token is presented again
- **THEN** Auth360 revokes its refresh family and issues no token material

#### Scenario: DPoP is required for an interactive grant
- **WHEN** the Client, the Realm's DPoP policy, or a requested resource requires DPoP and an authorization-code exchange or refresh request omits or fails a valid DPoP proof
- **THEN** Auth360 rejects the request and issues no token material, exactly as it already does for the client-credentials grant

#### Scenario: DPoP-bound token is issued through authorization code or refresh
- **WHEN** a DPoP proof is required and valid for an authorization-code exchange or refresh request
- **THEN** the issued access token is bound to the proof key via its confirmation claim, matching the client-credentials grant's binding behavior
