# customer-authorization-server Specification

## Purpose

Deliver directory-specific OAuth and OpenID Connect issuance, key custody and revocation with current authorization checks.

## Requirements

### Requirement: Client configuration and truthful discovery

Each directory SHALL manage public/confidential clients, exact redirect registrations, resource audiences, grants and policy. Discovery SHALL expose only implemented configured protocol capabilities and the immutable directory issuer.

#### Scenario: Ready directory
- **WHEN** an active directory has usable keys and a supported configured client
- **THEN** its discovery and public JWKS identify usable endpoints and matching issuer

#### Scenario: Unsupported or incomplete configuration
- **WHEN** a client requires unsupported authentication or interactive UI/signing configuration is absent
- **THEN** configuration or protocol readiness fails closed without advertising unusable capability

#### Scenario: Client secret rotation
- **WHEN** an authorized administrator replaces a confidential client secret at its current revision
- **THEN** the new secret is revealed once and subsequent reads expose metadata only

### Requirement: Safe signing-key custody

Signing SHALL use a configured allowlisted asymmetric backend with no production fallback. Rotation SHALL allow one active key per algorithm and retain public verification overlap; private key material and recoverable credentials SHALL remain protected at rest and absent from administrative reads.

#### Scenario: Rotation overlap
- **WHEN** a staged key activates while previously issued tokens remain valid
- **THEN** JWKS publishes both required verification keys without private material

#### Scenario: Premature retirement or signing outage
- **WHEN** a required key is retired early or production signing fails
- **THEN** the operation fails closed without an insecure fallback

#### Scenario: Secret context substitution
- **WHEN** encrypted provider/key material is copied to another owning context
- **THEN** decryption/use is rejected

### Requirement: Interactive authorization and token exchange

Authorization SHALL require S256 PKCE, exact redirects and client access, preserve directory/session/client/nonce/scope/audience bindings, and issue single-use codes. Exchange SHALL transactionally recheck current authority and produce bounded directory-signed tokens with resource-qualified scopes and no management claims.

#### Scenario: Independent relying party login
- **WHEN** an active customer completes valid login/consent and the client exchanges the code with the correct verifier
- **THEN** the relying party validates issuer/audience/signature/expiry and receives only approved claims

#### Scenario: Invalid or replayed code
- **WHEN** code context, redirect or verifier is wrong, expired or replayed
- **THEN** exchange returns a safe protocol error and no tokens

#### Scenario: Authority changes before exchange
- **WHEN** assignment, membership, resource or scope authority changes after consent
- **THEN** exchange denies the invalidated grant without committing stale authority

#### Scenario: OIDC-only request
- **WHEN** an assigned user requests only permitted intrinsic OIDC scopes
- **THEN** lack of API role scopes alone does not reject OIDC authentication

### Requirement: Refresh and machine issuance

Refresh SHALL rotate opaque tokens atomically, revoke the whole family on replay and never exceed its existing scope/audience ceiling. Machine grants SHALL require eligible confidential clients. Required DPoP SHALL be enforced consistently across grants with proof replay protection and key binding.

#### Scenario: Refresh replay race
- **WHEN** a consumed refresh token is reused concurrently with descendant issuance
- **THEN** family replay semantics prevent continued valid authorization from that family

#### Scenario: Scope expansion or audience drift
- **WHEN** refresh asks for newly granted scopes or a resource audience changed
- **THEN** the existing grant cannot gain authority and invalid bindings require fresh authorization

#### Scenario: Valid machine grant
- **WHEN** an enabled confidential client authenticates for allowed resources/scopes
- **THEN** a bounded client-principal token is issued without a fabricated human identity

#### Scenario: Missing or replayed DPoP proof
- **WHEN** proof-of-possession is required and the submitted proof is absent, invalid or replayed
- **THEN** no grant issues token material

### Requirement: Online validation and logout

UserInfo, introspection, revocation and RP-initiated logout SHALL enforce directory/client/session/family and method evidence consistently, return non-disclosing inactive outcomes where required and validate post-logout redirects. Offline JWT revocation limits SHALL be documented.

#### Scenario: Revoked session
- **WHEN** a session or supporting authentication method is revoked
- **THEN** online UserInfo/introspection/refresh cannot treat affected authorization as active

#### Scenario: Registered logout
- **WHEN** a valid logout request identifies a session and registered return URI
- **THEN** the session/families are invalidated and only the registered target is used

#### Scenario: Unknown token or redirect
- **WHEN** revocation/introspection receives an unknown token or logout requests an unregistered target
- **THEN** token existence is not disclosed and no untrusted redirect occurs
