# OAuth Authorization Code Specification

## Purpose

Defines the realm-scoped OAuth Authorization Code and token behavior needed for a confidential console backend to authenticate operators safely.

## Requirements

### Requirement: Return standards-safe protocol errors
Authorization and token endpoints SHALL use bounded OAuth error responses and
SHALL NOT include credentials, verifiers, codes, tokens, internal database
errors, or untrusted redirect targets.

#### Scenario: Token request is invalid
- **WHEN** the token endpoint rejects malformed, expired, replayed, or mismatched grant input
- **THEN** it returns a safe protocol error and no token material

### Requirement: Authenticate the console through an Account
The application authorization flow SHALL authenticate an active Realm User from the authorization request's Realm, require S256 PKCE, bind authorization codes and tokens to its revocable Realm session, and resolve only Client access, approved scopes, and application authorization from that Realm. API scopes SHALL be qualified Resource Server scopes held by the User through effective Roles and explicitly allowed for the Client; consent SHALL NOT confer missing entitlements. Intrinsic `openid`, `profile`, and `email` SHALL remain outside Role scope requirements. Management Users and Tenant authority SHALL not participate in this flow.

#### Scenario: Account completes console authorization
- **WHEN** an active Realm User completes a valid Client authorization interaction with S256 PKCE
- **THEN** Auth360 issues a single-use code bound to that Realm User session and returns it only to the exact registered redirect URI

#### Scenario: Selected Workspace membership becomes inactive
- **WHEN** a token or refresh operation resolves a disabled Realm User or revoked Realm session
- **THEN** Auth360 rejects the operation according to the documented revocation policy and issues no new token material

#### Scenario: Management User presents management credentials
- **WHEN** management credentials are presented to the application authorization flow
- **THEN** Auth360 treats them as invalid Realm credentials and grants no application authority

### Requirement: Issue and rotate Realm token material
Auth360 SHALL issue short-lived Realm-signed access tokens and opaque refresh tokens, rotate refresh tokens on every successful use, revoke the refresh family when a consumed token is replayed, and SHALL enforce DPoP proof-of-possession identically across every token grant whenever the Client, Realm, or resource requires it.

#### Scenario: Authorization code is exchanged
- **WHEN** the exact Client presents an unexpired single-use code, matching redirect URI, and valid S256 verifier
- **THEN** Auth360 consumes the code and issues bounded token material for that Realm User and approved authority after revalidating current User scope entitlements, Client access, Client scope grants, active Resource Servers and original audience bindings

#### Scenario: Refresh token is replayed
- **WHEN** a previously consumed refresh token is presented again
- **THEN** Auth360 revokes its refresh family and issues no token material

#### Scenario: DPoP is required for an interactive grant
- **WHEN** the Client, the Realm's DPoP policy, or a requested resource requires DPoP and an authorization-code exchange or refresh request omits or fails a valid DPoP proof
- **THEN** Auth360 rejects the request and issues no token material, exactly as it already does for the client-credentials grant

#### Scenario: DPoP-bound token is issued through authorization code or refresh
- **WHEN** a DPoP proof is required and valid for an authorization-code exchange or refresh request
- **THEN** the issued access token is bound to the proof key via its confirmation claim, matching the client-credentials grant's binding behavior

### Requirement: Reject delegated scope requests beyond effective authority
Auth360 SHALL validate Client scope allowance before User authentication without disclosing User entitlements. After authentication it SHALL require every requested API scope to be held by the User and allowed for the Client, revalidate at consent, and reject excess with bounded `invalid_scope` rather than silently narrowing. Existing Client access assignments SHALL remain a separate requirement.

#### Scenario: Client can request more than the User holds
- **WHEN** a Client allowed `billing:read` and `billing:write` requests both for a User entitled only to `billing:read`
- **THEN** Auth360 denies authorization and issues no code for a narrowed subset

#### Scenario: User Role exceeds Client allowance
- **WHEN** a User entitled to scopes on Billing and Reports authorizes a Client allowed only Billing access
- **THEN** a request for Reports is rejected and a Billing-only request cannot gain Reports authority

#### Scenario: OIDC-only request is made
- **WHEN** an active User with Client access and no Role scopes completes a valid `openid profile email` interaction
- **THEN** the absence of API entitlements does not prevent valid OIDC authorization

#### Scenario: Entitlement changes before consent
- **WHEN** a requested scope is removed from a User Role or active Group membership before consent
- **THEN** Auth360 refuses consent for that scope and creates no code

### Requirement: Preserve exact grant identity across exchange and refresh
Authorization interactions, codes and refresh grants SHALL preserve original scope IDs, intrinsic scope names and Resource Server audience bindings. Exchange and refresh SHALL revalidate current authority transactionally and SHALL NOT gain scopes through new Role assignments, Client grants, name reuse or audience changes. Invalidated authority SHALL cause bounded `invalid_grant` and no new token material. Explicit refresh scope requests SHALL only narrow the current consent ceiling; excessive, duplicate or unknown scope input SHALL return `invalid_scope`.

#### Scenario: Authority is revoked before exchange
- **WHEN** a requested scope entitlement or Client allowance is removed after consent but before code exchange
- **THEN** Auth360 rejects exchange with `invalid_grant` and issues no tokens

#### Scenario: Role loses authority before refresh
- **WHEN** a refresh request includes a scope the User no longer holds through active direct or Group Roles
- **THEN** Auth360 returns `invalid_grant` without successful rotation

#### Scenario: Additional authority is granted later
- **WHEN** a User or Client acquires new scopes after a refresh family is established
- **THEN** refresh cannot add those scopes without a new authorization and consent

#### Scenario: Refresh explicitly narrows authority
- **WHEN** a valid refresh request explicitly requests only a permitted subset of the current grant scopes
- **THEN** Auth360 issues only that subset and later generations cannot recover omitted scopes

#### Scenario: Resource audience changes
- **WHEN** a Resource Server audience differs from its originally consented binding at exchange or refresh
- **THEN** Auth360 rejects the existing grant and requires fresh authorization

#### Scenario: Concurrent removal races issuance
- **WHEN** Role, Group, Client-scope or Resource Server changes race a token issuance transaction
- **THEN** the transaction serializes authority validation with the mutation and cannot commit tokens based on authority already removed at its authorization decision
