# oauth-resource-server-example Specification

## Purpose
Defines a minimal independently compiled Rust resource server that developers can use to verify
that Auth360 Realm access tokens interoperate with an external application.

## Requirements

### Requirement: Serve one OAuth-protected hello endpoint
The example SHALL expose `GET /hello/:name` as its only application endpoint and SHALL return the
plain response `Hello, {name}` only when the request presents a valid Auth360 access token.

#### Scenario: Valid access token reaches the resource
- **WHEN** a caller sends a valid Auth360 access token in an HTTP Bearer authorization header
- **THEN** the example responds successfully with `Hello, {name}`

#### Scenario: Missing or malformed authorization is rejected
- **WHEN** a caller omits the Bearer token or presents an invalid authorization scheme
- **THEN** the example responds with an unauthenticated failure and does not return the hello response

### Requirement: Verify Realm access tokens locally
The example SHALL obtain Realm signing keys from the configured JWKS URL and SHALL locally verify
ES256 token signatures before relying on token claims. It SHALL reject tokens with a non-ES256
algorithm, unknown key identifier, invalid signature, incorrect issuer or audience, or expired
expiration time. It SHALL also require the exact access-token claim `authz_model: "resource_scopes_v1"`.

#### Scenario: Token has a valid signing key and claims
- **WHEN** the access token is signed by a current Realm JWKS key and its issuer, audience, and
  expiration match the example configuration and the model marker is valid
- **THEN** the example accepts the token without calling an Auth360 introspection endpoint

#### Scenario: Token validation fails
- **WHEN** a token signature, signing-key identifier, algorithm, issuer, audience, expiration,
  or model marker fails validation
- **THEN** the example rejects the request and does not expose protected data

### Requirement: Optionally require an application scope
The example SHALL support configuration of one optional qualified Resource Server scope and SHALL reject an
otherwise valid token that does not include that scope.

#### Scenario: Required scope is absent
- **WHEN** `AUTH360_REQUIRED_SCOPE` is configured and the token does not contain that scope
- **THEN** the example responds with an authorization failure

### Requirement: Document runnable local integration
The example SHALL document issuer, JWKS URL, audience, optional scope, startup, and an
authorization-code exchange invocation sufficient to call the hello endpoint locally.

#### Scenario: Developer follows the README
- **WHEN** a developer configures a Realm, Client, resource-server audience, and qualified allowed scope and model-marker verification as documented
- **THEN** they can exchange an authorization code and call the running hello endpoint with the resulting access token

### Requirement: Reject validly signed legacy-model tokens
The example SHALL reject tokens lacking the new authorization-model marker or carrying an unsupported marker, including when optional required-scope checking is disabled. Role or permission claims SHALL NOT substitute for a required scope.

#### Scenario: Old token has a valid signature
- **WHEN** a legacy token has valid signature, issuer, audience and expiry but lacks the model marker
- **THEN** the example rejects the request

#### Scenario: Role name resembles a required scope
- **WHEN** a token has a Role or permission value matching the required capability but lacks its qualified scope
- **THEN** the example denies access
