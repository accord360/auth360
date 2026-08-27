## MODIFIED Requirements

### Requirement: Rotate confidential client secrets
The control plane SHALL display a newly generated client secret only in its
creation response, store only verification material, support overlapping active
credentials, permit individual credential revocation, and SHALL prevent a
concurrent client-type change from leaving a public client with an active
credential or a credential creation from succeeding against a client that has
concurrently become public.

#### Scenario: Create a client secret
- **WHEN** an authenticated administrator creates a secret for a confidential client
- **THEN** the system returns the secret exactly once and persists only non-recoverable verification material

#### Scenario: Read client details after secret creation
- **WHEN** an administrator later reads the client or credential metadata
- **THEN** the system returns credential identifiers and lifecycle metadata without returning the secret

#### Scenario: Revoke one rotating credential
- **WHEN** an administrator revokes one of multiple active client credentials
- **THEN** that credential becomes unusable while the other active credentials remain unchanged

#### Scenario: Request a secret for a public client
- **WHEN** an administrator attempts to create a client secret for a public client
- **THEN** the system rejects the request and creates no credential

#### Scenario: Concurrent type change and credential creation race
- **WHEN** a request changing a client to public and a request creating a new credential for that same client are submitted concurrently
- **THEN** the system serializes the two operations so the client never ends up public with an active credential, rejecting whichever operation observes the other's committed state as invalid

### Requirement: Manage exact redirect URIs
The control plane SHALL store redirect URIs exactly, SHALL reject wildcard,
fragment-bearing, malformed, or otherwise unsupported redirect URIs, and the
console SHALL correctly reflect a successful registration rather than
misreporting an empty success response as an error.

#### Scenario: Register a valid redirect URI
- **WHEN** an administrator adds a valid redirect URI to a client in the same realm
- **THEN** the URI becomes an exact registered value for that client

#### Scenario: Reject a wildcard redirect URI
- **WHEN** an administrator submits a redirect URI containing wildcard matching
- **THEN** the system returns a validation error and does not store the URI

#### Scenario: Compare a redirect URI
- **WHEN** a caller checks a redirect URI that differs from the registered value by path, query, case-sensitive component, or trailing slash
- **THEN** the system treats it as non-matching except for a separately specified standards-defined native loopback rule

#### Scenario: Console registers a callback URI through onboarding
- **WHEN** an administrator successfully registers a callback URI through the onboarding quick start, and the API responds with an empty success body
- **THEN** the console reflects the registration as successful and does not surface a decode or protocol error
