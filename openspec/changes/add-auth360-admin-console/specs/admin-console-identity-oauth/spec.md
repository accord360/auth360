# Admin Console Identity and OAuth

## Purpose

Defines realm, principal, OAuth application, protected-resource, scope, and session administration while preserving Auth360's distinct identity and protocol concepts.

## ADDED Requirements

### Requirement: Administer realms from bounded operational data

The console SHALL provide a platform-authorized realm list, intentionally small realm-creation flow, realm overview, and revision-safe realm configuration using only fields and aggregate counts returned by supported management APIs.

#### Scenario: List realms

- **WHEN** a platform-authorized operator opens the realm collection
- **THEN** the console shows each discoverable realm's name, issuer, lifecycle, environment metadata when modeled, and available operational counts without deriving unavailable health data in the browser

#### Scenario: Create a realm

- **WHEN** an authorized operator enters a valid name and slug and submits supported initial security configuration
- **THEN** the console displays and submits a read-only issuer derived as `{configured Auth360 API base}/realms/{slug}`, the API validates and creates the realm, and the console navigates to its canonical overview

#### Scenario: Derive the issuer from trusted configuration

- **WHEN** the console is reached through a browser host or proxy host that differs from the configured Auth360 API base
- **THEN** Realm creation derives the issuer from the BFF's validated API configuration and never from browser location, Host, or forwarded headers

#### Scenario: Issuer base configuration is invalid

- **WHEN** the BFF cannot validate a configured Auth360 API base suitable for an issuer
- **THEN** the creation form fails closed and does not submit a guessed issuer

#### Scenario: Update a stale realm revision

- **WHEN** another operator changes a realm before a pending form is submitted
- **THEN** the console presents the server conflict and current revision instead of overwriting the newer configuration

### Requirement: Keep principal types distinct

The console SHALL represent User, Agent, Service Account, and Workload Identity as distinct principal types, SHALL route each to its appropriate domain experience, and SHALL NOT present an OAuth Client as a principal unless an explicit backend relationship exists.

#### Scenario: Inspect a mixed principal reference

- **WHEN** an audit event, grant, delegation, or relationship references a principal
- **THEN** the console displays its type and canonical identifier and links to the type-specific detail route

#### Scenario: Principal API is not implemented

- **WHEN** the backend does not advertise a requested principal capability
- **THEN** the console marks the destination unavailable and does not synthesize a principal from client or audit metadata

#### Scenario: Realm User capability is implemented

- **WHEN** the backend advertises granular Realm User read, management, and password-credential capabilities
- **THEN** the console links the `usr_` Principal to the backed User collection and detail experience without enabling Service, Workload, or Agent lifecycle routes

### Requirement: Provide only backed User administration and 360 sections

The console SHALL provide a bounded User collection and focused creation plus User detail for Overview, identifiers, administrative password-credential metadata and lifecycle, active/disabled lifecycle, activity, and safe raw data. Roles, direct Grants, effective access, Relationships, application Sessions, owned Agents, and Delegations SHALL appear only after their separate server capabilities exist.

#### Scenario: Administer a Realm User

- **WHEN** an authorized operator uses the implemented Realm User capability
- **THEN** the console supports collection filtering and pagination, creation, profile and email-identifier lifecycle, password set/replace/revoke, disable/enable, attributed activity, and a secret-free raw representation through the BFF

#### Scenario: Future User 360 evidence is absent

- **WHEN** Roles, Grants, effective access, Relationships, application Sessions, Agents, or Delegations are not implemented
- **THEN** the User detail omits those sections rather than rendering fake data, disabled tabs, or inferred authority

#### Scenario: Inspect why a user has access

- **WHEN** an authorized operator opens a User's Effective Access section
- **THEN** the console requests server-derived access evidence and links each role, grant, relationship, policy, or delegation source without computing policy locally

#### Scenario: Disable a User before application Sessions exist

- **WHEN** an authorized operator confirms disabling an active User under the current Principal Identity capability
- **THEN** the confirmation states that the User will no longer be considered active, preserves audit history, and does not claim application Session, refresh-family, token, or Delegation revocation

#### Scenario: Disable a User after dependent lifecycle APIs exist

- **WHEN** a later backend supplies application Sessions, refresh families, or User-rooted Delegations and reports their disablement consequences
- **THEN** the confirmation states the backend-reported effects on new authentication, sessions, refresh families, and user-rooted Delegations before submitting the operation

### Requirement: Manage OAuth Clients as software identities

The console SHALL provide paginated OAuth Client collection and detail experiences covering client type, lifecycle, grant types, authentication method, PKCE, DPoP requirement, exact redirect URIs, allowed resources/scopes, credential metadata, and supported integration guidance.

#### Scenario: Register a public client

- **WHEN** an authorized operator submits an allowed public-client configuration
- **THEN** the console creates the client without offering a client-secret operation and explains mandatory PKCE where applicable

#### Scenario: Register an exact redirect URI

- **WHEN** an operator adds a redirect URI
- **THEN** the console preserves the exact value, rejects visibly invalid or wildcard input, and does not imply prefix matching

#### Scenario: Collection endpoint is absent

- **WHEN** the backend supports client point operations but not a client collection query
- **THEN** the client-list route remains capability-gated instead of attempting to enumerate database state indirectly

### Requirement: Protect one-time client secrets

New confidential-client secrets SHALL be displayed only in the successful creation result, SHALL be clearly identified as unrecoverable, and SHALL not reappear in client metadata, logs, page URLs, hydration payloads, or later views.

#### Scenario: Create a confidential-client secret

- **WHEN** secret creation succeeds
- **THEN** the console shows the value in a focused one-time disclosure with an explicit copy action and requires acknowledgment before leaving

#### Scenario: Reopen credential details

- **WHEN** an operator later opens the credential or client detail
- **THEN** only credential identifier, status, creation, expiry, last-use when available, and revocation metadata are displayed

#### Scenario: Copy the one-time secret

- **WHEN** the operator invokes the copy action
- **THEN** the console copies only the secret value, provides non-sensitive feedback, and does not emit the value to telemetry or logs

### Requirement: Administer protected resources and scopes

The console SHALL provide paginated Resource Server collection and detail experiences with audience, lifecycle, token profile, DPoP requirement, owned scopes, allowed clients, and server-derived access relationships.

#### Scenario: Create a Resource Server and scope

- **WHEN** an authorized operator creates a unique audience and then adds a valid named scope with a description
- **THEN** the console displays the scope beneath that resource and preserves the resource namespace

#### Scenario: Assign a scope to a client

- **WHEN** an operator grants a same-realm client permission to request a scope
- **THEN** the console persists the server-authorized association and links both client and resource views

#### Scenario: Inspect scope usage

- **WHEN** the supporting query APIs exist and an operator opens a scope
- **THEN** the console shows which clients may request it and which principals, Delegations, and recent decisions reference it without conflating those relationships

### Requirement: Distinguish resource types and actions

The console SHALL distinguish ordinary APIs, MCP servers, and internal services only when the backend models their resource type, and SHALL keep OAuth scopes distinct from MCP tools or fine-grained actions when separate domain objects exist.

#### Scenario: MCP capability is unavailable

- **WHEN** Resource Servers exist but the backend has no MCP server, tool, or action model
- **THEN** the console presents only supported Resource Server and scope fields and does not relabel scopes as tools

### Requirement: Inspect and revoke stateful sessions

When session APIs exist, the console SHALL provide bounded session collection and detail views with principal, OAuth Client when modeled, timestamps, authentication context, refresh-token-family metadata, safe device/network metadata, related activity, and exact revocation operations.

#### Scenario: Revoke one session

- **WHEN** an authorized operator confirms revocation of an active session
- **THEN** the backend revokes that session according to its lifecycle contract and the console updates only after confirmation

#### Scenario: Access-token persistence is absent

- **WHEN** access JWTs are not persisted as inspectable records
- **THEN** the console does not offer a token browser or imply that sessions are access tokens

### Requirement: Depend on explicit management query contracts

Realm, principal, client, resource, scope, and session collections SHALL use documented management endpoints with permission enforcement, bounded pagination, filtering, and non-enumerating realm behavior; the UI SHALL NOT query PostgreSQL or compose collections from unrelated point endpoints.

#### Scenario: Request a foreign-realm entity

- **WHEN** a realm-scoped collection or detail request references an object from another realm
- **THEN** the API applies its non-disclosure policy and the console does not reveal the foreign object through cached labels or links
