# platform-authentication Specification

## Purpose
Authenticate platform users through a dedicated self-hosted Customer Identity deployment with explicit session and recovery boundaries.

## Requirements

### Requirement: Independent authentication bootstrap

Auth360 SHALL use a dedicated self-hosted Customer Identity deployment for signup, verification, login and recovery. The root docker-compose.yml app_deps profile SHALL run its API, UI, database and containerized idempotent bootstrap without host Python or a separate Compose project. Bootstrap and operator recovery SHALL work without a functioning platform and SHALL preserve completed configuration on rerun.

#### Scenario: Fresh bootstrap
- **WHEN** the operator starts authentication infrastructure before Auth360
- **THEN** a usable directory, signing configuration and registered platform client are created through product-owned procedures

#### Scenario: Bootstrap rerun
- **WHEN** the operator reruns a completed or interrupted bootstrap
- **THEN** existing resources and credentials are reused or safely resumed without duplicate directories or password resets

#### Scenario: Platform outage
- **WHEN** Auth360 API/UI/worker are stopped
- **THEN** the dedicated customer authentication service and its operator recovery remain independently usable

### Requirement: Trusted principal mapping

Platform identity SHALL be keyed by exact trusted issuer and subject. Only valid human OIDC authentication for the configured client SHALL create platform sessions; email matching, other issuers and product administrator sessions SHALL NOT establish platform authority.

#### Scenario: Valid signup
- **WHEN** a newly verified customer signs in through the dedicated platform client
- **THEN** the platform resolves one principal without manual OAuth assignment or identity database joins

#### Scenario: Foreign identity
- **WHEN** a token from another customer deployment or a machine credential is submitted
- **THEN** platform enrollment and access are denied even when email claims match

#### Scenario: OIDC binding failure
- **WHEN** state, nonce, PKCE, issuer, audience, signature, expiry or callback binding is invalid or replayed
- **THEN** no platform session is issued

### Requirement: Server-owned credential lifecycle

Upstream credentials SHALL stay in protected server storage. The browser SHALL receive only a scoped opaque platform session cookie. Sessions SHALL expire within 30 minutes idle and eight hours absolute, and invalid transactions SHALL expire within ten minutes.

#### Scenario: Browser inspection
- **WHEN** an authenticated page and its hydrated state are inspected
- **THEN** no upstream access/refresh token, client secret or PKCE verifier is present

#### Scenario: Concurrent refresh
- **WHEN** requests require refresh concurrently
- **THEN** refresh is serialized and cannot knowingly replay a consumed upstream refresh token

#### Scenario: Session expiry
- **WHEN** the idle or absolute deadline is reached
- **THEN** the session no longer authorizes platform operations

### Requirement: Current upstream eligibility and logout

Every protected platform operation SHALL verify current local session/principal authority and upstream activity online without a positive eligibility cache. Logout SHALL invalidate local access immediately even if upstream revocation delivery fails.

#### Scenario: Upstream revocation
- **WHEN** the customer identity session or authentication eligibility is revoked
- **THEN** the next protected platform operation denies access

#### Scenario: Issuer outage
- **WHEN** upstream validation cannot complete
- **THEN** protected operations return a retryable unavailable response without trusting stale eligibility

#### Scenario: Logout
- **WHEN** the user signs out while the provider is unavailable
- **THEN** local authority ends and bounded revocation recovery cannot restore the session

### Requirement: Protected foundation deployment

Workspace users and lifecycle jobs SHALL NOT modify, retire or adopt the dedicated authentication stack, its configuration or its data.

#### Scenario: Protected target
- **WHEN** a user supplies an authentication-stack identifier as a deployment target
- **THEN** the request is denied without infrastructure changes or secret disclosure

### Requirement: Root dependency startup

With documented runtime configuration supplied, `docker compose --profile app_deps up -d` from the repository root SHALL start the platform authentication dependency without starting or requiring the Auth360 application. Health and successful configuration gates SHALL prevent platform readiness before authentication is usable. Bootstrap SHALL configure product APIs rather than create infrastructure.

#### Scenario: Dependency-only startup
- **WHEN** the operator starts the root app_deps profile on a configured fresh installation
- **THEN** Customer Identity API/UI/database and bootstrap run as containers without host Python, platform login or a separate Compose command

#### Scenario: Bootstrap failure
- **WHEN** the configuration container fails
- **THEN** the failure is observable and dependent platform startup does not claim authentication readiness

#### Scenario: Recreate dependency containers
- **WHEN** authentication containers are recreated without volume deletion
- **THEN** identity data, keys, issuer and completed configuration remain intact
