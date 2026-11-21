# customer-ui-api-integration Specification

## Purpose

Expose minimal safe customer API presentation contracts and hosted callback support while retaining authoritative backend policy and direct-client compatibility.

## Requirements

### Requirement: Minimal current presentation contracts

The API SHALL expose safe directory authentication options, own customer security capabilities, own organization role, bounded manager-visible organization invitation metadata and own administrator authorization context. Public options SHALL include only eligible provider identifiers/display labels and supported policy flags, with no credentials or account-existence information. These projections SHALL NOT authorize mutations.

#### Scenario: Provider options
- **WHEN** an anonymous browser loads a directory login page
- **THEN** only configured eligible sign-in options are shown without upstream secrets or private administration data

#### Scenario: Changed grant
- **WHEN** an administrator loses a permission after a page loads
- **THEN** the next mutation is denied even if a stale control remains visible

#### Scenario: Customer security view
- **WHEN** a customer asks for their security capabilities
- **THEN** only their current directory and available methods are projected without password verifiers

### Requirement: Opt-in hosted callback compatibility

External start/link contracts SHALL support an explicit hosted UI mode while preserving omitted-mode direct API behavior. Hosted callbacks SHALL be derived from the configured trusted UI origin, bound in the encrypted transaction and reused exactly for upstream code exchange. Caller-supplied arbitrary callback URLs SHALL be rejected.

#### Scenario: Hosted start and completion
- **WHEN** the UI server starts a hosted external transaction
- **THEN** the provider redirect names the configured UI callback and only the server receives the completed local session

#### Scenario: Direct-client compatibility
- **WHEN** an existing API client starts a transaction without the new mode
- **THEN** the current API callback contract and token response remain unchanged

#### Scenario: Callback substitution
- **WHEN** a transaction is completed under another callback mode/origin or its configuration changes
- **THEN** the API rejects the transaction rather than exchanging against a different redirect

### Requirement: Authoritative clean boundary

The UI SHALL use the generated customer API contract and SHALL NOT access identity tables or bypass API checks. Added contracts SHALL preserve directory ownership, plane separation, bounded inputs, current authorization, rate limits and atomic audit. Unavailable capabilities SHALL fail explicitly.

#### Scenario: Backend unavailable
- **WHEN** the API cannot validate a protected action
- **THEN** the UI presents a retryable failure without accepting stale authority or reporting success

#### Scenario: Contract drift
- **WHEN** a required DTO or operation differs from the generated client
- **THEN** contract verification fails before release
