# customer-ui-hosted-authentication Specification

## Purpose

Complete production hosted OAuth and external identity browser flows without hydrating credentials or weakening API-controlled bindings.

## Requirements

### Requirement: Bound native authorization flow

The UI SHALL accept the API’s hosted authorization entry, bind the interaction to the browser and directory, show API-projected client/scopes and authenticate/approve/deny through the API. It SHALL preserve registered redirects, state, nonce, PKCE and explicit organization selection without inferring or widening authority.

#### Scenario: Consent approval
- **WHEN** an eligible customer approves a valid interaction
- **THEN** the browser reaches only the API-returned registered RP redirect with its authorization result

#### Scenario: Consent denial
- **WHEN** the customer denies a valid interaction
- **THEN** the API supplies the registered error redirect and no grant is approved

#### Scenario: Organization mismatch
- **WHEN** the interaction requires an organization the customer cannot use
- **THEN** the UI denies completion without silently switching organization

#### Scenario: Cross-browser or stale interaction
- **WHEN** another browser or expired context attempts to complete consent
- **THEN** completion fails and no authorization code is issued

### Requirement: External authentication and explicit linking

External login/linking SHALL use API-created transactions and a configured UI callback consumed by the UI server. The browser SHALL never receive the API’s bearer result as JSON or hydrated state. Existing email equality SHALL NOT perform implicit linking.

#### Scenario: Successful external login
- **WHEN** a permitted provider callback validates against the initiating browser
- **THEN** the UI server establishes only the correct directory customer session and resumes its bound destination

#### Scenario: Explicit linking
- **WHEN** a recently authenticated customer proves control of an upstream identity
- **THEN** only that customer’s link is updated and no administrator session is created

#### Scenario: Invalid or provider-denied callback
- **WHEN** state/cookie/nonce/signature validation fails or the provider declines consent
- **THEN** no login/link succeeds and transient context is cleared without leaking callback contents

### Requirement: Secret-safe browser boundaries

Sensitive pages SHALL remain functional without JavaScript, use no-store/referrer restrictions, enforce form CSRF and suppress secrets in HTML hydration, storage, errors, telemetry and URL logs. Link/interaction callback query values SHALL be removed by a clean redirect before normal page rendering.

#### Scenario: Browser inspection
- **WHEN** a user completes login, recovery, consent or external sign-in
- **THEN** passwords, API bearers and protocol proofs are absent from client bundles, hydrated state and browser storage

#### Scenario: Cross-site form
- **WHEN** a foreign origin submits a protected UI mutation
- **THEN** the UI rejects it before calling the API

#### Scenario: Open redirect attempt
- **WHEN** a return destination points to an untrusted origin or another identity context
- **THEN** the UI rejects it or uses a fixed safe destination
