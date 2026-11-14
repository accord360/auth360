## MODIFIED Requirements

### Requirement: Secret-safe browser boundaries

Sensitive pages SHALL remain functional without JavaScript except for WebAuthn ceremonies, use no-store/referrer restrictions, enforce form CSRF and suppress secrets in HTML hydration, storage, errors, telemetry and URL logs. A narrowly scoped same-origin browser controller SHALL invoke WebAuthn only with public ceremony options and return the bounded credential response to the UI server; API bearers, session handles, recovery codes, email proofs and server verification state SHALL remain outside that controller and hydrated state. One-time recovery codes SHALL be rendered only in an explicit non-hydrated generation response with no-store restrictions. Link/interaction callback query values SHALL be removed by a clean redirect before normal page rendering. Unsupported/disabled JavaScript SHALL show truthful passkey guidance without bypassing current method policy.

#### Scenario: Browser inspection
- **WHEN** a user completes login, recovery, consent, external sign-in or a passkey ceremony
- **THEN** passwords, API bearers, recovery values and server protocol proofs are absent from client bundles, hydrated state and browser storage; only public WebAuthn options and transient authenticator responses are handled by the controller

#### Scenario: Cross-site form
- **WHEN** a foreign origin submits a protected UI mutation
- **THEN** the UI rejects it before calling the API

#### Scenario: Open redirect attempt
- **WHEN** a return destination points to an untrusted origin or another identity context
- **THEN** the UI rejects it or uses a fixed safe destination

#### Scenario: WebAuthn unavailable or canceled
- **WHEN** JavaScript, secure context or WebAuthn is unavailable, or the customer cancels the authenticator
- **THEN** the page gives accessible retry/backup/recovery guidance, issues no session and does not silently switch to a forbidden authentication method

## ADDED Requirements

### Requirement: Mounted passkey flow continuity

The managed gateway SHALL preserve deployment-scoped restricted passkey-flow cookies on requests and responses across native enrollment/recovery redirects. It SHALL retain platform credential isolation and reject product response cookies with an invalid deployment path or Domain attribute. Restricted grants SHALL NOT become ordinary customer or administrator authority.

#### Scenario: Password enrollment through a managed mount
- **WHEN** a customer submits valid fresh password verification for first passkey enrollment through a managed mount
- **THEN** the restricted cookie survives the redirect to registration and the page offers naming/creation instead of repeatedly requesting sign-in after losing the grant

#### Scenario: Invalid response cookie scope
- **WHEN** an upstream attempts a passkey cookie outside its deployment path or with a Domain attribute
- **THEN** the gateway drops that cookie while preserving correctly scoped passkey cookies and stripping platform credentials from product requests

### Requirement: Passkey authorization continuation

Passkey hosted authentication SHALL retain protected directory/browser/OAuth interaction bindings and API-owned admission checks. Authentication success SHALL NOT reassign an already-bound interaction or enlarge scopes or provider approvals. Cancellation and expired ceremonies SHALL allow safe restart without replaying a prior application action.

#### Scenario: Sign in for an application
- **WHEN** a customer completes passkey authentication for a current eligible unbound authorization request
- **THEN** the original registered redirect, state, nonce, PKCE and organization context remain intact and required consent follows

#### Scenario: Bound interaction belongs to another customer
- **WHEN** passkey authentication selects a different customer from an already-bound interaction
- **THEN** the old interaction is canceled and cannot be transferred to the new customer
