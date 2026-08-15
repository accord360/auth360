## Purpose

Defines safe public onboarding for customer operators, including verified email activation, private workspace ownership, and entry into the management console.

## ADDED Requirements

### Requirement: Offer clear customer account entry actions
The public landing page SHALL offer distinct `Log in` and `Sign up` actions for customer operators without loading protected management state.

#### Scenario: Visitor opens the landing page
- **WHEN** an unauthenticated visitor opens `/`
- **THEN** the page presents an accessible login action using the operator-console flow and a signup action using the public onboarding flow

#### Scenario: Visitor starts operator login
- **WHEN** a visitor follows the login action with `/console` or first-Realm `/onboarding` as the local return target
- **THEN** the UI BFF and API accept that exact allowlisted target and continue to the hosted operator credential form

### Requirement: Provide accessible password visibility controls
Every Auth360 UI password entry field SHALL conceal its value by default and SHALL provide an adjacent show/hide control rendered with the shared Dioxus icon set. The control SHALL change only the field presentation, SHALL expose an accessible action name and pressed state, and SHALL NOT copy the password into a URL, persistent browser storage, SSR hydration data, logs, or diagnostics.

#### Scenario: Person reveals and conceals a password
- **WHEN** a person activates the visibility control beside any signup, operator login, hosted User login, User creation, or password replacement field
- **THEN** that field alternates between concealed and visible text, the icon and accessible name describe the next action, and the password value remains in the same ephemeral form state

### Requirement: Register customer operators without granting unverified authority
Auth360 SHALL accept bounded display name, workspace name, email, and password input, SHALL return a non-enumerating response, and SHALL grant no management authority until the submitted email is verified.

#### Scenario: New email signs up
- **WHEN** a visitor submits valid signup input for an unused normalized email
- **THEN** Auth360 creates a pending, expiring verification attempt and sends a verification notice without returning the password, password verifier, or verification secret

#### Scenario: Existing or concurrently claimed email signs up
- **WHEN** signup is submitted for an email already associated with an operator or concurrently claimed by another request
- **THEN** Auth360 returns the same bounded public response and creates at most one active operator identity for that normalized email

#### Scenario: Unverified signup attempts management access
- **WHEN** a pending signup or unverified email is presented to the login or management surface
- **THEN** Auth360 grants no operator Session or management authority

#### Scenario: Operator login is not accepted
- **WHEN** operator authentication fails for an unknown, unverified, disabled, or incorrectly authenticated principal
- **THEN** the BFF re-renders the password-cleared sign-in form with the same generic guidance and does not expose which condition caused the denial

### Requirement: Activate one private customer workspace after verification
Auth360 SHALL consume a current verification secret exactly once and atomically create or activate one Operator, verified email identifier, credential, customer workspace, and owner membership without assigning `platform_manage`.

#### Scenario: Verification succeeds
- **WHEN** the current unexpired verification secret is presented for a pending signup
- **THEN** Auth360 activates the operator and private workspace exactly once and directs the customer to operator login followed by first-Realm onboarding

#### Scenario: Verification is expired, replayed, or replaced
- **WHEN** a verification secret is expired, already consumed, or superseded by a resend
- **THEN** Auth360 rejects it without activating an account or revealing whether another secret is current

### Requirement: Guide a new owner to the first Realm
The console SHALL identify a verified workspace owner with no Realm and SHALL present a guided first-Realm creation journey using the same validated Realm contract and issuer derivation as normal Realm creation.

#### Scenario: New owner enters the console
- **WHEN** a verified workspace owner authenticates before creating any Realm
- **THEN** the console presents first-Realm onboarding rather than an inaccessible or globally empty management dashboard

#### Scenario: Owner completes first-Realm onboarding
- **WHEN** the owner submits valid Realm details through the guided journey
- **THEN** Auth360 creates the Realm in that owner's workspace and navigates to its canonical overview

### Requirement: Fail closed when communication delivery is unsafe
Signup SHALL be available only when verification delivery is configured for the runtime environment. A link-logging adapter MAY be used in development and test but MUST be rejected in production.

#### Scenario: Development log delivery is enabled
- **WHEN** signup runs in an explicitly configured development or test environment
- **THEN** Auth360 may emit the verification link through the development communication adapter while keeping passwords and verifier material out of diagnostics

#### Scenario: Production has only log delivery
- **WHEN** production configuration enables signup without a non-log communication adapter
- **THEN** Auth360 refuses to enable the signup capability
