# web-console-delivery Specification

## Purpose

Defines server-rendered delivery, request isolation, route compatibility, and release verification for the Auth360 web console across managed and standalone deployments.

## Requirements

### Requirement: Deliver usable initial server-rendered content
The web console SHALL render meaningful route content in the initial HTML response and hydrate compatible client interactions without replacing the route with a blank application shell. Initial rendering SHALL apply the same authenticated context and safe display data as subsequent navigation.

#### Scenario: Administrator opens an authorized deep link
- **WHEN** an authenticated administrator requests a supported Tenant or Realm page directly
- **THEN** the initial response contains its authorized heading, navigation, and available route content or bounded loading/error state
- **AND** client hydration preserves the resolved context without duplicate mutations or hydration errors

#### Scenario: Visitor opens a protected page without a session
- **WHEN** a visitor requests a protected deep link without a usable session
- **THEN** the server directs the visitor to the existing login flow with a validated continuation
- **AND** the response contains no protected route data

### Requirement: Preserve supported routes and deployment-mode behavior
The replacement web console SHALL retain supported public/authentication links and administration journeys in both deployment modes. Managed views SHALL resolve an explicit authorized Tenant and Realm context; standalone views SHALL resolve the configured Realm without exposing Tenant fleet navigation. Unsupported paths SHALL produce a useful not-found response without revealing protected resource existence.

#### Scenario: Existing verification or recovery link is opened
- **WHEN** a user opens a still-valid emailed link created before the UI cutover
- **THEN** the replacement UI completes the existing bounded verification or recovery behavior at the same supported URL
- **AND** a consumed, expired, or malformed link produces the existing safe failure experience

#### Scenario: The same Realm feature is opened in either deployment mode
- **WHEN** an authorized administrator opens a supported Realm feature through its managed or standalone route
- **THEN** the feature presents the same applicable Realm behavior using only the resolved deployment context
- **AND** a browser-supplied mode or Realm identifier cannot expand the administrator's authority

#### Scenario: Unknown or inaccessible resource is requested
- **WHEN** an administrator requests an unknown route or a resource the API does not permit them to discover
- **THEN** the console renders the applicable bounded not-found or permission response and exposes no unauthorized resource data

### Requirement: Isolate server rendering and browser state by principal and context
The console SHALL isolate server-side request state and authenticated caches by caller. It SHALL discard or invalidate prior identity, Tenant, Realm, and permission state when the active context changes or the caller logs out. Late responses from a prior context SHALL NOT populate the current context.

#### Scenario: Two administrators request pages concurrently
- **WHEN** administrators with different sessions request server-rendered pages concurrently
- **THEN** neither response, hydration payload, or authenticated cache includes the other administrator's data

#### Scenario: Administrator switches Tenants while a request is pending
- **WHEN** an administrator changes active Tenant before a prior-context request completes
- **THEN** the console loads fresh server-derived navigation and permission evidence for the selected Tenant
- **AND** the prior response cannot render data or restore permissions from the previous Tenant

#### Scenario: Administrator logs out and another user signs in
- **WHEN** a browser logs out and establishes a different management session
- **THEN** authenticated data from the previous session is absent from the current console state

### Requirement: Preserve the secure server boundary during SSR and form handling
The replacement UI SHALL preserve existing cookie, credential forwarding, redirect, CSRF, and sensitive form protections. It SHALL project only permitted display data into SSR and hydration, prevent shared caching of authenticated responses, and keep non-displayable credentials, session handles, tokens, and verifiers out of application payloads and logs. Passwords and one-time link tokens required by sensitive forms SHALL NOT be serialized into hydrated application state.

#### Scenario: Management authentication establishes a session
- **WHEN** a valid management login completes through the replacement UI
- **THEN** the browser receives the compatible opaque HttpOnly session cookie with the configured expiry and security attributes
- **AND** subsequent requests are resolved and authorized by the existing API without exposing the cookie value to application JavaScript

#### Scenario: Cross-site mutation targets a function or form route
- **WHEN** an untrusted cross-site request attempts an authenticated console mutation through a function or HTML form endpoint
- **THEN** the request is rejected without performing the protected mutation

#### Scenario: Sensitive link form is rendered
- **WHEN** the UI serves verification, recovery, or hosted-authentication content
- **THEN** the flow retains server-controlled continuation and safe validation behavior
- **AND** required sensitive values are absent from hydrated state, query caches, shared caches, and diagnostic logs

#### Scenario: Upstream API is unavailable
- **WHEN** an upstream request times out or returns an unusable response
- **THEN** the console presents a bounded actionable failure without exposing upstream credentials or internal transport details
- **AND** it does not automatically repeat a non-idempotent mutation

### Requirement: Provide reproducible web development and release verification
The frontend SHALL provide repository-pinned runtime/package-manager dependencies and documented commands for installation, development, checks, tests, and production SSR builds. A clean CI or container environment SHALL be able to reproduce the frontend build without a frontend Rust/WASM toolchain. Missing required production configuration SHALL fail clearly before affected requests are served.

#### Scenario: Clean environment builds the frontend
- **WHEN** a developer or CI runner uses the documented toolchain and committed lockfile
- **THEN** dependency installation preserves that lockfile and the quality checks, tests, and production SSR build can run with the pinned versions

#### Scenario: Required production configuration is absent
- **WHEN** a production UI instance lacks required API, origin, cookie, or deployment-mode configuration
- **THEN** startup or readiness fails with a bounded diagnostic and the instance serves no affected authenticated traffic

#### Scenario: Repository automation is maintained
- **WHEN** a maintainer adds or updates an executable automation script under `scripts/`
- **THEN** its orchestration is implemented in Python with documented, isolated dependencies where required
- **AND** Node/pnpm and frontend build/code-generation tools continue to be invoked through `vp`

### Requirement: Verify a complete customer journey and reversible cutover
The replacement UI SHALL complete the existing application-onboarding and administration journeys before it replaces the current web runtime. Release verification SHALL cover both deployment modes, actual production SSR output, compatible sessions and links, and rollback against the retained API state. Existing accepted capabilities SHALL NOT be silently retired by this migration.

#### Scenario: Customer integrates an application
- **WHEN** a customer completes the applicable management onboarding, configures a Realm Client and required user/access data, and follows the supported example application flow
- **THEN** the customer can complete hosted login and required consent and the application can exchange the authorization code with PKCE through the unchanged protocol API

#### Scenario: UI release is rolled back
- **WHEN** traffic is returned to the retained prior UI during the documented rollback window
- **THEN** compatible sessions, public links, API behavior, and persisted domain data remain usable
- **AND** a browser is consistently routed to one UI implementation during the transition
