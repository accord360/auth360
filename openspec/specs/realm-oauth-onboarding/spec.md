# realm-oauth-onboarding Specification

## Purpose
Defines the guided Realm setup and copyable integration material that takes an administrator from an empty Realm to a working OAuth login or machine-token flow and protected API.

## Requirements

### Requirement: Present authoritative, routable Realm connection details
The Realm overview SHALL show copyable Realm identity and lifecycle data plus the issuer, OAuth discovery, authorization, token, JWKS, revocation, introspection, and supported UserInfo endpoints derived from the persisted, server-validated Realm issuer rather than the browser request host. The issuer SHALL be a public protocol address whose discovery and `/realms/{slug}` paths reach the API; it MAY equal the console origin only when a reverse proxy routes those paths to the API.

#### Scenario: Administrator opens an active Realm
- **WHEN** an authorized administrator opens the Realm overview
- **THEN** the console shows the Realm name, slug, identifier, status, issuer, and every supported protocol endpoint with a copy action

#### Scenario: Local UI and API use separate ports
- **WHEN** the local console is served on one origin and the API's public protocol router is served on another
- **THEN** the issuer and every advertised protocol URL use the API's public protocol origin and never the console-only origin

#### Scenario: A reverse proxy provides one public origin
- **WHEN** a public reverse proxy serves the console and forwards the Realm discovery and OAuth protocol paths to the API
- **THEN** the issuer and advertised protocol URLs MAY use that shared public origin

#### Scenario: Optional endpoint is unavailable
- **WHEN** a protocol capability is not enabled or ready for the Realm
- **THEN** the overview marks that endpoint unavailable and does not advertise a URL that claims unsupported behavior

#### Scenario: Discovery link matches the published route
- **WHEN** the overview advertises the OAuth discovery endpoint URL
- **THEN** that URL resolves to the same path the discovery document is actually published at, rather than a derived path that diverges from the registered route

### Requirement: Show server-authoritative onboarding readiness
The Realm overview SHALL show a guided checklist for an active signing key, a resource-server audience and scope, an OAuth Client, Client-to-scope permission, Client-specific callback configuration when required, and a usable test identity when the selected flow is interactive. Completion SHALL be calculated from live Realm-scoped state and each incomplete item SHALL link to or embed its permitted action.

#### Scenario: New Realm has no issuing prerequisites
- **WHEN** an administrator opens a newly created Realm
- **THEN** the overview identifies each missing prerequisite and offers the next action the administrator is authorized to perform

#### Scenario: Interactive Client is ready
- **WHEN** an active interactive Client has an exact callback URI, an allowed scope, an active signing key, and a usable Realm User
- **THEN** the checklist marks the interactive quick start ready and offers the authorization-code test flow

#### Scenario: Machine Client is ready
- **WHEN** an active machine Client has a usable, unexpired credential, an allowed scope, and an active signing key
- **THEN** the checklist marks the machine quick start ready without requiring a Realm User or callback URI

#### Scenario: Machine Client's only credential has expired
- **WHEN** an active machine Client's only credential is active and unrevoked but past its expiry
- **THEN** the checklist does not mark the machine quick start ready, matching the same expiry rule the token endpoint enforces

#### Scenario: Administrator cannot perform a setup action
- **WHEN** the caller can read the Realm but lacks permission for an incomplete checklist action
- **THEN** the overview shows the incomplete state without offering the unauthorized mutation

#### Scenario: A readiness-checklist action fails
- **WHEN** an administrator activates an embedded checklist action (for example generating a signing key) and the request fails, including a server-side configuration error
- **THEN** the overview surfaces the failure through the shared toast or inline error component with a message specific enough to act on, the checklist item remains visibly incomplete, and the action can be retried without reloading the page

### Requirement: Provide grant-appropriate runnable examples
The overview SHALL generate copyable environment values and commands from the selected Realm, Client, resource audience, scope, and callback URI. Machine Clients SHALL receive a client-credentials token request; interactive Clients SHALL receive an S256 PKCE authorization and code-exchange walkthrough. Both SHALL include a Bearer request compatible with the basic resource-server example.

#### Scenario: Generate a machine-token command
- **WHEN** an administrator selects a ready machine Client and resource scope
- **THEN** the overview provides a token-endpoint command using `client_credentials`, the selected audience/scope inputs, and shell variables for the Client ID and one-time Client secret

#### Scenario: Generate an interactive-login walkthrough
- **WHEN** an administrator selects a ready Native, SPA, or Regular Web Client
- **THEN** the overview provides commands to create an S256 verifier/challenge, construct the authorization URL, exchange the returned code using the exact callback URI, and export the returned access token

#### Scenario: Secret is no longer available
- **WHEN** a confidential Client secret has already left its one-time creation response
- **THEN** generated examples use a `CLIENT_SECRET` placeholder and direct the administrator to create a new credential rather than retrieving or embedding the old secret

#### Scenario: Configuration contains shell-sensitive data
- **WHEN** a generated example includes an administrator-selected identifier, URI, audience, or scope
- **THEN** the console safely quotes or encodes the value so copying the example does not create unintended shell commands or malformed OAuth parameters

### Requirement: Keep onboarding secrets out of persisted and rendered state
The overview SHALL treat authorization codes, PKCE verifiers, access tokens, refresh tokens, and Client secrets as transient secret material and SHALL NOT persist them, log them through normal tracing, include them in safe raw-data views, or serialize them into SSR or hydration output.

#### Scenario: Overview is server rendered
- **WHEN** a Realm overview or Client quick start is rendered before browser hydration
- **THEN** its document contains public metadata and placeholders only, with no plaintext credential or token material

### Requirement: Navigate Realm-owned OAuth administration separately from management administration
The console sidebar SHALL retain Management Users, Management Groups, and Resource Sets beneath the Management section. It SHALL present a separate Realm section with a Realm selector and Realm-scoped Resource Servers, OAuth Clients, Users, and Groups submenus. Every Realm submenu route SHALL carry the selected Realm context and SHALL NOT resolve a management-plane resource as though it belonged to that Realm.

#### Scenario: Administrator selects a Realm in managed mode
- **WHEN** an authorized administrator selects a Realm belonging to the current Tenant
- **THEN** the Realm section identifies that Realm as selected and its Resource Servers, OAuth Clients, Users, and Groups entries navigate only within that Realm while the current Tenant remains unchanged

#### Scenario: Administrator switches Realm
- **WHEN** an administrator selects another Realm belonging to the same Tenant
- **THEN** the console replaces the Realm portion of the route and displayed Realm-owned data without switching the Tenant or carrying over the previous Realm identifier

#### Scenario: Standalone deployment has one Realm
- **WHEN** the console runs in standalone mode
- **THEN** the Realm section shows the configured Realm as the fixed selection and its Resource Servers, OAuth Clients, Users, and Groups use the standalone Realm routes

#### Scenario: Management and Realm navigation remain distinct
- **WHEN** an administrator uses the sidebar
- **THEN** Management Users, Management Groups, and Resource Sets remain under Management, while Realm Users, Realm Groups, Resource Servers, and OAuth Clients remain under the selected Realm
