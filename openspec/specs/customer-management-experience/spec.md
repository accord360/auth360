# customer-management-experience Specification

## Purpose

Give self-hosted identity administrators a coherent product management experience whose presentation can also serve authorized administrators on the future managed Auth360 platform.

## Requirements

### Requirement: Contextual management navigation

The console SHALL distinguish deployment administration from directory administration, display the selected directory, offer authorized directory switching, and group navigation by administrator tasks. Account and appearance controls SHALL remain accessible without dominating primary navigation. Existing supported deep links SHALL continue to work.

#### Scenario: Directory selection
- **WHEN** an administrator selects an accessible directory
- **THEN** its name and contextual navigation appear and prior directory state is removed before the new context is shown

#### Scenario: Revoked or unavailable directory
- **WHEN** a selected directory is no longer accessible or cannot be loaded
- **THEN** the console presents an explicit safe error and does not display another directory as a fallback

### Requirement: Task-oriented collections and mutations

Collections SHALL show compact relevant columns, explicit create actions, clear pagination and search with an accurate indication of its scope. Detail screens SHALL separate primary settings from technical metadata. Mutations SHALL have resource-specific labels and only appear in their owning resource context. Destructive changes SHALL require confirmation naming the target and consequence.

#### Scenario: Directory collection
- **WHEN** an administrator opens the directory list
- **THEN** directory name, status, signup policy and entry to its workspace are scannable without opening oversized record cards, and unrelated application-create forms do not appear on directory rows

#### Scenario: Bounded search
- **WHEN** search filters only the loaded page
- **THEN** the UI says so, preserves pagination and distinguishes no matching results from an empty collection

#### Scenario: Conflicting save
- **WHEN** an edit is rejected because its revision is stale
- **THEN** the console preserves safe input, explains the conflict and offers reload without automatically retrying the mutation

#### Scenario: Invalid form
- **WHEN** input fails validation
- **THEN** the affected labeled field has an associated error and no success is reported

### Requirement: Directory setup and application workflows

A directory overview SHALL show current policy, API-backed setup/readiness guidance, permitted recent audit activity and a direct customer-login link. Unavailable or unauthorized information SHALL be distinguished from incomplete setup. Application configuration SHALL use guided sections for supported client type, redirects, flows and permissions, with safe integration metadata and native secret handling.

#### Scenario: New directory
- **WHEN** a new directory is opened
- **THEN** authorized next steps lead to application registration, authentication configuration and signing-key setup without invented counts or readiness claims

#### Scenario: Customer login access
- **WHEN** an administrator chooses Open customer login
- **THEN** the directory-local customer login opens without URL construction and does not inherit administrator authentication

#### Scenario: Application credentials
- **WHEN** a client secret is issued or rotated
- **THEN** it is shown only in the existing native no-store one-time flow and never enters the management view model or hydrated state

### Requirement: Reusable presentation with explicit authority

Reusable presentation SHALL operate without owning authentication, transport or deployment provisioning. Self-hosted use SHALL continue without the platform. A future managed host SHALL supply explicitly authorized deployment context; matching platform/customer/admin identifiers SHALL NOT confer authority.

#### Scenario: Alternate host composition
- **WHEN** shared management presentation is rendered in a test host with supplied safe data and callbacks
- **THEN** it needs no app server imports, session keys or database connection

#### Scenario: No implicit platform access
- **WHEN** an end-user customer or unrelated platform account shares an administrator email
- **THEN** presentation reuse does not create administrator access or accept that account's session as a deployment credential

### Requirement: Accessible and verified visual delivery

The console SHALL preserve SSR, native sensitive workflows, keyboard navigation, visible focus, accessible contrast, light/dark palettes and usable narrow layouts. Dialogs SHALL trap focus, have accessible names, close with Escape and restore focus. Delivered assets SHALL update correctly across container upgrades without requiring users to clear caches.

#### Scenario: Keyboard edit
- **WHEN** a user opens and closes an edit dialog with the keyboard
- **THEN** focus remains in the dialog while open and returns to its trigger on dismissal

#### Scenario: Production acceptance
- **WHEN** the redesign is delivered
- **THEN** real-API positive/negative tests, visual inspection at desktop and mobile widths, all supported themes, credential isolation and container startup have recorded evidence, with unresolved checks disclosed

#### Scenario: Cached deployment upgrade
- **WHEN** a browser revisits after a new UI deployment with previously cached assets
- **THEN** the HTML resolves the current compatible stylesheet and scripts without stale immutable content at a reused URL

### Requirement: Optional complete operational telemetry

The customer Docker deployment SHALL offer an optional Collector, Jaeger, Prometheus, Loki and Grafana stack. API and UI structured logs and traces, API native metrics and explicitly labeled span-derived UI metrics SHALL be queryable with service identity. Grafana SHALL provision data sources, a dashboard and log-to-trace correlation. Sensitive request bodies, credentials, cookies, query strings and customer identifiers SHALL NOT be collected. Telemetry failures SHALL NOT prevent authentication or readiness. Log/metric storage SHALL persist across container recreation with documented retention; base API-only deployment SHALL remain independent.

#### Scenario: Real correlated request
- **WHEN** a UI request calls the API with observability enabled
- **THEN** Jaeger contains both services in a shared trace, Loki contains correlated service logs, and Prometheus exposes nonzero API and UI metrics

#### Scenario: Collector unavailable
- **WHEN** the collector stops or its buffers fill
- **THEN** bounded asynchronous exporters may drop telemetry while API/UI requests and readiness continue to work

#### Scenario: Operator navigation
- **WHEN** the operator opens Grafana
- **THEN** the provisioned overview and service-specific logs, metrics and trace links work without manual data-source setup

### Requirement: Supported choices in forms

Fields with a fixed API-defined vocabulary SHALL use labeled dropdowns or multi-select controls rather than free text. Both server and browser validation SHALL reject unsupported values. Resource identifiers and arbitrary user-defined values SHALL remain distinct from fixed enumerations. Editing forms SHALL use Save changes and explain the specific setting being changed rather than exposing internal resource names or generic validation instructions.

#### Scenario: Edit signup policy
- **WHEN** an administrator edits directory settings
- **THEN** signup policy offers Open signup, Invitation only and Closed with their supported wire values, preserves the existing selection and saves through the real API

#### Scenario: Other fixed choices
- **WHEN** a form includes provider type, organization role, lifecycle state, client authentication method, identity scopes or administrative permissions
- **THEN** only supported choices are selectable with meaningful labels, and unsupported values are rejected

### Requirement: Clear product presentation

The console SHALL distinguish deployment navigation from directory navigation, use readable page titles and policy labels, and provide resource-specific empty guidance with only authorized actions. Empty search results SHALL offer a clear-search control. Saved changes SHALL have dismissible accessible feedback.

#### Scenario: Empty customer collection
- **WHEN** an authorized administrator opens an empty customer list
- **THEN** guidance explains customer onboarding and the permitted create or invitation actions remain available

#### Scenario: Search recovery
- **WHEN** a page search has no results and the administrator clears it
- **THEN** the loaded records return without changing directory or fetching an invented total

### Requirement: Authentication testing guidance

The directory overview SHALL guide administrators through customer onboarding, independent customer sign-in, organization membership and application authorization testing. Guidance SHALL reflect signup policy, preserve host route namespaces and show only supplied management links. It SHALL distinguish manual expected outcomes from measured test results.

#### Scenario: Test customer and organization authentication
- **WHEN** an administrator opens the authentication guide
- **THEN** they see onboarding instructions for the current policy, a customer login URL to use in a separate session, organization membership checks and a real application sign-in test with expected allow/deny outcomes

### Requirement: Guided identity-provider setup

Provider setup SHALL explain upstream registration, client credentials, exact hosted callback configuration, enablement and sign-in testing. Creation SHALL lead to the new provider with next steps. The console SHALL show only secret presence, never retrieve its value; secret input SHALL remain native and non-hydrated and return to the provider after saving. Setup guidance SHALL distinguish stored configuration from a verified successful login and expose only permitted mutation actions.

#### Scenario: Register and configure provider
- **WHEN** an administrator creates a provider
- **THEN** its detail shows that it is disabled, whether a secret is configured, the hosted callback URL and permitted next actions

#### Scenario: Save client secret
- **WHEN** an administrator saves a client secret through the native form
- **THEN** the secret is not echoed or hydrated and the administrator returns to that provider with updated secret-presence metadata

### Requirement: Browser identity and appearance controls

Customer Identity documents SHALL have a product favicon and meaningful page titles. Directory selection SHALL have a clear accessible label and preserve context isolation. Appearance SHALL provide a light/dark toggle and accent selector, persist choices and return to a validated same-origin console location.

#### Scenario: Change appearance
- **WHEN** an administrator toggles dark mode or changes accent
- **THEN** the choice is saved with CSRF protection, the current console location is retained and controls reflect the saved values

### Requirement: Reusable secret visibility controls

Password and secret input fields SHALL be masked initially and offer accessible show/hide eye controls. Native credential forms SHALL remain non-hydrated, and their minimal visibility enhancement SHALL never read or persist credential values. Submission SHALL still work without JavaScript. Reusable presentation SHALL remain independent of host credentials and transport.

#### Scenario: Reveal and hide secret
- **WHEN** a user activates the eye button
- **THEN** only that field changes visibility, its value is retained for native submission, and a fresh page starts masked

#### Scenario: Test configured external provider
- **WHEN** a configured eligible provider is enabled
- **THEN** customer login offers Continue with its name and completes the existing external flow; disabled providers remain absent

### Requirement: External sign-in failure recovery

External callback failures SHALL render safe actionable feedback on native login rather than silently restarting. Feedback SHALL use fixed messages, preserve directory enrollment and linking policy, and disclose neither upstream error text nor identity existence. Administrators SHALL be told that first-time external registration requires open signup; existing identities require explicit authenticated linking.

#### Scenario: Closed signup blocks new external customer
- **WHEN** an unlinked external customer attempts sign-in with signup closed
- **THEN** sign-in remains denied with visible failure and policy guidance, and a fresh attempt after an authorized open-signup change can register the verified external customer

#### Scenario: Cancelled or invalid callback
- **WHEN** an upstream sign-in is cancelled or the callback is invalid, expired, replayed or bound to another browser
- **THEN** login shows a safe retry message, no customer session is issued, and upstream text and secrets are not reflected

### Requirement: Polished customer self-service workspace

Customer profile, organizations, membership/invitations, linked identities, security and sessions SHALL share the polished console visual language with customer-specific navigation and copy. API role and directory policy SHALL control available actions. Customer screens SHALL NOT expose administrator authority. Password, unlink and sign-out workflows SHALL remain native and non-hydrated. Appearance SHALL persist within the customer context. Technical identifiers SHALL be secondary to meaningful profile/security information.

#### Scenario: Customer account management
- **WHEN** a customer opens their account
- **THEN** they can edit their profile, navigate all customer sections, manage their sign-in methods and sessions, and see useful empty states without administrator navigation

#### Scenario: Organization permissions
- **WHEN** an owner, administrator or member opens an organization
- **THEN** only permitted actions and tabs appear, ownership/access changes require confirmation, and API authorization remains authoritative

#### Scenario: Responsive customer workspace
- **WHEN** a customer uses a narrow viewport or changes appearance
- **THEN** navigation remains keyboard accessible, content does not overflow, preferences persist and credentials never enter hydration state

#### Scenario: Email delivery is not configured
- **WHEN** an invitation operation returns the existing delivery_unavailable error
- **THEN** the UI shows fixed SMTP/delivery-key configuration guidance without reflecting arbitrary backend text or sending automatic retries

### Requirement: Recognizable Google sign-in
Hosted customer login SHALL use official Google button artwork for eligible Google providers, determined by provider kind rather than display name.

#### Scenario: Eligible Google provider
- **WHEN** customer login offers an enabled configured Google provider
- **THEN** it displays an accessible Sign in with Google button with official light/dark artwork
- **AND** submission preserves the native POST, CSRF and existing external authentication flow

#### Scenario: Other providers
- **WHEN** an eligible non-Google provider is displayed
- **THEN** it retains its configured label without Google branding

### Requirement: Guided hosted signup
Hosted signup SHALL use a directory-specific create-account title, plain-language field descriptions, an Email address label, a Create account submit action and a return-to-sign-in link. Eligible external providers SHALL appear on both login and open signup using shared native POST controls.

#### Scenario: Open signup
- **WHEN** the directory permits signup and an eligible Google provider exists
- **THEN** signup displays the approved Google button alongside the native registration form
- **AND** external authentication retains CSRF protection and existing enrollment policy

#### Scenario: Restricted signup
- **WHEN** signup policy is closed or invitation-only
- **THEN** direct signup remains unavailable and does not display provider buttons

### Requirement: Policy-aware customer organization creation
The customer console SHALL offer organization creation only when the directory explicitly permits it and SHALL explain how to join an existing organization when creation is unavailable.

#### Scenario: Creation disabled
- **WHEN** a customer opens organizations with creation disabled
- **THEN** no create action or create dialog is offered
- **AND** guidance directs the customer to an organization owner for an invitation
- **AND** the API continues to reject attempted creation

#### Scenario: Creation enabled
- **WHEN** the directory enables customer organization creation
- **THEN** refreshed customer pages offer the create action and allow creation under existing API rules

### Requirement: Clear loaded-result filters
List filters SHALL separate the icon from editable text, describe their loaded-result scope and be absent when no items are loaded.

#### Scenario: Empty list
- **WHEN** a list has no loaded items
- **THEN** the empty-state guidance is shown without a filter input

#### Scenario: Populated list
- **WHEN** a list has loaded items
- **THEN** a labeled Filter loaded results control filters those items and offers clearing when no matches remain

### Requirement: Persistent scope catalog navigation
The directory sidebar SHALL retain Scope catalog wherever the administrator has its required permission.

#### Scenario: Opening the catalog
- **WHEN** an authorized administrator opens Scope catalog and reloads the page
- **THEN** the Scope catalog link remains visible within Authorization navigation

### Requirement: Actionable protocol readiness guidance
The admin overview and application detail SHALL explain signing-key and application setup based on authorized API evidence and provide permitted setup links. Discovery SHALL remain the authority for actual issuance readiness.

#### Scenario: Missing setup
- **WHEN** complete authorized inventories show no active key or no enabled application
- **THEN** readiness identifies the missing prerequisite and explains how to configure it

#### Scenario: Unconfirmed readiness
- **WHEN** metadata is unavailable, forbidden or paginated without conclusive evidence
- **THEN** guidance distinguishes incomplete checks from missing configuration and does not assert readiness

#### Scenario: Registered configuration
- **WHEN** an active key or enabled application is registered
- **THEN** the UI does not claim it is usable solely from registration and retains discovery-based status
