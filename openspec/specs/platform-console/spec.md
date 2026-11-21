# platform-console Specification

## Purpose
Provide usable SSR platform onboarding, catalog, workspace and deployment journeys with reusable shared presentation and honest operational feedback.

## Requirements

### Requirement: Complete platform journey

The UI SHALL support signup/login through the dedicated customer service, workspace selection, members/invitations, catalog, Customer Identity creation and deployment status/detail. Creation SHALL be a guided addressable page with validation and recovery guidance.

#### Scenario: New user journey
- **WHEN** a new verified user signs into Auth360 and creates Customer Identity
- **THEN** a real local deployment becomes usable through its product console

#### Scenario: Unavailable product
- **WHEN** the user views Workforce Identity
- **THEN** coming-soon status is clear and no workflow implies it is runnable

### Requirement: Shared accessible SSR presentation

The platform SHALL reuse shared identity-core-ui controls/themes while retaining request-scoped state, meaningful SSR, responsive navigation, keyboard access and non-hydrated secret forms.

#### Scenario: Workspace switching
- **WHEN** a user switches workspaces during an in-flight request
- **THEN** old workspace content is cleared and late results cannot populate the new context

#### Scenario: Keyboard and mobile
- **WHEN** the console is used on a narrow viewport or without pointer input
- **THEN** navigation, forms and dialogs remain operable with correct focus and labels

#### Scenario: Sensitive flow
- **WHEN** credential handoff or authentication occurs
- **THEN** secrets do not enter client bundles, hydrated state, logs or cached responses

### Requirement: Honest status and handoff

Deployment pages SHALL distinguish observed infrastructure readiness from OAuth configuration readiness, display safe progress/errors and versions, and explain separate product login and retained data effects.

#### Scenario: Ready runtime without OAuth client
- **WHEN** a fresh customer stack is ready but no customer relying application is configured
- **THEN** the UI links to setup and does not claim OAuth issuance has been verified

#### Scenario: Failure retry
- **WHEN** a provisioning job fails
- **THEN** the UI shows a safe reason and authorized retry action rather than an indefinite success spinner

### Requirement: End-to-end release evidence

Completion SHALL require production-built browser tests against real Customer Identity authentication, real PostgreSQL and local Docker provisioning. Mock-only tests or healthy containers SHALL NOT establish product readiness.

#### Scenario: Acceptance rehearsal
- **WHEN** the change is claimed complete
- **THEN** evidence covers signup, workspace membership isolation, real deployment creation, administrator rotation, customer application authentication, retry, restart and platform outage

#### Scenario: Unverified capability
- **WHEN** live external provider tests have not run
- **THEN** the verification report explicitly marks them unverified without blocking unrelated local acceptance claims

### Requirement: Shared product appearance
The platform and Customer Identity consoles and hosted authentication pages SHALL
use the same validated browser appearance preference on the supported local
platform topology. The future Workforce Identity UI SHALL use the shared
appearance contract without requiring a separate product preference.

#### Scenario: Platform preference follows navigation
- **WHEN** a user selects dark mode and a supported palette in Auth360
- **THEN** the next Customer Identity console or hosted sign-in page on the same host renders that mode and palette in its initial HTML
- **AND** product and platform sessions remain independent

#### Scenario: Product preference and existing settings
- **WHEN** a user changes appearance in Customer Identity
- **THEN** the next platform page uses the same preference
- **AND** existing platform or customer preference cookies remain readable when the shared cookie is absent

#### Scenario: Untrusted preference
- **WHEN** a stored preference contains an unsupported mode, palette or extra content
- **THEN** rendering uses the safe default without inserting untrusted HTML

### Requirement: Public landing page and viewport-sized console

The root `/` route SHALL render a public product landing page without workspace
membership data. The workspace overview SHALL live at `/workspaces`, which SHALL
be the normal successful sign-in destination. Workspace pages SHALL fill one
viewport, scroll long content internally, and place Appearance controls in the
existing console header without an additional global header. The platform SHALL
serve its Auth360 shield favicon.

#### Scenario: Public product entry
- **WHEN** an anonymous or authenticated visitor opens `/`
- **THEN** they see Customer Identity availability, Workforce Identity coming soon, and links to sign in or open the console, without a workspace list

#### Scenario: Console viewport
- **WHEN** a workspace opens on desktop or mobile
- **THEN** its shell fits the viewport, the content area can scroll, and Appearance remains available in the console header

#### Scenario: Progressive motion
- **WHEN** the landing page or console hydrates
- **THEN** brief Motion transitions may enhance visible content, reduced-motion preferences suppress movement, and native sensitive forms remain non-hydrated

### Requirement: Same-host product UI routes

The platform and managed Customer Identity UIs SHALL be accessible through one public origin. Each product UI SHALL use `/customer-identity/<deployment-id>` for navigation, assets, server functions and native authentication forms. Product credentials SHALL remain independent and SHALL NOT receive platform session cookies or BFF authorization.

#### Scenario: Product navigation
- **WHEN** an operator opens a managed product from the platform
- **THEN** the browser stays on the same host and port and all internal product navigation retains that deployment's prefix

#### Scenario: Independent sessions
- **WHEN** two products are used in the same browser
- **THEN** their session and CSRF cookies remain deployment-scoped and cannot authenticate to each other or the platform

#### Scenario: Authentication links
- **WHEN** a mounted product renders a native form or generates verification, recovery or external-provider callback links
- **THEN** those URLs retain its configured prefix while Origin checks compare the canonical origin only

#### Scenario: Gateway independence
- **WHEN** the platform API and UI are unavailable
- **THEN** the gateway can still route an existing running product, while unknown or retired targets fail closed

#### Scenario: Standalone compatibility
- **WHEN** the Customer Identity image runs without a base path
- **THEN** its existing root-mounted UI continues to work

#### Scenario: Dedicated platform authentication origin
- **WHEN** a user authenticates to Auth360 or an operator opens its dedicated authentication administrator console
- **THEN** that UI is root-mounted at `http://localhost:3112`, including `/admin/login`, and the platform gateway does not expose the reserved `/customer-identity/platform-auth` route

### Requirement: Clear native consent presentation

Hosted consent SHALL present Auth360 branding, the requesting application, readable permission descriptions and explicit Allow access and Cancel actions in a responsive themed card. Exact scopes and callback URL SHALL remain available in native expandable request details.

#### Scenario: Permission clarity
- **WHEN** standard identity scopes are requested
- **THEN** their meaning is explained in plain language, unknown scopes remain visible verbatim, and organization and agent delegation disclosures remain visible

#### Scenario: Native decisions
- **WHEN** a user approves or cancels with JavaScript unavailable
- **THEN** native CSRF-protected POST preserves approval and denial semantics, cancellation bypasses required delegation fields, and approval remains disabled when no required connection exists

### Requirement: Consistent authenticated dashboard

Authenticated platform pages SHALL retain platform navigation and place page content in the right pane. Native sensitive pages SHALL preserve this layout without hydration.

#### Scenario: Navigation between platform pages
- **WHEN** a signed-in user opens workspace selection, creation, settings, reports, deployment configuration, invitation acceptance or administrator handoff
- **THEN** platform navigation remains available and content scrolls within the dashboard layout

### Requirement: Guided platform onboarding

The platform SHALL explain its workflow with contextual guidance and actionable next steps, following the established Customer Identity console presentation. Guidance SHALL cover workspace selection, server provisioning, initial administrator handoff and continuation into product configuration.

#### Scenario: First workspace visit
- **WHEN** a user has no managed server in the selected workspace
- **THEN** they see an explanation of Customer Identity, the setup sequence and a role-appropriate next action

#### Scenario: Existing deployment guidance
- **WHEN** a server is provisioning, ready, stopped, failed or retired
- **THEN** the guidance reflects its observed state, preserves retained-data semantics and does not equate runtime readiness with completed product setup

#### Scenario: Restricted role
- **WHEN** the user cannot create servers or retrieve credentials
- **THEN** guidance explains who can perform the required step without offering unauthorized actions

#### Scenario: Navigation guidance
- **WHEN** a user navigates the authenticated platform
- **THEN** grouped navigation with icons and active-page indication provides meaningful existing destinations and a persistent getting-started guide, while Workforce remains unavailable

### Requirement: Compact readable presentation

The platform and hosted consent SHALL use compact readable spacing at normal browser zoom, without changing browser zoom or applying CSS scale to shrink the interface.

#### Scenario: Consent detail expansion
- **WHEN** request details are expanded or application names and scope values are long
- **THEN** content wraps and remains reachable on mobile and desktop without horizontal overflow or obscured decision actions

### Requirement: Sidebar workspace selection

The Auth360 platform sidebar SHALL provide a labeled workspace selector showing the current workspace and authorized workspace choices. Switching SHALL load the selected workspace and discard prior page state.

#### Scenario: Switch workspace
- **WHEN** a user selects another workspace from desktop or mobile navigation
- **THEN** the selected workspace is loaded with its current permissions, previous workspace content is discarded and inaccessible workspaces remain denied by the API

#### Scenario: Bounded workspace choices
- **WHEN** the available workspace list is paginated or unavailable
- **THEN** the current authorized workspace remains identifiable and navigation to the full workspace list remains available without claiming a partial list is complete

### Requirement: Accurate landing session actions
The public landing SHALL show Sign in without a valid platform session and Open console only with a validated platform session. Public hydration SHALL expose no workspace data for this decision.

#### Scenario: Signed out
- **WHEN** a user signs out and returns to the public landing
- **THEN** its primary navigation offers Sign in instead of Open console

#### Scenario: Valid session
- **WHEN** an authenticated user visits the public landing
- **THEN** Open console navigates to their workspace overview

### Requirement: Dashboard sign-out confirmation
Dashboard sign-out SHALL confirm in an accessible modal without navigating away first. Confirm SHALL submit a same-origin native POST; Cancel SHALL preserve the session and restore focus. Direct or no-JavaScript access SHALL provide a themed native confirmation page; GET SHALL NOT sign out.

#### Scenario: Cancel sign-out
- **WHEN** the user cancels the dashboard sign-out modal
- **THEN** their workspace and session remain unchanged and focus returns to the trigger

#### Scenario: Confirm sign-out
- **WHEN** the user confirms sign-out
- **THEN** native POST ends the platform session and returns to the signed-out landing

### Requirement: Themed native failure and cancellation pages
The platform SHALL preserve the validated appearance preference in native callback, cancellation and request failure pages, including initial HTML, stylesheet and favicon. It SHALL NOT reflect callback state, codes or provider error descriptions into those pages.

#### Scenario: Customer cancels consent
- **WHEN** the authorization callback reports access_denied
- **THEN** the platform shows a themed Sign-in cancelled page with restart and home actions, clears the pending browser binding, and does not exchange a code or establish a session

#### Scenario: Callback or request fails
- **WHEN** a callback is invalid or a platform request fails
- **THEN** the native error response preserves the selected light/dark mode and palette with no-store headers and no hydrated secrets

### Requirement: Explicit platform sign-in requires hosted login
Every new platform sign-in SHALL request the hosted login prompt, so a retained Customer Identity browser session cannot skip directly to consent. The hosted UI SHALL discard the prior directory browser cookie for that prompt and show the login options, while preserving administrator and unrelated directory sessions. This does not sign the user out of external providers such as Google.

#### Scenario: Sign in after platform logout
- **WHEN** the user confirms platform logout and selects Sign in on the landing page
- **THEN** the hosted login screen appears before consent, even if a previous directory browser session existed
