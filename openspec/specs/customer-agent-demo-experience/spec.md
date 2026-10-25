# customer-agent-demo-experience Specification

## Purpose
Demonstrate customer-controlled agent access through guided setup, a bounded real provider action and honest evidence of refresh and revocation.

## Requirements

### Requirement: Guided personal connection and delegation controls
The customer UI SHALL show service/account identity, connection health, permitted actions, expiry, budget and safe activity. Consent SHALL explain which data reaches the runtime/model and distinguish granting access from connecting a service. Owners SHALL have clear revoke and disconnect actions. Sensitive forms SHALL preserve native non-hydrated submission, session isolation, CSRF protections and accessible shared presentation.

#### Scenario: Setup and consent
- **WHEN** a customer connects a service and considers granting an agent access
- **THEN** the UI explains the separate steps and displays the named actor, connection, allowed data/actions, limits and revocation boundary before confirmation

#### Scenario: Reconnect or disabled configuration
- **WHEN** a connection cannot support execution
- **THEN** unavailable actions are not offered as ready and the UI shows actionable customer or operator guidance without secret values

### Requirement: Explicit administrator setup without impersonation
Directory-authorized administrators SHALL configure connector and agent registrations and see truthful readiness reasons. They SHALL NOT obtain customer provider tokens, create consent on a customer's behalf or use administrator sessions as delegated runtime credentials.

#### Scenario: Missing demo prerequisites
- **WHEN** connector credentials, callbacks, vault custody, interactive-client assignment and action authority or signing readiness are missing
- **THEN** setup identifies the missing prerequisites without claiming that saved configuration proves successful provider access

#### Scenario: Administrator attempts customer execution
- **WHEN** an administrator attempts to invoke using only management authority
- **THEN** no customer connection is used

### Requirement: Bounded Calendar demo action
The proposed first connector SHALL perform only Google Calendar free/busy queries for the connecting account's primary calendar. It SHALL return bounded busy intervals for a requested range of at most twenty-four hours within the next seven days. It SHALL NOT accept arbitrary calendar IDs, provider URLs or HTTP methods, or expose event contents or credentials.

#### Scenario: Allowed availability request
- **WHEN** the authorized actor requests a permitted time window
- **THEN** the backend queries the primary calendar and returns only the requested range and bounded availability data

#### Scenario: Unsupported or excessive operation
- **WHEN** an agent requests event creation, another calendar, an oversized window or arbitrary network access
- **THEN** the request is denied before provider dispatch

### Requirement: Trusted runtime and model boundary
The example runtime SHALL keep client credentials and local delegated tokens outside model context and authenticate its own customer/conversation session. Missing authority SHALL produce a trusted Connect button and use hosted OAuth consent; callback completion SHALL resume the bound pending action. Customer-triggered runs SHALL bind to that customer's resulting delegation. Model output SHALL be treated as untrusted action arguments, not authorization. The executor SHALL return action results rather than provider tokens.

#### Scenario: Forged demo invocation
- **WHEN** an anonymous caller or another customer submits a grant ID to the demo runtime
- **THEN** no run is started for that grant

#### Scenario: Model attempts broader access
- **WHEN** model output changes the grant/owner context or requests an unsupported action
- **THEN** runtime binding and backend checks prevent authority expansion and no secret appears in the tool result

### Requirement: Independent reproducible demonstration
The feature SHALL remain independently deployable with customer API/UI and an optional example runtime, without workforce or managed-platform services. Existing deployments without connector configuration SHALL remain usable. Acceptance SHALL include real-provider rehearsal and separately labeled deterministic tests of refresh, isolation, revocation and crash behavior.

#### Scenario: End-to-end capability demonstration
- **WHEN** the operator rehearses the demo
- **THEN** recorded evidence covers agent-initiated Connect, no-grant denial, provider and local consent, callback resumption, attributed successful action, renewed access and denial after revocation
- **AND** scripted, fake-provider and live-provider/model results are distinguished accurately

#### Scenario: Feature unconfigured
- **WHEN** the customer deployment has no connector configuration
- **THEN** existing login and identity API functionality continues without requiring the demo runtime or external provider

### Requirement: Guided connection from the agent conversation
The example agent SHALL be an independent relying party with a registered backend callback. A typed connection-required result SHALL render a trusted Connect Google Calendar button. Models SHALL NOT construct authorization destinations or select customer identity. Setup guidance SHALL explain callbacks, application assignment, local action scopes versus Google scopes, custody and consent. Customers SHALL manage existing Connections and Agent access without manually creating console grants.

#### Scenario: Missing authorization during a conversation
- **WHEN** a customer requests calendar availability without sufficient delegated access
- **THEN** the runtime presents Connect Google Calendar, obtains consent and resumes that same still-current request once after verified callback

#### Scenario: Cancelled connection
- **WHEN** the customer cancels either consent or the provider fails
- **THEN** the conversation shows an actionable safe status and no requested provider action is executed

### Requirement: Administrator configures Google through the console
The administrator console SHALL provide a Connected apps section for creating, inspecting, configuring and disabling a Google Calendar connector. The form SHALL accept the Google client ID and a write-only masked client secret with an accessible show/hide control. It SHALL display the exact deployment callback URL with a copy control and ordered Google Cloud setup instructions, including registering a web application, adding the callback and configuring permitted test users. Google client credentials SHALL NOT require environment-variable or local-file configuration. Infrastructure custody keys and database configuration SHALL remain deployment-owned.

#### Scenario: First connector setup
- **WHEN** an authorized administrator adds Google Calendar
- **THEN** the console guides them through Google registration, client ID and secret entry, required permissions, enabling the connector and testing the customer flow
- **AND** saved configuration is distinguished from verified successful connection

#### Scenario: Updating a stored secret
- **WHEN** an administrator revisits an existing connector
- **THEN** the console shows only whether a secret is configured and offers replacement without retrieving or pre-populating the stored value

#### Scenario: Missing infrastructure custody
- **WHEN** independent vault custody is unavailable
- **THEN** setup explains the deployment prerequisite and prevents secret submission without claiming the connector is ready

### Requirement: Guided agent setup and customer controls
The administrator console SHALL provide an Agents section linking an agent to an eligible interactive application, connector and supported action scope. It SHALL explain callback registration, application assignment and scope entitlement prerequisites. Customer Connections and Agent access screens SHALL match the existing console presentation, use accessible responsive components and display only owned safe metadata. Fixed-option fields SHALL use selectors and empty states SHALL explain the next permitted action.

#### Scenario: Agent configuration prerequisites
- **WHEN** an administrator configures an agent with missing application assignment or action permissions
- **THEN** guidance links to the relevant application and authorization setup without granting those permissions implicitly

#### Scenario: Customer manages existing access
- **WHEN** a customer opens Connections or Agent access
- **THEN** they can inspect connection status, approved actions, expiry and remaining budget and revoke their own grants or disconnect with clear consequences
- **AND** they cannot create a delegation by manually supplying another customer's or agent's identifiers

### Requirement: Connected-app consent and conversation feedback
Hosted consent SHALL identify the agent, selected connected account, actions, time/use limits and data shared with the agent. The agent demo SHALL present a recognizable Connect Google Calendar action when access is missing, progress and cancellation feedback, and the result in the originating conversation after verified callback. Errors SHALL offer safe retry, reconnect or administrator guidance rather than silently returning to sign-in. Sensitive hosted forms SHALL remain native and non-hydrated.

#### Scenario: Successful guided connection
- **WHEN** the customer approves the upstream and local consent screens
- **THEN** the demo returns to the same conversation, resumes the still-current request once and shows a bounded availability result without displaying tokens

#### Scenario: Expired or denied authorization
- **WHEN** consent is denied, the pending task expires or callback validation fails
- **THEN** the customer sees a clear outcome and an appropriate next action without raw provider errors or secret-bearing URLs

### Requirement: Shared identity core UI library
The UI apps SHALL consume reusable presentation controls from `@auth360/identity-core-ui` in `packages/identity-core-ui`. Shared shadcn primitives and reusable presentation components SHALL have one canonical implementation. The library and consuming apps SHALL have compatible shadcn configuration and package aliases. Shared theme tokens, light/dark modes, palette definitions and reusable appearance controls SHALL live in identity-core-ui; each host SHALL own preference persistence and pre-paint application. Product workflows, server integration, authorization and session state SHALL remain outside this library.

#### Scenario: Shared component generation and consumption
- **WHEN** a developer adds a shared shadcn control from a configured UI workspace
- **THEN** its UI dependencies resolve to identity-core-ui and both apps can consume the same component through package exports

#### Scenario: Existing UI behavior after extraction
- **WHEN** an administrator or customer uses existing forms, dialogs, navigation, copy controls or themes after the extraction
- **THEN** accessible behavior and SSR are preserved in both apps
- **AND** password and consent forms remain native without hydrating secrets or importing product authority into the shared library

### Requirement: Dedicated creation pages
Admin and customer console creation flows SHALL use addressable full pages within their console shell, with a clear heading, field guidance and Back/Cancel navigation. Sensitive native forms SHALL remain non-hydrated pages.

#### Scenario: Register an agent
- **WHEN** an administrator chooses Register agent
- **THEN** a full creation page opens, reload preserves that page, and Cancel returns to Agents without creating an agent

#### Scenario: Customer creates an organization
- **WHEN** directory policy allows creation and a customer chooses Create organization
- **THEN** a full creation page opens with the same policy enforcement and validation as the collection action

### Requirement: Guided actor setup and page descriptions
Agent creation SHALL be an addressable page with callbacks and multiple connected-app action selections. Agents SHALL remain separate from Applications in navigation. Connector and resource pages SHALL link to each other. Main page titles SHALL have short descriptions explaining purpose and next steps.

#### Scenario: Understand linked configuration
- **WHEN** an administrator opens an agent, connector or linked resource
- **THEN** the page explains its purpose and provides navigation to related configuration without requiring manual scope linking

### Requirement: Recognizable actor and connector navigation
The console SHALL use a bot icon for Agents and a plug icon for Connected apps and Connected services, consistently across navigation and empty states, and SHALL provide a concise description below main page titles.

#### Scenario: Discovering agent and connector setup
- **WHEN** an administrator views Agents or Connected apps
- **THEN** the navigation and empty state identify actors with a bot and external connections with a plug, without implying a collapsible menu
- **AND** the page description explains the destination’s purpose

### Requirement: Clear deletion confirmation
Agent and connector details SHALL offer distinct Disable and Delete actions. Delete SHALL show dependency impact, irreversibility, retained audit history and upstream cleanup limitations, revalidate its preview and provide accessible confirmation and result guidance.

#### Scenario: Connector dependency confirmation
- **WHEN** an administrator selects Delete connector
- **THEN** the confirmation identifies affected agents, connections and owned resources with safe bounded summaries
- **AND** success distinguishes local removal from pending or unsupported upstream cleanup

### Requirement: Shared sidebar account footer
Customer and administrator consoles SHALL reuse a presentation-only account footer from identity-core-ui with avatar, name, account navigation and Sign out on the right, with Appearance beneath. Authentication data and logout remain host-owned.

#### Scenario: Customer sidebar identity
- **WHEN** a customer opens Connections or another account screen
- **THEN** the footer shows the current customer's safe display name and avatar or initials, and sign-out ends only the appropriate session

### Requirement: Disclosure arrow state
Custom dropdown and disclosure arrows SHALL reflect actual expanded state and stay synchronized with accessible trigger state for mouse and keyboard interactions.

#### Scenario: Open and close a menu
- **WHEN** a user opens a custom dropdown using click or keyboard
- **THEN** the arrow points up and aria-expanded is true
- **WHEN** it closes by selection, Escape, outside click or trigger activation
- **THEN** the arrow points down and aria-expanded is false

### Requirement: Consistent console preferences and connection layout
Administrator and customer consoles SHALL render shared appearance and theme controls at the top-right of the main header, with keyboard dismissal and open-state chevrons. Desktop sidebar account and main footer top borders SHALL align using a shared height, while navigation and main content remain scrollable. Customer Connections SHALL present compact available-service cards with an adjacent connect action and provider-neutral guidance, and SHALL omit an empty filtering table when no accounts are connected.

#### Scenario: Shared preferences across consoles
- **WHEN** an administrator or customer opens Appearance in the header
- **THEN** they can change mode and accent through host-owned preference forms, dismiss with Escape or outside click, and see the chevron reflect the actual open state

#### Scenario: No connected accounts
- **WHEN** a customer has no connections
- **THEN** available services have clearly associated connect actions and concise guidance without an empty table or irrelevant filter counts

#### Scenario: Desktop footer alignment
- **WHEN** desktop content or navigation exceeds the viewport height
- **THEN** each scrolls above aligned sidebar and main footer boundaries

### Requirement: Bounded console sidebar resizing
Both admin and customer console sidebars SHALL support accessible desktop resizing between 220px and 360px with a 240px default using shared shadcn Resizable components. Mobile navigation SHALL retain its drawer.

#### Scenario: Resize desktop navigation
- **WHEN** a user drags or uses the keyboard on the sidebar divider
- **THEN** the sidebar width changes within its bounds and the content and footer boundaries remain aligned

#### Scenario: Mobile navigation
- **WHEN** the viewport is at most 760px wide
- **THEN** the desktop divider is hidden and the navigation drawer remains available
