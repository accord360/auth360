## ADDED Requirements

### Requirement: Conditional authentication with protected continuation

Hosted provider authorization SHALL use API-owned authentication eligibility before binding the interaction. Eligible recent sessions SHALL be reused; required login SHALL preserve a bounded browser-bound same-directory unbound request, including registered callback, state, PKCE and exact permissions. Generic API outages or unrelated authorization errors SHALL NOT be treated as requests to sign in. A bound interaction SHALL never be reassigned after login; any replacement attempt SHALL have fresh proofs and leave the previous interaction unusable. Account-management flows SHALL retain their own destination rather than acquiring an application's return address.

#### Scenario: Recent customer connects a service
- **WHEN** Sales Genie starts Connect with an eligible recent Auth360 customer session
- **THEN** no redundant Auth360 login page appears and the provider/account approval journey continues

#### Scenario: Older customer session continues the original request
- **WHEN** API policy requires fresh authentication before a provider interaction binds
- **THEN** the customer signs in once and continues the validated request without retyping the chat question or replaying a previously submitted provider operation
- **AND** the application independently verifies that the returning directory customer matches the conversation owner

#### Scenario: Different customer or lost browser proof
- **WHEN** login changes the customer, browser proof is lost, or the pending request expires
- **THEN** no old task executes, no bound interaction is transferred, and clear restart guidance leaves chat usable

#### Scenario: API unavailable
- **WHEN** an API timeout or unavailable response prevents an eligibility decision
- **THEN** the page reports unavailability without clearing a valid customer session or creating a repeated login loop

### Requirement: Agent-specific concise delegation consent

Registered agent authorization SHALL have an agent-specific consent presentation distinguishable from ordinary application sign-in, using API-verified registration rather than an application-controlled name or query flag. Desktop presentation SHALL use a compact horizontal layout with request summary and approval context, stacking in logical reading order on mobile. The primary view SHALL show the agent, approving directory customer, selected provider account email when available, readable actual requested permissions, developer-configured approval duration and the saved-connection disclosure. Unknown permissions SHALL remain visible, unavailable emails SHALL have an honest fallback, and no account identity SHALL be inferred by matching emails. Raw scopes, identifiers and protocol explanations SHALL be expandable. Essential custody, model-sharing and residual-access disclosures SHALL remain visible before approval. Ordinary login-only requests SHALL retain ordinary sign-in presentation and SHALL NOT claim provider access.

#### Scenario: Agent requests provider access
- **WHEN** a registered agent requests Calendar or Salesforce authorization
- **THEN** the page clearly states that the customer is delegating access to that agent and displays the selected service account separately from the Auth360 approving customer
- **AND** the primary summary shows requested permissions, configured duration and a prominent explanation that the connection remains saved after this approval ends

#### Scenario: Duration-specific accept or deny
- **WHEN** the API projects a valid configured duration of ten minutes or ten hours
- **THEN** both the summary and approval button display that same duration, such as Allow for 10 minutes or Allow for 10 hours
- **AND** no customer duration input is presented and the API rejects attempts to change the duration through form manipulation

#### Scenario: Ordinary application sign-in
- **WHEN** a standard application requests only login claims without provider delegation
- **THEN** the page presents ordinary sign-in consent without agent-specific provider custody or duration controls

#### Scenario: Accessible native consent
- **WHEN** the customer uses a mobile viewport, keyboard, screen reader or disabled JavaScript
- **THEN** identity, permission and custody details remain available in logical order with clear focus, labeled native controls and reachable Allow and Cancel actions without horizontal page overflow
- **AND** no credential or protocol proof is exposed through hydration or browser storage

#### Scenario: Decisions fit the first screen at normal zoom
- **WHEN** native agent consent is viewed at 100% zoom on a supported desktop viewport
- **THEN** the current design fits the viewport with the selected account, requested duration and Allow/Cancel actions visible without scrolling the document
- **AND** on narrow or short screens content can scroll without hiding the decision controls or clipping disclosures and keyboard focus

### Requirement: Understandable connection activity

The Connections page SHALL show the last successful provider connection or reconnection time for each owned account. Page views, access-token delivery, background refresh and email-label confirmation SHALL NOT change this timestamp. Grouped permission records SHALL retain their distinct metadata and expose truthful account-level aggregation. Missing historical evidence SHALL be reported as unavailable rather than inferred from a generic record update time.

Connections SHALL separately show confirmed provider tokens obtained through successful connection/refresh and successful access deliveries to applications, derived from owned audit evidence. Repeated delivery of one credential SHALL NOT count as multiple provider issuances. Failed, deferred, uncertain or discarded results SHALL NOT be counted as confirmed provider tokens. Counts SHALL be labeled as recorded activity, not an unverifiable lifetime total or downstream API calls. Account and administrator history SHALL use their corresponding dashboard shell with consistent navigation, theme and responsive behavior.

#### Scenario: Connection time remains meaningful
- **WHEN** the customer inspects an owned connection after background refresh or another application obtains access
- **THEN** Last connected still identifies the latest successful interactive provider connection, with an explicit timezone and machine-readable timestamp
- **AND** another customer's connection metadata remains inaccessible

#### Scenario: Distinct token and delivery activity
- **WHEN** one provider token is obtained and supplied to an approved application twice
- **THEN** the UI shows one recorded provider token and two access deliveries, without exposing any credential value

#### Scenario: History stays in the dashboard
- **WHEN** a signed-in customer or authorized administrator opens Access history
- **THEN** the corresponding dashboard sidebar and header remain available and filters retain server-side ownership and permission checks

#### Scenario: Applied history filters are obvious
- **WHEN** the customer changes Application, Service or Activity
- **THEN** the hydrated dashboard uses shared shadcn Select controls and the filter applies immediately, resets pagination and remains represented by an active control, removable chip and active-filter count
- **AND** Reset filters restores unfiltered history; keyboard navigation and a no-JavaScript GET-form fallback remain usable

### Requirement: Browser-managed sign-in autofill

Native sign-in forms SHALL identify the email/account field as `username` and the password as `current-password`, keeping saved browser credentials out of application state. Signup/new-password forms SHALL retain their distinct autocomplete hints. Email fields SHALL disable automatic capitalization and spelling correction. Existing API trim/lowercase identifier matching SHALL remain case-insensitive without case-folding passwords or provider subjects.

#### Scenario: Saved credentials and mixed-case email
- **WHEN** a customer uses browser-managed saved credentials or enters a differently capitalized email
- **THEN** the login fields expose the appropriate autocomplete metadata and API matching resolves the same directory customer
- **AND** passwords are never returned from Auth360 or hydrated into a dashboard

### Requirement: Application return and single task continuation

An application-started provider connection SHALL retain its protected originating authorization context on success, cancellation and safe error paths, return only through the registered application callback, and allow the original still-current task to resume once after all required approvals. Sales Genie SHALL preserve the frozen task, selected service, exact requested scopes and request-bound model-sharing approval without granting new sharing authority. A valid existing application authorization SHALL be reused without another Connect journey. A changed, expired, canceled or replayed context SHALL NOT execute the task or revive failed work; safe errors SHALL leave the chat composer usable. Provider unavailability, scope denial and configuration failures SHALL remain distinguishable without repeated automatic reconnection.

#### Scenario: Google consent returns to the answer
- **WHEN** a customer connects Gmail from a pending Sales Genie summary and completes required provider and application approvals with current request-bound sharing approval
- **THEN** the registered callback resumes that exact question once and shows the resulting answer without another chat message or unrelated account dashboard

#### Scenario: Calendar request selects Calendar
- **WHEN** the pending task needs Calendar permission
- **THEN** its connection, callback and resumed operation remain Calendar-bound and do not fall back to Gmail

#### Scenario: Denied or failed consent
- **WHEN** Google or Salesforce declines consent or a provider callback fails safely for a valid application context
- **THEN** the flow returns through the protected application journey with an accurate outcome and performs no unapproved provider task

#### Scenario: Callback replay or changed task
- **WHEN** a callback is replayed, the original task changed or the application restarted and lost its pending session
- **THEN** the original task does not execute again and no uncertain write is automatically retried

#### Scenario: Saved connection already suffices
- **WHEN** the same customer has a current compatible application approval and usable saved provider connection
- **THEN** the supported request proceeds under current authority without repeating login or provider consent
- **AND** independent per-task sharing and mutation confirmations still apply

### Requirement: Single provider consent journey for an account reconnect

Account reconnect SHALL request the complete intended permission set for the same
owned connector account in one provider authorization transaction, instead of an
email-only authorization followed by a queue of per-permission authorizations.
Provider-controlled pages MAY still require account selection or verification.
Auth360 SHALL NOT claim that provider authorization also approves agent access.

#### Scenario: Reconnect an account with multiple permission sets
- **WHEN** the customer explicitly reconnects one account with multiple saved permission sets
- **THEN** Auth360 starts one provider authorization for their validated union and supported email identity claims
- **AND** the callback validates the provider subject, actual permissions and frozen record generations before an atomic update
- **AND** no follow-up per-permission or email-only consent is automatically launched

#### Scenario: Combined token does not imply narrow agent authority
- **WHEN** the provider issues a token carrying the combined permissions
- **THEN** Auth360 does not label or deliver it as a narrower token
- **AND** any direct agent delivery requires explicit approval covering its actual permissions within the developer's configured allowance

#### Scenario: Failed or stale combined reconnect
- **WHEN** the provider declines, grants incomplete permissions, returns another account, or targeted connection/configuration state changes
- **THEN** no partial credential replacement or additional consent queue occurs and existing agent approvals are not silently broadened

#### Scenario: Historical disconnected permissions stay inactive
- **WHEN** an account has an active permission profile and older disconnected profiles
- **THEN** reconnect requests only the active profile union and does not reintroduce permissions from disconnected history
- **AND** an explicit reconnect of an entirely disconnected account still requires a new provider approval within the current catalog
