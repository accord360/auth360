# customer-ui-hosted-authentication Specification

## Purpose

Complete production hosted OAuth and external identity browser flows without hydrating credentials or weakening API-controlled bindings.

## Requirements

### Requirement: Bound native authorization flow

The UI SHALL accept the API’s hosted authorization entry, bind the interaction to the browser and directory, show API-projected client/scopes and authenticate/approve/deny through the API. It SHALL preserve registered redirects, state, nonce, PKCE and explicit organization selection without inferring or widening authority. It SHALL identify the approving customer using the current directory-scoped customer profile and SHALL NOT use administrator sessions as customer identity. Account switching SHALL preserve an unbound request or cancel an already bound request before changing customers; it SHALL never reassign a bound interaction.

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

#### Scenario: Visible approving customer
- **WHEN** a signed-in customer reviews ordinary login or provider authorization consent
- **THEN** the native page shows that customer's API-owned display name and identifier with a Use a different account action, separately from any selected provider connection

#### Scenario: Switch an unbound login
- **WHEN** the customer chooses a different account before the interaction is bound
- **THEN** a fresh customer login retains the original browser proof, state, registered redirect and PKCE context without affecting administrator sessions

#### Scenario: Switch an already bound request
- **WHEN** the customer chooses another account on an interaction already bound to a customer/session
- **THEN** the original request is denied without a grant, its UI interaction context is cleared, and the customer is told to sign in and restart from the application

#### Scenario: Administrator sign-in is not customer sign-in
- **WHEN** only an administrator session is present for a hosted authorization request
- **THEN** the UI requires directory customer login and never projects the administrator as the approving customer

#### Scenario: Renew an existing provider connection from consent
- **WHEN** an owned provider account already appears on application consent and the customer chooses Reconnect
- **THEN** the native form supplies that connection's reconnect selector, the exact requested scopes and the protected return-to-consent context
- **AND** the existing API verifies the same provider subject and frozen consent generation, replaces protected credentials, invalidates prior application approvals and returns to fresh application consent
- **AND** connecting a different account remains a separate labeled action

#### Scenario: Reconnect from the customer connection list
- **WHEN** a customer views an existing connection in the service catalog
- **THEN** its own Reconnect action supplies the owned connection selector separately from adding another account
- **AND** unavailable or foreign accounts cannot be selected through another customer's UI context

#### Scenario: Compact customer connection management
- **WHEN** a customer views their service connections
- **THEN** a responsive service list presents connection status and aligned Connect or Reconnect actions without a duplicated generic table
- **AND** account identifiers and management links are available in expandable details, unavailable services remain manageable and paginated accounts remain reachable
- **AND** connection errors remain visible in a compact dismissible notice without hiding the service controls

#### Scenario: Application-origin provider callback stays with its request
- **WHEN** Google returns to an application-started connection with the original protected browser/session/interaction binding
- **THEN** success, cancellation and retryable failures return to that consent flow, never the standalone Connections dashboard
- **AND** existing non-ready customer connections can be explicitly reconnected without treating them as new accounts; only eligible ready connections can receive application approval
- **AND** direct account-management connections still return to account management and changed or expired interaction proofs never resume a different request

#### Scenario: New provider permissions differ from a saved connection
- **WHEN** an application requests read-only Calendar events but the saved connection permits only free/busy
- **THEN** hosted consent offers Connect with requested permissions and explains the same service account may be used
- **AND** it does not submit that connection as an exact-scope reconnect; existing connection permissions remain unchanged and the new permission connection requires provider and application consent

#### Scenario: Account-origin service connection needs fresh authentication
- **WHEN** a customer starts Connect from Connections and the API requires recent authentication
- **THEN** native UI opens customer sign-in with a short-lived browser-bound return to the exact same-directory Connections page
- **AND** successful login consumes that return and the customer chooses Connect again; no provider POST is replayed and no application-bound session is substituted

#### Scenario: One provider account has multiple permission grants
- **WHEN** one service has multiple connection records for the same exact provider subject with different consent scopes
- **THEN** the page counts and displays that account once, with clearly distinguished permission sets and one account Reconnect action and each record's own permissions/disconnect action
- **AND** display grouping alone does not merge or delete stored credentials, scope boundaries, generations or application approvals; different subjects with matching display suffixes and unknown subjects remain separate

#### Scenario: One account reconnect renews existing permissions
- **WHEN** the customer chooses Reconnect for a grouped account
- **THEN** one bounded browser/session-bound provider transaction requests the validated union of its active permission sets and verifies the same account identity, without merging opaque tokens or restoring explicitly disconnected grants
- **AND** cancellation, generation changes, expiry or authentication changes stop the continuation without replay or an all-success claim

#### Scenario: Display the provider account email
- **WHEN** the provider supplies an email for the verified account subject
- **THEN** owner-only connection metadata and the account row show that email and readable permission names without using the email for identity matching
- **AND** account reconnect requests supported email identity claims in that same provider journey, without a separate email-only follow-up; any retained standalone identity-only confirmation never replaces or broadens stored business credentials or application grants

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

#### Scenario: Salesforce returns its documented identity scope synonym
- **WHEN** the fixed Salesforce My Domain preset requests `profile` and the verified token reports its synonymous `id` scope with the remaining requested permissions unchanged
- **THEN** account reconnect accepts the equivalent permission set while retaining the actual provider-returned scopes in custody
- **AND** missing or additional permissions still reject reconnect; custom endpoints and other providers do not inherit this alias rule, and exact agent delivery checks remain unchanged

#### Scenario: Historical disconnected permissions stay inactive
- **WHEN** an account has an active permission profile and older disconnected profiles
- **THEN** reconnect requests only the active profile union and does not reintroduce permissions from disconnected history
- **AND** an explicit reconnect of an entirely disconnected account still requires a new provider approval within the current catalog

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
