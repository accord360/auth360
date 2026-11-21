## Context

See [proposal.md](proposal.md) for motivation and scope. Current Sales Genie Connect adds `prompt=login` unconditionally in `oauth.py`. Native hosted entry clears the directory cookie for that prompt. Hosted provider interaction rendering then authenticates/binds the interaction before presenting provider consent. Personal connection start and final provider approval both enforce approximately five-minute customer authentication freshness. Removing the prompt alone can therefore bind an old session and fail later.

Provider credentials already live in encrypted Auth360 custody; the application receives access credentials through the broker and owns downstream tools. `provider_consent::lifetime` currently accepts a consent-submitted duration from 1 to 86,400 seconds with a one-hour default. The native page offers a customer-selected hour/day duration; grant expiry is also capped by the customer's session. The new flow moves duration authority into application registration and makes custody retention explicit.

The completed `add-sales-genie-agent` change has not been archived. Preserve its exact-scope grants, account grouping, email confirmation, isolation and one-time continuation. Supersede its unconditional fresh-login scenario when syncing this change after that prerequisite; do not lose scenarios through overlapping whole-requirement replacements.

## Goals / Non-Goals

**Goals:** Make login conditional on API policy, freeze the developer-configured duration, prevent browser duration escalation, distinguish retained connection custody from temporary agent approval, and return the unchanged task through a verified callback.

**Non-goals:** No customer/administrator session sharing, automatic Google identity-provider enrollment, implied Gmail access from Google login, silent permission merging or broadening, provider business actions inside Auth360, universal upstream token cancellation, or broad platform redesign. Salesforce is covered by shared connection/consent behavior; Sales Genie gains no Salesforce business tools in this change.

## Decisions

### 1. Decide authentication eligibility before interaction binding

The Customer API owns freshness and session validity. Add an authenticated interaction projection or equivalent typed operation that distinguishes `ready`, `duration_unavailable`, `login_required` and `reauthentication_required` without binding a stale session. It must verify directory, client and browser/interaction evidence and avoid exposing customer data to unauthenticated callers. Use the existing five-minute check, not a timestamp trusted from the browser or Python client. Recheck validity/freshness when binding, at provider start and final approval so preflight cannot create a time-of-check bypass.

The hosted BFF routes missing/stale sessions to native customer login while the interaction remains unbound. Preserve a sealed short-lived request continuation containing only the existing trusted handle/browser/directory context. After login, bind the new session once; Sales Genie independently matches the returned subject to its original conversation owner. Do not treat an outage, generic forbidden response or invalid scope as an authentication signal.

If freshness expires after binding, terminate that attempt. Preserve the still-live application task but start a new attempt with fresh state, nonce, PKCE and interaction proof, bounded to one authentication restart within the original ten-minute task lifetime. Do not transfer a bound interaction to a new session. Identity changes stop continuation; expiry, logout or application restart cannot revive pending work.

Alternative rejected: only removing `prompt=login` leaves late stale-session failures. Extending the freshness window or reassigning a bound interaction would weaken existing policy. Preserve explicit forced-login support for clients that deliberately require it.

### 2. Register duration through authorized management, never browser choice

Add `authorization_duration_seconds` to each registered confidential application's provider binding, including the binding created by guided agent registration. An authorized developer/application manager configures it through existing management permissions; an arbitrary application caller, customer session or OAuth query cannot update registration. The server validates integral seconds in 1..86,400 with checked arithmetic; the 24-hour maximum is API-owned and cannot be raised by consumer input. The provisioning UI may express hours/minutes but serializes the exact validated integer.

Add a forward migration with a default of 3,600 for existing bindings, a database range constraint and revision-checked updates with transactional audit. Freeze duration and binding revision in the existing provider interaction snapshot and compare them against current registration at approval/code exchange. Distinguish static registration policy from customer interaction state in snapshot comparisons. New snapshot fields use compatible version/default handling for old interactions, or old interactions expire safely without gaining authority.

The consent API derives lifetime from this frozen configuration, not `ConsentDecision.duration_seconds`. Remove the customer's selector. Legacy duration fields can be omitted or equal to the registered value; conflicting values fail validation rather than widening or silently narrowing access. Public authorization/callback inputs must reject attempted duration overrides. Broker refresh never accepts an extension. Revalidate actor/session and registration at final approval and every subsequent brokerage decision.

The displayed duration is a maximum approval period starting at approval; every new approval must fit remaining session authority. If it cannot fit at final approval, return clear safe guidance with no grant. Do not create a ten-hour label over a one-hour session, extend sessions to match developer preferences, or grant an undisclosed shorter duration. Existing approved grants keep their actual stored deadlines. The current session policy may mean a ten-hour registration cannot be used in a particular installation; document this prerequisite rather than promising that every configured duration is issuable.

Alternative rejected: hidden duration fields alone are editable. A new arbitrary query parameter allows browser escalation. A per-request signed-request protocol is unnecessary for the requested developer-configured registration model and is outside scope; variable durations per task would require a separately authenticated request design.

### 3. Project trusted agent and account context to native consent

API-owned view metadata identifies whether a current enabled registration is an agent, its application/service display names, registered duration and provider retention capability. Do not identify an agent from a name containing “Agent”, a query parameter or model output. Extend eligible connection views with existing verified provider email metadata; retain exact subject/generation selectors as server form context and never use email equality for identity. Unknown emails receive an honest “Email unavailable” fallback and optional details, not a fabricated customer's login email.

Use a wide but bounded two-column native SSR card on desktop: left shows agent, service and readable permissions; right shows approving customer, provider account, duration and accept/deny. Stack on small screens in the same logical order. Reuse shared semantic tokens, Field, focus styles and permission rendering. Keep raw scope/redirect/identifier detail expandable. Keep ordinary login-only consent compact and distinct. Shared saved-connection disclosures also apply to non-agent provider delegation; they must not imply that sign-in creates provider authority.

Visible plain-language copy must explain three independent facts:

1. Auth360 securely saves the ability to renew this provider connection for later authorized use, beyond this approval, until disconnect or provider termination.
2. This agent can obtain new access only under the approved permissions and current unexpired approval; later use after expiry needs fresh approval. The agent does not receive the saved renewal credential.
3. Access already issued and requests already sent may continue according to the provider's expiry/revocation rules; local expiry is not a universal provider cutoff.

Say which application may share approved data with its model when relevant, preserving the existing task-bound disclosure. Do not use “whenever we need” or imply unrestricted background work. Provide clear access to Connections and application revocation controls without opening an unvalidated destination.

Derive the duration summary and “Allow for …” label from the same API-owned integer, using clear hours/minutes/seconds without rounding up. Because there is no editable customer duration control, both are consistent in initial server HTML without JavaScript. Cancel remains equally reachable; forms remain native and CSRF-protected with no credential hydration.

Keep this design within the available viewport at 100% zoom. Compact existing spacing rather than hiding essential disclosures or shrinking readable text. Bound the consent document to the viewport, place decision controls outside the content scroll region, and allow accessible internal scrolling on narrow/short screens. Verify standard laptop and actual narrow browser dimensions, keyboard traversal and enlarged text. Connection metadata separately projects the latest verified `connection.connected` audit timestamp, scoped by directory/customer/connection; generic updated-at, provider refresh, email confirmation and broker delivery are not evidence of an interactive reconnection. Unknown history remains nullable.

### 4. Keep the task and both consent boundaries intact

Sales Genie stops adding forced login to ordinary Connect once API/BFF eligibility support is deployed. Its server continues freezing customer, conversation, service, exact scopes, arguments, sharing approval and attempt expiry. Missing provider access pauses only that task; it does not prevent ordinary chat. Provider consent is shown by Google/Salesforce when required. Auth360 application approval still follows unless an existing current matching authorization already suffices; provider consent never silently grants agent access.

Preserve the protected application-origin return across success, cancellation and safe failures. Account-origin connection management retains its own destination. Exchange only at the exact registered app callback, verify state/nonce/issuer/customer/PKCE and consume the attempt before resuming the current task once. Show an accurate safe error on provider failure; keep valid connections on quota/configuration failures and do not repeat connection indefinitely. Draft/send confirmations and uncertain-write journal behavior are unchanged.

Saved connection reuse and provider refresh retain current fences and exact token scope checks. A provider connection can outlive an application approval; a new app approval can use that connection without another upstream connection ceremony when provider policy permits. Never claim that retaining a renewal credential is itself permission for an expired application to receive access.

### 5. Audit delegation without claiming downstream observability

Reuse the existing plane-local transactional audit mechanism and safe event vocabulary. Add missing registration-duration, consent and denial metadata, preserving the distinction between management configuration actors and customer consent actors. Include verified directory/client/agent/connection references, permission set, duration, approved deadline, generation/revision and fixed outcome categories. Rejected input is not a trusted identity; record only verified context and bounded error categories, never raw browser parameters, provider responses or secrets.

Expose an owner-filtered paginated access-history projection in the Customer API and native customer Agent access area, reusing existing audit reads when they enforce these boundaries. Authorized directory administrators use their audit permission and directory scope. Filters for application/service/outcome must be applied server-side, not merely to a loaded page. Show expiry from the stored deadline; if an expiry observation is recorded, distinguish its observation time rather than inventing a background expiry event at the exact deadline. Broker delivery events describe credential delivery only, not provider tool execution. Add no logging of provider tokens, email contents or callback proofs.

## Risks / Trade-offs

Connection activity counters reuse append-only evidence: `connection.connected`
and `connection.refresh_finished` identify confirmed provider access credentials;
`provider_authorization.credential_delivered` identifies application deliveries.
Join protocol evidence through its immutable authorization to the owned connection,
always matching directory and customer. Repeated broker retrieval does not increment
provider issuance. Report recorded activity only, excluding uncertain/failed/late
results and identity-only email confirmation. History content belongs inside the
existing customer/admin dashboard shell; its safe audit DTO may be rendered there,
while the API continues to enforce filters, pagination and audit authority. Hydrated history filters use the shared shadcn Select with keyboard-accessible menus, while initial SSR and JavaScript-disabled clients retain native GET controls. Filter changes preserve other active filters and clear the pagination cursor; Reset filters uses the shared Button. Secure hosted authentication remains non-hydrated.

- Freshness can expire while a provider page is open → recheck at effects; bounded fresh attempt preserves the task without moving an existing binding.
- Configured duration exceeds a short customer session → explicit refusal and developer setup guidance; no silent session extension or misleading button.
- Old clients submit customer-selected lifetimes → migration preserves registration defaults but mismatched legacy choices are rejected; document this consent-contract behavior change and deploy API/BFF together before clients.
- New server-readable view fields affect generated contracts → update complete API exports and independent client; reject browser assertions of agent status, custody mode or duration.
- Snapshot/policy updates race consent → freeze registration revision and recheck transactionally at approval/exchange; revoke invalid current authority through existing brokerage checks.
- Stored credentials survive UI approval expiry → essential disclosure stays visible, with separate disconnect and app-revocation explanations; no token values in UI/tests/logs.
- A shorter page could hide important limits → visible custody, duration and already-issued-access disclosures; expand only raw technical detail.

## Migration Plan

1. Reconcile the completed Sales Genie prerequisite and this change's deltas; strict-validate both. Implement a forward migration for binding duration and versioned/compatible snapshot reads. Preserve existing grants, credentials, generations and custody keys.
2. Deploy compatible API plus generated client/BFF support with registered duration validation, freshness preflight and new consent. Old explicit `prompt=login` clients continue to work; stale pre-upgrade interactions expire without new authority. The old customer-selected duration surface is intentionally retired for new interactions.
3. Configure the Sales Genie application binding to a reviewed duration supported by session policy, then deploy the client that reuses eligible SSO. Do not reset customer data or automatically reconnect live providers.
4. Run deterministic API/UI/app and built native-browser acceptance, then a separately identified live provider rehearsal. Record safe metadata and screenshots without tokens or mailbox contents.
5. For operational rollback use paired compatible API/UI images and the reviewed schema backup/forward-recovery procedure. Do not run an old schema-rejecting API over the migrated database or discard provider custody. Client rollback may restore the explicit-login behavior but cannot override registered duration.

## Follow-up: one account, one provider consent journey

The current hosted `AccountReconnect.steps` queue starts an email-only authorization
and then a separate authorization for each saved permission set. A single Reconnect
button therefore does not imply a single consent. Replace this queue with an
API-owned account reconnect transaction scoped to the directory, customer, connector
and verified upstream subject. Never group by email or cross connector registrations.

The API must freeze the targeted records, their revisions/generations and normalized
union of permissions; request the union once, including supported identity/email
claims in that same provider request. Validate the exact returned account, actual
scopes, current registration and all target generations before atomic persistence.
Cancellation, partial grant, stale membership, replay or another account must not
partially overwrite the saved credentials or silently widen existing agent approvals.
Disconnected records must not be silently reactivated without a new explicit request.
Existing queued continuations must fail safely rather than launching more prompts.

### Combined-token authority

The approved implementation retains direct provider-token delivery. An account-level
reconnect obtains one combined token, replaces one canonical account credential and
retires superseded permission records atomically. Existing agent approvals are revoked
for affected records, never silently widened. Compatible applications explicitly request
the full combined service permission set and show that exact set at agent consent;
broker exact-scope checks remain unchanged. Legacy narrow requests cannot receive the
broader token and must obtain a matching approval. Email claims join the single request
only when included in the configured permission set; no separate email-only queue is
started when historical email is unavailable. Generic proxy execution remains out of scope.

Live Salesforce acceptance exposed a provider spelling difference: the fixed
Salesforce preset requests `profile`, but the verified token returns its documented
synonym `id`. Reconnect compares those two spellings equivalently only for the
fixed Salesforce endpoint tuple, without accepting a subset or additional scopes.
Persist the actual returned scopes unchanged; agent/broker delivery remains exact.
Custom endpoints and Google do not inherit Salesforce alias handling.

Provider-first setup and administrator relationship navigation are specified separately in `clarify-connected-app-configurations`.

## Confirmed account-label continuity and handoff presentation

A provider-confirmed email belongs to the exact directory/customer/configuration/
provider-subject tuple, independently of individual immutable permission records.
If a combined connection omits email, preserve the unambiguous existing label for
that tuple. Display reads recover labels on older unlabeled records from that same
tuple; conflicting known labels yield no inferred email. Never substitute the
Auth360 login email or cross customer/configuration/provider boundaries. These
display changes do not modify credentials, grants or consent generations.

The automatic navigation document stays non-hydrated and uses only trusted HTTP(S)
destinations. Present a compact branded status card with automatic continuation
and a native Continue link, strict CSP and reduced-motion support. Avoid claims
that connection or downstream operations succeeded merely because navigation began.
