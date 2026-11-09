# customer-provider-authorization Specification

## Purpose
Broker customer-authorized provider credentials to registered application backends using providers' own OAuth permissions, independently of application tool implementation.

## Requirements

### Requirement: Provider-defined permission vocabulary
Auth360 SHALL configure and request exact provider-defined OAuth scopes, record actual grants, and authorize only scopes permitted by connector policy, registered application policy and explicit customer consent. It SHALL NOT create connector action definitions, generated action resource servers, local scope aliases or application tool implementations. Existing first-party API scopes and standard OIDC claims SHALL remain distinct and unchanged. Reconnect MAY recognize documented synonymous upstream scope spellings only within the fixed provider endpoint preset, without accepting missing or additional permissions; actual returned token scopes and exact application delivery ceilings SHALL remain unchanged.

#### Scenario: Configure a standard OAuth service
- **WHEN** an authorized administrator configures a provider's validated endpoints and supported scopes
- **THEN** applications can request an allowed subset without registering Auth360 actions or implementing provider API operations in Auth360

#### Scenario: Unsupported permission
- **WHEN** a request contains a scope outside the configured provider/application allowance
- **THEN** authorization fails before provider consent or credential delivery without silently substituting a local permission

### Requirement: Hosted customer and application authorization

An eligible application SHALL initiate customer login and provider connection through Auth360-hosted flows. Provider authorization SHALL remain separate from sign-in. Consent SHALL bind the exact directory, customer, registered client, connector revision, verified provider account, provider scopes, callback, expiry and browser transaction. State, S256 PKCE, recent authentication and one-use code exchange SHALL prevent account substitution and replay. Administrator authority SHALL NOT substitute for customer consent. Auth360 SHALL reuse a current directory customer session that satisfies its five-minute freshness policy without requiring another sign-in solely because provider authorization starts. Missing, expired or insufficiently recent authentication SHALL be resolved before binding the provider interaction; an already bound interaction SHALL NOT be reassigned to another session or customer. Explicit forced-login requests SHALL remain supported.

#### Scenario: Connect from an application
- **WHEN** a signed-in customer follows an application's trusted Connect link and completes provider and application consent
- **THEN** Auth360 returns a one-use authorization code to the exact registered backend callback for the same customer and requested provider permissions

#### Scenario: Login without connection consent
- **WHEN** a customer signs in using Google as an identity provider
- **THEN** that login creates no Gmail or Calendar connection grant

#### Scenario: Denied or substituted callback
- **WHEN** either consent is denied or the browser, customer, client, state, PKCE or callback binding differs
- **THEN** no new provider authorization is issued and safe guidance permits a new explicit attempt

#### Scenario: Recent customer session
- **WHEN** a valid directory customer session satisfies the current API freshness policy and fresh login was not explicitly requested
- **THEN** provider connection proceeds without another Auth360 sign-in while retaining provider consent and application approval requirements

#### Scenario: Authentication is required before binding
- **WHEN** the current customer session is absent, expired or older than allowed for provider approval
- **THEN** Auth360 requires customer authentication before binding the interaction, preserving only a validated unbound request context
- **AND** neither a management session nor successful provider authorization substitutes for directory customer authentication

#### Scenario: Bound authentication becomes stale
- **WHEN** a provider interaction is already bound and its session expires, changes or no longer satisfies approval freshness
- **THEN** that interaction cannot issue new authority or move to a replacement session; a fresh validated attempt is required

### Requirement: Authenticated backend access-token delivery
Only a currently authenticated eligible confidential backend with a valid Auth360 customer-subject access token intended for brokerage and matching the consented client SHALL receive a provider access token for its own current authorization. Auth360 SHALL retain refresh tokens and connector client secrets in independent encrypted custody. Browser code, administrator APIs, model inputs, logs and traces SHALL NOT receive credentials. A grant identifier alone, an ID token, a machine-only token or another application's user token SHALL NOT authorize delivery.

#### Scenario: Authorized backend retrieval
- **WHEN** the matching application backend requests credentials under a current customer authorization
- **THEN** Auth360 returns only the provider access token, actual scopes, token type and truthful expiry through a no-store server response, without refresh credentials

#### Scenario: Missing or foreign authorization
- **WHEN** a backend references a missing, foreign, expired, disabled or revoked authorization
- **THEN** access is denied without disclosing another customer's or application's connection or credentials

### Requirement: Truthful provider scope and lifetime ceiling
The permissions of a delivered provider token SHALL be no broader than the application's allowed and customer-approved provider scope set. Auth360 SHALL NOT claim to narrow an opaque upstream token by editing local scope metadata. Provider-expanded permissions SHALL require matching allowance and new explicit consent or an enforceable upstream narrowing mechanism; otherwise delivery SHALL fail closed. Effective expiry SHALL be bounded by provider token lifetime and local authorization lifetime where the provider can enforce that bound; any residual provider lifetime SHALL be disclosed rather than represented as locally enforceable expiry. The Salesforce preset SHALL resolve omitted token-response expiry using active, client-bound introspection on the fixed configured My Domain for initial connection and refresh; unknown or invalid expiry SHALL NOT receive an invented lifetime.

#### Scenario: Partial provider approval
- **WHEN** a provider grants fewer scopes than requested
- **THEN** only actual granted permissions are recorded and unavailable application features receive a consent-required or insufficient-scope response

#### Scenario: Overbroad provider token
- **WHEN** the provider returns a token with permissions exceeding the approved application ceiling
- **THEN** Auth360 withholds it and requires a compatible provider grant or fresh consent rather than relabeling it as narrower

#### Scenario: Salesforce omits token expiry
- **WHEN** the Salesforce preset receives an access token without expires_in during connect or refresh
- **THEN** the adapter uses the configured My Domain introspection endpoint and registered client credentials to verify active status, matching client, actual scopes and a bounded future expiration before saving credentials
- **AND** response-supplied URLs never choose a credential destination, and unknown expiry, inactive tokens, changed scopes or failed introspection fail closed without automatic exchange replay

### Requirement: Extensible provider authorization configuration
Auth360-maintained presets and administrator-configured OAuth/OIDC providers SHALL use a common authorization contract covering trusted endpoints, client authentication, scope catalog, account identity proof, refresh and revocation capabilities. Google Gmail and Calendar presets SHALL configure authorization only; other standards-compatible services SHALL be configurable without adding API action adapters. Arbitrary executable plugins, untrusted credential destinations and unsupported identity proofs SHALL be rejected.

#### Scenario: Two Google services
- **WHEN** an application enables Gmail and Calendar
- **THEN** each service's requested and actual provider permissions are explicit, and approval for one does not implicitly authorize the other

#### Scenario: Unsafe or unsupported custom provider
- **WHEN** provider configuration selects private endpoints, unapproved redirects or an account proof the broker cannot verify
- **THEN** configuration or authorization fails before credentials are released

### Requirement: Durable grants and renewable custody
Authorization and token delivery SHALL recheck customer, directory, client, connector, consent generation, provider scopes and current revocation state. Refresh SHALL use existing serialized durable generation fencing, remain outside database transactions, retain old refresh credentials only when the provider permits, and block uncertain rotating-token replay. Audit evidence SHALL record authorization and credential delivery metadata without recording token values or claiming to observe downstream business actions.

#### Scenario: Concurrent refresh and disconnect
- **WHEN** refresh races another backend request or a customer disconnect
- **THEN** at most one exchange occurs per generation, and a late response cannot restore disconnected access

#### Scenario: Provider rejects renewal
- **WHEN** the provider rejects refresh or exchange outcome is uncertain
- **THEN** further delivery is blocked with truthful reconnect or recovery guidance and no blind credential replay

### Requirement: Revocation boundary and customer controls
Customers SHALL inspect and revoke each application's provider authorization or disconnect the owned provider connection. Revocation SHALL stop later Auth360 credential delivery immediately after commit and attempt supported upstream revocation with bounded protected cleanup. Already delivered provider tokens and already dispatched API requests SHALL be described according to provider enforcement and expiry, without promising per-call authorization, universal immediate cancellation or provider-call budgets enforced by Auth360.

#### Scenario: Revoke one application's access
- **WHEN** a customer revokes an application authorization
- **THEN** later brokerage for that authorization is denied while unrelated grants remain unchanged, and any remaining lifetime of already issued upstream credentials is explained

### Requirement: Explicit migration from action execution
The new broker SHALL retire action-execution endpoints and automatic connector action-resource provisioning. Existing action grants SHALL NOT confer provider-token delivery authority. Forward migration SHALL retain users, credentials, connections, encryption custody and historical audit while removing active executor authority and presenting reconnect/reconsent guidance. Unrelated first-party resource servers and authorization SHALL remain unchanged.

#### Scenario: Upgrade an existing installation
- **WHEN** an installation with action bindings and historical grants upgrades
- **THEN** those grants cannot execute actions or retrieve provider tokens, retained connections remain recoverable, and new application-bound provider consent is required

#### Scenario: Legacy executor request
- **WHEN** an old runtime calls the retired execution surface
- **THEN** the request receives an explicit safe unsupported/migration response without provider dispatch

### Requirement: Registered duration and server-enforced authorization ceiling

The registered application's provider binding SHALL define the developer-configured authorization duration, editable only through authorized management operations. The API SHALL validate a positive integral duration no greater than its server-controlled absolute maximum of 24 hours, bind the value and registration revision to the interaction, and recheck them before approval and code exchange. Browser authorization parameters, consent fields, callbacks and credential-delivery requests SHALL NOT override that duration. Customers SHALL accept or deny the displayed duration without a duration selector. Requested duration SHALL NOT lengthen the customer session, bypass policy or extend a saved approval during renewal. Existing registrations SHALL retain a one-hour configured default after migration. For new interactions the API SHALL refuse approval if the configured full duration exceeds remaining customer-session authority, with safe guidance rather than silently promising more or granting less. Pre-upgrade interactions SHALL retain their original bounded semantics or expire safely, without receiving new authority.

#### Scenario: Developer configures ten minutes or ten hours
- **WHEN** an authorized application manager configures a supported duration within the server maximum and the customer's remaining session authority supports it
- **THEN** hosted consent shows that configured duration and approval expires no later than the approved deadline
- **AND** the customer's only permission decisions are accept or deny

#### Scenario: Forged duration
- **WHEN** a caller adds or changes a browser duration value, consent duration field, callback field or broker renewal duration
- **THEN** it cannot change the registered frozen duration; a conflicting supplied value is rejected before granting authority

#### Scenario: Invalid configuration or foreign registration
- **WHEN** a caller supplies zero, negative, fractional, nonnumeric, overflowing or over-maximum duration, or edits an application without management authority
- **THEN** the API rejects the update without changing configuration or granting access, and a foreign registration remains non-disclosing

#### Scenario: Configuration changes during consent
- **WHEN** the duration, provider binding, connector or application policy changes after a consent interaction was created
- **THEN** stale consent cannot approve or exchange authority under the old displayed configuration

#### Scenario: Customer session cannot support requested duration
- **WHEN** a ten-hour configured approval exceeds the remaining customer-session authority
- **THEN** Auth360 refuses that approval with a clear duration-limit explanation and does not extend the customer session or silently relabel a shorter grant as ten hours

### Requirement: Saved custody is distinct from application approval

Customer-facing connection and provider-delegation consent SHALL prominently disclose that Auth360 securely retains the ability to renew the provider connection beyond an individual application's approval, until disconnect or provider termination. Application approval expiry SHALL block new credential delivery under that approval without deleting the saved connection. Reuse SHALL still require current customer, client, connector, generation and scope authority. Already delivered provider credentials and dispatched calls SHALL be described according to provider expiry and revocation, without implying a universal exact-time cutoff. A usable saved connection SHALL NOT require repeated provider sign-in solely because an access token expired; refresh SHALL retain existing encrypted custody, serialization and uncertainty safeguards.

#### Scenario: Agent approval ends while connection stays saved
- **WHEN** a ten-minute agent approval expires but the saved connection remains renewable
- **THEN** the agent cannot obtain more provider credentials under that approval, while the customer can explicitly approve later use without creating a new connection
- **AND** the prior consent disclosed that saving the connection lasts beyond the ten-minute approval

#### Scenario: Current approval and renewable access
- **WHEN** provider access expires while the application approval and saved refresh authority remain valid
- **THEN** Auth360 renews according to existing custody policy without another provider login, without extending the application approval

#### Scenario: Provider refuses renewal or customer disconnects
- **WHEN** renewal authority is revoked, unusable or uncertain, or the customer disconnects the saved connection
- **THEN** later delivery is blocked with accurate recovery guidance and no blind refresh replay

#### Scenario: Existing provider access survives local expiry
- **WHEN** the provider permits an already delivered access token to remain valid beyond local approval expiry or revocation
- **THEN** the UI explains this boundary and does not claim that Auth360 can recall the token or cancel every already dispatched request

### Requirement: Attributable and accessible delegation audit history

Authorization configuration changes, customer approval/denial, reconnection, credential delivery and revocation SHALL produce attributable audit evidence in their owning identity plane. Successful mutations SHALL commit audit evidence atomically with the authority change. Evidence SHALL identify the directory, actor kind, registered client or agent, provider connection reference, exact permissions, configured duration, approved deadline, relevant revisions/generation and safe outcome when applicable. Tokens, secrets, authorization codes, browser proofs, mailbox contents and arbitrary upstream error bodies SHALL NOT be recorded. The owning customer and authorized directory audit viewers SHALL be able to inspect bounded paginated history and filter by application, service and outcome; unrelated customers, administrator sessions without audit permission and platform principals SHALL NOT gain access. Expiry SHALL be shown from the stored deadline; any recorded expiry observation SHALL distinguish observation time from the approval's effective expiry and SHALL NOT claim that downstream provider calls were observed or stopped.

#### Scenario: Customer approves access
- **WHEN** a customer grants an agent the registered permission set and duration
- **THEN** the authority and its audit event commit together with the same customer/client/connection generation, duration and deadline
- **AND** the customer can find that grant in their own access history

#### Scenario: Denial, revocation or rejected escalation
- **WHEN** the customer denies/revokes access or the API rejects an attempted duration escalation
- **THEN** safe attributable outcome evidence is available where the request identity is verified, no token values are logged and no unapproved authority is recorded as granted

#### Scenario: Unauthorized history lookup
- **WHEN** another customer or an unpermitted administrator queries the history
- **THEN** the API rejects access without disclosing the owner's account or consent events
