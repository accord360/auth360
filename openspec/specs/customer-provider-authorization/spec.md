# customer-provider-authorization Specification

## Purpose
Broker customer-authorized provider credentials to registered application backends using providers' own OAuth permissions, independently of application tool implementation.

## Requirements

### Requirement: Provider-defined permission vocabulary
Auth360 SHALL configure and request exact provider-defined OAuth scopes, record actual grants, and authorize only scopes permitted by connector policy, registered application policy and explicit customer consent. It SHALL NOT create connector action definitions, generated action resource servers, scope aliases or application tool implementations. Existing first-party API scopes and standard OIDC claims SHALL remain distinct and unchanged.

#### Scenario: Configure a standard OAuth service
- **WHEN** an authorized administrator configures a provider's validated endpoints and supported scopes
- **THEN** applications can request an allowed subset without registering Auth360 actions or implementing provider API operations in Auth360

#### Scenario: Unsupported permission
- **WHEN** a request contains a scope outside the configured provider/application allowance
- **THEN** authorization fails before provider consent or credential delivery without silently substituting a local permission

### Requirement: Hosted customer and application authorization
An eligible application SHALL initiate customer login and provider connection through Auth360-hosted flows. Provider authorization SHALL remain separate from sign-in. Consent SHALL bind the exact directory, customer, registered client, connector revision, verified provider account, provider scopes, callback, expiry and browser transaction. State, S256 PKCE, recent authentication and one-use code exchange SHALL prevent account substitution and replay. Administrator authority SHALL NOT substitute for customer consent.

#### Scenario: Connect from an application
- **WHEN** a signed-in customer follows an application's trusted Connect link and completes provider and application consent
- **THEN** Auth360 returns a one-use authorization code to the exact registered backend callback for the same customer and requested provider permissions

#### Scenario: Login without connection consent
- **WHEN** a customer signs in using Google as an identity provider
- **THEN** that login creates no Gmail or Calendar connection grant

#### Scenario: Denied or substituted callback
- **WHEN** either consent is denied or the browser, customer, client, state, PKCE or callback binding differs
- **THEN** no new provider authorization is issued and safe guidance permits a new explicit attempt

### Requirement: Authenticated backend access-token delivery
Only a currently authenticated eligible confidential backend with a valid Auth360 customer-subject access token intended for brokerage and matching the consented client SHALL receive a provider access token for its own current authorization. Auth360 SHALL retain refresh tokens and connector client secrets in independent encrypted custody. Browser code, administrator APIs, model inputs, logs and traces SHALL NOT receive credentials. A grant identifier alone, an ID token, a machine-only token or another application's user token SHALL NOT authorize delivery.

#### Scenario: Authorized backend retrieval
- **WHEN** the matching application backend requests credentials under a current customer authorization
- **THEN** Auth360 returns only the provider access token, actual scopes, token type and truthful expiry through a no-store server response, without refresh credentials

#### Scenario: Missing or foreign authorization
- **WHEN** a backend references a missing, foreign, expired, disabled or revoked authorization
- **THEN** access is denied without disclosing another customer's or application's connection or credentials

### Requirement: Truthful provider scope and lifetime ceiling
The permissions of a delivered provider token SHALL be no broader than the application's allowed and customer-approved provider scope set. Auth360 SHALL NOT claim to narrow an opaque upstream token by editing local scope metadata. Provider-expanded permissions SHALL require matching allowance and new explicit consent or an enforceable upstream narrowing mechanism; otherwise delivery SHALL fail closed. Effective expiry SHALL be bounded by provider token lifetime and local authorization lifetime where the provider can enforce that bound; any residual provider lifetime SHALL be disclosed rather than represented as locally enforceable expiry.

#### Scenario: Partial provider approval
- **WHEN** a provider grants fewer scopes than requested
- **THEN** only actual granted permissions are recorded and unavailable application features receive a consent-required or insufficient-scope response

#### Scenario: Overbroad provider token
- **WHEN** the provider returns a token with permissions exceeding the approved application ceiling
- **THEN** Auth360 withholds it and requires a compatible provider grant or fresh consent rather than relabeling it as narrower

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
