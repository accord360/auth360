## MODIFIED Requirements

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
- **AND** no stored credentials, scope boundaries, generations or application approvals are merged or deleted; different subjects with matching display suffixes and unknown subjects remain separate

#### Scenario: One account reconnect renews existing permissions
- **WHEN** the customer chooses Reconnect for a grouped account
- **THEN** a bounded browser/session-bound sequence renews its active grants using each original exact scope set and account identity, without merging opaque tokens or restoring explicitly disconnected grants
- **AND** cancellation, generation changes, expiry or authentication changes stop the continuation without replay or an all-success claim

#### Scenario: Display the provider account email
- **WHEN** the provider supplies an email for the verified account subject
- **THEN** owner-only connection metadata and the account row show that email and readable permission names without using the email for identity matching
- **AND** an old Google connection may request separate identity-only email confirmation whose tokens never replace or broaden stored business credentials or application grants
