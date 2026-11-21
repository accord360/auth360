## MODIFIED Requirements

### Requirement: Guided personal connection and delegation controls
The customer UI SHALL show service/account identity, connection health, provider-granted scopes, expiry and safe activity. Consent SHALL explain which data reaches the runtime/model and distinguish granting access from connecting a service. Owners SHALL have clear revoke and disconnect actions. Sensitive forms SHALL preserve native non-hydrated submission, session isolation, CSRF protections and accessible shared presentation.

#### Scenario: Setup and consent
- **WHEN** a customer connects a service and considers granting an agent access
- **THEN** the UI explains the separate steps and displays the named actor, connection, provider scopes and data delivered to the application, limits and revocation boundary before confirmation

#### Scenario: Reconnect or disabled configuration
- **WHEN** a connection cannot support execution
- **THEN** unavailable provider permissions are not offered as ready and the UI shows actionable customer or operator guidance without secret values

### Requirement: Explicit administrator setup without impersonation
Directory-authorized administrators SHALL configure connector and application registrations and see truthful readiness reasons. They SHALL NOT obtain customer provider tokens, create consent on a customer's behalf or use administrator sessions as customer-subject broker credentials.

#### Scenario: Missing demo prerequisites
- **WHEN** connector credentials, callbacks, vault custody, application eligibility and provider-scope allowance or signing readiness are missing
- **THEN** setup identifies the missing prerequisites without claiming that saved configuration proves successful provider access

#### Scenario: Administrator attempts customer execution
- **WHEN** an administrator attempts to invoke using only management authority
- **THEN** no customer connection is used

### Requirement: Administrator configures Google through the console
The administrator console SHALL provide a Connected apps section for creating, inspecting, configuring and disabling Google Calendar and Gmail OAuth connectors. The form SHALL accept the Google client ID and a write-only masked client secret with an accessible show/hide control. It SHALL display the exact deployment callback URL with a copy control and ordered Google Cloud setup instructions, including registering a web application, adding the callback and configuring permitted test users. Google client credentials SHALL NOT require environment-variable or local-file configuration. Infrastructure custody keys and database configuration SHALL remain deployment-owned.

#### Scenario: First connector setup
- **WHEN** an authorized administrator adds Google Calendar
- **THEN** the console guides them through Google registration, client ID and secret entry, provider-defined scopes, enabling the connector and testing the customer flow
- **AND** saved configuration is distinguished from verified successful connection

#### Scenario: Updating a stored secret
- **WHEN** an administrator revisits an existing connector
- **THEN** the console shows only whether a secret is configured and offers replacement without retrieving or pre-populating the stored value

#### Scenario: Missing infrastructure custody
- **WHEN** independent vault custody is unavailable
- **THEN** setup explains the deployment prerequisite and prevents secret submission without claiming the connector is ready

### Requirement: Guided agent setup and customer controls
The administrator console SHALL provide an Agents section linking an agent to an eligible interactive application, connector and allowed provider scopes. It SHALL explain callback registration, application assignment and provider-scope consent prerequisites. Customer Connections and Agent access screens SHALL match the existing console presentation, use accessible responsive components and display only owned safe metadata. Fixed-option fields SHALL use selectors and empty states SHALL explain the next permitted action.

#### Scenario: Agent configuration prerequisites
- **WHEN** an administrator configures an agent with missing application assignment or provider-scope permissions
- **THEN** guidance links to the relevant application and authorization setup without granting those permissions implicitly

#### Scenario: Customer manages existing access
- **WHEN** a customer opens Connections or Agent access
- **THEN** they can inspect connection status, approved provider scopes and expiry and revoke their own grants or disconnect with clear consequences
- **AND** they cannot create a delegation by manually supplying another customer's or agent's identifiers

### Requirement: Guided actor setup and page descriptions
Agent creation SHALL be an addressable page with callbacks and multiple connected-app/provider-scope selections. Agents SHALL remain separate from Applications in navigation. Agent and connector pages SHALL link to related application and provider-authorization configuration without creating action resources. Main page titles SHALL have short descriptions explaining purpose and next steps.

#### Scenario: Understand linked configuration
- **WHEN** an administrator opens an agent, connector or linked resource
- **THEN** the page explains its purpose and provides navigation to related configuration without requiring manual scope linking

## REMOVED Requirements

### Requirement: Bounded Calendar demo action
**Reason**: Provider business actions and application conversation behavior belong to the independent example, not the authentication platform.
**Migration**: Use customer-provider-authorization for the hosted broker flow. Replacement application behavior is specified separately by add-sales-genie-agent; stop or migrate legacy executor-dependent demos.

### Requirement: Trusted runtime and model boundary
**Reason**: Provider business actions and application conversation behavior belong to the independent example, not the authentication platform.
**Migration**: Use customer-provider-authorization for the hosted broker flow. Replacement application behavior is specified separately by add-sales-genie-agent; stop or migrate legacy executor-dependent demos.

### Requirement: Independent reproducible demonstration
**Reason**: Provider business actions and application conversation behavior belong to the independent example, not the authentication platform.
**Migration**: Use customer-provider-authorization for the hosted broker flow. Replacement application behavior is specified separately by add-sales-genie-agent; stop or migrate legacy executor-dependent demos.

### Requirement: Guided connection from the agent conversation
**Reason**: Provider business actions and application conversation behavior belong to the independent example, not the authentication platform.
**Migration**: Use customer-provider-authorization for the hosted broker flow. Replacement application behavior is specified separately by add-sales-genie-agent; stop or migrate legacy executor-dependent demos.

### Requirement: Connected-app consent and conversation feedback
**Reason**: Provider business actions and application conversation behavior belong to the independent example, not the authentication platform.
**Migration**: Use customer-provider-authorization for the hosted broker flow. Replacement application behavior is specified separately by add-sales-genie-agent; stop or migrate legacy executor-dependent demos.
