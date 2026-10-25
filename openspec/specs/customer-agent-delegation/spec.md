# customer-agent-delegation Specification

## Purpose
Allow a customer to delegate bounded use of one owned external connection to an independently authenticated agent with attributable, revocable authority.

## Requirements

### Requirement: Independent agent identity
The system SHALL register agents within one Identity Directory and bind each agent to one eligible confidential interactive OAuth client using Authorization Code and S256 PKCE. Runtime authentication SHALL establish the current actor independently of the customer subject and verify exact issuer, executor audience, expiry, allowed invocation scope and required proof binding. A grant identifier SHALL NOT authenticate an actor. The persisted authorization-code, token and optional refresh-family association SHALL bind the customer subject, client actor, connection generation and delegation. Client credentials alone SHALL NOT authorize customer actions.

#### Scenario: Authenticated agent
- **WHEN** a currently eligible interactive client invokes the executor with a valid customer-subject delegated token bound to its registered agent and grant
- **THEN** authorization evaluates that agent as actor and the grant owner as customer subject

#### Scenario: Forged or unsuitable actor
- **WHEN** a caller supplies a different agent ID, another audience's token, a human session, an administrator session, an invalid proof or a revoked delegated token
- **THEN** the executor denies before using provider credentials

### Requirement: Explicit bounded customer consent
A recently authenticated customer SHALL explicitly consent to one named agent, one owned connection, named actions, argument constraints, expiry and use budget. The proposed demo SHALL default to one hour, allow at most twenty-four hours and twenty admitted calls, and offer no re-delegation. Consent SHALL NOT expand provider permissions or existing application authority. Increasing authority SHALL require a new confirmation.

#### Scenario: Create a grant
- **WHEN** an eligible customer confirms supported limits for their usable connection and an enabled agent
- **THEN** the system records the consent, customer, actor, connection consent generation, limits and audit atomically

#### Scenario: Connection without delegation
- **WHEN** a customer has connected a service but has not granted this agent access
- **THEN** the agent cannot use the connection even if it knows its ID

#### Scenario: Invalid or stale consent
- **WHEN** a request asks for unsupported actions, excessive duration, a foreign connection or changed consent context
- **THEN** no grant is created and the caller receives safe validation or conflict guidance

### Requirement: Current least authority and isolation
Every action SHALL require an active directory, customer, agent, client, connector, owned connection and unexpired unrevoked grant with matching consent/security generations, current required scopes and remaining budget. Requests SHALL satisfy the grant's action and argument constraints. Organization membership, equal identifiers, management accounts and other products SHALL confer no connection authority. First-party application authorization SHALL remain unchanged.

#### Scenario: Scoped successful use
- **WHEN** every current gate permits an action and its arguments
- **THEN** one execution is admitted under the customer subject and authenticated actor within the recorded limits

#### Scenario: Cross-context access
- **WHEN** another customer, directory, organization member or product attempts to reference the connection or grant
- **THEN** access fails without revealing foreign metadata and no provider request occurs

#### Scenario: State changes or exhausted budget
- **WHEN** any required entity is disabled, required scope is lost, the customer security generation changes, the grant expires or budget is exhausted
- **THEN** subsequent executions fail even if a provider access token remains valid

### Requirement: Revocation with truthful admission boundary
A customer SHALL revoke their own grant through an authenticated operation. Revocation SHALL prevent admissions committed after it, including cached-token use and pending work not yet admitted. A request admitted earlier may complete and SHALL be reported as in flight or with its eventual outcome, not claimed cancelled. Reconnection SHALL NOT revive old grants.

#### Scenario: Revoke then retry
- **WHEN** revocation commits and the same authenticated runtime tries another call
- **THEN** the call is denied without refreshing or calling the provider for that grant

#### Scenario: Concurrent revocation and execution
- **WHEN** revocation races final execution admission
- **THEN** their ordering is recorded and only an execution admitted before revocation can proceed

### Requirement: Attributed durable evidence
Consent, revocation and admission SHALL commit with scoped audit evidence. Execution evidence SHALL distinguish customer subject, agent actor, action, grant, connection and outcome. Failure to persist admission evidence SHALL prevent provider dispatch. Provider I/O SHALL NOT be represented as atomic with local storage.

#### Scenario: Interrupted completion
- **WHEN** dispatch may have occurred but its result cannot be durably recorded
- **THEN** evidence reports an unknown outcome without replaying the action or claiming success

#### Scenario: Duplicate execution request
- **WHEN** an actor repeats an idempotency key for the same grant and action
- **THEN** concurrent dispatch and duplicate budget consumption are prevented, mismatched arguments conflict, and status retrieval still checks current authority

### Requirement: Agent-initiated hosted OAuth consent
The system SHALL extend the existing hosted authorization and consent flow for agent delegation. A trusted agent backend SHALL initiate Authorization Code with S256 PKCE, exact registered callback, state, executor resource and registered local action scopes. A validated private connector selector SHALL select a configured connector, never an arbitrary destination. Required application assignment and current entitlements SHALL be checked independently of consent. Missing connections SHALL trigger an explicit provider connection flow with independent state and proofs. Provider consent alone SHALL NOT grant agent authority. Local confirmation SHALL atomically bind the delegation, authorization code and audit evidence.

#### Scenario: Connect Calendar from a conversation
- **WHEN** an authenticated customer follows the agent's Connect Calendar action and approves both required consents
- **THEN** the provider credentials remain in the vault and only a local authorization code returns to the registered agent backend

#### Scenario: Reuse an existing connection
- **WHEN** the customer selects an eligible owned connection
- **THEN** local consent still displays the agent, connected account, actions and limits without requiring unnecessary upstream consent

#### Scenario: Missing application authority
- **WHEN** the customer lacks assignment or required action entitlement
- **THEN** consent cannot create that authority and no delegated code is issued

#### Scenario: Denied local consent
- **WHEN** provider connection succeeds but local agent consent is denied
- **THEN** no delegated code or grant is issued and guidance explains that the separately authorized connection may be disconnected

### Requirement: Bound callback and independent refresh lifecycles
The agent backend SHALL bind pending authorization to its authenticated customer session, issuer/subject, conversation, requested action and arguments, state and PKCE verifier with at most ten minutes validity. Callback processing SHALL verify the same session and customer identity and resume a still-current action at most once. Local access and refresh authority SHALL remain bounded by current delegation, application and session eligibility; refresh SHALL NOT extend delegation expiry. Local token refresh SHALL remain independent of provider credential refresh and preserve existing session revocation semantics.

#### Scenario: Callback account mismatch
- **WHEN** the exchanged local token identifies a different customer than the pending conversation
- **THEN** the runtime cancels the pending action and revokes newly obtained local tokens/grant without switching conversation ownership

#### Scenario: Stale pending action
- **WHEN** the pending request expires, its arguments change or its browser session no longer matches
- **THEN** the runtime requires a new explicit action and never executes solely because the callback URL was opened

#### Scenario: Logout or delegation expiry
- **WHEN** the backing session is revoked or delegation expires
- **THEN** existing local revocation rules prevent further use or refresh even if Google credentials remain valid

### Requirement: Reusable delegation kernel with product policy
The existing identity-core domain and application crates SHALL own product-neutral delegation identifiers, consent binding, scope/action intersection, bounded authority rules and orchestration through narrow policy and atomic persistence ports. Customer eligibility, roles, organization policy, database schema, HTTP and UI SHALL remain product-owned. The same core orchestration SHALL support an independent workforce-like test host without customer crate dependencies or shared identity state. Policy checks and atomic final admission SHALL prevent a caller-supplied authorization flag from bypassing current eligibility.

#### Scenario: Independent host reuse
- **WHEN** customer and workforce-like test hosts run the same core delegation use case with separate policies and stores
- **THEN** both enforce common scope, expiry and revocation rules while the workforce-like host can independently deny by employer policy

#### Scenario: Scope mapping changes
- **WHEN** the registered mapping between local scope and provider action changes
- **THEN** existing grants do not silently gain broader actions or provider permissions and changed authority requires new consent

### Requirement: Multiple connector bindings per agent
A single agent SHALL support multiple directory-local connector/action-scope bindings. Consent and execution SHALL resolve the selected binding and customer-owned account, and SHALL NOT inherit authority from another binding.

#### Scenario: Two services on one agent
- **WHEN** an agent has Calendar and Salesforce bindings and the customer authorizes only Calendar
- **THEN** Salesforce execution is denied until a separate Salesforce account connection and local consent are completed

#### Scenario: Remove one binding
- **WHEN** an administrator removes a connector binding
- **THEN** existing grants for that binding fail closed while grants for unrelated bindings remain valid

### Requirement: First-class agent with automatic OAuth identity
Agents SHALL remain first-class actors with top-level navigation. Guided registration SHALL atomically provision a dedicated confidential authorization-code OAuth client, mandatory PKCE, one-time secret and one or more selected connector action bindings. The user SHALL NOT manually link resource scope IDs or an existing application in this flow. Existing explicit registrations SHALL remain compatible. Directory permissions for creating clients and scope allowances SHALL be checked alongside agent permission. Existing customer assignment, entitlement and consent checks SHALL remain in force.

#### Scenario: Multiple services in one creation
- **WHEN** an authorized administrator supplies valid callbacks and multiple supported connector actions
- **THEN** the actor, client and selected scope mappings are committed atomically and the secret is displayed once in a native no-store response
- **AND** no customer grant or role assignment is created

#### Scenario: Invalid or foreign action
- **WHEN** any selected connector or action is foreign, disabled, duplicated or unsupported, or a callback is invalid
- **THEN** creation fails without leaving a client, actor or binding behind

### Requirement: Permanent agent deletion
Authorized administrators SHALL permanently retire agents with revision-checked dependency confirmation. The transaction SHALL revoke grants, pending consent, delegated token families and bindings, retire exclusively owned generated OAuth clients, and retain audit history. Shared/legacy clients and customer provider connections SHALL remain intact. Deleted actors SHALL NOT be reactivated.

#### Scenario: Delete a generated actor
- **WHEN** an authorized administrator confirms a current dependency preview
- **THEN** the actor and its exclusively owned client become unusable and future authorization, refresh and execution fail closed
- **AND** customer connections and unrelated agents remain usable

#### Scenario: Concurrent or repeated deletion
- **WHEN** the dependency preview is stale or audit persistence fails
- **THEN** no partial deletion commits
- **WHEN** an authorized caller repeats an already completed deletion
- **THEN** the result is idempotent without repeating external cleanup

#### Scenario: Legacy client preservation
- **WHEN** exclusive generated-client ownership cannot be established
- **THEN** deletion revokes this agent's authority but preserves the client and explains that consequence in the preview
