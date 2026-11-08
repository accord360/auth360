# customer-oauth-connection-vault Specification

## Purpose
Manage customer-owned OAuth connections and protected renewable credentials independently of sign-in links and authorization for agents to use them.

## Requirements

### Requirement: Explicit separate connection authorization
Connection consent SHALL be separate from login and linking. A callback SHALL be bound to the initiating authenticated customer, directory, registered application, connector revision, exact trusted redirect, requested provider scopes and one-use browser transaction with state and PKCE protections. Upstream account identity SHALL be verified independently of email matching. Actual granted scopes SHALL govern capability readiness.

#### Scenario: Connect a service
- **WHEN** the initiating customer completes a valid provider authorization with required scopes and renewable credentials
- **THEN** their connection becomes ready without creating a local identity link or agent grant

#### Scenario: Denial or callback substitution
- **WHEN** consent is denied or state, browser, customer, redirect, account proof or configuration binding fails
- **THEN** no usable connection is created and safe retry guidance omits upstream secrets and raw error text

#### Scenario: Existing external sign-in
- **WHEN** a customer signs in through an existing external identity provider
- **THEN** no vault connection or offline API permission is inferred from that login

### Requirement: Truthful renewable connection state
Connections SHALL distinguish ready, reconnect-required, disabled and disconnected state. A new connection without a refresh token SHALL NOT be advertised as renewable. Actual provider-granted scopes SHALL be visible to its owner; a partial grant SHALL NOT be advertised as satisfying missing application permissions. A successful refresh without a replacement refresh token SHALL preserve its existing credential when the connector contract permits. Unknown or expired token lifetimes SHALL NOT provide indefinite cached access.

#### Scenario: Provider does not grant offline access
- **WHEN** initial authorization returns no refresh token
- **THEN** durable agent use remains unavailable and the customer receives reconnect or unsupported-capability guidance

#### Scenario: Valid refresh
- **WHEN** a current connection successfully renews access
- **THEN** replacement credentials and expiry become durable before use and no application authorization gains additional scope

#### Scenario: Expired or revoked refresh credential
- **WHEN** the provider rejects renewal as invalid or expired
- **THEN** the connection requires reconnect and the UI does not promise authenticate-once access

#### Scenario: Transient outage
- **WHEN** a confirmed transient provider failure or rate limit occurs
- **THEN** the operation returns bounded retry guidance rather than declaring successful renewal or permanent revocation

### Requirement: Serialized refresh and uncertain-outcome recovery
Only one refresh request SHALL be admitted per connection credential generation across replicas. Late results SHALL NOT overwrite newer credentials or reactivate disconnected state. An uncertain rotating-token exchange SHALL NOT be automatically retried with the old token merely because a worker lease expired.

#### Scenario: Concurrent callers
- **WHEN** two replicas need fresh access for the same credential generation
- **THEN** at most one starts renewal and the other waits within bounds or receives a retryable failure

#### Scenario: Crash after provider rotation
- **WHEN** the provider may have rotated a token but the response was lost before durable storage
- **THEN** use is blocked pending documented safe reconciliation or reconnect, without blind old-token replay

#### Scenario: Disconnect during refresh
- **WHEN** a connection is disconnected before a refresh response is committed
- **THEN** the response cannot restore readiness or authorize execution and any cleanup credential remains unavailable to agents

### Requirement: Separate local disconnect and upstream revocation
Disconnect SHALL stop local use and invalidate associated grants before attempting upstream revocation. The customer SHALL see local disconnection separately from upstream confirmed, pending, unconfirmed or unsupported status. Protected retry material SHALL be inaccessible to normal execution and purged after confirmation or a documented bounded retry period. Previously accepted requests and already-issued upstream tokens SHALL NOT be described as universally cancelled.

#### Scenario: Provider revocation unavailable
- **WHEN** local disconnect succeeds but the provider is unavailable
- **THEN** subsequent local actions fail, upstream revocation is shown as pending or unconfirmed, and provider-console instructions remain available

#### Scenario: Reconnect
- **WHEN** the customer completes fresh consent for the same verified upstream account
- **THEN** a new consent generation requires new agent grants, while selecting another upstream account creates a separate connection

#### Scenario: Missing or foreign connection
- **WHEN** a customer requests a missing connection or one owned elsewhere
- **THEN** the API returns a non-disclosing not-found result without credential access

### Requirement: Shared vault orchestration and provider adapters
Identity-core SHALL own credential-generation transitions and reusable refresh/disconnect orchestration through narrow injected store, policy, clock, custody and provider ports. Reusable constrained authorization, account-proof, refresh and revocation transport SHALL live in core adapters; provider business-action implementations SHALL remain outside Auth360. Customer adapters SHALL own scoped PostgreSQL transactions, audit persistence and HTTP integration. Provider network calls SHALL occur outside database transactions while durable fences and final commits enforce current generation and state.

#### Scenario: Reuse without shared persistence
- **WHEN** independent customer and workforce-like hosts supply their own scoped stores and policies
- **THEN** the same core refresh and disconnect workflows pass concurrency, uncertain-outcome and late-result tests without sharing credentials or product records

#### Scenario: Product policy denial
- **WHEN** the host denies current delegation eligibility
- **THEN** shared vault integration cannot convert credential possession into permission to deliver provider credentials

### Requirement: Extensible OAuth connector catalog
The connector catalog SHALL include Google Calendar, custom OAuth 2.0 and Salesforce. The catalog SHALL also support Gmail authorization. Custom services SHALL declare authorization, token, account identity and optional revocation endpoints, supported provider scopes and authentication capabilities without defining actions or response projections. Shared transport SHALL prohibit private-address requests, redirects, oversized responses and runtime-selected destinations.

#### Scenario: Configure a custom service
- **WHEN** an administrator saves a valid custom OAuth service
- **THEN** customers can complete PKCE connection consent and eligible backends obtain only customer-approved provider credentials

#### Scenario: Unsafe endpoint
- **WHEN** an endpoint resolves to a private or loopback address or redirects elsewhere
- **THEN** the provider request is rejected before credentials can be sent to that destination

#### Scenario: Salesforce connection
- **WHEN** an administrator configures a Salesforce My Domain and OAuth credentials
- **THEN** the UI provides its exact callback, provider-scope and PKCE setup instructions and uses only that configured domain for OAuth requests

### Requirement: Permanent connector deletion
Authorized administrators SHALL permanently retire connectors, disconnect their customer connections, invalidate pending flows and revoke affected provider authorizations atomically with audit evidence. Legacy generated action resources SHALL be retired only with proven exclusive ownership; unrelated first-party resources SHALL remain. Other connectors and agents SHALL remain. Provider credential cleanup SHALL use durable protected jobs with bounded retention and truthful status independently of immediate local denial.

#### Scenario: Provider unavailable during deletion
- **WHEN** a connector is deleted while its provider is unavailable
- **THEN** local connection, consent, refresh and credential delivery are denied immediately after commit
- **AND** protected upstream cleanup retries within the retention bound and reports pending or failed status without claiming successful revocation

#### Scenario: Multiple services and concurrent work
- **WHEN** one connector of a multi-service agent is deleted
- **THEN** unrelated provider authorizations remain available and exclusively owned legacy resources leave active selectors
- **AND** late callbacks or refresh results cannot restore deleted access, while an already dispatched call may finish

#### Scenario: Ownership and isolation
- **WHEN** deletion targets a foreign directory or lacks required permissions
- **THEN** no state changes occur and no foreign dependency metadata is exposed
- **WHEN** a linked resource is legacy or shared without proven exclusive ownership
- **THEN** it is preserved rather than cascade-deleted
