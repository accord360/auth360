## Context

See proposal.md for motivation and scope. This document selects a concrete reviewable approach; it incorporates the user-requested OAuth connection flow and core extraction, but is not evidence of implementation.

Repository inspection on 2026-10-25 found:

- `identity-core-domain/src/identity.rs` defines deployment-local `IdentityRef` and management/application-directory scopes; these are identifiers, not authority.
- `identity-core-application/src/ports/envelope.rs` defines `SecretEnvelope` and authenticated owner/purpose/record context. `ports/opaque_token.rs` defines purposes and verifiers. Core adapters implement local envelopes and KMS custody. Existing context discriminants must stay stable.
- `customer-identity-adapters/src/custody.rs` selects local-development or AWS KMS custody. Its local implementation currently shares a configured wrapping key across several purpose-bound uses; a vault should have a separately configured custody instance/key.
- `customer-identity-application/src/federation.rs` deliberately returns local sessions and safe identity metadata, not upstream tokens. `federation_store.rs` requests `openid email profile` and validates an ID token. This is sign-in, not a durable API connection vault.
- Customer domain `authority.rs` and `client.rs` keep assignment, scopes and machine/interactive grants distinct. Machine grants already require confidential clients. `token_inspection.rs` supports current persisted token checks; its existing introspection endpoint authenticates the owning client, so it is not a generic resource-server introspection service.
- Current clean architecture uses narrow application contracts and adapter-owned atomic transactions. New orchestration belongs in focused application use cases, with atomic persistence operations implemented by customer adapters. No universal CRUD repository or shared database is needed.
- Accepted specs include `customer-organizations-federation`, `customer-authorization-server`, `customer-application-access`, the customer UI specs and `core-crypto-adapters`. All earlier changes are archived. No active proposal conflicts were found.

The recommended Understand Anything plugin/graph was unavailable in this session; the above findings come from direct README/interface/implementation inspection.

## Goals / Non-Goals

**Goals:** demonstrate one real external connection, explicit customer-to-agent authorization, bounded action execution, refresh without resending user credentials, and a visible revoke-and-deny outcome. Make security decisions and credentials backend-owned. Deliver reusable core delegation and vault components now, independently tested through a workforce-like host, without implementing workforce policy or a workforce backend.

**Non-goals:** issue arbitrary delegated tokens to third-party resource servers, implement RFC 8693, build an agent platform, support background jobs or agent chains, share organization-owned credentials, or claim production certification. This increment cannot revoke data already returned to an agent or undo requests already accepted by a provider.

## Decisions

### 1. Separate four concepts

| Concept | Meaning | Never implies |
| --- | --- | --- |
| Sign-in identity/link | Proof that a person may authenticate locally | Consent to access their Calendar |
| Connection | Customer-owned upstream account, consented scopes and credential lifecycle | Any agent permission |
| Agent registration | Named software actor mapped one-to-one to a directory-local confidential interactive OAuth client | A human identity or grant from a customer |
| Delegation grant | Customer permits that actor to perform named operations on one owned connection for a bounded time | Provider scope expansion, management authority or re-delegation |

Also distinguish **connector registration** (administrator-provided upstream OAuth client/configuration) from a customer's connection. Use a dedicated upstream OAuth client for the demo connector instead of silently extending the Google sign-in client; upstream revocation can have wider effects under a shared client.

Alternative rejected: attach refresh tokens to existing linked identities and let all tools use them. It conflates authentication, connection consent and agent authorization and cannot express independent revocation.

### 2. First integration and demonstration

Recommend Google Calendar free/busy using `https://www.googleapis.com/auth/calendar.freebusy` plus `openid` for stable upstream issuer/subject binding. The fixed action `calendar.availability.read` queries only the connecting account's primary calendar at the allowlisted Calendar endpoint. It accepts a UTC time window, not arbitrary calendar identifiers, URLs or HTTP methods. Return busy intervals and queried range only; no event titles, attendees, descriptions or raw upstream body. The optional example agent suggests a meeting time from those intervals.

Proposed defaults: grant lifetime 1 hour, hard maximum 24 hours; at most 20 admitted calls per grant; query duration at most 24 hours within the next 7 days. Display all limits at consent. Failed admitted calls consume budget to avoid retry amplification. These are product defaults for review, not protocol requirements. Rate limits also apply independently per authenticated actor, owner and directory.

Google is recommended because the user has already exercised Google sign-in, but connecting Calendar is a separate consent and credential flow. Google documents offline access and provider-dependent refresh limits; an external app in Testing generally gets seven-day refresh tokens for these scopes. A live rehearsal needs a dedicated test account and appropriate OAuth configuration. This is not a claim that the scopes are exempt from verification. Confirm console classification and permitted test users during setup.

Alternatives: Google Drive file access is a more visual demo but adds file selection, broader data handling and scope-review concerns; a Microsoft integration is plausible but needs separately verified consent/refresh behavior; a fake provider is excellent for deterministic rotation tests but cannot stand in for the live integration demo.

### 3. Agent-initiated OAuth authorization and two consents

The developer runs Customer Identity on their infrastructure, registers a connected app (Google Calendar OAuth client configuration), and registers an agent as a confidential **interactive** OAuth application with exact backend callback URLs, authorization-code support, S256 PKCE and optional local refresh. Existing client validation makes interactive and client-credentials grants mutually exclusive; keep that rule. The agent's client secret authenticates code/refresh exchange, not independent authority to act for every customer. No machine token plus customer/grant selector is sufficient.

The demo agent is an independently deployed relying party, not a console feature masquerading as the agent. It uses Customer Identity for customer sign-in and maintains its own authenticated, server-side customer/conversation session. A customer not yet signed in first completes that login; the action connection flow is then tied to the known local issuer/subject. Product setup must assign the customer or an appropriate customer group to the application and grant the action entitlement through existing roles. Consent cannot supply missing assignment/entitlements.

**End-to-end interaction:**

1. Customer asks the developer's agent for availability. The runtime checks its server-side record for an eligible existing delegated OAuth token and grant for this customer/action. If present, it proceeds; otherwise the tool returns a typed `connection_required` result and the runtime renders **Connect Google Calendar**. The model does not assemble URLs or handle tokens.
2. The button targets a same-origin runtime connect-start route. Clicking in the authenticated conversation creates a short-lived server-side pending operation: customer issuer/subject, browser-session binding, conversation/task reference, action/arguments hash, connector selection, OAuth state, PKCE verifier and requested scopes. No prompts/calendar data are embedded in the URL. The runtime then redirects to Customer Identity's existing authorization endpoint with `response_type=code`, registered client/redirect, S256 challenge, state, executor resource and local action scopes. A documented private `connector_id` selector identifies a configured connected app; it is not an endpoint, credential or authority claim. This is not a PAR or RFC 8693 implementation.
3. Customer Identity validates the application, scopes and callback before any upstream redirect. It authenticates the customer and binds its hosted interaction to that browser/customer. It explains why the agent needs a connection. If an eligible connection already exists, the customer selects/confirms it without another Google grant. If none exists or more upstream permission is needed, a native explicit Continue to Google action starts a separate upstream OAuth transaction with its own state, PKCE, nonce and fixed callback to Customer Identity. Reuse of sign-in links is forbidden.
4. Google displays its consent for the configured integration and requested Google scopes. On return, Customer Identity validates the transaction and upstream account and stores the connection credentials. This alone creates no agent delegation. Provider denial or incomplete scope/refresh support results in actionable failure, not an approved local authorization code.
5. The existing hosted **OAuth consent screen** shows the agent/application, selected connected account, human-readable local action scopes, time/use limits and data exposure. Final customer approval commits the bounded delegation and its authorization-code binding atomically with audit. Declining may leave a separately consented connection saved, but creates no usable agent grant. Explain this and offer disconnect. Expired/cancelled requests cannot silently resume or approve.
6. Redirect only to the agent's registered backend callback with a single-use **Auth360 code** and original state. The backend validates state and its initiating browser/session, authenticates the client and exchanges the code with its verifier. Check returned issuer/customer identity against the authenticated conversation before attaching tokens or resuming. A mismatch cancels the pending task and revokes any newly obtained local grant/tokens; it does not switch the conversation's owner.
7. The agent backend stores Auth360 tokens server-side and calls the executor with the delegated access token. The executor verifies local token and grant, obtains a usable provider token internally and executes the bounded action. Return safe data, not Google credentials. The runtime resumes the original still-current read task once; if its arguments/session changed or the pending task expired, request a fresh explicit action instead. This does not authorize future write actions without their own defined consent/confirmation semantics.

The connect link lasts at most ten minutes. It only initiates authorization and is not a bearer grant. Bind both callbacks to their respective browser transactions; shared/forwarded links cannot attach another person's account to an existing conversation. Callback GETs consume protocol codes only under the browser transaction; all local approval/mutation forms retain CSRF protection. Strip callback parameters before normal page rendering. No arbitrary conversation return URL or credential-bearing webhook is allowed.

**Scope and token mapping:** the local resource-qualified scope (for example `agent-actions:calendar.availability.read`) authorizes the executor action. A versioned developer-configured mapping resolves it to `calendar.availability.read`, required Google `calendar.freebusy` scope and the primary-calendar constraint. Google scope strings are not interchangeable with local scope IDs. Bind mapping revision and exact executor audience at consent/code/grant issuance; later mapping changes cannot broaden old grants. Request only implemented supported scopes and retain the existing current-user entitlement/client allowance intersection. Reject unapproved extra requested scopes rather than silently granting them.

Use the existing issuer and authorization-code/token endpoints. The Auth360 access token has the customer as `sub`, the registered application as `client_id`, exact executor audience, approved local scopes and expiry no later than delegation expiry. A persisted association links code → local OAuth grant/access token/refresh family → delegation → agent/connection generation. A private delegation ID claim is optional; the database association is authoritative and prevents substituting request-body IDs. Agent identity is resolved from the validated client, not model text. Do not invent `act` claim interoperability or advertise token exchange; an explicit actor claim can be a later separately specified extension.

Local refresh tokens and Google refresh tokens are different credentials in different stores. A local refresh can renew Auth360 access only while its original delegation, local session, authority, consent and ceilings remain valid, never beyond the delegation lifetime. Revoking the delegation invalidates linked local access/refresh authorization online. Preserve existing logout/session revocation semantics: no promise of continued execution after a session underpinning the local OAuth grant is invalidated. Google refresh only renews provider access inside the vault and cannot restore local authorization.

Capture customer security revision and connection consent generation at local approval. Directory `allow_agent_delegation` defaults false; enabling it is explicit administrator setup, not an automatic sign-in side effect. Scope/connection changes or access extension require fresh OAuth authorization and consent. Agent-to-agent re-delegation remains unsupported.

### 4. Authority and isolation on every execution

Allow only when all gates hold:

1. The delegated authorization-code access token is currently valid for this executor, identifies the customer and application, and is associated with this active delegation and agent. Machine grants, ID tokens and administrator sessions cannot satisfy this gate.
2. Directory and customer are active, directory policy permits this feature, and the customer owns the connection.
3. Connection and connector are usable, bound to the grant's recorded consent generation, and have the scopes needed for the action.
4. Grant names this actor, this connection and this operation; it is current, unrevoked, unexpired and within its budget and argument limits.
5. The action is implemented and allowed by the connector and agent registration.

Effective authority is the intersection of these gates. There is no generic conversion from provider scopes to Auth360 roles. Existing first-party application APIs still require their normal assignment/role/scope checks; this grant authorizes only the new executor's explicit actions. Organization membership does not grant access to another member's personal connection. Matching email, UUID, platform account or workforce identity never provides access.

Everything is scoped by deployment and Identity Directory, with customer owner and agent IDs retained through queries and audit. Within the database, composite foreign keys enforce directory/owner consistency, including that a grant references its owner's connection. Use shared typed `AgentId`, `ConnectionId`, `DelegationId` rather than making agents `IdentityRef` human accounts. Resolve their product/deployment namespace through a trusted core context as described below. Different installations/products have independent credentials, custody keys, databases and issuer namespaces.

### 5. Trusted runtime, action execution and model boundary

Customer Identity hosts the executor/vault; the developer's agent backend hosts conversation state and server-side OAuth client credentials and delegated Auth360 tokens. The model receives the bounded tool schema, `connection_required` status and projected action results. It never receives either provider token, Auth360 tokens, client secrets, authorization codes, PKCE verifiers or raw callback/debug dumps. Connect URLs are generated and rendered by trusted application code outside the model tool transcript; the model can ask for connection, not choose its destination or customer binding.

The example runtime exposes authenticated customer chat/task routes and exact registered OAuth callbacks, not an anonymous run-by-grant-ID API or a special console proxy. Its callback checks the initiating runtime session and state before exchanging any code and uses a clean redirect back to its own conversation route. State/PKCE and token storage are request/customer isolated across replicas. The example runtime does not share the Customer Identity UI's cookies or assume that an administrator is a customer. Deterministic tool-call mode is the required harness; optional live-model mode is clearly labeled. No automatic replay of changed or expired tasks.

Backend execution keeps provider scopes broader than a particular action from escaping local limits. Return busy intervals, not raw HTTP responses. A future mode that hands provider tokens to arbitrary developer tools needs a separate design because the executor could no longer enforce argument/resource restrictions after release.

### 6. Connection authorization and lifecycle

The upstream connect step starts only within an active hosted OAuth interaction (or explicit connection management) for a recently authenticated customer. It returns to local OAuth consent, not directly to an agent token response. Persist a bounded one-use transaction binding directory, customer, connector revision, exact callback, requested scope set, state, browser proof, nonce and PKCE verifier. Use native forms and server-only callback handling. Verify the same authenticated customer on completion, consume the transaction once, validate code exchange and OIDC identity binding, and store actual granted scopes. Denied consent, swapped state, foreign browser, changed configuration and replay do not create a usable connection.

Keep OAuth network requests behind a provider adapter with fixed allowlisted hosts, TLS validation, no credential-bearing redirects, bounded timeouts/bodies and constrained DNS/network access. Never use model-supplied endpoints. Returning from Google does not authenticate or relink the local user.

Connection states: `pending`, `ready`, `reconnect_required`, `disabled`, `disconnected`. Refresh activity is separate operational state, not evidence that consent exists. Only `ready` with verified required scopes and renewable credentials supports durable agent grants. If a first exchange supplies no refresh token, show `reconnect_required`; never pretend offline access is available. On a normal refresh, absence of a replacement refresh token retains the current one. Refresh must not add granted scopes. Provider-specific omissions are interpreted according to the connector contract, not by guessing.

Reconnect binds the same upstream issuer/subject; selecting another upstream account creates a different connection. Increment a consent generation on reconnect and revoke grants tied to the old generation; users explicitly re-consent before agents resume. This conservative default prevents silent reuse against a different account or changed upstream permissions. Reconnecting one customer never modifies another customer's connection.

### 7. Refresh concurrency and failure handling

Persist encrypted refresh tokens and encrypted access-token cache with expiry, token generation, custody backend/key reference and connection consent generation. Prefer early refresh with a bounded safety margin; unknown expiry is not cached as indefinitely usable. Do not reuse Auth360's own hashed rotating refresh-family table: an upstream refresh token must be recoverable by a trusted adapter and follows another provider's rules.

Only one refresh operation per connection/generation may start across replicas. In a short transaction claim a persistent operation ID/fence, mark the credential generation refresh-in-progress and commit an audit intent. Release database transaction locks before the network call. After success, atomically replace tokens, expiry and scope evidence with a compare-and-swap against that fence/generation, rechecking connection status and consent generation. Other callers wait for a bounded interval or receive retryable unavailable; no simultaneous exchange using the same refresh token.

A timeout, process crash after send, or loss of the response may mean the provider rotated a token that Auth360 cannot recover. An expired lease must NOT authorize another worker to blindly replay the old token. Mark an unresolved outcome and require reconnect unless the connector has documented safe reconciliation. No claim of exactly-once external refresh. `invalid_grant`/expiry/revocation become reconnect-required; rate limiting and confirmed transient rejection use bounded backoff without being labeled permanent revocation. Never classify all network errors as a credential failure.

Disconnect or revoke may race refresh. Late results must not reactivate a connection or grant, overwrite newer tokens or reach an action caller. A late obtained credential may be retained only in a separately protected revocation job with a bounded lifetime. Refresh succeeds durably before an executor uses the fresh token. Dependency or audit failures fail closed.

### 8. Revocation and execution admission

Serialize final execution admission with grant revocation using short scoped transactions. Check all current gates, reserve budget and commit an execution intent/audit before any provider request. A request admitted before revocation commits may already be in flight; revocation prevents all later admissions, including use of a still-valid cached access token. Queued/unadmitted work rechecks state. Recheck after refresh before admission. No affirmative authorization cache across calls.

Provider I/O and PostgreSQL cannot form one atomic transaction. Record completion separately; an interrupted or unrecordable completion is `outcome_unknown`, never invented success. Reconcile abandoned intents without replaying an external action. The first action is read-only, but retries remain explicit and bounded. Pending conversation actions are not OAuth authority and cannot be resumed merely because an upstream connection succeeded. Idempotency keys are scoped to actor/grant/action and bound to normalized arguments; duplicates do not admit concurrent work or double-spend budget, mismatched reuse conflicts, and result retrieval rechecks current authority. Do not persist raw action results for demo retries; return status and allow a fresh read under a new key.

- **Revoke agent access:** immediately closes the local grant; connection may remain usable for another explicitly consented agent. Does not call Google revocation for every grant.
- **Disable agent/client/customer/directory:** current gates stop subsequent execution for affected grants; no provider credential becomes agent-readable.
- **Disconnect connection:** immediately marks it disconnected, invalidates all its grants and evicts cached usable credentials. A bounded durable revocation job may retain only encrypted material required to notify the provider, inaccessible to executors. Purge on confirmation or after a documented 24-hour retry limit; show confirmed/pending/unconfirmed/not-supported separately and provide provider-console guidance. Do not retry with unprotected credentials or resurrect a disconnected connection.
- **Upstream revocation:** is provider-specific. Acknowledgment is not a guarantee that every already-issued token or accepted request is invalidated everywhere. Explain potential effects on other grants for the same upstream OAuth client.

### 9. Reusable identity-core components and product-owned policy

Extract reusable mechanisms in this change, rather than waiting for workforce implementation. Use modules in the three existing core crates; no new network service, universal workflow engine or extra crate hierarchy is needed.

| Location | Responsibilities in this change |
| --- | --- |
| `identity-core-domain` | `delegation` and `connection` modules: typed agent/connection/delegation IDs, trusted product/deployment/identity context, consent binding, action/scope ceilings, expiry/budget constraints, credential-generation and refresh lifecycle transitions; pure intersection/revocation rules. No customer/workforce roles, SQL, HTTP, provider URLs or runtime. |
| `identity-core-application` | `delegation` and `vault` modules: validate supplied authorization context, finalize bound consent, authorize use, coordinate get-usable-credential/refresh/disconnect. Narrow injected policy, atomic store, OAuth-provider, clock, custody and evidence ports. No customer session parsing or framework dependencies. |
| `identity-core-adapters` | Existing envelope/KMS/verifier mechanisms plus distinct purposes; reusable constrained OAuth transport and first Google Calendar connector implementing core provider/action contracts. Provider-specific protocol/scopes stay in this adapter, not pure domain. No customer tables, sessions or policy defaults. |
| `customer-identity-domain` | Customer policy: active directory/customer eligibility, feature enablement, personal ownership and limits, organization non-authority, mappings from existing resource scopes to supported connector operations. Composes core values/rules. |
| `customer-identity-application` | Product use cases adapt current customer/session/client authority to core policy decisions, integrate hosted OAuth interactions/code issuance and core orchestration; no duplicate refresh or grant evaluator. |
| `customer-identity-adapters` | PostgreSQL implementations of core atomic ports with customer-scoped FKs/audit, local token validation, HTTP DTOs/routes, telemetry and configuration; inject shared provider adapter and product policy. |
| `apps/customer-identity-api` | Customer forward migrations and composition. Select independent vault custody and connector config; missing optional feature settings do not break existing deployments. |
| `packages/customer-identity-api-client` | Generated API contracts and safe view models; never publish provider credentials. |
| `customer-identity-console` / `identity-core-ui` | Product-specific connected-app setup/consent/management views versus reusable presentation controls; no authority/transport. |
| `apps/customer-identity-ui/src/server` | Native hosted consent and provider callbacks; server-only sessions/proofs, CSRF and exact redirects. |
| Proposed `apps/examples/customer-agent-demo` | Independently authenticated developer agent with Connect button, relying-party callback, server-side local tokens and resumed task. No provider credential storage. |

**Concrete interface split:** `DelegationPolicy` provides trusted current subject/actor eligibility and allowed actions; `DelegationStore` loads scoped grants and atomically finalizes/revokes/admit-reserves with evidence; `VaultStore` performs scoped generation/fence claim/commit/disconnect; `OAuthConnectionProvider` performs bounded provider exchange/refresh/revoke; `ConnectedActionExecutor` maps a supported operation to a constrained provider call. Use existing `Clock` and `SecretEnvelope`. Credential handles/results are redacted, non-serializable to browser DTOs, and expose bytes only inside trusted provider adapters. A vault operation is not an authorization decision. Core orchestration must require a fresh internal authorization result and perform the product-backed final admission check; callers cannot forge a public boolean `authorized=true` to bypass it.

Database atomicity is an explicit port contract, not simulated by several generic repository calls. Product adapters implement current revision checks, budget reservation and audit in one transaction. Provider network I/O remains outside transactions. Separately injectable providers cannot create consent, and a policy adapter cannot decrypt credentials. No global service locator or combined service holding every capability.

**Product namespace:** current `IdentityScope` is deployment-local and distinguishes management/application only. Do not treat it as globally unique or silently rename existing encodings. Introduce a new explicit trusted context for delegation/vault containing product namespace, immutable deployment identity, directory boundary and owner. New custody purpose/context versions bind that namespace plus connection/credential generation. Preserve old envelope encodings for old purposes. Customer and future workforce constructors choose their own namespace, keys and repositories; never take product/deployment identity from an untrusted request. Identical UUIDs across products are not interchangeable.

**Reuse acceptance:** instantiate the same core use cases with (a) customer policy and stores and (b) an independent workforce-like fake policy/store using a different namespace. Verify the same consent/refresh/revocation semantics while the fake policy can deny by employer rule. Verify cross-host/namespace rejection, no customer crate imports in core, and no shared mutable identity/grant store. This is a contract test, not a workforce service. Workforce will later supply employment/offboarding/administrator-approval rules, concrete persistence and UI without copying the core orchestration.

Alternatives rejected: customer-only implementation followed by speculative extraction; copying policy into core; sharing the customer DB with workforce; a universal repository/role model; a shared token-vault microservice introduced before a second deployment requires it. Reuse code and mechanisms now, keep authority and state product-owned.

### 10. Persistence, routes, UI and evidence

**Explicit UI delivery:** add administrator Connected apps and Agents sections, customer Connections and Agent access screens, extended native hosted consent and the independent demo conversation flow. Google client ID and write-only secret are configured entirely through the administrator console; local Google secret files are not required. Show the exact callback URL with Copy, ordered Google Cloud setup/test-user guidance, eligible application/action selectors and truthful readiness. Stored secrets are never retrieved; replacement inputs are masked by default with accessible eye controls. Reuse existing shared console primitives, themes, responsive layouts, validation and error patterns. Infrastructure vault keys/KMS and database configuration remain outside this UI.

Proposed tables: `customer_connector_registrations`, `customer_connections`, `customer_connection_credentials`, `customer_connection_transactions`, `customer_agents`, `customer_agent_grants`, `customer_agent_executions`, and bounded revocation jobs. Add explicit delegation association to local authorization-code/grant/token/refresh records and versioned scope-to-connector mappings. Reuse the append-only scoped audit infrastructure. All have created_at/updated_at, applicable immutable identity/revision checks and directory composite foreign keys. Credential records bind immutable owner/connection/generation in authenticated custody context; versioned payload additionally binds connector/account metadata. Ciphertext from another owner/purpose/record/generation must fail. Never accept these context fields from ciphertext claims as authority.

Use separate directory-scoped connector and agent read/write permissions, delegated only through existing permission-subset checks. Audit visibility follows existing scoped audit permission; customer activity shows only their own grants. Provider credential records are excluded from ordinary metadata repositories and any export endpoint.

Add routes under the existing customer API namespaces (exact DTO names during implementation): administrator connector/agent setup; customer `/connections` (metadata, reconnect, disconnect), `/agent-grants` (list, detail, revoke); the existing hosted authorize/consent flow extended with connected-app selection and upstream callback; runtime `/agent-actions/execute` accepting only the associated delegated Auth360 token. No standalone manual create-grant endpoint is required for the demo. OAuth requests accept registered supported local scopes only; no arbitrary provider scopes, provider URL or provider-token export endpoint. Runtime errors are fixed codes such as `delegation_denied`, `reconnect_required`, `provider_unavailable`, `budget_exhausted`, `outcome_unknown`. Use non-disclosing 404 for foreign/missing owned resources, 409 for stale revisions/idempotency mismatch, 401 for invalid runtime authentication and safe 403 for denied known authority. Rate-limit responses and transient failures carry bounded retry guidance. Never reflect provider error text.

Customer navigation: Connections (service/account/permissions/renewal status), Agent access (actor/connection/actions/expiry/last use/revoke), and a safe activity view. Consent shows what the agent can do, what it cannot do, which data reaches the runtime/model, limits and revocation boundaries. Recent authentication protects connect/reconnect and OAuth grant consent; revoking one's own access needs a valid session but must not be obstructed by unnecessary step-up. Directory administrators can register/disable connectors and agents, but cannot consent for customers, view tokens or impersonate their grants.

Audit durable subject, actor, directory, connection, grant, action, decision/reason, versions, operation ID and time. Admin changes have explicit admin actor type; refresh/revocation jobs have service actor with initiating context. Do not log calendar contents, raw bodies, headers, email, scopes containing secrets, URLs with codes or provider tokens. Metrics use bounded signal labels, not user/grant IDs. Existing trace correlation can link opaque operation IDs in authorized audit without exposing bodies.

Acceptance evidence must demonstrate real agent request → Connect button → Google consent → hosted OAuth consent → local code exchange → same-conversation resume/action → refreshed use → revoke → denied next call, plus separate connect-only/no-grant denial. Use a fake upstream for reproducible token rotation/race/crash scenarios, clearly labeled, and an operator-driven real Google rehearsal. A successful sign-in alone is not evidence of an API connection or refresh. An LLM is optional for security verification; label deterministic runs as scripted and live-model runs as such. Never fabricate provider/model execution.

## Risks / Trade-offs

- Provider scope broader than action → enforce primary-calendar/window/result restrictions inside executor; never export tokens. The provider may not understand local agent limits.
- Model prompt injection or compromised runtime → model sees no credentials, cannot select ownership context, and server enforces budget/actions; it can still consume legitimately delegated permissions or disclose returned availability. Consent must explain this remaining risk.
- Upstream rotation crash window → fence and fail closed with reconnect, accepting reduced availability over refresh replay.
- Key loss or backup compromise → dedicated vault custody, encrypted backups, documented restore/rotation and retention; local-development keys are explicitly a demo mode, not automatic production fallback.
- Token revocation fan-out → dedicated connector OAuth client and truthful local/upstream status, avoiding accidental sign-in disconnection.
- Session lifecycle versus offline expectations → preserve existing local OAuth session/revocation checks; a stored Google refresh token is no promise that a revoked local session/grant can continue execution. UI distinguishes local reauthorization from upstream reconnect.
- Local delegated-token integration → validate online and test customer/client/delegation association, wrong audience/type/DPoP and local refresh ceilings before exposing the executor; do not loosen existing introspection authentication.

## Migration Plan

1. Obtain review of the choices below; planning completion is not implementation approval.
2. Implement core delegation/vault contracts and reusable workflows/provider adapter with independent-host tests and backwards-compatible custody encodings, then customer policy/persistence/OAuth integration. No historical migration edits or conversion of linked identities into connections.
3. Expose generated contracts and SSR flows behind optional configured connector availability. Existing deployments with no connector retain login/API readiness.
4. Configure dedicated test OAuth client, callback, vault key and confidential interactive agent client and registered callbacks through documented explicit steps. Native secret entry/runtime secret files only; no committed credentials.
5. Build the existing API/UI and optional runtime Compose profile; use disposable database/provider fixtures for verification. This proposal does not start containers or restore deleted local volumes.
6. Run the security/functional tests and live rehearsal, recording actual evidence and limitations before archive. Do not call the demo a production release.
7. Rollback by disabling connector/agents, stopping runtime and rolling back binaries without dropping tables. Retain revocation/cleanup capability or an operator runbook for outstanding provider credentials; do not silently lose custody records during downgrade.

## Implementation approval

On 2026-10-25 the user requested implementation of all tasks, shared core extraction, testing and Docker deployment, accepting the baseline below. Live Google consent remains an operator-driven verification step.

## Review decisions

The user has selected agent-initiated OAuth consent and reusable identity-core components. These additional demo choices remain explicit planning defaults for review. They are not unresolved implementation defaults: accepting this proposal accepts this baseline. A different choice requires updating affected specs/tasks before apply.

1. Google Calendar primary-calendar availability as the first integration, versus a different provider/action.
2. Backend-only execution with no provider-token handoff and no RFC 8693 endpoint in the initial demo.
3. Personal connections only, single-hop agent grants, 1-hour default/24-hour maximum, 20-call budget and bounded time windows.
4. Dedicated connector OAuth client and vault key; developer/admin agent registration; separate relying-party demo runtime with authenticated conversation and Connect/callback flows.
5. Reconnect invalidates old delegation grants; uncertain rotated refresh requires reconnect; local revocation cannot cancel an already admitted upstream request.

## Open Questions

Deferrable without changing behavior: customer-facing agent name, example calendar/test account, visual demo script, and which model (if any) to use for the optional live narration. Provider account setup and allowed test users must be checked before a live rehearsal; no access is assumed.

## Primary references

Reviewed 2026-10-25. These inform the design, not a claim that every extension is implemented.

- [OAuth security BCP, RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html): authorization-code/redirect protections and refresh-token threats. Use constrained callbacks and current authorization rather than inventing a bearer delegation protocol.
- [OAuth resource indicators, RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html): distinguish the executor audience from action scopes and from Google resource access.
- [Token Exchange, RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html): distinguishes subject and actor and defines exchange semantics; reserved for a later interoperable extension.
- [Token Revocation, RFC 7009](https://datatracker.ietf.org/doc/html/rfc7009): revocation behavior depends on authorization-server support and associated grant handling.
- [Google server-side OAuth](https://developers.google.com/identity/protocols/oauth2/web-server): offline access, consent, refresh and credential lifecycle. A refresh response need not contain a new refresh token.
- [Google OAuth token expiry and limits](https://developers.google.com/identity/protocols/oauth2#expiration): access can end; testing-mode and token-count limits matter to rehearsals.
- [Calendar free/busy API](https://developers.google.com/workspace/calendar/api/v3/reference/freebusy/query): supported endpoint, authorization scopes, request windows and busy-interval response.


### Shared UI ownership refinement

The user selected `packages/identity-core-ui` (`@auth360/identity-core-ui`) as the single reusable UI library. Rename the existing presentation package and extract the reusable shadcn primitives, field composition, copy controls, secret inputs, dialogs, navigation primitives, responsive hooks and presentation-only controls currently duplicated or embedded in the UI apps. Maintain one canonical implementation per shared control, with explicit variants where the hosts need different presentation.

Add compatible `components.json` files for the shared package and consuming apps. Shared `ui` and `utils` aliases resolve through package exports, so shadcn additions target the library. Keep semantic themes and Tailwind source scanning compatible with each host. Document the component inventory and the command for adding components.

The library must not import app code, generated product contracts, server functions, cookies, customer identity state or database/network clients. Product-specific workflows, permission checks, provider setup guidance and route/store integration remain in `customer-identity-console` or their host apps. Reusable presentation extracted from such integrations receives props/callbacks; native credential forms remain non-hydrated. Existing auth360-web routes and customer routes retain their behavior. Update workspace manifests, lockfile, Docker COPY paths, imports and guides; verify both consuming apps, not just the customer UI.

Shared theme tokens, light/dark modes, palette definitions and reusable appearance controls also belong in identity-core-ui. Hosts retain preference persistence, request/cookie handling and pre-paint application; the shared library does not own browser-global authentication or cross-app storage.

## Creation page navigation
All non-sensitive creation actions render in the console shell at an addressable action URL, preserving directory context across reloads and browser history. Native secret-bearing creation forms remain standalone server pages. Back and Cancel return to the parent collection without mutation; validation errors retain the form. Confirmation dialogs remain for destructive actions.

## Multi-connector revision
An agent is a first-class actor with a dedicated confidential OAuth client and multiple independently scoped connector bindings. Google Calendar is a built-in connector, not the agent model. Ship Google Calendar, custom OAuth 2.0, and Salesforce. Administrators configure provider endpoints, requested scopes and a bounded read action; customers separately connect each service and consent to each binding. Initial custom/Salesforce execution is read-only, with fixed administrator-configured destinations and explicitly projected response fields. Runtime inputs cannot supply URLs, HTTP headers, credentials or methods.

Each authorization transaction selects exactly one configured connector binding and action scope. An agent may retain multiple independently revocable grants/token families, one per connected account/binding. Adding a binding never expands an existing grant. Removing a binding invalidates its grants; unrelated bindings remain available. Existing single-connector registrations migrate without losing their consent boundaries. All new tables carry timestamps and directory-scoped foreign keys.

Reusable provider configuration validation, OAuth transport and bounded read projections belong in identity-core. Custom endpoints require HTTPS, no userinfo/fragments, public resolved addresses pinned for each request, no redirects and bounded responses. Salesforce uses an explicitly configured My Domain origin and documented OAuth endpoints, never an unvalidated token-response instance URL. Credential custody, refresh fencing and uncertain outcomes remain unchanged. Unsupported upstream revocation is reported honestly.

## Automatic actor and connector setup
Agents remain a top-level actor collection, separate from Applications. The guided creation page accepts a name, exact backend callback URLs and multiple connected-service actions. One atomic operation validates directory authority, creates a confidential authorization-code client with mandatory S256 PKCE, a one-time client secret, selected client scope allowances and all agent bindings. It never creates customer assignments, role entitlements or consent. Existing assignment and role policies remain enforced and linked setup guidance explains them. Existing registrations and the explicit registration API remain compatible.

Creating a connector atomically provisions its own linked resource server and all actions supported by its adapter (currently availability read for Calendar and projected service read for Salesforce/custom OAuth). Provider OAuth scopes remain separate configuration, not an automatically discovered catalog of arbitrary provider capabilities. Existing connectors are backfilled without changing existing agent mappings or grants. Connector and resource detail pages expose reciprocal links and scope names. Agents select actions from those connector-owned scopes, never manually enter scope IDs. Adding a service uses the same automatic mapping and does not expand existing grants. Each console page has a concise purpose and next-step description below its main heading. Sensitive provisioning output remains a native, non-hydrated, no-store page; stored secrets cannot be retrieved.

Agents use a bot icon and Connected apps/Connected services use a plug icon consistently in navigation and collection empty states. These destinations remain ordinary links, not misleading disclosure chevrons. Main content titles include a short description of the page purpose.

## Permanent deletion and ownership
Delete is irreversible logical retirement, not immediate row erasure. Keep scoped tombstones and audit references; omit deleted items from active lists and selectors and reject configuration, consent, refresh and execution for them. Disable remains a separate reversible configuration state; re-enabling never restores revoked grants.

Add directory-scoped deletion preview and revision-checked DELETE operations for agents and connectors. Require agents.write or connectors.write respectively; retiring owned clients/resources additionally requires clients.write or resources.write. Resolve all permissions server-side. Preview returns bounded safe dependency names/counts and cleanup implications, never credentials or tokens. Recheck revision and dependency snapshot at commit, returning conflict for stale previews. Repeated authorized deletion is idempotent; foreign/missing IDs remain non-disclosing. Audit and local revocation commit atomically; failures roll back.

Deleting an agent invalidates pending consent, grants and its delegated token families and retires bindings. Retire and clear the credential verifier of its exclusively owned generated client; revoke that client's sessions/codes/token families. Retain customers' upstream connections and other agents' access. Explicit ownership metadata must distinguish generated clients from legacy/shared clients; never infer ownership from names or linkage alone. Backfill only provable ownership, otherwise preserve the client and explain this in the preview.

Deleting a connector invalidates pending connection/consent transactions, disconnects customer connections, retires affected bindings and revokes only their delegated grants/token families. Agents and other connector bindings survive. Retire its owned resource/action scopes and deactivate associated allowances/entitlements without deleting historical evidence. Legacy or shared resources are preserved unless exclusive ownership is established. Record all affected dependencies even when an agent loses its last usable binding.

Local denial takes effect at transaction commit regardless of provider availability. Reuse durable encrypted revocation jobs, bounded retries and the existing maximum 24-hour retention; capture necessary provider configuration and credentials before clearing live secret references. Deletion cannot prevent the worker from processing the job. Display cleanup pending, completed, unsupported or failed/expired truthfully; unsupported revocation offers provider-side removal guidance. Purge retained credentials at the deadline. Fence concurrent refresh/callback/execute admission so late work cannot restore deleted state. Already dispatched provider requests may finish; do not promise their cancellation.

Reusable lifecycle/fencing contracts stay in identity-core; product permissions, ownership, SQL and orchestration remain in customer layers. Forward migrations preserve scoped FKs, timestamps, existing bindings and audit records. No database cascade may erase historical evidence or unrelated authority.

## Shared account footer and disclosure state
Extract/reuse a presentation-only SidebarAccount component in identity-core-ui for both consoles: avatar with initials fallback, safe display name, account link and accessible Sign out control on its right; Appearance stays beneath. Hosts provide current identity and scoped native sign-out handling. Do not share sessions or hydrate secrets. Preserve long-name truncation, keyboard access and narrow layouts.

All custom dropdown, popover and disclosure triggers use their real open state for arrow direction (closed down, open up), including Appearance and directory selectors. Click, keyboard opening, Escape, outside click and selection must keep icon and aria-expanded synchronized. Use shared primitives; do not toggle independent click-only booleans. Native selects retain their native indicator unless replaced by an accessible shared select. Respect reduced-motion preferences; ordinary navigation links do not display disclosure arrows.

### Shared header preferences and connection cards
Both administrator and customer consoles place shared appearance and theme controls at the top-right of the main header. The sidebar account footer contains the avatar, account name and adjacent sign-out action. Customer Connections uses compact service cards with nearby connect actions and concise provider-neutral guidance; an empty collection does not show a large empty table or irrelevant filtering counts.

On desktop, the main footer and sidebar account section share one height token and aligned top borders. Navigation and main content scroll independently above those footers. Mobile retains a drawer and fluid main content.

### Bounded shared sidebar resizing
Both console shells use shared shadcn Resizable panels on desktop: default 240px, minimum 220px, maximum 360px. The divider supports pointer and keyboard operation. Mobile retains its drawer; SSR retains meaningful navigation and footer alignment.
