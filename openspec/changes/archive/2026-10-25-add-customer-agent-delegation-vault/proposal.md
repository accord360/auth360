## Why

Customer Identity can authenticate people and applications, but cannot yet let a person authorize an identified agent to use a connected external service without exposing OAuth credentials. A small, independently deployable demonstration of connection, constrained delegation, attributed execution and revocation will demonstrate this capability for fundraising without waiting for workforce identity or managed provisioning.

## What Changes

- Add customer-owned external OAuth connections, separate from external sign-in links and administrator-configured sign-in providers. Explicit connection consent stores protected provider credentials; connecting alone grants no agent access.
- Register each agent as a first-class software actor with an automatically provisioned confidential interactive OAuth client. When a customer asks it to use a connected app, show a server-generated Connect Google Calendar button that starts Authorization Code + S256 PKCE, obtains explicit scoped consent and returns to the bound conversation. Preserve customer subject and agent/application actor independently.
- Add a backend action executor that checks current authority before using the vault; return bounded action results, never access/refresh tokens, to the agent/model.
- Implement Google Calendar availability, a Salesforce profile-read preset and custom OAuth 2.0 services with fixed read actions. Each agent supports multiple independently consented bindings. No event creation, email sending or arbitrary runtime HTTP proxy.
- Add serialized refresh, rotation/expiry handling, reconnect states, local revocation and separately tracked best-effort upstream revocation. Do not promise permanent access after one consent.
- Extend the hosted OAuth consent screen to explain the agent, connected account, requested actions and limits. Chain provider consent when needed, then exchange the local code in the agent backend and resume the pending action. Connections and Agent access screens manage/revoke existing access; customers do not manually create grants in a console. Include minimal developer setup and a Docker-capable example agent.
- Extract reusable scoped delegation values, consent-binding and scope-intersection rules, vault refresh state machines, application orchestration/ports and constrained provider adapters into the existing identity-core crates. Keep customer policies, directory/organization mappings, SQL migrations/repositories, HTTP contracts and screens in customer identity. Verify reuse through a separate workforce-like test host without building a workforce backend.

This planning revision incorporates the requested agent-initiated OAuth connection experience and core reuse. Calendar availability and the initial limits are a concrete minimal demo baseline; additional Calendar write actions are deferred. Implementation was subsequently authorized by the user. The active tasks track delivery and verification separately from this planning acceptance.

## Capabilities

### New Capabilities

- `customer-agent-delegation`: Interactive OAuth agent registration, hosted consent, bounded delegated tokens/grants, core delegation contracts, isolation, attribution and revocation.
- `customer-oauth-connection-vault`: Separate connection lifecycle, protected OAuth credentials, reusable core vault workflows, safe refresh concurrency and reconnect/disconnect behavior.
- `customer-agent-demo-experience`: Guided setup, bounded credential-free execution, customer controls and reproducible capability-demo evidence.

### Modified Capabilities

- `core-crypto-adapters`: Add purpose-separated protection for upstream connection credentials and connection transactions without changing existing cryptographic encodings or sharing product state.

Existing sign-in, local OAuth refresh-family protections, client assignment, role resolution and organization membership contracts remain in force. Agent delegation extends the existing authorization-code/consent path; it does not authorize on a machine token plus a user ID. New capabilities are additive; an agent registration does not become a customer identity or gain management authority.

The admin UI owns Google client ID/client-secret setup and replacement, callback-copy instructions and connector readiness. Customer Connections/Agent access and hosted consent use the polished shared console components. Only database and custody configuration remain infrastructure-owned.

## Impact

- Rust: shared identity-core domain values/rules, application workflows/ports and crypto/provider adapters; customer policy wrappers, scoped SQL/HTTP integration and server composition. No new standalone core service or shared customer/workforce database.
- API: developer/admin agent and connected-app setup, additive hosted authorization interaction fields, local OAuth code/token/refresh binding to delegation, customer connection/revocation and action endpoints; generated customer OpenAPI/TypeScript contracts. No standard token-exchange grant is advertised in this increment.
- Data: forward migrations for connector registrations, connections, credential generations, connect transactions, agents, grants and execution evidence; every owned table has created_at/updated_at and scoped foreign keys.
- UI: rename the shared presentation package to `identity-core-ui`, consolidate reusable shadcn primitives and shared presentation controls from both UI apps there, and configure shadcn monorepo aliases. Keep customer workflows in `customer-identity-console` and app routes/server logic in their hosts. Existing customer UI and shared presentation packages, native sensitive forms, no secrets in hydration. A separate optional example runtime holds its own client credential outside model context.
- Configuration/deployment: opt-in connector credentials, callback origins, separate vault custody configuration, bounds and optional demo-runtime Compose service. No deployment provisioning or new shared database. Existing API/UI deployments continue with the feature unconfigured.
- Compatibility/risks: upstream rotation can make a timed-out refresh unrecoverable; provider revocation may affect other grants under the same upstream client; read-only calendar availability is still private data. Design documents fail-closed recovery and truthful UI states.
- Non-goals: workforce implementation, platform/API/UI provisioning, shared cross-product identities, agent-to-agent delegation, organization-owned connections, background scheduling, arbitrary tool hosting, external token export, RFC 8693 interoperability and production-readiness certification.

Creation flows in the admin and customer consoles use dedicated, addressable pages with Back/Cancel navigation, including agent registration; they do not open modal dialogs.

## Multi-connector revision
An agent is a first-class actor with a dedicated confidential OAuth client and multiple independently scoped connector bindings. Google Calendar is a built-in connector, not the agent model. Ship Google Calendar, custom OAuth 2.0, and Salesforce. Administrators configure provider endpoints, requested scopes and a bounded read action; customers separately connect each service and consent to each binding. Initial custom/Salesforce execution is read-only, with fixed administrator-configured destinations and explicitly projected response fields. Runtime inputs cannot supply URLs, HTTP headers, credentials or methods.

Each authorization transaction selects exactly one configured connector binding and action scope. An agent may retain multiple independently revocable grants/token families, one per connected account/binding. Adding a binding never expands an existing grant. Removing a binding invalidates its grants; unrelated bindings remain available. Existing single-connector registrations migrate without losing their consent boundaries. All new tables carry timestamps and directory-scoped foreign keys.

Reusable provider configuration validation, OAuth transport and bounded read projections belong in identity-core. Custom endpoints require HTTPS, no userinfo/fragments, public resolved addresses pinned for each request, no redirects and bounded responses. Salesforce uses an explicitly configured My Domain origin and documented OAuth endpoints, never an unvalidated token-response instance URL. Credential custody, refresh fencing and uncertain outcomes remain unchanged. Unsupported upstream revocation is reported honestly.

## Automatic actor and connector setup
Agents remain a top-level actor collection, separate from Applications. The guided creation page accepts a name, exact backend callback URLs and multiple connected-service actions. One atomic operation validates directory authority, creates a confidential authorization-code client with mandatory S256 PKCE, a one-time client secret, selected client scope allowances and all agent bindings. It never creates customer assignments, role entitlements or consent. Existing assignment and role policies remain enforced and linked setup guidance explains them. Existing registrations and the explicit registration API remain compatible.

Creating a connector atomically provisions its own linked resource server and all actions supported by its adapter (currently availability read for Calendar and projected service read for Salesforce/custom OAuth). Provider OAuth scopes remain separate configuration, not an automatically discovered catalog of arbitrary provider capabilities. Existing connectors are backfilled without changing existing agent mappings or grants. Connector and resource detail pages expose reciprocal links and scope names. Agents select actions from those connector-owned scopes, never manually enter scope IDs. Adding a service uses the same automatic mapping and does not expand existing grants. Each console page has a concise purpose and next-step description below its main heading. Sensitive provisioning output remains a native, non-hydrated, no-store page; stored secrets cannot be retrieved.

## Lifecycle and shared console follow-up
Add permanent administrator deletion for agents and connectors, distinct from temporary disabling, with dependency previews, immediate local access revocation, retained audit history and bounded upstream credential cleanup. Track ownership before retiring automatically provisioned clients/resources/scopes; preserve legacy/shared dependencies. Reuse the shared sidebar account footer for customer and administrator surfaces, and make dropdown disclosure arrows reflect actual expanded state.
