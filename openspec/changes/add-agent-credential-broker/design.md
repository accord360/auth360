## Context

See [proposal.md](proposal.md) for motivation and scope. Delivery prerequisites are [add-shared-and-personal-connections](../add-shared-and-personal-connections/proposal.md), [add-application-organizations](../add-application-organizations/proposal.md), [add-console-operations-and-notifications](../archive/2026-10-21-add-console-operations-and-notifications/proposal.md). This cross-cutting design extends the API, PostgreSQL and Start console while preserving the separate identity planes.

## Implementation baseline — 2026-10-21

Reviewed against commit `07eccbb`; feature work below remains planned.

- Existing [OAuth Client-credentials issuance](../../../apps/auth360-api/src/oauth.rs) and [scope authority](../../../apps/auth360-api/src/scope_authority.rs) support machine principals. Bind broker workloads explicitly to allowed Clients and a dedicated Resource Server audience/qualified scope. A generic Client token, management permission or Role name is not a retrieval grant.
- Current human refresh families and online token checks require an unexpired, unrevoked Realm session. Add independent delegated-grant lifecycle for offline broker access; do not extend session expiry or weaken existing OAuth liveness to make delegation survive browser logout/expiry. User disable, Organization membership, workload and grant policy must be rechecked independently.
- The [connection plan](../add-shared-and-personal-connections/design.md) owns provider tokens, refresh coordination and durable revocation. The broker consumes that service through authorized internal custody access and never the metadata-only administrative HTTP surface. Existing storage has no workload or external-subject ownership binding.
- Preserve composite Realm/subject ownership and the delivered [lifecycle retention](../../../apps/auth360-api/src/lifecycle.rs) rules when adding grant/evidence records. Grant revocation stops new retrieval; a provider credential already released remains usable according to the provider's expiry/revocation behavior.
- Workload/grant notices in the management console retain management recipients; user consent/delegation controls remain in the Realm or explicitly verified external-subject boundary.

## Goals / Non-Goals

**Goals:** Agent and workload credential retrieval with user delegation, using explicit policy, safe API contracts and the shared dashboard resource experience.

**Non-Goals:** AI-agent execution, arbitrary OAuth token exchange across issuers, downstream action-level enforcement after releasing a broad credential, browser-accessible credential vaults, and accepting caller-supplied user IDs as proof.

## Decisions

1. Authenticate runtime workloads with a dedicated audience/scope Auth360 workload token, initially issued through configured confidential Client credentials. A management cookie authorizes configuration only, not retrieval. Recheck active workload and explicit grant on every request; no default access for all Clients in the Realm.

2. For personal access require a Realm subject token or a JWT from an administrator-configured external issuer with pinned issuer/audiences and verified JWKS/signature/time claims. Bind subject by (trusted_issuer,sub), never arbitrary user_id or email. Add external-subject references and a connection ownership variant through this change's additive migration rather than requiring all customers to create local password accounts; retain exactly-one-owner constraints and existing Realm User ownership. The initial connection change does not reference these later tables.

3. Interactive first use binds the authenticated workload and verified User into a short-lived authorization transaction. After completion, persist an explicitly approved background delegation with absolute/inactivity limits and revocation. A later background call authenticates the workload and grant, not a live browser session; User disable/membership/policy/grant changes still stop access according to current local evidence.

4. Credential selection is explicit. A shared request requires a named authorized shared connection; personal requests resolve only that subject's connection. If selection is ambiguous, return safe selectable connection identifiers rather than choosing an arbitrary account. Register exact return URLs per workload and apply the connection session-binding procedure.

5. Return cached usable credentials or serialize refresh through the connection service. OAuth responses include actual granted scopes and expiry when known; static credentials include typed placement, not fabricated OAuth expiry. Never promise downscoping that a provider does not support: a returned token's effective scopes must fit the workload grant, otherwise obtain a suitably scoped token or deny.

6. A retrieval grant authorizes receiving the credential. Once a caller has a bearer/API key, Auth360 cannot enforce finer downstream action restrictions than the provider credential allows. Preserve auditable subject and workload attribution locally; do not invent an actor claim inside third-party tokens. Raw credentials are server-to-server no-store responses, never UI loaders/logs or refresh-token exports.

7. Use stable API error categories with correlation IDs, bounded retries and per-workload/subject limits. Keep authorization_required distinct from pending, static configuration_required, access denied and provider outage. Add reference Python/TypeScript server examples showing URL presentation, bound completion, retry and offline use.

### Interfaces and persistence

Add a Realm runtime POST /realms/{slug}/external-access/credentials and authorization-session status/completion operations. Request identifies explicit shared/personal mode, provider configuration or connection, requested scopes/resources and registered return URI. Response is a discriminated union: ready with typed OAuth/bearer/API-key/Basic credential, authorization_required with URL/session ID, pending, or configuration_required for static credentials; unauthorized/outage/rate-limit failures remain errors.

Add workload identities bound to allowed Clients, connection access grants, trusted external issuer configurations and stable external subject references. Delegated grants bind realm/workload/subject/connection/approved scopes/resources, duration, lifecycle, authorization evidence and revisions. Provider secrets stay in the connection vault.

### Runtime boundaries

Owning Axum handlers retain DTOs, SQLx queries and authorization; both OpenAPI modes and generated TypeScript describe the public boundary. Start server functions validate input and forward requests without becoming an authorization authority. New administrative resources use table/detail/new/edit pages and focused relationship dialogs. Account authentication and provider authorization use native no-store sensitive documents, with only public challenge data hydrated where a browser ceremony requires it. Credential retrieval is server-to-server and excluded from general loaders, browser caches and logs. Preserve domain-separated identity/session keys, current-revision checks and transactional audit/outbox writes.

## Risks / Trade-offs

- Credential retrieval can become an impersonation oracle; require verified issuer-bound subjects and grants for the exact workload/context.
- A broad provider token may exceed requested scopes; validate against granted authority and document the retrieval-versus-action boundary.
- Additional configuration and protocol surfaces increase rollout complexity; stage additive schema and defaults before enabling new entry points, and test both modes against deterministic provider fixtures.

## Migration Plan

1. Implement and validate dependencies before enabling this capability. Introduce forward-only additive schema/contracts and safe configuration defaults.
2. Backfill only derivable metadata and keep existing account/Client behavior valid; never infer cross-plane identities, memberships or authorizations from email equality.
3. Enable validated API and console flows together, documenting provider setup, operational limits and production prerequisites. External registrations must actually exist before their managed mode is advertised as available.
4. Disable new entry points for rollback while retaining evidence and additive schema. Fix shared migrations forward; do not restore revoked authority or old secrets as rollback.

## Validation

- Tests reject arbitrary IDs, wrong audience/issuer, foreign Realm and ungranted Clients.
- Contract tests cover every union branch, static placement and no refresh-token return.
- Clock/concurrency tests cover expired browser sessions, grant expiry, revocation and disabled User/workload.
- Browser/provider fixtures prove consent binding, personal/shared isolation and independent external-login integration.
