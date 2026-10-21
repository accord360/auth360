## Context

See [proposal.md](proposal.md) for motivation and scope. Delivery prerequisites are [add-external-provider-catalog](../add-external-provider-catalog/proposal.md), [expand-authentication-with-oidc](../expand-authentication-with-oidc/proposal.md), and [add-application-organizations](../add-application-organizations/proposal.md). This cross-cutting design extends the API, PostgreSQL and Start console while preserving the separate identity planes.

## Implementation baseline — 2026-10-21

Reviewed against commit `07eccbb`; feature work below remains planned.

- Reuse [custody](../../../apps/auth360-api/src/secret_custody.rs) records/versions with explicit connection bindings and internal authorized consumption. Current purposes include `oauth_refresh_token`, `bearer_token`, `api_key` and `basic_auth`; store provider OAuth access tokens under `bearer_token` with OAuth metadata on the connection. A typed payload and matching version update must preserve the immutable secret context.
- Existing Auth360-issued refresh families in [OAuth](../../../apps/auth360-api/src/oauth.rs) contain verifiers and require live Realm sessions. They are not storage for upstream refresh tokens, refresh leases or provider revocation state. Implement those separately, without changing Auth360 replay-family behavior.
- The existing notification outbox has no generic job leases/retries. Add dedicated durable provider-revocation work and per-connection refresh coordination; custody replacement alone cannot make upstream token rotation atomic.
- [Management notifications](../../../apps/auth360-api/src/console_operations.rs) reference management Users only. Administrative connection notices use authorized management recipients; personal Realm-user notices use the preceding account-security boundary with separate recipient ownership and condition reconciliation.
- Personal ownership initially references Realm Users only. Organization restrictions require the Organization prerequisite; external subjects and runtime retrieval grants arrive later with the broker. Administrative credential lifecycle access must not grant runtime retrieval.

## Goals / Non-Goals

**Goals:** Shared and personal external application connections, using explicit policy, safe API contracts and the shared dashboard resource experience.

**Non-Goals:** Runtime secret retrieval without the later broker grants, exporting refresh tokens to browsers, silently using shared credentials for missing personal connections, and implementing provider business-data actions.

## Decisions

1. A connection is one external account authorization, not the provider registration. Shared and personal connections reference the same provider configuration where supported; support multiple Salesforce orgs or Google/Microsoft accounts per subject. Require explicit connection selection when more than one matches.

2. Separate created_by management attribution, personal subject ownership and runtime grant authority. Shared ownership is Realm-level with optional Organization restriction; creating or administering a connection does not grant retrieval permission. Personal ownership initially references a Realm User. The broker change adds trusted external subject ownership and verification through an additive migration, so this change has no dependency on a later broker table or unverified external ID. Organization restriction requires the application-Organizations change before this one.

3. Store static credentials as typed encrypted payloads; their lifecycle is replacement/expiry/test, never automatic OAuth refresh. Persist only approved injection metadata. For OAuth, keep both upstream refresh/access tokens recoverably encrypted and remote account identity safely projected. Existing Auth360 refresh_tokens remain verifier-only and are never reused for upstream tokens.

4. Bind OAuth state/PKCE/callback to the exact Realm, provider configuration, connection, initiating verified subject and registered return URI. Completion must prove the same originating application identity, not merely present a forwarded authorization URL. The provider account may legitimately have a different email from the Auth360 account; do not compare emails as session-binding proof.

5. Coordinate refresh by per-connection lease plus version CAS across replicas. Save rotated refresh tokens atomically with access metadata; preserve old refresh token when the provider omits a replacement. A lost response after possible provider rotation becomes refresh_uncertain and requires adapter-supported reconciliation or reconnect, not blind concurrent reuse.

6. Disconnect denies local retrieval immediately, invalidates grants and attempts provider revocation as a durable job. Report remote revocation pending/failed separately. Expired/revoked authorization requests reconnect; provider network failure is a retryable outage rather than a consent loop. Add actual connection-condition notices through the notification capability.

### Interfaces and persistence

Add connection directory/detail/create/update/disable/disconnect/test and write-only credential-replacement operations under Realm control APIs. Add user-authorized own-connection operations and bound OAuth start/callback/completion endpoints. Administrative reads return provider/account/status/expiry metadata only.

Add connections with ownership_mode, realm_id, optional organization_id, provider_config_id and exactly one personal subject reference when personal; shared connections have no personal owner. Store remote account/tenant identity, granted scopes, secret references/versions, authorization sessions and refresh leases separately.

### Runtime boundaries

Owning Axum handlers retain DTOs, SQLx queries and authorization; both OpenAPI modes and generated TypeScript describe the public boundary. Start server functions validate input and forward requests without becoming an authorization authority. New administrative resources use table/detail/new/edit pages and focused relationship dialogs. Account authentication and provider authorization use native no-store sensitive documents, with only public challenge data hydrated where a browser ceremony requires it. Credential retrieval is server-to-server and excluded from general loaders, browser caches and logs. Preserve domain-separated identity/session keys, current-revision checks and transactional audit/outbox writes.

## Risks / Trade-offs

- Rotating external tokens involves non-atomic network effects; serialize refresh and surface uncertain outcomes honestly.
- Returning shared metadata to personal callers can leak accounts; authorize metadata separately and never infer a shared fallback.
- Additional configuration and protocol surfaces increase rollout complexity; stage additive schema and defaults before enabling new entry points, and test both modes against deterministic provider fixtures.

## Migration Plan

1. Implement and validate dependencies before enabling this capability. Introduce forward-only additive schema/contracts and safe configuration defaults.
2. Backfill only derivable metadata and keep existing account/Client behavior valid; never infer cross-plane identities, memberships or authorizations from email equality.
3. Enable validated API and console flows together, documenting provider setup, operational limits and production prerequisites. External registrations must actually exist before their managed mode is advertised as available.
4. Disable new entry points for rollback while retaining evidence and additive schema. Fix shared migrations forward; do not restore revoked authority or old secrets as rollback.

## Validation

- Database tests prove ownership exclusivity, multiple-account uniqueness and Realm/Organization isolation.
- Fixtures reject forwarded URLs, wrong users, expired state, callback replay and unregistered returns.
- Parallel/lost-response tests prove no stale overwrite or blind replay and distinguish remote revocation status.
- Browser tests cover static setup, OAuth consent, reconnect, metadata-only views and inaccessible shared connections.
