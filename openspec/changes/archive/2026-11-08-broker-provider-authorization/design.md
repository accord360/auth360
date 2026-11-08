## Context

See proposal.md. Existing connector storage has a singular action scope, agent bindings reference generated resources, and agent execution keeps provider credentials inside Auth360. Google connection/refresh/revocation and independent vault custody already exist. Standard first-party OAuth/OIDC and product/platform identity isolation must remain intact.

## Goals / Non-Goals

**Goals:** Replace the action-executor boundary with app-bound provider authorization, reusable across maintained presets and custom standards-compatible providers. Preserve existing credential custody and directory isolation.

**Non-Goals:** See proposal.md. In particular, no Gmail business API adapter, generic authenticated API proxy, model runtime or per-email confirmation is hosted by Auth360.

## Decisions

1. **Provider scopes are the permission language.** Store the exact case-sensitive scope strings from provider configuration and token responses; distinguish requested, approved and actually granted sets. Connector presets supply useful defaults and setup guidance, not an action registry. Existing first-party role/resource scopes remain for first-party APIs. Gmail/Calendar tool semantics belong to clients. New configuration covers authorization/token/account-proof/revocation endpoints, client authentication, PKCE, provider scope catalog and refresh capabilities. Custom providers need supported verifiable account proof (OIDC or constrained validated identity response); no email-based account merging or arbitrary adapter upload.
2. **Explicit backend delivery boundary.** Recommend a versioned Customer Identity broker endpoint, not a provider business API proxy. A confidential app initiates hosted authorization with a connector selector and provider-scope request separately from ordinary OIDC login scopes. A one-use code, exact callback, S256 PKCE and registered client authentication yield a customer-subject Auth360 token intended for brokerage. POST `/v1/identity-directories/{directory}/provider-authorizations/{id}/access-token` requires that token plus matching confidential-client authentication, and returns only `access_token`, `token_type`, verified `scope` and `expires_in` with no-store headers. The implementation must finalize these DTOs and OpenAPI before clients. This is an Auth360-specific broker contract; do not advertise RFC 8693 support without implementing its full negotiated contract. An ID token, grant ID, administrator session or client-credentials token is insufficient. Refresh tokens and Google client credentials never leave Auth360. A standard OAuth token-exchange surface was considered, but adds protocol negotiation beyond the initial narrowly documented broker endpoint.
3. **Scope and lifetime honesty.** Provider tokens cannot be downscoped by changing local metadata. Each authorization binds customer, application, provider account, connector revision, approved scope set, generation and expiration. Isolate credentials by compatible application/consent scope grant where needed; do not reuse a broad shared provider credential for a narrower app. Verify actual returned scopes, including incremental-consent unions. Disable implicit scope combination where supported; require matching explicit consent or reject overbroad delivery when the provider cannot narrow. Refresh must not silently expand scopes. If the provider token outlives local approval, disclose this limitation; deny future delivery but do not promise control over already handed-out bearer tokens. Upstream revocation may affect other tokens for the same Google grant; explain that effect and avoid claiming app-specific remote revocation when unsupported.
4. **Placement and custody.** identity-core domain/application own provider-scope intersections, consent binding, refresh fencing and policy ports. Core adapters implement generic constrained OAuth and account proof plus provider authorization presets. Customer adapters own PostgreSQL, directory/client policy, grant lookup, API contracts, generated clients and audit. Native hosted UI/server BFF owns browser binding and never serializes credentials into hydration. Generalize existing encrypted contexts to include app/authorization generation for backend-deliverable credentials; old ciphertext is never reinterpreted under a new context without explicit authenticated resealing. No platform persistence imports or new cross-plane authority.
5. **Consent and delivery atomicity.** Audit and consent/revocation changes commit together; log delivery metadata, never token material or provider bodies. Recheck current eligibility/generation after refresh before release, using durable single-flight fencing. A revocation racing release has an explicit serialization boundary: releases admitted before commit may complete; later admissions fail. There is no provider-action admission budget or promise of auditing remote API calls. Browser Connect URLs are constructed by trusted server code; applications retain their own task/conversation state.
6. **Compatibility is an explicit migration.** Forward migrations add provider-scope application bindings/authorizations and retire executor grants without deleting connection custody, users, first-party resources or audit. Legacy action grants never become credential-delivery grants. Disable legacy execution and stop old example runtimes before the boundary switch; require explicit application reconsent. Remove generated action resources only after proving ownership and reference handling; retain unrelated/shared resources. Existing first-party clients and login claims keep their contract. Do not edit shared migrations, silently repin images or enable new token export for old clients.

## Risks / Trade-offs

- Backend token delivery is a deliberate change from accepted no-export policy → explicitly update specifications, consent disclosure and trusted-backend tests before implementation.
- Some providers return broader combined permissions or nonrenewable grants → withhold incompatible tokens and request reconnection/appropriate explicit consent; never pretend metadata narrows upstream authority.
- Already delivered bearer credentials cannot be recalled locally → show provider lifetime and truthful revocation status; keep refresh custody centralized and avoid universal immediate-denial claims.
- Generic OAuth providers differ → expose supported capabilities and reject unsupported account proof/authentication rather than adding business-action special cases.
- Existing runtimes break when executor authority retires → release notes, safe migration responses, retained data and a separately dependent example change.

## Migration Plan

1. Load schema/fullstack/validation skills; implement forward migration and custody/authorization tests in isolated databases.
2. Add broker contracts, native UI and provider configuration; regenerate customer contracts and validate drift.
3. Rehearse fresh/legacy installs, refresh/disconnect races, wrong client/user/directory denial and overbroad provider scopes with disposable OAuth fixtures. Do not use a live project as a fixture.
4. Publish the breaking migration procedure: back up data/custody, stop executor-dependent applications, deploy compatible API/UI, and obtain fresh provider-scope application consent. Keep image updates separately explicit.
5. Validate the accepted-scope migration, archive this change when complete, then implement Sales Genie from its separate proposal. No automatic live rollout is part of planning.

## Sources

- Google OAuth web-server authorization: https://developers.google.com/identity/protocols/oauth2/web-server
- Google Gmail scopes: https://developers.google.com/workspace/gmail/api/auth/scopes
- OAuth token exchange alternative: https://www.rfc-editor.org/rfc/rfc8693.html
