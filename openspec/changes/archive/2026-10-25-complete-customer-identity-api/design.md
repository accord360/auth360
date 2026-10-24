## Context

The foundation has independent crates, PostgreSQL installation metadata, probes and OpenTelemetry/Jaeger. It does not yet implement any customer business API. See [proposal](proposal.md) for the completion boundary and [target architecture](../../../docs/design/identity-products-and-control-plane.md).

The existing auth360-api Realm capabilities are the behavioral baseline. For this new product, **Identity Directory** replaces Realm everywhere in schema, public contracts, documentation and domain language. Existing auth360-api names and deployed behavior are not renamed. This change builds on add-customer-backend-foundation; retain its completed work and do not archive or commit it implicitly.

## Goals / Non-Goals

Deliver a self-hostable API that can administer isolated directories, enroll and authenticate customers, authorize relying applications, issue/validate/revoke protocol tokens, manage organizations and federate upstream OIDC. Prove complete workflows rather than counting generated files or registered routes.

The separate customer-web implementation and platform/workforce integration are excluded. Hosted interaction APIs are included and tested with an independent relying-party/UI fixture; the API-only image does not claim to contain the production UI. No legacy database adoption or automatic identity migration is included. Unsupported authenticators remain unadvertised and cannot satisfy policies.

## Decisions

### Product model and exact naming

One customer deployment supports multiple Identity Directories. Each has an opaque IdentityDirectoryId, immutable issuer, display name, lifecycle, revision and validated policies. Use identity-core's existing IdentityDirectoryId and IdentityScope::Application rather than a second incompatible scope type. Admin records use the separate management scope; that scope is local to this deployment, not the Auth360 platform management database.

Directory IDs are globally unique inside the deployment. Protocol issuer is `${CUSTOMER_PUBLIC_ORIGIN}/directories/{directory_id}` with immutable origin/ID once initialized; display-name changes do not change issuer. Require HTTPS except explicit local mode. Persist and validate the canonical origin; reject configuration drift that would silently change existing issuers. A future issuer migration needs its own design.

There is no Tenant requirement to create a directory. Platform workspaces own deployment records elsewhere. Customer organizations belong to one directory and represent groups inside applications, not infrastructure owners. A solo customer can authenticate without organization membership. Membership does not create product-administration authority.

### Existing behavior mapped to the new product

| Existing accepted behavior | New ownership / preserved contract |
| --- | --- |
| realm-management, standalone-idp-deployment | Directory lifecycle/settings and self-contained product administration; no platform managed/standalone mode switch |
| realm-user-directory, core-application-authentication | Directory-local users, identifiers, credentials and sessions; identical emails in two directories are distinct accounts |
| first-admin-bootstrap, management-authorization | Product administrator bootstrap, scope-specific grants, no cross-plane authority and last-owner protection |
| realm-group-directory, realm-application-authorization, client-user-assignment | Groups, direct/group scope roles, client assignments and identical preview/issuance resolution |
| resource-scope-management, scope-entitlement-cutover | Resource-qualified scopes; scope-ID grant identity; no retired permission catalog |
| oauth-client-management, signing-key-management, production-secret-custody | Clients and secret/key lifecycle with public-only administrative reads |
| oauth-authorization-code, oauth-client-credentials, hosted-login-consent | Interactive and machine grants with current policy and exact redirect validation |
| discovery, token-introspection, token-revocation, oidc-session-management | Truthful readiness/discovery, validation and revocation behavior |
| federated-authentication, identity-lifecycle-integrity, security-audit | Explicit linking, method-aware sessions, contextual foreign keys and atomic audit |

Use the source behavior and security tests as references, not imports of the old API crate or copies of mixed HTTP/SQL handlers. Existing Tenant-specific UI routes and management-user-to-Realm provisioning shortcuts are not copied; the new product invites an independently verified customer directly. Customer organization behavior below is new, not falsely attributed to an implemented Realm feature. DPoP and grant-identity protections already present in accepted Realm behavior remain required.

### Clean architecture and SOLID

Retain packages/customer-identity/{customer-identity-domain,customer-identity-application,customer-identity-adapters} and apps/customer-identity-api (customer-identity-api-server). Domain owns directory/customer/organization lifecycle and policy values. Application owns focused commands, results, authorization decisions and narrow outbound traits. Adapters own HTTP DTOs/OpenAPI, SQLx, provider protocols, delivery and telemetry decorators. Server owns configuration, constructor injection, worker lifecycle and routing.

Organize each crate into directory, administration, identity, authorization, organization and federation modules. Split by capability, not a single growing service struct. Use application-owned atomic operation ports instead of exposing SQLx transactions or a generic CRUD repository. HTTP and worker entry points call the same use cases and enforce the same permissions.

Shared mechanisms belong in identity-core: password enrollment/hashing, method-aware session evidence, token-verifier generation, reusable authorization/token lifecycle rules and protocol orchestration where semantics are common. Extend through new narrow ports/use cases while preserving existing callers. Customer eligibility, directory policies and organizations stay customer-owned. Shared adapters never import customer code; no domain/application crate imports Axum, SQLx, Tokio or OpenTelemetry. Add adapter decorators for observability instead of a logger argument on every entity.

### API inventory and compatibility contract

Use a versioned JSON business API and stable issuer protocol paths. All collection APIs have bounded cursor pagination (default 50, maximum 100) and deterministic ordering. Mutable entities expose revision fields; mutations use expected_revision and return conflict on stale state. No generic object patch can change ownership. Unknown/foreign references use non-disclosing 404; unauthenticated requests 401; authenticated insufficient authority 403 without disclosing foreign objects. Protocol endpoints retain protocol-specific error shapes. JSON DTOs reject unknown sensitive/security fields and are distinct from domain values.

| Route family | Required operations |
| --- | --- |
| /v1/admin/auth/* and /v1/admin/me/* | Login, credential rotation, session validation/list/revocation, logout and recovery |
| /v1/admin/administrators | Invite/list/read/suspend administrators and manage explicit grants; last deployment owner protection |
| /v1/admin/identity-directories | Create/list/read/update/disable/enable/retire directories and policies; immutable issuer |
| /v1/admin/identity-directories/{id}/users | Create/invite/list/read/update/suspend/reactivate, activation resend and session revocation |
| .../groups and .../roles | Lifecycle and membership/role mappings; effective scope preview and scope catalog |
| .../clients and .../resource-servers | Client metadata/secrets/redirects/grants; resource servers/scopes; direct/group application assignments |
| .../signing-keys | Generate or register supported backend keys, stage/activate/retire and inspect public metadata |
| .../organizations and .../identity-providers | Organization/member administration; OIDC provider metadata/secret replacement and lifecycle |
| .../audit-events | Scoped, paginated, allowlisted event reads |
| /v1/identity-directories/{id}/auth/* | Signup, activation/verification, password login, recovery, external-login start/callback |
| /v1/identity-directories/{id}/me/* | Profile, password enrollment/change, linked identities, sessions and logout |
| /v1/identity-directories/{id}/organizations | Customer self-service create/list/read, invitation/member lifecycle and ownership transfer under membership permissions |
| /v1/identity-directories/{id}/interactions/* | Safe login/consent context, authentication completion, approval/denial bound to server-held authorization state |
| /directories/{id}/* | Discovery, JWKS, oauth/authorize, oauth/token, oauth/revoke, oauth/introspect, oidc/userinfo and oidc/logout |

The [endpoint/permission/DTO inventory](../../../docs/customer-identity-api.md) enumerates concrete operations for every route family. Maintain this inventory before coding each route and keep the generated OpenAPI operation inventory matched throughout. Each operation in this table is required; implementation cannot silently substitute a read-only placeholder for mutation workflows. Directory retirement disables issuance and all online sessions first and retains audit/replay evidence; physical database deletion is not an API shortcut. Resource/scope/client deletion respects live references and invalidates affected grants as documented by the existing scope rules.

### Administrator bootstrap, sessions and authorization

Separate administrator tables, credentials, sessions, token-verifier purposes and cookies from customers. A one-time startup bootstrap accepts CUSTOMER_BOOTSTRAP_ADMIN_IDENTIFIER and CUSTOMER_BOOTSTRAP_ADMIN_PASSWORD_VERIFIER with mutually exclusive _FILE variants, in one transaction with completion marker and audit. Concurrent starts yield one owner. Restart never resets credentials. Validate exact Argon2 profile and require initial credential replacement before ordinary administration. Provide an offline, audited administrator recovery command requiring direct operator/database access; it does not depend on Auth360 platform login or expose user credentials.

Use deployment-owner and directory-scoped administrator grants plus custom permission sets. A grant targets either the deployment or one directory; only a deployment owner creates directories/manages deployment owners. Directory administrators cannot enlarge their scope or grant permissions they do not currently hold. Last effective deployment-owner removal/suspension is rejected under transaction locking. Management permissions never enter customer role scopes or tokens.

Administrator and customer APIs return opaque bearer sessions only in explicit credential exchange responses with no-store. Future UI BFFs keep them server-side and set distinct HttpOnly Secure SameSite cookies; never place bearer handles in browser storage. Browser interaction cookies, where used by protocol adapters, are directory-bound and use a distinct cookie name/path, CSRF state and allowed-origin checks. Cookie-bearing mutations require CSRF protection; token endpoints use their protocol authentication rather than ambient administrator cookies.

### Credentials, onboarding and recovery

Implement one canonical login normalization policy per directory (trim and lowercase email lookup; preserve passwords byte-for-byte). Store verified identifiers separately from display profiles with unique (directory_id, normalized_identifier). Password registration uses bounded shared-core hashing, a versioned exact profile and secure salts. Existing API peppered hashes are not imported. Password-only login reuses the core orchestration and real bounded verifier; database-backed rate limits apply before lookup/hash across replicas with trusted source derivation. No client-supplied forwarding header becomes the limiter source without configured trusted proxies.

Self-registration follows directory open/invite-only/closed policy. New accounts remain pending until required email verification. Activation, verification, invitation and recovery tokens are purpose/directory/subject-bound, 256-bit random, stored only as keyed verifiers, single-use and expiring (24h activation/invite, 30m verification/recovery). Unknown-account start responses are indistinguishable from known-account responses, including rate-limited delivery scheduling. Resend invalidates prior active challenges for the same purpose. Token consumption, credential update, security revision bump, session/family invalidation and audit commit atomically. Password changes require current authentication plus current-password or recent external reauthentication evidence; recovery possession never confers admin authority.

Separate CUSTOMER_ADMIN_SESSION_KEY, CUSTOMER_USER_SESSION_KEY and CUSTOMER_CHALLENGE_KEY with _FILE inputs and distinct 32-byte values. Store opaque token HMAC verifiers with purpose and directory context. Keys are deployment-owned and never supplied by platform management APIs. User status, permitted auth method, security revisions and directory status are checked on every online session/token operation. Account disable, password recovery and method revocation prevent new/online authority immediately after commit; offline JWTs remain valid until bounded expiry and are documented accordingly.

### Persistence, audit and workers

Every customer-owned table includes `created_at` and `updated_at` as non-null PostgreSQL `TIMESTAMPTZ` values. Inserts default both to database time; a database trigger preserves `created_at` and maintains `updated_at` on every update. Append-only audit tables retain their immutability, with both timestamps present. Existing rows without timestamps are backfilled at migration time. SQLx-owned migration metadata is excluded. Every later migration must follow this rule.

Create only forward migrations in the customer adapter. Every application table carries identity_directory_id; composite foreign keys cover user/credential/session, group/role/scope, organization/member, interaction/code and refresh-family/successor relationships. Admin tables form a separate plane. At least two directories are mandatory in isolation tests. Use real transaction locks/revision rechecks for issuance and administration; no read-before-write permission decision outside the transaction is sufficient.

Fix the foundation ownership/schema-version preflight to accept known prior customer versions and apply pending forward migrations safely, while still rejecting foreign tables or unknown future versions. Keep a known migration/table inventory, verify checksums, and test upgrades from the foundation database with unchanged existing metadata provenance. Do not assume the original installation table schema_version=1 CHECK permits future upgrades without a migration.

Security mutations and their append-only audit event share one transaction. Audit actors are explicitly administrator or directory-user/service principals; no cross-plane identity joins. Store safe reason/category, target IDs, revision and timestamps, never credentials/token strings/envelopes. Denial/operational events have separately bounded safe recording; a required mutation audit failure rolls back the mutation.

Communication uses a narrow application port plus transactional outbox. Encrypt transient delivery payloads (including link tokens) at rest using authenticated context; purge them after delivery/expiry. A configurable SMTP adapter supports self-hosting; test/local mail capture is explicit and never falls back to secret-bearing telemetry. Workers use leased bounded batches, retry/backoff and idempotent consumers; delivery failure does not duplicate users or invalidate already committed signup. Expose safe delivery state/resend operations to authorized admins. Cleanup retains refresh replay evidence while descendants live and never deletes required audit evidence. Worker health is distinct from liveness and readiness reports required dependency capability honestly.

### Authorization and protocol issuance

Resource servers own audiences and named scopes. Roles contain same-directory scope IDs; user authority is the union of active direct/group role mappings. Client access assignments remain a separate gate. Requested API scopes must be both client-allowed and user-entitled; consent cannot grant absent entitlement. Intrinsic openid/profile/email remain separate. Claims use qualified scope values and authz_model=resource_scopes_v1 without management roles/permissions. Scope catalog and preview use the exact issuance resolver.

Implement authorization code + S256 PKCE, refresh rotation and client credentials. Bind interactions/codes to directory, client, session, exact redirect, scope IDs, resource audiences and nonce. Code consumption and token issuance are atomic and single-use. Refresh replay revokes the entire family even under races; current grant scope ceilings can only narrow and never expand through renamed/recreated scopes or new roles. Require exact registered redirects; no wildcard callbacks. Public clients cannot use client secrets or client-credentials grants; confidential clients use explicitly configured client authentication methods. Enforce DPoP when client/resource/directory policy requires it, with proof replay storage and key binding across code, refresh and machine grants.

Publish directory-specific OAuth/OIDC discovery and JWKS only for implemented, configured capabilities. Include token lifetimes/policy validation, signing readiness, UserInfo subject consistency, inactive/non-disclosing introspection, idempotent authenticated revocation and RP-initiated logout with registered post-logout redirects. Logout invalidates session and refresh families, not an unrelated directory's sessions. Limit access tokens to 5 minutes by default and 15 minutes maximum; refresh defaults to 14 days with bounded configurable policy. Include issuer/audience/expiry validation tests using an independent relying party.

Use shared signing/key ports with explicit local-development ES256 (encrypted key material) and AWS KMS ES256 production adapter, following the existing custody semantics. No fallback when production signing fails. Stage/activate/retire with one active key per directory/algorithm, retaining public verification overlap through maximum token lifetime plus clock skew. Recoverable provider secrets use authenticated encryption bound to directory/provider/purpose/version; production uses KMS-backed envelope custody, explicit local mode uses a separately supplied development wrapping key. Administrative responses expose metadata, never private keys or stored secrets; generated client secrets are shown only once and stored as verifiers.

### Hosted interaction boundary and external providers

CUSTOMER_AUTH_UI_ORIGIN names the separately deployed customer UI. Authorization redirects only to configured UI routes carrying an opaque interaction handle; the server stores all security-relevant context. Interaction reads return safe client/consent projections, never tokens/credentials. The future UI uses SSR and native non-hydrated sensitive forms via its BFF; it does not query persistence. Include a minimal test-only SSR relying-party/login fixture to exercise a real browser authorization journey without adding the production customer-web app to this change. Interactive protocol readiness requires configured UI routing; API-only machine grants do not. Document that API-only distribution requires a compatible UI for interactive browser login.

Google, Microsoft and generic OIDC adapters share validated transaction handling: state, nonce, PKCE, issuer/audience/signature/time checks, one-use callback and exact redirect binding. Provider metadata/JWKS fetches have body/time limits, HTTPS policy, configured endpoints and SSRF/private-network protections (explicit local fixture exception only). Do not follow untrusted discovery redirects into internal networks. Configure allowed Microsoft tenant issuers explicitly. Identify upstream links by (directory_id, provider, issuer, subject), never by email alone. Link/unlink requires current account authentication and verified upstream control, and cannot remove the last permitted authentication/recovery method. External-only users need no synthetic password; extend method evidence through core session validation, consent, refresh, introspection and UserInfo.

### Customer organizations

Organizations have directory-local ID/name/status/revision and memberships with owner/admin/member roles. A directory policy can permit self-service creation; the creating active user becomes owner atomically. Owners/admins invite verified customers through scoped single-use invitations, with last-owner and privilege-escalation protections. Only owners transfer ownership or grant ownership; administrators cannot grant a role above their own authority. Accepting an invitation requires the authenticated recipient matching its verified identifier. Organization membership confers no directory administration or automatic application scopes.

Clients may opt into organization-bound login. An authorization request chooses one organization ID and requires active membership plus the normal client/scope gates. Bind that organization identity and membership revision to interaction/code/refresh; removal or suspension blocks online use and refresh. Never put all organization memberships in tokens or infer an organization from matching email domains. Organization-less users remain supported for clients not requiring membership.

### Contracts, deployment and observability

Generate customer-owned OpenAPI from adapter DTOs and publish TypeScript under packages/customer-identity-api-client, with its own generation/check commands using vp. Preserve packages/api-client unchanged. Export complete operation/error/permission inventories and bounded examples; secrets in generated examples are placeholders. No environment credential is serialized into client output.

Serve `/docs` with the official `scalar_api_reference` Axum integration and `/openapi.json` from Utoipa annotations on implemented adapter handlers/DTOs. Keep documentation dependencies in adapters; domain/application remain framework-free. Pin the Scalar crate and embed its assets through Cargo so self-hosted deployments require no CDN. Disable persistent authentication, external fonts, telemetry and Agent; use the same-origin API without an external request proxy. Documentation is public and contains only static contracts and placeholder examples, never runtime configuration or credentials. During incremental implementation publish only working operations; the required complete inventory remains a completion gate. Test HTML, local JavaScript, schemas, readiness error responses, nonpersistent configuration and a browser Try It request.

Ship apps/customer-identity-api/Dockerfile and a dedicated customer-identity Compose profile with its own PostgreSQL volume/credentials and backend; Jaeger remains optional. Document fresh install, bootstrap, migration upgrade, SMTP/custody setup, backup/restore and offline recovery. Required product config is namespaced CUSTOMER_; validate incompatible keys/unsupported policies at startup with safe diagnostics. Existing profiles and images retain their behavior. Build/run the backend without the Auth360 platform or workforce services.

Extend existing OpenTelemetry with operation/result allowlists, fixed route templates and worker categories. Never tag user identifiers, directory IDs, organization IDs, tokens, email, SQL or raw provider URLs as metric dimensions. No passwords/tokens/callback query strings in spans, logs or audit. Verify secret canaries across HTTP, workers, provider failures and generated output; collector outage does not affect authentication correctness. Rate limits, outbox and replay stores must work across replicas, not merely in process-local maps.

## Risks / Trade-offs

- Large scope → implement the ordered vertical slices in tasks, but keep all required; no claim of full API completion until each scenario is proven.
- Shared-core password-only assumptions → explicitly introduce method-aware capabilities and test existing core callers before external-only login.
- Future schema upgrades meet foundation's strict ownership preflight → test upgrade from the exact foundation schema and preserve foreign-database rejection.
- Security parity can be lost during extraction → retain an endpoint/permission and baseline-spec checklist with equivalent negative/race tests.
- Production KMS and mail dependencies → deterministic adapter fixtures plus real opt-in integration checks; document unexecuted infrastructure checks, never claim a mocked production rollout.
- Offline tokens cannot be instantly revoked → short bounded access lifetimes and explicit online validation guidance.

## Migration Plan

Finalize/commit the foundation independently as requested by the user. Add customer migrations in ordered slices; never rewrite the foundation or legacy API migrations. No live legacy users/issuers are moved. Validate fresh installs and foundation-to-current upgrades with real PostgreSQL. Feature routes must not advertise unsupported protocol readiness during incremental work. Completion requires all contract inventories, end-to-end cases, image builds and documentation. Rollback of a deployed binary is allowed only if its schema compatibility check passes; otherwise restore an operator-managed backup, never silently downgrade or delete data.
