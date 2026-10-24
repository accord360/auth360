## Why

The completed customer foundation only serves operational probes; it cannot register or authenticate a customer, administer identities or act as an authorization server. Deliver the customer identity API's business capabilities using the existing Auth360 Realm behavior as the baseline, renamed **Identity Directory**, with clean architecture and SOLID boundaries.

## What Changes

- Include database-maintained created_at/updated_at timestamps on every customer-owned table through forward migrations.

- Support multiple isolated Identity Directories per independent deployment, with separate product administrators and directory-local application identities.
- Implement administrator bootstrap/login/authorization, directory lifecycle and settings, customer registration, credentials, authentication, sessions, verification, recovery and invitations.
- Implement groups, resource servers/scopes, roles, application assignments and one effective-authority resolver used by preview and token issuance.
- Implement clients, signing-key custody/rotation, OAuth authorization code with S256 PKCE, refresh rotation/replay defense, client credentials, discovery/JWKS, UserInfo, introspection, revocation, DPoP and RP-initiated logout.
- Implement directory-local customer organizations/memberships and Google, Microsoft and custom OIDC authentication with explicit account linking.
- Serve self-hosted Scalar interactive documentation at `/docs` and generated OpenAPI at `/openapi.json`, using the official Rust/Axum integration with local assets and nonpersistent authentication.
- Add complete API-owned OpenAPI/generated client contracts, transactional audit, persistent rate limiting, communication delivery/cleanup workers, integration coverage and an independently runnable Docker/Compose distribution.
- Extend shared identity-core mechanisms where needed without moving customer policy into shared crates; retain the chosen customer library/server layout and observability.
- Non-goals: the separate customer administration/hosted UI implementation, workforce/SCIM/HR, platform workspaces/provisioning, Auth360's own login cutover, migration of legacy Realm data, SAML, passkeys/MFA enrollment and enterprise federation offboarding guarantees. Policies requiring unsupported factors fail closed; they never silently downgrade.

## Capabilities

### New Capabilities

- `customer-directory-administration`: Directory boundaries, product administrator bootstrap and authorized lifecycle/configuration.
- `customer-identity-lifecycle`: Customer registration, credentials, login, sessions, verification, recovery and invitations.
- `customer-application-access`: Groups, clients' user assignments, resource scopes, roles and consistent effective authority.
- `customer-authorization-server`: Client registration, protocol readiness, key custody and complete OAuth/OIDC token lifecycle.
- `customer-organizations-federation`: Application organizations, membership and external OIDC authentication/linking.
- `customer-api-delivery`: Public contracts, atomic audit, operational workers, observability and self-hosted distribution.

### Modified Capabilities

None. These contracts apply to the new customer product. Existing Realm specifications remain the baseline for comparison, not globally renamed or changed. Shared-core extensions must preserve existing port behavior; a necessary breaking core change requires updating this proposal/specs before implementation.

## Impact

Extends packages/customer-identity/{customer-identity-domain,customer-identity-application,customer-identity-adapters}, apps/customer-identity-api and appropriate packages/identity-core layers. Adds forward-only customer migrations and a separate generated customer API client package. Adds customer-specific configuration, Docker image and Compose profile without changing existing services. Depends on the completed add-customer-backend-foundation change, currently complete but not archived. No edits to existing API/UI runtime behavior, legacy migrations, issuers or stored credentials; no production deployment is authorized by this proposal.

## Completion boundary

This change is not complete when scaffolding, tables or a subset of login routes exist. Every capability below must have implemented endpoints/use cases, permission enforcement, persistence, published contracts and positive/negative integration coverage. All tasks remain required even when delivered in incremental slices. A separate UI is not included, but server-side interaction APIs must be usable by it and exercised by an independent test relying party.
