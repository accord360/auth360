## Why

Creating a Realm currently leaves administrators with raw metadata but no clear path from an empty authorization server to a working login or protected API. The Realm overview should become an actionable quick start that exposes every connection value, guides the required setup, and produces safe, copyable OAuth examples.

## What Changes

- Replace the Realm overview with a progress-aware quick-start experience showing copyable issuer, discovery, authorization, token, JWKS, revocation, introspection, and UserInfo endpoints, plus Realm identity and lifecycle details. The issuer is the public protocol origin, distinct from the console origin unless a reverse proxy deliberately routes the protocol paths to the API.
- Guide administrators through signing-key activation, protected resource/audience and scope creation, OAuth Client creation, allowed-scope assignment, and a test Realm User before declaring the Realm ready.
- Add four OAuth Client presets—Native, Single-Page Web App, Regular Web App, and Machine-to-Machine—mapped to secure OAuth 2.1 defaults, while allowing supported protocol settings to be changed later through an advanced Client configuration surface.
- Keep redirect/callback URIs Client-scoped and make them a required onboarding step for interactive presets; expose the one-time secret flow for confidential Clients.
- Add copyable environment configuration and runnable examples: a non-interactive client-credentials token request for machine clients, and an authorization-code plus S256 PKCE walkthrough for interactive clients, followed by a protected-resource request matching `apps/examples/basic-example`.
- Split Realm security configuration into mandatory defaults and an advanced editor for access-token, refresh-token, agent-token, and authorization-code lifetimes, refresh rotation, DPoP policy, and supported OIDC configuration.
- Allow an authorized management User to provision themselves or another management User as a separate Realm User for testing. The Realm identity receives its own activation lifecycle and credential; matching email data never merges the management and Realm identities.
- Deliver Realm activation links through the configured communication provider. Under `ENVIRONMENT=local`, emit the link only through the existing explicit development-console communication sink.
- Reorganize the console sidebar around the two identity planes: keep Management Users, Management Groups, and Resource Sets under Management, then add a Realm section with an explicit Realm selector and Realm-scoped Resource Servers, OAuth Clients, Users, and Groups destinations.

Non-goals are automatic creation of sample production resources when a Realm is created, importing Client metadata from a URL, device authorization grant support, merging management and Realm identities, or introducing a production email provider in this change.

## Capabilities

### New Capabilities

- `realm-oauth-onboarding`: Realm readiness, guided setup, connection details, copyable configuration, and grant-appropriate token examples.
- `oauth-client-credentials`: Realm-scoped machine-token issuance for confidential Clients using the client-credentials grant.

### Modified Capabilities

- `oauth-client-management`: Add use-case presets and revision-safe editing of supported protocol configuration after creation.
- `realm-management`: Add an explicit refresh-token lifetime and a two-tier Realm security configuration experience.
- `realm-user-directory`: Provision a distinct Realm User from a selected management User and establish its Realm credential through an activation link.

## Impact

- **Shared/public contracts:** extend Realm security policy with refresh-token lifetime; add Client preset/configuration and update contracts; add onboarding/readiness and management-to-Realm provisioning contracts.
- **API/database:** add forward-only persistence for newly explicit policy/configuration and management-to-Realm provisioning provenance; expose authorized Realm-scoped queries and mutations; implement client-credentials token issuance; preserve audit and cross-Realm/Tenant isolation.
- **UI/BFF:** replace the current Realm overview, add preset-driven Client creation and advanced editing, generate secret-safe snippets server-side or from public metadata, and support managed and standalone Realm bindings where applicable. Add a Realm-scoped sidebar selector and dedicated Resource Servers/OAuth Clients navigation while preserving the separate management navigation.
- **Deployment/configuration:** local activation links reuse the existing stderr sink; non-local environments continue to require a configured communication provider. No new dependency is expected.
- **Compatibility/rollout:** existing Realms and Clients retain behavior through backfilled/default values. Existing secrets remain non-recoverable and are never included in overview or hydration data.
