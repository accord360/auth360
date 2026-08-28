## Context

The Realm overview currently reads one Realm and exposes metadata plus a narrow access-token TTL editor. Client, redirect, credential, resource, scope, and signing-key management exist across legacy control-plane modules and newer shared Realm administration services, but the UI does not compose them into a usable OAuth setup. The authorization-code/refresh protocol is live; `client_credentials` is accepted as Client registration metadata but is not yet an issuance path.

The implementation must preserve the two identity planes, exact callback matching, one-time Client-secret handling, Realm-scoped persistence, managed/standalone reuse, and separate Dioxus server/web builds. See the delta specs for observable behavior.

## Goals / Non-Goals

**Goals:**

- Make the first Realm screen sufficient to configure and test a real interactive or machine OAuth flow.
- Give one server-authoritative readiness model to the API, BFF, console, and discovery gating.
- Provide approachable presets without hiding or freezing supported protocol configuration.
- Reuse the existing Realm-user recovery mechanics and local communication sink for activation.

**Non-Goals:**

- Do not create keys, resources, scopes, Clients, or Users as side effects of Realm creation.
- Do not make management sessions or credentials valid in the Realm plane.
- Do not support implicit, password, device-code, or wildcard-callback behavior.
- Do not display, store, or recover an existing Client secret or issued token.

## Decisions

### 1. Add one safe onboarding projection, backed by shared Realm services

Add a transport-safe `RealmOnboardingSummary` contract containing Realm metadata, trusted endpoint URLs with availability, checklist items, and bounded summaries/selectors for active keys, resources/scopes, Clients, callback readiness, credentials, and Realm Users. It contains identifiers and counts only—never credential material, email activation tokens, codes, or OAuth tokens.

Expose the projection through the normal managed Realm binding (`/tenants/{tenant_id}/realms/{realm_id}/onboarding`) and the standalone binding (`/realm/{realm_id}/onboarding`). Both call one Realm-scoped application service; their only difference is authority resolution. The UI BFF forwards the typed result and the shared Realm overview renders it under `RealmContext`.

Readiness is computed in the API from the same active Realm, key, Client, callback, credential, resource/scope, allowed-scope, and Realm-user predicates used by protocol operations. Discovery readiness consumes the same service-level predicate so the checklist and public metadata cannot disagree. Each checklist item carries a stable code, state (`complete`, `incomplete`, `blocked`, or `not_applicable`), explanation, and optional console destination—not an arbitrary server-supplied URL.

Alternative considered: have the UI call every collection and infer completion. Rejected because it duplicates protocol readiness, creates transient contradictory states, and makes permission-filtered data look absent rather than unreadable.

### 1a. Make the persisted issuer a routable public protocol address

The persisted Realm issuer is the canonical base for discovery metadata, OAuth endpoints, JWKS, issued-token `iss` claims, DPoP endpoint binding, and generated examples. It SHALL identify a public address whose `/.well-known` and `/realms/{slug}` protocol paths reach the API. The console origin is not a suitable default merely because it rendered the administration UI: it may be used only when an edge proxy deliberately forwards those public protocol paths to the API.

Deployments with separate local UI and API ports therefore configure or derive the issuer from the API's exposed public protocol origin (for example, `http://localhost:3001/realms/{slug}`), not the UI origin (`http://localhost:3000`). A unified public origin remains supported when its reverse proxy routes the protocol paths to the API. The API validates the configured protocol origin and Realm issuer independently of request headers; the UI displays the canonical value returned by the API and labels it as the public protocol address.

Alternative considered: derive the issuer from the browser's current origin. Rejected because a console host need not serve OAuth or discovery traffic, causing discovery to advertise unreachable endpoints and tokens to carry a non-routable issuer.

### 2. Persist application intent, but derive secure preset fields in the API

Add `OAuthApplicationType` (`native`, `single_page_web`, `regular_web`, `machine_to_machine`) to shared contracts and `oauth_clients.application_type`. Add `config_revision` to OAuth Clients for optimistic updates. A forward-only migration backfills existing Clients deterministically: client-credentials-only Clients become machine-to-machine; public authorization-code Clients become SPA; confidential authorization-code Clients become regular web; any remaining legacy combination uses the closest compatible type and retains its effective protocol fields.

Client creation accepts the application type plus explicit form values. The API—not the browser—expands the chosen preset into defaults:

| Preset | Client type/auth | Grants | PKCE | Callback | User |
| --- | --- | --- | --- | --- | --- |
| Native | public / `none` | authorization code + refresh | S256 required | exact URI required | required |
| SPA | public / `none` | authorization code + refresh | S256 required | exact URI required | required |
| Regular Web | confidential / `client_secret_basic` | authorization code + refresh | S256 required | exact URI required | required |
| Machine-to-Machine | confidential / `client_secret_basic` | client credentials | not applicable | none | none |

Creation of a preset Client, its first callback (when interactive), and its application metadata is atomic. A confidential secret remains a separate explicit one-time action so a failed or abandoned UI response does not silently create lost credentials.

Extend the Client update contract with `expected_revision`, `application_type`, grant types, token-endpoint authentication method, PKCE, and DPoP. Universal compatibility validation remains authoritative: public Clients cannot use confidential authentication or client credentials; authorization code always requires S256; refresh requires authorization code; machine-only Clients do not accept callbacks. A confidential-to-public transition is rejected while active credentials exist. Changes are audited and increment the revision.

Alternative considered: make presets UI-only. Rejected because direct API callers would get different defaults and the chosen Native versus SPA intent could not be read later.

### 3. Make token policy complete and backward compatible

Add `refresh_token_ttl_seconds` to `RealmSecurityConfig`, defaulting to 1,209,600 seconds (14 days) and validated between 300 and 31,536,000 seconds. Backfill the JSONB field for existing Realms with a forward-only migration; field-level serde defaulting allows mixed-version reads during rollout. The existing Realm revision continues to protect the whole policy update.

The overview shows access and refresh lifetimes in the mandatory section. An Advanced action opens the remaining values—agent and authorization-code lifetimes, refresh rotation, DPoP, and OIDC—along with effective defaults and server-owned ranges. Unsupported OIDC states remain visible but disabled rather than being submitted. The API continues to reject refresh rotation being disabled until a future spec permits it.

Alternative considered: Client-specific token lifetimes. Rejected for this change because issued-token lifetime is a Realm security policy today; Client overrides add precedence and audit complexity not requested by the onboarding goal.

### 4. Provision test identities by copying verified profile data, never credentials

Managed mode adds a Realm-scoped provisioning action taking a management User ID. Authorization requires Realm User management permission and visibility of the selected User in the owning Tenant. In one transaction, the API reads the selected User's verified primary email and display name, creates a `claim_required` Realm User with a Realm-local identifier, and appends management-plane audit evidence attributed to the acting administrator. No durable cross-plane identity mapping is created; the email is copied as initial Realm profile data.

If the normalized email already exists in that Realm, the API returns a conflict carrying only the existing Realm User identifier permitted by the caller's directory access and performs no overwrite. The console links to that Realm User and lets the administrator explicitly resend recovery/activation when appropriate. Standalone mode continues to create Realm Users directly because it has no Tenant management directory.

After commit, the existing Realm recovery/activation service sends a one-hour, single-use Realm-bound link. `ENVIRONMENT=local` uses `DevelopmentConsoleCommunication`, producing the existing `[auth360-development-communication]` stderr record; other environments require their configured provider and never log the URL. Delivery failure leaves the claim-required Realm User safe and retryable, and returns a bounded delivery status rather than rolling back an already committed identity.

Alternative considered: link the management User row to the Realm User or copy its password verifier. Rejected because either would collapse the two planes and couple revocation/session behavior.

### 5. Implement client-credentials as a separate non-human issuance path

Add a `client_credentials` branch to the Realm token endpoint after existing Client authentication. It validates the active Realm and Client, configured grant, active credential, requested allowed scopes, owning active resource servers, and combined DPoP policy. Requested scopes determine the unique audience set; an omitted scope is accepted only when the Client has exactly one unambiguous active allowed-scope/resource selection, otherwise it returns `invalid_scope`.

Issue an access JWT with `sub` equal to the Client ID, a Client-principal marker, Realm issuer, Client ID, audience set, scopes, issued/expiry timestamps, and DPoP confirmation when required. It includes no Realm User ID, roles, permissions, session, refresh family, refresh token, or ID token. Introspection and revocation accept this token profile through the existing token identifier/lifecycle model. Auditing uses a Client actor and redacts authentication material.

Alternative considered: synthesize a service Realm User. Rejected because it creates false human identity, complicates Client deletion/revocation, and risks leaking Realm User authorization into machine tokens.

### 6. Generate examples from public data and placeholders

The BFF/SSR response carries public connection metadata only. The hydrated UI builds snippets from a fixed template and URL/shell-encodes selected values. The Client secret is copied independently from the existing one-time secret component; snippets always reference `$CLIENT_SECRET`. Authorization-code examples generate the PKCE verifier in the user's shell, show the derived authorization URL, and exchange a user-supplied returned code. Token response parsing exports `$ACCESS_TOKEN` without echoing it.

The protected-resource example uses the selected audience and scope and mirrors `apps/examples/basic-example` environment names and `/hello/:name` request. Documentation updates make the example and console instructions agree.

Alternative considered: provide a server endpoint that runs token requests. Rejected because it would turn the management plane into a credential proxy and place issued application tokens in server logs/state.

### 7. Make Realm ownership visible in the console navigation

The sidebar keeps management-plane navigation and Realm-plane navigation visually separate. The existing **Management** section contains Management Users, Management Groups, and Resource Sets. A subsequent **Realm** section contains a Realm selector followed by Resource Servers, OAuth Clients, Users, and Groups, each resolved against the selected `RealmContext`.

In managed mode, the selector lists only Realms belonging to the currently selected Tenant; switching it changes only the Realm portion of the route and never changes Tenant selection or management authority. In standalone mode, the configured single Realm is shown as the fixed selection. A Realm submenu must never route to a management-plane directory, and a management submenu must never route through a Realm identifier.

Resource Servers and OAuth Clients receive dedicated Realm-scoped destinations rather than acting as anchor links on Overview. Users and Groups retain their existing Realm-scoped destinations. Navigation is display-safe and permission-aware: it may omit or disable a mutation-oriented destination for a caller lacking its corresponding Realm permission, but the API remains authoritative for every request.

The Resource Servers destination requires the API to expose more than creation: a permission-gated `GET {prefix}/resources` (managed and standalone) returning each resource server with its nested scopes, gated by `ConsolePermission::ResourceRead` to mirror the existing `ClientRead`/`ClientManage` split OAuth Clients already use. Task 2.2's original creation-only scope is extended to include this list endpoint rather than adding a separate task, since a dedicated console destination with no way to see what already exists would not satisfy this decision's intent.

Alternative considered: place every resource under the current Tenant menu. Rejected because resource servers, OAuth Clients, Realm Users, and Realm Groups are authorization-server state owned by a Realm, while Management Users, Management Groups, and Resource Sets are management-plane state. Mixing them invites cross-plane navigation and authorization errors.

### 8. Give every Client and Resource Server a dedicated detail page with full lifecycle management

Decision 7's dedicated destinations solved *navigation* to a Client or Resource Server; they still land on a list. Add `.../clients/{client_id}` and `.../resources/{resource_id}` (managed and standalone) so each has its own page with every knob decisions 2 and 3 already made editable, plus the lifecycle operations those decisions assumed but never exposed: removing a callback, creating a further one-time credential after the first, seeing and revoking existing credentials, and granting or revoking the Client's allowed scopes; and, for a Resource Server, renaming it, changing its audience or DPoP requirement, disabling or re-enabling it, and renaming or deleting one of its scopes.

**Client detail additions.** `DELETE {prefix}/oauth-clients/{client_id}/redirect-uris/{redirect_uri_id}` removes one callback; the Client detail response starts returning each callback's id (the existing `RedirectUri { id, redirect_uri, created_at }` shared shape already models this and was previously unused). `GET {prefix}/oauth-clients/{client_id}/credentials` lists credential id/status/created_at/expires_at/revoked_at (adapting the existing but previously unused `ClientCredentialMetadata` shape) without ever returning a secret; `POST .../credentials/{credential_id}/revoke` revokes one. The already-implemented `POST {prefix}/oauth-clients/{client_id}/scopes/{scope_id}` grant endpoint finally gets a BFF wrapper and a console form; `DELETE` on the same path revokes the grant. A credential or allowed-scope always belongs to exactly one Client in one Realm, so revocation is authorized and scoped the same way every other Client mutation already is (`ConsolePermission::ClientManage`, Realm-bound path).

**Resource Server detail additions.** Add `config_revision` to the Resource Server view (mirroring the Client's) and a revision-safe `PATCH {prefix}/resources/{resource_id}` for name, audience, `require_dpop`, and status. Deleting a Resource Server (`DELETE {prefix}/resources/{resource_id}`) is refused while it still has any scope — an administrator deletes the scopes first, the same explicit-guard shape decision 2 already uses for a Client's confidential-to-public transition, rather than a silent cascade. A scope gets `PATCH {prefix}/resources/{resource_id}/scopes/{scope_id}` for its name and description, and `DELETE` on the same path — refused while any Client currently has that scope allowed, for the same reason: an administrator revokes the Client-side grant (the new allowed-scope revoke above) first, so a scope's removal can never silently narrow a Client's live token audience out from under it.

Every new mutation is revision-checked where the resource already carries a revision, permission-gated by the same codes its create/update siblings use, Realm-scoped so a cross-Realm reference returns a non-disclosing not-found, and audited like every other Realm-plane change.

Alternative considered: cascade-delete a Resource Server's scopes and a scope's Client grants automatically. Rejected because a Client's allowed scopes and a Resource Server's scope list are both live authorization state an issued or about-to-be-issued token depends on; an automatic cascade could silently narrow what a running Client can still request. An explicit guard forces the administrator to make that narrowing a deliberate, separate action.

Alternative considered: give credentials and allowed-scope grants their own list-only console surface instead of embedding them in the Client detail page. Rejected because both are always read and mutated in the context of one specific Client, and splitting them into a separate destination would just recreate today's problem — a control an administrator cannot find because it is not where the thing it controls is shown.

## Risks / Trade-offs

- **[Broad vertical slice spans transitional legacy and next-generation Realm routes]** → Put Client/resource/key behavior behind shared Realm services first, then bind managed and standalone routers; do not make the new overview depend on legacy Workspace-era routes.
- **[Preset edits can produce surprising security transitions]** → Show effective settings and consequences, use revision checks, reject incompatible changes, and require explicit credential revocation before becoming public.
- **[Readiness aggregation can become expensive]** → Use bounded existence/count queries in one Realm and avoid returning full directories or secrets; add Realm-scoped indexes only if query plans require them.
- **[Provisioning delivery can fail after identity creation]** → Keep the User claim-required, expose resend, and audit creation and delivery attempts separately.
- **[Generated shell examples invite accidental disclosure]** → Use placeholders, quote every selected value, never print tokens, and document shell-history handling.
- **[Legacy Client application type cannot always be inferred]** → Apply deterministic backfill, preserve actual protocol fields as authoritative, and let administrators relabel the presentation type later.

## Migration Plan

1. Add the Client application type/revision columns and backfill Realm refresh TTL in a forward-only migration whose defaults preserve current behavior.
2. Deploy shared contracts and API support; old UI behavior continues to work because existing Realm and Client defaults remain valid and older readers ignore additional JSON fields.
3. Deploy BFF and UI onboarding surfaces, then update the basic example documentation and end-to-end journey.
4. Roll back application binaries without reverting the migration; new columns/JSON keys are additive and old binaries do not depend on them. Disable new routes through deployment rollback if protocol validation shows regressions.
