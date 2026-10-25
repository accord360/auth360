## Context

See [proposal.md](proposal.md) for motivation and scope. The existing customer product already supplies independent API/UI images, product-owned migrations, OIDC, administrator bootstrap and offline recovery. `identity-core-ui` provides shared presentation; `customer-identity-console` provides product screens. The platform design document distinguishes platform workspaces from application organizations and explicitly requires independent authentication bootstrap. No legacy database adoption is intended.

## Goals / Non-Goals

**Goals:** a fresh control plane with a real local provisioning path; the same customer product authenticating Auth360; a solo-to-team ownership model; independent product operation; reusable package boundaries; reviewable failure and recovery behavior.

**Non-goals:** cloud orchestration, workforce implementation, billing, arbitrary container execution, legacy account conversion, automatic product administrator SSO, automated version upgrades, per-deployment destructive data purge or high availability. Existing customer agent/provider acceptance gaps remain separate work.

## Decisions

### 1. Preserve legacy apps and establish explicit ownership

Move only the legacy apps to `apps/auth360-api-old` and `apps/auth360-web-old`. Keep the customer apps and reusable packages at their existing paths. Rename the legacy Cargo package/binary to `auth360-api-old` and Node package to `@auth360/web-old`; update executable references, Docker COPY paths, workspace members, tests and scripts. Preserve the legacy `@auth360/api-client` contract package and provide explicitly named legacy generation/check commands. Existing legacy database migrations and public protocol semantics remain unchanged.

Create:

| Location | Ownership |
| --- | --- |
| `apps/auth360-api` | Platform executable/composition root and worker binary |
| `apps/auth360-ui` | Platform TanStack Start routes, features and server-only BFF |
| `packages/auth360-platform/auth360-platform-domain` | Workspaces, roles, product/deployment states and invariants |
| `packages/auth360-platform/auth360-platform-application` | Authorized use cases, atomic transaction contracts and provisioning ports |
| `packages/auth360-platform/auth360-platform-adapters` | Axum/OpenAPI, SQLx, trusted OIDC client, Docker worker adapter and migrations |
| `packages/auth360-platform-api-client` | Independently generated platform transport contracts |
| `infra/platform` | Containerized bootstrap, managed Compose generation and runbooks; root docker-compose.yml owns orchestration |

Domain/application cannot import Axum, SQLx, Docker or product adapters. Reuse shared clocks, random/secret handling and applicable crypto from identity-core without duplicating password/OAuth issuance. The platform is an OIDC relying party, not another identity issuer. Reuse identity-core-ui shell, Field, dialogs, tables, CopyValue, account row, themes and bounded sidebar. Product-specific screens remain in customer-identity-console and run in the independent customer UI. Do not import product database implementations into the platform.

Alternative: copy the old application or embed the customer backend. Rejected because both couple identities, persistence and release lifecycles. New default commands target the new platform only after its acceptance gate; explicit legacy commands remain available. Update AGENTS.md, OpenSpec context, app/package indexes and architecture/development/deployment guides to distinguish old runtime rules from new boundaries.

### 2. Dedicated platform authentication deployment

The root `docker-compose.yml` declares the dedicated Customer Identity API, UI and one-shot bootstrap services, plus shared platform PostgreSQL under `app_deps`. Running `docker compose --profile app_deps up -d` starts this authentication dependency without the platform API/UI/worker. No host Python invocation or separate Compose project is needed. PostgreSQL health gates the customer API; API health gates UI/bootstrap; bootstrap success plus auth readiness gates platform startup in profiles that include the platform. Bootstrap failure remains visible and prevents a misleading ready platform. Preserve the root profile's other documented dependencies while separating legacy and new database ownership.

Python may implement the idempotent configuration job, packaged as a versioned one-shot container with no Docker socket. It configures the existing product through its administration APIs: rotate initial administrator credentials, create the platform directory, activate signing custody, register the confidential OIDC client and exact callbacks, and set signup/admission policies. It does not create containers or seed identity tables. Persist protected outputs in narrowly mounted storage, consumed read-only by the platform; never print secrets. Runtime image references, origins and secret inputs are explicit so future Terraform can deploy the same containers/job without host Python. Terraform modules are not part of this change.

Bootstrap is resumable: inspect recorded resource IDs, preserve completed credentials and serialize configuration attempts. An interrupted run resumes or reports explicit recovery requirements. Required secrets are provided through mounted files or a separate containerized initialization step before dependent services start. Recreating containers preserves these values; deleting their volumes intentionally resets them.

The dedicated directory accepts platform signup and recovery using the customer product's existing native hosted pages. The default local stack includes a loopback-only mail capture service for verification/invitations; production configuration must use real SMTP. Add an explicit per-client admission policy: assigned_only (default/backfill) or verified_directory_members (opt-in, restricted to OIDC-only clients). The latter admits active customers with a current verified identifier in the same active directory, without creating assignments or granting API resource scopes. It rejects resource-scope requests/configuration; platform login requests only intrinsic OIDC scopes and supported refresh eligibility. Existing clients retain assigned-only behavior. Policy changes require clients.write, expected revision and atomic audit. Preview, authorization, code exchange, refresh and online introspection use the same current admission rule, so revocation or switching back to assigned_only denies unassigned users immediately online. Extend safe customer management forms/contracts to configure this reusable policy. Bootstrap enables it only for the platform login client.

Auth infrastructure has its own service names, volumes, protected ownership labels, database credentials and operator recovery command within the root Compose project. It starts before platform login is enabled and continues to run if the platform API/UI/worker/database are stopped. Its owner credentials and key recovery are accessible through the documented out-of-band product procedure. Customer deployment jobs cannot select its IDs, ports, volumes or secrets.

### 3. OIDC and session boundary

Use a single configured trusted issuer and confidential client. The UI BFF owns browser login/callback/logout routes, origin/CSRF enforcement and cookies; the platform API owns login transactions, OIDC validation, protected token storage and platform sessions. Internal authentication endpoints require a distinct rotatable BFF service credential and bounded inputs; it grants no workspace authority by itself.

Flow:

1. BFF starts a short-lived login transaction through the API. The API generates state, nonce and S256 PKCE verifier and stores protected transaction state for at most ten minutes. BFF sets an HttpOnly transaction-binding cookie and redirects to the configured customer authorization endpoint. Return paths are local allowlisted paths.
2. Callback forwards code/state and the transaction binding server-to-server. API consumes the transaction once, exchanges the code and validates signature, exact issuer, client audience/authorized party, expiry and nonce using a maintained OIDC implementation. Never accept arbitrary discovery URLs, caller-supplied issuers, an email assertion or an ID token as a general API credential.
3. API resolves the unique `(issuer, subject)` principal, creates its personal workspace once and creates an opaque platform session. Browser receives only the opaque handle in a Secure HttpOnly SameSite cookie (explicit loopback-local exception for Secure). Session verifier is stored; upstream access/refresh tokens are authenticated-encrypted with session/issuer context. No identity database joins or shared cookies.
4. BFF submits that session handle on platform API requests. API checks local session/principal status and current workspace permissions. It validates upstream activity online through configured authenticated introspection (and bound subject/client), refreshing serially when required. No positive revocation cache in v1. Provider outage denies protected operations with retryable 503; inactive credentials produce 401 and session invalidation. Concurrent refresh is serialized per session; ambiguous refresh completion requires reauthentication, not replaying a rotated refresh token.
5. Sessions have a 30-minute idle and 8-hour absolute limit, bounded further by upstream eligibility. Logout invalidates local authority immediately, attempts upstream revocation with bounded retry, clears cookies and uses only registered RP logout redirects. Revocation delivery failure cannot restore the local session. Sensitive session/token records are purged after expiry and cleanup completion.

The browser never receives upstream tokens in HTML, router/query state, local storage or JS-readable cookies. Retain no full ID token after validation unless explicitly required for protected RP logout, in which case encrypt and expire it with the session. API logs and audit omit tokens, codes, email and callback query strings. Membership removal is effective on the next platform operation regardless of UI state. OIDC access grants identify a human; platform roles remain local. Machine client-credentials subjects cannot enroll as human workspace owners.

Alternative: trusting identity headers, accepting arbitrary customer issuers, or relying only on long-lived offline JWTs. Rejected for confused authority and revocation behavior. Online checks trade availability for immediate enforcement and must be tested against the actual customer API, not only a mock provider.

### 4. Workspace model and persistence

Use one workspace model, with personal/team presentation rather than parallel Tenant and organization hierarchies. A first authenticated principal atomically receives one personal workspace and owner membership; concurrent login uses uniqueness constraints. Creating an additional team workspace makes the caller owner. Inviting members does not move deployments or change issuers.

| Role | Authority |
| --- | --- |
| Owner | Workspace settings, membership/invitations, role changes, deployments and retirement |
| Admin | Manage non-owner memberships/invitations and deployment creation, start/stop/retry and initial handoff; no owner promotion/demotion, ownership changes or retirement |
| Developer | Create/read/start/stop/retry deployments and retrieve initial handoff; no membership/settings changes or retirement |
| Business Analyst | Read safe configuration, workspace audit and operational reports; no mutations, credentials or customer identity data |
| Viewer | Read basic safe workspace/catalog/deployment status; no detailed configuration/audit/reports, mutations or credentials |

Owners can assign any role, including Owner subject to last-owner rules. Admins can invite and manage only Admin, Developer, Business Analyst and Viewer memberships; they cannot target an Owner or grant Owner. All grant operations enforce this explicit delegation ceiling in the same transaction as current-role checks and audit. Business Analyst reports are bounded projections of existing workspace audit and deployment state, not a new analytics/billing subsystem; exclude secrets, raw provider payloads and customer identities. Viewer status includes names, product, lifecycle, safe error codes and public console/API links, but excludes detailed configuration and audit events.

Invitations use single-use verifier-backed tokens, a seven-day expiry, revocation and bounded delivery outbox. Recipient must authenticate and have the intended verified email from the trusted issuer before explicit acceptance. Email is an invitation eligibility check, never a principal key or account merge. Tokens are handled by native pages, excluded from referrers/telemetry and consumed with membership/audit atomically. Owners and authorized Admins can cancel/reinvite within their delegation ceiling; role changes use revisions and cannot remove/demote the last owner, including concurrent changes. Platform membership never automatically grants customer application identity or product administration.

Platform tables cover installation metadata, principals, sessions/login transactions, workspaces, memberships/invitations, deployments, jobs/leases, endpoint reservations, secret references and immutable audit. Composite workspace foreign keys protect related records. All owned tables have created_at/updated_at timestamps. Authorization revision checks, writes, required audit and durable intent commit in one application-defined transaction. Use a fresh dedicated platform database, reject foreign installation state, apply only forward migrations and paginate bounded lists. Known foreign IDs and missing IDs return the same non-disclosing 404 after authentication.

### 5. Catalog and local infrastructure contract

Catalog identifiers are stable `customer-identity` (available) and `workforce-identity` (coming_soon). Both appear in UI/API. Workforce creation returns a stable product_unavailable error before records, jobs or Docker resources are created. Unknown identifiers return not-found. Product availability is separate from deployment health. There are no workforce apps, images, provisioning adapters or fake success endpoints.

Each Customer Identity deployment is an isolated fixed-template group of customer API, customer UI and PostgreSQL services within the same root Compose project. It uses existing customer images pinned by an operator release manifest/digest, a unique private network, PostgreSQL volume, database password, product API/session keys, UI keyring and bootstrap administrator credential. No DB host port is published. The API/UI publish distinct reserved loopback ports with stable localhost canonical origins. Containers reach public canonical endpoints through an explicit tested host-gateway route or separate allowlisted internal transport mapping; transport mapping never changes the issuer or permits TLS verification bypass. Include a Linux and Docker Desktop/Colima connectivity rehearsal. Port allocation reserves the pair transactionally, probes actual bindings and handles Docker conflicts without silently changing an already-issued identity origin.

A dedicated worker runs outside the request-serving API/UI with Docker access and the secret store. Docker socket access is operator-level authority; no socket mounts in the API, UI or customer containers. The worker accepts only persisted typed intents and operator-fixed templates, image digests, mount paths and resource limits. Derive names from installation/deployment UUIDs; never interpolate display names into shell commands. Invoke the root Compose configuration using argument arrays and generated structured files; never assign a per-deployment project name. Configure deployment/port quotas, CPU/memory limits and a bounded job concurrency (default two). The fixed local environment is for development/demo, not a production multi-tenant isolation claim.

### 5a. One root Compose project and full teardown

The root `docker-compose.yml` is the canonical entry point. Dynamic managed services, their networks and every named volume are declared in an automatically loaded `docker-compose.override.yml`, generated from durable deployment inventory. Reserve this override for the platform generator and document its ownership; it contains references and safe service definitions, never inline credentials. A fresh checkout needs no generated override to start `app_deps`. Static platform/authentication resources live in the root file. Do not require an extra `-f`, `-p`, wrapper script, separate working directory or manual list of deployment files for teardown.

Use one stable root project identity for operator and worker invocations. The worker must use the same root files and Docker daemon; containerized workers receive only the required shared manifest/configuration paths with correct host-path mapping. Serialize manifest updates, write atomically, and validate the complete merged configuration before targeted `up` of new services. Keep declarations for retained volumes even after per-deployment retirement so root teardown still knows them. Creation records the manifest entry before any Docker side effect; restart reconciles jobs, manifest and owned resources. Do not create unregistered resources, external volumes or detached per-deployment Compose projects.

Managed service activation must not accidentally start all customer deployments when `app_deps` is requested; use a dedicated managed-service profile and targeted worker startup. Set `COMPOSE_PROFILES=*` in the documented root .env configuration so unqualified teardown includes all profiles. An explicit `--profile app_deps` overrides that default and selects dependencies only. This behavior was verified with isolated containers on Compose 5.6.0; repeat the test for the shipped configuration. Preserve this setting in local initialization and document that externally overriding COMPOSE_PROFILES changes selection. Do not rely on `--remove-orphans` as a required extra flag.

The full-reset command removes root-owned platform/authentication containers, all dynamically managed customer containers, networks and named/anonymous volumes, including retained customer data and persisted bootstrap secrets. Images, source files, externally supplied secrets and host configuration are not deleted by Docker volume teardown. All mutable identity data must therefore live in declared non-external Docker volumes, not undeclared host data directories. No claim of erasing external backups or Docker images is made.

A generated manifest can survive teardown as host configuration. On the next `app_deps` startup, a containerized initialization/reconciliation step detects the missing installation marker in the reset platform volume and removes stale managed definitions before any managed service can start. A normal restart with the marker intact preserves the manifest and secrets. This initialization must not depend on platform login or erase active resources on ambiguous storage failure. The fresh installation must not silently recreate old customer deployments from stale definitions. Test reset followed by fresh startup as well as teardown alone.

### 6. Durable provisioning and lifecycle

Create accepts workspace ID, product, bounded display name and bootstrap administrator email. An idempotency key is required: same key and normalized payload returns the original deployment; a different payload with that key returns conflict. Authorization, deployment, endpoint reservation, audit and job intent commit before returning 202. Secrets are generated and durably protected before starting dependent resources.

Persist desired state separately from observed state. Expose requested, provisioning, ready, stopping, stopped, starting, failed, retiring and retired; expose a bounded safe stage, observed time, desired/installed version and actionable error code. Ready requires compatible installation identity, healthy API/UI, completed bootstrap and usable console—not merely a running container. A product's OAuth readiness is a separate diagnostic and may still need a customer directory/client/key setup.

Workers claim expiring leases with fencing generations. A stale worker cannot commit progress; because Docker cannot transact with the database, serialize external effects per deployment and reconcile labeled resources against desired generation before every effect. Retry uses the same names, endpoint allocations and persisted secret material. A crash between resource creation and result commit is recovered by inspection. Conflicting labels or unlabeled resources are never adopted/deleted. Backoff is bounded; after five failures expose failed with explicit retry. A reaper can resume expired leases and periodic reconciliation detects drift. Recheck current initiating membership before the first external effect; cancellation before start denies the job. Once side effects begin, authorized worker reconciliation completes or safely stops the admitted operation even if that initiating member leaves, without allowing further user operations.

Start/stop preserve volumes, credentials, endpoints and issuer. Owner-only retirement requires a current dependency/retention preview and confirmation, revokes platform handoff access, stops/removes only owned runtime containers/network, and retains volume, required protected configuration and audit indefinitely until an explicit future/operator purge. Display that retained data still consumes disk. Retirement cannot be undone through v1 UI, and does not pretend that tokens already issued by an offline issuer are globally revoked. Remove-from-list is not a database delete. Individual lifecycle operations never invoke global prune or `down -v`. The operator-requested root `docker compose down -v` is the explicit exception: it discards all local platform, authentication and managed deployment data.

For an initial failed provision, preserve any initialized volume and expose retry/retire; clean up only proven empty transient resources. Never generate new database/session secrets over an initialized volume. The worker performs no version upgrades in v1: report version mismatch and documented operator upgrade/backup steps. Provide operator backup/restore instructions and a tested restored copy using separate resources; no automatic rollback to an older binary over forward-migrated data.

### 7. Product administrator handoff

The platform creates an explicit product bootstrap administrator for each new stack using its existing bootstrap contract. This is separate from the platform principal even if the supplied email matches. Generate its password once, store only the product verifier plus a short-lived encrypted delivery envelope; do not retain ongoing product administrator passwords in the platform. Deliver the initial password only through an owner/admin/developer role-checked native no-store page after explicit reveal confirmation. Bind delivery to deployment/workspace/authorized principal, expire it after 15 minutes from availability and atomically consume it. API JSON/list/detail responses contain no secret. Mandatory password rotation is enforced by the product.

The page links to the independent product admin console. If delivery expires or is lost, show the out-of-band product recovery procedure; never silently reset an established administrator password. Product sessions/credentials cannot be used on platform endpoints, and platform cookies do not authorize the product UI. A workspace collaborator needs an explicit product administrator grant to use that console. Automatic SSO and revoking already-created product administrator access when platform membership changes are not provided; explain these separate authorities at handoff and in membership removal UX.

### 8. Platform UX and delivery

Routes cover landing/catalog, sign-in redirect, onboarding, workspace overview/switching, members/invitations, deployment creation/list/detail and lifecycle confirmations. Customer Identity creation is a guided full page; Workforce is visibly unavailable. Detail shows provision progress, failure/retry guidance, observed freshness, version, API/console links, retention effects and credential handoff status. Do not expose raw Docker errors, environment values or internal connection strings.

Preserve meaningful SSR, shared semantic themes/palettes, keyboard/focus/mobile behavior and no-JS native sensitive flows. Interactive non-secret forms use TanStack Form/Zod and shadcn Field. Query/router state is request scoped; switching workspace cancels and unmounts prior content and includes workspace identity in all cache keys. Platform controls are not authorization checks.

Generate OpenAPI and the platform TypeScript client from adapter DTOs, with bounded collections, revision conflicts, idempotency errors and secret-safe errors. Keep legacy/customer contract inventories independent. New runtime config uses explicit AUTH360_PLATFORM_* settings for database, public origin, issuer, OIDC/BFF credentials and encryption keyring; the worker additionally owns Docker project prefix, image manifest, port range, quotas and secret directory. Conflicting direct/file secret settings fail closed. Production HTTPS rules remain enforced; local HTTP is explicit loopback-only. Bootstrap logic is containerized Python; no host Python is required for root Compose startup. Frontend commands use vp.

API/UI/worker have distinct liveness/readiness, bounded shutdown, request correlation and secret-safe telemetry. Worker readiness reports lease/queue processing and Docker reachability; UI/API report their actual dependencies. The platform and each customer stack can be stopped independently. Persist images/configuration references and operator backup instructions; do not treat local plaintext secret mounts as production KMS.

## Risks / Trade-offs

- Docker socket grants host authority → isolated trusted worker, fixed templates, UUID ownership labels, no arbitrary user container inputs; document local-only scope.
- Authentication bootstrap can become circular → independently startable and recoverable dedicated customer stack, excluded from workspace jobs.
- Multi-origin local OIDC may fail inside containers → canonical issuer plus explicit tested internal transport/host routing; never weaken issuer checks.
- Root rename affects scripts and CI broadly → inventory references, preserve legacy command targets and contract generation, verify both app generations.
- Online upstream checks reduce platform availability → bounded 503 failures and clear recovery; customer deployments continue independently.
- Product admin and workspace roles differ → explicit handoff and removal warnings; do not claim automatic SSO or downstream offboarding.
- Retained volumes/secrets consume storage → visible retention inventory and operator cleanup procedure; no implicit deletion.
- Self-service client admission expands eligibility → explicit OIDC-only opt-in, assigned-only defaults, verified active users, unchanged API scope ceilings and current-state checks at every online protocol boundary.

## Migration Plan

1. Record clean baseline, inventory path/package/image consumers and legacy commands; rename the two legacy apps without changing their migrations or existing deployment volumes.
2. Introduce new platform packages/contracts and independent DB/configuration; keep new and legacy services on distinct ports/projects/image tags.
3. Start the protected customer authentication dependency through root `docker compose --profile app_deps up -d`, including its containerized API-driven bootstrap; verify registration/login/recovery and client eligibility before wiring the platform.
4. Deliver principal/session/personal-workspace vertical slice, then team membership/catalog, then durable real Docker provisioning and handoff.
5. Run production-built browser, real PostgreSQL and local Docker acceptance. Verify two deployments, worker/API restarts, independent product login during platform outage, and restored-volume data preservation.
6. Switch documented default development/build commands only after acceptance; update docs and record checks/limitations. Keep legacy entry points explicit. Rollback means stopping the new platform and running retained legacy targets against their original DB/config, not pointing legacy binaries at new databases.

No production data conversion or external deployment is part of this change. Individual lifecycle actions retain data; an explicit operator root `docker compose down -v` deletes every volume owned by this root project, including any legacy volume still declared there. Document that full-reset scope clearly. Planning completion does not establish any runtime behavior or pass acceptance tests.

### Local database consolidation

The platform and its authentication Customer Identity share the `auth360` database
in root `platform-postgres`, using `platform` and `platform_auth` schemas with
separate non-superuser owners and credentials. Role-local search paths contain
only the owned schema; installation checks and migration histories are schema
local. Public schema creation and sibling schema access are denied. This changes
storage topology, not the API-only identity boundary. Customer-managed stacks
retain independent databases. Existing separate volumes remain retained until
explicit migration or destructive reset; legacy configuration fails closed.

### Verified Compose retention detail

Compose prunes unreferenced resources even if their top-level declarations remain.
A retired server therefore keeps a fixed zero-replica inventory service referencing
its read-only data volume and owned networks. No product runtime is started. This
keeps retained resources within plain root `down -v` and avoids orphaned networks.
The same pattern covers retained pre-consolidation platform volumes.

## Shared appearance preference

Use the identity-core-ui appearance cookie contract `auth360_appearance` with
validated light/dark mode and emerald/indigo/amber/slate palette. All v1 consoles
and hosted authentication pages are served on localhost at different ports;
cookies are host-scoped rather than port-scoped, so a host-only Path=/ preference
is available on the next SSR request in every product. Keep session cookies,
authorization and identity storage independent. Read the prior platform/customer
preference cookies as a migration fallback, but write only the shared preference.
Product-side preference changes update the same value. Apply it to initial HTML,
including non-hydrated hosted forms, without a default-theme flash.

This is a browser preference, not an identity/authorization claim. No wildcard
Domain cookie or credential sharing is introduced. Independently hosted domains
cannot read a host-only cookie; cross-domain or cross-device synchronization
requires an explicit future preference transport. Workforce is not implemented;
its future UI must consume this shared appearance contract.

### Accepted Colima host-forwarding limitation (2026-10-26)

Keep the worker and bootstrap container-only, as explicitly selected by the user.
Ready verifies container ownership/image compatibility, API/UI health, completed
administrator bootstrap and endpoint reachability from the worker. Colima can
route a worker probe to the container even when a native macOS process shadows
that published localhost port. Ready therefore does not guarantee host-browser
reachability in that case. Operators must free the conflicting host port. No
host agent or host-side prerequisite is introduced. Linux and Docker Desktop
host-forwarding behavior remain unverified; do not generalize the Colima evidence.

### Public entry and presentation refinements

`/` is a public product landing page. Workspace membership lists move to
`/workspaces`, the normal post-login destination; invitation callbacks keep their
explicit acceptance destination. Workspace shells occupy one viewport, with
internal content scrolling and Appearance in the existing header. Use the existing
shield favicon. Motion enhances hydrated presentation with short entrances and
interaction feedback, respecting reduced motion and keeping SSR content visible.
Native secret-bearing forms remain non-hydrated.

## Same-host product routes (approved October 26)

An independent gateway owns the public platform UI port and dispatches `/customer-identity/<canonical-deployment-UUID>/...` to that deployment's UI. It uses only the installation-owned generated manifest, never a client-provided upstream URL, and does not require a running platform API or session. Product authorization remains in the product. The gateway filters platform cookies and authorization headers out of product requests. Unknown, stopped and retired deployments fail closed with safe responses. Workforce routes remain unavailable.

Customer UI supports a validated runtime base path, including hydrated assets/server functions, native forms, redirects, email links and hosted callbacks. One pinned image is reusable across deployments: its build uses a fixed public base-path template, materialized into a fresh ephemeral runtime output directory at startup. Only that exact template is substituted with a validated non-secret path; immutable image output is retained. Standalone mode materializes an empty prefix. Sensitive HTML remains non-hydrated. Product cookies are scoped to the deployment path and cryptographically bound to that path; shared appearance alone remains host-wide. Path scope is not a browser-origin security boundary: all hosted UI code is operator-controlled and no tenant-supplied scripts are executed.

Existing API issuers and direct API endpoints remain stable; this is a browser UI migration, not token issuer migration. The API separates the configured UI origin used for Origin validation from its UI base path used for hosted redirects, provider callbacks and mail links. Existing registered external-provider callbacks require explicit operator updates before those providers can be used at the new UI URL. Deployment data, signing keys and credentials are preserved. Gateway and generated routing configuration belong to root Compose teardown.

The dedicated platform-authentication UI is an explicit exception to shared-origin routing: it stays root-mounted at `http://localhost:3112`, with admin access at `/admin/login`. Its hosted login, email links and callbacks use port 3112. The gateway does not expose `/customer-identity/platform-auth`. Managed customer deployment routes remain on port 3000.

## Hosted consent presentation

Use a centered Auth360 card with an application heading and Lucide permission icons. Explain openid, profile, email and offline_access in plain language; unknown scopes remain visible verbatim without invented claims. Put exact scopes and redirect URI in native details/summary. Keep organization and agent delegation disclosures visible. Native POST, CSRF, approval/denial values, disabled approval and no-validation cancellation remain unchanged. Use semantic theme tokens, mobile wrapping and visible keyboard focus; no hydration, external logos or scripts.

Use one shared platform shell for all /workspaces routes, with workspace-aware navigation and right-pane scrolling. Native invitation/handoff pages use a non-hydrated equivalent with native mobile navigation. Keep public landing and independent hosted authentication outside the dashboard. Consent uses compact spacing and readable type without browser zoom changes.

## Guided platform experience (user decisions, October 26)

The platform should teach the workflow in the same style as the Customer Identity console: concise introductions, contextual guidance, clear sections and actionable next steps. Merely increasing the number of navigation links does not meet this requirement.

The initial journey is: choose or create a workspace; create a Customer Identity server; observe provisioning or resolve a safe failure; reveal and securely save the initial administrator handoff while available; open the independent product console and change the initial password; configure a directory and application there. Explain that platform roles do not create product administrator sessions. The platform must not claim product configuration is complete from deployment readiness alone.

Guidance depends on the current workspace role and observed deployment state. Viewer and Business Analyst users receive explanations and an appropriate operator handoff, not forbidden mutation or credential links. Existing servers lead to their current actions; provisioning, stopped, failed and retired servers receive accurate next steps. Workforce is explicitly coming soon.

Navigation groups distinguish Platform, Products and Workspace, use icons and active-page states, and link to real supported destinations. A getting-started destination remains available after first use. Workspace selection, creation, settings, reports, configuration and sensitive handoff/invitation pages retain the dashboard frame; sensitive documents use a static equivalent with native mobile navigation and no credential hydration.

Normal browser zoom is preserved. Tighten oversized padding and headings rather than applying CSS zoom or reducing the browser scale. Consent keeps readable text and touch targets, wraps long application names/scopes/URLs, and lets expanded details scroll naturally. Cancellation remains native denial and does not require delegation fields.

The platform sidebar includes an SSR workspace selector with current selection, role-aware choices, bounded pagination fallback and full navigation on switching to discard prior workspace state.

The public landing reflects validated platform session status: signed-out users see Sign in, signed-in users see Open console. Public hydration receives only the session-status boolean, not workspace data. Mobile dashboard content must scroll within one viewport, and production SSR stylesheet links must resolve to CSS.

Dashboard sign-out uses an accessible confirmation modal and native POST. Direct/no-JavaScript sign-out retains a themed native fallback, with Cancel and no GET mutation.

Native platform error responses use a static themed status document with safe,
fixed copy, stylesheet and favicon. Consent denial is a cancellation state rather
than an outage. It clears the pending browser binding without exchanging tokens
or changing an existing platform session. Callback input is not reflected.

Explicit platform authentication requests include `prompt=login`. Customer Identity
accepts only that supported prompt value and forwards it to its hosted entry point,
which clears only the current directory browser cookie before showing login options.
This is a browser login UX policy, not global provider logout or an auth_time/max_age
assurance. Other relying parties retain the existing SSO behavior when prompt is absent.
Product error responses apply appearance and mount rewriting after both success and
failure handling, preventing default light/emerald error pages.
