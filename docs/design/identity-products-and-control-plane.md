> Historical Realm references below describe retired applications. For maintained setup, use the root README and current app guides; paths to retired apps are records, not runnable instructions.

# Identity products and the Auth360 control plane

Status: proposed design, captured from product discussion. This document does
not change accepted OpenSpec behavior or authorize implementation. Detailed
changes require reviewed OpenSpec proposals before implementation.

Scope of this work: documentation only. Existing application code, directories,
configuration, and deployment files remain unchanged. All layouts below describe
the proposed future structure, not instructions to move or rename current code.

## Objective

Provide two independently deployable identity products: customer identity and
workforce identity. Both reuse an authentication core and run as Docker
applications on customer infrastructure. The Auth360 API and UI provide a
platform where individuals and organizations can sign up, create deployments,
and manage their lifecycle. Auth360 itself uses a dedicated deployment of the
customer identity product to authenticate its platform users.

Workforce management here means employee identity, provisioning, offboarding,
and application access. HR functions such as payroll and attendance are outside
this design. Customer management means application customer identity and access,
not a CRM.

## Product boundaries

| Component | Responsibility |
| --- | --- |
| Shared authentication core | Reusable identity primitives, credential verification, sessions, OAuth/OIDC, token issuance, and authorization mechanisms |
| Customer backend | Customer registration, recovery, application identities, external login, and customer organization membership |
| Workforce backend | Employee directories, enterprise login, provisioning/offboarding, and workforce application access |
| Auth360 API and UI | Platform workspaces, memberships, deployment provisioning, lifecycle management, and management permissions |

These responsibilities describe the target design, not an inventory of features
already implemented. Shared code does not imply shared identities or storage.

The proposed initial core is a shared Rust library under `packages/identity-core`,
organized into reusable crates included in each backend binary. It is not a
mandatory third network service. Someone deploying
only one product should not need to operate the other product or the Auth360
platform. Product-specific policy and workflows stay outside the common core.

```text
                  Shared authentication core
                      (reusable code)
                            |
                 +----------+----------+
                 |                     |
          Customer backend      Workforce backend
          + owned database      + owned database
                 ^                     ^
                 | management APIs     |
                 +----------+----------+
                            |
                    Auth360 API + UI
                       control plane
```

## Separate product and platform interfaces

The target architecture has three separate API/UI pairs. Each UI is its own
application with an independent build and deployment, not a mode or route group
inside one shared console.

| Product | Backend/API | UI | Responsibility |
| --- | --- | --- | --- |
| Customer identity | `apps/customer-backend` | `apps/customer-web` | Customer identity administration and customer-facing authentication experiences |
| Workforce identity | `apps/workforce-backend` | `apps/workforce-web` | Employee identity administration and workforce authentication experiences |
| Auth360 platform | `apps/auth360-api-old` | `apps/auth360-web-old` | Platform signup/login integration, workspace ownership, provisioning, and deployment lifecycle management |

The Auth360 platform retains its own API and UI as distinct applications. Its UI
uses the platform API for workspace and deployment operations; authentication
redirects to Auth360's dedicated customer identity deployment. The customer and
workforce UIs use their respective backend APIs and must be usable in self-hosted
installations without the Auth360 platform. Platform navigation may link to a
product console, but does not make it part of the platform UI process.

Each product UI may present both administrative screens and hosted login flows,
but their sessions, routes, and authorization boundaries remain distinct.
Employee/customer login never implicitly authorizes identity administration.
The detailed hosted-form routing and origin arrangement will be specified before
implementation, preserving server-only credential handling and non-hydrated
sensitive forms.

All three web applications retain TanStack Start SSR and a thin server-only BFF.
They do not connect directly to databases, and domain authorization remains in
their respective APIs. Each application owns its sessions, runtime configuration,
API contracts, and request-scoped state. Cross-application sign-in uses explicit
protocol integration, not shared session cookies or browser credential storage.

Reusable presentation components and theme primitives may live in a separate
frontend package under `packages/` when needed. Such reuse must not couple
product routing, permissions, or release/deployment lifecycles. The shared Rust
library remains separate from browser-consumable packages.

## Clean architecture in Rust

The customer backend, workforce backend, and Auth360 control-plane API will use
clean architecture in a Rust Cargo workspace. Dependencies point toward domain
rules and application use cases. HTTP, PostgreSQL, cryptographic providers, and
deployment infrastructure are replaceable adapters around those rules.

### Layers and dependency rules

| Layer | Owns | Allowed dependencies |
| --- | --- | --- |
| Domain | Entities, typed identifiers, invariants, policy decisions, domain errors | Small framework-independent libraries and explicitly shared domain primitives |
| Application | Use cases, commands/results, authorization orchestration, transaction requirements, outbound port traits | Its domain and appropriate shared core domain/application contracts |
| Adapters | Axum handlers, transport DTOs/OpenAPI, SQLx persistence, identity-provider clients, signing/key storage, infrastructure provisioning | Application and domain contracts plus required infrastructure libraries |
| Composition root | Configuration, concrete adapter construction, routing, worker startup, dependency injection | The layers needed to assemble one executable |

```text
                Executable / composition root
                      |             |
                      v             v
                 HTTP adapter   PostgreSQL / other adapters
                      |             |
                      +------+------+ 
                             |
                             v
                     Application use cases
                             |
                             v
                         Domain rules
```

Arrows represent source dependencies. At runtime a use case calls an outbound
port, and the injected adapter implements that port. Domain and application code
must not import Axum, SQLx, database row types, HTTP response types, or cloud SDKs.
The domain does not depend on an async runtime. Runtime-specific execution and
I/O stay outside the domain; async application ports may be used where needed.

Define outbound traits next to the application use cases that need them.
Examples include identity persistence, password verification, signing, clocks,
notifications, and deployment provisioning. Prefer narrowly scoped domain
operations over a generic CRUD repository for every table. Use constructors and
Rust traits for dependency injection; a dependency injection framework is not
required. Choose generics or trait objects per boundary rather than imposing one
dispatch mechanism throughout the workspace.

HTTP handlers validate transport shape, resolve the authenticated caller, invoke
use cases, and map results to responses. Use cases enforce authorization and
business rules for every entry point, including workers and administrative
commands. Domain errors and application results remain independent of HTTP
status codes and OpenAPI annotations. Transport DTOs map explicitly to these
types, preserving an API-owned generated contract boundary.

### Shared core and product modules

Shared functionality between `customer-backend` and `workforce-backend` belongs
in the shared library at `packages/identity-core`. Its domain, application, and
adapter crates preserve clean architecture dependency boundaries. Product-only
code stays with the owning application. The proposed layout is:

```text
packages/
  identity-core/
    domain/                  # Shared types, invariants, and policies
    application/             # Shared use cases and outbound ports
    adapters/                # Reusable infrastructure implementations
  api-client/                # API-owned generated TypeScript contracts
apps/
  customer-backend/
    domain/
    application/
    adapters/
    server/                  # Executable and composition root
  customer-web/              # Separate customer identity UI / server-only BFF
  workforce-backend/
    domain/
    application/
    adapters/
    server/
  workforce-web/             # Separate workforce identity UI / server-only BFF
  auth360-api-old/               # Auth360 platform API
  auth360-web/               # Auth360 platform UI / server-only BFF
```

These are proposed boundaries, not immediate rename instructions. Adapters can
be split by technology when build isolation or ownership warrants it; each
module does not need its own crate. Cargo dependency boundaries should enforce
the important inward dependency rules without creating unnecessary packages.
The shared library crates are members of the root Cargo workspace and are
consumed through explicit Cargo dependencies. Their placement under `packages/`
does not make them frontend dependencies. The Auth360 API follows the same
domain/application/adapter separation for its platform-specific code.

The identity core contains mechanisms and policies genuinely shared by both
products. Customer and workforce modules own their respective workflows and
depend on the core, not on each other. The core must not import either product
or the platform. Shared adapter code may implement reusable infrastructure, but
each executable supplies its own configuration, keys, database credentials, and
product-specific persistence. A common crate must not become a shared mutable
identity store or an all-purpose collection of product dependencies.

Both backend applications consume the same shared library implementation rather
than copying authentication logic. Shared domain/application crates must not
depend on the shared adapter crate; executable composition roots select and
configure adapters. Product-specific schemas, migrations, workflows, and
configuration stay with their owner unless a reviewed extraction establishes
that they are genuinely common. The shared library's README should document its
public boundaries and consumers when implemented, and `packages/README.md`
should then list it alongside the generated API client.

Platform use cases manage workspaces and deployments through ports. Their
adapters call identity-management APIs or infrastructure providers; platform
code must not import a product's persistence implementation to bypass its API.
Federation likewise remains a protocol integration between independent
deployments rather than an in-process identity lookup.

### Transactions and security invariants

Application contracts must express atomic operations spanning authorization,
mutation, and audit. Adapters must not commit each repository call independently
when a use case requires one transaction. Use an application-owned transactional
port or unit-of-work contract with domain operations; keep SQLx transaction
types inside the PostgreSQL adapter.

The PostgreSQL implementation must check current authorization revisions and
commit the mutation and audit event in the same transaction. Realm/workspace
scope must be explicit in port inputs and enforced in queries and database
constraints. Typed identifiers help prevent accidental mixing but do not replace
authorization or composite foreign keys. Refresh rotation and replay detection
must likewise preserve their atomicity under concurrent requests.

External infrastructure calls cannot participate in a PostgreSQL transaction.
Provisioning should persist desired state and durable job intent atomically,
then perform external work with idempotency and reconciliation. Do not hold a
database transaction open across a cloud provisioning request. Use an outbox
where reliable post-commit delivery is needed.

### Verification and incremental adoption

Test domain invariants without a database or HTTP server. Test use cases through
ports for authorization, failure handling, and orchestration. Test PostgreSQL
adapters against real PostgreSQL for isolation, constraints, transaction/audit
atomicity, and concurrency; fake repositories cannot establish those properties.
Keep HTTP contract and end-to-end tests for externally observable behavior.
Check Cargo dependency direction to prevent infrastructure imports from leaking
back into inner layers.

Adopt the structure one vertical slice at a time: isolate domain rules, introduce
application ports/use cases, move the existing SQL into an adapter, and wire the
existing route through the use case. Preserve contracts and behavior while
extracting the shared core before splitting deployment ownership. Exact crate
names, async trait signatures, and transaction-port shape belong in the reviewed
implementation design.

## Detailed component ownership by folder

This inventory describes proposed responsibilities and future capabilities, not
features already implemented or a commitment to include every capability in the
first release. Folder names identify architectural boundaries; the implementation
proposal will determine which boundaries are separate crates and which are Rust
modules. A crate will use normal Cargo structure (`Cargo.toml`, `src/`, and tests).

### Shared library: `packages/identity-core/`

| Folder | Application components | Boundary |
| --- | --- | --- |
| `domain/` | Identity and credential identifiers; session states; token-family lifecycle rules; shared authorization values and policy evaluation; verification/recovery state; domain errors | Describes valid states and decisions without database queries, HTTP requests, or cryptographic provider calls |
| `application/` | Shared credential authentication, session creation/revocation, refresh rotation and replay handling, verification/recovery orchestration, and common OAuth/OIDC use cases; outbound port traits | Coordinates shared behavior using domain rules and ports; does not choose PostgreSQL, a mail service, or a key provider |
| `adapters/` | Password hashing/verifying implementations, token signing and verification implementations, key-storage integrations, notification delivery, and persistence implementations where schema and semantics are genuinely shared | Implements ports using concrete libraries; receives configuration and resources from each backend's composition root |

An invariant is a rule that must always hold, such as a revoked session being
ineligible to authorize access. A policy determines a decision, such as whether
the configured authentication requirements have been satisfied. Domain rules
describe these constraints; application use cases enforce them in a workflow;
adapters implement the required I/O and cryptographic operations.

Example application ports include an identity store, session transaction store,
password verifier, token signer, clock, and notification sender. Their exact
signatures must reflect use-case atomicity and isolation requirements. A shared
password-authentication workflow can be reused while customer registration
eligibility and employee admission policies remain product-owned.

The shared library has no `server/`: it is compiled into the backend products,
not launched as a separate service. It owns neither a global database connection
nor a singleton pool of users, sessions, or keys. Shared persistence code is
appropriate only where both consumers intentionally use the same persistence
contract; otherwise each product implements the shared port independently.

### Customer backend: `apps/customer-backend/`

| Folder | Application components |
| --- | --- |
| `domain/` | Customer profiles and lifecycle states; application organizations and memberships; registration eligibility; invitation and account-linking policies; customer-specific access rules |
| `application/` | Register and manage customers; invite or remove application-organization members; configure application login; link external identities; coordinate customer recovery and verification through shared core use cases; manage customer sessions and access |
| `adapters/` | Axum customer and administration endpoints; request/response DTOs and OpenAPI annotations; customer SQLx queries and row mappings; external identity-provider clients; concrete implementations of product-specific ports |
| `server/` | Executable entry point; validated configuration; database pools; construction of shared and product-specific services; route and middleware assembly; health/readiness wiring; worker startup and shutdown |

The customer backend owns its database schema and migrations. Migration assets
may remain in a backend-level `migrations/` directory; the PostgreSQL adapter
owns their persistence semantics and startup wiring determines how they run.
Migration files do not belong in the domain or application layer.

Customer organizations represent groups inside a relying application. They are
not Auth360 platform workspaces. Customer login and customer identity
administration must remain separate authorization contexts even when their
endpoints are served by the same binary.

### Workforce backend: `apps/workforce-backend/`

| Folder | Application components |
| --- | --- |
| `domain/` | Employee identities and lifecycle states; groups and memberships; application assignments; workforce access policies; provisioning and offboarding rules |
| `application/` | Invite/provision employees; manage groups; assign/revoke application access; suspend and offboard employees; coordinate session revocation; configure enterprise login and provisioning workflows |
| `adapters/` | Axum workforce and administration endpoints; transport DTOs and OpenAPI annotations; workforce SQLx queries and row mappings; enterprise identity-provider clients; SCIM protocol handlers mapped to provisioning use cases |
| `server/` | Executable entry point; validated configuration; database pools; shared-core and workforce-service construction; route and middleware assembly; health/readiness wiring; provisioning-worker startup and shutdown |

SCIM parsing, protocol errors, and transport authentication belong in adapters;
the provisioning decision and employee lifecycle transition belong in application
and domain code. Workforce migrations are owned by this backend. Workforce
credentials and sessions remain separate from customer credentials and sessions,
including when the products use identical shared-library implementations.

### Platform API: `apps/auth360-api-old/`

The following is a proposed future internal structure for the existing API path;
this document does not move or modify its current modules.

| Folder | Application components |
| --- | --- |
| `domain/` | Workspaces; platform memberships and management roles; deployment ownership; desired/observed deployment state; allowed lifecycle transitions |
| `application/` | Create workspaces; invite/manage administrators; map trusted login identities to platform principals; authorize deployment operations; request creation/upgrades/deletion; reconcile provisioning state |
| `adapters/` | Platform HTTP endpoints and OpenAPI contracts; PostgreSQL persistence; trusted issuer/token-validation integrations; backend management API clients; cloud-provider or customer-agent clients; durable provisioning-job transport |
| `server/` | Platform configuration; database and client construction; dependency injection; HTTP route assembly; provisioning/reconciliation worker startup; health/readiness and shutdown wiring |

The platform's application layer defines the provisioning and management ports.
Adapters implement them for the chosen hosting environment. The platform must
not directly query customer or workforce identity tables or reuse their
persistence implementations to bypass their management APIs.

The web BFF owns browser-facing OIDC redirects, callbacks, and its local session
handling. The platform API owns validation of the authentication presented to
its endpoints and the platform-principal/permission decision. These are distinct
responsibilities whose exact credential exchange remains an implementation
design decision.

### Rust `server/` versus HTTP adapters

`server/` is the composition root: it starts the process and selects concrete
implementations. An HTTP adapter handles individual requests. Startup should
not contain registration, offboarding, or authorization business rules.

For example, the server constructs a PostgreSQL identity-store adapter and a
password-verifier adapter, supplies them to an authentication use case, and
mounts an HTTP login handler that calls that use case. At request time:

```text
HTTP adapter: parse request and establish request context
    |
    v
Application: coordinate authentication
    +--> Domain: evaluate account and authentication rules
    +--> Outbound ports: load identity, verify password, persist session/audit
              |
              v
         Injected adapters perform I/O
    |
    v
HTTP adapter: map result to response
```

Authorization and audit checks remain in the use-case path so invoking the same
operation from a worker or administrative command cannot bypass them. Adapter
methods participate in the transaction boundary defined earlier in this design;
the illustration does not imply independent commits for each step.

### Three independent web applications

Each UI uses this proposed structure:

```text
apps/customer-web/           # Customer identity console and hosted pages
apps/workforce-web/          # Workforce identity console and hosted pages
apps/auth360-web-old/            # Platform workspace and deployment console
  src/
    routes/                 # Thin page routes and navigation entry points
    features/               # Product screens, forms, and UI workflows
    server/                 # Server-only BFF, sessions, API calls, configuration
    components/             # Application-specific presentation components
    lib/                    # Non-secret UI utilities and request-scoped setup
    styles/                 # Application theme composition
```

The `src/` structure applies separately to all three applications. UI `server/`
means server-only BFF code, not the Rust composition root. It does not own
business authorization or query identity databases. Sensitive authentication
forms remain non-hydrated, and credentials/session handles must not enter
client-side router or query state.

| UI | Feature components | Server-only responsibilities |
| --- | --- | --- |
| Customer | Customer directory and detail screens; application organizations and invitations; application/client configuration; external login configuration; session management; hosted signup, login, recovery, verification, and consent presentation | Calls customer backend APIs; maintains appropriate console session boundaries; handles native sensitive form submissions using the agreed origin/routing contract |
| Workforce | Employee directory and detail screens; groups; application assignments; enterprise login/provisioning configuration; suspension/offboarding workflows; hosted employee authentication presentation | Calls workforce backend APIs; maintains appropriate console session boundaries; handles native sensitive form submissions using the agreed origin/routing contract |
| Auth360 platform | Workspace creation/switching; members and roles; deployment creation, status, upgrades, and connection settings; links to product consoles | Integrates login with Auth360's dedicated customer deployment; maintains platform browser sessions; calls platform APIs and returns safe SSR projections |

Each UI's `routes/` should resolve context and delegate rendering to `features/`.
Forms use the existing shadcn Field, TanStack Form, and Zod conventions where
interactive hydration is appropriate. Query keys include the applicable
workspace/Realm/identity context, and switching context clears or unmounts old
content. These presentation practices do not replace backend access checks.

### Shared frontend components and generated contracts

`packages/ui/` is the proposed home for reusable controls, Field presentation,
theme primitives, copy controls, and other product-independent components when
extraction is warranted. It must not own product routes, global authentication
state, API credentials, or workspace-specific policies. Each UI configures and
builds independently even when it consumes this package.

`packages/api-client/` currently contains API-owned OpenAPI and generated
TypeScript declarations. In the target design, generated customer, workforce,
and platform contracts must have separate entry points or packages so each UI
consumes the appropriate API surface. Exact package names remain to be chosen;
this document does not rename the existing package. Contracts are generated from
the owning API's transport definitions rather than copied from Rust domain
entities or maintained as independent handwritten schemas.

### Placement checklist

- A rule that remains meaningful without HTTP or storage belongs in `domain/`.
- An operation coordinating authorization, rules, and side effects belongs in
  `application/`, with required external capabilities expressed as ports.
- SQL, HTTP transport, provider SDK calls, and cryptographic library integrations
  belong in `adapters/`.
- Selecting implementations, loading runtime configuration, and starting/stopping
  the Rust process belong in `server/`.
- Reuse across both identity products belongs under `packages/identity-core/`
  only when its meaning and security contract are actually shared.
- Screens and browser interaction belong in the owning web application; reusable
  presentation belongs in `packages/ui/` and secrets stay server-only.

## People, ownership, and access

Ownership of an application and permission to sign into it are separate
decisions. A human may use multiple identities; this design does not introduce a
global person record that merges identities across products or deployments.

| Concept | Meaning |
| --- | --- |
| Identity | An account within an identity backend and its isolation scope |
| Platform principal | A management identity mapped explicitly from a trusted login identity |
| Workspace | Owns platform deployments, application configuration, settings, and future billing relationships |
| Workspace membership | Binds a platform principal to management permissions within a workspace |
| Application | A relying application with configured login sources and access policies |
| Deployment | A running customer or workforce backend, including its configuration and owned persistence |
| Application organization | A group of users inside a customer's application, independent of platform workspace ownership |

### Solo founders and organizations

A new solo founder receives a personal workspace and can create deployments
without first creating a separate legal organization. The workspace uses the
same ownership model as a team workspace. Inviting teammates should not require
moving applications, changing identity issuers, or recreating the founder's
account. A platform principal may belong to multiple workspaces.

An organization uses a workspace with multiple members and management roles.
Being an organization customer does not require using workforce authentication
to sign into Auth360. Both solo founders and organization administrators can
authenticate through Auth360's customer backend.

The exact mapping between workspaces and the existing Tenant model remains an
implementation design decision. Introducing a second overlapping ownership
hierarchy should be avoided unless a concrete requirement justifies it.

### Three distinct authorization decisions

| Decision | Example |
| --- | --- |
| Platform administration | May create or upgrade an organization's deployments |
| Identity administration | May invite employees or configure identity policies |
| Application access | May use the organization's inventory application |

These decisions can be exposed through a coordinated console, but they require
explicit permissions. Application users do not need Auth360 workspace membership
merely to use an application. An Auth360 administrator does not automatically
receive a workforce or customer application identity.

## Application login patterns

### Customer application

A public product uses a customer backend. Its users register and authenticate
there. The application enforces its own domain permissions using validated
identity and the relevant access policies.

### Internal employee application

An organization deploys a workforce backend and registers its internal
application as a client. Employees authenticate through that backend and receive
access according to application assignments and policies. They do not need
platform management accounts unless they also administer Auth360 resources.

### Application serving customers and employees

The proposed default is explicit federation: the application's customer backend
trusts the organization's workforce backend as an upstream identity provider.
The application receives tokens from its customer backend, giving it one issuer
to validate for this integration.

```text
Customer ---- direct login --------+
                                   |
                                   v
                            Customer backend ---> Application
                                   ^
                                   |
Employee ---> Workforce backend ---+
              trusted federation
```

The customer backend owns a local application identity linked to the upstream
issuer and subject. The workforce backend retains ownership of employee
credentials and workforce sessions. Federation does not merge identity stores,
and successful upstream authentication alone does not grant application access.

Trust configuration must identify the allowed upstream issuer and the target
application/Realm scope. Linking must be explicit and must not rely on matching
email addresses. Tokens and sessions must retain enough provenance to enforce
the applicable policy without exposing credentials or upstream session handles.

Employee suspension must prevent new authorized access. Existing downstream
sessions, refresh tokens, and access tokens require a defined revocation or
expiry policy; upstream logout alone is not a complete offboarding mechanism.
The delivery mechanism and maximum revocation delay remain open decisions.

## Auth360 authenticates through its own customer product

Auth360 operates a dedicated production deployment of the same customer backend
product offered to customers. It handles platform signup, login, recovery, and
identity issuance. It is isolated from deployments created by platform users.

The Auth360 UI/server participates as an OIDC client. The API accepts only its
explicitly configured authentication mechanism, validates the relevant issuer,
audience, signature, and expiry, and resolves a platform principal through a
trusted issuer-and-subject mapping. The implementation proposal must specify
the browser session and API credential boundary; this design does not require
exposing backend tokens to browser JavaScript.

The Auth360 API continues to own workspace memberships, management permissions,
and deployment records. A valid identity does not by itself grant those
permissions. No identity database joins or email-based automatic account merges
are part of this integration.

Bootstrap the dedicated customer backend before enabling platform login. Provide
an independently operable recovery path for its configuration, signing keys,
and administrator access so recovery does not require a functioning Auth360
login. Any recovery authority must be scoped and audited. Platform provisioning
must not be a prerequisite for starting this foundational deployment.

## Deployment and provisioning

Each product backend and UI has its own versioned Docker image, configuration
contract, and health/readiness checks. Each product has a Compose example that
runs its backend, UI, and required persistence together; API-only consumers may
run the backend without the administration UI. Backends own migrations. The
Auth360 platform API and UI also remain separate deployables. Running one
identity product does not require the other or the platform. Separate databases and database
credentials are the proposed default; sharing a PostgreSQL server must not
introduce cross-product reads or shared identity tables.

Users can run the images directly on their infrastructure. The platform adds a
guided provisioning and management experience. Whether platform-triggered
deployment initially targets Auth360-operated infrastructure, customer
infrastructure, or both is unresolved.

A platform deployment record includes its owning workspace, product type,
hosting destination, endpoint, installed and desired versions, lifecycle status,
and references to credentials held in appropriate secret storage. Deployment
ownership does not make customer credentials visible to the platform.

Provisioning runs as an asynchronous job, separate from the browser request.
Proposed states include requested, provisioning, ready, upgrading, failed, and
deleting. Jobs need idempotency, retries, progress reporting, and reconciliation
between desired and observed state. Partial failure must be visible and
recoverable without accidentally creating duplicate infrastructure.

For customer infrastructure, the provisioning design must choose scoped cloud
access, a customer-installed agent, or another explicit deployment mechanism.
Management connections must authenticate and authorize each action. Database
access is not a management integration mechanism.

Running backends must continue authenticating users when the control plane is
unavailable, subject to their own dependencies. Provisioning and upgrades may be
unavailable during that outage. Each backend owns its runtime configuration,
keys, sessions, and local policy needed for normal operation.

Deletion, backups, restoration, upgrades, and data retention need explicit
contracts before platform provisioning is implemented. Removing a platform
connection must not implicitly erase a customer's identity database.

## Relationship to the existing architecture

The repository's existing management/Realm identity separation remains a trust
boundary. Workforce/customer is a product distinction, not a renaming of those
two identity planes. Both products need administration while preserving the
separation between administrators and application users.

The current API places queries in owning modules without a repository layer.
The proposed clean architecture deliberately evolves that arrangement into
application ports and infrastructure adapters. It requires an explicit OpenSpec
architecture change and corresponding updates to architecture/contributor
guidance; the proposal does not describe the current implementation.

Standalone/managed is currently a deployment-mode distinction. Product choice
must be modeled separately; compatibility and the future mode matrix require an
explicit migration proposal. Existing Realm isolation, authorization resolution,
and transactional audit guarantees must be preserved during core extraction.

The existing web console remains unchanged by this design-document update.
The proposed three UIs retain SSR and server-only credential boundaries.
Management contracts remain explicit API boundaries. Existing shared database
migrations are forward-only; this document does not authorize rewriting them.

Pending OpenSpec changes for enterprise SSO, SCIM provisioning, access reviews,
passkeys/MFA, external providers, connections, and application organizations need
reconciliation with these product boundaries before implementation proceeds.

## Delivery sequence

1. Confirm ownership vocabulary, hosting destinations, product boundaries, and
   the relationship to existing Tenants, Realms, and deployment modes.
2. Create reviewed OpenSpec changes for clean architecture, core extraction, and
   product contracts, including dependency rules, transaction ports,
   compatibility, data ownership, and migration requirements.
3. Introduce domain/application boundaries and adapters incrementally, then
   extract reusable authentication code while preserving existing behavior and
   isolation guarantees.
4. Deliver separate customer backend/UI and workforce backend/UI applications
   and images with focused deployment documentation and product-specific
   capability inventories. Keep the Auth360 platform API/UI pair distinct.
5. Bootstrap Auth360's dedicated customer deployment and integrate platform
   authentication with explicit management-principal mapping and recovery.
6. Add workspace-owned asynchronous provisioning and lifecycle management for
   the selected hosting destination.
7. Add mixed-audience federation with tested assignment, linking, suspension,
   and downstream session/token lifecycle behavior.

Validation plans should cover solo-to-team ownership, workspace isolation,
employee application access without management access, forbidden cross-plane
access, operation during control-plane outages, provisioning retries, and
bootstrap/recovery without circular dependencies.

## Open decisions

- Which hosting destination is supported first, and how is customer
  infrastructure connected?
- Does a workspace map directly to an existing Tenant, and how are existing
  standalone installations represented?
- How many Realms may each product deployment host, and what isolation guarantees
  apply within a deployment?
- Which capabilities are required for each product's first release?
- What is the precise platform browser session/API authentication contract?
- What mechanism and maximum delay apply to federated employee revocation?
- How are infrastructure ownership transfer, backups, data retention, deletion,
  and upgrades handled?

## Related documentation

- [Identity core detailed design](identity-core.md)
- [Current architecture](../architecture.md)
- [Deployment](../deployment.md)
- [Management authorization](../management-authorization.md)
- [Federated authentication](../federated-authentication.md)
- [Accepted specifications](../../openspec/specs)
- [Active proposals](../../openspec/changes)

## Customer UI implementation

The first independent product UI is implemented in `apps/customer-identity-ui`. It
combines product-administrator screens and directory-local customer self-service
with native hosted authentication, while keeping their cookies and authority
separate. It talks to `customer-identity-api` through a server-only generated client.
It is an independent non-root Docker service in the optional `customer-ui` profile
of `infra/customer/compose.yml`; API-only deployment remains available.
See the [UI guide](../../apps/customer-identity-ui/README.md) for configuration,
email/provider callback paths, observability, rollout and rollback. The Auth360
platform UI/API and future workforce UI/API remain separate product deployables.

### Reusable customer management presentation

The customer UI now composes `packages/identity-core-ui` (visual primitives and themes)
and `packages/customer-identity-console` (safe administrator view models and workflows).
The app supplies server-only authentication, CSRF, API calls and host routes. Future
platform customers administer deployments through explicit ownership/delegation grants;
shared screens or matching emails do not establish those grants. The current change does
not implement platform provisioning, billing or session exchange.
