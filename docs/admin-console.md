# Auth360 Admin Console

The admin console is a Rust/Dioxus backend-for-frontend (BFF) for the Auth360
control plane. The browser calls typed Dioxus server functions; only the UI
server calls the Axum management API. The browser never connects to PostgreSQL,
receives a management credential, or evaluates authorization policy.

## Current readiness

The console exposes only the implemented authorization-kernel capabilities:

| Capability | Management API | Console surface |
| --- | --- | --- |
| Realm management | point operations plus `GET /v1/realms` | list, create, revision-safe configuration, and safe detail |
| OAuth Clients | point operations plus realm collection | paginated list, detail tabs, exact redirects, allowed scopes, and one-time credentials |
| Resource Servers and scopes | point operations plus realm collection | list/detail, create/update, owned scopes, and client assignments |
| Signing keys | lifecycle mutations plus safe list/get | public metadata, staged generation, activation, and retirement |
| Security audit | append-only writes plus bounded list/get query | URL-filtered newest-first log and immutable event detail |
| Workspace Users | revision-safe Workspace User, membership, role, and lifecycle administration | filtered collection, backed User detail with Account-safe security metadata, Realm subjects, assignments, and Activity |
| Workspace Groups | Group directory, membership, and Client Group assignments | Group list, detail with membership, and per-Client access showing both grant paths |
| Resource sets and roles | resource-set CRUD, resolution, role catalog, custom roles | resource-set list, single-binding creation, and a resolved-membership preview that names what a set currently covers |
| Account authentication and sessions | Account sign-in plus revocable Account sessions and Workspace selection | one sign-in surface behind the opaque HttpOnly BFF handle, with Workspace switching |
| OAuth metadata and JWKS | public discovery endpoints | trusted JSON inspection |

Console sign-in is Account password authentication over the BFF, with
permission-aware navigation and mutation presentation. OAuth token issuance
(there is no `/authorize` or `/token`), authorization decisions, Policies,
Agents, Agent Instances, Workloads, Delegations, Approvals, connections, MCP
tools, and global search remain unavailable.

## Capability discovery

`GET /v1/capabilities` requires an authenticated management context but no
particular permission, and returns an explicit `v1` manifest. Unknown capability
enum values fail deserialization so version skew cannot silently broaden
behavior. Capability presence describes backend readiness; it is not a
permission.

The manifest lists seven always-present capabilities plus eight more when
`AUTH360_UNIFIED_IDENTITY_ENABLED` is set. Note that Workspace Groups and
resource sets have console surfaces and routes but no capability enum entry, so
the manifest currently understates what the API serves.

## Collection query contract

Realm-owned collections use opaque cursor pagination with `limit` from 1 through
100 (default 25). Cursors must be treated as opaque and are specific to the
collection's deterministic order.

| Endpoint | Order | Filters |
| --- | --- | --- |
| `GET /v1/realms` | `(created_at, id)` ascending | `search`, `status` |
| `GET /v1/realms/{realm}/clients` | `(created_at, id)` ascending | `search`, `status` |
| `GET /v1/realms/{realm}/resource-servers` | `(created_at, id)` ascending | `search`, `status` |
| `GET /v1/realms/{realm}/clients/{client}/allowed-scopes` | `(created_at, scope_id)` ascending | none |
| `GET /v1/realms/{realm}/signing-keys` | `(created_at, id)` ascending | lifecycle `status` |
| `GET /v1/realms/{realm}/audit-events` | `(occurred_at, id)` descending | exact `event_type`, `object_type`, `object_id`, `outcome`, `request_id`, `trace_id`; RFC 3339 `from`/`until` |

Workspace-owned collections do not use this contract.
`GET /v1/workspaces/{workspace}/users` takes `search`, `status`, and a `limit`
clamped to 1–100, but has no cursor. `GET /v1/workspaces/{workspace}/groups`,
the resource-set list, and the role catalog are unpaginated and unfiltered —
they return every row in the Workspace ordered by `(created_at, id)`. These will
need the cursor contract before a Workspace can hold an unbounded number of
Groups or sets.

Workspace-owned collections are keyed by the Workspace selected on the calling
session; a Workspace ID other than the selected one is a non-disclosing
not-found. Realm-owned endpoints always apply the realm predicate, and a
foreign-realm ID is not returned. Audit results contain only fields already
stored by the immutable kernel schema. Signing-key responses contain
`public_jwk` and lifecycle metadata, never encrypted private material.

The permission required by each endpoint is documented in
[`management-authorization.md`](management-authorization.md).

## Console sign-in

Sign-in is Account password authentication, not an OAuth flow. The browser
posts credentials to a typed server function; the UI server calls
`POST /account/authenticate` and receives an opaque `acs.` session handle, which
it stores in a bounded `HttpOnly`, `SameSite=Lax` cookie (`Secure` on HTTPS).
The handle never reaches browser JavaScript.

Every protected SSR render and typed server function forwards that handle to the
API, which resolves it against the verifier-only `account_sessions` record and
re-reads the caller's permissions from current database state. API
authorization remains authoritative even when the UI hides an unavailable
mutation.

UI configuration is:

```text
AUTH360_UI_ACCESS_MODE=account
API_URL=https://auth360-api.internal
AUTH360_UI_SECURE_COOKIES=true
```

`AUTH360_UI_ACCESS_MODE` accepts only `account`; any other value fails closed.
Because session state is in shared PostgreSQL, UI and API replicas can restart
or load-balance without sticky sessions or UI-process token memory. API replicas
must share `AUTH360_ACCOUNT_SESSION_KEY`.

## Typed route map

The public product entry is separate from the protected console shell, while the
implemented management route surface preserves the Realm ID in every realm-owned
URL:

```text
/                                      public landing page
/signup                                public customer signup
/signup/verify                         one-time email verification handoff
/console                               platform console dashboard
/onboarding                            protected first-Realm guidance
/realms
/resource-sets                         Workspace resource sets and roles
/groups                                Workspace Groups
/groups/:group_id
/users                                 Workspace Users
/users/:workspace_user_id
/realms/:realm_id
/realms/:realm_id/clients?search=&status=&cursor=
/realms/:realm_id/clients/:client_id
/realms/:realm_id/resources
/realms/:realm_id/resources/:resource_id
/realms/:realm_id/security/keys
/realms/:realm_id/audit?event_type=&object_type=&object_id=&outcome=&request_id=&trace_id=&from=&until=&cursor=
/realms/:realm_id/audit/:audit_event_id
/realms/:realm_id/developer
```

Workspace-owned surfaces — Users, Groups, and resource sets — sit at the top
level rather than under a Realm, because they belong to the Workspace selected
on the session, not to any one Realm.

The landing page does not request account context, capabilities, or Realm data.
Its `Log in` action enters the console sign-in surface; `Sign up` enters the
public signup route, which appears only when the API advertises that
fail-closed capability. Unauthenticated console access offers `Sign in`; an
established Account session offers `Sign out`, which revokes the session
server-side.

Only the listed, typed query keys are accepted and restored. Cursor values are
opaque. Changing realm clears realm-owned data, and a dirty form requires an
explicit discard confirmation before the switch proceeds.

## Operational UI behavior

- Collection pages use bounded server-side queries, semantic tables, stable
  object IDs, URL-backed filters, and opaque cursor navigation.
- Security mutations remain pending until the API confirms success. Structured
  field errors and revision conflicts are rendered from safe API error data;
  request IDs remain visible for troubleshooting.
- Confidential Client secrets exist in browser memory only for their one-time
  creation response and disappear after acknowledgement. Raw views, later
  reads, audit events, and error output contain metadata only.
- Client detail separates overview, OAuth settings, access/security, activity,
  and safe raw data. Activity links to the filtered immutable audit log rather
  than fabricating a Client activity projection.
- Audit explanations are deterministic mappings of structured event types.
  Unknown event types use a neutral fallback and never invoke an LLM.
- Workspace User detail displays Account-safe security metadata, Realm subjects,
  role assignments, and Activity. It never exposes cookie handles, credential
  verifiers, or protocol tokens.
- Group detail lists membership and the Clients the Group grants. Per-Client
  access shows both grant paths separately, because revoking a direct assignment
  does not remove what a Group still confers.
- Choosing a kind-wide (`all`) resource-set binding is stated explicitly in the
  console, because such a set silently widens as Realms, Clients, and Groups are
  created.

## Server configuration

```text
AUTH360_UI_ACCESS_MODE=account
API_URL=http://localhost:3001
```

The UI server holds the session handle and forwards it; it is never an argument
or result of a server function. An unsupported access mode or an unparseable
`API_URL` fails closed. Responses use `no-store`, CSP, framing, MIME-sniffing,
referrer, and permissions-policy headers. Unsafe requests with a cross-site
origin or Fetch Metadata signal are rejected.

Realm creation derives the trusted issuer base from server configuration.
For example, `API_URL=http://localhost:3001` and slug `finsnap-dev` produce the
read-only issuer `http://localhost:3001/realms/finsnap-dev`. Browser Host and
forwarded headers are never used to derive it.

A Realm issuer is a durable public identifier, so it must name an origin relying
parties can resolve. When the UI server reaches the API over a private network —
a Compose service name such as `http://api:3001`, or a cluster-internal Service —
set `AUTH360_PUBLIC_API_URL` to the administrator-facing origin. It defaults to
`API_URL`. The API rejects a non-HTTPS, non-loopback issuer, so leaving a private
hostname in place makes Realm creation fail closed rather than mint an
unresolvable issuer.

## Component tiers

- Official Dioxus Components provide accessible interaction primitives:
  button, badge, input, label, select, dialog, alert dialog, skeleton,
  pagination, tabs, toast, and tooltip.
- Thin Auth360 compositions provide status, loading, empty, error, unavailable,
  copy/raw-data, and security-confirmation presentation.
- Authority traces, delegation chains, graphs, and permission matrices remain
  backend-gated domain visualizations and must always have structured textual
  fallbacks.

## Backend readiness gates

The following console surfaces are not implemented:

| Gate | Required backend capability |
| --- | --- |
| OAuth token issuance | `/authorize` and `/token`, authorization-code and interaction storage, token minting against registered scopes. The tables were dropped in the unified-identity cutover; `openspec/specs/oauth-authorization-code/` still specifies the flow |
| Group management authority | a permission-query path through `workspace_group_members` into `workspace_group_role_assignments`. The table exists and is unread; see [`management-authorization.md`](management-authorization.md) |
| Application sessions | end-user Session records and revocation for a customer's own users; the Realm-owned `user_sessions` table was dropped with the Operator model |
| Remaining identity administration | Service, Workload, and effective-access APIs |
| Authorization administration | Policy revision, Relationship, check/explain, approval-obligation, and stored-decision contracts |
| Agent control plane | Agent Definition/Version/principal, Agent Instance, Workload, Delegation, Approval, termination, and provider-connection contracts |
| Global search | permission-filtered, realm-aware, bounded multi-entity search |

Capability discovery keeps these routes absent or visibly unavailable. The
browser must never fill a missing backend capability by evaluating policy,
inventing authority, or treating hidden controls as enforcement.

## Validation status

Recorded honestly: a check is listed as verified only where it actually ran.

**This evidence predates the unified-identity cutover.** It was recorded against
the Operator console and its OAuth login, both of which have since been removed.
The checks below have not been re-run against the current Account-based console,
so treat the table as history rather than as current assurance. Re-validation
should follow `.agents/skills/validate-fullstack-project/SKILL.md`.

| Check | Status when recorded |
| --- | --- |
| `cargo fmt --all --check`, workspace Clippy, both UI feature Clippy builds | verified |
| PostgreSQL-backed API/shared tests, plus the `test` Compose profile against its isolated database | verified |
| `wasm32-unknown-unknown` build of the `web` feature | verified |
| Every maintained Compose profile (`apps`, `test`, `app_deps`, `full`) | verified |
| API and UI container images built and run together | verified |
| Console journey (realm, Client, exact redirects, one-time credential, Resource/Scope, access grant, key rotation, audit filter, metadata/JWKS) driven through the running UI BFF against the real API and database | verified |
| Secret scanning of tracked files and history; SSR payload, container log, and browser-storage-sink inspection; unauthenticated denial; cross-site mutation rejection; cross-realm non-disclosure | verified |
| Accessibility, static markup: single `h1`, heading order, landmarks, `scope`-bearing table headers, table captions | verified |
| Accessibility, hydrated browser: keyboard-only traversal of every route, focus indicator on every stop, roving tab stops and arrow/Home/End traversal, dialog focus trap and focus return, WCAG AA contrast in light and dark, reduced motion, accessible names from Chrome's accessibility tree | verified |
| Browser-driven end-to-end journey with real clicks and keystrokes, plus live `localStorage`/`sessionStorage`/cookie inspection | verified |

The browser checks are driven over the Chrome DevTools Protocol from a scratchpad
script; no browser-automation dependency is added to the repository. They are not
part of CI, so the behaviours they proved are additionally guarded by unit tests
where a static check is meaningful — notably that a destructive dialog is never
mounted already-open and that a confirm handler never reads back the pending
signal it is about to clear.

## Role composition

Backend roles are composed from explicit permission codes and enforced by the
API. The UI may use returned effective permissions only for presentation. The
complete catalog, the endpoint permission matrix, and the resource-set model are
documented in [`management-authorization.md`](management-authorization.md).

There is deliberately no `is_admin` shortcut. Partially authorized pages must
remain inspectable where read permission exists while unauthorized actions are
absent or disabled for usability and rejected by the backend for security.
