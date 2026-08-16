# Auth360 Admin Console

The admin console is a Rust/Dioxus backend-for-frontend (BFF) for the Auth360
control plane. The browser calls typed Dioxus server functions; only the UI
server calls the Axum management API. The browser never connects to PostgreSQL,
receives the bootstrap bearer, or evaluates authorization policy.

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
| Account authentication and sessions | Account sign-in plus revocable Account sessions and Workspace selection | one sign-in surface behind the opaque HttpOnly BFF handle, with Workspace switching |
| OAuth metadata and JWKS | public discovery endpoints | trusted JSON inspection |

The API and BFF now implement production operator login, exact callback,
API-owned session-vault resolution, permission-aware navigation/mutation
presentation, and CSRF-protected logout. Realm User password authentication and
application Sessions are available when their complete readiness flag is enabled.
General User OAuth/OIDC, authorization decisions, Policies, Agents, Agent Instances, Workloads,
Delegations, Approvals,
connections, MCP tools, and global search remain unavailable.

## Capability discovery

`GET /v1/capabilities` requires control-plane authentication and returns an
explicit `v1` manifest. Unknown capability enum values fail deserialization so
version skew cannot silently broaden behavior. Capability presence describes
backend readiness; it is not an operator permission.

## Collection query contract

All collections use opaque cursor pagination with `limit` from 1 through 100
(default 25). Cursors must be treated as opaque and are specific to the
collection's deterministic order.

| Endpoint | Order | Filters |
| --- | --- | --- |
| `GET /v1/realms` | `(created_at, id)` ascending | `search`, `status` |
| `GET /v1/realms/{realm}/clients` | `(created_at, id)` ascending | `search`, `status` |
| `GET /v1/realms/{realm}/resource-servers` | `(created_at, id)` ascending | `search`, `status` |
| `GET /v1/realms/{realm}/clients/{client}/allowed-scopes` | `(created_at, scope_id)` ascending | none |
| `GET /v1/realms/{realm}/signing-keys` | `(created_at, id)` ascending | lifecycle `status` |
| `GET /v1/realms/{realm}/audit-events` | `(occurred_at, id)` descending | exact `event_type`, `object_type`, `object_id`, `outcome`, `request_id`, `trace_id`; RFC 3339 `from`/`until` |
| `GET /v1/realms/{realm}/users` | `(created_at, id)` ascending | exact normalized `email`, lifecycle `status` |
| `GET /v1/realms/{realm}/users/{user}/sessions` | `(authenticated_at, id)` descending | derived Session `status` |

Realm-owned endpoints always apply the realm predicate. A foreign-realm ID is
not returned. Audit results contain only fields already stored by the immutable
kernel schema. Signing-key responses contain `public_jwk` and lifecycle
metadata, never encrypted private material.

Normal operator access now uses the permission matrix documented in
[`operator-access.md`](operator-access.md). Legacy bootstrap grants the existing
control surface only during an explicit development transition and stops after
irreversible handoff disablement.

## Production operator access

The browser begins at `/auth/start`, signs in through the control Realm's
interaction, and returns to the exact `/auth/callback`. The browser receives
only bounded `HttpOnly`, `SameSite=Lax` session and CSRF cookies (`Secure` on
HTTPS). Pending state and established handles are verifier-backed in PostgreSQL;
PKCE material is short-lived authenticated ciphertext. Every protected SSR
render and typed server function resolves the handle through the API using the
confidential console Client, holds the returned short-lived management token
only for that upstream request, and reloads `OperatorContext` from current
server evidence. API authorization remains authoritative even when the UI hides
an unavailable mutation.

Production UI configuration is:

```text
AUTH360_UI_ACCESS_MODE=operator
API_URL=https://auth360-api.internal
AUTH360_CONSOLE_CLIENT_ID=cli_redacted
AUTH360_CONSOLE_CLIENT_SECRET=<deployment-secret>
AUTH360_CONSOLE_CALLBACK_URL=https://console.example.com/auth/callback
AUTH360_OPERATOR_REALM_SLUG=control
```

The API vault configuration and rotation/incident runbook are in
[`operator-access.md`](operator-access.md). Because vault state is in shared
PostgreSQL, UI and API replicas can restart or load-balance without sticky
sessions or UI-process token memory.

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
/realms/:realm_id
/realms/:realm_id/clients?search=&status=&cursor=
/realms/:realm_id/clients/:client_id
/realms/:realm_id/resources
/realms/:realm_id/resources/:resource_id
/realms/:realm_id/users?search=&status=&cursor=
/realms/:realm_id/users/:user_id
/login/:interaction
/realms/:realm_id/security/keys
/realms/:realm_id/audit?event_type=&object_type=&object_id=&outcome=&request_id=&trace_id=&from=&until=&cursor=
/realms/:realm_id/audit/:audit_event_id
/realms/:realm_id/developer
```

The landing page does not request operator context, capabilities, or Realm data.
Its `Log in` action enters `/auth/start?return_to=/console`; `Sign up` enters the
public signup route. Unauthenticated console access offers
`Sign in`; a normal operator Session offers CSRF-protected `Sign out`; development
bootstrap offers `Leave console`, which returns to `/` without claiming to revoke
the server-held bootstrap credential.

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
- User detail displays bounded application Session metadata only when the API
  advertises Session-read readiness and the operator has `user_session_read` in
  that Realm. Exact and all-Session revocation require their separate API
  permissions and never expose cookie handles, verifiers, or protocol tokens.

## Development bootstrap

Set the same development credential on the API and UI server:

```text
AUTH360_UI_BOOTSTRAP_MODE=development
AUTH360_BOOTSTRAP_ADMIN_TOKEN=<at-least-32-byte-development-secret>
API_URL=http://localhost:3001
```

The UI server reads and forwards this value. It is never an argument or result
of a server function. Missing mode, an unsupported mode, or a short/missing
credential fails closed. Responses use `no-store`, CSP, framing, MIME-sniffing,
referrer, and permissions-policy headers. Unsafe requests with a cross-site
origin or Fetch Metadata signal are rejected.

Realm creation also derives the trusted issuer base from server configuration.
For example, `API_URL=http://localhost:3001` and slug `finsnap-dev` produce the
read-only issuer `http://localhost:3001/realms/finsnap-dev`. Browser Host and
forwarded headers are never used to derive it.

A Realm issuer is a durable public identifier, so it must name an origin relying
parties can resolve. When the UI server reaches the API over a private network —
a Compose service name such as `http://api:3001`, or a cluster-internal Service —
set `AUTH360_PUBLIC_API_URL` to the operator-facing origin. It defaults to
`API_URL`. The API rejects a non-HTTPS, non-loopback issuer, so leaving a private
hostname in place makes Realm creation fail closed rather than mint an
unresolvable issuer.

This mode is not production authentication. Use it only for the following
one-way handoff:

1. configure the control Realm and register the confidential console Client
   with its exact callback;
2. provision the first operator through the bounded initialization endpoint;
3. switch the UI to operator mode and verify login, current context, an
   attributed read, and an attributed mutation;
4. irreversibly disable bootstrap and remove the bearer from both deployables;
5. verify the former bearer and a logged-out cookie handle fail while normal
   operator access still works.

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

The following console phases are intentionally not implemented by this change:

| Gate | Required separately approved backend capability |
| --- | --- |
| Remaining identity administration | Service, Workload, refresh-family, role/grant, and effective-access APIs; Realm Users and application Sessions are already backed |
| Authorization administration | Role, Grant, Policy revision, Relationship, check/explain, approval-obligation, and stored-decision contracts |
| Agent control plane | Agent Definition/Version/principal, Agent Instance, Workload, Delegation, Approval, termination, and provider-connection contracts |
| Global search | permission-filtered, realm-aware, bounded multi-entity search |

Capability discovery keeps these routes absent or visibly unavailable. The
browser must never fill a missing backend capability by evaluating policy,
inventing authority, or treating hidden controls as enforcement.

## Validation status

Recorded honestly: a check is listed as verified only where it actually ran.

| Check | Status |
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

### Operator-vault validation (2026-08-09)

For phase 9, formatting and warnings-as-errors Clippy passed for API/shared,
the UI server feature, and the UI web feature targeting
`wasm32-unknown-unknown`. The PostgreSQL-backed workspace suite passed with 31
API tests and 6 shared tests; the UI server suite passed with 49 tests. The
isolated Compose test profile passed, all four maintained profile definitions
validated, and both production images built. Focused coverage includes state
mismatch and replay, verifier-only handles, authenticated pending PKCE storage,
confidential Client binding, stolen-cookie rejection without Client auth,
operator disablement, stale authorization, bounded secure cookies, same-origin
CSRF controls, and logout revocation. Secret-pattern scanning, diff whitespace
validation, and `openspec validate add-auth360-admin-console --strict` passed.

The new production operator browser journey was not run in this session because
the in-app browser-control runtime was unavailable. OpenSpec task 9.9 therefore
remains unchecked; the earlier development-bootstrap browser evidence in the
table above must not be read as production-vault evidence.

## Operator role composition

These active backend roles are composed from explicit permissions and enforced
by the API. The UI may use returned effective permissions only for presentation.
The exact endpoint prerequisites and complete compositions are documented in
[`operator-access.md`](operator-access.md).

| Role | Intended boundary |
| --- | --- |
| Platform Administrator | Realm creation and platform-wide high-risk operations |
| Realm Administrator | Administrative control only in assigned Realms |
| Security Administrator | Policies, authorization, Delegations, key/security configuration, credentials, and audit |
| Developer | OAuth Clients, Resources, integration configuration, and read-oriented debugging |
| Agent Operator | Agents, Instances, Delegations, Approvals, and agent operational state |
| Auditor | Read-only identity, authorization, security, and audit evidence |

There is deliberately no `is_admin` shortcut. Partially authorized pages must
remain inspectable where read permission exists while unauthorized actions are
absent or disabled for usability and rejected by the backend for security.
