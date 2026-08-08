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
| OAuth metadata and JWKS | public discovery endpoints | trusted JSON inspection |

Users, Sessions, operator roles, authorization decisions, Policies, Agents,
Agent Instances, Workloads, Delegations, Approvals, connections, MCP tools, and
global search are unavailable. Their navigation is visibly disabled and no
browser-side substitute is used.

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

Realm-owned endpoints always apply the realm predicate. A foreign-realm ID is
not returned. Audit results contain only fields already stored by the immutable
kernel schema. Signing-key responses contain `public_jwk` and lifecycle
metadata, never encrypted private material.

Current bootstrap access grants the whole existing control surface and has no
fine-grained permission vocabulary. Production permission prerequisites cannot
be claimed until the separately approved operator-auth phase implements and
enforces them in the API.

## Typed route map

The implemented route surface preserves the Realm ID in every realm-owned URL:

```text
/realms
/realms/:realm_id
/realms/:realm_id/clients?search=&status=&cursor=
/realms/:realm_id/clients/:client_id
/realms/:realm_id/resources
/realms/:realm_id/resources/:resource_id
/realms/:realm_id/security/keys
/realms/:realm_id/security/keys/:key_id
/realms/:realm_id/audit?event_type=&object_type=&object_id=&outcome=&request_id=&trace_id=&from=&until=&cursor=
/realms/:realm_id/audit/:audit_event_id
/realms/:realm_id/developer
```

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

Realm creation also uses `API_URL` as the trusted issuer base. For example,
`API_URL=http://localhost:3001` and slug `finsnap-dev` produce the read-only
issuer `http://localhost:3001/realms/finsnap-dev`. Configure `API_URL` with an
origin suitable for durable public issuer identifiers; browser Host and
forwarded headers are not used to derive it.

This mode is not production authentication. Before production enablement:

1. provision the first operator through a dedicated CLI/control-plane process;
2. implement User authentication, Authorization Code with PKCE, server-side
   Sessions, realm assignments, roles/grants, and action-level API enforcement;
3. register the console as an exact-redirect OAuth Client;
4. verify an operator can log in and perform an audited authorized operation;
5. unset bootstrap mode and the bootstrap bearer on both deployables;
6. verify bootstrap requests fail and normal operator access still works.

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
| Production operator access | Users/principals, Authorization Code with PKCE, secure Sessions, operator realm assignments, permission enforcement, and first-operator provisioning |
| Identity administration | User, Service, Workload, credential metadata, Session, refresh-family, role/grant, and effective-access APIs |
| Authorization administration | Role, Grant, Policy revision, Relationship, check/explain, approval-obligation, and stored-decision contracts |
| Agent control plane | Agent Definition/Version/principal, Agent Instance, Workload, Delegation, Approval, termination, and provider-connection contracts |
| Global search | permission-filtered, realm-aware, bounded multi-entity search |

Capability discovery keeps these routes absent or visibly unavailable. The
browser must never fill a missing backend capability by evaluating policy,
inventing authority, or treating hidden controls as enforcement.

## Planned operator role composition

These names document the production authorization target; they are not active
bootstrap-mode roles. The separately approved operator-authorization change
must map each role to explicit permissions and enforce every action in the API.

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
