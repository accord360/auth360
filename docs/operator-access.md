# Operator access backend

Auth360's production management boundary uses global operator principals,
realm-scoped role assignments, opaque server-side sessions, and OAuth 2.0
Authorization Code with mandatory S256 PKCE. The API remains the authorization
authority. The Dioxus console may use `GET /v1/operator-context` to render
navigation, but hiding a control never authorizes or denies an operation.

This backend deliberately does not add general Users, self-registration,
password reset, MFA, external identity providers, Policies, Delegations,
Approvals, or Agent execution. The current local credential is for human
operators only and must be replaced or strengthened in a separately approved
change before broader identity use.

## Protocol and session model

One active Realm selected by `AUTH360_OPERATOR_REALM_ID` authenticates all
operators. Its confidential console Client must register the exact callback,
allow `authorization_code` and `refresh_token`, use `client_secret_basic`, and
require PKCE. Discovery for that Realm advertises:

- `{issuer}/oauth2/authorize`;
- `{issuer}/oauth2/token`;
- the `code` response type, Authorization Code and refresh grants;
- S256 PKCE and `client_secret_basic`.

Other Realms do not advertise these features. Authorization requests accept
only exact registered redirects, an allowlisted scope set, a bounded state, and
an S256 challenge. The API redirects to `AUTH360_CONSOLE_LOGIN_URL` with an
opaque, short-lived interaction handle. The BFF submits that handle and
operator credential server-to-server at
`{issuer}/oauth2/interactions/authenticate` using the confidential Client.

Authorization codes, access tokens, refresh tokens, interaction handles, and
session handles are independent random opaque values. PostgreSQL stores only
keyed verifiers. Codes are single-use. Refresh tokens rotate once; replay
revokes the complete family. Access-token lookup resolves the current operator,
session, audience, authorization revision, and session revision for every
management request. Logout and administrative revocation change server-side
state immediately; no access-token plaintext is required.

Protocol responses use `Cache-Control: no-store`, bounded request bodies, safe
OAuth error codes, and redacted secret wrappers. Login attempts are keyed by
bounded login/source fingerprints, limited to five attempts per five-minute
window, and never persist the presented password or raw authorization header.

## Console BFF session vault

The production console adds four confidential-Client-authenticated API
operations under `/operator-console/sessions`: `start`, `complete`, `resolve`,
and `revoke`. Start stores the PKCE verifier as short-lived AES-256-GCM
ciphertext authenticated with the pending-attempt ID; pending handle and state
are stored only as keyed verifiers. Complete locks and deletes the attempt before
code exchange, then creates an unrelated console handle and CSRF value whose
plaintext exists only in HttpOnly cookies. Resolve requires both the console
Client credential and cookie handle, verifies current operator/Session and
authorization revisions, and issues a short-lived management credential held by
the UI server for one upstream request. Revoke requires the session-bound CSRF
value and revokes the underlying operator Session and refresh family.

Allowed browser return targets are local `/`, `/console`, `/onboarding`,
`/realms`, or `/realms/...` paths. The callback must be the exact registered URL ending in
`/auth/callback`. Production cookies are `Secure`, `HttpOnly`, `SameSite=Lax`,
`no-store`, and bounded by the API session expiry. Loopback HTTP omits `Secure`
only for local development. The cookie handle is not accepted as a management
Bearer token, and access/refresh-token plaintext is never persisted by the UI.

## Roles, permissions, and endpoint prerequisites

There is no `is_admin` flag. Built-in and later custom roles are permission
bundles; assignments are platform scope or one explicit Realm. Platform scope
is currently permitted only for Platform Administrator. Future-domain
permissions remain inert while their routes/capabilities are absent.

| Management operation | Required permission | Scope |
| --- | --- | --- |
| `GET /v1/capabilities` | `realm_read` | any discoverable assignment |
| `GET /v1/realms` | `realm_read` | results filtered to assigned Realms; platform sees all |
| `POST /v1/realms` | `platform_manage` | platform |
| Realm get | `realm_read` | route Realm |
| Realm update | `realm_manage` | route Realm |
| Client, redirect, credential reads | `client_read` | route Realm |
| Client, redirect, credential mutations | `client_manage` | route Realm |
| Resource/Scope reads | `resource_read` | route Realm |
| Resource/Scope mutations | `resource_manage` | route Realm |
| User/profile/identifier reads | `user_read` | route Realm |
| User/profile/identifier/lifecycle mutations | `user_manage` | route Realm |
| User password credential reads/mutations | `user_credentials_manage` | route Realm |
| Signing-key reads | `keys_read` | route Realm |
| Signing-key generation/activation/retirement | `keys_rotate` | route Realm |
| Audit list/get | `audit_read` | route Realm |
| Exact operator-session revocation | `session_revoke` | session's control Realm |
| All sessions for an operator | `session_revoke` | platform |
| Operator disablement | `platform_manage` | platform |
| Bootstrap disablement | `platform_manage` | platform |
| Current logout/context | authenticated current session | self |

Every mutation repeats its authorization query inside the state-and-audit
transaction. Role or assignment changes advance the authorization revision;
stale access tokens fail closed. Foreign-Realm actions receive the same bounded
denial behavior as undiscoverable targets.

The seeded compositions are:

| Role | Current-kernel boundary |
| --- | --- |
| Platform Administrator | every explicit permission at platform and Realm scope |
| Realm Administrator | Realm, User/profile/identifier/password, Client, Resource/Scope, key-read, and audit operations in assigned Realms |
| Security Administrator | User read/password plus role/session/audit/key security operations in assigned Realms |
| Developer | Client and Resource/Scope integration operations in assigned Realms |
| Agent Operator | Realm read, future Agent permissions, and scoped session operations |
| Auditor | read-only Realm, User, Client, Resource, role, session, audit, and key evidence |

## First-operator handoff

Rollout is one-way:

1. Deploy the additive migration with operator routes disabled.
2. Create/activate the control Realm and register the confidential console
   Client with its exact callback.
3. Supply all operator-access configuration and enable the protocol.
4. Call `POST /operator-access/initialize` once with the initialization bearer.
   The transaction creates one normalized operator, Argon2id verifier, Platform
   Administrator assignment, revision, completion state, and audit event.
5. Complete a real Authorization Code login, load operator context, and perform
   an attributed read and mutation.
6. Call `POST /v1/operator-access/bootstrap/disable` as that operator. There is
   no API that clears completion or disablement.
7. Remove `AUTH360_LEGACY_BOOTSTRAP_ENABLED` and the old bearer from both
   deployables. Operator access can restart without an initialization bearer;
   the initialization route then rejects every request.

Legacy broad management forwarding is accepted only in development/test when
`AUTH360_LEGACY_BOOTSTRAP_ENABLED=true`, and only until the database disablement
state is set. Production refuses to start with that flag. Production also
refuses to enable the control plane without operator access.

Rollback before step 6 may turn off the new routes while leaving additive
tables in place. Rollback after step 6 must preserve a working operator path;
it must never re-enable the old bearer or reverse the migration.

## Configuration

All secret values must come from deployment secret storage. Base64url key
values decode to exactly 32 bytes.

| Variable | Constraint |
| --- | --- |
| `AUTH360_OPERATOR_ACCESS_ENABLED` | explicit `true` to enable routes/discovery |
| `AUTH360_OPERATOR_REALM_ID` | active opaque Realm ID (`rlm_…`) |
| `AUTH360_CONSOLE_LOGIN_URL` | trusted HTTPS; loopback HTTP only locally; no userinfo/fragment |
| `AUTH360_MANAGEMENT_AUDIENCE` | non-empty, no whitespace, at most 256 bytes |
| `AUTH360_OPERATOR_CREDENTIAL_PEPPER` | 32-byte unpadded base64url secret |
| `AUTH360_AUTHORIZATION_CODE_TTL_SECONDS` | 30–300 |
| `AUTH360_ACCESS_TOKEN_TTL_SECONDS` | 60–3,600 and no longer than session TTL |
| `AUTH360_REFRESH_TOKEN_TTL_SECONDS` | 300–2,592,000 |
| `AUTH360_SESSION_TTL_SECONDS` | 300–604,800 |
| `AUTH360_LEGACY_BOOTSTRAP_ENABLED` | development transition only; forbidden in production |
| `AUTH360_CONSOLE_SESSION_VAULT_ENABLED` | explicit `true` after operator access is configured |
| `AUTH360_CONSOLE_SESSION_KEY` | separate 32-byte unpadded base64url AES key |
| `AUTH360_CONSOLE_LOGIN_TTL_SECONDS` | 60–600 |
| `AUTH360_CONSOLE_SESSION_TTL_SECONDS` | 300–604,800 and no longer than operator Session TTL |
| `AUTH360_CONSOLE_ACCESS_TOKEN_TTL_SECONDS` | 30–300 and no longer than normal access-token TTL |

The UI server uses `AUTH360_UI_ACCESS_MODE=operator`, `API_URL`,
`AUTH360_CONSOLE_CLIENT_ID`, `AUTH360_CONSOLE_CLIENT_SECRET`,
`AUTH360_CONSOLE_CALLBACK_URL`, and `AUTH360_OPERATOR_REALM_SLUG`. The callback
URL must exactly match the Client registration and use trusted HTTPS outside
loopback development. UI and API replicas share PostgreSQL-backed state; do not
use UI-process memory as a session store.

Readiness remains database health at `/health`; an enabled but missing/disabled
control Realm causes protocol routes to fail closed and discovery to omit the
feature. Operators should verify discovery, login, context, an attributed audit
event, refresh rotation, logout, and rejection of the old bearer before calling
the backend prerequisite complete for the admin-console login phase.

## Audit and incident response

Successful bootstrap, session, lifecycle, revocation, and management mutations
commit their audit evidence with the state change. Records may include operator,
session, Client, and bounded correlation IDs. Authentication and authorization
denials use allowlisted identifiers only. Passwords, credential verifiers,
interaction handles, codes, access/refresh tokens, cookies, private keys, and
raw authorization headers are forbidden from audit metadata, errors, and logs.

To contain an incident, disable the operator or revoke its exact/all sessions.
Rotate the confidential console Client with overlapping credentials, deploy the
new credential to every UI replica, then revoke the old credential. Replacing
`AUTH360_CLIENT_SECRET_KEY` invalidates stored console handles and other opaque
token verifiers. Replacing `AUTH360_CONSOLE_SESSION_KEY` makes outstanding
pending logins unreadable, so either drain their at-most-ten-minute lifetime or
accept that users must restart login. Rotate the operator credential pepper
through a reviewed deployment procedure if exposure is suspected. Pepper rotation
invalidates existing password verification and therefore requires a planned
credential reprovisioning path; it is not an online recovery endpoint in this
slice.

## Backend prerequisite evidence

Validated on 2026-08-09 against the pinned Rust 1.96.1 toolchain:

- formatting and warnings-as-errors Clippy passed for API/shared and both UI
  `server` and `web` feature builds;
- all locked PostgreSQL-backed workspace tests passed, including concurrent
  first-operator, code-exchange, and refresh-rotation journeys and all six
  built-in role boundaries;
- the `wasm32-unknown-unknown` UI build passed;
- all maintained Compose profiles rendered successfully, the isolated `test`
  profile passed, and both application images built;
- the built API image ran on port 3001 against PostgreSQL and completed the
  enabled first-operator → S256 code → context → attributed mutation → bootstrap
  disable → refresh → logout journey; the temporary API and database were then
  removed;
- worktree and Git-history credential-pattern scans returned no private-key,
  common cloud-token, or OpenAI-style secret findings, and the security review
  covered enumeration, rate limits, fixation, exact redirects, PKCE, replay,
  browser/BFF boundaries, Realm scope, bootstrap retirement, and audit leakage;
- `openspec validate establish-operator-access --strict` passed.

This satisfies the backend prerequisite referenced by
`add-auth360-admin-console` task 9.1 using a bounded operator principal (not a
general customer User). The console login/callback/cookie and API-owned vault
are implemented by the active `add-auth360-admin-console` change; its current
validation evidence is recorded in [`admin-console.md`](admin-console.md).
