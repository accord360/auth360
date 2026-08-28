# Auth360 admin console

The console is a Rust/Dioxus backend-for-frontend (BFF). The browser calls
typed Dioxus server functions; only the UI server calls the Axum management
API. The browser never connects to PostgreSQL, receives a management
credential, or evaluates authorization policy — see `apps/auth360-ui/src/api/`
(`backend.rs` for the raw request layer, `identity.rs` for the typed
operations) and `auth/server.rs` for session handling.

## Two shells, one set of Realm screens

The console renders one of two shells depending on deployment mode, but both
mount the *same* Realm feature modules — see `architecture.md`'s "Standalone
and managed modes share one Realm core":

- **Managed shell** (`AUTH360_UI_ACCESS_MODE=management`) — one top-bar Tenant
  selector,
  Tenant directory, Tenant Groups, resource sets, and a multi-Realm shell.
  Realm screens mount at `/tenants/:tenant_id/realms/:realm_id/...`.
- **Standalone shell** (`AUTH360_UI_ACCESS_MODE=standalone`) — no Tenant
  navigation at all. Realm screens mount directly at `/realm/:realm_id/...`
  for the one configured Realm.

Every Realm feature module (`apps/auth360-ui/src/features/realm/*.rs`) takes
a resolved `RealmContext { tenant_id: Option<String>, realm_id, permissions }`
rather than branching on deployment mode itself, so the two shells cannot
drift into two different Realm implementations. `identity_console.rs` builds
that context once per route and tears down prior page state whenever the
Tenant or Realm segment of the URL changes, so a pending mutation or stale
data cannot bleed across a Tenant switch.

## Route map

```text
/                                            public landing
/register                                    management-User signup (managed mode only)
/console                                     landing inside the authenticated shell
/tenants                                     Tenant switcher (managed mode)
/tenants/:tenant_id                          Tenant overview
/tenants/:tenant_id/groups
/tenants/:tenant_id/groups/:group_id
/tenants/:tenant_id/users                    management User directory (Tenant's own members)
/tenants/:tenant_id/users/:user_id
/tenants/:tenant_id/resource-sets            resource sets + custom roles + role-grant form
/tenants/:tenant_id/realms/:realm_id         Realm overview / quick-start checklist (managed)
/tenants/:tenant_id/realms/:realm_id/resources  Resource Servers (audiences + scopes)
/tenants/:tenant_id/realms/:realm_id/resources/:resource_id  Resource Server detail (rename, audience, DPoP, status, scopes)
/tenants/:tenant_id/realms/:realm_id/clients Realm Clients (create + "Run this flow" snippets)
/tenants/:tenant_id/realms/:realm_id/clients/:client_id  Client detail (config, callbacks, credentials, allowed scopes)
/tenants/:tenant_id/realms/:realm_id/users
/tenants/:tenant_id/realms/:realm_id/users/:realm_user_id
/tenants/:tenant_id/realms/:realm_id/groups
/tenants/:tenant_id/realms/:realm_id/groups/:group_id
/tenants/:tenant_id/realms/:realm_id/roles
/realm/:realm_id                             Realm overview / quick-start checklist (standalone)
/realm/:realm_id/resources
/realm/:realm_id/resources/:resource_id
/realm/:realm_id/clients
/realm/:realm_id/clients/:client_id
/realm/:realm_id/users
/realm/:realm_id/users/:realm_user_id
/realm/:realm_id/groups
/realm/:realm_id/groups/:group_id
/realm/:realm_id/roles
/oauth/interaction/:handle                   hosted login/consent (public, opaque handle only)
/recover                                     Realm User credential-recovery completion (public)
```

(`apps/auth360-ui/src/routes.rs`.) The sidebar's **Realm** section is separate
from **Management** and carries its own Realm selector; Resource Servers,
OAuth Clients, Users, and Groups are dedicated destinations there rather than
anchor links off the overview page (`realm-oauth-onboarding` spec). The Realm
overview page itself is a guided readiness checklist: it displays trusted
issuer/discovery/endpoint values, safe readiness state per prerequisite
(signing key, resource/scope, Client, callback, test identity), the mandatory
access/refresh token settings with an advanced security editor, and — in
managed mode, permission-gated — an inline action to provision a test Realm
User from an existing management User (see "Local test-user activation"
below). Client creation (four presets: Native, SPA, Regular Web,
Machine-to-Machine) and the one-time confidential-Client-secret action live
on the **Realm Clients** list page. Each row there links to that Client's own
dedicated detail page, which holds every protocol setting the list's row
summary doesn't (grant types, auth method, PKCE/DPoP), plus lifecycle actions
the list never could: removing a callback, creating a further one-time
credential, listing and revoking existing credentials (never a secret), and
granting or revoking the Client's allowed scopes. The same detail page
renders a fixed-template, safely-quoted "Run this flow" curl walkthrough —
S256 PKCE authorization code for interactive presets, `client_credentials`
for machine-to-machine — plus a matching `apps/examples/basic-example` Bearer
call. Every value the snippets embed is public Client/scope/endpoint
metadata; codes, verifiers, secrets, and tokens are always represented as
shell variable names, never literal values (`overview.rs`'s
`interactive_flow_snippet`/`machine_flow_snippet`/`protected_resource_snippet`).
A Resource Server's own detail page (`realm/resources.rs`) mirrors this:
revision-safe rename/audience/DPoP/status editing, and per-scope rename or
delete. Deleting a Resource Server or a scope is refused while it still has a
live dependent — a scope, or a Client's allowed-scope grant — rather than
cascading, so a Client's live token audience or requestable scopes can never
narrow silently.

## Screens

| Area | Module | What it shows |
| --- | --- | --- |
| Tenant switcher, Tenant/Realm overview | `identity_console.rs` | Tenant list, selection, per-Tenant Realm list |
| Management User directory | `management/users.rs` | The Tenant's own members (`GET /tenants/{id}/users`), their role/Group mappings, and an **Invite Management User** flow. An invitation either activates an existing verified management User's Tenant mapping immediately or waits for the invited email to verify. The console never creates, globally disables, or deletes the identity; **Remove From Tenant** revokes only the independently revocable membership mapping (`revoke_tenant_user_mapping`). |
| Tenant Groups | `management/groups.rs` | List, create, membership, role assignment. Confers management authority only |
| Resource Sets & custom roles | `management/resource_sets.rs` | Guided Resource Set → custom management Role → User/Group assignment flow. The Role composer lists every management permission with code, title, description, and whether the signed-in administrator may compose it; `RoleGrantForm` resolves and previews concrete coverage, including whether it widens, before a grant is submitted |
| Realm overview | `realm/overview.rs` (`RealmOnboardingPage`) | Connection details, permission-aware readiness checklist, mandatory + advanced token policy, and (managed mode) inline test-Realm-User provisioning with activation/resend status |
| Resource Servers | `realm/resources.rs` (`RealmResourcesPage`) | List of protected audiences and a create-resource-server form |
| Resource Server detail | `realm/resources.rs` (`RealmResourceDetailPage`) | Revision-safe rename/audience/DPoP/status editing; per-scope rename and delete, each guarded against removing a live dependent |
| Realm Clients | `realm/overview.rs` (`RealmClientsPage`) | Four-preset Client creation, one-time confidential-Client-secret action, and the Client list linking to each Client's detail page |
| Client detail | `realm/overview.rs` (`RealmClientDetailPage`) | Effective-configuration editor, callback add/remove, credential list with on-demand creation and revoke (never a secret), allowed-scope grant/revoke, and the "Run this flow" curl/env snippets |
| Realm User detail | `realm/users.rs` | Identifiers, credential/recovery state (`claim_required` badge, admin-initiated recovery start only — no password-set control exists, ever), memberships, lifecycle |
| Realm Group detail | `realm/groups.rs` | Membership and lifecycle; affects only Client access and application roles |
| Realm application roles | `realm/roles.rs` | Permission/role definition, grants; `RealmPermissionCode` and the database both refuse management permission codes here |
| Client access | `realm/client_access.rs` | Direct vs. Group-derived access, kept visibly separate; a revoke against Group-derived access routes to the Group's own mapping, never a no-op against the User |

Every screen's mutation path is gated by the same permission the API itself
requires — see the endpoint table in
[`management-authorization.md`](management-authorization.md). The UI hiding
a control is a usability convenience; the backend re-checks independently on
every request.

## Sign-in and session handling

Sign-in is management-User password authentication, not an OAuth flow. The
browser posts credentials to a typed server function; the UI server calls
`POST /authenticate` and stores the opaque `HttpOnly`, `SameSite=Lax`,
same-origin session cookie (`auth360_management_session`; `Secure` when
`AUTH360_UI_SECURE_COOKIES=true`). The cookie never reaches browser
JavaScript and is never an argument or return value of a server function.

Every protected render and mutation forwards that cookie to the API, which
resolves it against `user_sessions.handle_verifier` and re-reads current
permissions from the database — the API is authoritative even when the UI
has hidden an unavailable control. `secure_server.rs` enforces same-origin
Fetch Metadata / `Origin` checks on unsafe methods independent of the
cookie, so a cross-site request is rejected before it reaches a handler.

```text
AUTH360_UI_ACCESS_MODE=management   # or `standalone`; any other value fails closed
API_URL=http://localhost:3001
AUTH360_UI_SECURE_COOKIES=true
```

Session state lives in shared PostgreSQL (`user_sessions`), so UI and API
replicas can restart or load-balance without sticky sessions or in-process
token memory. API replicas must share `AUTH360_ACCOUNT_SESSION_KEY` (see
[`deployment.md`](deployment.md)).

## Hosted login and consent

`/oauth/interaction/:handle` and `/recover` are the only public,
unauthenticated routes besides `/`, `/register`, and static assets. Their
SSR and hydration payloads carry only the opaque interaction handle and
display-safe Client/scope data — never a Realm credential, a session
verifier, or a bootstrap input (`auth/server.rs`'s
`hosted_interaction_document`, proven by a source-scan test that these
handlers never construct a form containing a token or password). See
`architecture.md`'s "OAuth 2.1 / OIDC is issued, not just registered" for the
full authorize → login → consent → token shape.

## Local test-user activation

Managed mode's Realm overview offers a permission-gated action to provision a
test Realm User from an existing management User's verified email — a
separate application identity in that Realm, sharing no identifier,
credential, session, or permission with the management User it was copied
from. Standalone mode has no Tenant directory to select from, so it keeps
direct Realm-User creation on the Users page instead.

Either path issues a single-use, one-hour activation link through the same
Realm recovery mechanism. With `ENVIRONMENT=local` that link is never emailed
— it is printed to the API process's stderr in the same
`[auth360-development-communication] kind=access_invitation recipient=...
action_url=...` format documented in
[`development.md`](development.md#end-to-end-journeys-and-security-checks),
with the activation token as a query parameter on `action_url`. Outside
`ENVIRONMENT=local`, delivery always goes through the configured
communication provider and the console never falls back to logging the link;
a delivery failure still leaves the created Realm User in place, and an
administrator with credential-management permission can resend from either
the checklist or the Realm User's own detail page.

## Known gaps

- Signing-key activation is a real, permission-gated console action (the
  Realm Overview readiness checklist's "Generate signing key" button, calling
  `rotate_onboarding_signing_key`/`rotate_standalone_onboarding_signing_key`
  → `POST {realm-prefix}/signing-keys`) — but it only works when the API is
  configured with the `local_dev` `KeyBackend`
  (`AUTH360_SIGNING_BACKEND=local_dev`), refused outside `ENVIRONMENT=local`.
  There is no production-grade (KMS/Vault/HSM) `KeyBackend` yet — see
  [`deployment.md`](deployment.md#secret-generation-and-rotation).
- No "Attributed activity" / audit panel reads real data yet; `plane_audit.rs`
  is write-only, so these render a documented placeholder.
- No session listing or revocation UI exists for Realm Users — the backend
  has no route for it.
- There is no capability-discovery endpoint in the new plane (the previous
  `GET /v1/capabilities` manifest belonged to the retired unified-identity
  model and was removed at cutover). The UI decides what to render from the
  deployment mode and the permissions returned with the selected Tenant or
  standalone Realm context, not from a separate capability manifest.

## Styling and component tiers

- Official Dioxus Components provide accessible interaction primitives:
  button, badge, input, label, select, dialog, alert dialog, skeleton,
  pagination, tabs, toast, and tooltip.
- Thin Auth360 compositions (`apps/auth360-ui/src/components/`) provide
  status, loading, empty, error, unavailable, copy/raw-data, and
  security-confirmation presentation, reused by both shells and all Realm
  screens.
- Every screen's visual styling follows a three-layer split — Tailwind
  utility classes inline in `rsx!`, a semantic CSS-variable theme
  (`assets/main.css`) for reused or pseudo-selector-driven rules, and
  `css_module` component CSS for the shared wrapper components themselves —
  documented in full in `CLAUDE.md`'s "UI styling" section, with
  `realm/overview.rs` as the worked reference.
- A `[data-theme="light"|"dark"]` toggle (`ThemeToggle` in
  `components/compositions/mod.rs`), `localStorage`-backed and falling back
  to `prefers-color-scheme` when unset, drives light/dark mode across both
  shells.

## Server configuration

```text
AUTH360_UI_ACCESS_MODE=management   # or standalone
API_URL=http://localhost:3001
AUTH360_UI_STANDALONE_REALM_ID=     # required only when ACCESS_MODE=standalone
AUTH360_UI_SECURE_COOKIES=false
```

An unsupported access mode or an unparseable `API_URL` fails closed.
Responses use `no-store`, CSP, framing, MIME-sniffing, referrer, and
permissions-policy headers (`main.rs`'s `secure_server` module). Unlike the
retired unified-identity console, the UI no longer derives a Realm's issuer
for the caller: `POST /tenants/{id}/realms` (`tenant_realms.rs`) takes the
issuer directly in the request body and the API validates it
(`domain::validate_issuer` — must be `https://`, or `http://` to a loopback
address and only when `ENVIRONMENT=local`; no userinfo, query, or fragment).
The console form must collect a real, resolvable issuer URL from the
administrator rather than assuming the API's own origin.
