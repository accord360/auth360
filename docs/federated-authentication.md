> Historical Realm references below describe retired applications. For maintained setup, use the root README and current app guides; paths to retired apps are records, not runnable instructions.

# Federated authentication

Auth360 accepts Google, tenant-specific Microsoft Entra ID, and custom OpenID
Connect providers in both identity planes. This is upstream authentication;
Auth360 continues to issue its own Realm-scoped OAuth/OIDC tokens downstream.
The same upstream person in management and a Realm has separate local identities,
sessions, links, policies and notifications.

## Configure a provider

1. Register an Authorization Code client at the upstream provider. Register the
   exact callback on `AUTH360_PUBLIC_UI_ORIGIN`:
   - Management: `/auth/federation/management/callback`.
   - Realm: `/auth/federation/realm/{realm_id}/callback`.
2. Open **Management sign-in providers** from the account menu as a deployment
   operator with `platform:write`, or **Sign-in providers** on the Realm overview
   as a Realm administrator. Tenant ownership alone does not grant authority over
   global management login trust.
3. Add the name, type, issuer and client ID. Google uses
   `https://accounts.google.com`. Microsoft uses
   `https://login.microsoftonline.com/{tenant-id}/v2.0`; `common`, `organizations`
   and `consumers` are unsupported. Custom providers must publish standard
   discovery and JWKS under an exact HTTPS issuer.
4. Enter the client secret if the upstream client requires one. Configure
   [production custody](production-custody.md) first: the API seals the secret
   with the owning plane/Realm and `provider_client_secret` purpose. Blank on
   edit retains the existing secret; a replacement creates a new encrypted
   record. Administrative reads never retrieve plaintext. Public upstream
   clients can omit a secret; PKCE remains mandatory.
5. Enable sign-in. New account creation is separately opt-in and disabled by
   default. Provider issuer, kind and client ID are immutable; create a new
   provider registration to change trust identity. Updates require the current
   revision. Each plane/Realm supports up to 100 providers.

API administration is `/management/login-providers` globally and
`/tenants/{tenant_id}/realms/{realm_id}/login-providers` in managed mode, or
`/realm/{realm_id}/login-providers` in standalone mode. Realm provider pages use the same paths inside the console, with a sidebar entry,
a setup checklist and a copyable callback URL. Credential submissions use native
POST forms; stored secrets are never returned in loaders. The generated [API contracts](../packages/api-client/README.md)
contain collection/detail reads, create and revision-checked update bodies.

The API and web server must agree on the public UI origin. Upstream network
requests use HTTPS port 443, public DNS addresses, certificate validation, pinned
DNS results, no proxies or redirects, a 1 MiB response limit and an eight-second
whole discovery/exchange deadline. Private-network providers are unsupported.
No new environment variable contains provider secrets; use encrypted custody.

## Sign in, sign up, and link

Management login offers external sign-in. Creating a management account requires
an upstream verified email and either an explicitly named new Tenant or a live
invitation for that email. Invitation activation preserves its existing role;
login never derives additional authority from upstream claims. Standalone has no
public management signup.

Realm hosted login offers only that Realm's enabled providers. An already-linked
User can sign in without a password. Optional JIT provisioning creates an active
Realm User from a verified upstream email but grants no Client access, role or
API scope. Configure application access separately. A matching email does not
claim an existing identity, including `claim_required` identities. Existing
accounts must authenticate using their current method and explicitly link the
provider through account security; claim-required Users first complete their
existing activation procedure.

Account security is `/account/security` for management and
`/account/realm/{realm_id}/security` for Realm Users. Linking, unlinking and initial
password enrollment require a live session authenticated within ten minutes.
Unlinking the last permitted usable method is refused. Provider disable and link
revocation invalidate affected sessions and online token use. Re-enabling a
provider does not resurrect revoked sessions.

The server stores HMAC-bound, five-minute transactions for state, browser binding,
PKCE and nonce. Callback context includes plane, Realm, provider revision and any
original session or OAuth interaction. A callback is consumed before exchange;
failures require a new start. Linking requires the original recent local session
and verified upstream control. Successful application login rotates the hosted
interaction handle before consent. Upstream access/refresh/ID tokens are not
returned, stored or used as local authorization evidence.

## Password policy and reminders

Existing Users and Realms default to `local_password_allowed=true`. Effective
Realm policy is the conjunction of the Realm and its User policy; management uses
its User policy. These additive database policy fields are operator-managed in
this release; an enterprise policy administration API/UI is not included. Policy
changes must use the owning User/Realm transaction locks. Keep an enabled,
verified external method available before disallowing passwords.

An external-only User receives a nonblocking account-security reminder. Management
also has an independent console notification/banner; Realm reminders live in
`realm_account_notifications` and never reference management recipients. Read
status does not resolve the condition. Enrollment resolves the reminder; policy
that forbids passwords suppresses it and blocks enrollment, password login and
Realm password recovery. Existing password session validation also checks policy.

Passwords, client secrets, callback codes and session handles remain in native
server forms, HttpOnly cookies and server-to-server requests, outside hydrated
loader/query state. New routes use existing no-store, origin/CSRF, body-bound and
security-header controls. The browser binding cookie is HttpOnly, SameSite=Lax
and restricted to `/auth/federation`; production requires Secure cookies.

## Try the integration

Run the API and web app using their READMEs, configure a provider above, then open
`/auth/federation/management?intent=signup` in managed mode, or start your existing
Realm application's Authorization Code flow and choose external sign-in on its
hosted login page. The downstream application continues to use Auth360 discovery,
PKCE, consent, code exchange, refresh and UserInfo without upstream credentials.
The [resource-server example](../apps/examples/basic-example/README.md) can verify
an Auth360 token regardless of the User's authentication method; its machine-token
runner remains a separate Client Credentials example.

The reproducible, offline upstream fixture signs real RS256 ID tokens and drives
the complete downstream flow against a disposable PostgreSQL database:

```sh
DATABASE_URL=postgres://postgres:postgres@localhost:5432/postgres cargo test --locked -p auth360-api-old external_only_oidc_sessions_complete_every_online_token_stage
DATABASE_URL=postgres://postgres:postgres@localhost:5432/postgres cargo test --locked -p auth360-api-old federation
DATABASE_URL=postgres://postgres:postgres@localhost:5432/postgres uv run scripts/web-browser-journey.py --verify-build-secrets
```

The PEM in `apps/auth360-api-old/tests/fixtures/oidc-test-only.pem` is deliberately a
public test key. It never signs production tokens. Browser fixtures establish
external session evidence in disposable databases to test native account pages;
Rust fixtures separately verify the signed upstream protocol. These checks are
not a live-provider certification or a claim of OpenID Foundation conformance.

Unsupported: SAML, passkeys/MFA or upstream assurance promotion, dynamic provider
registration, private HTTP providers, cross-plane identity sharing, automatic
email linking, upstream token storage, upstream RP logout and back-channel
logout. Microsoft tenants that omit `email_verified=true` can authenticate an
explicitly linked account but cannot provision a new one from that email.

## Rollout and retention

Migration `20261022000001` is additive after custody migration `20261021000008`.
Both deployment modes use it. Existing credentials and sessions retain their
method and ownership; no external link or privilege is inferred. The lifecycle
worker prunes expired authentication transactions in bounded batches while
preserving referenced sessions/interactions and audit events. Disable providers
to stop federation; retain schema/evidence and use forward fixes after deployment.
