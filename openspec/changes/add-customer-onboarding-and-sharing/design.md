## Context

See `proposal.md` for motivation. Auth360 currently has global Operator principals, platform- or Realm-scoped role assignments, one-time first-operator bootstrap, and Realm-owned domain tables. Realm creation requires `platform_manage`; there is no customer ownership root, verified Operator email, public signup, direct Client-scoped grant, or communication adapter. The public Dioxus landing page is deliberately outside the protected application shell, and the operator BFF already owns browser login cookies and PKCE material.

The existing Operator and Realm User planes remain separate. This design changes management identity and authorization only; it does not alter the general-user Session or planned application OAuth/OIDC subject model.

## Goals / Non-Goals

**Goals:**

- Make self-service customer onboarding safe without handing a signup global platform authority.
- Make ownership and sharing server-authoritative at workspace, Realm, and Client targets.
- Reuse the current management permission vocabulary and operator Session invalidation model.
- Preserve legacy bootstrap, Platform Administrator behavior, public route SSR, and separate server/WASM builds.
- Leave a narrow communication port that can later call the user's mail/SMS service.

**Non-Goals:**

- Application-user assignment, Operator-to-Realm-User linking, or application OAuth/OIDC login.
- Password recovery, MFA, passkeys, social login, account deletion, ownership transfer, workspace teams, billing, or custom roles.
- Production email/SMS delivery in the first implementation.

## Decisions

### 1. Add a customer workspace as the ownership root

Create `customer_workspaces` and `customer_workspace_memberships`. Public verification creates one personal workspace and one immutable owner membership. `realms` gains a required `workspace_id`; Realm-owned children continue to derive their ownership from the Realm instead of duplicating the workspace foreign key. Realm, Client, Resource Server, and Scope rows gain nullable `created_by_operator_id` attribution, required for new authenticated writes and nullable only for safely migrated legacy rows.

Implementation tracing showed that enforcing the boundary in PostgreSQL benefits
from carrying the inherited `workspace_id` on Client, Resource Server, and Scope
rows as well. These values are populated only from the parent Realm/Resource,
protected by composite foreign keys and immutable-update triggers, and are not a
second source of ownership truth. The reserved legacy workspace remains the
column default solely for version-skew compatibility with old maintenance SQL
and platform-Administrator payloads; application authorization still validates
the selected workspace, and the composite keys prevent a legacy default from
crossing into a customer Realm.

An owner membership supplies every currently implemented non-platform management permission within its workspace. It never supplies `platform_manage`; absent future capabilities remain inert as they do for built-in roles. Existing Platform Administrator assignments remain the explicit global path.

Alternative: store only `owner_operator_id` on every object. Rejected because delegated creation, future team membership, ownership transfer, and hierarchical isolation would become inconsistent. `created_by` is evidence, not the authorization boundary.

### 2. Stage signup data until email verification

Add a pending-signup record containing normalized email, display/workspace names, an Argon2id password verifier, a keyed verification-token verifier, expiry, attempt metadata, and consumption state. Raw password and token values are never stored. Resend replaces the current token verifier and expiry. Verification locks the pending row and normalized email, then atomically creates the active Operator, verified email identifier, Operator credential, workspace, owner membership, activation audit, and any matching pending grants.

Operator email identifiers are globally unique among active/pending claims under database constraints. Operator authentication accepts either a verified email or the existing normalized login name; bootstrap-created operators continue to work without a fabricated email. Signup and resend return uniform public responses to limit account enumeration.

Alternative: create a disabled Operator immediately. Rejected because partially provisioned principals, credentials, workspaces, and invitations complicate cleanup and lifecycle semantics before identity ownership is proven.

### 3. Keep communication replaceable and fail closed

Define an API-private communication port with verification and access-notice messages. The initial concrete adapter writes the complete link only through an explicitly selected development/test sink. Normal tracing receives only message type and safe correlation. Configuration rejects the log adapter and refuses signup readiness in production. A later HTTP mail/SMS adapter can implement the same port without changing signup or sharing contracts.

Unknown-email sharing sends a signup URL with the address prefilled but no authority-bearing invitation token. Existing-account sharing sends a console URL. Access is bound by verified normalized email in PostgreSQL, not by possession of the notification.

Alternative: return the verification link from the API. Rejected because it would expose an account-activation secret to browser/server-function responses and production callers.

### 4. Add explicit authorization targets and direct grants

Replace the internal platform-or-optional-Realm target shape with an explicit `ManagementTarget`: platform, workspace, Realm, or Client. Existing permission codes remain unchanged. Authorization resolves, in order, a current Platform Administrator assignment, workspace ownership, a covering Realm grant, or an exact Client grant. Every mutation repeats the resolution in its transaction and advances the global authorization revision when membership or grants change.

Direct grants use a grant header plus normalized permission rows. Realm grants accept Realm-applicable permission codes and cover matching descendants inside that Realm. Client grants accept only `client_read` and `client_manage` and cover the exact Client plus safe parent breadcrumb context. A stored manage permission requires its paired read permission. Resource management is available only through workspace ownership or a Realm grant; a Client grant does not reveal Resource Server detail.

Alternative: create one role per share. Rejected because the user chose exact permissions, role proliferation obscures the granted target, and existing roles are Realm-wide bundles rather than exact Client assignments.

### 5. Model email invitations as pending grants, not acceptance tokens

The share command accepts normalized recipient email, target, and permissions. If an active verified Operator exists, create or update the active direct grant immediately and send an informational notice. Otherwise create an expiring pending invitation containing the owner workspace, exact target, canonical permissions, normalized email, expiry, and inviter. Verification of that exact email atomically converts every current pending invitation into direct grants. No separate acceptance action is required.

Owners can list, resend, replace, and revoke pending invitations or active grants. Resend extends/rotates notification state but does not create an authority-bearing secret. Grant or invitation mutation is idempotent by owner workspace, target, and recipient identity/email.

Alternative: require invitation acceptance. Rejected because the chosen product behavior requires an invited verified operator to see access immediately on opening the console.

### 6. Preserve hierarchical ownership during delegated writes

All Realm children belong to the Realm workspace regardless of who creates them. A Realm grantee with `client_read` plus `client_manage` may create Clients; a grantee with `resource_read` plus `resource_manage` may create Resource Servers and Scopes. The authenticated operator is `created_by`, while the workspace owner retains inherited visibility. Exact Client grantees may mutate that Client but cannot create sibling Clients or Realm Resources.

Collections and detail queries apply the same ownership/grant predicates in SQL. Unauthorized direct identifiers use the existing non-disclosure behavior. The UI consumes only filtered context and responses; it never becomes the enforcement point.

### 7. Keep the browser flow inside the existing BFF boundary

Add public Dioxus routes `/signup` and `/signup/verify` outside `AppShell`. Typed server functions forward signup, resend, and verification to the API; password and verification token state remain ephemeral and excluded from SSR/hydration. Successful verification redirects through `/auth/start?return_to=/onboarding`, requiring the new operator to complete the normal console login before receiving a cookie Session.

`/onboarding` lives inside the protected shell and reuses the current Realm creation request, issuer derivation, validation, and canonical navigation. Landing `Log in` points to `/auth/start?return_to=/console`; `Sign up` points to `/signup`. Realm and Client detail pages add access panels backed by typed list/create/update/revoke grant functions.

The API and BFF local-return allowlists include `/console` and `/onboarding` in addition to existing Realm routes so those public entry actions can complete without permitting an external redirect. A shared Dioxus password-input composition keeps password values ephemeral while rendering Lucide `Eye`/`EyeOff` controls with an accessible name and pressed state. All hydrated password fields use that composition. The non-hydrated operator credential document renders the same Dioxus icons server-side and applies an equivalent local-only visibility toggle without placing the credential or interaction handle in persistent browser state.

An operator authentication denial remains non-enumerating at the API boundary. Instead of translating that denial into an empty browser `401`, the BFF returns the same server-rendered credential document with a generic error, retains only the opaque interaction handle required for another bounded attempt, and never reflects the submitted login name or password. The message may remind every caller that newly registered accounts require verification without claiming whether the presented email is pending.

### 8. Add bounded contracts and routes

Shared contracts add redacting signup/verification inputs, workspace and membership summaries, ownership attribution, explicit effective-target summaries, and safe grant/invitation models. Public API routes are `POST /operator-signups`, `POST /operator-signups/resend`, and `POST /operator-signups/verify`. Management grant collections live under `/v1/realms/{realm_id}/access-grants` and `/v1/realms/{realm_id}/clients/{client_id}/access-grants`, with identifier-addressed update/revoke operations.

Realm creation receives the selected workspace identifier. The API verifies owner membership rather than trusting the submitted workspace. Operator context returns owned workspaces plus discoverable owned/shared targets and effective permissions, with no pending-signup secrets or unrestricted recipient email directory.

## Risks / Trade-offs

- **[Cross-workspace query omission leaks customer data]** → Centralize target predicates, require them in every collection/detail helper, add two-workspace adversarial tests, and repeat authorization inside mutations.
- **[Email typo grants a future account]** → Normalize once, show the exact recipient to the owner, notify that address, bound invitation expiry, and support immediate revocation; bind only after verification of the exact value.
- **[Development link logging exposes an activation secret]** → Require explicit development/test environment and adapter selection, keep it out of normal tracing, reject it in production, and document log handling.
- **[Global authorization revision invalidates unrelated sessions]** → Preserve the current conservative invalidation model initially; optimize to scoped revisions only in a later approved change.
- **[Legacy rows lack trustworthy creator identity]** → Backfill one reserved platform workspace and leave creator nullable rather than inferring from incomplete history.
- **[Owner permissions expand as capabilities ship]** → Resolve only advertised implemented permissions and keep `platform_manage` permanently excluded from customer ownership.
- **[Active overlapping admin-console work changes landing code]** → Reconcile the landing acceptance criteria with `add-auth360-admin-console` before applying UI edits and preserve unrelated user changes in the dirty worktree.

## Migration Plan

1. Add the forward-only workspace, email, pending-signup, direct-grant, invitation, and attribution schema with signup/sharing routes disabled.
2. Create one reserved legacy platform workspace, backfill every existing Realm to it, and add required same-boundary constraints and indexes. Do not fabricate creators.
3. Deploy shared contracts and API authorization changes while preserving bootstrap and Platform Administrator behavior; run cross-workspace and migration tests before enabling customer routes.
4. Deploy BFF/public signup, onboarding, owned/shared console states, and sharing controls with both Dioxus feature builds validated.
5. Enable development signup only with the log communication adapter. Production remains disabled until a non-log adapter passes readiness validation.
6. Rollback disables signup/sharing routes and UI entry actions while retaining additive ownership and invitation data. It must not remove the workspace constraints or restore broad customer access.
