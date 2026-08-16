## Context

See `proposal.md` for motivation. The current database and API have two human identity roots: global `operator_*` records used by the console and Realm-owned `principals`/`users` used by applications. Customer onboarding added Workspaces but bound memberships, grants, creators, sessions, and invitations to Operators. Existing migrations are forward-only, the API remains authoritative for domain and persistence rules, and the Dioxus server remains a narrow BFF that must not expose credentials or management tokens to the browser.

The new specifications define Account authentication, Workspace User identity, Realm subject links, and explicit Client assignments. This design must preserve committed data long enough to verify migration while removing Operator from the final product and schema.

## Goals / Non-Goals

**Goals:**

- Give each person one global sign-in Account and one User per joined Workspace.
- Let the same Workspace User hold management roles, Realm subjects, and Client assignments as independent relationships.
- Preserve Workspace isolation, Realm issuer isolation, audit attribution, revocation, and non-disclosure throughout migration.
- Replace Operator-named contracts and storage with an explicit compatibility window followed by removal.
- Keep local API/UI ports at 3001/3000 and preserve separate server and WebAssembly builds.

**Non-Goals:**

- Implementing email/SMS providers, federation, SCIM, groups, access requests, entitlement governance, or general-user OIDC token issuance.
- Automatically merging identities because normalized emails match.
- Reusing management permissions as application entitlements or Client assignments.
- Maintaining permanent compatibility aliases for Operator routes or types.

## Decisions

### 1. Split global authentication from Workspace identity

Create an Account root for global authentication and a Workspace User for customer-directory state:

```text
Account
├── verified identifiers
├── credentials
├── Account sessions
└── Workspace Users
    ├── profile and lifecycle
    ├── administration role/grant assignments
    ├── Realm subject links
    └── Client assignments
```

An Account may have at most one User in a Workspace. Account disablement affects every Workspace; Workspace User disablement affects only that Workspace. Audit records carry both identifiers when a Workspace context exists.

Alternative: store credentials independently in every Workspace. Rejected because invitations into a second Workspace would create duplicate passwords and sessions for the same Auth360 login. Alternative: make the Account itself the Workspace User. Rejected because lifecycle, profile, roles, and data residency need a Workspace-owned boundary.

### 2. Keep Realm subjects separate but credential-free

Realm protocol isolation still requires a stable subject bound to a Realm and issuer. Replace the current Realm-owned human identity root with `realm_user_subjects(realm_id, workspace_user_id, subject_id, status, revision, ...)`. The subject does not own a password or management role. A Workspace User can have at most one subject per Realm; every Realm and User in a link must share the same Workspace.

Existing `usr_` Principal IDs remain usable as Realm subject identifiers so already emitted audit and protocol references stay meaningful. Workspace User identifiers use a distinct opaque identifier and are returned by directory/console APIs.

A Realm is therefore an issuer boundary, not an authentication boundary. Humans authenticate once against their Account; the Realm subject only names them inside a Realm's protocol context. The Realm-owned human identity tables and the per-Realm password login built on them are consequently retired rather than rehosted, and no replacement per-Realm human login is introduced by this change.

Alternative: use one subject value across every Realm. Rejected because Realm issuers are independent security domains and require independent lifecycle and non-disclosure behavior. Alternative: keep the per-Realm human login and rebase it on Workspace Users. Rejected because it would preserve a second credential-bearing login surface for the same human and reintroduce the duplication this change exists to remove.

### 3. Model administration and application access independently

Administration roles bind a Workspace User to a versioned permission bundle and target (`platform`, `workspace`, `realm`, or `client`). Customer permission codes use canonical public names: `realm:read`, `realm:write`, `client:read`, `client:write`, `resource:read`, and `resource:write`. Existing `*_manage` values map to their `*:write` equivalents during migration. The reserved platform Workspace is the only source of human platform-target assignments.

`client_user_assignments` bind a Workspace User to an exact Client with lifecycle, revision, creator, timestamps, and optional assignment metadata. Assignment permits application authentication but grants no management permission. A management role grants no application access.

All authorization queries include Workspace ownership predicates and repeat authorization inside mutation transactions. Revision changes invalidate stale Account/Workspace context and assignment-dependent authorization state.

Alternative: infer Client access from Realm membership or admin role. Rejected because it broadens access and prevents least-privilege assignment.

### 4. Use proof-driven identity migration

Add new Account, identifier, credential, session, Workspace User, Realm subject, role assignment, invitation, and Client assignment storage before changing reads:

- Each existing Operator becomes one Account. Its verified Operator email and credential move to that Account. Each existing customer Workspace membership becomes a Workspace User linked to the Account.
- Each existing Realm User becomes a Workspace User in the Realm's Workspace plus a Realm subject link. If it cannot be proven to be the same human as an existing Account, it receives a distinct migration Account in a claim-required state; matching email text is insufficient proof.
- Multiple legacy Realm Users in one Workspace remain distinct unless a later authenticated linking operation proves they are one Account.
- Creator, grant, role, session, and audit references gain replacement Account/Workspace User references and retain legacy IDs for historical correlation during the compatibility window.
- Existing pending signup and invitation records migrate to Account/Workspace membership onboarding records without preserving raw secrets.

Database constraints enforce one Workspace User per Account/Workspace, one Realm subject per User/Realm, same-Workspace Realm and Client relationships, exact active assignment uniqueness, and verified Account identifier uniqueness. SQLx queries remain Workspace-qualified even when an ID is globally opaque.

Alternative: rename `operator_principals` directly to `users`. Rejected because one global Operator may produce several Workspace Users and existing Realm Users require subject mapping. Alternative: merge by normalized email. Rejected as an account-takeover risk.

### 5. Cut over contracts and routes through a bounded compatibility phase

Shared contracts introduce Account, Workspace User, current Workspace context, role/grant, invitation, and Client assignment DTOs. New management resources live below `/v1/workspaces/{workspace_id}/...`; public signup/verification and console OAuth routes resolve the Account first. Secret-bearing requests retain redacted `Debug` behavior.

During the migration release, the API can read legacy sessions long enough to exchange them for a new Account session after verifying the migrated Account. Legacy Operator and Realm User write routes are disabled when new writes begin. Operator and Realm User response types and routes are removed after the UI switches and the compatibility deadline expires, together with the configuration flags that gated them, so the router exposes exactly one human identity runtime.

The BFF stores Account session and selected Workspace context server-side behind the existing opaque HttpOnly browser handle. Workspace switching rotates or revises BFF state and clears cached data. SSR, hydration, URLs, browser storage, logs, and raw inspectors never receive credentials, management tokens, verification secrets, or invitation secrets.

Alternative: maintain permanent dual routes. Rejected because it would preserve the duplicate identity vocabulary and double the authorization surface.

### 6. Keep the UI centered on Workspace context

Landing login authenticates the Account. If it has one active Workspace User, the console selects it; otherwise the console shows a Workspace picker containing only visible memberships. Console Users lists are Workspace-scoped. User detail clearly separates Account security, Workspace roles, Realm subjects, and application assignments.

Realm and OAuth Client detail views use the same responsive page gutter and vertical section rhythm. Their heading/action rows, grids, panels, and forms keep consistent spacing at desktop widths and collapse without edge crowding or horizontal overflow at narrow widths.

Role and Client assignment forms use distinct endpoints, permissions, confirmations, and audit descriptions. UI visibility is advisory; API enforcement remains authoritative. Password fields continue using the shared Dioxus icon-based visibility control.

JSON/code blocks and user-useful scalar values reuse one Dioxus copy component backed by a Dioxus clipboard icon, an accessible action label, exact-value copying, and bounded success feedback. Useful scalar values include identifiers, issuers, URLs, commands, and intentionally displayed one-time values. The component does not weaken the BFF boundary: passwords, Account Session handles, stored verifiers, and other non-displayable secrets remain absent from SSR, hydration, URLs, storage, logs, and raw inspectors and therefore never receive a copy action.

Auth360 branding reuses the supplied teal lock raster assets already maintained under `apps/auth360-ui/assets`. The placeholder letter mark is removed from landing, authentication, onboarding, and console navigation surfaces. Existing supplied favicon, touch-icon, and Android/application variants remain the source for browser and installable-app metadata. Accessible names continue to identify the product as Auth360; the raster image is decorative when adjacent product text already supplies that name.

## Risks / Trade-offs

- **[Unsafe legacy linking]** → Never merge by email alone; create claim-required migration Accounts and require authenticated proof.
- **[Cross-Workspace query regression]** → Require Workspace predicates, composite constraints, non-disclosing tests, and transaction-time authorization on every affected repository method.
- **[Ambiguous legacy User ownership]** → Preserve Realm subject IDs and record migration provenance instead of fabricating a merge.
- **[Session confusion during cutover]** → Use a short compatibility window, one-way verified exchange, authorization revision bumps, and forced reauthentication at final cutover.
- **[Permission widening during rename]** → Define an explicit old-to-new permission mapping and compare effective access before enabling writes.
- **[Client assignment revocation semantics]** → Deny new authorization immediately and bind later protocol tokens/sessions to assignment revision; do not claim token revocation until that protocol capability exists.
- **[Large cross-boundary rollout]** → Deliver database, API, BFF, and UI as gated vertical slices and keep old storage intact until parity checks pass.

## Migration Plan

1. Add forward-only unified tables, compatibility columns, constraints, and indexes without changing production reads.
2. Backfill Operators into Accounts and Workspace Users; backfill Realm Users into Workspace Users plus Realm subjects; produce migration counts and collision reports without secrets.
3. Backfill role/grant, creator, invitation, session, and audit references; verify old/new effective authorization parity for migrated administrators.
4. Add unified shared contracts and API repositories/routes behind disabled-by-default readiness. Dual-read only where required; all new writes target the unified model.
5. Add Account login/session exchange, Workspace selection, invitations, roles, and Client assignments in the BFF and UI. Run browser journeys on ports 3001/3000.
6. Enable unified reads, then writes, then UI routing. Disable legacy Operator writes and advance global authorization/session revisions.
7. End the compatibility window, revoke remaining Operator and Realm User sessions/tokens, remove both legacy human identity runtimes — Operator routes/types/copy and the Realm-owned User management and per-Realm authentication modules — retire their configuration flags and console surfaces, and publish only unified capabilities.
8. After production parity and rollback windows close, apply a later forward-only cleanup migration that drops obsolete Operator tables/columns and the Realm-owned human identity tables, then update main documentation/specs.

Before step 6, rollback means disabling unified readiness and deploying the previous API/UI while leaving additive tables intact. After step 6, rollback requires the compatibility API and forced reauthentication; no reverse data migration or restoration of legacy writes is supported.
