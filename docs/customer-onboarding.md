# Onboarding, sharing, and revocation

Auth360 has two independent onboarding flows because it has two independent
identity planes — see [`architecture.md`](architecture.md). A **management
User** signs up once and administers Tenants and Realms; a **Realm User** is
created *by* an administrator inside one Realm and exists only to
authenticate to that Realm's own OAuth Clients. Neither flow creates the
other kind of identity.

## Management signup: one User, one Tenant, one transaction

`POST /signup/start` (`management_identity.rs`) takes an email, display
name, Tenant name, and password. If the email has no verified
`user_identifiers` row yet, it Argon2-hashes the password, upserts a
`pending_user_signups` row keyed by normalized email (a partial-index
uniqueness over unconsumed rows, so a repeat signup at the same address
refreshes rather than conflicts), and mails a `vfy`-prefixed one-time token
via `CommunicationKind::VerifySignup`. Both the registered and unregistered
paths return the identical `202 Accepted` shape, so the response cannot be
used to enumerate which addresses already have a management User.

`POST /signup/verify` consumes that token and, in one transaction:

1. creates the `users` row, its verified `user_identifiers` row, and its
   Argon2 `user_credentials` row;
2. creates the `tenants` row named by the pending signup;
3. creates the Tenant's immutable built-in **"Entire tenant"** resource set
   — four `resource_set_resource_mappings` rows, all `all_of_kind`, covering
   `tenant`/`realm`/`client`/`group` so Realms and Clients created later are
   already covered;
4. creates the `tenant_user_mappings` owner row and a `user_role_mappings`
   row over `rol_builtin_tenant_owner` bound to that resource set;
5. activates any pending Tenant invitations to this exact, now-verified
   email (see below);
6. writes the signup's `plane_audit_events` row.

A rollback at any point leaves no User, Tenant, or audit trace. The founding
User walks out of signup already able to administer their whole Tenant —
create Realms, invite members, define Groups — without a second grant step.
`POST /signup/resend` rotates the token the same non-enumerating way;
`POST /authenticate` and `POST /session/resolve`/`/session/logout` are the
ordinary session lifecycle described in
[`management-authorization.md`](management-authorization.md#authentication).

In **standalone** mode there is no signup route at all: the deployment's one
administrator comes from bootstrap (`AUTH360_BOOTSTRAP_ADMIN_IDENTIFIER`/
`_PASSWORD_VERIFIER`), receives a direct `realm_administrator` mapping over
the one configured Realm, and creates no Tenant — see
[`deployment.md`](deployment.md).

## Sharing a Tenant: invitations

`tenant_onboarding.rs` binds one normalized email to one Tenant, one
inviter, one intended `membership_role` (`owner` or `member`), and an
expiry (`AUTH360_INVITATION_TTL_SECONDS`, default 7 days, derived at read
time rather than swept). An invitation never carries a credential — joining
a Tenant creates exactly one `tenant_user_mappings` row, never a duplicate
identity.

**Activation is driven by verified email ownership, not by presenting the
token.** `POST /tenants/{id}/invitations` checks whether the invited address
already belongs to a verified management User:

- **Already verified** — the mapping is created immediately; the invitee
  gets a console link, no signup step.
- **Unknown address** — an expiring `tenant_invitations` row is created and
  a signup link is mailed. The emailed token only lets the recipient *find*
  the signup page; it proves nothing about who they are. The mapping is
  created later, inside `verify_signup`'s transaction (step 5 above), the
  moment that exact address is verified — whether that email was invited to
  one Tenant or three, all matching invitations activate together.

Owners can list, resend (rotates the link), and revoke pending invitations
through `/tenants/{id}/invitations/...`. A foreign Tenant answers not-found,
never forbidden, so an invitation route cannot be used to learn a Tenant
exists.

## Realm Users: created by an administrator, claimed by the person

Application users are not self-service. An administrator calls
`POST /tenants/{id}/realms/{r}/users` (managed) or `POST /realm/{r}/users`
(standalone) to create a Realm User — but the administrator never sets that
person's password. The new `realm_users` row starts `status='claim_required'`
with **no** `realm_user_credentials` row at all, and there is no
administrative path that flips it to `active` directly (`realm_identity.rs`
enforces this: a `PATCH` that tries is refused).

The User becomes usable only by completing a recovery:

1. An administrator (holding `user_credentials:write` over the Realm) calls
   `POST .../users/{id}/recovery`. The token is mailed to the Realm User's
   **own** address via `CommunicationKind::AccessInvitation` and never
   appears in the administrator's response — starting a recovery must not
   let the administrator complete it.
2. The person visits `/recover?token=...` in the UI and submits a new
   password to the public `POST /realm/recovery/complete` route.
   Completion verifies the identifier, sets the credential, flips
   `claim_required` → `active`, bumps `security_revision` (revoking every
   session the old, nonexistent credential could have authorized), and is
   single-use — a token replay is rejected the same way a resend rotates and
   kills the previous link.

A disabled Realm User cannot recover their way back in, and a resend after a
Realm-lifecycle change is refused the same non-enumerating way wrong
credentials are. The identical shape applies across Realm lifecycle changes:
disabling the Realm itself ends every session and every login inside it,
not only the ones a sweep happened to catch (`realm_identity.rs`'s
`resolve_session` joins `realms` and refuses on a disabled Realm even if no
sweep has run).

## Groups: two families, no path between them

- **Tenant (management) Groups** (`tenant_groups.rs`) confer management
  authority only, through `group_role_mappings` over resource sets — never
  Client access.
- **Realm Groups** (`realm_groups.rs`) confer Client access and Realm
  application roles only, through `realm_group_role_mappings` and
  `client_group_mappings` — never management permissions.

Both enforce active membership at creation (a `claim_required` Realm User or
a revoked Tenant member cannot be added) and both revoke Group-derived
authority the instant membership ends, without a sweep. See
[`management-authorization.md`](management-authorization.md) for how each
resolves into effective authority.

## Application claims and revocation

A Realm User's effective application authority — the union of direct and
Group-derived Realm roles (`realm_roles::resolve`) intersected with the
OAuth Client's approved scopes — is exactly what an issued access token
carries (8.7); the console's role/access previews call the same function, so
they cannot disagree with what a token will say. Revoking a direct role
mapping, a Group membership, or Client access takes effect on the *next*
resolution — there is no cached claim to invalidate, because nothing is
cached. See "OAuth 2.1 / OIDC is issued, not just registered" in
`architecture.md` for the authorize → hosted login → consent → token shape,
and [`management-authorization.md`](management-authorization.md)'s
"Relationship to OAuth" for why application scopes and management
permissions are never expressed in terms of each other.

Revoking a Tenant membership (`POST /tenants/{id}/users/{uid}/revoke`) is the
management-plane mirror: it removes the User's `tenant_user_mappings` row
*and* every Tenant-scoped `user_role_mappings`/Group membership in that
Tenant, leaving their identity, credential, sessions, and every other Tenant
untouched — losing one Tenant is never losing the account. A last-owner
guard refuses to leave a Tenant with no effective owner.

## Known gaps

- No admin session listing or revocation exists yet for Realm Users —
  disabling a User revokes its sessions, but there is no route to list or
  selectively revoke individual sessions.
- No audit-read API exists yet; `plane_audit.rs` is write-only, so the
  console's activity panels are a documented placeholder. See
  [`management-authorization.md`](management-authorization.md)'s "Known
  gaps" for the full list.
