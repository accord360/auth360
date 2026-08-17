# Customer onboarding and sharing

Customer sign-up creates an Account — the single human identity model. An
`accounts` row holds global sign-in credentials and verified identifiers; a
`workspace_users` row holds that person's membership, profile, and lifecycle in
one Workspace. A Realm names a person through a credential-free
`realm_user_subjects` link rather than owning a separate login.

## Ownership model

Verification creates one Account, one verified email identifier, one personal
customer Workspace, and an owner membership in a single transaction. A Realm has
one immutable `workspace_id`; Clients, Resource Servers, and Scopes inherit that
boundary and record the authenticated creator. Installations that predate the
unified-identity migration were backfilled into the reserved
`wsp_legacy_platform` Workspace without inventing creator identities.

Workspace owners — `workspace_users.membership_role='owner'` — hold every
permission except `platform:write`. Narrower authority is granted by assigning a
role over a resource set, or by a direct `workspace_user_management_grants` row.
Every grant mutation increments `authorization_state.revision`, so sessions
carrying stale authority fail closed and revocation takes effect on the next
request. See [`management-authorization.md`](management-authorization.md).

## Signup readiness

Signup is fail-closed. There is no longer a dedicated enable flag: it becomes
usable only when the public routes are mounted and a delivery path exists.

```text
AUTH360_UNIFIED_IDENTITY_ENABLED=true
AUTH360_PUBLIC_UI_ORIGIN=http://localhost:3000
AUTH360_COMMUNICATION_MODE=development_log
AUTH360_SIGNUP_VERIFICATION_TTL_SECONDS=1800
AUTH360_INVITATION_TTL_SECONDS=604800
AUTH360_SIGNUP_ATTEMPTS_PER_HOUR=10
```

Two independent conditions gate it. Without `AUTH360_UNIFIED_IDENTITY_ENABLED`
the `/account/*` routes are not mounted at all. With
`AUTH360_COMMUNICATION_MODE=disabled` — the default — the communication port
returns a configuration error rather than delivering a link, and a missing
`AUTH360_PUBLIC_UI_ORIGIN` fails the same way, so no verification link can be
issued.

The development adapter is the temporary communication implementation. It writes
complete verification or invitation links only to its explicit local stderr
sink; ordinary request tracing never receives the action URL, and the
`Communication` debug implementation redacts both recipient and URL. Before
enabling signup in production, add a production communication adapter behind the
API-private port and retain the same no-secret tracing contract.

Signup start and resend return the same accepted response for registered,
pending, unknown, and throttled addresses. Passwords are Argon2id hashed before
persistence. Verification tokens are stored only as keyed verifiers, expire, and
are single use. Successful verification proceeds through normal Account sign-in
before `/onboarding`.

## Sharing and invitations

Owners share access with a normalized email and an explicit permission set.
Management permissions require their corresponding read permission, and a
composer cannot grant a permission it does not itself hold.

- A verified Account receives an active grant immediately and a console link.
- An unknown address receives an expiring pending invitation and a signup link.
- The invitation URL carries no authority token. Verifying that exact email
  activates every unexpired matching invitation transactionally.
- Owners can list, update, resend, and revoke pending invitations or active
  grants. The console refreshes from server state after each mutation.

## Deployment and rollback

Apply the forward migration before deploying API or UI code. Deploy the API with
`AUTH360_COMMUNICATION_MODE=disabled`, deploy the UI, validate Account sign-in
and ownership-filtered reads, then select a communication adapter to open
signup. Rollback is by returning the communication mode to `disabled` and
reverting application binaries; keep the forward schema and stored
ownership/grant evidence. Never remove or rewrite a shared migration after
deployment.
