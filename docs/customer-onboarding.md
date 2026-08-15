# Customer onboarding and sharing

Customer accounts use the Operator identity plane. They are deliberately not
Realm Users: Operators manage Auth360, while Realm Users authenticate to the
applications configured inside a Realm.

## Ownership model

Verification creates one Operator, one verified email identifier, one personal
customer workspace, and an owner membership in a single transaction. A Realm
has one immutable `workspace_id`; Clients, Resource Servers, and Scopes inherit
that boundary and record the authenticated creator. Existing installations are
backfilled into the reserved `wsp_legacy_platform` workspace without inventing
creator identities.

Workspace owners can see every Realm and descendant in their workspace. Direct
Realm grants inherit to matching Realm resources according to their exact
permission codes. Direct Client grants apply only to that Client and never
expose Resource Server, Scope, key, User, Session, or audit detail. Platform
Administrator assignments remain globally compatible. Every grant mutation
increments the authorization revision, so sessions carrying stale authority
fail closed and immediate revocation takes effect on the next request.

## Signup readiness

Signup is disabled by default. Local development requires the complete Operator
access configuration plus:

```text
AUTH360_CUSTOMER_SIGNUP_ENABLED=true
AUTH360_PUBLIC_UI_ORIGIN=http://localhost:3000
AUTH360_SIGNUP_VERIFICATION_TTL_SECONDS=1800
AUTH360_INVITATION_TTL_SECONDS=604800
AUTH360_SIGNUP_ATTEMPTS_PER_HOUR=10
AUTH360_COMMUNICATION_MODE=development_log
```

The development adapter is the temporary communication implementation. It
writes complete verification or invitation links only to its explicit local
sink; ordinary request tracing receives no token. Production rejects this mode.
Before enabling signup in production, add a production communication adapter
behind the API-private port and retain the same no-secret tracing contract.

Signup start and resend return the same accepted response for registered,
pending, unknown, and throttled addresses. Passwords are Argon2id hashed before
persistence. Verification tokens are stored only as keyed verifiers, expire,
and are single use. Successful verification redirects through the normal
Operator login flow before `/onboarding`.

## Sharing and invitations

Owners share a Realm or exact Client with a normalized email and an explicit
permission set. Manage permissions require their corresponding read permission;
target allowlists prevent a Client grant from escalating to Realm or platform
authority.

- A verified Operator receives an active grant immediately and a console link.
- An unknown address receives an expiring pending invitation and a signup link.
- The invitation URL carries no authority token. Verifying that exact email
  activates every unexpired matching invitation transactionally.
- Owners can list, update, resend, and revoke pending invitations or active
  grants. The console refreshes from server state after each mutation.

## Deployment and rollback

Apply the forward migration before deploying API or UI code. Deploy the API with
signup disabled, deploy the UI, validate Operator login and ownership-filtered
reads, then select a communication adapter and enable signup. Rollback is by
turning signup off and reverting application binaries; keep the forward schema
and stored ownership/grant evidence. Never remove or rewrite the shared
migration after deployment.
