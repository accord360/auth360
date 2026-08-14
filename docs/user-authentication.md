# Realm User authentication and Sessions

Auth360 supports a deliberately small Realm User authentication substrate:
password authentication through a hosted Dioxus page and revocable application
User Sessions. It does not implement OAuth/OIDC, hosted consent, access or ID
tokens, refresh tokens, UserInfo, MFA, passkeys, recovery, or external identity
providers.

## Security boundaries

Application Users are Realm Principals. They do not reuse control-plane
Operators, `operator_sessions`, or the console BFF vault. Disabling a User never
disables a platform Operator with the same email, and deleting a Realm cannot
delete a control-plane Operator.

The API is authoritative for email normalization, active Realm/Principal/
identifier/credential checks, Argon2id verification, Session lifecycle,
authorization, and audit. The UI server forwards typed requests only. PostgreSQL
stores keyed verifiers for `uai.` interaction and `uss.` Session handles; raw
handles, passwords, password hashes, network addresses, and User agents are not
stored in audit metadata or returned by management APIs.

## Flow

```text
application server -> POST /user-authentication/interactions
                   <- opaque interaction + trusted hosted login URL

browser -> Dioxus /login/:interaction -> UI server function -> Auth360 API
        <- safe Realm presentation       password submission
        <- HttpOnly/SameSite Session cookie + safe Session metadata
```

An interaction is Realm-bound, expires quickly, and can be consumed once. Its
only current continuation kind is internal `hosted`; arbitrary redirect URLs
are not accepted. Successful password verification consumes it and creates a
new `uss_` Session with a rotated `uss.` handle in the same transaction.

Unknown email, wrong password, and cross-Realm identity attempts return the same
generic authentication error. Verification includes a dummy Argon2id path and
is bounded by a global semaphore plus persistent per-source/per-Realm attempt
buckets. Email values are never metric labels.

## Session validity

A Session resolves only while all of these remain true:

- Realm, Principal, credential, and Session are active.
- The Principal security revision matches the Session snapshot.
- Idle and absolute expiry have not passed.
- The handle verifier matches.

Activity writes are throttled and can extend only idle expiry, never absolute
expiry. User disable/enable, identifier-security changes, password replacement,
and credential revocation advance the Principal security revision. Exact and
all-Session revocation are idempotent management operations.

## Management API and authorization

The management surface is Realm- and User-scoped:

```text
GET  /v1/realms/:realm/users/:user/sessions
GET  /v1/realms/:realm/users/:user/sessions/:session
POST /v1/realms/:realm/users/:user/sessions/:session/revoke
POST /v1/realms/:realm/users/:user/sessions/revoke
```

`user_session_read`, `user_session_revoke`, and `user_session_revoke_all` are
separate permissions. Platform, Realm, and Security Administrators receive all
three; Auditors receive read only; Developer and Agent Operator receive none.
The API enforces permissions inside transactions. The console queries only when
both capability and Realm permission are present and never renders a token or
Session handle.

Audit uses `user.authentication.succeeded`, `user.authentication.denied`,
`user.session.created`, `user.session.revoked`, and `user.sessions.revoked`
with allowlisted IDs, method, count, request correlation, and attributed operator
actors for administrative revocation.

## Configuration and rollout

Authentication is disabled by default. Readiness requires Principal identity,
the User credential pepper, a separate Session verifier key, and a trusted HTTPS
hosted-login base (loopback HTTP is allowed only locally):

| Setting | Default / constraint |
| --- | --- |
| `AUTH360_USER_AUTHENTICATION_ENABLED` | `false` |
| `AUTH360_USER_SESSION_KEY` | distinct unpadded base64url 32-byte key |
| `AUTH360_HOSTED_LOGIN_BASE` | trusted HTTPS `/login` base |
| `AUTH360_USER_AUTH_INTERACTION_TTL_SECONDS` | 300; 60-600 |
| `AUTH360_USER_SESSION_IDLE_TTL_SECONDS` | 1,800; 300-86,400 |
| `AUTH360_USER_SESSION_ABSOLUTE_TTL_SECONDS` | 28,800; 900-604,800 |
| `AUTH360_USER_SESSION_ACTIVITY_UPDATE_SECONDS` | 60; 30-3,600 and below idle TTL |
| `AUTH360_USER_AUTH_ATTEMPTS_PER_MINUTE` | 20; 1-1,000 |
| `AUTH360_USER_AUTH_ARGON2_CONCURRENCY` | 4; 1-64 |

Deploy migration, API/configuration, then UI. Capabilities and routes remain
absent until readiness is complete. Rollback disables the feature flag and
preserves rows. Replacing the Session verifier key invalidates every outstanding
handle and is therefore an incident-response operation.
