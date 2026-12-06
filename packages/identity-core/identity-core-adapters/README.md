# Identity core adapters

Concrete implementations of application-owned ports, selected by each backend's
composition root. Dependencies point inward to application/domain. Argon2, ring,
base64 and Tokio are infrastructure dependencies of this crate, not the domain
or the application's normal dependencies. Existing API/UI behavior is unchanged.

| Adapter | Application port | Responsibility |
| --- | --- | --- |
| `opaque_token::HmacTokenProtector` | `OpaqueTokenProtector` | Random tokens and purpose/scope/subject-bound HMAC-SHA256 verifiers |
| `clock::SystemClock` | `Clock` | Jiff system wall clock |
| `password::Argon2PasswordVerifier` | `PasswordVerifier`, `PasswordEnrollment` | Bounded exact-profile hashing, verification and real dummy work |
| `session_token::SecureSessionTokenFactory` | `SessionTokenFactory` | Independent random UUIDv4 and 256-bit bearer secret |

## Construction and injection

This example is compiled as a doctest. Initialize one verifier in a Tokio runtime
at startup and reuse it or clones for the intended resource boundary. Constructor
failure must prevent accepting password authentication traffic.

```rust
use identity_core_adapters::{
    clock::SystemClock,
    password::{Argon2Config, Argon2PasswordVerifier},
    session_token::SecureSessionTokenFactory,
};
use identity_core_application::{
    authentication::{model::SessionLifetime, password::{AuthenticatePassword, PasswordPorts}},
    ports::authentication::{AttemptLimiter, CredentialReader, SessionIssuer},
};

async fn compose<S: CredentialReader + SessionIssuer, L: AttemptLimiter>(
    store: &S, limiter: &L,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = Argon2Config::new(19_456, 2, 1, 2)?;
    let passwords = Argon2PasswordVerifier::new(config).await?;
    let tokens = SecureSessionTokenFactory;
    let clock = SystemClock;
    let _login = AuthenticatePassword::new(
        PasswordPorts {
            credentials: store, passwords: &passwords, attempts: limiter,
            tokens: &tokens, sessions: store, clock: &clock,
        },
        SessionLifetime::from_seconds(3600)?,
    );
    // Execute with a bounded command and trusted scope/source in the backend.
    Ok(())
}
```

## Password compatibility and resource limits

The default is Argon2id version 19, `m=19456` KiB, `t=2`, `p=1`, a 16-byte salt,
32-byte output and two admitted jobs. Configuration accepts memory 19456–65536
KiB, iterations 2–4, lanes 1–4 and positive concurrency. Checked multiplication
limits memory times admitted jobs to 262144 KiB. This covers Argon2 working
memory, not total process RSS; runtime stacks and other overhead are additional.

Each instance accepts **exactly its configured tuple**, not all supported tuples.
PHC preflight rejects malformed, missing, duplicate or unknown fields, unsupported
algorithms/versions, wrong encodings, salt/output sizes and cost mismatches before
expensive work. Correct passwords return true; mismatches return false; invalid
stored data returns `InvalidData`. Runtime, entropy, admission or worker failures
return sanitized `Unavailable`. The application denies login on either error.

Password bytes are preserved exactly, including whitespace and UTF-8 encoding.
Enrollment generates fresh 16-byte salts and shares verification admission.
No normalization, pepper, associated data or automatic rehashing is provided. The existing API uses peppered hashes: matching PHC cost fields alone
**does not make those hashes compatible**. Inventory credentials and design an
explicit migration/compatibility policy before connecting an existing backend.

Tokio blocking workers perform hashing. Nonwaiting semaphore admission rejects
overload immediately; admitted jobs can still queue inside Tokio's blocking pool.
Clones share permits and the dummy hash; independent instances multiply budgets.
Cancellation of an awaiting request does not stop started blocking work. Its
permit remains held until the worker exits. Runtime shutdown may wait for workers.
No adapter-owned unbounded work queue is introduced.

Initialization generates fresh private dummy password/salt bytes and hashes them
through the same bounded executor. Unknown-account verification performs real
work through the same path and discards the match result. This mitigates obvious
account timing differences without promising equal end-to-end response timing.
Secrets are copied into short-lived bounded worker buffers; Debug/errors redact
secrets, but complete memory zeroization is not guaranteed. Do not log secrets or
worker panic payloads, including through application-installed panic hooks.

## Session generation and remaining integrations

The fallible system RNG fills 48 bytes: 16 form a UUIDv4 record ID, and a disjoint
32 form the bearer secret. The token is 43 URL-safe unpadded base64 characters.
Entropy failure, even after a partial fill, returns no material and no fallback.
A record UUID is never a bearer credential. Storage must enforce uniqueness and
persist only a derived token verifier, not the bearer secret.

Persistence, rate limiting, enrollment and backend runtime wiring remain separate
work. Follow the [application storage contracts](../identity-core-application/README.md#storage-and-security-contract)
for transactional issuance/auditing and revision rechecks. Product-owned schemas
remain with their backend. SystemClock measures wall time, not monotonic elapsed
time; deterministic tests should inject a fixed clock.

## Verification

Use the [scoped core checks](../identity-core-application/README.md#verification).
Adapter tests cover fixed PHC fixtures, configuration/preflight rejection, exact
password bytes, dummy work, clone admission, cancellation, runtime/worker errors,
RNG mapping/failures and real login orchestration with fake storage/limiting.
Production RNG sample uniqueness is a smoke check, not proof of entropy quality.
The fixtures do not establish real database isolation or audit guarantees.

See the [core design](../../../docs/design/identity-core.md) for broader ownership.

## Purpose-bound opaque tokens

`HmacTokenProtector` takes a deployment-owned 32-byte key and derives a versioned
HMAC-SHA256 verifier from purpose, management/application scope, directory, subject
and exact token bytes. Verification uses constant-time MAC comparison. Generate
returns a 256-bit random bearer; persist only `TokenVerifier` bytes. Products must
supply distinct keys for their administrator/customer/challenge boundaries and
reconstruct trusted context from persistence. These mechanisms do not replace
expiry, one-use, replay, ownership or transaction checks. Debug output redacts keys,
bearers and verifiers. Existing password/session callers remain compatible.

Authenticated secret envelopes now use a narrow asynchronous application port.
The explicit local AES-256-GCM adapter binds plane/directory, subject, purpose and
record identity, uses fresh OS entropy and bounds payload size. It provides no
KMS custody or implicit production fallback; products choose their key source.

`oauth_connector` provides reusable Salesforce/custom OAuth transport, public HTTPS
destination validation, PKCE authorization construction, refresh handling and scalar
read projections. Product adapters retain directory authorization, persistence and audit.

## Provider authorization transport

`oauth_connector` validates administrator-configured OAuth endpoints and exact provider scopes,
constructs code/S256 requests, verifies a bearer-protected stable subject and handles refresh
and revocation. Google Calendar/Gmail and Salesforce presets configure authorization only.
There is no provider business-action dispatch. `vault_envelope` keeps existing connection
framing intact and explicitly reseals authenticated access material into a separate
application/authorization-bound context for backend delivery. See the
[broker guide](../../../docs/customer-provider-authorization.md).

## Salesforce OAuth compatibility

The configured Salesforce preset obtains omitted access-token expiry from its
fixed My Domain introspection endpoint on connect and refresh. Active status,
client identity, scope consistency and a future bounded expiry are required;
there is no guessed lifetime or response-selected credential destination. See the
[provider broker guide](../../../docs/customer-provider-authorization.md#salesforce-token-expiry)
for setup and failure behavior.

`ovh_kms` provides bounded regional mTLS transport and independently allowlisted ES256/envelope custody. It validates non-extractable metadata, verifies raw ES256 locally and binds versioned `OVH1` envelopes to canonical context. The injectable transport is covered by real signature, context/tamper, malformed-key and timeout fixtures. See the [operator contract](../../../infra/kubernetes/README.md#ovh-custody-profiles); fixtures do not prove live OVH access.

`relay_mail` provides the shared bounded transactional Relay360 client. Products own rendering, durable queues, idempotency identities and configuration secrets; the client owns private HTTPS handoff and strict receipt validation. See the [mail guide](../../../docs/relay360-mail.md).
