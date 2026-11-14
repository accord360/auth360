# Identity core

Shared Rust libraries for the planned customer and workforce backends. Each
backend embeds the libraries and supplies its own persistence, policies and
configuration; there is no shared authentication server or identity database.

| Crate | Responsibility |
| --- | --- |
| [Domain](identity-core-domain/README.md) | Scoped identity, credential and session lifecycle values |
| [Application](identity-core-application/README.md) | Password login, session validation/revocation and outbound ports |
| [Adapters](identity-core-adapters/README.md) | Jiff system clock, bounded Argon2id verification and secure session material |

The repository root is the Cargo workspace. This grouping folder is not a crate
or a nested workspace. Dependencies point from adapters to application/domain,
never from domain or application to adapters. Capability-specific traits and
constructor injection implement the SOLID dependency boundaries.

The application workflows are implemented against ports. Production database and rate-limiting adapters and backend integration
are still required. Existing API behavior, identity planes and UI remain unchanged.

See the [application guide](identity-core-application/README.md) for usage,
security contracts and checks, and the [design](../../docs/design/identity-core.md)
for the broader direction, including capabilities not yet implemented.

Shared adapters also implement bounded password enrollment and purpose/scope/subject-bound
opaque HMAC token verifiers. These are cryptographic mechanisms, not a complete signup
or recovery workflow; customer/workforce products own those policies and transactions.

Passkey domain/application modules now provide explicit deployment/product/directory,
browser, purpose, target and revision-bound ceremonies, five-minute expiry, limiting
and atomic-store contracts. The shared WebAuthn adapter supplies high-level
registration/assertion verification, server-only state encoding, required UV,
immutable backup eligibility and suppressed vendor trace material. Products must
implement the persistence/eligibility/audit contracts; the core does not create
accounts or decide recovery policy. See the
[Customer Identity passkey guide](../../docs/customer-passkeys.md).

Authenticated secret envelopes now use a narrow asynchronous application port.
The explicit local AES-256-GCM adapter binds plane/directory, subject, purpose and
record identity, uses fresh OS entropy and bounds payload size. It provides no
KMS custody or implicit production fallback; products choose their key source.

Provider authorization uses exact upstream scope sets in the domain and durable refresh/
disconnect ports in the application layer. Shared adapters implement OAuth authorization,
account proof, token refresh and revocation, with bounded destinations. Provider business API
operations belong to consuming applications. Customer Identity owns application consent and
backend token delivery; see the [broker guide](../../docs/customer-provider-authorization.md).
