## Why

The core application now orchestrates authentication through ports, but only test
implementations exist for password verification and session-token generation.
Reusable concrete crypto adapters are needed before either identity backend can
wire those workflows to real credentials.

## What Changes

- Add an Argon2id password verifier implementing the existing PasswordVerifier
  port, including real dummy verification for unknown accounts.
- Validate encoded-hash format and cost parameters before expensive work; bound
  concurrent blocking verification and fail closed on overload or dependency failure.
- Add a secure SessionTokenFactory producing independent random session IDs and
  256-bit opaque bearer tokens without predictable fallbacks.
- Preserve SOLID boundaries through focused adapters and narrow internal test
  seams; keep infrastructure dependencies out of domain/application crates.
- Add crypto fixtures, failure/concurrency tests, application-port integration
  coverage, Rustdoc and constructor/configuration examples.
- Non-goals: password enrollment/rehashing, legacy-hash migration, database or
  rate-limiting adapters, persisted token verifiers, endpoints, UI, OAuth/JWT signing,
  MFA, recovery, or deployment integration. Existing SystemClock remains available.

## Capabilities

### New Capabilities

- `core-crypto-adapters`: bounded password verification and secure opaque session
  material generation behind the existing application contracts.

### Modified Capabilities

None. The accepted `core-application-authentication` contract remains unchanged;
this adds concrete implementations of its crypto ports.

## Impact

Primary changes are in `packages/identity-core/identity-core-adapters`, its tests
and documentation, plus workspace lock metadata. Reuse workspace Argon2, ring,
base64, UUID and Tokio dependencies; enable Tokio's synchronization feature in
the adapter crate for shared admission control. No new HTTP APIs, database
migrations, environment variables, UI routes or deployment changes are needed.
Configure the adapters through validated constructors in future composition roots.
Existing application/domain port signatures and the running API are unchanged.

The initial verifier accepts only its explicitly configured Argon2id profile.
It does not automatically support every existing stored hash or migrate current
API credentials; backend integration must inventory compatibility first.
