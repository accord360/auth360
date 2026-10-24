## 1. Adapter boundaries and validated configuration

- [x] 1.1 Add focused password/token modules and adapter-only workspace dependencies, retaining SystemClock; verify `cargo check -p identity-core-adapters` and inspect normal dependency trees to ensure crypto/runtime libraries do not enter domain/application manifests.
- [x] 1.2 Implement validated Argon2 profile/concurrency configuration and bounded PHC preflight; test all parameter bounds, combined-memory overflow, unsupported algorithms/versions, duplicate/unknown/missing fields and invalid salt/output dimensions without invoking expensive work.

## 2. Password verification

- [x] 2.1 Implement real Argon2id verification behind PasswordVerifier with sanitized mismatch/data/operational outcomes; verify fixed fixtures, correct/wrong passwords, UTF-8 and exact whitespace preservation.
- [x] 2.2 Add shared nonwaiting admission and blocking execution; use deterministic barriers/channels to verify clone-wide capacity bounds, overload denial, runtime/join failures, and cancellation retaining permits until worker completion.
- [x] 2.3 Implement fallible asynchronous dummy initialization and same-path dummy verification; test real worker invocation, configured profile parity, entropy/worker failure and no no-op fallback or identity result.

## 3. Session material generation

- [x] 3.1 Implement fallible system-random UUIDv4 and independent 256-bit bearer generation, with URL-safe unpadded encoding; verify deterministic byte mapping, UUID bits, 43-character/32-byte token shape and the public SessionTokenFactory contract.
- [x] 3.2 Test RNG failure and partial-fill failure through private seams, debug/error redaction and repeated production-RNG generation; verify no partial material or predictable fallback and document that sample uniqueness does not prove entropy quality.

## 4. Application integration and documentation

- [x] 4.1 Wire real crypto adapters through existing application traits and AuthenticatePassword with test-only storage/limiter fixtures; verify successful login, wrong/unknown-account failures and crypto failure propagation without changing application port signatures.
- [x] 4.2 Document every new Rust element and update core/adapter guides with constructor examples, profile compatibility, resource/cancellation behavior, dependency boundaries and remaining integrations; verify relative links and compile the examples as doctests.

## 5. Validation

- [x] 5.1 Run `cargo fmt -p identity-core-domain -p identity-core-application -p identity-core-adapters --check`, `cargo clippy --locked -p identity-core-domain -p identity-core-application -p identity-core-adapters --all-targets -- -D warnings`, and `cargo test --locked -p identity-core-domain -p identity-core-application -p identity-core-adapters`; record actual results and resolve failures caused by this change.
- [x] 5.2 Run `RUSTDOCFLAGS="-D warnings -D missing_docs" cargo doc --locked -p identity-core-domain -p identity-core-application -p identity-core-adapters --no-deps --document-private-items`, `openspec validate add-core-crypto-adapters --strict`, and scoped whitespace/diff checks; confirm existing API/UI runtime code and database migrations are unchanged.

## Validation evidence

- Scoped Cargo check, formatting and Clippy (`--all-targets -- -D warnings`) passed.
- Scoped core tests: 28 tests and 3 doctests passed, including 12 new adapter tests.
- Strict Rustdoc with private items and missing-doc warnings denied passed.
- Normal dependency trees retain domain/application infrastructure boundaries.
- OpenSpec strict validation, tracked diff whitespace, untracked file whitespace
  and changed README relative-path checks passed.
- No existing API/UI runtime code or database migrations changed. Real database,
  browser and container suites were not run because this change does not wire
  the adapters into those deployables.
