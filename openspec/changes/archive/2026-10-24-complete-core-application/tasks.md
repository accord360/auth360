## 1. Boundary types and ports

- [x] 1.1 Preserve existing modules and add authentication/session commands, errors, bounded redacted secret types and eligibility/revision snapshots; verify empty/oversized inputs, exact secret preservation and redacted debug output with unit tests.
- [x] 1.2 Define password verification/dummy verification, attempt limiter, session factory and transactional storage ports with documented scope, revision, expiry and audit obligations; verify fake adapters implement every port and the application dependency tree excludes SQL/HTTP/crypto implementations.

## 2. Session lifecycle slice

- [x] 2.1 Implement scoped session validation using current consistent owner state and Jiff time; test valid sessions, missing tokens, wrong scope, disabled identities, stale revisions, revoked sessions and exact expiry boundaries.
- [x] 2.2 Implement self-service revocation through one transactional port; test cross-owner/plane denial, nonexistent target behavior, actor invalidation, current-session revocation, repeated target revocation and audit failure behavior with fake adapters.

## 3. Password authentication slice

- [x] 3.1 Implement login orchestration with attempt limiting, dummy verification, eligibility/policy checks and positive session lifetime capped at 30 elapsed days; test success, unknown identity, mismatch, revoked credentials, additional-factor requirements, limiter denial/failure, generation failure, lifetime bounds and timestamp overflow.
- [x] 3.2 Commit session issuance against expected credential/security revisions and return secrets only after success; test simulated suspension/password/policy races, audit/storage failure, wrong-owner snapshots and no silent retries or returned tokens after failed commit.

## 4. Documentation and verification

- [x] 4.1 Write the application README and update identity-core/package indexes with usage, ownership, secret handling, transaction and future real-database test obligations; verify links and example commands against manifests and include a compiling library usage example.
- [x] 4.2 Verify independent consumers cannot validate each other's tokens using separate fake stores and test adapter call ordering/absence of side effects on denied flows; report that fake tests do not prove database atomicity.
- [x] 4.3 Run `cargo fmt -p identity-core-domain -p identity-core-application --check`, `cargo clippy --locked -p identity-core-domain -p identity-core-application --all-targets -- -D warnings`, and `cargo test --locked -p identity-core-domain -p identity-core-application`; fix failures caused by this change and report only checks actually run.
- [x] 4.4 Run `openspec validate complete-core-application --strict` and inspect the scoped diff for unrelated modifications and whitespace; leave existing application runtime code and user changes untouched.
- [x] 4.5 Document every existing Rust element across core domain/application/adapters without changing behavior; verify private-item coverage by review, build all three crates' docs with `RUSTDOCFLAGS="-D warnings -D missing_docs" cargo doc --locked -p identity-core-domain -p identity-core-application -p identity-core-adapters --no-deps --document-private-items`, and run scoped doctests and formatting checks.

## Verification evidence

- Scoped core test suite: 6 domain tests, 10 application integration tests (with
  table-driven failure and race cases), and 2 doctests passed.
- Scoped formatting, Clippy with warnings denied, and Rustdoc including private
  items with warnings/missing-docs denied passed for all three core crates.
- Application normal dependency tree contains domain, Jiff and thiserror; Tokio
  and UUID are test dependencies only in the application crate.
- README links and scoped whitespace checks passed. Strict OpenSpec validation
  passed. No existing API runtime or migration was changed.
- Database transaction/concurrency guarantees are documented port obligations,
  simulated by test adapters, not verified against a production database here.
- The duplicate `add-core-authentication` proposal was folded into this original
  change and removed at the user's request. No second implementation queue remains.
