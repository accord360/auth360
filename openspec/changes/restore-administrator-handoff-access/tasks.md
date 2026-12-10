# Tasks

## 1. Handoff continuation
- [x] 1.1 Resolve trusted deployment URLs in the BFF and add native handoff links and English/Hindi guidance; verify route tests and localization parity.
- [x] 1.2 Document continuation and operator fallback in both owning UI READMEs and platform infrastructure guidance; verify links.

## 2. Administrator recovery
- [x] 2.1 Clarify native administrator recovery, acknowledgment and return navigation; verify hosted route regression tests.
- [x] 2.2 Add the disposable PostgreSQL regression for never-rotated recovery, password replacement, revocation and replay protection; compile with `cargo test --locked -p customer-identity-adapters --test postgres --no-run`.
- [x] 2.3 Execute `administrator_recovery_before_initial_rotation` against an explicitly selected disposable PostgreSQL fixture against the explicitly selected memory-backed PostgreSQL fixture created for the 10 December verification pass.

## 3. Integration validation
- [x] 3.1 Run maintained UI tests/typechecks/builds and production browser journeys including handoff/recovery; run strict OpenSpec validation and record evidence/limitations.
