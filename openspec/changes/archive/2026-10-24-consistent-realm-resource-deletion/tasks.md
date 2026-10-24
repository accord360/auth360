## 1. API and persistence
- [x] 1.1 Inventory user/client foreign keys, uniqueness and protocol lookups; document the retirement/filter matrix in design.md and verify each dependent table is accounted for.
- [x] 1.2 Add forward-only retirement migration and active-identity uniqueness; verify SQLx fixtures preserve lineage and allow recreation with distinct identity.
- [x] 1.3 Implement scoped user/client DELETE operations with dependency conflict, revocation and atomic audit; verify SQLx/router tests for success, forbidden, foreign Realm, missing, repeated deletion and rollback.
- [x] 1.4 Enforce retirement in login, federation, sessions, authorization code, refresh and assignment paths; verify rejection and concurrency regression tests.

## 2. Console
- [x] 2.1 Export both mode contracts and typed server functions; verify contracts:check and typecheck.
- [x] 2.2 Add shared Delete confirmation to user, client, group, role and resource details; verify consistent placement, keyboard cancellation, pending state and error handling.
- [x] 2.3 Add dependency guidance and collection navigation after success; verify failures keep the current detail and context switches clear transient state.

## 3. Verification and documentation
- [x] 3.1 Run production browser deletion journeys for all five asset kinds in managed and standalone fixtures, including cancellation, dependency conflicts and unauthorized views; inspect narrow/wide screenshots.
- [x] 3.2 Update API/web READMEs and lifecycle documentation with deletion semantics, token expiry and rollback constraints; verify links and commands.
- [x] 3.3 Run vp check, vp run typecheck, vp test run, vp build, vp run contracts:check, cargo fmt --all --check and focused Rust integration tests; record actual results and validate this OpenSpec change.

Verification details and boundaries: [conformance.md](conformance.md).
