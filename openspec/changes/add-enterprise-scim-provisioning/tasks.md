## 1. Prerequisites and contracts

- [ ] 1.1 Verify prerequisite changes are implemented and accepted specs match the referenced design; record compatible migration/runtime assumptions in this change.
- [ ] 1.2 Add API-owned DTOs, validation and additive persistence; verify migration fixtures, invalid input and unauthorized/foreign-context HTTP cases.

## 2. Vertical implementation slices

- [ ] 2.1 Implement source/target mappings and source-owned authority provenance; verify database tests prove Organization isolation and independent memberships survive deprovisioning.
- [ ] 2.2 Implement authenticated SCIM Users/Groups and advertised metadata; verify protocol tests cover PATCH, supported filters, ETags, pagination and SCIM errors.
- [ ] 2.3 Implement assignment outbox, outbound SCIM adapter and reconciliation; verify mock-target tests cover retries, duplicate responses, partial failures and deprovisioning.
- [ ] 2.4 Build provisioning resource pages, drift views and actionable notices; verify browser tests demonstrate pending/failed states, safe retry and dry-run revision conflicts.

## 3. Integration and documentation

- [ ] 3.1 Regenerate both mode contracts with `vp run contracts:generate`; verify `vp run contracts:check` and `uv run scripts/test-api-contracts.py`.
- [ ] 3.2 Run focused SQLx/HTTP/provider tests and `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace`; record actual results and prerequisites.
- [ ] 3.3 Verify affected UI with `vp check`, `vp run typecheck`, `vp test run`, `vp build` and production browser fixtures in both modes; include SSR, focus, themes, stale context and secret-canary scenarios.
- [ ] 3.4 Update affected API/web READMEs, architecture, deployment/environment guides and runnable integration examples; verify relative links and `git diff --check`.
- [ ] 3.5 Record conformance coverage, unsupported provider/protocol behavior and actual verification evidence; run strict OpenSpec validation before requesting archive.
