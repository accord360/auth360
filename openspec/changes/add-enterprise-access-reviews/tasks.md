## 1. Prerequisites and contracts

- [ ] 1.1 Wait for SCIM and broker acceptance; verify their source/grant revisions against delivered scope resolvers, audit, management notifications and lifecycle before defining review snapshots.
- [ ] 1.2 Add API-owned DTOs, validation and additive persistence; verify migration fixtures, invalid input and unauthorized/foreign-context HTTP cases.

## 2. Vertical implementation slices

- [ ] 2.1 Implement campaign/item/reviewer/decision models and authorization; verify SQLx/HTTP tests cover state transitions, reviewer isolation and self-review guards.
- [ ] 2.2 Resolve snapshot/current authority using Resource Server scope and Client-access resolvers plus accepted source/grant provenance; verify fixtures prove duplicate paths, stale revisions and last-owner constraints are represented correctly.
- [ ] 2.3 Implement idempotent revocation through owning services, dedicated enforcement status and evidence exports; verify tests cover conflicts, retry, SCIM pending outcomes and immutable safe evidence.
- [ ] 2.4 Build campaign and item pages, progress and due notifications; verify browser tests cover reviewer workflow, failed enforcement and redacted export access.

## 3. Integration and documentation

- [ ] 3.1 Regenerate both mode contracts with `vp run contracts:generate`; verify `vp run contracts:check` and `uv run scripts/test-api-contracts.py`.
- [ ] 3.2 Run focused SQLx/HTTP/provider tests and `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace`; record actual results and prerequisites.
- [ ] 3.3 Verify affected UI with `vp check`, `vp run typecheck`, `vp test run`, `vp build` and production browser fixtures in both modes; include SSR, focus, themes, stale context and secret-canary scenarios.
- [ ] 3.4 Update affected API/web READMEs, architecture, deployment/environment guides and runnable integration examples; verify relative links and `git diff --check`.
- [ ] 3.5 Record conformance coverage, unsupported provider/protocol behavior and actual verification evidence; run strict OpenSpec validation before requesting archive.
