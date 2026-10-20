## 1. Prerequisites and contracts

- [ ] 1.1 Verify prerequisite changes are implemented and their accepted specs match this design; record compatible migration and runtime assumptions in the change.
- [ ] 1.2 Add API-owned DTOs, validation and additive persistence for this capability; verify migration fixtures and unauthorized/foreign-context request cases.

## 2. Vertical implementation slices

- [ ] 2.1 Implement overview and audit-read projections with scoped cursors; verify HTTP tests prove permission filtering, stable pagination, empty state and redaction.
- [ ] 2.2 Add Realm and own-account session APIs with revocation audit/outbox effects; verify tests prove selective revoke, all-session revoke, family invalidation and Tenant isolation.
- [ ] 2.3 Add notification/read-state/outbox migrations and idempotent processing; verify SQLx tests prove rollback, deduplication, read ownership and concurrent delivery.
- [ ] 2.4 Build live overview, activity tables, session controls and notification bell/inbox; verify browser journeys prove read persistence, safe deep links and actionable loading/error states.

## 3. Integration and handoff

- [ ] 3.1 Regenerate both mode contracts with `vp run contracts:generate`; verify `vp run contracts:check` and `uv run scripts/test-api-contracts.py` where contracts change.
- [ ] 3.2 Run focused SQLx/HTTP tests plus `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings` and `cargo test --locked --workspace`; record actual results and database prerequisites.
- [ ] 3.3 Verify affected UI with `vp check`, `vp run typecheck`, `vp test run`, `vp build` and production browser fixtures in both modes; cover SSR, keyboard focus, themes, delayed context switching and secret leakage.
- [ ] 3.4 Update API/web READMEs, architecture, deployment/environment guidance and capability examples as affected; verify links, `git diff --check` and strict OpenSpec validation before requesting archive.
