## 1. Prerequisites and contracts

- [ ] 1.1 Verify prerequisite changes are implemented and their accepted specs match this design; record compatible migration and runtime assumptions in the change.
- [ ] 1.2 Add API-owned DTOs, validation and additive persistence for this capability; verify migration fixtures and unauthorized/foreign-context request cases.

## 2. Vertical implementation slices

- [ ] 2.1 Inventory live references and implement migration preflight plus composite constraints; verify direct SQL tests reject wrong-Realm/User sessions and cross-family successors.
- [ ] 2.2 Unify and document lifecycle enforcement across sessions, refresh and introspection; verify concurrent disable/revoke/refresh tests and offline-JWT documentation demonstrate the boundary.
- [ ] 2.3 Implement configurable bounded cleanup with lineage-aware retention; verify clock-controlled fixtures prove live data and replay evidence survive and retries are safe.
- [ ] 2.4 Publish cleanup and migration runbooks and reconcile stale OIDC statements; verify documentation matches API behavior and dry-run fixtures show bounded counts.

## 3. Integration and handoff

- [ ] 3.1 Regenerate both mode contracts with `vp run contracts:generate`; verify `vp run contracts:check` and `uv run scripts/test-api-contracts.py` where contracts change.
- [ ] 3.2 Run focused SQLx/HTTP tests plus `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings` and `cargo test --locked --workspace`; record actual results and database prerequisites.
- [ ] 3.3 Verify affected UI with `vp check`, `vp run typecheck`, `vp test run`, `vp build` and production browser fixtures in both modes; cover SSR, keyboard focus, themes, delayed context switching and secret leakage.
- [ ] 3.4 Update API/web READMEs, architecture, deployment/environment guidance and capability examples as affected; verify links, `git diff --check` and strict OpenSpec validation before requesting archive.
