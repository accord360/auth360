## 1. Prerequisites and contracts

- [ ] 1.1 Recheck delivered custody and dashboard against design.md, including supported secret purposes, Realm-only administration and missing managed-registration bindings; confirm no OIDC dependency is introduced.
- [ ] 1.2 Add API-owned DTOs, validation and additive persistence; verify migration fixtures, invalid input and unauthorized/foreign-context HTTP cases.

## 2. Vertical implementation slices

- [ ] 2.1 Define provider/template/configuration contracts and registration ownership using existing custody plus explicit same-context secret references and managed-Realm bindings; verify tests prove Realm binding, versioning and write-only secret handling.
- [ ] 2.2 Implement Salesforce/Google/Microsoft and generic authentication metadata/adapters; verify standards/provider fixtures verify declared grants and refresh behavior.
- [ ] 2.3 Implement endpoint validation and configuration tests; verify SSRF, redirect, response-bound and invalid client-secret tests pass without logging secrets.
- [ ] 2.4 Build catalog and registration table/detail/create/edit pages; verify browser tests cover managed/customer modes, unavailable providers and safe credential replacement.

## 3. Integration and documentation

- [ ] 3.1 Regenerate both mode contracts with `vp run contracts:generate`; verify `vp run contracts:check` and `uv run scripts/test-api-contracts.py`.
- [ ] 3.2 Run focused SQLx/HTTP/provider tests and `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace`; record actual results and prerequisites.
- [ ] 3.3 Verify affected UI with `vp check`, `vp run typecheck`, `vp test run`, `vp build` and production browser fixtures in both modes; include SSR, focus, themes, stale context and secret-canary scenarios.
- [ ] 3.4 Update affected API/web READMEs, architecture, deployment/environment guides and runnable integration examples; verify relative links and `git diff --check`.
- [ ] 3.5 Record conformance coverage, unsupported provider/protocol behavior and actual verification evidence; run strict OpenSpec validation before requesting archive.
