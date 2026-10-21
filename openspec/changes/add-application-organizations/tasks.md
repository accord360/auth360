## 1. Prerequisites and contracts

- [ ] 1.1 Wait for OIDC acceptance; recheck the delivered dashboard, scope_authority/client_access/realm_roles resolvers and lifecycle context constraints described in design.md.
- [ ] 1.2 Add API-owned DTOs, validation and additive persistence; verify migration fixtures, invalid input and unauthorized/foreign-context HTTP cases.

## 2. Vertical implementation slices

- [ ] 2.1 Add Organization/membership/invitation/client-assignment persistence and APIs; verify SQLx/HTTP tests prove Realm isolation, uniqueness and last-owner protection.
- [ ] 2.2 Implement invitation acceptance and own-membership/context APIs; verify fixtures prove single-use acceptance and unauthorized Organization selection fails.
- [ ] 2.3 Bind optional Organization context through interactions, codes, consent, families, issuance and online token checks; verify scope bounds, refresh after membership/Client-assignment revocation, unrelated memberships and Realm-only Client compatibility.
- [ ] 2.4 Build Organization tables/detail/edit/invitation and membership dialogs; verify browser journeys cover multi-Organization users, read-only access and stale-context clearing.

## 3. Integration and documentation

- [ ] 3.1 Regenerate both mode contracts with `vp run contracts:generate`; verify `vp run contracts:check` and `uv run scripts/test-api-contracts.py`.
- [ ] 3.2 Run focused SQLx/HTTP/provider tests and `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace`; record actual results and prerequisites.
- [ ] 3.3 Verify affected UI with `vp check`, `vp run typecheck`, `vp test run`, `vp build` and production browser fixtures in both modes; include SSR, focus, themes, stale context and secret-canary scenarios.
- [ ] 3.4 Update affected API/web READMEs, architecture, deployment/environment guides and runnable integration examples; verify relative links and `git diff --check`.
- [ ] 3.5 Record conformance coverage, unsupported provider/protocol behavior and actual verification evidence; run strict OpenSpec validation before requesting archive.
