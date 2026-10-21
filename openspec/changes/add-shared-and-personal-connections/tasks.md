## 1. Prerequisites and contracts

- [ ] 1.1 Wait for catalog, OIDC and Organizations acceptance; recheck delivered custody/notifications and record separate provider refresh/revocation worker requirements from design.md.
- [ ] 1.2 Add API-owned DTOs, validation and additive persistence; verify migration fixtures, invalid input and unauthorized/foreign-context HTTP cases.

## 2. Vertical implementation slices

- [ ] 2.1 Implement ownership/provider/account schemas bound to existing context-checked secret records/versions and metadata lifecycle APIs; verify database tests prove ownership exclusivity, multiple-account uniqueness and Realm/Organization isolation.
- [ ] 2.2 Implement bound authorization sessions and provider callbacks; verify fixtures reject forwarded URLs, wrong users, expired state, callback replay and unregistered returns.
- [ ] 2.3 Implement refresh leases, atomic connection/secret version replacement and dedicated durable disconnect/revocation jobs; verify parallel/lost-response tests prove no stale overwrite or blind replay and distinguish remote revocation status.
- [ ] 2.4 Build shared/personal connection pages and own-account management; verify browser tests cover static setup, OAuth consent, reconnect, metadata-only views and inaccessible shared connections.

## 3. Integration and documentation

- [ ] 3.1 Regenerate both mode contracts with `vp run contracts:generate`; verify `vp run contracts:check` and `uv run scripts/test-api-contracts.py`.
- [ ] 3.2 Run focused SQLx/HTTP/provider tests and `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace`; record actual results and prerequisites.
- [ ] 3.3 Verify affected UI with `vp check`, `vp run typecheck`, `vp test run`, `vp build` and production browser fixtures in both modes; include SSR, focus, themes, stale context and secret-canary scenarios.
- [ ] 3.4 Update affected API/web READMEs, architecture, deployment/environment guides and runnable integration examples; verify relative links and `git diff --check`.
- [ ] 3.5 Record conformance coverage, unsupported provider/protocol behavior and actual verification evidence; run strict OpenSpec validation before requesting archive.
