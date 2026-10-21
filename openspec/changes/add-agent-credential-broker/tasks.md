## 1. Prerequisites and contracts

- [ ] 1.1 Wait for connections and Organizations acceptance; verify delivered Client-credentials/scopes/custody and preserve session-bound OAuth semantics while designing independent broker delegations.
- [ ] 1.2 Add API-owned DTOs, validation and additive persistence; verify migration fixtures, invalid input and unauthorized/foreign-context HTTP cases.

## 2. Vertical implementation slices

- [ ] 2.1 Implement workload identities, grants and trusted external subject verification; verify tests reject arbitrary IDs, wrong audience/issuer, foreign Realm and ungranted Clients.
- [ ] 2.2 Implement typed credential retrieval and authorization continuation contracts; verify contract tests cover every union branch, static placement and no refresh-token return.
- [ ] 2.3 Implement independent offline delegation lifecycle and current-policy resolution without relaxing existing OAuth session/family checks; verify clock/concurrency tests cover expired browser sessions, grant expiry, revocation and disabled User/workload.
- [ ] 2.4 Build workload/grant administration and runnable integration examples; verify browser/provider fixtures prove consent binding, personal/shared isolation and independent external-login integration.

## 3. Integration and documentation

- [ ] 3.1 Regenerate both mode contracts with `vp run contracts:generate`; verify `vp run contracts:check` and `uv run scripts/test-api-contracts.py`.
- [ ] 3.2 Run focused SQLx/HTTP/provider tests and `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace`; record actual results and prerequisites.
- [ ] 3.3 Verify affected UI with `vp check`, `vp run typecheck`, `vp test run`, `vp build` and production browser fixtures in both modes; include SSR, focus, themes, stale context and secret-canary scenarios.
- [ ] 3.4 Update affected API/web READMEs, architecture, deployment/environment guides and runnable integration examples; verify relative links and `git diff --check`.
- [ ] 3.5 Record conformance coverage, unsupported provider/protocol behavior and actual verification evidence; run strict OpenSpec validation before requesting archive.
