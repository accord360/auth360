## 1. Prerequisites and contracts

- [ ] 1.1 Wait for OIDC method evidence, online lifecycle checks and plane-specific account-security flows to be implemented and accepted; recheck delivered mfa_seed custody and lifecycle invariants from design.md.
- [ ] 1.2 Add API-owned DTOs, validation and additive persistence; verify migration fixtures, invalid input and unauthorized/foreign-context HTTP cases.

## 2. Vertical implementation slices

- [ ] 2.1 Implement typed plane-specific authenticators, context-bound mfa_seed references and challenge retention; verify fixtures prove no cross-Realm/plane reference and atomic single-use challenges.
- [ ] 2.2 Implement passkey registration/login using a maintained verifier; verify virtual-authenticator browser tests cover origin/RP/UV failures and valid synced credentials.
- [ ] 2.3 Implement TOTP through authorized internal custody consumption, verifier-only recovery codes and attempt limits; verify clock-controlled tests cover enrollment, replay, throttling and one-time recovery.
- [ ] 2.4 Integrate assurance policy, step-up and account-security UI; verify end-to-end tests prove sensitive actions remain blocked until required assurance and last-method guards preserve recovery.

## 3. Integration and documentation

- [ ] 3.1 Regenerate both mode contracts with `vp run contracts:generate`; verify `vp run contracts:check` and `uv run scripts/test-api-contracts.py`.
- [ ] 3.2 Run focused SQLx/HTTP/provider tests and `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace`; record actual results and prerequisites.
- [ ] 3.3 Verify affected UI with `vp check`, `vp run typecheck`, `vp test run`, `vp build` and production browser fixtures in both modes; include SSR, focus, themes, stale context and secret-canary scenarios.
- [ ] 3.4 Update affected API/web READMEs, architecture, deployment/environment guides and runnable integration examples; verify relative links and `git diff --check`.
- [ ] 3.5 Record conformance coverage, unsupported provider/protocol behavior and actual verification evidence; run strict OpenSpec validation before requesting archive.
