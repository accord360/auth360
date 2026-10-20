## 1. Prerequisites and contracts

- [ ] 1.1 Verify prerequisite changes are implemented and accepted specs match the referenced design; record compatible migration/runtime assumptions in this change.
- [ ] 1.2 Add API-owned DTOs, validation and additive persistence; verify migration fixtures, invalid input and unauthorized/foreign-context HTTP cases.

## 2. Vertical implementation slices

- [ ] 2.1 Add plane-specific provider/link/authentication-transaction/session-evidence persistence; verify SQLx tests prove issuer/subject uniqueness, replay rejection and plane isolation.
- [ ] 2.2 Implement OIDC start/callback, provider administration and verified linking; verify provider fixtures cover Google/Microsoft/custom discovery, nonce/state/issuer/audience failures and disabled providers.
- [ ] 2.3 Generalize session and Realm issuance checks while preserving password onboarding; verify HTTP journeys cover external-only accounts, signup/invitations, claim_required identities, refresh and logout.
- [ ] 2.4 Build native password enrollment and method-aware login/account-security pages; verify browser tests prove persistent reminders, successful dismissal after setup and suppression under SSO-only policy.

## 3. Integration and documentation

- [ ] 3.1 Regenerate both mode contracts with `vp run contracts:generate`; verify `vp run contracts:check` and `uv run scripts/test-api-contracts.py`.
- [ ] 3.2 Run focused SQLx/HTTP/provider tests and `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace`; record actual results and prerequisites.
- [ ] 3.3 Verify affected UI with `vp check`, `vp run typecheck`, `vp test run`, `vp build` and production browser fixtures in both modes; include SSR, focus, themes, stale context and secret-canary scenarios.
- [ ] 3.4 Update affected API/web READMEs, architecture, deployment/environment guides and runnable integration examples; verify relative links and `git diff --check`.
- [ ] 3.5 Record conformance coverage, unsupported provider/protocol behavior and actual verification evidence; run strict OpenSpec validation before requesting archive.
