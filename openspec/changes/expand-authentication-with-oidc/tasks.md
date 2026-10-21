## 1. Prerequisites and contracts

- [x] 1.1 Recheck delivered custody, console operations, scope entitlements and identity lifecycle against the baseline in design.md; confirm forward migrations after 20261021000008 and both deployment modes before implementation.
- [x] 1.2 Add API-owned DTOs, validation and additive persistence; verify migration fixtures, invalid input and unauthorized/foreign-context HTTP cases.

## 2. Vertical implementation slices

- [x] 2.1 Add plane-specific provider/link/authentication-transaction/session-evidence persistence; verify SQLx tests prove issuer/subject uniqueness, replay rejection and plane isolation.
- [x] 2.2 Implement OIDC start/callback, provider administration and verified linking; verify provider fixtures cover Google/Microsoft/custom discovery, nonce/state/issuer/audience failures and disabled providers.
- [x] 2.3 Generalize Realm resolve_session, OAuth require_live_session and access_token_is_live around method evidence while preserving password onboarding and lifecycle locks; verify external-only consent/code exchange/refresh/introspection/UserInfo, disable, method revocation, signup/invitations, claim_required identities and logout.
- [x] 2.4 Build native password enrollment, method-aware login/account-security pages and separate management/Realm password-setup reminders; verify browser tests prove persistent reminders, successful dismissal after setup and suppression under SSO-only policy.

## 3. Integration and documentation

- [x] 3.1 Regenerate both mode contracts with `vp run contracts:generate`; verify `vp run contracts:check` and `uv run scripts/test-api-contracts.py`.
- [x] 3.2 Run focused SQLx/HTTP/provider tests and `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace`; record actual results and prerequisites.
- [x] 3.3 Verify affected UI with `vp check`, `vp run typecheck`, `vp test run`, `vp build` and production browser fixtures in both modes; include SSR, focus, themes, stale context and secret-canary scenarios.
- [x] 3.4 Update affected API/web READMEs, architecture, deployment/environment guides and runnable integration examples; verify relative links and `git diff --check`.
- [x] 3.5 Record conformance coverage, unsupported provider/protocol behavior and actual verification evidence; run strict OpenSpec validation before requesting archive.

Verification commands, counts and skipped fixture boundaries are recorded in
[conformance.md](conformance.md).
