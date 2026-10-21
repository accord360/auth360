## 1. Prerequisites and contracts

- [ ] 1.1 Wait for Organizations and MFA/OIDC acceptance; verify current context/assurance contracts and delivered JWT signing/custody boundaries before selecting SAML implementation support.
- [ ] 1.2 Add API-owned DTOs, validation and additive persistence; verify migration fixtures, invalid input and unauthorized/foreign-context HTTP cases.

## 2. Vertical implementation slices

- [ ] 2.1 Implement federation/domain/policy records and DNS verification; verify tests reject stale challenges, duplicate claims and domain-only membership escalation.
- [ ] 2.2 Implement bound SAML metadata/start/ACS, explicit supported signing/verifier adapters, replay retention and certificate overlap; verify conformance fixtures cover wrapping, replay, wrong audience/recipient/request and certificate rollover.
- [ ] 2.3 Integrate OIDC/SAML routing with Organization and independent management policy, including refresh and online token enforcement; verify journeys prove SSO-only enforcement, eligible provisioning and independent identity planes.
- [ ] 2.4 Build domain/provider/policy resource pages and tested recovery procedures; verify browser tests cover test-before-enforce, read-only administration and last-admin protection.

## 3. Integration and documentation

- [ ] 3.1 Regenerate both mode contracts with `vp run contracts:generate`; verify `vp run contracts:check` and `uv run scripts/test-api-contracts.py`.
- [ ] 3.2 Run focused SQLx/HTTP/provider tests and `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace`; record actual results and prerequisites.
- [ ] 3.3 Verify affected UI with `vp check`, `vp run typecheck`, `vp test run`, `vp build` and production browser fixtures in both modes; include SSR, focus, themes, stale context and secret-canary scenarios.
- [ ] 3.4 Update affected API/web READMEs, architecture, deployment/environment guides and runnable integration examples; verify relative links and `git diff --check`.
- [ ] 3.5 Record conformance coverage, unsupported provider/protocol behavior and actual verification evidence; run strict OpenSpec validation before requesting archive.
