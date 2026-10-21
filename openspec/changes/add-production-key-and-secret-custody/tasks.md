## 1. Prerequisites and contracts

- [x] 1.1 Verify prerequisite changes are implemented and their accepted specs match this design; record compatible migration and runtime assumptions in the change.
- [x] 1.2 Add API-owned DTOs, validation and additive persistence for this capability; verify migration fixtures and unauthorized/foreign-context request cases.

## 2. Vertical implementation slices

- [x] 2.1 Extend backend-aware key metadata and add versioned encrypted-secret persistence; verify migration fixtures cover existing local keys, remote references and context-authentication failures.
- [x] 2.2 Implement AWS KMS ES256 signing/public-key adapter; verify known-message tests verify DER-to-JOSE conversion, issuer JWKS and failure handling.
- [x] 2.3 Implement envelope encrypt/decrypt/replace/rewrap operations; verify tamper, wrong-context, concurrent-version and redaction tests pass.
- [x] 2.4 Add configuration, readiness, lifecycle controls and production runbooks; verify local/non-local startup tests prove no fallback and documented least-privilege settings match implementation.

## 3. Integration and handoff

- [x] 3.1 Regenerate both mode contracts with `vp run contracts:generate`; verify `vp run contracts:check` and `uv run scripts/test-api-contracts.py` where contracts change.
- [x] 3.2 Run focused SQLx/HTTP tests plus `cargo fmt --all --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings` and `cargo test --locked --workspace`; record actual results and database prerequisites.
- [x] 3.3 Verify affected UI with `vp check`, `vp run typecheck`, `vp test run`, `vp build` and production browser fixtures in both modes; cover SSR, keyboard focus, themes, delayed context switching and secret leakage.
- [x] 3.4 Update API/web READMEs, architecture, deployment/environment guidance and capability examples as affected; verify links, `git diff --check` and strict OpenSpec validation before requesting archive.
