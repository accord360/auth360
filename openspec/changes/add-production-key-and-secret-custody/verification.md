# Implementation assumptions and verification

Prerequisites `harden-identity-data-and-lifecycle` and
`unify-realm-role-scope-entitlements` are implemented and archived. Their accepted
specs preserve two identity planes, transaction-bound audit/outbox writes, scope
entitlements and refresh rotation. Custody does not change their identity model.

The additive migration preserves existing local-key bytes and makes private
columns nullable only for remote references. Existing password/session/token
verifiers remain one-way. Both modes share the custody handlers. Cloud resources
and policies are provisioned by the operator, outside this change.

## Completed checks (2026-10-21)

- `cargo test --locked --workspace`: 269 API unit/SQLx tests, 33 migration integration tests, and 7 example tests passed. The added local/non-local fallback configuration test also passed in a focused run (270 API tests total covered).
- `cargo fmt --all --check` and `cargo clippy --locked --workspace --all-targets -- -D warnings`: passed.
- SQLx tests used the local PostgreSQL service on port 55432 with a CREATEDB role and disposable databases. No customer database was migrated or reset by validation.
- Focused custody coverage passed: legacy local-key migration, remote rows without private bytes, direct plane/Realm foreign-key rejection, immutable context/tamper rejection, concurrent replacement, rewrap, retirement, audit redaction, managed/standalone authority and metadata, KMS signatures/JWKS, outage rollback, and fail-closed readiness.
- `vp run contracts:generate`, `vp run contracts:check`, and `uv run scripts/test-api-contracts.py`: passed; 153 managed and 103 standalone API operations, plus 3 automation tests.
- `vp check`, `vp run typecheck`, `vp test run`, `vp build`: passed; 53 frontend tests in 14 files. Native credential documents were checked for non-hydration, error redaction and cross-origin rejection.
- Production browser harness: managed 15 passed / 2 mode-inapplicable skipped; standalone 12 passed / 5 mode-inapplicable skipped. Unavailable-upstream checks passed separately in both modes. Applicable route parity, SSR, context switching, themes, focus and secret guards passed. The build-secret scan found no canary in 132 published files/maps.
- Browser verification caught and corrected a custody link shown to a standalone administrator lacking `keys:rotate`. A notification test now uses the existing refresh control to wait for concurrent bounded outbox delivery rather than assuming another transaction has committed.
- Both production Docker images built successfully. `python3 scripts/web-runtime-checks.py` passed management/standalone TLS origin, SSR, secure cookies, CSRF, correlation, graceful drain and missing-configuration checks.
- Changed Markdown links, `git diff --check`, and strict change validation passed.

## Deployment boundary

No AWS resources were provisioned and no customer AWS credentials were used.
KMS behavior is exercised through an injectable transport. A live AWS smoke test
and verification of deployment-specific IAM/key policies remain operator release
checks, as permitted by the approved design. There is no plaintext cache and no
administrative decrypt endpoint.

Migration `20261021000007` adds custody without changing existing local bytes;
`20261021000008` is a forward-only follow-up enforcing explicit ownership on
version rows. Both are retained unchanged after publication.

