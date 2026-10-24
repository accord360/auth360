# Implementation and conformance — 2026-10-22

Delivered on top of `074e255`, preserving both deployment modes and independent
management/Realm identities. Migration `20261022000001` follows the delivered
custody/context migrations; no shared historical migration was changed.

## Coverage

| Behavior | Evidence |
| --- | --- |
| Additive schema, subject/provider uniqueness, cross-Realm ownership | `federation::tests::identity_context_and_provider_revocation_are_enforced_in_sql`; existing populated migration fixtures |
| Google/Microsoft/custom discovery and signed upstream ID tokens | `management_external_signup_checks_signed_claims_browser_binding_and_replay`, `realm_external_sessions_are_password_independent_and_plane_isolated`, `microsoft_discovery_selects_client_secret_post` |
| PKCE, nonce, issuer, audience, signature, expiry/future issuance, verified email, browser binding, replay | Signed RSA fixtures in `src/federation/tests.rs`; transport URL/address refusal tests |
| Global deployment authority, revision conflicts, encrypted write-only credentials, foreign Tenant denial | `provider_http_authority_revision_and_invited_external_signup` |
| Explicit linking, email collision, final-method refusal, policy, enrollment, reminder resolution | `password_enrollment_policy_linking_and_last_method_are_enforced` |
| Disabled/claim-required identities, expired transaction, changed provider configuration, logout | `realm_lifecycle_expired_transactions_and_logout_fail_closed` |
| External-only consent, rotated interaction, code exchange, refresh, introspection, UserInfo, method revocation | `oauth::tests::external_only_oidc_sessions_complete_every_online_token_stage` |
| Both native account planes, persistent reminders, password enrollment, SSO-only suppression, keyboard focus, no hydration | `apps/auth360-web/tests/federation.spec.ts`, both production modes |
| Native provider administration, immutable issuer/client identity, no stored-secret display | Native route unit tests and production provider-administration browser case |
| Secret handling, callbacks, server-bound continuations | `src/server/federation.test.tsx`; existing origin/CSRF tests; production secret-canary guard |
| Existing session/bootstrap/password/role/scope behavior | Full Rust workspace regression suite and production route-parity/browser suite |

The protocol library chooses supported `client_secret_basic` or
`client_secret_post` from discovery; public clients use request-body client IDs.
Opaque five-minute transactions retain only keyed verifiers. Each discovery/
exchange sequence has an eight-second deadline. State, nonce and PKCE are
separated by purpose, plane and Realm. Native callbacks accept only API-issued
session and interaction continuations. Audit events accompany provider/link/
credential mutations and transaction creation/consumption; no upstream token or
credential value enters audit metadata.

## Delivery details

- Readiness needed the same generalization as session validation: discovery and
  the Realm onboarding projection now recognize active external links, without
  weakening Client configuration or signing readiness.
- Management password reminders use their own source key; Realm readiness
  reconciliation only resolves its `setup:*` notices. Realm account notices
  have separate persistence and ownership.
- Password policy is explicit in `users.local_password_allowed`,
  `realm_users.local_password_allowed` and `realms.local_password_allowed`.
  Enterprise policy administration is not part of this change; the operator
  applies policy under the owning transaction locks. Password enrollment,
  login, current password sessions and Realm recovery enforce the policy.
- Provider configuration is a native collection/new/edit document because it
  accepts client secrets. Metadata is typed through the generated contracts;
  passwords and provider secrets never enter a hydrated form or loader.
- Browser provider protocol transport is not mocked into production. Browser
  fixtures seed external session evidence in disposable databases; the Rust
  fixtures separately drive actual signed upstream exchanges and complete
  downstream OAuth use.

## Verification

Commands and final results are recorded here after completion. Earlier failures
found a password-only readiness gate, a global permission spelling mismatch and
older test fixtures that conflated password reminders with Realm setup or ran
new handlers against a pre-upgrade schema. Those issues were corrected rather
than bypassing validation.

- `vp run contracts:generate` and `vp run contracts:check`: passed; 173 managed
  and 123 standalone operations, complete router coverage.
- `uv run scripts/test-api-contracts.py`: 3 passed.
- `vp check`, `vp run typecheck`, `vp test run`: passed; 58 web unit tests.
- `vp build`: passed. Existing third-party module-level `use client` warnings
  remain; the production native forms contain no hydration scripts.
- Production browser run with `--verify-build-secrets`: passed; managed 19
  tests, standalone 16, plus one unavailable-upstream case per mode. Build
  secret canary absent from 132 published files/maps. Each mode covered all
  applicable parity routes, including SSR, themes and context switching.
- Browser skips in that run: signing-disabled fixture not selected in either
  mode; managed signup/verification/Tenant administration do not apply in
  standalone. Unavailable-upstream is deliberately skipped in the healthy run
  and executed separately. Skips are not counted as passing coverage.
- `cargo fmt --all --check`: passed.
- `cargo clippy --locked --workspace --all-targets -- -D warnings`: passed.
- Python Ruff lint/format and relative documentation links: passed.

- Final `cargo test --locked --workspace`: 319 passed (279 API unit tests,
  migration/schema/cutover integration suites and 7 resource-server tests), zero
  failures. SQLx used disposable databases on the local PostgreSQL instance.
- Final Clippy with `-D warnings`, Rust formatting, web typecheck and Python Ruff:
  passed. Documentation validation checked 129 relative links with no missing targets.

- Final production browser rerun including provider administration: managed
  20 passed, standalone 17 passed, plus one unavailable-upstream test per mode.
  All 5 federation browser cases passed in each mode. The same documented
  mode/fixture skips remain (2 managed, 5 standalone); all applicable parity
  routes were visited.
- Strict OpenSpec validation and `git diff --check`: passed. No live provider
  registration, production deployment, archive or Git commit was performed.

## Supported boundary

See [the operator guide](../../../../docs/federated-authentication.md) for exact
callbacks, signup/invitation rules, custody, policy and rollout. Google and
Microsoft are deterministic provider fixtures, not a claim of live-provider or
OpenID Foundation certification. Production registrations/credentials are not
created by repository tests.

Unsupported: private-network/HTTP upstream providers, Microsoft multi-tenant
issuer aliases, automatic email merges, upstream token storage, upstream logout,
SAML, passkeys/MFA and enterprise policy administration. Provider signing
algorithms must be supported by `openidconnect` and the advertised JWKS; no
unsigned token acceptance or upstream assurance promotion is introduced.

## Development startup incident — 2026-10-22

The dev watcher applied migration `20261022000001` while implementation was in
progress. Later additions and whitespace edits changed its checksum and caused
SQLx `VersionMismatch` on restart. Disposable fresh-database tests did not detect
that applied-file change. An applied migration must remain immutable even before
its first Git commit.

During investigation the local database was replaced/reset outside this repair:
its migration timestamps changed, it had zero Users, and it recorded the complete
migration checksum `8b085323947d5af6613ececbd7f764764619fa0bd930a7e65098a5973c5ef3c8c71815f078bf546691b68ad3c27878f9`.
The source was matched to that exact currently applied version without changing
SQLx history or resetting the database. A checksum regression test now pins it.
A fresh API process started against that database and returned HTTP 200 for both
`/health` and `/authentication/providers`. The existing `/ready` response remains
503 because bootstrap is uninitialized on the empty database; this is separate
from the resolved migration startup failure.

## Completion verification — 2026-10-24

Follow-up fixes provide encrypted provider credential envelopes in explicit
local_dev mode using the configured development key; production KMS remains
fail-closed. Envelope tests cover restart, context binding, wrong keys and
tampering. Provider HTTP tests use actual local custody initialization.
Native save failures distinguish unavailable custody. Unauthorized management
provider administration now renders access guidance instead of a bare error,
without granting Tenant owners platform provider authority.

Current frontend check/typecheck/build and all 64 unit tests passed. Contracts
cover 175 managed and 125 standalone operations; all three contract-script tests
passed. The Rust workspace passed 324 tests, followed by two added OAuth
retirement regressions and a clean sequential retry of the fixture collision.
Clippy with warnings denied, formatting and strict OpenSpec validation passed.
The production build secret canary was absent from 148 published files/maps.
The final browser results are recorded below. These remain deterministic
provider tests, not a claim of live Google/Microsoft certification.


Final production browser run passed: managed 20 and standalone 17 tests,
plus one unavailable-upstream test per mode. Every applicable parity route was
covered. Healthy-run skips: 2 managed and 5 standalone (signing-disabled fixture
not selected, unavailable upstream tested separately, and managed-only signup/
Tenant cases in standalone). Skips are not counted as passing coverage.
Final deletion screenshots were inspected at 1440px and 375px in both modes.
