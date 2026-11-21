# Customer identity UI verification

Verified locally on 2026-10-25. Implementation lives in `apps/customer-identity-ui`;
fixtures are test infrastructure and are not shipped as the UI. No migration or
platform/workforce application change is required. The active change is not archived.

## Executed checks

- `vp install --frozen-lockfile`: workspace installation succeeded.
- `vp check apps/customer-identity-ui`: formatting, lint and types passed without warnings.
- `vp run --filter @auth360/customer-identity-ui typecheck`: passed.
- `vp test run --project customer-ui`: four configuration/cookie tests passed.
- `vp run --filter @auth360/customer-identity-ui build`: production SSR build passed.
- `vp run customer-contracts:generate` and `vp run customer-contracts:coverage`: generated contracts and drift/inventory checks passed for all 154 required business operations.
- `python3 scripts/test-customer-api-contracts.py`: two contract-gate tests passed.
- `python3 scripts/customer-ui-catalog.py`: regenerated the closed UI operation catalog and dispatcher; formatting is part of generation.
- `cargo fmt --all --check`: passed.
- `cargo clippy --locked -p customer-identity-adapters -p customer-identity-application -p customer-identity-api-server --all-targets -- -D warnings`: passed.
- `cargo test --locked -p customer-identity-application -p customer-identity-adapters`: 23 tests/doctests passed; PostgreSQL tests were executed separately rather than counted as skipped successes.
- `cargo test --locked -p identity-core-domain -p identity-core-application -p identity-core-adapters`: 38 tests/doctests passed.
- `CUSTOMER_TEST_DATABASE_URL=postgres://postgres:postgres@localhost:5432/postgres cargo test --locked -p customer-identity-adapters --test postgres -- --ignored --test-threads=4`: all 35 isolated PostgreSQL tests passed.
- Ruff lint/format for the three new Python scripts and lint for the extended RP fixture: passed.
- `git diff --check`: passed.

## Browser and runtime evidence

Run the production-built UI with the real API, randomly named disposable PostgreSQL
database, SMTP sink, controlled ES256 provider and independent validating RP:

```sh
CUSTOMER_UI_TEST_TRACE_ENDPOINT=http://127.0.0.1:4318/v1/traces \
CUSTOMER_UI_TEST_JAEGER_URL=http://127.0.0.1:16686 \
uv run scripts/customer-ui-smoke.py
```

Final full run: **19 browser tests passed**, followed by all runtime and Jaeger assertions.

The browser suite covers administrator bootstrap/rotation, customer signup and
activation, invitations in both planes, recovery, verification, password enrollment,
external login/link/unlink/denial, one-time client credentials, session revocation,
organization invitations and ownership transfer, solo and organization-bound RP
consent, rejected nonmembers, current permission changes, stale revisions, CSRF,
foreign contexts, delayed document responses, concurrent SSR, browser storage,
keyboard focus, all eight theme combinations and narrow layouts. Native sensitive
journeys run with JavaScript disabled. The real login limiter has its own assertion;
other cases reset only the disposable fixture database's attempt counters between
cases so minute boundaries do not make unrelated tests interfere.

The same harness verifies a fresh UI process accepts an existing sealed session,
collector outage, API outage/recovery, production startup failure without keys,
secret canaries absent from logs/assets, and UI/API trace correlation in Jaeger.
The browser tests are operation-family integration coverage; the PostgreSQL tests
supply the detailed transactional authorization/lifecycle matrix. This is not a
claim that every possible combination of every API field was browser-tested.

## Inventory-to-evidence map

| Design inventory row | Browser positive and negative/error evidence | Detailed API invariant evidence (`tests/postgres.rs`) |
| --- | --- | --- |
| Administrator login/recovery/rotation | Bootstrap rotation; native recovery and login; rate limit and CSRF | `administrator_http_rotation_and_directory_lifecycle`, `administrator_invitations_grants_recovery_and_final_owner` |
| Administrator invitation/recovery links | Native accept/recovery; clean proof URLs and replay rejection | `administrator_invitations_grants_recovery_and_final_owner` |
| Administrator account/sessions | Account/session screens, restart and unavailable API; current session validation | `customer_http_isolation_and_online_revocation`, administrator HTTP tests |
| Administrators/grants/lifecycle | Inventory screens, scoped delegate cannot create, grant revocation immediately denies | `administrator_invitations_grants_recovery_and_final_owner` |
| Directories/settings/lifecycle | Directory navigation/settings; foreign context, stale revision and restricted signup | `directory_permissions_foreign_denial_and_audit_rollback` |
| Customers/identifiers/credentials/sessions | Customer inventory, invitation acceptance, session revocation and foreign-directory denial | `administrator_customer_lifecycle_is_scoped_and_atomic` |
| Administrator organizations | Inventory/member/invitation screens; unauthenticated screen denial | `organizations_are_scoped_and_preserve_the_last_owner`, organization invitation tests |
| Groups/memberships | Create group, membership screens, stale edit conflict; read-only delegate | `groups_and_memberships_are_scoped_revisioned_and_audited` |
| Resources/scopes | Inventory/detail/scopes; unauthorized screen denial | `resource_scopes_preserve_identity_isolation_and_revisions` |
| Roles/mappings/assignments/preview | Inventory/detail/mappings and client-filtered preview; unauthorized screen denial | `roles_and_mappings_are_scoped_revisioned_and_atomic`, `client_assignment_and_authority_preview_follow_current_state` |
| Clients/access/credentials | Inventory/access screens, native one-time rotation and later GET omission | `clients_and_live_scope_grants_are_atomic_and_isolated` |
| Providers/settings/secrets | Inventory, usable provider and native credential entry; no stored credential presentation | `external_only_login_linking_and_method_revocation` |
| Signing keys/readiness | Key inventory and RP issuing with activated key; unauthorized screen denial | `signing_keys_rotation_custody_and_jwks_are_scoped` |
| Audit | Bounded inventory screen; unauthorized screen denial | `directory_permissions_foreign_denial_and_audit_rollback` |
| Customer login/signup | Native open signup/login, restricted signup, cross-plane/directory rejection | `customer_onboarding_http_journey` |
| Customer email purposes | Native activation, recovery, invitation and verification; replay/wrong-purpose rejection | `customer_challenge_envelopes_resend_consumption_and_rollback` |
| Customer account/security | External-only password enrollment, linked methods, recovery, revoked session cleanup | `customer_http_isolation_and_online_revocation`, external method tests |
| Customer organizations | Solo account, membership and invitations, ownership transfer removes old authority | `organizations_are_scoped_and_preserve_the_last_owner` |
| Organization invitation entry | Proof preserved across login; wrong recipient/replay rejected; no membership on GET | `organization_invitations_require_current_recipient_and_inviter` |
| Hosted authorization | Independent RP verifies signed tokens; organization context, deny and nonmember rejection | `browser_interactions_bind_current_sessions_and_consume_once`, `organization_bound_protocol_preserves_membership_ceiling` |
| UI external callback | Provider login, explicit link/unlink, denial, wrong browser and replay; direct callback compatibility | `external_only_login_linking_and_method_revocation` |

## Docker evidence and operator boundary

Both images built using `infra/customer/compose.yml`. The customer UI, API and
PostgreSQL are running healthy. UI runtime user is `node`. API-only profile resolves
to `customer-postgres` and `customer-api`; no platform/workforce services are required.

```sh
docker compose --env-file apps/customer-identity-api/.env \
  -f infra/customer/compose.yml --profile customer --profile customer-ui build
docker compose --env-file apps/customer-identity-api/.env \
  -f infra/customer/compose.yml --profile customer --profile customer-ui \
  up -d --no-build --wait
```

Deployed UI: `http://localhost:3012/admin/login`; API: `http://localhost:3002`.
The native sign-in page was visually inspected after deployment. A production CSS
asset mismatch discovered during that check was corrected with a stable stylesheet
asset name; the browser suite now asserts rendered styling and the document title.

Production SMTP and real vendor OIDC accounts were not used. Configure SMTP for
real email delivery and register the exact hosted callback at each real provider.
The independent fixture verifies OIDC signature/issuer/audience/nonce/expiry and
PKCE behavior, not every vendor-specific configuration. The local deployment uses
loopback HTTP; production must use the documented HTTPS proxy/origin settings.
Private `.env` keys and the existing database volume are preserved and untracked.

## Regression found during acceptance

The dedicated native rate-limit test exposed an existing cleanup unit mismatch:
`window_start` is stored in epoch minutes, but retention compared it with epoch
seconds. The new assertion in `cleanup_bounds_retention_and_worker_readiness`
failed before the fix because the current exhausted bucket was deleted. Retention
now uses an epoch-minute one-day cutoff, preserving active attempt limits. The
regression passed after the fix. No migration or policy relaxation was introduced.

## Checkpoint before console redesign (2026-10-25)

This is an implementation checkpoint, not final release acceptance. Task 8.5 remains open. The final PostgreSQL rerun recorded 34/35 passing with `administrator_invitations_grants_recovery_and_final_owner` failing at postgres.rs:6503 (`Option::unwrap()` on None); earlier full-suite success does not supersede this failure. Investigate before release. The stable `/assets/customer-ui.css` URL currently receives immutable one-year caching; resolve asset versioning/cache headers before release. The separate management-experience proposal must preserve existing security acceptance and close these known release gaps. Typecheck and strict OpenSpec validation were rerun successfully for this checkpoint.

## Release acceptance closed by console redesign (2026-10-25)

Task 8.5 is now complete. See the [redesign verification](../improve-customer-identity-console/verification.md)
for executed evidence: the PostgreSQL clock-boundary failure is fixed (35/35 twice),
the stable immutable stylesheet is replaced by verified versioned assets, 20/20
production browser journeys pass, all palettes/keyboard/narrow layouts are checked,
and the non-root images are deployed healthy. A separate API-only container smoke
check also passed. Full optional logs/traces/metrics collection, Grafana links,
collector outage and persisted logs/metrics/account recreation checks passed.
Both changes validate strictly. SMTP/real-vendor limitations above still apply.
The current Colima deployment created a fresh customer volume because none existed
in that Docker context; no claim is made that previous identity data was restored.
No change was archived or committed.
