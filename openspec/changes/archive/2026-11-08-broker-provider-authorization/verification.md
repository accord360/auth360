# Completion evidence

Implementation is verified. All 13 tasks are complete. This is source and isolated-fixture
verification, not a live deployment or live Google/Gemini rehearsal.

## Passed checks

- `cargo test --locked -p identity-core-domain -p identity-core-application -p identity-core-adapters -p customer-identity-domain -p customer-identity-application -p customer-identity-adapters -p customer-identity-api-server`: affected Rust suites and doctests passed. Database cases are ignored by this command and were run separately below.
- `CUSTOMER_TEST_DATABASE_URL=<dedicated disposable PostgreSQL> cargo test --locked -p customer-identity-adapters --test postgres -- --ignored --test-threads=4`: 45/45 passed. The later owner-policy status assertion also passed in the focused `provider_broker_hosted` case.
- `cargo clippy --locked -p identity-core-domain -p identity-core-application -p identity-core-adapters -p customer-identity-domain -p customer-identity-application -p customer-identity-adapters -p customer-identity-api-server --all-targets -- -D warnings`: passed.
- `cargo fmt --all --check`: passed. The included broker fixture file was also formatted explicitly with Rustfmt.
- `RUSTDOCFLAGS="-D warnings -D missing_docs" cargo doc --locked -p identity-core-domain -p identity-core-application -p identity-core-adapters -p customer-identity-domain -p customer-identity-application -p customer-identity-adapters -p customer-identity-api-server --no-deps --document-private-items`: passed.
- `vp test run apps/customer-identity-ui packages/customer-identity-console`: 41/41 passed.
- `vp run --filter @auth360/customer-identity-ui typecheck` and `vp run --filter @auth360/customer-identity-ui build`: passed. Changed native-flow files passed `vp check` without warnings; the broader earlier selection had nonblocking existing JSON-presentation warnings.
- `vp run customer-contracts:generate`, `python3 scripts/customer-ui-catalog.py`, `vp run customer-contracts:coverage` and `python3 scripts/test-customer-api-contracts.py`: passed.
- `CUSTOMER_TEST_POSTGRES_CONTAINER=<dedicated disposable container> CUSTOMER_TEST_POSTGRES_PORT=<fixture port> uv run scripts/customer-ui-smoke.py`: all 27 production browser journeys passed, followed by successful restart/replica-cookie, collector/API outage, missing-key, asset and log checks. Includes actual native Gmail configuration and multiline scope preservation.
- `docker build -f apps/customer-identity-api/Dockerfile -t auth360-customer-completion:local .`: passed. Final DTO changes were rebuilt from that validated builder stage using the same release command and runtime stage.
- `python3 scripts/customer-container-smoke.py`: fresh and foundation-upgrade installs passed at schema 34, including owner recovery and network-isolated backup/restore. Compared columns, constraints, functions, triggers, indexes and sorted row fingerprints; source fixture unchanged. Generated projects/volumes removed.
- `uvx ruff check scripts/customer-container-smoke.py scripts/customer-ui-smoke.py`, Python syntax checks, changed documentation links, `git diff --check` and strict OpenSpec validation: passed.

Earlier failed checks were corrected and rerun: legacy action-based test expectations, a stale
consent heading, Gmail catalog expectations, native multiline configuration, safe foreign-binding
errors, and restore temporary-server readiness/dump-order comparison. Failed or skipped cases
are not counted as passing evidence. There are no unexecuted required fixture checks.

## Requirement audit

| Requirement group | Implementation and evidence |
| --- | --- |
| Exact provider vocabulary and extensible configuration | ProviderScopes domain tests; real custom/Gmail catalog fixtures; maintained authorization presets; endpoint/SSRF validation tests; no generated resources for new connectors |
| Separate hosted customer/application approval | Real native browser and PostgreSQL journeys: exact callback, state, PKCE, browser/session/customer binding, denial, account substitution, replay, partial scopes; sign-in alone has no connection authority |
| Backend-only access delivery | Real signed code and refresh families with Basic authentication; wrong ID/machine/admin/session/client/customer/directory/authorization rejected; no refresh secret in response; no-store verified |
| Truthful permissions, expiry and protected custody | Narrow/broad refreshed grants withheld rather than relabeled; actual expiry remains separate from local expiry; app/authorization envelope substitution tests; authenticated explicit resealing of retained connection material |
| Durable renewal and revocation | Serialized PostgreSQL refresh claims, unknown rotation, late responses, disconnect and bounded cleanup; queued delivery after committed revoke cannot append a delivery audit; unrelated approval remains active |
| UI/setup and owner controls | Production SSR/native browser journeys, provider permission display, multiline scope configuration, Gmail creation, customer revoke, console deletion, keyboard/themes and secret/log/asset boundaries |
| Breaking migration and first-party preservation | Fresh/legacy PostgreSQL and container upgrades retain identities/custody/audit/unrelated resources; old grants gain no authority; retired executor returns 410; ordinary OAuth/OIDC/resource tests remain green |
| Independent example boundary | Old Node README explicitly incompatible; Sales Genie remains separately planned and consumes the final Basic/subject-token/provider-authorization contract |

No live Google or Gemini rehearsal, live database migration, managed image-pin change, email,
push was performed. Disposable provider fixtures are not evidence of live provider acceptance.

Final additions caught by review: expose actual owned connection scopes, preserve multiline
scope values in native forms, and report disabled directory policy truthfully in owner grant
metadata. The retained renewable-state requirement now explicitly permits renewable partial
provider grants without advertising missing application permissions. These changes keep the
provider's scope vocabulary and separate application approval boundary intact.

Archive completed as `2026-11-08-broker-provider-authorization`. All 36 delta requirement operations were rechecked against accepted specs, the retired capability is absent, and all 64 accepted specs pass strict validation. Sales Genie remains the only active change, with 0/12 tasks complete.
