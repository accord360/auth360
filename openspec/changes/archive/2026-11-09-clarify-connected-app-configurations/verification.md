# Verification

Implemented and deployed locally on 9 November 2026. No archive, commit or push
was performed for these changes.

- Fixed Salesforce/Gmail/Google Calendar provider groups and local logo assets.
- Distinct OAuth credential configurations, API-owned agent/application associations,
  readable permissions, approval duration and bidirectional management links.
- Supported native setup derives provider identity; legacy names/credentials remain
  stored. Generic OAuth labels remain supported.
- Permission-checked bounded read projections distinguish empty/forbidden/unavailable.
  No agent binding or customer/provider approval is created by these views.
- 85 UI source tests passed, including identity-based relationship selection,
  permission gating and failed/incomplete source reads. Typecheck and changed-boundary
  lint passed. Production UI build passed.
- Seven production browser journeys passed, including native provider setup,
  application/agent/configuration navigation, grouped provider view, history and consent.
- Paired local deployment retained customer credential/approval fingerprints. Live
  Playwright inspection verified provider logos loaded locally and no horizontal
  page overflow, plus the actual Sales Genie application service summary.
- Screenshot evidence is retained privately in the ignored Playwright output directory.

The linked provider journey change owns combined account consent and has separate
fresh live-provider acceptance checks; those are not represented as completed here.

## Compact layout refinement

- Provider overview now uses responsive compact cards with application, permission
  and duration summaries and one configuration destination per registration.
- Agent setup guidance is collapsed by default. Service management appears in the
  relationship section rather than inline in the setup paragraph.
- Final built browser verification: seven journeys passed (18.1 seconds), including
  the collapsed guide, a single visible service-management action, and unique
  configuration destinations. Runtime restart/replica, outage/recovery, production
  configuration, asset and secret-log checks also passed.
- Changed component lint and production builds passed. The existing 85 source
  tests and typecheck passed for the compact layout before removal of redundant
  guide links; that final removal was also covered by the built browser journey.
- Final paired deployment completed: schema 36 unchanged, saved credential and
  approval fingerprints unchanged, API/UI healthy and worker restarted.
- Live administrator browser: all three provider cards fit side by side in a
  1580×862 viewport without horizontal overflow; all local logos loaded and each
  configuration has one management link. Agent guide is closed and the sole
  service-management action is inside the relationship summary.

## Named configuration list refinement (supersedes stretched cards)

Provider navigation is now an equal-height compact selector with a separate list
for the selected provider. Configuration names are editable independently of fixed
provider identity, and existing connector IDs are displayed as copyable permanent
keys. No extra identifier, credential or schema field is introduced.

Final production-browser run: seven journeys passed (19.2 seconds), including native
configuration creation and rename with an unchanged detail URL/key, provider
selection with JavaScript disabled, application relationships, agent consent and
safe return. Typecheck and changed-source lint passed. An isolated two-configuration
Salesforce preview verified equal 86-pixel provider selectors and no horizontal
overflow; it did not create or alter live configurations.

A prior UI rollout encountered an API readiness failure caused by the mail sidecar
not being reachable in the recreated API runtime. Recreating that sidecar restored
readiness, then UI and worker were restarted. The subsequent refinement deploys only
the UI and leaves the API/mail runtime running.

Final UI-only deployment succeeded with unchanged schema and custody/approval
fingerprints. Live browser verification confirmed all three provider selectors are
86 pixels tall, the selected provider is identified accessibly, the list has no
horizontal overflow, and View configuration points to its dedicated configuration
route. Saved configuration names were preserved; none were renamed for the preview.

## Dedicated provider pages (latest navigation)

The Connected apps overview now contains provider cards only. Each navigates to
`connectors/providers/<allowlisted-kind>` inside the dashboard; that dedicated page
lists only the selected provider's named configurations and links to individual
configuration details. Back to All connected apps and browser-back navigation work
without JavaScript. Existing connector-list authorization is reused, and API resource
identifiers are not inferred from provider names.

Typecheck, changed-source lint, production build, 85 source tests and seven built
browser journeys passed (18.7 seconds). The browser journey verifies separate page
URLs, absence of configuration content on the overview, absence of provider cards
on the provider page, and back navigation, with JavaScript disabled.

The dedicated-page UI-only deployment completed with healthy services and unchanged
credential/approval fingerprints. The existing live administrator browser session
had expired at final inspection and correctly returned to sign-in, so the fresh
live authenticated provider click was not claimed; the completed production-fixture
browser journey covers that navigation.

## Searchable provider and configuration lists

Provider rows replace tiles. Both levels provide search, active/reset/empty states
and explicit links. Configuration pages use actual directory/kind-scoped API search
and UUID keyset paging, with complete provider counts separate from loaded results.
The previous 100-record complete setup call remains fail-closed and compatible;
new paged reads support catalogs beyond that bound without searching secrets.

- Three isolated PostgreSQL regressions passed (9.42 seconds), covering 150 Calendar
  records, all-record paging without duplicates, matching beyond page one, literal
  case-insensitive label/key search, invalid filters, retired exclusion, directory
  separation, existing secret replacement and upstream-scope catalog behavior.
- Eighty-five UI tests passed; typecheck, changed-source lint and workspace clippy
  passed. Generated API and UI request catalogs were refreshed; contract drift
  check passed.
- Seven production-browser journeys passed (19.3 seconds), including provider-name
  search, configuration-name search/reset, active feedback and separate-page/back
  navigation with JavaScript disabled. Runtime restart/replica, outage/recovery,
  production configuration, assets and secret-log checks also passed.
- The API container passed isolated restored-copy rehearsal with unchanged custody,
  authority fingerprints and schema. A paired local rollout follows these checks.

The searchable-list API/UI pair is deployed locally. Managed services are healthy,
schema remains 36, and customer credential and approval fingerprints are unchanged.
The mail sidecar was explicitly recreated after the API restart before readiness
was awaited. Screenshots from disposable browser fixtures are retained privately
as customer-provider-search-overview.png and customer-provider-configuration-list.png.
No real provider consent, customer configuration rename or customer credential
mutation was performed to demonstrate search.

## Persisted Connected app rollout (schema 37)

The parent-model extension supersedes the schema-36 rollout above. All 48 customer
PostgreSQL tests passed, including upgrade preservation, parent constraints,
concurrent parent creation and search beyond 150 configurations. The 85 UI tests,
typecheck, lint, production build, seven production browser journeys (24.7s),
contract drift checks, managed/standalone mount smoke and workspace Clippy passed.
Workspace tests passed: 440 passed, 53 explicitly ignored. The API passed an
isolated restored-copy upgrade/restart rehearsal. Paired local deployment reached
schema 37 with healthy services and unchanged configuration, credential, binding
and approval fingerprints. Private backup: auth360-provider-journey-upgrade-8946d27caa60.

## Scope picker validation

The native scope picker adds six source tests (91 UI tests total passed), including
fixed credential-free requests, cache/coalescing, malformed/oversized metadata,
fallback/manual providers and saved custom selections. Typecheck, changed-source
lint and production UI build passed. All seven production browser journeys passed
(21.1s), including selected defaults, manual custom scopes and native editing;
runtime restart/replica, outage/recovery, assets and secret-log checks passed.
The PostgreSQL scope regression passed: custom OAuth scope changes survive rename,
immutable endpoint edits are rejected, and the actual provider authorization URL
uses the edited catalog. Workspace Clippy and formatting passed.

All 48 Customer Identity PostgreSQL tests also passed after the scope-saving fix
(33.49s); the adapter package’s 22 non-database tests passed. Customer API contract
drift checking passed. The interrupted full-workspace rerun is not counted as a
new passing run.

The scope-picker API/UI pair passed isolated restored-copy readiness/restart and
custody/authority preservation checks, then deployed locally. API c7c94fbe72e0
and UI 085be0a6d9ac are healthy, schema remains 37, the worker restarted, and
configuration/credential/binding/approval fingerprints are unchanged. Private
recovery backup: auth360-provider-journey-upgrade-ba065094cfbd. No real provider
consent or saved customer configuration was changed by verification.
