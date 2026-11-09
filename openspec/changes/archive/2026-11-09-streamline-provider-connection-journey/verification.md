# Implementation and verification

Recorded 9 November 2026. The implementation and display refinements are deployed to the local managed stack. Live-provider
acceptance is distinguished from the controlled fixtures below. No archive or
push has been performed.

## Delivered behavior

- API-owned eligibility checks recent customer authentication before binding.
  Sales Genie no longer forces login for ordinary Connect. A bound stale attempt
  terminates; one replacement uses fresh proofs within the original task lifetime.
- Provider bindings carry revision-checked developer duration, validated from
  1 through 86,400 seconds. Approval uses the frozen duration, refuses remaining
  session insufficiency, and rejects conflicting browser duration assertions.
- Native responsive agent consent shows the approving customer, service account,
  readable permissions, configured period and matching Allow button. Saved
  connection custody and already-issued provider access are explicitly separate.
- Owner-scoped and directory-audit-authorized history supports server-side
  application, service and outcome filters, chronological pagination and safe
  consent/configuration/delivery/revocation evidence.
- Guided setup defaults to 600 seconds; existing bindings retain the migration's
  3,600-second default until a developer changes them. Existing service approval
  edits preserve scopes unless explicitly changed and submit the current revision.

## Automated evidence

| Check | Observed result |
| --- | --- |
| `cargo test --locked --workspace` with disposable PostgreSQL `DATABASE_URL` | 440 passed, 51 ignored, no failures |
| Customer adapter PostgreSQL suite, explicit `--ignored --test-threads=1` | 46 passed; includes schema-35 upgrade, custody/deadline preservation, authorization and audit isolation |
| Focused provider broker test after exchange-race assertions | Passed |
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | Passed |
| `cargo fmt --all --check` | Passed |
| Customer UI source tests | 80 passed across 11 files |
| Sales Genie pytest suite | 111 passed, including three controlled browser cases; upstream deprecation warnings remain |
| Sales Genie Ruff / ty / mypy checks | Passed |
| Customer contracts generation/coverage and UI typecheck | Passed |
| Lint of changed consent/history/configuration UI boundaries | Passed with zero warnings |
| Production-built Customer UI selected six-case browser run | Six passed; native signup, OIDC exchange, recovery, agent consent/history/revocation, guided setup, stale connection authentication |
| Follow-up guided setup and existing duration edit browser case | Passed; exact duration, revision increment, unchanged scopes, numeric duration presentation |
| UI runtime checks | Restart/replica cookie acceptance, collector outage, API outage/recovery, missing production key, public assets and secret-log exclusion passed |
| Standalone and managed mount smoke | Both passed |
| `git diff --check` | Passed |

Controlled browser journeys use disposable databases and controlled upstream
providers. They do not establish live Google or Salesforce behavior. The complete
repository browser suite was not run. The workspace run's ignored tests are not
reported as passing; 46 Customer Identity database cases were explicitly run
separately, while the remaining ignored cases were not.

Reviewed fixture screenshots include desktop light/dark consent, mobile access
and connections, and customer access history. Native consent is not hydrated;
credentials, stored verifiers and callback proofs are not serialized as UI state.
API and hosted-handler tests additionally exercise duration tampering, stale
configuration, invalid inputs, session caps and cross-customer/history isolation.

## Local rollout and live observations

- Rehearsed API schema 36 and restart on a network-isolated restored copy of the
  local managed database with custody mounts read-only. Compared connection,
  credential, generation, binding and existing authorization fingerprints.
- Backed up local managed customer data and matching custody/inventory privately,
  stopped the worker during paired pin changes, then waited for healthy services
  before restarting it. Schema 36 is running. Credentials, connection generations
  and existing approval deadlines were unchanged by the migration.
- Updated only the Sales Genie Calendar and Gmail binding durations to 600 seconds
  through the authorized console/API, preserving their scopes. The live directory
  Access history shows both attributable configuration events.
- Restarted local Sales Genie with loopback-only listening. Its in-memory app
  sessions require sign-in again after restart; provider custody is unaffected.
- Playwright MCP is configured globally and was used directly for live checks.
  Sales Genie landing and Auth360 login redirect passed. Customer sign-in passed.
  The original availability request selected Calendar and reached agent consent
  without a second Auth360 login, reusing the saved Calendar account. Email,
  custody disclosure, ten-minute period and matching Allow button were observed.
- The customer personally approved Calendar access for ten minutes in the Playwright
  browser. Sales Genie returned to the original availability question and answered
  automatically, without a second message or a redundant Auth360 login. The customer
  also tested the unread-email summary and confirmed the flow works. No mail content
  is included in this evidence and no email was sent.
- A fresh Google or Salesforce upstream consent/return rehearsal has not been repeated
  for this change. Saved-account reuse and the real Calendar answer do not stand in
  for a new upstream Salesforce consent. Task 6.4 remains open.
- Calendar connections were subsequently observed as disconnected; the upgrade retained
  that customer state. Gmail and Salesforce were ready. No automatic reconnection,
  reset or credential replacement was performed.
- An unrelated missing Sales Genie favicon produced one 404 in the MCP console.

After schema 36, do not restore a schema-35 API pin over the migrated database.
Use compatible paired artifacts and forward recovery, or first validate a matching
database-and-custody restore in an isolated environment. Keep the local backup
private; it is not a repository artifact.

## Spec ordering

The completed `add-sales-genie-agent` prerequisite remains unarchived. Its
unconditional reauthentication assertion has been reconciled with conditional
freshness. When explicitly requested, sync/archive that prerequisite first, then
this change, retaining the existing exact-scope, identity-isolation and one-time
continuation scenarios. This evidence does not mark unverified live journeys done.

## Follow-up UX completion

- Preserved the consent design and verified 100% zoom at 1280×720, 1024×768,
  657×910, 390×844 and 640×480. Allow/Cancel and model-sharing disclosure stay
  visible; smaller screens retain accessible internal scrolling. Consent stays
  native and non-hydrated.
- Connections now show verified Last connected with UTC and a machine-readable
  timestamp, plus separate recorded provider-token and access-delivery counts.
  Scoped PostgreSQL coverage verifies owner isolation, grouped permissions,
  refresh/delivery exclusion from reconnection time and unsuccessful event exclusion.
- Customer and administrator Access history now use the shared dashboard shell.
  Hydrated filters use the shared shadcn Select, including keyboard-open/Escape
  focus return, active control/chip/count and Reset filters. Initial SSR and
  JavaScript-disabled clients retain native GET controls and Apply filters.
- Native login uses username/current-password autocomplete; email capitalization
  and spell checking are disabled. Mixed-case customer and uppercase administrator
  sign-in passed against the API. Actual credential autofill remains browser-managed.
- Final follow-up production build, typecheck and changed-boundary lint passed.
  The final six-case production browser run passed (16.9 seconds), including
  customer/admin filters, keyboard behavior and runtime/secret-exclusion checks.
  The preceding 46-case PostgreSQL run passed; no Rust changed after that run.
- The final UI-only deployment uses the reviewed image recorded in the private
  operator deployment record. It changes neither schema nor provider custody.
  The prior paired rollout already installed schema 36 and the metadata API.

Task 6.2 remains open for the full browser acceptance matrix: existing automated
coverage combines browser journeys with API/native-handler tampering tests, rather
than claiming every duration attack and expiry scenario was run through a browser.
Task 6.4 remains open for fresh real-provider reconsent. Implementation tasks and
follow-up display tasks are complete; these release checks must not be relabeled
as completed fixtures. No archive or push was performed.

## Combined account consent follow-up

The user approved implementing direct delivery of an explicitly disclosed combined
service token. Account reconnect now freezes the owned connector/subject and all
permission-record revisions/generations, requests their normalized union once and
validates the returned subject/full scopes before one atomic custody commit. If no
immutable scope identity already matches, it creates a canonical combined record;
old records are superseded and their agent approvals revoked, not silently widened.
No schema migration or consent-scope identity mutation was introduced.

The hosted per-scope/email-only queue is removed. Older queue continuation POSTs are
rejected; cancellation, changed session and API conflict stop without another start.
Email identity claims join the configured scope set when supported; missing email
never causes a separate automatic consent. Existing explicit identity-only API use
remains compatible. Google/Salesforce may still render their own selection, warning
or authentication pages inside that single upstream authorization transaction.

Sales Genie requests its developer-configured complete service profile, defaulting
to Calendar availability/events and Gmail read/compose. The customer's agent approval
shows that complete profile; broker actual-scope equality remains enforced. Narrow
configured deployments are supported and unsupported operations do not widen them.
Per-task model sharing and mutation reviews remain separate.

Latest evidence: 46 PostgreSQL cases passed, including combined cancellation, wrong
subject, partial grants, generation races, one exchange, replay and atomic canonical
persistence; seven production browser journeys passed in 24.7 seconds, including the
single Calendar provider URL with both permissions, fixed-provider setup and linked
application/agent/configuration navigation; 85 UI tests passed; 112 Sales Genie tests
passed; typecheck, Rust clippy, formatting and changed UI lint passed. The isolated
restored-copy API rehearsal and paired local deployment preserved custody/authority
fingerprints. Schema remains 36. Sales Genie was restarted on its existing loopback
port, retaining its journal; its in-memory sessions require sign-in again.

Live Playwright inspection confirmed the provider-first configuration page and the
Sales Genie application service summary after deployment. Logos load locally with
no horizontal overflow. Existing Salesforce configuration is correctly shown without
an agent association; no Salesforce binding or customer authority was auto-created.
Fresh upstream provider acceptance remains separate and is not claimed here.

A final focused PostgreSQL rerun also passed after excluding disconnected historical
permissions from active-account reconnect. Immutable historical records remain for
references/audit; active credentials are not broadened by their presence. Final
Rust clippy and formatting checks are recorded separately from the earlier full
46-case PostgreSQL run.

Final combined-flow follow-up: the historical disconnected-scope exclusion passed
its focused PostgreSQL regression, workspace clippy passed, and the final API image
passed isolated restored-copy rehearsal before deployment. Final paired deployment
retained schema 36 and unchanged credential/approval fingerprints. The complete
workspace run passed 440 tests with 51 explicitly ignored; fresh upstream provider
re-consent acceptance remains separate and is not claimed by these fixture checks.

## Live Sales Genie checks and label/handoff follow-up

On the local deployment, customer sign-in returned to Sales Genie. A Calendar
availability query selected Calendar, reused the current customer login, displayed
one combined ten-minute delegation, and automatically answered the original query
after approval. A second Calendar events/availability question answered directly
without another redirect. Gmail required a broader saved permission set; the user
completed Google's own sign-in/consent, returned to Auth360's agent approval, then
Sales Genie automatically answered the original unread-email summary. No mail was
sent and no draft was created. Salesforce tools are not configured in Sales Genie,
so these checks do not complete the full live-provider acceptance task.

The live check exposed missing labels on canonical combined permission records.
The fix retains unambiguous provider-confirmed labels within the exact owned
configuration/subject and recovers old display records without changing custody.
Tests cover omitted claims, legacy null labels and conflicting labels. All 48
PostgreSQL tests passed (36.07s), 93 UI tests passed, UI typecheck/lint and workspace
Clippy passed. Seven production browser journeys passed (24.5s), including native
consent and script-free continuation; runtime recovery and secret-log checks passed.
The Sales Genie regression suite passed 112 tests before this product-only fix.

The label/handoff pair passed isolated restored-copy rehearsal and deployed with
unchanged configuration/custody/binding/approval fingerprints. Schema remains 37.
Private recovery backup: auth360-provider-journey-upgrade-298515a89a78. All previously
running local Docker services were restarted without removing volumes; mail
sidecars were recreated with their API namespaces, and the worker resumed after
its dependencies became healthy. Sales Genie was restarted separately. The live
Connections browser now displays the confirmed email for both Gmail and Calendar,
retaining their permissions, timestamps and separate recorded counters. No customer
reconnect or manual label mutation was used to restore the display.

## Live disconnect-and-reconnect acceptance

At the user's request, all saved Gmail and Calendar permission records were
disconnected through the customer UI. A read-only count confirmed zero stored
Google credential records (three disconnected Calendar records and two Gmail
records). A new Calendar question in Sales Genie required fresh connection; the
older customer authentication correctly required recent sign-in and preserved the
question. After Google Calendar consent and agent approval, Sales Genie returned
and automatically answered the original availability question. A new Gmail summary
also required fresh Google permission consent, returned through agent approval and
automatically answered the original summary. Both results were observed live in
the browser. No draft creation or email send was performed; Salesforce acceptance
remains unverified.

## Platform sign-in deployment alignment

The platform's dedicated identity UI was still serving an older build with
autocomplete disabled for identifier and new-password on its login password.
The shared source already provided username/current-password pairing. An isolated
restore of the platform_auth schema passed upgrade from schema 32 to 37 with
unchanged user identifiers, password credentials, administrator credentials, OAuth
clients/assignments/scopes, signing custody and external identities. The tested
API/UI pair was deployed with a private schema backup and preserved fingerprints
(platform-autofill-backup-03b39d0f22). All local services are healthy. A direct live
HTTP/HTML check confirmed email type=email, autocomplete=username, capitalization
disabled, and password autocomplete=current-password. The user also confirmed
autofill works in the live browser. Browser-managed saved values were not read.

## Complete built-browser security matrix

All 28 production browser journeys passed (1.1 minutes), followed by runtime
restart/replica cookies, collector/API outage recovery, missing production key,
asset and secret-log checks. The native agent case now explicitly posts forged
86401-second and 36000-second durations against the frozen ten-minute policy;
both fail with 400 and the valid consent remains usable. Rejected attempts are
audited, accounting for multiple policy summaries in history. The same case
verifies ordinary approval, customer revocation, native agent denial with the
registered access_denied callback/state, and real one-second configured approval
expiry rendered in the customer dashboard. Immutable deadlines were not bypassed.
Fresh/recent/stale sessions, provider allow/deny, callback/browser binding and
secret-free storage/log boundaries are covered across the complete suite; API
expiry/revocation and broker refusal coverage remains recorded with the 48-case
PostgreSQL run. Reviewed desktop light and mobile dark consent screenshots and
the expired-delegation screenshot retained privately. Keyboard focus, all themes
and JavaScript-disabled consent also passed.

Live Salesforce acceptance is still pending customer reauthentication. A filled
saved credential pair was rejected once; no stored password was read or replayed.

## Final live Salesforce acceptance and scope-spelling correction (2026-11-09)

- A real Salesforce reconnect returned `connection_error=changed`. The saved request used `openid profile refresh_token`, while Salesforce returned `id refresh_token openid`. Salesforce documents `profile` and `id` as synonymous identity permissions. Literal equality in combined-account reconnect rejected that response.
- The fixed Salesforce My Domain endpoint preset now recognizes only this documented alias for reconnect comparison. Google/custom endpoints retain literal matching; missing/additional permissions fail. Actual returned permissions remain unchanged in custody, and exact agent/broker delivery checks are unchanged. No Salesforce business tools were added to Sales Genie.
- Focused provider tests cover the alias, missing permission, extra API permission, and custom/Google refusal. The PostgreSQL reconnect regression verifies preserved requested/actual permissions and generation advancement, alongside existing account/generation/partial-scope rejection checks. Both passed. Workspace Clippy and formatting passed.
- The 48-case database run had 47 passes and one catalog availability failure while the workspace suite was also using PostgreSQL; the catalog test passed independently on retry. Initial restricted-network test attempts were not successful checks.
- Candidate image built successfully and passed readiness/restart plus unchanged custody/authority checks on an isolated restored copy. Local deployment applied the reviewed API pin with the existing UI. Preservation verification detected completion of an already-pending Salesforce disconnect revocation, from pending to confirmed; comparison of all five custody/configuration/approval tables confirmed this was the only difference. The worker was resumed after that check.
- Live account-origin Salesforce Reconnect then completed using the existing provider session, returned to Customer Identity Connections without an error, and displayed Account connected with the confirmed email. Read-only metadata verified ready encrypted custody, generation 3, the actual returned scope set, and an attributable `connection.connected` event at 15:08 UTC. This was real provider evidence, not a fixture. No email or Salesforce business action was performed.
- Google Calendar and Gmail fresh-connection, provider-consent, original-query return and automatic-answer evidence remains recorded above. Task 6.4 is complete for shared Salesforce connection consent; no Salesforce agent tool delivery is claimed.

Final workspace rerun with the required disposable PostgreSQL role and local-network access: 441 passed, 0 failed, 53 explicitly ignored across 62 result groups. All 66 main OpenSpec capabilities validate; all changed requirement/scenario bodies match their archived deltas. Provider Connection Journey is archived after live Salesforce success, with no active changes remaining at that checkpoint.

Final bounded-concurrency Customer Identity PostgreSQL rerun: 48 passed, 0 failed, 0 ignored (28.42 seconds). This replaces the earlier concurrent-run availability limitation as final database evidence.
