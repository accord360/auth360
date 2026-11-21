## 1. Prerequisite and Python application

- [x] 1.1 Verify broker-provider-authorization is implemented and its public contracts match setup expectations; record that prerequisite before replacing the old runtime. Verify there is no dependency on retired Auth360 executor/action scopes.
- [x] 1.2 Create the Python Sales Genie package with uv lockfile, supported Python, FastAPI/Jinja browser shell, private server configuration and health checks. Verify frozen installation, missing-configuration errors and a non-root container startup.
- [x] 1.3 Implement Auth360-hosted login and customer/session isolation with maintained OAuth/OIDC/JWT validation. Verify nonce/state/PKCE, issuer/audience/signature, account substitution, logout and session expiry using controlled fixtures.

## 2. Graph and provider authorization

- [x] 2.1 Add Gemini through LangChain and an explicit LangGraph with bounded messages/loops and tool proposals. Verify scripted model tests use the same graph and tool boundaries while missing live credentials never silently selects a fake model.
- [x] 2.2 Implement trusted Connect Gmail/Calendar and per-service broker authorization, frozen pending work and one-use callback resume. Verify denial, replay, expired/changed work, wrong customer/conversation and incremental permission requests.
- [x] 2.3 Implement example-owned Calendar free/busy and Gmail search/read/summary tools using Google scopes and brokered access. Verify bounds, scope denial, provider failure, untrusted email/model instructions, no attachments and secret canaries outside graph/model/browser/traces.

## 3. Reviewed writes and usable chat

- [x] 3.1 Implement native draft/send review with exact account, recipients, subject/body, CSRF and expiring payload-bound confirmations. Verify editing, wrong customer, callback replay and prior draft approval cannot authorize a send.
- [x] 3.2 Add the private SQLite write-admission journal and safe dispatch/outcome handling. Verify duplicate concurrent submissions, restart/timeout uncertainty and graph replay never automatically resend or claim exactly-once Gmail delivery.
- [x] 3.3 Complete accessible chat messages, connection controls, reviewed email previews and safe progress/failure/revocation feedback. Verify the browser journey against fake Auth360/Google/model fixtures and customer-session isolation without hydrating credentials.

## 4. Packaging and evidence

- [x] 4.1 Update the optional demo Compose overlay, private secret/journal mounts, app/example indexes and setup guides; remove superseded Node code only after references migrate. Verify callback/port instructions and standalone or externally configured Customer Identity operation without a platform dependency.
- [x] 4.2 Run frozen uv install, pytest, Ruff/type checks, container build/health and controlled browser integration; run any affected vp checks and validate the OpenSpec change. Record exact commands and distinguish deterministic fixtures from live Gemini/Google evidence.
- [x] 4.3 Document and, when private credentials are supplied, rehearse on-demand connection, Calendar availability, Gmail read/draft and one explicitly confirmed test send, plus revocation and uncertain-send handling. Verify the exact outgoing message with the user before sending and report missing live prerequisites without claiming acceptance.
- [x] 4.4 Add the requested responsive public landing page with Login and Auth360-hosted Sign up; validate trusted registration URLs, separate hosted-login redirects and rejection of an unconfigured redirect origin, and verify live page/health with no password or provider credential in Sales Genie HTML.

- [x] 4.5 Make the signed-in experience a Sales Genie chat with automatic query-driven Connect, inline request-bound email-sharing consent, and read-to-write intent restrictions; remove the visible mode form and management branding. Verify controlled browser/graph/HTTP cases and the live Gmail Connect prompt.

- [x] 4.6 Clarify the approving customer on shared Auth360 consent pages, provide a safe account switch without administrator crossover or rebinding, validate native/CSRF and production browser behavior, and deploy the reviewed UI-only image while retaining data and keys.

- [x] 4.7 Add the root uv workspace/shared lockfile and environment, root Ruff/ty dev tools, resolve editor diagnostics, update setup and container packaging, and verify frozen root/member installation, imports, type/lint checks and the container.
- [x] 4.8 Recover failed graph requests without stale pending cards or write replay; validate bounded multi-message read summaries, whole-batch rejection and a usable composer/new request after failure using controlled fixtures.

- [x] 4.9 Request fresh Auth360 customer login for provider Connect before binding consent, preserve ordinary login SSO and customer/callback bindings, and validate Gmail/Calendar prompt propagation plus documented retry guidance.

- [x] 4.10 Prevent repeated Connect after completed consent: distinguish Google API/policy/quota failures from authentication/scope errors, retain valid grants, stop a failed same-service reconnect loop, preserve callback-to-original-answer continuation and verify native HTTP/graph regression cases.

- [x] 4.11 Route renewal of an existing provider account through explicit owned reconnect, expose it from native consent and the customer connection list, preserve return-to-consent and exact scopes, validate generation/ownership and production UI journeys, and deploy the reviewed UI-only image.

- [x] 4.12 Replace oversized service cards and duplicated connection table with a compact responsive service list, clear status and aligned actions, expandable account IDs/management and a compact dismissible error; retain disabled connections, pagination and native reconnect ownership. Verify production desktop/mobile and theme behavior and deploy the UI-only image.

- [x] 4.13 Complete app-origin Google return and automatic same-query answer: retain protected consent context on callback success/cancel/error, offer owned reconnect for non-ready connections, capture disclosed request-specific email-sharing permission before OAuth, fix bounded Unicode email serialization and duplicate broker deliveries that exceed the existing rate limit, and validate negative bindings plus the native callback-to-summary browser path before deployment.

- [x] 4.14 Add read-only Calendar event/holiday lookup with bounded annual windows, subscribed-calendar discovery, exact broker scope/Connect handling, all-day date preservation and explicit partial results; clarify holiday source before tool selection. Verify controlled Google and graph paths, negative bounds, scope upgrade and live-model routing. Document operator allowlists and customer consent.

- [x] 4.15 Bind explicit current-turn Calendar/availability intent to Calendar tools despite earlier Gmail context, support bounded week-long availability within 31 days, verify next-week Connect/answer regression and restart the local app with the reviewed code.

- [x] 4.16 Restore authorized connector scope catalog updates through the existing revision-checked API and native form; preserve immutable provider routing/client identity and credentials, recheck stale approvals, validate PostgreSQL regression and restored-copy rollout, then enable Calendar readonly in connector/application policy and verify native consent entry.

- [x] 4.17 Distinguish Auth360 provider-renewal denial from Google API rejection; allow one request-bound provider renewal after app consent when an expired saved credential cannot refresh, preserve the original query, and stop repeated renewal failures without credential replay. Verify transport redaction, graph/native callback success and bounded failure, then live Gmail renewal/summary.

- [x] 4.18 Repair account-origin Connect freshness handoff: redirect a stale customer session to native sign-in, return only to that directory's Connections page via a browser-bound sealed cookie, never replay the provider POST or substitute an application-bound consent session, and verify the Salesforce connection entry path and provider outcome.

- [x] 4.19 Prevent maintenance rollouts from leaving stale platform runtime_drift: wait for managed service health in the UI upgrade helper before worker restart, validate the scoped upgrade convergence and repeated ready observations, preserving data and credentials.

- [x] 4.20 Restore Salesforce preset token response compatibility through fixed-origin client-bound introspection when expiry is omitted, cover connect/refresh and fail-closed bounds, use provider-neutral callback guidance and safe failure-stage diagnostics, validate Rust/UI/container boundaries and a live customer-owned Salesforce connection.

- [x] 4.21 Group customer connections by exact provider subject within each service, count accounts rather than permission grants, distinguish Calendar availability/events with per-grant native reconnect and management actions, preserve all custody/consent records and verify desktop/mobile production and live UI.

- [x] 4.22 Present one account Reconnect control and provider-returned email with readable permissions; perform bounded browser/session/account-bound sequential exact-grant reconnect, use a separate Google identity-only email confirmation for old records without changing stored business scope or authority, persist owner-only display metadata, and verify migration/contracts/security/native flows plus live deployment.
