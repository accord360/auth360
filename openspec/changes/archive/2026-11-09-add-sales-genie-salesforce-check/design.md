## Context

See proposal.md for motivation. Sales Genie currently types services as Calendar/Gmail and maps them through configuration, pending OAuth, graph tools, broker access and UI connection cards. The actual Salesforce connector returns `id openid refresh_token`; profile/id reconnect spelling equivalence is now supported by Auth360, while broker delivery remains exact.

## Goals / Non-Goals

Provide one no-argument, read-only Salesforce identity check through the same customer-bound flow. No CRM or mutation capability, no system access, no new Auth360 token endpoint or schema.

## Decisions

- Add optional Salesforce connector ID and trusted HTTPS My Domain origin to private example configuration, requiring both together and rejecting duplicates/invalid domains. Absent settings preserve existing examples and do not advertise an executable Salesforce tool.
- Add Salesforce to service and pending-flow types and centralize service-to-connector/scope lookup to avoid existing binary Calendar/Gmail fallthrough. Preserve current two-service defaults and tests.
- Request the exact verified `id`, `openid`, `refresh_token` scope set for this existing Salesforce registration, with an authorized revision-checked catalog/binding update where needed. Do not relabel the actual token or grant CRM API permission. Auth360 alone retains refresh credentials.
- Add a no-argument `salesforce_connection_check` tool. The backend sends a single bounded GET to the configured My Domain `/services/oauth2/userinfo`, rejects redirects, validates required subject/organization/account fields and projects only bounded display metadata. Never follow provider-returned URLs. Reuse existing transport size/time limits, private errors and current broker decisions.
- Use explicit Salesforce intent for the basic check; unsupported CRM asks receive the stated limitation. Model output cannot choose endpoints, scopes, connector IDs or grant selectors. Provider data remains untrusted and cannot trigger mutations.
- Reuse registered callback, state/nonce/PKCE, subject/conversation/task digest, ten-minute developer-owned approval and single-use resume. An existing customer connection is not agent authority. Keep account metadata outside secrets/logs and disclose the minimal data used in the answer.

## Risks / Trade-offs

- Legacy Salesforce consent uses profile whereas actual grants use id: configure the canonical identity catalog and exact app allowance explicitly; do not relax broker exactness.
- Salesforce session or connected-app policy may still require fresh upstream login: retain provider-controlled prompts and distinguish that from an Auth360 failure.
- Restarting the single-process example expires pending chats: deploy before live acceptance, preserve Auth360 custody, and start a fresh test query.
- An account check does not prove CRM data permissions: report that limit explicitly.

## Migration Plan

No schema or public Auth360 contract changes. Deploy the optional example code, set private connector/origin settings, configure the authorized identity-only Salesforce binding and duration, then test actual customer approval and return. Existing stored connection and application secret remain; do not reset them. Roll back optional example settings/code without reverting Auth360 schema or erasing custody.
