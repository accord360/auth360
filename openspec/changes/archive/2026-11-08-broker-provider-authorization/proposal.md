## Why

Auth360 currently defines connector actions, creates local resource scopes for them, and executes provider API calls. The intended boundary is an authentication and authorization platform: providers define permissions, Auth360 brokers customer-authorized credentials, and consuming applications implement their own tools.

## What Changes

- Use exact provider-defined OAuth scopes in connector configuration, application allowances, hosted consent, grants and credential delivery. Preserve Auth360's ordinary first-party OAuth scopes and standard identity claims.
- Support Auth360-maintained OAuth presets and administrator-configured OAuth/OIDC providers through one configuration contract, without requiring action definitions or adapter code for each provider API operation.
- Add authenticated server-to-server provider access-token brokerage for the same customer and registered confidential application, with provider refresh credentials retained in Auth360.
- Preserve hosted customer login, action-driven Connect buttons, PKCE/browser binding, explicit per-application consent, renewal, audit, disconnect and revocation.
- **BREAKING**: retire Auth360's connector action executor, generated action resources/scopes and action-based agent grants. Existing grants do not convert into provider-token delivery permission. Retain identity data, connections, custody and historical audit; require new consent for the new trust boundary.
- Keep application tools, model calls and email send confirmation outside Auth360. No Gmail search/read/draft/send endpoints or provider API proxy are introduced.
- Non-goals: implementing Sales Genie, selecting an LLM, configuring live Google credentials, changing platform authority, replacing first-party API authorization, installing arbitrary executable connector plugins, or silently repinning deployed images.

## Capabilities

### New Capabilities

- `customer-provider-authorization`: provider-scope grants, hosted authorization and authenticated backend credential brokerage.

### Modified Capabilities

- `customer-oauth-connection-vault`: provider-neutral configuration, app-bound custody and the explicit backend-delivery exception.
- `customer-agent-delegation`: retire the action-execution delegation capability in favor of provider authorization.
- `customer-agent-demo-experience`: retain shared UI requirements while revising auth responsibilities and removing executor-specific demonstration requirements. A separate example change will add their replacement.

## Impact

Shared identity-core retains reusable OAuth/custody policy; Customer Identity owns directory/application grants, database transactions, HTTP contracts and native hosted UI. Forward migrations replace action references with provider-scope/application bindings while retaining recoverable credentials and audit. Customer OpenAPI/generated clients and setup documentation change. No provider credential enters browser hydration, model context or logs. A provider token released to a trusted backend remains usable according to provider lifetime/revocation semantics; Auth360 cannot promise per-call or immediate remote revocation. Existing Node demo deployments must stop or migrate; Python Sales Genie is tracked separately in `add-sales-genie-agent`.
