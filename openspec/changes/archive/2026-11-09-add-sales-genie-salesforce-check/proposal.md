## Why

Salesforce customer connection now works, but Sales Genie has no Salesforce tool to verify its own approved access. A minimal read-only account and organization check will exercise connection, agent consent, broker delivery and same-query return without introducing CRM queries.

## What Changes

- Add an optional Salesforce service to Sales Genie and a single no-argument connection-check tool.
- Use a developer-configured, trusted Salesforce My Domain to read the approved account profile and organization, with bounded validated output.
- Offer Connect Salesforce when needed, use the existing Auth360 consent and exact-scope broker, and resume the original check once.
- Configure the existing Salesforce OAuth configuration's canonical identity scope catalog and the Sales Genie agent binding explicitly, retaining encrypted provider custody in Auth360.
- Clearly report missing configuration, consent denial, expired authority and provider failures.
- Non-goals: CRM record queries, arbitrary SOQL or URLs, writes, service-account mode, new secrets or broad Salesforce API permissions.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `sales-genie-agent`: optional read-only Salesforce account/organization check through the existing hosted authorization and broker path.

## Impact

Python example configuration, sessions, OAuth service routing, graph tools, provider transport, chat controls, tests and setup documentation. No Auth360 public API or database schema changes. Salesforce remains optional so existing Calendar/Gmail deployments remain compatible. Local acceptance adds the authorized provider binding without resetting credentials; canonical scope changes invalidate stale registration approvals and require explicit fresh consent. No Salesforce CRM permissions are requested.
