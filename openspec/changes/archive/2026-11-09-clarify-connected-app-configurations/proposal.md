## Why

Connected apps currently rely on administrator-entered names to explain provider identity and application ownership. Application details hide their agent and provider bindings, making a single integration look like unrelated resources.

## What Changes

- Present supported providers with fixed names and logos, opening a dedicated configuration-list page for each provider rather than expanding content below the overview cards.
- Show actual applications/agents, permission allowances and approval durations for each configuration; link application, agent and configuration details in both directions.
- Keep provider identity fixed while allowing administrators to name each credential configuration. Show its existing immutable registration ID as a copyable configuration key; renaming never changes that key.
- Preserve existing credentials, registrations, authorization checks and customer approvals. Generic OAuth integrations retain an explicit configuration label.

## Capabilities

### New Capabilities

- `connected-app-configuration-navigation`: Provider-first administrator navigation and explicit application/agent/configuration relationships.

### Modified Capabilities

None. This complements `streamline-provider-connection-journey`; it does not change provider or agent authority.

## Impact

Customer Identity SSR console, setup forms and permission-checked server projections. Add a forward-only migration for directory-owned Connected app records and immutable links from existing OAuth configuration rows. Extend safe catalog contracts without changing existing configuration identifiers, callbacks, credentials, bindings or approvals. System/service-account access remains deferred.
