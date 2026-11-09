# connected-app-configuration-navigation Specification

## Purpose
Make directory-owned Connected apps and their OAuth configurations discoverable, with explicit application relationships, readable permissions and safe configuration management.

## Requirements

### Requirement: Recognizable provider configurations

Connected apps SHALL group supported credential configurations under fixed provider names and locally served logos. Supported-provider identity SHALL remain fixed by provider kind. Administrators SHALL be able to create and edit a separate configuration name; the existing immutable registration ID SHALL be shown as a copyable configuration key and SHALL remain unchanged on rename. Multiple configurations SHALL remain distinct and generic OAuth configurations SHALL retain meaningful labels.

#### Scenario: Several Salesforce credential configurations
- **WHEN** an authorized administrator opens Connected apps
- **THEN** Salesforce is shown as one provider with its distinct credential configurations inside, without merging their credentials or customer accounts

#### Scenario: Supported-provider setup
- **WHEN** an administrator configures Salesforce, Gmail or Google Calendar
- **THEN** the provider name is derived from its kind, an editable Configuration name distinguishes the credential set, and its immutable key and associated applications remain explicit

### Requirement: Explicit integration configuration relationships

Application and agent details SHALL expose their association and connected service configurations with readable permission allowances, approval duration and status. Connected app details SHALL show the agents and backing applications bound to that exact configuration. Relationship reads SHALL enforce existing API permissions, remain bounded, preserve deployment prefixes and distinguish unavailable/forbidden data from an empty configuration. Display SHALL NOT create provider bindings or customer approvals.

#### Scenario: Application backed by an agent
- **WHEN** an authorized administrator opens the application
- **THEN** its agent and connected services are visible and linked to the relevant management screens

#### Scenario: Connected app used by an agent
- **WHEN** the administrator opens a credential configuration
- **THEN** its associated agents/applications and their actual configured permission allowances and durations are listed
- **AND** another configuration with the same provider or name is not included without its own binding

#### Scenario: Relationship metadata unavailable
- **WHEN** API reads fail or the administrator lacks the required permission
- **THEN** the UI reports that state without exposing unauthorized metadata or claiming no relationships exist

### Requirement: Focused configuration actions

Connected apps SHALL show searchable provider rows containing the provider logo/name and an explicit View configurations action that navigates to a dedicated provider configuration page in the dashboard. The overview SHALL NOT render configurations beneath the provider rows. Dedicated provider pages SHALL display only configurations of that provider and a link back to the overview. Each configuration SHALL have a single primary configuration-management link. Agent details SHALL place service management within the connected-services relationship section and keep lengthy setup guidance collapsed by default.

#### Scenario: Agent already configured
- **WHEN** an administrator views agent details
- **THEN** the connected-services action is visible with the service summary and the setup reference remains optional

#### Scenario: Provider overview
- **WHEN** an administrator views supported providers
- **THEN** each configuration exposes its application associations, readable permissions, approval duration and one configuration-management action without duplicate navigation controls

#### Scenario: Rename a configuration
- **WHEN** an administrator changes a credential configuration name
- **THEN** its provider kind, immutable configuration key, credentials and application bindings remain unchanged
- **AND** the new label appears in the provider configuration list

#### Scenario: Open a provider configuration page
- **WHEN** an administrator chooses View configurations for Salesforce on the Connected apps overview
- **THEN** a separate dashboard page lists Salesforce configurations without showing the provider overview
- **AND** each View configuration link opens its own individual configuration detail page
- **AND** direct navigation and browser back work without JavaScript under managed and standalone prefixes

### Requirement: Searchable configuration catalogs

Provider configuration pages SHALL offer case-insensitive server-side search by configuration label or immutable key across all eligible records in the authorized directory. Pagination SHALL be bounded and use a stable cursor; search or provider changes SHALL reset the cursor. Provider counts SHALL cover the complete eligible catalog rather than only the loaded page. No secret values SHALL be searched or returned. The provider overview SHALL use searchable rows with explicit View configurations actions. Search state SHALL be visible and resettable.

#### Scenario: Match beyond the first page
- **WHEN** an administrator searches for a configuration outside the current page
- **THEN** the server returns matching records in that provider and directory with bounded pagination
- **AND** another directory's matching configurations are not exposed

#### Scenario: Safe search controls
- **WHEN** a search is changed or reset
- **THEN** the list starts at its first matching page and clearly displays the active search or empty result
- **AND** invalid limits, provider kinds and cursors fail safely

### Requirement: Persisted Connected apps and OAuth configurations

Each directory SHALL own persisted Connected app records, each with an immutable key and supported adapter kind. Each OAuth configuration SHALL reference exactly one Connected app in the same directory, with a database constraint enforcing matching adapter kind. Multiple configurations SHALL be permitted beneath one Connected app. The UI SHALL use persisted Connected app records as its catalog source and immutable parent keys for dedicated configuration-list pages.

#### Scenario: Existing configurations upgraded
- **WHEN** the forward migration runs
- **THEN** all existing configurations acquire the correct directory-owned Connected app parent
- **AND** configuration IDs, callback addresses, customer connections, secret ciphertext, scopes, agent bindings and approvals remain unchanged

#### Scenario: Create another Gmail configuration
- **WHEN** an authorized administrator creates another Gmail OAuth configuration
- **THEN** it references the same persisted Gmail Connected app as other Gmail configurations in that directory
- **AND** another directory's parent key cannot be used

#### Scenario: New directory
- **WHEN** a directory is created
- **THEN** supported built-in Connected app records are available even before their first OAuth configuration
- **AND** generic OAuth configurations can create their canonical parent without duplicates

#### Scenario: No system mode
- **WHEN** Connected app configuration is used after this change
- **THEN** existing customer-delegated authorization remains required and no system-account grant is inferred

### Requirement: Discoverable and manual configuration scopes

OAuth configuration forms SHALL offer supported-scope suggestions from public provider metadata when available and manual entry for custom or undiscovered scopes. Metadata requests SHALL use fixed HTTPS endpoints, bounded bodies/timeouts and process-local caching without application credentials, customer tokens or cookies. Custom provider URLs SHALL NOT be fetched by this feature. A failed or unsupported discovery SHALL leave manual configuration usable.

#### Scenario: Configure scopes from provider metadata
- **WHEN** an authorized administrator configures Gmail, Google Calendar or Salesforce
- **THEN** available published scope tokens and descriptions can be selected
- **AND** supported scopes are distinguished from configured or customer-granted permissions
- **AND** only existing/default selections are checked; new catalog entries do not automatically increase access

#### Scenario: Custom scope entry and unavailable metadata
- **WHEN** a scope is absent from discovery or public metadata cannot be loaded
- **THEN** manual scope entry remains available and saved custom scopes remain visible
- **AND** checked and manually entered scopes are deduplicated and validated server-side using existing exact-scope bounds before saving
- **AND** existing agent allowances and customer grants are not expanded by the catalog

#### Scenario: Edit Salesforce or custom OAuth scopes
- **WHEN** an authorized administrator explicitly saves a changed scope set
- **THEN** subsequent provider authorization uses that exact validated catalog
- **AND** immutable client and endpoint configuration remains protected
- **AND** an update omitting scopes preserves the previously saved catalog
