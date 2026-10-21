## ADDED Requirements

### Requirement: Manage Role scope entitlements through Resource Server ownership
Both managed and standalone consoles SHALL replace Application Permissions navigation and pages with Resource Server-owned Scope selection in Realm Role create/edit. Selection SHALL be grouped by Resource Server and submitted using scope IDs; detail and effective-authority views SHALL show qualified names and owning resources. Existing optimistic conflict, authorization, context isolation and server rendering requirements SHALL remain applicable.

#### Scenario: Role bundles multiple APIs
- **WHEN** an authorized administrator edits a Realm Role
- **THEN** the selector groups available scopes by Resource Server and can persist a same-Realm selection across APIs

#### Scenario: Disabled resource appears in configured membership
- **WHEN** a Role contains a scope whose Resource Server is disabled
- **THEN** details preserve the configured membership and explain that it grants no current effective authority

#### Scenario: Legacy permission URL is opened
- **WHEN** an administrator directly opens a retired Application Permissions page
- **THEN** the console returns not-found without recreating a permission editor

#### Scenario: Revision is stale
- **WHEN** an administrator saves a Role scope selection using an outdated revision
- **THEN** the console preserves the draft and presents a reload path without overwriting current membership

### Requirement: Present immutable scope identity clearly
Resource Server create forms SHALL request a slug and detail/edit pages SHALL present it read-only. Scope create forms SHALL request a local name; Scope edit pages SHALL permit description changes while presenting the name read-only. Scope details and Client grant selectors SHALL show the canonical qualified name.

#### Scenario: Scope is created
- **WHEN** an administrator creates local scope `invoices:read` on Resource Server `billing`
- **THEN** its details show `billing:invoices:read` with a copy action

#### Scenario: Existing identity is edited
- **WHEN** an administrator opens Resource Server or Scope edit
- **THEN** slug and local scope name are read-only and supported descriptive fields remain editable


#### Scenario: Existing Realm awaits scope migration
- **WHEN** an administrator opens the Role editor before reviewed scope cutover
- **THEN** the editor explains the pending migration, links to Resource Servers, disables saving and does not mistake existing unmapped scopes for an empty catalog or show a raw array-validation error
