# console-resource-pages Specification

## Purpose

Provide predictable, accessible resource directories and dedicated lifecycle pages throughout the management and Realm consoles, replacing combined list-and-form screens.

## Requirements

### Requirement: Present resource directories as tables
The console SHALL present first-class resource collections as tables with a linked name, useful summary columns, search, applicable status filters, sorting, bounded pagination and an authorized Create or Invite action. Collection pages SHALL NOT embed creation forms, expanded resource details or per-row edit forms.

#### Scenario: Administrator opens a directory
- **WHEN** an authorized administrator opens a resource collection
- **THEN** the console renders an initial server-side table, the active context and permitted creation action

#### Scenario: Administrator filters a collection
- **WHEN** an administrator changes search, sorting, filters or page
- **THEN** the URL records that state and only matching authorized resources are returned in stable order

#### Scenario: No records match
- **WHEN** the collection is empty or no records match the selected filters
- **THEN** the console distinguishes those states and offers creation or clearing filters when applicable

### Requirement: Separate resource lifecycle pages
Every first-class entity SHALL have a detail page and dedicated create/edit pages for operations supported by its domain API. The console SHALL use a resource-specific form composition with explicit create/edit mode, initial values, allowed fields, validation, submitting state and save/cancel behavior.

#### Scenario: Create a resource
- **WHEN** an authorized administrator selects Create and submits valid input on the new page
- **THEN** Auth360 creates the resource once and navigates to its detail page with success feedback

#### Scenario: Edit a resource
- **WHEN** an authorized administrator opens Edit from a resource detail page
- **THEN** the form displays current values and immutable fields, and saves using the expected revision where the API requires one

#### Scenario: Edit conflicts with another mutation
- **WHEN** an administrator submits a stale revision
- **THEN** the console preserves entered values and explains how to reload current data without silently overwriting it

#### Scenario: Invite a management User
- **WHEN** an administrator starts adding a management User to a Tenant
- **THEN** the dedicated invitation page preserves invitation and membership semantics rather than creating a global User with an administrator-chosen password

### Requirement: Keep details informational and relationships focused
Resource detail pages SHALL display permitted metadata, status, linked relationships and contextual actions. Related entity collections such as Scopes SHALL link to their own pages; membership, mapping, redirect-URI and credential actions SHALL use focused accessible dialogs rather than permanently expanded forms.

#### Scenario: Open a Resource Server
- **WHEN** an administrator follows its name from the directory
- **THEN** its detail page shows metadata and a Scopes table with links to Scope details and authorized actions

#### Scenario: Grant a Role
- **WHEN** an authorized administrator starts a Role assignment from a User or Group detail
- **THEN** a focused dialog shows the subject, Role and applicable coverage before submitting the existing API operation

### Requirement: Preserve secure navigation and failure behavior
All resource pages SHALL support direct loading, accessible links, read-only permissions, context isolation and safe loading/error states in both deployment modes. Form cancellation and navigation away from unsaved edits SHALL offer an explicit discard choice. Stored secrets SHALL never appear in table, detail or edit loader output.

#### Scenario: Direct link is unauthorized
- **WHEN** a caller directly opens another Tenant's or Realm's resource URL
- **THEN** server authorization returns a non-disclosing response with no foreign metadata or breadcrumb labels

#### Scenario: Context changes during editing
- **WHEN** an administrator switches Tenant or Realm with an unsaved form
- **THEN** the console confirms discarding changes and clears old context data before rendering the new context

#### Scenario: Credential is created
- **WHEN** a supported credential action returns an intentionally displayable one-time secret
- **THEN** only the explicit transient result displays it, and refreshing or revisiting details does not retrieve it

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
