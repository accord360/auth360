# management-console-usability Specification

## Purpose
Defines a clear, consistent, and stable management-console experience for selecting Tenant context and composing scoped administration authority.

## Requirements

### Requirement: Select the active Tenant from one persistent control
In managed mode, the console SHALL present one sidebar Tenant dropdown as the primary active-Tenant control and SHALL not duplicate Tenant-selection actions in the Tenant overview, action cards, or top bar.

#### Scenario: Administrator selects another Tenant
- **WHEN** an administrator selects a different available Tenant from the sidebar dropdown
- **THEN** the console selects that Tenant through the server-backed operation and reloads only the new Tenant's authorized context, Realm navigation, and page data

#### Scenario: Standalone console is rendered
- **WHEN** an administrator opens a standalone deployment
- **THEN** the console does not render a Tenant dropdown

### Requirement: Orient an administrator on the console home page
The console home page SHALL orient a signed-in administrator rather than serving only as a link to another page. It SHALL identify who the administrator is signed in as and the deployment mode they are administering, summarize the Tenants their authority reaches, and present the console's primary destinations as direct entry points. It SHALL distinguish, in its own copy, management authority over Tenants and Realms from the Realm-local application access that Realm Users hold.

The home page's Tenant summary SHALL be navigational only: it links to Tenant surfaces without itself acting as an active-Tenant control. Selecting the active Tenant remains the sole responsibility of the sidebar dropdown, so this requirement does not weaken "Select the active Tenant from one persistent control."

#### Scenario: Administrator opens the console home page in managed mode
- **WHEN** a signed-in administrator opens the console home page in a managed deployment
- **THEN** the page shows the identity they are signed in as, the Tenants they are authorized to administer, and direct entry points into those Tenants' management and Realm surfaces

#### Scenario: Administrator follows a Tenant entry point from the home page
- **WHEN** an administrator activates a Tenant entry point on the console home page
- **THEN** the console navigates to that Tenant's surface and the active Tenant continues to be selected through the sidebar dropdown, which reflects the Tenant now being viewed
- **AND** the home page does not present a second active-Tenant selection control alongside the sidebar dropdown

#### Scenario: Administrator opens the console home page in standalone mode
- **WHEN** a signed-in administrator opens the console home page in a standalone deployment
- **THEN** the page presents the single preconfigured Realm's entry points and does not present Tenant selection or multi-Tenant summaries

#### Scenario: Administrator has no reachable Tenants
- **WHEN** a signed-in administrator's authority reaches no Tenant
- **THEN** the page states that plainly and offers the action that resolves it, rather than rendering an empty region or a link to a page they cannot use

#### Scenario: Console home page data is still loading
- **WHEN** the console home page's summary data has not yet resolved
- **THEN** the page renders its loading state through the console's shared loading composition rather than shifting layout or showing an error

#### Scenario: Console home page data fails to load
- **WHEN** the console home page's summary data cannot be retrieved
- **THEN** the page presents the console's shared error state, including a request identifier when one is available, and remains navigable

### Requirement: Present the current page location in the top bar
The managed console top bar SHALL present a semantic breadcrumb with linked ancestor pages, separators, and a current-page item without duplicating active-Tenant selection.

#### Scenario: Administrator navigates within the console
- **WHEN** an administrator opens a Tenant, Realm, or detail page
- **THEN** the top bar shows `Auth360 / Management / Current Page`, where ancestor items navigate to their corresponding console pages and the current-page item is exposed as the present location

### Requirement: Guide scoped management-authority composition
The console SHALL explain that Resource Sets define resource coverage, management Roles define permissions, and a role assignment binds a Role to a management User or Tenant Group over one Resource Set.

#### Scenario: Administrator creates a Resource Set
- **WHEN** an administrator successfully creates a Resource Set
- **THEN** the console presents the next steps to select or create a management Role and assign it to a User or Group over that Resource Set

#### Scenario: Administrator composes a management Role
- **WHEN** an administrator opens the management Role composer
- **THEN** the console presents a searchable management-permission picker that filters by code, title, and human-readable description instead of requiring comma-separated permission codes

#### Scenario: Administrator selects a management permission
- **WHEN** an administrator selects a composable permission from the filtered picker
- **THEN** the console displays it as a selected chip with its title and a remove control, and does not show it again as a selectable result

#### Scenario: Administrator removes a selected management permission
- **WHEN** an administrator activates a selected permission's remove control
- **THEN** the console removes that permission from the pending custom Role and makes it available in the picker again

#### Scenario: Administrator binds a Role over a Resource Set
- **WHEN** an administrator selects a management Role and Resource Set for a User or Group
- **THEN** the console shows the Role's permissions and the Resource Set's resolved coverage and widening behavior before enabling the assignment

### Requirement: Keep navigation resource state stable
The console SHALL retain asynchronous page state across ordinary renders and SHALL fetch each directory or page resource only when its route, selected Tenant, selected Realm, or explicit refresh action changes. Successfully creating a Realm SHALL count as such a change for the sidebar Realm selector: the newly created Realm SHALL appear there without requiring a manual page reload. Fetching a resource for the newly selected Realm SHALL NOT be considered sufficient on its own: the console SHALL render that fetched data, replacing whatever the previously selected Realm showed, without a manual page reload.

#### Scenario: Administrator navigates within one Tenant
- **WHEN** an administrator opens or changes a Tenant subpage without changing its context
- **THEN** the console does not repeatedly re-request unchanged directories and does not emit client element-reclamation errors

#### Scenario: Administrator creates a Realm from the Tenant Overview
- **WHEN** an administrator successfully creates a Realm from the Tenant Overview page
- **THEN** the sidebar Realm selector immediately lists the new Realm, without requiring the administrator to reload or re-navigate to see it

#### Scenario: Administrator switches the selected Realm from the sidebar
- **WHEN** an administrator selects a different Realm from the sidebar Realm selector while viewing any Realm-scoped screen
- **THEN** the screen replaces its content with the newly selected Realm's data — not the previously selected Realm's data — without requiring a manual page reload

### Requirement: Suggest editable identifiers in creation flows
The console SHALL derive a URL-safe slug from a supplied name for management Group, Realm Group, and Realm creation while allowing an administrator to edit the proposed slug before submission.

#### Scenario: Administrator accepts a suggested slug
- **WHEN** an administrator enters a name in a creation form that requires a slug
- **THEN** the console populates the slug field with a lowercase URL-safe suggestion and submits that displayed value only after the administrator confirms creation

#### Scenario: Administrator overrides a suggested slug
- **WHEN** an administrator changes the suggested slug
- **THEN** later name changes do not overwrite the administrator's slug unless they clear the override

#### Scenario: Administrator creates a Realm
- **WHEN** an administrator enters or changes a Realm slug without having edited the issuer URL
- **THEN** the console proposes an issuer URL derived from the current console origin and slug, while retaining an editable issuer field

#### Scenario: Administrator overrides the Realm issuer
- **WHEN** an administrator changes the proposed issuer URL
- **THEN** later slug changes do not overwrite that issuer value unless they clear the override
