## MODIFIED Requirements

### Requirement: Present the current page location in the top bar
Managed console navigation SHALL always display Active Tenant and Active Realm selectors; unavailable contexts SHALL leave a visible disabled selector rather than hide it. The console main content area SHALL present a semantic breadcrumb aligned to the left on desktop, with linked authorized ancestors, separators and a non-linked current-page item. Managed hierarchy SHALL identify the Tenant, Realm when applicable, collection, resource and current operation. Standalone hierarchy SHALL omit Tenant concepts. Narrow layouts SHALL reflow or collapse ancestors accessibly without losing the current location or duplicating context selection.

#### Scenario: Administrator navigates within the console
- **WHEN** an administrator opens a Tenant, Realm or detail page
- **THEN** the top-left breadcrumb identifies the actual authorized hierarchy and ancestor links navigate to the corresponding pages

#### Scenario: Administrator creates or edits a resource
- **WHEN** an administrator opens a dedicated new or edit page
- **THEN** the breadcrumb ends in Create or Edit and preserves collection and resource ancestors where applicable

#### Scenario: Standalone administrator opens a detail page
- **WHEN** an administrator opens a standalone Realm resource
- **THEN** the breadcrumb identifies the Realm and resource without a Tenant ancestor

### Requirement: Keep navigation resource state stable
The console SHALL retain asynchronous page state across ordinary renders and fetch directories or page resources when route context, URL query state or an explicit refresh changes. Successful creation SHALL invalidate affected directories and context selectors. Switching Realm SHALL render only the newly resolved Realm's data, and dedicated lifecycle routes SHALL keep the owning collection active in navigation.

#### Scenario: Administrator navigates within one Tenant
- **WHEN** an administrator opens or changes a Tenant subpage without changing its context
- **THEN** the console reuses valid directory state without repeatedly requesting unchanged data

#### Scenario: Administrator creates a Realm from its dedicated page
- **WHEN** an administrator successfully creates a Realm
- **THEN** its detail page opens and the sidebar Realm selector includes the new Realm without a manual reload

#### Scenario: Administrator creates a Realm from the Tenant Overview
- **WHEN** an administrator selects Create Realm from the Tenant Overview and completes the dedicated creation page
- **THEN** its detail page opens and the sidebar Realm selector immediately includes the new Realm without a manual reload

#### Scenario: Administrator switches the selected Realm from the sidebar
- **WHEN** an administrator selects a different Realm while viewing any Realm-scoped screen
- **THEN** the console clears old context state and renders the newly selected Realm's data without a manual reload

#### Scenario: Administrator opens an edit route
- **WHEN** an administrator opens a resource edit page
- **THEN** the owning collection remains the active sidebar destination and directory query state is restored on return

#### Scenario: Administrator navigates to management resources
- **WHEN** an administrator with an active Realm opens a management menu destination in the same Tenant
- **THEN** the selected Realm, sidebar width and appearance remain stable without a document reload, and the Realm navigation stays available
