## ADDED Requirements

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
