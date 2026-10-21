## MODIFIED Requirements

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
