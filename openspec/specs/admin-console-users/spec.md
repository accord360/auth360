# admin-console-users Specification

## Purpose

Defines the capability-gated Dioxus administration experience for backed Realm User lifecycle and password operations through the existing secure server-function BFF.
## Requirements
### Requirement: Present one human identity model
The console SHALL present Accounts and Workspace Users without Operator terminology or duplicate administrator/application-user profiles.

#### Scenario: Administrator opens a User detail
- **WHEN** an authorized administrator opens a Workspace User
- **THEN** the console shows its Account-safe profile, Workspace roles, Realm subjects, Client assignments, lifecycle, and attributed activity permitted by the API

### Requirement: Switch Workspace context explicitly
The console SHALL require an active Workspace selection for Workspace-owned management views and SHALL refresh server-derived permissions when the selection changes.

#### Scenario: Account switches Workspaces
- **WHEN** an Account selects another active Workspace membership
- **THEN** the console discards prior Workspace state and loads only the new Workspace's authorized navigation and data

### Requirement: Preserve the BFF security boundary
The console SHALL keep Account credentials and management tokens out of SSR output, hydration data, URLs, browser storage, logs, and raw inspectors.

#### Scenario: Login completes
- **WHEN** the browser completes Account authentication
- **THEN** it receives only the opaque HttpOnly BFF session handle required for subsequent same-origin requests

### Requirement: Make user-useful values consistently copyable
The console SHALL present a shared Dioxus clipboard-icon copy control on every JSON or code block and on values a User reasonably needs to transfer, including identifiers, issuers, URLs, commands, and intentionally displayed one-time values. The control SHALL have an accessible name and bounded success feedback. Credentials, Session handles, stored verifiers, and other values prohibited from presentation SHALL remain absent rather than becoming copyable.

#### Scenario: User copies a JSON block
- **WHEN** the console renders a JSON or code block
- **THEN** a clipboard-icon control copies the exact displayed content and reports success without changing the content

#### Scenario: User copies a useful scalar value
- **WHEN** the console displays an identifier, issuer, URL, command, or intentionally exposed one-time value needed outside the current view
- **THEN** the same shared copy control copies the exact value with an accessible label

#### Scenario: A secret is not permitted in the browser
- **WHEN** a password, Account Session handle, stored verifier, or other non-displayable secret exists on the server
- **THEN** the console does not render or hydrate that value and therefore provides no copy control for it

### Requirement: Present one consistent Auth360 brand mark
The console SHALL use the supplied teal lock asset as the Auth360 brand mark wherever the placeholder `A` mark or an Auth360 application icon appears. Browser favicons, touch icons, installable application icons, landing/authentication surfaces, and console navigation SHALL use matching supplied variants while retaining an accessible Auth360 name.

#### Scenario: Auth360 branding is rendered
- **WHEN** a landing, authentication, onboarding, or console surface renders Auth360 branding
- **THEN** it displays the supplied teal lock mark instead of the placeholder `A` and preserves the visible or accessible product name

#### Scenario: Browser or installed application requests an icon
- **WHEN** a browser, bookmark, home-screen installation, or application shell requests an Auth360 icon
- **THEN** Auth360 serves the matching supplied favicon, touch-icon, or application-icon variant

### Requirement: Keep management detail layouts consistently spaced
The console SHALL use a consistent responsive content gutter, section gap, and panel padding on Realm and OAuth Client detail pages so content does not crowd the viewport or adjacent panels at supported desktop and narrow widths.

#### Scenario: Realm and Client detail pages use the shared content rhythm
- **WHEN** a User opens a Realm detail page or an OAuth Client detail page
- **THEN** the page keeps a visible outer gutter around the heading, actions, panels, and forms
- **AND** stacked or side-by-side sections retain consistent separation without horizontal overflow

### Requirement: Manage roles and Client assignments separately
The console SHALL use distinct controls and explanations for administration roles and Client assignments, and SHALL make the source of each access path visible without implying that one confers the other.

#### Scenario: Administrator edits Client access
- **WHEN** an authorized administrator changes a User's Client assignment
- **THEN** the console does not imply or modify management authority unless a separate role operation is submitted

#### Scenario: Administrator views inherited access
- **WHEN** a User holds Client access through Group membership
- **THEN** the console shows that the access is inherited and names the conferring Group rather than presenting it as a direct assignment

#### Scenario: Administrator removes inherited access
- **WHEN** an administrator attempts to revoke access a User holds only through a Group
- **THEN** the console directs the action to the Group assignment or membership rather than silently doing nothing

#### Scenario: Administrator assigns a role over a resource set
- **WHEN** an administrator assigns an administration role to a User or Group
- **THEN** the console requires an explicit resource set and shows which resources the assignment will cover before submission

