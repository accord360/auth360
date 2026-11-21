# customer-ui-shell Specification

## Purpose

Provide one independently deployed customer identity interface with accessible shared presentation and isolated administrator/customer contexts.

## Requirements

### Requirement: Unified application with distinct identity areas

The UI SHALL serve administrator and directory-scoped customer screens from one application while maintaining separate authentication, authorization and navigation contexts. Matching identifiers SHALL NOT imply shared authority.

#### Scenario: Same email in both planes
- **WHEN** a customer and administrator use the same email
- **THEN** each must authenticate independently and the customer session cannot open administrator data

#### Scenario: Independent product
- **WHEN** the Auth360 platform and workforce services are unavailable
- **THEN** the configured customer UI and API continue to serve supported workflows

### Requirement: Request and context isolation

The UI SHALL render meaningful initial HTML and isolate request state, browser caches and transient form values by plane, directory and authenticated identity. Context changes SHALL cancel stale work and remove prior content before displaying the new context.

#### Scenario: Delayed old response
- **WHEN** a request for directory A completes after navigation to directory B
- **THEN** its response cannot populate B or restore A’s form or secret state

#### Scenario: Concurrent users
- **WHEN** two SSR requests arrive for different users
- **THEN** neither receives the other’s profile, permissions or data

### Requirement: Accessible consistent interaction

The UI SHALL provide labeled fields, associated errors, keyboard-operable navigation/dialogs, visible focus, responsive layouts and accessible light/dark themes with emerald/indigo/amber/slate palettes. Empty, unavailable, forbidden and not-found states SHALL be distinguishable without disclosing foreign resources.

#### Scenario: Form validation
- **WHEN** a form has invalid input
- **THEN** errors identify and describe affected fields without losing safe user input

#### Scenario: Keyboard and narrow viewport
- **WHEN** a user navigates without a pointer or on a narrow screen
- **THEN** all actions remain reachable and focus is restored after dialogs

#### Scenario: Theme restoration
- **WHEN** a previously selected valid theme is loaded
- **THEN** the initial rendered appearance avoids an incorrect-theme flash
