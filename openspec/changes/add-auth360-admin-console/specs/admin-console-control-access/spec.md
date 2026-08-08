# Admin Console Control Access

## Purpose

Defines how Auth360 authenticates console operators, authorizes every management action, and safely transitions from bounded bootstrap administration to normal privileged identity.

## ADDED Requirements

### Requirement: Authenticate console operators through Auth360

Production console access SHALL use Auth360's supported operator authentication and session model, and SHALL NOT treat possession of a browser-visible bootstrap token as normal authentication.

#### Scenario: Operator opens a protected console route

- **WHEN** an unauthenticated operator opens a protected route after normal administrator authentication is configured
- **THEN** the console starts the supported Auth360 login flow and returns only to an allowlisted local route after successful authentication

#### Scenario: Authentication capability is unavailable

- **WHEN** the deployment has not implemented the authentication and token capabilities required for normal console login
- **THEN** the console remains unavailable for production use and offers only an explicitly configured bootstrap initialization path

### Requirement: Bound first-operator bootstrap

The bootstrap path SHALL be explicitly enabled, local or otherwise operationally constrained, non-discoverable as an ordinary login option, incapable of placing its credential in browser storage or URLs, and disableable after creation of the first privileged operator assignment.

#### Scenario: Complete first-operator initialization

- **WHEN** an authorized bootstrap operator creates and verifies the first normal platform-administrator assignment
- **THEN** the system records the transition and permits bootstrap mode to be disabled before normal console use

#### Scenario: Bootstrap is disabled

- **WHEN** a caller attempts bootstrap initialization after bootstrap mode is disabled
- **THEN** the API and console reject the attempt without revealing the bootstrap credential or protected state

### Requirement: Authorize with explicit administration permissions

The management API SHALL evaluate explicit permissions scoped to the platform or assigned realm and SHALL NOT authorize through a single `is_admin` flag. Role composition SHALL support Platform Administrator, Realm Administrator, Security Administrator, Developer, Agent Operator, and Auditor responsibilities without collapsing them into one privilege.

#### Scenario: Realm administrator mutates an assigned realm

- **WHEN** a Realm Administrator invokes an action covered by an assigned realm permission
- **THEN** the API authorizes that exact action and realm according to current grants and records the operator identity

#### Scenario: Auditor attempts a mutation

- **WHEN** an Auditor invokes a write or revocation action
- **THEN** the API denies the mutation even if the console erroneously renders the control

#### Scenario: Operator targets another realm

- **WHEN** an operator presents a valid session but lacks the required permission in the target realm
- **THEN** the API denies or normalizes the request according to its non-disclosure policy and changes no state

### Requirement: Expose effective console permissions safely

The console SHALL obtain a bounded effective-permission and realm-assignment representation from the server and use it to adapt navigation and actions without treating it as the final enforcement point.

#### Scenario: Operator has read but not manage permission

- **WHEN** an operator may read a domain but may not mutate it
- **THEN** the console renders the inspection experience and omits or disables mutation controls with an accessible explanation

#### Scenario: Permission changes during a session

- **WHEN** the API rejects an action because the operator's permission was revoked or changed
- **THEN** the console discards stale permission assumptions, refreshes server-derived context, and reports denial without optimistic success

### Requirement: Keep privileged credentials server-side

The browser SHALL use a secure same-origin session with the console BFF and SHALL NOT persist access tokens, bootstrap credentials, provider credentials, client secrets, or signing material in local storage, URLs, analytics, or browser logs.

#### Scenario: Server-render a protected route

- **WHEN** an authenticated operator requests a protected route
- **THEN** the BFF resolves the server-side session and forwards only the bounded credential required for the management request

#### Scenario: Browser reloads or hydrates

- **WHEN** the application hydrates or reloads
- **THEN** no durable bearer credential is serialized into page data or readable browser storage

### Requirement: Protect browser and mutation boundaries

The console deployment SHALL enforce a restrictive Content Security Policy, anti-clickjacking controls, secure redirect handling, output encoding, secure cookie attributes, and CSRF protection for cookie-authenticated mutations.

#### Scenario: Submit a state-changing request without CSRF evidence

- **WHEN** a cookie-authenticated cross-site request lacks the required CSRF or same-origin evidence
- **THEN** the BFF rejects it before forwarding a management mutation

#### Scenario: Load unapproved active content

- **WHEN** console content attempts to execute a script or embed a frame outside the configured policy
- **THEN** the browser security policy blocks it and the application requires no unsafe inline-script exception for normal operation

### Requirement: Audit privileged management actions

Every successful security mutation initiated through the console SHALL be attributable to the authenticated operator, target realm, action, target object, outcome, and request correlation context.

#### Scenario: Perform an authorized mutation

- **WHEN** an operator completes a security-sensitive console action
- **THEN** the mutation and safe audit evidence are committed according to the backend's transactional audit contract

#### Scenario: Action is denied

- **WHEN** an operator attempts an unauthorized action
- **THEN** state remains unchanged and any recorded denial excludes session credentials and secret input
