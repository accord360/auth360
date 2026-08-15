# Admin Console Control Access

## Purpose

Defines how Auth360 authenticates console operators, authorizes every management action, and safely transitions from bounded bootstrap administration to normal privileged identity.

## ADDED Requirements

### Requirement: Authenticate console operators through Auth360

Production console access SHALL use Auth360's supported confidential-Client Authorization Code flow with S256 PKCE and its operator Session model, and SHALL NOT treat possession of a browser-visible bootstrap token as normal authentication. The console SHALL bind each attempt to single-use state and an allowlisted local return route, and the BFF SHALL perform Client authentication and code exchange without disclosing the Client credential or PKCE verifier to the browser.

#### Scenario: Operator opens a protected console route

- **WHEN** an unauthenticated operator opens a protected route after normal administrator authentication is configured
- **THEN** the console starts the supported Auth360 login flow and returns only to an allowlisted local route after successful authentication

#### Scenario: Authentication capability is unavailable

- **WHEN** the deployment has not implemented the authentication and token capabilities required for normal console login
- **THEN** the console remains unavailable for production use and offers only an explicitly configured bootstrap initialization path

#### Scenario: Complete an operator callback

- **WHEN** the API returns a valid code and exact state for a pending console login
- **THEN** the BFF consumes the state once, exchanges the code with the matching PKCE verifier and confidential Client authentication, establishes the bounded console session, and redirects only to the stored allowlisted local route

#### Scenario: Reject a mismatched or replayed callback

- **WHEN** a callback has missing, mismatched, expired, or previously consumed state or code material
- **THEN** the BFF rejects the callback without creating a console session, forwarding the supplied return target, or revealing protocol credentials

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

The browser SHALL use a secure same-origin session with the console BFF and SHALL receive only an opaque, high-entropy cookie handle that is not accepted as a management bearer. The API-owned console-session vault SHALL bind that handle to the confidential console Client and current operator Session, SHALL require BFF Client authentication when resolving it, and SHALL store established handles only as keyed verifiers. Pending PKCE material SHALL be encrypted at rest, bounded by a short expiry, consumed once, and deleted. The browser SHALL NOT persist access tokens, refresh tokens, bootstrap credentials, provider credentials, Client secrets, or signing material in storage, URLs, analytics, or logs. The UI server SHALL obtain its own confidential Client credential only from deployment secret configuration and SHALL NOT place OAuth access or refresh credentials in UI-managed persistent state.

#### Scenario: Server-render a protected route

- **WHEN** an authenticated operator requests a protected route
- **THEN** the BFF combines the cookie handle with its confidential Client authentication, resolves current server-side operator state, and forwards only the short-lived credential required for that management request

#### Scenario: Browser reloads or hydrates

- **WHEN** the application hydrates or reloads
- **THEN** no durable bearer credential is serialized into page data or readable browser storage

#### Scenario: Cookie handle is presented directly to the API

- **WHEN** a caller presents a copied console cookie handle without the BFF's confidential Client authentication
- **THEN** the API rejects it and does not treat the handle as an access token, refresh token, or management credential

#### Scenario: Session authorization becomes stale

- **WHEN** the operator Session expires or is revoked, the operator is disabled, the authorization revision changes, or the vault record is revoked
- **THEN** subsequent resolution fails immediately, the console clears its cookie, and no management operation is forwarded under stale authority

#### Scenario: Session vault is unavailable

- **WHEN** the BFF cannot resolve the opaque handle through the API-owned vault
- **THEN** protected rendering and server functions fail closed without falling back to development bootstrap or an in-memory production session

### Requirement: Protect browser and mutation boundaries

The console deployment SHALL enforce a restrictive Content Security Policy, anti-clickjacking controls, secure redirect handling, output encoding, secure cookie attributes, and CSRF protection for cookie-authenticated mutations. The production session cookie SHALL be Secure, HttpOnly, SameSite, narrowly scoped, rotated after authentication, and cleared on logout or failed session resolution. The console SHALL offer `Sign out` only when an operator Session exists. Development-bootstrap access SHALL remain visibly labeled, SHALL NOT imply that it owns a browser Session, and MAY offer `Leave console` to return to the public landing page without invoking logout.

#### Scenario: Submit a state-changing request without CSRF evidence

- **WHEN** a cookie-authenticated cross-site request lacks the required CSRF or same-origin evidence
- **THEN** the BFF rejects it before forwarding a management mutation

#### Scenario: Load unapproved active content

- **WHEN** console content attempts to execute a script or embed a frame outside the configured policy
- **THEN** the browser security policy blocks it and the application requires no unsafe inline-script exception for normal operation

#### Scenario: Log out of the console

- **WHEN** an authenticated operator submits a valid same-origin logout
- **THEN** the backend revokes the vault session and underlying operator Session, the BFF expires the cookie, and reuse of the former handle fails

#### Scenario: Leave development-bootstrap access

- **WHEN** a development-bootstrap operator activates `Leave console`
- **THEN** the UI returns to `/` without invoking an operator-session logout route or claiming that the server-held bootstrap credential was revoked

#### Scenario: Unauthenticated visitor enters the console

- **WHEN** a visitor without bootstrap access or an operator Session opens `/console` or another protected console route
- **THEN** the shell offers `Sign in` and does not offer `Sign out`

### Requirement: Audit privileged management actions

Every successful security mutation initiated through the console SHALL be attributable to the authenticated operator, target realm, action, target object, outcome, and request correlation context.

#### Scenario: Perform an authorized mutation

- **WHEN** an operator completes a security-sensitive console action
- **THEN** the mutation and safe audit evidence are committed according to the backend's transactional audit contract

#### Scenario: Action is denied

- **WHEN** an operator attempts an unauthorized action
- **THEN** state remains unchanged and any recorded denial excludes session credentials and secret input
