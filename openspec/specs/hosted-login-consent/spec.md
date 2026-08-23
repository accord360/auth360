# hosted-login-consent Specification

## Purpose
Defines Realm-local hosted login and consent interactions that safely continue OAuth authorization requests for application Realm Users.

## Requirements

### Requirement: Authenticate only through the requesting Realm
Hosted login SHALL bind the interaction to one Realm and Client and SHALL authenticate only Realm Users and credentials owned by that Realm.

#### Scenario: Realm User completes hosted login
- **WHEN** an active Realm User submits a valid Realm-local credential for an unexpired authorization interaction
- **THEN** Auth360 binds the authenticated Realm session to that interaction and continues authorization for the exact Client

#### Scenario: Management User attempts application login
- **WHEN** a management User presents management credentials to a Realm hosted-login interaction
- **THEN** Auth360 returns the same bounded failure used for invalid Realm credentials and creates no Realm session

### Requirement: Preserve authorization interaction integrity
Hosted login and consent SHALL preserve the original Realm, Client, redirect URI, PKCE challenge, requested scopes, state, and expiry in server-controlled storage and SHALL not trust replacements supplied by the browser.

#### Scenario: Browser alters redirect input
- **WHEN** a browser attempts to replace the redirect URI or Client while continuing an interaction
- **THEN** Auth360 rejects the continuation and redirects no credential or code to the altered target

### Requirement: Collect bounded consent
When Realm or Client policy requires consent, Auth360 SHALL show the authenticated Realm User the requesting Client and scopes, record an explicit decision, and issue no code when consent is denied.

#### Scenario: User approves requested scopes
- **WHEN** the Realm User approves the displayed scope set for the bound Client
- **THEN** Auth360 records consent and continues with exactly the approved scopes

#### Scenario: User denies consent
- **WHEN** the Realm User denies the request
- **THEN** Auth360 returns a standards-safe denial to the exact registered redirect URI and issues no authorization code
