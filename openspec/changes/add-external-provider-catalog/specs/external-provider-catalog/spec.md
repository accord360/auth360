## Purpose

Reusable third-party authentication requires separating a service's capabilities from a customer's configured app registration and individual authorized accounts. A catalog enables consistent Salesforce, Google, Microsoft and standards-compatible custom integrations.

## ADDED Requirements

### Requirement: Separate service capabilities from registrations
Auth360 SHALL expose a versioned provider catalog and distinct scoped configurations describing supported authentication methods, registrations and permissions without implying an external account is already connected.

#### Scenario: Choose Salesforce
- **WHEN** an administrator selects the Salesforce provider
- **THEN** the console shows supported authentication/configuration requirements without presenting an authorized account

#### Scenario: Unsupported method
- **WHEN** a caller requests a grant not supported by that provider version
- **THEN** validation rejects it before storing configuration

### Requirement: Support managed and customer-owned registrations
Providers SHALL support explicitly available Auth360-managed registrations and customer-owned registrations with isolated secret custody and scoped authorization.

#### Scenario: Customer registration
- **WHEN** a Realm administrator saves their own client ID and secret
- **THEN** metadata reads expose ownership and safe configuration but not the stored secret

#### Scenario: Managed registration unavailable
- **WHEN** an operator has not enabled a usable managed registration
- **THEN** the provider reports that mode as unavailable and does not use another customer's registration

#### Scenario: Foreign secret reference
- **WHEN** a Realm configuration references a credential owned by another Realm or an unbound managed registration
- **THEN** configuration or use is refused before secret consumption, even if the caller knows its record ID

### Requirement: Validate provider endpoints and credential placement
Configured endpoints and credential placement SHALL be validated against the supported provider contract and SHALL prevent cross-context secret forwarding or unsafe endpoint access.

#### Scenario: Unsafe endpoint
- **WHEN** configuration targets a disallowed local/private endpoint or credential-leaking redirect
- **THEN** the operation is refused without transmitting credentials

#### Scenario: Static API key
- **WHEN** a static API-key provider is configured
- **THEN** its contract identifies approved key placement and does not advertise consent or refresh

### Requirement: Keep login trust separate from API access configuration
Enabling a provider for external API connections SHALL NOT enable it for management or Realm sign-in, and enabling sign-in SHALL NOT automatically grant provider API access.

#### Scenario: Google API integration enabled
- **WHEN** an administrator enables Google API connections
- **THEN** Google sign-in remains unchanged until separately configured

#### Scenario: Google login succeeds
- **WHEN** a User signs in through an enabled Google login provider
- **THEN** no Gmail or Drive connection is created implicitly
