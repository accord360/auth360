# customer-ui-self-service Specification

## Purpose

Provide directory-local customer onboarding, account security and application-organization self-service without administrator privileges.

## Requirements

### Requirement: Native onboarding and recovery

The UI SHALL implement directory login/signup, activation, verification/resend, invitation acceptance and recovery with native non-hydrated sensitive forms. It SHALL honor API policy and preserve non-disclosing start responses. GET link entry SHALL NOT consume a security challenge.

#### Scenario: Open signup
- **WHEN** a customer registers in an open directory and follows activation mail
- **THEN** verification completes only on confirmed submission and login becomes available

#### Scenario: Forbidden or duplicate signup
- **WHEN** an unknown or existing identifier is submitted under restricted policy
- **THEN** the public response does not disclose account existence

#### Scenario: Expired or wrong-purpose link
- **WHEN** a link is expired, replayed or intended for another workflow/directory
- **THEN** no account is modified and safe restart guidance is shown

### Requirement: Customer account security

The UI SHALL support own profile, password change or first enrollment, active sessions/revocation/logout and external link management using the current directory session. It SHALL clear invalid credentials and require recent authentication when the API requires it.

#### Scenario: Externally authenticated customer
- **WHEN** an external-only customer enrolls a first password
- **THEN** the supported native flow invalidates the old session and directs the customer to authenticate again

#### Scenario: Revoked session
- **WHEN** the customer’s session is revoked elsewhere
- **THEN** the next protected request clears that context and requires login

#### Scenario: Last usable method
- **WHEN** unlinking would remove the last usable authentication method
- **THEN** the UI displays the API denial and does not remove the link

### Requirement: Customer organizations

The UI SHALL support listing, permitted creation, detail/members, invitation/resend/acceptance, member removal/role change, ownership transfer and lifecycle actions according to current owner/admin/member policy. Membership SHALL NOT imply product administration or OAuth scope grants.

#### Scenario: Solo customer
- **WHEN** a customer has no organization
- **THEN** account management and clients not requiring an organization remain usable

#### Scenario: Wrong invitation recipient
- **WHEN** a different authenticated customer opens an organization invitation
- **THEN** membership is not granted and the UI offers a safe sign-in change

#### Scenario: Ownership transfer
- **WHEN** the current owner confirms transfer to an eligible member
- **THEN** the UI reflects committed ownership and no longer offers actions the former owner lacks
