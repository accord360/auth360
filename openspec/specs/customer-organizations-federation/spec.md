# customer-organizations-federation Specification

## Purpose

Support directory-local application organizations and explicit external OIDC identities without merging management or customer accounts.

## Requirements

### Requirement: Customer organizations and membership

Organizations SHALL belong to one Identity Directory and maintain owner/admin/member roles, revision checks, scoped invitations and last-owner protection. Membership SHALL NOT confer product administration or automatic application scope grants.

#### Scenario: Solo customer
- **WHEN** a customer without an organization uses a client that does not require one
- **THEN** authentication and authorized access remain possible

#### Scenario: Organization creation and invitation
- **WHEN** policy permits creation and a verified invited recipient accepts a valid invitation
- **THEN** organization ownership/membership changes atomically with audit

#### Scenario: Ownership escalation
- **WHEN** a member/admin grants authority above their role or removes the final owner
- **THEN** the mutation is rejected without losing valid ownership

### Requirement: Organization-bound authorization

Clients opting into organization context SHALL require active directory-local membership in addition to normal application gates. Codes, tokens and refresh grants SHALL preserve the selected organization context and SHALL NOT silently switch organizations.

#### Scenario: Valid organization context
- **WHEN** an eligible member requests an organization-bound client
- **THEN** issued authorization carries only the selected permitted organization

#### Scenario: Membership revoked
- **WHEN** organization membership or lifecycle changes before online validation or refresh
- **THEN** the affected authorization is rejected without switching organization

#### Scenario: Foreign organization
- **WHEN** a request references an organization outside the current directory
- **THEN** it fails without disclosure

### Requirement: Validated external authentication

Google, Microsoft and custom OIDC sign-in SHALL validate one-use transactions, state, nonce, issuer, audience, signature, timing and callback context, enforce current directory eligibility and constrain upstream network access.

#### Scenario: External-only login
- **WHEN** a permitted active externally linked customer completes a valid upstream flow
- **THEN** a local method-aware session supports consent, issuance, refresh and UserInfo without requiring a password

#### Scenario: Invalid provider response
- **WHEN** callback context is replayed or issuer/signature/nonce/audience validation fails
- **THEN** no session or identity link is created

#### Scenario: Unsafe metadata endpoint
- **WHEN** provider configuration or redirects target disallowed networks/endpoints
- **THEN** fetching is rejected without exposing credentials to that destination

### Requirement: Explicit identity linking

External links SHALL be keyed by directory/provider/issuer/subject, require verified control of both accounts and never merge by email alone. Unlinking SHALL preserve a usable permitted authentication or recovery route.

#### Scenario: Email collision
- **WHEN** an unlinked upstream account has an existing customer email
- **THEN** existing account access is withheld pending explicit authenticated linking

#### Scenario: Verified link
- **WHEN** an authenticated customer proves control of a permitted upstream identity
- **THEN** one scoped link is committed with audit

#### Scenario: Last authentication method
- **WHEN** unlinking would remove the final usable permitted method and recovery route
- **THEN** unlink is rejected
