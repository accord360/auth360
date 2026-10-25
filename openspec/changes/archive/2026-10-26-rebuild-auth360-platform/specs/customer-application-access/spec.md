## MODIFIED Requirements

### Requirement: Client access and scope ceilings

Client admission and effective scope entitlement SHALL remain separate gates. Existing and newly created clients SHALL default to assigned-only admission. An administrator SHALL be able to explicitly select verified-directory-member admission only for an OIDC-only client; that policy admits active customers with a current verified identifier in the same active directory without individual assignments. Requested API scopes SHALL be permitted by both client and user; consent SHALL NOT grant missing authority. Verified-directory-member clients SHALL reject resource API scopes and SHALL NOT confer management permissions. Preview, authorization, code exchange, refresh and online validation SHALL use the same current admission and scope resolution semantics.

#### Scenario: Allowed application access
- **WHEN** an assigned active customer requests client-allowed scopes they hold
- **THEN** the request can proceed to consent with only that authority

#### Scenario: Excessive scope
- **WHEN** a client requests a scope outside client allowance or current user entitlement
- **THEN** authorization fails rather than silently granting or narrowing it

#### Scenario: Preview parity
- **WHEN** an administrator previews authority and issuance resolves the same state
- **THEN** both agree on effective admission and resource-qualified scope identities

#### Scenario: Self-service OIDC admission
- **WHEN** a verified active customer uses an enabled OIDC-only client explicitly configured for verified-directory-member admission
- **THEN** login and supported refresh proceed without manual assignment or API scope grants

#### Scenario: Default compatibility
- **WHEN** an existing client is migrated or a new client omits admission policy
- **THEN** it remains assigned-only and unassigned customers remain denied

#### Scenario: Ineligible directory member
- **WHEN** an unverified, disabled or foreign-directory customer attempts policy-based admission
- **THEN** authentication eligibility is denied without creating an assignment

#### Scenario: Restricted policy configuration
- **WHEN** an administrator tries to combine verified-directory-member admission with resource API scopes or unsupported non-OIDC grants
- **THEN** configuration is rejected without partially modifying the client

#### Scenario: Policy revocation
- **WHEN** the policy changes to assigned-only or a customer's verified active eligibility is removed
- **THEN** the next authorization, exchange, refresh or online validation denies previously policy-admitted users who no longer qualify

## ADDED Requirements

### Requirement: Explicit admission policy administration

Changing client admission policy SHALL require current client-management permission, an expected revision and atomic audit. Safe customer administration forms and generated contracts SHALL show the policy and explain that it grants application admission only. Existing scope grants and direct/group assignments SHALL remain intact.

#### Scenario: Authorized change
- **WHEN** an authorized administrator saves an eligible client's policy at its current revision
- **THEN** the policy and audit commit together and the UI accurately describes its effect

#### Scenario: Unauthorized or stale change
- **WHEN** a caller lacks client-management permission or uses an old revision
- **THEN** the operation is denied or conflicts without changing admission

#### Scenario: Audit rollback
- **WHEN** the required policy audit cannot persist
- **THEN** the admission policy remains unchanged
