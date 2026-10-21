## Purpose

Management Tenants group administrators, not customer-facing application users. SaaS and workforce applications need business Organizations and memberships inside a Realm without granting management authority or duplicating Realm identities.

## ADDED Requirements

### Requirement: Own application Organizations within one Realm
An application Organization SHALL belong to one Realm and contain only that Realm's Users and Client assignments; it SHALL NOT imply management Tenant membership or authority.

#### Scenario: User joins two Organizations
- **WHEN** a Realm User receives valid memberships in two Organizations of that Realm
- **THEN** one identity is retained with separate memberships

#### Scenario: Foreign membership
- **WHEN** a membership references a User or Organization from another Realm
- **THEN** the relationship is rejected at persistence and HTTP boundaries

### Requirement: Select Organization context explicitly
Organization-aware Clients SHALL receive tokens only for a validated active membership and permitted Client assignment; existing Realm-only Clients SHALL remain usable without Organization context.

#### Scenario: Valid Organization selection
- **WHEN** a User selects an Organization they may access for the Client
- **THEN** the issued token identifies that validated Organization context

#### Scenario: Arbitrary Organization ID
- **WHEN** a caller submits an Organization outside their membership
- **THEN** Auth360 refuses without issuing a token or revealing foreign metadata

### Requirement: Manage Organization membership safely
Organization invitations SHALL be time-bounded and single-use, and owner changes SHALL preserve at least one active owner without granting Realm administration rights.

#### Scenario: Last owner removed
- **WHEN** concurrent mutations would leave an Organization without an owner
- **THEN** one mutation is refused and an active owner remains

#### Scenario: Owner administers Realm
- **WHEN** an application Organization owner has no management Realm authority
- **THEN** Realm administration is denied

### Requirement: Expose safe Organization administration and member views
Organization list/detail/new/edit pages SHALL follow the shared resource experience and application-facing APIs SHALL expose only current authorized memberships.

#### Scenario: Membership revoked
- **WHEN** a User loses Organization membership
- **THEN** new context resolution and issuance reject that membership

#### Scenario: Application lists memberships
- **WHEN** a User requests their available Organizations
- **THEN** only their permitted current membership projections are returned

### Requirement: Preserve existing scope and lifecycle bounds in Organization context
Organization context SHALL only restrict existing Realm Client access and scope authority, SHALL remain bound through code exchange and refresh, and SHALL be checked during online token use.

#### Scenario: Membership without scope entitlement
- **WHEN** an Organization member requests an API scope absent from their current Realm Role entitlements or Client grants
- **THEN** Organization membership does not authorize that scope

#### Scenario: One Organization membership revoked
- **WHEN** a User loses one Organization membership while retaining another
- **THEN** refresh and online use of the removed context fail while unrelated valid Organization and Realm-only authorization remains usable
