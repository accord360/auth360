# realm-application-authorization Specification

## Purpose
Defines Realm-owned application roles, permissions, User and Group role mappings, and the bounded claims resolved for application tokens.

## Requirements

### Requirement: Define Realm application roles
Each Realm SHALL define application roles composed only from that Realm's application permissions, and SHALL keep those roles and permissions separate from Auth360 management roles and permissions.

#### Scenario: Realm administrator creates an application role
- **WHEN** an authorized administrator creates a role from permissions defined in the Realm
- **THEN** Auth360 stores the role for that Realm and makes it available for Realm User and Realm Group mappings

#### Scenario: Management permission is added to an application role
- **WHEN** a request attempts to add an Auth360 management permission to a Realm role
- **THEN** Auth360 rejects the request and changes no role

### Requirement: Map roles to Realm Users and Groups
Auth360 SHALL map Realm application roles directly to Realm Users or Realm Groups in the same Realm and SHALL resolve effective application permissions as the union of active direct and Group-derived mappings.

#### Scenario: Realm Group receives a role
- **WHEN** a role is mapped to a Realm Group
- **THEN** every active Realm User in that Group resolves the role without an individual role mapping

#### Scenario: Foreign Realm role is mapped
- **WHEN** a request attempts to map a role, User, or Group across Realm boundaries
- **THEN** Auth360 returns a non-disclosing failure and creates no mapping

### Requirement: Issue bounded application claims
Access tokens SHALL contain only Realm, subject, Client, audience, approved scope, and resolved application role or permission claims and SHALL never contain Tenant mappings or management roles and permissions.

#### Scenario: Realm User receives an access token
- **WHEN** an active Realm User completes authorization with approved scopes
- **THEN** Auth360 includes only application claims authorized within that Realm and scope set

#### Scenario: Management User administers the Realm
- **WHEN** a management User holds management authority over the Realm
- **THEN** that authority produces no application token claim and no Realm User subject
