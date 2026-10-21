# scope-entitlement-cutover Specification

## Purpose

Preserve existing Realm Role assignments while safely replacing legacy permission membership with explicitly reviewed Resource Server scope entitlements and a coordinated token compatibility boundary.

## Requirements

### Requirement: Require reviewed explicit legacy mappings
An operator SHALL receive a read-only preflight report and SHALL provide explicit Resource Server slug assignments and legacy-permission-to-scope-ID mappings before cutover. Name equality SHALL NOT imply a mapping. Unresolved, empty, duplicate, foreign or invalid references, oversized resulting Roles, slug collisions or stale configuration SHALL block activation without partial writes.

#### Scenario: Existing permission and scope share a name
- **WHEN** preflight finds a permission and scope with equal string names but no explicit mapping
- **THEN** it reports the unresolved permission without assigning authority

#### Scenario: Legacy permission is unused
- **WHEN** an unassigned legacy permission has no explicit scope mapping
- **THEN** cutover remains blocked until the mapping is reviewed

#### Scenario: Reviewed configuration changed
- **WHEN** Role membership or mapped resource configuration changes after report generation
- **THEN** apply rejects the stale report and changes no membership

#### Scenario: Manifest is complete
- **WHEN** all legacy permissions and Resource Servers have valid reviewed mappings
- **THEN** cutover preserves Role IDs, User/Group assignment IDs and login sessions while replacing capability memberships

### Requirement: Activate the new model atomically and require fresh consent
Cutover SHALL atomically activate mapped scope authority, invalidate pre-cutover interactions, codes, consents and refresh families, and make legacy access tokens inactive for online checks. It SHALL preserve signing keys and login identities. Operators SHALL drain old issuer versions and coordinate downstream enforcement of `authz_model: "resource_scopes_v1"` before reopening issuance; legacy aliases and mixed-model issuance SHALL NOT be supported.

#### Scenario: Legacy refresh token is used
- **WHEN** a pre-cutover refresh token is redeemed after activation
- **THEN** Auth360 returns `invalid_grant` and requires fresh authorization and consent

#### Scenario: Legacy code is redeemed
- **WHEN** a pre-cutover code is redeemed after activation
- **THEN** Auth360 returns `invalid_grant` without token material

#### Scenario: Existing login session remains live
- **WHEN** an active User starts a new authorization after cutover
- **THEN** the valid login session can authenticate the User but cannot bypass fresh consent

#### Scenario: Downstream verifier is not updated
- **WHEN** a downstream resource server still accepts tokens without the model marker
- **THEN** the cutover checklist fails and operators do not reopen issuance

### Requirement: Finalize without losing migration evidence
Finalization SHALL verify all Realm cutovers and preserved assignment reports before removing the legacy permission catalog through a forward-only migration. Reapplying the same successful manifest SHALL be idempotent; a different manifest SHALL NOT overwrite an activated cutover. Recovery SHALL proceed forward without reviving old grants or silently restoring old authorization semantics.

#### Scenario: Apply fails
- **WHEN** a mapping or database operation fails during activation
- **THEN** all capability membership and activation changes roll back together

#### Scenario: Successful manifest is retried
- **WHEN** the identical manifest is applied to an already activated Realm
- **THEN** the utility reports the recorded success without duplicating grants or invalidating new grants

#### Scenario: Finalization is premature
- **WHEN** any existing Realm remains unmigrated
- **THEN** finalization refuses to remove the legacy catalog
