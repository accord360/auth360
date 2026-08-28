## ADDED Requirements

### Requirement: Configure complete Realm token policy
The Realm security configuration SHALL define validated lifetimes for access tokens, refresh tokens, agent tokens, and authorization codes, require refresh-token rotation, and retain the Realm DPoP and supported OIDC policy. Existing Realms SHALL retain the current secure default of a fourteen-day refresh-token lifetime unless an administrator changes it.

#### Scenario: Read mandatory security defaults
- **WHEN** an administrator opens a Realm overview
- **THEN** the console shows the effective access-token and refresh-token lifetimes as mandatory settings and summarizes the remaining advanced policy

#### Scenario: Open advanced security settings
- **WHEN** an authorized administrator chooses to customize Realm security
- **THEN** the console shows every supported policy with its effective value, sensible default, allowed range, and security consequence

#### Scenario: Save valid policy
- **WHEN** an administrator submits supported policy values against the current Realm revision
- **THEN** Auth360 applies all values atomically, increments the revision, and uses them for subsequent protocol operations

#### Scenario: Submit unsafe policy
- **WHEN** an administrator submits a lifetime outside its server-enforced range, disables mandatory refresh rotation, or enables an unsupported capability
- **THEN** Auth360 returns a validation error and leaves the Realm policy unchanged

#### Scenario: Submit a stale Realm revision
- **WHEN** an administrator saves policy using an older Realm revision
- **THEN** Auth360 returns a conflict and preserves the newer policy

### Requirement: Manage a Resource Server and its scopes from a dedicated detail page
Every Resource Server SHALL have a dedicated detail page where an authorized administrator can rename it, change its audience or DPoP requirement, disable or re-enable it, and rename, describe, or delete one of its scopes, each protected by a revision check. Auth360 SHALL refuse to delete a Resource Server that still has any scope and refuse to delete a scope still allowed to any Client, so a live Client's token audience or requestable scopes can never be narrowed as a side effect of an unrelated deletion.

#### Scenario: Update a Resource Server
- **WHEN** an administrator submits a new name, audience, or DPoP requirement against the current Resource Server revision
- **THEN** Auth360 applies the change atomically and increments the revision

#### Scenario: Disable a Resource Server
- **WHEN** an administrator disables an active Resource Server
- **THEN** Auth360 marks it disabled and subsequent issuance against its audience is refused the same way an unknown audience always is

#### Scenario: Submit a stale Resource Server revision
- **WHEN** an administrator updates a Resource Server using an older revision
- **THEN** Auth360 returns a conflict without overwriting the newer configuration

#### Scenario: Delete a Resource Server that still has scopes
- **WHEN** an administrator attempts to delete a Resource Server that still has one or more scopes
- **THEN** Auth360 rejects the deletion and changes nothing until every scope is removed first

#### Scenario: Delete a Resource Server with no remaining scopes
- **WHEN** an administrator deletes a Resource Server that has no scopes left
- **THEN** Auth360 removes it

#### Scenario: Rename or redescribe a scope
- **WHEN** an administrator updates a scope's name or description
- **THEN** Auth360 applies the change and every Client already granted that scope keeps its grant under the updated name

#### Scenario: Delete a scope still allowed to a Client
- **WHEN** an administrator attempts to delete a scope that is currently allowed to any Client
- **THEN** Auth360 rejects the deletion and directs the administrator to revoke the Client-side grant first

#### Scenario: Delete a scope with no remaining Client grants
- **WHEN** an administrator deletes a scope that no Client currently has allowed
- **THEN** Auth360 removes it

#### Scenario: Mutate another Realm's Resource Server or scope
- **WHEN** an update, delete, or scope mutation references a Resource Server outside the resolved Realm
- **THEN** Auth360 returns a non-disclosing not-found response and changes nothing

