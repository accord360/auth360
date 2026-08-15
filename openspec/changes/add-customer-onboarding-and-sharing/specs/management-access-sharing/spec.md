## Purpose

Defines how customer owners share exact Realm or Client management authority by email while preserving ownership isolation, least privilege, and immediate revocation.

## ADDED Requirements

### Requirement: Limit discovery to owned or shared management resources
An operator SHALL discover a management resource only when the operator owns its workspace, holds an active exact grant covering it, or retains existing Platform Administrator authority.

#### Scenario: Owner lists workspace resources
- **WHEN** a workspace owner lists Realms or Realm-owned resources
- **THEN** the API returns resources in that workspace and excludes every other customer workspace

#### Scenario: Operator lists shared resources
- **WHEN** an operator holds an active Realm or Client grant
- **THEN** the API returns only the granted target and the minimal parent context required to navigate it, in addition to the operator's owned resources

#### Scenario: Operator targets an unrelated resource
- **WHEN** an operator reads or mutates a resource that is neither owned nor covered by an active grant
- **THEN** the API applies its non-disclosure policy and changes no state

### Requirement: Share exact permissions by verified email
A workspace owner SHALL be able to grant selected existing management permission codes at an exact Realm or Client target using a recipient email. Manage permissions SHALL require their corresponding read permissions, and permissions inapplicable to the selected target SHALL be rejected.

#### Scenario: Share with an existing verified operator
- **WHEN** an owner grants valid permissions to an email belonging to an active verified operator
- **THEN** the grant becomes effective immediately and Auth360 sends an informational invitation notice

#### Scenario: Share a Client
- **WHEN** an owner grants `client_read` or `client_manage` at one Client
- **THEN** the recipient receives authority only for that exact Client and safe parent-Realm navigation context, not sibling Clients or Realm Resources

#### Scenario: Share a Realm
- **WHEN** an owner grants Realm-applicable Realm, Client, or Resource permissions at one Realm
- **THEN** those permissions apply only to matching objects inside that Realm

#### Scenario: Submit an invalid permission set
- **WHEN** a grant contains a manage permission without its read permission or a permission unsupported by the target type
- **THEN** Auth360 returns a validation error and creates no grant

### Requirement: Hold invitations safely for unknown emails
When the recipient email does not belong to a verified operator, Auth360 SHALL retain an expiring pending invitation and SHALL activate it only after an operator verifies the exact same normalized email. Recipient acceptance is not an additional activation condition.

#### Scenario: Invite an unknown email
- **WHEN** an owner shares a Realm or Client with an email that has no verified account
- **THEN** Auth360 records a pending invitation, sends a signup notice, and grants no access before verification

#### Scenario: Invited email completes signup
- **WHEN** an operator verifies the exact normalized email on a current pending invitation
- **THEN** Auth360 binds and activates the grant so the recipient sees it on the next console context resolution

#### Scenario: Different email attempts to claim an invitation
- **WHEN** an authenticated operator whose verified email differs from the invited email opens the console or invitation link
- **THEN** Auth360 does not disclose or activate the pending grant

#### Scenario: Invitation expires or is revoked
- **WHEN** a pending invitation expires or its owner revokes it before verification
- **THEN** later signup for that email does not activate the invitation

### Requirement: Preserve owner visibility for delegated creation
Resources created inside a shared Realm SHALL remain owned by the Realm's customer workspace and SHALL record the authenticated creator separately.

#### Scenario: Delegate creates a Client in a shared Realm
- **WHEN** an operator with the required Realm-scoped Client permissions creates a Client
- **THEN** the Client belongs to the Realm workspace, identifies the delegate as creator, remains visible to the workspace owner, and remains visible to the delegate only while an effective grant covers it

### Requirement: Revoke shared authority immediately
Grant update or revocation SHALL advance current authorization state and SHALL be enforced by later context resolution, token issuance, reads, and mutations without relying on UI visibility.

#### Scenario: Owner revokes an active grant
- **WHEN** an owner revokes a Realm or Client grant
- **THEN** subsequent use of stale context or management authority fails and the recipient no longer discovers the target

