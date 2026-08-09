# Management Authorization Specification

## Purpose

Defines explicit platform- and realm-scoped authorization for every Auth360 management operation and the safe transition from bootstrap to normal operators.

## Requirements

### Requirement: Authorize every management action explicitly
Every protected management handler SHALL resolve the authenticated operator,
required permission, target platform or realm, and current assignment state
before reading or mutating protected data.

#### Scenario: Assigned operator invokes an allowed action
- **WHEN** an active operator has the exact required permission in the target scope
- **THEN** the management API performs the action and attributes it to that operator

#### Scenario: Read-only operator invokes a mutation
- **WHEN** an operator has read permission but lacks the required manage or revoke permission
- **THEN** the management API denies the request and changes no state regardless of UI visibility

#### Scenario: Operator targets another realm
- **WHEN** an operator lacks discovery or action permission for the target realm
- **THEN** the API applies its non-disclosure policy and reveals no foreign-realm object

### Requirement: Compose roles from permissions and assignments
Auth360 SHALL model roles as versioned permission bundles assigned to operators
at platform or explicit realm scope and SHALL NOT authorize with an `is_admin`
boolean.

#### Scenario: Platform Administrator is assigned
- **WHEN** an operator receives the built-in Platform Administrator role at platform scope
- **THEN** the operator receives the documented platform and realm permissions through the role composition

#### Scenario: Auditor is assigned to one realm
- **WHEN** an operator receives the built-in Auditor role for one realm
- **THEN** the operator can read documented evidence in that realm but cannot mutate it or discover other realms

### Requirement: Expose bounded operator context
The management API SHALL return the current operator identity summary, assigned
realms, effective permissions, capability revision, authorization revision, and
session revision without returning credentials or using the response as the
enforcement decision for later requests.

#### Scenario: Context is requested
- **WHEN** an authenticated operator requests current context
- **THEN** the API returns only discoverable realms and effective permissions for the active session

#### Scenario: Assignment changes
- **WHEN** a role or realm assignment changes during an operator session
- **THEN** the authorization revision changes and stale context or tokens fail closed

### Requirement: Bound first-operator bootstrap
Bootstrap SHALL be an explicitly enabled initialization capability that can
create only the first operator and initial Platform Administrator assignment,
records completion, and can be irreversibly disabled for normal operation.

#### Scenario: Initialize an empty deployment
- **WHEN** no operator assignment exists and a valid constrained bootstrap request provisions the first operator
- **THEN** Auth360 atomically creates the operator, Platform Administrator assignment, and bootstrap-completion evidence

#### Scenario: Bootstrap is reused after completion
- **WHEN** bootstrap initialization is attempted after completion or disablement
- **THEN** Auth360 rejects it without changing operator or authorization state

### Requirement: Define separable built-in operator roles
The initial role catalog SHALL compose Platform Administrator, Realm
Administrator, Security Administrator, Developer, Agent Operator, and Auditor
from explicit permission values, including unavailable future-domain
permissions without advertising absent capabilities.

#### Scenario: Future capability is absent
- **WHEN** a built-in role contains a permission for a backend capability that is not implemented
- **THEN** capability discovery remains unavailable and the permission grants no callable speculative operation
