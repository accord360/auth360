## MODIFIED Requirements

### Requirement: Show server-authoritative onboarding readiness
The Realm overview SHALL show a guided checklist for an active signing key, a resource-server audience and scope, an OAuth Client, Client-to-scope permission, Client-specific callback configuration when required, and a usable test identity when the selected flow is interactive. Completion SHALL be calculated from live Realm-scoped state and each incomplete item SHALL link to or embed its permitted action.

#### Scenario: New Realm has no issuing prerequisites
- **WHEN** an administrator opens a newly created Realm
- **THEN** the overview identifies each missing prerequisite and offers the next action the administrator is authorized to perform

#### Scenario: Interactive Client is ready
- **WHEN** an active interactive Client has an exact callback URI, an allowed scope, an active signing key, and a usable Realm User
- **THEN** the checklist marks the interactive quick start ready and offers the authorization-code test flow

#### Scenario: Machine Client is ready
- **WHEN** an active machine Client has a usable, unexpired credential, an allowed scope, and an active signing key
- **THEN** the checklist marks the machine quick start ready without requiring a Realm User or callback URI

#### Scenario: Machine Client's only credential has expired
- **WHEN** an active machine Client's only credential is active and unrevoked but past its expiry
- **THEN** the checklist does not mark the machine quick start ready, matching the same expiry rule the token endpoint enforces

#### Scenario: Administrator cannot perform a setup action
- **WHEN** the caller can read the Realm but lacks permission for an incomplete checklist action
- **THEN** the overview shows the incomplete state without offering the unauthorized mutation

#### Scenario: A readiness-checklist action fails
- **WHEN** an administrator activates an embedded checklist action (for example generating a signing key) and the request fails, including a server-side configuration error
- **THEN** the overview surfaces the failure through the shared toast or inline error component with a message specific enough to act on, the checklist item remains visibly incomplete, and the action can be retried without reloading the page
