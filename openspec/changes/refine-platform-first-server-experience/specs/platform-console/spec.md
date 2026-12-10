# Spec Delta

## MODIFIED Requirements

### Requirement: Complete platform journey

The UI SHALL support signup/login through the dedicated customer service, workspace selection, members/invitations, catalog, Customer Identity creation and deployment status/detail. Creation SHALL be a guided addressable page with validation and recovery guidance.

#### Scenario: New user journey
- **WHEN** a new verified user signs into Auth360 and creates Customer Identity
- **THEN** an entitled deployment on the configured provisioning backend becomes usable through its independent product console

#### Scenario: Unavailable product
- **WHEN** the user views Workforce Identity
- **THEN** coming-soon status is clear and no workflow implies it is runnable

### Requirement: Guided platform onboarding

The platform SHALL explain its workflow with contextual guidance and actionable next steps, following the established Customer Identity console presentation. Guidance SHALL cover the automatically created Personal workspace, product discovery, guided server creation, initial administrator handoff and continuation into product configuration.

#### Scenario: First workspace visit
- **WHEN** a user has no managed server in the selected workspace
- **THEN** they see what Customer Identity creates, why their Personal workspace already exists, the setup sequence and a role-appropriate next action

#### Scenario: Existing deployment guidance
- **WHEN** a server is provisioning, ready, stopped, failed or retired
- **THEN** the guidance reflects its observed state, preserves retained-data semantics and does not equate runtime readiness with completed product setup

#### Scenario: Restricted role
- **WHEN** the user cannot create servers or retrieve credentials
- **THEN** guidance explains who can perform the required step without offering unauthorized actions

#### Scenario: Navigation guidance
- **WHEN** a user navigates the authenticated platform
- **THEN** grouped navigation with icons and active-page indication provides meaningful existing destinations and a persistent getting-started guide, while Workforce remains unavailable

#### Scenario: Verified first entry
- **WHEN** a newly activated user completes sign-in and reaches Your workspaces
- **THEN** the existing Personal workspace is identified as ready to use, with a clear action to open it and no request to create it again
- **AND** additional team workspaces are described as collaboration contexts rather than additional free server allowances

#### Scenario: Product discovery in an empty workspace
- **WHEN** a user opens their empty Personal workspace
- **THEN** Customer Identity is explained as a separate server for their application's customer authentication, with independent data and administrator access
- **AND** Workforce remains coming soon and plan information is placed beside the next action using the companion entitlement contract

### Requirement: Honest status and handoff

Deployment pages SHALL distinguish observed infrastructure readiness from OAuth configuration readiness, display safe progress/errors and versions, and explain separate product login and retained data effects.

#### Scenario: Ready runtime without OAuth client
- **WHEN** a fresh customer stack is ready but no customer relying application is configured
- **THEN** the UI links to setup and does not claim OAuth issuance has been verified

#### Scenario: Failure retry
- **WHEN** a provisioning job fails
- **THEN** the UI shows a safe reason and authorized retry action rather than an indefinite success spinner

#### Scenario: Pending creation and refresh
- **WHEN** an accepted create request is provisioning and the user refreshes or returns to the workspace
- **THEN** the same server's persisted progress and observation time are shown, with a next action to inspect status rather than submit a replacement server

#### Scenario: Retained lifecycle guidance
- **WHEN** a server is stopped or retired
- **THEN** the page explains its retained data and valid actions without presenting it as an empty workspace or claiming retirement frees infrastructure or plan allowance

#### Scenario: Ready handoff and next setup
- **WHEN** a new server becomes ready
- **THEN** the user sees the independent product console link and the authorized initial administrator handoff action, the fifteen-minute one-time availability and required password change
- **AND** the next steps explain creating a directory and registering an application without claiming these steps or OAuth issuance were verified

#### Scenario: Handoff unavailable
- **WHEN** initial delivery was consumed, lost or expired
- **THEN** recovery guidance explains how to ask the operator for product administrator recovery without displaying a stored credential or silently resetting a password

#### Scenario: Unknown or inaccessible workspace
- **WHEN** a saved creation or server link addresses a missing or inaccessible resource
- **THEN** the UI shows a non-disclosing unavailable page and a route back to authorized workspaces, without stale names, endpoints or credentials

## ADDED Requirements

### Requirement: Truthful deployment environment presentation

Creation guidance SHALL derive from trusted installation provisioning configuration; existing-server guidance SHALL use its persisted backend and endpoints. Kubernetes customer pages SHALL use managed-service language without local Compose instructions. Compose guidance SHALL appear only in applicable local developer contexts. Missing configuration SHALL never be inferred as local from browser hostnames.

#### Scenario: Public Kubernetes creation
- **WHEN** a user opens creation with Kubernetes selected by trusted installation configuration
- **THEN** the page describes a managed Customer Identity server and independent product administration without localhost claims, Docker commands, custody identifiers or cluster credentials

#### Scenario: Local developer creation
- **WHEN** a user opens creation on an explicitly configured local Compose installation
- **THEN** a developer-specific section identifies the local runtime, retained lifecycle and linked root-reset documentation, without presenting these instructions as public service behavior

#### Scenario: Mixed retained deployment history
- **WHEN** an existing deployment is displayed
- **THEN** its persisted backend and canonical endpoints determine its environment guidance even if the installation's default changed

#### Scenario: Runtime metadata unavailable
- **WHEN** trusted presentation metadata cannot be loaded or has an unsupported backend
- **THEN** the page shows retryable configuration unavailability and cannot submit creation until metadata is recovered, without inventing deployment details

### Requirement: Understandable guided first-server creation

The addressable creation page SHALL explain the server, workspace and independent product administrator before submission, collect a recognizable server name and administrator email with accessible validation, and allow review and editing before explicit creation. It SHALL preserve non-secret input on recoverable errors and prevent accidental duplicate intent.

#### Scenario: Administrator explanation and review
- **WHEN** an authorized user completes the two fields
- **THEN** the review identifies the selected workspace, server name and intended initial product administrator, explains that this can be the same person using separate product credentials, and offers Edit and Create server
- **AND** it does not imply the administrator receives an invitation email or a product session from platform signup

#### Scenario: Invalid fields
- **WHEN** the name is blank or exceeds its accepted length or the administrator email is invalid
- **THEN** creation is not submitted and labeled field errors identify corrections with keyboard focus reaching the first invalid field

#### Scenario: Interrupted submission
- **WHEN** creation times out after possible acceptance
- **THEN** the page retains input and offers resumption of the same request without creating a second intent or reporting definitive failure

#### Scenario: Edit after possible acceptance
- **WHEN** a user changes a payload whose prior submission may have committed
- **THEN** the page resolves the prior request or explains its conflict before starting an explicitly new intent, without silently replacing or duplicating the server

#### Scenario: Permission changed
- **WHEN** current authority no longer permits creation
- **THEN** the page refreshes authorization and shows whom to ask rather than offering a working-looking Create action
