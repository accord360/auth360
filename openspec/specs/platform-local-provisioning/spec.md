# platform-local-provisioning Specification

## Purpose
Provision real local Customer Identity container stacks with durable ownership, isolation, recovery and explicit data retention.

## Requirements

### Requirement: Real isolated local deployments

Creating Customer Identity SHALL provision its existing API, UI and PostgreSQL into a workspace-owned local Docker deployment within the root Compose project with unique credentials, private database/network, persistent volume and stable loopback API/UI endpoints. Images and templates SHALL be operator-controlled.

#### Scenario: Two deployments
- **WHEN** an owner creates two customer deployments
- **THEN** both function with separate data, credentials and endpoints, and neither can access the other database

#### Scenario: Unsafe input
- **WHEN** a request supplies arbitrary images, mounts, commands or out-of-range configuration
- **THEN** it is rejected without Docker execution

#### Scenario: Resource limits
- **WHEN** the configured deployment or resource quota is exceeded
- **THEN** creation fails with an actionable bounded error without partial allocation

### Requirement: Idempotent durable intent

Creation SHALL atomically record authorized intent, audit and a workspace-scoped idempotency key before asynchronous provisioning. Retries SHALL preserve deployment identity, endpoints and persisted secrets.

#### Scenario: Repeated request
- **WHEN** the same key and payload are submitted twice
- **THEN** both refer to one deployment and one effective infrastructure operation

#### Scenario: Key conflict
- **WHEN** the same key is submitted with a different payload
- **THEN** the API returns conflict without a second deployment

#### Scenario: Commit failure
- **WHEN** the initial transaction fails
- **THEN** no external provisioning occurs

### Requirement: Restart-safe reconciliation

Workers SHALL recover interrupted jobs through bounded retries, expiring leases, ownership checks and fenced state updates. Unowned resources SHALL never be adopted or removed. Stale work SHALL NOT reverse a newer desired state.

#### Scenario: Crash after creation
- **WHEN** a worker exits after Docker creation but before recording success
- **THEN** retry discovers matching owned resources instead of creating a duplicate

#### Scenario: Stale worker
- **WHEN** an expired worker attempts to update a deployment after a newer lifecycle request
- **THEN** its update is rejected and external state converges to the current request

#### Scenario: Name collision
- **WHEN** a resource with conflicting ownership labels exists
- **THEN** the job fails safely without deleting or adopting it

#### Scenario: Permission withdrawn before execution
- **WHEN** the initiator loses authority before the first external effect
- **THEN** the queued request does not start provisioning

### Requirement: Truthful deployment state

The platform SHALL expose requested, provisioning, ready, stopping, stopped, starting, failed, retiring and retired states, current desired state, observed time, versions and safe progress/errors. Ready SHALL require healthy compatible API/UI and completed administrator bootstrap.

#### Scenario: Incomplete bootstrap
- **WHEN** containers run but administrator setup fails
- **THEN** the deployment remains non-ready and offers actionable recovery

#### Scenario: Dependency outage
- **WHEN** Docker, disk, image acquisition or container-side endpoint binding fails
- **THEN** the deployment reports bounded failure with retry guidance rather than success

#### Scenario: Retry exhausted
- **WHEN** five automatic attempts fail
- **THEN** the deployment exposes failed and requires explicit authorized retry

### Requirement: Data-preserving lifecycle

Authorized start/stop SHALL preserve data, secrets and issuer. Owner-confirmed retirement SHALL remove only owned runtime resources and retain data volumes, required protected configuration and audit. The UI SHALL disclose retention; v1 SHALL NOT offer per-deployment destructive purge or automatic version upgrades. Explicit operator root Compose full reset is the exception to data retention.

#### Scenario: Stop and restart
- **WHEN** an admin stops and starts a populated deployment
- **THEN** existing users and configuration remain usable at unchanged endpoints

#### Scenario: Retirement
- **WHEN** an owner confirms a current retention/dependency preview
- **THEN** the runtime retires, credential handoff is disabled and data remains retained

#### Scenario: Stale retirement
- **WHEN** confirmation uses an outdated deployment revision
- **THEN** the operation conflicts without removing resources

#### Scenario: Initialized failed deployment
- **WHEN** provisioning fails after database initialization
- **THEN** retry preserves the volume and original secrets

### Requirement: One-time administrator delivery

Initial product administrator credentials SHALL be separate from platform authentication and revealed only once through a current owner/admin/developer-authorized native no-store flow. Delivery SHALL expire after fifteen minutes of availability and the product SHALL require password rotation.

#### Scenario: Initial handoff
- **WHEN** an authorized Owner, Admin or Developer confirms credential reveal
- **THEN** they receive the initial credential once and a product console link without putting it in hydrated state

#### Scenario: Lost or expired delivery
- **WHEN** the delivery is consumed, lost or expired
- **THEN** the UI provides explicit operator recovery guidance without silently resetting an established password

#### Scenario: Product role separation
- **WHEN** a platform collaborator opens the product console
- **THEN** the product requires its own explicit administrator authority

### Requirement: Independent product operation and recovery

Provisioned customer services SHALL authenticate normally while the control plane is stopped. Operator backup/restore SHALL preserve customer data and configuration through a documented isolated restoration process.

#### Scenario: Control plane outage
- **WHEN** platform API/UI/worker stop after provisioning
- **THEN** customer login and product administration continue using product-owned dependencies

#### Scenario: Restore rehearsal
- **WHEN** an operator restores a backup into separate resources
- **THEN** the restored data is verified without deleting or overwriting the original deployment

### Requirement: Unified root Compose teardown

All platform, platform-authentication and managed customer runtime resources and data volumes SHALL belong to the same root Compose project and be declared in its automatically loaded configuration. Plain `docker compose down -v` from the root SHALL remove all those containers, networks and volumes, including retained managed data, without extra file/project/profile arguments or orphan-removal flags. Product-specific lifecycle operations SHALL NOT invoke this global reset. Images, source/configuration files and externally supplied secrets are outside Docker volume teardown.

#### Scenario: Multiple managed deployments and full reset
- **WHEN** two managed Customer Identity servers and the platform authentication dependency exist and the operator runs docker compose down -v from the root
- **THEN** all root-owned platform/authentication/managed containers, networks and volumes are removed and none of their identity databases remain

#### Scenario: Retired deployment volume
- **WHEN** a managed server has been retired with retained data before root full reset
- **THEN** its volume remains declared and is also removed by the same command

#### Scenario: Fresh startup after reset
- **WHEN** the root app_deps profile starts after full volume teardown
- **THEN** a fresh authentication installation is initialized and stale generated definitions do not recreate previous managed customer servers

#### Scenario: Crash during dynamic registration
- **WHEN** provisioning crashes during manifest update or resource creation
- **THEN** recovery and root teardown can still identify every created resource from the canonical root configuration without a separate Compose project

### Requirement: Container-only local readiness boundary

Readiness SHALL verify managed container health and endpoint reachability from the
worker. The v1 platform SHALL remain container-only and SHALL document that Colima
host forwarding can conceal a native macOS localhost-port conflict from that probe.
It SHALL NOT describe worker reachability as a guarantee of host-browser access.

#### Scenario: Native macOS process shadows a Colima port
- **WHEN** containers and worker endpoint probes are healthy but a native macOS process occupies the browser's localhost port
- **THEN** readiness may remain ready, and local troubleshooting explains that the conflicting host listener must be stopped without deleting deployment data
