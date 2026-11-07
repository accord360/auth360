## ADDED Requirements

### Requirement: Independent managed customer vault custody

New local managed Customer Identity deployments SHALL receive independent persistent vault encryption custody automatically. Vault keys SHALL be unique per deployment, distinct from signing, session and other purpose-specific keys, and excluded from public responses, Compose environment values, logs and browser state. Vault availability SHALL permit product administrators to open Connected apps without entering infrastructure secrets; provider credentials and product authorization SHALL remain separately required. The platform authentication dependency SHALL remain unchanged.

#### Scenario: Fresh managed deployment
- **WHEN** a new local managed deployment completes provisioning
- **THEN** its product administrator can open Connected apps without a missing-vault-custody error, and an unconfigured provider remains unconfigured

#### Scenario: Separate deployments
- **WHEN** two managed deployments are provisioned
- **THEN** their vault keys differ from each other and from each deployment's other purpose-specific keys

#### Scenario: Restart and recovery
- **WHEN** provisioning retries, the worker restarts, the deployment stops and starts, or a documented backup is restored into isolated resources
- **THEN** the same vault key is retained and previously encrypted connector credentials remain usable

#### Scenario: Retired storage
- **WHEN** a managed deployment is retired
- **THEN** its vault recovery material remains retained with its existing protected configuration and customer data

#### Scenario: Conflicting material
- **WHEN** persisted vault configuration and material disagree, or an established key is malformed or reused from another purpose
- **THEN** reconciliation fails with a safe actionable error without overwriting the key or claiming successful vault configuration

### Requirement: Explicit upgrade of existing managed vault custody

Operators SHALL have a documented repeatable upgrade for existing owned local managed deployments. The upgrade SHALL add missing independent vault custody without changing existing database data, administrator credentials, issuer, endpoints, image pins, provider configuration or existing vault keys. It SHALL refuse concurrent regular workers, ambiguous ownership, unsupported existing custody or incompatible API images before destructive effects. It SHALL preserve stopped and retired runtime state and resume safely after interruption. Missing deployment identifiers SHALL fail without creating resources.

#### Scenario: Upgrade an existing running deployment
- **WHEN** an operator upgrades an owned running deployment that has no vault custody using a compatible API image
- **THEN** Connected apps becomes available after targeted service recreation without data loss or credential reset

#### Scenario: Repeat or interrupted upgrade
- **WHEN** an operator repeats a completed upgrade or resumes one interrupted after key persistence
- **THEN** the existing key is reused and no second key or deployment is created

#### Scenario: Stopped or retired deployment
- **WHEN** an operator upgrades an installation containing stopped or retired deployments
- **THEN** none of those deployments is started or reactivated

#### Scenario: Existing custody requires recovery
- **WHEN** an existing deployment has an unrecognized custom vault configuration or conflicting key material
- **THEN** the upgrade stops with operator recovery guidance and does not replace its custody

#### Scenario: Unsafe upgrade context
- **WHEN** workers are active, installation ownership cannot be verified, an API image lacks vault support, or the target deployment does not exist
- **THEN** the upgrade reports the specific safe failure and does not create or replace customer resources
