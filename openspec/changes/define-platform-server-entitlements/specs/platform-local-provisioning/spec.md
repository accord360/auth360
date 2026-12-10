# Spec Delta

## MODIFIED Requirements

### Requirement: Real isolated local deployments

Creating entitled Customer Identity servers SHALL provision its existing API, UI and PostgreSQL into a workspace-owned local Docker deployment within the root Compose project with unique credentials, private database/network, persistent volume and stable loopback API/UI endpoints. Images and templates SHALL be operator-controlled. Account entitlement admission SHALL apply in addition to infrastructure quotas.

#### Scenario: Two deployments
- **WHEN** an authorized owner whose sponsoring account has sufficient allowance creates two customer deployments
- **THEN** both function with separate data, credentials and endpoints, and neither can access the other database

#### Scenario: Unsafe input
- **WHEN** a request supplies arbitrary images, mounts, commands or out-of-range configuration
- **THEN** it is rejected without Docker execution

#### Scenario: Resource limits
- **WHEN** the sponsoring account allowance or configured deployment or resource quota is exceeded
- **THEN** creation fails with an actionable bounded entitlement or capacity reason without partial allocation
