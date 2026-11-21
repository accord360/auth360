# platform-product-catalog Specification

## Purpose
Expose Customer Identity as a usable platform product and Workforce Identity as an explicitly unavailable future product.

## Requirements

### Requirement: Stable product catalog

The catalog SHALL identify customer-identity as available and workforce-identity as coming soon, with clear descriptions and capability state independent from deployment health.

#### Scenario: Catalog visit
- **WHEN** a user opens the catalog
- **THEN** both products appear and only Customer Identity offers a create action

#### Scenario: Unknown product
- **WHEN** a client requests an unknown product identifier
- **THEN** the API returns not-found

### Requirement: Unavailable product enforcement

The API SHALL reject Workforce Identity creation before creating any deployment, job, reservation or infrastructure. No workforce runtime SHALL be introduced by this release.

#### Scenario: Direct API bypass
- **WHEN** a user submits workforce-identity despite disabled UI controls
- **THEN** the API returns product_unavailable and creates no resources
