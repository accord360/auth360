# api-contract-schema Specification

## Purpose

Defines complete, reproducible, mode-aware machine-readable contracts for the existing Auth360 HTTP API and their safe consumption by generated TypeScript clients.

## Requirements

### Requirement: Describe the complete mounted API for each deployment mode
Auth360 SHALL provide valid OpenAPI documents for managed and standalone deployment modes. Each document SHALL describe every HTTP method/path mounted in that mode, including public authentication, self-service, administration, protocol, discovery, and health/readiness operations, and SHALL exclude administration operations not mounted in that mode.

#### Scenario: Managed contract is exported
- **WHEN** the managed-mode contract is generated
- **THEN** it contains common public/self-service operations and the complete managed Tenant and Realm administration surface
- **AND** it does not advertise standalone-only administration paths

#### Scenario: Standalone contract is exported
- **WHEN** the standalone-mode contract is generated
- **THEN** it contains common public/self-service operations and the complete standalone Realm administration surface
- **AND** it does not advertise managed-only Tenant administration paths

#### Scenario: Mounted route lacks documentation
- **WHEN** a mounted method/path is absent from its mode's contract or a documented operation is not mounted
- **THEN** the contract completeness check fails and identifies the mismatched operation

### Requirement: Preserve actual wire and security semantics
The contracts SHALL describe actual request parameters, media types, payload schemas, security requirements, success/error responses, redirect headers, and empty-body behavior. They SHALL distinguish protocol errors from management errors and SHALL preserve existing wire names, optionality, nullability, scalar formats, and integer representations. Documentation SHALL NOT alter endpoint behavior or include live secrets.

#### Scenario: Protocol request uses form encoding and client authentication
- **WHEN** a consumer inspects a token, revocation, or introspection operation
- **THEN** its contract describes the implemented form fields, supported client authentication, and operation-specific success/error responses
- **AND** public and authenticated alternatives are distinguished as implemented

#### Scenario: An operation returns no content or redirects
- **WHEN** an operation succeeds with an empty body or a redirect
- **THEN** its documented status, response body absence, and applicable headers match the handler behavior
- **AND** the generated consumer does not require a JSON body for an empty response

#### Scenario: Invalid input or inaccessible resource is returned
- **WHEN** an endpoint rejects validation or returns its implemented not-found/authorization response
- **THEN** the corresponding operation documents the applicable status and response envelope without implying a different identity-plane or error model

#### Scenario: Secret-bearing request or response is documented
- **WHEN** a contract describes a credential, token, session handle, or verifier field
- **THEN** examples are synthetic and the contract contains no deployment secret or real user value
- **AND** schema generation does not make that field available in console SSR or hydration

### Requirement: Generate contracts deterministically without deployment state
The project SHALL export both contracts from API-owned definitions without a running API, database connection, database migration, or deployment credentials. Identical definitions and tool versions SHALL produce identical versioned artifacts. Validation SHALL detect invalid documents and unresolved schema references.

#### Scenario: Clean checkout exports contracts offline from deployment services
- **WHEN** the exporter runs with dependencies available but without PostgreSQL or a running API
- **THEN** it emits both complete mode-specific documents without changing application data

#### Scenario: Contract definitions have changed
- **WHEN** regeneration differs from committed artifacts or a schema reference is invalid
- **THEN** CI fails with an actionable contract diagnostic

### Requirement: Support reproducible typed TypeScript consumption
The project SHALL generate TypeScript contracts for both complete mode-specific API documents and verify their use by the replacement UI. Generated compile-time types SHALL NOT be treated as runtime input validation or permission enforcement. Credential-bearing API calls SHALL remain in the UI server, while client-visible results SHALL contain only permitted display data.

#### Scenario: API change invalidates a UI call
- **WHEN** an API-owned request or response definition changes incompatibly with an existing typed UI call
- **THEN** contract regeneration and TypeScript checking identify the incompatible usage before release

#### Scenario: Browser submits untrusted data
- **WHEN** a caller submits values that do not satisfy the server boundary's runtime input schema
- **THEN** the UI server rejects the input with a bounded validation failure before making the protected API call

#### Scenario: Server response includes non-displayable authentication data
- **WHEN** an API response contains session or credential fields required only by the UI server
- **THEN** the browser-facing result omits those fields and preserves the secure cookie or server-controlled flow
