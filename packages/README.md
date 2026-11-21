# Auth360 packages

| Package | Purpose |
| --- | --- |
| [Platform API client](auth360-platform-api-client/README.md) | Independent platform OpenAPI and generated TypeScript |
| [Platform domain](auth360-platform/auth360-platform-domain/README.md) | Framework-independent workspace role policy |
| [Platform application](auth360-platform/auth360-platform-application/README.md) | Platform use cases and permission contracts |
| [Platform adapters](auth360-platform/auth360-platform-adapters/README.md) | New control-plane transport and infrastructure boundary |
| [Identity core UI](identity-core-ui/README.md) | Shared visual primitives, accessible dialogs and semantic themes |
| [Customer identity console](customer-identity-console/README.md) | Host-independent administrator views and explicit workflows |
| [API client contracts](api-client/README.md) | API-owned managed/standalone OpenAPI and generated TypeScript declarations |
| [Customer API client](customer-identity-api-client/README.md) | Independently generated customer OpenAPI and TypeScript contracts |
| [Customer identity](customer-identity/README.md) | Customer-owned domain/application/adapters for the independent identity product |
| [Identity core](identity-core/README.md) | Shared Rust authentication, session and passkey mechanisms; products own policy and persistence |
| [Identity core adapters](identity-core/identity-core-adapters/README.md) | Clock, bounded password/session cryptography, WebAuthn verification and credential custody adapters |

Rust contracts belong to the API's
[`src/contracts`](../apps/auth360-api-old/src/contracts/mod.rs) modules or their
owning handlers. The web app consumes generated TypeScript through
`@auth360/api-client`; it does not import the Rust API or access PostgreSQL.

See [architecture](../docs/architecture.md) for ownership rules and the package
README for generation and drift checks.
