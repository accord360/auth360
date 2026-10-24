# Auth360 packages

| Package | Purpose |
| --- | --- |
| [Identity console UI](identity-console-ui/README.md) | Shared visual primitives, accessible dialogs and semantic themes |
| [Customer identity console](customer-identity-console/README.md) | Host-independent administrator views and explicit workflows |
| [API client contracts](api-client/README.md) | API-owned managed/standalone OpenAPI and generated TypeScript declarations |
| [Customer API client](customer-identity-api-client/README.md) | Independently generated customer OpenAPI and TypeScript contracts |
| [Customer identity](customer-identity/README.md) | Customer-owned domain/application/adapters for the independent identity product |
| [Identity core](identity-core/README.md) | Shared Rust domain values and authentication/session use cases; crypto adapters implemented; persistence, limiting and backend integration remain pending |
| [Identity core adapters](identity-core/identity-core-adapters/README.md) | Shared application-port implementations; Jiff clock, bounded Argon2id verification and secure session generation; not yet integrated with the running API |

Rust contracts belong to the API's
[`src/contracts`](../apps/auth360-api/src/contracts/mod.rs) modules or their
owning handlers. The web app consumes generated TypeScript through
`@auth360/api-client`; it does not import the Rust API or access PostgreSQL.

See [architecture](../docs/architecture.md) for ownership rules and the package
README for generation and drift checks.
