# Auth360 packages

| Package | Purpose |
| --- | --- |
| [API client contracts](api-client/README.md) | API-owned managed/standalone OpenAPI and generated TypeScript declarations |
| [Identity core](identity-core/README.md) | Shared Rust domain values and authentication/session use cases; production adapters and backend integration remain pending |
| [Identity core adapters](identity-core/identity-core-adapters/README.md) | Shared application-port implementations; currently the Jiff system clock, not yet integrated with the running API |

Rust contracts belong to the API's
[`src/contracts`](../apps/auth360-api/src/contracts/mod.rs) modules or their
owning handlers. The web app consumes generated TypeScript through
`@auth360/api-client`; it does not import the Rust API or access PostgreSQL.

See [architecture](../docs/architecture.md) for ownership rules and the package
README for generation and drift checks.
