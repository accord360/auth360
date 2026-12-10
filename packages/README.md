# Auth360 packages

| Package | Purpose |
| --- | --- |
| [Platform API client](auth360-platform-api-client/README.md) | Independent platform OpenAPI and generated TypeScript |
| [Platform domain](auth360-platform/auth360-platform-domain/README.md) | Framework-independent workspace role policy |
| [Platform application](auth360-platform/auth360-platform-application/README.md) | Platform use cases and permission contracts |
| [Platform adapters](auth360-platform/auth360-platform-adapters/README.md) | New control-plane transport and infrastructure boundary |
| [Identity core UI](identity-core-ui/README.md) | Shared visual primitives, accessible dialogs and semantic themes |
| [Customer identity console](customer-identity-console/README.md) | Host-independent administrator views and explicit workflows |
| [API client contracts](api-client/README.md) | Historical managed/standalone generated contract snapshots (retained) |
| [Customer API client](customer-identity/customer-identity-api-client/README.md) | Independently generated customer OpenAPI and TypeScript contracts |
| [Customer identity](customer-identity/README.md) | Customer-owned domain/application/adapters for the independent identity product |
| [Identity core](identity-core/README.md) | Shared Rust authentication, session and passkey mechanisms; products own policy and persistence |
| [Identity core adapters](identity-core/identity-core-adapters/README.md) | Clock, bounded password/session cryptography, WebAuthn verification and credential custody adapters |

Current API contracts belong to their platform or Customer Identity adapters. Maintained UIs consume independent generated clients through stable workspace imports and never query PostgreSQL. The legacy API client snapshots remain for historical consumers; no retired exporter is required by current commands.

See [architecture](../docs/architecture.md) for ownership rules and the package
README for generation and drift checks.
