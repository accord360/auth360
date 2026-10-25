# Auth360 applications

| Application | Purpose | Local address |
| --- | --- | --- |
| [Customer identity UI](customer-identity-ui/README.md) | Independent admin/customer SSR application and hosted authentication | `http://localhost:3012` |
| [Customer identity API](customer-identity-api/README.md) | Independent customer accounts, organizations, OAuth/OIDC, federation and administration | `http://127.0.0.1:3003` |
| [API](auth360-api/README.md) | Rust/Axum identity, authorization and OAuth services | `http://localhost:3001` |
| [Web console](auth360-web/README.md) | TanStack Start React/TypeScript SSR and server-only BFF | `http://127.0.0.1:3002` |
| [Customer agent demo](examples/customer-agent-demo/README.md) | Independent customer session, OAuth consent and bounded Calendar action | `http://localhost:3022` |
| [Basic example](examples/basic-example/README.md) | Independent JWT-verifying resource server | `http://127.0.0.1:4010` |

The web server calls the API; the API owns PostgreSQL persistence and all domain
authorization. The example verifies issued tokens over HTTP/JWKS without
depending on the API crate or database. The Cargo workspace contains the API,
example and shared identity-core library crates; the web app belongs to the
Vite+/pnpm workspace.

Commands in application READMEs run from the repository root unless stated
otherwise. Start with the [repository setup](../README.md#develop-locally) and
[development guide](../docs/development.md). Compose ports and standalone
prerequisites are documented in [deployment](../docs/deployment.md).
