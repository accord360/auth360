# Auth360 applications

| Application | Purpose | Local address |
| --- | --- | --- |
| [Customer identity UI](customer-identity-ui/README.md) | Independent admin/customer SSR application and hosted authentication | `http://localhost:3012` |
| [Customer identity API](customer-identity-api/README.md) | Independent customer accounts, organizations, OAuth/OIDC, federation and administration | `http://127.0.0.1:3003` |
| [Platform API](auth360-api/README.md) | Platform authentication, workspaces and durable local provisioning | `http://localhost:3001` |
| [Platform UI](auth360-ui/README.md) | SSR platform console and native credential handoff | `http://localhost:3000` |
| [Sales Genie](examples/sales-genie/README.md) | Python LangGraph/Gemini chat with Auth360 login and provider authorization | `http://localhost:3022` |
| [Basic example](examples/basic-example/README.md) | Independent JWT-verifying resource server | `http://127.0.0.1:4010` |

The web server calls the API; the API owns PostgreSQL persistence and all domain
authorization. The example verifies issued tokens over HTTP/JWKS without
depending on the API crate or database. The Cargo workspace contains the API,
example and shared identity-core library crates; the web app belongs to the
Vite+/pnpm workspace.

Commands in application READMEs run from the repository root unless stated
otherwise. Start with the [repository setup](../README.md#run-the-new-platform-locally) and
[development guide](../docs/development.md). Compose ports and standalone
prerequisites are documented in [deployment](../docs/deployment.md).
