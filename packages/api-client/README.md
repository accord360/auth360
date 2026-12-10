> Retained generated contract snapshots only. Current generators and guards target the maintained platform and Customer Identity clients; the retired exporter is no longer runnable.

> Historical Realm references below describe retired applications. For maintained setup, use the root README and current app guides; paths to retired apps are records, not runnable instructions.

# Auth360 API client contracts

Private workspace package `@auth360/api-client`. It contains API-owned OpenAPI
documents and generated TypeScript declarations for the managed and standalone
route surfaces. It exports types, not a runtime HTTP client or an SDK containing
credentials.

| File | Purpose |
| --- | --- |
| `openapi/openapi-managed.json` | Managed-mode OpenAPI document |
| `openapi/openapi-standalone.json` | Standalone-mode OpenAPI document |
| `src/managed.d.ts` | Generated types exported as `@auth360/api-client/managed` |
| `src/standalone.d.ts` | Generated types exported as `@auth360/api-client/standalone` |

## Generate and verify

The source of truth is the [API](../../apps/auth360-api-old/README.md): handler/DTO
Utoipa annotations and `src/openapi.rs`. Handler-local DTOs stay beside their
handlers; cross-cutting Rust definitions live in the API's `src/contracts`.
Edit those definitions rather than these generated files.

From the repository root, with the pinned Rust toolchain, Vite+ dependencies,
Python 3.11+ and `uv` installed:

```sh
vp run contracts:generate
vp run contracts:check
uv run scripts/test-api-contracts.py
```

Generation requires no database or running server. The Python orchestrator
exports both modes, validates the schemas and local references, and runs
`openapi-typescript`. The check command compares deterministic output with the
committed documents/declarations and checks completeness against the mounted
operation inventory. Contract changes should include both source and generated
output in the same review.

## Consume

```ts
import type { paths } from "@auth360/api-client/managed";
import type { paths as StandalonePaths } from "@auth360/api-client/standalone";
```

The web app supplies these declarations to `openapi-fetch` in its server-only
API adapter. Runtime configuration, management-session forwarding and safe
response projections belong to that adapter, outside this package. See
[architecture](../../docs/architecture.md) and
[the web README](../../apps/auth360-web-old/README.md).

Realm Role contracts use `scope_ids` and owned scope summaries; Resource Server
creation requires `slug`, and API scopes expose `qualified_name`. The two
inventories cover 173 managed and 123 standalone operations, including the
Role-read scope catalog and excluding retired Application Permission endpoints.
See the [scope cutover guide](../../docs/migrations/scope-entitlements.md) before
upgrading existing integrations or databases.

Realm custody contracts expose metadata and replacement/lifecycle inputs in both
modes. Stored values and envelopes are never returned. See the
[custody runbook](../../docs/production-custody.md).
