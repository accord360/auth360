# Auth360 platform adapters

Platform HTTP and infrastructure implementations. Product integration uses APIs, never product database queries.

`postgres::initialize` requires a stable installation UUID and an independently owned schema.
It serializes startup, rejects foreign ownership before migration, and commits the
initial marker and schema together. `enrollment` atomically creates a principal
and personal workspace from a previously validated issuer/subject; it is not an
HTTP identity assertion endpoint. `workspaces` serializes member changes on the
workspace row, applies delegation limits and last-owner protection, and commits
audit in the mutation transaction. Authentication uses the fixed Customer Identity issuer through code/PKCE, current
introspection and serialized refresh. Invitations and deployment jobs persist
transactionally; the trusted worker alone executes the fixed Compose template.

Run the real database checks with a disposable PostgreSQL role with CREATEDB:
`PLATFORM_TEST_DATABASE_URL=... cargo test -p auth360-platform-adapters --test postgres -- --ignored`.
Tests create random databases and never use an application database as a fixture.

PostgreSQL initialization and migrations use the connection role’s selected schema
(`current_schema()`), including its own migration history. Root platform setup
uses separate restricted schema owners in one database; see
[shared PostgreSQL setup](../../../infra/platform/README.md#shared-postgresql).
Standalone default-schema deployments remain supported.

Managed deployment material includes independent persistent vault custody, stored
in the existing encrypted protected-configuration map. Operator upgrades and key
backup/recovery follow the [managed vault procedure](../../../infra/platform/README.md#managed-connected-apps-vault).

The `kubernetes` adapter reuses durable jobs/admission/leases with a bounded in-cluster client, optimistic resource versions, ownership/fence checks, retained credentials/CNPG hibernation and fixed manifests. `runtime` pins trusted backend/public identity and reserves independent OVH profiles transactionally. Compose remains supported. See the [public deployment runbook](../../../infra/kubernetes/README.md).

Workspace invitation delivery and managed Customer Identity provisioning support an explicit Relay360 API transport with stable logical-job idempotency and secret-file keys. SMTP remains compatible. See the [mail inventory and configuration](../../../docs/relay360-mail.md).

Server allowance persistence and operator procedures live in `src/entitlements.rs`.
Account/policy locks precede workspace and capacity locks; reservations survive all
retained lifecycle states. See the [reviewed cutover procedure](../../../docs/platform-server-entitlements.md).
