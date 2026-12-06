# Customer identity adapters

Customer-owned HTTP, PostgreSQL, configuration parsing and OpenTelemetry implementations. Migrations live in migrations/ and are embedded with rebuild tracking. The server invokes initialization before listening. This crate implements application ports; domain/application never depend on it.

See the [library guide](../README.md) for architecture and checks, and the
[server guide](../../../apps/customer-identity-api/README.md) for configuration and startup.

OpenAPI annotations live beside HTTP DTOs/handlers and are collected in
`src/docs.rs`. The same module mounts the official Scalar Axum router with local
embedded assets. Add each implemented operation to the OpenAPI inventory and
extend its contract tests; never advertise a planned handler as implemented.
These dependencies belong only to this adapter, not the application or domain.

Schema upgrades accept only an exact known migration prefix and table inventory.
Version 1 is the original foundation; version 2 adds directory/administration
boundaries; version 3 adds initial administrator credentials and bootstrap. Unknown
versions, foreign relations, missing history and checksum changes fail closed.
Bootstrap commits the owner, credential, marker and audit together and never resets
credentials on restart. Version 4 adds separate customer/admin sessions, customer credentials and shared attempt
limits; version 5 adds database-maintained lifecycle timestamps to every customer-owned
table. Existing migrations remain forward-only. Authentication/directory HTTP workflows
call application/core use cases, and their persistence rechecks current authorization
and revisions under a shared transaction lock before committing same-plane audit.

Version 6 adds single-use directory/subject/purpose-bound challenges and encrypted
transactional outbox rows, both with database-maintained timestamps. The challenge
adapter consumes proofs with credential/security/session changes and audit in one
transaction. Delivery has separate queue, encryption and SMTP ports; lease fencing
prevents stale acknowledgments from changing newer attempts. The runtime owns
bounded retries, dependency readiness and cancellation. See the server guide for
explicit keys and SMTP settings. Onboarding HTTP workflows use these ports for pending signup, activation/verification,
invitations and recovery with uniform public start responses.

Version 7 adds directory-local groups and memberships with composite foreign keys,
revision checks and database-maintained timestamps. Retired groups remain stored
for historical references; membership eligibility reflects current group/user/directory
state. The authorization resolver uses these same eligibility rules.

`resource_http` and `resource_store` implement scoped resource and scope operations.
Schema version 8 adds timestamped resource/scope records with composite ownership,
live-name uniqueness and retained retired identities. Schema version 9 adds clients and explicit scope allowances; live grants block
scope retirement. `client_store` retains only purpose-bound secret verifiers and
`client_http` exposes secrets solely from the explicit rotation operation.

`role_http` and `role_store` implement role lifecycle and user/group mappings. Schema version 10 adds timestamped role, scope-link and mapping records with composite ownership. Retired-group mappings remain removable for cleanup.

`authority_store::resolve` is the transaction-local resolver used by `authority_http` preview. Schema version 11 adds timestamped client assignments. Every caller must hold the security mutation lock; code exchange, refresh and online validation call this resolver rather than trusting earlier previews.

Schema version 12 adds immutable directory-owned ES256 keys and unique active-key
selection. Local development wraps PKCS#8 with an explicit AES key. Production
uses an allowlisted AWS KMS P-256 signing key and a separate symmetric envelope key;
backend errors fail closed. Staged keys are excluded from JWKS. Activation retains
the previous public key until issued-token expiry plus overlap; retirement purges
protected material. See the server environment example for explicit custody inputs.
KMS tests use a controlled transport; no real AWS account checks have been run.

Schema version 13 adds interactions, consent, immutable grant ceilings, codes,
refresh descendants, access-token records and DPoP replay records. Composite
foreign keys bind browser sessions to the same directory and user, and refresh
successors to the same directory, client and family. These tables provide storage
for protocol workflows; their presence alone does not enable token issuance.


The current schema is version 32. Organization membership/invitations, administrator
recovery notifications, organization-bound grants, external provider/link/transaction
and method evidence, federation audit and complete nullable-evidence constraints are
forward migrations. `federation_store` composes scoped persistence with shared custody,
constrained provider HTTP and independent ID-token validation. `session_evidence` and
`organization_protocol` are shared by every online authorization path.

`cleanup`, `delivery_runtime` and `provider_network` accept explicitly injected
operational measurements. Their spans contain no arguments or provider URLs; labels
are finite. Required workers participate in readiness and have bounded shutdown.
See the server guide for retention, backup, Compose and independent browser fixtures.

`provider_consent`, `provider_broker` and `provider_broker_http` own current customer/application
provider-scope grants and authenticated backend credential delivery. `agent_runtime` denies legacy
action authority; the retired HTTP executor returns 410. Provider business calls are application-owned.

Schema version 31 adds permanent actor/connector retirement, explicit ownership
of generated dependencies and immutable provider cleanup snapshots. Lifecycle
preview/delete endpoints recheck permission, revision and dependency snapshots
under the security transaction gate. Deletion retains audit history, retires
only owned dependencies and prevents new execution. Connector credentials move
to the bounded encrypted revocation queue before active custody is cleared;
provider cleanup is best effort and never represented as confirmed prematurely.
Disabling retains configuration but invalidates existing delegation authority.

Schema version 32 adds explicit OIDC client admission. Existing clients remain
`assigned_only`. `verified_directory_members` admits only active, verified users
in the client's directory and requires authorization-code/OIDC without machine
grants or API scopes. Current policy is rechecked on exchange, refresh and online
token validation. Configure it through the revision-checked client admin API;
changing it does not grant product administrator authority.

PostgreSQL initialization and migrations use the connection role’s selected schema
(`current_schema()`), including its own migration history. Root platform setup
uses separate restricted schema owners in one database; see
[shared PostgreSQL setup](../../../infra/platform/README.md#shared-postgresql).
Standalone default-schema deployments remain supported.

Schema version 33 migrates provider-scope allowances and customer authorizations without
converting legacy action grants. It retains encrypted connections, users and audit while
retiring exclusively generated action resources. See the
[broker and upgrade guide](../../../docs/customer-provider-authorization.md).

Schema version 34 adds application/authorization-bound backend delivery ciphertext. Existing
connection ciphertext is authenticated in its original context before explicit resealing;
revocation clears delivery custody and bounded cleanup removes expired copies.

Mail delivery can explicitly select SMTP or the shared Relay360 transactional API client. Customer templates, encrypted payloads and attempts remain product-owned. See the [mail guide](../../../docs/relay360-mail.md).
