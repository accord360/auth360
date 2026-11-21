# Customer identity application

Framework-independent readiness, directory/customer administration, account,
challenge/delivery, authorization, OAuth/OIDC, organization and external-identity workflows. Atomic ports require current authorization,
revision checks and audit in one transaction. The delivery worker coordinates
bounded leased jobs through separate queue and transport capabilities, without
importing Tokio, SQLx or SMTP. Implementations remain in adapters.

See the [library guide](../README.md) and [server guide](../../../apps/customer-identity-api/README.md).

`resource` separates resource lifecycle from scope catalog operations through narrow
ports. Implementations must recheck current administrator authority and revisions
and append audit in the same transaction. Scope retirement refuses live client grants.

`client` separates registration lifecycle from one-time secret rotation. The result
keeps secret material in the shared redacted token wrapper until the HTTP response.

`role` separates role lifecycle and subject mappings into narrow ports. Every mutation requires current authority, revision checks and atomic audit.

`authority` separates client assignment administration and authorized preview. The resolver result is current state, not a reusable grant or token ceiling.

`agent_runtime` defines the internal delegated-token authentication port. Its result
is a current customer/client/delegation snapshot, not permission to dispatch an
upstream request. The execution store must recheck authority in the transaction
that reserves budget and records intent. Public OAuth introspection is unchanged.
