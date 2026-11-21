# Customer identity domain

Customer-owned directory lifecycle, administrator authority and safe audit values. Uses the shared identity domain and the pure `url` parser; no runtime, HTTP or persistence types.

See the [library guide](../README.md) and [server guide](../../../apps/customer-identity-api/README.md).

`resource` owns validated namespace/scope names, exact qualified-name composition,
intrinsic OIDC scope separation, audience URL policy and description bounds.
Names are protocol values; authorization must reference stable scope UUIDs.

`client` validates public/confidential authentication policy, compatible grants, exact
redirect registrations, mandatory PKCE and separate OIDC/API scope allowances.

`role` validates bounded role definitions containing unique stable scope IDs and defines typed user/group mapping targets.

`authority` deduplicates current scope entitlements and keeps client assignment separate from scope allowance. Requested API scopes are checked as a whole; missing authority is never silently narrowed.

`organization` owns membership role policy; `provider` constrains exact issuer/tenant
registrations; `grant` preserves consent-time scope identities and audience ceilings.
Cryptographic/session mechanisms shared with workforce remain in identity-core.
