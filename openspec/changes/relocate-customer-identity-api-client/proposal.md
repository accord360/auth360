# Why

The Customer Identity generated client belongs beside its product packages. Move it beneath packages/customer-identity while retaining its public package boundary.

# What Changes

- Relocate packages/customer-identity-api-client to packages/customer-identity/customer-identity-api-client.
- Update workspace discovery, lock importer/link, contract/UI generators, build inputs and current documentation.
- Keep @auth360/customer-identity-api-client imports, generated contract contents and runtime behavior stable.

# Capabilities

## New Capabilities
- customer-contracts: Stable generated contract package resolution after relocation.

# Impact

Only repository layout and development/build paths change. No API/database/configuration contract or live deployment changes. Preserve dirty files and archived historical specs. No shared UI migration or unrelated package removal.
