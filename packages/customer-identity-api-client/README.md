# Customer identity API contracts

Independent API-owned generated OpenAPI and TypeScript declarations. Runtime DTOs
and annotations belong to `customer-identity-adapters`; this package has no
runtime credentials or connection to PostgreSQL. Existing platform contracts
remain separate in `packages/api-client`.

From the repository root:

```sh
vp run customer-contracts:generate
vp run customer-contracts:check
python3 scripts/test-customer-api-contracts.py
vp run customer-contracts:coverage
```

Generation/export requires no running API or database. `check` verifies
OpenAPI validity and deterministic artifact drift. `coverage` additionally checks
every required operation in [the API inventory](../../docs/customer-identity-api.md)
and fails if any of the 154 required business operations is missing. Do not narrow
the required inventory to make that gate pass. Scalar serves the same generated
document from the running API, including administration, customer accounts,
authorization, organizations, federation and protocol workflows.
