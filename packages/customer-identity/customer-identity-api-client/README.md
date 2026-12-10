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
every required operation in [the API inventory](../../../docs/customer-identity-api.md)
and fails if any documented required business operation is missing. Do not narrow
the required inventory to make that gate pass. Scalar serves the same generated
document from the running API, including administration, customer accounts,
authorization, organizations, federation and protocol workflows.

Passkey contracts distinguish public options, restricted enrollment/action grants
and normal sessions. Browser proofs and restricted grants belong in the trusted
BFF boundary. See [passkey setup and custody](../../../docs/customer-passkeys.md).


The schema-39 contract adds the authorized directory Authentication methods read,
optional directory `allow_passwords` policy proposals, current password status and
public effective password availability. Regenerate and deploy with the matching
Customer Identity API/UI; omission preserves password policy for existing callers.


Policy preview exposes authorized same-directory blocking application metadata and
a total count. The methods read accepts optional client_id under client-read
permission for app requirement/revision; application previews/applies remain
client-write scoped. Neither a read nor preview commits policy.
