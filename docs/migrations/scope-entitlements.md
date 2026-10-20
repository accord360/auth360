# Resource Server scope entitlement cutover

Realm Roles bundle Resource Server scope IDs. A scope has a stable local name
and a qualified OAuth name, `<resource-slug>:<local-name>`; for example, Resource
Server `billing` and local name `invoices:read` produce `billing:invoices:read`.
Resource slugs and local scope names cannot be renamed. Create an explicit
replacement capability when its wire identity must change.

A User's direct and active Group Roles establish API entitlements. A Client's
allowed scopes and the requested/consented set bound delegated access. Every
requested API scope must satisfy all these checks; excessive requests fail
rather than silently narrowing. User-to-Client access is still a separate gate.
Intrinsic `openid`, `profile`, and `email` scopes do not require Role membership.
Machine tokens use explicit Client scope grants without a human Role or consent.

Access tokens carry `authz_model: "resource_scopes_v1"` and qualified `scope`
values. The separate Application Permissions catalog and `roles`/`permissions`
access-token claims are retired. Update integrations to enforce scopes and the
model marker; Role names must never substitute for scope checks.

## Before upgrading

Back up the database and arrange a maintenance window. Drain every old issuer
before deploying the new API; do not run old and new issuers concurrently.
The API applies only additive preparation/correction migrations on startup.
Existing Realms become `pending`: management access remains available, while
new protocol issuance and readiness fail closed until reviewed cutover. New
empty Realms initialize with the new model active.

The expand migration preserves legacy permission data and all identities,
Roles and User/Group assignments. It does not infer capability mappings or
silently assign a slug to an existing API.

## Review an explicit manifest

Use the intended database through the server-side `DATABASE_URL` environment
variable. The tool never prints that value or retrieves credentials/session
handles. `uv` installs the script's pinned Psycopg dependency in an isolated
environment.

Create a JSON manifest with actual IDs from your authorized inventory:

```json
{
  "realm_id": "rlm_example",
  "resource_slugs": [
    {"resource_server_id": "res_billing", "slug": "billing"}
  ],
  "permission_scopes": [
    {"permission_code": "invoices:read", "scope_ids": ["scp_invoice_read"]}
  ],
  "configuration_digest": "copy-from-reviewed-report"
}
```

Every Resource Server and legacy permission, including unused permissions,
requires an explicit reviewed entry. Multiple permissions can map to the same
scope, and a permission can map to multiple scopes, but resulting Roles must
contain 1-100 distinct scope IDs. These are explicit operator choices, never
inferences from equal names. Create any required target scopes before reporting.

```sh
uv run scripts/scope-entitlement-cutover.py report --manifest /path/to/manifest.json
```

Report runs in a repeatable-read, read-only transaction. Review errors, unused
permissions, Role scope previews and assignment counts. Copy the report's
`configuration_digest` into the manifest. Re-report after any relevant change;
stale configuration digests cannot be applied.

## Activate during maintenance

Update every downstream API verifier to require the model marker in addition
to normal signature, issuer, audience, expiry and required qualified-scope
checks. Update Clients' requested scope strings. Verify that no old issuer is
running, then acknowledge those operational prerequisites when applying:

```sh
uv run scripts/scope-entitlement-cutover.py apply \
  --manifest /path/to/manifest.json \
  --maintenance-confirmed --verifiers-updated
```

Apply locks the Realm, revalidates configuration and performs one transaction:
assign slugs, map Role scope memberships, advance Role revisions, preserve
assignment IDs/endpoints, record migration/audit evidence, invalidate old
interactions/codes/consents/refresh families and issuance records, and activate
the new model. Any failure rolls back the entire change. Repeating the identical
successful manifest is a no-op; a different manifest cannot overwrite activation.

Existing login sessions survive. Users must authorize and consent again.
Revoking refresh families alone does **not** revoke an offline-verified JWT;
version-enforcing downstream verifiers must reject legacy tokens before traffic
resumes. The utility's flags acknowledge operator checks and do not automatically
inspect external deployments.

New exchanges and refreshes recheck current entitlements, Client access, Client
scope grants, active Resource Servers, exact scope IDs and original audience
bindings. Refresh cannot gain newly assigned scopes. Explicit refresh narrowing
reduces the family's subsequent scope ceiling; it cannot later recover omitted
scopes. An audience change or deleted/recreated scope requires fresh consent.

## Finalize separately

After every Realm is migrated and assignment reports are verified:

```sh
uv run scripts/scope-entitlement-cutover.py finalize \
  --maintenance-confirmed --verifiers-updated
```

Finalization verifies preserved relationship IDs/endpoints, requires all Realms
active and all Resource Servers mapped, then runs
`scripts/sql/20261021000003_finalize_scope_entitlements.sql` atomically. It makes
slugs mandatory, removes the legacy permission tables and records finalization.
This operator-run forward migration is deliberately outside embedded startup
migrations so deployment cannot contract the schema before reviewed mappings.
Do not invoke its SQL directly or edit SQLx's migration history.

Recovery after activation proceeds forward. Never restore old issuers, grants
or scope-name aliases as a fallback. Restoring a backup requires maintenance
and renewed invalidation before reopening service.

## Verification

The isolated fixture suite requires a PostgreSQL role with `CREATEDB`:

```sh
uv run scripts/test-scope-entitlement-cutover.py
```

It creates and drops only randomly named fixture databases. API SQLx tests and
production-built managed/standalone browser journeys cover the runtime and
console boundaries; see [the UI verification procedure](ui-migration.md).
