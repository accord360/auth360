## Context

See [proposal.md](proposal.md) for motivation and scope. This change follows [add-console-operations-and-notifications](../archive/2026-10-21-add-console-operations-and-notifications/proposal.md). It is a cross-cutting API/persistence/console change; no application implementation is included in these planning artifacts.

## Goals / Non-Goals

**Goals:** Identity data integrity and bounded lifecycle cleanup, through API-owned authorization and contracts with managed/standalone parity.

**Non-Goals:** Changing identity-plane ownership, editing historical migrations, deleting append-only audit history, and adding external identity methods.

## Decisions

1. Audit existing rows before adding constraints; never silently repair a mismatched subject by changing its ownership. Fail migration with safe counts and a remediation procedure when invalid rows exist. Add candidate indexes and NOT VALID constraints, then validate through forward-only migrations where PostgreSQL supports this.

2. Bind authorization_interactions, authorization_codes and refresh_families session references to the same Realm and User. Bind refresh_tokens to their Realm/family, bind replaced_by_id to the same family, and bind issued token key/family references to the applicable context. Preserve optional fields and machine-token semantics.

3. Use security revisions and current lifecycle checks for sessions and introspection. Document that self-contained access JWT verification alone observes revocation only by expiry; applications needing immediate enforcement use introspection or another explicitly supported online check.

4. Define cleanup eligibility per record class. Default ephemeral retention is 30 days after terminal expiry; retain consumed refresh/code evidence at least until the descendant family's maximum validity and replay-detection horizon end. Never delete active/unexpired authorizations. Audit and migration evidence remain outside automatic deletion.

5. Run bounded batches through an API-owned background worker with advisory locking, retry/backoff, batch metrics and dry-run counts. Cleanup failures do not loosen authentication checks. Configure intervals and retention with validated runtime settings; one logical worker can operate across replicas.

### Interfaces and persistence

Keep existing credential/session/token HTTP contracts compatible. Add operational cleanup status to internal health/metrics only; do not expose token material or introduce an unauthenticated cleanup endpoint.

Add composite candidate keys and foreign keys using existing realm_id, realm_user_id, family_id and session context. Validate existing data before enforcing constraints. Add cleanup progress/configuration and supporting indexes only for demonstrated batch queries.

### Runtime boundaries

Owning Axum handlers keep DTOs, concrete SQLx queries and domain authorization together. Export both OpenAPI modes and consume generated TypeScript through server-only Start functions. Thin routes use the dashboard resource-page compositions. UI loaders return safe display projections only; credential-bearing forms remain native, no-store and non-hydrated. Security mutations and their audit/outbox records commit together. API errors preserve non-disclosure and safe request correlation.

## Risks / Trade-offs

- New constraints may reveal legacy inconsistencies; preflight and explicit remediation precede validation.
- Premature cleanup could hide replay; compute eligibility from the whole authorization lineage, not only one token expiry.
- Additive configuration and schema increase rollout complexity; validate old rows and defaults, stage migrations before new readers and fail closed on unavailable required capabilities.

## Migration Plan

1. Complete and validate prerequisite changes, then introduce additive schema/contracts and runtime configuration.
2. Backfill only derivable metadata; do not infer identities or authorizations from matching email addresses. Verify constraints and existing password/OAuth journeys before enabling new entry points.
3. Enable the API and dashboard slice together after focused fixtures and production-built browser tests pass. Preserve both deployment modes and document environment/operational settings.
4. Roll back feature exposure using configuration and compatible application versions; shared database migrations are forward-only. Never reverse credential rotation or restore revoked authority as a rollback mechanism.

## Validation

- Direct SQL tests reject wrong-Realm/User sessions and cross-family successors.
- Concurrent disable/revoke/refresh tests and offline-JWT documentation demonstrate the boundary.
- Clock-controlled fixtures prove live data and replay evidence survive and retries are safe.
- Documentation matches API behavior and dry-run fixtures show bounded counts.
