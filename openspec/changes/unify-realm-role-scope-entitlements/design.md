## Context

See [proposal.md](proposal.md) for motivation and scope. The current implementation has three distinct checks: Client access (`client_access::resolve`), Role-derived Realm permission codes (`realm_roles::resolve`), and Client-to-scope mappings. In `oauth.rs`, `issue` filters both Role codes and permission codes against approved scope strings but emits the original scope set. Consent checks Client access and allowed scopes without requiring matching User entitlements. Code exchange and refresh resolve Client access, while refresh reuses stored scope names. The independent resource server enforces the scope claim rather than optional permission claims.

Scopes currently have Resource Server-local uniqueness, while some issuance queries resolve them using only Realm and name. Resource Servers have an audience but no slug. Scope names are editable. These are compatibility changes, not just a new Role picker.

## Goals / Non-Goals

- Define one capability catalog and one authoritative entitlement resolver shared by preview and issuance, with exact Resource Server ownership.
- Preserve identity-plane separation, managed/standalone parity, existing User/Group Role assignments, PKCE, DPoP, session checks, rotation, replay handling, and transactional audit.
- Do not introduce Organizations, object-level policies, provider-token delegation, a new authorization service, socket/server changes, or immediate revocation guarantees for independently verified JWTs.

## Decisions

### 1. Scope IDs are identity; qualified names are the OAuth vocabulary

Add `resource_servers.slug`, unique on `(realm_id, slug)`, with 1-63 lowercase ASCII letters/digits/hyphens, starting with a letter and ending with a letter or digit. Require it when creating a Resource Server; reject changes to it on update. Display name and audience retain their current edit semantics. Local scope `name` retains its existing validated character set and 128-character maximum, but becomes immutable. Preserve case-sensitive local-name identity. The canonical wire name is the slug, a colon, then the complete local name; local names can contain colons. Resolve using exact canonical names or split at the first colon only. Never use an unqualified fallback.

Scope responses add `qualified_name` (nullable only for legacy Resource Servers awaiting reviewed slug assignment); Role and effective-authority scope summaries contain `id`, `resource_server_id`, `resource_server_slug`, `name`, `qualified_name`, and `description`. Compose the qualified name server-side and provide a shared API-owned formatter/parser. Do not store an independently editable second name. Permit identical local names on different APIs. Intrinsic `openid`, `profile`, and `email` remain unqualified and cannot be selected into Roles.

Alternative: require globally distinct local names or introduce OAuth resource-target parameters. Qualification solves the existing ambiguity without introducing a new OAuth request parameter or restricting Roles to one API.

### 2. Replace Role permission membership, not Role assignment

Add `realm_role_scope_mappings` with unique Role/scope membership and composite Realm foreign keys to Roles and scopes. Keep Role IDs, codes, metadata and direct/Group mapping IDs unchanged; retain the Role revision mechanism and advance revisions when membership changes. Create/update Role bodies replace `permissions` with `scope_ids`, accepting 1-100 distinct existing same-Realm scopes. Reject duplicate, foreign, missing, or intrinsic references. Retain the existing Role-management authorization and optimistic revision check; one transaction updates membership, revision, and audit evidence. Resource ownership is intrinsic to the referenced scope and cannot be supplied or overridden by the caller.

A paginated `/roles/scope-catalog` operation, guarded by Realm Role-read authority in each mode, supplies owned scope summaries for Role composition without requiring unrelated Resource Server-management permissions.

The resolver unions direct and active-Group Roles, deduplicates scope IDs, and excludes disabled Resource Servers from effective authority. Management roles never participate. Preview and protocol issuance use the same resolution function. Keep configured membership visible in Role details even if its Resource Server is disabled; display that it confers no current authority. A scope referenced by Role or Client membership cannot be deleted; return 409 until those relationships are explicitly removed. Deleted/recreated scope IDs never inherit old grants.

Remove both managed and standalone `/permissions` collection, directory, and detail routes, their operation inventory, types, and UI routes; obsolete URLs return the normal non-disclosing 404. No compatibility adapter accepts legacy Role `permissions` bodies. Retire the RealmPermissionCode contract only after removing all uses; management permission types remain intact.

Alternative: map permissions to scopes permanently. This retains duplicate catalogs, which the agreed design explicitly removes.

### 3. Delegate a bounded subset of User authority

For API scopes, require `requested <= user_entitlements AND requested <= client_allowed`; the consented set then bounds the authorization grant. Preserve the existing separate User-to-Client access assignment check. Before User authentication, validate syntax, scope existence, and Client allowance without exposing any User authority. After authentication, recheck at consent, code redemption, and refresh inside issuance transactions. Resolve exact scope IDs and active owners at every check; apply relevant concurrent configuration locking so removal cannot race a successful issuance decision.

An excessive authorization request fails with bounded `invalid_scope` through the validated redirect or hosted interaction error path; no partial grant is issued. Authority removed after a code or refresh grant was created yields `invalid_grant` on redemption/refresh. Failed operations issue no token and commit no successful rotation evidence. Keep existing replay-family revocation behavior.

Persist exact original scope IDs and intrinsic scope names in interaction/code/family grant evidence. Preserve the original consent ceiling through rotation; adding a Role or Client scope grant cannot expand a family. If refresh supplies a scope parameter, it can only narrow the current family ceiling, must contain no duplicate/unknown scope, and the successor family generation retains the narrowed ceiling. Otherwise refresh requests the existing ceiling. Recheck the complete requested successor set and fail instead of silently dropping missing entitlements. An explicit narrowing may omit a revoked scope but cannot recover it in a later generation. Changing a Resource Server audience invalidates redemption/refresh of grants involving it: retain the originally consented scope-to-audience binding and require fresh authorization rather than silently retargeting an existing grant.

Use `scope` as the API capability claim; omit `roles` and `permissions` from access tokens. Include `authz_model: "resource_scopes_v1"` in all new access tokens. Retain protocol/security claims including issuer, subject, Client, Realm, expiry, token/family evidence, and confirmation key. Compute API audiences from exactly the approved scope IDs, preserving the existing OIDC-only audience convention. ID tokens retain their identity semantics; do not place API entitlements in them.

Alternative: silently intersect overbroad requests. Explicit rejection exposes configuration errors and matches the chosen product behavior.

### 4. Machine authority is a separate grant path

Continue using explicit Client-to-scope mappings as machine authorization when the confidential Client supports `client_credentials`. Use exact qualified scope identity and active owner checks. Do not consult User Roles, create synthetic Users, or issue human claims/refresh families. Preserve the existing omitted-scope rule: default only when exactly one allowed scope is unambiguous. New machine tokens carry the same model marker, with Client subject and their precise Resource Server audiences.

### 5. Public metadata, UI, and verifiers use the same vocabulary

Generate both mode-specific contracts from API annotations. Discovery reports qualified active API scopes and intrinsic OIDC scopes, invalidates its ETag on catalog/activation changes, and fails issuance readiness during incomplete cutover. Introspection rejects legacy model tokens after activation, returns the model marker and qualified scope for valid new tokens, and retains existing caller authentication, Realm isolation, and revocation checks. It is not expanded into a per-request entitlement engine by this proposal.

The shared console adds Resource Server slug entry on create, read-only slug on edit/detail, local-name entry on Scope create, read-only name on edit, and CopyValue for qualified names. Role create/edit uses a Resource Server-grouped scope selector backed by IDs and Field validation; Role detail and effective-authority preview show exact ownership and disabled-resource state. Remove Application Permissions navigation/routes. Keep per-request SSR/query state, context isolation, shadcn components, TanStack Form/Zod, dirty guards, and revision-conflict draft preservation.

The independent example requires `authz_model=resource_scopes_v1` in addition to signature, issuer, audience, and expiry checks; its optional required scope must use the qualified name. External API operators must deploy the equivalent version requirement before reopening issuance at cutover. Merely revoking refresh families does not revoke an offline-verified access token.

## Risks / Trade-offs

- [Legacy callers break] -> Coordinated maintenance, generated-contract changes, explicit migration report, and fresh consent; no aliases or mixed-mode issuance.
- [Matching names grant unintended authority] -> Require reviewed scope-ID mappings, refuse automatic name matching, and preview Role scope changes before applying.
- [Old JWTs remain cryptographically valid] -> Mandatory downstream model-marker enforcement; retain keys for ordinary verification lifecycle rather than claiming family revocation changes signatures.
- [Rolling old/new issuers disagree] -> No mixed-version issuer deployment during cutover; drain old issuers before activation and keep issuance closed until all new instances observe activation state.
- [Concurrent revocation races issuance] -> Shared transactional authority checks, deterministic locking, and adversarial race tests across Role, Group, Client-scope and resource lifecycle changes.
- [Slug/name or audience drift expands a grant] -> Immutable wire identity, scope-ID snapshots, audience binding, and no legacy-name or recreated-ID substitution.

## Migration Plan

1. Add preparatory forward-only migrations for nullable slugs, Role/scope memberships, grant snapshots, and per-Realm `pending`/`active` model state. New deployments initialize empty Realms directly as active; upgraded Realms start pending and cannot issue new protocol material until cutover. Management access remains available to remediate setup. Preserve legacy tables until finalization.
2. Provide a Python operator utility with `report`, `apply`, and `finalize` operations. A reviewed JSON manifest identifies a Realm, maps every existing Resource Server ID to its chosen slug, and every legacy permission code to one or more existing scope IDs. The read-only report includes unused permissions, proposed Role memberships, counts, and a digest of the complete current relevant configuration. Do not output credentials or token material. Reports/manifest do not serve as end-user authorization APIs.
3. Reject missing, duplicate, foreign or intrinsic references, slug conflicts, absent legacy permissions, empty mappings, Role unions exceeding 100 scopes, and stale configuration digests. Do not create scopes automatically or map by string similarity. Even unused permissions require an explicit mapping before retirement. Use an explicit maintenance window and a database lock preventing concurrent changes to the reviewed Realm configuration.
4. `apply` revalidates the manifest/digest, assigns slugs and Role/scope memberships, advances affected Role revisions, records safe transactional audit evidence and migration manifest digest, invalidates outstanding interactions/codes/consents and refresh families, revokes old issuance records for introspection, and activates the new model atomically. Preserve User, Group, Role assignment, login session, and signing-key identities. Fail/roll back the entire transaction on any unresolved mapping.
5. Before reopening protocol traffic, deploy new API/web/example builds and downstream verifiers enforcing the model marker; ensure no old issuer remains. Clients update requested scopes; Users complete fresh consent. Readiness reflects pending migration and does not advertise ready-to-issue metadata. No automatic downgrade is permitted.
6. `finalize` verifies all Realms migrated, no legacy writes remain, and the preserved assignments match verification reports. Apply the subsequent operator-run forward-only SQL migration that makes slugs mandatory and removes legacy permission tables/constraints. Keep this contract-phase SQL outside the embedded startup migration directory: startup must not run destructive finalization before reviewed cutovers; the operator utility records its successful version in `scope_model_finalizations`. Re-running an already applied matching manifest is a no-op with recorded success; a different manifest cannot reapply an activated cutover. Finalization is explicitly separate from activation.
7. Before activation, failures leave legacy data available for correcting the manifest while issuance stays closed. After activation, recover forward; do not restore an old issuer or old grants. Database backup restoration requires a maintenance window and renewed token/grant invalidation, never an automatic fallback.

Update architecture/development/deployment guides, inventories, the example README, and roadmap prerequisites during implementation. Reconcile dependent authentication/provisioning/broker planning assumptions before those changes are applied. This planning change itself updates only its artifacts and roadmap.
