## Context

See proposal.md. A connector registration owns provider credentials; an application has an OAuth client; an agent references that client and its provider bindings. Existing APIs enforce directory permissions independently.

## Goals / Non-Goals

Expose these relationships and make provider identity recognizable. No authority or credential migration, provider execution proxy, inferred application ownership or automatic service binding.

## Decisions

Use a fixed local provider catalog with names and self-hosted logos for Salesforce, Gmail and Google Calendar. Group existing registrations by authoritative kind, never their names or credential values. Each child configuration shows its associated agents/backing applications and permissions; unknown/generic OAuth configurations keep an explicit label. Provider identity comes from the immutable kind. Setup accepts an editable configuration name independently, using the existing name field; its existing immutable connector ID is the configuration key. No second identifier or secret is introduced.

Project relationships from existing authorized agent and binding APIs. Respect permission checks before reading, bound fan-out, reject truncated catalogs as unavailable and distinguish forbidden/unavailable from empty. Render links from immutable IDs and preserve deployment prefixes. Do not retrieve secrets. Use shared shadcn controls and semantic themes.

## Risks / Trade-offs

A provider can have multiple credential sets; grouping is presentation only. A saved customer Salesforce account does not establish an agent binding. Incomplete API evidence must never be presented as no configured applications. Keep generic OAuth support.

## Migration Plan

Add schema 37 as a forward-only migration. Seed supported Connected app records for existing/new directories and backfill all existing OAuth configurations, including historical records. Preserve configuration IDs, credentials, scopes, bindings, approvals and callback URLs. Rehearse the migration on an isolated restored copy and retain a private recovery backup before paired API/UI deployment. After migration, do not run a schema-36 binary on the schema-37 database.

## Open Questions

None for this presentation scope. Combined-token authority is handled by the separately approved provider journey change.

## Presentation refinement

Use compact searchable provider rows on the overview, with a logo, provider name and explicit View configurations button. Each button links to a dedicated provider configuration page under the existing dashboard shell. The overview never renders a configuration list beneath the provider rows. This keeps provider navigation independent of configuration count and avoids stretching sparse content. Each named configuration row displays its copyable immutable key, status, associated applications, readable permissions and approval duration, plus one management action. Dedicated provider pages include a back link to all connected apps, an add-configuration action and individual configuration detail links. Server-side route aliases reuse the existing connector-list API authorization; provider keys are allowlisted and do not become API resource IDs. Creation/editing labels the name as Configuration name. Keep the agent's service action in its relationship section and collapse setup guidance into an optional reference.

## Searchable catalog refinement

Use provider rows rather than tiles, with a search field and explicit View configurations links. Provider pages query the existing authorized connector-list endpoint with allowlisted kind, literal case-insensitive label/key search, bounded limit and UUID keyset cursor. A separate grouped-count projection in the same authorized read covers the entire non-retired catalog. Keep the old no-query bounded setup call compatible and fail closed when incomplete. No secret search, schema migration, credential retrieval or authority expansion. Configuration search resets cursor, preserves query across pages, and shows active/reset/empty states. Search navigation remains SSR and works as a native GET form without JavaScript.

## Persisted Connected app parent

Connected apps become directory-owned database records with immutable IDs and a fixed adapter kind. The existing customer_connector_registrations table remains the OAuth-configuration table; add connected_app_id with a composite directory/parent/kind foreign key. Uniqueness on directory/kind prevents duplicate built-in app parents. Supported parent records are seeded when a directory is created; generic OAuth gets a parent when first configured. Existing kind-based creation stays compatible and assigns the canonical parent transactionally. Never use a customer identity or new credential to represent the parent.

Extend safe list metadata with persisted Connected app summaries and configuration DTOs with connected_app_id. Parent-ID list filters validate directory ownership and use the indexed parent/key access path. The UI overview reads these records rather than synthesizing provider entities; a code registry supplies only artwork and protocol adapters. Dedicated app pages use immutable parent IDs, while existing kind routes and individual configuration/callback IDs remain compatible. Parent creation/backfill must not modify customer grants or credential ciphertext. No system-mode fields or workload authorization are introduced.

## Scope catalog assistance

Native credential forms load public Google API Discovery scope dictionaries or Salesforce OIDC scopes_supported from fixed HTTPS URLs. The BFF uses a bounded timeout/body, rejects redirects and invalid metadata, caches public results per process and never supplies user/application credentials. Generic OAuth remains manual-only. Scope discovery is UI assistance, not authorization evidence. Native checkboxes preserve selected defaults/saved scopes and a manual field retains all unknown selections. The server merges and validates the exact selected/manual values against existing count and scope-token syntax limits; API authorization remains authoritative. No scope catalog is written into configuration or grants automatically, and no schema change is required.

Use required_scopes as the authoritative editable catalog for all adapters,
including Salesforce and custom OAuth. Preserve immutable routing JSON and its
historical scope snapshot; runtime authorization replaces that snapshot with the
current catalog. Updates omitting scopes preserve the stored catalog. Existing
revision checks, audit, endpoint immutability and grant invalidation remain in force.
