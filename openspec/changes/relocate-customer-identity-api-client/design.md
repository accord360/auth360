# Design

Move the existing directory intact in the regular checkout after backing up its current content and every edited integration file. Keep package.json name/exports and generated source byte-identical. Rewrite only live root-relative paths, the pnpm importer and its relative workspace link, and README links affected by one extra directory level. Archived specs intentionally retain historical paths.

The API remains the contract owner, the UI BFF keeps the same generated TypeScript import, and browser code receives no new dependency. No SSR/hydration, database migration or rollout is needed. Offline frozen installation verifies package resolution. Re-run UI types, API contract drift/coverage and generator tests; distinguish unavailable tooling from actual failures. A failed check leaves reversible local edits and recorded evidence, without deployment.

Alternative: retain the top-level directory. Rejected because it contradicts the requested product grouping and provides no compatibility benefit over the stable workspace name.
