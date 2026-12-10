# Verification

Moved the existing package intact to packages/customer-identity/customer-identity-api-client; package name/exports and generated artifacts are byte-identical. Updated workspace and lock importer/link, both UI Dockerfiles, contract/metadata generators, Vite formatting path, architecture/package index and package README links. Old paths remain only in intentionally historical archived specs and this change description.

Backup: /private/tmp/auth360-client-move-20261210-105617 (package contents, SHA-256 manifest and all modified integration files).

Offline frozen installation succeeds for all ten workspace projects; the Customer Identity UI workspace symlink resolves to the new directory. Both maintained UI typechecks and production builds pass. Contract guard tests pass (2); full Customer Identity contract generation/drift/coverage passes without API/database services. Customer UI metadata generation passes. Strict OpenSpec validation passes. No public imports, contracts, credentials or deployment changed.
