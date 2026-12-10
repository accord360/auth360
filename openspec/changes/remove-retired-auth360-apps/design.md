# Design

Before any removal, snapshot the full legacy directories, their tracked/untracked status, and all modified integration files outside the repository. Verify SHA-256 file manifests and preserve the modified legacy web Dockerfile. Delete only the two authorized directories using explicit paths, without force cleaning.

Remove legacy package members/importers and Cargo package lock entries through offline package tooling. Root Node defaults and contract commands target current platform apps. Keep common OpenAPI validation/reference guards used by both current contract generators, adapt guard tests to current documents, and replace the obsolete CI browser suite with current platform and Customer Identity checks. Archive legacy-only scripts as historical records rather than pretending their old fixtures run against new domain models. Keep current Rust domain/service tests and Customer Identity browser suites.

Current docs and project instructions point to current API/UI boundaries. Historical Realm architecture/migration descriptions remain clearly marked and are not mechanically renamed to different APIs. Legacy persistent volumes are not removed. No API ownership, authentication, SSR/hydration or runtime deployment behavior changes. Verify package discovery, frozen resolution, Cargo metadata/checks, production UI builds, contract regression and Compose rendering without starting persistent services.

Alternative: global string replacement. Rejected because Realm APIs, routes and schemas differ from the current platform. Preserve records explicitly instead.
