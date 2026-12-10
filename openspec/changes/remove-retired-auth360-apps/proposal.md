# Why

The user explicitly retired apps/auth360-web-old and apps/auth360-api-old. Remove their source and active integrations while keeping maintained platform and Customer Identity applications working.

# What Changes

- Reversibly back up dirty/untracked legacy contents before deleting both directories.
- Remove legacy workspace, lock, configuration, Docker/Compose and automation inputs.
- Redirect root commands to current apps and preserve applicable contract guard/browser coverage.
- Update current project guides; mark intentional historical records as retired.

# Capabilities

## New Capabilities
- repository-applications: Maintained app discovery and verification after legacy retirement.

## Modified Capabilities
- platform-foundation: Legacy preservation retains historical evidence and data rather than retired runnable source.

# Impact

Repository/development tooling only; no public API, database schema or live deployment change. Retain unrelated packages, example apps, persistent volumes and historical specs. Do not activate services or shared-component migration.
