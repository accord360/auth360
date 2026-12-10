# Spec Delta

## ADDED Requirements

### Requirement: Retired applications absent from active workspace
The repository SHALL omit apps/auth360-web-old and apps/auth360-api-old from source, active workspace discovery, build inputs and executable automation while retaining maintained platform and Customer Identity applications and unrelated packages.

#### Scenario: Discover and build maintained applications
- **WHEN** Node/Cargo workspaces and current builds are evaluated after retirement
- **THEN** no active input requires either retired directory and maintained applications resolve normally

### Requirement: Reversible local preservation and verification
Retirement SHALL preserve all local legacy edits in a verified external backup, retain intentional historical records, and retain or adapt coverage relevant to maintained behavior.

#### Scenario: Dirty legacy Dockerfile
- **WHEN** a legacy directory contains modified or untracked files before deletion
- **THEN** its complete contents and original status are backed up with verifiable hashes and the backup location is reported

#### Scenario: Current contract validation
- **WHEN** current contract guards and browser checks run
- **THEN** they exercise maintained applications without invoking a deleted legacy exporter or UI
