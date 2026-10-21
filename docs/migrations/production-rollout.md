# Production rollout checklist

Status: **not executed**. The user approved completing the UI migration at verified
repository/Compose cutover on 2026-10-20 and tracking external rollout separately.
See [migration evidence](verification.md) and the [rollback runbook](ui-migration.md).

- [ ] Record deployment owner, target, public UI/protocol origins and existing-customer traffic.
- [ ] Publish reviewed API/Start images and record immutable registry references and configuration revision.
- [ ] Export or publish the retained rollback image and record its immutable reference; the local image ID in the runbook is not a registry digest.
- [ ] Preserve private API URL, issuer, session keys, cookie policy, deployment mode and standalone Realm ID; confirm bootstrap/signing readiness.
- [ ] Choose full cutover or consistently assigned cohorts, release window, observation duration, rollback triggers and image retention deadline. Assign each browser consistently to one UI.
- [ ] Verify trusted HTTPS proxy/origins, readiness, secure cookies, CSRF, request correlation and graceful drain in the target.
- [ ] Execute the reviewed traffic change and record deployment revision, timestamps and assignment.
- [ ] Observe readiness and SSR/auth errors; verify signup/login, emailed verification/recovery, hosted PKCE and management/Realm administration in the deployed mode.
- [ ] Record observed results and the retain/rollback decision. If needed, route back to the retained image with unchanged API/database/session configuration and repeat critical journeys.
- [ ] Confirm the observation window completed and retain rollback artifacts through the recorded deadline before separately authorizing cleanup.

No deployment target, external publication or live traffic change is implied by
passing repository tests or completing the migration OpenSpec change.
