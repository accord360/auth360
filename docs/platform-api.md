# Auth360 platform API

The API owns workspace authorization and deployment intent. Browser cookies are
accepted only by the UI BFF. Internal credentials alone grant no workspace access.

## Operation inventory

| Method | Path | Purpose | Request | Response |
| --- | --- | --- | --- | --- |
| POST | /internal/auth/start | start | StartBody | LoginStart |
| POST | /internal/auth/complete | complete | CompleteBody | LoginComplete |
| POST | /internal/auth/logout | logout | — | No content |
| GET | /v1/me | me | — | Me |
| POST | /v1/workspaces | create team | TeamBody | IdResponse |
| GET | /v1/catalog | catalog | — | Catalog |
| GET | /v1/workspaces/{workspace}/deployments | deployments | — | DeploymentPage |
| POST | /v1/workspaces/{workspace}/deployments | create deployment | crate::deployments::CreateDeployment | IdResponse |
| POST | /v1/workspaces/{workspace}/deployments/{deployment}/{command} | deployment command | CommandBody | No content |
| POST | /v1/workspaces/{workspace}/deployments/{deployment}/handoff | handoff | — | Handoff |
| POST | /internal/invitations/preview | invitation preview | InvitationToken | crate::invitations::Preview |
| POST | /internal/invitations/accept | invitation accept | InvitationToken | InvitationAccepted |
| POST | /v1/workspaces/{workspace}/invitations | invite | InviteBody | IdResponse |
| POST | /v1/workspaces/{workspace}/invitations/{invitation}/revoke | revoke invite | CommandBody | No content |
| POST | /v1/workspaces/{workspace}/members/{member} | change member | MemberBody | No content |
| POST | /v1/workspaces/{workspace}/settings | rename workspace | RenameBody | No content |
| GET | /v1/workspaces/{workspace}/settings | settings | — | SettingsResponse |
| GET | /v1/workspaces/{workspace}/reports | reports | — | AuditPage |
| GET | /health/ready | ready | — | No content |
| GET | /health/live | liveness | — | String |

| GET | /v1/workspaces/{workspace} | Current workspace and membership | — | Workspace |
| GET | /v1/workspaces/{workspace}/deployments/{deployment} | Sanitized configuration for analysts/operators | — | Configuration |

| GET | /v1/workspaces/{workspace}/provisioning-context | Trusted installation presentation for members | — | ProvisioningContext |

| GET | /v1/workspaces/{workspace}/entitlements | Safe account allowance snapshot for current members | — | Summary |

## Server admission and presentation

Provisioning context contains only trusted `backend` (`compose` or `kubernetes`) and
`presentation` (`local_developer` or `managed`). It requires a current workspace
member and fails with 503 for missing configuration, without choosing a fallback.
Existing configuration adds the persisted backend. Canonical endpoints remain
unchanged.

The allowance summary is a timestamped aggregate snapshot, never a slot hold. It
contains plan, eligible products, sponsoring-account scope, used/limit/remaining,
over-limit status, policy revision, can-create/reason, is-sponsor and a permitted
upgrade-information URL. It contains no other workspace/account identifiers.

Create returns `entitlement_limit_reached` (429), `capacity_unavailable` (429),
`product_unavailable` (422), `invalid_request` (422 for domain field validation),
`policy_unavailable` or `sponsorship_unresolved` (503), `forbidden` (403),
`not_found` (404), or `conflict` (409). The existing `{error: string}` envelope stays
compatible; older clients may keep generic 429 handling, but must not equate every
429 with an upgrade. Other platform quota failures retain `quota_exceeded`.

POST `/v1/workspaces` remains in the inventory and returns authenticated 403 until
authoritative subscriptions are separately implemented. Caller-supplied Paid flags
are rejected by closed request schemas. Server Paid assignment grants no workspace
creation permission. See [allowance and cutover](platform-server-entitlements.md).
