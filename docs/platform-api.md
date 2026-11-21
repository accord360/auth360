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
