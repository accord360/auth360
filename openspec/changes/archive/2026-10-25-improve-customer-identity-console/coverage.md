# Administration workflow coverage

Explicit workflow ownership is enforced by the `console.test.tsx` inventory test. The original UI coverage matrix retains hosted/customer/API boundary coverage. All administration GET screens remain available; row mutations appear only in their owning workflow.

| API operation | Presentation entry |
| --- | --- |
| `administrator_list` | `administrator_list` screen |
| `administrator_invite` | `administrator_list` |
| `administrator_read` | `administrator_read` screen |
| `administrator_grants` | `administrator_grants` screen |
| `administrator_remove_grant` | `administrator_grants` |
| `administrator_set_grant` | `administrator_grants` |
| `administrator_reactivate` | `administrator_read` |
| `administrator_suspend` | `administrator_read` |
| `administrator_accept_invitation` | Native authentication/invitation/recovery entry (unchanged) |
| `admin_login` | Native authentication/invitation/recovery entry (unchanged) |
| `administrator_recovery` | Native authentication/invitation/recovery entry (unchanged) |
| `administrator_complete_recovery` | Native authentication/invitation/recovery entry (unchanged) |
| `list` | `list` screen |
| `create` | `list` |
| `read` | `read` screen |
| `update` | `read` |
| `audit_events` | `audit_events` screen |
| `admin_client_list` | `admin_client_list` screen |
| `admin_client_create` | `admin_client_list` |
| `admin_assignment_groups_list` | `admin_assignment_groups_list` screen |
| `admin_assignment_groups_add` | `admin_assignment_groups_list` |
| `admin_assignment_groups_remove` | `admin_assignment_groups_list` |
| `admin_client_secret` | `admin_client_read` |
| `admin_assignment_users_list` | `admin_assignment_users_list` screen |
| `admin_assignment_users_add` | `admin_assignment_users_list` |
| `admin_assignment_users_remove` | `admin_assignment_users_list` |
| `admin_client_retire` | `admin_client_read` |
| `admin_client_read` | `admin_client_read` screen |
| `admin_client_update` | `admin_client_read` |
| `disable` | `read` |
| `enable` | `read` |
| `admin_group_list` | `admin_group_list` screen |
| `admin_group_create` | `admin_group_list` |
| `admin_group_members` | `admin_group_members` screen |
| `admin_group_add_member` | `admin_group_members` |
| `admin_group_remove_member` | `admin_group_members` |
| `admin_role_groups_list` | `admin_role_groups_list` screen |
| `admin_role_groups_add` | `admin_role_groups_list` |
| `admin_role_groups_remove` | `admin_role_groups_list` |
| `admin_group_retire` | `admin_group_read` |
| `admin_group_read` | `admin_group_read` screen |
| `admin_group_update` | `admin_group_read` |
| `provider_list` | `provider_list` screen |
| `provider_create` | `provider_list` |
| `provider_retire` | `provider_read` |
| `provider_read` | `provider_read` screen |
| `provider_update` | `provider_read` |
| `provider_secret` | `provider_read` |
| `organization_admin_list` | `organization_admin_list` screen |
| `organization_admin_create` | `organization_admin_list` |
| `organization_admin_read` | `organization_admin_read` screen |
| `organization_admin_update` | `organization_admin_read` |
| `organization_admin_disable` | `organization_admin_read` |
| `organization_admin_enable` | `organization_admin_read` |
| `organization_admin_invitations` | `organization_admin_invitations` screen |
| `organization_admin_invite` | `organization_admin_invitations` |
| `organization_admin_resend` | `organization_admin_invitations` |
| `organization_admin_members` | `organization_admin_members` screen |
| `organization_admin_remove_member` | `organization_admin_members` |
| `organization_admin_update_member` | `organization_admin_members` |
| `organization_admin_transfer` | `organization_admin_read` |
| `admin_resource_list` | `admin_resource_list` screen |
| `admin_resource_create` | `admin_resource_list` |
| `admin_resource_retire` | `admin_resource_read` |
| `admin_resource_read` | `admin_resource_read` screen |
| `admin_resource_update` | `admin_resource_read` |
| `admin_resource_list_scopes` | `admin_resource_list_scopes` screen |
| `admin_resource_create_scope` | `admin_resource_list_scopes` |
| `admin_resource_retire_scope` | `admin_resource_list_scopes` |
| `admin_resource_update_scope` | `admin_resource_list_scopes` |
| `retire` | `read` |
| `admin_role_list` | `admin_role_list` screen |
| `admin_role_create` | `admin_role_list` |
| `admin_role_retire` | `admin_role_read` |
| `admin_role_read` | `admin_role_read` screen |
| `admin_role_update` | `admin_role_read` |
| `admin_resource_catalog` | `admin_resource_catalog` screen |
| `settings` | `settings` screen |
| `update_settings` | `settings` |
| `signing_list` | `signing_list` screen |
| `signing_stage` | `signing_list` |
| `signing_read` | `signing_read` screen |
| `signing_activate` | `signing_read` |
| `signing_retire` | `signing_read` |
| `admin_customer_list` | `admin_customer_list` screen |
| `admin_customer_create` | `admin_customer_list` |
| `customer_invite` | `admin_customer_list` |
| `admin_customer_read` | `admin_customer_read` screen |
| `admin_customer_update` | `admin_customer_read` |
| `customer_activation_resend` | `admin_customer_read` |
| `admin_assignment_preview` | `admin_assignment_preview` screen |
| `admin_customer_reactivate` | `admin_customer_read` |
| `admin_role_users_list` | `admin_role_users_list` screen |
| `admin_role_users_add` | `admin_role_users_list` |
| `admin_role_users_remove` | `admin_role_users_list` |
| `admin_customer_revoke_sessions` | `admin_customer_read` |
| `admin_customer_suspend` | `admin_customer_read` |
| `admin_profile` | `admin_profile` screen |
| `admin_update_profile` | `admin_profile` |
| `administrator_view` | `administrator_view` screen |
| `admin_logout` | Account navigation → Sign out (native) |
| `admin_password` | `admin_profile` |
| `admin_session` | `admin_session` screen |
| `admin_sessions` | `admin_sessions` screen |
| `admin_revoke` | `admin_sessions` |
