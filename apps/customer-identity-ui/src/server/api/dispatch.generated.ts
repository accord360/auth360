// Generated typed operation dispatch. Only enumerated customer operations are callable.
import { api, ApiError } from "./client.server";
import type { Config } from "../config/config.server";
export function dispatch(
  config: Config,
  token: string | undefined,
  operation: string,
  params: Record<string, string>,
  body?: unknown,
  query: Record<string, string> = {},
  headers: Record<string, string> = {},
) {
  const client = api(config, token, headers);
  switch (operation) {
    case "administrator_list":
      return client.GET("/v1/admin/administrators", {
        params: { path: params, query },
        body,
      } as never);
    case "administrator_invite":
      return client.POST("/v1/admin/administrators/invitations", {
        params: { path: params, query },
        body,
      } as never);
    case "administrator_read":
      return client.GET("/v1/admin/administrators/{administrator_id}", {
        params: { path: params, query },
        body,
      } as never);
    case "administrator_grants":
      return client.GET("/v1/admin/administrators/{administrator_id}/grants", {
        params: { path: params, query },
        body,
      } as never);
    case "administrator_remove_grant":
      return client.DELETE("/v1/admin/administrators/{administrator_id}/grants/{grant_id}", {
        params: { path: params, query },
        body,
      } as never);
    case "administrator_set_grant":
      return client.PUT("/v1/admin/administrators/{administrator_id}/grants/{grant_id}", {
        params: { path: params, query },
        body,
      } as never);
    case "administrator_reactivate":
      return client.POST("/v1/admin/administrators/{administrator_id}/reactivate", {
        params: { path: params, query },
        body,
      } as never);
    case "administrator_suspend":
      return client.POST("/v1/admin/administrators/{administrator_id}/suspend", {
        params: { path: params, query },
        body,
      } as never);
    case "administrator_accept_invitation":
      return client.POST("/v1/admin/auth/invitations/accept", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_login":
      return client.POST("/v1/admin/auth/login", {
        params: { path: params, query },
        body,
      } as never);
    case "administrator_recovery":
      return client.POST("/v1/admin/auth/recovery", {
        params: { path: params, query },
        body,
      } as never);
    case "administrator_complete_recovery":
      return client.POST("/v1/admin/auth/recovery/complete", {
        params: { path: params, query },
        body,
      } as never);
    case "list":
      return client.GET("/v1/admin/identity-directories", {
        params: { path: params, query },
        body,
      } as never);
    case "create":
      return client.POST("/v1/admin/identity-directories", {
        params: { path: params, query },
        body,
      } as never);
    case "read":
      return client.GET("/v1/admin/identity-directories/{identity_directory_id}", {
        params: { path: params, query },
        body,
      } as never);
    case "update":
      return client.PATCH("/v1/admin/identity-directories/{identity_directory_id}", {
        params: { path: params, query },
        body,
      } as never);
    case "delegation_audit_history":
      return client.GET("/v1/admin/identity-directories/{identity_directory_id}/access-history", {
        params: { path: params, query },
        body,
      } as never);
    case "agent_options":
      return client.GET("/v1/admin/identity-directories/{identity_directory_id}/agent-options", {
        params: { path: params, query },
        body,
      } as never);
    case "agent_list":
      return client.GET("/v1/admin/identity-directories/{identity_directory_id}/agents", {
        params: { path: params, query },
        body,
      } as never);
    case "agent_create":
      return client.POST("/v1/admin/identity-directories/{identity_directory_id}/agents", {
        params: { path: params, query },
        body,
      } as never);
    case "agent_provision":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/agents/provision",
        { params: { path: params, query }, body } as never,
      );
    case "agent_delete":
      return client.DELETE(
        "/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}",
        { params: { path: params, query }, body } as never,
      );
    case "agent_read":
      return client.GET(
        "/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}",
        { params: { path: params, query }, body } as never,
      );
    case "agent_update":
      return client.PATCH(
        "/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}",
        { params: { path: params, query }, body } as never,
      );
    case "agent_binding_list":
      return client.GET(
        "/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}/bindings",
        { params: { path: params, query }, body } as never,
      );
    case "agent_binding_create":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}/bindings",
        { params: { path: params, query }, body } as never,
      );
    case "agent_binding_remove":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}/bindings/{connector_id}/remove",
        { params: { path: params, query }, body } as never,
      );
    case "agent_deletion_preview":
      return client.GET(
        "/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}/deletion-preview",
        { params: { path: params, query }, body } as never,
      );
    case "agent_disable":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}/disable",
        { params: { path: params, query }, body } as never,
      );
    case "audit_events":
      return client.GET("/v1/admin/identity-directories/{identity_directory_id}/audit-events", {
        params: { path: params, query },
        body,
      } as never);
    case "authentication_methods":
      return client.GET(
        "/v1/admin/identity-directories/{identity_directory_id}/authentication-methods",
        { params: { path: params, query }, body } as never,
      );
    case "admin_client_list":
      return client.GET("/v1/admin/identity-directories/{identity_directory_id}/clients", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_client_create":
      return client.POST("/v1/admin/identity-directories/{identity_directory_id}/clients", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_assignment_groups_list":
      return client.GET(
        "/v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/groups",
        { params: { path: params, query }, body } as never,
      );
    case "admin_assignment_groups_add":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/groups",
        { params: { path: params, query }, body } as never,
      );
    case "admin_assignment_groups_remove":
      return client.DELETE(
        "/v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/groups/{id}",
        { params: { path: params, query }, body } as never,
      );
    case "admin_client_secret":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/secret",
        { params: { path: params, query }, body } as never,
      );
    case "admin_assignment_users_list":
      return client.GET(
        "/v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/users",
        { params: { path: params, query }, body } as never,
      );
    case "admin_assignment_users_add":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/users",
        { params: { path: params, query }, body } as never,
      );
    case "admin_assignment_users_remove":
      return client.DELETE(
        "/v1/admin/identity-directories/{identity_directory_id}/clients/{client_id}/users/{id}",
        { params: { path: params, query }, body } as never,
      );
    case "admin_client_retire":
      return client.DELETE("/v1/admin/identity-directories/{identity_directory_id}/clients/{id}", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_client_read":
      return client.GET("/v1/admin/identity-directories/{identity_directory_id}/clients/{id}", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_client_update":
      return client.PATCH("/v1/admin/identity-directories/{identity_directory_id}/clients/{id}", {
        params: { path: params, query },
        body,
      } as never);
    case "connector_list":
      return client.GET("/v1/admin/identity-directories/{identity_directory_id}/connectors", {
        params: { path: params, query },
        body,
      } as never);
    case "connector_create":
      return client.POST("/v1/admin/identity-directories/{identity_directory_id}/connectors", {
        params: { path: params, query },
        body,
      } as never);
    case "connector_delete":
      return client.DELETE(
        "/v1/admin/identity-directories/{identity_directory_id}/connectors/{connector_id}",
        { params: { path: params, query }, body } as never,
      );
    case "connector_read":
      return client.GET(
        "/v1/admin/identity-directories/{identity_directory_id}/connectors/{connector_id}",
        { params: { path: params, query }, body } as never,
      );
    case "connector_update":
      return client.PATCH(
        "/v1/admin/identity-directories/{identity_directory_id}/connectors/{connector_id}",
        { params: { path: params, query }, body } as never,
      );
    case "connector_deletion_preview":
      return client.GET(
        "/v1/admin/identity-directories/{identity_directory_id}/connectors/{connector_id}/deletion-preview",
        { params: { path: params, query }, body } as never,
      );
    case "connector_disable":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/connectors/{connector_id}/disable",
        { params: { path: params, query }, body } as never,
      );
    case "disable":
      return client.POST("/v1/admin/identity-directories/{identity_directory_id}/disable", {
        params: { path: params, query },
        body,
      } as never);
    case "enable":
      return client.POST("/v1/admin/identity-directories/{identity_directory_id}/enable", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_group_list":
      return client.GET("/v1/admin/identity-directories/{identity_directory_id}/groups", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_group_create":
      return client.POST("/v1/admin/identity-directories/{identity_directory_id}/groups", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_group_members":
      return client.GET(
        "/v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/members",
        { params: { path: params, query }, body } as never,
      );
    case "admin_group_add_member":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/members",
        { params: { path: params, query }, body } as never,
      );
    case "admin_group_remove_member":
      return client.DELETE(
        "/v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/members/{id}",
        { params: { path: params, query }, body } as never,
      );
    case "admin_role_groups_list":
      return client.GET(
        "/v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/roles",
        { params: { path: params, query }, body } as never,
      );
    case "admin_role_groups_add":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/roles",
        { params: { path: params, query }, body } as never,
      );
    case "admin_role_groups_remove":
      return client.DELETE(
        "/v1/admin/identity-directories/{identity_directory_id}/groups/{group_id}/roles/{id}",
        { params: { path: params, query }, body } as never,
      );
    case "admin_group_retire":
      return client.DELETE("/v1/admin/identity-directories/{identity_directory_id}/groups/{id}", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_group_read":
      return client.GET("/v1/admin/identity-directories/{identity_directory_id}/groups/{id}", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_group_update":
      return client.PATCH("/v1/admin/identity-directories/{identity_directory_id}/groups/{id}", {
        params: { path: params, query },
        body,
      } as never);
    case "provider_list":
      return client.GET(
        "/v1/admin/identity-directories/{identity_directory_id}/identity-providers",
        { params: { path: params, query }, body } as never,
      );
    case "provider_create":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/identity-providers",
        { params: { path: params, query }, body } as never,
      );
    case "provider_retire":
      return client.DELETE(
        "/v1/admin/identity-directories/{identity_directory_id}/identity-providers/{provider_id}",
        { params: { path: params, query }, body } as never,
      );
    case "provider_read":
      return client.GET(
        "/v1/admin/identity-directories/{identity_directory_id}/identity-providers/{provider_id}",
        { params: { path: params, query }, body } as never,
      );
    case "provider_update":
      return client.PATCH(
        "/v1/admin/identity-directories/{identity_directory_id}/identity-providers/{provider_id}",
        { params: { path: params, query }, body } as never,
      );
    case "provider_secret":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/identity-providers/{provider_id}/secret",
        { params: { path: params, query }, body } as never,
      );
    case "organization_admin_list":
      return client.GET("/v1/admin/identity-directories/{identity_directory_id}/organizations", {
        params: { path: params, query },
        body,
      } as never);
    case "organization_admin_create":
      return client.POST("/v1/admin/identity-directories/{identity_directory_id}/organizations", {
        params: { path: params, query },
        body,
      } as never);
    case "organization_admin_read":
      return client.GET(
        "/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}",
        { params: { path: params, query }, body } as never,
      );
    case "organization_admin_update":
      return client.PATCH(
        "/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}",
        { params: { path: params, query }, body } as never,
      );
    case "organization_admin_disable":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/disable",
        { params: { path: params, query }, body } as never,
      );
    case "organization_admin_enable":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/enable",
        { params: { path: params, query }, body } as never,
      );
    case "organization_admin_invitations":
      return client.GET(
        "/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations",
        { params: { path: params, query }, body } as never,
      );
    case "organization_admin_invite":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations",
        { params: { path: params, query }, body } as never,
      );
    case "organization_admin_resend":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations/{invitation_id}/resend",
        { params: { path: params, query }, body } as never,
      );
    case "organization_admin_members":
      return client.GET(
        "/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/members",
        { params: { path: params, query }, body } as never,
      );
    case "organization_admin_remove_member":
      return client.DELETE(
        "/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/members/{user_id}",
        { params: { path: params, query }, body } as never,
      );
    case "organization_admin_update_member":
      return client.PATCH(
        "/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/members/{user_id}",
        { params: { path: params, query }, body } as never,
      );
    case "organization_admin_transfer":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/organizations/{organization_id}/transfer-ownership",
        { params: { path: params, query }, body } as never,
      );
    case "passkey_policy_apply":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/passkey-policy/apply",
        { params: { path: params, query }, body } as never,
      );
    case "passkey_policy_preview":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/passkey-policy/preview",
        { params: { path: params, query }, body } as never,
      );
    case "admin_resource_list":
      return client.GET("/v1/admin/identity-directories/{identity_directory_id}/resource-servers", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_resource_create":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/resource-servers",
        { params: { path: params, query }, body } as never,
      );
    case "admin_resource_retire":
      return client.DELETE(
        "/v1/admin/identity-directories/{identity_directory_id}/resource-servers/{id}",
        { params: { path: params, query }, body } as never,
      );
    case "admin_resource_read":
      return client.GET(
        "/v1/admin/identity-directories/{identity_directory_id}/resource-servers/{id}",
        { params: { path: params, query }, body } as never,
      );
    case "admin_resource_update":
      return client.PATCH(
        "/v1/admin/identity-directories/{identity_directory_id}/resource-servers/{id}",
        { params: { path: params, query }, body } as never,
      );
    case "admin_resource_list_scopes":
      return client.GET(
        "/v1/admin/identity-directories/{identity_directory_id}/resource-servers/{resource_server_id}/scopes",
        { params: { path: params, query }, body } as never,
      );
    case "admin_resource_create_scope":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/resource-servers/{resource_server_id}/scopes",
        { params: { path: params, query }, body } as never,
      );
    case "admin_resource_retire_scope":
      return client.DELETE(
        "/v1/admin/identity-directories/{identity_directory_id}/resource-servers/{resource_server_id}/scopes/{id}",
        { params: { path: params, query }, body } as never,
      );
    case "admin_resource_update_scope":
      return client.PATCH(
        "/v1/admin/identity-directories/{identity_directory_id}/resource-servers/{resource_server_id}/scopes/{scope_id}",
        { params: { path: params, query }, body } as never,
      );
    case "retire":
      return client.POST("/v1/admin/identity-directories/{identity_directory_id}/retire", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_role_list":
      return client.GET("/v1/admin/identity-directories/{identity_directory_id}/roles", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_role_create":
      return client.POST("/v1/admin/identity-directories/{identity_directory_id}/roles", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_role_retire":
      return client.DELETE("/v1/admin/identity-directories/{identity_directory_id}/roles/{id}", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_role_read":
      return client.GET("/v1/admin/identity-directories/{identity_directory_id}/roles/{id}", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_role_update":
      return client.PATCH("/v1/admin/identity-directories/{identity_directory_id}/roles/{id}", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_resource_catalog":
      return client.GET("/v1/admin/identity-directories/{identity_directory_id}/scope-catalog", {
        params: { path: params, query },
        body,
      } as never);
    case "settings":
      return client.GET("/v1/admin/identity-directories/{identity_directory_id}/settings", {
        params: { path: params, query },
        body,
      } as never);
    case "update_settings":
      return client.PUT("/v1/admin/identity-directories/{identity_directory_id}/settings", {
        params: { path: params, query },
        body,
      } as never);
    case "signing_list":
      return client.GET("/v1/admin/identity-directories/{identity_directory_id}/signing-keys", {
        params: { path: params, query },
        body,
      } as never);
    case "signing_stage":
      return client.POST("/v1/admin/identity-directories/{identity_directory_id}/signing-keys", {
        params: { path: params, query },
        body,
      } as never);
    case "signing_read":
      return client.GET(
        "/v1/admin/identity-directories/{identity_directory_id}/signing-keys/{key_id}",
        { params: { path: params, query }, body } as never,
      );
    case "signing_activate":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/signing-keys/{key_id}/activate",
        { params: { path: params, query }, body } as never,
      );
    case "signing_retire":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/signing-keys/{key_id}/retire",
        { params: { path: params, query }, body } as never,
      );
    case "admin_customer_list":
      return client.GET("/v1/admin/identity-directories/{identity_directory_id}/users", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_customer_create":
      return client.POST("/v1/admin/identity-directories/{identity_directory_id}/users", {
        params: { path: params, query },
        body,
      } as never);
    case "customer_invite":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/users/invitations",
        { params: { path: params, query }, body } as never,
      );
    case "admin_customer_read":
      return client.GET("/v1/admin/identity-directories/{identity_directory_id}/users/{id}", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_customer_update":
      return client.PATCH("/v1/admin/identity-directories/{identity_directory_id}/users/{id}", {
        params: { path: params, query },
        body,
      } as never);
    case "customer_activation_resend":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/activation/resend",
        { params: { path: params, query }, body } as never,
      );
    case "admin_assignment_preview":
      return client.GET(
        "/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/effective-authority",
        { params: { path: params, query }, body } as never,
      );
    case "admin_customer_reactivate":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/reactivate",
        { params: { path: params, query }, body } as never,
      );
    case "admin_role_users_list":
      return client.GET(
        "/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/roles",
        { params: { path: params, query }, body } as never,
      );
    case "admin_role_users_add":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/roles",
        { params: { path: params, query }, body } as never,
      );
    case "admin_role_users_remove":
      return client.DELETE(
        "/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/roles/{id}",
        { params: { path: params, query }, body } as never,
      );
    case "admin_customer_revoke_sessions":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/sessions/revoke",
        { params: { path: params, query }, body } as never,
      );
    case "admin_customer_suspend":
      return client.POST(
        "/v1/admin/identity-directories/{identity_directory_id}/users/{user_id}/suspend",
        { params: { path: params, query }, body } as never,
      );
    case "admin_profile":
      return client.GET("/v1/admin/me", { params: { path: params, query }, body } as never);
    case "admin_update_profile":
      return client.PATCH("/v1/admin/me", { params: { path: params, query }, body } as never);
    case "administrator_view":
      return client.GET("/v1/admin/me/authorization", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_logout":
      return client.POST("/v1/admin/me/logout", { params: { path: params, query }, body } as never);
    case "admin_password":
      return client.POST("/v1/admin/me/password", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_session":
      return client.GET("/v1/admin/me/session", { params: { path: params, query }, body } as never);
    case "admin_sessions":
      return client.GET("/v1/admin/me/sessions", {
        params: { path: params, query },
        body,
      } as never);
    case "admin_revoke":
      return client.DELETE("/v1/admin/me/sessions/{session_id}", {
        params: { path: params, query },
        body,
      } as never);
    case "agent_action_execute_retired":
      return client.POST("/v1/identity-directories/{identity_directory_id}/agent-actions/execute", {
        params: { path: params, query },
        body,
      } as never);
    case "customer_activation":
      return client.POST("/v1/identity-directories/{identity_directory_id}/auth/activation", {
        params: { path: params, query },
        body,
      } as never);
    case "external_start":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/auth/external/{provider_id}/start",
        { params: { path: params, query }, body } as never,
      );
    case "customer_accept_invitation":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/auth/invitations/accept",
        { params: { path: params, query }, body } as never,
      );
    case "customer_login":
      return client.POST("/v1/identity-directories/{identity_directory_id}/auth/login", {
        params: { path: params, query },
        body,
      } as never);
    case "authentication_options":
      return client.GET("/v1/identity-directories/{identity_directory_id}/auth/options", {
        params: { path: params, query },
        body,
      } as never);
    case "passkey_invitation_verify":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/auth/passkeys/invitation/verify",
        { params: { path: params, query }, body } as never,
      );
    case "passkey_login_begin":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/auth/passkeys/login/begin",
        { params: { path: params, query }, body } as never,
      );
    case "passkey_login_finish":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/auth/passkeys/login/finish",
        { params: { path: params, query }, body } as never,
      );
    case "passkey_recovery":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/auth/passkeys/recovery",
        { params: { path: params, query }, body } as never,
      );
    case "passkey_recovery_verify":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/auth/passkeys/recovery/verify",
        { params: { path: params, query }, body } as never,
      );
    case "passkey_registration_begin":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/auth/passkeys/registration/begin",
        { params: { path: params, query }, body } as never,
      );
    case "passkey_registration_confirm":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/auth/passkeys/registration/confirm",
        { params: { path: params, query }, body } as never,
      );
    case "passkey_registration_finish":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/auth/passkeys/registration/finish",
        { params: { path: params, query }, body } as never,
      );
    case "passkey_signup":
      return client.POST("/v1/identity-directories/{identity_directory_id}/auth/passkeys/signup", {
        params: { path: params, query },
        body,
      } as never);
    case "passkey_signup_verify":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/auth/passkeys/signup/verify",
        { params: { path: params, query }, body } as never,
      );
    case "customer_recovery_start":
      return client.POST("/v1/identity-directories/{identity_directory_id}/auth/recovery", {
        params: { path: params, query },
        body,
      } as never);
    case "customer_recovery_complete":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/auth/recovery/complete",
        { params: { path: params, query }, body } as never,
      );
    case "customer_signup":
      return client.POST("/v1/identity-directories/{identity_directory_id}/auth/signup", {
        params: { path: params, query },
        body,
      } as never);
    case "customer_verification":
      return client.POST("/v1/identity-directories/{identity_directory_id}/auth/verification", {
        params: { path: params, query },
        body,
      } as never);
    case "customer_verification_resend":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/auth/verification/resend",
        { params: { path: params, query }, body } as never,
      );
    case "connection_callback":
      return client.GET(
        "/v1/identity-directories/{identity_directory_id}/connections/{connector_id}/callback",
        { params: { path: params, query }, body } as never,
      );
    case "connection_start":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/connections/{connector_id}/start",
        { params: { path: params, query }, body } as never,
      );
    case "interaction_read":
      return client.GET(
        "/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}",
        { params: { path: params, query }, body } as never,
      );
    case "interaction_authenticate":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}/authenticate",
        { params: { path: params, query }, body } as never,
      );
    case "interaction_authentication":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}/authentication",
        { params: { path: params, query }, body } as never,
      );
    case "interaction_consent":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/interactions/{interaction_id}/consent",
        { params: { path: params, query }, body } as never,
      );
    case "customer_profile":
      return client.GET("/v1/identity-directories/{identity_directory_id}/me", {
        params: { path: params, query },
        body,
      } as never);
    case "customer_update_profile":
      return client.PATCH("/v1/identity-directories/{identity_directory_id}/me", {
        params: { path: params, query },
        body,
      } as never);
    case "delegation_history":
      return client.GET("/v1/identity-directories/{identity_directory_id}/me/access-history", {
        params: { path: params, query },
        body,
      } as never);
    case "agent_access_list":
      return client.GET("/v1/identity-directories/{identity_directory_id}/me/agent-grants", {
        params: { path: params, query },
        body,
      } as never);
    case "agent_access_read":
      return client.GET(
        "/v1/identity-directories/{identity_directory_id}/me/agent-grants/{grant_id}",
        { params: { path: params, query }, body } as never,
      );
    case "agent_access_revoke":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/me/agent-grants/{grant_id}/revoke",
        { params: { path: params, query }, body } as never,
      );
    case "connection_options":
      return client.GET(
        "/v1/identity-directories/{identity_directory_id}/me/available-connectors",
        { params: { path: params, query }, body } as never,
      );
    case "connection_list":
      return client.GET("/v1/identity-directories/{identity_directory_id}/me/connections", {
        params: { path: params, query },
        body,
      } as never);
    case "connection_read":
      return client.GET(
        "/v1/identity-directories/{identity_directory_id}/me/connections/{connection_id}",
        { params: { path: params, query }, body } as never,
      );
    case "connection_disconnect":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/me/connections/{connection_id}/disconnect",
        { params: { path: params, query }, body } as never,
      );
    case "external_links":
      return client.GET("/v1/identity-directories/{identity_directory_id}/me/linked-identities", {
        params: { path: params, query },
        body,
      } as never);
    case "external_unlink":
      return client.DELETE(
        "/v1/identity-directories/{identity_directory_id}/me/linked-identities/{link_id}",
        { params: { path: params, query }, body } as never,
      );
    case "external_link_start":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/me/linked-identities/{provider_id}/start",
        { params: { path: params, query }, body } as never,
      );
    case "customer_logout":
      return client.POST("/v1/identity-directories/{identity_directory_id}/me/logout", {
        params: { path: params, query },
        body,
      } as never);
    case "passkey_inventory":
      return client.GET("/v1/identity-directories/{identity_directory_id}/me/passkeys", {
        params: { path: params, query },
        body,
      } as never);
    case "passkey_management_begin":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/me/passkeys/actions/begin",
        { params: { path: params, query }, body } as never,
      );
    case "passkey_management_finish":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/me/passkeys/actions/finish",
        { params: { path: params, query }, body } as never,
      );
    case "passkey_external_enrollment":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/me/passkeys/enroll/external/{provider_id}/start",
        { params: { path: params, query }, body } as never,
      );
    case "passkey_password_enrollment":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/me/passkeys/enroll/password",
        { params: { path: params, query }, body } as never,
      );
    case "customer_password":
      return client.POST("/v1/identity-directories/{identity_directory_id}/me/password", {
        params: { path: params, query },
        body,
      } as never);
    case "external_enroll_password":
      return client.POST("/v1/identity-directories/{identity_directory_id}/me/password/enroll", {
        params: { path: params, query },
        body,
      } as never);
    case "customer_security":
      return client.GET("/v1/identity-directories/{identity_directory_id}/me/security", {
        params: { path: params, query },
        body,
      } as never);
    case "customer_session":
      return client.GET("/v1/identity-directories/{identity_directory_id}/me/session", {
        params: { path: params, query },
        body,
      } as never);
    case "customer_sessions":
      return client.GET("/v1/identity-directories/{identity_directory_id}/me/sessions", {
        params: { path: params, query },
        body,
      } as never);
    case "customer_revoke":
      return client.DELETE(
        "/v1/identity-directories/{identity_directory_id}/me/sessions/{session_id}",
        { params: { path: params, query }, body } as never,
      );
    case "organization_customer_list":
      return client.GET("/v1/identity-directories/{identity_directory_id}/organizations", {
        params: { path: params, query },
        body,
      } as never);
    case "organization_customer_create":
      return client.POST("/v1/identity-directories/{identity_directory_id}/organizations", {
        params: { path: params, query },
        body,
      } as never);
    case "organization_accept_invitation":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/organizations/invitations/accept",
        { params: { path: params, query }, body } as never,
      );
    case "organization_customer_read":
      return client.GET(
        "/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}",
        { params: { path: params, query }, body } as never,
      );
    case "organization_customer_update":
      return client.PATCH(
        "/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}",
        { params: { path: params, query }, body } as never,
      );
    case "organization_customer_disable":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/disable",
        { params: { path: params, query }, body } as never,
      );
    case "organization_customer_enable":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/enable",
        { params: { path: params, query }, body } as never,
      );
    case "organization_customer_invitations":
      return client.GET(
        "/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations",
        { params: { path: params, query }, body } as never,
      );
    case "organization_customer_invite":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations",
        { params: { path: params, query }, body } as never,
      );
    case "organization_customer_resend":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/invitations/{invitation_id}/resend",
        { params: { path: params, query }, body } as never,
      );
    case "organization_role":
      return client.GET(
        "/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/me",
        { params: { path: params, query }, body } as never,
      );
    case "organization_customer_members":
      return client.GET(
        "/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/members",
        { params: { path: params, query }, body } as never,
      );
    case "organization_customer_remove_member":
      return client.DELETE(
        "/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/members/{user_id}",
        { params: { path: params, query }, body } as never,
      );
    case "organization_customer_update_member":
      return client.PATCH(
        "/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/members/{user_id}",
        { params: { path: params, query }, body } as never,
      );
    case "organization_customer_transfer":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/organizations/{organization_id}/transfer-ownership",
        { params: { path: params, query }, body } as never,
      );
    case "provider_authorization_access_token":
      return client.POST(
        "/v1/identity-directories/{identity_directory_id}/provider-authorizations/{authorization_id}/access-token",
        { params: { path: params, query }, body } as never,
      );
    default:
      throw new ApiError(404);
  }
}
