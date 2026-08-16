use dioxus::prelude::*;
use shared::{
    AccountContext, AccountSignupSubmission, AccountSignupVerification, AddRedirectUriRequest,
    AddWorkspaceGroupMemberRequest, AuditEventQuery, AuditEventRecord, AuthorizationServerMetadata,
    CapabilityManifest, ClientAccessEntry, ClientAllowedScope, ClientCredentialMetadata,
    ClientGroupAssignmentSummary, ClientUserAssignmentSummary, CollectionQuery,
    CreateClientGroupAssignmentRequest, CreateClientSecretRequest,
    CreateClientUserAssignmentRequest, CreateCustomRoleRequest, CreateOAuthClientRequest,
    CreateRealmRequest, CreateResourceServerRequest, CreateResourceSetRequest, CreateScopeRequest,
    CreateSigningKeyRequest, CreateWorkspaceGroupRequest, CreateWorkspaceInvitationRequest,
    CreatedClientSecret, JwkSet, ManagementAccessGrantSummary, ManagementRoleSummary, OAuthClient,
    Page, PutManagementAccessGrantRequest, Realm, RedirectUri, ResendAccountSignupRequest,
    ResolvedResourceSet, ResourceServer, ResourceSetSummary, Scope, SelectWorkspaceRequest,
    SigningKeyMetadata, StartAccountSignupRequest, UpdateClientUserAssignmentRequest,
    UpdateManagementAccessGrantRequest, UpdateOAuthClientRequest, UpdateRealmRequest,
    UpdateResourceServerRequest, UpdateWorkspaceUserRequest, VerifyAccountSignupRequest,
    WorkspaceGroupDetail, WorkspaceGroupRevisionRequest, WorkspaceGroupSummary,
    WorkspaceInvitationSummary, WorkspaceUserDetail, WorkspaceUserLifecycleRequest,
    WorkspaceUserSummary,
};

#[get("/health")]
pub async fn health() -> Result<String> {
    Ok("ok".into())
}

#[post("/api/public/account-signups")]
pub async fn start_account_signup(
    input: StartAccountSignupRequest,
) -> Result<AccountSignupSubmission> {
    Ok(backend::public_json("POST", "/account/signup/start", &input).await?)
}

#[post("/api/public/account-signups/resend")]
pub async fn resend_account_signup(
    input: ResendAccountSignupRequest,
) -> Result<AccountSignupSubmission> {
    Ok(backend::public_json("POST", "/account/signup/resend", &input).await?)
}

#[post("/api/public/account-signups/verify")]
pub async fn verify_account_signup(
    input: VerifyAccountSignupRequest,
) -> Result<AccountSignupVerification> {
    let verified: AccountSignupVerification =
        backend::public_json("POST", "/account/signup/verify", &input).await?;
    if let (Some(handle), Some(expires_at)) =
        (&verified.session_handle, &verified.session_expires_at)
    {
        backend::set_account_session_cookies(&handle.0, expires_at)?;
    }
    Ok(verified)
}

#[get("/api/management/realms/{realm_id}/access-grants")]
pub async fn list_realm_access_grants(
    realm_id: String,
) -> Result<Vec<ManagementAccessGrantSummary>> {
    Ok(backend::get(&format!("/v1/realms/{realm_id}/access-grants"), &[]).await?)
}

#[post("/api/management/realms/{realm_id}/access-grants")]
pub async fn create_realm_access_grant(
    realm_id: String,
    input: PutManagementAccessGrantRequest,
) -> Result<ManagementAccessGrantSummary> {
    Ok(backend::json(
        "POST",
        &format!("/v1/realms/{realm_id}/access-grants"),
        &input,
    )
    .await?)
}

#[post("/api/management/realms/{realm_id}/access-grants/{grant_id}/update")]
pub async fn update_realm_access_grant(
    realm_id: String,
    grant_id: String,
    input: UpdateManagementAccessGrantRequest,
) -> Result<()> {
    Ok(backend::empty_json(
        "PUT",
        &format!("/v1/realms/{realm_id}/access-grants/{grant_id}"),
        &input,
    )
    .await?)
}

#[post("/api/management/realms/{realm_id}/access-grants/{grant_id}/revoke")]
pub async fn revoke_realm_access_grant(realm_id: String, grant_id: String) -> Result<()> {
    Ok(backend::empty(
        "DELETE",
        &format!("/v1/realms/{realm_id}/access-grants/{grant_id}"),
    )
    .await?)
}

#[post("/api/management/realms/{realm_id}/access-grants/{grant_id}/resend")]
pub async fn resend_realm_access_invitation(realm_id: String, grant_id: String) -> Result<()> {
    Ok(backend::empty(
        "POST",
        &format!("/v1/realms/{realm_id}/access-grants/{grant_id}/resend"),
    )
    .await?)
}

#[get("/api/management/realms/{realm_id}/clients/{client_id}/access-grants")]
pub async fn list_client_access_grants(
    realm_id: String,
    client_id: String,
) -> Result<Vec<ManagementAccessGrantSummary>> {
    Ok(backend::get(
        &format!("/v1/realms/{realm_id}/clients/{client_id}/access-grants"),
        &[],
    )
    .await?)
}

#[post("/api/management/realms/{realm_id}/clients/{client_id}/access-grants")]
pub async fn create_client_access_grant(
    realm_id: String,
    client_id: String,
    input: PutManagementAccessGrantRequest,
) -> Result<ManagementAccessGrantSummary> {
    Ok(backend::json(
        "POST",
        &format!("/v1/realms/{realm_id}/clients/{client_id}/access-grants"),
        &input,
    )
    .await?)
}

#[post("/api/management/realms/{realm_id}/clients/{client_id}/access-grants/{grant_id}/update")]
pub async fn update_client_access_grant(
    realm_id: String,
    client_id: String,
    grant_id: String,
    input: UpdateManagementAccessGrantRequest,
) -> Result<()> {
    Ok(backend::empty_json(
        "PUT",
        &format!("/v1/realms/{realm_id}/clients/{client_id}/access-grants/{grant_id}"),
        &input,
    )
    .await?)
}

#[post("/api/management/realms/{realm_id}/clients/{client_id}/access-grants/{grant_id}/revoke")]
pub async fn revoke_client_access_grant(
    realm_id: String,
    client_id: String,
    grant_id: String,
) -> Result<()> {
    Ok(backend::empty(
        "DELETE",
        &format!("/v1/realms/{realm_id}/clients/{client_id}/access-grants/{grant_id}"),
    )
    .await?)
}

#[post("/api/management/realms/{realm_id}/clients/{client_id}/access-grants/{grant_id}/resend")]
pub async fn resend_client_access_invitation(
    realm_id: String,
    client_id: String,
    grant_id: String,
) -> Result<()> {
    Ok(backend::empty(
        "POST",
        &format!("/v1/realms/{realm_id}/clients/{client_id}/access-grants/{grant_id}/resend"),
    )
    .await?)
}

#[get("/api/management/capabilities")]
pub async fn get_capabilities() -> Result<CapabilityManifest> {
    Ok(backend::get("/v1/capabilities", &[]).await?)
}

#[get("/api/management/account-context")]
pub async fn get_account_context() -> Result<AccountContext> {
    Ok(backend::get("/v1/account-context", &[]).await?)
}

#[post("/api/management/account-context/workspace")]
pub async fn select_account_workspace(input: SelectWorkspaceRequest) -> Result<AccountContext> {
    Ok(backend::json("POST", "/v1/account-context/select-workspace", &input).await?)
}

/// The API returns Groups unpaginated for a Workspace; the console shows them all rather than
/// inventing a page boundary the API does not have.
#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct WorkspaceGroupCollection {
    pub items: Vec<WorkspaceGroupSummary>,
}

#[get("/api/management/workspaces/{workspace_id}/resource-sets")]
pub async fn list_resource_sets(workspace_id: String) -> Result<Vec<ResourceSetSummary>> {
    Ok(backend::get(&format!("/v1/workspaces/{workspace_id}/resource-sets"), &[]).await?)
}

#[post("/api/management/workspaces/{workspace_id}/resource-sets")]
pub async fn create_resource_set(
    workspace_id: String,
    input: CreateResourceSetRequest,
) -> Result<ResourceSetSummary> {
    Ok(backend::json(
        "POST",
        &format!("/v1/workspaces/{workspace_id}/resource-sets"),
        &input,
    )
    .await?)
}

/// What a set covers right now. Fetched before an assignment is submitted so the console can show
/// the resources a grant will reach rather than leaving them to be inferred.
#[get("/api/management/workspaces/{workspace_id}/resource-sets/{resource_set_id}/resolved")]
pub async fn resolve_resource_set(
    workspace_id: String,
    resource_set_id: String,
) -> Result<ResolvedResourceSet> {
    Ok(backend::get(
        &format!("/v1/workspaces/{workspace_id}/resource-sets/{resource_set_id}/resolved"),
        &[],
    )
    .await?)
}

#[get("/api/management/workspaces/{workspace_id}/roles")]
pub async fn list_management_roles(workspace_id: String) -> Result<Vec<ManagementRoleSummary>> {
    Ok(backend::get(&format!("/v1/workspaces/{workspace_id}/roles"), &[]).await?)
}

#[post("/api/management/workspaces/{workspace_id}/roles")]
pub async fn create_custom_role(
    workspace_id: String,
    input: CreateCustomRoleRequest,
) -> Result<ManagementRoleSummary> {
    Ok(backend::json(
        "POST",
        &format!("/v1/workspaces/{workspace_id}/roles"),
        &input,
    )
    .await?)
}

#[get("/api/management/workspaces/{workspace_id}/groups")]
pub async fn list_workspace_groups(workspace_id: String) -> Result<WorkspaceGroupCollection> {
    Ok(backend::get(&format!("/v1/workspaces/{workspace_id}/groups"), &[]).await?)
}

#[get("/api/management/workspaces/{workspace_id}/groups/{group_id}")]
pub async fn get_workspace_group(
    workspace_id: String,
    group_id: String,
) -> Result<WorkspaceGroupDetail> {
    Ok(backend::get(
        &format!("/v1/workspaces/{workspace_id}/groups/{group_id}"),
        &[],
    )
    .await?)
}

#[post("/api/management/workspaces/{workspace_id}/groups")]
pub async fn create_workspace_group(
    workspace_id: String,
    input: CreateWorkspaceGroupRequest,
) -> Result<WorkspaceGroupSummary> {
    Ok(backend::json(
        "POST",
        &format!("/v1/workspaces/{workspace_id}/groups"),
        &input,
    )
    .await?)
}

#[post("/api/management/workspaces/{workspace_id}/groups/{group_id}/members")]
pub async fn add_workspace_group_member(
    workspace_id: String,
    group_id: String,
    input: AddWorkspaceGroupMemberRequest,
) -> Result<WorkspaceGroupDetail> {
    Ok(backend::json(
        "POST",
        &format!("/v1/workspaces/{workspace_id}/groups/{group_id}/members"),
        &input,
    )
    .await?)
}

#[post(
    "/api/management/workspaces/{workspace_id}/groups/{group_id}/members/{workspace_user_id}/remove"
)]
pub async fn remove_workspace_group_member(
    workspace_id: String,
    group_id: String,
    workspace_user_id: String,
) -> Result<()> {
    backend::empty(
        "DELETE",
        &format!("/v1/workspaces/{workspace_id}/groups/{group_id}/members/{workspace_user_id}"),
    )
    .await?;
    Ok(())
}

#[post("/api/management/workspaces/{workspace_id}/groups/{group_id}/lifecycle")]
pub async fn change_workspace_group_lifecycle(
    workspace_id: String,
    group_id: String,
    enable: bool,
    input: WorkspaceGroupRevisionRequest,
) -> Result<WorkspaceGroupSummary> {
    let action = if enable { "enable" } else { "disable" };
    Ok(backend::json(
        "POST",
        &format!("/v1/workspaces/{workspace_id}/groups/{group_id}/{action}"),
        &input,
    )
    .await?)
}

#[get("/api/management/workspaces/{workspace_id}/clients/{client_id}/access")]
pub async fn list_client_access(
    workspace_id: String,
    client_id: String,
) -> Result<Vec<ClientAccessEntry>> {
    Ok(backend::get(
        &format!("/v1/workspaces/{workspace_id}/clients/{client_id}/access"),
        &[],
    )
    .await?)
}

#[get("/api/management/workspaces/{workspace_id}/clients/{client_id}/group-assignments")]
pub async fn list_client_group_assignments(
    workspace_id: String,
    client_id: String,
) -> Result<Vec<ClientGroupAssignmentSummary>> {
    Ok(backend::get(
        &format!("/v1/workspaces/{workspace_id}/clients/{client_id}/group-assignments"),
        &[],
    )
    .await?)
}

#[post("/api/management/workspaces/{workspace_id}/clients/{client_id}/group-assignments")]
pub async fn create_client_group_assignment(
    workspace_id: String,
    client_id: String,
    input: CreateClientGroupAssignmentRequest,
) -> Result<ClientGroupAssignmentSummary> {
    Ok(backend::json(
        "POST",
        &format!("/v1/workspaces/{workspace_id}/clients/{client_id}/group-assignments"),
        &input,
    )
    .await?)
}

#[post(
    "/api/management/workspaces/{workspace_id}/clients/{client_id}/group-assignments/{assignment_id}/revoke"
)]
pub async fn revoke_client_group_assignment(
    workspace_id: String,
    client_id: String,
    assignment_id: String,
    input: WorkspaceGroupRevisionRequest,
) -> Result<ClientGroupAssignmentSummary> {
    Ok(backend::json(
        "POST",
        &format!(
            "/v1/workspaces/{workspace_id}/clients/{client_id}/group-assignments/{assignment_id}/revoke"
        ),
        &input,
    )
    .await?)
}

#[get("/api/management/workspaces/{workspace_id}/users?:query")]
pub async fn list_workspace_users(
    workspace_id: String,
    query: CollectionQuery,
) -> Result<Page<WorkspaceUserSummary>> {
    Ok(backend::get(
        &format!("/v1/workspaces/{workspace_id}/users"),
        &backend::collection_query(&query),
    )
    .await?)
}

#[get("/api/management/workspaces/{workspace_id}/users/{workspace_user_id}")]
pub async fn get_workspace_user(
    workspace_id: String,
    workspace_user_id: String,
) -> Result<WorkspaceUserDetail> {
    Ok(backend::get(
        &format!("/v1/workspaces/{workspace_id}/users/{workspace_user_id}"),
        &[],
    )
    .await?)
}

#[post("/api/management/workspaces/{workspace_id}/users/{workspace_user_id}/update")]
pub async fn update_workspace_user(
    workspace_id: String,
    workspace_user_id: String,
    input: UpdateWorkspaceUserRequest,
) -> Result<WorkspaceUserDetail> {
    Ok(backend::json(
        "PATCH",
        &format!("/v1/workspaces/{workspace_id}/users/{workspace_user_id}"),
        &input,
    )
    .await?)
}

#[post("/api/management/workspaces/{workspace_id}/users/{workspace_user_id}/{action}")]
pub async fn change_workspace_user_lifecycle(
    workspace_id: String,
    workspace_user_id: String,
    action: String,
    input: WorkspaceUserLifecycleRequest,
) -> Result<WorkspaceUserDetail> {
    if !matches!(action.as_str(), "enable" | "disable") {
        return Err(ServerFnError::new("Unsupported Workspace User lifecycle action").into());
    }
    Ok(backend::json(
        "POST",
        &format!("/v1/workspaces/{workspace_id}/users/{workspace_user_id}/{action}"),
        &input,
    )
    .await?)
}

#[get("/api/management/workspaces/{workspace_id}/invitations")]
pub async fn list_workspace_invitations(
    workspace_id: String,
) -> Result<Page<WorkspaceInvitationSummary>> {
    Ok(backend::get(&format!("/v1/workspaces/{workspace_id}/invitations"), &[]).await?)
}

#[post("/api/management/workspaces/{workspace_id}/invitations")]
pub async fn create_workspace_invitation(
    workspace_id: String,
    input: CreateWorkspaceInvitationRequest,
) -> Result<WorkspaceInvitationSummary> {
    Ok(backend::json(
        "POST",
        &format!("/v1/workspaces/{workspace_id}/invitations"),
        &input,
    )
    .await?)
}

#[get("/api/management/workspaces/{workspace_id}/clients/{client_id}/user-assignments")]
pub async fn list_client_user_assignments(
    workspace_id: String,
    client_id: String,
) -> Result<Page<ClientUserAssignmentSummary>> {
    Ok(backend::get(
        &format!("/v1/workspaces/{workspace_id}/clients/{client_id}/user-assignments"),
        &[],
    )
    .await?)
}

#[post("/api/management/workspaces/{workspace_id}/clients/{client_id}/user-assignments")]
pub async fn create_client_user_assignment(
    workspace_id: String,
    client_id: String,
    input: CreateClientUserAssignmentRequest,
) -> Result<ClientUserAssignmentSummary> {
    Ok(backend::json(
        "POST",
        &format!("/v1/workspaces/{workspace_id}/clients/{client_id}/user-assignments"),
        &input,
    )
    .await?)
}

#[post(
    "/api/management/workspaces/{workspace_id}/clients/{client_id}/user-assignments/{assignment_id}/update"
)]
pub async fn update_client_user_assignment(
    workspace_id: String,
    client_id: String,
    assignment_id: String,
    input: UpdateClientUserAssignmentRequest,
) -> Result<ClientUserAssignmentSummary> {
    Ok(backend::json(
        "PATCH",
        &format!(
            "/v1/workspaces/{workspace_id}/clients/{client_id}/user-assignments/{assignment_id}"
        ),
        &input,
    )
    .await?)
}

#[post(
    "/api/management/workspaces/{workspace_id}/clients/{client_id}/user-assignments/{assignment_id}/revoke"
)]
pub async fn revoke_client_user_assignment(
    workspace_id: String,
    client_id: String,
    assignment_id: String,
    input: shared::RevokeClientUserAssignmentRequest,
) -> Result<ClientUserAssignmentSummary> {
    Ok(backend::json(
        "POST",
        &format!("/v1/workspaces/{workspace_id}/clients/{client_id}/user-assignments/{assignment_id}/revoke"),
        &input,
    )
    .await?)
}

#[get("/api/management/realm-issuer-base")]
pub async fn get_realm_issuer_base() -> Result<String> {
    Ok(backend::realm_issuer_base()?)
}

#[get("/api/management/realms?:query")]
pub async fn list_realms(query: CollectionQuery) -> Result<Page<Realm>> {
    Ok(backend::get("/v1/realms", &backend::collection_query(&query)).await?)
}

#[get("/api/management/realms/{realm_id}")]
pub async fn get_realm(realm_id: String) -> Result<Realm> {
    Ok(backend::get(&format!("/v1/realms/{realm_id}"), &[]).await?)
}

#[post("/api/management/realms")]
pub async fn create_realm(mut input: CreateRealmRequest) -> Result<Realm> {
    input.issuer = backend::realm_issuer(&input.slug)?;
    Ok(backend::json("POST", "/v1/realms", &input).await?)
}

#[post("/api/management/realms/{realm_id}")]
pub async fn update_realm(realm_id: String, input: UpdateRealmRequest) -> Result<Realm> {
    Ok(backend::json("PATCH", &format!("/v1/realms/{realm_id}"), &input).await?)
}

#[get("/api/management/realms/{realm_id}/clients?:query")]
pub async fn list_clients(realm_id: String, query: CollectionQuery) -> Result<Page<OAuthClient>> {
    Ok(backend::get(
        &format!("/v1/realms/{realm_id}/clients"),
        &backend::collection_query(&query),
    )
    .await?)
}

#[get("/api/management/realms/{realm_id}/clients/{client_id}")]
pub async fn get_client(realm_id: String, client_id: String) -> Result<OAuthClient> {
    Ok(backend::get(&format!("/v1/realms/{realm_id}/clients/{client_id}"), &[]).await?)
}

#[post("/api/management/realms/{realm_id}/clients")]
pub async fn create_client(
    realm_id: String,
    input: CreateOAuthClientRequest,
) -> Result<OAuthClient> {
    Ok(backend::json("POST", &format!("/v1/realms/{realm_id}/clients"), &input).await?)
}

#[post("/api/management/realms/{realm_id}/clients/{client_id}")]
pub async fn update_client(
    realm_id: String,
    client_id: String,
    input: UpdateOAuthClientRequest,
) -> Result<OAuthClient> {
    Ok(backend::json(
        "PATCH",
        &format!("/v1/realms/{realm_id}/clients/{client_id}"),
        &input,
    )
    .await?)
}

#[get("/api/management/realms/{realm_id}/clients/{client_id}/redirect-uris")]
pub async fn list_redirect_uris(realm_id: String, client_id: String) -> Result<Vec<RedirectUri>> {
    Ok(backend::get(
        &format!("/v1/realms/{realm_id}/clients/{client_id}/redirect-uris"),
        &[],
    )
    .await?)
}

#[post("/api/management/realms/{realm_id}/clients/{client_id}/redirect-uris")]
pub async fn add_redirect_uri(
    realm_id: String,
    client_id: String,
    input: AddRedirectUriRequest,
) -> Result<RedirectUri> {
    Ok(backend::json(
        "POST",
        &format!("/v1/realms/{realm_id}/clients/{client_id}/redirect-uris"),
        &input,
    )
    .await?)
}

#[post("/api/management/realms/{realm_id}/clients/{client_id}/redirect-uris/{redirect_id}/remove")]
pub async fn remove_redirect_uri(
    realm_id: String,
    client_id: String,
    redirect_id: String,
) -> Result<()> {
    Ok(backend::empty(
        "DELETE",
        &format!("/v1/realms/{realm_id}/clients/{client_id}/redirect-uris/{redirect_id}"),
    )
    .await?)
}

#[get("/api/management/realms/{realm_id}/clients/{client_id}/credentials")]
pub async fn list_client_credentials(
    realm_id: String,
    client_id: String,
) -> Result<Vec<ClientCredentialMetadata>> {
    Ok(backend::get(
        &format!("/v1/realms/{realm_id}/clients/{client_id}/credentials"),
        &[],
    )
    .await?)
}

#[post("/api/management/realms/{realm_id}/clients/{client_id}/credentials")]
pub async fn create_client_secret(
    realm_id: String,
    client_id: String,
    input: CreateClientSecretRequest,
) -> Result<CreatedClientSecret> {
    Ok(backend::json(
        "POST",
        &format!("/v1/realms/{realm_id}/clients/{client_id}/credentials"),
        &input,
    )
    .await?)
}

#[post("/api/management/realms/{realm_id}/clients/{client_id}/credentials/{credential_id}/revoke")]
pub async fn revoke_client_credential(
    realm_id: String,
    client_id: String,
    credential_id: String,
) -> Result<()> {
    Ok(backend::empty(
        "DELETE",
        &format!("/v1/realms/{realm_id}/clients/{client_id}/credentials/{credential_id}"),
    )
    .await?)
}

#[get("/api/management/realms/{realm_id}/resources?:query")]
pub async fn list_resources(
    realm_id: String,
    query: CollectionQuery,
) -> Result<Page<ResourceServer>> {
    Ok(backend::get(
        &format!("/v1/realms/{realm_id}/resource-servers"),
        &backend::collection_query(&query),
    )
    .await?)
}

#[get("/api/management/realms/{realm_id}/resources/{resource_id}")]
pub async fn get_resource(realm_id: String, resource_id: String) -> Result<ResourceServer> {
    Ok(backend::get(
        &format!("/v1/realms/{realm_id}/resource-servers/{resource_id}"),
        &[],
    )
    .await?)
}

#[post("/api/management/realms/{realm_id}/resources")]
pub async fn create_resource(
    realm_id: String,
    input: CreateResourceServerRequest,
) -> Result<ResourceServer> {
    Ok(backend::json(
        "POST",
        &format!("/v1/realms/{realm_id}/resource-servers"),
        &input,
    )
    .await?)
}

#[post("/api/management/realms/{realm_id}/resources/{resource_id}")]
pub async fn update_resource(
    realm_id: String,
    resource_id: String,
    input: UpdateResourceServerRequest,
) -> Result<ResourceServer> {
    Ok(backend::json(
        "PATCH",
        &format!("/v1/realms/{realm_id}/resource-servers/{resource_id}"),
        &input,
    )
    .await?)
}

#[get("/api/management/realms/{realm_id}/resources/{resource_id}/scopes")]
pub async fn list_scopes(realm_id: String, resource_id: String) -> Result<Vec<Scope>> {
    Ok(backend::get(
        &format!("/v1/realms/{realm_id}/resource-servers/{resource_id}/scopes"),
        &[],
    )
    .await?)
}

#[post("/api/management/realms/{realm_id}/resources/{resource_id}/scopes")]
pub async fn create_scope(
    realm_id: String,
    resource_id: String,
    input: CreateScopeRequest,
) -> Result<Scope> {
    Ok(backend::json(
        "POST",
        &format!("/v1/realms/{realm_id}/resource-servers/{resource_id}/scopes"),
        &input,
    )
    .await?)
}

#[get("/api/management/realms/{realm_id}/clients/{client_id}/allowed-scopes?:query")]
pub async fn list_allowed_scopes(
    realm_id: String,
    client_id: String,
    query: CollectionQuery,
) -> Result<Page<ClientAllowedScope>> {
    Ok(backend::get(
        &format!("/v1/realms/{realm_id}/clients/{client_id}/allowed-scopes"),
        &backend::collection_query(&query),
    )
    .await?)
}

#[post("/api/management/realms/{realm_id}/clients/{client_id}/allowed-scopes/{scope_id}")]
pub async fn allow_client_scope(
    realm_id: String,
    client_id: String,
    scope_id: String,
) -> Result<ClientAllowedScope> {
    Ok(backend::call(
        "PUT",
        &format!("/v1/realms/{realm_id}/clients/{client_id}/allowed-scopes/{scope_id}"),
    )
    .await?)
}

#[post("/api/management/realms/{realm_id}/clients/{client_id}/allowed-scopes/{scope_id}/remove")]
pub async fn remove_client_scope(
    realm_id: String,
    client_id: String,
    scope_id: String,
) -> Result<()> {
    Ok(backend::empty(
        "DELETE",
        &format!("/v1/realms/{realm_id}/clients/{client_id}/allowed-scopes/{scope_id}"),
    )
    .await?)
}

#[get("/api/management/realms/{realm_id}/signing-keys?:query")]
pub async fn list_signing_keys(
    realm_id: String,
    query: CollectionQuery,
) -> Result<Page<SigningKeyMetadata>> {
    Ok(backend::get(
        &format!("/v1/realms/{realm_id}/signing-keys"),
        &backend::collection_query(&query),
    )
    .await?)
}

#[get("/api/management/realms/{realm_id}/signing-keys/{key_id}")]
pub async fn get_signing_key(realm_id: String, key_id: String) -> Result<SigningKeyMetadata> {
    Ok(backend::get(&format!("/v1/realms/{realm_id}/signing-keys/{key_id}"), &[]).await?)
}

#[post("/api/management/realms/{realm_id}/signing-keys")]
pub async fn create_signing_key(
    realm_id: String,
    input: CreateSigningKeyRequest,
) -> Result<SigningKeyMetadata> {
    Ok(backend::json(
        "POST",
        &format!("/v1/realms/{realm_id}/signing-keys"),
        &input,
    )
    .await?)
}

#[post("/api/management/realms/{realm_id}/signing-keys/{key_id}/activate")]
pub async fn activate_signing_key(realm_id: String, key_id: String) -> Result<SigningKeyMetadata> {
    Ok(backend::call(
        "POST",
        &format!("/v1/realms/{realm_id}/signing-keys/{key_id}/activate"),
    )
    .await?)
}

#[post("/api/management/realms/{realm_id}/signing-keys/{key_id}/retire")]
pub async fn retire_signing_key(realm_id: String, key_id: String) -> Result<SigningKeyMetadata> {
    Ok(backend::call(
        "POST",
        &format!("/v1/realms/{realm_id}/signing-keys/{key_id}/retire"),
    )
    .await?)
}

#[get("/api/management/realms/{realm_slug}/metadata")]
pub async fn get_metadata(realm_slug: String) -> Result<AuthorizationServerMetadata> {
    Ok(backend::public_get(&format!(
        "/.well-known/oauth-authorization-server/realms/{realm_slug}"
    ))
    .await?)
}

#[get("/api/management/realms/{realm_slug}/jwks")]
pub async fn get_jwks(realm_slug: String) -> Result<JwkSet> {
    Ok(backend::public_get(&format!("/realms/{realm_slug}/jwks.json")).await?)
}

#[get("/api/management/realms/{realm_id}/audit-events?:query")]
pub async fn list_audit_events(
    realm_id: String,
    query: AuditEventQuery,
) -> Result<Page<AuditEventRecord>> {
    Ok(backend::get(
        &format!("/v1/realms/{realm_id}/audit-events"),
        &backend::audit_query(&query),
    )
    .await?)
}

#[get("/api/management/realms/{realm_id}/audit-events/{audit_event_id}")]
pub async fn get_audit_event(realm_id: String, audit_event_id: String) -> Result<AuditEventRecord> {
    Ok(backend::call(
        "GET",
        &format!("/v1/realms/{realm_id}/audit-events/{audit_event_id}"),
    )
    .await?)
}

#[cfg(feature = "server")]
mod backend {
    use std::{env, time::Duration};

    use dioxus::prelude::{ServerFnError, ServerFnResult};
    use serde::{Serialize, de::DeserializeOwned};
    use shared::{AuditEventQuery, CollectionQuery, ControlErrorResponse};

    #[cfg(test)]
    fn validate_configuration(
        mode: &str,
        token: String,
        base: String,
    ) -> ServerFnResult<(String, String)> {
        if mode != "development" && mode != "test" {
            return Err(fail_closed(
                "the management console requires an authenticated Account Session",
            ));
        }
        if token.len() < 32 {
            return Err(fail_closed("development bootstrap credential is invalid"));
        }
        Ok((base.trim_end_matches('/').into(), token))
    }

    /// The origin that becomes part of every new Realm's durable issuer identifier.
    ///
    /// It defaults to the management API URL, but a deployment that reaches the API
    /// over a private network (a Compose service name, a cluster-internal Service)
    /// must publish the User-facing origin instead, or every issuer it mints
    /// would name a host no relying party can resolve.
    pub fn realm_issuer_base() -> ServerFnResult<String> {
        let base = crate::auth::server::api_base()?;
        let public = env::var("AUTH360_PUBLIC_API_URL").unwrap_or(base);
        validated_issuer_base(&public)
    }

    pub fn realm_issuer(slug: &str) -> ServerFnResult<String> {
        let slug = slug.trim();
        if slug.is_empty() {
            return Err(fail_closed("Realm slug is required to derive the issuer"));
        }
        Ok(join_realm_issuer(&realm_issuer_base()?, slug))
    }

    fn join_realm_issuer(base: &str, slug: &str) -> String {
        format!("{}/realms/{}", base.trim_end_matches('/'), slug.trim())
    }

    fn validated_issuer_base(base: &str) -> ServerFnResult<String> {
        let mut parsed = reqwest::Url::parse(base)
            .map_err(|_| fail_closed("API_URL must be a valid absolute HTTP(S) URL"))?;
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(fail_closed(
                "API_URL must be an HTTP(S) origin without credentials, query, or fragment",
            ));
        }
        let path = parsed.path().trim_end_matches('/').to_string();
        parsed.set_path(&path);
        Ok(parsed.to_string().trim_end_matches('/').into())
    }

    fn fail_closed(message: &str) -> ServerFnError {
        ServerFnError::ServerError {
            message: message.into(),
            code: 503,
            details: None,
        }
    }

    fn client() -> ServerFnResult<reqwest::Client> {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(3))
            .build()
            .map_err(ServerFnError::new)
    }

    pub async fn get<T: DeserializeOwned>(
        path: &str,
        query: &[(String, String)],
    ) -> ServerFnResult<T> {
        let (base, token) = crate::auth::server::management_credential().await?;
        let request = client()?
            .get(format!("{base}{path}"))
            .bearer_auth(token)
            .query(query);
        send(request).await
    }

    pub async fn public_get<T: DeserializeOwned>(path: &str) -> ServerFnResult<T> {
        let base = crate::auth::server::api_base()?;
        send(client()?.get(format!("{}{path}", base.trim_end_matches('/')))).await
    }

    pub async fn public_json<T: DeserializeOwned>(
        method: &str,
        path: &str,
        body: &impl Serialize,
    ) -> ServerFnResult<T> {
        let base = crate::auth::server::api_base()?;
        let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(ServerFnError::new)?;
        send(
            client()?
                .request(method, format!("{}{path}", base.trim_end_matches('/')))
                .json(body),
        )
        .await
    }

    pub fn set_account_session_cookies(handle: &str, expires_at: &str) -> ServerFnResult<()> {
        let (session_cookie, csrf_cookie) =
            crate::auth::server::account_session_cookie_values(handle, expires_at)?;
        let context = dioxus::fullstack::FullstackContext::current()
            .ok_or_else(|| fail_closed("Account Session response context is unavailable"))?;
        context.add_response_header(reqwest::header::SET_COOKIE, session_cookie);
        context.add_response_header(reqwest::header::SET_COOKIE, csrf_cookie);
        Ok(())
    }

    pub async fn json<T: DeserializeOwned>(
        method: &str,
        path: &str,
        body: &impl Serialize,
    ) -> ServerFnResult<T> {
        let (base, token) = crate::auth::server::management_credential().await?;
        let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(ServerFnError::new)?;
        let request = client()?
            .request(method, format!("{base}{path}"))
            .bearer_auth(token)
            .json(body);
        send(request).await
    }

    pub async fn call<T: DeserializeOwned>(method: &str, path: &str) -> ServerFnResult<T> {
        let (base, token) = crate::auth::server::management_credential().await?;
        let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(ServerFnError::new)?;
        send(
            client()?
                .request(method, format!("{base}{path}"))
                .bearer_auth(token),
        )
        .await
    }

    pub async fn empty(method: &str, path: &str) -> ServerFnResult<()> {
        let (base, token) = crate::auth::server::management_credential().await?;
        let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(ServerFnError::new)?;
        let response = client()?
            .request(method, format!("{base}{path}"))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|_| ServerFnError::ServerError {
                message: "Auth360 management API is unavailable".into(),
                code: 502,
                details: None,
            })?;
        if response.status().is_success() {
            return Ok(());
        }
        let status = response.status();
        let error = response.json::<ControlErrorResponse>().await.ok();
        Err(upstream_error(status.as_u16(), error))
    }

    pub async fn empty_json(method: &str, path: &str, body: &impl Serialize) -> ServerFnResult<()> {
        let (base, token) = crate::auth::server::management_credential().await?;
        let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(ServerFnError::new)?;
        let response = client()?
            .request(method, format!("{base}{path}"))
            .bearer_auth(token)
            .json(body)
            .send()
            .await
            .map_err(ServerFnError::new)?;
        if response.status().is_success() {
            Ok(())
        } else {
            let status = response.status();
            let error = response.json::<ControlErrorResponse>().await.ok();
            Err(upstream_error(status.as_u16(), error))
        }
    }

    async fn send<T: DeserializeOwned>(request: reqwest::RequestBuilder) -> ServerFnResult<T> {
        let response = request
            .send()
            .await
            .map_err(|error| ServerFnError::ServerError {
                message: "Auth360 management API is unavailable".into(),
                code: 502,
                details: Some(serde_json::Value::String(error.without_url().to_string())),
            })?;
        let status = response.status();
        if status.is_success() {
            return response
                .json()
                .await
                .map_err(|_| ServerFnError::ServerError {
                    message: "Auth360 management API returned an invalid response".into(),
                    code: 502,
                    details: None,
                });
        }
        let error = response.json::<ControlErrorResponse>().await.ok();
        Err(upstream_error(status.as_u16(), error))
    }

    fn upstream_error(status: u16, error: Option<ControlErrorResponse>) -> ServerFnError {
        let message = error
            .and_then(|response| serde_json::to_string(&response.error).ok())
            .map(|encoded| format!("AUTH360_CONTROL_ERROR:{encoded}"))
            .unwrap_or_else(|| "Auth360 management API request failed".into());
        // Dioxus treats `details` as a serialized custom server-function error. These functions
        // use `ServerFnError` directly, so forwarding a ControlErrorBody here makes the browser
        // attempt to deserialize that object as ServerFnError and masks the real upstream error.
        ServerFnError::ServerError {
            message,
            code: status,
            details: None,
        }
    }

    pub fn collection_query(query: &CollectionQuery) -> Vec<(String, String)> {
        let mut values = Vec::new();
        push(&mut values, "cursor", query.cursor.as_ref());
        push_number(&mut values, "limit", query.limit);
        push(&mut values, "search", query.search.as_ref());
        push(&mut values, "status", query.status.as_ref());
        values
    }

    pub fn audit_query(query: &AuditEventQuery) -> Vec<(String, String)> {
        let mut values = Vec::new();
        push(&mut values, "cursor", query.cursor.as_ref());
        push_number(&mut values, "limit", query.limit);
        push(&mut values, "event_type", query.event_type.as_ref());
        push(&mut values, "object_type", query.object_type.as_ref());
        push(&mut values, "object_id", query.object_id.as_ref());
        push(&mut values, "outcome", query.outcome.as_ref());
        push(&mut values, "request_id", query.request_id.as_ref());
        push(&mut values, "trace_id", query.trace_id.as_ref());
        push(&mut values, "from", query.from.as_ref());
        push(&mut values, "until", query.until.as_ref());
        values
    }

    fn push(values: &mut Vec<(String, String)>, name: &str, value: Option<&String>) {
        if let Some(value) = value {
            values.push((name.into(), value.clone()));
        }
    }

    fn push_number(values: &mut Vec<(String, String)>, name: &str, value: Option<u32>) {
        if let Some(value) = value {
            values.push((name.into(), value.to_string()));
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{
            join_realm_issuer, realm_issuer, upstream_error, validate_configuration,
            validated_issuer_base,
        };
        use dioxus::prelude::ServerFnError;
        use shared::{ControlErrorBody, ControlErrorResponse};

        #[test]
        fn bootstrap_configuration_is_development_only_and_fails_closed() {
            let token = "01234567890123456789012345678901".to_string();
            assert!(
                validate_configuration("development", token.clone(), "http://api/".into()).is_ok()
            );
            assert!(validate_configuration("production", token, "http://api".into()).is_err());
            assert!(
                validate_configuration("development", "short".into(), "http://api".into()).is_err()
            );
        }

        #[test]
        fn issuer_base_is_normalized_and_rejects_unsafe_urls() {
            assert_eq!(
                validated_issuer_base("https://auth.example.com/api/").unwrap(),
                "https://auth.example.com/api"
            );
            assert!(validated_issuer_base("https://user@example.com").is_err());
            assert!(validated_issuer_base("https://auth.example.com?next=evil").is_err());
            assert!(validated_issuer_base("javascript:alert(1)").is_err());
        }

        #[test]
        fn realm_issuer_uses_configured_api_base_and_slug() {
            assert_eq!(
                join_realm_issuer("http://localhost:3001/", " finsnap-dev "),
                "http://localhost:3001/realms/finsnap-dev"
            );
            assert!(realm_issuer("  ").is_err());
        }

        #[test]
        fn a_private_api_host_never_becomes_a_public_realm_issuer() {
            // A container-internal call target is not resolvable by relying parties,
            // so a deployment publishes its User-facing origin separately.
            let internal = validated_issuer_base("http://api:3001").unwrap();
            let published = validated_issuer_base("http://localhost:3001").unwrap();
            assert_ne!(internal, published);
            assert_eq!(
                join_realm_issuer(&published, "finsnap-dev"),
                "http://localhost:3001/realms/finsnap-dev"
            );
        }

        #[test]
        fn upstream_control_errors_do_not_use_typed_error_details() {
            let error = upstream_error(
                503,
                Some(ControlErrorResponse {
                    error: ControlErrorBody {
                        code: "CONFIGURATION_ERROR".into(),
                        message: "signing backend is unavailable".into(),
                        request_id: None,
                        field_errors: Vec::new(),
                        current_revision: None,
                    },
                }),
            );
            assert_eq!(
                error,
                ServerFnError::ServerError {
                    message: "AUTH360_CONTROL_ERROR:{\"code\":\"CONFIGURATION_ERROR\",\"message\":\"signing backend is unavailable\"}".into(),
                    code: 503,
                    details: None,
                }
            );
        }
    }
}

#[cfg(all(test, feature = "server"))]
mod tests {
    use super::backend::{audit_query, collection_query};
    use shared::{AuditEventQuery, CollectionQuery};

    #[test]
    fn query_encoding_only_forwards_allowlisted_fields() {
        let query = collection_query(&CollectionQuery {
            cursor: Some("opaque".into()),
            limit: Some(20),
            search: Some("client".into()),
            status: None,
        });
        assert_eq!(query.len(), 3);

        let audit = audit_query(&AuditEventQuery {
            event_type: Some("realm.created".into()),
            ..AuditEventQuery::default()
        });
        assert_eq!(audit, vec![("event_type".into(), "realm.created".into())]);
    }
}
