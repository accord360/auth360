//! Typed BFF calls for the post-cutover management/Tenant and Realm directory surface.
//!
//! The API remains the authority for identity, Tenant selection, and Realm authorization; browser
//! code receives no session handle, credential, token, or verifier.

use dioxus::prelude::*;
use serde::{Deserialize, Serialize};
use shared::{
    LifecycleStatus, OAuthApplicationType, RealmOnboardingSummary, RealmSecurityConfig, SecretInput,
};

/// Public management-signup input. It deliberately lives in the UI boundary rather
/// than reusing any retired identity-plane wire contract.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartManagementSignup {
    pub email: String,
    pub display_name: String,
    pub tenant_name: String,
    pub password: SecretInput,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResendManagementSignup {
    pub email: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignupAccepted {
    pub accepted: bool,
}

/// Deployment navigation is configuration, not a browser authority token. The standalone Realm
/// identifier is intentionally non-secret and is required only to form the direct `/realm/*`
/// administration paths exposed by a standalone API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleDeployment {
    pub mode: String,
    pub standalone_realm_id: Option<String>,
    pub local_environment: bool,
}

/// The signed-in management User, as the console displays them. Only the fields a console may
/// show: no session handle, no revision counters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleIdentity {
    pub user_id: String,
    pub display_name: String,
    /// Primary verified email. Absent when none is verified, so the console falls back to the
    /// display name rather than presenting an unverified address as an identity.
    #[serde(default)]
    pub identifier: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantMembership {
    pub mapping_id: String,
    pub tenant_id: String,
    pub name: String,
    pub slug: String,
    pub membership_role: String,
    pub selected: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantContext {
    pub tenant_id: String,
    pub name: String,
    pub slug: String,
    pub membership_role: String,
    pub mapping_id: String,
    pub authorization_revision: i64,
    pub realms: Vec<String>,
    pub member_count: i64,
    /// Reloaded after every Tenant selection. It is display-safe evidence used to render the
    /// current route, never a client-side authorization decision.
    #[serde(default)]
    pub permissions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(feature = "server"), allow(dead_code))]
pub struct EffectiveAuthority {
    pub tenant_id: String,
    pub authorization_revision: i64,
    pub permissions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmSummary {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub issuer: String,
    pub status: String,
    #[serde(default)]
    pub config_revision: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateTenantRealm {
    pub slug: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateTenantRealm {
    pub expected_config_revision: i64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryEntry {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub status: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub revision: i64,
    #[serde(default)]
    pub member_count: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmUserEntry {
    pub id: String,
    pub realm_id: String,
    pub display_name: String,
    #[serde(default)]
    pub primary_identifier: Option<String>,
    pub status: String,
    pub revision: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRealmUser {
    pub display_name: String,
    pub email: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRealmGroup {
    pub name: String,
    pub slug: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateOnboardingClient {
    pub name: String,
    pub application_type: OAuthApplicationType,
    pub callback_uri: Option<String>,
    pub require_dpop: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingCallback {
    pub id: String,
    pub redirect_uri: String,
    pub created_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingAllowedScope {
    pub scope_id: String,
    pub name: String,
    pub resource_server_id: String,
    pub audience: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingClient {
    pub id: String,
    pub name: String,
    pub application_type: OAuthApplicationType,
    pub client_type: shared::OAuthClientType,
    pub token_endpoint_auth_method: shared::ClientAuthMethod,
    pub grant_types: Vec<String>,
    pub require_pkce: bool,
    pub require_dpop: bool,
    pub status: LifecycleStatus,
    pub config_revision: i64,
    pub callbacks: Vec<OnboardingCallback>,
    pub allowed_scopes: Vec<OnboardingAllowedScope>,
}

/// Never carries a secret — only the credential's identifier and lifecycle timestamps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingCredential {
    pub id: String,
    pub status: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateOnboardingCredential {
    pub expires_at: Option<String>,
}

/// Present only in the immediate, no-store credential response. The Realm overview never keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedOnboardingCredential {
    pub id: String,
    pub secret: SecretInput,
    pub expires_at: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(feature = "server"), allow(dead_code))]
pub struct UpdateRealmSecurity {
    pub expected_revision: i64,
    pub security: RealmSecurityConfig,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateOnboardingClient {
    pub expected_revision: i64,
    pub name: String,
    pub status: LifecycleStatus,
    pub application_type: OAuthApplicationType,
    pub client_type: shared::OAuthClientType,
    pub token_endpoint_auth_method: shared::ClientAuthMethod,
    pub grant_types: Vec<String>,
    pub require_pkce: bool,
    pub require_dpop: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddOnboardingCallback {
    pub redirect_uri: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateOnboardingResource {
    pub name: String,
    pub audience: String,
    pub require_dpop: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateOnboardingScope {
    pub name: String,
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningKeySummary {
    pub id: String,
    pub kid: String,
    pub status: String,
    pub created_at: String,
}

#[post("/api/public/management-signups")]
pub async fn start_management_signup(input: StartManagementSignup) -> Result<SignupAccepted> {
    Ok(crate::api::backend::public_json("POST", "/signup/start", &input).await?)
}

#[post("/api/public/management-signups/resend")]
pub async fn resend_management_signup(input: ResendManagementSignup) -> Result<SignupAccepted> {
    Ok(crate::api::backend::public_json("POST", "/signup/resend", &input).await?)
}

#[get("/api/console/deployment")]
pub async fn console_deployment() -> Result<ConsoleDeployment> {
    let config = crate::auth::server::access_config()?;
    Ok(ConsoleDeployment {
        mode: config.deployment_mode,
        standalone_realm_id: config.standalone_realm_id,
        local_environment: config.local_environment,
    })
}

#[get("/api/management/tenants")]
pub async fn list_tenants() -> Result<Vec<TenantMembership>> {
    Ok(crate::api::backend::get("/tenants", &[]).await?)
}

/// Who the console is acting as. The session handle stays server-side: it is read from the BFF's
/// own credential and posted to the API, never exposed to the browser.
#[get("/api/console/identity")]
pub async fn console_identity() -> Result<ConsoleIdentity> {
    let (_, session_handle) = crate::auth::server::management_credential().await?;
    Ok(crate::api::backend::json(
        "POST",
        "/session/resolve",
        &serde_json::json!({ "session_handle": session_handle }),
    )
    .await?)
}

#[post("/api/management/tenants/{tenant_id}/select")]
pub async fn select_tenant(tenant_id: String) -> Result<TenantContext> {
    let _: serde_json::Value =
        crate::api::backend::call("POST", &format!("/tenants/{tenant_id}/select")).await?;
    let mut context: TenantContext =
        crate::api::backend::get(&format!("/tenants/{tenant_id}/context"), &[]).await?;
    let authority: EffectiveAuthority =
        crate::api::backend::get(&format!("/tenants/{tenant_id}/permissions"), &[]).await?;
    context.authorization_revision = authority.authorization_revision;
    context.permissions = authority.permissions;
    Ok(context)
}

#[get("/api/management/tenants/{tenant_id}/context")]
pub async fn tenant_context(tenant_id: String) -> Result<TenantContext> {
    let mut context: TenantContext =
        crate::api::backend::get(&format!("/tenants/{tenant_id}/context"), &[]).await?;
    let authority: EffectiveAuthority =
        crate::api::backend::get(&format!("/tenants/{tenant_id}/permissions"), &[]).await?;
    context.authorization_revision = authority.authorization_revision;
    context.permissions = authority.permissions;
    Ok(context)
}

#[get("/api/management/tenants/{tenant_id}/realms")]
pub async fn list_tenant_realms(tenant_id: String) -> Result<Vec<RealmSummary>> {
    Ok(crate::api::backend::get(&format!("/tenants/{tenant_id}/realms"), &[]).await?)
}

#[post("/api/management/tenants/{tenant_id}/realms")]
pub async fn create_tenant_realm(
    tenant_id: String,
    input: CreateTenantRealm,
) -> Result<RealmSummary> {
    Ok(crate::api::backend::json("POST", &format!("/tenants/{tenant_id}/realms"), &input).await?)
}

#[get("/api/management/tenants/{tenant_id}/realms/{realm_id}")]
pub async fn get_tenant_realm(tenant_id: String, realm_id: String) -> Result<RealmSummary> {
    Ok(crate::api::backend::get(&format!("/tenants/{tenant_id}/realms/{realm_id}"), &[]).await?)
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/update")]
pub async fn update_tenant_realm(
    tenant_id: String,
    realm_id: String,
    input: UpdateTenantRealm,
) -> Result<RealmSummary> {
    Ok(crate::api::backend::json(
        "PATCH",
        &format!("/tenants/{tenant_id}/realms/{realm_id}"),
        &input,
    )
    .await?)
}

#[get("/api/management/tenants/{tenant_id}/realms/{realm_id}/onboarding")]
pub async fn tenant_realm_onboarding(
    tenant_id: String,
    realm_id: String,
) -> Result<RealmOnboardingSummary> {
    Ok(crate::api::backend::get(
        &format!("/tenants/{tenant_id}/realms/{realm_id}/onboarding"),
        &[],
    )
    .await?)
}

#[get("/api/realm/{realm_id}/onboarding")]
pub async fn standalone_realm_onboarding(realm_id: String) -> Result<RealmOnboardingSummary> {
    Ok(crate::api::backend::get(&format!("/realm/{realm_id}/onboarding"), &[]).await?)
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/oauth-clients")]
pub async fn create_onboarding_client(
    tenant_id: String,
    realm_id: String,
    input: CreateOnboardingClient,
) -> Result<OnboardingClient> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/oauth-clients"),
        &input,
    )
    .await?)
}

#[post("/api/realm/{realm_id}/oauth-clients")]
pub async fn create_standalone_onboarding_client(
    realm_id: String,
    input: CreateOnboardingClient,
) -> Result<OnboardingClient> {
    Ok(
        crate::api::backend::json("POST", &format!("/realm/{realm_id}/oauth-clients"), &input)
            .await?,
    )
}

#[post(
    "/api/management/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/credentials"
)]
pub async fn create_onboarding_credential(
    tenant_id: String,
    realm_id: String,
    client_id: String,
    input: CreateOnboardingCredential,
) -> Result<CreatedOnboardingCredential> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/credentials"),
        &input,
    )
    .await?)
}

#[post("/api/realm/{realm_id}/oauth-clients/{client_id}/credentials")]
pub async fn create_standalone_onboarding_credential(
    realm_id: String,
    client_id: String,
    input: CreateOnboardingCredential,
) -> Result<CreatedOnboardingCredential> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/realm/{realm_id}/oauth-clients/{client_id}/credentials"),
        &input,
    )
    .await?)
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/security")]
pub async fn update_onboarding_security(
    tenant_id: String,
    realm_id: String,
    input: UpdateRealmSecurity,
) -> Result<RealmSecurityConfig> {
    Ok(crate::api::backend::json(
        "PATCH",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/security"),
        &input,
    )
    .await?)
}

#[post("/api/realm/{realm_id}/security")]
pub async fn update_standalone_onboarding_security(
    realm_id: String,
    input: UpdateRealmSecurity,
) -> Result<RealmSecurityConfig> {
    Ok(crate::api::backend::json("PATCH", &format!("/realm/{realm_id}/security"), &input).await?)
}

#[get("/api/management/tenants/{tenant_id}/realms/{realm_id}/oauth-clients")]
pub async fn list_onboarding_clients(
    tenant_id: String,
    realm_id: String,
) -> Result<Vec<OnboardingClient>> {
    Ok(crate::api::backend::get(
        &format!("/tenants/{tenant_id}/realms/{realm_id}/oauth-clients"),
        &[],
    )
    .await?)
}

#[get("/api/realm/{realm_id}/oauth-clients")]
pub async fn list_standalone_onboarding_clients(realm_id: String) -> Result<Vec<OnboardingClient>> {
    Ok(crate::api::backend::get(&format!("/realm/{realm_id}/oauth-clients"), &[]).await?)
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/update")]
pub async fn update_onboarding_client(
    tenant_id: String,
    realm_id: String,
    client_id: String,
    input: UpdateOnboardingClient,
) -> Result<OnboardingClient> {
    Ok(crate::api::backend::json(
        "PATCH",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}"),
        &input,
    )
    .await?)
}

#[post("/api/realm/{realm_id}/oauth-clients/{client_id}/update")]
pub async fn update_standalone_onboarding_client(
    realm_id: String,
    client_id: String,
    input: UpdateOnboardingClient,
) -> Result<OnboardingClient> {
    Ok(crate::api::backend::json(
        "PATCH",
        &format!("/realm/{realm_id}/oauth-clients/{client_id}"),
        &input,
    )
    .await?)
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/callbacks")]
pub async fn add_onboarding_callback(
    tenant_id: String,
    realm_id: String,
    client_id: String,
    input: AddOnboardingCallback,
) -> Result<()> {
    Ok(crate::api::backend::json_no_content(
        "POST",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/redirect-uris"),
        &input,
    )
    .await?)
}

#[post("/api/realm/{realm_id}/oauth-clients/{client_id}/callbacks")]
pub async fn add_standalone_onboarding_callback(
    realm_id: String,
    client_id: String,
    input: AddOnboardingCallback,
) -> Result<()> {
    Ok(crate::api::backend::json_no_content(
        "POST",
        &format!("/realm/{realm_id}/oauth-clients/{client_id}/redirect-uris"),
        &input,
    )
    .await?)
}

#[post(
    "/api/management/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/callbacks/{redirect_uri_id}/remove"
)]
pub async fn remove_onboarding_callback(
    tenant_id: String,
    realm_id: String,
    client_id: String,
    redirect_uri_id: String,
) -> Result<OnboardingClient> {
    Ok(crate::api::backend::call(
        "DELETE",
        &format!(
            "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/redirect-uris/{redirect_uri_id}"
        ),
    )
    .await?)
}

#[post("/api/realm/{realm_id}/oauth-clients/{client_id}/callbacks/{redirect_uri_id}/remove")]
pub async fn remove_standalone_onboarding_callback(
    realm_id: String,
    client_id: String,
    redirect_uri_id: String,
) -> Result<OnboardingClient> {
    Ok(crate::api::backend::call(
        "DELETE",
        &format!("/realm/{realm_id}/oauth-clients/{client_id}/redirect-uris/{redirect_uri_id}"),
    )
    .await?)
}

#[get(
    "/api/management/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/credentials"
)]
pub async fn list_onboarding_credentials(
    tenant_id: String,
    realm_id: String,
    client_id: String,
) -> Result<Vec<OnboardingCredential>> {
    Ok(crate::api::backend::get(
        &format!("/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/credentials"),
        &[],
    )
    .await?)
}

#[get("/api/realm/{realm_id}/oauth-clients/{client_id}/credentials")]
pub async fn list_standalone_onboarding_credentials(
    realm_id: String,
    client_id: String,
) -> Result<Vec<OnboardingCredential>> {
    Ok(crate::api::backend::get(
        &format!("/realm/{realm_id}/oauth-clients/{client_id}/credentials"),
        &[],
    )
    .await?)
}

#[post(
    "/api/management/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/credentials/{credential_id}/revoke"
)]
pub async fn revoke_onboarding_credential(
    tenant_id: String,
    realm_id: String,
    client_id: String,
    credential_id: String,
) -> Result<OnboardingCredential> {
    Ok(crate::api::backend::call(
        "POST",
        &format!(
            "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/credentials/{credential_id}/revoke"
        ),
    )
    .await?)
}

#[post("/api/realm/{realm_id}/oauth-clients/{client_id}/credentials/{credential_id}/revoke")]
pub async fn revoke_standalone_onboarding_credential(
    realm_id: String,
    client_id: String,
    credential_id: String,
) -> Result<OnboardingCredential> {
    Ok(crate::api::backend::call(
        "POST",
        &format!("/realm/{realm_id}/oauth-clients/{client_id}/credentials/{credential_id}/revoke"),
    )
    .await?)
}

#[post(
    "/api/management/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/scopes/{scope_id}/grant"
)]
pub async fn allow_onboarding_scope(
    tenant_id: String,
    realm_id: String,
    client_id: String,
    scope_id: String,
) -> Result<()> {
    crate::api::backend::call_no_content(
        "POST",
        &format!(
            "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/scopes/{scope_id}"
        ),
    )
    .await?;
    Ok(())
}

#[post("/api/realm/{realm_id}/oauth-clients/{client_id}/scopes/{scope_id}/grant")]
pub async fn allow_standalone_onboarding_scope(
    realm_id: String,
    client_id: String,
    scope_id: String,
) -> Result<()> {
    crate::api::backend::call_no_content(
        "POST",
        &format!("/realm/{realm_id}/oauth-clients/{client_id}/scopes/{scope_id}"),
    )
    .await?;
    Ok(())
}

#[post(
    "/api/management/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/scopes/{scope_id}/revoke"
)]
pub async fn revoke_onboarding_scope(
    tenant_id: String,
    realm_id: String,
    client_id: String,
    scope_id: String,
) -> Result<OnboardingClient> {
    Ok(crate::api::backend::call(
        "DELETE",
        &format!(
            "/tenants/{tenant_id}/realms/{realm_id}/oauth-clients/{client_id}/scopes/{scope_id}"
        ),
    )
    .await?)
}

#[post("/api/realm/{realm_id}/oauth-clients/{client_id}/scopes/{scope_id}/revoke")]
pub async fn revoke_standalone_onboarding_scope(
    realm_id: String,
    client_id: String,
    scope_id: String,
) -> Result<OnboardingClient> {
    Ok(crate::api::backend::call(
        "DELETE",
        &format!("/realm/{realm_id}/oauth-clients/{client_id}/scopes/{scope_id}"),
    )
    .await?)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingResourceScope {
    pub id: String,
    pub name: String,
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingResource {
    pub id: String,
    pub name: String,
    pub audience: String,
    pub status: String,
    pub require_dpop: bool,
    pub config_revision: i64,
    pub scopes: Vec<OnboardingResourceScope>,
}

#[get("/api/management/tenants/{tenant_id}/realms/{realm_id}/resources")]
pub async fn list_onboarding_resources(
    tenant_id: String,
    realm_id: String,
) -> Result<Vec<OnboardingResource>> {
    Ok(crate::api::backend::get(
        &format!("/tenants/{tenant_id}/realms/{realm_id}/resources"),
        &[],
    )
    .await?)
}

#[get("/api/realm/{realm_id}/resources")]
pub async fn list_standalone_onboarding_resources(
    realm_id: String,
) -> Result<Vec<OnboardingResource>> {
    Ok(crate::api::backend::get(&format!("/realm/{realm_id}/resources"), &[]).await?)
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/resources")]
pub async fn create_onboarding_resource(
    tenant_id: String,
    realm_id: String,
    input: CreateOnboardingResource,
) -> Result<serde_json::Value> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/resources"),
        &input,
    )
    .await?)
}

#[post("/api/realm/{realm_id}/resources")]
pub async fn create_standalone_onboarding_resource(
    realm_id: String,
    input: CreateOnboardingResource,
) -> Result<serde_json::Value> {
    Ok(crate::api::backend::json("POST", &format!("/realm/{realm_id}/resources"), &input).await?)
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}/scopes")]
pub async fn create_onboarding_scope(
    tenant_id: String,
    realm_id: String,
    resource_id: String,
    input: CreateOnboardingScope,
) -> Result<serde_json::Value> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}/scopes"),
        &input,
    )
    .await?)
}

#[post("/api/realm/{realm_id}/resources/{resource_id}/scopes")]
pub async fn create_standalone_onboarding_scope(
    realm_id: String,
    resource_id: String,
    input: CreateOnboardingScope,
) -> Result<serde_json::Value> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/realm/{realm_id}/resources/{resource_id}/scopes"),
        &input,
    )
    .await?)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateOnboardingResource {
    pub expected_revision: i64,
    pub name: String,
    pub audience: String,
    pub require_dpop: bool,
    pub status: LifecycleStatus,
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}/update")]
pub async fn update_onboarding_resource(
    tenant_id: String,
    realm_id: String,
    resource_id: String,
    input: UpdateOnboardingResource,
) -> Result<OnboardingResource> {
    Ok(crate::api::backend::json(
        "PATCH",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}"),
        &input,
    )
    .await?)
}

#[post("/api/realm/{realm_id}/resources/{resource_id}/update")]
pub async fn update_standalone_onboarding_resource(
    realm_id: String,
    resource_id: String,
    input: UpdateOnboardingResource,
) -> Result<OnboardingResource> {
    Ok(crate::api::backend::json(
        "PATCH",
        &format!("/realm/{realm_id}/resources/{resource_id}"),
        &input,
    )
    .await?)
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}/delete")]
pub async fn delete_onboarding_resource(
    tenant_id: String,
    realm_id: String,
    resource_id: String,
) -> Result<()> {
    crate::api::backend::call_no_content(
        "DELETE",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}"),
    )
    .await?;
    Ok(())
}

#[post("/api/realm/{realm_id}/resources/{resource_id}/delete")]
pub async fn delete_standalone_onboarding_resource(
    realm_id: String,
    resource_id: String,
) -> Result<()> {
    crate::api::backend::call_no_content(
        "DELETE",
        &format!("/realm/{realm_id}/resources/{resource_id}"),
    )
    .await?;
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateOnboardingScope {
    pub name: String,
    pub description: String,
}

#[post(
    "/api/management/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}/scopes/{scope_id}/update"
)]
pub async fn update_onboarding_scope(
    tenant_id: String,
    realm_id: String,
    resource_id: String,
    scope_id: String,
    input: UpdateOnboardingScope,
) -> Result<OnboardingResourceScope> {
    Ok(crate::api::backend::json(
        "PATCH",
        &format!(
            "/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}/scopes/{scope_id}"
        ),
        &input,
    )
    .await?)
}

#[post("/api/realm/{realm_id}/resources/{resource_id}/scopes/{scope_id}/update")]
pub async fn update_standalone_onboarding_scope(
    realm_id: String,
    resource_id: String,
    scope_id: String,
    input: UpdateOnboardingScope,
) -> Result<OnboardingResourceScope> {
    Ok(crate::api::backend::json(
        "PATCH",
        &format!("/realm/{realm_id}/resources/{resource_id}/scopes/{scope_id}"),
        &input,
    )
    .await?)
}

#[post(
    "/api/management/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}/scopes/{scope_id}/delete"
)]
pub async fn delete_onboarding_scope(
    tenant_id: String,
    realm_id: String,
    resource_id: String,
    scope_id: String,
) -> Result<()> {
    crate::api::backend::call_no_content(
        "DELETE",
        &format!(
            "/tenants/{tenant_id}/realms/{realm_id}/resources/{resource_id}/scopes/{scope_id}"
        ),
    )
    .await?;
    Ok(())
}

#[post("/api/realm/{realm_id}/resources/{resource_id}/scopes/{scope_id}/delete")]
pub async fn delete_standalone_onboarding_scope(
    realm_id: String,
    resource_id: String,
    scope_id: String,
) -> Result<()> {
    crate::api::backend::call_no_content(
        "DELETE",
        &format!("/realm/{realm_id}/resources/{resource_id}/scopes/{scope_id}"),
    )
    .await?;
    Ok(())
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/signing-keys")]
pub async fn rotate_onboarding_signing_key(
    tenant_id: String,
    realm_id: String,
) -> Result<SigningKeySummary> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/signing-keys"),
        &serde_json::json!({}),
    )
    .await?)
}

#[post("/api/realm/{realm_id}/signing-keys")]
pub async fn rotate_standalone_onboarding_signing_key(
    realm_id: String,
) -> Result<SigningKeySummary> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/realm/{realm_id}/signing-keys"),
        &serde_json::json!({}),
    )
    .await?)
}

#[get("/api/management/tenants/{tenant_id}/groups")]
pub async fn list_tenant_groups(tenant_id: String) -> Result<Vec<DirectoryEntry>> {
    Ok(crate::api::backend::get(&format!("/tenants/{tenant_id}/groups"), &[]).await?)
}

#[get("/api/management/tenants/{tenant_id}/realms/{realm_id}/users")]
pub async fn list_realm_users(tenant_id: String, realm_id: String) -> Result<Vec<RealmUserEntry>> {
    Ok(crate::api::backend::get(
        &format!("/tenants/{tenant_id}/realms/{realm_id}/users"),
        &[],
    )
    .await?)
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/users")]
pub async fn create_realm_user(
    tenant_id: String,
    realm_id: String,
    input: CreateRealmUser,
) -> Result<RealmUserEntry> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/users"),
        &input,
    )
    .await?)
}

#[get("/api/management/tenants/{tenant_id}/realms/{realm_id}/groups")]
pub async fn list_realm_groups(tenant_id: String, realm_id: String) -> Result<Vec<DirectoryEntry>> {
    Ok(crate::api::backend::get(
        &format!("/tenants/{tenant_id}/realms/{realm_id}/groups"),
        &[],
    )
    .await?)
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/groups")]
pub async fn create_realm_group(
    tenant_id: String,
    realm_id: String,
    input: CreateRealmGroup,
) -> Result<DirectoryEntry> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/groups"),
        &input,
    )
    .await?)
}

#[get("/api/realm/{realm_id}/users")]
pub async fn list_standalone_realm_users(realm_id: String) -> Result<Vec<RealmUserEntry>> {
    Ok(crate::api::backend::get(&format!("/realm/{realm_id}/users"), &[]).await?)
}

#[post("/api/realm/{realm_id}/users")]
pub async fn create_standalone_realm_user(
    realm_id: String,
    input: CreateRealmUser,
) -> Result<RealmUserEntry> {
    Ok(crate::api::backend::json("POST", &format!("/realm/{realm_id}/users"), &input).await?)
}

#[get("/api/realm/{realm_id}/groups")]
pub async fn list_standalone_realm_groups(realm_id: String) -> Result<Vec<DirectoryEntry>> {
    Ok(crate::api::backend::get(&format!("/realm/{realm_id}/groups"), &[]).await?)
}

#[post("/api/realm/{realm_id}/groups")]
pub async fn create_standalone_realm_group(
    realm_id: String,
    input: CreateRealmGroup,
) -> Result<DirectoryEntry> {
    Ok(crate::api::backend::json("POST", &format!("/realm/{realm_id}/groups"), &input).await?)
}

// ---------------------------------------------------------------------------
// Management User directory (11.3)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantUserSummary {
    pub mapping_id: String,
    pub user_id: String,
    pub display_name: String,
    #[serde(default)]
    pub email: Option<String>,
    pub membership_role: String,
    pub status: String,
    pub joined_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantMappingRevoked {
    pub mapping_id: String,
    pub revision: i64,
    pub revoked_role_mappings: i64,
    pub removed_group_memberships: i64,
}

/// Joins a global management identity to one Tenant. The API either activates an existing
/// verified User or starts its email-verification invitation lifecycle; it never creates a
/// second identity or a credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateTenantInvitation {
    pub email: String,
    pub membership_role: String,
    #[serde(default)]
    pub display_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantInvitationCreated {
    pub invitation_id: String,
    pub status: String,
    #[serde(default)]
    pub expires_at: Option<String>,
}

#[get("/api/management/tenants/{tenant_id}/users")]
pub async fn list_tenant_users(tenant_id: String) -> Result<Vec<TenantUserSummary>> {
    Ok(crate::api::backend::get(&format!("/tenants/{tenant_id}/users"), &[]).await?)
}

#[post("/api/management/tenants/{tenant_id}/users/{user_id}/revoke")]
pub async fn revoke_tenant_user_mapping(
    tenant_id: String,
    user_id: String,
) -> Result<TenantMappingRevoked> {
    Ok(crate::api::backend::call(
        "POST",
        &format!("/tenants/{tenant_id}/users/{user_id}/revoke"),
    )
    .await?)
}

#[post("/api/management/tenants/{tenant_id}/invitations")]
pub async fn create_tenant_invitation(
    tenant_id: String,
    input: CreateTenantInvitation,
) -> Result<TenantInvitationCreated> {
    Ok(
        crate::api::backend::json("POST", &format!("/tenants/{tenant_id}/invitations"), &input)
            .await?,
    )
}

// ---------------------------------------------------------------------------
// Tenant Group directory: detail, update, membership (11.3)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantGroupSummary {
    pub id: String,
    pub name: String,
    pub slug: String,
    #[serde(default)]
    pub description: Option<String>,
    pub status: String,
    pub revision: i64,
    pub member_count: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantGroupMember {
    pub mapping_id: String,
    pub user_id: String,
    pub display_name: String,
    pub membership_role: String,
    pub tenant_mapping_active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantGroupDetail {
    pub group: TenantGroupSummary,
    pub members: Vec<TenantGroupMember>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateTenantGroup {
    pub name: String,
    pub slug: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateTenantGroup {
    pub expected_revision: i64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddTenantGroupMember {
    pub user_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantGroupMemberAdded {
    pub mapping_id: String,
    pub user_id: String,
}

#[post("/api/management/tenants/{tenant_id}/groups")]
pub async fn create_tenant_group(
    tenant_id: String,
    input: CreateTenantGroup,
) -> Result<TenantGroupSummary> {
    Ok(crate::api::backend::json("POST", &format!("/tenants/{tenant_id}/groups"), &input).await?)
}

#[get("/api/management/tenants/{tenant_id}/groups/{group_id}")]
pub async fn get_tenant_group(tenant_id: String, group_id: String) -> Result<TenantGroupDetail> {
    Ok(crate::api::backend::get(&format!("/tenants/{tenant_id}/groups/{group_id}"), &[]).await?)
}

#[post("/api/management/tenants/{tenant_id}/groups/{group_id}/update")]
pub async fn update_tenant_group(
    tenant_id: String,
    group_id: String,
    input: UpdateTenantGroup,
) -> Result<TenantGroupSummary> {
    Ok(crate::api::backend::json(
        "PATCH",
        &format!("/tenants/{tenant_id}/groups/{group_id}"),
        &input,
    )
    .await?)
}

#[post("/api/management/tenants/{tenant_id}/groups/{group_id}/members")]
pub async fn add_tenant_group_member(
    tenant_id: String,
    group_id: String,
    input: AddTenantGroupMember,
) -> Result<TenantGroupMemberAdded> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/tenants/{tenant_id}/groups/{group_id}/users"),
        &input,
    )
    .await?)
}

#[post("/api/management/tenants/{tenant_id}/groups/{group_id}/members/{user_id}/remove")]
pub async fn remove_tenant_group_member(
    tenant_id: String,
    group_id: String,
    user_id: String,
) -> Result<()> {
    crate::api::backend::call_no_content(
        "DELETE",
        &format!("/tenants/{tenant_id}/groups/{group_id}/users/{user_id}"),
    )
    .await?;
    Ok(())
}

#[post("/api/management/tenants/{tenant_id}/groups/{group_id}/delete")]
pub async fn delete_tenant_group(tenant_id: String, group_id: String) -> Result<()> {
    crate::api::backend::call_no_content(
        "DELETE",
        &format!("/tenants/{tenant_id}/groups/{group_id}"),
    )
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Management roles and role mappings (11.3 / 11.7)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantRoleSummary {
    pub id: String,
    pub code: String,
    pub name: String,
    pub version: i64,
    pub built_in: bool,
    pub permits_platform_scope: bool,
    pub permissions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateTenantRole {
    pub code: String,
    pub name: String,
    pub permissions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateTenantRole {
    pub expected_version: i64,
    #[serde(default)]
    pub name: Option<String>,
    pub permissions: Vec<String>,
}

/// A display-safe management-permission entry for the Role composer. Management permissions are
/// administrative authority, not OAuth scopes or application claims.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementPermissionCatalogEntry {
    pub code: String,
    pub title: String,
    pub description: String,
    pub composable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantUserRoleMapping {
    pub mapping_id: String,
    pub user_id: String,
    pub role_id: String,
    pub role_code: String,
    pub resource_set_id: String,
    pub revision: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantGroupRoleMapping {
    pub mapping_id: String,
    pub group_id: String,
    pub role_id: String,
    pub role_code: String,
    pub resource_set_id: String,
    pub revision: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateTenantUserRoleMapping {
    pub user_id: String,
    pub role_id: String,
    pub resource_set_id: String,
    pub expected_resource_set_revision: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateTenantGroupRoleMapping {
    pub group_id: String,
    pub role_id: String,
    pub resource_set_id: String,
    pub expected_resource_set_revision: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantRoleMappingCreated {
    pub mapping_id: String,
    pub role_id: String,
    pub resource_set_id: String,
    pub resource_set_revision: i64,
}

#[get("/api/management/tenants/{tenant_id}/roles")]
pub async fn list_tenant_roles(tenant_id: String) -> Result<Vec<TenantRoleSummary>> {
    Ok(crate::api::backend::get(&format!("/tenants/{tenant_id}/roles"), &[]).await?)
}

#[get("/api/management/tenants/{tenant_id}/permission-catalog")]
pub async fn list_management_permission_catalog(
    tenant_id: String,
) -> Result<Vec<ManagementPermissionCatalogEntry>> {
    Ok(crate::api::backend::get(&format!("/tenants/{tenant_id}/permission-catalog"), &[]).await?)
}

#[post("/api/management/tenants/{tenant_id}/roles")]
pub async fn create_tenant_role(
    tenant_id: String,
    input: CreateTenantRole,
) -> Result<TenantRoleSummary> {
    Ok(crate::api::backend::json("POST", &format!("/tenants/{tenant_id}/roles"), &input).await?)
}

#[post("/api/management/tenants/{tenant_id}/roles/{role_id}/update")]
pub async fn update_tenant_role(
    tenant_id: String,
    role_id: String,
    input: UpdateTenantRole,
) -> Result<TenantRoleSummary> {
    Ok(crate::api::backend::json(
        "PATCH",
        &format!("/tenants/{tenant_id}/roles/{role_id}"),
        &input,
    )
    .await?)
}

#[post("/api/management/tenants/{tenant_id}/roles/{role_id}/delete")]
pub async fn delete_tenant_role(tenant_id: String, role_id: String) -> Result<()> {
    crate::api::backend::call_no_content(
        "DELETE",
        &format!("/tenants/{tenant_id}/roles/{role_id}"),
    )
    .await?;
    Ok(())
}

#[get("/api/management/tenants/{tenant_id}/role-mappings/users")]
pub async fn list_tenant_user_role_mappings(
    tenant_id: String,
) -> Result<Vec<TenantUserRoleMapping>> {
    Ok(crate::api::backend::get(&format!("/tenants/{tenant_id}/role-mappings/users"), &[]).await?)
}

#[post("/api/management/tenants/{tenant_id}/role-mappings/users")]
pub async fn create_tenant_user_role_mapping(
    tenant_id: String,
    input: CreateTenantUserRoleMapping,
) -> Result<TenantRoleMappingCreated> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/tenants/{tenant_id}/role-mappings/users"),
        &input,
    )
    .await?)
}

#[post("/api/management/tenants/{tenant_id}/role-mappings/users/{mapping_id}/revoke")]
pub async fn revoke_tenant_user_role_mapping(tenant_id: String, mapping_id: String) -> Result<()> {
    crate::api::backend::call_no_content(
        "POST",
        &format!("/tenants/{tenant_id}/role-mappings/users/{mapping_id}/revoke"),
    )
    .await?;
    Ok(())
}

#[get("/api/management/tenants/{tenant_id}/role-mappings/groups")]
pub async fn list_tenant_group_role_mappings(
    tenant_id: String,
) -> Result<Vec<TenantGroupRoleMapping>> {
    Ok(
        crate::api::backend::get(&format!("/tenants/{tenant_id}/role-mappings/groups"), &[])
            .await?,
    )
}

#[post("/api/management/tenants/{tenant_id}/role-mappings/groups")]
pub async fn create_tenant_group_role_mapping(
    tenant_id: String,
    input: CreateTenantGroupRoleMapping,
) -> Result<TenantRoleMappingCreated> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/tenants/{tenant_id}/role-mappings/groups"),
        &input,
    )
    .await?)
}

#[post("/api/management/tenants/{tenant_id}/role-mappings/groups/{mapping_id}/revoke")]
pub async fn revoke_tenant_group_role_mapping(tenant_id: String, mapping_id: String) -> Result<()> {
    crate::api::backend::call_no_content(
        "POST",
        &format!("/tenants/{tenant_id}/role-mappings/groups/{mapping_id}/revoke"),
    )
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Resource sets (11.7)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceSelector {
    /// One of `tenant`, `realm`, `client`, `group`.
    pub kind: String,
    /// One of `exact`, `all_of_kind`.
    pub selector: String,
    #[serde(default)]
    pub realm_id: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub group_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceSetSummary {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub built_in: bool,
    pub revision: i64,
    pub resources: Vec<ResourceSelector>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateResourceSet {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub resources: Vec<ResourceSelector>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateResourceSet {
    pub expected_revision: i64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub resources: Option<Vec<ResourceSelector>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedResourceSet {
    pub resource_set_id: String,
    pub revision: i64,
    pub realm_ids: Vec<String>,
    pub client_ids: Vec<String>,
    pub group_ids: Vec<String>,
    pub widens_with_new_resources: bool,
}

#[get("/api/management/tenants/{tenant_id}/resource-sets")]
pub async fn list_tenant_resource_sets(tenant_id: String) -> Result<Vec<ResourceSetSummary>> {
    Ok(crate::api::backend::get(&format!("/tenants/{tenant_id}/resource-sets"), &[]).await?)
}

#[post("/api/management/tenants/{tenant_id}/resource-sets")]
pub async fn create_tenant_resource_set(
    tenant_id: String,
    input: CreateResourceSet,
) -> Result<ResourceSetSummary> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/tenants/{tenant_id}/resource-sets"),
        &input,
    )
    .await?)
}

#[post("/api/management/tenants/{tenant_id}/resource-sets/{resource_set_id}/update")]
pub async fn update_tenant_resource_set(
    tenant_id: String,
    resource_set_id: String,
    input: UpdateResourceSet,
) -> Result<ResourceSetSummary> {
    Ok(crate::api::backend::json(
        "PATCH",
        &format!("/tenants/{tenant_id}/resource-sets/{resource_set_id}"),
        &input,
    )
    .await?)
}

#[post("/api/management/tenants/{tenant_id}/resource-sets/{resource_set_id}/delete")]
pub async fn delete_tenant_resource_set(tenant_id: String, resource_set_id: String) -> Result<()> {
    crate::api::backend::call_no_content(
        "DELETE",
        &format!("/tenants/{tenant_id}/resource-sets/{resource_set_id}"),
    )
    .await?;
    Ok(())
}

#[get("/api/management/tenants/{tenant_id}/resource-sets/{resource_set_id}/resolution")]
pub async fn resolve_tenant_resource_set(
    tenant_id: String,
    resource_set_id: String,
) -> Result<ResolvedResourceSet> {
    Ok(crate::api::backend::get(
        &format!("/tenants/{tenant_id}/resource-sets/{resource_set_id}/resolution"),
        &[],
    )
    .await?)
}

// ---------------------------------------------------------------------------
// Realm User detail, identifiers, recovery, lifecycle (11.5)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmIdentifier {
    pub id: String,
    pub kind: String,
    pub value: String,
    pub is_primary: bool,
    pub verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmUserDetail {
    pub id: String,
    pub realm_id: String,
    pub display_name: String,
    pub status: String,
    pub revision: i64,
    pub has_active_credential: bool,
    pub identifiers: Vec<RealmIdentifier>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRealmUser {
    pub expected_revision: i64,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddRealmIdentifier {
    pub kind: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryStarted {
    pub realm_user_id: String,
    pub expires_in_seconds: i64,
    pub delivery: RealmUserDeliveryStatus,
}

#[get("/api/management/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}")]
pub async fn get_realm_user(
    tenant_id: String,
    realm_id: String,
    realm_user_id: String,
) -> Result<RealmUserDetail> {
    Ok(crate::api::backend::get(
        &format!("/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}"),
        &[],
    )
    .await?)
}

#[get("/api/realm/{realm_id}/users/{realm_user_id}")]
pub async fn get_standalone_realm_user(
    realm_id: String,
    realm_user_id: String,
) -> Result<RealmUserDetail> {
    Ok(crate::api::backend::get(&format!("/realm/{realm_id}/users/{realm_user_id}"), &[]).await?)
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}/update")]
pub async fn update_realm_user(
    tenant_id: String,
    realm_id: String,
    realm_user_id: String,
    input: UpdateRealmUser,
) -> Result<RealmUserDetail> {
    Ok(crate::api::backend::json(
        "PATCH",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}"),
        &input,
    )
    .await?)
}

#[post("/api/realm/{realm_id}/users/{realm_user_id}/update")]
pub async fn update_standalone_realm_user(
    realm_id: String,
    realm_user_id: String,
    input: UpdateRealmUser,
) -> Result<RealmUserDetail> {
    Ok(crate::api::backend::json(
        "PATCH",
        &format!("/realm/{realm_id}/users/{realm_user_id}"),
        &input,
    )
    .await?)
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}/identifiers")]
pub async fn add_realm_user_identifier(
    tenant_id: String,
    realm_id: String,
    realm_user_id: String,
    input: AddRealmIdentifier,
) -> Result<RealmIdentifier> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}/identifiers"),
        &input,
    )
    .await?)
}

#[post("/api/realm/{realm_id}/users/{realm_user_id}/identifiers")]
pub async fn add_standalone_realm_user_identifier(
    realm_id: String,
    realm_user_id: String,
    input: AddRealmIdentifier,
) -> Result<RealmIdentifier> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/realm/{realm_id}/users/{realm_user_id}/identifiers"),
        &input,
    )
    .await?)
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}/recovery")]
pub async fn start_realm_user_recovery(
    tenant_id: String,
    realm_id: String,
    realm_user_id: String,
) -> Result<RecoveryStarted> {
    Ok(crate::api::backend::call(
        "POST",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}/recovery"),
    )
    .await?)
}

#[post("/api/realm/{realm_id}/users/{realm_user_id}/recovery")]
pub async fn start_standalone_realm_user_recovery(
    realm_id: String,
    realm_user_id: String,
) -> Result<RecoveryStarted> {
    Ok(crate::api::backend::call(
        "POST",
        &format!("/realm/{realm_id}/users/{realm_user_id}/recovery"),
    )
    .await?)
}

/// Managed mode only: standalone deployments have no Tenant directory to select a management
/// User from, and create Realm Users directly via [`create_standalone_realm_user`] instead.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionRealmUserFromManagement {
    pub user_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmUserDeliveryStatus {
    Sent,
    Failed,
}

/// Mirrors the API's `RealmUserSummary`: the same shape [`RealmUserDetail`] exposes, plus whether
/// the activation link this provisioning call issued was actually delivered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionedRealmUser {
    pub id: String,
    pub realm_id: String,
    pub display_name: String,
    pub status: String,
    pub revision: i64,
    pub has_active_credential: bool,
    pub identifiers: Vec<RealmIdentifier>,
    pub delivery: RealmUserDeliveryStatus,
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/provision-management-user")]
pub async fn provision_realm_user_from_management(
    tenant_id: String,
    realm_id: String,
    input: ProvisionRealmUserFromManagement,
) -> Result<ProvisionedRealmUser> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/provision-management-user"),
        &input,
    )
    .await?)
}

// ---------------------------------------------------------------------------
// Realm Group detail, update, membership (11.5)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmGroupMember {
    pub mapping_id: String,
    pub realm_user_id: String,
    pub display_name: String,
    pub status: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmGroupDetail {
    pub group: DirectoryEntry,
    pub members: Vec<RealmGroupMember>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRealmGroup {
    pub expected_revision: i64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddRealmGroupMember {
    pub realm_user_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmGroupMemberAdded {
    pub mapping_id: String,
    pub realm_user_id: String,
}

#[get("/api/management/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}")]
pub async fn get_realm_group(
    tenant_id: String,
    realm_id: String,
    group_id: String,
) -> Result<RealmGroupDetail> {
    Ok(crate::api::backend::get(
        &format!("/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}"),
        &[],
    )
    .await?)
}

#[get("/api/realm/{realm_id}/groups/{group_id}")]
pub async fn get_standalone_realm_group(
    realm_id: String,
    group_id: String,
) -> Result<RealmGroupDetail> {
    Ok(crate::api::backend::get(&format!("/realm/{realm_id}/groups/{group_id}"), &[]).await?)
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}/update")]
pub async fn update_realm_group(
    tenant_id: String,
    realm_id: String,
    group_id: String,
    input: UpdateRealmGroup,
) -> Result<DirectoryEntry> {
    Ok(crate::api::backend::json(
        "PATCH",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}"),
        &input,
    )
    .await?)
}

#[post("/api/realm/{realm_id}/groups/{group_id}/update")]
pub async fn update_standalone_realm_group(
    realm_id: String,
    group_id: String,
    input: UpdateRealmGroup,
) -> Result<DirectoryEntry> {
    Ok(crate::api::backend::json(
        "PATCH",
        &format!("/realm/{realm_id}/groups/{group_id}"),
        &input,
    )
    .await?)
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}/members")]
pub async fn add_realm_group_member(
    tenant_id: String,
    realm_id: String,
    group_id: String,
    input: AddRealmGroupMember,
) -> Result<RealmGroupMemberAdded> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}/users"),
        &input,
    )
    .await?)
}

#[post("/api/realm/{realm_id}/groups/{group_id}/members")]
pub async fn add_standalone_realm_group_member(
    realm_id: String,
    group_id: String,
    input: AddRealmGroupMember,
) -> Result<RealmGroupMemberAdded> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/realm/{realm_id}/groups/{group_id}/users"),
        &input,
    )
    .await?)
}

#[post(
    "/api/management/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}/members/{realm_user_id}/remove"
)]
pub async fn remove_realm_group_member(
    tenant_id: String,
    realm_id: String,
    group_id: String,
    realm_user_id: String,
) -> Result<()> {
    crate::api::backend::call_no_content(
        "DELETE",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}/users/{realm_user_id}"),
    )
    .await?;
    Ok(())
}

#[post("/api/realm/{realm_id}/groups/{group_id}/members/{realm_user_id}/remove")]
pub async fn remove_standalone_realm_group_member(
    realm_id: String,
    group_id: String,
    realm_user_id: String,
) -> Result<()> {
    crate::api::backend::call_no_content(
        "DELETE",
        &format!("/realm/{realm_id}/groups/{group_id}/users/{realm_user_id}"),
    )
    .await?;
    Ok(())
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}/delete")]
pub async fn delete_realm_group(
    tenant_id: String,
    realm_id: String,
    group_id: String,
) -> Result<()> {
    crate::api::backend::call_no_content(
        "DELETE",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}"),
    )
    .await?;
    Ok(())
}

#[post("/api/realm/{realm_id}/groups/{group_id}/delete")]
pub async fn delete_standalone_realm_group(realm_id: String, group_id: String) -> Result<()> {
    crate::api::backend::call_no_content("DELETE", &format!("/realm/{realm_id}/groups/{group_id}"))
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Realm application roles, permissions, and effective authority (11.5 / 11.6)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmPermissionSummary {
    pub code: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmRoleSummary {
    pub id: String,
    pub realm_id: String,
    pub code: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub revision: i64,
    pub permissions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRealmRole {
    pub code: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub permissions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRealmRole {
    pub expected_revision: i64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    pub permissions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveApplicationAuthority {
    pub realm_id: String,
    pub realm_user_id: String,
    pub direct_roles: Vec<String>,
    pub group_roles: Vec<String>,
    pub permissions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefineRealmPermission {
    pub code: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[get("/api/management/tenants/{tenant_id}/realms/{realm_id}/permissions")]
pub async fn list_realm_permissions(
    tenant_id: String,
    realm_id: String,
) -> Result<Vec<RealmPermissionSummary>> {
    Ok(crate::api::backend::get(
        &format!("/tenants/{tenant_id}/realms/{realm_id}/permissions"),
        &[],
    )
    .await?)
}

#[get("/api/realm/{realm_id}/permissions")]
pub async fn list_standalone_realm_permissions(
    realm_id: String,
) -> Result<Vec<RealmPermissionSummary>> {
    Ok(crate::api::backend::get(&format!("/realm/{realm_id}/permissions"), &[]).await?)
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/permissions")]
pub async fn define_realm_permission(
    tenant_id: String,
    realm_id: String,
    input: DefineRealmPermission,
) -> Result<RealmPermissionSummary> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/permissions"),
        &input,
    )
    .await?)
}

#[post("/api/realm/{realm_id}/permissions")]
pub async fn define_standalone_realm_permission(
    realm_id: String,
    input: DefineRealmPermission,
) -> Result<RealmPermissionSummary> {
    Ok(
        crate::api::backend::json("POST", &format!("/realm/{realm_id}/permissions"), &input)
            .await?,
    )
}

#[get("/api/management/tenants/{tenant_id}/realms/{realm_id}/roles")]
pub async fn list_realm_roles(
    tenant_id: String,
    realm_id: String,
) -> Result<Vec<RealmRoleSummary>> {
    Ok(crate::api::backend::get(
        &format!("/tenants/{tenant_id}/realms/{realm_id}/roles"),
        &[],
    )
    .await?)
}

#[get("/api/realm/{realm_id}/roles")]
pub async fn list_standalone_realm_roles(realm_id: String) -> Result<Vec<RealmRoleSummary>> {
    Ok(crate::api::backend::get(&format!("/realm/{realm_id}/roles"), &[]).await?)
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/roles")]
pub async fn create_realm_role(
    tenant_id: String,
    realm_id: String,
    input: CreateRealmRole,
) -> Result<RealmRoleSummary> {
    Ok(crate::api::backend::json(
        "POST",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/roles"),
        &input,
    )
    .await?)
}

#[post("/api/realm/{realm_id}/roles")]
pub async fn create_standalone_realm_role(
    realm_id: String,
    input: CreateRealmRole,
) -> Result<RealmRoleSummary> {
    Ok(crate::api::backend::json("POST", &format!("/realm/{realm_id}/roles"), &input).await?)
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/update")]
pub async fn update_realm_role(
    tenant_id: String,
    realm_id: String,
    role_id: String,
    input: UpdateRealmRole,
) -> Result<RealmRoleSummary> {
    Ok(crate::api::backend::json(
        "PATCH",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}"),
        &input,
    )
    .await?)
}

#[post("/api/realm/{realm_id}/roles/{role_id}/update")]
pub async fn update_standalone_realm_role(
    realm_id: String,
    role_id: String,
    input: UpdateRealmRole,
) -> Result<RealmRoleSummary> {
    Ok(crate::api::backend::json(
        "PATCH",
        &format!("/realm/{realm_id}/roles/{role_id}"),
        &input,
    )
    .await?)
}

#[post("/api/management/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/delete")]
pub async fn delete_realm_role(tenant_id: String, realm_id: String, role_id: String) -> Result<()> {
    crate::api::backend::call_no_content(
        "DELETE",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}"),
    )
    .await?;
    Ok(())
}

#[post("/api/realm/{realm_id}/roles/{role_id}/delete")]
pub async fn delete_standalone_realm_role(realm_id: String, role_id: String) -> Result<()> {
    crate::api::backend::call_no_content("DELETE", &format!("/realm/{realm_id}/roles/{role_id}"))
        .await?;
    Ok(())
}

#[post(
    "/api/management/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/users/{realm_user_id}"
)]
pub async fn grant_realm_role_user(
    tenant_id: String,
    realm_id: String,
    role_id: String,
    realm_user_id: String,
) -> Result<()> {
    #[derive(Serialize)]
    struct Body {
        realm_user_id: String,
    }
    crate::api::backend::json::<serde_json::Value>(
        "POST",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/users"),
        &Body { realm_user_id },
    )
    .await?;
    Ok(())
}

#[post("/api/realm/{realm_id}/roles/{role_id}/users/{realm_user_id}")]
pub async fn grant_standalone_realm_role_user(
    realm_id: String,
    role_id: String,
    realm_user_id: String,
) -> Result<()> {
    #[derive(Serialize)]
    struct Body {
        realm_user_id: String,
    }
    crate::api::backend::json::<serde_json::Value>(
        "POST",
        &format!("/realm/{realm_id}/roles/{role_id}/users"),
        &Body { realm_user_id },
    )
    .await?;
    Ok(())
}

#[post(
    "/api/management/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/users/{realm_user_id}/revoke"
)]
pub async fn revoke_realm_role_user(
    tenant_id: String,
    realm_id: String,
    role_id: String,
    realm_user_id: String,
) -> Result<()> {
    crate::api::backend::call_no_content(
        "POST",
        &format!(
            "/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/users/{realm_user_id}/revoke"
        ),
    )
    .await?;
    Ok(())
}

#[post("/api/realm/{realm_id}/roles/{role_id}/users/{realm_user_id}/revoke")]
pub async fn revoke_standalone_realm_role_user(
    realm_id: String,
    role_id: String,
    realm_user_id: String,
) -> Result<()> {
    crate::api::backend::call_no_content(
        "POST",
        &format!("/realm/{realm_id}/roles/{role_id}/users/{realm_user_id}/revoke"),
    )
    .await?;
    Ok(())
}

#[post(
    "/api/management/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/groups/{realm_group_id}"
)]
pub async fn grant_realm_role_group(
    tenant_id: String,
    realm_id: String,
    role_id: String,
    realm_group_id: String,
) -> Result<()> {
    #[derive(Serialize)]
    struct Body {
        realm_group_id: String,
    }
    crate::api::backend::json::<serde_json::Value>(
        "POST",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/groups"),
        &Body { realm_group_id },
    )
    .await?;
    Ok(())
}

#[post("/api/realm/{realm_id}/roles/{role_id}/groups/{realm_group_id}")]
pub async fn grant_standalone_realm_role_group(
    realm_id: String,
    role_id: String,
    realm_group_id: String,
) -> Result<()> {
    #[derive(Serialize)]
    struct Body {
        realm_group_id: String,
    }
    crate::api::backend::json::<serde_json::Value>(
        "POST",
        &format!("/realm/{realm_id}/roles/{role_id}/groups"),
        &Body { realm_group_id },
    )
    .await?;
    Ok(())
}

#[post(
    "/api/management/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/groups/{realm_group_id}/revoke"
)]
pub async fn revoke_realm_role_group(
    tenant_id: String,
    realm_id: String,
    role_id: String,
    realm_group_id: String,
) -> Result<()> {
    crate::api::backend::call_no_content(
        "POST",
        &format!(
            "/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/groups/{realm_group_id}/revoke"
        ),
    )
    .await?;
    Ok(())
}

#[post("/api/realm/{realm_id}/roles/{role_id}/groups/{realm_group_id}/revoke")]
pub async fn revoke_standalone_realm_role_group(
    realm_id: String,
    role_id: String,
    realm_group_id: String,
) -> Result<()> {
    crate::api::backend::call_no_content(
        "POST",
        &format!("/realm/{realm_id}/roles/{role_id}/groups/{realm_group_id}/revoke"),
    )
    .await?;
    Ok(())
}

#[get("/api/management/tenants/{tenant_id}/realms/{realm_id}/effective-authority?realm_user_id")]
pub async fn effective_application_authority(
    tenant_id: String,
    realm_id: String,
    realm_user_id: String,
) -> Result<EffectiveApplicationAuthority> {
    Ok(crate::api::backend::get(
        &format!("/tenants/{tenant_id}/realms/{realm_id}/effective-authority"),
        &[("realm_user_id".to_owned(), realm_user_id)],
    )
    .await?)
}

#[get("/api/realm/{realm_id}/effective-authority?realm_user_id")]
pub async fn standalone_effective_application_authority(
    realm_id: String,
    realm_user_id: String,
) -> Result<EffectiveApplicationAuthority> {
    Ok(crate::api::backend::get(
        &format!("/realm/{realm_id}/effective-authority"),
        &[("realm_user_id".to_owned(), realm_user_id)],
    )
    .await?)
}

// ---------------------------------------------------------------------------
// Client access: direct and Group-derived (11.6)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectClientAccess {
    pub mapping_id: String,
    pub realm_user_id: String,
    pub display_name: String,
    pub revision: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupClientAccess {
    pub mapping_id: String,
    pub realm_group_id: String,
    pub name: String,
    pub revision: i64,
    pub member_count: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientAccessListing {
    pub direct: Vec<DirectClientAccess>,
    pub groups: Vec<GroupClientAccess>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedClientAccess {
    pub realm_user_id: String,
    pub client_id: String,
    pub direct: bool,
    pub via_groups: Vec<String>,
    pub has_access: bool,
}

#[get("/api/management/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access")]
pub async fn client_access_listing(
    tenant_id: String,
    realm_id: String,
    client_id: String,
) -> Result<ClientAccessListing> {
    Ok(crate::api::backend::get(
        &format!("/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access"),
        &[],
    )
    .await?)
}

#[get("/api/realm/{realm_id}/clients/{client_id}/access")]
pub async fn standalone_client_access_listing(
    realm_id: String,
    client_id: String,
) -> Result<ClientAccessListing> {
    Ok(crate::api::backend::get(
        &format!("/realm/{realm_id}/clients/{client_id}/access"),
        &[],
    )
    .await?)
}

#[get(
    "/api/management/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/resolution?realm_user_id"
)]
pub async fn resolve_client_access(
    tenant_id: String,
    realm_id: String,
    client_id: String,
    realm_user_id: String,
) -> Result<ResolvedClientAccess> {
    Ok(crate::api::backend::get(
        &format!("/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/resolution"),
        &[("realm_user_id".to_owned(), realm_user_id)],
    )
    .await?)
}

#[get("/api/realm/{realm_id}/clients/{client_id}/resolution?realm_user_id")]
pub async fn standalone_resolve_client_access(
    realm_id: String,
    client_id: String,
    realm_user_id: String,
) -> Result<ResolvedClientAccess> {
    Ok(crate::api::backend::get(
        &format!("/realm/{realm_id}/clients/{client_id}/access/resolution"),
        &[("realm_user_id".to_owned(), realm_user_id)],
    )
    .await?)
}

#[post(
    "/api/management/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/users/{realm_user_id}"
)]
pub async fn grant_client_access_user(
    tenant_id: String,
    realm_id: String,
    client_id: String,
    realm_user_id: String,
) -> Result<()> {
    #[derive(Serialize)]
    struct Body {
        realm_user_id: String,
    }
    crate::api::backend::json::<serde_json::Value>(
        "POST",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/users"),
        &Body { realm_user_id },
    )
    .await?;
    Ok(())
}

#[post("/api/realm/{realm_id}/clients/{client_id}/access/users/{realm_user_id}")]
pub async fn grant_standalone_client_access_user(
    realm_id: String,
    client_id: String,
    realm_user_id: String,
) -> Result<()> {
    #[derive(Serialize)]
    struct Body {
        realm_user_id: String,
    }
    crate::api::backend::json::<serde_json::Value>(
        "POST",
        &format!("/realm/{realm_id}/clients/{client_id}/access/users"),
        &Body { realm_user_id },
    )
    .await?;
    Ok(())
}

#[post(
    "/api/management/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/users/{realm_user_id}/revoke"
)]
pub async fn revoke_client_access_user(
    tenant_id: String,
    realm_id: String,
    client_id: String,
    realm_user_id: String,
) -> Result<()> {
    crate::api::backend::call_no_content(
        "POST",
        &format!(
            "/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/users/{realm_user_id}/revoke"
        ),
    )
    .await?;
    Ok(())
}

#[post("/api/realm/{realm_id}/clients/{client_id}/access/users/{realm_user_id}/revoke")]
pub async fn revoke_standalone_client_access_user(
    realm_id: String,
    client_id: String,
    realm_user_id: String,
) -> Result<()> {
    crate::api::backend::call_no_content(
        "POST",
        &format!("/realm/{realm_id}/clients/{client_id}/access/users/{realm_user_id}/revoke"),
    )
    .await?;
    Ok(())
}

#[post(
    "/api/management/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/groups/{realm_group_id}"
)]
pub async fn grant_client_access_group(
    tenant_id: String,
    realm_id: String,
    client_id: String,
    realm_group_id: String,
) -> Result<()> {
    #[derive(Serialize)]
    struct Body {
        realm_group_id: String,
    }
    crate::api::backend::json::<serde_json::Value>(
        "POST",
        &format!("/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/groups"),
        &Body { realm_group_id },
    )
    .await?;
    Ok(())
}

#[post("/api/realm/{realm_id}/clients/{client_id}/access/groups/{realm_group_id}")]
pub async fn grant_standalone_client_access_group(
    realm_id: String,
    client_id: String,
    realm_group_id: String,
) -> Result<()> {
    #[derive(Serialize)]
    struct Body {
        realm_group_id: String,
    }
    crate::api::backend::json::<serde_json::Value>(
        "POST",
        &format!("/realm/{realm_id}/clients/{client_id}/access/groups"),
        &Body { realm_group_id },
    )
    .await?;
    Ok(())
}

#[post(
    "/api/management/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/groups/{realm_group_id}/revoke"
)]
pub async fn revoke_client_access_group(
    tenant_id: String,
    realm_id: String,
    client_id: String,
    realm_group_id: String,
) -> Result<()> {
    crate::api::backend::call_no_content(
        "POST",
        &format!(
            "/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/groups/{realm_group_id}/revoke"
        ),
    )
    .await?;
    Ok(())
}

#[post("/api/realm/{realm_id}/clients/{client_id}/access/groups/{realm_group_id}/revoke")]
pub async fn revoke_standalone_client_access_group(
    realm_id: String,
    client_id: String,
    realm_group_id: String,
) -> Result<()> {
    crate::api::backend::call_no_content(
        "POST",
        &format!("/realm/{realm_id}/clients/{client_id}/access/groups/{realm_group_id}/revoke"),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    const SOURCE: &str = include_str!("identity.rs");

    #[test]
    fn management_console_calls_only_the_cutover_signup_and_directory_routes() {
        let implementation = SOURCE
            .split("#[cfg(test)]")
            .next()
            .expect("test module follows the implementation");
        for route in [
            "/signup/start",
            "/signup/resend",
            "/tenants",
            "/tenants/{tenant_id}/select",
            "/tenants/{tenant_id}/context",
            "/tenants/{tenant_id}/permissions",
            "/tenants/{tenant_id}/realms",
            "/tenants/{tenant_id}/realms/{realm_id}",
            "/tenants/{tenant_id}/groups",
            "/tenants/{tenant_id}/users",
            "/tenants/{tenant_id}/invitations",
            "/tenants/{tenant_id}/realms/{realm_id}/users",
            "/tenants/{tenant_id}/realms/{realm_id}/groups",
            "/realm/{realm_id}/users",
            "/realm/{realm_id}/groups",
        ] {
            assert!(implementation.contains(route), "missing API route {route}");
        }
        assert!(!implementation.contains("/account/"));
    }

    #[test]
    fn lifecycle_server_functions_forward_the_expected_backend_methods_and_paths() {
        let implementation = SOURCE
            .split("#[cfg(test)]")
            .next()
            .expect("test module follows the implementation");
        for operation in [
            "pub async fn create_tenant_invitation",
            "pub async fn update_tenant_realm",
            "pub async fn update_tenant_group",
            "pub async fn delete_tenant_group",
            "pub async fn update_tenant_role",
            "pub async fn delete_tenant_role",
            "pub async fn update_realm_group",
            "pub async fn delete_realm_group",
            "pub async fn update_realm_role",
            "pub async fn delete_realm_role",
        ] {
            assert!(implementation.contains(operation), "missing {operation}");
        }
        assert!(
            implementation
                .contains("\"PATCH\",\n        &format!(\"/tenants/{tenant_id}/roles/{role_id}\")"),
            "custom management Role updates must forward as PATCH requests"
        );
        assert!(
            implementation.contains("call_no_content(\n        \"DELETE\","),
            "destructive lifecycle actions must propagate backend errors rather than masking them"
        );
    }

    /// `add_redirect_uri` returns `201 Created` with an empty body; decoding it as JSON (the
    /// `json` helper's `.json()` call) always fails. The onboarding callback registrations must
    /// use the no-content variant instead, or a successful registration surfaces as a decode
    /// error to the console.
    #[test]
    fn onboarding_callback_registration_does_not_decode_an_empty_body_as_json() {
        let implementation = SOURCE
            .split("#[cfg(test)]")
            .next()
            .expect("test module follows the implementation");
        for operation in [
            "pub async fn add_onboarding_callback",
            "pub async fn add_standalone_onboarding_callback",
        ] {
            let body = implementation
                .split(operation)
                .nth(1)
                .unwrap_or_else(|| panic!("missing {operation}"))
                .split("\n}")
                .next()
                .unwrap();
            assert!(
                body.contains("json_no_content"),
                "{operation} must use json_no_content, not json::<...>, for an empty-body 201 response"
            );
        }
    }

    /// Standalone deployments have no Tenant directory to select a management User from, so
    /// provisioning a distinct Realm User from one is a managed-only BFF function.
    #[test]
    fn provisioning_a_realm_user_from_management_is_managed_only() {
        let implementation = SOURCE
            .split("#[cfg(test)]")
            .next()
            .expect("test module follows the implementation");
        assert!(implementation.contains("pub async fn provision_realm_user_from_management"));
        assert!(implementation.contains(
            "/api/management/tenants/{tenant_id}/realms/{realm_id}/provision-management-user"
        ));
        assert!(
            implementation
                .contains("\"/tenants/{tenant_id}/realms/{realm_id}/provision-management-user\"")
        );
        assert!(
            !implementation.contains("provision_standalone_realm_user_from_management"),
            "standalone mode creates Realm Users directly; it has no management directory to provision from"
        );
    }

    /// `apps/auth360-ui` may only depend on the shared contract crate: the UI presents the
    /// console and never sees a live database connection, API session, or credential.
    #[test]
    fn the_ui_crate_manifest_never_depends_on_the_api_crate() {
        let manifest = include_str!("../../Cargo.toml");
        assert!(
            !manifest.contains("auth360-api"),
            "apps/auth360-ui must depend only on packages/shared, never on apps/auth360-api"
        );
    }

    /// A `#[get(...)]` route whose function takes an argument not captured by a `{name}` path
    /// segment must declare that argument as a `?name` query param in the route string — the
    /// dioxus macro otherwise silently routes it into a GET request body no server ever reads,
    /// so the call fails at runtime with an opaque deserialization error rather than a compile
    /// error. `resolve_client_access` and `effective_application_authority` (and their standalone
    /// variants) hit exactly this before `?realm_user_id` was added; this pins that class of bug.
    #[test]
    fn get_routes_declare_every_non_path_argument_as_a_query_param() {
        let implementation = SOURCE
            .split("#[cfg(test)]")
            .next()
            .expect("test module follows the implementation");
        let mut lines = implementation.lines().peekable();
        while let Some(line) = lines.next() {
            let Some(route_start) = line.find("#[get(\"") else {
                continue;
            };
            let route = &line[route_start + 7..line.rfind("\")]").expect("closed route string")];
            let (path, query) = route.split_once('?').unwrap_or((route, ""));
            let declared_query_params: Vec<&str> = if query.is_empty() {
                Vec::new()
            } else {
                query.split('&').collect()
            };
            let path_params: Vec<&str> = path
                .split('/')
                .filter_map(|segment| segment.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
                .collect();

            let mut signature = String::new();
            for signature_line in lines.by_ref() {
                signature.push_str(signature_line);
                if signature_line.contains(") ->") {
                    break;
                }
            }
            let args_start = signature.find('(').expect("function has an argument list") + 1;
            let args_end = signature.find(") ->").expect("function has a return type");
            let args = &signature[args_start..args_end];
            let arg_names: Vec<&str> = args
                .split(',')
                .filter_map(|arg| arg.split(':').next())
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .collect();

            for arg in &arg_names {
                assert!(
                    path_params.contains(arg) || declared_query_params.contains(arg),
                    "GET route {path:?} argument `{arg}` is neither a path capture nor a declared `?{arg}` query param"
                );
            }
        }
    }

    /// A secret-shaped field name (`password`, `secret`, `token`, `verifier`, `credential`) is
    /// only ever acceptable typed as `SecretInput`, whose `Debug`/serialization is redacted. A
    /// plain `String` in that position would carry the value through logs and error rendering.
    #[test]
    fn secret_shaped_fields_are_always_secret_input_typed() {
        let implementation = SOURCE
            .split("#[cfg(test)]")
            .next()
            .expect("test module follows the implementation");
        for line in implementation.lines() {
            let field_name = line
                .trim()
                .trim_start_matches("pub ")
                .split_once(':')
                .map(|(name, _)| name.trim());
            let Some(field_name) = field_name else {
                continue;
            };
            if ["password", "secret", "verifier", "credential"].contains(&field_name) {
                assert!(
                    line.contains("SecretInput"),
                    "secret-shaped field must be SecretInput-typed: {line}"
                );
            }
        }
    }
}
