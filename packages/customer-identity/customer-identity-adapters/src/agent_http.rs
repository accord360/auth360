//! Agent registration binds confidential applications to provider-defined permissions.
use crate::{
    business_http::{BusinessState, bearer, no_store},
    directory_store::{authorize_directory, directory_audit},
    transport::{ApiError, SafeJson, SafePath as Path},
};
use axum::{
    Router,
    extract::State,
    http::HeaderMap,
    response::Response,
    routing::{get, post},
};
use customer_identity_application::administration::{
    AdministrationError as Error, AdministratorContext,
};
use identity_core_application::ports::opaque_token::{
    OpaqueTokenProtector, TokenContext, TokenPurpose,
};
use identity_core_domain::{
    identity::{IdentityDirectoryId, IdentityId, IdentityScope},
    provider_scope::ProviderScopes,
};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;

/// A selected provider and its exact permission allowance; never an Auth360 action.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SelectedProvider {
    /// Directory-local connected app.
    pub connector_id: Uuid,
    /// Exact provider-defined OAuth permissions, including required account-identity scopes.
    pub scopes: Vec<String>,
    /// Developer-configured approval duration, 1..=86400 seconds; never customer-editable.
    #[serde(default = "default_authorization_duration")]
    pub authorization_duration_seconds: u32,
    /// Required when changing an existing binding; absent for a new binding.
    pub expected_revision: Option<u64>,
}
/// Safe configured provider permission binding.
#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct AgentBindingView {
    /// Directory-local connected app.
    pub connector_id: Uuid,
    /// Connected-service display name.
    pub name: String,
    /// Exact upstream permissions this client may request.
    pub scopes: Vec<String>,
    /// Registered maximum approval period in seconds.
    pub authorization_duration_seconds: i32,
    /// Whether new authorization may use this binding.
    pub enabled: bool,
    /// Current revision for safe mutation.
    pub revision: i64,
}
/// Safe registered software actor. Registration creates no customer grants.
#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct AgentView {
    /// Stable actor identity.
    pub id: Uuid,
    /// Customer-visible name.
    pub name: String,
    /// Registered confidential OAuth application.
    pub client_id: Uuid,
    /// Whether provider authorization is enabled.
    pub enabled: bool,
    /// Current update revision.
    pub revision: i64,
    /// Current provider binding generation.
    pub mapping_revision: i64,
}
/// Bounded actor collection.
#[derive(Serialize, ToSchema)]
pub struct AgentPage {
    /// Safe software actors.
    pub items: Vec<AgentView>,
    /// No continuation for this bounded setup catalog.
    pub next_cursor: Option<String>,
}
/// Guided registration of an actor and its confidential application.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProvisionAgentBody {
    /// Name shown during customer consent.
    pub name: String,
    /// Exact backend callback URLs.
    pub redirect_uris: Vec<String>,
    /// Provider scope allowances, not tool/action definitions.
    pub providers: Vec<SelectedProvider>,
}
/// Registers an actor on an existing eligible confidential application.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisterAgentBody {
    /// Name shown during consent.
    pub name: String,
    /// Existing confidential authorization-code application.
    pub client_id: Uuid,
    /// Exact upstream scope allowances.
    pub providers: Vec<SelectedProvider>,
    /// Explicit actor eligibility.
    pub enabled: bool,
}
/// Changes display/eligibility without silently broadening provider permission.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigureAgentBody {
    /// Display name.
    pub name: String,
    /// Explicit actor eligibility.
    pub enabled: bool,
    /// Required current revision.
    pub expected_revision: u64,
}
/// Single-use application credential; never log or hydrate this result.
#[derive(Serialize, ToSchema)]
pub struct ProvisionedAgentView {
    /// Created actor.
    pub agent: AgentView,
    /// One-time backend client secret.
    pub client_secret: String,
}
/// Provider binding collection.
#[derive(Serialize, ToSchema)]
pub struct AgentBindingsView {
    /// Provider scope allowances.
    pub items: Vec<AgentBindingView>,
    /// Bounded collection.
    pub next_cursor: Option<String>,
}
/// Revision-checked removal of a provider allowance.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoveBindingBody {
    /// Current binding revision.
    pub expected_revision: u64,
}
/// Safe setup option.
#[derive(Serialize, ToSchema)]
pub struct AgentChoice {
    pub id: Uuid,
    pub name: String,
}
/// Setup choices contain no local action scopes.
#[derive(Serialize, ToSchema)]
pub struct AgentChoicesView {
    pub clients: Vec<AgentChoice>,
    pub connectors: Vec<AgentBindingView>,
}

fn default_authorization_duration() -> u32 {
    3600
}

const FIELDS: &str = "id,name,client_id,enabled,revision,mapping_revision";
async fn actor(
    state: &BusinessState,
    headers: &HeaderMap,
) -> Result<AdministratorContext, ApiError> {
    Ok(state.store.administrator_context(&bearer(headers)?).await?)
}
async fn view(tx: &mut Transaction<'_, Postgres>, d: Uuid, id: Uuid) -> Result<AgentView, Error> {
    sqlx::query_as(&format!("SELECT {FIELDS} FROM customer_agents WHERE identity_directory_id=$1 AND id=$2 AND NOT retired"))
        .bind(d).bind(id).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)
}
async fn binding(
    tx: &mut Transaction<'_, Postgres>,
    d: Uuid,
    client: Uuid,
    selected: &SelectedProvider,
    actor: AdministratorContext,
) -> Result<(), Error> {
    if !(1..=86400).contains(&selected.authorization_duration_seconds) {
        return Err(Error::Invalid);
    }
    let previous: Option<i64> = sqlx::query_scalar("SELECT revision FROM customer_provider_bindings WHERE identity_directory_id=$1 AND client_id=$2 AND connector_id=$3 FOR UPDATE")
        .bind(d).bind(client).bind(selected.connector_id).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    if previous.map(|r| r as u64) != selected.expected_revision {
        return Err(Error::Conflict);
    }
    let requested = ProviderScopes::new(selected.scopes.clone()).map_err(|_| Error::Invalid)?;
    let configured:Option<Vec<String>>=sqlx::query_scalar("SELECT required_scopes FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2 AND enabled AND NOT retired AND secret_ciphertext IS NOT NULL")
        .bind(d).bind(selected.connector_id).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    let configured = configured.ok_or(Error::Invalid)?;
    let kind:String=sqlx::query_scalar("SELECT kind FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2").bind(d).bind(selected.connector_id).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    if matches!(kind.as_str(), "google_calendar" | "google_gmail")
        && !requested.values().iter().any(|s| s == "openid")
    {
        return Err(Error::Invalid);
    }
    let configured = ProviderScopes::new(configured).map_err(|_| Error::Unavailable)?;
    if !requested.is_subset_of(&configured) {
        return Err(Error::Invalid);
    }
    sqlx::query("INSERT INTO customer_provider_bindings(identity_directory_id,client_id,connector_id,allowed_scopes,enabled,authorization_duration_seconds) VALUES($1,$2,$3,$4,true,$5) ON CONFLICT(identity_directory_id,client_id,connector_id) DO UPDATE SET allowed_scopes=excluded.allowed_scopes,authorization_duration_seconds=excluded.authorization_duration_seconds,enabled=true,revision=customer_provider_bindings.revision+1")
        .bind(d).bind(client).bind(selected.connector_id).bind(requested.values()).bind(selected.authorization_duration_seconds as i32).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    sqlx::query("INSERT INTO customer_administration_audit(identity_directory_id,id,administrator_id,actor_kind,action,target_id,revision,delegation_details) VALUES($1,$2,$3,'administrator','agent.duration_configured',$4,$5,$6)")
      .bind(d).bind(Uuid::new_v4()).bind(actor.actor.id().as_uuid()).bind(client).bind(previous.unwrap_or(0)+1)
      .bind(serde_json::json!({"client_id":client,"connector_id":selected.connector_id,"authorization_duration_seconds":selected.authorization_duration_seconds,"scopes":selected.scopes}))
      .execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    Ok(())
}
fn selections(providers: &[SelectedProvider]) -> Result<(), Error> {
    if providers.is_empty() || providers.len() > 20 {
        return Err(Error::Invalid);
    }
    let ids: std::collections::HashSet<_> = providers.iter().map(|p| p.connector_id).collect();
    if ids.len() != providers.len() {
        return Err(Error::Invalid);
    }
    Ok(())
}
async fn write_permissions(
    tx: &mut Transaction<'_, Postgres>,
    a: AdministratorContext,
    d: Uuid,
) -> Result<(), Error> {
    for p in ["agents.write", "clients.write", "connectors.read"] {
        authorize_directory(tx, a, d, p).await?;
    }
    Ok(())
}

/// Lists software actors without business-action mappings.
#[utoipa::path(get,operation_id="agent_list",path="/v1/admin/identity-directories/{identity_directory_id}/agents",params(("identity_directory_id"=Uuid,Path)),responses((status=200,description="Completed",body=AgentPage),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn list(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(d): Path<Uuid>,
) -> Result<Response, ApiError> {
    let a = actor(&state, &headers).await?;
    let mut tx = state
        .store
        .transaction()
        .await
        .map_err(|_| Error::Unavailable)?;
    authorize_directory(&mut tx, a, d, "agents.read").await?;
    let items=sqlx::query_as(&format!("SELECT {FIELDS} FROM customer_agents WHERE identity_directory_id=$1 AND NOT retired ORDER BY id LIMIT 100"))
        .bind(d).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(no_store(AgentPage {
        items,
        next_cursor: None,
    }))
}
/// Reads an actor's safe identity and eligibility.
#[utoipa::path(get,operation_id="agent_read",path="/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}",params(("identity_directory_id"=Uuid,Path),("agent_id"=Uuid,Path)),responses((status=200,description="Completed",body=AgentView),(status=404,description="Not found",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn read(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((d, id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    let a = actor(&state, &headers).await?;
    let mut tx = state
        .store
        .transaction()
        .await
        .map_err(|_| Error::Unavailable)?;
    authorize_directory(&mut tx, a, d, "agents.read").await?;
    let row = view(&mut tx, d, id).await?;
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(no_store(row))
}
/// Registers an actor using an existing confidential application.
#[utoipa::path(post,operation_id="agent_create",path="/v1/admin/identity-directories/{identity_directory_id}/agents",params(("identity_directory_id"=Uuid,Path)),request_body=RegisterAgentBody,responses((status=200,description="Completed",body=AgentView),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=409,description="Revision conflict",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn create(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(d): Path<Uuid>,
    SafeJson(input): SafeJson<RegisterAgentBody>,
) -> Result<Response, ApiError> {
    selections(&input.providers)?;
    if input.name.trim().is_empty() || input.name.chars().count() > 120 {
        return Err(Error::Invalid.into());
    }
    let a = actor(&state, &headers).await?;
    let mut tx = state
        .store
        .transaction()
        .await
        .map_err(|_| Error::Unavailable)?;
    write_permissions(&mut tx, a, d).await?;
    let client = crate::client_store::client(
        &mut tx,
        IdentityDirectoryId::from_uuid(d),
        IdentityId::from_uuid(input.client_id),
    )
    .await?;
    use customer_identity_domain::client::ClientAuthentication;
    if !client.settings.enabled
        || !client.settings.authorization_code
        || !client.settings.require_pkce
        || client.settings.client_credentials
        || !client.has_secret
        || client.settings.authentication != ClientAuthentication::ClientSecretBasic
    {
        return Err(Error::Invalid.into());
    }
    let id = Uuid::new_v4();
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_agents WHERE identity_directory_id=$1 AND client_id=$2)").bind(d).bind(input.client_id).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    if exists {
        return Err(Error::Conflict.into());
    }
    sqlx::query("INSERT INTO customer_agents(identity_directory_id,id,client_id,name,enabled) VALUES($1,$2,$3,$4,$5)").bind(d).bind(id).bind(input.client_id).bind(input.name.trim()).bind(input.enabled).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    for selected in &input.providers {
        binding(&mut tx, d, input.client_id, selected, a).await?;
    }
    directory_audit(&mut tx, a, d, "agent.registered", id, 1).await?;
    let row = view(&mut tx, d, id).await?;
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(no_store(row))
}
/// Creates a confidential OAuth application and selected upstream scope allowances atomically.
#[utoipa::path(post,operation_id="agent_provision",path="/v1/admin/identity-directories/{identity_directory_id}/agents/provision",params(("identity_directory_id"=Uuid,Path)),request_body=ProvisionAgentBody,responses((status=200,description="Completed",body=ProvisionedAgentView),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn provision(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(d): Path<Uuid>,
    SafeJson(input): SafeJson<ProvisionAgentBody>,
) -> Result<Response, ApiError> {
    selections(&input.providers)?;
    use customer_identity_domain::client::{ClientAdmission, ClientAuthentication, ClientSettings};
    let settings = ClientSettings {
        name: input.name.clone(),
        enabled: true,
        admission: ClientAdmission::AssignedOnly,
        authentication: ClientAuthentication::ClientSecretBasic,
        authorization_code: true,
        refresh_token: true,
        client_credentials: false,
        require_pkce: true,
        require_dpop: false,
        require_organization: false,
        redirect_uris: input.redirect_uris,
        post_logout_redirect_uris: vec![],
        oidc_scopes: vec!["openid".into(), "profile".into(), "email".into()],
        scope_ids: vec![],
    };
    settings.validate().map_err(|_| Error::Invalid)?;
    if input.name.chars().count() > 120 {
        return Err(Error::Invalid.into());
    }
    let a = actor(&state, &headers).await?;
    let mut tx = state
        .store
        .transaction()
        .await
        .map_err(|_| Error::Unavailable)?;
    write_permissions(&mut tx, a, d).await?;
    let client = IdentityId::from_uuid(Uuid::new_v4());
    let context = TokenContext {
        scope: IdentityScope::Application {
            directory_id: IdentityDirectoryId::from_uuid(d),
        },
        subject: client,
        purpose: TokenPurpose::ClientSecret,
    };
    let protector = state.store.protector(context.scope);
    let secret = protector.generate().map_err(|_| Error::Unavailable)?;
    let verifier = protector.derive(context, &secret);
    sqlx::query("INSERT INTO customer_clients(identity_directory_id,id,name,enabled,authentication,authorization_code,refresh_token,client_credentials,require_pkce,require_dpop,redirect_uris,post_logout_redirect_uris,oidc_scopes,secret_verifier) VALUES($1,$2,$3,true,'client_secret_basic',true,true,false,true,false,$4,'{}',ARRAY['openid','profile','email'],$5)")
        .bind(d).bind(client.as_uuid()).bind(settings.name.trim()).bind(&settings.redirect_uris).bind(verifier.expose_bytes().as_slice()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO customer_agents(identity_directory_id,id,client_id,name,enabled,owns_client) VALUES($1,$2,$3,$4,true,true)").bind(d).bind(id).bind(client.as_uuid()).bind(settings.name.trim()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    for selected in &input.providers {
        binding(&mut tx, d, *client.as_uuid(), selected, a).await?;
    }
    directory_audit(
        &mut tx,
        a,
        d,
        "client.provisioned_for_agent",
        *client.as_uuid(),
        1,
    )
    .await?;
    directory_audit(&mut tx, a, d, "agent.provisioned", id, 1).await?;
    let agent = view(&mut tx, d, id).await?;
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(no_store(ProvisionedAgentView {
        agent,
        client_secret: secret.expose_secret().into(),
    }))
}
/// Updates actor display/eligibility without adding upstream scope authority.
#[utoipa::path(patch,operation_id="agent_update",path="/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}",params(("identity_directory_id"=Uuid,Path),("agent_id"=Uuid,Path)),request_body=ConfigureAgentBody,responses((status=200,description="Completed",body=AgentView),(status=409,description="Revision conflict",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn update(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((d, id)): Path<(Uuid, Uuid)>,
    SafeJson(input): SafeJson<ConfigureAgentBody>,
) -> Result<Response, ApiError> {
    if input.name.trim().is_empty() || input.name.chars().count() > 120 {
        return Err(Error::Invalid.into());
    }
    let a = actor(&state, &headers).await?;
    let mut tx = state
        .store
        .transaction()
        .await
        .map_err(|_| Error::Unavailable)?;
    write_permissions(&mut tx, a, d).await?;
    let before = view(&mut tx, d, id).await?;
    if u64::try_from(before.revision).ok() != Some(input.expected_revision) {
        return Err(Error::Conflict.into());
    }
    sqlx::query("UPDATE customer_agents SET name=$3,enabled=$4,revision=revision+1,mapping_revision=mapping_revision+1 WHERE identity_directory_id=$1 AND id=$2 AND NOT retired").bind(d).bind(id).bind(input.name.trim()).bind(input.enabled).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    if !input.enabled {
        sqlx::query("UPDATE customer_provider_authorizations SET revoked=true,delivery_ciphertext=NULL WHERE identity_directory_id=$1 AND client_id=$2 AND NOT revoked").bind(d).bind(before.client_id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    }
    let row = view(&mut tx, d, id).await?;
    directory_audit(&mut tx, a, d, "agent.configured", id, row.revision).await?;
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(no_store(row))
}
/// Lists the actor's provider-defined permission allowances.
#[utoipa::path(get,operation_id="agent_binding_list",path="/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}/bindings",params(("identity_directory_id"=Uuid,Path),("agent_id"=Uuid,Path)),responses((status=200,description="Completed",body=AgentBindingsView),(status=404,description="Not found",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn bindings(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((d, id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    let a = actor(&state, &headers).await?;
    let mut tx = state
        .store
        .transaction()
        .await
        .map_err(|_| Error::Unavailable)?;
    authorize_directory(&mut tx, a, d, "agents.read").await?;
    let agent = view(&mut tx, d, id).await?;
    let items=sqlx::query_as("SELECT b.connector_id,p.name,b.allowed_scopes AS scopes,b.authorization_duration_seconds,b.enabled,b.revision FROM customer_provider_bindings b JOIN customer_connector_registrations p ON (p.identity_directory_id,p.id)=(b.identity_directory_id,b.connector_id) WHERE b.identity_directory_id=$1 AND b.client_id=$2 ORDER BY b.connector_id LIMIT 100").bind(d).bind(agent.client_id).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(no_store(AgentBindingsView {
        items,
        next_cursor: None,
    }))
}
/// Adds/revises a provider allowance; existing customer consent is not expanded.
#[utoipa::path(post,operation_id="agent_binding_create",path="/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}/bindings",params(("identity_directory_id"=Uuid,Path),("agent_id"=Uuid,Path)),request_body=SelectedProvider,responses((status=200,description="Completed",body=crate::transport::Completed),(status=400,description="Invalid request",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn add_binding(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((d, id)): Path<(Uuid, Uuid)>,
    SafeJson(input): SafeJson<SelectedProvider>,
) -> Result<Response, ApiError> {
    let a = actor(&state, &headers).await?;
    let mut tx = state
        .store
        .transaction()
        .await
        .map_err(|_| Error::Unavailable)?;
    write_permissions(&mut tx, a, d).await?;
    let agent = view(&mut tx, d, id).await?;
    binding(&mut tx, d, agent.client_id, &input, a).await?;
    directory_audit(&mut tx, a, d, "agent.provider_bound", id, agent.revision).await?;
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(no_store(crate::transport::Completed {
        status: "completed",
    }))
}
/// Disables one provider allowance and revokes only matching application grants.
#[utoipa::path(post,operation_id="agent_binding_remove",path="/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}/bindings/{connector_id}/remove",params(("identity_directory_id"=Uuid,Path),("agent_id"=Uuid,Path),("connector_id"=Uuid,Path)),request_body=RemoveBindingBody,responses((status=200,description="Completed",body=crate::transport::Completed),(status=409,description="Revision conflict",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn remove_binding(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((d, id, connector)): Path<(Uuid, Uuid, Uuid)>,
    SafeJson(input): SafeJson<RemoveBindingBody>,
) -> Result<Response, ApiError> {
    let a = actor(&state, &headers).await?;
    let mut tx = state
        .store
        .transaction()
        .await
        .map_err(|_| Error::Unavailable)?;
    write_permissions(&mut tx, a, d).await?;
    let agent = view(&mut tx, d, id).await?;
    let changed=sqlx::query("UPDATE customer_provider_bindings SET enabled=false,revision=revision+1 WHERE identity_directory_id=$1 AND client_id=$2 AND connector_id=$3 AND revision=$4").bind(d).bind(agent.client_id).bind(connector).bind(i64::try_from(input.expected_revision).map_err(|_|Error::Invalid)?).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?.rows_affected();
    if changed != 1 {
        return Err(Error::Conflict.into());
    }
    sqlx::query("UPDATE customer_provider_authorizations SET revoked=true,delivery_ciphertext=NULL WHERE identity_directory_id=$1 AND client_id=$2 AND connector_id=$3 AND NOT revoked").bind(d).bind(agent.client_id).bind(connector).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    directory_audit(&mut tx, a, d, "agent.provider_removed", id, agent.revision).await?;
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(no_store(crate::transport::Completed {
        status: "completed",
    }))
}
/// Lists eligible confidential applications and configured provider scopes.
#[utoipa::path(get,operation_id="agent_options",path="/v1/admin/identity-directories/{identity_directory_id}/agent-options",params(("identity_directory_id"=Uuid,Path)),responses((status=200,description="Completed",body=AgentChoicesView)),security(("bearerAuth"=[])))]
pub(crate) async fn options(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(d): Path<Uuid>,
) -> Result<Response, ApiError> {
    let a = actor(&state, &headers).await?;
    let mut tx = state
        .store
        .transaction()
        .await
        .map_err(|_| Error::Unavailable)?;
    authorize_directory(&mut tx, a, d, "agents.read").await?;
    let rows:Vec<(Uuid,String)>=sqlx::query_as("SELECT id,name FROM customer_clients WHERE identity_directory_id=$1 AND enabled AND NOT retired AND authentication='client_secret_basic' AND authorization_code AND require_pkce AND NOT client_credentials AND secret_verifier IS NOT NULL ORDER BY id LIMIT 100").bind(d).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    let clients = rows
        .into_iter()
        .map(|(id, name)| AgentChoice { id, name })
        .collect();
    let connectors=sqlx::query_as("SELECT id AS connector_id,name,required_scopes AS scopes,3600 AS authorization_duration_seconds,enabled,revision FROM customer_connector_registrations WHERE identity_directory_id=$1 AND enabled AND NOT retired AND secret_ciphertext IS NOT NULL ORDER BY id LIMIT 100").bind(d).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(no_store(AgentChoicesView {
        clients,
        connectors,
    }))
}
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new().route("/v1/admin/identity-directories/{identity_directory_id}/agents/provision",post(provision))
    .route("/v1/admin/identity-directories/{identity_directory_id}/agents",get(list).post(create))
    .route("/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}",get(read).patch(update))
    .route("/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}/bindings",get(bindings).post(add_binding))
    .route("/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}/bindings/{connector_id}/remove",post(remove_binding))
    .route("/v1/admin/identity-directories/{identity_directory_id}/agent-options",get(options))
}
