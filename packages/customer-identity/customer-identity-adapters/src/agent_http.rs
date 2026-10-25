//! Agent administration; these operations never issue customer authority.
use crate::{
    business_http::{BusinessState, bearer, no_store},
    transport::{ApiError, SafeJson, SafePath as Path},
};
use axum::{Router, extract::State, http::HeaderMap, response::Response, routing::get};
use customer_identity_application::agent::{Agent, AgentBindings, Agents, ConfigureAgent};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;
/// Safe software actor registration and immutable invocation mapping.
#[derive(Serialize, ToSchema)]
pub struct AgentView {
    /// Directory-local agent selector.
    pub id: Uuid,
    /// Customer-visible name.
    pub name: String,
    /// Existing confidential interactive application.
    pub client_id: Uuid,
    /// Initial connected service; add further services through agent bindings.
    pub connector_id: Uuid,
    /// Already-allowed local action scope.
    pub scope_id: Uuid,
    /// Exact invocation resource audience.
    pub audience: String,
    /// The initial binding action.
    pub action: String,
    /// Explicit registration eligibility.
    pub enabled: bool,
    /// Optimistic update revision.
    pub revision: u64,
    /// Consent mapping generation.
    pub mapping_revision: u64,
}
/// Bounded directory-authorized catalog.
#[derive(Serialize, ToSchema)]
pub struct AgentPage {
    /// Registered agents only; no customer connections or tokens.
    pub items: Vec<AgentView>,
    /// Bounded setup catalog has no continuation.
    pub next_cursor: Option<String>,
}
/// References existing configuration. No entitlement is created by registration.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigureAgentBody {
    /// A recognizable name shown at customer consent.
    pub name: String,
    /// Confidential authorization-code application with a registered callback and secret.
    pub client_id: Uuid,
    /// Initial connected service; each additional binding has separate consent.
    pub connector_id: Uuid,
    /// Existing scope already allowed for this application.
    pub scope_id: Uuid,
    /// Enable only after configuring application assignments and customer roles.
    pub enabled: bool,
    /// Current revision for an update; omit on creation.
    pub expected_revision: Option<u64>,
}
fn dto(a: Agent) -> AgentView {
    AgentView {
        id: *a.id.as_uuid(),
        name: a.name,
        client_id: *a.client_id.as_uuid(),
        connector_id: *a.connector_id.as_uuid(),
        scope_id: *a.scope_id.as_uuid(),
        audience: a.audience,
        action: a.action,
        enabled: a.enabled,
        revision: a.revision,
        mapping_revision: a.mapping_revision,
    }
}
/// Directory-authorized agent list.
#[utoipa::path(get,operation_id="agent_list",path="/v1/admin/identity-directories/{identity_directory_id}/agents",params(("identity_directory_id"=Uuid,Path)),responses((status=200,description="Completed",body=AgentPage),(status=400,description="Application, connector or scope is ineligible",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or mapping conflict",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn list(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(directory): Path<Uuid>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let items = state
        .store
        .agents(actor, IdentityDirectoryId::from_uuid(directory))
        .await?
        .into_iter()
        .map(dto)
        .collect();
    Ok(no_store(AgentPage {
        items,
        next_cursor: None,
    }))
}
/// Directory-authorized agent read.
#[utoipa::path(get,operation_id="agent_read",path="/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}",params(("identity_directory_id"=Uuid,Path), ("agent_id"=Uuid,Path)),responses((status=200,description="Completed",body=AgentView),(status=400,description="Application, connector or scope is ineligible",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or mapping conflict",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn read(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    Ok(no_store(dto(state
        .store
        .agent(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(id),
        )
        .await?)))
}
/// Directory-authorized agent create.
#[utoipa::path(post,operation_id="agent_create",path="/v1/admin/identity-directories/{identity_directory_id}/agents",params(("identity_directory_id"=Uuid,Path)),request_body=ConfigureAgentBody,responses((status=200,description="Completed",body=AgentView),(status=400,description="Application, connector or scope is ineligible",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or mapping conflict",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn create(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(directory): Path<Uuid>,
    SafeJson(input): SafeJson<ConfigureAgentBody>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    Ok(no_store(dto(state
        .store
        .configure_agent(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            None,
            ConfigureAgent {
                name: input.name,
                client_id: IdentityId::from_uuid(input.client_id),
                connector_id: IdentityId::from_uuid(input.connector_id),
                scope_id: IdentityId::from_uuid(input.scope_id),
                enabled: input.enabled,
                expected_revision: input.expected_revision,
            },
        )
        .await?)))
}
/// Directory-authorized agent update.
#[utoipa::path(patch,operation_id="agent_update",path="/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}",params(("identity_directory_id"=Uuid,Path), ("agent_id"=Uuid,Path)),request_body=ConfigureAgentBody,responses((status=200,description="Completed",body=AgentView),(status=400,description="Application, connector or scope is ineligible",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Revision or mapping conflict",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn update(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, id)): Path<(Uuid, Uuid)>,
    SafeJson(input): SafeJson<ConfigureAgentBody>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    Ok(no_store(dto(state
        .store
        .configure_agent(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            Some(IdentityId::from_uuid(id)),
            ConfigureAgent {
                name: input.name,
                client_id: IdentityId::from_uuid(input.client_id),
                connector_id: IdentityId::from_uuid(input.connector_id),
                scope_id: IdentityId::from_uuid(input.scope_id),
                enabled: input.enabled,
                expected_revision: input.expected_revision,
            },
        )
        .await?)))
}
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new()
        .route("/v1/admin/identity-directories/{identity_directory_id}/agents/provision",axum::routing::post(provision))
        .route("/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}/bindings",get(bindings).post(add_binding))
        .route("/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}/bindings/{connector_id}/remove",axum::routing::post(remove_binding))
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/agent-options",
            get(options),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/agents",
            get(list).post(create),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}",
            get(read).patch(update),
        )
}

/// Existing setup resource label and selector.
#[derive(Serialize, ToSchema)]
pub struct AgentChoiceView {
    /// Resource selector.
    pub id: Uuid,
    /// Human-readable name.
    pub name: String,
}
/// Setup choices never confer assignments or customer authority.
#[derive(Serialize, ToSchema)]
pub struct AgentOptions {
    /// Eligible confidential interactive applications.
    pub clients: Vec<AgentChoiceView>,
    /// Configured connected services.
    pub connectors: Vec<AgentChoiceView>,
    /// Enabled local resource scopes.
    pub scopes: Vec<AgentChoiceView>,
}
/// Loads directory-authorized setup choices; selected relationships are revalidated on save.
#[utoipa::path(get,operation_id="agent_options",path="/v1/admin/identity-directories/{identity_directory_id}/agent-options",params(("identity_directory_id"=Uuid,Path)),responses((status=200,description="Setup choices",body=AgentOptions),(status=403,description="Forbidden",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn options(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(directory): Path<Uuid>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let choices = state
        .store
        .agent_choices(actor, IdentityDirectoryId::from_uuid(directory))
        .await?;
    let project = |rows: Vec<customer_identity_application::agent::AgentChoice>| {
        rows.into_iter()
            .map(|r| AgentChoiceView {
                id: *r.id.as_uuid(),
                name: r.name,
            })
            .collect()
    };
    Ok(no_store(AgentOptions {
        clients: project(choices.clients),
        connectors: project(choices.connectors),
        scopes: project(choices.scopes),
    }))
}

/// Safe independent connector mapping.
#[derive(Serialize, ToSchema)]
pub struct BindingView {
    /// Selected connected service.
    pub connector_id: Uuid,
    /// Service display name.
    pub name: String,
    /// Local scope already allowed by the application.
    pub scope_id: Uuid,
    /// Exact action audience.
    pub audience: String,
    /// Allowed server-side action.
    pub action: String,
    /// Binding availability.
    pub enabled: bool,
    /// Optimistic update revision.
    pub revision: u64,
}
/// Directory-local binding list.
#[derive(Serialize, ToSchema)]
pub struct BindingPage {
    /// Registered service bindings.
    pub items: Vec<BindingView>,
}
/// References existing resources without granting customer consent.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AddBinding {
    /// Connected service identifier.
    pub connector_id: Uuid,
    /// Optional legacy scope; omit to use the connected app action scope automatically.
    pub scope_id: Option<Uuid>,
}
/// Lists independent bindings for one agent.
#[utoipa::path(get,operation_id="agent_binding_list",path="/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}/bindings",params(("identity_directory_id"=Uuid,Path),("agent_id"=Uuid,Path)),responses((status=200,description="Bindings",body=BindingPage)),security(("bearerAuth"=[])))]
pub(crate) async fn bindings(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, agent)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let rows = state
        .store
        .agent_bindings(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(agent),
        )
        .await?;
    Ok(no_store(BindingPage {
        items: rows
            .into_iter()
            .map(|b| BindingView {
                connector_id: *b.connector_id.as_uuid(),
                name: b.name,
                scope_id: *b.scope_id.as_uuid(),
                audience: b.audience,
                action: b.action,
                enabled: b.enabled,
                revision: b.revision,
            })
            .collect(),
    }))
}
/// Adds a separately consented connector binding.
#[utoipa::path(post,operation_id="agent_binding_create",path="/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}/bindings",params(("identity_directory_id"=Uuid,Path),("agent_id"=Uuid,Path)),request_body=AddBinding,responses((status=200,description="Added",body=crate::transport::Completed)),security(("bearerAuth"=[])))]
pub(crate) async fn add_binding(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, agent)): Path<(Uuid, Uuid)>,
    SafeJson(input): SafeJson<AddBinding>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    state
        .store
        .add_agent_binding(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(agent),
            IdentityId::from_uuid(input.connector_id),
            input.scope_id.map(IdentityId::from_uuid),
        )
        .await?;
    Ok(no_store(crate::transport::Completed {
        status: "completed",
    }))
}
/// Revokes only the selected service mapping and its grants.
#[utoipa::path(post,operation_id="agent_binding_remove",path="/v1/admin/identity-directories/{identity_directory_id}/agents/{agent_id}/bindings/{connector_id}/remove",params(("identity_directory_id"=Uuid,Path),("agent_id"=Uuid,Path),("connector_id"=Uuid,Path)),request_body=crate::transport::ExpectedRevision,responses((status=200,description="Removed",body=crate::transport::Completed)),security(("bearerAuth"=[])))]
pub(crate) async fn remove_binding(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((directory, agent, connector)): Path<(Uuid, Uuid, Uuid)>,
    SafeJson(input): SafeJson<crate::transport::ExpectedRevision>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    state
        .store
        .remove_agent_binding(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            IdentityId::from_uuid(agent),
            IdentityId::from_uuid(connector),
            input.expected_revision,
        )
        .await?;
    Ok(no_store(crate::transport::Completed {
        status: "completed",
    }))
}

/// Supported action selected by the administrator, never an upstream scope or URL.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SelectedActionBody {
    /// Connected app in this directory.
    pub connector_id: Uuid,
    /// Action from the connector catalog.
    pub action: String,
}
/// Guided first-class actor creation; the client and local scope allowances are automatic.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProvisionAgentBody {
    /// Name customers will see when approving this agent.
    pub name: String,
    /// Exact backend callback URLs; HTTPS or loopback HTTP for development.
    pub redirect_uris: Vec<String>,
    /// Select one supported action for each connected service, up to 32 services.
    pub actions: Vec<SelectedActionBody>,
}
/// One-time response; subsequent reads expose only the safe actor metadata.
#[derive(Serialize, ToSchema)]
pub struct ProvisionedAgentView {
    /// First-class actor and its automatically provisioned client.
    pub agent: AgentView,
    /// Store once in the agent backend's secret manager. Never returned by reads.
    pub client_secret: String,
}
/// Atomically provisions a first-class actor and its dedicated OAuth client.
#[utoipa::path(post,operation_id="agent_provision",path="/v1/admin/identity-directories/{identity_directory_id}/agents/provision",params(("identity_directory_id"=Uuid,Path)),request_body=ProvisionAgentBody,responses((status=200,description="Provisioned; save the secret once",body=ProvisionedAgentView),(status=400,description="Invalid callback or connector action",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn provision(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(directory): Path<Uuid>,
    SafeJson(input): SafeJson<ProvisionAgentBody>,
) -> Result<Response, ApiError> {
    use customer_identity_application::agent::{
        AgentProvisioning, ProvisionAgent, SelectedAgentAction,
    };
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let issued = state
        .store
        .provision_agent(
            actor,
            IdentityDirectoryId::from_uuid(directory),
            ProvisionAgent {
                name: input.name,
                redirect_uris: input.redirect_uris,
                actions: input
                    .actions
                    .into_iter()
                    .map(|a| SelectedAgentAction {
                        connector_id: IdentityId::from_uuid(a.connector_id),
                        action: a.action,
                    })
                    .collect(),
            },
        )
        .await?;
    Ok(no_store(ProvisionedAgentView {
        agent: dto(issued.agent),
        client_secret: issued.secret.expose_secret().into(),
    }))
}
