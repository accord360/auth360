//! Customer-owned provider authorization controls, without provider credential disclosure.
use crate::{
    business_http::{BusinessState, bearer, no_store},
    transport::{ApiError, PageQuery, SafePath as Path, SafeQuery as Query},
};
use axum::{
    Router,
    extract::State,
    http::HeaderMap,
    response::Response,
    routing::{get, post},
};
use customer_identity_application::administration::AdministrationError as Error;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityScope};
use serde::Serialize;
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;

/// Safe owner-only grant metadata; no provider or local token material.
#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct AgentAccessView {
    /// Provider authorization selector.
    pub id: Uuid,
    /// Consented application's display name.
    pub name: String,
    /// Provider connector name.
    pub service: String,
    /// Verified external account identifier.
    pub account_subject: String,
    /// Exact customer-approved provider permissions.
    pub scopes: Vec<String>,
    /// Current local delivery state.
    pub status: String,
    /// Local authorization expiry, not a guarantee of upstream credential expiry.
    pub expires_at: i64,
}
/// Bounded provider approvals page.
#[derive(Serialize, ToSchema)]
pub struct AgentAccessPage {
    /// Owned provider authorizations.
    pub items: Vec<AgentAccessView>,
    /// Keyset continuation.
    pub next_cursor: Option<String>,
}
const FIELDS: &str = "g.id,cl.name,p.name AS service,c.upstream_subject AS account_subject,g.approved_scopes AS scopes,g.expires_at_seconds AS expires_at,CASE WHEN g.revoked THEN 'revoked' WHEN g.expires_at_seconds<=floor(extract(epoch FROM clock_timestamp())) THEN 'expired' WHEN NOT p.enabled OR p.retired OR NOT cl.enabled OR cl.retired OR NOT b.enabled OR NOT d.allow_agent_delegation OR d.status<>'active' OR u.status<>'active' OR u.security_revision<>g.security_revision THEN 'disabled' WHEN c.status<>'ready' OR c.consent_generation<>g.connection_generation OR b.revision<>g.binding_revision OR p.revision<>g.connector_revision THEN 'reconnect_required' ELSE 'active' END AS status";
const JOINS: &str = "FROM customer_provider_authorizations g JOIN identity_directories d ON d.id=g.identity_directory_id JOIN customer_users u ON (u.identity_directory_id,u.id)=(g.identity_directory_id,g.user_id) JOIN customer_clients cl ON (cl.identity_directory_id,cl.id)=(g.identity_directory_id,g.client_id) JOIN customer_connector_registrations p ON (p.identity_directory_id,p.id)=(g.identity_directory_id,g.connector_id) JOIN customer_connections c ON (c.identity_directory_id,c.id,c.user_id)=(g.identity_directory_id,g.connection_id,g.user_id) JOIN customer_provider_bindings b ON (b.identity_directory_id,b.client_id,b.connector_id)=(g.identity_directory_id,g.client_id,g.connector_id)";
/// Lists the current customer's provider approvals.
#[utoipa::path(get,operation_id="agent_access_list",path="/v1/identity-directories/{identity_directory_id}/me/agent-grants",params(("identity_directory_id"=Uuid,Path),PageQuery),responses((status=200,description="Completed",body=AgentAccessPage),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn list(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(d): Path<Uuid>,
    Query(query): Query<PageQuery>,
) -> Result<Response, ApiError> {
    let (limit, cursor) = query.validate()?;
    let after = cursor
        .map(|c| Uuid::parse_str(&c))
        .transpose()
        .map_err(|_| Error::Invalid)?;
    let mut tx = state
        .store
        .transaction()
        .await
        .map_err(|_| Error::Unavailable)?;
    let owner = state
        .store
        .actor(
            &mut tx,
            IdentityScope::Application {
                directory_id: IdentityDirectoryId::from_uuid(d),
            },
            &bearer(&headers)?,
            false,
        )
        .await?;
    let items:Vec<AgentAccessView>=sqlx::query_as(&format!("SELECT {FIELDS} {JOINS} WHERE g.identity_directory_id=$1 AND g.user_id=$2 AND ($3::uuid IS NULL OR g.id>$3) ORDER BY g.id LIMIT $4"))
        .bind(d).bind(owner.owner).bind(after).bind(i64::from(limit)).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    let next_cursor = if items.len() == usize::from(limit) {
        items.last().map(|v| v.id.to_string())
    } else {
        None
    };
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(no_store(AgentAccessPage { items, next_cursor }))
}
/// Reads one owned provider authorization without credentials.
#[utoipa::path(get,operation_id="agent_access_read",path="/v1/identity-directories/{identity_directory_id}/me/agent-grants/{grant_id}",params(("identity_directory_id"=Uuid,Path),("grant_id"=Uuid,Path)),responses((status=200,description="Completed",body=AgentAccessView),(status=404,description="Not found",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn read(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((d, id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    let mut tx = state
        .store
        .transaction()
        .await
        .map_err(|_| Error::Unavailable)?;
    let owner = state
        .store
        .actor(
            &mut tx,
            IdentityScope::Application {
                directory_id: IdentityDirectoryId::from_uuid(d),
            },
            &bearer(&headers)?,
            false,
        )
        .await?;
    let row: AgentAccessView = sqlx::query_as(&format!(
        "SELECT {FIELDS} {JOINS} WHERE g.identity_directory_id=$1 AND g.user_id=$2 AND g.id=$3"
    ))
    .bind(d)
    .bind(owner.owner)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| Error::Unavailable)?
    .ok_or(Error::NotFound)?;
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(no_store(row))
}
/// Revokes future backend credential delivery; already issued provider tokens may remain usable.
#[utoipa::path(post,operation_id="agent_access_revoke",path="/v1/identity-directories/{identity_directory_id}/me/agent-grants/{grant_id}/revoke",params(("identity_directory_id"=Uuid,Path),("grant_id"=Uuid,Path)),responses((status=200,description="Completed",body=crate::transport::Completed),(status=404,description="Not found",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn revoke(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path((d, id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    let mut tx = state
        .store
        .transaction()
        .await
        .map_err(|_| Error::Unavailable)?;
    let owner = state
        .store
        .actor(
            &mut tx,
            IdentityScope::Application {
                directory_id: IdentityDirectoryId::from_uuid(d),
            },
            &bearer(&headers)?,
            false,
        )
        .await?;
    let row:Option<(Uuid,bool)>=sqlx::query_as("SELECT client_id,revoked FROM customer_provider_authorizations WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3 FOR UPDATE")
        .bind(d).bind(id).bind(owner.owner).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    let (client, revoked) = row.ok_or(Error::NotFound)?;
    if !revoked {
        sqlx::query("UPDATE customer_provider_authorizations SET revoked=true,delivery_ciphertext=NULL WHERE identity_directory_id=$1 AND id=$2").bind(d).bind(id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("INSERT INTO customer_protocol_audit(identity_directory_id,id,client_id,user_id,action,target_id) VALUES($1,$2,$3,$4,'provider_authorization.revoked',$5)").bind(d).bind(Uuid::new_v4()).bind(client).bind(owner.owner).bind(id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    }
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(no_store(crate::transport::Completed {
        status: "completed",
    }))
}
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new()
        .route(
            "/v1/identity-directories/{identity_directory_id}/me/agent-grants",
            get(list),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/me/agent-grants/{grant_id}",
            get(read),
        )
        .route(
            "/v1/identity-directories/{identity_directory_id}/me/agent-grants/{grant_id}/revoke",
            post(revoke),
        )
}
