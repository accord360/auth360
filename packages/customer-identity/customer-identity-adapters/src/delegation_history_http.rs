//! Owner-scoped delegation history, separate from administrator authority and credential custody.
use crate::{
    business_http::{BusinessState, bearer, no_store},
    directory_store::authorize_directory,
    transport::{ApiError, SafePath as Path, SafeQuery as Query},
};
use axum::{Router, extract::State, http::HeaderMap, response::Response, routing::get};
use customer_identity_application::administration::AdministrationError as Error;
use identity_core_domain::identity::{IdentityDirectoryId, IdentityScope};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

/// Server-side filters and bounded chronological keyset pagination.
#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub struct HistoryQuery {
    /// At most 100 events, default 25.
    pub limit: Option<u16>,
    /// Last event from the same authorized result set.
    pub cursor: Option<Uuid>,
    /// Registered application filter.
    pub client_id: Option<Uuid>,
    /// Service filter.
    pub connector_id: Option<Uuid>,
    /// Fixed outcome suffix, for example consented, denied or revoked.
    pub outcome: Option<String>,
}
/// Fixed safe event projection: no arbitrary audit payload or upstream response.
#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct DelegationEvent {
    pub id: Uuid,
    pub actor_id: Option<Uuid>,
    pub actor_kind: String,
    /// Current display name; immutable actor reference remains separately available.
    pub actor_name: String,
    pub client_id: Option<Uuid>,
    pub application: Option<String>,
    pub connector_id: Option<Uuid>,
    pub service: Option<String>,
    pub connection_id: Option<Uuid>,
    pub account_email: Option<String>,
    pub action: String,
    pub scopes: Vec<String>,
    pub authorization_duration_seconds: Option<i64>,
    pub expires_at_seconds: Option<i64>,
    pub connection_generation: Option<i64>,
    pub occurred_at_seconds: i64,
}
/// A chronological page; expiration describes a deadline, not a fabricated event.
#[derive(Serialize, ToSchema)]
pub struct DelegationHistory {
    pub items: Vec<DelegationEvent>,
    pub next_cursor: Option<String>,
}

async fn history(
    state: &BusinessState,
    headers: &HeaderMap,
    directory: Uuid,
    query: HistoryQuery,
    administrator: bool,
) -> Result<Response, ApiError> {
    let limit = query.limit.unwrap_or(25);
    if !(1..=100).contains(&limit)
        || query.outcome.as_deref().is_some_and(|value| {
            ![
                "consented",
                "denied",
                "revoked",
                "credential_delivered",
                "duration_configured",
                "rejected",
            ]
            .contains(&value)
        })
    {
        return Err(Error::Invalid.into());
    }
    let token = bearer(headers)?;
    let administrator_context = if administrator {
        Some(state.store.administrator_context(&token).await?)
    } else {
        None
    };
    let mut tx = state
        .store
        .transaction()
        .await
        .map_err(|_| Error::Unavailable)?;
    let owner = if let Some(actor) = administrator_context {
        authorize_directory(&mut tx, actor, directory, "audit.read").await?;
        None
    } else {
        Some(
            state
                .store
                .actor(
                    &mut tx,
                    IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(directory),
                    },
                    &token,
                    false,
                )
                .await?
                .owner,
        )
    };
    let items: Vec<DelegationEvent> = sqlx::query_as(
        "WITH events AS (
          SELECT e.id,e.user_id AS actor_id,'customer'::text AS actor_kind,e.client_id,e.action,e.target_id,e.delegation_details,e.created_at
          FROM customer_protocol_audit e WHERE e.identity_directory_id=$1 AND ($2::uuid IS NULL OR e.user_id=$2) AND e.action LIKE 'provider_authorization.%'
          UNION ALL
          SELECT e.id,e.administrator_id,'administrator',NULL::uuid,e.action,e.target_id,e.delegation_details,e.created_at
          FROM customer_administration_audit e WHERE e.identity_directory_id=$1 AND $2::uuid IS NULL AND e.action='agent.duration_configured'
        ), projected AS (
          SELECT e.id,e.actor_id,e.actor_kind,coalesce(e.client_id,(e.delegation_details->>'client_id')::uuid) AS client_id,cl.name AS application,
            coalesce(g.connector_id,(e.delegation_details->>'connector_id')::uuid) AS connector_id,p.name AS service,
            coalesce(g.connection_id,(e.delegation_details->>'connection_id')::uuid) AS connection_id,c.account_email,e.action,
            coalesce(g.approved_scopes,ARRAY(SELECT jsonb_array_elements_text(coalesce(e.delegation_details->'scopes','[]'::jsonb)))) AS scopes,
            coalesce((e.delegation_details->>'authorization_duration_seconds')::bigint,(approval.delegation_details->>'authorization_duration_seconds')::bigint) AS authorization_duration_seconds,
            coalesce(g.expires_at_seconds,(e.delegation_details->>'expires_at_seconds')::bigint) AS expires_at_seconds,
            coalesce(g.connection_generation,(e.delegation_details->>'connection_generation')::bigint) AS connection_generation,e.created_at
          FROM events e LEFT JOIN customer_provider_authorizations g ON g.identity_directory_id=$1 AND g.id=e.target_id
          LEFT JOIN customer_protocol_audit approval ON approval.identity_directory_id=$1 AND approval.target_id=e.target_id AND approval.action='provider_authorization.consented'
          LEFT JOIN customer_clients cl ON cl.identity_directory_id=$1 AND cl.id=coalesce(e.client_id,(e.delegation_details->>'client_id')::uuid)
          LEFT JOIN customer_connector_registrations p ON p.identity_directory_id=$1 AND p.id=coalesce(g.connector_id,(e.delegation_details->>'connector_id')::uuid)
          LEFT JOIN customer_connections c ON c.identity_directory_id=$1 AND c.id=coalesce(g.connection_id,(e.delegation_details->>'connection_id')::uuid) AND ($2::uuid IS NULL OR c.user_id=$2)
        ), filtered AS (
          SELECT * FROM projected WHERE ($3::uuid IS NULL OR client_id=$3) AND ($4::uuid IS NULL OR connector_id=$4)
            AND ($5::text IS NULL OR split_part(action,'.',2)=$5)
        ) SELECT id,actor_id,actor_kind,coalesce((SELECT display_name FROM customer_users WHERE identity_directory_id=$1 AND id=actor_id),(SELECT display_name FROM customer_administrators WHERE id=actor_id),'Unknown actor') AS actor_name,client_id,application,connector_id,service,connection_id,account_email,action,scopes,authorization_duration_seconds,expires_at_seconds,connection_generation,
          floor(extract(epoch FROM created_at))::bigint AS occurred_at_seconds FROM filtered
          WHERE ($6::uuid IS NULL OR (created_at,id)<(SELECT created_at,id FROM filtered WHERE id=$6)) ORDER BY created_at DESC,id DESC LIMIT $7"
    ).bind(directory).bind(owner).bind(query.client_id).bind(query.connector_id).bind(query.outcome).bind(query.cursor).bind(i64::from(limit))
      .fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
    let next_cursor = (items.len() == usize::from(limit))
        .then(|| items.last().expect("nonempty bounded page").id.to_string());
    tx.commit().await.map_err(|_| Error::Unavailable)?;
    Ok(no_store(DelegationHistory { items, next_cursor }))
}

/// Reads only the signed-in customer's consent and delivery history.
#[utoipa::path(get,operation_id="delegation_history",path="/v1/identity-directories/{identity_directory_id}/me/access-history",params(("identity_directory_id"=Uuid,Path),HistoryQuery),responses((status=200,description="Owned delegation history",body=DelegationHistory),(status=400,description="Invalid filters",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn customer(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(directory): Path<Uuid>,
    Query(query): Query<HistoryQuery>,
) -> Result<Response, ApiError> {
    history(&state, &headers, directory, query, false).await
}
/// Reads exact-directory delegation history with current audit.read authority.
#[utoipa::path(get,operation_id="delegation_audit_history",path="/v1/admin/identity-directories/{identity_directory_id}/access-history",params(("identity_directory_id"=Uuid,Path),HistoryQuery),responses((status=200,description="Authorized directory delegation history",body=DelegationHistory),(status=403,description="Forbidden",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn administrator(
    State(state): State<Arc<BusinessState>>,
    headers: HeaderMap,
    Path(directory): Path<Uuid>,
    Query(query): Query<HistoryQuery>,
) -> Result<Response, ApiError> {
    history(&state, &headers, directory, query, true).await
}

pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new()
        .route(
            "/v1/identity-directories/{identity_directory_id}/me/access-history",
            get(customer),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/access-history",
            get(administrator),
        )
}
