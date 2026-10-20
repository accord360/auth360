//! Client access: which Realm Users may use which Clients, directly or through a Realm Group.
//!
//! Two mappings, kept deliberately distinct:
//!
//!   * `client_user_mappings` — access this Realm User holds in their own right.
//!   * `client_group_mappings` — access a Realm Group holds, inherited by its members.
//!
//! They are not merged, because revocation differs. A User who has both appears twice in an access
//! listing, and revoking the direct row must not be presented as removing access the Group still
//! confers — the console has to be able to say *which* one to remove.
//!
//! Nothing in the access path references a management identity. The retired
//! `client_user_assignments` carried a `workspace_id`, a `workspace_user_id`, and a
//! `realm_subject_id`; access here is a relationship between a Client and a Realm User in the same
//! Realm, and nothing else.
//!
//! This module is not yet routed: `unified_identity` remains authoritative until the cutover at
//! section 12.2.
#![allow(dead_code)]

use crate::contracts::permissions::ConsolePermission;
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};

use crate::{
    AppState,
    context::ManagementRequestContext,
    domain::new_id,
    error::KernelError,
    management_identity::no_store_headers,
    plane_audit::{self, AuditActor, AuditEvent, AuditTarget},
    realm_identity::require_realm_authority,
};

const MAX_ACCESS_ROWS: i64 = 500;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access",
            get(list_access),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/users",
            post(grant_user_access),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/users/{realm_user_id}/revoke",
            post(revoke_user_access),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/groups",
            post(grant_group_access),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/groups/{realm_group_id}/revoke",
            post(revoke_group_access),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/resolution",
            get(resolve_access),
        )
}

pub(crate) fn standalone_router() -> Router<AppState> {
    Router::new()
        .route(
            "/realm/{realm_id}/clients/{client_id}/access",
            get(list_access),
        )
        .route(
            "/realm/{realm_id}/clients/{client_id}/access/users",
            post(grant_user_access),
        )
        .route(
            "/realm/{realm_id}/clients/{client_id}/access/users/{realm_user_id}/revoke",
            post(revoke_user_access),
        )
        .route(
            "/realm/{realm_id}/clients/{client_id}/access/groups",
            post(grant_group_access),
        )
        .route(
            "/realm/{realm_id}/clients/{client_id}/access/groups/{realm_group_id}/revoke",
            post(revoke_group_access),
        )
        .route(
            "/realm/{realm_id}/clients/{client_id}/access/resolution",
            get(resolve_access),
        )
}

#[derive(serde::Deserialize)]
struct RealmClientPath {
    tenant_id: Option<String>,
    realm_id: String,
    client_id: String,
}
#[derive(serde::Deserialize)]
struct RealmClientUserPath {
    tenant_id: Option<String>,
    realm_id: String,
    client_id: String,
    realm_user_id: String,
}
#[derive(serde::Deserialize)]
struct RealmClientGroupPath {
    tenant_id: Option<String>,
    realm_id: String,
    client_id: String,
    realm_group_id: String,
}

/// Confirms the Client belongs to the Realm being addressed.
///
/// Without this a Client from another Realm could be named in a path whose Realm the caller does
/// administer, and the composite foreign key would be the only thing standing in the way.
async fn require_client_in_realm(
    executor: &mut sqlx::PgConnection,
    realm_id: &str,
    client_id: &str,
) -> Result<(), KernelError> {
    let found: Option<String> =
        sqlx::query_scalar("SELECT id FROM oauth_clients WHERE realm_id=$1 AND id=$2")
            .bind(realm_id)
            .bind(client_id)
            .fetch_optional(&mut *executor)
            .await?;
    found
        .map(|_| ())
        .ok_or_else(|| KernelError::not_found("client"))
}

// ---------------------------------------------------------------------------
// Grants
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct GrantUserAccessRequest {
    realm_user_id: String,
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct GrantGroupAccessRequest {
    realm_group_id: String,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct AccessGranted {
    mapping_id: String,
    revision: i64,
}

#[utoipa::path(
    post, path = "/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/users", operation_id = "client_access_grant_user_access", tag = "client_access",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("client_id" = String, Path)),
    request_body = GrantUserAccessRequest,
    responses(
        (status = 201, description = "Success", body = AccessGranted),
        (status = 200, description = "Success", body = AccessGranted),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security(("managementSession" = []))
)]
async fn grant_user_access(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmClientPath {
        tenant_id,
        realm_id,
        client_id,
    }): Path<RealmClientPath>,
    Json(input): Json<GrantUserAccessRequest>,
) -> Result<(StatusCode, HeaderMap, Json<AccessGranted>), KernelError> {
    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ClientManage,
    )
    .await?;
    require_client_in_realm(&mut transaction, &realm_id, &client_id).await?;

    // Access is granted to a usable account only: a `claim_required` User cannot sign in, so
    // granting them access would record authority nobody can exercise and nobody will revisit.
    let member: Option<String> = sqlx::query_scalar(
        "SELECT id FROM realm_users WHERE realm_id=$1 AND id=$2 AND status='active'",
    )
    .bind(&realm_id)
    .bind(&input.realm_user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let realm_user_id = member.ok_or_else(|| KernelError::not_found("realm user"))?;

    let mapping_id = new_id("cum");
    let granted: Option<i64> = sqlx::query_scalar(
        "INSERT INTO client_user_mappings(
            id, realm_id, client_id, realm_user_id, status, created_by_user_id
         ) VALUES($1, $2, $3, $4, 'active', $5)
         ON CONFLICT DO NOTHING
         RETURNING revision",
    )
    .bind(&mapping_id)
    .bind(&realm_id)
    .bind(&client_id)
    .bind(&realm_user_id)
    .bind(&context.user_id)
    .fetch_optional(&mut *transaction)
    .await?;

    let Some(revision) = granted else {
        // Already granted. Idempotent, and nothing is audited because nothing changed.
        let existing: (String, i64) = sqlx::query_as(
            "SELECT id, revision FROM client_user_mappings
             WHERE realm_id=$1 AND client_id=$2 AND realm_user_id=$3 AND revoked_at IS NULL",
        )
        .bind(&realm_id)
        .bind(&client_id)
        .bind(&realm_user_id)
        .fetch_one(&mut *transaction)
        .await?;
        transaction.commit().await?;
        return Ok((
            StatusCode::OK,
            no_store_headers(),
            Json(AccessGranted {
                mapping_id: existing.0,
                revision: existing.1,
            }),
        ));
    };

    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        &client_id,
        "client_user_mapping.granted",
        "client_user_mapping",
        &mapping_id,
    )
    .await?;
    transaction.commit().await?;

    Ok((
        StatusCode::CREATED,
        no_store_headers(),
        Json(AccessGranted {
            mapping_id,
            revision,
        }),
    ))
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/groups", params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("client_id" = String, Path)), request_body = GrantGroupAccessRequest, responses((status = 201, description = "Success", body = AccessGranted), (status = 200, description = "Already granted", body = AccessGranted)), security(("managementSession" = [])))]
async fn grant_group_access(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmClientPath {
        tenant_id,
        realm_id,
        client_id,
    }): Path<RealmClientPath>,
    Json(input): Json<GrantGroupAccessRequest>,
) -> Result<(StatusCode, HeaderMap, Json<AccessGranted>), KernelError> {
    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ClientManage,
    )
    .await?;
    require_client_in_realm(&mut transaction, &realm_id, &client_id).await?;

    let group: Option<String> = sqlx::query_scalar(
        "SELECT id FROM realm_groups WHERE realm_id=$1 AND id=$2 AND status='active'",
    )
    .bind(&realm_id)
    .bind(&input.realm_group_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let realm_group_id = group.ok_or_else(|| KernelError::not_found("realm group"))?;

    let mapping_id = new_id("cgm");
    let granted: Option<i64> = sqlx::query_scalar(
        "INSERT INTO client_group_mappings(
            id, realm_id, client_id, realm_group_id, status, created_by_user_id
         ) VALUES($1, $2, $3, $4, 'active', $5)
         ON CONFLICT DO NOTHING
         RETURNING revision",
    )
    .bind(&mapping_id)
    .bind(&realm_id)
    .bind(&client_id)
    .bind(&realm_group_id)
    .bind(&context.user_id)
    .fetch_optional(&mut *transaction)
    .await?;

    let Some(revision) = granted else {
        let existing: (String, i64) = sqlx::query_as(
            "SELECT id, revision FROM client_group_mappings
             WHERE realm_id=$1 AND client_id=$2 AND realm_group_id=$3 AND revoked_at IS NULL",
        )
        .bind(&realm_id)
        .bind(&client_id)
        .bind(&realm_group_id)
        .fetch_one(&mut *transaction)
        .await?;
        transaction.commit().await?;
        return Ok((
            StatusCode::OK,
            no_store_headers(),
            Json(AccessGranted {
                mapping_id: existing.0,
                revision: existing.1,
            }),
        ));
    };

    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        &client_id,
        "client_group_mapping.granted",
        "client_group_mapping",
        &mapping_id,
    )
    .await?;
    transaction.commit().await?;

    Ok((
        StatusCode::CREATED,
        no_store_headers(),
        Json(AccessGranted {
            mapping_id,
            revision,
        }),
    ))
}

#[utoipa::path(
    post, path = "/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/users/{realm_user_id}/revoke", operation_id = "client_access_revoke_user_access", tag = "client_access",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("client_id" = String, Path), ("realm_user_id" = String, Path)),
    responses(
        (status = 204, description = "Success"),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security(("managementSession" = []))
)]
async fn revoke_user_access(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmClientUserPath {
        tenant_id,
        realm_id,
        client_id,
        realm_user_id,
    }): Path<RealmClientUserPath>,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ClientManage,
    )
    .await?;

    let revoked: Option<String> = sqlx::query_scalar(
        "UPDATE client_user_mappings
         SET status='revoked', revoked_at=NOW(), revision=revision+1, updated_at=NOW()
         WHERE realm_id=$1 AND client_id=$2 AND realm_user_id=$3 AND revoked_at IS NULL
         RETURNING id",
    )
    .bind(&realm_id)
    .bind(&client_id)
    .bind(&realm_user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let mapping_id = revoked.ok_or_else(|| KernelError::not_found("client access"))?;

    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        &client_id,
        "client_user_mapping.revoked",
        "client_user_mapping",
        &mapping_id,
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/groups/{realm_group_id}/revoke", params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("client_id" = String, Path), ("realm_group_id" = String, Path)), responses((status = 204, description = "Success")), security(("managementSession" = [])))]
async fn revoke_group_access(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmClientGroupPath {
        tenant_id,
        realm_id,
        client_id,
        realm_group_id,
    }): Path<RealmClientGroupPath>,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ClientManage,
    )
    .await?;

    let revoked: Option<String> = sqlx::query_scalar(
        "UPDATE client_group_mappings
         SET status='revoked', revoked_at=NOW(), revision=revision+1, updated_at=NOW()
         WHERE realm_id=$1 AND client_id=$2 AND realm_group_id=$3 AND revoked_at IS NULL
         RETURNING id",
    )
    .bind(&realm_id)
    .bind(&client_id)
    .bind(&realm_group_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let mapping_id = revoked.ok_or_else(|| KernelError::not_found("client access"))?;

    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        &client_id,
        "client_group_mapping.revoked",
        "client_group_mapping",
        &mapping_id,
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Listing and resolution
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct ClientAccessListing {
    direct: Vec<DirectAccess>,
    groups: Vec<GroupAccess>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct DirectAccess {
    mapping_id: String,
    realm_user_id: String,
    display_name: String,
    revision: i64,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct GroupAccess {
    mapping_id: String,
    realm_group_id: String,
    name: String,
    revision: i64,
    member_count: i64,
}

#[utoipa::path(
    get, path = "/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access", operation_id = "client_access_list_access", tag = "client_access",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("client_id" = String, Path)),
    responses(
        (status = 200, description = "Success", body = ClientAccessListing),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security(("managementSession" = []))
)]
async fn list_access(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmClientPath {
        tenant_id,
        realm_id,
        client_id,
    }): Path<RealmClientPath>,
) -> Result<(HeaderMap, Json<ClientAccessListing>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_realm_authority(
        &mut connection,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ClientRead,
    )
    .await?;
    require_client_in_realm(&mut connection, &realm_id, &client_id).await?;

    let direct: Vec<(String, String, String, i64)> = sqlx::query_as(
        "SELECT m.id, m.realm_user_id, u.display_name, m.revision
         FROM client_user_mappings m
         JOIN realm_users u ON u.realm_id = m.realm_id AND u.id = m.realm_user_id
         WHERE m.realm_id=$1 AND m.client_id=$2 AND m.revoked_at IS NULL
         ORDER BY u.display_name, m.realm_user_id
         LIMIT $3",
    )
    .bind(&realm_id)
    .bind(&client_id)
    .bind(MAX_ACCESS_ROWS)
    .fetch_all(&mut *connection)
    .await?;

    let groups: Vec<(String, String, String, i64, i64)> = sqlx::query_as(
        "SELECT m.id, m.realm_group_id, g.name, m.revision,
                (SELECT count(*) FROM realm_group_user_mappings gm
                 WHERE gm.realm_group_id = g.id) AS member_count
         FROM client_group_mappings m
         JOIN realm_groups g ON g.realm_id = m.realm_id AND g.id = m.realm_group_id
         WHERE m.realm_id=$1 AND m.client_id=$2 AND m.revoked_at IS NULL
         ORDER BY g.name, m.realm_group_id
         LIMIT $3",
    )
    .bind(&realm_id)
    .bind(&client_id)
    .bind(MAX_ACCESS_ROWS)
    .fetch_all(&mut *connection)
    .await?;

    Ok((
        no_store_headers(),
        Json(ClientAccessListing {
            direct: direct
                .into_iter()
                .map(
                    |(mapping_id, realm_user_id, display_name, revision)| DirectAccess {
                        mapping_id,
                        realm_user_id,
                        display_name,
                        revision,
                    },
                )
                .collect(),
            groups: groups
                .into_iter()
                .map(
                    |(mapping_id, realm_group_id, name, revision, member_count)| GroupAccess {
                        mapping_id,
                        realm_group_id,
                        name,
                        revision,
                        member_count,
                    },
                )
                .collect(),
        }),
    ))
}

#[derive(Debug, serde::Deserialize)]
struct ResolutionQuery {
    realm_user_id: String,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub(crate) struct ResolvedClientAccess {
    pub realm_user_id: String,
    pub client_id: String,
    /// Whether access is held in the User's own right.
    pub direct: bool,
    /// The Groups conferring access, each named so the console can route a removal to the mapping
    /// that actually grants it rather than to the User.
    pub via_groups: Vec<String>,
    pub has_access: bool,
}

#[utoipa::path(get, path = "/tenants/{tenant_id}/realms/{realm_id}/clients/{client_id}/access/resolution", params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("client_id" = String, Path), ("realm_user_id" = String, Query)), responses((status = 200, description = "Success", body = ResolvedClientAccess)), security(("managementSession" = [])))]
async fn resolve_access(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmClientPath {
        tenant_id,
        realm_id,
        client_id,
    }): Path<RealmClientPath>,
    Query(query): Query<ResolutionQuery>,
) -> Result<(HeaderMap, Json<ResolvedClientAccess>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_realm_authority(
        &mut connection,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::ClientRead,
    )
    .await?;
    require_client_in_realm(&mut connection, &realm_id, &client_id).await?;

    let resolved = resolve(&mut connection, &realm_id, &client_id, &query.realm_user_id).await?;
    Ok((no_store_headers(), Json(resolved)))
}

/// Resolves whether one Realm User may use one Client, keeping the two sources apart.
///
/// Direct and Group-derived access are reported separately rather than unioned into a boolean,
/// because an administrator removing someone's access needs to know which mapping to remove.
/// Collapsing them is how "I revoked their access and they still have it" happens.
///
/// Neither source creates or consults a management identity, and neither invents a synthetic Realm
/// User: a Group confers access to the Users already mapped to it, and to nobody else.
pub(crate) async fn resolve(
    executor: &mut sqlx::PgConnection,
    realm_id: &str,
    client_id: &str,
    realm_user_id: &str,
) -> Result<ResolvedClientAccess, KernelError> {
    let direct: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM client_user_mappings m
            JOIN realm_users u ON u.realm_id = m.realm_id AND u.id = m.realm_user_id
            WHERE m.realm_id=$1 AND m.client_id=$2 AND m.realm_user_id=$3
              AND m.revoked_at IS NULL AND u.status='active'
         )",
    )
    .bind(realm_id)
    .bind(client_id)
    .bind(realm_user_id)
    .fetch_one(&mut *executor)
    .await?;

    // A disabled Group confers nothing, and neither does membership held by a User who is no
    // longer active.
    let via_groups: Vec<String> = sqlx::query_scalar(
        "SELECT m.realm_group_id
         FROM client_group_mappings m
         JOIN realm_groups g ON g.realm_id = m.realm_id AND g.id = m.realm_group_id
         JOIN realm_group_user_mappings gm
           ON gm.realm_id = m.realm_id AND gm.realm_group_id = m.realm_group_id
         JOIN realm_users u ON u.realm_id = gm.realm_id AND u.id = gm.realm_user_id
         WHERE m.realm_id=$1 AND m.client_id=$2 AND gm.realm_user_id=$3
           AND m.revoked_at IS NULL AND g.status='active' AND u.status='active'
         ORDER BY m.realm_group_id",
    )
    .bind(realm_id)
    .bind(client_id)
    .bind(realm_user_id)
    .fetch_all(&mut *executor)
    .await?;

    Ok(ResolvedClientAccess {
        realm_user_id: realm_user_id.to_owned(),
        client_id: client_id.to_owned(),
        has_access: direct || !via_groups.is_empty(),
        direct,
        via_groups,
    })
}

#[allow(clippy::too_many_arguments)]
async fn audit(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    context: &ManagementRequestContext,
    tenant_id: Option<&str>,
    realm_id: &str,
    client_id: &str,
    event_type: &str,
    target_kind: &str,
    target_id: &str,
) -> Result<(), KernelError> {
    plane_audit::append(
        transaction,
        AuditActor::management(context, tenant_id),
        AuditEvent::new(
            event_type,
            AuditTarget::new(target_kind, target_id)
                .in_realm(realm_id)
                .for_client(client_id),
        ),
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{
        Router,
        body::Body,
        http::{Method, Request, Response, StatusCode},
        middleware::from_fn_with_state,
    };
    use serde_json::{Value, json};
    use sqlx::PgPool;
    use tower::ServiceExt;

    use super::router;
    use crate::{
        AppState,
        communication::TestCommunication,
        config::SecurityConfig,
        management_identity::{
            public_router, require_management,
            tests::{decode, signup},
        },
    };

    fn access_app(pool: PgPool, communication: Arc<TestCommunication>) -> Router {
        let state = AppState::from_config(pool, SecurityConfig::for_tests("test"))
            .with_communication(communication);
        public_router()
            .merge(
                router()
                    .merge(crate::tenant_realms::router())
                    .merge(crate::realm_identity::router())
                    .merge(crate::realm_groups::router())
                    .layer(from_fn_with_state(state.clone(), require_management)),
            )
            .with_state(state)
    }

    async fn send(
        app: &Router,
        method: Method,
        uri: &str,
        session: &str,
        body: Option<Value>,
    ) -> Response<Body> {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header("cookie", format!("auth360_management_session={session}"));
        let body = match body {
            Some(body) => {
                request = request.header("content-type", "application/json");
                Body::from(serde_json::to_vec(&body).unwrap())
            }
            None => Body::empty(),
        };
        app.clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap()
    }

    /// An owner, a Realm, a Client in it, and one active Realm User.
    async fn fixture(
        app: &Router,
        pool: &PgPool,
        communication: &TestCommunication,
        email: &str,
        slug: &str,
    ) -> (String, String, String, String, String) {
        let verified = signup(app, communication, email).await;
        let session = verified["session_handle"].as_str().unwrap().to_owned();
        let tenant = verified["tenant_id"].as_str().unwrap().to_owned();
        let realm: Value = decode(
            send(
                app,
                Method::POST,
                &format!("/tenants/{tenant}/realms"),
                &session,
                Some(json!({
                    "slug": slug,
                    "name": slug
                })),
            )
            .await,
        )
        .await;
        let realm_id = realm["id"].as_str().unwrap().to_owned();

        // Clients are still created through the legacy control plane, so this inserts one
        // directly rather than pulling that surface into a Realm-plane test.
        let client_id = format!("cli_{slug}_app");
        sqlx::query(
            "INSERT INTO oauth_clients(
                id, realm_id, name, client_type, token_endpoint_auth_method, grant_types
             ) VALUES($1, $2, 'App', 'public', 'none', ARRAY['authorization_code'])",
        )
        .bind(&client_id)
        .bind(&realm_id)
        .execute(pool)
        .await
        .unwrap();

        let user: Value = decode(
            send(
                app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/users"),
                &session,
                Some(json!({ "display_name": "Ada", "email": "ada@example.com" })),
            )
            .await,
        )
        .await;
        let realm_user_id = user["id"].as_str().unwrap().to_owned();
        sqlx::query("UPDATE realm_users SET status='active' WHERE id=$1")
            .bind(&realm_user_id)
            .execute(pool)
            .await
            .unwrap();

        (session, tenant, realm_id, client_id, realm_user_id)
    }

    async fn resolution(
        app: &Router,
        session: &str,
        tenant: &str,
        realm_id: &str,
        client_id: &str,
        realm_user_id: &str,
    ) -> Value {
        decode(
            send(
                app,
                Method::GET,
                &format!(
                    "/tenants/{tenant}/realms/{realm_id}/clients/{client_id}/access/resolution?realm_user_id={realm_user_id}"
                ),
                session,
                None,
            )
            .await,
        )
        .await
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn direct_and_group_derived_access_are_reported_separately(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = access_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id, client_id, user_id) = fixture(
            &app,
            &pool,
            &communication,
            "owner@example.test",
            "production",
        )
        .await;

        let group: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/groups"),
                &session,
                Some(json!({ "name": "Staff", "slug": "staff" })),
            )
            .await,
        )
        .await;
        let group_id = group["id"].as_str().unwrap();
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/groups/{group_id}/users"),
            &session,
            Some(json!({ "realm_user_id": user_id })),
        )
        .await;

        // Nothing yet.
        let resolved = resolution(&app, &session, &tenant, &realm_id, &client_id, &user_id).await;
        assert_eq!(resolved["has_access"], false);

        // Group access alone: inherited, not direct.
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/clients/{client_id}/access/groups"),
            &session,
            Some(json!({ "realm_group_id": group_id })),
        )
        .await;
        let resolved = resolution(&app, &session, &tenant, &realm_id, &client_id, &user_id).await;
        assert_eq!(resolved["has_access"], true);
        assert_eq!(resolved["direct"], false);
        assert_eq!(resolved["via_groups"], json!([group_id]));

        // Both sources at once. This is the case that must not collapse.
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/clients/{client_id}/access/users"),
            &session,
            Some(json!({ "realm_user_id": user_id })),
        )
        .await;
        let resolved = resolution(&app, &session, &tenant, &realm_id, &client_id, &user_id).await;
        assert_eq!(resolved["direct"], true);
        assert_eq!(resolved["via_groups"], json!([group_id]));

        // Revoking the direct mapping leaves the Group's grant standing: the console must be able
        // to see that removing one did not remove access.
        let revoked = send(
            &app,
            Method::POST,
            &format!(
                "/tenants/{tenant}/realms/{realm_id}/clients/{client_id}/access/users/{user_id}/revoke"
            ),
            &session,
            None,
        )
        .await;
        assert_eq!(revoked.status(), StatusCode::NO_CONTENT);
        let resolved = resolution(&app, &session, &tenant, &realm_id, &client_id, &user_id).await;
        assert_eq!(resolved["direct"], false);
        assert_eq!(resolved["has_access"], true);
        assert_eq!(resolved["via_groups"], json!([group_id]));

        // Removing the inherited source too finally ends access.
        send(
            &app,
            Method::POST,
            &format!(
                "/tenants/{tenant}/realms/{realm_id}/clients/{client_id}/access/groups/{group_id}/revoke"
            ),
            &session,
            None,
        )
        .await;
        let resolved = resolution(&app, &session, &tenant, &realm_id, &client_id, &user_id).await;
        assert_eq!(resolved["has_access"], false);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn access_follows_group_membership_and_lifecycle(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = access_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id, client_id, user_id) = fixture(
            &app,
            &pool,
            &communication,
            "owner@example.test",
            "production",
        )
        .await;

        let group: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/groups"),
                &session,
                Some(json!({ "name": "Staff", "slug": "staff" })),
            )
            .await,
        )
        .await;
        let group_id = group["id"].as_str().unwrap();
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/groups/{group_id}/users"),
            &session,
            Some(json!({ "realm_user_id": user_id })),
        )
        .await;
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/clients/{client_id}/access/groups"),
            &session,
            Some(json!({ "realm_group_id": group_id })),
        )
        .await;
        assert_eq!(
            resolution(&app, &session, &tenant, &realm_id, &client_id, &user_id).await["has_access"],
            true
        );

        // Leaving the Group ends the inherited access immediately.
        send(
            &app,
            Method::DELETE,
            &format!("/tenants/{tenant}/realms/{realm_id}/groups/{group_id}/users/{user_id}"),
            &session,
            None,
        )
        .await;
        assert_eq!(
            resolution(&app, &session, &tenant, &realm_id, &client_id, &user_id).await["has_access"],
            false
        );

        // Rejoining restores it, and disabling the Group withdraws it without touching membership.
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/groups/{group_id}/users"),
            &session,
            Some(json!({ "realm_user_id": user_id })),
        )
        .await;
        let revision: i64 = sqlx::query_scalar("SELECT revision FROM realm_groups WHERE id=$1")
            .bind(group_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        send(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/realms/{realm_id}/groups/{group_id}"),
            &session,
            Some(json!({ "expected_revision": revision, "status": "disabled" })),
        )
        .await;
        assert_eq!(
            resolution(&app, &session, &tenant, &realm_id, &client_id, &user_id).await["has_access"],
            false
        );

        // A disabled Realm User loses direct access too, without the mapping being touched.
        sqlx::query("UPDATE realm_users SET status='disabled', disabled_at=NOW() WHERE id=$1")
            .bind(&user_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO client_user_mappings(
                id, realm_id, client_id, realm_user_id, status, created_by_user_id
             ) SELECT 'cum_direct', $1, $2, $3, 'active', u.id FROM users u LIMIT 1",
        )
        .bind(&realm_id)
        .bind(&client_id)
        .bind(&user_id)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            resolution(&app, &session, &tenant, &realm_id, &client_id, &user_id).await["has_access"],
            false,
            "a disabled Realm User holds no access even with a live mapping"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn access_carries_no_management_identity_and_stays_in_its_realm(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = access_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id, client_id, user_id) = fixture(
            &app,
            &pool,
            &communication,
            "owner@example.test",
            "production",
        )
        .await;
        let (other_session, other_tenant, other_realm, other_client, other_user) =
            fixture(&app, &pool, &communication, "other@example.test", "other").await;

        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/clients/{client_id}/access/users"),
            &session,
            Some(json!({ "realm_user_id": user_id })),
        )
        .await;

        // A Realm User from another Realm cannot be granted access here.
        let foreign_user = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/clients/{client_id}/access/users"),
            &session,
            Some(json!({ "realm_user_id": other_user })),
        )
        .await;
        assert_eq!(foreign_user.status(), StatusCode::NOT_FOUND);

        // Nor can a Client from another Realm be addressed through this one.
        let foreign_client = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/clients/{other_client}/access/users"),
            &session,
            Some(json!({ "realm_user_id": user_id })),
        )
        .await;
        assert_eq!(foreign_client.status(), StatusCode::NOT_FOUND);

        // And the other administrator sees nothing of this Realm's access.
        let listed = send(
            &app,
            Method::GET,
            &format!("/tenants/{other_tenant}/realms/{realm_id}/clients/{client_id}/access"),
            &other_session,
            None,
        )
        .await;
        assert_eq!(listed.status(), StatusCode::NOT_FOUND);
        let _ = other_realm;

        // The access path holds no management identity: the only management reference on the
        // mapping is the administrator who created it, which confers nothing.
        let columns: Vec<String> = sqlx::query_scalar(
            "SELECT column_name FROM information_schema.columns
             WHERE table_name='client_user_mappings' ORDER BY column_name",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert!(!columns.contains(&"workspace_id".to_owned()));
        assert!(!columns.contains(&"workspace_user_id".to_owned()));
        assert!(!columns.contains(&"realm_subject_id".to_owned()));
        assert!(columns.contains(&"created_by_user_id".to_owned()));
    }

    /// The spec's own scenario: a management User changes a Realm User's Client access mapping.
    /// The audit event must attribute the management User and Tenant as actor context and record
    /// the Realm User only as the target — never the reverse (10.3).
    #[sqlx::test(migrations = "./migrations")]
    async fn granting_client_access_attributes_the_management_actor_and_tenant(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = access_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id, client_id, realm_user_id) = fixture(
            &app,
            &pool,
            &communication,
            "owner@example.test",
            "production",
        )
        .await;

        let granted = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/clients/{client_id}/access/users"),
            &session,
            Some(json!({ "realm_user_id": realm_user_id })),
        )
        .await;
        assert_eq!(granted.status(), StatusCode::CREATED);

        let actor_user_id: String =
            sqlx::query_scalar("SELECT user_id FROM tenant_user_mappings WHERE tenant_id=$1")
                .bind(&tenant)
                .fetch_one(&pool)
                .await
                .unwrap();

        #[allow(clippy::type_complexity)]
        let (
            plane,
            event_actor_user,
            event_actor_tenant,
            event_actor_realm_user,
            target_kind,
            target_id,
            target_realm,
        ): (
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            String,
            String,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT plane, actor_user_id, actor_tenant_id, actor_realm_user_id,
                    target_kind, target_id, target_realm_id
             FROM plane_audit_events
             WHERE event_type='client_user_mapping.granted'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(plane, "management");
        assert_eq!(event_actor_user.as_deref(), Some(actor_user_id.as_str()));
        assert_eq!(event_actor_tenant.as_deref(), Some(tenant.as_str()));
        assert_eq!(
            event_actor_realm_user, None,
            "the Realm User receiving access must never be recorded as the actor"
        );
        assert_eq!(target_kind, "client_user_mapping");
        let mapping_id: String = sqlx::query_scalar(
            "SELECT id FROM client_user_mappings WHERE realm_id=$1 AND client_id=$2 AND realm_user_id=$3",
        )
        .bind(&realm_id)
        .bind(&client_id)
        .bind(&realm_user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(target_id, mapping_id);
        assert_eq!(target_realm.as_deref(), Some(realm_id.as_str()));
    }
}
