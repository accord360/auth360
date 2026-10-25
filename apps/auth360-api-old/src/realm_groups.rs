//! Realm Groups and their User mappings.
//!
//! A Realm Group is the application plane's grouping: it confers Client access and application
//! roles, never management authority. It is the mirror of a management Group, and the two have no
//! path between them — a management Group cannot grant Client access, and this cannot grant a
//! console permission.
//!
//! Both sides of a membership carry the same `realm_id` through composite foreign keys, so a Realm
//! User from another Realm cannot be added. That is structural rather than checked. The handler
//! still verifies the User is active, which the keys cannot express.
//!
//! This module is not yet routed: `unified_identity` remains authoritative until the cutover at
//! section 12.2.
#![allow(dead_code)]

use crate::contracts::permissions::ConsolePermission;
use crate::directory::DirectoryQuery;
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};

use crate::{
    AppState,
    context::ManagementRequestContext,
    domain::{new_id, validate_name, validate_slug},
    error::KernelError,
    management_identity::no_store_headers,
    plane_audit::{self, AuditActor, AuditEvent, AuditTarget},
    realm_identity::require_realm_authority,
};

const MAX_REALM_GROUPS: i64 = 200;
const MAX_MEMBERS: i64 = 500;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/groups/directory",
            get(entity_directory),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/groups",
            get(list_groups).post(create_group),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}",
            get(read_group).patch(update_group).delete(delete_group),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}/users",
            post(add_member),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}/users/{realm_user_id}",
            axum::routing::delete(remove_member),
        )
}

pub(crate) fn standalone_router() -> Router<AppState> {
    Router::new()
        .route("/realm/{realm_id}/groups/directory", get(entity_directory))
        .route(
            "/realm/{realm_id}/groups",
            get(list_groups).post(create_group),
        )
        .route(
            "/realm/{realm_id}/groups/{group_id}",
            get(read_group).patch(update_group).delete(delete_group),
        )
        .route(
            "/realm/{realm_id}/groups/{group_id}/users",
            post(add_member),
        )
        .route(
            "/realm/{realm_id}/groups/{group_id}/users/{realm_user_id}",
            axum::routing::delete(remove_member),
        )
}

#[derive(serde::Deserialize)]
struct RealmPath {
    tenant_id: Option<String>,
    realm_id: String,
}

#[derive(serde::Deserialize)]
struct RealmGroupPath {
    tenant_id: Option<String>,
    realm_id: String,
    group_id: String,
}

#[derive(serde::Deserialize)]
struct RealmGroupUserPath {
    tenant_id: Option<String>,
    realm_id: String,
    group_id: String,
    realm_user_id: String,
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = CreateRealmGroupRequest)]
struct CreateGroupRequest {
    name: String,
    slug: String,
    description: Option<String>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct RealmGroupSummary {
    id: String,
    realm_id: String,
    name: String,
    slug: String,
    description: Option<String>,
    status: String,
    revision: i64,
    member_count: i64,
}

#[derive(sqlx::FromRow)]
struct GroupRow {
    id: String,
    name: String,
    slug: String,
    description: Option<String>,
    status: String,
    revision: i64,
    member_count: i64,
}

const GROUP_SELECT: &str = "SELECT g.id, g.name, g.slug, g.description, g.status, g.revision,
                (SELECT count(*) FROM realm_group_user_mappings m
                 WHERE m.realm_group_id = g.id) AS member_count
         FROM realm_groups g";

fn into_summary(row: GroupRow, realm_id: &str) -> RealmGroupSummary {
    RealmGroupSummary {
        id: row.id,
        realm_id: realm_id.to_owned(),
        name: row.name,
        slug: row.slug,
        description: row.description,
        status: row.status,
        revision: row.revision,
        member_count: row.member_count,
    }
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/realms/{realm_id}/groups", params(("tenant_id" = String, Path), ("realm_id" = String, Path)), request_body = CreateGroupRequest, responses((status = 201, description = "Successful operation", body = RealmGroupSummary)), security(("managementSession" = [])))]
async fn create_group(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
    Json(input): Json<CreateGroupRequest>,
) -> Result<(StatusCode, HeaderMap, Json<RealmGroupSummary>), KernelError> {
    let name = validate_name(&input.name)?;
    validate_slug(&input.slug)?;

    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::GroupManage,
    )
    .await?;

    let group_id = new_id("rgrp");
    sqlx::query(
        "INSERT INTO realm_groups(
            id, realm_id, name, slug, description, status, created_by_user_id
         ) VALUES($1, $2, $3, $4, $5, 'active', $6)",
    )
    .bind(&group_id)
    .bind(&realm_id)
    .bind(&name)
    .bind(&input.slug)
    .bind(input.description.as_deref())
    .bind(&context.user_id)
    .execute(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "a group with that slug already exists"))?;

    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        "realm_group.created",
        &group_id,
    )
    .await?;
    transaction.commit().await?;

    Ok((
        StatusCode::CREATED,
        no_store_headers(),
        Json(RealmGroupSummary {
            id: group_id,
            realm_id,
            name,
            slug: input.slug,
            description: input.description,
            status: "active".to_owned(),
            revision: 1,
            member_count: 0,
        }),
    ))
}

#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(as = RealmGroupDirectory)]
struct EntityDirectory {
    items: Vec<RealmGroupSummary>,
    next_cursor: Option<String>,
}
#[utoipa::path(get,path="/tenants/{tenant_id}/realms/{realm_id}/groups/directory",operation_id="realm_groups_directory",params(("tenant_id"=String,Path),("realm_id"=String,Path),DirectoryQuery),responses((status=200,description="Authorized directory",body=EntityDirectory),(status=404,description="Unavailable",body=crate::contracts::errors::ControlErrorResponse)),security(("managementSession"=[])))]
async fn entity_directory(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
    Query(query): Query<DirectoryQuery>,
) -> Result<(HeaderMap, Json<EntityDirectory>), KernelError> {
    let mut tx = state.db().begin().await?;
    require_realm_authority(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::GroupRead,
    )
    .await?;
    let page = query.validate("realm-groups", &realm_id, &["active", "disabled"])?;
    let mut sql = sqlx::QueryBuilder::new(
        "SELECT id,name,slug,description,status,revision,member_count FROM (",
    );
    sql.push(GROUP_SELECT)
        .push(" WHERE g.realm_id=")
        .push_bind(&realm_id)
        .push(") directory WHERE true");
    page.append_columns(&mut sql, "name", "id");
    let mut rows = sql.build_query_as::<GroupRow>().fetch_all(&mut *tx).await?;
    let more = rows.len() > page.limit;
    rows.truncate(page.limit);
    let next_cursor = if more {
        rows.last()
            .map(|r| page.cursor(&r.name, &r.id))
            .transpose()?
    } else {
        None
    };
    let items = rows
        .into_iter()
        .map(|r| into_summary(r, &realm_id))
        .collect();
    tx.commit().await?;
    Ok((
        no_store_headers(),
        Json(EntityDirectory { items, next_cursor }),
    ))
}
#[utoipa::path(get, path = "/tenants/{tenant_id}/realms/{realm_id}/groups", params(("tenant_id" = String, Path), ("realm_id" = String, Path)), responses((status = 200, description = "Successful operation", body = Vec<RealmGroupSummary>)), security(("managementSession" = [])))]
async fn list_groups(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
) -> Result<(HeaderMap, Json<Vec<RealmGroupSummary>>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_realm_authority(
        &mut connection,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::GroupRead,
    )
    .await?;

    let query = format!("{GROUP_SELECT} WHERE g.realm_id=$1 ORDER BY g.name, g.id LIMIT $2");
    let rows: Vec<GroupRow> = sqlx::query_as(&query)
        .bind(&realm_id)
        .bind(MAX_REALM_GROUPS)
        .fetch_all(&mut *connection)
        .await?;

    Ok((
        no_store_headers(),
        Json(
            rows.into_iter()
                .map(|row| into_summary(row, &realm_id))
                .collect(),
        ),
    ))
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct RealmGroupDetail {
    group: RealmGroupSummary,
    members: Vec<RealmGroupMember>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct RealmGroupMember {
    mapping_id: String,
    realm_user_id: String,
    display_name: String,
    status: String,
}

#[utoipa::path(get, path = "/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}", params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("group_id" = String, Path)), responses((status = 200, description = "Successful operation", body = RealmGroupDetail)), security(("managementSession" = [])))]
async fn read_group(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmGroupPath {
        tenant_id,
        realm_id,
        group_id,
    }): Path<RealmGroupPath>,
) -> Result<(HeaderMap, Json<RealmGroupDetail>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_realm_authority(
        &mut connection,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::GroupRead,
    )
    .await?;

    let query = format!("{GROUP_SELECT} WHERE g.realm_id=$1 AND g.id=$2");
    let group: Option<GroupRow> = sqlx::query_as(&query)
        .bind(&realm_id)
        .bind(&group_id)
        .fetch_optional(&mut *connection)
        .await?;
    let group = group.ok_or_else(|| KernelError::not_found("realm group"))?;

    let members: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT m.id, m.realm_user_id, u.display_name, u.status
         FROM realm_group_user_mappings m
         JOIN realm_users u ON u.realm_id = m.realm_id AND u.id = m.realm_user_id
         WHERE m.realm_id=$1 AND m.realm_group_id=$2
         ORDER BY u.display_name, m.realm_user_id
         LIMIT $3",
    )
    .bind(&realm_id)
    .bind(&group_id)
    .bind(MAX_MEMBERS)
    .fetch_all(&mut *connection)
    .await?;

    Ok((
        no_store_headers(),
        Json(RealmGroupDetail {
            group: into_summary(group, &realm_id),
            members: members
                .into_iter()
                .map(
                    |(mapping_id, realm_user_id, display_name, status)| RealmGroupMember {
                        mapping_id,
                        realm_user_id,
                        display_name,
                        status,
                    },
                )
                .collect(),
        }),
    ))
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = UpdateRealmGroupRequest)]
struct UpdateGroupRequest {
    expected_revision: i64,
    name: Option<String>,
    description: Option<String>,
    status: Option<String>,
}

#[utoipa::path(patch, path = "/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}", params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("group_id" = String, Path)), request_body = UpdateGroupRequest, responses((status = 200, description = "Successful operation", body = RealmGroupSummary)), security(("managementSession" = [])))]
async fn update_group(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmGroupPath {
        tenant_id,
        realm_id,
        group_id,
    }): Path<RealmGroupPath>,
    Json(input): Json<UpdateGroupRequest>,
) -> Result<(HeaderMap, Json<RealmGroupSummary>), KernelError> {
    let name = input.name.as_deref().map(validate_name).transpose()?;
    if let Some(status) = &input.status
        && !matches!(status.as_str(), "active" | "disabled")
    {
        return Err(KernelError::field_validation(
            "status",
            "status must be active or disabled",
        ));
    }

    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::GroupManage,
    )
    .await?;

    let current: Option<(i64, String, Option<String>, String)> = sqlx::query_as(
        "SELECT revision, name, description, status FROM realm_groups
         WHERE realm_id=$1 AND id=$2
         FOR UPDATE",
    )
    .bind(&realm_id)
    .bind(&group_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let (revision, current_name, current_description, current_status) =
        current.ok_or_else(|| KernelError::not_found("realm group"))?;
    if revision != input.expected_revision {
        return Err(KernelError::revision_conflict(
            "the group changed since it was read",
            revision,
        ));
    }

    let name = name.unwrap_or(current_name);
    let description = input.description.or(current_description);
    let status = input.status.unwrap_or(current_status);

    sqlx::query(
        "UPDATE realm_groups
         SET name=$3, description=$4, status=$5,
             disabled_at=CASE WHEN $5='disabled' THEN COALESCE(disabled_at, NOW()) ELSE NULL END,
             revision=revision+1, updated_at=NOW()
         WHERE realm_id=$1 AND id=$2",
    )
    .bind(&realm_id)
    .bind(&group_id)
    .bind(&name)
    .bind(description.as_deref())
    .bind(&status)
    .execute(&mut *transaction)
    .await?;

    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        "realm_group.updated",
        &group_id,
    )
    .await?;

    let query = format!("{GROUP_SELECT} WHERE g.realm_id=$1 AND g.id=$2");
    let row: GroupRow = sqlx::query_as(&query)
        .bind(&realm_id)
        .bind(&group_id)
        .fetch_one(&mut *transaction)
        .await?;
    transaction.commit().await?;

    Ok((no_store_headers(), Json(into_summary(row, &realm_id))))
}

#[utoipa::path(delete, path = "/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}", params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("group_id" = String, Path)), responses((status = 204, description = "Successful operation")), security(("managementSession" = [])))]
async fn delete_group(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmGroupPath {
        tenant_id,
        realm_id,
        group_id,
    }): Path<RealmGroupPath>,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::GroupManage,
    )
    .await?;

    let exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM realm_groups WHERE realm_id=$1 AND id=$2 FOR UPDATE")
            .bind(&realm_id)
            .bind(&group_id)
            .fetch_optional(&mut *transaction)
            .await?;
    exists.ok_or_else(|| KernelError::not_found("realm group"))?;

    let dependencies: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM realm_group_user_mappings
                 WHERE realm_id=$1 AND realm_group_id=$2)
              + (SELECT count(*) FROM realm_group_role_mappings
                 WHERE realm_id=$1 AND realm_group_id=$2 AND revoked_at IS NULL)
              + (SELECT count(*) FROM client_group_mappings
                 WHERE realm_id=$1 AND realm_group_id=$2 AND revoked_at IS NULL)",
    )
    .bind(&realm_id)
    .bind(&group_id)
    .fetch_one(&mut *transaction)
    .await?;
    if dependencies > 0 {
        return Err(KernelError::conflict(
            "the group still has members, role mappings, or client access",
        ));
    }

    // The foreign keys still cascade historical revoked mappings. They cannot confer authority,
    // while the explicit active-dependency check above prevents removing live access implicitly.
    sqlx::query("DELETE FROM realm_groups WHERE realm_id=$1 AND id=$2")
        .bind(&realm_id)
        .bind(&group_id)
        .execute(&mut *transaction)
        .await?;
    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        "realm_group.deleted",
        &group_id,
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = AddRealmGroupMemberRequest)]
struct AddMemberRequest {
    realm_user_id: String,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
#[schema(as = RealmGroupMemberAdded)]
struct MemberAdded {
    mapping_id: String,
    realm_user_id: String,
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}/users", params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("group_id" = String, Path)), request_body = AddMemberRequest, responses((status = 201, description = "Successful operation", body = MemberAdded), (status = 200, description = "Successful operation", body = MemberAdded)), security(("managementSession" = [])))]
async fn add_member(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmGroupPath {
        tenant_id,
        realm_id,
        group_id,
    }): Path<RealmGroupPath>,
    Json(input): Json<AddMemberRequest>,
) -> Result<(StatusCode, HeaderMap, Json<MemberAdded>), KernelError> {
    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::GroupManage,
    )
    .await?;

    let group: Option<String> =
        sqlx::query_scalar("SELECT id FROM realm_groups WHERE realm_id=$1 AND id=$2")
            .bind(&realm_id)
            .bind(&group_id)
            .fetch_optional(&mut *transaction)
            .await?;
    group.ok_or_else(|| KernelError::not_found("realm group"))?;

    // The composite keys already confine membership to this Realm, so a foreign User cannot be
    // named. What they cannot express is lifecycle: a disabled or unclaimed User must not be
    // added, because Group membership confers Client access and application roles.
    let member: Option<String> = sqlx::query_scalar(
        "SELECT id FROM realm_users WHERE realm_id=$1 AND id=$2 AND status='active'",
    )
    .bind(&realm_id)
    .bind(&input.realm_user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let realm_user_id = member.ok_or_else(|| KernelError::not_found("realm user"))?;

    let mapping_id = new_id("rgum");
    let inserted = sqlx::query(
        "INSERT INTO realm_group_user_mappings(
            id, realm_id, realm_group_id, realm_user_id, created_by_user_id
         ) VALUES($1, $2, $3, $4, $5)
         ON CONFLICT(realm_group_id, realm_user_id) DO NOTHING",
    )
    .bind(&mapping_id)
    .bind(&realm_id)
    .bind(&group_id)
    .bind(&realm_user_id)
    .bind(&context.user_id)
    .execute(&mut *transaction)
    .await?;

    if inserted.rows_affected() == 0 {
        // Already a member: idempotent, and nothing is audited because nothing changed.
        let existing: String = sqlx::query_scalar(
            "SELECT id FROM realm_group_user_mappings
             WHERE realm_group_id=$1 AND realm_user_id=$2",
        )
        .bind(&group_id)
        .bind(&realm_user_id)
        .fetch_one(&mut *transaction)
        .await?;
        transaction.commit().await?;
        return Ok((
            StatusCode::OK,
            no_store_headers(),
            Json(MemberAdded {
                mapping_id: existing,
                realm_user_id,
            }),
        ));
    }

    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        "realm_group_user_mapping.created",
        &mapping_id,
    )
    .await?;
    transaction.commit().await?;

    Ok((
        StatusCode::CREATED,
        no_store_headers(),
        Json(MemberAdded {
            mapping_id,
            realm_user_id,
        }),
    ))
}

#[utoipa::path(delete, path = "/tenants/{tenant_id}/realms/{realm_id}/groups/{group_id}/users/{realm_user_id}", params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("group_id" = String, Path), ("realm_user_id" = String, Path)), responses((status = 204, description = "Successful operation")), security(("managementSession" = [])))]
async fn remove_member(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmGroupUserPath {
        tenant_id,
        realm_id,
        group_id,
        realm_user_id,
    }): Path<RealmGroupUserPath>,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::GroupManage,
    )
    .await?;

    // Deleted rather than marked: membership carries no lifecycle of its own, and the access it
    // conferred is gone the moment the row is.
    let removed: Option<String> = sqlx::query_scalar(
        "DELETE FROM realm_group_user_mappings
         WHERE realm_id=$1 AND realm_group_id=$2 AND realm_user_id=$3
         RETURNING id",
    )
    .bind(&realm_id)
    .bind(&group_id)
    .bind(&realm_user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let mapping_id = removed.ok_or_else(|| KernelError::not_found("realm group member"))?;

    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        "realm_group_user_mapping.removed",
        &mapping_id,
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn audit(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    context: &ManagementRequestContext,
    tenant_id: Option<&str>,
    realm_id: &str,
    event_type: &str,
    target_id: &str,
) -> Result<(), KernelError> {
    plane_audit::append(
        transaction,
        AuditActor::management(context, tenant_id),
        AuditEvent::new(
            event_type,
            AuditTarget::new("realm_group", target_id).in_realm(realm_id),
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

    fn groups_app(pool: PgPool, communication: Arc<TestCommunication>) -> Router {
        let state = AppState::from_config(pool, SecurityConfig::for_tests("test"))
            .with_communication(communication);
        public_router()
            .merge(
                router()
                    .merge(crate::tenant_realms::router())
                    .merge(crate::realm_identity::router())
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

    /// An owner with a Realm, returning (session, tenant, realm).
    async fn realm(
        app: &Router,
        communication: &TestCommunication,
        email: &str,
        slug: &str,
    ) -> (String, String, String) {
        let verified = signup(app, communication, email).await;
        let session = verified["session_handle"].as_str().unwrap().to_owned();
        let tenant = verified["tenant_id"].as_str().unwrap().to_owned();
        let created: Value = decode(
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
        (session, tenant, created["id"].as_str().unwrap().to_owned())
    }

    async fn realm_user(
        app: &Router,
        session: &str,
        tenant: &str,
        realm_id: &str,
        email: &str,
    ) -> String {
        let created: Value = decode(
            send(
                app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/users"),
                session,
                Some(json!({ "display_name": "Ada", "email": email })),
            )
            .await,
        )
        .await;
        created["id"].as_str().unwrap().to_owned()
    }

    async fn create_group(
        app: &Router,
        session: &str,
        tenant: &str,
        realm_id: &str,
        slug: &str,
    ) -> Value {
        let response = send(
            app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/groups"),
            session,
            Some(json!({ "name": slug, "slug": slug })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        decode(response).await
    }

    /// Activates a Realm User by claiming the account, so they can hold membership.
    async fn claim(pool: &PgPool, realm_id: &str, realm_user_id: &str) {
        sqlx::query("UPDATE realm_users SET status='active' WHERE realm_id=$1 AND id=$2")
            .bind(realm_id)
            .bind(realm_user_id)
            .execute(pool)
            .await
            .unwrap();
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn groups_are_realm_local_and_the_same_slug_lives_in_two_realms(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = groups_app(pool.clone(), communication.clone());
        let (first_session, first_tenant, first_realm) =
            realm(&app, &communication, "first@example.test", "first").await;
        let (second_session, second_tenant, second_realm) =
            realm(&app, &communication, "second@example.test", "second").await;

        create_group(&app, &first_session, &first_tenant, &first_realm, "staff").await;
        create_group(
            &app,
            &second_session,
            &second_tenant,
            &second_realm,
            "staff",
        )
        .await;

        // A duplicate slug inside one Realm conflicts; the same slug in another Realm does not.
        let duplicate = send(
            &app,
            Method::POST,
            &format!("/tenants/{first_tenant}/realms/{first_realm}/groups"),
            &first_session,
            Some(json!({ "name": "Staff", "slug": "staff" })),
        )
        .await;
        assert_eq!(duplicate.status(), StatusCode::CONFLICT);

        let listed: Value = decode(
            send(
                &app,
                Method::GET,
                &format!("/tenants/{first_tenant}/realms/{first_realm}/groups"),
                &first_session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(listed.as_array().unwrap().len(), 1);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn membership_requires_an_active_user_of_the_same_realm(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = groups_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) =
            realm(&app, &communication, "owner@example.test", "production").await;
        let (other_session, other_tenant, other_realm) =
            realm(&app, &communication, "other@example.test", "other").await;

        let group = create_group(&app, &session, &tenant, &realm_id, "staff").await;
        let group_id = group["id"].as_str().unwrap();

        let unclaimed = realm_user(&app, &session, &tenant, &realm_id, "ada@example.com").await;
        let foreign = realm_user(
            &app,
            &other_session,
            &other_tenant,
            &other_realm,
            "grace@example.com",
        )
        .await;

        // A `claim_required` User cannot be added: membership confers Client access, and this
        // account is not usable yet.
        let refused = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/groups/{group_id}/users"),
            &session,
            Some(json!({ "realm_user_id": unclaimed })),
        )
        .await;
        assert_eq!(refused.status(), StatusCode::NOT_FOUND);

        // A User of another Realm is answered identically, and the composite keys would refuse it
        // even if the check were removed.
        let foreign_attempt = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/groups/{group_id}/users"),
            &session,
            Some(json!({ "realm_user_id": foreign })),
        )
        .await;
        assert_eq!(foreign_attempt.status(), StatusCode::NOT_FOUND);
        let direct = sqlx::query(
            "INSERT INTO realm_group_user_mappings(
                id, realm_id, realm_group_id, realm_user_id, created_by_user_id
             ) SELECT 'rgum_forced', $1, $2, $3, u.id FROM users u LIMIT 1",
        )
        .bind(&realm_id)
        .bind(group_id)
        .bind(&foreign)
        .execute(&pool)
        .await;
        assert!(
            direct.is_err(),
            "the composite keys must refuse a cross-Realm membership"
        );

        // Once claimed, the same User joins.
        claim(&pool, &realm_id, &unclaimed).await;
        let added = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/groups/{group_id}/users"),
            &session,
            Some(json!({ "realm_user_id": unclaimed })),
        )
        .await;
        assert_eq!(added.status(), StatusCode::CREATED);

        // Re-adding is idempotent rather than a conflict.
        let again = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/groups/{group_id}/users"),
            &session,
            Some(json!({ "realm_user_id": unclaimed })),
        )
        .await;
        assert_eq!(again.status(), StatusCode::OK);

        let detail: Value = decode(
            send(
                &app,
                Method::GET,
                &format!("/tenants/{tenant}/realms/{realm_id}/groups/{group_id}"),
                &session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(detail["group"]["member_count"], 1);
        assert_eq!(detail["members"][0]["realm_user_id"], unclaimed);

        // Removal takes the membership away entirely.
        let removed = send(
            &app,
            Method::DELETE,
            &format!("/tenants/{tenant}/realms/{realm_id}/groups/{group_id}/users/{unclaimed}"),
            &session,
            None,
        )
        .await;
        assert_eq!(removed.status(), StatusCode::NO_CONTENT);
        let remaining: i64 =
            sqlx::query_scalar("SELECT count(*) FROM realm_group_user_mappings WHERE realm_id=$1")
                .bind(&realm_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(remaining, 0);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_realm_group_is_not_a_management_group(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = groups_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) =
            realm(&app, &communication, "owner@example.test", "production").await;
        let group = create_group(&app, &session, &tenant, &realm_id, "staff").await;

        // The two Group families live in different tables and cannot reference each other. A
        // Realm Group holding a management role mapping is unrepresentable.
        let forced = sqlx::query(
            "INSERT INTO group_role_mappings(
                id, tenant_id, group_id, role_id, resource_set_id
             ) VALUES('grm_forced', $1, $2, 'rol_builtin_auditor',
                      (SELECT id FROM resource_sets WHERE tenant_id=$1 AND built_in))",
        )
        .bind(&tenant)
        .bind(group["id"].as_str().unwrap())
        .execute(&pool)
        .await;
        assert!(
            forced.is_err(),
            "a Realm Group must not be able to hold management authority"
        );

        let management_groups: i64 = sqlx::query_scalar("SELECT count(*) FROM groups")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            management_groups, 0,
            "creating a Realm Group creates no management Group"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_stale_revision_cannot_update_a_group(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = groups_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) =
            realm(&app, &communication, "owner@example.test", "production").await;
        let group = create_group(&app, &session, &tenant, &realm_id, "staff").await;
        let group_id = group["id"].as_str().unwrap();

        let updated: Value = decode(
            send(
                &app,
                Method::PATCH,
                &format!("/tenants/{tenant}/realms/{realm_id}/groups/{group_id}"),
                &session,
                Some(json!({ "expected_revision": 1, "status": "disabled" })),
            )
            .await,
        )
        .await;
        assert_eq!(updated["status"], "disabled");
        assert_eq!(updated["revision"], 2);

        let stale = send(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/realms/{realm_id}/groups/{group_id}"),
            &session,
            Some(json!({ "expected_revision": 1, "name": "Renamed" })),
        )
        .await;
        assert_eq!(stale.status(), StatusCode::CONFLICT);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn an_unused_realm_group_can_be_deleted_but_a_group_with_members_cannot(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = groups_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) =
            realm(&app, &communication, "owner@example.test", "production").await;

        let empty = create_group(&app, &session, &tenant, &realm_id, "empty").await;
        let deleted = send(
            &app,
            Method::DELETE,
            &format!(
                "/tenants/{tenant}/realms/{realm_id}/groups/{}",
                empty["id"].as_str().unwrap()
            ),
            &session,
            None,
        )
        .await;
        assert_eq!(deleted.status(), StatusCode::NO_CONTENT);

        let populated = create_group(&app, &session, &tenant, &realm_id, "staff").await;
        let group_id = populated["id"].as_str().unwrap();
        let user_id = realm_user(&app, &session, &tenant, &realm_id, "ada@example.test").await;
        claim(&pool, &realm_id, &user_id).await;
        let member = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/groups/{group_id}/users"),
            &session,
            Some(json!({ "realm_user_id": user_id })),
        )
        .await;
        assert_eq!(member.status(), StatusCode::CREATED);
        let blocked = send(
            &app,
            Method::DELETE,
            &format!("/tenants/{tenant}/realms/{realm_id}/groups/{group_id}"),
            &session,
            None,
        )
        .await;
        assert_eq!(blocked.status(), StatusCode::CONFLICT);
    }
}
