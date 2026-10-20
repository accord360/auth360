//! Tenant-owned management Groups and their User mappings.
//!
//! A management Group confers management authority only. It can never grant Client access or an
//! application role — those come from Realm Groups, in the other plane, and there is no path
//! between the two.
//!
//! Membership is confined to the Group's own Tenant by the composite foreign key on
//! `group_user_mappings`, so naming a foreign User is unrepresentable rather than rejected by a
//! handler that could forget to check. The handler still checks, for a different reason: the
//! foreign key is satisfied by a *revoked* mapping too, and a revoked member must not be
//! re-admitted through the Group.
//!
//! This module is not yet routed: `unified_identity` remains authoritative until the cutover at
//! section 12.2.
#![allow(dead_code)]

use crate::contracts::permissions::ConsolePermission;
use crate::directory::DirectoryQuery;

use crate::{
    AppState,
    context::ManagementRequestContext,
    domain::{new_id, validate_name, validate_slug},
    error::KernelError,
    management_authorization::{AuthorityTarget, require_permission},
    management_identity::no_store_headers,
    plane_audit::{self, AuditActor, AuditEvent, AuditTarget},
};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, patch, post},
};

/// Bounds every Group listing and member listing. A Tenant with more Groups than this pages
/// through them rather than receiving one unbounded response.
const MAX_GROUPS: i64 = 200;
const MAX_MEMBERS: i64 = 500;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/tenants/{tenant_id}/groups/directory",
            get(group_directory),
        )
        .route(
            "/tenants/{tenant_id}/groups",
            get(list_groups).post(create_group),
        )
        .route(
            "/tenants/{tenant_id}/groups/{group_id}",
            get(read_group).patch(update_group).delete(delete_group),
        )
        .route(
            "/tenants/{tenant_id}/groups/{group_id}/users",
            post(add_member),
        )
        .route(
            "/tenants/{tenant_id}/groups/{group_id}/users/{user_id}",
            patch(remove_member).delete(remove_member),
        )
}

// ---------------------------------------------------------------------------
// Create and list
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = TenantCreateGroupRequest)]
struct CreateGroupRequest {
    name: String,
    slug: String,
    description: Option<String>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct GroupSummary {
    id: String,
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

#[utoipa::path(post, path = "/tenants/{tenant_id}/groups", operation_id = "tenant_groups_create_group", params(("tenant_id" = String, Path)), request_body = CreateGroupRequest, responses((status = 201, description = "Success", body = GroupSummary), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn create_group(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
    Json(input): Json<CreateGroupRequest>,
) -> Result<(StatusCode, HeaderMap, Json<GroupSummary>), KernelError> {
    let name = validate_name(&input.name)?;
    validate_slug(&input.slug)?;
    if let Some(description) = &input.description
        && description.len() > 1000
    {
        return Err(KernelError::field_validation(
            "description",
            "description must be at most 1000 characters",
        ));
    }

    let mut transaction = state.db().begin().await?;
    require_permission(
        &mut transaction,
        &context,
        &tenant_id,
        ConsolePermission::GroupManage,
        AuthorityTarget::Tenant,
    )
    .await?;

    let group_id = new_id("grp");
    sqlx::query(
        "INSERT INTO groups(id, tenant_id, name, slug, description, status, created_by_user_id)
         VALUES($1, $2, $3, $4, $5, 'active', $6)",
    )
    .bind(&group_id)
    .bind(&tenant_id)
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
        &tenant_id,
        "tenant_group.created",
        "group",
        &group_id,
    )
    .await?;
    transaction.commit().await?;

    Ok((
        StatusCode::CREATED,
        no_store_headers(),
        Json(GroupSummary {
            id: group_id,
            name,
            slug: input.slug,
            description: input.description,
            status: "active".to_owned(),
            revision: 1,
            member_count: 0,
        }),
    ))
}

#[utoipa::path(get, path = "/tenants/{tenant_id}/groups", operation_id = "tenant_groups_list_groups", params(("tenant_id" = String, Path)), responses((status = 200, description = "Success", body = Vec<GroupSummary>), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn list_groups(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
) -> Result<(HeaderMap, Json<Vec<GroupSummary>>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_permission(
        &mut connection,
        &context,
        &tenant_id,
        ConsolePermission::GroupRead,
        AuthorityTarget::Tenant,
    )
    .await?;

    let rows: Vec<GroupRow> = sqlx::query_as(
        "SELECT g.id, g.name, g.slug, g.description, g.status, g.revision,
                (SELECT count(*) FROM group_user_mappings gum WHERE gum.group_id = g.id)
                    AS member_count
         FROM groups g
         WHERE g.tenant_id=$1
         ORDER BY g.name, g.id
         LIMIT $2",
    )
    .bind(&tenant_id)
    .bind(MAX_GROUPS)
    .fetch_all(&mut *connection)
    .await?;

    Ok((
        no_store_headers(),
        Json(rows.into_iter().map(into_summary).collect()),
    ))
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct ManagementGroupDirectory {
    items: Vec<GroupSummary>,
    next_cursor: Option<String>,
}
#[utoipa::path(get,path="/tenants/{tenant_id}/groups/directory",operation_id="management_group_directory",tag="Management Groups",params(("tenant_id"=String,Path),DirectoryQuery),responses((status=200,description="Authorized Group directory",body=ManagementGroupDirectory),(status=400,description="Invalid query",body=crate::contracts::errors::ControlErrorResponse),(status=404,description="Tenant unavailable",body=crate::contracts::errors::ControlErrorResponse)),security(("managementSession"=[])))]
async fn group_directory(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
    Query(query): Query<DirectoryQuery>,
) -> Result<(HeaderMap, Json<ManagementGroupDirectory>), KernelError> {
    let mut tx = state.db().begin().await?;
    require_permission(
        &mut tx,
        &context,
        &tenant_id,
        ConsolePermission::GroupRead,
        AuthorityTarget::Tenant,
    )
    .await?;
    let page = query.validate("management-groups", &tenant_id, &["active", "disabled"])?;
    let mut sql = sqlx::QueryBuilder::new(
        "SELECT id,name,slug,description,status,revision,member_count FROM (SELECT g.id,g.name,g.slug,g.description,g.status,g.revision,(SELECT count(*) FROM group_user_mappings gum WHERE gum.group_id=g.id AND gum.tenant_id=g.tenant_id) AS member_count FROM groups g WHERE g.tenant_id=",
    );
    sql.push_bind(&tenant_id).push(") directory WHERE true");
    page.append(&mut sql);
    let mut rows = sql.build_query_as::<GroupRow>().fetch_all(&mut *tx).await?;
    let more = rows.len() > page.limit;
    rows.truncate(page.limit);
    let next_cursor = if more {
        rows.last()
            .map(|row| page.cursor(&row.name, &row.id))
            .transpose()?
    } else {
        None
    };
    tx.commit().await?;
    Ok((
        no_store_headers(),
        Json(ManagementGroupDirectory {
            items: rows.into_iter().map(into_summary).collect(),
            next_cursor,
        }),
    ))
}

fn into_summary(row: GroupRow) -> GroupSummary {
    GroupSummary {
        id: row.id,
        name: row.name,
        slug: row.slug,
        description: row.description,
        status: row.status,
        revision: row.revision,
        member_count: row.member_count,
    }
}

// ---------------------------------------------------------------------------
// Read and update
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct GroupDetail {
    group: GroupSummary,
    members: Vec<GroupMember>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct GroupMember {
    mapping_id: String,
    user_id: String,
    display_name: String,
    membership_role: String,
    /// Whether the member still holds an active mapping to this Tenant.
    ///
    /// Revoking a mapping through this API removes the Group rows with it, so this is normally
    /// true. It can be false for rows the backfill carried over from a Workspace Group whose
    /// member had already been deactivated — those must read as inert rather than be silently
    /// omitted, so an administrator can see what to clean up.
    tenant_mapping_active: bool,
}

#[derive(sqlx::FromRow)]
struct MemberRow {
    mapping_id: String,
    user_id: String,
    display_name: String,
    membership_role: String,
    tenant_mapping_active: bool,
}

#[utoipa::path(get, path = "/tenants/{tenant_id}/groups/{group_id}", operation_id = "tenant_groups_read_group", params(("tenant_id" = String, Path), ("group_id" = String, Path)), responses((status = 200, description = "Success", body = GroupDetail), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn read_group(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path((tenant_id, group_id)): Path<(String, String)>,
) -> Result<(HeaderMap, Json<GroupDetail>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_permission(
        &mut connection,
        &context,
        &tenant_id,
        ConsolePermission::GroupRead,
        AuthorityTarget::Group(&group_id),
    )
    .await?;

    let group: Option<GroupRow> = sqlx::query_as(
        "SELECT g.id, g.name, g.slug, g.description, g.status, g.revision,
                (SELECT count(*) FROM group_user_mappings gum WHERE gum.group_id = g.id)
                    AS member_count
         FROM groups g
         WHERE g.tenant_id=$1 AND g.id=$2",
    )
    .bind(&tenant_id)
    .bind(&group_id)
    .fetch_optional(&mut *connection)
    .await?;
    let group = group.ok_or_else(|| KernelError::not_found("group"))?;

    let members: Vec<MemberRow> = sqlx::query_as(
        "SELECT gum.id AS mapping_id, gum.user_id, tum.display_name, tum.membership_role,
                (tum.status='active') AS tenant_mapping_active
         FROM group_user_mappings gum
         JOIN tenant_user_mappings tum
           ON tum.tenant_id = gum.tenant_id AND tum.user_id = gum.user_id
         WHERE gum.group_id=$1
         ORDER BY tum.display_name, gum.user_id
         LIMIT $2",
    )
    .bind(&group_id)
    .bind(MAX_MEMBERS)
    .fetch_all(&mut *connection)
    .await?;

    Ok((
        no_store_headers(),
        Json(GroupDetail {
            group: into_summary(group),
            members: members
                .into_iter()
                .map(|row| GroupMember {
                    mapping_id: row.mapping_id,
                    user_id: row.user_id,
                    display_name: row.display_name,
                    membership_role: row.membership_role,
                    tenant_mapping_active: row.tenant_mapping_active,
                })
                .collect(),
        }),
    ))
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = TenantUpdateGroupRequest)]
struct UpdateGroupRequest {
    expected_revision: i64,
    name: Option<String>,
    description: Option<String>,
    status: Option<String>,
}

#[utoipa::path(patch, path = "/tenants/{tenant_id}/groups/{group_id}", operation_id = "tenant_groups_update_group", params(("tenant_id" = String, Path), ("group_id" = String, Path)), request_body = UpdateGroupRequest, responses((status = 200, description = "Success", body = GroupSummary), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn update_group(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path((tenant_id, group_id)): Path<(String, String)>,
    Json(input): Json<UpdateGroupRequest>,
) -> Result<(HeaderMap, Json<GroupSummary>), KernelError> {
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
    require_permission(
        &mut transaction,
        &context,
        &tenant_id,
        ConsolePermission::GroupManage,
        AuthorityTarget::Group(&group_id),
    )
    .await?;

    let current: Option<(i64, String, String, Option<String>, String)> = sqlx::query_as(
        "SELECT revision, name, slug, description, status FROM groups
         WHERE tenant_id=$1 AND id=$2
         FOR UPDATE",
    )
    .bind(&tenant_id)
    .bind(&group_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let (revision, current_name, slug, current_description, current_status) =
        current.ok_or_else(|| KernelError::not_found("group"))?;

    if revision != input.expected_revision {
        return Err(KernelError::revision_conflict(
            "the group changed since it was read",
            revision,
        ));
    }

    let name = name.unwrap_or(current_name);
    let description = input.description.or(current_description);
    let status = input.status.unwrap_or(current_status);

    let revision: i64 = sqlx::query_scalar(
        "UPDATE groups
         SET name=$3, description=$4, status=$5,
             disabled_at=CASE WHEN $5='disabled' THEN COALESCE(disabled_at, NOW()) ELSE NULL END,
             revision=revision+1, updated_at=NOW()
         WHERE tenant_id=$1 AND id=$2
         RETURNING revision",
    )
    .bind(&tenant_id)
    .bind(&group_id)
    .bind(&name)
    .bind(description.as_deref())
    .bind(&status)
    .fetch_one(&mut *transaction)
    .await?;

    audit(
        &mut transaction,
        &context,
        &tenant_id,
        "tenant_group.updated",
        "group",
        &group_id,
    )
    .await?;

    let member_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM group_user_mappings WHERE group_id=$1")
            .bind(&group_id)
            .fetch_one(&mut *transaction)
            .await?;
    transaction.commit().await?;

    Ok((
        no_store_headers(),
        Json(GroupSummary {
            id: group_id,
            name,
            slug,
            description,
            status,
            revision,
            member_count,
        }),
    ))
}

/// Deletes a Tenant Group only after all active authority relationships have been removed.
///
/// The database cascades the historical, revoked Group Role rows; the live member and Role
/// mappings are checked explicitly so the UI never hides an authority change behind a delete.
#[utoipa::path(delete, path = "/tenants/{tenant_id}/groups/{group_id}", operation_id = "tenant_groups_delete_group", params(("tenant_id" = String, Path), ("group_id" = String, Path)), responses((status = 204, description = "Success"), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn delete_group(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path((tenant_id, group_id)): Path<(String, String)>,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_permission(
        &mut transaction,
        &context,
        &tenant_id,
        ConsolePermission::GroupManage,
        AuthorityTarget::Group(&group_id),
    )
    .await?;

    let exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM groups WHERE tenant_id=$1 AND id=$2 FOR UPDATE")
            .bind(&tenant_id)
            .bind(&group_id)
            .fetch_optional(&mut *transaction)
            .await?;
    exists.ok_or_else(|| KernelError::not_found("group"))?;

    let members: i64 =
        sqlx::query_scalar("SELECT count(*) FROM group_user_mappings WHERE group_id=$1")
            .bind(&group_id)
            .fetch_one(&mut *transaction)
            .await?;
    let active_roles: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM group_role_mappings WHERE group_id=$1 AND revoked_at IS NULL",
    )
    .bind(&group_id)
    .fetch_one(&mut *transaction)
    .await?;
    if members > 0 || active_roles > 0 {
        return Err(KernelError::conflict(
            "the group still has member or role mappings",
        ));
    }

    audit(
        &mut transaction,
        &context,
        &tenant_id,
        "tenant_group.deleted",
        "group",
        &group_id,
    )
    .await?;
    sqlx::query("DELETE FROM groups WHERE tenant_id=$1 AND id=$2")
        .bind(&tenant_id)
        .bind(&group_id)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Membership
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = TenantAddMemberRequest)]
struct AddMemberRequest {
    user_id: String,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
#[schema(as = TenantMemberAdded)]
struct MemberAdded {
    mapping_id: String,
    user_id: String,
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/groups/{group_id}/users", operation_id = "tenant_groups_add_member", params(("tenant_id" = String, Path), ("group_id" = String, Path)), request_body = AddMemberRequest, responses((status = 201, description = "Success", body = MemberAdded), (status = 200, description = "Existing membership", body = MemberAdded), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn add_member(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path((tenant_id, group_id)): Path<(String, String)>,
    Json(input): Json<AddMemberRequest>,
) -> Result<(StatusCode, HeaderMap, Json<MemberAdded>), KernelError> {
    let mut transaction = state.db().begin().await?;
    require_permission(
        &mut transaction,
        &context,
        &tenant_id,
        ConsolePermission::GroupManage,
        AuthorityTarget::Group(&group_id),
    )
    .await?;

    let group_exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM groups WHERE tenant_id=$1 AND id=$2")
            .bind(&tenant_id)
            .bind(&group_id)
            .fetch_optional(&mut *transaction)
            .await?;
    group_exists.ok_or_else(|| KernelError::not_found("group"))?;

    // The composite foreign key already confines membership to this Tenant, but it is satisfied
    // by a revoked mapping as well. Requiring an *active* mapping here is what stops a removed
    // member from being restored through a Group instead of through their Tenant mapping.
    //
    // The same not-found answer covers "no such User" and "a User of some other Tenant", so a
    // Tenant administrator cannot use this endpoint to discover who exists elsewhere.
    let member: Option<String> = sqlx::query_scalar(
        "SELECT user_id FROM tenant_user_mappings
         WHERE tenant_id=$1 AND user_id=$2 AND status='active'",
    )
    .bind(&tenant_id)
    .bind(&input.user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let user_id = member.ok_or_else(|| KernelError::not_found("tenant user"))?;

    let mapping_id = new_id("gum");
    let inserted = sqlx::query(
        "INSERT INTO group_user_mappings(id, tenant_id, group_id, user_id, created_by_user_id)
         VALUES($1, $2, $3, $4, $5)
         ON CONFLICT(group_id, user_id) DO NOTHING",
    )
    .bind(&mapping_id)
    .bind(&tenant_id)
    .bind(&group_id)
    .bind(&user_id)
    .bind(&context.user_id)
    .execute(&mut *transaction)
    .await?;

    if inserted.rows_affected() == 0 {
        // Already a member. Idempotent rather than a conflict, so a retried request is not an
        // error, but nothing is audited because nothing changed.
        let existing: String = sqlx::query_scalar(
            "SELECT id FROM group_user_mappings WHERE group_id=$1 AND user_id=$2",
        )
        .bind(&group_id)
        .bind(&user_id)
        .fetch_one(&mut *transaction)
        .await?;
        transaction.commit().await?;
        return Ok((
            StatusCode::OK,
            no_store_headers(),
            Json(MemberAdded {
                mapping_id: existing,
                user_id,
            }),
        ));
    }

    audit(
        &mut transaction,
        &context,
        &tenant_id,
        "tenant_group_user_mapping.created",
        "group_user_mapping",
        &mapping_id,
    )
    .await?;
    transaction.commit().await?;

    Ok((
        StatusCode::CREATED,
        no_store_headers(),
        Json(MemberAdded {
            mapping_id,
            user_id,
        }),
    ))
}

#[utoipa::path(method(delete, patch), path = "/tenants/{tenant_id}/groups/{group_id}/users/{user_id}", operation_id = "tenant_groups_remove_member", params(("tenant_id" = String, Path), ("group_id" = String, Path), ("user_id" = String, Path)), responses((status = 204, description = "Success"), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn remove_member(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path((tenant_id, group_id, user_id)): Path<(String, String, String)>,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_permission(
        &mut transaction,
        &context,
        &tenant_id,
        ConsolePermission::GroupManage,
        AuthorityTarget::Group(&group_id),
    )
    .await?;

    // Deleted rather than marked, because Group membership carries no lifecycle of its own: the
    // authority it conferred is gone the moment the row is, which is the point of Group-derived
    // authority.
    let removed: Option<String> = sqlx::query_scalar(
        "DELETE FROM group_user_mappings
         WHERE tenant_id=$1 AND group_id=$2 AND user_id=$3
         RETURNING id",
    )
    .bind(&tenant_id)
    .bind(&group_id)
    .bind(&user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let mapping_id = removed.ok_or_else(|| KernelError::not_found("group member"))?;

    audit(
        &mut transaction,
        &context,
        &tenant_id,
        "tenant_group_user_mapping.removed",
        "group_user_mapping",
        &mapping_id,
    )
    .await?;
    transaction.commit().await?;

    Ok(StatusCode::NO_CONTENT)
}

async fn audit(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    context: &ManagementRequestContext,
    tenant_id: &str,
    event_type: &str,
    target_kind: &str,
    target_id: &str,
) -> Result<(), KernelError> {
    plane_audit::append(
        transaction,
        AuditActor::management(context, Some(tenant_id)),
        AuditEvent::new(event_type, AuditTarget::new(target_kind, target_id)),
    )
    .await
}

/// Removes every Group membership a User holds in one Tenant.
///
/// Called when their Tenant mapping is revoked: Group-derived authority is Tenant-scoped, so it
/// must go with the membership that justified it. There is no status column to flip — a Group
/// mapping either exists or does not — so the rows are deleted and re-adding the User later means
/// re-adding them to the Groups.
pub(crate) async fn remove_tenant_group_memberships(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: &str,
    user_id: &str,
) -> Result<u64, KernelError> {
    let removed = sqlx::query("DELETE FROM group_user_mappings WHERE tenant_id=$1 AND user_id=$2")
        .bind(tenant_id)
        .bind(user_id)
        .execute(&mut **transaction)
        .await?
        .rows_affected();
    Ok(removed)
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
                    .merge(crate::tenant_onboarding::router())
                    .merge(crate::tenant_directory::router())
                    .layer(from_fn_with_state(state.clone(), require_management)),
            )
            .with_state(state)
    }

    async fn authenticated(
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

    async fn owner(
        app: &Router,
        communication: &TestCommunication,
        email: &str,
    ) -> (String, String) {
        let verified = signup(app, communication, email).await;
        (
            verified["session_handle"].as_str().unwrap().to_owned(),
            verified["tenant_id"].as_str().unwrap().to_owned(),
        )
    }

    async fn create_group(app: &Router, session: &str, tenant: &str, slug: &str) -> Value {
        let response = authenticated(
            app,
            Method::POST,
            &format!("/tenants/{tenant}/groups"),
            session,
            Some(json!({ "name": slug, "slug": slug })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        decode(response).await
    }

    async fn add_member(
        app: &Router,
        session: &str,
        tenant: &str,
        email: &str,
        role: &str,
    ) -> StatusCode {
        authenticated(
            app,
            Method::POST,
            &format!("/tenants/{tenant}/invitations"),
            session,
            Some(json!({ "email": email, "membership_role": role })),
        )
        .await
        .status()
    }

    async fn user_id(pool: &PgPool, email: &str) -> String {
        sqlx::query_scalar("SELECT user_id FROM user_identifiers WHERE normalized_value=$1")
            .bind(email)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn groups_are_created_listed_and_scoped_to_their_tenant(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = groups_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let (foreign_session, foreign_tenant) =
            owner(&app, &communication, "foreign@example.test").await;

        let group = create_group(&app, &session, &tenant, "engineering").await;
        assert_eq!(group["revision"], 1);
        assert_eq!(group["member_count"], 0);
        create_group(&app, &foreign_session, &foreign_tenant, "engineering").await;

        // The same slug in two Tenants is two Groups; uniqueness is per Tenant.
        let listed: Value = decode(
            authenticated(
                &app,
                Method::GET,
                &format!("/tenants/{tenant}/groups"),
                &session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert_eq!(listed[0]["slug"], "engineering");

        // A duplicate slug inside one Tenant is a conflict.
        let duplicate = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/groups"),
            &session,
            Some(json!({ "name": "Engineering", "slug": "engineering" })),
        )
        .await;
        assert_eq!(duplicate.status(), StatusCode::CONFLICT);

        // A foreign Tenant's Groups are not readable, and the Tenant is not acknowledged.
        let foreign = authenticated(
            &app,
            Method::GET,
            &format!("/tenants/{foreign_tenant}/groups"),
            &session,
            None,
        )
        .await;
        assert_eq!(foreign.status(), StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn an_unused_group_can_be_deleted_but_a_group_with_members_cannot(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = groups_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;

        let unused = create_group(&app, &session, &tenant, "unused").await;
        let unused_id = unused["id"].as_str().unwrap();
        let deleted = authenticated(
            &app,
            Method::DELETE,
            &format!("/tenants/{tenant}/groups/{unused_id}"),
            &session,
            None,
        )
        .await;
        assert_eq!(deleted.status(), StatusCode::NO_CONTENT);

        owner(&app, &communication, "member@example.test").await;
        assert_eq!(
            add_member(&app, &session, &tenant, "member@example.test", "member").await,
            StatusCode::CREATED
        );
        let group = create_group(&app, &session, &tenant, "engineering").await;
        let group_id = group["id"].as_str().unwrap();
        let member_id = user_id(&pool, "member@example.test").await;
        let added = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/groups/{group_id}/users"),
            &session,
            Some(json!({ "user_id": member_id })),
        )
        .await;
        assert_eq!(added.status(), StatusCode::CREATED);
        let blocked = authenticated(
            &app,
            Method::DELETE,
            &format!("/tenants/{tenant}/groups/{group_id}"),
            &session,
            None,
        )
        .await;
        assert_eq!(blocked.status(), StatusCode::CONFLICT);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn only_an_actively_mapped_user_can_be_added_and_foreign_users_are_not_disclosed(
        pool: PgPool,
    ) {
        let communication = Arc::new(TestCommunication::default());
        let app = groups_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        owner(&app, &communication, "member@example.test").await;
        owner(&app, &communication, "stranger@example.test").await;
        add_member(&app, &session, &tenant, "member@example.test", "member").await;

        let group = create_group(&app, &session, &tenant, "engineering").await;
        let group_id = group["id"].as_str().unwrap();
        let member = user_id(&pool, "member@example.test").await;
        let stranger = user_id(&pool, "stranger@example.test").await;

        let added = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/groups/{group_id}/users"),
            &session,
            Some(json!({ "user_id": member })),
        )
        .await;
        assert_eq!(added.status(), StatusCode::CREATED);

        // A real management User who is simply not in this Tenant is answered exactly as an
        // unknown identifier would be.
        let foreign = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/groups/{group_id}/users"),
            &session,
            Some(json!({ "user_id": stranger })),
        )
        .await;
        assert_eq!(foreign.status(), StatusCode::NOT_FOUND);
        let unknown = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/groups/{group_id}/users"),
            &session,
            Some(json!({ "user_id": "usr_does_not_exist" })),
        )
        .await;
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

        // Re-adding an existing member is idempotent rather than a conflict.
        let again = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/groups/{group_id}/users"),
            &session,
            Some(json!({ "user_id": member })),
        )
        .await;
        assert_eq!(again.status(), StatusCode::OK);

        let detail: Value = decode(
            authenticated(
                &app,
                Method::GET,
                &format!("/tenants/{tenant}/groups/{group_id}"),
                &session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(detail["group"]["member_count"], 1);
        assert_eq!(detail["members"][0]["user_id"], member);
        assert_eq!(detail["members"][0]["tenant_mapping_active"], true);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn revoking_a_tenant_mapping_takes_group_membership_with_it(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = groups_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        owner(&app, &communication, "member@example.test").await;
        add_member(&app, &session, &tenant, "member@example.test", "member").await;

        let group = create_group(&app, &session, &tenant, "engineering").await;
        let group_id = group["id"].as_str().unwrap();
        let member = user_id(&pool, "member@example.test").await;
        authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/groups/{group_id}/users"),
            &session,
            Some(json!({ "user_id": member })),
        )
        .await;

        let revoked: Value = decode(
            authenticated(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/users/{member}/revoke"),
                &session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(revoked["removed_group_memberships"], 1);

        // Group-derived authority cannot outlive the Tenant membership that justified it.
        let remaining: i64 =
            sqlx::query_scalar("SELECT count(*) FROM group_user_mappings WHERE user_id=$1")
                .bind(&member)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(remaining, 0);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_stale_revision_cannot_update_a_group(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = groups_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let group = create_group(&app, &session, &tenant, "engineering").await;
        let group_id = group["id"].as_str().unwrap();

        let updated: Value = decode(
            authenticated(
                &app,
                Method::PATCH,
                &format!("/tenants/{tenant}/groups/{group_id}"),
                &session,
                Some(json!({ "expected_revision": 1, "name": "Platform" })),
            )
            .await,
        )
        .await;
        assert_eq!(updated["name"], "Platform");
        assert_eq!(updated["revision"], 2);

        // The same request replayed against the revision it already consumed.
        let stale = authenticated(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/groups/{group_id}"),
            &session,
            Some(json!({ "expected_revision": 1, "name": "Something else" })),
        )
        .await;
        assert_eq!(stale.status(), StatusCode::CONFLICT);

        let name: String = sqlx::query_scalar("SELECT name FROM groups WHERE id=$1")
            .bind(group_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(name, "Platform");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn disabling_a_group_is_reversible_and_membership_survives(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = groups_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        owner(&app, &communication, "member@example.test").await;
        add_member(&app, &session, &tenant, "member@example.test", "member").await;
        let group = create_group(&app, &session, &tenant, "engineering").await;
        let group_id = group["id"].as_str().unwrap();
        let member = user_id(&pool, "member@example.test").await;
        authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/groups/{group_id}/users"),
            &session,
            Some(json!({ "user_id": member })),
        )
        .await;

        let disabled: Value = decode(
            authenticated(
                &app,
                Method::PATCH,
                &format!("/tenants/{tenant}/groups/{group_id}"),
                &session,
                Some(json!({ "expected_revision": 1, "status": "disabled" })),
            )
            .await,
        )
        .await;
        assert_eq!(disabled["status"], "disabled");
        assert_eq!(disabled["member_count"], 1);

        let disabled_at: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar("SELECT disabled_at FROM groups WHERE id=$1")
                .bind(group_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(disabled_at.is_some());

        let reenabled: Value = decode(
            authenticated(
                &app,
                Method::PATCH,
                &format!("/tenants/{tenant}/groups/{group_id}"),
                &session,
                Some(json!({ "expected_revision": 2, "status": "active" })),
            )
            .await,
        )
        .await;
        assert_eq!(reenabled["status"], "active");
        let disabled_at: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar("SELECT disabled_at FROM groups WHERE id=$1")
                .bind(group_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(
            disabled_at.is_none(),
            "the CHECK ties disabled_at to status"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_member_cannot_administer_groups(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = groups_app(pool.clone(), communication.clone());
        let (owner_session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let (member_session, _) = owner(&app, &communication, "member@example.test").await;
        add_member(
            &app,
            &owner_session,
            &tenant,
            "member@example.test",
            "member",
        )
        .await;

        let response = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/groups"),
            &member_session,
            Some(json!({ "name": "Engineering", "slug": "engineering" })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    #[sqlx::test(migrations = "./migrations")]
    async fn management_group_pages_reject_foreign_contexts_and_preserve_filters(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = groups_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "group-pages@example.test").await;
        let (foreign, other) = owner(&app, &communication, "other-pages@example.test").await;
        for index in 0..30 {
            create_group(&app, &session, &tenant, &format!("paged-{index:02}")).await;
        }
        let base = format!("/tenants/{tenant}/groups/directory");
        let first: Value =
            decode(authenticated(&app, Method::GET, &base, &session, None).await).await;
        assert_eq!(first["items"].as_array().unwrap().len(), 25);
        let cursor = first["next_cursor"].as_str().unwrap();
        let last: Value = decode(
            authenticated(
                &app,
                Method::GET,
                &format!("{base}?cursor={cursor}"),
                &session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(last["items"].as_array().unwrap().len(), 5);
        assert_eq!(
            authenticated(&app, Method::GET, &base, &foreign, None)
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            authenticated(
                &app,
                Method::GET,
                &format!("/tenants/{other}/groups/directory?cursor={cursor}"),
                &foreign,
                None
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
        let filtered: Value = decode(
            authenticated(
                &app,
                Method::GET,
                &format!("{base}?q=paged-2&sort=name_desc&status=active"),
                &session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(filtered["items"].as_array().unwrap().len(), 10);
        assert_eq!(filtered["items"][0]["name"], "paged-29");
    }
}
