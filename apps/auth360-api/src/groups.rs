//! Workspace Groups: named collections of Workspace Users that Client access can be granted to as
//! a unit.
//!
//! A Group confers Client access and nothing else. It never carries a management permission, so
//! nothing in this module consults or grants administration authority beyond checking that the
//! caller may administer Groups.
//!
//! Cross-Workspace containment is enforced by composite foreign keys in the schema. The handlers
//! here still scope every query by Workspace so a foreign identifier reads as absent rather than
//! forbidden, but correctness does not rest on them remembering to.

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use serde::Serialize;
use shared::{
    AddWorkspaceGroupMemberRequest, ClientAccessEntry, ClientAccessPath,
    ClientGroupAssignmentSummary, ClientUserAssignmentStatus, ConsolePermission,
    CreateClientGroupAssignmentRequest, CreateWorkspaceGroupRequest, UpdateWorkspaceGroupRequest,
    WorkspaceGroupDetail, WorkspaceGroupMemberSummary, WorkspaceGroupRevisionRequest,
    WorkspaceGroupStatus, WorkspaceGroupSummary,
};
use sqlx::{FromRow, Postgres, Transaction};

use crate::{
    AppState,
    domain::new_id,
    error::KernelError,
    unified_identity::{
        AccountManagementContext, UnifiedAuditTarget, append_unified_audit,
        require_workspace_permission, require_workspace_permission_in_transaction,
    },
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/workspaces/{workspace_id}/groups",
            get(list_groups).post(create_group),
        )
        .route(
            "/workspaces/{workspace_id}/groups/{group_id}",
            get(get_group).patch(update_group),
        )
        .route(
            "/workspaces/{workspace_id}/groups/{group_id}/disable",
            post(disable_group),
        )
        .route(
            "/workspaces/{workspace_id}/groups/{group_id}/enable",
            post(enable_group),
        )
        .route(
            "/workspaces/{workspace_id}/groups/{group_id}/members",
            post(add_member),
        )
        .route(
            "/workspaces/{workspace_id}/groups/{group_id}/members/{workspace_user_id}",
            axum::routing::delete(remove_member),
        )
        .route(
            "/workspaces/{workspace_id}/clients/{client_id}/access",
            get(list_client_access),
        )
        .route(
            "/workspaces/{workspace_id}/clients/{client_id}/group-assignments",
            get(list_client_group_assignments).post(create_client_group_assignment),
        )
        .route(
            "/workspaces/{workspace_id}/clients/{client_id}/group-assignments/{assignment_id}/revoke",
            post(revoke_client_group_assignment),
        )
}

#[derive(FromRow)]
struct GroupRow {
    id: String,
    workspace_id: String,
    name: String,
    slug: String,
    description: Option<String>,
    status: String,
    revision: i64,
    member_count: i64,
    created_by_account_id: String,
    created_by_workspace_user_id: String,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
    disabled_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Every Group read counts members in one statement rather than a follow-up query, so a listing
/// cannot report a count from a different instant than the row it belongs to.
const GROUP_SELECT: &str = "SELECT g.id,g.workspace_id,g.name,g.slug,g.description,g.status,
        g.revision,
        (SELECT count(*) FROM workspace_group_members m WHERE m.group_id=g.id) AS member_count,
        g.created_by_account_id,g.created_by_workspace_user_id,
        g.created_at,g.updated_at,g.disabled_at
     FROM workspace_groups g";

impl GroupRow {
    fn into_summary(self) -> Result<WorkspaceGroupSummary, KernelError> {
        Ok(WorkspaceGroupSummary {
            id: self.id.into(),
            workspace_id: self.workspace_id.into(),
            name: self.name,
            slug: self.slug,
            description: self.description,
            status: match self.status.as_str() {
                "active" => WorkspaceGroupStatus::Active,
                "disabled" => WorkspaceGroupStatus::Disabled,
                other => {
                    return Err(KernelError::configuration(format!(
                        "unknown group status {other}"
                    )));
                }
            },
            revision: self.revision,
            member_count: self.member_count,
            created_by_account_id: self.created_by_account_id.into(),
            created_by_workspace_user_id: self.created_by_workspace_user_id.into(),
            created_at: self.created_at.to_rfc3339(),
            updated_at: self.updated_at.to_rfc3339(),
            disabled_at: self.disabled_at.map(|value| value.to_rfc3339()),
        })
    }
}

#[derive(FromRow)]
struct MemberRow {
    id: String,
    group_id: String,
    workspace_user_id: String,
    display_name: String,
    created_by_account_id: String,
    created_by_workspace_user_id: String,
    created_at: chrono::DateTime<chrono::Utc>,
}

impl MemberRow {
    fn into_summary(self) -> WorkspaceGroupMemberSummary {
        WorkspaceGroupMemberSummary {
            id: self.id.into(),
            group_id: self.group_id.into(),
            workspace_user_id: self.workspace_user_id.into(),
            display_name: self.display_name,
            created_by_account_id: self.created_by_account_id.into(),
            created_by_workspace_user_id: self.created_by_workspace_user_id.into(),
            created_at: self.created_at.to_rfc3339(),
        }
    }
}

#[derive(FromRow)]
struct GroupAssignmentRow {
    id: String,
    workspace_id: String,
    realm_id: String,
    client_id: String,
    group_id: String,
    group_name: String,
    status: String,
    revision: i64,
    metadata: Option<serde_json::Value>,
    created_by_account_id: String,
    created_by_workspace_user_id: String,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
    revoked_at: Option<chrono::DateTime<chrono::Utc>>,
}

const GROUP_ASSIGNMENT_SELECT: &str =
    "SELECT a.id,a.workspace_id,a.realm_id,a.client_id,a.group_id,g.name AS group_name,
            a.status,a.revision,a.metadata,a.created_by_account_id,a.created_by_workspace_user_id,
            a.created_at,a.updated_at,a.revoked_at
     FROM client_group_assignments a
     JOIN workspace_groups g ON g.id=a.group_id AND g.workspace_id=a.workspace_id";

impl GroupAssignmentRow {
    fn into_summary(self) -> Result<ClientGroupAssignmentSummary, KernelError> {
        Ok(ClientGroupAssignmentSummary {
            id: self.id.into(),
            workspace_id: self.workspace_id.into(),
            realm_id: self.realm_id,
            client_id: self.client_id,
            group_id: self.group_id.into(),
            group_name: self.group_name,
            status: match self.status.as_str() {
                "active" => ClientUserAssignmentStatus::Active,
                "revoked" => ClientUserAssignmentStatus::Revoked,
                other => {
                    return Err(KernelError::configuration(format!(
                        "unknown assignment status {other}"
                    )));
                }
            },
            revision: self.revision,
            metadata: self.metadata,
            created_by_account_id: self.created_by_account_id.into(),
            created_by_workspace_user_id: self.created_by_workspace_user_id.into(),
            created_at: self.created_at.to_rfc3339(),
            updated_at: self.updated_at.to_rfc3339(),
            revoked_at: self.revoked_at.map(|value| value.to_rfc3339()),
        })
    }
}

#[derive(Serialize)]
pub struct GroupCollection {
    items: Vec<WorkspaceGroupSummary>,
}

async fn list_groups(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path(workspace_id): Path<String>,
) -> Result<Json<GroupCollection>, KernelError> {
    require_workspace_permission(
        &state,
        &context,
        &workspace_id,
        ConsolePermission::GroupRead,
        None,
        None,
    )
    .await?;
    let rows = sqlx::query_as::<_, GroupRow>(&format!(
        "{GROUP_SELECT} WHERE g.workspace_id=$1 ORDER BY g.created_at, g.id"
    ))
    .bind(&workspace_id)
    .fetch_all(state.db())
    .await?;
    let items = rows
        .into_iter()
        .map(GroupRow::into_summary)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(GroupCollection { items }))
}

/// A Group outside the selected Workspace is reported as absent. Returning "forbidden" would
/// confirm the identifier exists somewhere.
async fn load_group(
    transaction: &mut Transaction<'_, Postgres>,
    workspace_id: &str,
    group_id: &str,
    lock: bool,
) -> Result<GroupRow, KernelError> {
    let suffix = if lock { " FOR UPDATE OF g" } else { "" };
    sqlx::query_as::<_, GroupRow>(&format!(
        "{GROUP_SELECT} WHERE g.workspace_id=$1 AND g.id=$2{suffix}"
    ))
    .bind(workspace_id)
    .bind(group_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| KernelError::not_found("group"))
}

async fn get_group(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, group_id)): Path<(String, String)>,
) -> Result<Json<WorkspaceGroupDetail>, KernelError> {
    require_workspace_permission(
        &state,
        &context,
        &workspace_id,
        ConsolePermission::GroupRead,
        None,
        None,
    )
    .await?;
    let mut transaction = state.db().begin().await?;
    let group = load_group(&mut transaction, &workspace_id, &group_id, false).await?;
    let members = sqlx::query_as::<_, MemberRow>(
        "SELECT m.id,m.group_id,m.workspace_user_id,u.display_name,
                m.created_by_account_id,m.created_by_workspace_user_id,m.created_at
         FROM workspace_group_members m
         JOIN workspace_users u
           ON u.id=m.workspace_user_id AND u.workspace_id=m.workspace_id
         WHERE m.workspace_id=$1 AND m.group_id=$2
         ORDER BY m.created_at, m.id",
    )
    .bind(&workspace_id)
    .bind(&group_id)
    .fetch_all(&mut *transaction)
    .await?;
    let assignments = sqlx::query_as::<_, GroupAssignmentRow>(&format!(
        "{GROUP_ASSIGNMENT_SELECT} WHERE a.workspace_id=$1 AND a.group_id=$2 AND a.status='active'
         ORDER BY a.created_at, a.id"
    ))
    .bind(&workspace_id)
    .bind(&group_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(Json(WorkspaceGroupDetail {
        group: group.into_summary()?,
        members: members.into_iter().map(MemberRow::into_summary).collect(),
        client_assignments: assignments
            .into_iter()
            .map(GroupAssignmentRow::into_summary)
            .collect::<Result<Vec<_>, _>>()?,
    }))
}

async fn create_group(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path(workspace_id): Path<String>,
    Json(input): Json<CreateWorkspaceGroupRequest>,
) -> Result<(StatusCode, Json<WorkspaceGroupSummary>), KernelError> {
    let name = crate::domain::validate_name(&input.name)?;
    let slug = validate_slug(&input.slug)?;
    let mut transaction = state.db().begin().await?;
    let creator = require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::GroupManage,
        None,
        None,
    )
    .await?;
    let id = new_id("grp");
    sqlx::query(
        "INSERT INTO workspace_groups(
            id,workspace_id,name,slug,description,created_by_account_id,created_by_workspace_user_id
         ) VALUES($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(&id)
    .bind(&workspace_id)
    .bind(&name)
    .bind(&slug)
    .bind(input.description.as_deref())
    .bind(&context.account_id)
    .bind(&creator)
    .execute(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "Group name is already used"))?;
    append_unified_audit(
        &mut transaction,
        Some(&context),
        UnifiedAuditTarget::new(Some(&workspace_id), None, None),
        "workspace_group.created",
        "workspace_group",
        &id,
        serde_json::json!({"slug": slug}),
    )
    .await?;
    let group = load_group(&mut transaction, &workspace_id, &id, false).await?;
    transaction.commit().await?;
    Ok((StatusCode::CREATED, Json(group.into_summary()?)))
}

async fn update_group(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, group_id)): Path<(String, String)>,
    Json(input): Json<UpdateWorkspaceGroupRequest>,
) -> Result<Json<WorkspaceGroupSummary>, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::GroupManage,
        None,
        None,
    )
    .await?;
    let current = load_group(&mut transaction, &workspace_id, &group_id, true).await?;
    if current.revision != input.expected_revision {
        return Err(KernelError::revision_conflict(
            "Group changed",
            current.revision,
        ));
    }
    let name = match input.name.as_deref() {
        Some(value) => crate::domain::validate_name(value)?,
        None => current.name.clone(),
    };
    sqlx::query(
        "UPDATE workspace_groups
         SET name=$3,description=$4,revision=revision+1,updated_at=NOW()
         WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&workspace_id)
    .bind(&group_id)
    .bind(&name)
    .bind(
        input
            .description
            .as_deref()
            .or(current.description.as_deref()),
    )
    .execute(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "Group name is already used"))?;
    append_unified_audit(
        &mut transaction,
        Some(&context),
        UnifiedAuditTarget::new(Some(&workspace_id), None, None),
        "workspace_group.updated",
        "workspace_group",
        &group_id,
        serde_json::json!({}),
    )
    .await?;
    let group = load_group(&mut transaction, &workspace_id, &group_id, false).await?;
    transaction.commit().await?;
    Ok(Json(group.into_summary()?))
}

async fn set_group_status(
    state: AppState,
    context: AccountManagementContext,
    workspace_id: String,
    group_id: String,
    expected_revision: i64,
    enable: bool,
) -> Result<Json<WorkspaceGroupSummary>, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::GroupManage,
        None,
        None,
    )
    .await?;
    let current = load_group(&mut transaction, &workspace_id, &group_id, true).await?;
    if current.revision != expected_revision {
        return Err(KernelError::revision_conflict(
            "Group changed",
            current.revision,
        ));
    }
    sqlx::query(
        "UPDATE workspace_groups
         SET status=$3,disabled_at=$4,revision=revision+1,updated_at=NOW()
         WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&workspace_id)
    .bind(&group_id)
    .bind(if enable { "active" } else { "disabled" })
    .bind(if enable {
        None
    } else {
        Some(chrono::Utc::now())
    })
    .execute(&mut *transaction)
    .await?;
    // Disabling a Group withdraws whatever Client access it conferred, so every authorization
    // context derived from it has to be invalidated rather than left to expire.
    bump_authorization_state(&mut transaction).await?;
    append_unified_audit(
        &mut transaction,
        Some(&context),
        UnifiedAuditTarget::new(Some(&workspace_id), None, None),
        if enable {
            "workspace_group.enabled"
        } else {
            "workspace_group.disabled"
        },
        "workspace_group",
        &group_id,
        serde_json::json!({}),
    )
    .await?;
    let group = load_group(&mut transaction, &workspace_id, &group_id, false).await?;
    transaction.commit().await?;
    Ok(Json(group.into_summary()?))
}

async fn disable_group(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, group_id)): Path<(String, String)>,
    Json(input): Json<WorkspaceGroupRevisionRequest>,
) -> Result<Json<WorkspaceGroupSummary>, KernelError> {
    set_group_status(
        state,
        context,
        workspace_id,
        group_id,
        input.expected_revision,
        false,
    )
    .await
}

async fn enable_group(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, group_id)): Path<(String, String)>,
    Json(input): Json<WorkspaceGroupRevisionRequest>,
) -> Result<Json<WorkspaceGroupSummary>, KernelError> {
    set_group_status(
        state,
        context,
        workspace_id,
        group_id,
        input.expected_revision,
        true,
    )
    .await
}

async fn bump_authorization_state(
    transaction: &mut Transaction<'_, Postgres>,
) -> Result<(), KernelError> {
    sqlx::query(
        "UPDATE authorization_state SET revision=revision+1,updated_at=NOW() WHERE singleton=TRUE",
    )
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

async fn add_member(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, group_id)): Path<(String, String)>,
    Json(input): Json<AddWorkspaceGroupMemberRequest>,
) -> Result<(StatusCode, Json<WorkspaceGroupDetail>), KernelError> {
    let mut transaction = state.db().begin().await?;
    let actor = require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::GroupManage,
        None,
        None,
    )
    .await?;
    let group = load_group(&mut transaction, &workspace_id, &group_id, true).await?;
    if group.revision != input.expected_group_revision {
        return Err(KernelError::revision_conflict(
            "Group changed",
            group.revision,
        ));
    }
    if group.status != "active" {
        return Err(KernelError::conflict("Group is disabled"));
    }
    // The composite foreign key already makes a foreign User unrepresentable; this check turns
    // that into a non-disclosing 404 instead of a constraint error.
    let member_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM workspace_users
         WHERE workspace_id=$1 AND id=$2 AND status='active')",
    )
    .bind(&workspace_id)
    .bind(input.workspace_user_id.as_ref())
    .fetch_one(&mut *transaction)
    .await?;
    if !member_exists {
        return Err(KernelError::not_found("workspace user"));
    }
    // Re-adding an existing member is a no-op rather than an error, so a retried request converges.
    let inserted = sqlx::query(
        "INSERT INTO workspace_group_members(
            id,workspace_id,group_id,workspace_user_id,
            created_by_account_id,created_by_workspace_user_id
         ) VALUES($1,$2,$3,$4,$5,$6)
         ON CONFLICT(group_id,workspace_user_id) DO NOTHING",
    )
    .bind(new_id("gmb"))
    .bind(&workspace_id)
    .bind(&group_id)
    .bind(input.workspace_user_id.as_ref())
    .bind(&context.account_id)
    .bind(&actor)
    .execute(&mut *transaction)
    .await?;
    if inserted.rows_affected() > 0 {
        sqlx::query(
            "UPDATE workspace_groups SET revision=revision+1,updated_at=NOW()
             WHERE workspace_id=$1 AND id=$2",
        )
        .bind(&workspace_id)
        .bind(&group_id)
        .execute(&mut *transaction)
        .await?;
        bump_authorization_state(&mut transaction).await?;
        append_unified_audit(
            &mut transaction,
            Some(&context),
            UnifiedAuditTarget::new(Some(&workspace_id), None, None),
            "workspace_group.member_added",
            "workspace_group",
            &group_id,
            serde_json::json!({"workspace_user_id": input.workspace_user_id.as_ref()}),
        )
        .await?;
    }
    transaction.commit().await?;
    let detail = group_detail(&state, &workspace_id, &group_id).await?;
    Ok((StatusCode::CREATED, Json(detail)))
}

async fn remove_member(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, group_id, workspace_user_id)): Path<(String, String, String)>,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::GroupManage,
        None,
        None,
    )
    .await?;
    load_group(&mut transaction, &workspace_id, &group_id, true).await?;
    let removed = sqlx::query(
        "DELETE FROM workspace_group_members
         WHERE workspace_id=$1 AND group_id=$2 AND workspace_user_id=$3",
    )
    .bind(&workspace_id)
    .bind(&group_id)
    .bind(&workspace_user_id)
    .execute(&mut *transaction)
    .await?;
    if removed.rows_affected() > 0 {
        sqlx::query(
            "UPDATE workspace_groups SET revision=revision+1,updated_at=NOW()
             WHERE workspace_id=$1 AND id=$2",
        )
        .bind(&workspace_id)
        .bind(&group_id)
        .execute(&mut *transaction)
        .await?;
        // Removing a member withdraws access, so in-flight contexts must fail closed.
        bump_authorization_state(&mut transaction).await?;
        append_unified_audit(
            &mut transaction,
            Some(&context),
            UnifiedAuditTarget::new(Some(&workspace_id), None, None),
            "workspace_group.member_removed",
            "workspace_group",
            &group_id,
            serde_json::json!({"workspace_user_id": workspace_user_id}),
        )
        .await?;
    }
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn group_detail(
    state: &AppState,
    workspace_id: &str,
    group_id: &str,
) -> Result<WorkspaceGroupDetail, KernelError> {
    let mut transaction = state.db().begin().await?;
    let group = load_group(&mut transaction, workspace_id, group_id, false).await?;
    let members = sqlx::query_as::<_, MemberRow>(
        "SELECT m.id,m.group_id,m.workspace_user_id,u.display_name,
                m.created_by_account_id,m.created_by_workspace_user_id,m.created_at
         FROM workspace_group_members m
         JOIN workspace_users u
           ON u.id=m.workspace_user_id AND u.workspace_id=m.workspace_id
         WHERE m.workspace_id=$1 AND m.group_id=$2
         ORDER BY m.created_at, m.id",
    )
    .bind(workspace_id)
    .bind(group_id)
    .fetch_all(&mut *transaction)
    .await?;
    let assignments = sqlx::query_as::<_, GroupAssignmentRow>(&format!(
        "{GROUP_ASSIGNMENT_SELECT} WHERE a.workspace_id=$1 AND a.group_id=$2 AND a.status='active'
         ORDER BY a.created_at, a.id"
    ))
    .bind(workspace_id)
    .bind(group_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(WorkspaceGroupDetail {
        group: group.into_summary()?,
        members: members.into_iter().map(MemberRow::into_summary).collect(),
        client_assignments: assignments
            .into_iter()
            .map(GroupAssignmentRow::into_summary)
            .collect::<Result<Vec<_>, _>>()?,
    })
}

/// The Client's Realm, but only when the Client is active and owned by this Workspace. A Client in
/// another Workspace is absent, not forbidden.
async fn active_client_realm(
    transaction: &mut Transaction<'_, Postgres>,
    workspace_id: &str,
    client_id: &str,
) -> Result<String, KernelError> {
    sqlx::query_scalar::<_, String>(
        "SELECT realm_id FROM oauth_clients
         WHERE workspace_id=$1 AND id=$2 AND status='active'",
    )
    .bind(workspace_id)
    .bind(client_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| KernelError::not_found("client"))
}

async fn list_client_group_assignments(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, client_id)): Path<(String, String)>,
) -> Result<Json<Vec<ClientGroupAssignmentSummary>>, KernelError> {
    let mut transaction = state.db().begin().await?;
    let realm_id = active_client_realm(&mut transaction, &workspace_id, &client_id).await?;
    require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::ClientRead,
        Some(&realm_id),
        Some(&client_id),
    )
    .await?;
    let rows = sqlx::query_as::<_, GroupAssignmentRow>(&format!(
        "{GROUP_ASSIGNMENT_SELECT} WHERE a.workspace_id=$1 AND a.client_id=$2
         ORDER BY a.created_at, a.id"
    ))
    .bind(&workspace_id)
    .bind(&client_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(Json(
        rows.into_iter()
            .map(GroupAssignmentRow::into_summary)
            .collect::<Result<Vec<_>, _>>()?,
    ))
}

#[derive(FromRow)]
struct AccessEntryRow {
    workspace_user_id: String,
    display_name: String,
    group_id: Option<String>,
    group_name: Option<String>,
    assignment_id: String,
    revision: i64,
    created_at: chrono::DateTime<chrono::Utc>,
}

/// Every way a User currently reaches this Client, one row per path. A User holding both a direct
/// assignment and Group-derived access appears twice, because revoking one leaves the other
/// standing — collapsing them would let the console show "revoked" while access persists.
async fn list_client_access(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, client_id)): Path<(String, String)>,
) -> Result<Json<Vec<ClientAccessEntry>>, KernelError> {
    let mut transaction = state.db().begin().await?;
    let realm_id = active_client_realm(&mut transaction, &workspace_id, &client_id).await?;
    require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::ClientRead,
        Some(&realm_id),
        Some(&client_id),
    )
    .await?;
    let rows = sqlx::query_as::<_, AccessEntryRow>(
        "SELECT u.id AS workspace_user_id,u.display_name,
                NULL::TEXT AS group_id,NULL::TEXT AS group_name,
                a.id AS assignment_id,a.revision,a.created_at
         FROM client_user_assignments a
         JOIN workspace_users u ON u.workspace_id=a.workspace_id AND u.id=a.workspace_user_id
         WHERE a.workspace_id=$1 AND a.client_id=$2 AND a.status='active'
         UNION ALL
         SELECT u.id,u.display_name,g.id,g.name,a.id,a.revision,a.created_at
         FROM client_group_assignments a
         JOIN workspace_groups g ON g.workspace_id=a.workspace_id AND g.id=a.group_id
         JOIN workspace_group_members m
           ON m.workspace_id=a.workspace_id AND m.group_id=a.group_id
         JOIN workspace_users u ON u.workspace_id=a.workspace_id AND u.id=m.workspace_user_id
         WHERE a.workspace_id=$1 AND a.client_id=$2 AND a.status='active' AND g.status='active'
         ORDER BY 2,5",
    )
    .bind(&workspace_id)
    .bind(&client_id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(Json(
        rows.into_iter()
            .map(|row| ClientAccessEntry {
                workspace_user_id: row.workspace_user_id.into(),
                display_name: row.display_name,
                path: match (row.group_id, row.group_name) {
                    (Some(group_id), Some(group_name)) => ClientAccessPath::Group {
                        group_id: group_id.into(),
                        group_name,
                    },
                    _ => ClientAccessPath::Direct,
                },
                status: ClientUserAssignmentStatus::Active,
                assignment_id: row.assignment_id,
                revision: row.revision,
                created_at: row.created_at.to_rfc3339(),
            })
            .collect(),
    ))
}

async fn create_client_group_assignment(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, client_id)): Path<(String, String)>,
    Json(input): Json<CreateClientGroupAssignmentRequest>,
) -> Result<(StatusCode, Json<ClientGroupAssignmentSummary>), KernelError> {
    let mut transaction = state.db().begin().await?;
    let realm_id = active_client_realm(&mut transaction, &workspace_id, &client_id).await?;
    let actor = require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::ClientManage,
        Some(&realm_id),
        Some(&client_id),
    )
    .await?;
    let group = load_group(
        &mut transaction,
        &workspace_id,
        input.group_id.as_ref(),
        true,
    )
    .await?;
    if group.revision != input.expected_group_revision {
        return Err(KernelError::revision_conflict(
            "Group changed",
            group.revision,
        ));
    }
    if group.status != "active" {
        return Err(KernelError::conflict("Group is disabled"));
    }
    let id = new_id("cga");
    sqlx::query(
        "INSERT INTO client_group_assignments(
            id,workspace_id,realm_id,client_id,group_id,metadata,
            created_by_account_id,created_by_workspace_user_id
         ) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind(&id)
    .bind(&workspace_id)
    .bind(&realm_id)
    .bind(&client_id)
    .bind(input.group_id.as_ref())
    .bind(input.metadata)
    .bind(&context.account_id)
    .bind(&actor)
    .execute(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "Group is already assigned to this Client"))?;
    bump_authorization_state(&mut transaction).await?;
    append_unified_audit(
        &mut transaction,
        Some(&context),
        UnifiedAuditTarget::new(Some(&workspace_id), Some(&realm_id), Some(&client_id)),
        "client_group_assignment.created",
        "client_group_assignment",
        &id,
        serde_json::json!({"group_id": input.group_id.as_ref()}),
    )
    .await?;
    let row = sqlx::query_as::<_, GroupAssignmentRow>(&format!(
        "{GROUP_ASSIGNMENT_SELECT} WHERE a.workspace_id=$1 AND a.id=$2"
    ))
    .bind(&workspace_id)
    .bind(&id)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok((StatusCode::CREATED, Json(row.into_summary()?)))
}

async fn revoke_client_group_assignment(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, client_id, assignment_id)): Path<(String, String, String)>,
    Json(input): Json<WorkspaceGroupRevisionRequest>,
) -> Result<Json<ClientGroupAssignmentSummary>, KernelError> {
    let mut transaction = state.db().begin().await?;
    let realm_id = active_client_realm(&mut transaction, &workspace_id, &client_id).await?;
    require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::ClientManage,
        Some(&realm_id),
        Some(&client_id),
    )
    .await?;
    let current: Option<(i64, String)> = sqlx::query_as(
        "SELECT revision,status FROM client_group_assignments
         WHERE workspace_id=$1 AND client_id=$2 AND id=$3 FOR UPDATE",
    )
    .bind(&workspace_id)
    .bind(&client_id)
    .bind(&assignment_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let (revision, status) = current.ok_or_else(|| KernelError::not_found("assignment"))?;
    if revision != input.expected_revision {
        return Err(KernelError::revision_conflict(
            "Assignment changed",
            revision,
        ));
    }
    if status != "active" {
        return Err(KernelError::conflict("Assignment is already revoked"));
    }
    sqlx::query(
        "UPDATE client_group_assignments
         SET status='revoked',revoked_at=NOW(),revision=revision+1,
             assignment_revision=assignment_revision+1,updated_at=NOW()
         WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&workspace_id)
    .bind(&assignment_id)
    .execute(&mut *transaction)
    .await?;
    bump_authorization_state(&mut transaction).await?;
    append_unified_audit(
        &mut transaction,
        Some(&context),
        UnifiedAuditTarget::new(Some(&workspace_id), Some(&realm_id), Some(&client_id)),
        "client_group_assignment.revoked",
        "client_group_assignment",
        &assignment_id,
        serde_json::json!({}),
    )
    .await?;
    let row = sqlx::query_as::<_, GroupAssignmentRow>(&format!(
        "{GROUP_ASSIGNMENT_SELECT} WHERE a.workspace_id=$1 AND a.id=$2"
    ))
    .bind(&workspace_id)
    .bind(&assignment_id)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(Json(row.into_summary()?))
}

/// Slugs are URL-visible and compared for uniqueness within a Workspace, so they are constrained
/// here to the same shape the column's CHECK enforces.
fn validate_slug(value: &str) -> Result<String, KernelError> {
    let trimmed = value.trim().to_ascii_lowercase();
    let valid = (2..=64).contains(&trimmed.len())
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !trimmed.starts_with('-')
        && !trimmed.ends_with('-');
    if !valid {
        return Err(KernelError::validation(
            "slug must be 2-64 lowercase letters, digits, or hyphens and may not start or end with a hyphen",
        ));
    }
    Ok(trimmed)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Method, Request, Response, StatusCode},
    };
    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};
    use sqlx::PgPool;
    use tower::ServiceExt;
    use url::Url;

    use crate::{
        AppState, communication::TestCommunication, config::SecurityConfig,
        legacy_compatibility_test_router,
    };

    const PASSWORD: &str = "correct horse battery";

    pub(crate) fn test_app(pool: PgPool, communication: Arc<TestCommunication>) -> Router {
        legacy_compatibility_test_router(
            AppState::from_config(
                pool,
                SecurityConfig::for_tests("01234567890123456789012345678901"),
            )
            .with_communication(communication),
        )
    }

    pub(crate) async fn send(
        app: &Router,
        method: Method,
        uri: &str,
        body: Option<Value>,
        bearer: Option<&str>,
    ) -> Response<Body> {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(bearer) = bearer {
            request = request.header("authorization", format!("Bearer {bearer}"));
        }
        let body = if let Some(body) = body {
            request = request.header("content-type", "application/json");
            Body::from(serde_json::to_vec(&body).unwrap())
        } else {
            Body::empty()
        };
        app.clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap()
    }

    pub(crate) async fn decode<T: DeserializeOwned>(response: Response<Body>) -> T {
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// Signs a new Account up, verifies it, and returns its session handle plus its Workspace and
    /// Workspace User identifiers.
    pub(crate) async fn owner(
        app: &Router,
        communication: &TestCommunication,
        email: &str,
    ) -> (String, String, String) {
        let response = send(
            app,
            Method::POST,
            "/account/signup/start",
            Some(json!({
                "email": email,
                "display_name": "Owner",
                "workspace_name": "Space",
                "password": PASSWORD
            })),
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let action_url = communication
            .messages()
            .into_iter()
            .rev()
            .find(|message| message.0 == "verify_signup")
            .expect("verification message")
            .2;
        let token = Url::parse(&action_url)
            .unwrap()
            .query_pairs()
            .find_map(|(name, value)| (name == "token").then(|| value.into_owned()))
            .expect("token");
        let verified: Value = decode(
            send(
                app,
                Method::POST,
                "/account/signup/verify",
                Some(json!({"token": token})),
                None,
            )
            .await,
        )
        .await;
        let session = verified["session_handle"].as_str().unwrap().to_owned();
        let context: Value = decode(
            send(
                app,
                Method::GET,
                "/v1/account-context",
                None,
                Some(&session),
            )
            .await,
        )
        .await;
        let workspace = context["workspaces"][0]["workspace"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let user = context["workspaces"][0]["user"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        (session, workspace, user)
    }

    pub(crate) async fn create_group(
        app: &Router,
        session: &str,
        workspace: &str,
        slug: &str,
    ) -> Value {
        let response = send(
            app,
            Method::POST,
            &format!("/v1/workspaces/{workspace}/groups"),
            Some(json!({"name": slug, "slug": slug})),
            Some(session),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        decode(response).await
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn groups_are_created_listed_and_scoped_to_their_workspace(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool, communication.clone());
        let (session, workspace, _) = owner(&app, &communication, "a@example.test").await;

        let group = create_group(&app, &session, &workspace, "engineering").await;
        assert_eq!(group["slug"], "engineering");
        assert_eq!(group["status"], "active");
        assert_eq!(group["member_count"], 0);
        assert_eq!(group["revision"], 1);

        let listing: Value = decode(
            send(
                &app,
                Method::GET,
                &format!("/v1/workspaces/{workspace}/groups"),
                None,
                Some(&session),
            )
            .await,
        )
        .await;
        assert_eq!(listing["items"].as_array().unwrap().len(), 1);

        // A second Workspace must not see it, and must not be told it exists.
        let (other_session, other_workspace, _) =
            owner(&app, &communication, "b@example.test").await;
        let foreign = send(
            &app,
            Method::GET,
            &format!("/v1/workspaces/{workspace}/groups"),
            None,
            Some(&other_session),
        )
        .await;
        assert_eq!(
            foreign.status(),
            StatusCode::NOT_FOUND,
            "a foreign Workspace reads as absent, not forbidden"
        );

        let foreign_group = send(
            &app,
            Method::GET,
            &format!(
                "/v1/workspaces/{other_workspace}/groups/{}",
                group["id"].as_str().unwrap()
            ),
            None,
            Some(&other_session),
        )
        .await;
        assert_eq!(
            foreign_group.status(),
            StatusCode::NOT_FOUND,
            "a Group identifier from another Workspace must not resolve"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn membership_is_idempotent_and_revision_checked(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool, communication.clone());
        let (session, workspace, user) = owner(&app, &communication, "a@example.test").await;
        let group = create_group(&app, &session, &workspace, "engineering").await;
        let group_id = group["id"].as_str().unwrap();

        let add = |revision: i64| {
            let app = app.clone();
            let session = session.clone();
            let workspace = workspace.clone();
            let user = user.clone();
            let group_id = group_id.to_owned();
            async move {
                send(
                    &app,
                    Method::POST,
                    &format!("/v1/workspaces/{workspace}/groups/{group_id}/members"),
                    Some(json!({"workspace_user_id": user, "expected_group_revision": revision})),
                    Some(&session),
                )
                .await
            }
        };

        let stale = add(99).await;
        assert_eq!(
            stale.status(),
            StatusCode::CONFLICT,
            "a stale Group revision must not silently apply"
        );

        let added = add(1).await;
        assert_eq!(added.status(), StatusCode::CREATED);
        let detail: Value = decode(added).await;
        assert_eq!(detail["members"].as_array().unwrap().len(), 1);
        // Adding a member advances the Group revision, so the next mutation must observe it.
        assert_eq!(detail["group"]["revision"], 2);

        // Re-adding at the current revision is a no-op rather than a duplicate or an error.
        let again = add(2).await;
        assert_eq!(again.status(), StatusCode::CREATED);
        let detail: Value = decode(again).await;
        assert_eq!(
            detail["members"].as_array().unwrap().len(),
            1,
            "re-adding an existing member must not duplicate it"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_foreign_user_cannot_be_added_and_is_not_disclosed(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool, communication.clone());
        let (session, workspace, _) = owner(&app, &communication, "a@example.test").await;
        let (_, _, foreign_user) = owner(&app, &communication, "b@example.test").await;
        let group = create_group(&app, &session, &workspace, "engineering").await;

        let response = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{workspace}/groups/{}/members",
                group["id"].as_str().unwrap()
            ),
            Some(json!({"workspace_user_id": foreign_user, "expected_group_revision": 1})),
            Some(&session),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "a User from another Workspace reads as absent"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_disabled_group_refuses_membership_changes(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool, communication.clone());
        let (session, workspace, user) = owner(&app, &communication, "a@example.test").await;
        let group = create_group(&app, &session, &workspace, "engineering").await;
        let group_id = group["id"].as_str().unwrap();

        let disabled: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/workspaces/{workspace}/groups/{group_id}/disable"),
                Some(json!({"expected_revision": 1})),
                Some(&session),
            )
            .await,
        )
        .await;
        assert_eq!(disabled["status"], "disabled");

        let response = send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{workspace}/groups/{group_id}/members"),
            Some(json!({"workspace_user_id": user, "expected_group_revision": 2})),
            Some(&session),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::CONFLICT,
            "a disabled Group must not accept new members"
        );

        let enabled: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/workspaces/{workspace}/groups/{group_id}/enable"),
                Some(json!({"expected_revision": 2})),
                Some(&session),
            )
            .await,
        )
        .await;
        assert_eq!(enabled["status"], "active");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn unauthenticated_and_unauthorized_group_access_is_denied(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool, communication.clone());
        let (session, workspace, _) = owner(&app, &communication, "a@example.test").await;

        let anonymous = send(
            &app,
            Method::GET,
            &format!("/v1/workspaces/{workspace}/groups"),
            None,
            None,
        )
        .await;
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

        let forged = send(
            &app,
            Method::GET,
            &format!("/v1/workspaces/{workspace}/groups"),
            None,
            Some("acs.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        )
        .await;
        assert_eq!(forged.status(), StatusCode::UNAUTHORIZED);

        // A malformed slug is a validation error, not a 500.
        let invalid = send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{workspace}/groups"),
            Some(json!({"name": "Bad", "slug": "-nope-"})),
            Some(&session),
        )
        .await;
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    }
}

/// Client access resolution through Groups.
///
/// These drive the real authorization endpoint rather than the resolver directly, so a regression
/// in routing, session resolution, or transaction handling shows up here too.
#[cfg(test)]
mod access_tests {
    use std::sync::Arc;

    use axum::{
        Router,
        http::{Method, StatusCode},
    };
    use serde_json::{Value, json};
    use sqlx::PgPool;

    use super::tests::{create_group, decode, owner, send, test_app};
    use crate::communication::TestCommunication;

    /// A Realm and an active confidential Client inside the owner's Workspace.
    async fn realm_and_client(
        pool: &PgPool,
        workspace: &str,
        account: &str,
        user: &str,
    ) -> (String, String) {
        sqlx::query(
            "INSERT INTO realms(id,workspace_id,slug,name,issuer,security_config,
                created_by_account_id,created_by_workspace_user_id)
             VALUES('rlm_t','$1'::TEXT,'t','T','https://t.example','{}'::jsonb,$2,$3)"
                .replace("'$1'::TEXT", "$1")
                .as_str(),
        )
        .bind(workspace)
        .bind(account)
        .bind(user)
        .execute(pool)
        .await
        .expect("realm");
        sqlx::query(
            "INSERT INTO oauth_clients(id,realm_id,workspace_id,name,client_type,
                token_endpoint_auth_method,grant_types,created_by_account_id,
                created_by_workspace_user_id)
             VALUES('cli_t','rlm_t',$1,'T','confidential','client_secret_basic',
                ARRAY['authorization_code'],$2,$3)",
        )
        .bind(workspace)
        .bind(account)
        .bind(user)
        .execute(pool)
        .await
        .expect("client");
        ("rlm_t".to_owned(), "cli_t".to_owned())
    }

    async fn resolve(app: &Router, session: &str, realm: &str, client: &str) -> StatusCode {
        send(
            app,
            Method::POST,
            "/account/application-access/resolve",
            Some(json!({
                "account_session_handle": session,
                "realm_id": realm,
                "client_id": client
            })),
            None,
        )
        .await
        .status()
    }

    async fn account_id_of(pool: &PgPool, workspace_user: &str) -> String {
        sqlx::query_scalar("SELECT account_id FROM workspace_users WHERE id=$1")
            .bind(workspace_user)
            .fetch_one(pool)
            .await
            .expect("account id")
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn group_membership_confers_client_access_and_removal_withdraws_it(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool.clone(), communication.clone());
        let (session, workspace, user) = owner(&app, &communication, "a@example.test").await;
        let account = account_id_of(&pool, &user).await;
        let (realm, client) = realm_and_client(&pool, &workspace, &account, &user).await;

        // No assignment of any kind yet.
        assert_eq!(
            resolve(&app, &session, &realm, &client).await,
            StatusCode::NOT_FOUND
        );

        let group = create_group(&app, &session, &workspace, "engineering").await;
        let group_id = group["id"].as_str().unwrap().to_owned();
        let detail: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/workspaces/{workspace}/groups/{group_id}/members"),
                Some(json!({"workspace_user_id": user, "expected_group_revision": 1})),
                Some(&session),
            )
            .await,
        )
        .await;
        let group_revision = detail["group"]["revision"].as_i64().unwrap();

        // Membership alone confers nothing until the Group is assigned to the Client.
        assert_eq!(
            resolve(&app, &session, &realm, &client).await,
            StatusCode::NOT_FOUND
        );

        let assignment: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/workspaces/{workspace}/clients/{client}/group-assignments"),
                Some(json!({"group_id": group_id, "expected_group_revision": group_revision})),
                Some(&session),
            )
            .await,
        )
        .await;

        // Access now resolves, and a Realm subject is created just in time.
        assert_eq!(
            resolve(&app, &session, &realm, &client).await,
            StatusCode::OK
        );
        let subjects: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM realm_user_subjects WHERE workspace_id=$1 AND realm_id=$2",
        )
        .bind(&workspace)
        .bind(&realm)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(subjects, 1, "exactly one subject is created");

        // Resolving again reuses it rather than creating a second.
        assert_eq!(
            resolve(&app, &session, &realm, &client).await,
            StatusCode::OK
        );
        let subjects: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM realm_user_subjects WHERE workspace_id=$1 AND realm_id=$2",
        )
        .bind(&workspace)
        .bind(&realm)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(subjects, 1);

        // Removing the member withdraws the only path to the Client.
        let removed = send(
            &app,
            Method::DELETE,
            &format!("/v1/workspaces/{workspace}/groups/{group_id}/members/{user}"),
            None,
            Some(&session),
        )
        .await;
        assert_eq!(removed.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            resolve(&app, &session, &realm, &client).await,
            StatusCode::NOT_FOUND,
            "removing the member must end access"
        );

        let _ = assignment;
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn disabling_a_group_and_revoking_its_assignment_both_withdraw_access(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool.clone(), communication.clone());
        let (session, workspace, user) = owner(&app, &communication, "a@example.test").await;
        let account = account_id_of(&pool, &user).await;
        let (realm, client) = realm_and_client(&pool, &workspace, &account, &user).await;
        let group = create_group(&app, &session, &workspace, "engineering").await;
        let group_id = group["id"].as_str().unwrap().to_owned();

        let detail: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/workspaces/{workspace}/groups/{group_id}/members"),
                Some(json!({"workspace_user_id": user, "expected_group_revision": 1})),
                Some(&session),
            )
            .await,
        )
        .await;
        let revision = detail["group"]["revision"].as_i64().unwrap();
        let assignment: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/workspaces/{workspace}/clients/{client}/group-assignments"),
                Some(json!({"group_id": group_id, "expected_group_revision": revision})),
                Some(&session),
            )
            .await,
        )
        .await;
        assert_eq!(
            resolve(&app, &session, &realm, &client).await,
            StatusCode::OK
        );

        // Disabling the Group withdraws access without touching membership or the assignment.
        let disabled: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/workspaces/{workspace}/groups/{group_id}/disable"),
                Some(json!({"expected_revision": revision})),
                Some(&session),
            )
            .await,
        )
        .await;
        assert_eq!(
            resolve(&app, &session, &realm, &client).await,
            StatusCode::NOT_FOUND,
            "a disabled Group confers nothing"
        );

        // Re-enabling restores it.
        send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{workspace}/groups/{group_id}/enable"),
            Some(json!({"expected_revision": disabled["revision"]})),
            Some(&session),
        )
        .await;
        assert_eq!(
            resolve(&app, &session, &realm, &client).await,
            StatusCode::OK
        );

        // Revoking the Group's assignment withdraws it again.
        let revoked = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{workspace}/clients/{client}/group-assignments/{}/revoke",
                assignment["id"].as_str().unwrap()
            ),
            Some(json!({"expected_revision": assignment["revision"]})),
            Some(&session),
        )
        .await;
        assert_eq!(revoked.status(), StatusCode::OK);
        assert_eq!(
            resolve(&app, &session, &realm, &client).await,
            StatusCode::NOT_FOUND
        );
    }

    /// Group membership must not reactivate a subject an administrator disabled for that Realm.
    #[sqlx::test(migrations = "./migrations")]
    async fn a_disabled_realm_subject_is_not_reactivated_by_group_access(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool.clone(), communication.clone());
        let (session, workspace, user) = owner(&app, &communication, "a@example.test").await;
        let account = account_id_of(&pool, &user).await;
        let (realm, client) = realm_and_client(&pool, &workspace, &account, &user).await;
        let group = create_group(&app, &session, &workspace, "engineering").await;
        let group_id = group["id"].as_str().unwrap().to_owned();
        let detail: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/workspaces/{workspace}/groups/{group_id}/members"),
                Some(json!({"workspace_user_id": user, "expected_group_revision": 1})),
                Some(&session),
            )
            .await,
        )
        .await;
        send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{workspace}/clients/{client}/group-assignments"),
            Some(json!({
                "group_id": group_id,
                "expected_group_revision": detail["group"]["revision"]
            })),
            Some(&session),
        )
        .await;
        assert_eq!(
            resolve(&app, &session, &realm, &client).await,
            StatusCode::OK
        );

        // An administrator disables the User's subject in this Realm.
        sqlx::query(
            "UPDATE realm_user_subjects SET status='disabled',disabled_at=NOW()
             WHERE workspace_id=$1 AND realm_id=$2 AND workspace_user_id=$3",
        )
        .bind(&workspace)
        .bind(&realm)
        .bind(&user)
        .execute(&pool)
        .await
        .expect("disable subject");

        assert_eq!(
            resolve(&app, &session, &realm, &client).await,
            StatusCode::NOT_FOUND,
            "Group access must not resurrect a disabled subject"
        );
        let status: String = sqlx::query_scalar(
            "SELECT status FROM realm_user_subjects
             WHERE workspace_id=$1 AND realm_id=$2 AND workspace_user_id=$3",
        )
        .bind(&workspace)
        .bind(&realm)
        .bind(&user)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(status, "disabled", "the subject stays disabled");
    }

    /// Concurrency: two first authorizations racing must converge on one subject.
    #[sqlx::test(migrations = "./migrations")]
    async fn concurrent_first_authorizations_converge_on_one_subject(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool.clone(), communication.clone());
        let (session, workspace, user) = owner(&app, &communication, "a@example.test").await;
        let account = account_id_of(&pool, &user).await;
        let (realm, client) = realm_and_client(&pool, &workspace, &account, &user).await;
        let group = create_group(&app, &session, &workspace, "engineering").await;
        let group_id = group["id"].as_str().unwrap().to_owned();
        let detail: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/workspaces/{workspace}/groups/{group_id}/members"),
                Some(json!({"workspace_user_id": user, "expected_group_revision": 1})),
                Some(&session),
            )
            .await,
        )
        .await;
        send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{workspace}/clients/{client}/group-assignments"),
            Some(json!({
                "group_id": group_id,
                "expected_group_revision": detail["group"]["revision"]
            })),
            Some(&session),
        )
        .await;

        let both = tokio::join!(
            resolve(&app, &session, &realm, &client),
            resolve(&app, &session, &realm, &client)
        );
        assert_eq!(both.0, StatusCode::OK);
        assert_eq!(both.1, StatusCode::OK);
        let subjects: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM realm_user_subjects WHERE workspace_id=$1 AND realm_id=$2",
        )
        .bind(&workspace)
        .bind(&realm)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(subjects, 1, "exactly one subject after a race");
    }

    /// Anything that changes who a Group confers access to must advance the authorization
    /// revision. A context resolved before the change carries the old revision and fails closed;
    /// if the revision did not move, revoked access would survive until the context expired.
    #[sqlx::test(migrations = "./migrations")]
    async fn membership_and_group_status_changes_advance_the_authorization_revision(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool.clone(), communication.clone());
        let (session, workspace, user) = owner(&app, &communication, "a@example.test").await;
        let group = create_group(&app, &session, &workspace, "engineering").await;
        let group_id = group["id"].as_str().unwrap().to_owned();

        let revision = || {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>(
                    "SELECT revision FROM authorization_state WHERE singleton=TRUE",
                )
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };

        // Creating a Group confers nothing yet, so it need not move the revision.
        let before_member = revision().await;
        let detail: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/workspaces/{workspace}/groups/{group_id}/members"),
                Some(json!({"workspace_user_id": user, "expected_group_revision": 1})),
                Some(&session),
            )
            .await,
        )
        .await;
        let after_member = revision().await;
        assert!(
            after_member > before_member,
            "adding a member must advance the authorization revision"
        );

        let group_revision = detail["group"]["revision"].as_i64().unwrap();
        let disabled: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/workspaces/{workspace}/groups/{group_id}/disable"),
                Some(json!({"expected_revision": group_revision})),
                Some(&session),
            )
            .await,
        )
        .await;
        let after_disable = revision().await;
        assert!(
            after_disable > after_member,
            "disabling a Group must advance the authorization revision"
        );

        send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{workspace}/groups/{group_id}/enable"),
            Some(json!({"expected_revision": disabled["revision"]})),
            Some(&session),
        )
        .await;
        let after_enable = revision().await;
        assert!(after_enable > after_disable);

        let removed = send(
            &app,
            Method::DELETE,
            &format!("/v1/workspaces/{workspace}/groups/{group_id}/members/{user}"),
            None,
            Some(&session),
        )
        .await;
        assert_eq!(removed.status(), StatusCode::NO_CONTENT);
        assert!(
            revision().await > after_enable,
            "removing a member must advance the authorization revision"
        );
    }

    /// Holding both paths must be visible as both. The console decides where to send a revoke
    /// based on this, so collapsing them would let it report success while access persists.
    #[sqlx::test(migrations = "./migrations")]
    async fn access_listings_distinguish_direct_from_group_derived(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool.clone(), communication.clone());
        let (session, workspace, user) = owner(&app, &communication, "a@example.test").await;
        let account = account_id_of(&pool, &user).await;
        let (_realm, client) = realm_and_client(&pool, &workspace, &account, &user).await;

        let group = create_group(&app, &session, &workspace, "engineering").await;
        let group_id = group["id"].as_str().unwrap().to_owned();
        let detail: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/workspaces/{workspace}/groups/{group_id}/members"),
                Some(json!({"workspace_user_id": user, "expected_group_revision": 1})),
                Some(&session),
            )
            .await,
        )
        .await;
        send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{workspace}/clients/{client}/group-assignments"),
            Some(json!({
                "group_id": group_id,
                "expected_group_revision": detail["group"]["revision"]
            })),
            Some(&session),
        )
        .await;

        let entries: Value = decode(
            send(
                &app,
                Method::GET,
                &format!("/v1/workspaces/{workspace}/clients/{client}/access"),
                None,
                Some(&session),
            )
            .await,
        )
        .await;
        let entries = entries.as_array().unwrap();
        assert_eq!(entries.len(), 1, "one path so far");
        assert_eq!(entries[0]["path"]["kind"], "group");
        assert_eq!(entries[0]["path"]["group_name"], "engineering");

        // Add a direct assignment for the same User on the same Client.
        let user_revision: i64 =
            sqlx::query_scalar("SELECT revision FROM workspace_users WHERE id=$1")
                .bind(&user)
                .fetch_one(&pool)
                .await
                .unwrap();
        let direct = send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{workspace}/clients/{client}/user-assignments"),
            Some(json!({"workspace_user_id": user, "expected_user_revision": user_revision})),
            Some(&session),
        )
        .await;
        assert_eq!(direct.status(), StatusCode::CREATED);

        let entries: Value = decode(
            send(
                &app,
                Method::GET,
                &format!("/v1/workspaces/{workspace}/clients/{client}/access"),
                None,
                Some(&session),
            )
            .await,
        )
        .await;
        let entries = entries.as_array().unwrap();
        assert_eq!(
            entries.len(),
            2,
            "the same User now holds two distinct paths"
        );
        let kinds = entries
            .iter()
            .map(|entry| entry["path"]["kind"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert!(kinds.contains(&"direct"));
        assert!(kinds.contains(&"group"));
        // The revoke target differs per path.
        let ids = entries
            .iter()
            .map(|entry| entry["assignment_id"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_ne!(ids[0], ids[1]);
    }

    /// A Group grants Client access and no management permission.
    #[sqlx::test(migrations = "./migrations")]
    async fn group_access_confers_no_management_permission(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool.clone(), communication.clone());
        let (owner_session, workspace, owner_user) =
            owner(&app, &communication, "a@example.test").await;
        let account = account_id_of(&pool, &owner_user).await;
        let (realm, client) = realm_and_client(&pool, &workspace, &account, &owner_user).await;

        // A second Account joined to the same Workspace as a plain member.
        let (member_session, _, _) = owner(&app, &communication, "b@example.test").await;
        let member_account: String = sqlx::query_scalar(
            "SELECT id FROM accounts WHERE display_name='Owner' ORDER BY created_at DESC LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let member_user = crate::domain::new_id("wusr");
        sqlx::query(
            "INSERT INTO workspace_users(id,workspace_id,account_id,display_name,membership_role,status)
             VALUES($1,$2,$3,'Member','member','active')",
        )
        .bind(&member_user)
        .bind(&workspace)
        .bind(&member_account)
        .execute(&pool)
        .await
        .expect("member user");

        let group = create_group(&app, &owner_session, &workspace, "engineering").await;
        let group_id = group["id"].as_str().unwrap().to_owned();
        let detail: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/workspaces/{workspace}/groups/{group_id}/members"),
                Some(json!({"workspace_user_id": member_user, "expected_group_revision": 1})),
                Some(&owner_session),
            )
            .await,
        )
        .await;
        send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{workspace}/clients/{client}/group-assignments"),
            Some(json!({
                "group_id": group_id,
                "expected_group_revision": detail["group"]["revision"]
            })),
            Some(&owner_session),
        )
        .await;

        // The member reaches the Client.
        assert_eq!(
            resolve(&app, &member_session, &realm, &client).await,
            StatusCode::OK
        );

        // Select that Workspace, so the denial below is a permission decision rather than the
        // workspace-mismatch 404 an unselected Workspace would produce anyway.
        let selected = send(
            &app,
            Method::POST,
            "/v1/account-context/select-workspace",
            Some(json!({"workspace_id": workspace})),
            Some(&member_session),
        )
        .await;
        assert_eq!(
            selected.status(),
            StatusCode::OK,
            "the member belongs to the Workspace and may select it"
        );

        // With the Workspace selected and Client access held through the Group, every protected
        // management operation is still denied.
        for uri in [
            format!("/v1/workspaces/{workspace}/groups"),
            format!("/v1/workspaces/{workspace}/users"),
        ] {
            let response = send(&app, Method::GET, &uri, None, Some(&member_session)).await;
            assert!(
                matches!(
                    response.status(),
                    StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
                ),
                "{uri} returned {} — Group membership must confer no management permission",
                response.status()
            );
        }

        // Client access itself is unaffected by the Workspace selection.
        assert_eq!(
            resolve(&app, &member_session, &realm, &client).await,
            StatusCode::OK
        );
    }
}
