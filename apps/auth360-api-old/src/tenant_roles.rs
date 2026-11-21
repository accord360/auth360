//! Management roles and the mappings that confer them.
//!
//! Three things live here:
//!
//!   * **Built-in roles** — deployment-wide, immutable, and shared by every Tenant. They have no
//!     owning Tenant, so no customer can edit a role that nothing may edit.
//!   * **Custom roles** — Tenant-owned and bounded in number, composed from the management
//!     permission vocabulary.
//!   * **Role mappings** — a role held by a User or a Group *over a resource set*. The set is
//!     what says which resources the role applies to; the mapping only says who holds it.
//!
//! A mapping is submitted with the resource-set revision the caller resolved at (6.7). If the set
//! changed in between, the mapping is refused rather than silently applied to a set that now means
//! something else — an administrator who previewed "these two Realms" must not end up granting
//! authority over every Realm because someone widened the set meanwhile.
//!
//! This module is not yet routed: `unified_identity` and `resource_sets` remain authoritative
//! until the cutover at section 12.2.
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
    domain::{new_id, validate_name},
    error::KernelError,
    management_authorization::{AuthorityTarget, require_permission, require_tenant_mapping},
    management_identity::no_store_headers,
    plane_audit::{self, AuditActor, AuditEvent, AuditTarget},
};

/// A Tenant may define this many custom roles. The bound exists because roles are an
/// authorization surface an operator has to be able to review: a Tenant with hundreds of
/// near-identical roles is one nobody audits.
const MAX_CUSTOM_ROLES: i64 = 50;
const MAX_ROLE_MAPPINGS: i64 = 500;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/tenants/{tenant_id}/roles/directory", get(role_directory))
        .route(
            "/tenants/{tenant_id}/roles",
            get(list_roles).post(create_role),
        )
        .route(
            "/tenants/{tenant_id}/roles/{role_id}",
            get(read_role).patch(update_role).delete(delete_role),
        )
        .route(
            "/tenants/{tenant_id}/role-mappings/users",
            get(list_user_role_mappings).post(create_user_role_mapping),
        )
        .route(
            "/tenants/{tenant_id}/role-mappings/users/{mapping_id}/revoke",
            post(revoke_user_role_mapping),
        )
        .route(
            "/tenants/{tenant_id}/role-mappings/groups",
            get(list_group_role_mappings).post(create_group_role_mapping),
        )
        .route(
            "/tenants/{tenant_id}/role-mappings/groups/{mapping_id}/revoke",
            post(revoke_group_role_mapping),
        )
}

// ---------------------------------------------------------------------------
// Roles
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = TenantCreateRoleRequest)]
struct CreateRoleRequest {
    code: String,
    name: String,
    #[schema(value_type = Vec<String>)]
    permissions: Vec<ConsolePermission>,
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = TenantUpdateRoleRequest)]
struct UpdateRoleRequest {
    expected_version: i64,
    name: Option<String>,
    #[schema(value_type = Vec<String>)]
    permissions: Vec<ConsolePermission>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema, sqlx::FromRow)]
struct RoleSummary {
    id: String,
    code: String,
    name: String,
    version: i64,
    built_in: bool,
    permits_platform_scope: bool,
    permissions: Vec<String>,
}

#[derive(sqlx::FromRow)]
struct RoleRow {
    id: String,
    code: String,
    name: String,
    version: i64,
    built_in: bool,
    permits_platform_scope: bool,
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct ManagementRoleDirectory {
    items: Vec<RoleSummary>,
    next_cursor: Option<String>,
}
const ROLE_PAGE_SELECT: &str = "SELECT r.id,r.code,r.name,r.version,r.built_in,r.permits_platform_scope,ARRAY(SELECT permission_code FROM role_permission_mappings m WHERE m.role_id=r.id ORDER BY permission_code) AS permissions FROM roles r WHERE (r.built_in OR r.tenant_id=";
#[utoipa::path(get,path="/tenants/{tenant_id}/roles/directory",operation_id="management_role_directory",params(("tenant_id"=String,Path),DirectoryQuery),responses((status=200,description="Authorized roles",body=ManagementRoleDirectory),(status=404,description="Unavailable",body=crate::contracts::errors::ControlErrorResponse)),security(("managementSession"=[])))]
async fn role_directory(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
    Query(query): Query<DirectoryQuery>,
) -> Result<(HeaderMap, Json<ManagementRoleDirectory>), KernelError> {
    let mut tx = state.db().begin().await?;
    require_permission(
        &mut tx,
        &context,
        &tenant_id,
        ConsolePermission::RoleRead,
        AuthorityTarget::Tenant,
    )
    .await?;
    let page = query.validate("management-roles", &tenant_id, &[])?;
    let mut sql = sqlx::QueryBuilder::new(ROLE_PAGE_SELECT);
    sql.push_bind(&tenant_id).push(")");
    page.append_columns(&mut sql, "r.name", "r.id");
    let mut items = sql
        .build_query_as::<RoleSummary>()
        .fetch_all(&mut *tx)
        .await?;
    let more = items.len() > page.limit;
    items.truncate(page.limit);
    let next_cursor = if more {
        items
            .last()
            .map(|r| page.cursor(&r.name, &r.id))
            .transpose()?
    } else {
        None
    };
    tx.commit().await?;
    Ok((
        no_store_headers(),
        Json(ManagementRoleDirectory { items, next_cursor }),
    ))
}
#[utoipa::path(get,path="/tenants/{tenant_id}/roles/{role_id}",operation_id="management_role_read",params(("tenant_id"=String,Path),("role_id"=String,Path)),responses((status=200,description="Role detail",body=RoleSummary),(status=404,description="Unavailable",body=crate::contracts::errors::ControlErrorResponse)),security(("managementSession"=[])))]
async fn read_role(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path((tenant_id, role_id)): Path<(String, String)>,
) -> Result<(HeaderMap, Json<RoleSummary>), KernelError> {
    let mut tx = state.db().begin().await?;
    require_permission(
        &mut tx,
        &context,
        &tenant_id,
        ConsolePermission::RoleRead,
        AuthorityTarget::Tenant,
    )
    .await?;
    let mut sql = sqlx::QueryBuilder::new(ROLE_PAGE_SELECT);
    sql.push_bind(&tenant_id)
        .push(") AND r.id=")
        .push_bind(&role_id);
    let item = sql
        .build_query_as::<RoleSummary>()
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| KernelError::not_found("role"))?;
    tx.commit().await?;
    Ok((no_store_headers(), Json(item)))
}
/// Matches the `roles.code` CHECK, so a malformed code fails as validation rather than as an
/// opaque constraint violation.
fn validate_role_code(value: &str) -> Result<String, KernelError> {
    let trimmed = value.trim().to_ascii_lowercase();
    let valid = (2..=63).contains(&trimmed.len())
        && trimmed.starts_with(|ch: char| ch.is_ascii_lowercase())
        && trimmed
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    if valid {
        Ok(trimmed)
    } else {
        Err(KernelError::field_validation(
            "code",
            "code must be 2-63 lowercase letters, digits, or underscores starting with a letter",
        ))
    }
}

/// Lists the roles a Tenant can use: every built-in role plus its own custom ones.
#[utoipa::path(get, path = "/tenants/{tenant_id}/roles", operation_id = "tenant_roles_list_roles", params(("tenant_id" = String, Path)), responses((status = 200, description = "Success", body = Vec<RoleSummary>), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn list_roles(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
) -> Result<(HeaderMap, Json<Vec<RoleSummary>>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_permission(
        &mut connection,
        &context,
        &tenant_id,
        ConsolePermission::RoleRead,
        AuthorityTarget::Tenant,
    )
    .await?;

    let rows: Vec<RoleRow> = sqlx::query_as(
        "SELECT id, code, name, version, built_in, permits_platform_scope FROM roles
         WHERE built_in OR tenant_id=$1
         ORDER BY built_in DESC, code",
    )
    .bind(&tenant_id)
    .fetch_all(&mut *connection)
    .await?;

    let ids: Vec<String> = rows.iter().map(|row| row.id.clone()).collect();
    let permissions: Vec<(String, String)> = sqlx::query_as(
        "SELECT role_id, permission_code FROM role_permission_mappings
         WHERE role_id = ANY($1) ORDER BY role_id, permission_code",
    )
    .bind(&ids)
    .fetch_all(&mut *connection)
    .await?;

    Ok((
        no_store_headers(),
        Json(
            rows.into_iter()
                .map(|row| RoleSummary {
                    permissions: permissions
                        .iter()
                        .filter(|(role_id, _)| *role_id == row.id)
                        .map(|(_, code)| code.clone())
                        .collect(),
                    id: row.id,
                    code: row.code,
                    name: row.name,
                    version: row.version,
                    built_in: row.built_in,
                    permits_platform_scope: row.permits_platform_scope,
                })
                .collect(),
        ),
    ))
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/roles", operation_id = "tenant_roles_create_role", params(("tenant_id" = String, Path)), request_body = CreateRoleRequest, responses((status = 201, description = "Success", body = RoleSummary), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn create_role(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
    Json(input): Json<CreateRoleRequest>,
) -> Result<(StatusCode, HeaderMap, Json<RoleSummary>), KernelError> {
    let code = validate_role_code(&input.code)?;
    let name = validate_name(&input.name)?;
    if input.permissions.is_empty() {
        return Err(KernelError::field_validation(
            "permissions",
            "a role needs at least one permission",
        ));
    }

    // Platform authority is not Tenant-scoped and cannot be composed into a Tenant's own role.
    // The schema stops a custom role from *resolving* platform scope — `permits_platform_scope`
    // is false and the CHECK ties it to `built_in` — but nothing stops the permission code itself
    // from being listed, so it is refused here.
    if input
        .permissions
        .contains(&ConsolePermission::PlatformManage)
    {
        return Err(KernelError::forbidden());
    }

    let mut transaction = state.db().begin().await?;
    require_permission(
        &mut transaction,
        &context,
        &tenant_id,
        ConsolePermission::RoleManage,
        AuthorityTarget::Tenant,
    )
    .await?;

    // A role must not contain authority the composer never held: minting it and then assigning
    // it to themselves would be escalation in two steps.
    crate::management_authorization::require_composable(
        &mut transaction,
        &context,
        &tenant_id,
        &input.permissions,
    )
    .await?;

    let defined: i64 = sqlx::query_scalar("SELECT count(*) FROM roles WHERE tenant_id=$1")
        .bind(&tenant_id)
        .fetch_one(&mut *transaction)
        .await?;
    if defined >= MAX_CUSTOM_ROLES {
        return Err(KernelError::conflict(
            "the tenant has reached its custom role limit",
        ));
    }

    let role_id = new_id("rol");
    sqlx::query(
        "INSERT INTO roles(id, code, name, permits_platform_scope, built_in, tenant_id)
         VALUES($1, $2, $3, FALSE, FALSE, $4)",
    )
    .bind(&role_id)
    .bind(&code)
    .bind(&name)
    .bind(&tenant_id)
    .execute(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "role code is already used"))?;

    for permission in &input.permissions {
        sqlx::query(
            "INSERT INTO role_permission_mappings(id, role_id, permission_code)
             VALUES($1, $2, $3)",
        )
        .bind(new_id("rpm"))
        .bind(&role_id)
        .bind(permission.canonical_code())
        .execute(&mut *transaction)
        .await
        .map_err(|error| {
            KernelError::from_write(error, "the role already grants that permission")
        })?;
    }

    audit(
        &mut transaction,
        &context,
        &tenant_id,
        "tenant_role.created",
        "role",
        &role_id,
    )
    .await?;
    transaction.commit().await?;

    Ok((
        StatusCode::CREATED,
        no_store_headers(),
        Json(RoleSummary {
            id: role_id,
            code,
            name,
            version: 1,
            built_in: false,
            permits_platform_scope: false,
            permissions: input
                .permissions
                .iter()
                .map(|permission| permission.canonical_code().to_owned())
                .collect(),
        }),
    ))
}

/// Updates an unreferenced custom Role.
///
/// Role mappings are deliberately a precondition rather than something silently rewritten: an
/// edit can otherwise change another administrator's effective authority without any review of
/// the assignment that grants it.
#[utoipa::path(patch, path = "/tenants/{tenant_id}/roles/{role_id}", operation_id = "tenant_roles_update_role", params(("tenant_id" = String, Path), ("role_id" = String, Path)), request_body = UpdateRoleRequest, responses((status = 200, description = "Success", body = RoleSummary), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn update_role(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path((tenant_id, role_id)): Path<(String, String)>,
    Json(input): Json<UpdateRoleRequest>,
) -> Result<(HeaderMap, Json<RoleSummary>), KernelError> {
    let name = input.name.as_deref().map(validate_name).transpose()?;
    if input.permissions.is_empty() {
        return Err(KernelError::field_validation(
            "permissions",
            "a role needs at least one permission",
        ));
    }
    if input
        .permissions
        .contains(&ConsolePermission::PlatformManage)
    {
        return Err(KernelError::forbidden());
    }

    let mut transaction = state.db().begin().await?;
    require_permission(
        &mut transaction,
        &context,
        &tenant_id,
        ConsolePermission::RoleManage,
        AuthorityTarget::Tenant,
    )
    .await?;

    let current: Option<(i64, String, String)> = sqlx::query_as(
        "SELECT version, name, code FROM roles
         WHERE id=$1 AND tenant_id=$2 AND NOT built_in
         FOR UPDATE",
    )
    .bind(&role_id)
    .bind(&tenant_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let (version, current_name, code) = current.ok_or_else(|| KernelError::not_found("role"))?;
    if version != input.expected_version {
        return Err(KernelError::revision_conflict(
            "the role changed since it was read",
            version,
        ));
    }

    let referencing: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM user_role_mappings WHERE role_id=$1)
              + (SELECT count(*) FROM group_role_mappings WHERE role_id=$1)",
    )
    .bind(&role_id)
    .fetch_one(&mut *transaction)
    .await?;
    if referencing > 0 {
        return Err(KernelError::conflict("the role is still mapped"));
    }

    crate::management_authorization::require_composable(
        &mut transaction,
        &context,
        &tenant_id,
        &input.permissions,
    )
    .await?;

    let name = name.unwrap_or(current_name);
    sqlx::query("DELETE FROM role_permission_mappings WHERE role_id=$1")
        .bind(&role_id)
        .execute(&mut *transaction)
        .await?;
    for permission in &input.permissions {
        sqlx::query(
            "INSERT INTO role_permission_mappings(id, role_id, permission_code)
             VALUES($1, $2, $3)",
        )
        .bind(new_id("rpm"))
        .bind(&role_id)
        .bind(permission.canonical_code())
        .execute(&mut *transaction)
        .await?;
    }
    let version: i64 = sqlx::query_scalar(
        "UPDATE roles SET name=$2, version=version+1 WHERE id=$1 RETURNING version",
    )
    .bind(&role_id)
    .bind(&name)
    .fetch_one(&mut *transaction)
    .await?;
    audit(
        &mut transaction,
        &context,
        &tenant_id,
        "tenant_role.updated",
        "role",
        &role_id,
    )
    .await?;
    transaction.commit().await?;

    Ok((
        no_store_headers(),
        Json(RoleSummary {
            id: role_id,
            code,
            name,
            version,
            built_in: false,
            permits_platform_scope: false,
            permissions: input
                .permissions
                .iter()
                .map(|permission| permission.canonical_code().to_owned())
                .collect(),
        }),
    ))
}

#[utoipa::path(delete, path = "/tenants/{tenant_id}/roles/{role_id}", operation_id = "tenant_roles_delete_role", params(("tenant_id" = String, Path), ("role_id" = String, Path)), responses((status = 204, description = "Success"), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn delete_role(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path((tenant_id, role_id)): Path<(String, String)>,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_permission(
        &mut transaction,
        &context,
        &tenant_id,
        ConsolePermission::RoleManage,
        AuthorityTarget::Tenant,
    )
    .await?;

    // Scoped to the Tenant's own roles, so a built-in role is not merely refused — it is not
    // addressable through a Tenant at all.
    let exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM roles WHERE id=$1 AND tenant_id=$2")
            .bind(&role_id)
            .bind(&tenant_id)
            .fetch_optional(&mut *transaction)
            .await?;
    exists.ok_or_else(|| KernelError::not_found("role"))?;

    let referencing: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM user_role_mappings WHERE role_id=$1)
              + (SELECT count(*) FROM group_role_mappings WHERE role_id=$1)",
    )
    .bind(&role_id)
    .fetch_one(&mut *transaction)
    .await?;
    if referencing > 0 {
        return Err(KernelError::conflict("the role is still mapped"));
    }

    audit(
        &mut transaction,
        &context,
        &tenant_id,
        "tenant_role.deleted",
        "role",
        &role_id,
    )
    .await?;
    sqlx::query("DELETE FROM roles WHERE id=$1 AND tenant_id=$2")
        .bind(&role_id)
        .bind(&tenant_id)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Role mappings
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct CreateUserRoleMappingRequest {
    user_id: String,
    role_id: String,
    resource_set_id: String,
    /// The resource-set revision the caller resolved before submitting. A mapping over a set that
    /// changed since is refused rather than silently applied to different resources.
    expected_resource_set_revision: i64,
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct CreateGroupRoleMappingRequest {
    group_id: String,
    role_id: String,
    resource_set_id: String,
    expected_resource_set_revision: i64,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
#[schema(as = TenantRoleMappingCreated)]
struct RoleMappingCreated {
    mapping_id: String,
    role_id: String,
    resource_set_id: String,
    resource_set_revision: i64,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct UserRoleMappingSummary {
    mapping_id: String,
    user_id: String,
    role_id: String,
    role_code: String,
    resource_set_id: String,
    revision: i64,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct GroupRoleMappingSummary {
    mapping_id: String,
    group_id: String,
    role_id: String,
    role_code: String,
    resource_set_id: String,
    revision: i64,
}

/// Resolves the role and resource set a mapping names, refusing anything outside this Tenant or
/// any set that moved since the caller looked at it.
async fn bind_role_and_set(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: &str,
    role_id: &str,
    resource_set_id: &str,
    expected_revision: i64,
) -> Result<i64, KernelError> {
    // A built-in role or one of this Tenant's own. A custom role belonging to another Tenant is
    // not visible, so it cannot be mapped.
    let role: Option<bool> = sqlx::query_scalar(
        "SELECT permits_platform_scope FROM roles WHERE id=$1 AND (built_in OR tenant_id=$2)",
    )
    .bind(role_id)
    .bind(tenant_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let permits_platform_scope = role.ok_or_else(|| KernelError::not_found("role"))?;

    // The platform operator role is deployment-wide authority. It is granted at bootstrap, never
    // through a Tenant, and a Tenant-scoped mapping of it would be an escalation path out of the
    // Tenant boundary.
    if permits_platform_scope {
        return Err(KernelError::forbidden());
    }

    // `FOR SHARE` rather than a plain read: it blocks a concurrent update of the set until this
    // transaction commits, so the revision checked here is the revision the mapping is created
    // against.
    let revision: Option<i64> = sqlx::query_scalar(
        "SELECT revision FROM resource_sets WHERE id=$1 AND tenant_id=$2 FOR SHARE",
    )
    .bind(resource_set_id)
    .bind(tenant_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let revision = revision.ok_or_else(|| KernelError::not_found("resource set"))?;

    if revision != expected_revision {
        return Err(KernelError::revision_conflict(
            "the resource set changed since it was resolved",
            revision,
        ));
    }
    Ok(revision)
}

/// Refuses a mapping that would confer more than the acting User holds over the same resources.
async fn require_grantable(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    context: &ManagementRequestContext,
    tenant_id: &str,
    role_id: &str,
    resource_set_id: &str,
) -> Result<(), KernelError> {
    // `role:write` over the same resources, plus every permission the role itself confers.
    let mut codes = vec![ConsolePermission::RoleManage.canonical_code().to_owned()];
    codes.extend(
        crate::management_authorization::role_permission_codes(transaction, role_id).await?,
    );
    crate::management_authorization::require_grantable_over_set(
        transaction,
        context,
        tenant_id,
        &codes,
        resource_set_id,
    )
    .await
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/role-mappings/users", operation_id = "tenant_roles_create_user_role_mapping", params(("tenant_id" = String, Path)), request_body = CreateUserRoleMappingRequest, responses((status = 201, description = "Success", body = RoleMappingCreated), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn create_user_role_mapping(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
    Json(input): Json<CreateUserRoleMappingRequest>,
) -> Result<(StatusCode, HeaderMap, Json<RoleMappingCreated>), KernelError> {
    let mut transaction = state.db().begin().await?;
    // Non-disclosure first, then authority over the resources actually being targeted. Checking
    // `role:write` Tenant-wide instead would mean a Realm-scoped administrator could never
    // delegate inside their own Realm.
    require_tenant_mapping(&mut transaction, &context.user_id, &tenant_id).await?;

    let revision = bind_role_and_set(
        &mut transaction,
        &tenant_id,
        &input.role_id,
        &input.resource_set_id,
        input.expected_resource_set_revision,
    )
    .await?;

    require_grantable(
        &mut transaction,
        &context,
        &tenant_id,
        &input.role_id,
        &input.resource_set_id,
    )
    .await?;

    // An active Tenant mapping, checked for the same reason it is checked when adding a Group
    // member: the composite foreign key is satisfied by a revoked mapping too.
    let member: Option<String> = sqlx::query_scalar(
        "SELECT user_id FROM tenant_user_mappings
         WHERE tenant_id=$1 AND user_id=$2 AND status='active'",
    )
    .bind(&tenant_id)
    .bind(&input.user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let user_id = member.ok_or_else(|| KernelError::not_found("tenant user"))?;

    let mapping_id = new_id("urm");
    sqlx::query(
        "INSERT INTO user_role_mappings(
            id, user_id, role_id, platform_scoped, tenant_id, resource_set_id, created_by_user_id
         ) VALUES($1, $2, $3, FALSE, $4, $5, $6)",
    )
    .bind(&mapping_id)
    .bind(&user_id)
    .bind(&input.role_id)
    .bind(&tenant_id)
    .bind(&input.resource_set_id)
    .bind(&context.user_id)
    .execute(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "that role mapping already exists"))?;

    audit(
        &mut transaction,
        &context,
        &tenant_id,
        "tenant_user_role_mapping.created",
        "user_role_mapping",
        &mapping_id,
    )
    .await?;
    transaction.commit().await?;

    Ok((
        StatusCode::CREATED,
        no_store_headers(),
        Json(RoleMappingCreated {
            mapping_id,
            role_id: input.role_id,
            resource_set_id: input.resource_set_id,
            resource_set_revision: revision,
        }),
    ))
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/role-mappings/groups", operation_id = "tenant_roles_create_group_role_mapping", params(("tenant_id" = String, Path)), request_body = CreateGroupRoleMappingRequest, responses((status = 201, description = "Success", body = RoleMappingCreated), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn create_group_role_mapping(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
    Json(input): Json<CreateGroupRoleMappingRequest>,
) -> Result<(StatusCode, HeaderMap, Json<RoleMappingCreated>), KernelError> {
    let mut transaction = state.db().begin().await?;
    // Non-disclosure first, then authority over the resources actually being targeted. Checking
    // `role:write` Tenant-wide instead would mean a Realm-scoped administrator could never
    // delegate inside their own Realm.
    require_tenant_mapping(&mut transaction, &context.user_id, &tenant_id).await?;

    let revision = bind_role_and_set(
        &mut transaction,
        &tenant_id,
        &input.role_id,
        &input.resource_set_id,
        input.expected_resource_set_revision,
    )
    .await?;

    require_grantable(
        &mut transaction,
        &context,
        &tenant_id,
        &input.role_id,
        &input.resource_set_id,
    )
    .await?;

    let group: Option<String> = sqlx::query_scalar(
        "SELECT id FROM groups WHERE tenant_id=$1 AND id=$2 AND status='active'",
    )
    .bind(&tenant_id)
    .bind(&input.group_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let group_id = group.ok_or_else(|| KernelError::not_found("group"))?;

    let mapping_id = new_id("grm");
    sqlx::query(
        "INSERT INTO group_role_mappings(
            id, tenant_id, group_id, role_id, resource_set_id, created_by_user_id
         ) VALUES($1, $2, $3, $4, $5, $6)",
    )
    .bind(&mapping_id)
    .bind(&tenant_id)
    .bind(&group_id)
    .bind(&input.role_id)
    .bind(&input.resource_set_id)
    .bind(&context.user_id)
    .execute(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "that role mapping already exists"))?;

    audit(
        &mut transaction,
        &context,
        &tenant_id,
        "tenant_group_role_mapping.created",
        "group_role_mapping",
        &mapping_id,
    )
    .await?;
    transaction.commit().await?;

    Ok((
        StatusCode::CREATED,
        no_store_headers(),
        Json(RoleMappingCreated {
            mapping_id,
            role_id: input.role_id,
            resource_set_id: input.resource_set_id,
            resource_set_revision: revision,
        }),
    ))
}

#[utoipa::path(get, path = "/tenants/{tenant_id}/role-mappings/users", operation_id = "tenant_roles_list_user_role_mappings", params(("tenant_id" = String, Path)), responses((status = 200, description = "Success", body = Vec<UserRoleMappingSummary>), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn list_user_role_mappings(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
) -> Result<(HeaderMap, Json<Vec<UserRoleMappingSummary>>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_permission(
        &mut connection,
        &context,
        &tenant_id,
        ConsolePermission::RoleRead,
        AuthorityTarget::Tenant,
    )
    .await?;

    let rows: Vec<(String, String, String, String, String, i64)> = sqlx::query_as(
        "SELECT urm.id, urm.user_id, urm.role_id, r.code, urm.resource_set_id, urm.revision
         FROM user_role_mappings urm
         JOIN roles r ON r.id = urm.role_id
         WHERE urm.tenant_id=$1 AND urm.revoked_at IS NULL
         ORDER BY urm.created_at DESC, urm.id
         LIMIT $2",
    )
    .bind(&tenant_id)
    .bind(MAX_ROLE_MAPPINGS)
    .fetch_all(&mut *connection)
    .await?;

    Ok((
        no_store_headers(),
        Json(
            rows.into_iter()
                .map(
                    |(mapping_id, user_id, role_id, role_code, resource_set_id, revision)| {
                        UserRoleMappingSummary {
                            mapping_id,
                            user_id,
                            role_id,
                            role_code,
                            resource_set_id,
                            revision,
                        }
                    },
                )
                .collect(),
        ),
    ))
}

#[utoipa::path(get, path = "/tenants/{tenant_id}/role-mappings/groups", operation_id = "tenant_roles_list_group_role_mappings", params(("tenant_id" = String, Path)), responses((status = 200, description = "Success", body = Vec<GroupRoleMappingSummary>), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn list_group_role_mappings(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
) -> Result<(HeaderMap, Json<Vec<GroupRoleMappingSummary>>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_permission(
        &mut connection,
        &context,
        &tenant_id,
        ConsolePermission::RoleRead,
        AuthorityTarget::Tenant,
    )
    .await?;

    let rows: Vec<(String, String, String, String, String, i64)> = sqlx::query_as(
        "SELECT grm.id, grm.group_id, grm.role_id, r.code, grm.resource_set_id, grm.revision
         FROM group_role_mappings grm
         JOIN roles r ON r.id = grm.role_id
         WHERE grm.tenant_id=$1 AND grm.revoked_at IS NULL
         ORDER BY grm.created_at DESC, grm.id
         LIMIT $2",
    )
    .bind(&tenant_id)
    .bind(MAX_ROLE_MAPPINGS)
    .fetch_all(&mut *connection)
    .await?;

    Ok((
        no_store_headers(),
        Json(
            rows.into_iter()
                .map(
                    |(mapping_id, group_id, role_id, role_code, resource_set_id, revision)| {
                        GroupRoleMappingSummary {
                            mapping_id,
                            group_id,
                            role_id,
                            role_code,
                            resource_set_id,
                            revision,
                        }
                    },
                )
                .collect(),
        ),
    ))
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/role-mappings/users/{mapping_id}/revoke", operation_id = "tenant_roles_revoke_user_role_mapping", params(("tenant_id" = String, Path), ("mapping_id" = String, Path)), responses((status = 204, description = "Success"), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn revoke_user_role_mapping(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path((tenant_id, mapping_id)): Path<(String, String)>,
) -> Result<StatusCode, KernelError> {
    revoke(
        state,
        context,
        tenant_id,
        mapping_id,
        "UPDATE user_role_mappings SET revoked_at=NOW()
         WHERE id=$1 AND tenant_id=$2 AND revoked_at IS NULL",
        "tenant_user_role_mapping.revoked",
        "user_role_mapping",
        false,
    )
    .await
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/role-mappings/groups/{mapping_id}/revoke", operation_id = "tenant_roles_revoke_group_role_mapping", params(("tenant_id" = String, Path), ("mapping_id" = String, Path)), responses((status = 204, description = "Success"), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn revoke_group_role_mapping(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path((tenant_id, mapping_id)): Path<(String, String)>,
) -> Result<StatusCode, KernelError> {
    revoke(
        state,
        context,
        tenant_id,
        mapping_id,
        "UPDATE group_role_mappings SET revoked_at=NOW()
         WHERE id=$1 AND tenant_id=$2 AND revoked_at IS NULL",
        "tenant_group_role_mapping.revoked",
        "group_role_mapping",
        true,
    )
    .await
}

/// Revokes one role mapping.
///
/// The statement is a compile-time literal passed by the caller, never composed from anything a
/// request supplied. Per design decision 4 no query takes a runtime table name.
#[allow(
    clippy::too_many_arguments,
    reason = "the shared revoke path makes the direct/group mapping distinction explicit"
)]
async fn revoke(
    state: AppState,
    context: ManagementRequestContext,
    tenant_id: String,
    mapping_id: String,
    query: &'static str,
    event_type: &'static str,
    target_kind: &'static str,
    group_mapping: bool,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_permission(
        &mut transaction,
        &context,
        &tenant_id,
        ConsolePermission::RoleManage,
        AuthorityTarget::Tenant,
    )
    .await?;

    require_surviving_tenant_owner(&mut transaction, &tenant_id, &mapping_id, group_mapping)
        .await?;

    let revoked = sqlx::query(query)
        .bind(&mapping_id)
        .bind(&tenant_id)
        .execute(&mut *transaction)
        .await?;
    if revoked.rows_affected() == 0 {
        return Err(KernelError::not_found("role mapping"));
    }

    audit(
        &mut transaction,
        &context,
        &tenant_id,
        event_type,
        target_kind,
        &mapping_id,
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Refuses to revoke the final live Tenant-owner mapping.
///
/// Tenant membership alone is deliberately insufficient: an owner whose sole owner-role mapping
/// is revoked can no longer administer the Tenant. Locking both mapping families makes two
/// concurrent revocations serialize before either decides that another owner still exists.
async fn require_surviving_tenant_owner(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: &str,
    mapping_id: &str,
    group_mapping: bool,
) -> Result<(), KernelError> {
    let role_code: Option<String> = if group_mapping {
        sqlx::query_scalar(
            "SELECT r.code FROM group_role_mappings m JOIN roles r ON r.id=m.role_id
             WHERE m.id=$1 AND m.tenant_id=$2 AND m.revoked_at IS NULL FOR UPDATE",
        )
        .bind(mapping_id)
        .bind(tenant_id)
        .fetch_optional(&mut **transaction)
        .await?
    } else {
        sqlx::query_scalar(
            "SELECT r.code FROM user_role_mappings m JOIN roles r ON r.id=m.role_id
             WHERE m.id=$1 AND m.tenant_id=$2 AND m.revoked_at IS NULL FOR UPDATE",
        )
        .bind(mapping_id)
        .bind(tenant_id)
        .fetch_optional(&mut **transaction)
        .await?
    };
    let Some(role_code) = role_code else {
        return Ok(());
    };
    if role_code != "tenant_owner" {
        return Ok(());
    }

    // Serialize every potential owner removal for this Tenant before checking the survivor set.
    sqlx::query(
        "SELECT id FROM user_role_mappings WHERE tenant_id=$1 AND revoked_at IS NULL FOR UPDATE",
    )
    .bind(tenant_id)
    .execute(&mut **transaction)
    .await?;
    sqlx::query(
        "SELECT id FROM group_role_mappings WHERE tenant_id=$1 AND revoked_at IS NULL FOR UPDATE",
    )
    .bind(tenant_id)
    .execute(&mut **transaction)
    .await?;

    let has_survivor: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM user_role_mappings m JOIN roles r ON r.id=m.role_id
             JOIN tenant_user_mappings tum ON tum.tenant_id=m.tenant_id AND tum.user_id=m.user_id
             WHERE m.tenant_id=$1 AND m.revoked_at IS NULL AND r.code='tenant_owner'
               AND tum.status='active' AND ($2 OR m.id<>$3)
            UNION ALL
            SELECT 1 FROM group_role_mappings m JOIN roles r ON r.id=m.role_id
             JOIN group_user_mappings gum ON gum.tenant_id=m.tenant_id AND gum.group_id=m.group_id
             JOIN tenant_user_mappings tum ON tum.tenant_id=gum.tenant_id AND tum.user_id=gum.user_id
             WHERE m.tenant_id=$1 AND m.revoked_at IS NULL AND r.code='tenant_owner'
               AND tum.status='active' AND (NOT $2 OR m.id<>$3)
         )",
    )
    .bind(tenant_id)
    .bind(group_mapping)
    .bind(mapping_id)
    .fetch_one(&mut **transaction)
    .await?;
    if has_survivor {
        Ok(())
    } else {
        Err(KernelError::conflict(
            "a tenant must keep at least one effective owner",
        ))
    }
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

    fn roles_app(pool: PgPool, communication: Arc<TestCommunication>) -> Router {
        let state = AppState::from_config(pool, SecurityConfig::for_tests("test"))
            .with_communication(communication);
        public_router()
            .merge(
                router()
                    .merge(crate::tenant_realms::router())
                    .merge(crate::tenant_groups::router())
                    .merge(crate::tenant_resource_sets::router())
                    .merge(crate::tenant_onboarding::router())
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

    /// The Tenant's built-in "Entire tenant" set, created with the Tenant at signup.
    async fn built_in_set(pool: &PgPool, tenant: &str) -> String {
        sqlx::query_scalar("SELECT id FROM resource_sets WHERE tenant_id=$1 AND built_in")
            .bind(tenant)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn built_in_roles_are_visible_to_every_tenant_and_are_not_tenant_owned(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = roles_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;

        let listed: Value = decode(
            authenticated(
                &app,
                Method::GET,
                &format!("/tenants/{tenant}/roles"),
                &session,
                None,
            )
            .await,
        )
        .await;
        let roles = listed.as_array().unwrap();
        assert_eq!(roles.len(), 6, "all six built-in roles are usable");
        assert!(roles.iter().all(|role| role["built_in"] == true));

        // Only the platform operator may resolve platform scope, and it is not deletable through
        // a Tenant because it is not addressable as one of the Tenant's own roles.
        let operator = roles
            .iter()
            .find(|role| role["code"] == "platform_operator")
            .unwrap();
        assert_eq!(operator["permits_platform_scope"], true);
        assert!(
            roles
                .iter()
                .filter(|role| role["permits_platform_scope"] == true)
                .count()
                == 1
        );

        let deleted = authenticated(
            &app,
            Method::DELETE,
            &format!(
                "/tenants/{tenant}/roles/{}",
                operator["id"].as_str().unwrap()
            ),
            &session,
            None,
        )
        .await;
        assert_eq!(deleted.status(), StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_custom_role_is_tenant_owned_and_cannot_carry_platform_authority(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = roles_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let (other_session, other_tenant) = owner(&app, &communication, "other@example.test").await;

        let created: Value = decode(
            authenticated(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/roles"),
                &session,
                Some(json!({
                    "code": "realm_viewer",
                    "name": "Realm Viewer",
                    "permissions": ["realm:read"]
                })),
            )
            .await,
        )
        .await;
        assert_eq!(created["built_in"], false);
        assert_eq!(created["permits_platform_scope"], false);
        assert_eq!(created["permissions"], json!(["realm:read"]));

        // Platform authority is refused outright rather than stored and then ignored.
        let escalation = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/roles"),
            &session,
            Some(json!({
                "code": "sneaky",
                "name": "Sneaky",
                "permissions": ["platform:write"]
            })),
        )
        .await;
        assert_eq!(escalation.status(), StatusCode::FORBIDDEN);

        // The same code in another Tenant is a different role, and neither Tenant sees the other's.
        let elsewhere = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{other_tenant}/roles"),
            &other_session,
            Some(json!({
                "code": "realm_viewer",
                "name": "Realm Viewer",
                "permissions": ["realm:read"]
            })),
        )
        .await;
        assert_eq!(elsewhere.status(), StatusCode::CREATED);

        let listed: Value = decode(
            authenticated(
                &app,
                Method::GET,
                &format!("/tenants/{tenant}/roles"),
                &session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(
            listed.as_array().unwrap().len(),
            7,
            "six built-in plus its own"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn an_unmapped_custom_role_can_be_updated_but_stale_built_in_and_mapped_roles_cannot(
        pool: PgPool,
    ) {
        let communication = Arc::new(TestCommunication::default());
        let app = roles_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let role: Value = decode(
            authenticated(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/roles"),
                &session,
                Some(json!({
                    "code": "realm_viewer",
                    "name": "Realm Viewer",
                    "permissions": ["realm:read"]
                })),
            )
            .await,
        )
        .await;
        let role_id = role["id"].as_str().unwrap();

        let updated: Value = decode(
            authenticated(
                &app,
                Method::PATCH,
                &format!("/tenants/{tenant}/roles/{role_id}"),
                &session,
                Some(json!({
                    "expected_version": 1,
                    "name": "Realm Reader",
                    "permissions": ["realm:read", "group:read"]
                })),
            )
            .await,
        )
        .await;
        assert_eq!(updated["code"], "realm_viewer");
        assert_eq!(updated["name"], "Realm Reader");
        assert_eq!(updated["version"], 2);
        assert_eq!(updated["permissions"], json!(["realm:read", "group:read"]));

        let stale = authenticated(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/roles/{role_id}"),
            &session,
            Some(json!({
                "expected_version": 1,
                "permissions": ["realm:read"]
            })),
        )
        .await;
        assert_eq!(stale.status(), StatusCode::CONFLICT);

        let built_in = authenticated(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/roles/rol_builtin_auditor"),
            &session,
            Some(json!({
                "expected_version": 1,
                "permissions": ["realm:read"]
            })),
        )
        .await;
        assert_eq!(built_in.status(), StatusCode::NOT_FOUND);

        let set = built_in_set(&pool, &tenant).await;
        let owner_id: String = sqlx::query_scalar(
            "SELECT user_id FROM user_identifiers WHERE normalized_value='owner@example.test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let mapped = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/role-mappings/users"),
            &session,
            Some(json!({
                "user_id": owner_id,
                "role_id": role_id,
                "resource_set_id": set,
                "expected_resource_set_revision": 1
            })),
        )
        .await;
        assert_eq!(mapped.status(), StatusCode::CREATED);
        let mapped_update = authenticated(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/roles/{role_id}"),
            &session,
            Some(json!({
                "expected_version": 2,
                "permissions": ["realm:read"]
            })),
        )
        .await;
        assert_eq!(mapped_update.status(), StatusCode::CONFLICT);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_mapping_over_a_set_that_moved_is_refused(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = roles_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        owner(&app, &communication, "member@example.test").await;
        authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/invitations"),
            &session,
            Some(json!({ "email": "member@example.test", "membership_role": "member" })),
        )
        .await;
        let member: String = sqlx::query_scalar(
            "SELECT user_id FROM user_identifiers WHERE normalized_value='member@example.test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        let realm: Value = decode(
            authenticated(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms"),
                &session,
                Some(json!({
                    "slug": "production",
                    "name": "Production"
                })),
            )
            .await,
        )
        .await;
        let set: Value = decode(
            authenticated(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/resource-sets"),
                &session,
                Some(json!({
                    "name": "Production only",
                    "resources": [{
                        "kind": "realm", "selector": "exact", "realm_id": realm["id"]
                    }]
                })),
            )
            .await,
        )
        .await;
        let set_id = set["id"].as_str().unwrap();

        // Someone widens the set after the administrator resolved it at revision 1.
        authenticated(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/resource-sets/{set_id}"),
            &session,
            Some(json!({
                "expected_revision": 1,
                "resources": [{ "kind": "realm", "selector": "all_of_kind" }]
            })),
        )
        .await;

        let stale = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/role-mappings/users"),
            &session,
            Some(json!({
                "user_id": member,
                "role_id": "rol_builtin_realm_administrator",
                "resource_set_id": set_id,
                "expected_resource_set_revision": 1
            })),
        )
        .await;
        assert_eq!(
            stale.status(),
            StatusCode::CONFLICT,
            "authority must not be granted over a set the caller never saw"
        );
        let mappings: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM user_role_mappings WHERE user_id=$1 AND tenant_id=$2",
        )
        .bind(&member)
        .bind(&tenant)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(mappings, 0);

        // Resubmitted against what the set actually is now.
        let accepted = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/role-mappings/users"),
            &session,
            Some(json!({
                "user_id": member,
                "role_id": "rol_builtin_realm_administrator",
                "resource_set_id": set_id,
                "expected_resource_set_revision": 2
            })),
        )
        .await;
        assert_eq!(accepted.status(), StatusCode::CREATED);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn the_platform_operator_role_cannot_be_mapped_through_a_tenant(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = roles_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let set = built_in_set(&pool, &tenant).await;
        let owner_id: String = sqlx::query_scalar(
            "SELECT user_id FROM user_identifiers WHERE normalized_value='owner@example.test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        let response = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/role-mappings/users"),
            &session,
            Some(json!({
                "user_id": owner_id,
                "role_id": "rol_builtin_platform_operator",
                "resource_set_id": set,
                "expected_resource_set_revision": 1
            })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let escalated: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM user_role_mappings
             WHERE role_id='rol_builtin_platform_operator'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(escalated, 0);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_group_mapping_is_created_listed_and_revoked(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = roles_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let set = built_in_set(&pool, &tenant).await;

        let group: Value = decode(
            authenticated(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/groups"),
                &session,
                Some(json!({ "name": "Engineering", "slug": "engineering" })),
            )
            .await,
        )
        .await;

        let created: Value = decode(
            authenticated(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/role-mappings/groups"),
                &session,
                Some(json!({
                    "group_id": group["id"],
                    "role_id": "rol_builtin_developer",
                    "resource_set_id": set,
                    "expected_resource_set_revision": 1
                })),
            )
            .await,
        )
        .await;
        let mapping_id = created["mapping_id"].as_str().unwrap();

        let listed: Value = decode(
            authenticated(
                &app,
                Method::GET,
                &format!("/tenants/{tenant}/role-mappings/groups"),
                &session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert_eq!(listed[0]["role_code"], "developer");

        let revoked = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/role-mappings/groups/{mapping_id}/revoke"),
            &session,
            None,
        )
        .await;
        assert_eq!(revoked.status(), StatusCode::NO_CONTENT);

        // Revoked mappings leave the live listing but keep their row for audit.
        let listed: Value = decode(
            authenticated(
                &app,
                Method::GET,
                &format!("/tenants/{tenant}/role-mappings/groups"),
                &session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(listed.as_array().unwrap().len(), 0);
        let retained: i64 =
            sqlx::query_scalar("SELECT count(*) FROM group_role_mappings WHERE id=$1")
                .bind(mapping_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(retained, 1);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_mapped_role_cannot_be_deleted_and_a_foreign_role_is_not_mappable(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = roles_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let (other_session, other_tenant) = owner(&app, &communication, "other@example.test").await;
        let set = built_in_set(&pool, &tenant).await;
        let owner_id: String = sqlx::query_scalar(
            "SELECT user_id FROM user_identifiers WHERE normalized_value='owner@example.test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        let foreign_role: Value = decode(
            authenticated(
                &app,
                Method::POST,
                &format!("/tenants/{other_tenant}/roles"),
                &other_session,
                Some(json!({
                    "code": "theirs",
                    "name": "Theirs",
                    "permissions": ["realm:read"]
                })),
            )
            .await,
        )
        .await;

        // Another Tenant's custom role is not visible here, so it cannot be mapped.
        let response = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/role-mappings/users"),
            &session,
            Some(json!({
                "user_id": owner_id,
                "role_id": foreign_role["id"],
                "resource_set_id": set,
                "expected_resource_set_revision": 1
            })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        // A role still mapped cannot be deleted out from under the mapping.
        let mine: Value = decode(
            authenticated(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/roles"),
                &session,
                Some(json!({
                    "code": "mine",
                    "name": "Mine",
                    "permissions": ["realm:read"]
                })),
            )
            .await,
        )
        .await;
        let role_id = mine["id"].as_str().unwrap();
        authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/role-mappings/users"),
            &session,
            Some(json!({
                "user_id": owner_id,
                "role_id": role_id,
                "resource_set_id": set,
                "expected_resource_set_revision": 1
            })),
        )
        .await;

        let deleted = authenticated(
            &app,
            Method::DELETE,
            &format!("/tenants/{tenant}/roles/{role_id}"),
            &session,
            None,
        )
        .await;
        assert_eq!(deleted.status(), StatusCode::CONFLICT);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn the_final_effective_tenant_owner_role_cannot_be_revoked(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = roles_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let mapping_id: String = sqlx::query_scalar(
            "SELECT m.id FROM user_role_mappings m
             JOIN roles r ON r.id=m.role_id
             WHERE m.tenant_id=$1 AND r.code='tenant_owner' AND m.revoked_at IS NULL",
        )
        .bind(&tenant)
        .fetch_one(&pool)
        .await
        .unwrap();

        let response = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/role-mappings/users/{mapping_id}/revoke"),
            &session,
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let still_live: bool =
            sqlx::query_scalar("SELECT revoked_at IS NULL FROM user_role_mappings WHERE id=$1")
                .bind(&mapping_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(still_live);
    }
}
