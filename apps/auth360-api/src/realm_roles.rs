//! Realm application roles, permissions, and the mappings that confer them.
//!
//! This is the application plane's authorization vocabulary, and it is deliberately not the
//! management one. A Realm defines its own permission codes; a Realm role is composed only from
//! permissions defined in its own Realm; and no code that names an Auth360 management permission
//! may be defined at all.
//!
//! That last rule is enforced three times over, on purpose: `RealmPermissionCode` refuses the
//! management vocabulary at the wire boundary, the `realm_permissions` CHECK refuses it at the
//! database, and the composite foreign key confines a role to its own Realm's permissions. A
//! console permission therefore cannot become an application role member — or a token claim — by
//! any route, including one a future handler forgets to guard.
//!
//! Effective application authority is the union of direct `realm_user_role_mappings` and roles
//! held by active Groups the User belongs to, mirroring the management plane's rule without
//! sharing a single row with it.
//!
//! Managed and standalone routes use the same Realm-local authorization services.
#![allow(dead_code)]

use std::collections::BTreeSet;

use crate::contracts::permissions::{ConsolePermission, RealmPermissionCode};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};

use crate::{
    AppState,
    context::ManagementRequestContext,
    directory::DirectoryQuery,
    domain::{new_id, validate_name},
    error::KernelError,
    management_identity::no_store_headers,
    plane_audit::{self, AuditActor, AuditEvent, AuditTarget},
    realm_identity::require_realm_authority,
};

const MAX_REALM_ROLES: i64 = 200;
const MAX_REALM_PERMISSIONS: i64 = 500;
/// A role naming more permissions than this is one nobody reviews.
const MAX_PERMISSIONS_PER_ROLE: usize = 100;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/permissions",
            get(list_permissions).post(define_permission),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/permissions/directory",
            get(permission_directory),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/permissions/{permission_code}",
            get(read_permission),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/roles/directory",
            get(role_directory),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/roles",
            get(list_roles).post(create_role),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}",
            get(read_role).patch(update_role).delete(delete_role),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/users",
            post(grant_user_role),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/users/{realm_user_id}/revoke",
            post(revoke_user_role),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/groups",
            post(grant_group_role),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/groups/{realm_group_id}/revoke",
            post(revoke_group_role),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/effective-authority",
            get(effective_authority),
        )
}

pub(crate) fn standalone_router() -> Router<AppState> {
    Router::new()
        .route(
            "/realm/{realm_id}/permissions",
            get(list_permissions).post(define_permission),
        )
        .route(
            "/realm/{realm_id}/permissions/directory",
            get(permission_directory),
        )
        .route(
            "/realm/{realm_id}/permissions/{permission_code}",
            get(read_permission),
        )
        .route("/realm/{realm_id}/roles/directory", get(role_directory))
        .route("/realm/{realm_id}/roles", get(list_roles).post(create_role))
        .route(
            "/realm/{realm_id}/roles/{role_id}",
            get(read_role).patch(update_role).delete(delete_role),
        )
        .route(
            "/realm/{realm_id}/roles/{role_id}/users",
            post(grant_user_role),
        )
        .route(
            "/realm/{realm_id}/roles/{role_id}/users/{realm_user_id}/revoke",
            post(revoke_user_role),
        )
        .route(
            "/realm/{realm_id}/roles/{role_id}/groups",
            post(grant_group_role),
        )
        .route(
            "/realm/{realm_id}/roles/{role_id}/groups/{realm_group_id}/revoke",
            post(revoke_group_role),
        )
        .route(
            "/realm/{realm_id}/effective-authority",
            get(effective_authority),
        )
}

#[derive(serde::Deserialize)]
struct RealmPath {
    tenant_id: Option<String>,
    realm_id: String,
}
#[derive(serde::Deserialize)]
struct RealmRolePath {
    tenant_id: Option<String>,
    realm_id: String,
    role_id: String,
}
#[derive(serde::Deserialize)]
struct RealmRoleUserPath {
    tenant_id: Option<String>,
    realm_id: String,
    role_id: String,
    realm_user_id: String,
}
#[derive(serde::Deserialize)]
struct RealmRoleGroupPath {
    tenant_id: Option<String>,
    realm_id: String,
    role_id: String,
    realm_group_id: String,
}

// ---------------------------------------------------------------------------
// Permissions
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = DefineRealmPermissionRequest)]
struct DefinePermissionRequest {
    /// Parsed by `RealmPermissionCode`, so a management code is refused before any handler logic
    /// runs and the response says which rule it broke.
    code: RealmPermissionCode,
    description: Option<String>,
}

#[derive(Debug, serde::Serialize, sqlx::FromRow, utoipa::ToSchema)]
struct RealmPermissionSummary {
    code: String,
    description: Option<String>,
}

#[derive(serde::Deserialize)]
struct PermissionPath {
    tenant_id: Option<String>,
    realm_id: String,
    permission_code: String,
}
#[derive(serde::Serialize, utoipa::ToSchema)]
struct PermissionDirectory {
    items: Vec<RealmPermissionSummary>,
    next_cursor: Option<String>,
}
#[derive(serde::Serialize, sqlx::FromRow, utoipa::ToSchema)]
struct PermissionDetail {
    code: String,
    description: Option<String>,
    role_count: i64,
}
#[utoipa::path(get, path = "/tenants/{tenant_id}/realms/{realm_id}/permissions/directory", operation_id = "realm_permission_directory", tag = "Realm permissions",
 params(("tenant_id" = String, Path), ("realm_id" = String, Path), DirectoryQuery), responses((status = 200, description = "Authorized directory page", body = PermissionDirectory), (status = 400, description = "Invalid query", body = crate::contracts::errors::ControlErrorResponse), (status = 401, description = "Session required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Realm unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn permission_directory(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
    Query(query): Query<DirectoryQuery>,
) -> Result<(HeaderMap, Json<PermissionDirectory>), KernelError> {
    let mut tx = state.db().begin().await?;
    require_realm_authority(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::RoleRead,
    )
    .await?;
    let page = query.validate("permissions", &realm_id, &[])?;
    let mut sql =
        sqlx::QueryBuilder::new("SELECT code,description FROM realm_permissions WHERE realm_id=");
    sql.push_bind(&realm_id);
    page.append_columns(&mut sql, "code", "code");
    let mut items = sql
        .build_query_as::<RealmPermissionSummary>()
        .fetch_all(&mut *tx)
        .await?;
    let more = items.len() > page.limit;
    items.truncate(page.limit);
    let next_cursor = if more {
        items
            .last()
            .map(|item| page.cursor(&item.code, &item.code))
            .transpose()?
    } else {
        None
    };
    tx.commit().await?;
    Ok((
        no_store_headers(),
        Json(PermissionDirectory { items, next_cursor }),
    ))
}
#[utoipa::path(get, path = "/tenants/{tenant_id}/realms/{realm_id}/permissions/{permission_code}", operation_id = "realm_permission_read", tag = "Realm permissions",
 params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("permission_code" = String, Path)), responses((status = 200, description = "Authorized permission detail", body = PermissionDetail), (status = 401, description = "Session required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Permission unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn read_permission(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(PermissionPath {
        tenant_id,
        realm_id,
        permission_code,
    }): Path<PermissionPath>,
) -> Result<(HeaderMap, Json<PermissionDetail>), KernelError> {
    let mut tx = state.db().begin().await?;
    require_realm_authority(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::RoleRead,
    )
    .await?;
    let code = RealmPermissionCode::parse(permission_code)
        .map_err(|_| KernelError::not_found("permission"))?;
    let item = sqlx::query_as::<_,PermissionDetail>("SELECT code,description,(SELECT count(*) FROM realm_role_permission_mappings m WHERE m.realm_id=p.realm_id AND m.permission_code=p.code) AS role_count FROM realm_permissions p WHERE realm_id=$1 AND code=$2").bind(&realm_id).bind(code.as_str()).fetch_optional(&mut *tx).await?.ok_or_else(|| KernelError::not_found("permission"))?;
    tx.commit().await?;
    Ok((no_store_headers(), Json(item)))
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/realms/{realm_id}/permissions", params(("tenant_id" = String, Path), ("realm_id" = String, Path)), request_body = DefinePermissionRequest, responses((status = 201, description = "Success", body = RealmPermissionSummary)), security(("managementSession" = [])))]
async fn define_permission(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
    Json(input): Json<DefinePermissionRequest>,
) -> Result<(StatusCode, HeaderMap, Json<RealmPermissionSummary>), KernelError> {
    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::RoleManage,
    )
    .await?;

    sqlx::query("INSERT INTO realm_permissions(realm_id, code, description) VALUES($1, $2, $3)")
        .bind(&realm_id)
        .bind(input.code.as_str())
        .bind(input.description.as_deref())
        .execute(&mut *transaction)
        .await
        .map_err(|error| KernelError::from_write(error, "that permission is already defined"))?;

    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        "realm_permission.defined",
        "realm_permission",
        input.code.as_str(),
    )
    .await?;
    transaction.commit().await?;

    Ok((
        StatusCode::CREATED,
        no_store_headers(),
        Json(RealmPermissionSummary {
            code: input.code.into_string(),
            description: input.description,
        }),
    ))
}

#[utoipa::path(get, path = "/tenants/{tenant_id}/realms/{realm_id}/permissions", params(("tenant_id" = String, Path), ("realm_id" = String, Path)), responses((status = 200, description = "Success", body = Vec<RealmPermissionSummary>)), security(("managementSession" = [])))]
async fn list_permissions(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
) -> Result<(HeaderMap, Json<Vec<RealmPermissionSummary>>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_realm_authority(
        &mut connection,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::RoleRead,
    )
    .await?;

    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT code, description FROM realm_permissions
         WHERE realm_id=$1 ORDER BY code LIMIT $2",
    )
    .bind(&realm_id)
    .bind(MAX_REALM_PERMISSIONS)
    .fetch_all(&mut *connection)
    .await?;

    Ok((
        no_store_headers(),
        Json(
            rows.into_iter()
                .map(|(code, description)| RealmPermissionSummary { code, description })
                .collect(),
        ),
    ))
}

// ---------------------------------------------------------------------------
// Roles
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = CreateRealmRoleRequest)]
struct CreateRoleRequest {
    code: String,
    name: String,
    description: Option<String>,
    permissions: Vec<RealmPermissionCode>,
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = UpdateRealmRoleRequest)]
struct UpdateRoleRequest {
    expected_revision: i64,
    name: Option<String>,
    description: Option<String>,
    permissions: Vec<RealmPermissionCode>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema, sqlx::FromRow)]
struct RealmRoleSummary {
    id: String,
    realm_id: String,
    code: String,
    name: String,
    description: Option<String>,
    revision: i64,
    permissions: Vec<String>,
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct RealmRoleDirectory {
    items: Vec<RealmRoleSummary>,
    next_cursor: Option<String>,
}
const ROLE_SELECT: &str = "SELECT r.id,r.realm_id,r.code,r.name,r.description,r.revision,ARRAY(SELECT permission_code FROM realm_role_permission_mappings m WHERE m.realm_id=r.realm_id AND m.realm_role_id=r.id ORDER BY permission_code) AS permissions FROM realm_roles r WHERE r.realm_id=";
#[utoipa::path(get,path="/tenants/{tenant_id}/realms/{realm_id}/roles/directory",operation_id="realm_role_directory",params(("tenant_id"=String,Path),("realm_id"=String,Path),DirectoryQuery),responses((status=200,description="Authorized Realm roles",body=RealmRoleDirectory),(status=404,description="Unavailable",body=crate::contracts::errors::ControlErrorResponse)),security(("managementSession"=[])))]
async fn role_directory(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
    Query(query): Query<DirectoryQuery>,
) -> Result<(HeaderMap, Json<RealmRoleDirectory>), KernelError> {
    let mut tx = state.db().begin().await?;
    require_realm_authority(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::RoleRead,
    )
    .await?;
    let page = query.validate("realm-roles", &realm_id, &[])?;
    let mut sql = sqlx::QueryBuilder::new(ROLE_SELECT);
    sql.push_bind(&realm_id);
    page.append_columns(&mut sql, "r.name", "r.id");
    let mut items = sql
        .build_query_as::<RealmRoleSummary>()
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
        Json(RealmRoleDirectory { items, next_cursor }),
    ))
}
#[utoipa::path(get,path="/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}",operation_id="realm_role_read",params(("tenant_id"=String,Path),("realm_id"=String,Path),("role_id"=String,Path)),responses((status=200,description="Realm role detail",body=RealmRoleSummary),(status=404,description="Unavailable",body=crate::contracts::errors::ControlErrorResponse)),security(("managementSession"=[])))]
async fn read_role(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmRolePath {
        tenant_id,
        realm_id,
        role_id,
    }): Path<RealmRolePath>,
) -> Result<(HeaderMap, Json<RealmRoleSummary>), KernelError> {
    let mut tx = state.db().begin().await?;
    require_realm_authority(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::RoleRead,
    )
    .await?;
    let mut sql = sqlx::QueryBuilder::new(ROLE_SELECT);
    sql.push_bind(&realm_id)
        .push(" AND r.id=")
        .push_bind(&role_id);
    let item = sql
        .build_query_as::<RealmRoleSummary>()
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| KernelError::not_found("Realm role"))?;
    tx.commit().await?;
    Ok((no_store_headers(), Json(item)))
}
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

#[utoipa::path(post, path = "/tenants/{tenant_id}/realms/{realm_id}/roles", params(("tenant_id" = String, Path), ("realm_id" = String, Path)), request_body = CreateRoleRequest, responses((status = 201, description = "Success", body = RealmRoleSummary)), security(("managementSession" = [])))]
async fn create_role(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
    Json(input): Json<CreateRoleRequest>,
) -> Result<(StatusCode, HeaderMap, Json<RealmRoleSummary>), KernelError> {
    let code = validate_role_code(&input.code)?;
    let name = validate_name(&input.name)?;
    if input.permissions.is_empty() || input.permissions.len() > MAX_PERMISSIONS_PER_ROLE {
        return Err(KernelError::field_validation(
            "permissions",
            "a role must name between 1 and 100 permissions",
        ));
    }

    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::RoleManage,
    )
    .await?;

    let role_id = new_id("rrol");
    sqlx::query(
        "INSERT INTO realm_roles(id, realm_id, code, name, description, created_by_user_id)
         VALUES($1, $2, $3, $4, $5, $6)",
    )
    .bind(&role_id)
    .bind(&realm_id)
    .bind(&code)
    .bind(&name)
    .bind(input.description.as_deref())
    .bind(&context.user_id)
    .execute(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "role code is already used in this realm"))?;

    for permission in &input.permissions {
        // The composite foreign key requires the permission to be defined in *this* Realm, so
        // borrowing another Realm's vocabulary fails here rather than resolving to nothing later.
        sqlx::query(
            "INSERT INTO realm_role_permission_mappings(
                id, realm_id, realm_role_id, permission_code
             ) VALUES($1, $2, $3, $4)",
        )
        .bind(new_id("rrpm"))
        .bind(&realm_id)
        .bind(&role_id)
        .bind(permission.as_str())
        .execute(&mut *transaction)
        .await
        .map_err(|error| {
            KernelError::from_write(error, "that permission is not defined in this realm")
        })?;
    }

    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        "realm_role.created",
        "realm_role",
        &role_id,
    )
    .await?;
    transaction.commit().await?;

    Ok((
        StatusCode::CREATED,
        no_store_headers(),
        Json(RealmRoleSummary {
            id: role_id,
            realm_id,
            code,
            name,
            description: input.description,
            revision: 1,
            permissions: input
                .permissions
                .into_iter()
                .map(RealmPermissionCode::into_string)
                .collect(),
        }),
    ))
}

#[utoipa::path(get, path = "/tenants/{tenant_id}/realms/{realm_id}/roles", params(("tenant_id" = String, Path), ("realm_id" = String, Path)), responses((status = 200, description = "Success", body = Vec<RealmRoleSummary>)), security(("managementSession" = [])))]
async fn list_roles(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
) -> Result<(HeaderMap, Json<Vec<RealmRoleSummary>>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_realm_authority(
        &mut connection,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::RoleRead,
    )
    .await?;

    let rows: Vec<(String, String, String, Option<String>, i64)> = sqlx::query_as(
        "SELECT id, code, name, description, revision FROM realm_roles
         WHERE realm_id=$1 ORDER BY code LIMIT $2",
    )
    .bind(&realm_id)
    .bind(MAX_REALM_ROLES)
    .fetch_all(&mut *connection)
    .await?;

    let ids: Vec<String> = rows.iter().map(|row| row.0.clone()).collect();
    let permissions: Vec<(String, String)> = sqlx::query_as(
        "SELECT realm_role_id, permission_code FROM realm_role_permission_mappings
         WHERE realm_id=$1 AND realm_role_id = ANY($2) ORDER BY realm_role_id, permission_code",
    )
    .bind(&realm_id)
    .bind(&ids)
    .fetch_all(&mut *connection)
    .await?;

    Ok((
        no_store_headers(),
        Json(
            rows.into_iter()
                .map(|(id, code, name, description, revision)| RealmRoleSummary {
                    permissions: permissions
                        .iter()
                        .filter(|(role_id, _)| *role_id == id)
                        .map(|(_, permission)| permission.clone())
                        .collect(),
                    id,
                    realm_id: realm_id.clone(),
                    code,
                    name,
                    description,
                    revision,
                })
                .collect(),
        ),
    ))
}

#[utoipa::path(patch, path = "/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}", params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("role_id" = String, Path)), request_body = UpdateRoleRequest, responses((status = 200, description = "Success", body = RealmRoleSummary)), security(("managementSession" = [])))]
async fn update_role(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmRolePath {
        tenant_id,
        realm_id,
        role_id,
    }): Path<RealmRolePath>,
    Json(input): Json<UpdateRoleRequest>,
) -> Result<(HeaderMap, Json<RealmRoleSummary>), KernelError> {
    let name = input.name.as_deref().map(validate_name).transpose()?;
    if input.permissions.is_empty() || input.permissions.len() > MAX_PERMISSIONS_PER_ROLE {
        return Err(KernelError::field_validation(
            "permissions",
            "a role must name between 1 and 100 permissions",
        ));
    }

    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::RoleManage,
    )
    .await?;

    let current: Option<(i64, String, Option<String>, String)> = sqlx::query_as(
        "SELECT revision, name, description, code FROM realm_roles
         WHERE realm_id=$1 AND id=$2
         FOR UPDATE",
    )
    .bind(&realm_id)
    .bind(&role_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let (revision, current_name, current_description, code) =
        current.ok_or_else(|| KernelError::not_found("realm role"))?;
    if revision != input.expected_revision {
        return Err(KernelError::revision_conflict(
            "the role changed since it was read",
            revision,
        ));
    }

    let mapped: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM realm_user_role_mappings
                 WHERE realm_id=$1 AND realm_role_id=$2 AND revoked_at IS NULL)
              + (SELECT count(*) FROM realm_group_role_mappings
                 WHERE realm_id=$1 AND realm_role_id=$2 AND revoked_at IS NULL)",
    )
    .bind(&realm_id)
    .bind(&role_id)
    .fetch_one(&mut *transaction)
    .await?;
    if mapped > 0 {
        return Err(KernelError::conflict("the role is still mapped"));
    }

    let name = name.unwrap_or(current_name);
    let description = input.description.or(current_description);
    sqlx::query(
        "DELETE FROM realm_role_permission_mappings
         WHERE realm_id=$1 AND realm_role_id=$2",
    )
    .bind(&realm_id)
    .bind(&role_id)
    .execute(&mut *transaction)
    .await?;
    for permission in &input.permissions {
        sqlx::query(
            "INSERT INTO realm_role_permission_mappings(
                id, realm_id, realm_role_id, permission_code
             ) VALUES($1, $2, $3, $4)",
        )
        .bind(new_id("rrpm"))
        .bind(&realm_id)
        .bind(&role_id)
        .bind(permission.as_str())
        .execute(&mut *transaction)
        .await
        .map_err(|error| {
            KernelError::from_write(error, "that permission is not defined in this realm")
        })?;
    }
    sqlx::query(
        "UPDATE realm_roles
         SET name=$3, description=$4, revision=revision+1, updated_at=NOW()
         WHERE realm_id=$1 AND id=$2",
    )
    .bind(&realm_id)
    .bind(&role_id)
    .bind(&name)
    .bind(description.as_deref())
    .execute(&mut *transaction)
    .await?;

    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        "realm_role.updated",
        "realm_role",
        &role_id,
    )
    .await?;
    transaction.commit().await?;

    Ok((
        no_store_headers(),
        Json(RealmRoleSummary {
            id: role_id,
            realm_id,
            code,
            name,
            description,
            revision: revision + 1,
            permissions: input
                .permissions
                .into_iter()
                .map(RealmPermissionCode::into_string)
                .collect(),
        }),
    ))
}

#[utoipa::path(delete, path = "/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}", params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("role_id" = String, Path)), responses((status = 204, description = "Success")), security(("managementSession" = [])))]
async fn delete_role(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmRolePath {
        tenant_id,
        realm_id,
        role_id,
    }): Path<RealmRolePath>,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::RoleManage,
    )
    .await?;

    let held: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM realm_user_role_mappings
                 WHERE realm_id=$1 AND realm_role_id=$2 AND revoked_at IS NULL)
              + (SELECT count(*) FROM realm_group_role_mappings
                 WHERE realm_id=$1 AND realm_role_id=$2 AND revoked_at IS NULL)",
    )
    .bind(&realm_id)
    .bind(&role_id)
    .fetch_one(&mut *transaction)
    .await?;
    if held > 0 {
        return Err(KernelError::conflict("the role is still mapped"));
    }

    let deleted = sqlx::query("DELETE FROM realm_roles WHERE realm_id=$1 AND id=$2")
        .bind(&realm_id)
        .bind(&role_id)
        .execute(&mut *transaction)
        .await?;
    if deleted.rows_affected() == 0 {
        return Err(KernelError::not_found("realm role"));
    }

    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        "realm_role.deleted",
        "realm_role",
        &role_id,
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Role mappings
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = GrantRealmUserRoleRequest)]
struct GrantUserRoleRequest {
    realm_user_id: String,
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = GrantRealmGroupRoleRequest)]
struct GrantGroupRoleRequest {
    realm_group_id: String,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
#[schema(as = RealmRoleMappingCreated)]
struct RoleMappingCreated {
    mapping_id: String,
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/users", params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("role_id" = String, Path)), request_body = GrantUserRoleRequest, responses((status = 201, description = "Success", body = RoleMappingCreated)), security(("managementSession" = [])))]
async fn grant_user_role(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmRolePath {
        tenant_id,
        realm_id,
        role_id,
    }): Path<RealmRolePath>,
    Json(input): Json<GrantUserRoleRequest>,
) -> Result<(StatusCode, HeaderMap, Json<RoleMappingCreated>), KernelError> {
    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::RoleManage,
    )
    .await?;

    let member: Option<String> = sqlx::query_scalar(
        "SELECT id FROM realm_users WHERE realm_id=$1 AND id=$2 AND status='active'",
    )
    .bind(&realm_id)
    .bind(&input.realm_user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let realm_user_id = member.ok_or_else(|| KernelError::not_found("realm user"))?;

    let mapping_id = new_id("rurm");
    sqlx::query(
        "INSERT INTO realm_user_role_mappings(
            id, realm_id, realm_user_id, realm_role_id, created_by_user_id
         ) VALUES($1, $2, $3, $4, $5)",
    )
    .bind(&mapping_id)
    .bind(&realm_id)
    .bind(&realm_user_id)
    .bind(&role_id)
    .bind(&context.user_id)
    .execute(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "that role is already granted"))?;

    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        "realm_user_role_mapping.granted",
        "realm_user_role_mapping",
        &mapping_id,
    )
    .await?;
    transaction.commit().await?;
    Ok((
        StatusCode::CREATED,
        no_store_headers(),
        Json(RoleMappingCreated { mapping_id }),
    ))
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/groups", params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("role_id" = String, Path)), request_body = GrantGroupRoleRequest, responses((status = 201, description = "Success", body = RoleMappingCreated)), security(("managementSession" = [])))]
async fn grant_group_role(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmRolePath {
        tenant_id,
        realm_id,
        role_id,
    }): Path<RealmRolePath>,
    Json(input): Json<GrantGroupRoleRequest>,
) -> Result<(StatusCode, HeaderMap, Json<RoleMappingCreated>), KernelError> {
    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::RoleManage,
    )
    .await?;

    let group: Option<String> = sqlx::query_scalar(
        "SELECT id FROM realm_groups WHERE realm_id=$1 AND id=$2 AND status='active'",
    )
    .bind(&realm_id)
    .bind(&input.realm_group_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let realm_group_id = group.ok_or_else(|| KernelError::not_found("realm group"))?;

    let mapping_id = new_id("rgrm");
    sqlx::query(
        "INSERT INTO realm_group_role_mappings(
            id, realm_id, realm_group_id, realm_role_id, created_by_user_id
         ) VALUES($1, $2, $3, $4, $5)",
    )
    .bind(&mapping_id)
    .bind(&realm_id)
    .bind(&realm_group_id)
    .bind(&role_id)
    .bind(&context.user_id)
    .execute(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "that role is already granted"))?;

    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        "realm_group_role_mapping.granted",
        "realm_group_role_mapping",
        &mapping_id,
    )
    .await?;
    transaction.commit().await?;
    Ok((
        StatusCode::CREATED,
        no_store_headers(),
        Json(RoleMappingCreated { mapping_id }),
    ))
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/users/{realm_user_id}/revoke", params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("role_id" = String, Path), ("realm_user_id" = String, Path)), responses((status = 204, description = "Success")), security(("managementSession" = [])))]
async fn revoke_user_role(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmRoleUserPath {
        tenant_id,
        realm_id,
        role_id,
        realm_user_id,
    }): Path<RealmRoleUserPath>,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::RoleManage,
    )
    .await?;

    let revoked: Option<String> = sqlx::query_scalar(
        "UPDATE realm_user_role_mappings SET revoked_at=NOW(), revision=revision+1
         WHERE realm_id=$1 AND realm_role_id=$2 AND realm_user_id=$3 AND revoked_at IS NULL
         RETURNING id",
    )
    .bind(&realm_id)
    .bind(&role_id)
    .bind(&realm_user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let mapping_id = revoked.ok_or_else(|| KernelError::not_found("role mapping"))?;

    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        "realm_user_role_mapping.revoked",
        "realm_user_role_mapping",
        &mapping_id,
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/realms/{realm_id}/roles/{role_id}/groups/{realm_group_id}/revoke", params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("role_id" = String, Path), ("realm_group_id" = String, Path)), responses((status = 204, description = "Success")), security(("managementSession" = [])))]
async fn revoke_group_role(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmRoleGroupPath {
        tenant_id,
        realm_id,
        role_id,
        realm_group_id,
    }): Path<RealmRoleGroupPath>,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::RoleManage,
    )
    .await?;

    let revoked: Option<String> = sqlx::query_scalar(
        "UPDATE realm_group_role_mappings SET revoked_at=NOW(), revision=revision+1
         WHERE realm_id=$1 AND realm_role_id=$2 AND realm_group_id=$3 AND revoked_at IS NULL
         RETURNING id",
    )
    .bind(&realm_id)
    .bind(&role_id)
    .bind(&realm_group_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let mapping_id = revoked.ok_or_else(|| KernelError::not_found("role mapping"))?;

    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        "realm_group_role_mapping.revoked",
        "realm_group_role_mapping",
        &mapping_id,
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Effective application authority
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize)]
struct AuthorityQuery {
    realm_user_id: String,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub(crate) struct EffectiveApplicationAuthority {
    pub realm_id: String,
    pub realm_user_id: String,
    /// Roles held directly, and roles inherited from Groups, kept apart for the same reason
    /// Client access keeps them apart: an administrator removing one needs to know which.
    pub direct_roles: Vec<String>,
    pub group_roles: Vec<String>,
    /// The union of the permissions those roles confer. These are the codes that become token
    /// claims at 8.7, and they can never be management permissions.
    pub permissions: Vec<String>,
}

#[utoipa::path(get, path = "/tenants/{tenant_id}/realms/{realm_id}/effective-authority", params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("realm_user_id" = String, Query)), responses((status = 200, description = "Success", body = EffectiveApplicationAuthority)), security(("managementSession" = [])))]
async fn effective_authority(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
    Query(query): Query<AuthorityQuery>,
) -> Result<(HeaderMap, Json<EffectiveApplicationAuthority>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_realm_authority(
        &mut connection,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::RoleRead,
    )
    .await?;
    let resolved = resolve(&mut connection, &realm_id, &query.realm_user_id).await?;
    Ok((no_store_headers(), Json(resolved)))
}

/// Resolves one Realm User's effective application authority.
///
/// Shared with token issuance (8.7) so a claim and a console preview cannot disagree. A disabled
/// Realm User, a disabled Group, and a revoked mapping each contribute nothing, checked here
/// rather than swept.
pub(crate) async fn resolve(
    executor: &mut sqlx::PgConnection,
    realm_id: &str,
    realm_user_id: &str,
) -> Result<EffectiveApplicationAuthority, KernelError> {
    let active: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM realm_users WHERE realm_id=$1 AND id=$2 AND status='active'
         )",
    )
    .bind(realm_id)
    .bind(realm_user_id)
    .fetch_one(&mut *executor)
    .await?;
    if !active {
        return Ok(EffectiveApplicationAuthority {
            realm_id: realm_id.to_owned(),
            realm_user_id: realm_user_id.to_owned(),
            direct_roles: Vec::new(),
            group_roles: Vec::new(),
            permissions: Vec::new(),
        });
    }

    let direct_roles: Vec<String> = sqlx::query_scalar(
        "SELECT r.code FROM realm_user_role_mappings m
         JOIN realm_roles r ON r.realm_id = m.realm_id AND r.id = m.realm_role_id
         WHERE m.realm_id=$1 AND m.realm_user_id=$2 AND m.revoked_at IS NULL
         ORDER BY r.code",
    )
    .bind(realm_id)
    .bind(realm_user_id)
    .fetch_all(&mut *executor)
    .await?;

    let group_roles: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT r.code FROM realm_group_role_mappings m
         JOIN realm_groups g ON g.realm_id = m.realm_id AND g.id = m.realm_group_id
         JOIN realm_group_user_mappings gm
           ON gm.realm_id = m.realm_id AND gm.realm_group_id = m.realm_group_id
         JOIN realm_roles r ON r.realm_id = m.realm_id AND r.id = m.realm_role_id
         WHERE m.realm_id=$1 AND gm.realm_user_id=$2 AND m.revoked_at IS NULL
           AND g.status='active'
         ORDER BY r.code",
    )
    .bind(realm_id)
    .bind(realm_user_id)
    .fetch_all(&mut *executor)
    .await?;

    let permissions: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT p.permission_code
         FROM realm_role_permission_mappings p
         WHERE p.realm_id=$1 AND p.realm_role_id IN (
            SELECT m.realm_role_id FROM realm_user_role_mappings m
            WHERE m.realm_id=$1 AND m.realm_user_id=$2 AND m.revoked_at IS NULL
            UNION
            SELECT m.realm_role_id FROM realm_group_role_mappings m
            JOIN realm_groups g ON g.realm_id = m.realm_id AND g.id = m.realm_group_id
            JOIN realm_group_user_mappings gm
              ON gm.realm_id = m.realm_id AND gm.realm_group_id = m.realm_group_id
            WHERE m.realm_id=$1 AND gm.realm_user_id=$2 AND m.revoked_at IS NULL
              AND g.status='active'
         )
         ORDER BY p.permission_code",
    )
    .bind(realm_id)
    .bind(realm_user_id)
    .fetch_all(&mut *executor)
    .await?;

    Ok(EffectiveApplicationAuthority {
        realm_id: realm_id.to_owned(),
        realm_user_id: realm_user_id.to_owned(),
        direct_roles,
        group_roles,
        permissions: permissions
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
    })
}

#[allow(clippy::too_many_arguments)]
async fn audit(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    context: &ManagementRequestContext,
    tenant_id: Option<&str>,
    realm_id: &str,
    event_type: &str,
    target_kind: &str,
    target_id: &str,
) -> Result<(), KernelError> {
    plane_audit::append(
        transaction,
        AuditActor::management(context, tenant_id),
        AuditEvent::new(
            event_type,
            AuditTarget::new(target_kind, target_id).in_realm(realm_id),
        ),
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::contracts::permissions::ConsolePermission;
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
                    .merge(crate::realm_identity::router())
                    .merge(crate::realm_groups::router())
                    .merge(crate::management_authorization::router())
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

    /// An owner, a Realm, and one active Realm User.
    async fn fixture(
        app: &Router,
        pool: &PgPool,
        communication: &TestCommunication,
        email: &str,
        slug: &str,
    ) -> (String, String, String, String) {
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

        (session, tenant, realm_id, realm_user_id)
    }

    async fn define(
        app: &Router,
        session: &str,
        tenant: &str,
        realm_id: &str,
        code: &str,
    ) -> StatusCode {
        send(
            app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/permissions"),
            session,
            Some(json!({ "code": code })),
        )
        .await
        .status()
    }

    async fn authority(
        app: &Router,
        session: &str,
        tenant: &str,
        realm_id: &str,
        realm_user_id: &str,
    ) -> Value {
        decode(
            send(
                app,
                Method::GET,
                &format!(
                    "/tenants/{tenant}/realms/{realm_id}/effective-authority?realm_user_id={realm_user_id}"
                ),
                session,
                None,
            )
            .await,
        )
        .await
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_realm_role_cannot_be_composed_from_management_permissions(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = roles_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id, _) = fixture(
            &app,
            &pool,
            &communication,
            "owner@example.test",
            "production",
        )
        .await;

        // Every management permission is refused at the wire boundary, in both spellings.
        for permission in ConsolePermission::ALL {
            let status = define(
                &app,
                &session,
                &tenant,
                &realm_id,
                permission.canonical_code(),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{} must not be definable as an application permission",
                permission.canonical_code()
            );
        }

        // The database refuses it too, so a handler that skipped the contract could not store one.
        let forced = sqlx::query("INSERT INTO realm_permissions(realm_id, code) VALUES($1, $2)")
            .bind(&realm_id)
            .bind("realm:write")
            .execute(&pool)
            .await;
        assert!(
            forced.is_err(),
            "the CHECK must reserve the management vocabulary independently"
        );

        // An ordinary application permission is fine.
        assert_eq!(
            define(&app, &session, &tenant, &realm_id, "invoices:read").await,
            StatusCode::CREATED
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn application_authority_is_the_union_of_direct_and_group_roles(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = roles_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id, user_id) = fixture(
            &app,
            &pool,
            &communication,
            "owner@example.test",
            "production",
        )
        .await;

        for code in ["invoices:read", "invoices:write", "reports:read"] {
            define(&app, &session, &tenant, &realm_id, code).await;
        }

        let reader: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/roles"),
                &session,
                Some(json!({
                    "code": "invoice_reader",
                    "name": "Invoice Reader",
                    "permissions": ["invoices:read"]
                })),
            )
            .await,
        )
        .await;
        let writer: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/roles"),
                &session,
                Some(json!({
                    "code": "invoice_writer",
                    "name": "Invoice Writer",
                    "permissions": ["invoices:write", "reports:read"]
                })),
            )
            .await,
        )
        .await;

        // Direct.
        send(
            &app,
            Method::POST,
            &format!(
                "/tenants/{tenant}/realms/{realm_id}/roles/{}/users",
                reader["id"].as_str().unwrap()
            ),
            &session,
            Some(json!({ "realm_user_id": user_id })),
        )
        .await;

        // Group-derived.
        let group: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/groups"),
                &session,
                Some(json!({ "name": "Finance", "slug": "finance" })),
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
            &format!(
                "/tenants/{tenant}/realms/{realm_id}/roles/{}/groups",
                writer["id"].as_str().unwrap()
            ),
            &session,
            Some(json!({ "realm_group_id": group_id })),
        )
        .await;

        let held = authority(&app, &session, &tenant, &realm_id, &user_id).await;
        assert_eq!(held["direct_roles"], json!(["invoice_reader"]));
        assert_eq!(held["group_roles"], json!(["invoice_writer"]));
        assert_eq!(
            held["permissions"],
            json!(["invoices:read", "invoices:write", "reports:read"])
        );

        // Leaving the Group withdraws only what the Group conferred.
        send(
            &app,
            Method::DELETE,
            &format!("/tenants/{tenant}/realms/{realm_id}/groups/{group_id}/users/{user_id}"),
            &session,
            None,
        )
        .await;
        let held = authority(&app, &session, &tenant, &realm_id, &user_id).await;
        assert_eq!(held["group_roles"], json!([]));
        assert_eq!(held["permissions"], json!(["invoices:read"]));

        // A disabled Realm User holds nothing at all.
        sqlx::query("UPDATE realm_users SET status='disabled', disabled_at=NOW() WHERE id=$1")
            .bind(&user_id)
            .execute(&pool)
            .await
            .unwrap();
        let held = authority(&app, &session, &tenant, &realm_id, &user_id).await;
        assert_eq!(held["direct_roles"], json!([]));
        assert_eq!(held["permissions"], json!([]));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn an_unmapped_realm_role_can_be_updated_but_a_mapped_role_cannot(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = roles_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id, user_id) = fixture(
            &app,
            &pool,
            &communication,
            "owner@example.test",
            "production",
        )
        .await;
        assert_eq!(
            define(&app, &session, &tenant, &realm_id, "invoices:read").await,
            StatusCode::CREATED
        );
        assert_eq!(
            define(&app, &session, &tenant, &realm_id, "invoices:write").await,
            StatusCode::CREATED
        );
        let role: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/roles"),
                &session,
                Some(json!({
                    "code": "invoice_reader",
                    "name": "Invoice Reader",
                    "permissions": ["invoices:read"]
                })),
            )
            .await,
        )
        .await;
        let role_id = role["id"].as_str().unwrap();

        let updated: Value = decode(
            send(
                &app,
                Method::PATCH,
                &format!("/tenants/{tenant}/realms/{realm_id}/roles/{role_id}"),
                &session,
                Some(json!({
                    "expected_revision": 1,
                    "name": "Invoice Editor",
                    "permissions": ["invoices:write"]
                })),
            )
            .await,
        )
        .await;
        assert_eq!(updated["name"], "Invoice Editor");
        assert_eq!(updated["revision"], 2);
        assert_eq!(updated["permissions"], json!(["invoices:write"]));

        let stale = send(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/realms/{realm_id}/roles/{role_id}"),
            &session,
            Some(json!({
                "expected_revision": 1,
                "permissions": ["invoices:read"]
            })),
        )
        .await;
        assert_eq!(stale.status(), StatusCode::CONFLICT);

        let grant = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/roles/{role_id}/users"),
            &session,
            Some(json!({ "realm_user_id": user_id })),
        )
        .await;
        assert_eq!(grant.status(), StatusCode::CREATED);
        let mapped = send(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/realms/{realm_id}/roles/{role_id}"),
            &session,
            Some(json!({
                "expected_revision": 2,
                "permissions": ["invoices:read"]
            })),
        )
        .await;
        assert_eq!(mapped.status(), StatusCode::CONFLICT);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_management_role_produces_no_application_authority(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = roles_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id, user_id) = fixture(
            &app,
            &pool,
            &communication,
            "owner@example.test",
            "production",
        )
        .await;

        // The owner holds the entire management vocabulary in this Tenant.
        let management: Value = decode(
            send(
                &app,
                Method::GET,
                &format!("/tenants/{tenant}/permissions"),
                &session,
                None,
            )
            .await,
        )
        .await;
        assert!(!management["permissions"].as_array().unwrap().is_empty());

        // The Realm User has no application authority, and the owner's management authority
        // contributes none of it.
        let held = authority(&app, &session, &tenant, &realm_id, &user_id).await;
        assert_eq!(held["permissions"], json!([]));
        assert_eq!(held["direct_roles"], json!([]));

        // A management role cannot be mapped to a Realm User: the tables do not reference each
        // other, so there is no row shape that would express it.
        let forced = sqlx::query(
            "INSERT INTO realm_user_role_mappings(
                id, realm_id, realm_user_id, realm_role_id, created_by_user_id
             ) SELECT 'rurm_forced', $1, $2, 'rol_builtin_auditor', u.id FROM users u LIMIT 1",
        )
        .bind(&realm_id)
        .bind(&user_id)
        .execute(&pool)
        .await;
        assert!(
            forced.is_err(),
            "a management role must not be grantable as an application role"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn roles_and_permissions_stay_inside_their_realm(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = roles_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id, _) = fixture(
            &app,
            &pool,
            &communication,
            "owner@example.test",
            "production",
        )
        .await;
        let (other_session, other_tenant, other_realm, _) =
            fixture(&app, &pool, &communication, "other@example.test", "other").await;

        define(&app, &session, &tenant, &realm_id, "invoices:read").await;
        define(
            &app,
            &other_session,
            &other_tenant,
            &other_realm,
            "secrets:read",
        )
        .await;

        // The same code in two Realms is two independent permissions.
        assert_eq!(
            define(
                &app,
                &other_session,
                &other_tenant,
                &other_realm,
                "invoices:read"
            )
            .await,
            StatusCode::CREATED
        );

        // A role cannot borrow a permission this Realm has not defined.
        let borrowed = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/roles"),
            &session,
            Some(json!({
                "code": "thief",
                "name": "Thief",
                "permissions": ["secrets:read"]
            })),
        )
        .await;
        assert_eq!(borrowed.status(), StatusCode::NOT_FOUND);

        // The failed role left nothing behind.
        let roles: i64 = sqlx::query_scalar("SELECT count(*) FROM realm_roles WHERE realm_id=$1")
            .bind(&realm_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(roles, 0);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_mapped_role_cannot_be_deleted(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = roles_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id, user_id) = fixture(
            &app,
            &pool,
            &communication,
            "owner@example.test",
            "production",
        )
        .await;
        define(&app, &session, &tenant, &realm_id, "invoices:read").await;

        let role: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/roles"),
                &session,
                Some(json!({
                    "code": "invoice_reader",
                    "name": "Invoice Reader",
                    "permissions": ["invoices:read"]
                })),
            )
            .await,
        )
        .await;
        let role_id = role["id"].as_str().unwrap();

        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/roles/{role_id}/users"),
            &session,
            Some(json!({ "realm_user_id": user_id })),
        )
        .await;

        let blocked = send(
            &app,
            Method::DELETE,
            &format!("/tenants/{tenant}/realms/{realm_id}/roles/{role_id}"),
            &session,
            None,
        )
        .await;
        assert_eq!(blocked.status(), StatusCode::CONFLICT);

        // Revoking the mapping frees the role.
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/roles/{role_id}/users/{user_id}/revoke"),
            &session,
            None,
        )
        .await;
        let deleted = send(
            &app,
            Method::DELETE,
            &format!("/tenants/{tenant}/realms/{realm_id}/roles/{role_id}"),
            &session,
            None,
        )
        .await;
        assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    }
}
