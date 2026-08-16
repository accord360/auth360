//! Resource sets and Workspace-defined custom roles.
//!
//! A resource set names the collection of resources a role assignment covers. Creating or editing
//! one is itself an authority-bearing act: a set that binds every Client in the Workspace can turn
//! a narrow role into a broad one, so mutations require authority over everything the set covers.

use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::get,
};
use shared::{
    ConsolePermission, CreateCustomRoleRequest, CreateResourceSetRequest, ManagementRoleSummary,
    ManagementTarget, ResolvedResourceSet, ResourceKind, ResourceSetBinding, ResourceSetSummary,
    UpdateResourceSetRequest,
};
use sqlx::{FromRow, Postgres, Transaction};

use crate::{
    AppState,
    domain::new_id,
    error::KernelError,
    unified_identity::{
        AccountManagementContext, UnifiedAuditTarget, append_unified_audit,
        require_workspace_permission_in_transaction,
    },
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/workspaces/{workspace_id}/resource-sets",
            get(list_resource_sets).post(create_resource_set),
        )
        .route(
            "/workspaces/{workspace_id}/resource-sets/{resource_set_id}",
            get(get_resource_set).patch(update_resource_set),
        )
        .route(
            "/workspaces/{workspace_id}/resource-sets/{resource_set_id}/resolved",
            get(resolve_resource_set),
        )
        .route(
            "/workspaces/{workspace_id}/roles",
            get(list_roles).post(create_custom_role),
        )
}

#[derive(FromRow)]
struct ResourceSetRow {
    id: String,
    workspace_id: String,
    name: String,
    description: Option<String>,
    built_in: bool,
    revision: i64,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
}

#[derive(FromRow)]
struct BindingRow {
    target_type: String,
    selector: String,
    realm_id: Option<String>,
    client_id: Option<String>,
    group_id: Option<String>,
}

impl BindingRow {
    fn into_binding(self, workspace_id: &str) -> Result<ResourceSetBinding, KernelError> {
        let kind = match self.target_type.as_str() {
            "workspace" => ResourceKind::Workspace,
            "realm" => ResourceKind::Realm,
            "client" => ResourceKind::Client,
            "group" => ResourceKind::Group,
            other => {
                return Err(KernelError::configuration(format!(
                    "unknown binding target {other}"
                )));
            }
        };
        match self.selector.as_str() {
            "all" => Ok(ResourceSetBinding::All { target_kind: kind }),
            "exact" => {
                let target = match (kind, self.realm_id, self.client_id, self.group_id) {
                    (ResourceKind::Realm, Some(realm_id), _, _) => {
                        ManagementTarget::Realm { realm_id }
                    }
                    (ResourceKind::Client, Some(realm_id), Some(client_id), _) => {
                        ManagementTarget::Client {
                            realm_id,
                            client_id,
                        }
                    }
                    (ResourceKind::Workspace, _, _, _) => ManagementTarget::Workspace {
                        workspace_id: workspace_id.to_owned(),
                    },
                    _ => {
                        return Err(KernelError::configuration(
                            "binding does not name its resource",
                        ));
                    }
                };
                Ok(ResourceSetBinding::Exact { target })
            }
            other => Err(KernelError::configuration(format!(
                "unknown selector {other}"
            ))),
        }
    }
}

async fn load_bindings(
    transaction: &mut Transaction<'_, Postgres>,
    workspace_id: &str,
    resource_set_id: &str,
) -> Result<Vec<ResourceSetBinding>, KernelError> {
    sqlx::query_as::<_, BindingRow>(
        "SELECT target_type,selector,realm_id,client_id,group_id
         FROM workspace_resource_set_bindings
         WHERE workspace_id=$1 AND resource_set_id=$2
         ORDER BY target_type,selector,id",
    )
    .bind(workspace_id)
    .bind(resource_set_id)
    .fetch_all(&mut **transaction)
    .await?
    .into_iter()
    .map(|row| row.into_binding(workspace_id))
    .collect()
}

async fn summary(
    transaction: &mut Transaction<'_, Postgres>,
    row: ResourceSetRow,
) -> Result<ResourceSetSummary, KernelError> {
    let bindings = load_bindings(transaction, &row.workspace_id, &row.id).await?;
    Ok(ResourceSetSummary {
        id: row.id.into(),
        workspace_id: row.workspace_id.into(),
        name: row.name,
        description: row.description,
        built_in: row.built_in,
        revision: row.revision,
        bindings,
        created_at: row.created_at.to_rfc3339(),
        updated_at: row.updated_at.to_rfc3339(),
    })
}

const SET_SELECT: &str = "SELECT id,workspace_id,name,description,built_in,revision,
                                 created_at,updated_at
                          FROM workspace_resource_sets";

async fn list_resource_sets(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path(workspace_id): Path<String>,
) -> Result<Json<Vec<ResourceSetSummary>>, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::RoleRead,
        None,
        None,
    )
    .await?;
    let rows = sqlx::query_as::<_, ResourceSetRow>(&format!(
        "{SET_SELECT} WHERE workspace_id=$1 ORDER BY built_in DESC,name,id"
    ))
    .bind(&workspace_id)
    .fetch_all(&mut *transaction)
    .await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        items.push(summary(&mut transaction, row).await?);
    }
    transaction.commit().await?;
    Ok(Json(items))
}

async fn load_set(
    transaction: &mut Transaction<'_, Postgres>,
    workspace_id: &str,
    resource_set_id: &str,
    lock: bool,
) -> Result<ResourceSetRow, KernelError> {
    let suffix = if lock { " FOR UPDATE" } else { "" };
    sqlx::query_as::<_, ResourceSetRow>(&format!(
        "{SET_SELECT} WHERE workspace_id=$1 AND id=$2{suffix}"
    ))
    .bind(workspace_id)
    .bind(resource_set_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| KernelError::not_found("resource set"))
}

async fn get_resource_set(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, resource_set_id)): Path<(String, String)>,
) -> Result<Json<ResourceSetSummary>, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::RoleRead,
        None,
        None,
    )
    .await?;
    let row = load_set(&mut transaction, &workspace_id, &resource_set_id, false).await?;
    let value = summary(&mut transaction, row).await?;
    transaction.commit().await?;
    Ok(Json(value))
}

/// Writes each binding, rejecting any that names a resource outside this Workspace.
///
/// The composite foreign keys already make that unrepresentable; this turns the resulting
/// constraint error into a non-disclosing not-found so a caller cannot probe for foreign
/// identifiers by watching which ones produce a different failure.
async fn write_bindings(
    transaction: &mut Transaction<'_, Postgres>,
    workspace_id: &str,
    resource_set_id: &str,
    bindings: &[ResourceSetBinding],
) -> Result<(), KernelError> {
    if bindings.is_empty() {
        return Err(KernelError::validation(
            "a resource set needs at least one binding",
        ));
    }
    for binding in bindings {
        let (target_type, selector, realm_id, client_id, group_id) = match binding {
            ResourceSetBinding::All { target_kind } => {
                (kind_name(*target_kind), "all", None, None, None::<String>)
            }
            ResourceSetBinding::Exact { target } => match target {
                ManagementTarget::Realm { realm_id } => {
                    ("realm", "exact", Some(realm_id.clone()), None, None)
                }
                ManagementTarget::Client {
                    realm_id,
                    client_id,
                } => (
                    "client",
                    "exact",
                    Some(realm_id.clone()),
                    Some(client_id.clone()),
                    None,
                ),
                ManagementTarget::Workspace { .. } => {
                    ("workspace", "all", None, None, None::<String>)
                }
                ManagementTarget::Platform => {
                    return Err(KernelError::validation(
                        "platform authority is not expressed as a resource set",
                    ));
                }
            },
        };
        sqlx::query(
            "INSERT INTO workspace_resource_set_bindings(
                id,resource_set_id,workspace_id,target_type,selector,realm_id,client_id,group_id)
             VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
        )
        .bind(new_id("rsb"))
        .bind(resource_set_id)
        .bind(workspace_id)
        .bind(target_type)
        .bind(selector)
        .bind(realm_id)
        .bind(client_id)
        .bind(group_id)
        .execute(&mut **transaction)
        .await
        .map_err(|_| KernelError::not_found("resource"))?;
    }
    Ok(())
}

const fn kind_name(kind: ResourceKind) -> &'static str {
    match kind {
        ResourceKind::Workspace => "workspace",
        ResourceKind::Realm => "realm",
        ResourceKind::Client => "client",
        ResourceKind::Group => "group",
    }
}

/// Editing a set is authority-bearing, so it requires role administration over the Workspace
/// rather than over any one resource: a caller who could edit a set they only partly control could
/// widen it to cover resources they never had authority over.
async fn require_set_administration(
    transaction: &mut Transaction<'_, Postgres>,
    context: &AccountManagementContext,
    workspace_id: &str,
) -> Result<String, KernelError> {
    require_workspace_permission_in_transaction(
        transaction,
        context,
        workspace_id,
        ConsolePermission::RoleManage,
        None,
        None,
    )
    .await
}

async fn create_resource_set(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path(workspace_id): Path<String>,
    Json(input): Json<CreateResourceSetRequest>,
) -> Result<(StatusCode, Json<ResourceSetSummary>), KernelError> {
    let name = crate::domain::validate_name(&input.name)?;
    let mut transaction = state.db().begin().await?;
    require_set_administration(&mut transaction, &context, &workspace_id).await?;
    let id = new_id("rsc");
    sqlx::query(
        "INSERT INTO workspace_resource_sets(id,workspace_id,name,description,built_in)
         VALUES($1,$2,$3,$4,FALSE)",
    )
    .bind(&id)
    .bind(&workspace_id)
    .bind(&name)
    .bind(input.description.as_deref())
    .execute(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "resource set name is already used"))?;
    write_bindings(&mut transaction, &workspace_id, &id, &input.bindings).await?;
    append_unified_audit(
        &mut transaction,
        Some(&context),
        UnifiedAuditTarget::new(Some(&workspace_id), None, None),
        "resource_set.created",
        "workspace_resource_set",
        &id,
        serde_json::json!({"bindings": input.bindings.len()}),
    )
    .await?;
    let row = load_set(&mut transaction, &workspace_id, &id, false).await?;
    let value = summary(&mut transaction, row).await?;
    transaction.commit().await?;
    Ok((StatusCode::CREATED, Json(value)))
}

async fn update_resource_set(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, resource_set_id)): Path<(String, String)>,
    Json(input): Json<UpdateResourceSetRequest>,
) -> Result<Json<ResourceSetSummary>, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_set_administration(&mut transaction, &context, &workspace_id).await?;
    let current = load_set(&mut transaction, &workspace_id, &resource_set_id, true).await?;
    if current.revision != input.expected_revision {
        return Err(KernelError::revision_conflict(
            "Resource set changed",
            current.revision,
        ));
    }
    // A built-in set is the target every workspace-scoped assignment resolves through. Editing it
    // would silently redefine what "entire workspace" means for every one of them.
    if current.built_in {
        return Err(KernelError::conflict(
            "the built-in workspace resource set cannot be edited",
        ));
    }
    let name = match input.name.as_deref() {
        Some(value) => crate::domain::validate_name(value)?,
        None => current.name.clone(),
    };
    sqlx::query(
        "UPDATE workspace_resource_sets SET name=$3,revision=revision+1,updated_at=NOW()
         WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&workspace_id)
    .bind(&resource_set_id)
    .bind(&name)
    .execute(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "resource set name is already used"))?;
    if let Some(bindings) = input.bindings.as_deref() {
        sqlx::query(
            "DELETE FROM workspace_resource_set_bindings
             WHERE workspace_id=$1 AND resource_set_id=$2",
        )
        .bind(&workspace_id)
        .bind(&resource_set_id)
        .execute(&mut *transaction)
        .await?;
        write_bindings(&mut transaction, &workspace_id, &resource_set_id, bindings).await?;
        // Changing what a set covers changes what every assignment over it grants, so every
        // authorization context resolved before this must fail closed.
        sqlx::query(
            "UPDATE authorization_state SET revision=revision+1,updated_at=NOW()
             WHERE singleton=TRUE",
        )
        .execute(&mut *transaction)
        .await?;
    }
    append_unified_audit(
        &mut transaction,
        Some(&context),
        UnifiedAuditTarget::new(Some(&workspace_id), None, None),
        "resource_set.updated",
        "workspace_resource_set",
        &resource_set_id,
        serde_json::json!({}),
    )
    .await?;
    let row = load_set(&mut transaction, &workspace_id, &resource_set_id, false).await?;
    let value = summary(&mut transaction, row).await?;
    transaction.commit().await?;
    Ok(Json(value))
}

/// What a set covers right now. The console shows this before a role assignment is submitted so an
/// administrator sees the resources a grant will actually reach rather than inferring them from
/// binding rules.
async fn resolve_resource_set(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, resource_set_id)): Path<(String, String)>,
) -> Result<Json<ResolvedResourceSet>, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::RoleRead,
        None,
        None,
    )
    .await?;
    load_set(&mut transaction, &workspace_id, &resource_set_id, false).await?;
    let realm_ids: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT r.id FROM realms r
         JOIN workspace_resource_set_bindings b ON b.workspace_id=r.workspace_id
         WHERE b.workspace_id=$1 AND b.resource_set_id=$2
           AND ((b.selector='all' AND b.target_type IN ('workspace','realm'))
                OR (b.selector='exact' AND b.target_type='realm' AND b.realm_id=r.id))
         ORDER BY r.id",
    )
    .bind(&workspace_id)
    .bind(&resource_set_id)
    .fetch_all(&mut *transaction)
    .await?;
    let client_ids: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT c.id FROM oauth_clients c
         JOIN workspace_resource_set_bindings b ON b.workspace_id=c.workspace_id
         WHERE b.workspace_id=$1 AND b.resource_set_id=$2
           AND ((b.selector='all' AND b.target_type IN ('workspace','client'))
                OR (b.selector='exact' AND b.target_type='realm' AND b.realm_id=c.realm_id)
                OR (b.selector='exact' AND b.target_type='client' AND b.client_id=c.id))
         ORDER BY c.id",
    )
    .bind(&workspace_id)
    .bind(&resource_set_id)
    .fetch_all(&mut *transaction)
    .await?;
    let group_ids: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT g.id FROM workspace_groups g
         JOIN workspace_resource_set_bindings b ON b.workspace_id=g.workspace_id
         WHERE b.workspace_id=$1 AND b.resource_set_id=$2
           AND ((b.selector='all' AND b.target_type IN ('workspace','group'))
                OR (b.selector='exact' AND b.target_type='group' AND b.group_id=g.id))
         ORDER BY g.id",
    )
    .bind(&workspace_id)
    .bind(&resource_set_id)
    .fetch_all(&mut *transaction)
    .await?;
    let widens: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM workspace_resource_set_bindings
         WHERE workspace_id=$1 AND resource_set_id=$2 AND selector='all')",
    )
    .bind(&workspace_id)
    .bind(&resource_set_id)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(Json(ResolvedResourceSet {
        resource_set_id: resource_set_id.into(),
        realm_ids,
        client_ids,
        group_ids: group_ids.into_iter().map(Into::into).collect(),
        widens_with_new_resources: widens,
    }))
}

#[derive(FromRow)]
struct RoleRow {
    id: String,
    code: String,
    name: String,
    version: i64,
    built_in: bool,
    permits_platform_scope: bool,
    workspace_id: Option<String>,
}

/// Built-in roles plus this Workspace's own custom roles. A custom role from another Workspace is
/// never visible, so a caller cannot learn that another tenant defined one.
async fn list_roles(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path(workspace_id): Path<String>,
) -> Result<Json<Vec<ManagementRoleSummary>>, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::RoleRead,
        None,
        None,
    )
    .await?;
    let rows = sqlx::query_as::<_, RoleRow>(
        "SELECT id,code,name,version,built_in,permits_platform_scope,workspace_id
         FROM management_roles
         WHERE workspace_id IS NULL OR workspace_id=$1
         ORDER BY built_in DESC,code",
    )
    .bind(&workspace_id)
    .fetch_all(&mut *transaction)
    .await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let codes: Vec<String> = sqlx::query_scalar(
            "SELECT permission_code FROM management_role_permissions
             WHERE role_id=$1 ORDER BY permission_code",
        )
        .bind(&row.id)
        .fetch_all(&mut *transaction)
        .await?;
        let permissions = codes
            .into_iter()
            .filter_map(|code| ConsolePermission::from_compatible_code(&code))
            .collect();
        items.push(ManagementRoleSummary {
            id: row.id.into(),
            code: row.code,
            name: row.name,
            version: row.version,
            built_in: row.built_in,
            permits_platform_scope: row.permits_platform_scope,
            workspace_id: row.workspace_id.map(Into::into),
            permissions,
        });
    }
    transaction.commit().await?;
    Ok(Json(items))
}

async fn create_custom_role(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path(workspace_id): Path<String>,
    Json(input): Json<CreateCustomRoleRequest>,
) -> Result<(StatusCode, Json<ManagementRoleSummary>), KernelError> {
    if input.permissions.is_empty() {
        return Err(KernelError::validation(
            "a role needs at least one permission",
        ));
    }
    let name = crate::domain::validate_name(&input.name)?;
    let code = validate_role_code(&input.code)?;
    let mut transaction = state.db().begin().await?;
    require_set_administration(&mut transaction, &context, &workspace_id).await?;

    // Self-escalation guard. Composing a role from a permission the caller does not hold would let
    // an administrator mint authority it was never granted and then assign it to itself. Checked
    // here, inside the mutation transaction, against the caller's current authorization revision —
    // not at request validation, where a concurrent revocation could slip past.
    for permission in &input.permissions {
        require_workspace_permission_in_transaction(
            &mut transaction,
            &context,
            &workspace_id,
            *permission,
            None,
            None,
        )
        .await
        .map_err(|_| {
            // Same failure whichever permission was missing, so the response does not enumerate
            // which authority the caller lacks.
            KernelError::forbidden()
        })?;
    }

    let id = new_id("rol");
    sqlx::query(
        "INSERT INTO management_roles(
            id,code,name,workspace_id,built_in,permits_platform_scope)
         VALUES($1,$2,$3,$4,FALSE,FALSE)",
    )
    .bind(&id)
    .bind(&code)
    .bind(&name)
    .bind(&workspace_id)
    .execute(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "role code is already used"))?;
    for permission in &input.permissions {
        sqlx::query(
            "INSERT INTO management_role_permissions(role_id,permission_code) VALUES($1,$2)",
        )
        .bind(&id)
        .bind(permission.canonical_code())
        .execute(&mut *transaction)
        .await?;
    }
    append_unified_audit(
        &mut transaction,
        Some(&context),
        UnifiedAuditTarget::new(Some(&workspace_id), None, None),
        "management_role.created",
        "management_role",
        &id,
        serde_json::json!({"code": code, "permissions": input.permissions.len()}),
    )
    .await?;
    transaction.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(ManagementRoleSummary {
            id: id.into(),
            code,
            name,
            version: 1,
            built_in: false,
            permits_platform_scope: false,
            workspace_id: Some(workspace_id.into()),
            permissions: input.permissions,
        }),
    ))
}

/// Matches the `management_roles.code` CHECK, so a malformed code fails as validation rather than
/// as a constraint violation.
fn validate_role_code(value: &str) -> Result<String, KernelError> {
    let trimmed = value.trim().to_ascii_lowercase();
    let valid = (2..=64).contains(&trimmed.len())
        && trimmed.starts_with(|c: char| c.is_ascii_lowercase())
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !valid {
        return Err(KernelError::validation(
            "role code must be 2-64 lowercase letters, digits, or underscores and start with a letter",
        ));
    }
    Ok(trimmed)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::http::{Method, StatusCode};
    use serde_json::{Value, json};
    use sqlx::PgPool;

    use crate::{
        communication::TestCommunication,
        groups::tests::{decode, owner, send, test_app},
    };

    /// A custom role may only carry permissions the composer already holds. Without this an
    /// administrator could mint a role granting authority it was never given and assign it to
    /// itself — the escalation path the capability exists to close.
    #[sqlx::test(migrations = "./migrations")]
    async fn a_custom_role_cannot_exceed_the_composer_s_own_permissions(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool.clone(), communication.clone());
        let (owner_session, workspace, owner_user) =
            owner(&app, &communication, "a@example.test").await;

        // The Workspace owner holds everything except platform authority, so composing from its own
        // permissions succeeds.
        let allowed = send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{workspace}/roles"),
            Some(json!({
                "code": "client_reader",
                "name": "Client reader",
                "permissions": ["client:read"]
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(allowed.status(), StatusCode::CREATED);

        // platform:write is withheld from Workspace owners by the permission check itself.
        let escalation = send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{workspace}/roles"),
            Some(json!({
                "code": "sneaky_admin",
                "name": "Sneaky",
                "permissions": ["client:read", "platform:write"]
            })),
            Some(&owner_session),
        )
        .await;
        assert!(
            matches!(
                escalation.status(),
                StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
            ),
            "composing a role with an unheld permission must be refused, got {}",
            escalation.status()
        );

        let created: i64 =
            sqlx::query_scalar("SELECT count(*) FROM management_roles WHERE code='sneaky_admin'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(created, 0, "the refused role must not be persisted");

        let _ = owner_user;
    }

    /// The built-in Workspace-wide set is what every workspace-scoped assignment resolves through.
    /// Editing it would silently redefine what those assignments grant.
    #[sqlx::test(migrations = "./migrations")]
    async fn the_built_in_resource_set_cannot_be_edited(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool.clone(), communication.clone());
        let (session, workspace, _) = owner(&app, &communication, "a@example.test").await;

        let sets: Value = decode(
            send(
                &app,
                Method::GET,
                &format!("/v1/workspaces/{workspace}/resource-sets"),
                None,
                Some(&session),
            )
            .await,
        )
        .await;
        let sets = sets.as_array().unwrap();
        assert_eq!(
            sets.len(),
            1,
            "a new workspace has exactly its built-in set"
        );
        assert_eq!(sets[0]["built_in"], true);
        let built_in = sets[0]["id"].as_str().unwrap();

        let edit = send(
            &app,
            Method::PATCH,
            &format!("/v1/workspaces/{workspace}/resource-sets/{built_in}"),
            Some(json!({"expected_revision": sets[0]["revision"], "name": "Renamed"})),
            Some(&session),
        )
        .await;
        assert_eq!(edit.status(), StatusCode::CONFLICT);
    }

    /// A set has to say what it currently covers, and whether it will widen on its own.
    #[sqlx::test(migrations = "./migrations")]
    async fn a_resource_set_reports_what_it_resolves_to(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool.clone(), communication.clone());
        let (session, workspace, _) = owner(&app, &communication, "a@example.test").await;

        let created: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/v1/workspaces/{workspace}/resource-sets"),
                Some(json!({
                    "name": "Every realm",
                    "bindings": [{"selector": "all", "target_kind": "realm"}]
                })),
                Some(&session),
            )
            .await,
        )
        .await;
        let set_id = created["id"].as_str().unwrap();

        let resolved: Value = decode(
            send(
                &app,
                Method::GET,
                &format!("/v1/workspaces/{workspace}/resource-sets/{set_id}/resolved"),
                None,
                Some(&session),
            )
            .await,
        )
        .await;
        assert_eq!(
            resolved["widens_with_new_resources"], true,
            "a kind-wide set must declare that it covers resources created later"
        );
        assert!(resolved["realm_ids"].as_array().unwrap().is_empty());

        // A set with no bindings would grant nothing while looking like a grant.
        let empty = send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{workspace}/resource-sets"),
            Some(json!({"name": "Empty", "bindings": []})),
            Some(&session),
        )
        .await;
        assert_eq!(empty.status(), StatusCode::BAD_REQUEST);
    }

    /// A binding may only name resources inside its own Workspace, and a foreign one is absent
    /// rather than forbidden.
    #[sqlx::test(migrations = "./migrations")]
    async fn a_binding_cannot_name_a_foreign_resource(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool.clone(), communication.clone());
        let (session, workspace, _) = owner(&app, &communication, "a@example.test").await;

        let foreign = send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{workspace}/resource-sets"),
            Some(json!({
                "name": "Foreign realm",
                "bindings": [{
                    "selector": "exact",
                    "target": {"kind": "realm", "realm_id": "rlm_from_another_workspace"}
                }]
            })),
            Some(&session),
        )
        .await;
        assert_eq!(foreign.status(), StatusCode::NOT_FOUND);
    }
}
