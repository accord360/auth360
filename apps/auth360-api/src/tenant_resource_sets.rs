//! Tenant resource sets: the named collections of resources a role mapping applies over.
//!
//! Targeting lives on the set rather than on the mapping, so one mapping can cover several
//! resources and the collection itself is named and reviewable. Two selectors exist:
//!
//!   * `exact` — this Realm, this Client, this Group, or the Tenant itself.
//!   * `all_of_kind` — every resource of that kind in the Tenant, *including ones created later*.
//!
//! The second is what makes a standing "administer this Tenant" grant expressible, and it means
//! creating a Realm widens every existing mapping over such a set. That is intended, and is why
//! the resolution endpoint exists: the console previews what a set resolves to, and reports
//! whether it will widen, before a mapping is submitted.
//!
//! Every mutation bumps `revision`, and resolution returns the revision it resolved at, so a
//! caller that resolved a set and then submits a mapping over it can be rejected if the set
//! changed underneath them (6.8/6.10).
//!
//! This module is not yet routed: `unified_identity` and `resource_sets` remain authoritative
//! until the cutover at section 12.2.
#![allow(dead_code)]

use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::get,
};

use crate::contracts::permissions::ConsolePermission;
use crate::directory::DirectoryQuery;

use crate::{
    AppState,
    context::ManagementRequestContext,
    domain::{new_id, validate_name},
    error::KernelError,
    management_authorization::{AuthorityTarget, require_permission},
    management_identity::no_store_headers,
    plane_audit::{self, AuditActor, AuditEvent, AuditTarget},
};

const MAX_RESOURCE_SETS: i64 = 200;
/// One set naming more resources than this is a set that should have used `all_of_kind`.
const MAX_RESOURCES_PER_SET: usize = 100;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/tenants/{tenant_id}/resource-sets/directory",
            get(set_directory),
        )
        .route(
            "/tenants/{tenant_id}/resource-sets",
            get(list_resource_sets).post(create_resource_set),
        )
        .route(
            "/tenants/{tenant_id}/resource-sets/{resource_set_id}",
            get(read_resource_set)
                .patch(update_resource_set)
                .delete(delete_resource_set),
        )
        .route(
            "/tenants/{tenant_id}/resource-sets/{resource_set_id}/resolution",
            get(resolution),
        )
}

// ---------------------------------------------------------------------------
// Contracts
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct ResourceSelector {
    /// One of `tenant`, `realm`, `client`, `group`.
    kind: String,
    /// One of `exact`, `all_of_kind`.
    selector: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    realm_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group_id: Option<String>,
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct CreateResourceSetRequest {
    name: String,
    description: Option<String>,
    resources: Vec<ResourceSelector>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct ResourceSetSummary {
    id: String,
    name: String,
    description: Option<String>,
    built_in: bool,
    revision: i64,
    resources: Vec<ResourceSelector>,
}

#[derive(sqlx::FromRow)]
struct ResourceSetRow {
    id: String,
    name: String,
    description: Option<String>,
    built_in: bool,
    revision: i64,
}

#[derive(sqlx::FromRow)]
struct SelectorRow {
    resource_set_id: String,
    resource_kind: String,
    selector: String,
    realm_id: Option<String>,
    client_id: Option<String>,
    group_id: Option<String>,
}

/// Rejects selector shapes the table's CHECK would reject anyway.
///
/// Validating here as well is not redundant: the CHECK produces one opaque constraint violation
/// for every malformed shape, and a caller needs to know *which* field was wrong.
fn validate_selector(resource: &ResourceSelector) -> Result<(), KernelError> {
    if !matches!(
        resource.kind.as_str(),
        "tenant" | "realm" | "client" | "group"
    ) {
        return Err(KernelError::field_validation(
            "kind",
            "kind must be tenant, realm, client, or group",
        ));
    }
    if !matches!(resource.selector.as_str(), "exact" | "all_of_kind") {
        return Err(KernelError::field_validation(
            "selector",
            "selector must be exact or all_of_kind",
        ));
    }

    let named = (
        resource.realm_id.is_some(),
        resource.client_id.is_some(),
        resource.group_id.is_some(),
    );
    let expected = match (resource.selector.as_str(), resource.kind.as_str()) {
        // A kind-wide selector names nothing: carrying a stale realm_id here is exactly the bug
        // the table's CHECK exists to prevent, because a later query might honour it.
        ("all_of_kind", _) => (false, false, false),
        ("exact", "tenant") => (false, false, false),
        ("exact", "realm") => (true, false, false),
        ("exact", "client") => (true, true, false),
        ("exact", "group") => (false, false, true),
        _ => unreachable!("kind and selector are validated above"),
    };
    if named != expected {
        return Err(KernelError::field_validation(
            "resources",
            "the named identifiers do not match the selector and kind",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Create, read, list
// ---------------------------------------------------------------------------

#[utoipa::path(post, path = "/tenants/{tenant_id}/resource-sets", operation_id = "tenant_resource_sets_create_resource_set", params(("tenant_id" = String, Path)), request_body = CreateResourceSetRequest, responses((status = 201, description = "Success", body = ResourceSetSummary), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn create_resource_set(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
    Json(input): Json<CreateResourceSetRequest>,
) -> Result<(StatusCode, HeaderMap, Json<ResourceSetSummary>), KernelError> {
    let name = validate_name(&input.name)?;
    if input.resources.is_empty() || input.resources.len() > MAX_RESOURCES_PER_SET {
        return Err(KernelError::field_validation(
            "resources",
            "a resource set must name between 1 and 100 resources",
        ));
    }
    for resource in &input.resources {
        validate_selector(resource)?;
    }

    let mut transaction = state.db().begin().await?;
    require_permission(
        &mut transaction,
        &context,
        &tenant_id,
        ConsolePermission::ResourceManage,
        AuthorityTarget::Tenant,
    )
    .await?;

    let resource_set_id = new_id("rst");
    sqlx::query(
        "INSERT INTO resource_sets(id, tenant_id, name, description, built_in)
         VALUES($1, $2, $3, $4, FALSE)",
    )
    .bind(&resource_set_id)
    .bind(&tenant_id)
    .bind(&name)
    .bind(input.description.as_deref())
    .execute(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "a resource set with that name exists"))?;

    write_resources(
        &mut transaction,
        &tenant_id,
        &resource_set_id,
        &input.resources,
    )
    .await?;

    audit(
        &mut transaction,
        &context,
        &tenant_id,
        "tenant_resource_set.created",
        &resource_set_id,
    )
    .await?;
    transaction.commit().await?;

    Ok((
        StatusCode::CREATED,
        no_store_headers(),
        Json(ResourceSetSummary {
            id: resource_set_id,
            name,
            description: input.description,
            built_in: false,
            revision: 1,
            resources: input.resources,
        }),
    ))
}

/// Writes the membership rows for a set.
///
/// Every foreign key here is composite and rooted in the Tenant — Realms through
/// `tenant_realm_mappings`, Groups through `groups(tenant_id, id)`, Clients through
/// `oauth_clients(realm_id, id)` combined with the Realm reference. Naming another Tenant's
/// resource is therefore rejected by the database rather than by a check that could be forgotten.
async fn write_resources(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: &str,
    resource_set_id: &str,
    resources: &[ResourceSelector],
) -> Result<(), KernelError> {
    for resource in resources {
        sqlx::query(
            "INSERT INTO resource_set_resource_mappings(
                id, resource_set_id, tenant_id, resource_kind, selector,
                realm_id, client_id, group_id
             ) VALUES($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(new_id("rsm"))
        .bind(resource_set_id)
        .bind(tenant_id)
        .bind(&resource.kind)
        .bind(&resource.selector)
        .bind(resource.realm_id.as_deref())
        .bind(resource.client_id.as_deref())
        .bind(resource.group_id.as_deref())
        .execute(&mut **transaction)
        .await
        .map_err(|error| {
            KernelError::from_write(error, "a named resource does not belong to this tenant")
        })?;
    }
    Ok(())
}

async fn load_resources(
    executor: &mut sqlx::PgConnection,
    resource_set_ids: &[String],
) -> Result<Vec<SelectorRow>, KernelError> {
    let rows: Vec<SelectorRow> = sqlx::query_as(
        "SELECT resource_set_id, resource_kind, selector, realm_id, client_id, group_id
         FROM resource_set_resource_mappings
         WHERE resource_set_id = ANY($1)
         ORDER BY resource_kind, selector, realm_id, client_id, group_id",
    )
    .bind(resource_set_ids)
    .fetch_all(&mut *executor)
    .await?;
    Ok(rows)
}

fn selectors_for(rows: &[SelectorRow], resource_set_id: &str) -> Vec<ResourceSelector> {
    rows.iter()
        .filter(|row| row.resource_set_id == resource_set_id)
        .map(|row| ResourceSelector {
            kind: row.resource_kind.clone(),
            selector: row.selector.clone(),
            realm_id: row.realm_id.clone(),
            client_id: row.client_id.clone(),
            group_id: row.group_id.clone(),
        })
        .collect()
}

#[utoipa::path(get, path = "/tenants/{tenant_id}/resource-sets", operation_id = "tenant_resource_sets_list_resource_sets", params(("tenant_id" = String, Path)), responses((status = 200, description = "Success", body = Vec<ResourceSetSummary>), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn list_resource_sets(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
) -> Result<(HeaderMap, Json<Vec<ResourceSetSummary>>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_permission(
        &mut connection,
        &context,
        &tenant_id,
        ConsolePermission::ResourceRead,
        AuthorityTarget::Tenant,
    )
    .await?;

    let sets: Vec<ResourceSetRow> = sqlx::query_as(
        "SELECT id, name, description, built_in, revision FROM resource_sets
         WHERE tenant_id=$1 ORDER BY name, id LIMIT $2",
    )
    .bind(&tenant_id)
    .bind(MAX_RESOURCE_SETS)
    .fetch_all(&mut *connection)
    .await?;

    let ids: Vec<String> = sets.iter().map(|set| set.id.clone()).collect();
    let resources = load_resources(&mut connection, &ids).await?;

    Ok((
        no_store_headers(),
        Json(
            sets.into_iter()
                .map(|set| ResourceSetSummary {
                    resources: selectors_for(&resources, &set.id),
                    id: set.id,
                    name: set.name,
                    description: set.description,
                    built_in: set.built_in,
                    revision: set.revision,
                })
                .collect(),
        ),
    ))
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct ResourceSetDirectory {
    items: Vec<ResourceSetSummary>,
    next_cursor: Option<String>,
}
#[utoipa::path(get,path="/tenants/{tenant_id}/resource-sets/directory",operation_id="resource_set_directory",params(("tenant_id"=String,Path),DirectoryQuery),responses((status=200,description="Authorized resource sets",body=ResourceSetDirectory),(status=404,description="Unavailable",body=crate::contracts::errors::ControlErrorResponse)),security(("managementSession"=[])))]
async fn set_directory(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
    Query(query): Query<DirectoryQuery>,
) -> Result<(HeaderMap, Json<ResourceSetDirectory>), KernelError> {
    let mut tx = state.db().begin().await?;
    require_permission(
        &mut tx,
        &context,
        &tenant_id,
        ConsolePermission::ResourceRead,
        AuthorityTarget::Tenant,
    )
    .await?;
    let page = query.validate("resource-sets", &tenant_id, &[])?;
    let mut sql = sqlx::QueryBuilder::new(
        "SELECT id,name,description,built_in,revision FROM resource_sets WHERE tenant_id=",
    );
    sql.push_bind(&tenant_id);
    page.append(&mut sql);
    let mut rows = sql
        .build_query_as::<ResourceSetRow>()
        .fetch_all(&mut *tx)
        .await?;
    let more = rows.len() > page.limit;
    rows.truncate(page.limit);
    let next_cursor = if more {
        rows.last()
            .map(|r| page.cursor(&r.name, &r.id))
            .transpose()?
    } else {
        None
    };
    let ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
    let resources = load_resources(&mut tx, &ids).await?;
    let items = rows
        .into_iter()
        .map(|r| ResourceSetSummary {
            resources: selectors_for(&resources, &r.id),
            id: r.id,
            name: r.name,
            description: r.description,
            built_in: r.built_in,
            revision: r.revision,
        })
        .collect();
    tx.commit().await?;
    Ok((
        no_store_headers(),
        Json(ResourceSetDirectory { items, next_cursor }),
    ))
}
#[utoipa::path(get, path = "/tenants/{tenant_id}/resource-sets/{resource_set_id}", operation_id = "tenant_resource_sets_read_resource_set", params(("tenant_id" = String, Path), ("resource_set_id" = String, Path)), responses((status = 200, description = "Success", body = ResourceSetSummary), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn read_resource_set(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path((tenant_id, resource_set_id)): Path<(String, String)>,
) -> Result<(HeaderMap, Json<ResourceSetSummary>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_permission(
        &mut connection,
        &context,
        &tenant_id,
        ConsolePermission::ResourceRead,
        AuthorityTarget::Tenant,
    )
    .await?;

    let set: Option<ResourceSetRow> = sqlx::query_as(
        "SELECT id, name, description, built_in, revision FROM resource_sets
         WHERE tenant_id=$1 AND id=$2",
    )
    .bind(&tenant_id)
    .bind(&resource_set_id)
    .fetch_optional(&mut *connection)
    .await?;
    let set = set.ok_or_else(|| KernelError::not_found("resource set"))?;

    let resources = load_resources(&mut connection, std::slice::from_ref(&set.id)).await?;
    Ok((
        no_store_headers(),
        Json(ResourceSetSummary {
            resources: selectors_for(&resources, &set.id),
            id: set.id,
            name: set.name,
            description: set.description,
            built_in: set.built_in,
            revision: set.revision,
        }),
    ))
}

// ---------------------------------------------------------------------------
// Update and delete
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct UpdateResourceSetRequest {
    expected_revision: i64,
    name: Option<String>,
    description: Option<String>,
    /// When present, replaces the set's membership wholesale. Absent leaves it untouched.
    resources: Option<Vec<ResourceSelector>>,
}

#[utoipa::path(patch, path = "/tenants/{tenant_id}/resource-sets/{resource_set_id}", operation_id = "tenant_resource_sets_update_resource_set", params(("tenant_id" = String, Path), ("resource_set_id" = String, Path)), request_body = UpdateResourceSetRequest, responses((status = 200, description = "Success", body = ResourceSetSummary), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn update_resource_set(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path((tenant_id, resource_set_id)): Path<(String, String)>,
    Json(input): Json<UpdateResourceSetRequest>,
) -> Result<(HeaderMap, Json<ResourceSetSummary>), KernelError> {
    let name = input.name.as_deref().map(validate_name).transpose()?;
    if let Some(resources) = &input.resources {
        if resources.is_empty() || resources.len() > MAX_RESOURCES_PER_SET {
            return Err(KernelError::field_validation(
                "resources",
                "a resource set must name between 1 and 100 resources",
            ));
        }
        for resource in resources {
            validate_selector(resource)?;
        }
    }

    let mut transaction = state.db().begin().await?;
    // Non-disclosure first. Authority is then checked over the set's own resources rather than
    // Tenant-wide, so an administrator scoped to one Realm can curate a set describing it.
    crate::management_authorization::require_tenant_mapping(
        &mut transaction,
        &context.user_id,
        &tenant_id,
    )
    .await?;

    let current: Option<ResourceSetRow> = sqlx::query_as(
        "SELECT id, name, description, built_in, revision FROM resource_sets
         WHERE tenant_id=$1 AND id=$2
         FOR UPDATE",
    )
    .bind(&tenant_id)
    .bind(&resource_set_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let current = current.ok_or_else(|| KernelError::not_found("resource set"))?;

    // The built-in Tenant-wide set is what every owner's authority resolves through. Editing it
    // would silently rewrite the meaning of every mapping over it.
    if current.built_in {
        return Err(KernelError::conflict(
            "the built-in resource set cannot be edited",
        ));
    }
    if current.revision != input.expected_revision {
        return Err(KernelError::revision_conflict(
            "the resource set changed since it was read",
            current.revision,
        ));
    }

    // `resource:write` over what the set covers today, before anything is changed.
    crate::management_authorization::require_grantable_over_set(
        &mut transaction,
        &context,
        &tenant_id,
        &[ConsolePermission::ResourceManage
            .canonical_code()
            .to_owned()],
        &resource_set_id,
    )
    .await?;

    let name = name.unwrap_or(current.name);
    let description = input.description.or(current.description);

    let revision: i64 = sqlx::query_scalar(
        "UPDATE resource_sets SET name=$3, description=$4, revision=revision+1, updated_at=NOW()
         WHERE tenant_id=$1 AND id=$2
         RETURNING revision",
    )
    .bind(&tenant_id)
    .bind(&resource_set_id)
    .bind(&name)
    .bind(description.as_deref())
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "a resource set with that name exists"))?;

    let resources = if let Some(resources) = input.resources {
        // Widening a set silently widens every mapping over it. Measure the edit against what
        // those mappings already confer: an administrator must not be able to grant themselves
        // authority over Production by editing a set a stronger role is mapped to.
        let mut conferred = vec![
            ConsolePermission::ResourceManage
                .canonical_code()
                .to_owned(),
        ];
        conferred.extend(
            crate::management_authorization::permissions_conferred_by_set(
                &mut transaction,
                &tenant_id,
                &resource_set_id,
            )
            .await?,
        );

        sqlx::query("DELETE FROM resource_set_resource_mappings WHERE resource_set_id=$1")
            .bind(&resource_set_id)
            .execute(&mut *transaction)
            .await?;
        write_resources(&mut transaction, &tenant_id, &resource_set_id, &resources).await?;
        // Checked after the rows are written, so the guard sees exactly what the set now resolves
        // to rather than a prediction of it.
        crate::management_authorization::require_grantable_over_set(
            &mut transaction,
            &context,
            &tenant_id,
            &conferred,
            &resource_set_id,
        )
        .await?;
        resources
    } else {
        let rows = load_resources(&mut transaction, std::slice::from_ref(&resource_set_id)).await?;
        selectors_for(&rows, &resource_set_id)
    };

    audit(
        &mut transaction,
        &context,
        &tenant_id,
        "tenant_resource_set.updated",
        &resource_set_id,
    )
    .await?;
    transaction.commit().await?;

    Ok((
        no_store_headers(),
        Json(ResourceSetSummary {
            id: resource_set_id,
            name,
            description,
            built_in: false,
            revision,
            resources,
        }),
    ))
}

#[utoipa::path(delete, path = "/tenants/{tenant_id}/resource-sets/{resource_set_id}", operation_id = "tenant_resource_sets_delete_resource_set", params(("tenant_id" = String, Path), ("resource_set_id" = String, Path)), responses((status = 204, description = "Success"), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn delete_resource_set(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path((tenant_id, resource_set_id)): Path<(String, String)>,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_permission(
        &mut transaction,
        &context,
        &tenant_id,
        ConsolePermission::ResourceManage,
        AuthorityTarget::Tenant,
    )
    .await?;

    let built_in: Option<bool> =
        sqlx::query_scalar("SELECT built_in FROM resource_sets WHERE tenant_id=$1 AND id=$2")
            .bind(&tenant_id)
            .bind(&resource_set_id)
            .fetch_optional(&mut *transaction)
            .await?;
    let built_in = built_in.ok_or_else(|| KernelError::not_found("resource set"))?;
    if built_in {
        return Err(KernelError::conflict(
            "the built-in resource set cannot be deleted",
        ));
    }

    // Checked explicitly rather than left to `ON DELETE RESTRICT`, because a foreign key
    // violation surfaces as not-found — the wrong answer for a set the caller can plainly read.
    // Revoked mappings count too: their rows still reference the set, so the constraint would
    // refuse the delete either way, and reporting otherwise would be a lie the database corrects.
    let referencing: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM user_role_mappings WHERE resource_set_id=$1)
              + (SELECT count(*) FROM group_role_mappings WHERE resource_set_id=$1)",
    )
    .bind(&resource_set_id)
    .fetch_one(&mut *transaction)
    .await?;
    if referencing > 0 {
        return Err(KernelError::conflict(
            "the resource set is still used by a role mapping",
        ));
    }

    audit(
        &mut transaction,
        &context,
        &tenant_id,
        "tenant_resource_set.deleted",
        &resource_set_id,
    )
    .await?;
    sqlx::query("DELETE FROM resource_sets WHERE tenant_id=$1 AND id=$2")
        .bind(&tenant_id)
        .bind(&resource_set_id)
        .execute(&mut *transaction)
        .await
        .map_err(|error| {
            KernelError::from_write(error, "the resource set is still used by a role mapping")
        })?;

    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub(crate) struct ResolvedResourceSet {
    pub resource_set_id: String,
    /// The revision the resolution was computed at. A mapping submitted against a stale revision
    /// is rejected rather than silently applied to a set that has since changed.
    pub revision: i64,
    pub realm_ids: Vec<String>,
    pub client_ids: Vec<String>,
    pub group_ids: Vec<String>,
    /// Whether the set carries a kind-wide selector, and therefore covers resources created after
    /// this resolution. The console shows this because it is the difference between "these three
    /// Realms" and "every Realm this Tenant will ever have".
    pub widens_with_new_resources: bool,
}

#[utoipa::path(get, path = "/tenants/{tenant_id}/resource-sets/{resource_set_id}/resolution", operation_id = "tenant_resource_sets_resolution", params(("tenant_id" = String, Path), ("resource_set_id" = String, Path)), responses((status = 200, description = "Success", body = ResolvedResourceSet), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn resolution(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path((tenant_id, resource_set_id)): Path<(String, String)>,
) -> Result<(HeaderMap, Json<ResolvedResourceSet>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_permission(
        &mut connection,
        &context,
        &tenant_id,
        ConsolePermission::ResourceRead,
        AuthorityTarget::Tenant,
    )
    .await?;
    let resolved = resolve(&mut connection, &tenant_id, &resource_set_id).await?;
    Ok((no_store_headers(), Json(resolved)))
}

/// Resolves a set to the concrete resources it currently covers.
///
/// Shared with authorization so a permission check and a console preview cannot disagree about
/// what a set means. Realms are reached through `tenant_realm_mappings` rather than a column, so
/// a Realm the Tenant does not own cannot be resolved even if a stale row named it.
pub(crate) async fn resolve(
    executor: &mut sqlx::PgConnection,
    tenant_id: &str,
    resource_set_id: &str,
) -> Result<ResolvedResourceSet, KernelError> {
    let revision: Option<i64> =
        sqlx::query_scalar("SELECT revision FROM resource_sets WHERE tenant_id=$1 AND id=$2")
            .bind(tenant_id)
            .bind(resource_set_id)
            .fetch_optional(&mut *executor)
            .await?;
    let revision = revision.ok_or_else(|| KernelError::not_found("resource set"))?;

    let realm_ids: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT trm.realm_id
         FROM tenant_realm_mappings trm
         JOIN resource_set_resource_mappings m ON m.tenant_id = trm.tenant_id
         WHERE m.tenant_id=$1 AND m.resource_set_id=$2
           AND ((m.selector='all_of_kind' AND m.resource_kind IN ('tenant','realm'))
                OR (m.selector='exact' AND m.resource_kind='realm' AND m.realm_id=trm.realm_id))
         ORDER BY trm.realm_id",
    )
    .bind(tenant_id)
    .bind(resource_set_id)
    .fetch_all(&mut *executor)
    .await?;

    let client_ids: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT c.id
         FROM oauth_clients c
         JOIN tenant_realm_mappings trm ON trm.realm_id = c.realm_id
         JOIN resource_set_resource_mappings m ON m.tenant_id = trm.tenant_id
         WHERE m.tenant_id=$1 AND m.resource_set_id=$2
           AND ((m.selector='all_of_kind' AND m.resource_kind IN ('tenant','client'))
                OR (m.selector='exact' AND m.resource_kind='realm' AND m.realm_id=c.realm_id)
                OR (m.selector='exact' AND m.resource_kind='client' AND m.client_id=c.id))
         ORDER BY c.id",
    )
    .bind(tenant_id)
    .bind(resource_set_id)
    .fetch_all(&mut *executor)
    .await?;

    let group_ids: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT g.id
         FROM groups g
         JOIN resource_set_resource_mappings m ON m.tenant_id = g.tenant_id
         WHERE m.tenant_id=$1 AND m.resource_set_id=$2
           AND ((m.selector='all_of_kind' AND m.resource_kind IN ('tenant','group'))
                OR (m.selector='exact' AND m.resource_kind='group' AND m.group_id=g.id))
         ORDER BY g.id",
    )
    .bind(tenant_id)
    .bind(resource_set_id)
    .fetch_all(&mut *executor)
    .await?;

    let widens_with_new_resources: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM resource_set_resource_mappings
            WHERE tenant_id=$1 AND resource_set_id=$2 AND selector='all_of_kind'
         )",
    )
    .bind(tenant_id)
    .bind(resource_set_id)
    .fetch_one(&mut *executor)
    .await?;

    Ok(ResolvedResourceSet {
        resource_set_id: resource_set_id.to_owned(),
        revision,
        realm_ids,
        client_ids,
        group_ids,
        widens_with_new_resources,
    })
}

async fn audit(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    context: &ManagementRequestContext,
    tenant_id: &str,
    event_type: &str,
    resource_set_id: &str,
) -> Result<(), KernelError> {
    plane_audit::append(
        transaction,
        AuditActor::management(context, Some(tenant_id)),
        AuditEvent::new(
            event_type,
            AuditTarget::new("resource_set", resource_set_id),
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

    fn sets_app(pool: PgPool, communication: Arc<TestCommunication>) -> Router {
        let state = AppState::from_config(pool, SecurityConfig::for_tests("test"))
            .with_communication(communication);
        public_router()
            .merge(
                router()
                    .merge(crate::tenant_realms::router())
                    .merge(crate::tenant_groups::router())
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

    async fn create_realm(app: &Router, session: &str, tenant: &str, slug: &str) -> String {
        let response = authenticated(
            app,
            Method::POST,
            &format!("/tenants/{tenant}/realms"),
            session,
            Some(json!({
                "slug": slug,
                "name": slug
            })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let realm: Value = decode(response).await;
        realm["id"].as_str().unwrap().to_owned()
    }

    async fn create_set(
        app: &Router,
        session: &str,
        tenant: &str,
        name: &str,
        resources: Value,
    ) -> Response<Body> {
        authenticated(
            app,
            Method::POST,
            &format!("/tenants/{tenant}/resource-sets"),
            session,
            Some(json!({ "name": name, "resources": resources })),
        )
        .await
    }

    async fn resolve(app: &Router, session: &str, tenant: &str, set: &str) -> Value {
        decode(
            authenticated(
                app,
                Method::GET,
                &format!("/tenants/{tenant}/resource-sets/{set}/resolution"),
                session,
                None,
            )
            .await,
        )
        .await
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn an_exact_set_names_resources_and_a_kind_wide_set_covers_later_ones(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = sets_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let first = create_realm(&app, &session, &tenant, "production").await;

        let exact: Value = decode(
            create_set(
                &app,
                &session,
                &tenant,
                "Production only",
                json!([{ "kind": "realm", "selector": "exact", "realm_id": first }]),
            )
            .await,
        )
        .await;
        let wide: Value = decode(
            create_set(
                &app,
                &session,
                &tenant,
                "Every realm",
                json!([{ "kind": "realm", "selector": "all_of_kind" }]),
            )
            .await,
        )
        .await;
        let exact_id = exact["id"].as_str().unwrap();
        let wide_id = wide["id"].as_str().unwrap();

        let resolved = resolve(&app, &session, &tenant, exact_id).await;
        assert_eq!(resolved["realm_ids"], json!([first]));
        assert_eq!(resolved["widens_with_new_resources"], false);

        let resolved = resolve(&app, &session, &tenant, wide_id).await;
        assert_eq!(resolved["realm_ids"], json!([first]));
        assert_eq!(resolved["widens_with_new_resources"], true);

        // Creating a Realm widens the kind-wide set and leaves the exact one alone. This is the
        // whole difference between the two selectors.
        let second = create_realm(&app, &session, &tenant, "staging").await;
        let resolved = resolve(&app, &session, &tenant, exact_id).await;
        assert_eq!(resolved["realm_ids"], json!([first]));
        let resolved = resolve(&app, &session, &tenant, wide_id).await;
        let mut expected = vec![first, second];
        expected.sort();
        assert_eq!(resolved["realm_ids"], json!(expected));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_set_cannot_name_another_tenants_resource(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = sets_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let (other_session, other_tenant) = owner(&app, &communication, "other@example.test").await;
        let foreign_realm = create_realm(&app, &other_session, &other_tenant, "theirs").await;

        let response = create_set(
            &app,
            &session,
            &tenant,
            "Someone else's realm",
            json!([{ "kind": "realm", "selector": "exact", "realm_id": foreign_realm }]),
        )
        .await;
        // The composite foreign key rejects it, and a foreign key violation reports not-found:
        // the right answer here, since the caller must not learn that the Realm exists at all.
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        // The rejection is structural, so no partial set survives it.
        let sets: i64 = sqlx::query_scalar("SELECT count(*) FROM resource_sets WHERE tenant_id=$1")
            .bind(&tenant)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(sets, 1, "only the built-in Entire tenant set exists");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_selector_carrying_the_wrong_identifiers_is_rejected_by_field(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = sets_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let realm = create_realm(&app, &session, &tenant, "production").await;

        // A kind-wide selector that also names a Realm: the stale identifier a later query could
        // wrongly honour.
        let response = create_set(
            &app,
            &session,
            &tenant,
            "Confused",
            json!([{ "kind": "realm", "selector": "all_of_kind", "realm_id": realm }]),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        // An exact Client selector missing its Realm.
        let response = create_set(
            &app,
            &session,
            &tenant,
            "Also confused",
            json!([{ "kind": "client", "selector": "exact", "client_id": "cli_x" }]),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn resolution_reports_the_revision_and_a_stale_update_is_refused(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = sets_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let realm = create_realm(&app, &session, &tenant, "production").await;
        let set: Value = decode(
            create_set(
                &app,
                &session,
                &tenant,
                "Production only",
                json!([{ "kind": "realm", "selector": "exact", "realm_id": realm }]),
            )
            .await,
        )
        .await;
        let set_id = set["id"].as_str().unwrap();

        let resolved = resolve(&app, &session, &tenant, set_id).await;
        assert_eq!(resolved["revision"], 1);

        let updated: Value = decode(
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
            .await,
        )
        .await;
        assert_eq!(updated["revision"], 2);

        // A caller holding the revision they resolved at cannot apply a change on top of one they
        // never saw.
        let stale = authenticated(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/resource-sets/{set_id}"),
            &session,
            Some(json!({ "expected_revision": 1, "name": "Renamed" })),
        )
        .await;
        assert_eq!(stale.status(), StatusCode::CONFLICT);

        let resolved = resolve(&app, &session, &tenant, set_id).await;
        assert_eq!(resolved["revision"], 2);
        assert_eq!(resolved["widens_with_new_resources"], true);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn the_built_in_set_cannot_be_edited_or_deleted(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = sets_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;

        let listed: Value = decode(
            authenticated(
                &app,
                Method::GET,
                &format!("/tenants/{tenant}/resource-sets"),
                &session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert_eq!(listed[0]["built_in"], true);
        let built_in = listed[0]["id"].as_str().unwrap();

        let edited = authenticated(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/resource-sets/{built_in}"),
            &session,
            Some(json!({ "expected_revision": 1, "name": "Mine now" })),
        )
        .await;
        assert_eq!(edited.status(), StatusCode::CONFLICT);

        let deleted = authenticated(
            &app,
            Method::DELETE,
            &format!("/tenants/{tenant}/resource-sets/{built_in}"),
            &session,
            None,
        )
        .await;
        assert_eq!(deleted.status(), StatusCode::CONFLICT);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_set_still_targeted_by_a_role_mapping_cannot_be_deleted(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = sets_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let realm = create_realm(&app, &session, &tenant, "production").await;
        let set: Value = decode(
            create_set(
                &app,
                &session,
                &tenant,
                "Production only",
                json!([{ "kind": "realm", "selector": "exact", "realm_id": realm }]),
            )
            .await,
        )
        .await;
        let set_id = set["id"].as_str().unwrap();

        // An unused set deletes cleanly.
        let owner_id: String = sqlx::query_scalar(
            "SELECT user_id FROM user_identifiers WHERE normalized_value='owner@example.test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO user_role_mappings(
                id, user_id, role_id, tenant_id, resource_set_id
             ) VALUES('urm_test_mapping', $1, 'rol_builtin_auditor', $2, $3)",
        )
        .bind(&owner_id)
        .bind(&tenant)
        .bind(set_id)
        .execute(&pool)
        .await
        .unwrap();

        let deleted = authenticated(
            &app,
            Method::DELETE,
            &format!("/tenants/{tenant}/resource-sets/{set_id}"),
            &session,
            None,
        )
        .await;
        assert_eq!(deleted.status(), StatusCode::CONFLICT);

        let survives: i64 = sqlx::query_scalar("SELECT count(*) FROM resource_sets WHERE id=$1")
            .bind(set_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(survives, 1);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_kind_wide_tenant_selector_covers_realms_clients_and_groups(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = sets_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let realm = create_realm(&app, &session, &tenant, "production").await;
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

        let set: Value = decode(
            create_set(
                &app,
                &session,
                &tenant,
                "Everything",
                json!([{ "kind": "tenant", "selector": "all_of_kind" }]),
            )
            .await,
        )
        .await;
        let resolved = resolve(&app, &session, &tenant, set["id"].as_str().unwrap()).await;
        assert_eq!(resolved["realm_ids"], json!([realm]));
        assert_eq!(resolved["group_ids"], json!([group["id"]]));
        assert_eq!(resolved["widens_with_new_resources"], true);
    }
}
