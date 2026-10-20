//! Tenant-owned Realms.
//!
//! Ownership lives in `tenant_realm_mappings`, not in a column on `realms`, because Tenant
//! ownership belongs to the optional managed control plane: a standalone deployment's Realm has
//! no row here at all and its schema must not require Tenant concepts.
//!
//! Ownership is immutable. There is no transfer endpoint and no update path — `UNIQUE (realm_id)`
//! gives a managed Realm exactly one owner for its lifetime, so a Realm cannot be moved between
//! Tenants by editing a row.
//!
//! This module is not yet routed: `unified_identity` and `control` remain authoritative until the
//! cutover at section 12.2.
#![allow(dead_code)]

use crate::directory::DirectoryQuery;

use crate::contracts::permissions::ConsolePermission;
use crate::contracts::realm::RealmSecurityConfig;
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use chrono::{DateTime, Utc};

use crate::{
    AppState,
    context::ManagementRequestContext,
    domain::{new_id, validate_name, validate_security_config, validate_slug},
    error::KernelError,
    management_authorization::{AuthorityTarget, require_permission},
    management_identity::no_store_headers,
    plane_audit::{self, AuditActor, AuditEvent, AuditTarget},
};

/// Bounds the Realm listing. A Tenant with more Realms than this pages through them.
const MAX_REALMS: i64 = 200;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/tenants/{tenant_id}/realms/directory",
            get(realm_directory),
        )
        .route(
            "/tenants/{tenant_id}/realms",
            get(list_realms).post(create_realm),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}",
            get(read_realm).patch(update_realm),
        )
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[derive(utoipa::ToSchema)]
struct CreateTenantRealmRequest {
    slug: String,
    name: String,
    #[serde(default)]
    security: RealmSecurityConfig,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct TenantRealm {
    id: String,
    tenant_id: String,
    mapping_id: String,
    slug: String,
    name: String,
    issuer: String,
    status: String,
    config_revision: i64,
    created_at: String,
}

#[derive(sqlx::FromRow)]
struct RealmRow {
    id: String,
    mapping_id: String,
    slug: String,
    name: String,
    issuer: String,
    status: String,
    config_revision: i64,
    created_at: DateTime<Utc>,
}

#[utoipa::path(
    post, path = "/tenants/{tenant_id}/realms", operation_id = "tenant_realms_create_realm", tag = "tenant_realms",
    params(("tenant_id" = String, Path)), request_body = CreateTenantRealmRequest,
    responses(
        (status = 201, description = "Success", body = TenantRealm),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Management session required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Revision or uniqueness conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse)
    ), security(("managementSession" = []))
)]
async fn create_realm(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
    Json(input): Json<CreateTenantRealmRequest>,
) -> Result<(StatusCode, HeaderMap, Json<TenantRealm>), KernelError> {
    validate_slug(&input.slug)?;
    let name = validate_name(&input.name)?;
    let issuer = state.security().realm_issuer(&input.slug);
    validate_security_config(&input.security)?;

    let mut transaction = state.db().begin().await?;
    require_permission(
        &mut transaction,
        &context,
        &tenant_id,
        ConsolePermission::RealmManage,
        AuthorityTarget::Tenant,
    )
    .await?;

    let realm_id = new_id("rlm");
    // `realms.workspace_id` is deliberately not written. It is a compatibility column from the
    // Workspace model that the cleanup migration drops at 12.6, and a Tenant created in the new
    // model has no Workspace to name. Nothing routes here before the cutover at 12.2, so no
    // production Realm is created through this path while legacy readers still exist.
    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO realms(id, slug, name, issuer, security_config)
         VALUES($1, $2, $3, $4, $5)
         RETURNING created_at",
    )
    .bind(&realm_id)
    .bind(&input.slug)
    .bind(&name)
    .bind(&issuer)
    .bind(serde_json::to_value(&input.security).map_err(|_| KernelError::Internal)?)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "realm slug or issuer already exists"))?;

    // The ownership record. `UNIQUE (realm_id)` is what makes ownership exclusive and permanent:
    // a second Tenant claiming this Realm fails here rather than silently sharing it.
    let mapping_id = new_id("trm");
    sqlx::query(
        "INSERT INTO tenant_realm_mappings(id, tenant_id, realm_id, created_by_user_id)
         VALUES($1, $2, $3, $4)",
    )
    .bind(&mapping_id)
    .bind(&tenant_id)
    .bind(&realm_id)
    .bind(&context.user_id)
    .execute(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "realm is already owned by a tenant"))?;

    audit(
        &mut transaction,
        &context,
        &tenant_id,
        &realm_id,
        "tenant_realm.created",
    )
    .await?;
    transaction.commit().await?;

    Ok((
        StatusCode::CREATED,
        no_store_headers(),
        Json(TenantRealm {
            id: realm_id,
            tenant_id,
            mapping_id,
            slug: input.slug,
            name,
            issuer,
            status: "active".to_owned(),
            config_revision: 1,
            created_at: created_at.to_rfc3339(),
        }),
    ))
}

/// Lists the Realms this Tenant owns.
///
/// Joined through `tenant_realm_mappings` rather than filtered on a column, so a Realm with no
/// mapping — a standalone deployment's Realm, or one owned by another Tenant — cannot appear.
#[utoipa::path(
    get, path = "/tenants/{tenant_id}/realms", operation_id = "tenant_realms_list_realms", tag = "tenant_realms",
    params(("tenant_id" = String, Path)),
    responses(
        (status = 200, description = "Success", body = Vec<TenantRealm>),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Management session required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Revision or uniqueness conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse)
    ), security(("managementSession" = []))
)]
async fn list_realms(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
) -> Result<(HeaderMap, Json<Vec<TenantRealm>>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_permission(
        &mut connection,
        &context,
        &tenant_id,
        ConsolePermission::RealmRead,
        AuthorityTarget::Tenant,
    )
    .await?;

    let rows: Vec<RealmRow> = sqlx::query_as(
        "SELECT r.id, trm.id AS mapping_id, r.slug, r.name, r.issuer, r.status,
                r.config_revision, r.created_at
         FROM tenant_realm_mappings trm
         JOIN realms r ON r.id = trm.realm_id
         WHERE trm.tenant_id=$1
         ORDER BY r.name, r.id
         LIMIT $2",
    )
    .bind(&tenant_id)
    .bind(MAX_REALMS)
    .fetch_all(&mut *connection)
    .await?;

    Ok((
        no_store_headers(),
        Json(
            rows.into_iter()
                .map(|row| into_model(row, &tenant_id))
                .collect(),
        ),
    ))
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct RealmDirectory {
    items: Vec<TenantRealm>,
    next_cursor: Option<String>,
}
#[utoipa::path(get, path = "/tenants/{tenant_id}/realms/directory", operation_id = "tenant_realm_directory", tag = "tenant_realms",
 params(("tenant_id" = String, Path), DirectoryQuery), responses((status = 200, description = "Tenant-scoped Realm directory", body = RealmDirectory), (status = 400, description = "Invalid query", body = crate::contracts::errors::ControlErrorResponse), (status = 401, description = "Session required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Tenant unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn realm_directory(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
    Query(query): Query<DirectoryQuery>,
) -> Result<(HeaderMap, Json<RealmDirectory>), KernelError> {
    let mut tx = state.db().begin().await?;
    require_permission(
        &mut tx,
        &context,
        &tenant_id,
        ConsolePermission::RealmRead,
        AuthorityTarget::Tenant,
    )
    .await?;
    let page = query.validate("tenant-realms", &tenant_id, &["active", "disabled"])?;
    let mut sql = sqlx::QueryBuilder::new(
        "SELECT id,mapping_id,slug,name,issuer,status,config_revision,created_at FROM (SELECT r.id,trm.id AS mapping_id,r.slug,r.name,r.issuer,r.status,r.config_revision,r.created_at FROM tenant_realm_mappings trm JOIN realms r ON r.id=trm.realm_id WHERE trm.tenant_id=",
    );
    sql.push_bind(&tenant_id).push(") directory WHERE true");
    page.append(&mut sql);
    let mut rows = sql.build_query_as::<RealmRow>().fetch_all(&mut *tx).await?;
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
        Json(RealmDirectory {
            items: rows
                .into_iter()
                .map(|row| into_model(row, &tenant_id))
                .collect(),
            next_cursor,
        }),
    ))
}

#[utoipa::path(
    get, path = "/tenants/{tenant_id}/realms/{realm_id}", operation_id = "tenant_realms_read_realm", tag = "tenant_realms",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path)),
    responses(
        (status = 200, description = "Success", body = TenantRealm),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Management session required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Revision or uniqueness conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse)
    ), security(("managementSession" = []))
)]
async fn read_realm(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path((tenant_id, realm_id)): Path<(String, String)>,
) -> Result<(HeaderMap, Json<TenantRealm>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_permission(
        &mut connection,
        &context,
        &tenant_id,
        ConsolePermission::RealmRead,
        AuthorityTarget::Realm(&realm_id),
    )
    .await?;

    // The mapping is part of the lookup, so addressing another Tenant's Realm is answered exactly
    // as a nonexistent one: the Realm is not found *for this Tenant*, and nothing distinguishes
    // the two cases.
    let row: Option<RealmRow> = sqlx::query_as(
        "SELECT r.id, trm.id AS mapping_id, r.slug, r.name, r.issuer, r.status,
                r.config_revision, r.created_at
         FROM tenant_realm_mappings trm
         JOIN realms r ON r.id = trm.realm_id
         WHERE trm.tenant_id=$1 AND trm.realm_id=$2",
    )
    .bind(&tenant_id)
    .bind(&realm_id)
    .fetch_optional(&mut *connection)
    .await?;

    let row = row.ok_or_else(|| KernelError::not_found("realm"))?;
    Ok((no_store_headers(), Json(into_model(row, &tenant_id))))
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[derive(utoipa::ToSchema)]
struct UpdateTenantRealmRequest {
    expected_config_revision: i64,
    name: Option<String>,
    status: Option<String>,
}

/// Renames a Realm or changes its lifecycle.
///
/// Disabling a Realm revokes every session inside it in the same transaction. Session resolution
/// also refuses a disabled Realm independently, so the sweep is an optimisation of a rule that
/// holds either way rather than the only thing enforcing it.
#[utoipa::path(
    patch, path = "/tenants/{tenant_id}/realms/{realm_id}", operation_id = "tenant_realms_update_realm", tag = "tenant_realms",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path)), request_body = UpdateTenantRealmRequest,
    responses(
        (status = 200, description = "Success", body = TenantRealm),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Management session required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Revision or uniqueness conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse)
    ), security(("managementSession" = []))
)]
async fn update_realm(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path((tenant_id, realm_id)): Path<(String, String)>,
    Json(input): Json<UpdateTenantRealmRequest>,
) -> Result<(HeaderMap, Json<TenantRealm>), KernelError> {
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
        ConsolePermission::RealmManage,
        AuthorityTarget::Realm(&realm_id),
    )
    .await?;

    // Ownership is part of the lookup, so a Realm this Tenant does not own is not found rather
    // than refused.
    let current: Option<(String, String, String, i64)> = sqlx::query_as(
        "SELECT r.name, r.slug, r.status, r.config_revision
         FROM tenant_realm_mappings trm
         JOIN realms r ON r.id = trm.realm_id
         WHERE trm.tenant_id=$1 AND trm.realm_id=$2
         FOR UPDATE OF r",
    )
    .bind(&tenant_id)
    .bind(&realm_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let (current_name, slug, current_status, config_revision) =
        current.ok_or_else(|| KernelError::not_found("realm"))?;

    if config_revision != input.expected_config_revision {
        return Err(KernelError::revision_conflict(
            "the realm changed since it was read",
            config_revision,
        ));
    }

    let name = name.unwrap_or(current_name);
    let status = input.status.unwrap_or(current_status);
    let issuer = state.security().realm_issuer(&slug);

    sqlx::query(
        "UPDATE realms SET name=$2, status=$3, issuer=$4, config_revision=config_revision+1, updated_at=NOW()
         WHERE id=$1",
    )
    .bind(&realm_id)
    .bind(&name)
    .bind(&status)
    .bind(&issuer)
    .execute(&mut *transaction)
    .await?;

    if status == "disabled" {
        sqlx::query(
            "UPDATE realm_user_sessions
             SET revoked_at=NOW(), revocation_reason='lifecycle_change'
             WHERE realm_id=$1 AND revoked_at IS NULL",
        )
        .bind(&realm_id)
        .execute(&mut *transaction)
        .await?;
    }

    audit(
        &mut transaction,
        &context,
        &tenant_id,
        &realm_id,
        "tenant_realm.updated",
    )
    .await?;

    let row: RealmRow = sqlx::query_as(
        "SELECT r.id, trm.id AS mapping_id, r.slug, r.name, r.issuer, r.status,
                r.config_revision, r.created_at
         FROM tenant_realm_mappings trm
         JOIN realms r ON r.id = trm.realm_id
         WHERE trm.tenant_id=$1 AND trm.realm_id=$2",
    )
    .bind(&tenant_id)
    .bind(&realm_id)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok((no_store_headers(), Json(into_model(row, &tenant_id))))
}

fn into_model(row: RealmRow, tenant_id: &str) -> TenantRealm {
    TenantRealm {
        id: row.id,
        tenant_id: tenant_id.to_owned(),
        mapping_id: row.mapping_id,
        slug: row.slug,
        name: row.name,
        issuer: row.issuer,
        status: row.status,
        config_revision: row.config_revision,
        created_at: row.created_at.to_rfc3339(),
    }
}

async fn audit(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    context: &ManagementRequestContext,
    tenant_id: &str,
    realm_id: &str,
    event_type: &str,
) -> Result<(), KernelError> {
    // A management actor acting on a Realm: the Realm is the *target*, never the actor. The
    // CHECK on `plane_audit_events` makes the hybrid shape unrecordable.
    plane_audit::append(
        transaction,
        AuditActor::management(context, Some(tenant_id)),
        AuditEvent::new(
            event_type,
            AuditTarget::new("realm", realm_id).in_realm(realm_id),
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

    fn realms_app(pool: PgPool, communication: Arc<TestCommunication>) -> Router {
        let state = AppState::from_config(pool, SecurityConfig::for_tests("test"))
            .with_communication(communication);
        public_router()
            .merge(
                router()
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

    async fn create_realm(app: &Router, session: &str, tenant: &str, slug: &str) -> Response<Body> {
        authenticated(
            app,
            Method::POST,
            &format!("/tenants/{tenant}/realms"),
            session,
            Some(json!({
                "slug": slug,
                "name": slug
            })),
        )
        .await
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_realm_is_created_owned_and_listed_through_its_tenant_mapping(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realms_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;

        let response = create_realm(&app, &session, &tenant, "production").await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let realm: Value = decode(response).await;
        let realm_id = realm["id"].as_str().unwrap();
        assert_eq!(realm["tenant_id"], tenant);
        assert_eq!(realm["issuer"], "http://localhost:3001/realms/production");

        // Ownership is a mapping row, not a column on the Realm.
        let owner_tenant: String =
            sqlx::query_scalar("SELECT tenant_id FROM tenant_realm_mappings WHERE realm_id=$1")
                .bind(realm_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(owner_tenant, tenant);

        let listed: Value = decode(
            authenticated(
                &app,
                Method::GET,
                &format!("/tenants/{tenant}/realms"),
                &session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert_eq!(listed[0]["id"], realm_id);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn ownership_is_exclusive_and_has_no_transfer_path(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realms_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let (_, other_tenant) = owner(&app, &communication, "other@example.test").await;

        let realm: Value = decode(create_realm(&app, &session, &tenant, "production").await).await;
        let realm_id = realm["id"].as_str().unwrap();

        // No route can move a Realm between Tenants, and the database refuses a second owner.
        let second_claim = sqlx::query(
            "INSERT INTO tenant_realm_mappings(id, tenant_id, realm_id) VALUES($1, $2, $3)",
        )
        .bind("trm_second_claim")
        .bind(&other_tenant)
        .bind(realm_id)
        .execute(&pool)
        .await;
        assert!(
            second_claim.is_err(),
            "UNIQUE (realm_id) must give a managed Realm exactly one owner"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_foreign_tenants_realm_is_not_disclosed(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realms_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let (other_session, other_tenant) = owner(&app, &communication, "other@example.test").await;

        let realm: Value = decode(create_realm(&app, &session, &tenant, "production").await).await;
        let realm_id = realm["id"].as_str().unwrap();

        // Addressed through the other Tenant, which the caller does own: the Realm exists, but
        // not for that Tenant, and the answer is identical to a nonexistent identifier.
        let foreign = authenticated(
            &app,
            Method::GET,
            &format!("/tenants/{other_tenant}/realms/{realm_id}"),
            &other_session,
            None,
        )
        .await;
        assert_eq!(foreign.status(), StatusCode::NOT_FOUND);
        let unknown = authenticated(
            &app,
            Method::GET,
            &format!("/tenants/{other_tenant}/realms/rlm_does_not_exist"),
            &other_session,
            None,
        )
        .await;
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

        // Addressed through the owning Tenant by someone with no authority over it.
        let outsider = authenticated(
            &app,
            Method::GET,
            &format!("/tenants/{tenant}/realms/{realm_id}"),
            &other_session,
            None,
        )
        .await;
        assert_eq!(outsider.status(), StatusCode::NOT_FOUND);

        // The other Tenant's listing stays empty rather than leaking a count.
        let listed: Value = decode(
            authenticated(
                &app,
                Method::GET,
                &format!("/tenants/{other_tenant}/realms"),
                &other_session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(listed.as_array().unwrap().len(), 0);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_rejected_realm_leaves_no_partial_ownership(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realms_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "owner@example.test").await;
        create_realm(&app, &session, &tenant, "production").await;

        // A duplicate slug fails after the Realm insert is attempted; the mapping must not
        // survive on its own, and no audit event may describe a Realm that does not exist.
        let duplicate = create_realm(&app, &session, &tenant, "production").await;
        assert_eq!(duplicate.status(), StatusCode::CONFLICT);

        let realms: i64 = sqlx::query_scalar("SELECT count(*) FROM realms WHERE slug='production'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(realms, 1);
        let mappings: i64 =
            sqlx::query_scalar("SELECT count(*) FROM tenant_realm_mappings WHERE tenant_id=$1")
                .bind(&tenant)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(mappings, 1);
        let events: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM plane_audit_events WHERE event_type='tenant_realm.created'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(events, 1);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_member_cannot_create_a_realm(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realms_app(pool.clone(), communication.clone());
        let (owner_session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let (member_session, _) = owner(&app, &communication, "member@example.test").await;
        authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/invitations"),
            &owner_session,
            Some(json!({ "email": "member@example.test", "membership_role": "member" })),
        )
        .await;

        let response = create_realm(&app, &member_session, &tenant, "production").await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let realms: i64 = sqlx::query_scalar("SELECT count(*) FROM realms WHERE slug='production'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(realms, 0);
    }
    #[sqlx::test(migrations = "./migrations")]
    async fn realm_directory_pages_with_tenant_boundaries_and_filters(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realms_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "paged-realms@example.test").await;
        let (other, other_tenant) = owner(&app, &communication, "other-realms@example.test").await;
        for index in 0..30 {
            assert_eq!(
                create_realm(&app, &session, &tenant, &format!("paged-{index:02}"))
                    .await
                    .status(),
                StatusCode::CREATED
            );
        }
        let base = format!("/tenants/{tenant}/realms/directory");
        let first: Value =
            decode(authenticated(&app, Method::GET, &base, &session, None).await).await;
        assert_eq!(first["items"].as_array().unwrap().len(), 25);
        let cursor = first["next_cursor"].as_str().unwrap();
        let second: Value = decode(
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
        assert_eq!(second["items"].as_array().unwrap().len(), 5);
        assert!(second["next_cursor"].is_null());
        assert_eq!(
            authenticated(&app, Method::GET, &base, &other, None)
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            authenticated(
                &app,
                Method::GET,
                &format!("/tenants/{other_tenant}/realms/directory?cursor={cursor}"),
                &other,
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
        assert_eq!(
            authenticated(
                &app,
                Method::GET,
                &format!("{base}?q=changed&cursor={cursor}"),
                &session,
                None
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
    }
}
