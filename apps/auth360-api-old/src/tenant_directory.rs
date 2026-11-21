//! Tenant directory: which Tenants a management User belongs to, which one a session is acting
//! in, and the lifecycle of the mappings that connect them.
//!
//! A management User is global; a Tenant User mapping is what gives them authority inside one
//! Tenant. The two facts this module exists to keep true:
//!
//!   * A session acts in exactly one Tenant at a time, and only one it is actively mapped to.
//!   * Revoking a mapping withdraws that Tenant's authority and nothing else — the User keeps
//!     their identity, their credential, their sessions, and every other Tenant they belong to.
//!
//! This module is not yet routed: `unified_identity` remains authoritative until the cutover at
//! section 12.2.
#![allow(dead_code)]

use crate::directory::DirectoryQuery;

use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::HeaderMap,
    routing::{get, post},
};

use crate::contracts::permissions::ConsolePermission;

use crate::{
    AppState,
    context::ManagementRequestContext,
    error::KernelError,
    management_authorization::{AuthorityTarget, require_permission},
    management_identity::no_store_headers,
    plane_audit::{self, AuditActor, AuditEvent, AuditTarget},
};

/// A management User belonging to more Tenants than this is not a case the console pages through;
/// the bound exists so one response cannot grow without limit.
const MAX_TENANTS: i64 = 100;

/// The Tenant context response never enumerates more than this many Realms. The Realm list proper
/// is its own paged view.
const MAX_CONTEXT_REALMS: i64 = 50;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/tenants", get(list_tenants))
        .route("/tenants/directory", get(tenant_directory))
        .route("/tenants/{tenant_id}/select", post(select_tenant))
        .route("/tenants/{tenant_id}/context", get(tenant_context))
        .route("/tenants/{tenant_id}/users", get(list_tenant_users))
        .route("/tenants/{tenant_id}/users/directory", get(user_directory))
        .route(
            "/tenants/{tenant_id}/users/{user_id}",
            get(read_tenant_user),
        )
        .route(
            "/tenants/{tenant_id}/users/{user_id}/revoke",
            post(revoke_tenant_user),
        )
}

/// Requires the acting User to have any active mapping to the named Tenant.
async fn require_tenant_member(
    executor: &mut sqlx::PgConnection,
    context: &ManagementRequestContext,
    tenant_id: &str,
) -> Result<String, KernelError> {
    let mapping: Option<String> = sqlx::query_scalar(
        "SELECT id FROM tenant_user_mappings
         WHERE tenant_id=$1 AND user_id=$2 AND status='active'",
    )
    .bind(tenant_id)
    .bind(&context.user_id)
    .fetch_optional(&mut *executor)
    .await?;

    mapping.ok_or_else(|| KernelError::not_found("tenant"))
}

// ---------------------------------------------------------------------------
// List
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct TenantMembership {
    mapping_id: String,
    tenant_id: String,
    name: String,
    slug: String,
    membership_role: String,
    selected: bool,
}

#[derive(sqlx::FromRow)]
struct MembershipRow {
    mapping_id: String,
    tenant_id: String,
    name: String,
    slug: String,
    membership_role: String,
}

/// Lists the Tenants the acting User is actively mapped to.
///
/// Scoped to the caller's own mappings, never to the deployment's Tenants: this is the console's
/// Tenant switcher, and it must not become a way to enumerate other customers.
#[utoipa::path(
    get, path = "/tenants", operation_id = "list_tenants", tag = "Tenant Directory",

    responses(
        (status = 200, description = "Success", body = Vec<TenantMembership>),
        (status = 401, description = "Management session required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 403, description = "Permission denied", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Tenant unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse)
    ),
    security(("managementSession" = []))
)]
async fn list_tenants(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
) -> Result<(HeaderMap, Json<Vec<TenantMembership>>), KernelError> {
    let rows: Vec<MembershipRow> = sqlx::query_as(
        "SELECT tum.id AS mapping_id, t.id AS tenant_id, t.name, t.slug, tum.membership_role
         FROM tenant_user_mappings tum
         JOIN tenants t ON t.id = tum.tenant_id
         WHERE tum.user_id=$1 AND tum.status='active' AND t.status='active'
         ORDER BY t.name, t.id
         LIMIT $2",
    )
    .bind(&context.user_id)
    .bind(MAX_TENANTS)
    .fetch_all(state.db())
    .await?;

    let memberships = rows
        .into_iter()
        .map(|row| TenantMembership {
            selected: context.selected_tenant_id.as_deref() == Some(row.tenant_id.as_str()),
            mapping_id: row.mapping_id,
            tenant_id: row.tenant_id,
            name: row.name,
            slug: row.slug,
            membership_role: row.membership_role,
        })
        .collect();

    Ok((no_store_headers(), Json(memberships)))
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct TenantDirectory {
    items: Vec<TenantMembership>,
    next_cursor: Option<String>,
}
#[utoipa::path(get, path = "/tenants/directory", operation_id = "tenant_directory", tag = "Tenant Directory",
 params(DirectoryQuery), responses((status = 200, description = "Current user's active Tenant memberships", body = TenantDirectory), (status = 400, description = "Invalid directory query", body = crate::contracts::errors::ControlErrorResponse), (status = 401, description = "Session required", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn tenant_directory(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Query(query): Query<DirectoryQuery>,
) -> Result<(HeaderMap, Json<TenantDirectory>), KernelError> {
    let page = query.validate("tenants", &context.user_id, &[])?;
    let mut sql = sqlx::QueryBuilder::new(
        "SELECT tum.id AS mapping_id,t.id AS tenant_id,t.name,t.slug,tum.membership_role FROM tenant_user_mappings tum JOIN tenants t ON t.id=tum.tenant_id WHERE tum.status='active' AND t.status='active' AND tum.user_id=",
    );
    sql.push_bind(&context.user_id);
    page.append_columns(&mut sql, "t.name", "t.id");
    let mut rows = sql
        .build_query_as::<MembershipRow>()
        .fetch_all(state.db())
        .await?;
    let more = rows.len() > page.limit;
    rows.truncate(page.limit);
    let next_cursor = if more {
        rows.last()
            .map(|row| page.cursor(&row.name, &row.tenant_id))
            .transpose()?
    } else {
        None
    };
    let items = rows
        .into_iter()
        .map(|row| TenantMembership {
            selected: context.selected_tenant_id.as_deref() == Some(row.tenant_id.as_str()),
            mapping_id: row.mapping_id,
            tenant_id: row.tenant_id,
            name: row.name,
            slug: row.slug,
            membership_role: row.membership_role,
        })
        .collect();
    Ok((
        no_store_headers(),
        Json(TenantDirectory { items, next_cursor }),
    ))
}

// ---------------------------------------------------------------------------
// Members
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Serialize, utoipa::ToSchema, sqlx::FromRow)]
struct TenantUserSummary {
    mapping_id: String,
    user_id: String,
    display_name: String,
    email: Option<String>,
    membership_role: String,
    status: String,
    joined_at: chrono::DateTime<chrono::Utc>,
}

#[derive(sqlx::FromRow)]
struct TenantUserRow {
    mapping_id: String,
    user_id: String,
    display_name: String,
    email: Option<String>,
    membership_role: String,
    status: String,
    joined_at: chrono::DateTime<chrono::Utc>,
}

/// Lists the management Users mapped to one Tenant.
///
/// This is the console's directory of a Tenant's own members — distinct from `list_tenants`,
/// which lists the *caller's* Tenants. `tenant_user_mappings.display_name` is denormalised at
/// mapping time, so this never joins the global `users` table the caller may have no authority to
/// read; the primary email comes from the same identifier row management authentication resolves.
#[utoipa::path(get, path = "/tenants/{tenant_id}/users", operation_id = "tenant_directory_list_tenant_users", params(("tenant_id" = String, Path)), responses((status = 200, description = "Success", body = Vec<TenantUserSummary>), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn list_tenant_users(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
) -> Result<(HeaderMap, Json<Vec<TenantUserSummary>>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_permission(
        &mut connection,
        &context,
        &tenant_id,
        ConsolePermission::UserRead,
        AuthorityTarget::Tenant,
    )
    .await?;

    let rows: Vec<TenantUserRow> = sqlx::query_as(
        "SELECT tum.id AS mapping_id, tum.user_id, tum.display_name,
                ui.value AS email, tum.membership_role, tum.status, tum.created_at AS joined_at
         FROM tenant_user_mappings tum
         LEFT JOIN user_identifiers ui ON ui.user_id = tum.user_id AND ui.is_primary
         WHERE tum.tenant_id=$1 AND tum.status='active'
         ORDER BY tum.display_name, tum.id
         LIMIT $2",
    )
    .bind(&tenant_id)
    .bind(MAX_TENANTS)
    .fetch_all(&mut *connection)
    .await?;

    let members = rows
        .into_iter()
        .map(|row| TenantUserSummary {
            mapping_id: row.mapping_id,
            user_id: row.user_id,
            display_name: row.display_name,
            email: row.email,
            membership_role: row.membership_role,
            status: row.status,
            joined_at: row.joined_at,
        })
        .collect();

    Ok((no_store_headers(), Json(members)))
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct TenantUserDirectory {
    items: Vec<TenantUserSummary>,
    next_cursor: Option<String>,
}
#[utoipa::path(get, path = "/tenants/{tenant_id}/users/directory", operation_id = "management_user_directory", tag = "Tenant Directory", params(("tenant_id" = String, Path), DirectoryQuery), responses((status = 200, description = "Authorized Tenant members", body = TenantUserDirectory), (status = 400, description = "Invalid query", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Tenant unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn user_directory(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
    Query(query): Query<DirectoryQuery>,
) -> Result<(HeaderMap, Json<TenantUserDirectory>), KernelError> {
    let mut tx = state.db().begin().await?;
    require_permission(
        &mut tx,
        &context,
        &tenant_id,
        ConsolePermission::UserRead,
        AuthorityTarget::Tenant,
    )
    .await?;
    let page = query.validate("management-users", &tenant_id, &[])?;
    let mut sql = sqlx::QueryBuilder::new(
        "SELECT tum.id AS mapping_id,tum.user_id,tum.display_name,ui.value AS email,tum.membership_role,tum.status,tum.created_at AS joined_at FROM tenant_user_mappings tum LEFT JOIN user_identifiers ui ON ui.user_id=tum.user_id AND ui.is_primary WHERE tum.status='active' AND tum.tenant_id=",
    );
    sql.push_bind(&tenant_id);
    page.append_columns(&mut sql, "tum.display_name", "tum.user_id");
    let mut items = sql
        .build_query_as::<TenantUserSummary>()
        .fetch_all(&mut *tx)
        .await?;
    let more = items.len() > page.limit;
    items.truncate(page.limit);
    let next_cursor = if more {
        items
            .last()
            .map(|row| page.cursor(&row.display_name, &row.user_id))
            .transpose()?
    } else {
        None
    };
    tx.commit().await?;
    Ok((
        no_store_headers(),
        Json(TenantUserDirectory { items, next_cursor }),
    ))
}
#[utoipa::path(get, path = "/tenants/{tenant_id}/users/{user_id}", operation_id = "management_user_read", tag = "Tenant Directory", params(("tenant_id" = String, Path), ("user_id" = String, Path)), responses((status = 200, description = "Tenant member detail", body = TenantUserSummary), (status = 404, description = "Member unavailable", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn read_tenant_user(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path((tenant_id, user_id)): Path<(String, String)>,
) -> Result<(HeaderMap, Json<TenantUserSummary>), KernelError> {
    let mut tx = state.db().begin().await?;
    require_permission(
        &mut tx,
        &context,
        &tenant_id,
        ConsolePermission::UserRead,
        AuthorityTarget::Tenant,
    )
    .await?;
    let item=sqlx::query_as::<_,TenantUserSummary>("SELECT tum.id AS mapping_id,tum.user_id,tum.display_name,ui.value AS email,tum.membership_role,tum.status,tum.created_at AS joined_at FROM tenant_user_mappings tum LEFT JOIN user_identifiers ui ON ui.user_id=tum.user_id AND ui.is_primary WHERE tum.tenant_id=$1 AND tum.user_id=$2").bind(&tenant_id).bind(&user_id).fetch_optional(&mut *tx).await?.ok_or_else(|| KernelError::not_found("Tenant member"))?;
    tx.commit().await?;
    Ok((no_store_headers(), Json(item)))
}

// ---------------------------------------------------------------------------
// Select
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct SelectedTenant {
    tenant_id: String,
    mapping_id: String,
    membership_role: String,
}

/// Points the acting session at one Tenant.
///
/// Selection is server-side session state, not a request parameter, so a stale browser cannot
/// keep acting in a Tenant whose mapping was revoked. The database enforces the rest: the
/// `user_sessions_selected_tenant_fkey` composite reference means a session can only ever name a
/// Tenant the same User is mapped to, so a foreign selection is unrepresentable rather than
/// checked.
#[utoipa::path(
    post, path = "/tenants/{tenant_id}/select", operation_id = "select_tenant", tag = "Tenant Directory",
    params(("tenant_id" = String, Path, description = "Tenant identifier")),
    responses(
        (status = 200, description = "Success", body = SelectedTenant),
        (status = 401, description = "Management session required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 403, description = "Permission denied", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Tenant unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse)
    ),
    security(("managementSession" = []))
)]
async fn select_tenant(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
) -> Result<(HeaderMap, Json<SelectedTenant>), KernelError> {
    let mut transaction = state.db().begin().await?;
    let mapping_id = require_tenant_member(&mut transaction, &context, &tenant_id).await?;

    let membership_role: String =
        sqlx::query_scalar("SELECT membership_role FROM tenant_user_mappings WHERE id=$1")
            .bind(&mapping_id)
            .fetch_one(&mut *transaction)
            .await?;

    sqlx::query("UPDATE user_sessions SET selected_tenant_id=$1 WHERE id=$2")
        .bind(&tenant_id)
        .bind(&context.session_id)
        .execute(&mut *transaction)
        .await?;

    audit(
        &mut transaction,
        &context,
        &tenant_id,
        "tenant.selected",
        "tenant",
        &tenant_id,
    )
    .await?;
    transaction.commit().await?;

    Ok((
        no_store_headers(),
        Json(SelectedTenant {
            tenant_id,
            mapping_id,
            membership_role,
        }),
    ))
}

// ---------------------------------------------------------------------------
// Bounded context
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct TenantContextResponse {
    tenant_id: String,
    name: String,
    slug: String,
    membership_role: String,
    mapping_id: String,
    authorization_revision: i64,
    realms: Vec<String>,
    member_count: i64,
}

/// The bounded view of one Tenant a console shell needs to render.
///
/// Everything here is derived from the caller's own mapping. There is no branch that returns more
/// for a platform operator, because a wider view is a different, separately authorized endpoint —
/// keeping them apart is what stops "bounded" from quietly meaning "bounded unless privileged".
#[utoipa::path(
    get, path = "/tenants/{tenant_id}/context", operation_id = "tenant_context", tag = "Tenant Directory",
    params(("tenant_id" = String, Path, description = "Tenant identifier")),
    responses(
        (status = 200, description = "Success", body = TenantContextResponse),
        (status = 401, description = "Management session required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 403, description = "Permission denied", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Tenant unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse)
    ),
    security(("managementSession" = []))
)]
async fn tenant_context(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
) -> Result<(HeaderMap, Json<TenantContextResponse>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_tenant_member(&mut connection, &context, &tenant_id).await?;

    let (mapping_id, membership_role, authorization_revision): (String, String, i64) =
        sqlx::query_as(
            "SELECT id, membership_role, authorization_revision FROM tenant_user_mappings
             WHERE tenant_id=$1 AND user_id=$2 AND status='active'",
        )
        .bind(&tenant_id)
        .bind(&context.user_id)
        .fetch_one(&mut *connection)
        .await?;

    let (name, slug): (String, String) =
        sqlx::query_as("SELECT name, slug FROM tenants WHERE id=$1 AND status='active'")
            .bind(&tenant_id)
            .fetch_optional(&mut *connection)
            .await?
            .ok_or_else(|| KernelError::not_found("tenant"))?;

    let realms: Vec<String> = sqlx::query_scalar(
        "SELECT realm_id FROM tenant_realm_mappings
         WHERE tenant_id=$1 ORDER BY realm_id LIMIT $2",
    )
    .bind(&tenant_id)
    .bind(MAX_CONTEXT_REALMS)
    .fetch_all(&mut *connection)
    .await?;

    let member_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tenant_user_mappings WHERE tenant_id=$1 AND status='active'",
    )
    .bind(&tenant_id)
    .fetch_one(&mut *connection)
    .await?;

    Ok((
        no_store_headers(),
        Json(TenantContextResponse {
            tenant_id,
            name,
            slug,
            membership_role,
            mapping_id,
            authorization_revision,
            realms,
            member_count,
        }),
    ))
}

// ---------------------------------------------------------------------------
// Mapping lifecycle
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct MappingRevoked {
    mapping_id: String,
    revision: i64,
    revoked_role_mappings: u64,
    removed_group_memberships: u64,
}

/// Revokes one User's membership of one Tenant.
///
/// Withdrawing the mapping is not enough on its own: a Tenant-scoped role mapping outlives it in
/// the same table it always did, so this also revokes that User's role mappings *for this Tenant*.
/// Their mappings in other Tenants, their platform-scoped authority, their identity, and their
/// sessions are untouched — the only thing removed is authority derived from this Tenant.
///
/// Sessions need no sweep: a session naming this Tenant resolves its context through
/// `status='active'`, so it stops resolving one the moment this commits.
#[utoipa::path(post, path = "/tenants/{tenant_id}/users/{user_id}/revoke", operation_id = "tenant_directory_revoke_tenant_user", params(("tenant_id" = String, Path), ("user_id" = String, Path)), responses((status = 200, description = "Success", body = MappingRevoked), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn revoke_tenant_user(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path((tenant_id, user_id)): Path<(String, String)>,
) -> Result<(HeaderMap, Json<MappingRevoked>), KernelError> {
    let mut transaction = state.db().begin().await?;
    require_permission(
        &mut transaction,
        &context,
        &tenant_id,
        ConsolePermission::UserManage,
        AuthorityTarget::Tenant,
    )
    .await?;

    // Taken before the count below so two concurrent revocations of the last two owners cannot
    // both observe a survivor.
    let target: Option<(String, String)> = sqlx::query_as(
        "SELECT id, membership_role FROM tenant_user_mappings
         WHERE tenant_id=$1 AND user_id=$2 AND status='active'
         FOR UPDATE",
    )
    .bind(&tenant_id)
    .bind(&user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let (mapping_id, membership_role) =
        target.ok_or_else(|| KernelError::not_found("tenant user"))?;

    // A Tenant with no owner cannot be administered again by anyone, including its own members.
    if membership_role == "owner" {
        let remaining_owners: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM tenant_user_mappings
             WHERE tenant_id=$1 AND status='active' AND membership_role='owner' AND user_id<>$2",
        )
        .bind(&tenant_id)
        .bind(&user_id)
        .fetch_one(&mut *transaction)
        .await?;
        if remaining_owners == 0 {
            return Err(KernelError::conflict(
                "a tenant must keep at least one owner",
            ));
        }
    }

    let revision: i64 = sqlx::query_scalar(
        "UPDATE tenant_user_mappings
         SET status='revoked', revoked_at=NOW(), updated_at=NOW(),
             revision=revision+1, authorization_revision=authorization_revision+1
         WHERE id=$1
         RETURNING revision",
    )
    .bind(&mapping_id)
    .fetch_one(&mut *transaction)
    .await?;

    let revoked_role_mappings = sqlx::query(
        "UPDATE user_role_mappings SET revoked_at=NOW()
         WHERE tenant_id=$1 AND user_id=$2 AND revoked_at IS NULL",
    )
    .bind(&tenant_id)
    .bind(&user_id)
    .execute(&mut *transaction)
    .await?
    .rows_affected();

    // Group-derived authority is Tenant-scoped too, so it goes with the membership.
    let removed_group_memberships = crate::tenant_groups::remove_tenant_group_memberships(
        &mut transaction,
        &tenant_id,
        &user_id,
    )
    .await?;

    audit(
        &mut transaction,
        &context,
        &tenant_id,
        "tenant_user_mapping.revoked",
        "tenant_user_mapping",
        &mapping_id,
    )
    .await?;
    transaction.commit().await?;

    Ok((
        no_store_headers(),
        Json(MappingRevoked {
            mapping_id,
            revision,
            revoked_role_mappings,
            removed_group_memberships,
        }),
    ))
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
            tests::{count, decode, signup},
        },
    };

    fn directory_app(pool: PgPool, communication: Arc<TestCommunication>) -> Router {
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

    /// Invites `email` into `tenant` as `role`, which maps them immediately when already verified.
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

    #[sqlx::test(migrations = "./migrations")]
    async fn a_user_lists_only_the_tenants_they_are_mapped_to(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = directory_app(pool.clone(), communication.clone());
        let (member_session, own_tenant) = owner(&app, &communication, "member@example.test").await;
        let (owner_session, shared_tenant) =
            owner(&app, &communication, "owner@example.test").await;
        let (_, foreign_tenant) = owner(&app, &communication, "foreign@example.test").await;

        assert_eq!(
            add_member(
                &app,
                &owner_session,
                &shared_tenant,
                "member@example.test",
                "member"
            )
            .await,
            StatusCode::CREATED
        );

        let listed: Value =
            decode(authenticated(&app, Method::GET, "/tenants", &member_session, None).await).await;
        let ids: Vec<&str> = listed
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["tenant_id"].as_str().unwrap())
            .collect();
        assert!(ids.contains(&own_tenant.as_str()));
        assert!(ids.contains(&shared_tenant.as_str()));
        assert!(
            !ids.contains(&foreign_tenant.as_str()),
            "the switcher must not enumerate other customers' Tenants"
        );
        assert_eq!(ids.len(), 2);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn selection_is_server_side_and_a_foreign_tenant_is_not_disclosed(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = directory_app(pool.clone(), communication.clone());
        let (session, own_tenant) = owner(&app, &communication, "owner@example.test").await;
        let (_, foreign_tenant) = owner(&app, &communication, "foreign@example.test").await;

        let response = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{own_tenant}/select"),
            &session,
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        // Selection lives on the session row, not in anything the caller sends per request.
        let selected: Option<String> = sqlx::query_scalar(
            "SELECT s.selected_tenant_id FROM user_sessions s
             JOIN user_identifiers ui ON ui.user_id = s.user_id
             WHERE ui.normalized_value='owner@example.test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(selected.as_deref(), Some(own_tenant.as_str()));

        // A Tenant the caller is not mapped to is not selectable and not acknowledged.
        let response = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{foreign_tenant}/select"),
            &session,
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn the_tenant_context_is_bounded_to_the_callers_own_membership(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = directory_app(pool.clone(), communication.clone());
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

        let context: Value = decode(
            authenticated(
                &app,
                Method::GET,
                &format!("/tenants/{tenant}/context"),
                &member_session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(context["tenant_id"], tenant);
        assert_eq!(context["membership_role"], "member");
        assert_eq!(context["member_count"], 2);
        assert_eq!(context["realms"].as_array().unwrap().len(), 0);

        // The same Tenant, viewed by its owner, reports that caller's own membership.
        let context: Value = decode(
            authenticated(
                &app,
                Method::GET,
                &format!("/tenants/{tenant}/context"),
                &owner_session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(context["membership_role"], "owner");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn revocation_removes_only_the_affected_tenants_authority(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = directory_app(pool.clone(), communication.clone());
        let (member_session, member_own_tenant) =
            owner(&app, &communication, "member@example.test").await;
        let (owner_session, tenant) = owner(&app, &communication, "owner@example.test").await;
        add_member(
            &app,
            &owner_session,
            &tenant,
            "member@example.test",
            "member",
        )
        .await;

        let member_id: String = sqlx::query_scalar(
            "SELECT user_id FROM user_identifiers WHERE normalized_value='member@example.test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let sessions_before = count(&pool, "user_sessions").await;
        let credentials_before = count(&pool, "user_credentials").await;

        let response = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/users/{member_id}/revoke"),
            &owner_session,
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        // Gone from the revoked Tenant.
        let context = authenticated(
            &app,
            Method::GET,
            &format!("/tenants/{tenant}/context"),
            &member_session,
            None,
        )
        .await;
        assert_eq!(context.status(), StatusCode::NOT_FOUND);

        // Still themselves everywhere else: identity, credential, session, and other Tenants.
        assert_eq!(count(&pool, "user_sessions").await, sessions_before);
        assert_eq!(count(&pool, "user_credentials").await, credentials_before);
        let own = authenticated(
            &app,
            Method::GET,
            &format!("/tenants/{member_own_tenant}/context"),
            &member_session,
            None,
        )
        .await;
        assert_eq!(own.status(), StatusCode::OK);

        let live_roles: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM user_role_mappings
             WHERE user_id=$1 AND revoked_at IS NULL",
        )
        .bind(&member_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            live_roles, 1,
            "the member kept exactly the owner role of their own Tenant"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn the_member_directory_excludes_foreign_and_revoked_users(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = directory_app(pool.clone(), communication.clone());
        let (owner_session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let (_, foreign_tenant) = owner(&app, &communication, "foreign@example.test").await;
        let (_, _member_own_tenant) = owner(&app, &communication, "member@example.test").await;
        let (_, _revoked_own_tenant) = owner(&app, &communication, "revoked@example.test").await;
        add_member(
            &app,
            &owner_session,
            &tenant,
            "member@example.test",
            "member",
        )
        .await;
        add_member(
            &app,
            &owner_session,
            &tenant,
            "revoked@example.test",
            "member",
        )
        .await;
        let revoked_id: String = sqlx::query_scalar(
            "SELECT user_id FROM user_identifiers WHERE normalized_value='revoked@example.test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/users/{revoked_id}/revoke"),
            &owner_session,
            None,
        )
        .await;

        let listed: Value = decode(
            authenticated(
                &app,
                Method::GET,
                &format!("/tenants/{tenant}/users"),
                &owner_session,
                None,
            )
            .await,
        )
        .await;
        let emails: Vec<&str> = listed
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["email"].as_str().unwrap())
            .collect();
        assert!(emails.contains(&"owner@example.test"));
        assert!(emails.contains(&"member@example.test"));
        assert!(
            !emails.contains(&"revoked@example.test"),
            "a revoked membership must not appear in the active directory"
        );
        assert_eq!(emails.len(), 2);

        // Not a member of the foreign Tenant at all: not found, not an empty/forbidden directory.
        let foreign_response = authenticated(
            &app,
            Method::GET,
            &format!("/tenants/{foreign_tenant}/users"),
            &owner_session,
            None,
        )
        .await;
        assert_eq!(foreign_response.status(), StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_tenant_cannot_be_left_without_an_owner(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = directory_app(pool.clone(), communication.clone());
        let (owner_session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let owner_id: String = sqlx::query_scalar(
            "SELECT user_id FROM user_identifiers WHERE normalized_value='owner@example.test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        let response = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/users/{owner_id}/revoke"),
            &owner_session,
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::CONFLICT);

        let status: String = sqlx::query_scalar(
            "SELECT status FROM tenant_user_mappings WHERE tenant_id=$1 AND user_id=$2",
        )
        .bind(&tenant)
        .bind(&owner_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(status, "active");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_member_cannot_revoke_anyone(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = directory_app(pool.clone(), communication.clone());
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

        let owner_id: String = sqlx::query_scalar(
            "SELECT user_id FROM user_identifiers WHERE normalized_value='owner@example.test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        let response = authenticated(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/users/{owner_id}/revoke"),
            &member_session,
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    #[sqlx::test(migrations = "./migrations")]
    async fn tenant_directory_pages_only_current_active_memberships(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = directory_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "pagination-owner@example.test").await;
        let (foreign, _) = owner(&app, &communication, "pagination-other@example.test").await;
        let user: String =
            sqlx::query_scalar("SELECT user_id FROM tenant_user_mappings WHERE tenant_id=$1")
                .bind(&tenant)
                .fetch_one(&pool)
                .await
                .unwrap();
        for index in 0..105 {
            let id = format!("tnt_directory_{index:03}");
            sqlx::query("INSERT INTO tenants(id,name,slug,status) VALUES($1,$2,$3,'active')")
                .bind(&id)
                .bind(format!("Directory {index:03}"))
                .bind(format!("directory-{index}"))
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query("INSERT INTO tenant_user_mappings(id,tenant_id,user_id,display_name,membership_role,status) VALUES($1,$2,$3,'Directory User','member','active')").bind(format!("tum_directory_{index}")).bind(&id).bind(&user).execute(&pool).await.unwrap();
        }
        let first: Value = decode(
            authenticated(
                &app,
                Method::GET,
                "/tenants/directory?q=Directory&limit=100",
                &session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(first["items"].as_array().unwrap().len(), 100);
        let cursor = first["next_cursor"].as_str().unwrap();
        let second: Value = decode(
            authenticated(
                &app,
                Method::GET,
                &format!("/tenants/directory?q=Directory&limit=100&cursor={cursor}"),
                &session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(second["items"].as_array().unwrap().len(), 5);
        assert!(second["next_cursor"].is_null());
        assert_eq!(
            authenticated(
                &app,
                Method::GET,
                &format!("/tenants/directory?q=Directory&cursor={cursor}"),
                &foreign,
                None
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
        let hidden: Value = decode(
            authenticated(
                &app,
                Method::GET,
                "/tenants/directory?q=Directory",
                &foreign,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(hidden["items"], json!([]));
        sqlx::query("UPDATE tenant_user_mappings SET status='revoked',revoked_at=now() WHERE tenant_id='tnt_directory_104'").execute(&pool).await.unwrap();
        sqlx::query(
            "UPDATE tenants SET status='disabled',disabled_at=now() WHERE id='tnt_directory_103'",
        )
        .execute(&pool)
        .await
        .unwrap();
        let filtered: Value = decode(
            authenticated(
                &app,
                Method::GET,
                "/tenants/directory?q=Directory%2010&sort=name_desc",
                &session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(filtered["items"].as_array().unwrap().len(), 3);
        assert_eq!(filtered["items"][0]["name"], "Directory 102");
    }
    #[sqlx::test(migrations = "./migrations")]
    async fn management_user_pages_are_scoped_and_details_survive_directory_limits(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = directory_app(pool.clone(), communication.clone());
        let (session, tenant) = owner(&app, &communication, "pages-owner@example.test").await;
        let (foreign, other) = owner(&app, &communication, "pages-other@example.test").await;
        for index in 0..105 {
            let id = format!("usr_paged_{index:03}");
            let name = format!("Paged Member {index:03}");
            sqlx::query("INSERT INTO users(id,display_name,status) VALUES($1,$2,'active')")
                .bind(&id)
                .bind(&name)
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query("INSERT INTO tenant_user_mappings(id,tenant_id,user_id,display_name,membership_role,status) VALUES($1,$2,$3,$4,'member','active')").bind(format!("tum_paged_{index}")).bind(&tenant).bind(&id).bind(&name).execute(&pool).await.unwrap();
        }
        let base = format!("/tenants/{tenant}/users");
        let first: Value = decode(
            authenticated(
                &app,
                Method::GET,
                &format!("{base}/directory?q=Paged&limit=100"),
                &session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(first["items"].as_array().unwrap().len(), 100);
        let cursor = first["next_cursor"].as_str().unwrap();
        let last: Value = decode(
            authenticated(
                &app,
                Method::GET,
                &format!("{base}/directory?q=Paged&limit=100&cursor={cursor}"),
                &session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(last["items"].as_array().unwrap().len(), 5);
        let detail: Value = decode(
            authenticated(
                &app,
                Method::GET,
                &format!("{base}/usr_paged_104"),
                &session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(detail["display_name"], "Paged Member 104");
        assert!(detail.get("credentials").is_none());
        assert_eq!(
            authenticated(
                &app,
                Method::GET,
                &format!("{base}/usr_paged_104"),
                &foreign,
                None
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            authenticated(
                &app,
                Method::GET,
                &format!("/tenants/{other}/users/directory?q=Paged&cursor={cursor}"),
                &foreign,
                None
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            authenticated(
                &app,
                Method::GET,
                &format!("{base}/usr_paged_104/revoke"),
                &session,
                None
            )
            .await
            .status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            authenticated(
                &app,
                Method::POST,
                &format!("{base}/usr_paged_104/revoke"),
                &session,
                None
            )
            .await
            .status(),
            StatusCode::OK
        );
        let detail: Value = decode(
            authenticated(
                &app,
                Method::GET,
                &format!("{base}/usr_paged_104"),
                &session,
                None,
            )
            .await,
        )
        .await;
        assert_eq!(detail["status"], "revoked");
        let global: String =
            sqlx::query_scalar("SELECT status FROM users WHERE id='usr_paged_104'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(global, "active");
    }
}
