//! Effective management authority: what a management User may actually do in one Tenant.
//!
//! Authority is the **union** of two independent sources:
//!
//!   * direct `user_role_mappings` held by the User, and
//!   * `group_role_mappings` held by any active Group the User is a member of.
//!
//! Neither is authoritative alone, and neither subtracts from the other. Removing someone from a
//! Group withdraws exactly the authority that Group conferred and nothing else, which is the point
//! of Group-derived authority.
//!
//! Every check resolves **inside the caller's mutation transaction**, never from anything cached
//! at request start. A session carries an authorization revision, but it is evidence for the audit
//! record, not the decision: a mapping revoked a moment ago must fail the very next request, and
//! that can only be true if the check reads current rows under the transaction that is about to
//! write.
//!
//! A role applies over the resources its resource set resolves to (6.7), so holding
//! `realm:manage` over "Production only" is not authority over another Realm. Targeting is checked
//! in the same statement as the permission, so the two cannot drift apart.
//!
//! This module is not yet routed: `unified_identity` remains authoritative until the cutover at
//! section 12.2.
#![allow(dead_code)]

use std::collections::BTreeSet;

use crate::contracts::permissions::ConsolePermission;
use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::HeaderMap,
    routing::get,
};

use crate::{
    AppState, context::ManagementRequestContext, error::KernelError,
    management_identity::no_store_headers,
};

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/tenants/{tenant_id}/permissions", get(list_permissions))
        .route(
            "/tenants/{tenant_id}/permission-catalog",
            get(list_permission_catalog),
        )
}

/// What a permission is being exercised over.
///
/// `Tenant` means the Tenant itself — creating a Realm, inviting a User — and is satisfied by any
/// resource set covering the Tenant or the relevant kind. The others name one resource, and are
/// satisfied only by a set that resolves to it.
#[derive(Debug, Clone, Copy)]
pub(crate) enum AuthorityTarget<'a> {
    Tenant,
    Realm(&'a str),
    Client {
        realm_id: &'a str,
        client_id: &'a str,
    },
    Group(&'a str),
}

impl<'a> AuthorityTarget<'a> {
    fn kind(self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::Realm(_) => "realm",
            Self::Client { .. } => "client",
            Self::Group(_) => "group",
        }
    }

    fn realm_id(self) -> Option<&'a str> {
        match self {
            Self::Realm(realm_id) | Self::Client { realm_id, .. } => Some(realm_id),
            Self::Tenant | Self::Group(_) => None,
        }
    }

    fn client_id(self) -> Option<&'a str> {
        match self {
            Self::Client { client_id, .. } => Some(client_id),
            _ => None,
        }
    }

    fn group_id(self) -> Option<&'a str> {
        match self {
            Self::Group(group_id) => Some(group_id),
            _ => None,
        }
    }
}

/// Selects the resource-set membership rows that cover a target.
///
/// Kept as one SQL fragment shared by every query below, so the permission check and the console's
/// resolution preview cannot disagree about what a set covers.
const COVERS_TARGET: &str = "
    (
        (m.selector='all_of_kind' AND m.resource_kind IN ('tenant', $4))
        OR (m.selector='exact' AND m.resource_kind='tenant')
        OR ($4='realm' AND m.selector='exact' AND m.resource_kind='realm' AND m.realm_id=$5)
        OR ($4='client' AND m.selector='exact' AND m.resource_kind='realm' AND m.realm_id=$5)
        OR ($4='client' AND m.selector='exact' AND m.resource_kind='client' AND m.client_id=$6)
        OR ($4='group' AND m.selector='exact' AND m.resource_kind='group' AND m.group_id=$7)
    )";

/// Requires the acting User to hold `permission` in `tenant_id` over `target`.
///
/// Returns the Tenant mapping's current authorization revision, which the caller records on the
/// audit event so a later dispute can tell whether authority had already changed.
///
/// Failure is always not-found, never forbidden: a User with no authority over a Tenant must not
/// learn that the Tenant, Realm, Client, or Group exists.
pub(crate) async fn require_permission(
    executor: &mut sqlx::PgConnection,
    context: &ManagementRequestContext,
    tenant_id: &str,
    permission: ConsolePermission,
    target: AuthorityTarget<'_>,
) -> Result<i64, KernelError> {
    let revision = require_tenant_mapping(&mut *executor, &context.user_id, tenant_id).await?;
    if holds_code(
        &mut *executor,
        &context.user_id,
        tenant_id,
        permission.canonical_code(),
        target,
    )
    .await?
    {
        Ok(revision)
    } else {
        Err(KernelError::not_found("tenant"))
    }
}

/// The acting User's Tenant mapping revision, or not-found when they have none.
///
/// The non-disclosure gate: a caller with no mapping learns nothing beyond "no such Tenant",
/// whatever they were trying to do inside it.
pub(crate) async fn require_tenant_mapping(
    executor: &mut sqlx::PgConnection,
    user_id: &str,
    tenant_id: &str,
) -> Result<i64, KernelError> {
    let revision: Option<i64> = sqlx::query_scalar(
        "SELECT authorization_revision FROM tenant_user_mappings
         WHERE tenant_id=$1 AND user_id=$2 AND status='active'",
    )
    .bind(tenant_id)
    .bind(user_id)
    .fetch_optional(&mut *executor)
    .await?;
    revision.ok_or_else(|| KernelError::not_found("tenant"))
}

/// Whether the User holds one permission code over one target.
///
/// The single place the union of direct and Group-derived authority is expressed. Both the
/// request check and the escalation guard go through it, so they cannot disagree about what
/// holding a permission means.
async fn holds_code(
    executor: &mut sqlx::PgConnection,
    user_id: &str,
    tenant_id: &str,
    permission_code: &str,
    target: AuthorityTarget<'_>,
) -> Result<bool, KernelError> {
    // Platform authority is deployment-wide and not Tenant-scoped, so it is checked first and
    // separately. It comes only from a bootstrap-granted platform mapping (9.4).
    if platform_authority_code(&mut *executor, user_id, permission_code).await? {
        return Ok(true);
    }

    let query = format!(
        "SELECT EXISTS(
            SELECT 1
            FROM user_role_mappings urm
            JOIN role_permission_mappings rpm ON rpm.role_id = urm.role_id
            JOIN resource_set_resource_mappings m
              ON m.resource_set_id = urm.resource_set_id AND m.tenant_id = urm.tenant_id
            WHERE urm.tenant_id=$1 AND urm.user_id=$2 AND urm.revoked_at IS NULL
              AND (urm.expires_at IS NULL OR urm.expires_at > NOW())
              AND rpm.permission_code=$3
              AND {COVERS_TARGET}
            UNION ALL
            SELECT 1
            FROM group_role_mappings grm
            JOIN group_user_mappings gum
              ON gum.group_id = grm.group_id AND gum.tenant_id = grm.tenant_id
            JOIN groups g ON g.id = grm.group_id AND g.status='active'
            JOIN role_permission_mappings rpm ON rpm.role_id = grm.role_id
            JOIN resource_set_resource_mappings m
              ON m.resource_set_id = grm.resource_set_id AND m.tenant_id = grm.tenant_id
            WHERE grm.tenant_id=$1 AND gum.user_id=$2 AND grm.revoked_at IS NULL
              AND rpm.permission_code=$3
              AND {COVERS_TARGET}
         )"
    );

    let held: bool = sqlx::query_scalar(&query)
        .bind(tenant_id)
        .bind(user_id)
        .bind(permission_code)
        .bind(target.kind())
        .bind(target.realm_id())
        .bind(target.client_id())
        .bind(target.group_id())
        .fetch_one(&mut *executor)
        .await?;
    Ok(held)
}

/// Whether the User holds `permission` through a deployment-wide platform mapping.
async fn platform_authority_code(
    executor: &mut sqlx::PgConnection,
    user_id: &str,
    permission_code: &str,
) -> Result<bool, KernelError> {
    let held: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM user_role_mappings urm
            JOIN role_permission_mappings rpm ON rpm.role_id = urm.role_id
            WHERE urm.user_id=$1 AND urm.platform_scoped AND urm.revoked_at IS NULL
              AND (urm.expires_at IS NULL OR urm.expires_at > NOW())
              AND rpm.permission_code=$2
         )",
    )
    .bind(user_id)
    .bind(permission_code)
    .fetch_one(&mut *executor)
    .await?;
    Ok(held)
}

/// Rejects a grant of authority the acting User does not themselves hold.
///
/// Composing a role from a permission the caller lacks, or mapping a role whose permissions exceed
/// the caller's own over the very resources being targeted, would let an administrator mint
/// authority nobody gave them and then assign it — to someone else, or to themselves.
///
/// The bar is per resource, not per Tenant: holding `realm:manage` over Staging does not entitle
/// you to grant `realm:manage` over a set that also covers Production. A set that widens with new
/// resources demands Tenant-wide authority, because tomorrow it covers things that do not exist
/// today.
///
/// Every failure is the same forbidden answer regardless of which permission was missing, so the
/// response does not enumerate the caller's own gaps.
pub(crate) async fn require_grantable_over_set(
    executor: &mut sqlx::PgConnection,
    context: &ManagementRequestContext,
    tenant_id: &str,
    permission_codes: &[String],
    resource_set_id: &str,
) -> Result<(), KernelError> {
    let resolved =
        crate::tenant_resource_sets::resolve(executor, tenant_id, resource_set_id).await?;

    for code in permission_codes {
        // A kind-wide set covers resources created later, so granting over it requires authority
        // that is itself Tenant-wide rather than tied to today's resources.
        if resolved.widens_with_new_resources
            && !holds_code(
                &mut *executor,
                &context.user_id,
                tenant_id,
                code,
                AuthorityTarget::Tenant,
            )
            .await?
        {
            return Err(KernelError::forbidden());
        }

        for realm_id in &resolved.realm_ids {
            if !holds_code(
                &mut *executor,
                &context.user_id,
                tenant_id,
                code,
                AuthorityTarget::Realm(realm_id),
            )
            .await?
            {
                return Err(KernelError::forbidden());
            }
        }
        for group_id in &resolved.group_ids {
            if !holds_code(
                &mut *executor,
                &context.user_id,
                tenant_id,
                code,
                AuthorityTarget::Group(group_id),
            )
            .await?
            {
                return Err(KernelError::forbidden());
            }
        }

        // A set naming nothing concrete and widening with nothing still confers Tenant-level
        // authority, so it is held to the Tenant-wide bar rather than passing vacuously.
        if !resolved.widens_with_new_resources
            && resolved.realm_ids.is_empty()
            && resolved.group_ids.is_empty()
            && !holds_code(
                &mut *executor,
                &context.user_id,
                tenant_id,
                code,
                AuthorityTarget::Tenant,
            )
            .await?
        {
            return Err(KernelError::forbidden());
        }
    }
    Ok(())
}

/// Rejects composing a role from permissions the acting User does not hold Tenant-wide.
///
/// A role is not yet attached to any resource set when it is defined, so the bar is the widest
/// one: a role you could later map anywhere must not contain authority you never had.
pub(crate) async fn require_composable(
    executor: &mut sqlx::PgConnection,
    context: &ManagementRequestContext,
    tenant_id: &str,
    permissions: &[ConsolePermission],
) -> Result<(), KernelError> {
    for permission in permissions {
        if !holds_code(
            &mut *executor,
            &context.user_id,
            tenant_id,
            permission.canonical_code(),
            AuthorityTarget::Tenant,
        )
        .await?
        {
            return Err(KernelError::forbidden());
        }
    }
    Ok(())
}

/// The permission codes every live mapping over this resource set currently confers.
///
/// Widening a set silently widens every mapping over it, so this is what an edit has to be
/// measured against.
pub(crate) async fn permissions_conferred_by_set(
    executor: &mut sqlx::PgConnection,
    tenant_id: &str,
    resource_set_id: &str,
) -> Result<Vec<String>, KernelError> {
    let codes: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT rpm.permission_code
         FROM user_role_mappings urm
         JOIN role_permission_mappings rpm ON rpm.role_id = urm.role_id
         WHERE urm.tenant_id=$1 AND urm.resource_set_id=$2 AND urm.revoked_at IS NULL
           AND (urm.expires_at IS NULL OR urm.expires_at > NOW())
         UNION
         SELECT DISTINCT rpm.permission_code
         FROM group_role_mappings grm
         JOIN role_permission_mappings rpm ON rpm.role_id = grm.role_id
         WHERE grm.tenant_id=$1 AND grm.resource_set_id=$2 AND grm.revoked_at IS NULL",
    )
    .bind(tenant_id)
    .bind(resource_set_id)
    .fetch_all(&mut *executor)
    .await?;
    Ok(codes)
}

/// The permission codes a role confers.
pub(crate) async fn role_permission_codes(
    executor: &mut sqlx::PgConnection,
    role_id: &str,
) -> Result<Vec<String>, KernelError> {
    let codes: Vec<String> =
        sqlx::query_scalar("SELECT permission_code FROM role_permission_mappings WHERE role_id=$1")
            .bind(role_id)
            .fetch_all(&mut *executor)
            .await?;
    Ok(codes)
}

/// The union of every permission the User holds anywhere in this Tenant.
///
/// Used to drive console navigation. It deliberately says nothing about *which* resources each
/// permission covers: a menu entry is not an authorization decision, and every mutation re-checks
/// its own target.
pub(crate) async fn effective_permissions(
    executor: &mut sqlx::PgConnection,
    tenant_id: &str,
    user_id: &str,
) -> Result<BTreeSet<String>, KernelError> {
    let codes: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT rpm.permission_code
         FROM user_role_mappings urm
         JOIN role_permission_mappings rpm ON rpm.role_id = urm.role_id
         WHERE urm.user_id=$2 AND urm.revoked_at IS NULL
           AND (urm.expires_at IS NULL OR urm.expires_at > NOW())
           AND (urm.tenant_id=$1 OR urm.platform_scoped)
         UNION
         SELECT DISTINCT rpm.permission_code
         FROM group_role_mappings grm
         JOIN group_user_mappings gum
           ON gum.group_id = grm.group_id AND gum.tenant_id = grm.tenant_id
         JOIN groups g ON g.id = grm.group_id AND g.status='active'
         JOIN role_permission_mappings rpm ON rpm.role_id = grm.role_id
         WHERE grm.tenant_id=$1 AND gum.user_id=$2 AND grm.revoked_at IS NULL",
    )
    .bind(tenant_id)
    .bind(user_id)
    .fetch_all(&mut *executor)
    .await?;
    Ok(codes.into_iter().collect())
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct EffectiveAuthority {
    tenant_id: String,
    authorization_revision: i64,
    permissions: Vec<String>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct PermissionCatalogEntry {
    code: String,
    title: String,
    description: String,
    composable: bool,
}

/// The complete management permission vocabulary for Role composition.
///
/// The vocabulary itself is not sensitive, but listing it is limited to Role managers so this
/// route cannot become an alternate authority-discovery surface. Whether each entry can actually
/// be composed is calculated from current Tenant-wide authority; role creation still rechecks it
/// inside its own mutation transaction.
#[utoipa::path(
    get, path = "/tenants/{tenant_id}/permission-catalog", operation_id = "management_authorization_list_permission_catalog", tag = "management_authorization",
    params(("tenant_id" = String, Path)),
    responses(
        (status = 200, description = "Success", body = Vec<PermissionCatalogEntry>),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Management session required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Revision or uniqueness conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse)
    ), security(("managementSession" = []))
)]
async fn list_permission_catalog(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
) -> Result<(HeaderMap, Json<Vec<PermissionCatalogEntry>>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_permission(
        &mut connection,
        &context,
        &tenant_id,
        ConsolePermission::RoleManage,
        AuthorityTarget::Tenant,
    )
    .await?;

    let mut entries = Vec::with_capacity(ConsolePermission::ALL.len());
    for permission in ConsolePermission::ALL {
        let composable = holds_code(
            &mut connection,
            &context.user_id,
            &tenant_id,
            permission.canonical_code(),
            AuthorityTarget::Tenant,
        )
        .await?;
        entries.push(PermissionCatalogEntry {
            code: permission.canonical_code().to_owned(),
            title: permission.title().to_owned(),
            description: permission.description().to_owned(),
            composable,
        });
    }

    Ok((no_store_headers(), Json(entries)))
}

/// The caller's own effective permissions in one Tenant.
///
/// Requires only an active mapping, not a permission: a User is always allowed to know what they
/// themselves may do.
#[utoipa::path(
    get, path = "/tenants/{tenant_id}/permissions", operation_id = "management_authorization_list_permissions", tag = "management_authorization",
    params(("tenant_id" = String, Path)),
    responses(
        (status = 200, description = "Success", body = EffectiveAuthority),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Management session required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Revision or uniqueness conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse)
    ), security(("managementSession" = []))
)]
async fn list_permissions(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(tenant_id): Path<String>,
) -> Result<(HeaderMap, Json<EffectiveAuthority>), KernelError> {
    let mut connection = state.db().acquire().await?;

    let revision: Option<i64> = sqlx::query_scalar(
        "SELECT authorization_revision FROM tenant_user_mappings
         WHERE tenant_id=$1 AND user_id=$2 AND status='active'",
    )
    .bind(&tenant_id)
    .bind(&context.user_id)
    .fetch_optional(&mut *connection)
    .await?;
    let authorization_revision = revision.ok_or_else(|| KernelError::not_found("tenant"))?;

    let permissions = effective_permissions(&mut connection, &tenant_id, &context.user_id).await?;

    Ok((
        no_store_headers(),
        Json(EffectiveAuthority {
            tenant_id,
            authorization_revision,
            permissions: permissions.into_iter().collect(),
        }),
    ))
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

    fn authorization_app(pool: PgPool, communication: Arc<TestCommunication>) -> Router {
        let state = AppState::from_config(pool, SecurityConfig::for_tests("test"))
            .with_communication(communication);
        public_router()
            .merge(
                router()
                    .merge(crate::tenant_onboarding::router())
                    .merge(crate::tenant_groups::router())
                    .merge(crate::tenant_realms::router())
                    .merge(crate::tenant_resource_sets::router())
                    .merge(crate::tenant_roles::router())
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

    async fn user_id(pool: &PgPool, email: &str) -> String {
        sqlx::query_scalar("SELECT user_id FROM user_identifiers WHERE normalized_value=$1")
            .bind(email)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn built_in_set(pool: &PgPool, tenant: &str) -> String {
        sqlx::query_scalar("SELECT id FROM resource_sets WHERE tenant_id=$1 AND built_in")
            .bind(tenant)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    /// Signs `email` up, joins them to `tenant` as a member, and returns their session.
    async fn member(
        app: &Router,
        communication: &TestCommunication,
        owner_session: &str,
        tenant: &str,
        email: &str,
    ) -> String {
        let (session, _) = owner(app, communication, email).await;
        let joined = send(
            app,
            Method::POST,
            &format!("/tenants/{tenant}/invitations"),
            owner_session,
            Some(json!({ "email": email, "membership_role": "member" })),
        )
        .await;
        assert_eq!(joined.status(), StatusCode::CREATED);
        session
    }

    async fn permissions(app: &Router, session: &str, tenant: &str) -> Value {
        decode(
            send(
                app,
                Method::GET,
                &format!("/tenants/{tenant}/permissions"),
                session,
                None,
            )
            .await,
        )
        .await
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_member_with_no_role_holds_nothing_and_an_owner_holds_the_tenant_vocabulary(
        pool: PgPool,
    ) {
        let communication = Arc::new(TestCommunication::default());
        let app = authorization_app(pool.clone(), communication.clone());
        let (owner_session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let member_session = member(
            &app,
            &communication,
            &owner_session,
            &tenant,
            "member@example.test",
        )
        .await;

        let held = permissions(&app, &owner_session, &tenant).await;
        assert_eq!(
            held["permissions"].as_array().unwrap().len(),
            41,
            "a Tenant owner holds everything except platform authority"
        );
        assert!(
            !held["permissions"]
                .as_array()
                .unwrap()
                .contains(&json!("platform:write"))
        );

        let catalog: Value = decode(
            send(
                &app,
                Method::GET,
                &format!("/tenants/{tenant}/permission-catalog"),
                &owner_session,
                None,
            )
            .await,
        )
        .await;
        let catalog = catalog.as_array().unwrap();
        assert_eq!(catalog.len(), 42);
        let realm_write = catalog
            .iter()
            .find(|entry| entry["code"] == "realm:write")
            .unwrap();
        assert_eq!(realm_write["title"], "Manage Realms");
        assert_eq!(
            realm_write["description"],
            "Create, update, disable, and administer Realms."
        );
        assert_eq!(realm_write["composable"], true);
        let platform_write = catalog
            .iter()
            .find(|entry| entry["code"] == "platform:write")
            .unwrap();
        assert_eq!(platform_write["composable"], false);

        // Membership alone confers no authority. The mapping exists, so the Tenant is visible,
        // but nothing may be done in it.
        let held = permissions(&app, &member_session, &tenant).await;
        assert_eq!(held["permissions"], json!([]));
        let refused = send(
            &app,
            Method::GET,
            &format!("/tenants/{tenant}/groups"),
            &member_session,
            None,
        )
        .await;
        assert_eq!(refused.status(), StatusCode::NOT_FOUND);
        let refused = send(
            &app,
            Method::GET,
            &format!("/tenants/{tenant}/permission-catalog"),
            &member_session,
            None,
        )
        .await;
        assert_eq!(refused.status(), StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn authority_is_the_union_of_direct_and_group_derived_mappings(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = authorization_app(pool.clone(), communication.clone());
        let (owner_session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let member_session = member(
            &app,
            &communication,
            &owner_session,
            &tenant,
            "member@example.test",
        )
        .await;
        let member_id = user_id(&pool, "member@example.test").await;
        let set = built_in_set(&pool, &tenant).await;

        // Direct: an auditor role, which reads but does not write.
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/role-mappings/users"),
            &owner_session,
            Some(json!({
                "user_id": member_id,
                "role_id": "rol_builtin_auditor",
                "resource_set_id": set,
                "expected_resource_set_revision": 1
            })),
        )
        .await;

        let direct = permissions(&app, &member_session, &tenant).await;
        let direct_count = direct["permissions"].as_array().unwrap().len();
        assert!(direct_count > 0);
        let group_listing = send(
            &app,
            Method::GET,
            &format!("/tenants/{tenant}/groups"),
            &member_session,
            None,
        )
        .await;
        assert_eq!(
            group_listing.status(),
            StatusCode::OK,
            "the auditor role reads groups"
        );
        let create_group = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/groups"),
            &member_session,
            Some(json!({ "name": "Theirs", "slug": "theirs" })),
        )
        .await;
        assert_eq!(create_group.status(), StatusCode::NOT_FOUND);

        // Group-derived: a Group carrying the developer role, which the member joins.
        let group: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/groups"),
                &owner_session,
                Some(json!({ "name": "Engineering", "slug": "engineering" })),
            )
            .await,
        )
        .await;
        let group_id = group["id"].as_str().unwrap();
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/role-mappings/groups"),
            &owner_session,
            Some(json!({
                "group_id": group_id,
                "role_id": "rol_builtin_developer",
                "resource_set_id": set,
                "expected_resource_set_revision": 1
            })),
        )
        .await;
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/groups/{group_id}/users"),
            &owner_session,
            Some(json!({ "user_id": member_id })),
        )
        .await;

        // The union is strictly larger than either source alone.
        let union = permissions(&app, &member_session, &tenant).await;
        assert!(
            union["permissions"].as_array().unwrap().len() > direct_count,
            "Group-derived authority must add to direct authority, not replace it"
        );

        // Leaving the Group withdraws exactly what the Group conferred.
        let removed = send(
            &app,
            Method::DELETE,
            &format!("/tenants/{tenant}/groups/{group_id}/users/{member_id}"),
            &owner_session,
            None,
        )
        .await;
        assert_eq!(removed.status(), StatusCode::NO_CONTENT);
        let after = permissions(&app, &member_session, &tenant).await;
        assert_eq!(
            after["permissions"].as_array().unwrap().len(),
            direct_count,
            "removing a member from a Group must not touch their direct authority"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_role_applies_only_over_the_resources_its_set_resolves_to(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = authorization_app(pool.clone(), communication.clone());
        let (owner_session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let member_session = member(
            &app,
            &communication,
            &owner_session,
            &tenant,
            "member@example.test",
        )
        .await;
        let member_id = user_id(&pool, "member@example.test").await;

        let production: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms"),
                &owner_session,
                Some(json!({
                    "slug": "production",
                    "name": "Production"
                })),
            )
            .await,
        )
        .await;
        let staging: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms"),
                &owner_session,
                Some(json!({
                    "slug": "staging",
                    "name": "Staging"
                })),
            )
            .await,
        )
        .await;

        // A set naming one Realm, and a role over exactly that set.
        let set: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/resource-sets"),
                &owner_session,
                Some(json!({
                    "name": "Staging only",
                    "resources": [{
                        "kind": "realm", "selector": "exact", "realm_id": staging["id"]
                    }]
                })),
            )
            .await,
        )
        .await;
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/role-mappings/users"),
            &owner_session,
            Some(json!({
                "user_id": member_id,
                "role_id": "rol_builtin_realm_administrator",
                "resource_set_id": set["id"],
                "expected_resource_set_revision": 1
            })),
        )
        .await;

        // Reading the Realm inside the set works; the other Realm is not disclosed at all.
        let permitted = send(
            &app,
            Method::GET,
            &format!(
                "/tenants/{tenant}/realms/{}",
                staging["id"].as_str().unwrap()
            ),
            &member_session,
            None,
        )
        .await;
        assert_eq!(permitted.status(), StatusCode::OK);

        let refused = send(
            &app,
            Method::GET,
            &format!(
                "/tenants/{tenant}/realms/{}",
                production["id"].as_str().unwrap()
            ),
            &member_session,
            None,
        )
        .await;
        assert_eq!(
            refused.status(),
            StatusCode::NOT_FOUND,
            "a role over one Realm is not authority over another"
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn revoked_and_expired_authority_stops_applying_immediately(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = authorization_app(pool.clone(), communication.clone());
        let (owner_session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let member_session = member(
            &app,
            &communication,
            &owner_session,
            &tenant,
            "member@example.test",
        )
        .await;
        let member_id = user_id(&pool, "member@example.test").await;
        let set = built_in_set(&pool, &tenant).await;

        let mapping: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/role-mappings/users"),
                &owner_session,
                Some(json!({
                    "user_id": member_id,
                    "role_id": "rol_builtin_auditor",
                    "resource_set_id": set,
                    "expected_resource_set_revision": 1
                })),
            )
            .await,
        )
        .await;
        let mapping_id = mapping["mapping_id"].as_str().unwrap();

        let allowed = send(
            &app,
            Method::GET,
            &format!("/tenants/{tenant}/groups"),
            &member_session,
            None,
        )
        .await;
        assert_eq!(allowed.status(), StatusCode::OK);

        // Revoked on one request, refused on the very next: the decision is made inside the
        // transaction that serves it, not from anything the session cached at login.
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/role-mappings/users/{mapping_id}/revoke"),
            &owner_session,
            None,
        )
        .await;
        let refused = send(
            &app,
            Method::GET,
            &format!("/tenants/{tenant}/groups"),
            &member_session,
            None,
        )
        .await;
        assert_eq!(refused.status(), StatusCode::NOT_FOUND);

        // An expired mapping is inert for the same reason, without anything having swept it.
        // Backdated so the row can later be expired without tripping the
        // `expires_at > created_at` CHECK, which is what stops an expiry being set before the
        // grant existed.
        sqlx::query(
            "INSERT INTO user_role_mappings(
                id, user_id, role_id, tenant_id, resource_set_id, created_at, expires_at
             ) VALUES('urm_expired', $1, 'rol_builtin_auditor', $2, $3,
                      NOW()-INTERVAL '2 hours', NOW()+INTERVAL '1 hour')",
        )
        .bind(&member_id)
        .bind(&tenant)
        .bind(&set)
        .execute(&pool)
        .await
        .unwrap();
        let allowed = send(
            &app,
            Method::GET,
            &format!("/tenants/{tenant}/groups"),
            &member_session,
            None,
        )
        .await;
        assert_eq!(allowed.status(), StatusCode::OK);

        sqlx::query(
            "UPDATE user_role_mappings SET expires_at=NOW()-INTERVAL '1 hour'
             WHERE id='urm_expired'",
        )
        .execute(&pool)
        .await
        .unwrap();
        let refused = send(
            &app,
            Method::GET,
            &format!("/tenants/{tenant}/groups"),
            &member_session,
            None,
        )
        .await;
        assert_eq!(refused.status(), StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_disabled_group_confers_nothing(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = authorization_app(pool.clone(), communication.clone());
        let (owner_session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let member_session = member(
            &app,
            &communication,
            &owner_session,
            &tenant,
            "member@example.test",
        )
        .await;
        let member_id = user_id(&pool, "member@example.test").await;
        let set = built_in_set(&pool, &tenant).await;

        let group: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/groups"),
                &owner_session,
                Some(json!({ "name": "Engineering", "slug": "engineering" })),
            )
            .await,
        )
        .await;
        let group_id = group["id"].as_str().unwrap();
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/role-mappings/groups"),
            &owner_session,
            Some(json!({
                "group_id": group_id,
                "role_id": "rol_builtin_auditor",
                "resource_set_id": set,
                "expected_resource_set_revision": 1
            })),
        )
        .await;
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/groups/{group_id}/users"),
            &owner_session,
            Some(json!({ "user_id": member_id })),
        )
        .await;

        let held = permissions(&app, &member_session, &tenant).await;
        assert!(!held["permissions"].as_array().unwrap().is_empty());

        // Disabling the Group withdraws the authority it conferred without touching membership.
        send(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/groups/{group_id}"),
            &owner_session,
            Some(json!({ "expected_revision": 1, "status": "disabled" })),
        )
        .await;
        let held = permissions(&app, &member_session, &tenant).await;
        assert_eq!(held["permissions"], json!([]));
    }

    /// A Realm administrator over one Realm must not be able to hand out authority over another,
    /// nor compose a role stronger than the one they hold.
    #[sqlx::test(migrations = "./migrations")]
    async fn a_scoped_administrator_cannot_grant_beyond_their_own_authority(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = authorization_app(pool.clone(), communication.clone());
        let (owner_session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let admin_session = member(
            &app,
            &communication,
            &owner_session,
            &tenant,
            "admin@example.test",
        )
        .await;
        let admin_id = user_id(&pool, "admin@example.test").await;
        let victim_session = member(
            &app,
            &communication,
            &owner_session,
            &tenant,
            "victim@example.test",
        )
        .await;
        let _ = victim_session;
        let victim_id = user_id(&pool, "victim@example.test").await;

        let staging: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms"),
                &owner_session,
                Some(json!({
                    "slug": "staging", "name": "Staging"
                })),
            )
            .await,
        )
        .await;
        let production: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms"),
                &owner_session,
                Some(json!({
                    "slug": "production", "name": "Production"
                })),
            )
            .await,
        )
        .await;

        let staging_set: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/resource-sets"),
                &owner_session,
                Some(json!({
                    "name": "Staging only",
                    "resources": [{
                        "kind": "realm", "selector": "exact", "realm_id": staging["id"]
                    }]
                })),
            )
            .await,
        )
        .await;
        let production_set: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/resource-sets"),
                &owner_session,
                Some(json!({
                    "name": "Production only",
                    "resources": [{
                        "kind": "realm", "selector": "exact", "realm_id": production["id"]
                    }]
                })),
            )
            .await,
        )
        .await;

        // The administrator holds realm administration over Staging, and nothing over Production.
        let granted = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/role-mappings/users"),
            &owner_session,
            Some(json!({
                "user_id": admin_id,
                "role_id": "rol_builtin_realm_administrator",
                "resource_set_id": staging_set["id"],
                "expected_resource_set_revision": 1
            })),
        )
        .await;
        assert_eq!(granted.status(), StatusCode::CREATED);

        // Same role, same permissions, but over a Realm they have no authority over.
        let escalation = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/role-mappings/users"),
            &admin_session,
            Some(json!({
                "user_id": victim_id,
                "role_id": "rol_builtin_realm_administrator",
                "resource_set_id": production_set["id"],
                "expected_resource_set_revision": 1
            })),
        )
        .await;
        assert_eq!(escalation.status(), StatusCode::FORBIDDEN);

        // The identical grant over the Realm they do administer is allowed, so the guard is
        // scoped rather than a blanket refusal.
        let permitted = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/role-mappings/users"),
            &admin_session,
            Some(json!({
                "user_id": victim_id,
                "role_id": "rol_builtin_realm_administrator",
                "resource_set_id": staging_set["id"],
                "expected_resource_set_revision": 1
            })),
        )
        .await;
        assert_eq!(permitted.status(), StatusCode::CREATED);

        // Composing a role needs Tenant-wide authority, so give the administrator exactly
        // `role:write` and `realm:read` there and nothing more.
        let delegator: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/roles"),
                &owner_session,
                Some(json!({
                    "code": "delegator",
                    "name": "Delegator",
                    "permissions": ["role:write", "realm:read"]
                })),
            )
            .await,
        )
        .await;
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/role-mappings/users"),
            &owner_session,
            Some(json!({
                "user_id": admin_id,
                "role_id": delegator["id"],
                "resource_set_id": built_in_set(&pool, &tenant).await,
                "expected_resource_set_revision": 1
            })),
        )
        .await;

        // Composing from what they hold is allowed.
        let allowed = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/roles"),
            &admin_session,
            Some(json!({
                "code": "realm_viewer",
                "name": "Realm Viewer",
                "permissions": ["realm:read"]
            })),
        )
        .await;
        assert_eq!(allowed.status(), StatusCode::CREATED);

        // Composing from a permission they do not hold is refused.
        let composed = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/roles"),
            &admin_session,
            Some(json!({
                "code": "billing_master",
                "name": "Billing Master",
                "permissions": ["user:write"]
            })),
        )
        .await;
        assert_eq!(composed.status(), StatusCode::FORBIDDEN);
        let minted: i64 =
            sqlx::query_scalar("SELECT count(*) FROM roles WHERE code='billing_master'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(minted, 0);
    }

    /// Editing a resource set widens every mapping over it, so the edit is measured against what
    /// those mappings already confer.
    #[sqlx::test(migrations = "./migrations")]
    async fn a_set_cannot_be_widened_past_the_editors_own_authority(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = authorization_app(pool.clone(), communication.clone());
        let (owner_session, tenant) = owner(&app, &communication, "owner@example.test").await;
        let admin_session = member(
            &app,
            &communication,
            &owner_session,
            &tenant,
            "admin@example.test",
        )
        .await;
        let admin_id = user_id(&pool, "admin@example.test").await;

        let staging: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms"),
                &owner_session,
                Some(json!({
                    "slug": "staging", "name": "Staging"
                })),
            )
            .await,
        )
        .await;
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms"),
            &owner_session,
            Some(json!({
                "slug": "production", "name": "Production"
            })),
        )
        .await;

        let set: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/resource-sets"),
                &owner_session,
                Some(json!({
                    "name": "Staging only",
                    "resources": [{
                        "kind": "realm", "selector": "exact", "realm_id": staging["id"]
                    }]
                })),
            )
            .await,
        )
        .await;
        let set_id = set["id"].as_str().unwrap();

        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/role-mappings/users"),
            &owner_session,
            Some(json!({
                "user_id": admin_id,
                "role_id": "rol_builtin_realm_administrator",
                "resource_set_id": set_id,
                "expected_resource_set_revision": 1
            })),
        )
        .await;

        // Widening their own set to every Realm would silently promote the mapping they hold.
        let widened = send(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/resource-sets/{set_id}"),
            &admin_session,
            Some(json!({
                "expected_revision": 1,
                "resources": [{ "kind": "realm", "selector": "all_of_kind" }]
            })),
        )
        .await;
        assert_eq!(widened.status(), StatusCode::FORBIDDEN);

        // The set is unchanged, so the refusal rolled the whole edit back rather than leaving it
        // half applied.
        let selectors: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT selector, realm_id FROM resource_set_resource_mappings WHERE resource_set_id=$1",
        )
        .bind(set_id)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(selectors.len(), 1);
        assert_eq!(selectors[0].0, "exact");
        assert_eq!(selectors[0].1.as_deref(), staging["id"].as_str());

        let revision: i64 = sqlx::query_scalar("SELECT revision FROM resource_sets WHERE id=$1")
            .bind(set_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(revision, 1, "a refused edit must not consume a revision");
    }
}
