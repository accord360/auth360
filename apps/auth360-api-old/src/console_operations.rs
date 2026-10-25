//! Safe operational projections; every read resolves current management authority.
use crate::{
    AppState,
    context::ManagementRequestContext,
    contracts::permissions::ConsolePermission as Permission,
    domain::new_id,
    error::KernelError,
    management_authorization::{AuthorityTarget, require_permission, require_tenant_mapping},
    management_identity::no_store_headers,
    plane_audit::{self, AuditActor, AuditEvent, AuditTarget},
    realm_identity::require_realm_authority,
};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::HeaderMap,
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, Transaction};

pub(crate) fn self_service_router() -> Router<AppState> {
    Router::new()
        .route("/account/sessions", get(account_sessions))
        .route(
            "/account/sessions/{session_id}/revoke",
            post(revoke_account_session),
        )
        .route(
            "/account/sessions/revoke-all",
            post(revoke_account_sessions),
        )
        .route("/account/notifications", get(notifications))
        .route(
            "/account/notifications/{notification_id}/read",
            post(read_notification),
        )
        .route(
            "/account/notifications/read-all",
            post(read_all_notifications),
        )
}
pub(crate) fn router() -> Router<AppState> {
    routes("/tenants/{tenant_id}/realms/{realm_id}")
        .route("/tenants/{tenant_id}/overview", get(tenant_overview))
        .route("/tenants/{tenant_id}/audit-events", get(tenant_audit))
}
pub(crate) fn standalone_router() -> Router<AppState> {
    routes("/realm/{realm_id}")
}
fn routes(prefix: &str) -> Router<AppState> {
    Router::new()
        .route(&format!("{prefix}/overview"), get(realm_overview))
        .route(&format!("{prefix}/audit-events"), get(realm_audit))
        .route(
            &format!("{prefix}/users/{{realm_user_id}}/sessions"),
            get(realm_sessions),
        )
        .route(
            &format!("{prefix}/users/{{realm_user_id}}/sessions/{{session_id}}/revoke"),
            post(revoke_realm_session),
        )
        .route(
            &format!("{prefix}/users/{{realm_user_id}}/sessions/revoke-all"),
            post(revoke_realm_sessions),
        )
}
#[derive(Default, Deserialize)]
struct Scope {
    tenant_id: Option<String>,
    realm_id: Option<String>,
    realm_user_id: Option<String>,
    session_id: Option<String>,
    notification_id: Option<String>,
}
#[derive(Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in=Query)]
struct PageQuery {
    cursor: Option<String>,
    limit: Option<u16>,
    event_type: Option<String>,
    outcome: Option<String>,
}
#[derive(Serialize, Deserialize)]
struct Cursor {
    context: String,
    at: DateTime<Utc>,
    id: String,
}
impl PageQuery {
    fn validate(&self, context: &str) -> Result<(i64, Option<Cursor>), KernelError> {
        let limit = self.limit.unwrap_or(25);
        if !(1..=100).contains(&limit) {
            return Err(KernelError::field_validation(
                "limit",
                "Use a page size between 1 and 100",
            ));
        }
        if self.event_type.as_ref().is_some_and(|s| {
            s.is_empty()
                || s.len() > 127
                || !s
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_.".contains(&c))
        }) || self
            .outcome
            .as_deref()
            .is_some_and(|s| !["succeeded", "failed", "denied"].contains(&s))
        {
            return Err(KernelError::validation("Unsupported activity filter"));
        }
        let cursor = self
            .cursor
            .as_ref()
            .map(|s| {
                let invalid = || {
                    KernelError::field_validation(
                        "cursor",
                        "Invalid cursor for this context and filters",
                    )
                };
                if s.len() > 4096 {
                    return Err(invalid());
                }
                let c: Cursor =
                    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(s).map_err(|_| invalid())?)
                        .map_err(|_| invalid())?;
                if c.context != context || c.id.len() > 128 {
                    return Err(invalid());
                }
                Ok(c)
            })
            .transpose()?;
        Ok((i64::from(limit), cursor))
    }
    fn context(&self, collection: &str, scope: &Scope, user: &str) -> String {
        format!(
            "{collection}:{user}:{:?}:{:?}:{:?}:{:?}:{:?}",
            scope.tenant_id, scope.realm_id, scope.realm_user_id, self.event_type, self.outcome
        )
    }
}
fn cursor(context: &str, at: DateTime<Utc>, id: &str) -> Result<String, KernelError> {
    Ok(URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&Cursor {
            context: context.into(),
            at,
            id: id.into(),
        })
        .map_err(|_| KernelError::Internal)?,
    ))
}
async fn authorize(
    conn: &mut PgConnection,
    ctx: &ManagementRequestContext,
    scope: &Scope,
    permission: Permission,
) -> Result<(), KernelError> {
    if let Some(realm) = &scope.realm_id {
        require_realm_authority(conn, ctx, scope.tenant_id.as_deref(), realm, permission).await
    } else if let Some(tenant) = &scope.tenant_id {
        require_permission(conn, ctx, tenant, permission, AuthorityTarget::Tenant)
            .await
            .map(|_| ())
    } else {
        Err(KernelError::not_found("context"))
    }
}
async fn permitted(
    conn: &mut PgConnection,
    c: &ManagementRequestContext,
    p: &Scope,
    permission: Permission,
) -> Result<bool, KernelError> {
    match authorize(conn, c, p, permission).await {
        Ok(()) => Ok(true),
        Err(e) if is_denied(&e) => Ok(false),
        Err(e) => Err(e),
    }
}
fn is_denied(error: &KernelError) -> bool {
    matches!(error, KernelError::NotFound(_) | KernelError::Forbidden(_))
}

#[derive(Serialize, utoipa::ToSchema)]
struct SummarySection {
    code: String,
    state: String,
    count: Option<i64>,
}
#[derive(Serialize, utoipa::ToSchema)]
struct OperationsOverview {
    sections: Vec<SummarySection>,
}
async fn overview(
    state: &AppState,
    ctx: &ManagementRequestContext,
    scope: &Scope,
) -> Result<OperationsOverview, KernelError> {
    let mut conn = state.db().acquire().await?;
    if scope.realm_id.is_some() {
        authorize(&mut conn, ctx, scope, Permission::RealmRead).await?;
    } else {
        require_tenant_mapping(
            &mut conn,
            &ctx.user_id,
            scope.tenant_id.as_deref().ok_or(KernelError::Internal)?,
        )
        .await?;
    }
    let definitions: Vec<(&str, Permission, &str)> = if scope.realm_id.is_some() {
        vec![
            (
                "users",
                Permission::UserRead,
                "SELECT count(*) FROM realm_users WHERE deleted_at IS NULL AND realm_id=$1",
            ),
            (
                "groups",
                Permission::GroupRead,
                "SELECT count(*) FROM realm_groups WHERE realm_id=$1",
            ),
            (
                "clients",
                Permission::ClientRead,
                "SELECT count(*) FROM oauth_clients WHERE deleted_at IS NULL AND realm_id=$1",
            ),
            (
                "resources",
                Permission::ResourceRead,
                "SELECT count(*) FROM resource_servers WHERE realm_id=$1",
            ),
            (
                "roles",
                Permission::RoleRead,
                "SELECT count(*) FROM realm_roles WHERE realm_id=$1",
            ),
        ]
    } else {
        vec![
            (
                "realms",
                Permission::RealmRead,
                "SELECT count(*) FROM tenant_realm_mappings WHERE tenant_id=$1",
            ),
            (
                "users",
                Permission::UserRead,
                "SELECT count(*) FROM tenant_user_mappings WHERE tenant_id=$1 AND status='active'",
            ),
            (
                "groups",
                Permission::GroupRead,
                "SELECT count(*) FROM groups WHERE tenant_id=$1",
            ),
        ]
    };
    let mut sections = Vec::new();
    for (code, permission, sql) in definitions {
        let (status, count) = match authorize(&mut conn, ctx, scope, permission).await {
            Ok(()) => match sqlx::query_scalar::<_, i64>(sql)
                .bind(scope.realm_id.as_ref().or(scope.tenant_id.as_ref()))
                .fetch_one(&mut *conn)
                .await
            {
                Ok(n) => ("available", Some(n)),
                Err(error) => {
                    tracing::error!(%error,"operational summary unavailable");
                    ("unavailable", None)
                }
            },
            Err(e) if is_denied(&e) => ("permission_required", None),
            Err(e) => {
                tracing::error!(%e,"summary authority unavailable");
                ("unavailable", None)
            }
        };
        sections.push(SummarySection {
            code: code.into(),
            state: status.into(),
            count,
        });
    }
    Ok(OperationsOverview { sections })
}
#[utoipa::path(get,path="/tenants/{tenant_id}/overview",params(("tenant_id"=String,Path)),responses((status=200,description="Permitted live summaries",body=OperationsOverview)),security(("managementSession"=[])))]
async fn tenant_overview(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
    Path(p): Path<Scope>,
) -> Result<(HeaderMap, Json<OperationsOverview>), KernelError> {
    Ok((no_store_headers(), Json(overview(&s, &c, &p).await?)))
}
#[utoipa::path(get,path="/tenants/{tenant_id}/realms/{realm_id}/overview",params(("tenant_id"=String,Path),("realm_id"=String,Path)),responses((status=200,description="Permitted live summaries",body=OperationsOverview)),security(("managementSession"=[])))]
async fn realm_overview(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
    Path(p): Path<Scope>,
) -> Result<(HeaderMap, Json<OperationsOverview>), KernelError> {
    Ok((no_store_headers(), Json(overview(&s, &c, &p).await?)))
}

#[derive(Serialize, sqlx::FromRow, utoipa::ToSchema)]
struct Activity {
    id: String,
    plane: String,
    actor_id: Option<String>,
    event_type: String,
    outcome: String,
    target_kind: String,
    occurred_at: DateTime<Utc>,
}
#[derive(sqlx::FromRow)]
struct EventSource {
    id: String,
    actor_user_id: Option<String>,
    actor_tenant_id: Option<String>,
    target_realm_id: Option<String>,
    target_client_id: Option<String>,
}
async fn can_read_event(
    conn: &mut PgConnection,
    ctx: &ManagementRequestContext,
    event: &EventSource,
) -> Result<bool, KernelError> {
    let tenant = if let Some(realm) = &event.target_realm_id {
        sqlx::query_scalar::<_, String>(
            "SELECT tenant_id FROM tenant_realm_mappings WHERE realm_id=$1",
        )
        .bind(realm)
        .fetch_optional(&mut *conn)
        .await?
    } else {
        event.actor_tenant_id.clone()
    };
    let result = if let Some(realm) = &event.target_realm_id {
        if let (Some(t), Some(client)) = (&tenant, &event.target_client_id) {
            require_permission(
                conn,
                ctx,
                t,
                Permission::AuditRead,
                AuthorityTarget::Client {
                    realm_id: realm,
                    client_id: client,
                },
            )
            .await
            .map(|_| ())
        } else {
            require_realm_authority(conn, ctx, tenant.as_deref(), realm, Permission::AuditRead)
                .await
        }
    } else if let Some(t) = tenant {
        require_permission(
            conn,
            ctx,
            &t,
            Permission::AuditRead,
            AuthorityTarget::Tenant,
        )
        .await
        .map(|_| ())
    } else if event.actor_user_id.as_deref() == Some(&ctx.user_id) {
        return Ok(true);
    } else {
        return Ok(false);
    };
    match result {
        Ok(()) => Ok(true),
        Err(e) if is_denied(&e) => Ok(false),
        Err(e) => Err(e),
    }
}
#[derive(Serialize, utoipa::ToSchema)]
struct ActivityPage {
    items: Vec<Activity>,
    next_cursor: Option<String>,
}
async fn audit(
    state: &AppState,
    ctx: &ManagementRequestContext,
    p: &Scope,
    q: PageQuery,
) -> Result<ActivityPage, KernelError> {
    let context = q.context("audit", p, &ctx.user_id);
    let (limit, after) = q.validate(&context)?;
    let mut conn = state.db().acquire().await?;
    authorize(&mut conn, ctx, p, Permission::AuditRead).await?;
    let rows:Vec<Activity>=sqlx::query_as("SELECT id,plane,COALESCE(actor_user_id,actor_realm_user_id) AS actor_id,event_type,outcome,target_kind,occurred_at FROM plane_audit_events WHERE ($1::text IS NULL OR target_realm_id=$1) AND ($1::text IS NOT NULL OR actor_tenant_id=$2 OR target_realm_id IN (SELECT realm_id FROM tenant_realm_mappings WHERE tenant_id=$2)) AND ($3::text IS NULL OR event_type=$3) AND ($4::text IS NULL OR outcome=$4) AND ($5::timestamptz IS NULL OR (occurred_at,id)<($5,$6)) ORDER BY occurred_at DESC,id DESC LIMIT $7")
        .bind(&p.realm_id).bind(&p.tenant_id).bind(&q.event_type).bind(&q.outcome).bind(after.as_ref().map(|c|c.at)).bind(after.as_ref().map(|c|&c.id)).bind(limit+1).fetch_all(&mut *conn).await?;
    let more = rows.len() > limit as usize;
    let mut items = Vec::new();
    let mut last = None;
    for row in rows.into_iter().take(limit as usize) {
        last = Some((row.occurred_at, row.id.clone()));
        let source:EventSource=sqlx::query_as("SELECT id,actor_user_id,actor_tenant_id,target_realm_id,target_client_id FROM plane_audit_events WHERE id=$1").bind(&row.id).fetch_one(&mut *conn).await?;
        if can_read_event(&mut conn, ctx, &source).await? {
            items.push(row)
        }
    }
    let next_cursor = if more {
        last.map(|(at, id)| cursor(&context, at, &id)).transpose()?
    } else {
        None
    };
    Ok(ActivityPage { items, next_cursor })
}
#[utoipa::path(get,path="/tenants/{tenant_id}/audit-events",params(("tenant_id"=String,Path),PageQuery),responses((status=200,description="Safe activity",body=ActivityPage)),security(("managementSession"=[])))]
async fn tenant_audit(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
    Path(p): Path<Scope>,
    Query(q): Query<PageQuery>,
) -> Result<(HeaderMap, Json<ActivityPage>), KernelError> {
    Ok((no_store_headers(), Json(audit(&s, &c, &p, q).await?)))
}
#[utoipa::path(get,path="/tenants/{tenant_id}/realms/{realm_id}/audit-events",params(("tenant_id"=String,Path),("realm_id"=String,Path),PageQuery),responses((status=200,description="Safe activity",body=ActivityPage)),security(("managementSession"=[])))]
async fn realm_audit(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
    Path(p): Path<Scope>,
    Query(q): Query<PageQuery>,
) -> Result<(HeaderMap, Json<ActivityPage>), KernelError> {
    Ok((no_store_headers(), Json(audit(&s, &c, &p, q).await?)))
}

#[derive(Serialize, sqlx::FromRow, utoipa::ToSchema)]
struct SessionMetadata {
    id: String,
    authentication_method: String,
    authenticated_at: DateTime<Utc>,
    last_activity_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    current: bool,
}
#[derive(Serialize, utoipa::ToSchema)]
struct SessionPage {
    can_revoke: bool,
    can_revoke_all: bool,
    items: Vec<SessionMetadata>,
    next_cursor: Option<String>,
}
async fn sessions(
    s: &AppState,
    c: &ManagementRequestContext,
    p: &Scope,
    q: PageQuery,
) -> Result<SessionPage, KernelError> {
    if q.event_type.is_some() || q.outcome.is_some() {
        return Err(KernelError::validation(
            "Activity filters do not apply to sessions",
        ));
    }
    let context = q.context("sessions", p, &c.user_id);
    let (limit, after) = q.validate(&context)?;
    let mut conn = s.db().acquire().await?;
    let rows = if let Some(realm) = &p.realm_id {
        authorize(&mut conn, c, p, Permission::UserSessionRead).await?;
        require_realm_user(
            &mut conn,
            realm,
            p.realm_user_id.as_deref().ok_or(KernelError::Internal)?,
        )
        .await?;
        sqlx::query_as("SELECT id,authentication_method,authenticated_at,last_activity_at,expires_at,revoked_at,FALSE AS current FROM realm_user_sessions WHERE realm_id=$1 AND realm_user_id=$2 AND ($3::timestamptz IS NULL OR (authenticated_at,id)<($3,$4)) ORDER BY authenticated_at DESC,id DESC LIMIT $5")
            .bind(realm).bind(&p.realm_user_id).bind(after.as_ref().map(|c|c.at)).bind(after.as_ref().map(|c|&c.id)).bind(limit+1).fetch_all(&mut *conn).await?
    } else {
        sqlx::query_as("SELECT id,authentication_method,authenticated_at,last_activity_at,expires_at,revoked_at,id=$6 AS current FROM user_sessions WHERE user_id=$1 AND ($2::timestamptz IS NULL OR (authenticated_at,id)<($2,$3)) ORDER BY authenticated_at DESC,id DESC LIMIT $4 OFFSET $5")
            .bind(&c.user_id).bind(after.as_ref().map(|c|c.at)).bind(after.as_ref().map(|c|&c.id)).bind(limit+1).bind(0_i64).bind(&c.session_id).fetch_all(&mut *conn).await?
    };
    let mut items: Vec<SessionMetadata> = rows;
    let more = items.len() > limit as usize;
    items.truncate(limit as usize);
    let next_cursor = if more {
        items
            .last()
            .map(|r| cursor(&context, r.authenticated_at, &r.id))
            .transpose()?
    } else {
        None
    };
    let can_revoke = if p.realm_id.is_some() {
        permitted(&mut conn, c, p, Permission::UserSessionRevoke).await?
    } else {
        true
    };
    let can_revoke_all = if p.realm_id.is_some() {
        permitted(&mut conn, c, p, Permission::UserSessionRevokeAll).await?
    } else {
        true
    };
    Ok(SessionPage {
        items,
        next_cursor,
        can_revoke,
        can_revoke_all,
    })
}
async fn require_realm_user(
    conn: &mut PgConnection,
    realm: &str,
    user: &str,
) -> Result<(), KernelError> {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM realm_users WHERE deleted_at IS NULL AND realm_id=$1 AND id=$2)")
            .bind(realm)
            .bind(user)
            .fetch_one(conn)
            .await?;
    if exists {
        Ok(())
    } else {
        Err(KernelError::not_found("user"))
    }
}
#[derive(Serialize, utoipa::ToSchema)]
struct MutationResult {
    changed: i64,
}
async fn revoke(
    s: &AppState,
    c: &ManagementRequestContext,
    p: &Scope,
    all: bool,
) -> Result<MutationResult, KernelError> {
    let mut tx = s.db().begin().await?;
    let mut refresh_changed = 0;
    let changed = if let Some(realm) = &p.realm_id {
        // Match OAuth issuance's authority lock so an exchange cannot race revocation.
        sqlx::query("SELECT id FROM realms WHERE id=$1 FOR NO KEY UPDATE")
            .bind(realm)
            .execute(&mut *tx)
            .await?;
        authorize(
            &mut tx,
            c,
            p,
            if all {
                Permission::UserSessionRevokeAll
            } else {
                Permission::UserSessionRevoke
            },
        )
        .await?;
        require_realm_user(
            &mut tx,
            realm,
            p.realm_user_id.as_deref().ok_or(KernelError::Internal)?,
        )
        .await?;
        if !all {
            let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM realm_user_sessions WHERE realm_id=$1 AND realm_user_id=$2 AND id=$3)").bind(realm).bind(&p.realm_user_id).bind(&p.session_id).fetch_one(&mut *tx).await?;
            if !exists {
                return Err(KernelError::not_found("session"));
            }
        }
        let count=sqlx::query("UPDATE realm_user_sessions SET revoked_at=NOW(),revocation_reason='administrative',revision=revision+1 WHERE realm_id=$1 AND realm_user_id=$2 AND ($3::text IS NULL OR id=$3) AND revoked_at IS NULL")
            .bind(realm).bind(&p.realm_user_id).bind(if all{None}else{p.session_id.as_ref()}).execute(&mut *tx).await?.rows_affected();
        refresh_changed = sqlx::query("UPDATE refresh_families SET status='revoked',revoked_at=NOW(),revocation_reason='session_revoked' WHERE realm_id=$1 AND realm_user_id=$2 AND ($3::text IS NULL OR realm_user_session_id=$3) AND status='active'")
            .bind(realm).bind(&p.realm_user_id).bind(if all{None}else{p.session_id.as_ref()}).execute(&mut *tx).await?.rows_affected();
        count
    } else {
        // Serialize own-account revocations with credential and lifecycle mutations.
        sqlx::query("SELECT id FROM users WHERE id=$1 FOR NO KEY UPDATE")
            .bind(&c.user_id)
            .execute(&mut *tx)
            .await?;
        if !all {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM user_sessions WHERE user_id=$1 AND id=$2)",
            )
            .bind(&c.user_id)
            .bind(&p.session_id)
            .fetch_one(&mut *tx)
            .await?;
            if !exists {
                return Err(KernelError::not_found("session"));
            }
        }
        sqlx::query("UPDATE user_sessions SET revoked_at=NOW(),revocation_reason='administrative',revision=revision+1 WHERE user_id=$1 AND ($2::text IS NULL OR id=$2) AND revoked_at IS NULL")
            .bind(&c.user_id).bind(if all{None}else{p.session_id.as_ref()}).execute(&mut *tx).await?.rows_affected()
    };
    if changed > 0 || refresh_changed > 0 {
        plane_audit::append(
            &mut tx,
            AuditActor::management(c, p.tenant_id.as_deref()),
            AuditEvent::new(
                if all {
                    "sessions.revoked_all"
                } else {
                    "session.revoked"
                },
                AuditTarget {
                    kind: if p.realm_id.is_some() {
                        "realm_user"
                    } else {
                        "user"
                    },
                    id: p.realm_user_id.as_deref().unwrap_or(&c.user_id),
                    realm_id: p.realm_id.as_deref(),
                    client_id: None,
                },
            ),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(MutationResult {
        changed: changed as i64,
    })
}

/// Bounded on-demand delivery; locks are held until source delivery commits.
async fn deliver(tx: &mut Transaction<'_, Postgres>) -> Result<(), KernelError> {
    let events:Vec<EventSource>=sqlx::query_as("SELECT e.id,e.actor_user_id,e.actor_tenant_id,e.target_realm_id,e.target_client_id FROM console_notification_outbox o JOIN plane_audit_events e ON e.id=o.event_id WHERE o.delivered_at IS NULL ORDER BY o.created_at,o.event_id LIMIT 100 FOR UPDATE OF o SKIP LOCKED").fetch_all(&mut **tx).await?;
    for event in events {
        let tenant: Option<String> = if let Some(realm) = &event.target_realm_id {
            sqlx::query_scalar("SELECT tenant_id FROM tenant_realm_mappings WHERE realm_id=$1")
                .bind(realm)
                .fetch_optional(&mut **tx)
                .await?
        } else {
            event.actor_tenant_id.clone()
        };
        let recipients:Vec<String>=sqlx::query_scalar("SELECT id FROM users WHERE status='active' AND (id=$1 OR id IN (SELECT user_id FROM tenant_user_mappings WHERE tenant_id=$2 AND status='active') OR id IN (SELECT user_id FROM user_role_mappings WHERE realm_id=$3 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>NOW())))")
            .bind(&event.actor_user_id).bind(&tenant).bind(&event.target_realm_id).fetch_all(&mut **tx).await?;
        for recipient in recipients {
            // Only currently authorized recipients receive a durable event notice.
            let ctx = ManagementRequestContext {
                user_id: recipient.clone(),
                session_id: String::new(),
                selected_tenant_id: None,
                selected_tenant_mapping_id: None,
                authorization_revision: 0,
                session_revision: 0,
            };
            if can_read_event(tx, &ctx, &event).await? {
                sqlx::query("INSERT INTO console_notifications(id,recipient_user_id,source_key,event_id,tenant_id,realm_id,kind) VALUES($1,$2,$3,$4,$5,$6,'security') ON CONFLICT(recipient_user_id,source_key) DO NOTHING")
                    .bind(new_id("ntf")).bind(recipient).bind(format!("audit:{}",event.id)).bind(&event.id).bind(&tenant).bind(&event.target_realm_id).execute(&mut **tx).await?;
            }
        }
        sqlx::query("UPDATE console_notification_outbox SET delivered_at=NOW() WHERE event_id=$1")
            .bind(&event.id)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}
async fn reconcile_setup(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    ctx: &ManagementRequestContext,
) -> Result<(), KernelError> {
    // Serialize reconciliation for a recipient without blocking other recipients.
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR NO KEY UPDATE")
        .bind(&ctx.user_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("INSERT INTO console_notifications(id,recipient_user_id,source_key,kind,lifecycle) SELECT $1,u.id,'password_setup','setup',CASE WHEN u.local_password_allowed AND NOT EXISTS(SELECT 1 FROM user_credentials c WHERE c.user_id=u.id AND c.status='active' AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>NOW())) THEN 'active' ELSE 'resolved' END FROM users u WHERE u.id=$2 ON CONFLICT(recipient_user_id,source_key) DO UPDATE SET lifecycle=EXCLUDED.lifecycle")
        .bind(new_id("ntf")).bind(&ctx.user_id).execute(&mut **tx).await?;
    let realms:Vec<(String,Option<String>)>=sqlx::query_as("SELECT r.id,m.tenant_id FROM realms r LEFT JOIN tenant_realm_mappings m ON m.realm_id=r.id WHERE m.tenant_id IN (SELECT tenant_id FROM tenant_user_mappings WHERE user_id=$1 AND status='active') OR r.id IN (SELECT realm_id FROM user_role_mappings WHERE user_id=$1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>NOW())) OR EXISTS(SELECT 1 FROM user_role_mappings WHERE user_id=$1 AND platform_scoped AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>NOW()))").bind(&ctx.user_id).fetch_all(&mut **tx).await?;
    sqlx::query("UPDATE console_notifications SET lifecycle='resolved',version=version+1 WHERE recipient_user_id=$1 AND kind='setup' AND source_key LIKE 'setup:%' AND lifecycle='active'").bind(&ctx.user_id).execute(&mut **tx).await?;
    for (realm, tenant) in realms {
        let p = Scope {
            realm_id: Some(realm.clone()),
            tenant_id: tenant.clone(),
            ..Scope::default()
        };
        match authorize(tx, ctx, &p, Permission::RealmRead).await {
            Ok(()) => {}
            Err(e) if is_denied(&e) => continue,
            Err(e) => return Err(e),
        }
        if crate::signing::usable_key_count(&mut **tx, state, &realm).await? == 0
            || !crate::discovery::protocol_issuance_ready(&mut **tx, &realm).await?
        {
            sqlx::query("INSERT INTO console_notifications(id,recipient_user_id,source_key,tenant_id,realm_id,kind) VALUES($1,$2,$3,$4,$5,'setup') ON CONFLICT(recipient_user_id,source_key) DO UPDATE SET lifecycle='active'")
                .bind(new_id("ntf")).bind(&ctx.user_id).bind(format!("setup:{realm}")).bind(&tenant).bind(&realm).execute(&mut **tx).await?;
        }
    }
    Ok(())
}
#[derive(sqlx::FromRow)]
struct NoticeRow {
    id: String,
    source_key: String,
    event_id: Option<String>,
    tenant_id: Option<String>,
    realm_id: Option<String>,
    kind: String,
    created_at: DateTime<Utc>,
    read_at: Option<DateTime<Utc>>,
}
#[derive(Serialize, utoipa::ToSchema)]
struct Notice {
    id: String,
    kind: String,
    title: String,
    href: String,
    created_at: DateTime<Utc>,
    read_at: Option<DateTime<Utc>>,
}
#[derive(Serialize, utoipa::ToSchema)]
struct NotificationPage {
    items: Vec<Notice>,
    unread_count: i64,
    next_cursor: Option<String>,
}
async fn authorized_notice(
    conn: &mut PgConnection,
    c: &ManagementRequestContext,
    n: &NoticeRow,
) -> Result<bool, KernelError> {
    if n.source_key == "password_setup" {
        return Ok(true);
    }
    if let Some(event) = &n.event_id {
        let source:Option<EventSource>=sqlx::query_as("SELECT id,actor_user_id,actor_tenant_id,target_realm_id,target_client_id FROM plane_audit_events WHERE id=$1").bind(event).fetch_optional(&mut *conn).await?;
        match source {
            Some(e) => can_read_event(conn, c, &e).await,
            None => Ok(false),
        }
    } else {
        let p = Scope {
            tenant_id: n.tenant_id.clone(),
            realm_id: n.realm_id.clone(),
            ..Scope::default()
        };
        match authorize(conn, c, &p, Permission::RealmRead).await {
            Ok(()) => Ok(true),
            Err(e) if is_denied(&e) => Ok(false),
            Err(e) => Err(e),
        }
    }
}
async fn inbox(
    s: &AppState,
    c: &ManagementRequestContext,
    q: PageQuery,
    mark: Option<Option<&str>>,
) -> Result<NotificationPage, KernelError> {
    if q.event_type.is_some() || q.outcome.is_some() {
        return Err(KernelError::validation(
            "Activity filters do not apply to notifications",
        ));
    }
    let context = q.context("notifications", &Scope::default(), &c.user_id);
    let (limit, after) = q.validate(&context)?;
    let mut tx = s.db().begin().await?;
    deliver(&mut tx).await?;
    reconcile_setup(s, &mut tx, c).await?;
    // Count and paginate after authorization. This includes hidden sources in neither count nor page.
    let rows:Vec<NoticeRow>=sqlx::query_as("SELECT id,source_key,event_id,tenant_id,realm_id,kind,created_at,read_at FROM console_notifications WHERE recipient_user_id=$1 AND lifecycle='active' ORDER BY created_at DESC,id DESC").bind(&c.user_id).fetch_all(&mut *tx).await?;
    let mut items = Vec::new();
    let mut unread_count = 0;
    let mut found = mark.is_none() || mark == Some(None);
    let mut more = false;
    for mut row in rows {
        if !authorized_notice(&mut tx, c, &row).await? {
            continue;
        }
        if let Some(target) = mark
            && (target.is_none() || target == Some(row.id.as_str()))
        {
            found = true;
            row.read_at=Some(sqlx::query_scalar("UPDATE console_notifications SET read_at=COALESCE(read_at,NOW()),version=version+1 WHERE id=$1 AND recipient_user_id=$2 RETURNING read_at").bind(&row.id).bind(&c.user_id).fetch_one(&mut *tx).await?);
        }
        if row.read_at.is_none() {
            unread_count += 1
        }
        if after
            .as_ref()
            .is_some_and(|a| (row.created_at, row.id.as_str()) >= (a.at, a.id.as_str()))
        {
            continue;
        }
        if items.len() >= limit as usize {
            more = true;
            continue;
        }
        let href = if row.source_key == "password_setup" {
            "/account/security".into()
        } else if let Some(realm) = &row.realm_id {
            if let Some(tenant) = &row.tenant_id {
                format!("/tenants/{tenant}/realms/{realm}")
            } else {
                format!("/realm/{realm}")
            }
        } else if let Some(tenant) = &row.tenant_id {
            format!("/tenants/{tenant}")
        } else {
            "/account/sessions".into()
        };
        items.push(Notice {
            id: row.id,
            kind: row.kind.clone(),
            title: if row.source_key == "password_setup" {
                "Set up your password".into()
            } else if row.kind == "setup" {
                "Complete Realm protocol setup".into()
            } else {
                "Security activity recorded".into()
            },
            href,
            created_at: row.created_at,
            read_at: row.read_at,
        });
    }
    if let Some(Some(_)) = mark
        && !found
    {
        return Err(KernelError::not_found("notification"));
    }
    let next_cursor = if more {
        items
            .last()
            .map(|n| cursor(&context, n.created_at, &n.id))
            .transpose()?
    } else {
        None
    };
    tx.commit().await?;
    Ok(NotificationPage {
        items,
        unread_count,
        next_cursor,
    })
}
#[utoipa::path(get,path="/account/notifications",params(PageQuery),responses((status=200,description="Authorized personal inbox",body=NotificationPage)),security(("managementSession"=[])))]
async fn notifications(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
    Query(q): Query<PageQuery>,
) -> Result<(HeaderMap, Json<NotificationPage>), KernelError> {
    Ok((no_store_headers(), Json(inbox(&s, &c, q, None).await?)))
}
#[utoipa::path(post,path="/account/notifications/{notification_id}/read",params(("notification_id"=String,Path)),responses((status=200,description="Read state saved",body=NotificationPage)),security(("managementSession"=[])))]
async fn read_notification(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
    Path(p): Path<Scope>,
) -> Result<(HeaderMap, Json<NotificationPage>), KernelError> {
    Ok((
        no_store_headers(),
        Json(
            inbox(
                &s,
                &c,
                PageQuery {
                    limit: Some(100),
                    ..PageQuery::default()
                },
                Some(Some(
                    p.notification_id.as_deref().ok_or(KernelError::Internal)?,
                )),
            )
            .await?,
        ),
    ))
}
#[utoipa::path(post,path="/account/notifications/read-all",responses((status=200,description="Read state saved",body=NotificationPage)),security(("managementSession"=[])))]
async fn read_all_notifications(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
) -> Result<(HeaderMap, Json<NotificationPage>), KernelError> {
    Ok((
        no_store_headers(),
        Json(inbox(&s, &c, PageQuery::default(), Some(None)).await?),
    ))
}

#[utoipa::path(get,path="/account/sessions",params(PageQuery),responses((status=200,description="Safe session operation",body=SessionPage)),security(("managementSession"=[])))]
async fn account_sessions(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
    Query(q): Query<PageQuery>,
) -> Result<(HeaderMap, Json<SessionPage>), KernelError> {
    let p = Scope::default();
    Ok((no_store_headers(), Json(sessions(&s, &c, &p, q).await?)))
}

#[utoipa::path(post,path="/account/sessions/{session_id}/revoke",params(("session_id"=String,Path)),responses((status=200,description="Safe session operation",body=MutationResult)),security(("managementSession"=[])))]
async fn revoke_account_session(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
    Path(p): Path<Scope>,
) -> Result<(HeaderMap, Json<MutationResult>), KernelError> {
    Ok((no_store_headers(), Json(revoke(&s, &c, &p, false).await?)))
}

#[utoipa::path(post,path="/account/sessions/revoke-all",responses((status=200,description="Safe session operation",body=MutationResult)),security(("managementSession"=[])))]
async fn revoke_account_sessions(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
) -> Result<(HeaderMap, Json<MutationResult>), KernelError> {
    let p = Scope::default();
    Ok((no_store_headers(), Json(revoke(&s, &c, &p, true).await?)))
}

#[utoipa::path(get,path="/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}/sessions",params(("tenant_id"=String,Path),("realm_id"=String,Path),("realm_user_id"=String,Path), PageQuery),responses((status=200,description="Safe session operation",body=SessionPage)),security(("managementSession"=[])))]
async fn realm_sessions(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
    Path(p): Path<Scope>,
    Query(q): Query<PageQuery>,
) -> Result<(HeaderMap, Json<SessionPage>), KernelError> {
    Ok((no_store_headers(), Json(sessions(&s, &c, &p, q).await?)))
}

#[utoipa::path(post,path="/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}/sessions/{session_id}/revoke",params(("tenant_id"=String,Path),("realm_id"=String,Path),("realm_user_id"=String,Path),("session_id"=String,Path)),responses((status=200,description="Safe session operation",body=MutationResult)),security(("managementSession"=[])))]
async fn revoke_realm_session(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
    Path(p): Path<Scope>,
) -> Result<(HeaderMap, Json<MutationResult>), KernelError> {
    Ok((no_store_headers(), Json(revoke(&s, &c, &p, false).await?)))
}

#[utoipa::path(post,path="/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}/sessions/revoke-all",params(("tenant_id"=String,Path),("realm_id"=String,Path),("realm_user_id"=String,Path)),responses((status=200,description="Safe session operation",body=MutationResult)),security(("managementSession"=[])))]
async fn revoke_realm_sessions(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementRequestContext>,
    Path(p): Path<Scope>,
) -> Result<(HeaderMap, Json<MutationResult>), KernelError> {
    Ok((no_store_headers(), Json(revoke(&s, &c, &p, true).await?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode},
    };
    use serde_json::Value;
    use sqlx::PgPool;
    use tower::ServiceExt;
    async fn seed(pool: &PgPool) -> ManagementRequestContext {
        sqlx::query("INSERT INTO users(id,display_name,status) VALUES('usr_ops','Operator','active'),('usr_foreign','Other','active')").execute(pool).await.unwrap();
        sqlx::query("INSERT INTO user_sessions(id,user_id,handle_verifier,csrf_verifier,authentication_method,security_revision,authorization_revision,expires_at) VALUES('uss_ops','usr_ops',decode(repeat('11',32),'hex'),decode(repeat('22',32),'hex'),'password',1,1,NOW()+INTERVAL '1 hour'),('uss_other','usr_foreign',decode(repeat('33',32),'hex'),decode(repeat('44',32),'hex'),'password',1,1,NOW()+INTERVAL '1 hour')").execute(pool).await.unwrap();
        sqlx::query("INSERT INTO realms(id,slug,name,issuer,security_config) VALUES('rlm_ops','ops','Operations','https://example.test/ops','{}'),('rlm_foreign','foreign','Foreign','https://example.test/foreign','{}')").execute(pool).await.unwrap();
        sqlx::query("INSERT INTO user_role_mappings(id,user_id,role_id,realm_id) VALUES('urm_ops','usr_ops','rol_builtin_realm_administrator','rlm_ops')").execute(pool).await.unwrap();
        sqlx::query("INSERT INTO realm_users(id,realm_id,display_name,status) VALUES('rusr_ops','rlm_ops','User','active'),('rusr_foreign','rlm_foreign','Other','active')").execute(pool).await.unwrap();
        sqlx::query("INSERT INTO realm_user_sessions(id,realm_id,realm_user_id,handle_verifier,authentication_method,security_revision,expires_at) VALUES('russ_ops','rlm_ops','rusr_ops',decode(repeat('11',32),'hex'),'password',1,NOW()+INTERVAL '1 hour'),('russ_unrelated','rlm_ops','rusr_ops',decode(repeat('22',32),'hex'),'password',1,NOW()+INTERVAL '1 hour'),('russ_foreign','rlm_foreign','rusr_foreign',decode(repeat('33',32),'hex'),'password',1,NOW()+INTERVAL '1 hour')").execute(pool).await.unwrap();
        ManagementRequestContext {
            user_id: "usr_ops".into(),
            session_id: "uss_ops".into(),
            selected_tenant_id: None,
            selected_tenant_mapping_id: None,
            authorization_revision: 1,
            session_revision: 1,
        }
    }
    fn scope() -> Scope {
        Scope {
            realm_id: Some("rlm_ops".into()),
            realm_user_id: Some("rusr_ops".into()),
            ..Scope::default()
        }
    }
    async fn event(pool: &PgPool, c: &ManagementRequestContext, realm: Option<&str>) {
        let mut tx = pool.begin().await.unwrap();
        plane_audit::append(
            &mut tx,
            AuditActor::management(c, None),
            AuditEvent::new(
                "session.revoked",
                AuditTarget {
                    kind: "user",
                    id: &c.user_id,
                    realm_id: realm,
                    client_id: None,
                },
            ),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    async fn http(s: AppState, c: ManagementRequestContext, uri: &str) -> (StatusCode, Value) {
        let app = standalone_router()
            .merge(self_service_router())
            .layer(Extension(c))
            .with_state(s);
        let response = app
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let code = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        (code, serde_json::from_slice(&bytes).unwrap())
    }
    #[sqlx::test(migrations = "./migrations")]
    async fn overview_and_sessions_are_safe_and_foreign_context_is_hidden(pool: PgPool) {
        let c = seed(&pool).await;
        let s = AppState::new(pool.clone());
        let (code, body) = http(s.clone(), c.clone(), "/realm/rlm_ops/overview").await;
        assert_eq!(code, StatusCode::OK);
        assert!(
            body["sections"]
                .as_array()
                .unwrap()
                .iter()
                .all(|x| x["state"] == "available")
        );
        let (code, body) = http(
            s.clone(),
            c.clone(),
            "/realm/rlm_ops/users/rusr_ops/sessions?limit=1",
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body["items"].as_array().unwrap().len(), 1);
        assert!(body["next_cursor"].is_string());
        let serialized = body.to_string();
        for secret in ["verifier", "handle", "csrf", "security_revision"] {
            assert!(!serialized.contains(secret));
        }
        let (code, _) = http(
            s.clone(),
            c.clone(),
            "/realm/rlm_foreign/users/rusr_foreign/sessions",
        )
        .await;
        assert_eq!(code, StatusCode::NOT_FOUND);
        let (code, _) = http(
            s.clone(),
            c.clone(),
            "/realm/rlm_ops/users/rusr_foreign/sessions",
        )
        .await;
        assert_eq!(code, StatusCode::NOT_FOUND);
        let (code, _) = http(s.clone(), c.clone(), "/realm/rlm_ops/audit-events?limit=0").await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        let foreign = Scope {
            realm_id: Some("rlm_foreign".into()),
            realm_user_id: Some("rusr_foreign".into()),
            ..Scope::default()
        };
        assert!(revoke(&s, &c, &foreign, true).await.is_err());
        let invalid = Scope {
            session_id: Some("uss_other".into()),
            ..Scope::default()
        };
        assert!(revoke(&s, &c, &invalid, false).await.is_err());
    }
    #[sqlx::test(migrations = "./migrations")]
    async fn summary_permission_and_failure_are_not_zero_counts(pool: PgPool) {
        let c = seed(&pool).await;
        let s = AppState::new(pool.clone());
        sqlx::query("DELETE FROM role_permission_mappings WHERE role_id='rol_builtin_realm_administrator' AND permission_code='group:read'").execute(&pool).await.unwrap();
        sqlx::query("ALTER TABLE resource_servers RENAME TO resource_servers_unavailable")
            .execute(&pool)
            .await
            .unwrap();
        let (status, body) = http(s, c, "/realm/rlm_ops/overview").await;
        assert_eq!(status, StatusCode::OK);
        let sections = body["sections"].as_array().unwrap();
        assert!(sections.iter().any(|x| x["code"] == "groups"
            && x["state"] == "permission_required"
            && x["count"].is_null()));
        assert!(sections.iter().any(|x| x["code"] == "resources"
            && x["state"] == "unavailable"
            && x["count"].is_null()));
        assert!(
            sections
                .iter()
                .any(|x| x["code"] == "users" && x["count"] == 1)
        );
    }
    #[sqlx::test(migrations = "./migrations")]
    async fn audit_cursors_are_stable_bound_and_redacted(pool: PgPool) {
        let c = seed(&pool).await;
        let s = AppState::new(pool.clone());
        for _ in 0..3 {
            event(&pool, &c, Some("rlm_ops")).await;
        }
        event(&pool, &c, Some("rlm_foreign")).await;
        let first = audit(
            &s,
            &c,
            &scope(),
            PageQuery {
                limit: Some(1),
                ..PageQuery::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(first.items.len(), 1);
        let second = audit(
            &s,
            &c,
            &scope(),
            PageQuery {
                limit: Some(1),
                cursor: first.next_cursor.clone(),
                ..PageQuery::default()
            },
        )
        .await
        .unwrap();
        assert_ne!(first.items[0].id, second.items[0].id);
        assert!(
            audit(
                &s,
                &c,
                &scope(),
                PageQuery {
                    cursor: first.next_cursor.clone(),
                    outcome: Some("failed".into()),
                    ..PageQuery::default()
                }
            )
            .await
            .is_err()
        );
        assert_eq!(
            audit(
                &s,
                &c,
                &scope(),
                PageQuery {
                    outcome: Some("failed".into()),
                    ..PageQuery::default()
                }
            )
            .await
            .unwrap()
            .items
            .len(),
            0
        );
        let body = serde_json::to_string(&first).unwrap();
        assert!(!body.contains("actor_user_session"));
        assert!(!body.contains("metadata"));
        let (status, page) =
            http(s.clone(), c.clone(), "/realm/rlm_ops/audit-events?limit=1").await;
        assert_eq!(status, StatusCode::OK);
        let after = page["next_cursor"].as_str().unwrap();
        let (status, next) = http(
            s.clone(),
            c.clone(),
            &format!("/realm/rlm_ops/audit-events?limit=1&cursor={after}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_ne!(page["items"][0]["id"], next["items"][0]["id"]);
        let (status, _) = http(
            s,
            c,
            &format!("/realm/rlm_ops/audit-events?outcome=failed&cursor={after}"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    #[sqlx::test(migrations = "./migrations")]
    async fn selective_and_all_session_revoke_invalidate_only_selected_families(pool: PgPool) {
        let c = seed(&pool).await;
        let s = AppState::new(pool.clone());
        sqlx::query("INSERT INTO oauth_clients(id,realm_id,name,client_type,token_endpoint_auth_method,grant_types,require_pkce) VALUES('cli_ops','rlm_ops','Client','public','none',ARRAY['authorization_code','refresh_token'],TRUE)").execute(&pool).await.unwrap();
        for (family, session) in [("rtf_ops", "russ_ops"), ("rtf_other", "russ_unrelated")] {
            sqlx::query("INSERT INTO refresh_families(id,realm_id,client_id,realm_user_id,realm_user_session_id,scopes,status) VALUES($1,'rlm_ops','cli_ops','rusr_ops',$2,ARRAY[]::text[],'active')").bind(family).bind(session).execute(&pool).await.unwrap();
        }
        let p = Scope {
            session_id: Some("russ_ops".into()),
            ..scope()
        };
        assert_eq!(revoke(&s, &c, &p, false).await.unwrap().changed, 1);
        let status: Vec<(String, String)> =
            sqlx::query_as("SELECT id,status FROM refresh_families ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(
            status,
            vec![
                ("rtf_ops".into(), "revoked".into()),
                ("rtf_other".into(), "active".into())
            ]
        );
        assert_eq!(revoke(&s, &c, &scope(), true).await.unwrap().changed, 1);
        let active: i64 =
            sqlx::query_scalar("SELECT count(*) FROM refresh_families WHERE status='active'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(active, 0);
        let foreign: bool = sqlx::query_scalar(
            "SELECT revoked_at IS NULL FROM realm_user_sessions WHERE id='russ_foreign'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(foreign);
        let outbox: i64 = sqlx::query_scalar("SELECT count(*) FROM console_notification_outbox")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(outbox, 2);
    }
    #[sqlx::test(migrations = "./migrations")]
    async fn outbox_rollback_retry_concurrency_and_read_ownership(pool: PgPool) {
        let c = seed(&pool).await;
        let s = AppState::new(pool.clone());
        let mut tx = pool.begin().await.unwrap();
        plane_audit::append(
            &mut tx,
            AuditActor::management(&c, None),
            AuditEvent::new("session.revoked", AuditTarget::new("user", &c.user_id)),
        )
        .await
        .unwrap();
        tx.rollback().await.unwrap();
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM console_notification_outbox")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 0);
        event(&pool, &c, None).await;
        let (a, b) = tokio::join!(
            inbox(&s, &c, PageQuery::default(), None),
            inbox(&s, &c, PageQuery::default(), None)
        );
        a.unwrap();
        b.unwrap();
        sqlx::query("UPDATE console_notification_outbox SET delivered_at=NULL")
            .execute(&pool)
            .await
            .unwrap();
        let first = inbox(&s, &c, PageQuery::default(), None).await.unwrap();
        let security: Vec<_> = first
            .items
            .iter()
            .filter(|n| n.kind == "security")
            .collect();
        assert_eq!(security.len(), 1);
        let id = security[0].id.clone();
        let read = inbox(&s, &c, PageQuery::default(), Some(Some(&id)))
            .await
            .unwrap();
        assert!(
            read.items
                .iter()
                .find(|n| n.id == id)
                .unwrap()
                .read_at
                .is_some()
        );
        let again = inbox(&s, &c, PageQuery::default(), None).await.unwrap();
        assert!(
            again
                .items
                .iter()
                .find(|n| n.id == id)
                .unwrap()
                .read_at
                .is_some()
        );
        let other = ManagementRequestContext {
            user_id: "usr_foreign".into(),
            session_id: "uss_other".into(),
            ..c.clone()
        };
        assert!(
            inbox(&s, &other, PageQuery::default(), Some(Some(&id)))
                .await
                .is_err()
        );
        event(&pool, &c, Some("rlm_ops")).await;
        let before = inbox(&s, &c, PageQuery::default(), None).await.unwrap();
        assert!(before.items.iter().any(|n| n.kind == "setup"));
        sqlx::query("UPDATE user_role_mappings SET revoked_at=NOW() WHERE id='urm_ops'")
            .execute(&pool)
            .await
            .unwrap();
        let after = inbox(&s, &c, PageQuery::default(), None).await.unwrap();
        assert!(after.items.iter().all(|n| !n.href.contains("rlm_ops")));
        assert_eq!(after.unread_count, 1);
        assert!(after.items.iter().any(|n| n.href == "/account/security"));
    }
    #[sqlx::test(migrations = "./migrations")]
    async fn managed_operations_require_owned_tenant_and_authentication(pool: PgPool) {
        let c = seed(&pool).await;
        let s = AppState::new(pool.clone());
        sqlx::query("INSERT INTO tenants(id,slug,name,status) VALUES('tnt_ops','ops','Operations','active'),('tnt_foreign','foreign','Foreign','active')").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO tenant_user_mappings(id,tenant_id,user_id,display_name,membership_role,status) VALUES('tum_ops','tnt_ops','usr_ops','Operator','owner','active')").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO tenant_realm_mappings(id,tenant_id,realm_id) VALUES('trm_ops','tnt_ops','rlm_ops'),('trm_foreign','tnt_foreign','rlm_foreign')").execute(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO resource_sets(id,tenant_id,name) VALUES('rst_ops','tnt_ops','All')",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO resource_set_resource_mappings(id,resource_set_id,tenant_id,resource_kind,selector) VALUES('rsm_ops','rst_ops','tnt_ops','tenant','all_of_kind')").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO user_role_mappings(id,user_id,role_id,tenant_id,resource_set_id) VALUES('urm_tenant_ops','usr_ops','rol_builtin_tenant_owner','tnt_ops','rst_ops')").execute(&pool).await.unwrap();
        let app = router().layer(Extension(c.clone())).with_state(s.clone());
        for (uri, status) in [
            ("/tenants/tnt_ops/overview", StatusCode::OK),
            ("/tenants/tnt_ops/audit-events", StatusCode::OK),
            ("/tenants/tnt_foreign/overview", StatusCode::NOT_FOUND),
            (
                "/tenants/tnt_ops/realms/rlm_foreign/overview",
                StatusCode::NOT_FOUND,
            ),
            (
                "/tenants/tnt_foreign/realms/rlm_ops/users/rusr_ops/sessions",
                StatusCode::NOT_FOUND,
            ),
        ] {
            let response = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{uri}");
        }
        let protected = crate::identity_router(s);
        for uri in [
            "/account/sessions",
            "/account/notifications",
            "/tenants/tnt_ops/overview",
        ] {
            let response = protected
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
    }
    #[sqlx::test(migrations = "./migrations")]
    async fn setup_notice_resolves_and_account_revocation_preserves_other_users(pool: PgPool) {
        let c = seed(&pool).await;
        let s = AppState::from_config(
            pool.clone(),
            crate::config::SecurityConfig::for_tests("test"),
        );
        let before = inbox(&s, &c, PageQuery::default(), None).await.unwrap();
        assert!(before.items.iter().any(|n| n.kind == "setup"));
        sqlx::query("INSERT INTO signing_keys(id,realm_id,kid,algorithm,status,public_jwk,encrypted_private_key,encryption_nonce,backend_ref,not_before) VALUES('key_ops','rlm_ops','ops','ES256','active','{}',decode('11','hex'),decode(repeat('00',12),'hex'),'local-dev:fixture',NOW())").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO oauth_clients(id,realm_id,name,client_type,token_endpoint_auth_method,grant_types,require_pkce) VALUES('cli_ops','rlm_ops','Worker','confidential','client_secret_basic',ARRAY['client_credentials'],TRUE)").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO client_credentials(id,realm_id,client_id,secret_verifier) VALUES('crd_ops','rlm_ops','cli_ops',decode(repeat('11',32),'hex'))").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO resource_servers(id,realm_id,name,audience,slug) VALUES('res_ops','rlm_ops','API','https://api.example.test','ops')").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO scopes(id,realm_id,resource_server_id,name,description) VALUES('scp_ops','rlm_ops','res_ops','read','Read API')").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO client_scope_mappings(id,realm_id,client_id,scope_id) VALUES('csm_ops','rlm_ops','cli_ops','scp_ops')").execute(&pool).await.unwrap();
        assert!(
            crate::discovery::protocol_issuance_ready(&pool, "rlm_ops")
                .await
                .unwrap()
        );
        let after = inbox(&s, &c, PageQuery::default(), None).await.unwrap();
        assert!(
            after
                .items
                .iter()
                .filter(|n| n.kind == "setup")
                .all(|n| n.href == "/account/security")
        );
        assert!(after.items.iter().any(|n| n.href == "/account/security"));
        assert_eq!(
            revoke(&s, &c, &Scope::default(), true)
                .await
                .unwrap()
                .changed,
            1
        );
        let unaffected: bool =
            sqlx::query_scalar("SELECT revoked_at IS NULL FROM user_sessions WHERE id='uss_other'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(unaffected);
    }
}
