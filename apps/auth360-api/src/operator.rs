use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::{Request, StatusCode, header},
    middleware::Next,
    response::Response,
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use shared::{
    BootstrapHandoff, ConsolePermission, InitializeOperatorRequest, LifecycleStatus, LogoutResult,
    ManagementAccessSource, ManagementTarget, ManagementTargetAccess, OperatorAccessMode,
    OperatorContext, OperatorPrincipal, OperatorRealmAccess, WorkspaceMembershipRole,
    WorkspaceSummary,
};
use sqlx::{FromRow, Postgres, Transaction};

use crate::{
    AppState,
    audit::{self, AuditActor, AuditEvent, AuditMetadata},
    domain::{new_id, validate_name},
    error::KernelError,
    password,
};

#[derive(Debug, Clone)]
pub struct ManagementContext {
    pub operator_id: Option<String>,
    pub session_id: Option<String>,
    pub client_id: Option<String>,
    pub account_id: Option<String>,
    pub workspace_id: Option<String>,
    pub workspace_user_id: Option<String>,
    pub authorization_revision: i64,
    pub session_revision: i64,
    pub legacy_bootstrap: bool,
    pub correlation_id: Option<String>,
}

impl ManagementContext {
    pub(crate) fn audit_actor(&self) -> AuditActor<'_> {
        AuditActor {
            operator_id: self.operator_id.as_deref(),
            session_id: self.session_id.as_deref(),
            client_id: self.client_id.as_deref(),
            correlation_id: self.correlation_id.as_deref(),
            account_id: self.account_id.as_deref(),
            workspace_user_id: self.workspace_user_id.as_deref(),
            ..AuditActor::default()
        }
    }
}

pub fn initialization_router() -> Router<AppState> {
    Router::new().route("/operator-access/initialize", post(initialize))
}

pub fn management_router() -> Router<AppState> {
    Router::new()
        .route("/operator-context", get(current_context))
        .route(
            "/operator-access/bootstrap/disable",
            post(disable_bootstrap),
        )
        .route("/operator-session/logout", post(logout_current_session))
        .route(
            "/operator-sessions/{session_id}/revoke",
            post(revoke_session),
        )
        .route(
            "/operators/{operator_id}/sessions/revoke",
            post(revoke_all_sessions),
        )
        .route("/operators/{operator_id}/disable", post(disable_operator))
}

fn normalize_login(value: &str) -> Result<String, KernelError> {
    let normalized = value.trim().to_ascii_lowercase();
    let valid = (3..=64).contains(&normalized.len())
        && normalized.bytes().enumerate().all(|(index, byte)| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || (index > 0 && matches!(byte, b'.' | b'_' | b'-'))
        });
    if !valid {
        return Err(KernelError::field_validation(
            "login_name",
            "login name must contain 3-64 lowercase letters, digits, '.', '_' or '-'",
        ));
    }
    Ok(normalized)
}

fn hash_password(state: &AppState, password: &str) -> Result<String, KernelError> {
    let pepper =
        state.security().credential_pepper.as_ref().ok_or_else(|| {
            KernelError::configuration("operator credential pepper is unavailable")
        })?;
    password::hash(state, password, pepper)
}

pub(crate) fn verify_password(state: &AppState, password: &str, encoded: &str) -> bool {
    state
        .security()
        .credential_pepper
        .as_ref()
        .is_some_and(|pepper| password::verify(password, encoded, pepper))
}

pub(crate) fn verifier(state: &AppState, value: &[u8]) -> Result<Vec<u8>, KernelError> {
    let key = state
        .security()
        .client_secret_key
        .as_ref()
        .ok_or_else(|| KernelError::configuration("token verifier key is unavailable"))?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key.expose_to_crypto())
        .map_err(|_| KernelError::Internal)?;
    mac.update(value);
    Ok(mac.finalize().into_bytes().to_vec())
}

pub(crate) fn random_secret(state: &AppState, prefix: &str) -> Result<String, KernelError> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let mut bytes = [0_u8; 32];
    state.fill_random(&mut bytes)?;
    Ok(format!("{prefix}.{}", URL_SAFE_NO_PAD.encode(bytes)))
}

async fn initialize(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(input): Json<InitializeOperatorRequest>,
) -> Result<(StatusCode, Json<BootstrapHandoff>), KernelError> {
    if !state.security().operator_access_enabled {
        return Err(KernelError::not_found("operator initialization"));
    }
    require_bootstrap_header(&state, &headers)?;
    let login_name = normalize_login(&input.login_name)?;
    let display_name = validate_name(&input.display_name)?;
    let password_hash = hash_password(&state, &input.password.0)?;
    let realm_id = state
        .security()
        .operator_realm_id
        .as_deref()
        .ok_or_else(|| KernelError::configuration("operator realm is unavailable"))?;
    let operator_id = new_id("opr");
    let credential_id = new_id("ocd");
    let assignment_id = new_id("ora");
    let mut transaction = state.db().begin().await?;
    let state_row: (Option<DateTime<Utc>>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT completed_at, disabled_at FROM operator_bootstrap_state WHERE singleton = TRUE FOR UPDATE"
    ).fetch_one(&mut *transaction).await?;
    let assignment_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM operator_role_assignments WHERE revoked_at IS NULL",
    )
    .fetch_one(&mut *transaction)
    .await?;
    if state_row.0.is_some() || state_row.1.is_some() || assignment_count != 0 {
        return Err(KernelError::conflict(
            "operator bootstrap has already completed",
        ));
    }
    ensure_control_realm(&mut transaction, realm_id).await?;
    sqlx::query("INSERT INTO operator_principals(id, login_name, display_name) VALUES($1,$2,$3)")
        .bind(&operator_id)
        .bind(&login_name)
        .bind(&display_name)
        .execute(&mut *transaction)
        .await
        .map_err(|error| KernelError::from_write(error, "operator login name already exists"))?;
    sqlx::query(
        "INSERT INTO operator_credentials(id, operator_id, password_hash) VALUES($1,$2,$3)",
    )
    .bind(&credential_id)
    .bind(&operator_id)
    .bind(password_hash)
    .execute(&mut *transaction)
    .await?;
    sqlx::query("INSERT INTO operator_role_assignments(id, operator_id, role_id, realm_id) VALUES($1,$2,'rol_platform_administrator',NULL)")
        .bind(&assignment_id).bind(&operator_id).execute(&mut *transaction).await?;
    let revision: i64 = sqlx::query_scalar("UPDATE authorization_state SET revision = revision + 1, updated_at = NOW() WHERE singleton = TRUE RETURNING revision")
        .fetch_one(&mut *transaction).await?;
    sqlx::query("UPDATE operator_bootstrap_state SET completed_at=NOW(), initial_operator_id=$1 WHERE singleton=TRUE")
        .bind(&operator_id).execute(&mut *transaction).await?;
    audit::append_with_actor(
        &mut transaction,
        AuditEvent {
            realm_id,
            event_type: "operator.bootstrap.completed",
            object_type: "operator",
            object_id: &operator_id,
            metadata: AuditMetadata {
                name: Some(login_name.clone()),
                related_id: Some(assignment_id),
                ..Default::default()
            },
        },
        AuditActor {
            operator_id: Some(&operator_id),
            ..AuditActor::default()
        },
    )
    .await?;
    transaction.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(BootstrapHandoff {
            operator: OperatorPrincipal {
                id: operator_id,
                login_name,
                display_name,
                status: LifecycleStatus::Active,
                revision,
            },
            completed: true,
        }),
    ))
}

async fn ensure_control_realm(
    transaction: &mut Transaction<'_, Postgres>,
    realm_id: &str,
) -> Result<(), KernelError> {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM realms WHERE id=$1 AND status='active')")
            .bind(realm_id)
            .fetch_one(&mut **transaction)
            .await?;
    if !exists {
        return Err(KernelError::configuration(
            "configured operator realm is not active",
        ));
    }
    Ok(())
}

fn require_bootstrap_header(
    state: &AppState,
    headers: &axum::http::HeaderMap,
) -> Result<(), KernelError> {
    let candidate = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(KernelError::unauthorized)?;
    if state
        .security()
        .bootstrap_admin
        .as_ref()
        .is_some_and(|expected| expected.matches(candidate.as_bytes()))
    {
        Ok(())
    } else {
        Err(KernelError::unauthorized())
    }
}

#[derive(FromRow)]
struct AccessRow {
    operator_id: String,
    session_id: String,
    client_id: String,
    authorization_revision: i64,
    session_revision: i64,
}

pub async fn require_management(
    State(state): State<AppState>,
    mut request: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, KernelError> {
    let bearer = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(KernelError::unauthorized)?;
    let correlation_id = request
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty() && value.len() <= 128)
        .map(str::to_owned);
    if state.security().unified_identity_enabled && bearer.starts_with("acs.") {
        let access = crate::unified_identity::resolve_access(&state, bearer).await?;
        let context = ManagementContext {
            operator_id: None,
            session_id: None,
            client_id: None,
            account_id: Some(access.account_id),
            workspace_id: access.selected_workspace_id,
            workspace_user_id: access.selected_workspace_user_id,
            authorization_revision: access.authorization_revision,
            session_revision: access.account_session_revision,
            legacy_bootstrap: false,
            correlation_id,
        };
        authorize_path(&state, &context, request.method(), request.uri().path()).await?;
        request.extensions_mut().insert(context);
        return Ok(next.run(request).await);
    }
    let digest = verifier(&state, bearer.as_bytes())?;
    let access = sqlx::query_as::<_, AccessRow>(
        "SELECT t.operator_id, t.session_id, t.client_id, t.authorization_revision, t.session_revision
         FROM operator_access_tokens t JOIN operator_sessions s ON s.id=t.session_id
         JOIN operator_principals o ON o.id=t.operator_id JOIN authorization_state a ON a.singleton=TRUE
         WHERE t.token_verifier=$1 AND t.revoked_at IS NULL AND t.expires_at>NOW()
           AND t.audience=$2
           AND s.revoked_at IS NULL AND s.expires_at>NOW() AND o.status='active'
           AND t.authorization_revision=a.revision AND t.authorization_revision=s.authorization_revision
           AND t.session_revision=s.revision"
    )
    .bind(digest)
    .bind(
        state
            .security()
            .management_audience
            .as_deref()
            .unwrap_or_default(),
    )
    .fetch_optional(state.db())
    .await?;
    let context = if let Some(access) = access {
        ManagementContext {
            operator_id: Some(access.operator_id),
            session_id: Some(access.session_id),
            client_id: Some(access.client_id),
            account_id: None,
            workspace_id: None,
            workspace_user_id: None,
            authorization_revision: access.authorization_revision,
            session_revision: access.session_revision,
            legacy_bootstrap: false,
            correlation_id,
        }
    } else if legacy_allowed(&state, bearer).await? {
        ManagementContext {
            operator_id: None,
            session_id: None,
            client_id: None,
            account_id: None,
            workspace_id: None,
            workspace_user_id: None,
            authorization_revision: 0,
            session_revision: 0,
            legacy_bootstrap: true,
            correlation_id,
        }
    } else {
        return Err(KernelError::unauthorized());
    };
    if let Err(error) =
        authorize_path(&state, &context, request.method(), request.uri().path()).await
    {
        if matches!(error, KernelError::Forbidden(_))
            && let Err(audit_error) = record_authorization_denial(&state, &context).await
        {
            tracing::warn!(%audit_error, "failed to persist bounded authorization denial");
        }
        return Err(error);
    }
    request.extensions_mut().insert(context);
    Ok(next.run(request).await)
}

async fn record_authorization_denial(
    state: &AppState,
    context: &ManagementContext,
) -> Result<(), KernelError> {
    let realm_id = state
        .security()
        .operator_realm_id
        .as_deref()
        .ok_or_else(|| KernelError::configuration("operator realm is unavailable"))?;
    let mut transaction = state.db().begin().await?;
    audit::append_with_outcome(
        &mut transaction,
        AuditEvent {
            realm_id,
            event_type: "management.authorization.denied",
            object_type: "management_action",
            object_id: "denied-action",
            metadata: AuditMetadata::default(),
        },
        context.audit_actor(),
        "deny",
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

async fn legacy_allowed(state: &AppState, bearer: &str) -> Result<bool, KernelError> {
    if !state.security().legacy_bootstrap_enabled
        || !state.security().environment.is_local()
        || !state
            .security()
            .bootstrap_admin
            .as_ref()
            .is_some_and(|secret| secret.matches(bearer.as_bytes()))
    {
        return Ok(false);
    }
    let disabled: bool = sqlx::query_scalar(
        "SELECT disabled_at IS NOT NULL FROM operator_bootstrap_state WHERE singleton=TRUE",
    )
    .fetch_one(state.db())
    .await?;
    Ok(!disabled)
}

async fn authorize_path(
    state: &AppState,
    context: &ManagementContext,
    method: &axum::http::Method,
    path: &str,
) -> Result<(), KernelError> {
    if context.legacy_bootstrap {
        return Ok(());
    }
    let path = path.strip_prefix("/v1").unwrap_or(path);
    if context.account_id.is_some() {
        return authorize_account_path(state, context, method, path).await;
    }
    if path == "/operator-context" {
        return Ok(());
    }
    if path == "/operator-session/logout" {
        return Ok(());
    }
    let segments: Vec<_> = path.trim_matches('/').split('/').collect();
    let realm_id = (segments.first() == Some(&"realms"))
        .then(|| segments.get(1).copied())
        .flatten();
    let permission = action_permission(method, &segments);
    let Some(permission) = permission else {
        return Err(KernelError::forbidden());
    };
    let operator_id = context
        .operator_id
        .as_deref()
        .ok_or_else(KernelError::unauthorized)?;
    if *method == axum::http::Method::POST && segments == ["realms"] {
        return if has_any_permission(state, operator_id, "realm_manage").await?
            || has_permission(state, operator_id, "platform_manage", None).await?
        {
            Ok(())
        } else {
            Err(KernelError::forbidden())
        };
    }
    if segments.get(2) == Some(&"clients")
        && let (Some(realm_id), Some(client_id)) = (segments.get(1), segments.get(3))
    {
        return if has_client_permission(state, operator_id, permission, realm_id, client_id).await?
        {
            Ok(())
        } else {
            Err(KernelError::forbidden())
        };
    }
    if (*method == axum::http::Method::GET && segments == ["realms"])
        || segments == ["capabilities"]
        || segments.first() == Some(&"operator-sessions")
    {
        return if has_any_permission(state, operator_id, permission).await? {
            Ok(())
        } else {
            Err(KernelError::forbidden())
        };
    }
    if has_permission(state, operator_id, permission, realm_id).await? {
        Ok(())
    } else {
        Err(KernelError::forbidden())
    }
}

async fn authorize_account_path(
    state: &AppState,
    context: &ManagementContext,
    method: &axum::http::Method,
    path: &str,
) -> Result<(), KernelError> {
    let segments: Vec<_> = path.trim_matches('/').split('/').collect();
    if segments == ["capabilities"] {
        return Ok(());
    }
    if segments
        .first()
        .is_some_and(|segment| segment.starts_with("operator"))
    {
        return Err(KernelError::forbidden());
    }
    let permission = action_permission(method, &segments).ok_or_else(KernelError::forbidden)?;
    if *method == axum::http::Method::GET && segments == ["realms"] {
        return require_any_account_permission(state, context, permission).await;
    }
    if *method == axum::http::Method::POST && segments == ["realms"] {
        return require_account_permission(state, context, "realm_manage", None, None).await;
    }
    let realm_id = (segments.first() == Some(&"realms"))
        .then(|| segments.get(1).copied())
        .flatten();
    let client_id = (segments.get(2) == Some(&"clients"))
        .then(|| segments.get(3).copied())
        .flatten();
    require_account_permission(state, context, permission, realm_id, client_id).await
}

async fn require_any_account_permission(
    state: &AppState,
    context: &ManagementContext,
    permission: &str,
) -> Result<(), KernelError> {
    let workspace_id = context
        .workspace_id
        .as_deref()
        .ok_or_else(KernelError::unauthorized)?;
    let workspace_user_id = context
        .workspace_user_id
        .as_deref()
        .ok_or_else(KernelError::unauthorized)?;
    let canonical = permission_from_code(permission)
        .ok_or(KernelError::Internal)?
        .canonical_code();
    let allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS(
           SELECT 1 FROM authorization_state state
           JOIN workspace_users selected ON selected.workspace_id=$1 AND selected.id=$2
             AND selected.status='active'
           WHERE state.singleton=TRUE AND state.revision=$3 AND (
             (selected.membership_role='owner' AND $4<>'platform:write')
             OR EXISTS(SELECT 1 FROM workspace_user_role_assignments assignment
               JOIN management_role_permissions permission ON permission.role_id=assignment.role_id
               WHERE assignment.workspace_id=$1 AND assignment.workspace_user_id=$2
                 AND assignment.revoked_at IS NULL AND permission.permission_code=$4)
             OR EXISTS(SELECT 1 FROM workspace_user_management_grants grant_record
               JOIN workspace_user_management_grant_permissions permission ON permission.grant_id=grant_record.id
               WHERE grant_record.workspace_id=$1 AND grant_record.workspace_user_id=$2
                 AND grant_record.revoked_at IS NULL
                 AND (grant_record.expires_at IS NULL OR grant_record.expires_at>NOW())
                 AND permission.permission_code=$4)
           ))",
    )
    .bind(workspace_id)
    .bind(workspace_user_id)
    .bind(context.authorization_revision)
    .bind(canonical)
    .fetch_one(state.db())
    .await?;
    if allowed {
        Ok(())
    } else {
        Err(KernelError::forbidden())
    }
}

async fn require_account_permission(
    state: &AppState,
    context: &ManagementContext,
    permission: &str,
    realm_id: Option<&str>,
    client_id: Option<&str>,
) -> Result<(), KernelError> {
    let workspace_id = context
        .workspace_id
        .as_deref()
        .ok_or_else(KernelError::unauthorized)?;
    let workspace_user_id = context
        .workspace_user_id
        .as_deref()
        .ok_or_else(KernelError::unauthorized)?;
    let canonical = permission_from_code(permission)
        .ok_or(KernelError::Internal)?
        .canonical_code();
    let allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS(
           SELECT 1 FROM authorization_state state
           JOIN workspace_users selected ON selected.workspace_id=$1 AND selected.id=$2
             AND selected.status='active'
           WHERE state.singleton=TRUE AND state.revision=$3
             AND ($5::TEXT IS NULL OR EXISTS(SELECT 1 FROM realms realm
               WHERE realm.id=$5 AND realm.workspace_id=$1))
             AND ($6::TEXT IS NULL OR EXISTS(SELECT 1 FROM oauth_clients client
               WHERE client.id=$6 AND client.realm_id=$5 AND client.workspace_id=$1))
             AND (
               (selected.membership_role='owner' AND $4<>'platform:write')
               OR EXISTS(SELECT 1 FROM workspace_user_role_assignments assignment
                 JOIN management_role_permissions permission ON permission.role_id=assignment.role_id
                 WHERE assignment.workspace_id=$1 AND assignment.workspace_user_id=$2
                   AND assignment.revoked_at IS NULL AND permission.permission_code=$4
                   AND (assignment.target_type='workspace'
                     OR (assignment.target_type='platform' AND $1='wsp_legacy_platform')
                     OR (assignment.target_type='realm' AND assignment.realm_id=$5)
                     OR (assignment.target_type='client' AND assignment.realm_id=$5 AND assignment.client_id=$6)))
               OR EXISTS(SELECT 1 FROM workspace_user_management_grants grant_record
                 JOIN workspace_user_management_grant_permissions permission ON permission.grant_id=grant_record.id
                 WHERE grant_record.workspace_id=$1 AND grant_record.workspace_user_id=$2
                   AND grant_record.revoked_at IS NULL
                   AND (grant_record.expires_at IS NULL OR grant_record.expires_at>NOW())
                   AND permission.permission_code=$4
                   AND (grant_record.target_type='workspace'
                     OR (grant_record.target_type='realm' AND grant_record.realm_id=$5)
                     OR (grant_record.target_type='client' AND grant_record.realm_id=$5 AND grant_record.client_id=$6)))
             ))",
    )
    .bind(workspace_id)
    .bind(workspace_user_id)
    .bind(context.authorization_revision)
    .bind(canonical)
    .bind(realm_id)
    .bind(client_id)
    .fetch_one(state.db())
    .await?;
    if allowed {
        Ok(())
    } else {
        Err(KernelError::forbidden())
    }
}

async fn has_any_permission(
    state: &AppState,
    operator_id: &str,
    permission: &str,
) -> Result<bool, KernelError> {
    let allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM operator_role_assignments a
         JOIN operator_role_permissions rp ON rp.role_id=a.role_id
         WHERE a.operator_id=$1 AND a.revoked_at IS NULL AND rp.permission_code=$2)
         OR EXISTS(SELECT 1 FROM customer_workspace_memberships
           WHERE operator_id=$1 AND role='owner' AND revoked_at IS NULL)
         OR EXISTS(SELECT 1 FROM management_access_grants g
           JOIN management_access_grant_permissions p ON p.grant_id=g.id
           WHERE g.operator_id=$1 AND g.revoked_at IS NULL AND p.permission_code=$2)
         OR ($2='realm_read' AND EXISTS(SELECT 1 FROM management_access_grants g
           WHERE g.operator_id=$1 AND g.revoked_at IS NULL))",
    )
    .bind(operator_id)
    .bind(permission)
    .fetch_one(state.db())
    .await?;
    Ok(allowed)
}

fn action_permission(method: &axum::http::Method, segments: &[&str]) -> Option<&'static str> {
    use axum::http::Method;
    if segments == ["capabilities"] {
        return Some("realm_read");
    }
    if segments == ["realms"] {
        return Some(if *method == Method::POST {
            "platform_manage"
        } else {
            "realm_read"
        });
    }
    if segments.first() == Some(&"operator-access") {
        return Some("platform_manage");
    }
    if segments.first() == Some(&"operator-sessions")
        || (segments.first() == Some(&"operators") && segments.get(2) == Some(&"sessions"))
    {
        return Some("session_revoke");
    }
    if segments.first() == Some(&"operators") && segments.get(2) == Some(&"disable") {
        return Some("platform_manage");
    }
    if segments.first() != Some(&"realms") {
        return None;
    }
    let read = *method == Method::GET;
    match segments.get(2).copied() {
        None => Some(if read { "realm_read" } else { "realm_manage" }),
        Some("clients") => Some(if read { "client_read" } else { "client_manage" }),
        Some("resource-servers") => Some(if read {
            "resource_read"
        } else {
            "resource_manage"
        }),
        Some("users") => {
            if segments.get(4) == Some(&"sessions") {
                if !read && segments.last() == Some(&"revoke") {
                    if segments.len() == 7 {
                        Some("user_session_revoke")
                    } else {
                        Some("user_session_revoke_all")
                    }
                } else {
                    Some("user_session_read")
                }
            } else if matches!(segments.get(4).copied(), Some("credentials" | "password")) {
                Some("user_credentials_manage")
            } else if read {
                Some("user_read")
            } else {
                Some("user_manage")
            }
        }
        Some("signing-keys") => Some(if read { "keys_read" } else { "keys_rotate" }),
        Some("audit-events") => Some("audit_read"),
        Some("access-grants") => Some(if read { "realm_read" } else { "realm_manage" }),
        _ => None,
    }
}

pub(crate) async fn has_permission(
    state: &AppState,
    operator_id: &str,
    permission: &str,
    realm_id: Option<&str>,
) -> Result<bool, KernelError> {
    let allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM operator_role_assignments a
         JOIN operator_role_permissions rp ON rp.role_id=a.role_id
         WHERE a.operator_id=$1 AND a.revoked_at IS NULL AND rp.permission_code=$2
           AND (($3::TEXT IS NULL AND a.realm_id IS NULL) OR ($3::TEXT IS NOT NULL AND (a.realm_id IS NULL OR a.realm_id=$3))))
         OR ($3::TEXT IS NOT NULL AND EXISTS(SELECT 1 FROM realms r
           JOIN customer_workspace_memberships m ON m.workspace_id=r.workspace_id
           WHERE r.id=$3 AND m.operator_id=$1 AND m.role='owner' AND m.revoked_at IS NULL))
         OR ($3::TEXT IS NOT NULL AND EXISTS(SELECT 1 FROM management_access_grants g
           JOIN management_access_grant_permissions p ON p.grant_id=g.id
           WHERE g.operator_id=$1 AND g.realm_id=$3 AND g.target_type IN ('realm','client')
             AND g.revoked_at IS NULL AND p.permission_code=$2))"
    ).bind(operator_id).bind(permission).bind(realm_id).fetch_one(state.db()).await?;
    Ok(allowed)
}

pub(crate) async fn has_client_permission(
    state: &AppState,
    operator_id: &str,
    permission: &str,
    realm_id: &str,
    client_id: &str,
) -> Result<bool, KernelError> {
    let allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM operator_role_assignments a
          JOIN operator_role_permissions p ON p.role_id=a.role_id
          WHERE a.operator_id=$1 AND a.revoked_at IS NULL AND p.permission_code=$2
            AND (a.realm_id IS NULL OR a.realm_id=$3))
        OR EXISTS(SELECT 1 FROM oauth_clients c
          JOIN customer_workspace_memberships m ON m.workspace_id=c.workspace_id
          WHERE c.realm_id=$3 AND c.id=$4 AND m.operator_id=$1 AND m.role='owner' AND m.revoked_at IS NULL)
        OR EXISTS(SELECT 1 FROM management_access_grants g
          JOIN management_access_grant_permissions p ON p.grant_id=g.id
          WHERE g.operator_id=$1 AND g.realm_id=$3 AND g.revoked_at IS NULL
            AND (g.target_type='realm' OR (g.target_type='client' AND g.client_id=$4))
            AND p.permission_code=$2)",
    )
    .bind(operator_id)
    .bind(permission)
    .bind(realm_id)
    .bind(client_id)
    .fetch_one(state.db())
    .await?;
    Ok(allowed)
}

pub(crate) async fn require_permission_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    context: &ManagementContext,
    permission: &str,
    realm_id: Option<&str>,
) -> Result<(), KernelError> {
    if context.legacy_bootstrap {
        return Ok(());
    }
    if context.account_id.is_some() {
        return require_account_permission_in_transaction(
            transaction,
            context,
            permission,
            realm_id,
            None,
        )
        .await;
    }
    let operator_id = context
        .operator_id
        .as_deref()
        .ok_or_else(KernelError::unauthorized)?;
    let allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM authorization_state s
         JOIN operator_role_assignments a ON a.operator_id=$1 AND a.revoked_at IS NULL
         JOIN operator_role_permissions rp ON rp.role_id=a.role_id
         WHERE s.singleton=TRUE AND s.revision=$2 AND rp.permission_code=$3
           AND (($4::TEXT IS NULL AND a.realm_id IS NULL)
             OR ($4::TEXT IS NOT NULL AND (a.realm_id IS NULL OR a.realm_id=$4))))
         OR ($4::TEXT IS NOT NULL AND EXISTS(SELECT 1 FROM authorization_state s
           JOIN realms r ON r.id=$4
           JOIN customer_workspace_memberships m ON m.workspace_id=r.workspace_id
           WHERE s.singleton=TRUE AND s.revision=$2 AND m.operator_id=$1
             AND m.role='owner' AND m.revoked_at IS NULL))
         OR ($4::TEXT IS NOT NULL AND EXISTS(SELECT 1 FROM authorization_state s
           JOIN management_access_grants g ON g.operator_id=$1 AND g.realm_id=$4
             AND g.target_type='realm' AND g.revoked_at IS NULL
           JOIN management_access_grant_permissions p ON p.grant_id=g.id AND p.permission_code=$3
           WHERE s.singleton=TRUE AND s.revision=$2))",
    )
    .bind(operator_id)
    .bind(context.authorization_revision)
    .bind(permission)
    .bind(realm_id)
    .fetch_one(&mut **transaction)
    .await?;
    if allowed {
        Ok(())
    } else {
        Err(KernelError::forbidden())
    }
}

pub(crate) async fn require_workspace_permission_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    context: &ManagementContext,
    permission: &str,
    workspace_id: &str,
) -> Result<(), KernelError> {
    if context.legacy_bootstrap {
        return Ok(());
    }
    if context.account_id.is_some() {
        if context.workspace_id.as_deref() != Some(workspace_id) {
            return Err(KernelError::not_found("workspace"));
        }
        return require_account_permission_in_transaction(
            transaction,
            context,
            permission,
            None,
            None,
        )
        .await;
    }
    let operator_id = context
        .operator_id
        .as_deref()
        .ok_or_else(KernelError::unauthorized)?;
    let allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM authorization_state s
           JOIN operator_role_assignments a ON a.operator_id=$1 AND a.realm_id IS NULL AND a.revoked_at IS NULL
           JOIN operator_role_permissions p ON p.role_id=a.role_id AND p.permission_code='platform_manage'
           WHERE s.singleton=TRUE AND s.revision=$2)
         OR EXISTS(SELECT 1 FROM authorization_state s
           JOIN customer_workspace_memberships m ON m.workspace_id=$3 AND m.operator_id=$1
             AND m.role='owner' AND m.revoked_at IS NULL
           WHERE s.singleton=TRUE AND s.revision=$2 AND $4<>'platform_manage')",
    )
    .bind(operator_id)
    .bind(context.authorization_revision)
    .bind(workspace_id)
    .bind(permission)
    .fetch_one(&mut **transaction)
    .await?;
    if allowed {
        Ok(())
    } else {
        Err(KernelError::forbidden())
    }
}

pub(crate) async fn require_client_permission_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    context: &ManagementContext,
    permission: &str,
    realm_id: &str,
    client_id: &str,
) -> Result<(), KernelError> {
    if context.legacy_bootstrap {
        return Ok(());
    }
    if context.account_id.is_some() {
        return require_account_permission_in_transaction(
            transaction,
            context,
            permission,
            Some(realm_id),
            Some(client_id),
        )
        .await;
    }
    let operator_id = context
        .operator_id
        .as_deref()
        .ok_or_else(KernelError::unauthorized)?;
    let allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM authorization_state s
          JOIN operator_role_assignments a ON a.operator_id=$1 AND a.revoked_at IS NULL
          JOIN operator_role_permissions p ON p.role_id=a.role_id AND p.permission_code=$2
          WHERE s.singleton=TRUE AND s.revision=$3 AND (a.realm_id IS NULL OR a.realm_id=$4))
        OR EXISTS(SELECT 1 FROM authorization_state s JOIN oauth_clients c ON c.realm_id=$4 AND c.id=$5
          JOIN customer_workspace_memberships m ON m.workspace_id=c.workspace_id AND m.operator_id=$1
            AND m.role='owner' AND m.revoked_at IS NULL WHERE s.singleton=TRUE AND s.revision=$3)
        OR EXISTS(SELECT 1 FROM authorization_state s
          JOIN management_access_grants g ON g.operator_id=$1 AND g.realm_id=$4 AND g.revoked_at IS NULL
            AND (g.target_type='realm' OR (g.target_type='client' AND g.client_id=$5))
          JOIN management_access_grant_permissions p ON p.grant_id=g.id AND p.permission_code=$2
          WHERE s.singleton=TRUE AND s.revision=$3)",
    )
    .bind(operator_id)
    .bind(permission)
    .bind(context.authorization_revision)
    .bind(realm_id)
    .bind(client_id)
    .fetch_one(&mut **transaction)
    .await?;
    if allowed {
        Ok(())
    } else {
        Err(KernelError::forbidden())
    }
}

async fn require_account_permission_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    context: &ManagementContext,
    permission: &str,
    realm_id: Option<&str>,
    client_id: Option<&str>,
) -> Result<(), KernelError> {
    let workspace_id = context
        .workspace_id
        .as_deref()
        .ok_or_else(KernelError::unauthorized)?;
    let workspace_user_id = context
        .workspace_user_id
        .as_deref()
        .ok_or_else(KernelError::unauthorized)?;
    let canonical = permission_from_code(permission)
        .ok_or(KernelError::Internal)?
        .canonical_code();
    let allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS(
           SELECT 1 FROM authorization_state state
           JOIN workspace_users selected ON selected.workspace_id=$1 AND selected.id=$2
             AND selected.status='active'
           WHERE state.singleton=TRUE AND state.revision=$3
             AND ($5::TEXT IS NULL OR EXISTS(SELECT 1 FROM realms realm WHERE realm.id=$5 AND realm.workspace_id=$1))
             AND ($6::TEXT IS NULL OR EXISTS(SELECT 1 FROM oauth_clients client
               WHERE client.id=$6 AND client.realm_id=$5 AND client.workspace_id=$1))
             AND (
               (selected.membership_role='owner' AND $4<>'platform:write')
               OR EXISTS(SELECT 1 FROM workspace_user_role_assignments assignment
                 JOIN management_role_permissions permission ON permission.role_id=assignment.role_id
                 WHERE assignment.workspace_id=$1 AND assignment.workspace_user_id=$2
                   AND assignment.revoked_at IS NULL AND permission.permission_code=$4
                   AND (assignment.target_type='workspace'
                     OR (assignment.target_type='platform' AND $1='wsp_legacy_platform')
                     OR (assignment.target_type='realm' AND assignment.realm_id=$5)
                     OR (assignment.target_type='client' AND assignment.realm_id=$5 AND assignment.client_id=$6)))
               OR EXISTS(SELECT 1 FROM workspace_user_management_grants grant_record
                 JOIN workspace_user_management_grant_permissions permission ON permission.grant_id=grant_record.id
                 WHERE grant_record.workspace_id=$1 AND grant_record.workspace_user_id=$2
                   AND grant_record.revoked_at IS NULL
                   AND (grant_record.expires_at IS NULL OR grant_record.expires_at>NOW())
                   AND permission.permission_code=$4
                   AND (grant_record.target_type='workspace'
                     OR (grant_record.target_type='realm' AND grant_record.realm_id=$5)
                     OR (grant_record.target_type='client' AND grant_record.realm_id=$5 AND grant_record.client_id=$6)))
             ))",
    )
    .bind(workspace_id)
    .bind(workspace_user_id)
    .bind(context.authorization_revision)
    .bind(canonical)
    .bind(realm_id)
    .bind(client_id)
    .fetch_one(&mut **transaction)
    .await?;
    if allowed {
        Ok(())
    } else {
        Err(KernelError::forbidden())
    }
}

async fn current_context(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
) -> Result<Json<OperatorContext>, KernelError> {
    if context.legacy_bootstrap {
        return Ok(Json(OperatorContext {
            mode: OperatorAccessMode::DevelopmentBootstrap,
            principal_id: None,
            display_name: "Development bootstrap".into(),
            realm_ids: vec![],
            permissions: ConsolePermission::ALL.to_vec(),
            realms: vec![],
            capability_revision: 2,
            authorization_revision: 0,
            session_revision: 0,
            workspaces: vec![],
            targets: vec![],
        }));
    }
    let operator_id = context
        .operator_id
        .as_deref()
        .ok_or_else(KernelError::unauthorized)?;
    let display_name: String =
        sqlx::query_scalar("SELECT display_name FROM operator_principals WHERE id=$1")
            .bind(operator_id)
            .fetch_one(state.db())
            .await?;
    let rows: Vec<(Option<String>, String)> = sqlx::query_as(
        "SELECT a.realm_id, rp.permission_code FROM operator_role_assignments a
         JOIN operator_role_permissions rp ON rp.role_id=a.role_id WHERE a.operator_id=$1 AND a.revoked_at IS NULL
         ORDER BY a.realm_id NULLS FIRST, rp.permission_code"
    ).bind(operator_id).fetch_all(state.db()).await?;
    let workspace_rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT w.id,w.name,m.role FROM customer_workspace_memberships m
         JOIN customer_workspaces w ON w.id=m.workspace_id
         WHERE m.operator_id=$1 AND m.revoked_at IS NULL AND w.status='active'
         ORDER BY w.created_at,w.id",
    )
    .bind(operator_id)
    .fetch_all(state.db())
    .await?;
    let workspaces: Vec<WorkspaceSummary> = workspace_rows
        .iter()
        .map(|(id, name, role)| WorkspaceSummary {
            id: id.clone(),
            name: name.clone(),
            role: if role == "owner" {
                WorkspaceMembershipRole::Owner
            } else {
                WorkspaceMembershipRole::Member
            },
        })
        .collect();
    let mut platform = Vec::new();
    let mut realm_ids = Vec::new();
    let mut realms: Vec<OperatorRealmAccess> = Vec::new();
    for (realm, code) in rows {
        let Some(permission) = permission_from_code(&code) else {
            continue;
        };
        if let Some(realm_id) = realm {
            if !realm_ids.contains(&realm_id) {
                realm_ids.push(realm_id.clone());
                realms.push(OperatorRealmAccess {
                    realm_id: realm_id.clone(),
                    permissions: Vec::new(),
                });
            }
            if let Some(access) = realms.iter_mut().find(|item| item.realm_id == realm_id) {
                access.permissions.push(permission);
            }
        } else if !platform.contains(&permission) {
            platform.push(permission);
        }
    }
    if platform.contains(&ConsolePermission::RealmRead) {
        let discoverable: Vec<String> =
            sqlx::query_scalar("SELECT id FROM realms ORDER BY created_at, id")
                .fetch_all(state.db())
                .await?;
        for realm_id in discoverable {
            if !realm_ids.contains(&realm_id) {
                realm_ids.push(realm_id.clone());
                realms.push(OperatorRealmAccess {
                    realm_id,
                    permissions: platform.clone(),
                });
            }
        }
    }
    for access in &mut realms {
        for permission in &platform {
            if !access.permissions.contains(permission) {
                access.permissions.push(*permission);
            }
        }
    }
    let owner_permissions: Vec<ConsolePermission> = ConsolePermission::ALL
        .into_iter()
        .filter(|permission| *permission != ConsolePermission::PlatformManage)
        .collect();
    let mut targets = Vec::new();
    if !platform.is_empty() {
        targets.push(ManagementTargetAccess {
            target: ManagementTarget::Platform,
            source: ManagementAccessSource::PlatformRole,
            permissions: platform.clone(),
        });
    }
    for workspace in &workspaces {
        if workspace.role != WorkspaceMembershipRole::Owner {
            continue;
        }
        targets.push(ManagementTargetAccess {
            target: ManagementTarget::Workspace {
                workspace_id: workspace.id.clone(),
            },
            source: ManagementAccessSource::WorkspaceOwner,
            permissions: owner_permissions.clone(),
        });
        let owned_realms: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM realms WHERE workspace_id=$1 ORDER BY created_at,id",
        )
        .bind(&workspace.id)
        .fetch_all(state.db())
        .await?;
        for realm_id in owned_realms {
            if !realm_ids.contains(&realm_id) {
                realm_ids.push(realm_id.clone());
                realms.push(OperatorRealmAccess {
                    realm_id: realm_id.clone(),
                    permissions: owner_permissions.clone(),
                });
            }
            targets.push(ManagementTargetAccess {
                target: ManagementTarget::Realm { realm_id },
                source: ManagementAccessSource::WorkspaceOwner,
                permissions: owner_permissions.clone(),
            });
        }
    }
    let grant_rows: Vec<(String, String, Option<String>, String)> = sqlx::query_as(
        "SELECT g.target_type,g.realm_id,g.client_id,p.permission_code
         FROM management_access_grants g JOIN management_access_grant_permissions p ON p.grant_id=g.id
         WHERE g.operator_id=$1 AND g.revoked_at IS NULL
         ORDER BY g.realm_id,g.client_id NULLS FIRST,p.permission_code",
    )
    .bind(operator_id)
    .fetch_all(state.db())
    .await?;
    for (target_type, realm_id, client_id, code) in grant_rows {
        let Some(permission) = permission_from_code(&code) else {
            continue;
        };
        if !realm_ids.contains(&realm_id) {
            realm_ids.push(realm_id.clone());
            realms.push(OperatorRealmAccess {
                realm_id: realm_id.clone(),
                permissions: vec![ConsolePermission::RealmRead],
            });
        }
        let target = if target_type == "client" {
            ManagementTarget::Client {
                realm_id: realm_id.clone(),
                client_id: client_id.expect("client grants have a client"),
            }
        } else {
            if let Some(access) = realms.iter_mut().find(|access| access.realm_id == realm_id)
                && !access.permissions.contains(&permission)
            {
                access.permissions.push(permission);
            }
            ManagementTarget::Realm { realm_id }
        };
        if let Some(access) = targets.iter_mut().find(|access| access.target == target) {
            if !access.permissions.contains(&permission) {
                access.permissions.push(permission);
            }
        } else {
            targets.push(ManagementTargetAccess {
                source: if matches!(target, ManagementTarget::Client { .. }) {
                    ManagementAccessSource::ClientGrant
                } else {
                    ManagementAccessSource::RealmGrant
                },
                target,
                permissions: vec![permission],
            });
        }
    }
    Ok(Json(OperatorContext {
        mode: OperatorAccessMode::OperatorSession,
        principal_id: Some(operator_id.into()),
        display_name,
        realm_ids,
        permissions: platform,
        realms,
        capability_revision: 2,
        authorization_revision: context.authorization_revision,
        session_revision: context.session_revision,
        workspaces,
        targets,
    }))
}

pub(crate) fn permission_from_code(code: &str) -> Option<ConsolePermission> {
    ConsolePermission::ALL
        .into_iter()
        .find(|permission| permission.code() == code)
}

async fn disable_bootstrap(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
) -> Result<Json<BootstrapHandoff>, KernelError> {
    if context.legacy_bootstrap {
        return Err(KernelError::forbidden());
    }
    let operator_id = context
        .operator_id
        .as_deref()
        .ok_or_else(KernelError::unauthorized)?;
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(&mut transaction, &context, "platform_manage", None).await?;
    let changed = sqlx::query("UPDATE operator_bootstrap_state SET disabled_at=NOW() WHERE singleton=TRUE AND completed_at IS NOT NULL AND disabled_at IS NULL")
        .execute(&mut *transaction).await?.rows_affected();
    if changed == 0 {
        return Err(KernelError::conflict(
            "bootstrap is already disabled or incomplete",
        ));
    }
    let realm_id = state
        .security()
        .operator_realm_id
        .as_deref()
        .ok_or_else(|| KernelError::configuration("operator realm is unavailable"))?;
    sqlx::query(
        "UPDATE authorization_state SET revision=revision+1, updated_at=NOW() WHERE singleton=TRUE",
    )
    .execute(&mut *transaction)
    .await?;
    audit::append_with_actor(
        &mut transaction,
        AuditEvent {
            realm_id,
            event_type: "operator.bootstrap.disabled",
            object_type: "bootstrap",
            object_id: "operator-bootstrap",
            metadata: AuditMetadata::default(),
        },
        context.audit_actor(),
    )
    .await?;
    transaction.commit().await?;
    let row: (String, String, String, i64) = sqlx::query_as(
        "SELECT id,login_name,display_name,revision FROM operator_principals WHERE id=$1",
    )
    .bind(operator_id)
    .fetch_one(state.db())
    .await?;
    Ok(Json(BootstrapHandoff {
        operator: OperatorPrincipal {
            id: row.0,
            login_name: row.1,
            display_name: row.2,
            status: LifecycleStatus::Active,
            revision: row.3,
        },
        completed: true,
    }))
}

async fn revoke_session(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path(session_id): Path<String>,
) -> Result<Json<LogoutResult>, KernelError> {
    revoke_sessions(&state, &context, "id=$1", &session_id, false).await?;
    Ok(Json(LogoutResult { logged_out: true }))
}

async fn logout_current_session(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
) -> Result<Json<LogoutResult>, KernelError> {
    if context.legacy_bootstrap {
        return Err(KernelError::forbidden());
    }
    let session_id = context
        .session_id
        .as_deref()
        .ok_or_else(KernelError::unauthorized)?;
    revoke_sessions(&state, &context, "id=$1", session_id, true).await?;
    Ok(Json(LogoutResult { logged_out: true }))
}

async fn revoke_all_sessions(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path(operator_id): Path<String>,
) -> Result<Json<LogoutResult>, KernelError> {
    revoke_sessions(&state, &context, "operator_id=$1", &operator_id, false).await?;
    Ok(Json(LogoutResult { logged_out: true }))
}

async fn disable_operator(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path(operator_id): Path<String>,
) -> Result<Json<OperatorPrincipal>, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_permission_in_transaction(&mut transaction, &context, "platform_manage", None).await?;
    let row: (String, String, String, i64) = sqlx::query_as(
        "UPDATE operator_principals SET status='disabled',revision=revision+1,updated_at=NOW()
         WHERE id=$1 AND status='active'
         RETURNING id,login_name,display_name,revision",
    )
    .bind(&operator_id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| KernelError::not_found("active operator"))?;
    sqlx::query(
        "UPDATE operator_sessions SET revoked_at=COALESCE(revoked_at,NOW()),revision=revision+1
         WHERE operator_id=$1 AND revoked_at IS NULL",
    )
    .bind(&operator_id)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "UPDATE operator_refresh_families SET revoked_at=COALESCE(revoked_at,NOW())
         WHERE operator_id=$1 AND revoked_at IS NULL",
    )
    .bind(&operator_id)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "UPDATE authorization_state SET revision=revision+1,updated_at=NOW() WHERE singleton=TRUE",
    )
    .execute(&mut *transaction)
    .await?;
    let realm_id = state
        .security()
        .operator_realm_id
        .as_deref()
        .ok_or_else(|| KernelError::configuration("operator realm is unavailable"))?;
    audit::append_with_actor(
        &mut transaction,
        AuditEvent {
            realm_id,
            event_type: "operator.disabled",
            object_type: "operator",
            object_id: &operator_id,
            metadata: AuditMetadata {
                status: Some("disabled".into()),
                ..AuditMetadata::default()
            },
        },
        context.audit_actor(),
    )
    .await?;
    transaction.commit().await?;
    Ok(Json(OperatorPrincipal {
        id: row.0,
        login_name: row.1,
        display_name: row.2,
        status: LifecycleStatus::Disabled,
        revision: row.3,
    }))
}

async fn revoke_sessions(
    state: &AppState,
    context: &ManagementContext,
    predicate: &str,
    value: &str,
    self_logout: bool,
) -> Result<(), KernelError> {
    let mut transaction = state.db().begin().await?;
    if !self_logout {
        if predicate == "id=$1" {
            let realm_id: String =
                sqlx::query_scalar("SELECT realm_id FROM operator_sessions WHERE id=$1 FOR UPDATE")
                    .bind(value)
                    .fetch_optional(&mut *transaction)
                    .await?
                    .ok_or_else(|| KernelError::not_found("operator session"))?;
            require_permission_in_transaction(
                &mut transaction,
                context,
                "session_revoke",
                Some(&realm_id),
            )
            .await?;
        } else {
            require_permission_in_transaction(&mut transaction, context, "session_revoke", None)
                .await?;
        }
    }
    let query = format!(
        "UPDATE operator_sessions SET revoked_at=COALESCE(revoked_at,NOW()), revision=revision+1 WHERE {predicate}"
    );
    sqlx::query(&query)
        .bind(value)
        .execute(&mut *transaction)
        .await?;
    let family_query = format!(
        "UPDATE operator_refresh_families SET revoked_at=COALESCE(revoked_at,NOW()) WHERE session_id IN (SELECT id FROM operator_sessions WHERE {predicate})"
    );
    sqlx::query(&family_query)
        .bind(value)
        .execute(&mut *transaction)
        .await?;
    let realm_id = state
        .security()
        .operator_realm_id
        .as_deref()
        .ok_or_else(|| KernelError::configuration("operator realm is unavailable"))?;
    audit::append_with_actor(
        &mut transaction,
        AuditEvent {
            realm_id,
            event_type: "operator.session.revoked",
            object_type: "session",
            object_id: value,
            metadata: AuditMetadata {
                related_id: context.operator_id.clone(),
                ..Default::default()
            },
        },
        context.audit_actor(),
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}
