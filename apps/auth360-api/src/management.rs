use axum::{
    extract::State,
    http::{Request, header},
    middleware::Next,
    response::Response,
};
use shared::ConsolePermission;
use sqlx::{Postgres, Transaction};

use crate::{
    AppState,
    audit::AuditActor,
    error::KernelError,
    unified_identity::{AccountManagementContext, resolve_access},
};

#[derive(Debug, Clone)]
pub struct ManagementContext {
    pub account_id: Option<String>,
    pub workspace_id: Option<String>,
    pub workspace_user_id: Option<String>,
    pub authorization_revision: i64,
    pub correlation_id: Option<String>,
}

impl ManagementContext {
    fn from_account(context: AccountManagementContext, correlation_id: Option<String>) -> Self {
        Self {
            account_id: Some(context.account_id),
            workspace_id: context.selected_workspace_id,
            workspace_user_id: context.selected_workspace_user_id,
            authorization_revision: context.authorization_revision,
            correlation_id,
        }
    }

    pub(crate) fn audit_actor(&self) -> AuditActor<'_> {
        AuditActor {
            account_id: self.account_id.as_deref(),
            workspace_user_id: self.workspace_user_id.as_deref(),
            correlation_id: self.correlation_id.as_deref(),
            ..AuditActor::default()
        }
    }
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
        .filter(|value| value.starts_with("acs."))
        .ok_or_else(KernelError::unauthorized)?;
    let correlation_id = request
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty() && value.len() <= 128)
        .map(str::to_owned);
    let context =
        ManagementContext::from_account(resolve_access(&state, bearer).await?, correlation_id);
    authorize_path(&state, &context, request.method(), request.uri().path()).await?;
    request.extensions_mut().insert(context);
    Ok(next.run(request).await)
}

async fn authorize_path(
    state: &AppState,
    context: &ManagementContext,
    method: &axum::http::Method,
    path: &str,
) -> Result<(), KernelError> {
    use axum::http::Method;

    let segments = path
        .strip_prefix("/v1")
        .unwrap_or(path)
        .trim_matches('/')
        .split('/')
        .collect::<Vec<_>>();
    if segments == ["capabilities"] {
        return Ok(());
    }
    if segments == ["realms"] {
        return if *method == Method::GET {
            require_any_permission(state, context, ConsolePermission::RealmRead).await
        } else if *method == Method::POST {
            require_permission(state, context, ConsolePermission::RealmManage, None, None).await
        } else {
            Err(KernelError::forbidden())
        };
    }
    if segments.first() != Some(&"realms") {
        return Err(KernelError::forbidden());
    }
    let realm_id = segments.get(1).copied();
    let client_id = (segments.get(2) == Some(&"clients"))
        .then(|| segments.get(3).copied())
        .flatten();
    let permission = action_permission(method, &segments).ok_or_else(KernelError::forbidden)?;
    require_permission(state, context, permission, realm_id, client_id).await
}

fn action_permission(method: &axum::http::Method, segments: &[&str]) -> Option<ConsolePermission> {
    use axum::http::Method;

    let read = *method == Method::GET;
    match segments.get(2).copied() {
        None => Some(if read {
            ConsolePermission::RealmRead
        } else {
            ConsolePermission::RealmManage
        }),
        Some("clients") => Some(if read {
            ConsolePermission::ClientRead
        } else {
            ConsolePermission::ClientManage
        }),
        Some("resource-servers") => Some(if read {
            ConsolePermission::ResourceRead
        } else {
            ConsolePermission::ResourceManage
        }),
        Some("users") => {
            if segments.get(4) == Some(&"sessions") {
                Some(if read {
                    ConsolePermission::UserSessionRead
                } else if segments.len() == 7 {
                    ConsolePermission::UserSessionRevoke
                } else {
                    ConsolePermission::UserSessionRevokeAll
                })
            } else if matches!(segments.get(4).copied(), Some("credentials" | "password")) {
                Some(ConsolePermission::UserCredentialsManage)
            } else if read {
                Some(ConsolePermission::UserRead)
            } else {
                Some(ConsolePermission::UserManage)
            }
        }
        Some("signing-keys") => Some(if read {
            ConsolePermission::KeysRead
        } else {
            ConsolePermission::KeysRotate
        }),
        Some("audit-events") => Some(ConsolePermission::AuditRead),
        _ => None,
    }
}

async fn require_any_permission(
    state: &AppState,
    context: &ManagementContext,
    permission: ConsolePermission,
) -> Result<(), KernelError> {
    let workspace_id = context
        .workspace_id
        .as_deref()
        .ok_or_else(KernelError::unauthorized)?;
    let workspace_user_id = context
        .workspace_user_id
        .as_deref()
        .ok_or_else(KernelError::unauthorized)?;
    let permitted: bool = sqlx::query_scalar(
        "SELECT EXISTS(
           SELECT 1 FROM authorization_state auth_state
           JOIN workspace_users selected ON selected.workspace_id=$1 AND selected.id=$2
             AND selected.status='active'
           WHERE auth_state.singleton=TRUE AND auth_state.revision=$3 AND (
             selected.membership_role='owner'
             OR EXISTS(SELECT 1 FROM workspace_user_role_assignments assignment
               JOIN management_role_permissions permission ON permission.role_id=assignment.role_id
               WHERE assignment.workspace_id=$1 AND assignment.workspace_user_id=$2
                 AND assignment.revoked_at IS NULL AND permission.permission_code=$4)
             OR EXISTS(SELECT 1 FROM workspace_user_management_grants grant_record
               JOIN workspace_user_management_grant_permissions permission ON permission.grant_id=grant_record.id
               WHERE grant_record.workspace_id=$1 AND grant_record.workspace_user_id=$2
                 AND grant_record.revoked_at IS NULL
                 AND (grant_record.expires_at IS NULL OR grant_record.expires_at>NOW())
                 AND permission.permission_code=$4)))",
    )
    .bind(workspace_id)
    .bind(workspace_user_id)
    .bind(context.authorization_revision)
    .bind(permission.canonical_code())
    .fetch_one(state.db())
    .await?;
    permitted.then_some(()).ok_or_else(KernelError::forbidden)
}

async fn require_permission(
    state: &AppState,
    context: &ManagementContext,
    permission: ConsolePermission,
    realm_id: Option<&str>,
    client_id: Option<&str>,
) -> Result<(), KernelError> {
    let mut transaction = state.db().begin().await?;
    require_canonical_permission_in_transaction(
        &mut transaction,
        context,
        permission,
        realm_id,
        client_id,
    )
    .await?;
    transaction.rollback().await?;
    Ok(())
}

pub(crate) async fn require_permission_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    context: &ManagementContext,
    permission: &str,
    realm_id: Option<&str>,
) -> Result<(), KernelError> {
    let permission =
        ConsolePermission::from_compatible_code(permission).ok_or(KernelError::Internal)?;
    require_canonical_permission_in_transaction(transaction, context, permission, realm_id, None)
        .await
}

pub(crate) async fn require_workspace_permission_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    context: &ManagementContext,
    permission: &str,
    workspace_id: &str,
) -> Result<(), KernelError> {
    if context.workspace_id.as_deref() != Some(workspace_id) {
        return Err(KernelError::not_found("workspace"));
    }
    let permission =
        ConsolePermission::from_compatible_code(permission).ok_or(KernelError::Internal)?;
    require_canonical_permission_in_transaction(transaction, context, permission, None, None).await
}

pub(crate) async fn require_client_permission_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    context: &ManagementContext,
    permission: &str,
    realm_id: &str,
    client_id: &str,
) -> Result<(), KernelError> {
    let permission =
        ConsolePermission::from_compatible_code(permission).ok_or(KernelError::Internal)?;
    require_canonical_permission_in_transaction(
        transaction,
        context,
        permission,
        Some(realm_id),
        Some(client_id),
    )
    .await
}

async fn require_canonical_permission_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    context: &ManagementContext,
    permission: ConsolePermission,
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
    let permitted: bool = sqlx::query_scalar(
        "SELECT EXISTS(
           SELECT 1 FROM authorization_state auth_state
           JOIN workspace_users selected ON selected.workspace_id=$1 AND selected.id=$2
             AND selected.status='active'
           WHERE auth_state.singleton=TRUE AND auth_state.revision=$3
             AND ($5::TEXT IS NULL OR EXISTS(SELECT 1 FROM realms realm
               WHERE realm.id=$5 AND realm.workspace_id=$1))
             AND ($6::TEXT IS NULL OR EXISTS(SELECT 1 FROM oauth_clients client
               WHERE client.id=$6 AND client.realm_id=$5 AND client.workspace_id=$1))
             AND ((selected.membership_role='owner' AND $4<>'platform:write')
               OR EXISTS(SELECT 1 FROM workspace_user_role_assignments assignment
                 JOIN management_role_permissions permission ON permission.role_id=assignment.role_id
                 WHERE assignment.workspace_id=$1 AND assignment.workspace_user_id=$2
                   AND assignment.revoked_at IS NULL AND permission.permission_code=$4
                   AND EXISTS(
                       SELECT 1 FROM workspace_resource_set_bindings binding
                       WHERE binding.resource_set_id=assignment.resource_set_id
                         AND binding.workspace_id=assignment.workspace_id
                         AND ((binding.selector='all' AND binding.target_type='workspace')
                              OR (binding.selector='all' AND binding.target_type='realm'
                                  AND $5 IS NOT NULL)
                              OR (binding.selector='all' AND binding.target_type='client'
                                  AND $6 IS NOT NULL)
                              OR (binding.selector='exact' AND binding.target_type='realm'
                                  AND binding.realm_id=$5)
                              OR (binding.selector='exact' AND binding.target_type='client'
                                  AND binding.realm_id=$5 AND binding.client_id=$6)))
                   OR (assignment.platform_scoped AND $1='wsp_legacy_platform'))
               OR EXISTS(SELECT 1 FROM workspace_user_management_grants grant_record
                 JOIN workspace_user_management_grant_permissions permission ON permission.grant_id=grant_record.id
                 WHERE grant_record.workspace_id=$1 AND grant_record.workspace_user_id=$2
                   AND grant_record.revoked_at IS NULL
                   AND (grant_record.expires_at IS NULL OR grant_record.expires_at>NOW())
                   AND permission.permission_code=$4
                   AND (grant_record.target_type='workspace'
                     OR (grant_record.target_type='realm' AND grant_record.realm_id=$5)
                     OR (grant_record.target_type='client' AND grant_record.realm_id=$5 AND grant_record.client_id=$6)))))",
    )
    .bind(workspace_id)
    .bind(workspace_user_id)
    .bind(context.authorization_revision)
    .bind(permission.canonical_code())
    .bind(realm_id)
    .bind(client_id)
    .fetch_one(&mut **transaction)
    .await?;
    permitted.then_some(()).ok_or_else(KernelError::forbidden)
}
