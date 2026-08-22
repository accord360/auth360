use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, Request, StatusCode, header},
    middleware::Next,
    response::Response,
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde_json::json;
use sha2::Sha256;
use shared::{
    AccountContext, AccountId, AccountLifecycleRequest, AccountSessionEstablished,
    AccountSignupSubmission, AccountSignupVerification, AccountStatus, AccountSummary,
    ApplicationAccessResolution, AssignWorkspaceUserRoleRequest, AuthenticateAccountRequest,
    ClientUserAssignmentId, ClientUserAssignmentStatus, ClientUserAssignmentSummary,
    CollectionQuery, ConsolePermission, CreateClientUserAssignmentRequest,
    CreateRealmUserSubjectRequest, CreateWorkspaceInvitationRequest, InvitationManagementGrant,
    ManagementAccessSource, ManagementAssignmentId, ManagementGrantStatus, ManagementRoleId,
    ManagementTarget, ManagementTargetAccess, Page, PutWorkspaceUserManagementGrantRequest,
    RealmSubjectId, RealmSubjectStatus, RealmUserSubjectSummary, ResendAccountSignupRequest,
    ResolveAccountSessionRequest, ResolveApplicationAccessRequest, ResourceSetId,
    RevokeAccountSessionRequest, RevokeClientUserAssignmentRequest,
    RevokeManagementAssignmentRequest, SecretInput, SelectWorkspaceRequest,
    SelectedWorkspaceContext, StartAccountSignupRequest, UpdateClientUserAssignmentRequest,
    UpdateWorkspaceUserRequest, VerifyAccountSignupRequest, WorkspaceId, WorkspaceIdentitySummary,
    WorkspaceInvitationId, WorkspaceInvitationStatus, WorkspaceInvitationSummary,
    WorkspaceMembershipRole, WorkspaceMembershipSummary, WorkspaceUserDetail, WorkspaceUserId,
    WorkspaceUserLifecycleRequest, WorkspaceUserManagementGrantSummary,
    WorkspaceUserRoleAssignmentSummary, WorkspaceUserStatus, WorkspaceUserSummary,
};
use sqlx::{FromRow, Postgres, Transaction};

use crate::{
    AppState,
    communication::{Communication, CommunicationKind},
    domain::{new_id, normalize_email, validate_name},
    error::KernelError,
    password,
};

const NO_STORE: &str = "no-store";

#[derive(Debug, Clone)]
pub struct AccountManagementContext {
    pub account_id: String,
    pub account_session_id: String,
    pub selected_workspace_id: Option<String>,
    pub selected_workspace_user_id: Option<String>,
    pub authorization_revision: i64,
    pub account_session_revision: i64,
}

impl AccountManagementContext {
    fn require_workspace(&self, workspace_id: &str) -> Result<&str, KernelError> {
        if self.selected_workspace_id.as_deref() == Some(workspace_id) {
            self.selected_workspace_user_id
                .as_deref()
                .ok_or_else(KernelError::unauthorized)
        } else {
            Err(KernelError::not_found("workspace"))
        }
    }
}

pub fn public_router() -> Router<AppState> {
    Router::new()
        .route("/account/signup/start", post(start_signup))
        .route("/account/signup/resend", post(resend_signup))
        .route("/account/signup/verify", post(verify_signup))
        .route("/account/authenticate", post(authenticate))
        .route("/account/session/resolve", post(resolve_session))
        .route("/account/session/logout", post(logout))
        .route(
            "/account/application-access/resolve",
            post(resolve_application_access),
        )
}

pub fn management_router() -> Router<AppState> {
    Router::new()
        .route("/account-context", get(current_context))
        .route("/account-context/select-workspace", post(select_workspace))
        .route("/accounts/{account_id}/disable", post(disable_account))
        .route("/accounts/{account_id}/enable", post(enable_account))
        .route(
            "/workspaces/{workspace_id}/users",
            get(list_workspace_users),
        )
        .route(
            "/workspaces/{workspace_id}/users/{workspace_user_id}",
            get(get_workspace_user).patch(update_workspace_user),
        )
        .route(
            "/workspaces/{workspace_id}/users/{workspace_user_id}/disable",
            post(disable_workspace_user),
        )
        .route(
            "/workspaces/{workspace_id}/users/{workspace_user_id}/enable",
            post(enable_workspace_user),
        )
        .route(
            "/workspaces/{workspace_id}/users/{workspace_user_id}/realm-subjects",
            post(create_realm_subject),
        )
        .route(
            "/workspaces/{workspace_id}/users/{workspace_user_id}/roles",
            post(assign_workspace_user_role),
        )
        .route(
            "/workspaces/{workspace_id}/users/{workspace_user_id}/roles/{assignment_id}/revoke",
            post(revoke_workspace_user_role),
        )
        .route(
            "/workspaces/{workspace_id}/users/{workspace_user_id}/grants",
            post(put_workspace_user_grant),
        )
        .route(
            "/workspaces/{workspace_id}/users/{workspace_user_id}/grants/{grant_id}/revoke",
            post(revoke_workspace_user_grant),
        )
        .route(
            "/workspaces/{workspace_id}/invitations",
            get(list_workspace_invitations).post(create_workspace_invitation),
        )
        .route(
            "/workspaces/{workspace_id}/clients/{client_id}/user-assignments",
            get(list_client_user_assignments).post(create_client_user_assignment),
        )
        .route(
            "/workspaces/{workspace_id}/clients/{client_id}/user-assignments/{assignment_id}",
            axum::routing::patch(update_client_user_assignment),
        )
        .route(
            "/workspaces/{workspace_id}/clients/{client_id}/user-assignments/{assignment_id}/revoke",
            post(revoke_client_user_assignment),
        )
}

fn no_store_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(NO_STORE));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers
}

fn account_pepper(state: &AppState) -> Result<&crate::config::SecretKey, KernelError> {
    state
        .security()
        .account_credential_pepper
        .as_ref()
        .ok_or_else(|| KernelError::configuration("Account credential pepper is unavailable"))
}

fn keyed_digest(state: &AppState, purpose: &[u8], value: &[u8]) -> Result<Vec<u8>, KernelError> {
    let key = state
        .security()
        .account_session_key
        .as_ref()
        .ok_or_else(|| KernelError::configuration("Account Session key is unavailable"))?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key.expose_to_crypto())
        .map_err(|_| KernelError::Internal)?;
    mac.update(purpose);
    mac.update(&[0]);
    mac.update(value);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn session_verifier(state: &AppState, handle: &str) -> Result<Vec<u8>, KernelError> {
    keyed_digest(state, b"account-session", handle.as_bytes())
}

fn random_handle(state: &AppState, prefix: &str) -> Result<String, KernelError> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let mut random = [0_u8; 32];
    state.fill_random(&mut random)?;
    Ok(format!("{prefix}.{}", URL_SAFE_NO_PAD.encode(random)))
}

fn status_from_account(value: &str) -> Result<AccountStatus, KernelError> {
    match value {
        "active" => Ok(AccountStatus::Active),
        "disabled" => Ok(AccountStatus::Disabled),
        "claim_required" => Ok(AccountStatus::ClaimRequired),
        _ => Err(KernelError::Internal),
    }
}

fn status_from_workspace_user(value: &str) -> Result<WorkspaceUserStatus, KernelError> {
    match value {
        "active" => Ok(WorkspaceUserStatus::Active),
        "disabled" => Ok(WorkspaceUserStatus::Disabled),
        _ => Err(KernelError::Internal),
    }
}

fn membership_role(value: &str) -> Result<WorkspaceMembershipRole, KernelError> {
    match value {
        "owner" => Ok(WorkspaceMembershipRole::Owner),
        "member" => Ok(WorkspaceMembershipRole::Member),
        _ => Err(KernelError::Internal),
    }
}

#[derive(FromRow)]
struct AccountRow {
    id: String,
    display_name: String,
    primary_email: Option<String>,
    status: String,
    revision: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl AccountRow {
    fn into_summary(self) -> Result<AccountSummary, KernelError> {
        Ok(AccountSummary {
            id: AccountId(self.id),
            display_name: self.display_name,
            primary_email: self.primary_email,
            status: status_from_account(&self.status)?,
            revision: self.revision,
            created_at: self.created_at.to_rfc3339(),
            updated_at: self.updated_at.to_rfc3339(),
        })
    }
}

#[derive(FromRow)]
struct WorkspaceUserRow {
    id: String,
    workspace_id: String,
    workspace_name: String,
    account_id: String,
    display_name: String,
    membership_role: String,
    status: String,
    revision: i64,
    authorization_revision: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl WorkspaceUserRow {
    fn summary(&self) -> Result<WorkspaceUserSummary, KernelError> {
        Ok(WorkspaceUserSummary {
            id: WorkspaceUserId(self.id.clone()),
            account_id: AccountId(self.account_id.clone()),
            workspace_id: WorkspaceId(self.workspace_id.clone()),
            display_name: self.display_name.clone(),
            status: status_from_workspace_user(&self.status)?,
            membership_role: membership_role(&self.membership_role)?,
            revision: self.revision,
            created_at: self.created_at.to_rfc3339(),
            updated_at: self.updated_at.to_rfc3339(),
        })
    }
}

#[derive(FromRow)]
struct SessionAccessRow {
    account_session_id: String,
    account_id: String,
    selected_workspace_id: Option<String>,
    selected_workspace_user_id: Option<String>,
    authorization_revision: i64,
    stored_authorization_revision: i64,
    account_session_revision: i64,
}

pub(crate) async fn resolve_access(
    state: &AppState,
    handle: &str,
) -> Result<AccountManagementContext, KernelError> {
    if handle.len() > 512 {
        return Err(KernelError::invalid_credentials());
    }
    let verifier = session_verifier(state, handle)?;
    let mut access = sqlx::query_as::<_, SessionAccessRow>(
        "SELECT session.id AS account_session_id, session.account_id,
                session.selected_workspace_id, session.selected_workspace_user_id,
                auth_state.revision AS authorization_revision,
                session.authorization_revision AS stored_authorization_revision,
                session.revision AS account_session_revision
         FROM account_sessions session
         JOIN accounts account ON account.id=session.account_id
         JOIN authorization_state auth_state ON auth_state.singleton=TRUE
         LEFT JOIN workspace_users selected
           ON selected.workspace_id=session.selected_workspace_id
          AND selected.id=session.selected_workspace_user_id
          AND selected.account_id=session.account_id
          AND selected.status='active'
         LEFT JOIN customer_workspaces workspace
           ON workspace.id=session.selected_workspace_id AND workspace.status='active'
         WHERE session.handle_verifier=$1
           AND session.revoked_at IS NULL AND session.expires_at>NOW()
           AND account.status='active'
           AND account.security_revision=session.security_revision
           AND (
             session.selected_workspace_id IS NULL
             OR (selected.id IS NOT NULL AND workspace.id IS NOT NULL)
           )",
    )
    .bind(verifier)
    .fetch_optional(state.db())
    .await?
    .ok_or_else(KernelError::invalid_credentials)?;

    if access.stored_authorization_revision != access.authorization_revision {
        access.account_session_revision = sqlx::query_scalar(
            "UPDATE account_sessions SET authorization_revision=$2,revision=revision+1,
                    last_activity_at=NOW()
             WHERE id=$1 AND revoked_at IS NULL RETURNING revision",
        )
        .bind(&access.account_session_id)
        .bind(access.authorization_revision)
        .fetch_one(state.db())
        .await?;
    }

    Ok(AccountManagementContext {
        account_id: access.account_id,
        account_session_id: access.account_session_id,
        selected_workspace_id: access.selected_workspace_id,
        selected_workspace_user_id: access.selected_workspace_user_id,
        authorization_revision: access.authorization_revision,
        account_session_revision: access.account_session_revision,
    })
}

pub async fn require_account_management(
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
    let context = resolve_access(&state, bearer).await?;
    request.extensions_mut().insert(context);
    Ok(next.run(request).await)
}

async fn load_account_summary(
    transaction: &mut Transaction<'_, Postgres>,
    account_id: &str,
) -> Result<AccountSummary, KernelError> {
    sqlx::query_as::<_, AccountRow>(
        "SELECT account.id,account.display_name,account.status,account.revision,
                account.created_at,account.updated_at,
                (SELECT identifier.normalized_value FROM account_identifiers identifier
                 WHERE identifier.account_id=account.id AND identifier.is_primary
                   AND identifier.verified_at IS NOT NULL AND identifier.disabled_at IS NULL
                 LIMIT 1) AS primary_email
         FROM accounts account WHERE account.id=$1",
    )
    .bind(account_id)
    .fetch_one(&mut **transaction)
    .await?
    .into_summary()
}

#[derive(Clone, Copy)]
pub(crate) struct UnifiedAuditTarget<'a> {
    workspace_id: Option<&'a str>,
    realm_id: Option<&'a str>,
    client_id: Option<&'a str>,
}

impl<'a> UnifiedAuditTarget<'a> {
    pub(crate) const fn new(
        workspace_id: Option<&'a str>,
        realm_id: Option<&'a str>,
        client_id: Option<&'a str>,
    ) -> Self {
        Self {
            workspace_id,
            realm_id,
            client_id,
        }
    }
}

pub(crate) async fn append_unified_audit(
    transaction: &mut Transaction<'_, Postgres>,
    context: Option<&AccountManagementContext>,
    target: UnifiedAuditTarget<'_>,
    event_type: &str,
    object_type: &str,
    object_id: &str,
    metadata: serde_json::Value,
) -> Result<(), KernelError> {
    sqlx::query(
        "INSERT INTO unified_audit_events(
            id,workspace_id,realm_id,client_id,event_type,object_type,object_id,outcome,
            actor_account_id,actor_account_session_id,actor_workspace_user_id,
            authorization_revision,metadata
         ) VALUES($1,$2,$3,$4,$5,$6,$7,'success',$8,$9,$10,$11,$12)",
    )
    .bind(new_id("uae"))
    .bind(target.workspace_id)
    .bind(target.realm_id)
    .bind(target.client_id)
    .bind(event_type)
    .bind(object_type)
    .bind(object_id)
    .bind(context.map(|value| value.account_id.as_str()))
    .bind(context.map(|value| value.account_session_id.as_str()))
    .bind(context.and_then(|value| value.selected_workspace_user_id.as_deref()))
    .bind(context.map(|value| value.authorization_revision))
    .bind(metadata)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

async fn throttle(state: &AppState, email: &str, signup: bool) -> Result<bool, KernelError> {
    let email_fingerprint = keyed_digest(state, b"account-email", email.as_bytes())?;
    let source_fingerprint = keyed_digest(state, b"account-source", b"public")?;
    let (table, limit, window_seconds) = if signup {
        (
            "account_signup_attempts",
            state.security().signup_attempts_per_hour,
            3_600_i32,
        )
    } else {
        (
            "account_auth_attempts",
            state.security().account_auth_attempts_per_minute,
            60_i32,
        )
    };
    let query = format!(
        "INSERT INTO {table}(
            login_fingerprint,source_fingerprint,window_started_at,attempts,blocked_until
         ) VALUES($1,$2,NOW(),1,NULL)
         ON CONFLICT(login_fingerprint,source_fingerprint) DO UPDATE SET
            attempts=CASE
                WHEN {table}.window_started_at < NOW()-make_interval(secs=>$4) THEN 1
                ELSE {table}.attempts+1
            END,
            window_started_at=CASE
                WHEN {table}.window_started_at < NOW()-make_interval(secs=>$4) THEN NOW()
                ELSE {table}.window_started_at
            END,
            blocked_until=CASE
                WHEN {table}.window_started_at < NOW()-make_interval(secs=>$4) THEN NULL
                WHEN {table}.attempts+1 >= $3 THEN NOW()+make_interval(secs=>$4)
                ELSE {table}.blocked_until
            END
         RETURNING blocked_until IS NULL OR blocked_until<=NOW()"
    );
    sqlx::query_scalar(&query)
        .bind(email_fingerprint)
        .bind(source_fingerprint)
        .bind(i32::try_from(limit).map_err(|_| KernelError::Internal)?)
        .bind(window_seconds)
        .fetch_one(state.db())
        .await
        .map_err(Into::into)
}

async fn clear_auth_throttle(state: &AppState, email: &str) -> Result<(), KernelError> {
    let email_fingerprint = keyed_digest(state, b"account-email", email.as_bytes())?;
    let source_fingerprint = keyed_digest(state, b"account-source", b"public")?;
    sqlx::query(
        "DELETE FROM account_auth_attempts
         WHERE login_fingerprint=$1 AND source_fingerprint=$2",
    )
    .bind(email_fingerprint)
    .bind(source_fingerprint)
    .execute(state.db())
    .await?;
    Ok(())
}

async fn create_account_session(
    state: &AppState,
    transaction: &mut Transaction<'_, Postgres>,
    account_id: &str,
    authentication_method: &str,
) -> Result<(String, String, DateTime<Utc>, i64, Option<(String, String)>), KernelError> {
    let memberships: Vec<(String, String)> = sqlx::query_as(
        "SELECT workspace_user.workspace_id,workspace_user.id
         FROM workspace_users workspace_user
         JOIN customer_workspaces workspace ON workspace.id=workspace_user.workspace_id
         WHERE workspace_user.account_id=$1
           AND workspace_user.status='active' AND workspace.status='active'
         ORDER BY workspace_user.created_at,workspace_user.id LIMIT 2",
    )
    .bind(account_id)
    .fetch_all(&mut **transaction)
    .await?;
    let selected = if memberships.len() == 1 {
        memberships.first().cloned()
    } else {
        None
    };
    let security_revision: i64 = sqlx::query_scalar(
        "SELECT security_revision FROM accounts WHERE id=$1 AND status='active'",
    )
    .bind(account_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(KernelError::invalid_credentials)?;
    let authorization_revision: i64 =
        sqlx::query_scalar("SELECT revision FROM authorization_state WHERE singleton=TRUE")
            .fetch_one(&mut **transaction)
            .await?;
    let handle = random_handle(state, "acs")?;
    let verifier = session_verifier(state, &handle)?;
    let session_id = new_id("ase");
    let expires_at = state.now()
        + chrono::Duration::seconds(i64::from(state.security().account_session_ttl_seconds));
    sqlx::query(
        "INSERT INTO account_sessions(
            id,account_id,handle_verifier,authentication_method,
            security_revision,authorization_revision,
            selected_workspace_id,selected_workspace_user_id,expires_at
         ) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(&session_id)
    .bind(account_id)
    .bind(verifier)
    .bind(authentication_method)
    .bind(security_revision)
    .bind(authorization_revision)
    .bind(selected.as_ref().map(|value| value.0.as_str()))
    .bind(selected.as_ref().map(|value| value.1.as_str()))
    .bind(expires_at)
    .execute(&mut **transaction)
    .await?;
    Ok((
        session_id,
        handle,
        expires_at,
        authorization_revision,
        selected,
    ))
}

async fn load_workspace_rows(
    transaction: &mut Transaction<'_, Postgres>,
    account_id: &str,
) -> Result<Vec<WorkspaceUserRow>, KernelError> {
    sqlx::query_as::<_, WorkspaceUserRow>(
        "SELECT workspace_user.id,workspace_user.workspace_id,workspace.name AS workspace_name,
                workspace_user.account_id,workspace_user.display_name,
                workspace_user.membership_role,workspace_user.status,workspace_user.revision,
                workspace_user.authorization_revision,
                workspace_user.created_at,workspace_user.updated_at
         FROM workspace_users workspace_user
         JOIN customer_workspaces workspace ON workspace.id=workspace_user.workspace_id
         WHERE workspace_user.account_id=$1
         ORDER BY workspace_user.created_at,workspace_user.id",
    )
    .bind(account_id)
    .fetch_all(&mut **transaction)
    .await
    .map_err(Into::into)
}

async fn effective_access(
    transaction: &mut Transaction<'_, Postgres>,
    user: &WorkspaceUserRow,
) -> Result<(Vec<ConsolePermission>, Vec<ManagementTargetAccess>), KernelError> {
    use std::collections::{BTreeMap, HashSet};

    let mut permissions = HashSet::new();
    let mut targets = Vec::new();
    if user.membership_role == "owner" {
        for permission in &ConsolePermission::ALL[1..] {
            permissions.insert(*permission);
        }
        targets.push(ManagementTargetAccess {
            target: ManagementTarget::Workspace {
                workspace_id: user.workspace_id.clone(),
            },
            source: ManagementAccessSource::WorkspaceOwner,
            permissions: ConsolePermission::ALL[1..].to_vec(),
        });
    }

    // Role assignments project their resource set back into the per-target shape the console
    // consumes: one row per binding, so a set covering three Clients reports three targets.
    let rows: Vec<(String, Option<String>, Option<String>, String)> = sqlx::query_as(
        "SELECT CASE
                    WHEN assignment.platform_scoped THEN 'platform'
                    WHEN binding.selector='all' AND binding.target_type='workspace' THEN 'workspace'
                    ELSE binding.target_type
                END,
                binding.realm_id,binding.client_id,
                permission.permission_code
         FROM workspace_user_role_assignments assignment
         JOIN management_role_permissions permission ON permission.role_id=assignment.role_id
         LEFT JOIN workspace_resource_set_bindings binding
           ON binding.resource_set_id=assignment.resource_set_id
          AND binding.workspace_id=assignment.workspace_id
         WHERE assignment.workspace_id=$1 AND assignment.workspace_user_id=$2
           AND assignment.revoked_at IS NULL
           AND (assignment.platform_scoped
                OR binding.selector='exact'
                OR (binding.selector='all' AND binding.target_type='workspace'))
         UNION ALL
         SELECT direct_grant.target_type,direct_grant.realm_id,direct_grant.client_id,permission.permission_code
         FROM workspace_user_management_grants direct_grant
         JOIN workspace_user_management_grant_permissions permission ON permission.grant_id=direct_grant.id
         WHERE direct_grant.workspace_id=$1 AND direct_grant.workspace_user_id=$2
           AND direct_grant.revoked_at IS NULL
           AND (direct_grant.expires_at IS NULL OR direct_grant.expires_at>NOW())",
    )
    .bind(&user.workspace_id)
    .bind(&user.id)
    .fetch_all(&mut **transaction)
    .await?;

    let mut grouped: BTreeMap<(String, Option<String>, Option<String>), Vec<ConsolePermission>> =
        BTreeMap::new();
    for (target_type, realm_id, client_id, code) in rows {
        let permission =
            ConsolePermission::from_compatible_code(&code).ok_or(KernelError::Internal)?;
        permissions.insert(permission);
        grouped
            .entry((target_type, realm_id, client_id))
            .or_default()
            .push(permission);
    }
    for ((target_type, realm_id, client_id), mut target_permissions) in grouped {
        target_permissions.sort_by_key(|permission| permission.canonical_code());
        target_permissions.dedup();
        let target = match (target_type.as_str(), realm_id, client_id) {
            ("platform", _, _) => ManagementTarget::Platform,
            ("workspace", _, _) => ManagementTarget::Workspace {
                workspace_id: user.workspace_id.clone(),
            },
            ("realm", Some(realm_id), _) => ManagementTarget::Realm { realm_id },
            ("client", Some(realm_id), Some(client_id)) => ManagementTarget::Client {
                realm_id,
                client_id,
            },
            _ => return Err(KernelError::Internal),
        };
        targets.push(ManagementTargetAccess {
            target,
            source: ManagementAccessSource::DirectGrant,
            permissions: target_permissions,
        });
    }
    let mut permissions = permissions.into_iter().collect::<Vec<_>>();
    permissions.sort_by_key(|permission| permission.canonical_code());
    Ok((permissions, targets))
}

async fn load_context(
    state: &AppState,
    access: &AccountManagementContext,
) -> Result<AccountContext, KernelError> {
    let mut transaction = state.db().begin().await?;
    let account = load_account_summary(&mut transaction, &access.account_id).await?;
    let workspace_rows = load_workspace_rows(&mut transaction, &access.account_id).await?;
    let mut workspaces = Vec::with_capacity(workspace_rows.len());
    let mut selected_workspace = None;
    for user in workspace_rows {
        let summary = user.summary()?;
        let workspace = WorkspaceIdentitySummary {
            id: WorkspaceId(user.workspace_id.clone()),
            name: user.workspace_name.clone(),
        };
        if access.selected_workspace_user_id.as_deref() == Some(&user.id) {
            let (permissions, targets) = effective_access(&mut transaction, &user).await?;
            selected_workspace = Some(SelectedWorkspaceContext {
                workspace: workspace.clone(),
                user: summary.clone(),
                permissions,
                targets,
                authorization_revision: user.authorization_revision,
            });
        }
        workspaces.push(WorkspaceMembershipSummary {
            workspace,
            user: summary,
        });
    }
    transaction.commit().await?;
    Ok(AccountContext {
        account,
        workspaces,
        selected_workspace,
        capability_revision: 1,
        account_session_revision: access.account_session_revision,
    })
}

fn send_account_verification(
    state: &AppState,
    email: String,
    token: String,
) -> Result<(), KernelError> {
    let mut url = state
        .security()
        .public_ui_origin
        .clone()
        .ok_or_else(|| KernelError::configuration("public UI origin is unavailable"))?;
    url.set_path("/signup/verify");
    url.query_pairs_mut().append_pair("token", &token);
    state.communication().send(&Communication {
        kind: CommunicationKind::VerifySignup,
        recipient: email,
        action_url: url.into(),
    })
}

async fn start_signup(
    State(state): State<AppState>,
    Json(input): Json<StartAccountSignupRequest>,
) -> Result<(StatusCode, HeaderMap, Json<AccountSignupSubmission>), KernelError> {
    let (_, email) = normalize_email(&input.email)?;
    if !throttle(&state, &email, true).await? {
        return Ok((
            StatusCode::ACCEPTED,
            no_store_headers(),
            Json(AccountSignupSubmission { accepted: true }),
        ));
    }
    let display_name = validate_name(&input.display_name)?;
    let workspace_name = validate_name(&input.workspace_name)?;
    let password_hash = password::hash(&state, &input.password.0, account_pepper(&state)?)?;
    let token = random_handle(&state, "vfy")?;
    let token_verifier = keyed_digest(&state, b"account-signup-verification", token.as_bytes())?;
    let registered: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM account_identifiers
            WHERE kind='email' AND normalized_value=$1
              AND verified_at IS NOT NULL AND disabled_at IS NULL
         )",
    )
    .bind(&email)
    .fetch_one(state.db())
    .await?;

    if !registered {
        sqlx::query(
            "INSERT INTO pending_account_signups(
                id,normalized_email,display_name,workspace_name,password_hash,
                verification_verifier,expires_at
             ) VALUES($1,$2,$3,$4,$5,$6,NOW()+make_interval(secs=>$7))
             ON CONFLICT(normalized_email) DO UPDATE SET
                display_name=EXCLUDED.display_name,
                workspace_name=EXCLUDED.workspace_name,
                password_hash=EXCLUDED.password_hash,
                verification_verifier=EXCLUDED.verification_verifier,
                expires_at=EXCLUDED.expires_at,
                consumed_at=NULL,updated_at=NOW(),last_sent_at=NOW(),
                resend_count=pending_account_signups.resend_count+1",
        )
        .bind(new_id("pas"))
        .bind(&email)
        .bind(display_name)
        .bind(workspace_name)
        .bind(password_hash)
        .bind(token_verifier)
        .bind(
            i32::try_from(state.security().signup_verification_ttl_seconds)
                .map_err(|_| KernelError::Internal)?,
        )
        .execute(state.db())
        .await
        .map_err(|error| KernelError::from_write(error, "signup is already pending"))?;
        send_account_verification(&state, email, token)?;
    }

    Ok((
        StatusCode::ACCEPTED,
        no_store_headers(),
        Json(AccountSignupSubmission { accepted: true }),
    ))
}

async fn resend_signup(
    State(state): State<AppState>,
    Json(input): Json<ResendAccountSignupRequest>,
) -> Result<(StatusCode, HeaderMap, Json<AccountSignupSubmission>), KernelError> {
    let (_, email) = normalize_email(&input.email)?;
    if !throttle(&state, &email, true).await? {
        return Ok((
            StatusCode::ACCEPTED,
            no_store_headers(),
            Json(AccountSignupSubmission { accepted: true }),
        ));
    }
    let token = random_handle(&state, "vfy")?;
    let verifier = keyed_digest(&state, b"account-signup-verification", token.as_bytes())?;
    let updated: Option<String> = sqlx::query_scalar(
        "UPDATE pending_account_signups pending SET
            verification_verifier=$2,
            expires_at=NOW()+make_interval(secs=>$3),updated_at=NOW(),last_sent_at=NOW(),
            resend_count=resend_count+1
         WHERE normalized_email=$1 AND consumed_at IS NULL
           AND NOT EXISTS(
             SELECT 1 FROM account_identifiers identifier
             WHERE identifier.normalized_value=$1 AND identifier.verified_at IS NOT NULL
               AND identifier.disabled_at IS NULL
           )
         RETURNING normalized_email",
    )
    .bind(&email)
    .bind(verifier)
    .bind(
        i32::try_from(state.security().signup_verification_ttl_seconds)
            .map_err(|_| KernelError::Internal)?,
    )
    .fetch_optional(state.db())
    .await?;
    if updated.is_some() {
        send_account_verification(&state, email, token)?;
    }
    Ok((
        StatusCode::ACCEPTED,
        no_store_headers(),
        Json(AccountSignupSubmission { accepted: true }),
    ))
}

#[derive(FromRow)]
struct PendingSignupRow {
    id: String,
    normalized_email: String,
    display_name: String,
    workspace_name: String,
    password_hash: String,
}

async fn activate_verified_invitations(
    transaction: &mut Transaction<'_, Postgres>,
    account_id: &str,
    display_name: &str,
    email: &str,
) -> Result<(), KernelError> {
    let invitations: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT id,workspace_id,intended_membership_role,
                created_by_account_id,created_by_workspace_user_id
         FROM workspace_membership_invitations
         WHERE normalized_email=$1 AND status='pending' AND expires_at>NOW()
         FOR UPDATE",
    )
    .bind(email)
    .fetch_all(&mut **transaction)
    .await?;
    for (invitation_id, workspace_id, intended_role, creator_account, creator_user) in invitations {
        let workspace_user_id: String = sqlx::query_scalar(
            "INSERT INTO workspace_users(
                id,workspace_id,account_id,display_name,membership_role,status
             ) VALUES($1,$2,$3,$4,$5,'active')
             ON CONFLICT(account_id,workspace_id) DO UPDATE SET
                status='active',disabled_at=NULL,updated_at=NOW(),revision=workspace_users.revision+1
             RETURNING id",
        )
        .bind(new_id("wusr"))
        .bind(&workspace_id)
        .bind(account_id)
        .bind(display_name)
        .bind(&intended_role)
        .fetch_one(&mut **transaction)
        .await?;

        let invitation_roles: Vec<(String, String, Option<String>, Option<String>)> =
            sqlx::query_as(
                "SELECT role_id,target_type,realm_id,client_id
                 FROM workspace_invitation_role_assignments WHERE invitation_id=$1",
            )
            .bind(&invitation_id)
            .fetch_all(&mut **transaction)
            .await?;
        for (role_id, target_type, realm_id, client_id) in invitation_roles {
            let platform_scoped = target_type == "platform";
            let resource_set_id = resource_set_for_legacy_target(
                transaction,
                &workspace_id,
                &target_type,
                realm_id.as_deref(),
                client_id.as_deref(),
            )
            .await?;
            sqlx::query(
                "INSERT INTO workspace_user_role_assignments(
                    id,workspace_id,workspace_user_id,role_id,resource_set_id,platform_scoped,
                    created_by_account_id,created_by_workspace_user_id
                 ) VALUES($1,$2,$3,$4,$5,$6,$7,$8)
                 ON CONFLICT DO NOTHING",
            )
            .bind(new_id("wra"))
            .bind(&workspace_id)
            .bind(&workspace_user_id)
            .bind(role_id)
            .bind(resource_set_id)
            .bind(platform_scoped)
            .bind(&creator_account)
            .bind(&creator_user)
            .execute(&mut **transaction)
            .await?;
        }

        let invitation_grants: Vec<(String, String, Option<String>, Option<String>)> =
            sqlx::query_as(
                "SELECT id,target_type,realm_id,client_id
                 FROM workspace_invitation_management_grants WHERE invitation_id=$1",
            )
            .bind(&invitation_id)
            .fetch_all(&mut **transaction)
            .await?;
        for (invitation_grant_id, target_type, realm_id, client_id) in invitation_grants {
            let grant_id = new_id("wmg");
            sqlx::query(
                "INSERT INTO workspace_user_management_grants(
                    id,workspace_id,workspace_user_id,target_type,realm_id,client_id,
                    created_by_account_id,created_by_workspace_user_id
                 ) VALUES($1,$2,$3,$4,$5,$6,$7,$8)
                 ON CONFLICT DO NOTHING",
            )
            .bind(&grant_id)
            .bind(&workspace_id)
            .bind(&workspace_user_id)
            .bind(target_type)
            .bind(realm_id)
            .bind(client_id)
            .bind(&creator_account)
            .bind(&creator_user)
            .execute(&mut **transaction)
            .await?;
            sqlx::query(
                "INSERT INTO workspace_user_management_grant_permissions(grant_id,permission_code)
                 SELECT $2,permission_code
                 FROM workspace_invitation_management_grant_permissions
                 WHERE grant_id=$1 ON CONFLICT DO NOTHING",
            )
            .bind(invitation_grant_id)
            .bind(grant_id)
            .execute(&mut **transaction)
            .await?;
        }
        sqlx::query(
            "UPDATE workspace_membership_invitations SET
                status='activated',activated_account_id=$2,activated_workspace_user_id=$3,
                activated_at=NOW(),updated_at=NOW(),revision=revision+1
             WHERE id=$1",
        )
        .bind(&invitation_id)
        .bind(account_id)
        .bind(&workspace_user_id)
        .execute(&mut **transaction)
        .await?;
    }
    Ok(())
}

async fn verify_signup(
    State(state): State<AppState>,
    Json(input): Json<VerifyAccountSignupRequest>,
) -> Result<(HeaderMap, Json<AccountSignupVerification>), KernelError> {
    if input.token.0.len() > 512 {
        return Err(KernelError::invalid_credentials());
    }
    let verifier = keyed_digest(
        &state,
        b"account-signup-verification",
        input.token.0.as_bytes(),
    )?;
    let mut transaction = state.db().begin().await?;
    let pending = sqlx::query_as::<_, PendingSignupRow>(
        "SELECT id,normalized_email,display_name,workspace_name,password_hash
         FROM pending_account_signups
         WHERE verification_verifier=$1 AND consumed_at IS NULL AND expires_at>NOW()
         FOR UPDATE",
    )
    .bind(verifier)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(KernelError::invalid_credentials)?;
    let claimed: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM account_identifiers
            WHERE normalized_value=$1 AND verified_at IS NOT NULL AND disabled_at IS NULL
         )",
    )
    .bind(&pending.normalized_email)
    .fetch_one(&mut *transaction)
    .await?;
    if claimed {
        return Err(KernelError::invalid_credentials());
    }

    let account_id = new_id("acc");
    let workspace_id = new_id("wsp");
    let workspace_user_id = new_id("wusr");
    sqlx::query("INSERT INTO accounts(id,display_name,status) VALUES($1,$2,'active')")
        .bind(&account_id)
        .bind(&pending.display_name)
        .execute(&mut *transaction)
        .await?;
    sqlx::query(
        "INSERT INTO account_identifiers(
            id,account_id,value,normalized_value,is_primary,verified_at
         ) VALUES($1,$2,$3,$3,TRUE,NOW())",
    )
    .bind(new_id("aei"))
    .bind(&account_id)
    .bind(&pending.normalized_email)
    .execute(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "verification is no longer valid"))?;
    sqlx::query(
        "INSERT INTO account_password_credentials(id,account_id,password_hash)
         VALUES($1,$2,$3)",
    )
    .bind(new_id("acd"))
    .bind(&account_id)
    .bind(&pending.password_hash)
    .execute(&mut *transaction)
    .await?;
    // Every Workspace needs its built-in "Entire workspace" resource set from the moment it
    // exists. The resource-set migration seeded one per Workspace present when it ran; a Workspace
    // created afterwards would otherwise have nothing for a workspace-scoped role to target.
    sqlx::query("INSERT INTO customer_workspaces(id,name) VALUES($1,$2)")
        .bind(&workspace_id)
        .bind(&pending.workspace_name)
        .execute(&mut *transaction)
        .await?;
    let resource_set_id = new_id("rsc");
    sqlx::query(
        "INSERT INTO workspace_resource_sets(id,workspace_id,name,description,built_in)
         VALUES($1,$2,'Entire workspace',
                'Every realm, client, and group in this workspace, including ones created later.',
                TRUE)",
    )
    .bind(&resource_set_id)
    .bind(&workspace_id)
    .execute(&mut *transaction)
    .await?;
    for kind in ["workspace", "realm", "client", "group"] {
        sqlx::query(
            "INSERT INTO workspace_resource_set_bindings(
                id,resource_set_id,workspace_id,target_type,selector)
             VALUES($1,$2,$3,$4,'all')",
        )
        .bind(new_id("rsb"))
        .bind(&resource_set_id)
        .bind(&workspace_id)
        .bind(kind)
        .execute(&mut *transaction)
        .await?;
    }
    sqlx::query(
        "INSERT INTO workspace_users(
            id,workspace_id,account_id,display_name,membership_role,status
         ) VALUES($1,$2,$3,$4,'owner','active')",
    )
    .bind(&workspace_user_id)
    .bind(&workspace_id)
    .bind(&account_id)
    .bind(&pending.display_name)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO workspace_user_role_assignments(
            id,workspace_id,workspace_user_id,role_id,resource_set_id,
            created_by_account_id,created_by_workspace_user_id
         ) VALUES($1,$2,$3,'rol_workspace_owner',$5,$4,$3)",
    )
    .bind(new_id("wra"))
    .bind(&workspace_id)
    .bind(&workspace_user_id)
    .bind(&account_id)
    .bind(&resource_set_id)
    .execute(&mut *transaction)
    .await?;
    activate_verified_invitations(
        &mut transaction,
        &account_id,
        &pending.display_name,
        &pending.normalized_email,
    )
    .await?;
    sqlx::query(
        "UPDATE pending_account_signups SET consumed_at=NOW(),updated_at=NOW() WHERE id=$1",
    )
    .bind(&pending.id)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "UPDATE authorization_state SET revision=revision+1,updated_at=NOW() WHERE singleton=TRUE",
    )
    .execute(&mut *transaction)
    .await?;
    let (account_session_id, session_handle, expires_at, authorization_revision, selected) =
        create_account_session(&state, &mut transaction, &account_id, "password").await?;
    let account = load_account_summary(&mut transaction, &account_id).await?;
    let audit_context = AccountManagementContext {
        account_id: account_id.clone(),
        account_session_id,
        selected_workspace_id: selected.as_ref().map(|value| value.0.clone()),
        selected_workspace_user_id: selected.map(|value| value.1),
        authorization_revision,
        account_session_revision: 1,
    };
    append_unified_audit(
        &mut transaction,
        Some(&audit_context),
        UnifiedAuditTarget::new(Some(&workspace_id), None, None),
        "account.signup.verified",
        "account",
        &account_id,
        json!({"workspace_id": workspace_id, "workspace_user_id": workspace_user_id}),
    )
    .await?;
    transaction.commit().await?;
    Ok((
        no_store_headers(),
        Json(AccountSignupVerification {
            verified: true,
            account: Some(account),
            workspace: Some(WorkspaceIdentitySummary {
                id: WorkspaceId(workspace_id),
                name: pending.workspace_name,
            }),
            session_handle: Some(SecretInput(session_handle)),
            session_expires_at: Some(expires_at.to_rfc3339()),
        }),
    ))
}

#[derive(FromRow)]
struct AuthenticationRow {
    account_id: String,
    account_status: String,
    password_hash: Option<String>,
    credential_id: Option<String>,
}

async fn authenticate(
    State(state): State<AppState>,
    Json(input): Json<AuthenticateAccountRequest>,
) -> Result<(HeaderMap, Json<AccountSessionEstablished>), KernelError> {
    let (_, email) = normalize_email(&input.email)?;
    let allowed = throttle(&state, &email, false).await?;
    let row = sqlx::query_as::<_, AuthenticationRow>(
        "SELECT account.id AS account_id,account.status AS account_status,
                credential.password_hash,credential.id AS credential_id
         FROM account_identifiers identifier
         JOIN accounts account ON account.id=identifier.account_id
         LEFT JOIN account_password_credentials credential
           ON credential.account_id=account.id
          AND credential.status='active' AND credential.revoked_at IS NULL
          AND (credential.expires_at IS NULL OR credential.expires_at>NOW())
         WHERE identifier.kind='email' AND identifier.normalized_value=$1
           AND identifier.verified_at IS NOT NULL AND identifier.disabled_at IS NULL
         LIMIT 1",
    )
    .bind(&email)
    .fetch_optional(state.db())
    .await?;
    let candidate_hash = row
        .as_ref()
        .and_then(|value| value.password_hash.as_deref())
        .or_else(|| state.account_dummy_password_hash())
        .ok_or_else(|| KernelError::configuration("Account dummy credential is unavailable"))?;
    let permit = state
        .user_auth_argon2()
        .acquire()
        .await
        .map_err(|_| KernelError::Internal)?;
    let verified = password::verify(&input.password.0, candidate_hash, account_pepper(&state)?);
    drop(permit);
    let row = row.filter(|value| {
        allowed && verified && value.account_status == "active" && value.credential_id.is_some()
    });
    let Some(row) = row else {
        return Err(KernelError::invalid_credentials());
    };

    let mut transaction = state.db().begin().await?;
    let (account_session_id, handle, expires_at, authorization_revision, selected) =
        create_account_session(&state, &mut transaction, &row.account_id, "password").await?;
    sqlx::query(
        "UPDATE account_password_credentials SET last_used_at=NOW(),updated_at=NOW()
         WHERE id=$1",
    )
    .bind(row.credential_id)
    .execute(&mut *transaction)
    .await?;
    let account = load_account_summary(&mut transaction, &row.account_id).await?;
    let audit_context = AccountManagementContext {
        account_id: row.account_id.clone(),
        account_session_id,
        selected_workspace_id: selected.as_ref().map(|value| value.0.clone()),
        selected_workspace_user_id: selected.map(|value| value.1),
        authorization_revision,
        account_session_revision: 1,
    };
    append_unified_audit(
        &mut transaction,
        Some(&audit_context),
        UnifiedAuditTarget::new(None, None, None),
        "account.authentication.succeeded",
        "account",
        &row.account_id,
        json!({}),
    )
    .await?;
    transaction.commit().await?;
    clear_auth_throttle(&state, &email).await?;
    Ok((
        no_store_headers(),
        Json(AccountSessionEstablished {
            account,
            session_handle: SecretInput(handle),
            expires_at: expires_at.to_rfc3339(),
        }),
    ))
}

async fn resolve_session(
    State(state): State<AppState>,
    Json(input): Json<ResolveAccountSessionRequest>,
) -> Result<(HeaderMap, Json<AccountContext>), KernelError> {
    let access = resolve_access(&state, &input.session_handle.0).await?;
    let context = load_context(&state, &access).await?;
    Ok((no_store_headers(), Json(context)))
}

async fn logout(
    State(state): State<AppState>,
    Json(input): Json<RevokeAccountSessionRequest>,
) -> Result<(HeaderMap, Json<shared::LogoutResult>), KernelError> {
    let verifier = session_verifier(&state, &input.session_handle.0)?;
    sqlx::query(
        "UPDATE account_sessions SET revoked_at=COALESCE(revoked_at,NOW()),
                revocation_reason=COALESCE(revocation_reason,'logout'),revision=revision+1
         WHERE handle_verifier=$1 AND revoked_at IS NULL",
    )
    .bind(verifier)
    .execute(state.db())
    .await?;
    Ok((
        no_store_headers(),
        Json(shared::LogoutResult { logged_out: true }),
    ))
}

async fn current_context(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
) -> Result<(HeaderMap, Json<AccountContext>), KernelError> {
    Ok((
        no_store_headers(),
        Json(load_context(&state, &context).await?),
    ))
}

async fn select_workspace(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Json(input): Json<SelectWorkspaceRequest>,
) -> Result<(HeaderMap, Json<AccountContext>), KernelError> {
    let mut transaction = state.db().begin().await?;
    let workspace_user_id: String = sqlx::query_scalar(
        "SELECT workspace_user.id
         FROM workspace_users workspace_user
         JOIN customer_workspaces workspace ON workspace.id=workspace_user.workspace_id
         WHERE workspace_user.account_id=$1 AND workspace_user.workspace_id=$2
           AND workspace_user.status='active' AND workspace.status='active'
         FOR UPDATE",
    )
    .bind(&context.account_id)
    .bind(input.workspace_id.as_ref())
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| KernelError::not_found("workspace"))?;
    let authorization_revision: i64 =
        sqlx::query_scalar("SELECT revision FROM authorization_state WHERE singleton=TRUE")
            .fetch_one(&mut *transaction)
            .await?;
    let account_session_revision: i64 = sqlx::query_scalar(
        "UPDATE account_sessions SET
            selected_workspace_id=$2,selected_workspace_user_id=$3,
            authorization_revision=$4,revision=revision+1,last_activity_at=NOW()
         WHERE id=$1 AND account_id=$5 AND revoked_at IS NULL
         RETURNING revision",
    )
    .bind(&context.account_session_id)
    .bind(input.workspace_id.as_ref())
    .bind(&workspace_user_id)
    .bind(authorization_revision)
    .bind(&context.account_id)
    .fetch_one(&mut *transaction)
    .await?;
    let next = AccountManagementContext {
        account_id: context.account_id.clone(),
        account_session_id: context.account_session_id.clone(),
        selected_workspace_id: Some(input.workspace_id.0.clone()),
        selected_workspace_user_id: Some(workspace_user_id.clone()),
        authorization_revision,
        account_session_revision,
    };
    append_unified_audit(
        &mut transaction,
        Some(&next),
        UnifiedAuditTarget::new(Some(input.workspace_id.as_ref()), None, None),
        "account.workspace.selected",
        "workspace_user",
        &workspace_user_id,
        json!({}),
    )
    .await?;
    transaction.commit().await?;
    Ok((no_store_headers(), Json(load_context(&state, &next).await?)))
}

async fn change_account_status(
    state: &AppState,
    context: &AccountManagementContext,
    account_id: &str,
    input: AccountLifecycleRequest,
    enable: bool,
) -> Result<AccountSummary, KernelError> {
    require_workspace_permission(
        state,
        context,
        "wsp_legacy_platform",
        ConsolePermission::PlatformManage,
        None,
        None,
    )
    .await?;
    let mut transaction = state.db().begin().await?;
    require_workspace_permission_in_transaction(
        &mut transaction,
        context,
        "wsp_legacy_platform",
        ConsolePermission::PlatformManage,
        None,
        None,
    )
    .await?;
    let current: Option<(String, i64)> =
        sqlx::query_as("SELECT status,revision FROM accounts WHERE id=$1 FOR UPDATE")
            .bind(account_id)
            .fetch_optional(&mut *transaction)
            .await?;
    let (current_status, current_revision) =
        current.ok_or_else(|| KernelError::not_found("account"))?;
    if current_revision != input.expected_revision {
        return Err(KernelError::revision_conflict(
            "Account changed",
            current_revision,
        ));
    }
    let next_status = if enable { "active" } else { "disabled" };
    if current_status != next_status {
        sqlx::query(
            "UPDATE accounts SET status=$2,
                    disabled_at=CASE WHEN $2='disabled' THEN NOW() ELSE NULL END,
                    revision=revision+1,security_revision=security_revision+1,updated_at=NOW()
             WHERE id=$1",
        )
        .bind(account_id)
        .bind(next_status)
        .execute(&mut *transaction)
        .await?;
        if !enable {
            sqlx::query(
                "UPDATE account_sessions SET revoked_at=COALESCE(revoked_at,NOW()),
                        revocation_reason=COALESCE(revocation_reason,'account_disabled'),
                        revision=revision+1
                 WHERE account_id=$1 AND revoked_at IS NULL",
            )
            .bind(account_id)
            .execute(&mut *transaction)
            .await?;
            sqlx::query(
                "UPDATE workspace_users SET status='disabled',disabled_at=NOW(),
                        revision=revision+1,authorization_revision=authorization_revision+1,
                        updated_at=NOW()
                 WHERE account_id=$1 AND status='active'",
            )
            .bind(account_id)
            .execute(&mut *transaction)
            .await?;
            sqlx::query(
                "UPDATE realm_user_subjects subject SET status='disabled',disabled_at=NOW(),
                        revision=subject.revision+1,updated_at=NOW()
                 FROM workspace_users workspace_user
                 WHERE workspace_user.account_id=$1
                   AND workspace_user.id=subject.workspace_user_id
                   AND subject.status='active'",
            )
            .bind(account_id)
            .execute(&mut *transaction)
            .await?;
            sqlx::query(
                "UPDATE client_user_assignments assignment SET
                        status='revoked',revoked_at=NOW(),revision=assignment.revision+1,
                        assignment_revision=assignment.assignment_revision+1,updated_at=NOW()
                 FROM workspace_users workspace_user
                 WHERE workspace_user.account_id=$1
                   AND workspace_user.id=assignment.workspace_user_id
                   AND assignment.status='active'",
            )
            .bind(account_id)
            .execute(&mut *transaction)
            .await?;
        }
        sqlx::query(
            "UPDATE authorization_state SET revision=revision+1,updated_at=NOW() WHERE singleton=TRUE",
        )
        .execute(&mut *transaction)
        .await?;
    }
    append_unified_audit(
        &mut transaction,
        Some(context),
        UnifiedAuditTarget::new(Some("wsp_legacy_platform"), None, None),
        if enable {
            "account.enabled"
        } else {
            "account.disabled"
        },
        "account",
        account_id,
        json!({}),
    )
    .await?;
    let account = load_account_summary(&mut transaction, account_id).await?;
    transaction.commit().await?;
    Ok(account)
}

async fn disable_account(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path(account_id): Path<String>,
    Json(input): Json<AccountLifecycleRequest>,
) -> Result<Json<AccountSummary>, KernelError> {
    Ok(Json(
        change_account_status(&state, &context, &account_id, input, false).await?,
    ))
}

async fn enable_account(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path(account_id): Path<String>,
    Json(input): Json<AccountLifecycleRequest>,
) -> Result<Json<AccountSummary>, KernelError> {
    Ok(Json(
        change_account_status(&state, &context, &account_id, input, true).await?,
    ))
}

/// The resource set matching a legacy single target, creating a generated one if needed.
///
/// `workspace_invitation_role_assignments` still records a single target, because an invitation
/// written before this change has to keep meaning what it meant. Activation maps it onto a set the
/// same way the backfill migration did, so both paths produce identical sets rather than divergent
/// ones for the same target.
async fn resource_set_for_legacy_target(
    transaction: &mut Transaction<'_, Postgres>,
    workspace_id: &str,
    target_type: &str,
    realm_id: Option<&str>,
    client_id: Option<&str>,
) -> Result<Option<String>, KernelError> {
    match (target_type, realm_id, client_id) {
        ("workspace", _, _) => Ok(sqlx::query_scalar(
            "SELECT id FROM workspace_resource_sets WHERE workspace_id=$1 AND built_in",
        )
        .bind(workspace_id)
        .fetch_optional(&mut **transaction)
        .await?),
        ("realm", Some(realm), _) => {
            let name = format!("Realm {realm}");
            let id: String = sqlx::query_scalar(
                "INSERT INTO workspace_resource_sets(id,workspace_id,name,description,built_in)
                 VALUES($1,$2,$3,'Generated from an invitation role assignment.',FALSE)
                 ON CONFLICT (workspace_id,name) DO UPDATE SET updated_at=NOW()
                 RETURNING id",
            )
            .bind(new_id("rsc"))
            .bind(workspace_id)
            .bind(&name)
            .fetch_one(&mut **transaction)
            .await?;
            sqlx::query(
                "INSERT INTO workspace_resource_set_bindings(
                    id,resource_set_id,workspace_id,target_type,selector,realm_id)
                 VALUES($1,$2,$3,'realm','exact',$4)
                 ON CONFLICT DO NOTHING",
            )
            .bind(new_id("rsb"))
            .bind(&id)
            .bind(workspace_id)
            .bind(realm)
            .execute(&mut **transaction)
            .await?;
            Ok(Some(id))
        }
        ("client", Some(realm), Some(client)) => {
            let name = format!("Client {client}");
            let id: String = sqlx::query_scalar(
                "INSERT INTO workspace_resource_sets(id,workspace_id,name,description,built_in)
                 VALUES($1,$2,$3,'Generated from an invitation role assignment.',FALSE)
                 ON CONFLICT (workspace_id,name) DO UPDATE SET updated_at=NOW()
                 RETURNING id",
            )
            .bind(new_id("rsc"))
            .bind(workspace_id)
            .bind(&name)
            .fetch_one(&mut **transaction)
            .await?;
            sqlx::query(
                "INSERT INTO workspace_resource_set_bindings(
                    id,resource_set_id,workspace_id,target_type,selector,realm_id,client_id)
                 VALUES($1,$2,$3,'client','exact',$4,$5)
                 ON CONFLICT DO NOTHING",
            )
            .bind(new_id("rsb"))
            .bind(&id)
            .bind(workspace_id)
            .bind(realm)
            .bind(client)
            .execute(&mut **transaction)
            .await?;
            Ok(Some(id))
        }
        // A platform-targeted invitation confers platform authority, which is not set-based.
        _ => Ok(None),
    }
}

pub(crate) async fn require_workspace_permission(
    state: &AppState,
    context: &AccountManagementContext,
    workspace_id: &str,
    permission: ConsolePermission,
    realm_id: Option<&str>,
    client_id: Option<&str>,
) -> Result<String, KernelError> {
    let current_user_id = context.require_workspace(workspace_id)?.to_owned();
    let permission_code = permission.canonical_code();
    let permitted: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM workspace_users selected_user
            JOIN authorization_state auth_state
              ON auth_state.singleton=TRUE AND auth_state.revision=$6
            WHERE selected_user.id=$2 AND selected_user.workspace_id=$1
              AND selected_user.status='active'
              AND (
                (selected_user.membership_role='owner' AND $3<>'platform:write')
                OR EXISTS(
                    SELECT 1 FROM workspace_user_role_assignments assignment
                    JOIN management_role_permissions role_permission
                      ON role_permission.role_id=assignment.role_id
                    LEFT JOIN workspace_resource_set_bindings binding
                      ON binding.resource_set_id=assignment.resource_set_id
                     AND binding.workspace_id=assignment.workspace_id
                    WHERE assignment.workspace_id=$1 AND assignment.workspace_user_id=$2
                      AND assignment.revoked_at IS NULL
                      AND role_permission.permission_code=$3
                      AND (
                        (assignment.platform_scoped AND $1='wsp_legacy_platform')
                        OR (binding.selector='all' AND binding.target_type='workspace')
                        OR (binding.selector='all' AND binding.target_type='realm'
                            AND $4 IS NOT NULL)
                        OR (binding.selector='all' AND binding.target_type='client'
                            AND $5 IS NOT NULL)
                        OR (binding.selector='exact' AND binding.target_type='realm'
                            AND binding.realm_id=$4)
                        OR (binding.selector='exact' AND binding.target_type='client'
                            AND binding.realm_id=$4 AND binding.client_id=$5)
                      )
                )
                OR EXISTS(
                    SELECT 1 FROM workspace_user_management_grants grant_record
                    JOIN workspace_user_management_grant_permissions grant_permission
                      ON grant_permission.grant_id=grant_record.id
                    WHERE grant_record.workspace_id=$1 AND grant_record.workspace_user_id=$2
                      AND grant_record.revoked_at IS NULL
                      AND (grant_record.expires_at IS NULL OR grant_record.expires_at>NOW())
                      AND grant_permission.permission_code=$3
                      AND (
                        grant_record.target_type='workspace'
                        OR (grant_record.target_type='realm' AND grant_record.realm_id=$4)
                        OR (grant_record.target_type='client' AND grant_record.realm_id=$4
                            AND grant_record.client_id=$5)
                      )
                )
              )
         )",
    )
    .bind(workspace_id)
    .bind(&current_user_id)
    .bind(permission_code)
    .bind(realm_id)
    .bind(client_id)
    .bind(context.authorization_revision)
    .fetch_one(state.db())
    .await?;
    if permitted {
        Ok(current_user_id)
    } else {
        Err(KernelError::not_found("workspace object"))
    }
}

pub(crate) async fn require_workspace_permission_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
    context: &AccountManagementContext,
    workspace_id: &str,
    permission: ConsolePermission,
    realm_id: Option<&str>,
    client_id: Option<&str>,
) -> Result<String, KernelError> {
    let current_user_id = context.require_workspace(workspace_id)?.to_owned();
    let permitted: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM workspace_users selected_user
            JOIN authorization_state auth_state
              ON auth_state.singleton=TRUE AND auth_state.revision=$6
            WHERE selected_user.id=$2 AND selected_user.workspace_id=$1
              AND selected_user.status='active'
              AND (
                (selected_user.membership_role='owner' AND $3<>'platform:write')
                OR EXISTS(
                    SELECT 1 FROM workspace_user_role_assignments assignment
                    JOIN management_role_permissions role_permission
                      ON role_permission.role_id=assignment.role_id
                    LEFT JOIN workspace_resource_set_bindings binding
                      ON binding.resource_set_id=assignment.resource_set_id
                     AND binding.workspace_id=assignment.workspace_id
                    WHERE assignment.workspace_id=$1 AND assignment.workspace_user_id=$2
                      AND assignment.revoked_at IS NULL
                      AND role_permission.permission_code=$3
                      AND (
                        (assignment.platform_scoped AND $1='wsp_legacy_platform')
                        OR (binding.selector='all' AND binding.target_type='workspace')
                        OR (binding.selector='all' AND binding.target_type='realm'
                            AND $4 IS NOT NULL)
                        OR (binding.selector='all' AND binding.target_type='client'
                            AND $5 IS NOT NULL)
                        OR (binding.selector='exact' AND binding.target_type='realm'
                            AND binding.realm_id=$4)
                        OR (binding.selector='exact' AND binding.target_type='client'
                            AND binding.realm_id=$4 AND binding.client_id=$5)
                      )
                )
                OR EXISTS(
                    SELECT 1 FROM workspace_user_management_grants grant_record
                    JOIN workspace_user_management_grant_permissions grant_permission
                      ON grant_permission.grant_id=grant_record.id
                    WHERE grant_record.workspace_id=$1 AND grant_record.workspace_user_id=$2
                      AND grant_record.revoked_at IS NULL
                      AND (grant_record.expires_at IS NULL OR grant_record.expires_at>NOW())
                      AND grant_permission.permission_code=$3
                      AND (
                        grant_record.target_type='workspace'
                        OR (grant_record.target_type='realm' AND grant_record.realm_id=$4)
                        OR (grant_record.target_type='client' AND grant_record.realm_id=$4
                            AND grant_record.client_id=$5)
                      )
                )
              )
         )",
    )
    .bind(workspace_id)
    .bind(&current_user_id)
    .bind(permission.canonical_code())
    .bind(realm_id)
    .bind(client_id)
    .bind(context.authorization_revision)
    .fetch_one(&mut **transaction)
    .await?;
    if permitted {
        Ok(current_user_id)
    } else {
        Err(KernelError::not_found("workspace object"))
    }
}

fn management_target(
    target_type: &str,
    workspace_id: &str,
    realm_id: Option<String>,
    client_id: Option<String>,
) -> Result<ManagementTarget, KernelError> {
    match (target_type, realm_id, client_id) {
        ("platform", _, _) => Ok(ManagementTarget::Platform),
        ("workspace", _, _) => Ok(ManagementTarget::Workspace {
            workspace_id: workspace_id.to_owned(),
        }),
        ("realm", Some(realm_id), _) => Ok(ManagementTarget::Realm { realm_id }),
        ("client", Some(realm_id), Some(client_id)) => Ok(ManagementTarget::Client {
            realm_id,
            client_id,
        }),
        _ => Err(KernelError::Internal),
    }
}

async fn list_workspace_users(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path(workspace_id): Path<String>,
    Query(query): Query<CollectionQuery>,
) -> Result<Json<Page<WorkspaceUserSummary>>, KernelError> {
    require_workspace_permission(
        &state,
        &context,
        &workspace_id,
        ConsolePermission::UserRead,
        None,
        None,
    )
    .await?;
    let limit = query.limit.unwrap_or(50).clamp(1, 100);
    let status = match query.status.as_deref() {
        None => None,
        Some("active" | "disabled") => query.status.as_deref(),
        Some(_) => {
            return Err(KernelError::field_validation(
                "status",
                "unsupported status",
            ));
        }
    };
    let search = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty());
    let rows = sqlx::query_as::<_, WorkspaceUserRow>(
        "SELECT workspace_user.id,workspace_user.workspace_id,workspace.name AS workspace_name,
                workspace_user.account_id,workspace_user.display_name,
                workspace_user.membership_role,workspace_user.status,workspace_user.revision,
                workspace_user.authorization_revision,
                workspace_user.created_at,workspace_user.updated_at
         FROM workspace_users workspace_user
         JOIN customer_workspaces workspace ON workspace.id=workspace_user.workspace_id
         LEFT JOIN account_identifiers identifier
           ON identifier.account_id=workspace_user.account_id AND identifier.is_primary
          AND identifier.verified_at IS NOT NULL AND identifier.disabled_at IS NULL
         WHERE workspace_user.workspace_id=$1
           AND ($2::TEXT IS NULL OR workspace_user.id>$2)
           AND ($3::TEXT IS NULL OR workspace_user.status=$3)
           AND ($4::TEXT IS NULL OR workspace_user.display_name ILIKE '%'||$4||'%'
                OR identifier.normalized_value ILIKE '%'||lower($4)||'%')
         GROUP BY workspace_user.id,workspace.name
         ORDER BY workspace_user.id LIMIT $5",
    )
    .bind(&workspace_id)
    .bind(query.cursor.as_deref())
    .bind(status)
    .bind(search)
    .bind(i64::from(limit) + 1)
    .fetch_all(state.db())
    .await?;
    let has_more = rows.len() > limit as usize;
    let rows = rows.into_iter().take(limit as usize).collect::<Vec<_>>();
    let next_cursor = has_more
        .then(|| rows.last().map(|row| row.id.clone()))
        .flatten();
    let items = rows
        .into_iter()
        .map(|row| row.summary())
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(Page { items, next_cursor }))
}

#[derive(FromRow)]
struct WorkspaceRoleAssignmentRow {
    id: String,
    role_id: String,
    resource_set_id: Option<String>,
    revision: i64,
    created_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct WorkspaceGrantRow {
    id: String,
    target_type: String,
    realm_id: Option<String>,
    client_id: Option<String>,
    revision: i64,
    created_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct RealmSubjectRow {
    subject_id: String,
    realm_id: String,
    workspace_id: String,
    workspace_user_id: String,
    status: String,
    revision: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

async fn load_workspace_user_detail(
    state: &AppState,
    workspace_id: &str,
    workspace_user_id: &str,
) -> Result<WorkspaceUserDetail, KernelError> {
    let mut transaction = state.db().begin().await?;
    let user = sqlx::query_as::<_, WorkspaceUserRow>(
        "SELECT workspace_user.id,workspace_user.workspace_id,workspace.name AS workspace_name,
                workspace_user.account_id,workspace_user.display_name,
                workspace_user.membership_role,workspace_user.status,workspace_user.revision,
                workspace_user.authorization_revision,
                workspace_user.created_at,workspace_user.updated_at
         FROM workspace_users workspace_user
         JOIN customer_workspaces workspace ON workspace.id=workspace_user.workspace_id
         WHERE workspace_user.workspace_id=$1 AND workspace_user.id=$2",
    )
    .bind(workspace_id)
    .bind(workspace_user_id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| KernelError::not_found("workspace user"))?;
    let account = load_account_summary(&mut transaction, &user.account_id).await?;

    let role_rows = sqlx::query_as::<_, WorkspaceRoleAssignmentRow>(
        "SELECT id,role_id,resource_set_id,revision,created_at,revoked_at
         FROM workspace_user_role_assignments
         WHERE workspace_id=$1 AND workspace_user_id=$2 ORDER BY created_at,id",
    )
    .bind(workspace_id)
    .bind(workspace_user_id)
    .fetch_all(&mut *transaction)
    .await?;
    let roles = role_rows
        .into_iter()
        .map(|row| {
            Ok(WorkspaceUserRoleAssignmentSummary {
                id: ManagementAssignmentId(row.id),
                workspace_user_id: WorkspaceUserId(workspace_user_id.to_owned()),
                role_id: ManagementRoleId(row.role_id),
                // A backfilled platform assignment has no set; it is reported with an empty
                // identifier rather than omitted, so the listing still accounts for it.
                resource_set_id: ResourceSetId(row.resource_set_id.unwrap_or_default()),
                revision: row.revision,
                created_at: row.created_at.to_rfc3339(),
                revoked_at: row.revoked_at.map(|value| value.to_rfc3339()),
            })
        })
        .collect::<Result<Vec<_>, KernelError>>()?;

    let grant_rows = sqlx::query_as::<_, WorkspaceGrantRow>(
        "SELECT id,target_type,realm_id,client_id,revision,created_at,expires_at,revoked_at
         FROM workspace_user_management_grants
         WHERE workspace_id=$1 AND workspace_user_id=$2 ORDER BY created_at,id",
    )
    .bind(workspace_id)
    .bind(workspace_user_id)
    .fetch_all(&mut *transaction)
    .await?;
    let mut grants = Vec::with_capacity(grant_rows.len());
    for row in grant_rows {
        let codes: Vec<String> = sqlx::query_scalar(
            "SELECT permission_code FROM workspace_user_management_grant_permissions
             WHERE grant_id=$1 ORDER BY permission_code",
        )
        .bind(&row.id)
        .fetch_all(&mut *transaction)
        .await?;
        let permissions = codes
            .into_iter()
            .map(|code| ConsolePermission::from_compatible_code(&code).ok_or(KernelError::Internal))
            .collect::<Result<Vec<_>, _>>()?;
        let status = if row.revoked_at.is_some() {
            ManagementGrantStatus::Revoked
        } else if row.expires_at.is_some_and(|value| value <= Utc::now()) {
            ManagementGrantStatus::Expired
        } else {
            ManagementGrantStatus::Active
        };
        grants.push(WorkspaceUserManagementGrantSummary {
            id: ManagementAssignmentId(row.id),
            workspace_user_id: WorkspaceUserId(workspace_user_id.to_owned()),
            target: management_target(&row.target_type, workspace_id, row.realm_id, row.client_id)?,
            permissions,
            status,
            revision: row.revision,
            created_at: row.created_at.to_rfc3339(),
            expires_at: row.expires_at.map(|value| value.to_rfc3339()),
            revoked_at: row.revoked_at.map(|value| value.to_rfc3339()),
        });
    }

    let subject_rows = sqlx::query_as::<_, RealmSubjectRow>(
        "SELECT subject_id,realm_id,workspace_id,workspace_user_id,status,revision,
                created_at,updated_at
         FROM realm_user_subjects
         WHERE workspace_id=$1 AND workspace_user_id=$2 ORDER BY created_at,subject_id",
    )
    .bind(workspace_id)
    .bind(workspace_user_id)
    .fetch_all(&mut *transaction)
    .await?;
    let realm_subjects = subject_rows
        .into_iter()
        .map(|row| {
            Ok(RealmUserSubjectSummary {
                subject_id: RealmSubjectId(row.subject_id),
                realm_id: row.realm_id,
                workspace_id: WorkspaceId(row.workspace_id),
                workspace_user_id: WorkspaceUserId(row.workspace_user_id),
                status: match row.status.as_str() {
                    "active" => RealmSubjectStatus::Active,
                    "disabled" => RealmSubjectStatus::Disabled,
                    _ => return Err(KernelError::Internal),
                },
                revision: row.revision,
                created_at: row.created_at.to_rfc3339(),
                updated_at: row.updated_at.to_rfc3339(),
            })
        })
        .collect::<Result<Vec<_>, KernelError>>()?;

    let assignment_rows = sqlx::query_as::<_, ClientAssignmentRow>(
        "SELECT id,workspace_id,realm_id,client_id,workspace_user_id,realm_subject_id,status,
                revision,metadata,created_by_account_id,
                created_by_workspace_user_id,created_at,updated_at,revoked_at
         FROM client_user_assignments
         WHERE workspace_id=$1 AND workspace_user_id=$2 ORDER BY created_at,id",
    )
    .bind(workspace_id)
    .bind(workspace_user_id)
    .fetch_all(&mut *transaction)
    .await?;
    let client_assignments = assignment_rows
        .into_iter()
        .map(ClientAssignmentRow::into_summary)
        .collect::<Result<Vec<_>, KernelError>>()?;
    transaction.commit().await?;
    Ok(WorkspaceUserDetail {
        user: user.summary()?,
        account,
        roles,
        grants,
        realm_subjects,
        client_assignments,
    })
}

async fn get_workspace_user(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, workspace_user_id)): Path<(String, String)>,
) -> Result<Json<WorkspaceUserDetail>, KernelError> {
    require_workspace_permission(
        &state,
        &context,
        &workspace_id,
        ConsolePermission::UserRead,
        None,
        None,
    )
    .await?;
    Ok(Json(
        load_workspace_user_detail(&state, &workspace_id, &workspace_user_id).await?,
    ))
}

async fn update_workspace_user(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, workspace_user_id)): Path<(String, String)>,
    Json(input): Json<UpdateWorkspaceUserRequest>,
) -> Result<Json<WorkspaceUserDetail>, KernelError> {
    require_workspace_permission(
        &state,
        &context,
        &workspace_id,
        ConsolePermission::UserManage,
        None,
        None,
    )
    .await?;
    let display_name = validate_name(&input.display_name)?;
    let mut transaction = state.db().begin().await?;
    require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::UserManage,
        None,
        None,
    )
    .await?;
    let updated: Option<i64> = sqlx::query_scalar(
        "UPDATE workspace_users SET display_name=$4,revision=revision+1,updated_at=NOW()
         WHERE workspace_id=$1 AND id=$2 AND revision=$3 RETURNING revision",
    )
    .bind(&workspace_id)
    .bind(&workspace_user_id)
    .bind(input.expected_revision)
    .bind(display_name)
    .fetch_optional(&mut *transaction)
    .await?;
    let revision = match updated {
        Some(value) => value,
        None => {
            let current: Option<i64> = sqlx::query_scalar(
                "SELECT revision FROM workspace_users WHERE workspace_id=$1 AND id=$2",
            )
            .bind(&workspace_id)
            .bind(&workspace_user_id)
            .fetch_optional(&mut *transaction)
            .await?;
            return Err(match current {
                Some(value) => KernelError::revision_conflict("Workspace User changed", value),
                None => KernelError::not_found("workspace user"),
            });
        }
    };
    append_unified_audit(
        &mut transaction,
        Some(&context),
        UnifiedAuditTarget::new(Some(&workspace_id), None, None),
        "workspace_user.profile.updated",
        "workspace_user",
        &workspace_user_id,
        json!({"revision": revision}),
    )
    .await?;
    transaction.commit().await?;
    Ok(Json(
        load_workspace_user_detail(&state, &workspace_id, &workspace_user_id).await?,
    ))
}

async fn change_workspace_user_status(
    state: &AppState,
    context: &AccountManagementContext,
    workspace_id: &str,
    workspace_user_id: &str,
    input: WorkspaceUserLifecycleRequest,
    enable: bool,
) -> Result<WorkspaceUserDetail, KernelError> {
    require_workspace_permission(
        state,
        context,
        workspace_id,
        ConsolePermission::UserManage,
        None,
        None,
    )
    .await?;
    let mut transaction = state.db().begin().await?;
    require_workspace_permission_in_transaction(
        &mut transaction,
        context,
        workspace_id,
        ConsolePermission::UserManage,
        None,
        None,
    )
    .await?;
    let current: Option<(String, String, i64)> = sqlx::query_as(
        "SELECT membership_role,status,revision FROM workspace_users
         WHERE workspace_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(workspace_id)
    .bind(workspace_user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let (membership_role, current_status, current_revision) =
        current.ok_or_else(|| KernelError::not_found("workspace user"))?;
    if current_revision != input.expected_revision {
        return Err(KernelError::revision_conflict(
            "Workspace User changed",
            current_revision,
        ));
    }
    if !enable && membership_role == "owner" {
        return Err(KernelError::conflict(
            "Workspace owner membership cannot be disabled",
        ));
    }
    let next_status = if enable { "active" } else { "disabled" };
    if current_status != next_status {
        sqlx::query(
            "UPDATE workspace_users SET status=$3,disabled_at=CASE WHEN $3='disabled' THEN NOW() ELSE NULL END,
                    revision=revision+1,authorization_revision=authorization_revision+1,updated_at=NOW()
             WHERE workspace_id=$1 AND id=$2",
        )
        .bind(workspace_id)
        .bind(workspace_user_id)
        .bind(next_status)
        .execute(&mut *transaction)
        .await?;
        if enable {
            sqlx::query(
                "UPDATE realm_user_subjects SET status='active',disabled_at=NULL,
                        revision=revision+1,updated_at=NOW()
                 WHERE workspace_id=$1 AND workspace_user_id=$2 AND status='disabled'",
            )
            .bind(workspace_id)
            .bind(workspace_user_id)
            .execute(&mut *transaction)
            .await?;
        } else {
            sqlx::query(
                "UPDATE realm_user_subjects SET status='disabled',disabled_at=NOW(),
                        revision=revision+1,updated_at=NOW()
                 WHERE workspace_id=$1 AND workspace_user_id=$2 AND status='active'",
            )
            .bind(workspace_id)
            .bind(workspace_user_id)
            .execute(&mut *transaction)
            .await?;
            sqlx::query(
                "UPDATE client_user_assignments SET status='revoked',revoked_at=NOW(),
                        revision=revision+1,assignment_revision=assignment_revision+1,updated_at=NOW()
                 WHERE workspace_id=$1 AND workspace_user_id=$2 AND status='active'",
            )
            .bind(workspace_id)
            .bind(workspace_user_id)
            .execute(&mut *transaction)
            .await?;
            sqlx::query(
                "UPDATE account_sessions SET selected_workspace_id=NULL,
                        selected_workspace_user_id=NULL,revision=revision+1
                 WHERE selected_workspace_id=$1 AND selected_workspace_user_id=$2
                   AND revoked_at IS NULL",
            )
            .bind(workspace_id)
            .bind(workspace_user_id)
            .execute(&mut *transaction)
            .await?;
        }
        sqlx::query(
            "UPDATE authorization_state SET revision=revision+1,updated_at=NOW() WHERE singleton=TRUE",
        )
        .execute(&mut *transaction)
        .await?;
    }
    append_unified_audit(
        &mut transaction,
        Some(context),
        UnifiedAuditTarget::new(Some(workspace_id), None, None),
        if enable {
            "workspace_user.enabled"
        } else {
            "workspace_user.disabled"
        },
        "workspace_user",
        workspace_user_id,
        json!({}),
    )
    .await?;
    transaction.commit().await?;
    load_workspace_user_detail(state, workspace_id, workspace_user_id).await
}

async fn disable_workspace_user(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, workspace_user_id)): Path<(String, String)>,
    Json(input): Json<WorkspaceUserLifecycleRequest>,
) -> Result<Json<WorkspaceUserDetail>, KernelError> {
    Ok(Json(
        change_workspace_user_status(
            &state,
            &context,
            &workspace_id,
            &workspace_user_id,
            input,
            false,
        )
        .await?,
    ))
}

async fn enable_workspace_user(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, workspace_user_id)): Path<(String, String)>,
    Json(input): Json<WorkspaceUserLifecycleRequest>,
) -> Result<Json<WorkspaceUserDetail>, KernelError> {
    Ok(Json(
        change_workspace_user_status(
            &state,
            &context,
            &workspace_id,
            &workspace_user_id,
            input,
            true,
        )
        .await?,
    ))
}

async fn create_realm_subject(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, workspace_user_id)): Path<(String, String)>,
    Json(input): Json<CreateRealmUserSubjectRequest>,
) -> Result<(StatusCode, Json<RealmUserSubjectSummary>), KernelError> {
    require_workspace_permission(
        &state,
        &context,
        &workspace_id,
        ConsolePermission::UserManage,
        Some(&input.realm_id),
        None,
    )
    .await?;
    let mut transaction = state.db().begin().await?;
    require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::UserManage,
        Some(&input.realm_id),
        None,
    )
    .await?;
    let user_revision: Option<i64> = sqlx::query_scalar(
        "SELECT revision FROM workspace_users
         WHERE workspace_id=$1 AND id=$2 AND status='active' FOR UPDATE",
    )
    .bind(&workspace_id)
    .bind(&workspace_user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let user_revision = user_revision.ok_or_else(|| KernelError::not_found("workspace user"))?;
    if user_revision != input.expected_user_revision {
        return Err(KernelError::revision_conflict(
            "Workspace User changed",
            user_revision,
        ));
    }
    let realm_active: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM realms WHERE workspace_id=$1 AND id=$2 AND status='active')",
    )
    .bind(&workspace_id)
    .bind(&input.realm_id)
    .fetch_one(&mut *transaction)
    .await?;
    if !realm_active {
        return Err(KernelError::not_found("realm"));
    }
    let subject_id = new_id("usr");
    let row: (
        String,
        String,
        String,
        String,
        String,
        i64,
        DateTime<Utc>,
        DateTime<Utc>,
    ) = sqlx::query_as(
        "INSERT INTO realm_user_subjects(
            subject_id,workspace_id,realm_id,workspace_user_id,status
         ) VALUES($1,$2,$3,$4,'active')
         ON CONFLICT(workspace_id,realm_id,workspace_user_id) DO UPDATE SET
            status='active',disabled_at=NULL,updated_at=NOW(),revision=realm_user_subjects.revision+1
         RETURNING subject_id,realm_id,workspace_id,workspace_user_id,status,revision,created_at,updated_at",
    )
    .bind(&subject_id)
    .bind(&workspace_id)
    .bind(&input.realm_id)
    .bind(&workspace_user_id)
    .fetch_one(&mut *transaction)
    .await?;
    sqlx::query(
        "UPDATE workspace_users SET revision=revision+1,updated_at=NOW()
         WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&workspace_id)
    .bind(&workspace_user_id)
    .execute(&mut *transaction)
    .await?;
    append_unified_audit(
        &mut transaction,
        Some(&context),
        UnifiedAuditTarget::new(Some(&workspace_id), Some(&input.realm_id), None),
        "realm_subject.created",
        "realm_subject",
        &row.0,
        json!({"workspace_user_id": workspace_user_id}),
    )
    .await?;
    transaction.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(RealmUserSubjectSummary {
            subject_id: RealmSubjectId(row.0),
            realm_id: row.1,
            workspace_id: WorkspaceId(row.2),
            workspace_user_id: WorkspaceUserId(row.3),
            status: if row.4 == "active" {
                RealmSubjectStatus::Active
            } else {
                RealmSubjectStatus::Disabled
            },
            revision: row.5,
            created_at: row.6.to_rfc3339(),
            updated_at: row.7.to_rfc3339(),
        }),
    ))
}

fn assignment_target_columns<'a>(
    target: &'a ManagementTarget,
    workspace_id: &str,
) -> Result<(&'static str, Option<&'a str>, Option<&'a str>), KernelError> {
    match target {
        ManagementTarget::Platform if workspace_id == "wsp_legacy_platform" => {
            Ok(("platform", None, None))
        }
        ManagementTarget::Workspace {
            workspace_id: target_workspace,
        } if target_workspace == workspace_id => Ok(("workspace", None, None)),
        ManagementTarget::Realm { realm_id } => Ok(("realm", Some(realm_id), None)),
        ManagementTarget::Client {
            realm_id,
            client_id,
        } => Ok(("client", Some(realm_id), Some(client_id))),
        _ => Err(KernelError::not_found("management target")),
    }
}

async fn validate_management_target(
    transaction: &mut Transaction<'_, Postgres>,
    workspace_id: &str,
    target_type: &str,
    realm_id: Option<&str>,
    client_id: Option<&str>,
) -> Result<(), KernelError> {
    let exists = match (target_type, realm_id, client_id) {
        ("platform", _, _) => workspace_id == "wsp_legacy_platform",
        ("workspace", _, _) => sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM customer_workspaces WHERE id=$1 AND status='active')",
        )
        .bind(workspace_id)
        .fetch_one(&mut **transaction)
        .await?,
        ("realm", Some(realm_id), _) => sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM realms WHERE workspace_id=$1 AND id=$2 AND status='active')",
        )
        .bind(workspace_id)
        .bind(realm_id)
        .fetch_one(&mut **transaction)
        .await?,
        ("client", Some(realm_id), Some(client_id)) => sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM oauth_clients
             WHERE workspace_id=$1 AND realm_id=$2 AND id=$3 AND status='active')",
        )
        .bind(workspace_id)
        .bind(realm_id)
        .bind(client_id)
        .fetch_one(&mut **transaction)
        .await?,
        _ => false,
    };
    if exists {
        Ok(())
    } else {
        Err(KernelError::not_found("management target"))
    }
}

async fn load_role_permissions(
    transaction: &mut Transaction<'_, Postgres>,
    role_id: &str,
) -> Result<Vec<ConsolePermission>, KernelError> {
    let codes: Vec<String> = sqlx::query_scalar(
        "SELECT permission.permission_code
         FROM management_roles role
         JOIN management_role_permissions permission ON permission.role_id=role.id
         WHERE role.id=$1 ORDER BY permission.permission_code",
    )
    .bind(role_id)
    .fetch_all(&mut **transaction)
    .await?;
    if codes.is_empty() {
        return Err(KernelError::not_found("management role"));
    }
    codes
        .into_iter()
        .map(|code| ConsolePermission::from_compatible_code(&code).ok_or(KernelError::Internal))
        .collect()
}

async fn require_delegable_permissions(
    transaction: &mut Transaction<'_, Postgres>,
    context: &AccountManagementContext,
    workspace_id: &str,
    permissions: &[ConsolePermission],
    realm_id: Option<&str>,
    client_id: Option<&str>,
) -> Result<(), KernelError> {
    for permission in permissions {
        require_workspace_permission_in_transaction(
            transaction,
            context,
            workspace_id,
            *permission,
            realm_id,
            client_id,
        )
        .await?;
    }
    Ok(())
}

async fn lock_workspace_user_revision(
    transaction: &mut Transaction<'_, Postgres>,
    workspace_id: &str,
    workspace_user_id: &str,
    expected_revision: i64,
) -> Result<(), KernelError> {
    let revision: Option<i64> = sqlx::query_scalar(
        "SELECT revision FROM workspace_users
         WHERE workspace_id=$1 AND id=$2 AND status='active' FOR UPDATE",
    )
    .bind(workspace_id)
    .bind(workspace_user_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let revision = revision.ok_or_else(|| KernelError::not_found("workspace user"))?;
    if revision == expected_revision {
        Ok(())
    } else {
        Err(KernelError::revision_conflict(
            "Workspace User changed",
            revision,
        ))
    }
}

async fn bump_authorization(
    transaction: &mut Transaction<'_, Postgres>,
    workspace_id: &str,
    workspace_user_id: &str,
) -> Result<(), KernelError> {
    sqlx::query(
        "UPDATE workspace_users SET revision=revision+1,
                authorization_revision=authorization_revision+1,updated_at=NOW()
         WHERE workspace_id=$1 AND id=$2",
    )
    .bind(workspace_id)
    .bind(workspace_user_id)
    .execute(&mut **transaction)
    .await?;
    sqlx::query(
        "UPDATE authorization_state SET revision=revision+1,updated_at=NOW() WHERE singleton=TRUE",
    )
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// The resources a set currently resolves to, as `(realm_id, client_id)` scopes to check
/// authority against. An `all` binding yields the Workspace scope, which is the broadest thing a
/// caller can be required to hold.
async fn resource_set_scopes(
    transaction: &mut Transaction<'_, Postgres>,
    workspace_id: &str,
    resource_set_id: &str,
) -> Result<Vec<(Option<String>, Option<String>)>, KernelError> {
    let bindings: Vec<(String, String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT target_type,selector,realm_id,client_id
         FROM workspace_resource_set_bindings
         WHERE workspace_id=$1 AND resource_set_id=$2",
    )
    .bind(workspace_id)
    .bind(resource_set_id)
    .fetch_all(&mut **transaction)
    .await?;
    if bindings.is_empty() {
        // A set with no bindings resolves to nothing, so an assignment over it would be a silent
        // no-op rather than a grant.
        return Err(KernelError::validation("resource set has no bindings"));
    }
    let mut scopes = Vec::new();
    for (target_type, selector, realm_id, client_id) in bindings {
        match (selector.as_str(), target_type.as_str()) {
            // Any kind-wide binding requires Workspace-scoped authority: it covers resources that
            // do not exist yet, so nothing narrower could be checked honestly.
            ("all", _) => scopes.push((None, None)),
            ("exact", "realm") => scopes.push((realm_id, None)),
            ("exact", "client") => scopes.push((realm_id, client_id)),
            ("exact", "group") => scopes.push((None, None)),
            _ => return Err(KernelError::validation("unsupported resource set binding")),
        }
    }
    Ok(scopes)
}

/// Requires the acting administrator to hold every permission over every resource the set covers.
/// Checking only one resource would let an administrator of one Realm grant a role over a set that
/// also covers another.
async fn require_permissions_over_resource_set(
    transaction: &mut Transaction<'_, Postgres>,
    context: &AccountManagementContext,
    workspace_id: &str,
    permissions: &[ConsolePermission],
    scopes: &[(Option<String>, Option<String>)],
) -> Result<(), KernelError> {
    for (realm_id, client_id) in scopes {
        for permission in permissions {
            require_workspace_permission_in_transaction(
                transaction,
                context,
                workspace_id,
                *permission,
                realm_id.as_deref(),
                client_id.as_deref(),
            )
            .await?;
        }
    }
    Ok(())
}

async fn assign_workspace_user_role(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, workspace_user_id)): Path<(String, String)>,
    Json(input): Json<AssignWorkspaceUserRoleRequest>,
) -> Result<(StatusCode, Json<WorkspaceUserRoleAssignmentSummary>), KernelError> {
    let mut transaction = state.db().begin().await?;
    // The set must belong to this Workspace. A foreign identifier reads as absent.
    let set_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM workspace_resource_sets
         WHERE workspace_id=$1 AND id=$2)",
    )
    .bind(&workspace_id)
    .bind(input.resource_set_id.as_ref())
    .fetch_one(&mut *transaction)
    .await?;
    if !set_exists {
        return Err(KernelError::not_found("resource set"));
    }
    let scopes = resource_set_scopes(
        &mut transaction,
        &workspace_id,
        input.resource_set_id.as_ref(),
    )
    .await?;
    require_permissions_over_resource_set(
        &mut transaction,
        &context,
        &workspace_id,
        &[ConsolePermission::RoleManage],
        &scopes,
    )
    .await?;
    lock_workspace_user_revision(
        &mut transaction,
        &workspace_id,
        &workspace_user_id,
        input.expected_user_revision,
    )
    .await?;
    let role_permissions = load_role_permissions(&mut transaction, input.role_id.as_ref()).await?;
    // Self-escalation guard: the assigner must already hold everything the role carries, over every
    // resource the set covers, verified inside this transaction rather than at request validation.
    require_permissions_over_resource_set(
        &mut transaction,
        &context,
        &workspace_id,
        &role_permissions,
        &scopes,
    )
    .await?;
    let assignment_id = new_id("wra");
    let (revision, created_at): (i64, DateTime<Utc>) = sqlx::query_as(
        "INSERT INTO workspace_user_role_assignments(
            id,workspace_id,workspace_user_id,role_id,resource_set_id,
            created_by_account_id,created_by_workspace_user_id
         ) VALUES($1,$2,$3,$4,$5,$6,$7)
         RETURNING revision,created_at",
    )
    .bind(&assignment_id)
    .bind(&workspace_id)
    .bind(&workspace_user_id)
    .bind(input.role_id.as_ref())
    .bind(input.resource_set_id.as_ref())
    .bind(&context.account_id)
    .bind(context.selected_workspace_user_id.as_deref())
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "role assignment already exists"))?;
    bump_authorization(&mut transaction, &workspace_id, &workspace_user_id).await?;
    append_unified_audit(
        &mut transaction,
        Some(&context),
        UnifiedAuditTarget::new(Some(&workspace_id), None, None),
        "workspace_user.role.assigned",
        "workspace_user_role_assignment",
        &assignment_id,
        json!({
            "role_id": input.role_id.as_ref(),
            "resource_set_id": input.resource_set_id.as_ref()
        }),
    )
    .await?;
    transaction.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(WorkspaceUserRoleAssignmentSummary {
            id: ManagementAssignmentId(assignment_id),
            workspace_user_id: WorkspaceUserId(workspace_user_id),
            role_id: input.role_id,
            resource_set_id: input.resource_set_id,
            revision,
            created_at: created_at.to_rfc3339(),
            revoked_at: None,
        }),
    ))
}

async fn revoke_workspace_user_role(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, workspace_user_id, assignment_id)): Path<(String, String, String)>,
    Json(input): Json<RevokeManagementAssignmentRequest>,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    let assignment: Option<(Option<String>, i64)> = sqlx::query_as(
        "SELECT resource_set_id,revision
         FROM workspace_user_role_assignments
         WHERE id=$1 AND workspace_id=$2 AND workspace_user_id=$3 AND revoked_at IS NULL
         FOR UPDATE",
    )
    .bind(&assignment_id)
    .bind(&workspace_id)
    .bind(&workspace_user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let (resource_set_id, current_revision) =
        assignment.ok_or_else(|| KernelError::not_found("role assignment"))?;
    // Revoking requires the same authority assigning did: over every resource the set covers, not
    // just one of them. A platform assignment carries no set and is checked at Workspace scope.
    match resource_set_id.as_deref() {
        Some(set) => {
            let scopes = resource_set_scopes(&mut transaction, &workspace_id, set).await?;
            require_permissions_over_resource_set(
                &mut transaction,
                &context,
                &workspace_id,
                &[ConsolePermission::RoleManage],
                &scopes,
            )
            .await?;
        }
        None => {
            require_workspace_permission_in_transaction(
                &mut transaction,
                &context,
                &workspace_id,
                ConsolePermission::RoleManage,
                None,
                None,
            )
            .await?;
        }
    }
    if current_revision != input.expected_revision {
        return Err(KernelError::revision_conflict(
            "Role assignment changed",
            current_revision,
        ));
    }
    let updated = sqlx::query(
        "UPDATE workspace_user_role_assignments SET revoked_at=NOW(),revision=revision+1
         WHERE id=$1 AND workspace_id=$2 AND workspace_user_id=$3
           AND revision=$4 AND revoked_at IS NULL",
    )
    .bind(&assignment_id)
    .bind(&workspace_id)
    .bind(&workspace_user_id)
    .bind(input.expected_revision)
    .execute(&mut *transaction)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(KernelError::not_found("role assignment"));
    }
    bump_authorization(&mut transaction, &workspace_id, &workspace_user_id).await?;
    append_unified_audit(
        &mut transaction,
        Some(&context),
        UnifiedAuditTarget::new(Some(&workspace_id), None, None),
        "workspace_user.role.revoked",
        "workspace_user_role_assignment",
        &assignment_id,
        json!({}),
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn put_workspace_user_grant(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, workspace_user_id)): Path<(String, String)>,
    Json(input): Json<PutWorkspaceUserManagementGrantRequest>,
) -> Result<(StatusCode, Json<WorkspaceUserManagementGrantSummary>), KernelError> {
    if input.permissions.is_empty() {
        return Err(KernelError::field_validation(
            "permissions",
            "at least one permission is required",
        ));
    }
    let (target_type, realm_id, client_id) =
        assignment_target_columns(&input.target, &workspace_id)?;
    require_workspace_permission(
        &state,
        &context,
        &workspace_id,
        ConsolePermission::GrantManage,
        realm_id,
        client_id,
    )
    .await?;
    for permission in &input.permissions {
        require_workspace_permission(
            &state,
            &context,
            &workspace_id,
            *permission,
            realm_id,
            client_id,
        )
        .await?;
    }
    let mut transaction = state.db().begin().await?;
    require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::GrantManage,
        realm_id,
        client_id,
    )
    .await?;
    require_delegable_permissions(
        &mut transaction,
        &context,
        &workspace_id,
        &input.permissions,
        realm_id,
        client_id,
    )
    .await?;
    lock_workspace_user_revision(
        &mut transaction,
        &workspace_id,
        &workspace_user_id,
        input.expected_user_revision,
    )
    .await?;
    validate_management_target(
        &mut transaction,
        &workspace_id,
        target_type,
        realm_id,
        client_id,
    )
    .await?;
    let grant_id = new_id("wmg");
    let (revision, created_at): (i64, DateTime<Utc>) = sqlx::query_as(
        "INSERT INTO workspace_user_management_grants(
            id,workspace_id,workspace_user_id,target_type,realm_id,client_id,
            created_by_account_id,created_by_workspace_user_id
         ) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING revision,created_at",
    )
    .bind(&grant_id)
    .bind(&workspace_id)
    .bind(&workspace_user_id)
    .bind(target_type)
    .bind(realm_id)
    .bind(client_id)
    .bind(&context.account_id)
    .bind(context.selected_workspace_user_id.as_deref())
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "management grant already exists"))?;
    for permission in &input.permissions {
        sqlx::query(
            "INSERT INTO workspace_user_management_grant_permissions(grant_id,permission_code)
             VALUES($1,$2)",
        )
        .bind(&grant_id)
        .bind(permission.canonical_code())
        .execute(&mut *transaction)
        .await?;
    }
    bump_authorization(&mut transaction, &workspace_id, &workspace_user_id).await?;
    append_unified_audit(
        &mut transaction,
        Some(&context),
        UnifiedAuditTarget::new(Some(&workspace_id), realm_id, client_id),
        "workspace_user.grant.created",
        "workspace_user_management_grant",
        &grant_id,
        json!({"permissions": input.permissions.iter().map(|value| value.canonical_code()).collect::<Vec<_>>() }),
    )
    .await?;
    transaction.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(WorkspaceUserManagementGrantSummary {
            id: ManagementAssignmentId(grant_id),
            workspace_user_id: WorkspaceUserId(workspace_user_id),
            target: input.target,
            permissions: input.permissions,
            status: ManagementGrantStatus::Active,
            revision,
            created_at: created_at.to_rfc3339(),
            expires_at: None,
            revoked_at: None,
        }),
    ))
}

async fn revoke_workspace_user_grant(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, workspace_user_id, grant_id)): Path<(String, String, String)>,
    Json(input): Json<RevokeManagementAssignmentRequest>,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    let grant: Option<(String, Option<String>, Option<String>, i64)> = sqlx::query_as(
        "SELECT target_type,realm_id,client_id,revision
         FROM workspace_user_management_grants
         WHERE id=$1 AND workspace_id=$2 AND workspace_user_id=$3 AND revoked_at IS NULL
         FOR UPDATE",
    )
    .bind(&grant_id)
    .bind(&workspace_id)
    .bind(&workspace_user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let (_, realm_id, client_id, current_revision) =
        grant.ok_or_else(|| KernelError::not_found("management grant"))?;
    require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::GrantManage,
        realm_id.as_deref(),
        client_id.as_deref(),
    )
    .await?;
    if current_revision != input.expected_revision {
        return Err(KernelError::revision_conflict(
            "Management grant changed",
            current_revision,
        ));
    }
    let updated = sqlx::query(
        "UPDATE workspace_user_management_grants SET revoked_at=NOW(),revision=revision+1,updated_at=NOW()
         WHERE id=$1 AND workspace_id=$2 AND workspace_user_id=$3
           AND revision=$4 AND revoked_at IS NULL",
    )
    .bind(&grant_id)
    .bind(&workspace_id)
    .bind(&workspace_user_id)
    .bind(input.expected_revision)
    .execute(&mut *transaction)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(KernelError::not_found("management grant"));
    }
    bump_authorization(&mut transaction, &workspace_id, &workspace_user_id).await?;
    append_unified_audit(
        &mut transaction,
        Some(&context),
        UnifiedAuditTarget::new(Some(&workspace_id), None, None),
        "workspace_user.grant.revoked",
        "workspace_user_management_grant",
        &grant_id,
        json!({}),
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(FromRow)]
struct InvitationRow {
    id: String,
    workspace_id: String,
    normalized_email: String,
    intended_membership_role: String,
    status: String,
    created_by_account_id: String,
    created_by_workspace_user_id: String,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    activated_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
}

async fn invitation_summary(
    transaction: &mut Transaction<'_, Postgres>,
    row: InvitationRow,
) -> Result<WorkspaceInvitationSummary, KernelError> {
    let role_ids: Vec<String> = sqlx::query_scalar(
        "SELECT role_id FROM workspace_invitation_role_assignments
         WHERE invitation_id=$1 ORDER BY role_id",
    )
    .bind(&row.id)
    .fetch_all(&mut **transaction)
    .await?;
    let grant_rows: Vec<(String, String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT id,target_type,realm_id,client_id
         FROM workspace_invitation_management_grants
         WHERE invitation_id=$1 ORDER BY id",
    )
    .bind(&row.id)
    .fetch_all(&mut **transaction)
    .await?;
    let mut grants = Vec::with_capacity(grant_rows.len());
    for (grant_id, target_type, realm_id, client_id) in grant_rows {
        let codes: Vec<String> = sqlx::query_scalar(
            "SELECT permission_code FROM workspace_invitation_management_grant_permissions
             WHERE grant_id=$1 ORDER BY permission_code",
        )
        .bind(grant_id)
        .fetch_all(&mut **transaction)
        .await?;
        grants.push(InvitationManagementGrant {
            target: management_target(&target_type, &row.workspace_id, realm_id, client_id)?,
            permissions: codes
                .into_iter()
                .map(|code| {
                    ConsolePermission::from_compatible_code(&code).ok_or(KernelError::Internal)
                })
                .collect::<Result<Vec<_>, _>>()?,
        });
    }
    Ok(WorkspaceInvitationSummary {
        id: WorkspaceInvitationId(row.id),
        workspace_id: WorkspaceId(row.workspace_id),
        email: row.normalized_email,
        intended_membership_role: membership_role(&row.intended_membership_role)?,
        role_ids: role_ids.into_iter().map(ManagementRoleId).collect(),
        grants,
        status: match row.status.as_str() {
            "pending" => WorkspaceInvitationStatus::Pending,
            "activated" => WorkspaceInvitationStatus::Activated,
            "expired" => WorkspaceInvitationStatus::Expired,
            "revoked" => WorkspaceInvitationStatus::Revoked,
            _ => return Err(KernelError::Internal),
        },
        created_by_account_id: AccountId(row.created_by_account_id),
        created_by_workspace_user_id: WorkspaceUserId(row.created_by_workspace_user_id),
        created_at: row.created_at.to_rfc3339(),
        expires_at: row.expires_at.to_rfc3339(),
        activated_at: row.activated_at.map(|value| value.to_rfc3339()),
        revoked_at: row.revoked_at.map(|value| value.to_rfc3339()),
    })
}

fn invitation_target_columns<'a>(
    target: &'a ManagementTarget,
    workspace_id: &str,
) -> Result<(&'static str, Option<&'a str>, Option<&'a str>), KernelError> {
    match target {
        ManagementTarget::Workspace {
            workspace_id: target_workspace,
        } if target_workspace == workspace_id => Ok(("workspace", None, None)),
        ManagementTarget::Realm { realm_id } => Ok(("realm", Some(realm_id), None)),
        ManagementTarget::Client {
            realm_id,
            client_id,
        } => Ok(("client", Some(realm_id), Some(client_id))),
        _ => Err(KernelError::validation(
            "invitation target must belong to the selected Workspace",
        )),
    }
}

async fn create_workspace_invitation(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path(workspace_id): Path<String>,
    Json(input): Json<CreateWorkspaceInvitationRequest>,
) -> Result<(StatusCode, Json<WorkspaceInvitationSummary>), KernelError> {
    require_workspace_permission(
        &state,
        &context,
        &workspace_id,
        ConsolePermission::UserManage,
        None,
        None,
    )
    .await?;
    let (_, email) = normalize_email(&input.email)?;
    let token = random_handle(&state, "inv")?;
    let verifier = keyed_digest(&state, b"workspace-invitation", token.as_bytes())?;
    let mut transaction = state.db().begin().await?;
    let current_user_id = require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::UserManage,
        None,
        None,
    )
    .await?;
    if input.intended_membership_role == WorkspaceMembershipRole::Owner {
        let current_is_owner: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM workspace_users
             WHERE workspace_id=$1 AND id=$2 AND membership_role='owner' AND status='active')",
        )
        .bind(&workspace_id)
        .bind(&current_user_id)
        .fetch_one(&mut *transaction)
        .await?;
        if !current_is_owner {
            return Err(KernelError::not_found("workspace object"));
        }
    }
    if !input.role_ids.is_empty() {
        require_workspace_permission_in_transaction(
            &mut transaction,
            &context,
            &workspace_id,
            ConsolePermission::RoleManage,
            None,
            None,
        )
        .await?;
    }
    for role_id in &input.role_ids {
        let permissions = load_role_permissions(&mut transaction, role_id.as_ref()).await?;
        require_delegable_permissions(
            &mut transaction,
            &context,
            &workspace_id,
            &permissions,
            None,
            None,
        )
        .await?;
    }
    let invitation_id = new_id("winv");
    sqlx::query(
        "INSERT INTO workspace_membership_invitations(
            id,workspace_id,normalized_email,intended_membership_role,
            activation_verifier,status,created_by_account_id,created_by_workspace_user_id,
            expires_at
         ) VALUES($1,$2,$3,$4,$5,'pending',$6,$7,NOW()+make_interval(secs=>$8))",
    )
    .bind(&invitation_id)
    .bind(&workspace_id)
    .bind(&email)
    .bind(match input.intended_membership_role {
        WorkspaceMembershipRole::Owner => "owner",
        WorkspaceMembershipRole::Member => "member",
    })
    .bind(verifier)
    .bind(&context.account_id)
    .bind(&current_user_id)
    .bind(
        i32::try_from(state.security().invitation_ttl_seconds)
            .map_err(|_| KernelError::Internal)?,
    )
    .execute(&mut *transaction)
    .await?;

    for role_id in &input.role_ids {
        sqlx::query(
            "INSERT INTO workspace_invitation_role_assignments(
                id,invitation_id,workspace_id,role_id,target_type
             ) VALUES($1,$2,$3,$4,'workspace')",
        )
        .bind(new_id("wir"))
        .bind(&invitation_id)
        .bind(&workspace_id)
        .bind(role_id.as_ref())
        .execute(&mut *transaction)
        .await
        .map_err(|error| {
            KernelError::from_write(error, "role cannot be invited at Workspace scope")
        })?;
    }
    for grant in &input.grants {
        let (target_type, realm_id, client_id) =
            invitation_target_columns(&grant.target, &workspace_id)?;
        require_workspace_permission_in_transaction(
            &mut transaction,
            &context,
            &workspace_id,
            ConsolePermission::GrantManage,
            realm_id,
            client_id,
        )
        .await?;
        require_delegable_permissions(
            &mut transaction,
            &context,
            &workspace_id,
            &grant.permissions,
            realm_id,
            client_id,
        )
        .await?;
        let target_exists: bool = match (target_type, realm_id, client_id) {
            ("workspace", _, _) => true,
            ("realm", Some(realm_id), _) => {
                sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM realms WHERE workspace_id=$1 AND id=$2)",
                )
                .bind(&workspace_id)
                .bind(realm_id)
                .fetch_one(&mut *transaction)
                .await?
            }
            ("client", Some(realm_id), Some(client_id)) => {
                sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM oauth_clients
                 WHERE workspace_id=$1 AND realm_id=$2 AND id=$3)",
                )
                .bind(&workspace_id)
                .bind(realm_id)
                .bind(client_id)
                .fetch_one(&mut *transaction)
                .await?
            }
            _ => false,
        };
        if !target_exists {
            return Err(KernelError::not_found("management target"));
        }
        let grant_id = new_id("wig");
        sqlx::query(
            "INSERT INTO workspace_invitation_management_grants(
                id,invitation_id,workspace_id,target_type,realm_id,client_id
             ) VALUES($1,$2,$3,$4,$5,$6)",
        )
        .bind(&grant_id)
        .bind(&invitation_id)
        .bind(&workspace_id)
        .bind(target_type)
        .bind(realm_id)
        .bind(client_id)
        .execute(&mut *transaction)
        .await?;
        for permission in &grant.permissions {
            sqlx::query(
                "INSERT INTO workspace_invitation_management_grant_permissions(
                    grant_id,permission_code
                 ) VALUES($1,$2)",
            )
            .bind(&grant_id)
            .bind(permission.canonical_code())
            .execute(&mut *transaction)
            .await
            .map_err(|error| KernelError::from_write(error, "permission is unavailable"))?;
        }
    }

    let existing_account: Option<(String, String)> = sqlx::query_as(
        "SELECT account.id,account.display_name
         FROM account_identifiers identifier
         JOIN accounts account ON account.id=identifier.account_id
         WHERE identifier.normalized_value=$1 AND identifier.verified_at IS NOT NULL
           AND identifier.disabled_at IS NULL AND account.status='active' LIMIT 1",
    )
    .bind(&email)
    .fetch_optional(&mut *transaction)
    .await?;
    if let Some((account_id, display_name)) = &existing_account {
        activate_verified_invitations(&mut transaction, account_id, display_name, &email).await?;
    }
    sqlx::query(
        "UPDATE authorization_state SET revision=revision+1,updated_at=NOW() WHERE singleton=TRUE",
    )
    .execute(&mut *transaction)
    .await?;
    append_unified_audit(
        &mut transaction,
        Some(&context),
        UnifiedAuditTarget::new(Some(&workspace_id), None, None),
        if existing_account.is_some() {
            "workspace_invitation.activated"
        } else {
            "workspace_invitation.created"
        },
        "workspace_invitation",
        &invitation_id,
        json!({}),
    )
    .await?;
    let row = sqlx::query_as::<_, InvitationRow>(
        "SELECT id,workspace_id,normalized_email,intended_membership_role,status,
                created_by_account_id,created_by_workspace_user_id,created_at,expires_at,
                activated_at,revoked_at
         FROM workspace_membership_invitations WHERE id=$1",
    )
    .bind(&invitation_id)
    .fetch_one(&mut *transaction)
    .await?;
    let summary = invitation_summary(&mut transaction, row).await?;
    transaction.commit().await?;

    let mut url = state
        .security()
        .public_ui_origin
        .clone()
        .ok_or_else(|| KernelError::configuration("public UI origin is unavailable"))?;
    if existing_account.is_some() {
        url.set_path("/console");
        url.set_query(None);
        state.communication().send(&Communication {
            kind: CommunicationKind::AccessGranted,
            recipient: email,
            action_url: url.into(),
        })?;
    } else {
        url.set_path("/signup");
        url.query_pairs_mut().append_pair("invitation", &token);
        state.communication().send(&Communication {
            kind: CommunicationKind::AccessInvitation,
            recipient: email,
            action_url: url.into(),
        })?;
    }
    Ok((StatusCode::CREATED, Json(summary)))
}

async fn list_workspace_invitations(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path(workspace_id): Path<String>,
    Query(query): Query<CollectionQuery>,
) -> Result<Json<Page<WorkspaceInvitationSummary>>, KernelError> {
    require_workspace_permission(
        &state,
        &context,
        &workspace_id,
        ConsolePermission::UserRead,
        None,
        None,
    )
    .await?;
    let limit = query.limit.unwrap_or(50).clamp(1, 100);
    let mut transaction = state.db().begin().await?;
    let rows = sqlx::query_as::<_, InvitationRow>(
        "SELECT id,workspace_id,normalized_email,intended_membership_role,status,
                created_by_account_id,created_by_workspace_user_id,created_at,expires_at,
                activated_at,revoked_at
         FROM workspace_membership_invitations
         WHERE workspace_id=$1 AND ($2::TEXT IS NULL OR id>$2)
           AND ($3::TEXT IS NULL OR status=$3)
         ORDER BY id LIMIT $4",
    )
    .bind(&workspace_id)
    .bind(query.cursor.as_deref())
    .bind(query.status.as_deref())
    .bind(i64::from(limit) + 1)
    .fetch_all(&mut *transaction)
    .await?;
    let has_more = rows.len() > limit as usize;
    let rows = rows.into_iter().take(limit as usize).collect::<Vec<_>>();
    let next_cursor = has_more
        .then(|| rows.last().map(|row| row.id.clone()))
        .flatten();
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        items.push(invitation_summary(&mut transaction, row).await?);
    }
    transaction.commit().await?;
    Ok(Json(Page { items, next_cursor }))
}

#[derive(FromRow)]
struct ClientAssignmentRow {
    id: String,
    workspace_id: String,
    realm_id: String,
    client_id: String,
    workspace_user_id: String,
    realm_subject_id: String,
    status: String,
    revision: i64,
    metadata: Option<serde_json::Value>,
    created_by_account_id: String,
    created_by_workspace_user_id: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
}

impl ClientAssignmentRow {
    fn into_summary(self) -> Result<ClientUserAssignmentSummary, KernelError> {
        Ok(ClientUserAssignmentSummary {
            id: ClientUserAssignmentId(self.id),
            workspace_id: WorkspaceId(self.workspace_id),
            realm_id: self.realm_id,
            client_id: self.client_id,
            workspace_user_id: WorkspaceUserId(self.workspace_user_id),
            realm_subject_id: RealmSubjectId(self.realm_subject_id),
            status: match self.status.as_str() {
                "active" => ClientUserAssignmentStatus::Active,
                "revoked" => ClientUserAssignmentStatus::Revoked,
                _ => return Err(KernelError::Internal),
            },
            revision: self.revision,
            metadata: self.metadata,
            created_by_account_id: AccountId(self.created_by_account_id),
            created_by_workspace_user_id: WorkspaceUserId(self.created_by_workspace_user_id),
            created_at: self.created_at.to_rfc3339(),
            updated_at: self.updated_at.to_rfc3339(),
            revoked_at: self.revoked_at.map(|value| value.to_rfc3339()),
        })
    }
}

async fn active_client_realm(
    state: &AppState,
    workspace_id: &str,
    client_id: &str,
) -> Result<String, KernelError> {
    sqlx::query_scalar(
        "SELECT client.realm_id FROM oauth_clients client
         JOIN realms realm ON realm.workspace_id=client.workspace_id AND realm.id=client.realm_id
         WHERE client.workspace_id=$1 AND client.id=$2
           AND client.status='active' AND realm.status='active'",
    )
    .bind(workspace_id)
    .bind(client_id)
    .fetch_optional(state.db())
    .await?
    .ok_or_else(|| KernelError::not_found("client"))
}

async fn list_client_user_assignments(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, client_id)): Path<(String, String)>,
    Query(query): Query<CollectionQuery>,
) -> Result<Json<Page<ClientUserAssignmentSummary>>, KernelError> {
    let realm_id = active_client_realm(&state, &workspace_id, &client_id).await?;
    require_workspace_permission(
        &state,
        &context,
        &workspace_id,
        ConsolePermission::ClientRead,
        Some(&realm_id),
        Some(&client_id),
    )
    .await?;
    let limit = query.limit.unwrap_or(50).clamp(1, 100);
    let status = match query.status.as_deref() {
        None => None,
        Some("active" | "revoked") => query.status.as_deref(),
        Some(_) => {
            return Err(KernelError::field_validation(
                "status",
                "status must be active or revoked",
            ));
        }
    };
    let rows = sqlx::query_as::<_, ClientAssignmentRow>(
        "SELECT id,workspace_id,realm_id,client_id,workspace_user_id,realm_subject_id,
                status,revision,metadata,created_by_account_id,created_by_workspace_user_id,
                created_at,updated_at,revoked_at
         FROM client_user_assignments
         WHERE workspace_id=$1 AND client_id=$2
           AND ($3::TEXT IS NULL OR id>$3)
           AND ($4::TEXT IS NULL OR status=$4)
         ORDER BY id LIMIT $5",
    )
    .bind(&workspace_id)
    .bind(&client_id)
    .bind(query.cursor.as_deref())
    .bind(status)
    .bind(i64::from(limit) + 1)
    .fetch_all(state.db())
    .await?;
    let has_more = rows.len() > limit as usize;
    let rows = rows.into_iter().take(limit as usize).collect::<Vec<_>>();
    let next_cursor = has_more
        .then(|| rows.last().map(|row| row.id.clone()))
        .flatten();
    let items = rows
        .into_iter()
        .map(ClientAssignmentRow::into_summary)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(Page { items, next_cursor }))
}

async fn create_client_user_assignment(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, client_id)): Path<(String, String)>,
    Json(input): Json<CreateClientUserAssignmentRequest>,
) -> Result<(StatusCode, Json<ClientUserAssignmentSummary>), KernelError> {
    let realm_id = active_client_realm(&state, &workspace_id, &client_id).await?;
    let creator_user_id = require_workspace_permission(
        &state,
        &context,
        &workspace_id,
        ConsolePermission::ClientManage,
        Some(&realm_id),
        Some(&client_id),
    )
    .await?;
    let mut transaction = state.db().begin().await?;
    require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::ClientManage,
        Some(&realm_id),
        Some(&client_id),
    )
    .await?;
    let user_revision: Option<i64> = sqlx::query_scalar(
        "SELECT revision FROM workspace_users
         WHERE workspace_id=$1 AND id=$2 AND status='active' FOR UPDATE",
    )
    .bind(&workspace_id)
    .bind(input.workspace_user_id.as_ref())
    .fetch_optional(&mut *transaction)
    .await?;
    let user_revision = user_revision.ok_or_else(|| KernelError::not_found("workspace user"))?;
    if user_revision != input.expected_user_revision {
        return Err(KernelError::revision_conflict(
            "Workspace User changed",
            user_revision,
        ));
    }
    let active_duplicate: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM client_user_assignments
         WHERE workspace_id=$1 AND client_id=$2 AND workspace_user_id=$3
           AND status='active' AND revoked_at IS NULL)",
    )
    .bind(&workspace_id)
    .bind(&client_id)
    .bind(input.workspace_user_id.as_ref())
    .fetch_one(&mut *transaction)
    .await?;
    if active_duplicate {
        return Err(KernelError::conflict("Client assignment is already active"));
    }
    let realm_subject_id: String = sqlx::query_scalar(
        "INSERT INTO realm_user_subjects(
            subject_id,workspace_id,realm_id,workspace_user_id,status
         ) VALUES($1,$2,$3,$4,'active')
         ON CONFLICT(workspace_id,realm_id,workspace_user_id) DO UPDATE SET
            status='active',disabled_at=NULL,updated_at=NOW(),revision=realm_user_subjects.revision+1
         RETURNING subject_id",
    )
    .bind(new_id("usr"))
    .bind(&workspace_id)
    .bind(&realm_id)
    .bind(input.workspace_user_id.as_ref())
    .fetch_one(&mut *transaction)
    .await?;
    let assignment_id = new_id("cua");
    let row = sqlx::query_as::<_, ClientAssignmentRow>(
        "INSERT INTO client_user_assignments(
            id,workspace_id,realm_id,client_id,workspace_user_id,realm_subject_id,
            status,metadata,created_by_account_id,created_by_workspace_user_id
         ) VALUES($1,$2,$3,$4,$5,$6,'active',$7,$8,$9)
         ON CONFLICT(workspace_id,client_id,workspace_user_id) DO UPDATE SET
            status='active',realm_subject_id=EXCLUDED.realm_subject_id,
            metadata=EXCLUDED.metadata,revoked_at=NULL,updated_at=NOW(),
            revision=client_user_assignments.revision+1,
            assignment_revision=client_user_assignments.assignment_revision+1,
            created_by_account_id=EXCLUDED.created_by_account_id,
            created_by_workspace_user_id=EXCLUDED.created_by_workspace_user_id
         RETURNING id,workspace_id,realm_id,client_id,workspace_user_id,realm_subject_id,
            status,revision,metadata,created_by_account_id,created_by_workspace_user_id,
            created_at,updated_at,revoked_at",
    )
    .bind(&assignment_id)
    .bind(&workspace_id)
    .bind(&realm_id)
    .bind(&client_id)
    .bind(input.workspace_user_id.as_ref())
    .bind(&realm_subject_id)
    .bind(input.metadata)
    .bind(&context.account_id)
    .bind(&creator_user_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "Client assignment conflicts"))?;
    sqlx::query(
        "UPDATE authorization_state SET revision=revision+1,updated_at=NOW() WHERE singleton=TRUE",
    )
    .execute(&mut *transaction)
    .await?;
    append_unified_audit(
        &mut transaction,
        Some(&context),
        UnifiedAuditTarget::new(Some(&workspace_id), Some(&realm_id), Some(&client_id)),
        "client_user_assignment.created",
        "client_user_assignment",
        &row.id,
        json!({"workspace_user_id": input.workspace_user_id.as_ref()}),
    )
    .await?;
    transaction.commit().await?;
    Ok((StatusCode::CREATED, Json(row.into_summary()?)))
}

async fn update_client_user_assignment(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, client_id, assignment_id)): Path<(String, String, String)>,
    Json(input): Json<UpdateClientUserAssignmentRequest>,
) -> Result<Json<ClientUserAssignmentSummary>, KernelError> {
    let realm_id = active_client_realm(&state, &workspace_id, &client_id).await?;
    require_workspace_permission(
        &state,
        &context,
        &workspace_id,
        ConsolePermission::ClientManage,
        Some(&realm_id),
        Some(&client_id),
    )
    .await?;
    let mut transaction = state.db().begin().await?;
    require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::ClientManage,
        Some(&realm_id),
        Some(&client_id),
    )
    .await?;
    let row = sqlx::query_as::<_, ClientAssignmentRow>(
        "UPDATE client_user_assignments SET metadata=$5,revision=revision+1,updated_at=NOW()
         WHERE workspace_id=$1 AND client_id=$2 AND id=$3 AND revision=$4
           AND status='active' AND revoked_at IS NULL
         RETURNING id,workspace_id,realm_id,client_id,workspace_user_id,realm_subject_id,
            status,revision,metadata,created_by_account_id,created_by_workspace_user_id,
            created_at,updated_at,revoked_at",
    )
    .bind(&workspace_id)
    .bind(&client_id)
    .bind(&assignment_id)
    .bind(input.expected_revision)
    .bind(input.metadata)
    .fetch_optional(&mut *transaction)
    .await?;
    let row = match row {
        Some(row) => row,
        None => {
            let current: Option<i64> = sqlx::query_scalar(
                "SELECT revision FROM client_user_assignments
                 WHERE workspace_id=$1 AND client_id=$2 AND id=$3",
            )
            .bind(&workspace_id)
            .bind(&client_id)
            .bind(&assignment_id)
            .fetch_optional(&mut *transaction)
            .await?;
            return Err(match current {
                Some(revision) => {
                    KernelError::revision_conflict("Client assignment changed", revision)
                }
                None => KernelError::not_found("Client assignment"),
            });
        }
    };
    append_unified_audit(
        &mut transaction,
        Some(&context),
        UnifiedAuditTarget::new(Some(&workspace_id), Some(&realm_id), Some(&client_id)),
        "client_user_assignment.updated",
        "client_user_assignment",
        &assignment_id,
        json!({"revision": row.revision}),
    )
    .await?;
    transaction.commit().await?;
    Ok(Json(row.into_summary()?))
}

async fn revoke_client_user_assignment(
    State(state): State<AppState>,
    Extension(context): Extension<AccountManagementContext>,
    Path((workspace_id, client_id, assignment_id)): Path<(String, String, String)>,
    Json(input): Json<RevokeClientUserAssignmentRequest>,
) -> Result<Json<ClientUserAssignmentSummary>, KernelError> {
    let realm_id = active_client_realm(&state, &workspace_id, &client_id).await?;
    require_workspace_permission(
        &state,
        &context,
        &workspace_id,
        ConsolePermission::ClientManage,
        Some(&realm_id),
        Some(&client_id),
    )
    .await?;
    let mut transaction = state.db().begin().await?;
    require_workspace_permission_in_transaction(
        &mut transaction,
        &context,
        &workspace_id,
        ConsolePermission::ClientManage,
        Some(&realm_id),
        Some(&client_id),
    )
    .await?;
    let row = sqlx::query_as::<_, ClientAssignmentRow>(
        "UPDATE client_user_assignments SET status='revoked',revoked_at=NOW(),
                revision=revision+1,assignment_revision=assignment_revision+1,updated_at=NOW()
         WHERE workspace_id=$1 AND client_id=$2 AND id=$3 AND revision=$4
           AND status='active' AND revoked_at IS NULL
         RETURNING id,workspace_id,realm_id,client_id,workspace_user_id,realm_subject_id,
            status,revision,metadata,created_by_account_id,created_by_workspace_user_id,
            created_at,updated_at,revoked_at",
    )
    .bind(&workspace_id)
    .bind(&client_id)
    .bind(&assignment_id)
    .bind(input.expected_revision)
    .fetch_optional(&mut *transaction)
    .await?;
    let row = match row {
        Some(row) => row,
        None => {
            let current: Option<i64> = sqlx::query_scalar(
                "SELECT revision FROM client_user_assignments
                 WHERE workspace_id=$1 AND client_id=$2 AND id=$3",
            )
            .bind(&workspace_id)
            .bind(&client_id)
            .bind(&assignment_id)
            .fetch_optional(&mut *transaction)
            .await?;
            return Err(match current {
                Some(revision) => {
                    KernelError::revision_conflict("Client assignment changed", revision)
                }
                None => KernelError::not_found("Client assignment"),
            });
        }
    };
    sqlx::query(
        "UPDATE authorization_state SET revision=revision+1,updated_at=NOW() WHERE singleton=TRUE",
    )
    .execute(&mut *transaction)
    .await?;
    append_unified_audit(
        &mut transaction,
        Some(&context),
        UnifiedAuditTarget::new(Some(&workspace_id), Some(&realm_id), Some(&client_id)),
        "client_user_assignment.revoked",
        "client_user_assignment",
        &assignment_id,
        json!({"revision": row.revision}),
    )
    .await?;
    transaction.commit().await?;
    Ok(Json(row.into_summary()?))
}

/// Effective Client access is the union of an active direct assignment and active membership of an
/// actively assigned Group. Both branches carry the same Workspace, Realm, and status predicates;
/// the Group branch adds active Group status and active membership.
///
/// Every failure returns the same `application access` not-found, so a caller cannot tell a missing
/// assignment from a disabled Client, a foreign Workspace, or a disabled Realm subject.
pub(crate) async fn require_active_client_assignment(
    transaction: &mut Transaction<'_, Postgres>,
    account_id: &str,
    realm_id: &str,
    client_id: &str,
) -> Result<(String, String), KernelError> {
    // The Account's active Workspace User in the Client's Workspace, with the Client and Realm
    // active. Resolved first so both access branches share one Workspace scope.
    let resolved: Option<(String, String)> = sqlx::query_as(
        "SELECT workspace_user.id,client.workspace_id
         FROM oauth_clients client
         JOIN realms realm ON realm.workspace_id=client.workspace_id AND realm.id=client.realm_id
         JOIN workspace_users workspace_user ON workspace_user.workspace_id=client.workspace_id
         WHERE client.realm_id=$1 AND client.id=$2 AND client.status='active'
           AND realm.status='active' AND workspace_user.account_id=$3
           AND workspace_user.status='active'",
    )
    .bind(realm_id)
    .bind(client_id)
    .bind(account_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let (workspace_user_id, workspace_id) =
        resolved.ok_or_else(|| KernelError::not_found("application access"))?;

    // A direct assignment already carries the Realm subject it was created with, and that binding
    // is still required: the assignment authorizes exactly the subject it names.
    let direct: Option<String> = sqlx::query_scalar(
        "SELECT subject.subject_id
         FROM client_user_assignments assignment
         JOIN realm_user_subjects subject
           ON subject.workspace_id=assignment.workspace_id
          AND subject.realm_id=assignment.realm_id
          AND subject.workspace_user_id=assignment.workspace_user_id
          AND subject.subject_id=assignment.realm_subject_id
         WHERE assignment.workspace_id=$1 AND assignment.realm_id=$2 AND assignment.client_id=$3
           AND assignment.workspace_user_id=$4
           AND assignment.status='active' AND assignment.revoked_at IS NULL
           AND subject.status='active'",
    )
    .bind(&workspace_id)
    .bind(realm_id)
    .bind(client_id)
    .bind(&workspace_user_id)
    .fetch_optional(&mut **transaction)
    .await?;
    if let Some(subject_id) = direct {
        return Ok((workspace_user_id, subject_id));
    }

    let via_group: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1
            FROM client_group_assignments assignment
            JOIN workspace_groups grp
              ON grp.workspace_id=assignment.workspace_id AND grp.id=assignment.group_id
            JOIN workspace_group_members member
              ON member.workspace_id=assignment.workspace_id
             AND member.group_id=assignment.group_id
            WHERE assignment.workspace_id=$1 AND assignment.realm_id=$2
              AND assignment.client_id=$3 AND member.workspace_user_id=$4
              AND assignment.status='active' AND assignment.revoked_at IS NULL
              AND grp.status='active')",
    )
    .bind(&workspace_id)
    .bind(realm_id)
    .bind(client_id)
    .bind(&workspace_user_id)
    .fetch_one(&mut **transaction)
    .await?;
    if !via_group {
        return Err(KernelError::not_found("application access"));
    }

    // Group-derived access has no assignment row to carry a subject, so one is created here inside
    // the authorizing transaction. DO NOTHING rather than DO UPDATE: reactivating a subject that an
    // administrator deliberately disabled would let Group membership silently undo a per-Realm
    // disablement. The unique constraint makes concurrent first authorizations converge on one row.
    sqlx::query(
        "INSERT INTO realm_user_subjects(
            subject_id,workspace_id,realm_id,workspace_user_id,status
         ) VALUES($1,$2,$3,$4,'active')
         ON CONFLICT(workspace_id,realm_id,workspace_user_id) DO NOTHING",
    )
    .bind(new_id("usr"))
    .bind(&workspace_id)
    .bind(realm_id)
    .bind(&workspace_user_id)
    .execute(&mut **transaction)
    .await?;
    let subject_id: Option<String> = sqlx::query_scalar(
        "SELECT subject_id FROM realm_user_subjects
         WHERE workspace_id=$1 AND realm_id=$2 AND workspace_user_id=$3 AND status='active'",
    )
    .bind(&workspace_id)
    .bind(realm_id)
    .bind(&workspace_user_id)
    .fetch_optional(&mut **transaction)
    .await?;
    // Absent here means the subject exists but is disabled, so access is denied rather than
    // restored.
    let subject_id = subject_id.ok_or_else(|| KernelError::not_found("application access"))?;
    Ok((workspace_user_id, subject_id))
}

async fn resolve_application_access(
    State(state): State<AppState>,
    Json(input): Json<ResolveApplicationAccessRequest>,
) -> Result<(HeaderMap, Json<ApplicationAccessResolution>), KernelError> {
    let access = resolve_access(&state, &input.account_session_handle.0).await?;
    let mut transaction = state.db().begin().await?;
    let (workspace_user_id, realm_subject_id) = require_active_client_assignment(
        &mut transaction,
        &access.account_id,
        &input.realm_id,
        &input.client_id,
    )
    .await?;
    transaction.commit().await?;
    Ok((
        no_store_headers(),
        Json(ApplicationAccessResolution {
            workspace_user_id: WorkspaceUserId(workspace_user_id),
            realm_subject_id: RealmSubjectId(realm_subject_id),
        }),
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Method, Request, StatusCode},
        response::Response,
    };
    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};
    use shared::{
        AccountContext, AccountSessionEstablished, AccountSignupVerification,
        ApplicationAccessResolution, ClientUserAssignmentSummary, WorkspaceInvitationSummary,
        WorkspaceUserRoleAssignmentSummary,
    };
    use sqlx::PgPool;
    use tower::ServiceExt;
    use url::Url;

    use crate::{
        AppState, communication::TestCommunication, config::SecurityConfig,
        legacy_compatibility_test_router,
    };

    const TOKEN: &str = "01234567890123456789012345678901";
    const PASSWORD: &str = "correct horse battery";

    fn test_state(
        pool: PgPool,
        communication: Arc<TestCommunication>,
        account_auth_attempts_per_minute: u32,
    ) -> AppState {
        let _ = tracing_subscriber::fmt()
            .with_test_writer()
            .with_max_level(tracing::Level::ERROR)
            .try_init();
        let mut config = SecurityConfig::for_tests(TOKEN);
        config.account_auth_attempts_per_minute = account_auth_attempts_per_minute;
        AppState::from_config(pool, config).with_communication(communication)
    }

    fn test_app(pool: PgPool, communication: Arc<TestCommunication>) -> Router {
        legacy_compatibility_test_router(test_state(pool, communication, 20))
    }

    async fn send(
        app: &Router,
        method: Method,
        uri: &str,
        body: Option<Value>,
        bearer: Option<&str>,
    ) -> Response {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(bearer) = bearer {
            request = request.header("authorization", format!("Bearer {bearer}"));
        }
        let body = if let Some(body) = body {
            request = request.header("content-type", "application/json");
            Body::from(serde_json::to_vec(&body).unwrap())
        } else {
            Body::empty()
        };
        app.clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap()
    }

    /// The Workspace's built-in "Entire workspace" resource set, created with the Workspace.
    async fn built_in_resource_set(pool: &PgPool, workspace_id: &str) -> String {
        sqlx::query_scalar::<_, String>(
            "SELECT id FROM workspace_resource_sets WHERE workspace_id=$1 AND built_in",
        )
        .bind(workspace_id)
        .fetch_one(pool)
        .await
        .expect("every workspace has a built-in resource set")
    }

    async fn decode<T: DeserializeOwned>(response: Response) -> T {
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn latest_token(communication: &TestCommunication, kind: &str) -> String {
        let (_, _, action_url) = communication
            .messages()
            .into_iter()
            .rev()
            .find(|message| message.0 == kind)
            .expect("expected development communication");
        Url::parse(&action_url)
            .unwrap()
            .query_pairs()
            .find_map(|(name, value)| {
                matches!(name.as_ref(), "token" | "invitation").then(|| value.into_owned())
            })
            .expect("communication contains a one-time token")
    }

    async fn signup(
        app: &Router,
        communication: &TestCommunication,
        email: &str,
        workspace: &str,
    ) -> AccountSignupVerification {
        let response = send(
            app,
            Method::POST,
            "/account/signup/start",
            Some(json!({
                "email": email,
                "display_name": email.split('@').next().unwrap(),
                "workspace_name": workspace,
                "password": PASSWORD
            })),
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let token = latest_token(communication, "verify_signup");
        let response = send(
            app,
            Method::POST,
            "/account/signup/verify",
            Some(json!({"token": token})),
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        decode(response).await
    }

    async fn login(app: &Router, email: &str) -> AccountSessionEstablished {
        let response = send(
            app,
            Method::POST,
            "/account/authenticate",
            Some(json!({"email":email,"password":PASSWORD})),
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        decode(response).await
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn account_signup_login_and_failures_are_non_enumerating(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool, communication.clone());
        let verified = signup(&app, &communication, "owner@example.test", "Owner Space").await;
        assert!(verified.verified);
        assert!(verified.session_handle.is_some());

        let resolve = send(
            &app,
            Method::POST,
            "/account/session/resolve",
            Some(json!({"session_handle": verified.session_handle.unwrap().0})),
            None,
        )
        .await;
        assert_eq!(resolve.status(), StatusCode::OK);
        let context: AccountContext = decode(resolve).await;
        assert_eq!(context.workspaces.len(), 1);
        assert!(context.selected_workspace.is_some());

        let unknown = send(
            &app,
            Method::POST,
            "/account/authenticate",
            Some(json!({"email":"unknown@example.test","password":"wrong password value"})),
            None,
        )
        .await;
        let known_wrong = send(
            &app,
            Method::POST,
            "/account/authenticate",
            Some(json!({"email":"owner@example.test","password":"wrong password value"})),
            None,
        )
        .await;
        assert_eq!(unknown.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(known_wrong.status(), StatusCode::UNAUTHORIZED);
        let unknown_body = to_bytes(unknown.into_body(), 4096).await.unwrap();
        let known_body = to_bytes(known_wrong.into_body(), 4096).await.unwrap();
        assert_eq!(unknown_body, known_body);

        let messages_before = communication.messages().len();
        let duplicate = send(
            &app,
            Method::POST,
            "/account/signup/start",
            Some(json!({
                "email":"owner@example.test","display_name":"Owner",
                "workspace_name":"Duplicate","password":PASSWORD
            })),
            None,
        )
        .await;
        assert_eq!(duplicate.status(), StatusCode::ACCEPTED);
        assert_eq!(communication.messages().len(), messages_before);

        let success = login(&app, "owner@example.test").await;
        assert_eq!(
            success.account.primary_email.as_deref(),
            Some("owner@example.test")
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn account_owner_manages_only_selected_workspace_legacy_resources(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool.clone(), communication.clone());
        let first = signup(&app, &communication, "first@example.test", "First Space").await;
        let second = signup(&app, &communication, "second@example.test", "Second Space").await;
        let first_workspace = first.workspace.unwrap().id.0;
        let second_workspace = second.workspace.unwrap().id.0;
        let session = login(&app, "first@example.test").await.session_handle.0;

        let created = send(
            &app,
            Method::POST,
            "/v1/realms",
            Some(json!({
                "workspace_id": first_workspace,
                "slug": "first-realm",
                "name": "First Realm",
                "issuer": "http://localhost:3001/realms/first-realm",
                "security": shared::RealmSecurityConfig::default()
            })),
            Some(&session),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);
        let realm: shared::Realm = decode(created).await;

        let attributed: (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT created_by_account_id,created_by_workspace_user_id FROM realms WHERE id=$1",
        )
        .bind(&realm.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(attributed.0.is_some());
        assert!(attributed.1.is_some());

        let visible = send(
            &app,
            Method::GET,
            "/v1/realms?limit=20",
            None,
            Some(&session),
        )
        .await;
        assert_eq!(visible.status(), StatusCode::OK);
        let visible: shared::Page<shared::Realm> = decode(visible).await;
        assert_eq!(
            visible
                .items
                .iter()
                .map(|value| value.id.as_str())
                .collect::<Vec<_>>(),
            vec![realm.id.as_str()]
        );

        let foreign = send(
            &app,
            Method::POST,
            "/v1/realms",
            Some(json!({
                "workspace_id": second_workspace,
                "slug": "foreign-realm",
                "name": "Foreign Realm",
                "issuer": "http://localhost:3001/realms/foreign-realm",
                "security": shared::RealmSecurityConfig::default()
            })),
            Some(&session),
        )
        .await;
        assert!(matches!(
            foreign.status(),
            StatusCode::NOT_FOUND | StatusCode::FORBIDDEN
        ));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn invitations_activate_immediately_and_client_assignments_do_not_grant_admin(
        pool: PgPool,
    ) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool.clone(), communication.clone());
        let owner = signup(&app, &communication, "owner@example.test", "Owner Space").await;
        let member = signup(&app, &communication, "member@example.test", "Member Space").await;
        let owner_workspace = owner.workspace.unwrap().id.0;
        let member_account_id = member.account.unwrap().id.0;

        let owner_session = login(&app, "owner@example.test").await.session_handle.0;
        let invitation = send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{owner_workspace}/invitations"),
            Some(json!({
                "email":"member@example.test",
                "intended_membership_role":"member",
                "role_ids":[],"grants":[]
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(invitation.status(), StatusCode::CREATED);
        let invitation: WorkspaceInvitationSummary = decode(invitation).await;
        assert_eq!(
            invitation.status,
            shared::WorkspaceInvitationStatus::Activated
        );

        let member_session = login(&app, "member@example.test").await;
        let member_handle = member_session.session_handle.0;
        let member_context = send(
            &app,
            Method::POST,
            "/account/session/resolve",
            Some(json!({"session_handle":member_handle})),
            None,
        )
        .await;
        let member_context: AccountContext = decode(member_context).await;
        assert_eq!(member_context.workspaces.len(), 2);
        let invited_user = member_context
            .workspaces
            .iter()
            .find(|membership| membership.workspace.id.0 == owner_workspace)
            .unwrap()
            .user
            .clone();

        sqlx::raw_sql(&format!(
            "INSERT INTO realms(id,workspace_id,slug,name,issuer,security_config)
             VALUES('rlm_assignment','{owner_workspace}','assignment','Assignment',
                    'https://assignment.example.test','{{}}');
             INSERT INTO oauth_clients(
                id,realm_id,workspace_id,name,client_type,token_endpoint_auth_method,grant_types
             ) VALUES('cli_assignment','rlm_assignment','{owner_workspace}','Assignment Client',
                      'public','none',ARRAY['authorization_code']);"
        ))
        .execute(&pool)
        .await
        .unwrap();

        let owner_session = login(&app, "owner@example.test").await.session_handle.0;
        let assignment = send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{owner_workspace}/clients/cli_assignment/user-assignments"),
            Some(json!({
                "workspace_user_id":invited_user.id.0,
                "expected_user_revision":invited_user.revision,
                "metadata":{"plan":"test"}
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(assignment.status(), StatusCode::CREATED);
        let assignment: ClientUserAssignmentSummary = decode(assignment).await;

        let member_role_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM workspace_user_role_assignments assignment
             JOIN workspace_users workspace_user ON workspace_user.id=assignment.workspace_user_id
             WHERE workspace_user.account_id=$1 AND workspace_user.workspace_id=$2
               AND assignment.revoked_at IS NULL",
        )
        .bind(&member_account_id)
        .bind(&owner_workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(member_role_count, 0);

        let member_session = login(&app, "member@example.test").await.session_handle.0;
        let access = send(
            &app,
            Method::POST,
            "/account/application-access/resolve",
            Some(json!({
                "account_session_handle":member_session,
                "realm_id":"rlm_assignment","client_id":"cli_assignment"
            })),
            None,
        )
        .await;
        assert_eq!(access.status(), StatusCode::OK);
        let _: ApplicationAccessResolution = decode(access).await;

        let owner_application_session = login(&app, "owner@example.test").await.session_handle.0;
        let owner_application = send(
            &app,
            Method::POST,
            "/account/application-access/resolve",
            Some(json!({
                "account_session_handle":owner_application_session,
                "realm_id":"rlm_assignment","client_id":"cli_assignment"
            })),
            None,
        )
        .await;
        assert_eq!(owner_application.status(), StatusCode::NOT_FOUND);

        let owner_session = login(&app, "owner@example.test").await.session_handle.0;
        let revoked = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{owner_workspace}/clients/cli_assignment/user-assignments/{}/revoke",
                assignment.id.0
            ),
            Some(json!({"expected_revision":assignment.revision})),
            Some(&owner_session),
        )
        .await;
        assert_eq!(revoked.status(), StatusCode::OK);

        let member_session = login(&app, "member@example.test").await.session_handle.0;
        let denied = send(
            &app,
            Method::POST,
            "/account/application-access/resolve",
            Some(json!({
                "account_session_handle":member_session,
                "realm_id":"rlm_assignment","client_id":"cli_assignment"
            })),
            None,
        )
        .await;
        assert_eq!(denied.status(), StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn client_assignment_management_is_scoped_revisioned_and_audited(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool.clone(), communication.clone());
        let owner = signup(&app, &communication, "owner@example.test", "Owner Space").await;
        signup(&app, &communication, "member@example.test", "Member Space").await;
        let owner_workspace = owner.workspace.unwrap().id.0;
        let owner_session = login(&app, "owner@example.test").await.session_handle.0;
        let invitation = send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{owner_workspace}/invitations"),
            Some(json!({
                "email":"member@example.test",
                "intended_membership_role":"member",
                "role_ids":[],
                "grants":[]
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(invitation.status(), StatusCode::CREATED);

        let member_session = login(&app, "member@example.test").await.session_handle.0;
        let context = send(
            &app,
            Method::POST,
            "/account/session/resolve",
            Some(json!({"session_handle":member_session})),
            None,
        )
        .await;
        let context: AccountContext = decode(context).await;
        let invited_user = context
            .workspaces
            .iter()
            .find(|membership| membership.workspace.id.0 == owner_workspace)
            .unwrap()
            .user
            .clone();
        let foreign_user = context
            .workspaces
            .iter()
            .find(|membership| membership.workspace.id.0 != owner_workspace)
            .unwrap()
            .user
            .clone();

        sqlx::raw_sql(&format!(
            "INSERT INTO realms(id,workspace_id,slug,name,issuer,security_config)
             VALUES('rlm_assignment_lifecycle','{owner_workspace}','assignment-lifecycle',
                    'Assignment Lifecycle','https://assignment-lifecycle.example.test','{{}}');
             INSERT INTO oauth_clients(
                id,realm_id,workspace_id,name,client_type,token_endpoint_auth_method,grant_types
             ) VALUES('cli_assignment_lifecycle','rlm_assignment_lifecycle','{owner_workspace}',
                      'Assignment Lifecycle Client','public','none',ARRAY['authorization_code']);"
        ))
        .execute(&pool)
        .await
        .unwrap();

        let foreign = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{owner_workspace}/clients/cli_assignment_lifecycle/user-assignments"
            ),
            Some(json!({
                "workspace_user_id":foreign_user.id.0,
                "expected_user_revision":foreign_user.revision
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(foreign.status(), StatusCode::NOT_FOUND);

        let created = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{owner_workspace}/clients/cli_assignment_lifecycle/user-assignments"
            ),
            Some(json!({
                "workspace_user_id":invited_user.id.0,
                "expected_user_revision":invited_user.revision,
                "metadata":{"tier":"one"}
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);
        let created: ClientUserAssignmentSummary = decode(created).await;

        let duplicate = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{owner_workspace}/clients/cli_assignment_lifecycle/user-assignments"
            ),
            Some(json!({
                "workspace_user_id":invited_user.id.0,
                "expected_user_revision":invited_user.revision
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(duplicate.status(), StatusCode::CONFLICT);

        let invalid_filter = send(
            &app,
            Method::GET,
            &format!(
                "/v1/workspaces/{owner_workspace}/clients/cli_assignment_lifecycle/user-assignments?status=disabled"
            ),
            None,
            Some(&owner_session),
        )
        .await;
        assert_eq!(invalid_filter.status(), StatusCode::BAD_REQUEST);

        let stale_update = send(
            &app,
            Method::PATCH,
            &format!(
                "/v1/workspaces/{owner_workspace}/clients/cli_assignment_lifecycle/user-assignments/{}",
                created.id.0
            ),
            Some(json!({
                "expected_revision":created.revision + 1,
                "metadata":{"tier":"stale"}
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(stale_update.status(), StatusCode::CONFLICT);

        let updated = send(
            &app,
            Method::PATCH,
            &format!(
                "/v1/workspaces/{owner_workspace}/clients/cli_assignment_lifecycle/user-assignments/{}",
                created.id.0
            ),
            Some(json!({
                "expected_revision":created.revision,
                "metadata":{"tier":"two"}
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(updated.status(), StatusCode::OK);
        let updated: ClientUserAssignmentSummary = decode(updated).await;

        let stale_revoke = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{owner_workspace}/clients/cli_assignment_lifecycle/user-assignments/{}/revoke",
                created.id.0
            ),
            Some(json!({"expected_revision":updated.revision + 1})),
            Some(&owner_session),
        )
        .await;
        assert_eq!(stale_revoke.status(), StatusCode::CONFLICT);
        let revoked = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{owner_workspace}/clients/cli_assignment_lifecycle/user-assignments/{}/revoke",
                created.id.0
            ),
            Some(json!({"expected_revision":updated.revision})),
            Some(&owner_session),
        )
        .await;
        assert_eq!(revoked.status(), StatusCode::OK);

        let denied = send(
            &app,
            Method::POST,
            "/account/application-access/resolve",
            Some(json!({
                "account_session_handle":member_session,
                "realm_id":"rlm_assignment_lifecycle",
                "client_id":"cli_assignment_lifecycle"
            })),
            None,
        )
        .await;
        assert_eq!(denied.status(), StatusCode::NOT_FOUND);

        sqlx::query(
            "UPDATE oauth_clients SET status='disabled' WHERE id='cli_assignment_lifecycle'",
        )
        .execute(&pool)
        .await
        .unwrap();
        let disabled_client = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{owner_workspace}/clients/cli_assignment_lifecycle/user-assignments"
            ),
            Some(json!({
                "workspace_user_id":invited_user.id.0,
                "expected_user_revision":invited_user.revision
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(disabled_client.status(), StatusCode::NOT_FOUND);
        sqlx::query("UPDATE oauth_clients SET status='active' WHERE id='cli_assignment_lifecycle'")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE realms SET status='disabled' WHERE id='rlm_assignment_lifecycle'")
            .execute(&pool)
            .await
            .unwrap();
        let disabled_realm = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{owner_workspace}/clients/cli_assignment_lifecycle/user-assignments"
            ),
            Some(json!({
                "workspace_user_id":invited_user.id.0,
                "expected_user_revision":invited_user.revision
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(disabled_realm.status(), StatusCode::NOT_FOUND);
        sqlx::query("UPDATE realms SET status='active' WHERE id='rlm_assignment_lifecycle'")
            .execute(&pool)
            .await
            .unwrap();

        let disabled_user = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{owner_workspace}/users/{}/disable",
                invited_user.id.0
            ),
            Some(json!({"expected_revision":invited_user.revision})),
            Some(&owner_session),
        )
        .await;
        assert_eq!(disabled_user.status(), StatusCode::OK);
        let disabled_assignment = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{owner_workspace}/clients/cli_assignment_lifecycle/user-assignments"
            ),
            Some(json!({
                "workspace_user_id":invited_user.id.0,
                "expected_user_revision":invited_user.revision + 1
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(disabled_assignment.status(), StatusCode::NOT_FOUND);

        let audit: (i64, i64, i64) = sqlx::query_as(
            "SELECT COUNT(*),
                    COUNT(*) FILTER (WHERE actor_account_id IS NOT NULL),
                    COUNT(*) FILTER (WHERE actor_workspace_user_id IS NOT NULL)
             FROM unified_audit_events
             WHERE workspace_id=$1 AND object_id=$2
               AND event_type IN (
                 'client_user_assignment.created',
                 'client_user_assignment.updated',
                 'client_user_assignment.revoked'
               )",
        )
        .bind(&owner_workspace)
        .bind(created.id.as_ref())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(audit, (3, 3, 3));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn pending_invitation_activates_after_verification_and_workspace_selection_is_scoped(
        pool: PgPool,
    ) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool.clone(), communication.clone());
        let owner = signup(&app, &communication, "owner@example.test", "Owner Space").await;
        let owner_workspace = owner.workspace.unwrap().id.0;
        let owner_session = login(&app, "owner@example.test").await.session_handle.0;

        let invitation = send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{owner_workspace}/invitations"),
            Some(json!({
                "email":"invited@example.test",
                "intended_membership_role":"member",
                "role_ids":[],
                "grants":[]
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(invitation.status(), StatusCode::CREATED);
        let invitation: WorkspaceInvitationSummary = decode(invitation).await;
        assert_eq!(
            invitation.status,
            shared::WorkspaceInvitationStatus::Pending
        );

        let start = send(
            &app,
            Method::POST,
            "/account/signup/start",
            Some(json!({
                "email":"invited@example.test",
                "display_name":"Invited User",
                "workspace_name":"Personal Space",
                "password":PASSWORD
            })),
            None,
        )
        .await;
        assert_eq!(start.status(), StatusCode::ACCEPTED);
        let token = latest_token(&communication, "verify_signup");
        let verified = send(
            &app,
            Method::POST,
            "/account/signup/verify",
            Some(json!({"token":token})),
            None,
        )
        .await;
        assert_eq!(verified.status(), StatusCode::OK);

        let invited_session = login(&app, "invited@example.test").await.session_handle.0;
        let context = send(
            &app,
            Method::POST,
            "/account/session/resolve",
            Some(json!({"session_handle":invited_session})),
            None,
        )
        .await;
        assert_eq!(context.status(), StatusCode::OK);
        let context: AccountContext = decode(context).await;
        assert_eq!(context.workspaces.len(), 2);
        assert!(context.selected_workspace.is_none());

        let selected = send(
            &app,
            Method::POST,
            "/v1/account-context/select-workspace",
            Some(json!({"workspace_id":owner_workspace})),
            Some(&invited_session),
        )
        .await;
        assert_eq!(selected.status(), StatusCode::OK);
        let selected: AccountContext = decode(selected).await;
        assert_eq!(
            selected.selected_workspace.unwrap().workspace.id.0,
            owner_workspace
        );

        let foreign = send(
            &app,
            Method::POST,
            "/v1/account-context/select-workspace",
            Some(json!({"workspace_id":"wsp_not_visible"})),
            Some(&invited_session),
        )
        .await;
        assert_eq!(foreign.status(), StatusCode::NOT_FOUND);

        let stored_status: String =
            sqlx::query_scalar("SELECT status FROM workspace_membership_invitations WHERE id=$1")
                .bind(invitation.id.as_ref())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(stored_status, "activated");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn signup_verification_has_one_winner_under_concurrency(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool.clone(), communication.clone());
        let started = send(
            &app,
            Method::POST,
            "/account/signup/start",
            Some(json!({
                "email":"race@example.test",
                "display_name":"Race User",
                "workspace_name":"Race Space",
                "password":PASSWORD
            })),
            None,
        )
        .await;
        assert_eq!(started.status(), StatusCode::ACCEPTED);
        let token = latest_token(&communication, "verify_signup");
        let first_app = app.clone();
        let second_app = app.clone();
        let first_token = token.clone();
        let (first, second) = tokio::join!(
            send(
                &first_app,
                Method::POST,
                "/account/signup/verify",
                Some(json!({"token":first_token})),
                None,
            ),
            send(
                &second_app,
                Method::POST,
                "/account/signup/verify",
                Some(json!({"token":token})),
                None,
            )
        );
        let statuses = [first.status(), second.status()];
        assert_eq!(
            statuses
                .iter()
                .filter(|status| **status == StatusCode::OK)
                .count(),
            1
        );
        assert_eq!(
            statuses
                .iter()
                .filter(|status| **status == StatusCode::UNAUTHORIZED)
                .count(),
            1
        );

        let counts: (i64, i64, i64) = sqlx::query_as(
            "SELECT
                (SELECT COUNT(*) FROM account_identifiers WHERE normalized_value='race@example.test'),
                (SELECT COUNT(*) FROM customer_workspaces WHERE name='Race Space'),
                (SELECT COUNT(*) FROM pending_account_signups
                    WHERE normalized_email='race@example.test' AND consumed_at IS NOT NULL)",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(counts, (1, 1, 1));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn account_authentication_is_rate_limited_and_logout_is_idempotent(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let state = test_state(pool.clone(), communication.clone(), 2);
        let app = legacy_compatibility_test_router(state);
        signup(&app, &communication, "rate@example.test", "Rate Space").await;

        for _ in 0..2 {
            let denied = send(
                &app,
                Method::POST,
                "/account/authenticate",
                Some(json!({"email":"rate@example.test","password":"wrong password value"})),
                None,
            )
            .await;
            assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        }
        let blocked_correct = send(
            &app,
            Method::POST,
            "/account/authenticate",
            Some(json!({"email":"rate@example.test","password":PASSWORD})),
            None,
        )
        .await;
        assert_eq!(blocked_correct.status(), StatusCode::UNAUTHORIZED);

        sqlx::query("DELETE FROM account_auth_attempts")
            .execute(&pool)
            .await
            .unwrap();
        let handle = login(&app, "rate@example.test").await.session_handle.0;
        for _ in 0..2 {
            let logout = send(
                &app,
                Method::POST,
                "/account/session/logout",
                Some(json!({"session_handle":handle})),
                None,
            )
            .await;
            assert_eq!(logout.status(), StatusCode::OK);
        }
        let resolved = send(
            &app,
            Method::POST,
            "/account/session/resolve",
            Some(json!({"session_handle":handle})),
            None,
        )
        .await;
        assert_eq!(resolved.status(), StatusCode::UNAUTHORIZED);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn workspace_user_lifecycle_is_scoped_and_realm_subjects_reject_foreign_links(
        pool: PgPool,
    ) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool.clone(), communication.clone());
        let owner = signup(&app, &communication, "owner@example.test", "Owner Space").await;
        let member = signup(&app, &communication, "member@example.test", "Member Space").await;
        let owner_workspace = owner.workspace.unwrap().id.0;
        let member_workspace = member.workspace.unwrap().id.0;
        let owner_session = login(&app, "owner@example.test").await.session_handle.0;

        let invited = send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{owner_workspace}/invitations"),
            Some(json!({
                "email":"member@example.test",
                "intended_membership_role":"member",
                "role_ids":[],
                "grants":[]
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(invited.status(), StatusCode::CREATED);

        let member_session = login(&app, "member@example.test").await.session_handle.0;
        let member_context = send(
            &app,
            Method::POST,
            "/account/session/resolve",
            Some(json!({"session_handle":member_session})),
            None,
        )
        .await;
        let member_context: AccountContext = decode(member_context).await;
        let invited_user = member_context
            .workspaces
            .iter()
            .find(|membership| membership.workspace.id.0 == owner_workspace)
            .unwrap()
            .user
            .clone();
        let personal_user = member_context
            .workspaces
            .iter()
            .find(|membership| membership.workspace.id.0 == member_workspace)
            .unwrap()
            .user
            .clone();

        sqlx::query(
            "INSERT INTO realms(id,workspace_id,slug,name,issuer,security_config)
             VALUES('rlm_owner_scope',$1,'owner-scope','Owner Scope',
                    'https://owner-scope.example.test','{}')",
        )
        .bind(&owner_workspace)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO oauth_clients(
                id,realm_id,workspace_id,name,client_type,token_endpoint_auth_method,grant_types
             ) VALUES('cli_owner_scope','rlm_owner_scope',$1,'Owner Scope Client',
                      'public','none',ARRAY['authorization_code'])",
        )
        .bind(&owner_workspace)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO realms(id,workspace_id,slug,name,issuer,security_config)
             VALUES('rlm_member_scope',$1,'member-scope','Member Scope',
                    'https://member-scope.example.test','{}')",
        )
        .bind(&member_workspace)
        .execute(&pool)
        .await
        .unwrap();

        let foreign_realm = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{owner_workspace}/users/{}/realm-subjects",
                invited_user.id.0
            ),
            Some(json!({
                "realm_id":"rlm_member_scope",
                "expected_user_revision":invited_user.revision
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(foreign_realm.status(), StatusCode::NOT_FOUND);
        let foreign_user = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{owner_workspace}/users/{}/realm-subjects",
                personal_user.id.0
            ),
            Some(json!({
                "realm_id":"rlm_owner_scope",
                "expected_user_revision":personal_user.revision
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(foreign_user.status(), StatusCode::NOT_FOUND);

        let subject = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{owner_workspace}/users/{}/realm-subjects",
                invited_user.id.0
            ),
            Some(json!({
                "realm_id":"rlm_owner_scope",
                "expected_user_revision":invited_user.revision
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(subject.status(), StatusCode::CREATED);

        let detail = send(
            &app,
            Method::GET,
            &format!(
                "/v1/workspaces/{owner_workspace}/users/{}",
                invited_user.id.0
            ),
            None,
            Some(&owner_session),
        )
        .await;
        assert_eq!(detail.status(), StatusCode::OK);
        let detail: shared::WorkspaceUserDetail = decode(detail).await;
        let assignment = send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{owner_workspace}/clients/cli_owner_scope/user-assignments"),
            Some(json!({
                "workspace_user_id":invited_user.id.0,
                "expected_user_revision":detail.user.revision
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(assignment.status(), StatusCode::CREATED);

        let selected = send(
            &app,
            Method::POST,
            "/v1/account-context/select-workspace",
            Some(json!({"workspace_id":owner_workspace})),
            Some(&member_session),
        )
        .await;
        assert_eq!(selected.status(), StatusCode::OK);

        let detail = send(
            &app,
            Method::GET,
            &format!(
                "/v1/workspaces/{owner_workspace}/users/{}",
                invited_user.id.0
            ),
            None,
            Some(&owner_session),
        )
        .await;
        let detail: shared::WorkspaceUserDetail = decode(detail).await;
        let disabled = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{owner_workspace}/users/{}/disable",
                invited_user.id.0
            ),
            Some(json!({"expected_revision":detail.user.revision})),
            Some(&owner_session),
        )
        .await;
        assert_eq!(disabled.status(), StatusCode::OK);
        let disabled: shared::WorkspaceUserDetail = decode(disabled).await;
        assert_eq!(disabled.user.status, shared::WorkspaceUserStatus::Disabled);

        let still_authenticated = send(
            &app,
            Method::POST,
            "/account/session/resolve",
            Some(json!({"session_handle":member_session})),
            None,
        )
        .await;
        assert_eq!(still_authenticated.status(), StatusCode::OK);
        let still_authenticated: AccountContext = decode(still_authenticated).await;
        assert!(still_authenticated.selected_workspace.is_none());
        assert_eq!(
            still_authenticated.account.status,
            shared::AccountStatus::Active
        );

        let denied_workspace = send(
            &app,
            Method::POST,
            "/v1/account-context/select-workspace",
            Some(json!({"workspace_id":owner_workspace})),
            Some(&member_session),
        )
        .await;
        assert_eq!(denied_workspace.status(), StatusCode::NOT_FOUND);
        let personal_workspace = send(
            &app,
            Method::POST,
            "/v1/account-context/select-workspace",
            Some(json!({"workspace_id":member_workspace})),
            Some(&member_session),
        )
        .await;
        assert_eq!(personal_workspace.status(), StatusCode::OK);

        let states: (String, String) = sqlx::query_as(
            "SELECT
                (SELECT status FROM realm_user_subjects
                    WHERE workspace_id=$1 AND workspace_user_id=$2),
                (SELECT status FROM client_user_assignments
                    WHERE workspace_id=$1 AND workspace_user_id=$2)",
        )
        .bind(&owner_workspace)
        .bind(invited_user.id.as_ref())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(states, ("disabled".into(), "revoked".into()));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn signup_resend_rotates_the_secret_without_disclosing_unknown_accounts(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool, communication.clone());
        let started = send(
            &app,
            Method::POST,
            "/account/signup/start",
            Some(json!({
                "email":"resend@example.test",
                "display_name":"Resend User",
                "workspace_name":"Resend Space",
                "password":PASSWORD
            })),
            None,
        )
        .await;
        assert_eq!(started.status(), StatusCode::ACCEPTED);
        let first_token = latest_token(&communication, "verify_signup");

        let resend = send(
            &app,
            Method::POST,
            "/account/signup/resend",
            Some(json!({"email":"resend@example.test"})),
            None,
        )
        .await;
        assert_eq!(resend.status(), StatusCode::ACCEPTED);
        let second_token = latest_token(&communication, "verify_signup");
        assert_ne!(first_token, second_token);

        let replaced = send(
            &app,
            Method::POST,
            "/account/signup/verify",
            Some(json!({"token":first_token})),
            None,
        )
        .await;
        assert_eq!(replaced.status(), StatusCode::UNAUTHORIZED);
        let current = send(
            &app,
            Method::POST,
            "/account/signup/verify",
            Some(json!({"token":second_token})),
            None,
        )
        .await;
        assert_eq!(current.status(), StatusCode::OK);

        let messages_before = communication.messages().len();
        let unknown = send(
            &app,
            Method::POST,
            "/account/signup/resend",
            Some(json!({"email":"unknown@example.test"})),
            None,
        )
        .await;
        assert_eq!(unknown.status(), StatusCode::ACCEPTED);
        assert_eq!(communication.messages().len(), messages_before);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn disabling_an_account_revokes_every_session_and_workspace_membership(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool.clone(), communication.clone());
        let administrator = signup(
            &app,
            &communication,
            "administrator@example.test",
            "Administrator Space",
        )
        .await;
        let target = signup(&app, &communication, "target@example.test", "Target Space").await;
        let administrator_account_id = administrator.account.unwrap().id.0;
        let target_account = target.account.unwrap();

        sqlx::query(
            "INSERT INTO workspace_users(
                id,workspace_id,account_id,display_name,membership_role,status
             ) VALUES(
                'wusr_platform_administrator','wsp_legacy_platform',$1,
                'Platform Administrator','member','active'
             )",
        )
        .bind(&administrator_account_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            // Platform authority is the one shape that carries no resource set.
            "INSERT INTO workspace_user_role_assignments(
                id,workspace_id,workspace_user_id,role_id,platform_scoped,
                created_by_account_id,created_by_workspace_user_id
             ) VALUES(
                'wra_platform_administrator','wsp_legacy_platform',
                'wusr_platform_administrator','rol_platform_administrator',TRUE,$1,
                'wusr_platform_administrator'
             )",
        )
        .bind(&administrator_account_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE authorization_state SET revision=revision+1,updated_at=NOW()
             WHERE singleton=TRUE",
        )
        .execute(&pool)
        .await
        .unwrap();

        let administrator_session = login(&app, "administrator@example.test")
            .await
            .session_handle
            .0;
        let selected = send(
            &app,
            Method::POST,
            "/v1/account-context/select-workspace",
            Some(json!({"workspace_id":"wsp_legacy_platform"})),
            Some(&administrator_session),
        )
        .await;
        assert_eq!(selected.status(), StatusCode::OK);
        let target_session = login(&app, "target@example.test").await.session_handle.0;

        let disabled = send(
            &app,
            Method::POST,
            &format!("/v1/accounts/{}/disable", target_account.id.0),
            Some(json!({"expected_revision":target_account.revision})),
            Some(&administrator_session),
        )
        .await;
        assert_eq!(disabled.status(), StatusCode::OK);
        let disabled: shared::AccountSummary = decode(disabled).await;
        assert_eq!(disabled.status, shared::AccountStatus::Disabled);

        let resolved = send(
            &app,
            Method::POST,
            "/account/session/resolve",
            Some(json!({"session_handle":target_session})),
            None,
        )
        .await;
        assert_eq!(resolved.status(), StatusCode::UNAUTHORIZED);
        let login_denied = send(
            &app,
            Method::POST,
            "/account/authenticate",
            Some(json!({"email":"target@example.test","password":PASSWORD})),
            None,
        )
        .await;
        assert_eq!(login_denied.status(), StatusCode::UNAUTHORIZED);

        let active_memberships: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM workspace_users WHERE account_id=$1 AND status='active'",
        )
        .bind(target_account.id.as_ref())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(active_memberships, 0);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn delegated_management_is_target_scoped_and_revocation_invalidates_access(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool.clone(), communication.clone());
        let owner = signup(&app, &communication, "owner@example.test", "Owner Space").await;
        let member = signup(&app, &communication, "member@example.test", "Member Space").await;
        let owner_workspace = owner.workspace.unwrap().id.0;
        let member_account_id = member.account.unwrap().id.0;
        let owner_session = login(&app, "owner@example.test").await.session_handle.0;

        let invitation = send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{owner_workspace}/invitations"),
            Some(json!({
                "email":"member@example.test",
                "intended_membership_role":"member",
                "role_ids":[],
                "grants":[]
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(invitation.status(), StatusCode::CREATED);

        let member_session = login(&app, "member@example.test").await.session_handle.0;
        let member_context = send(
            &app,
            Method::POST,
            "/account/session/resolve",
            Some(json!({"session_handle":member_session})),
            None,
        )
        .await;
        let member_context: AccountContext = decode(member_context).await;
        let member_user = member_context
            .workspaces
            .iter()
            .find(|membership| membership.workspace.id.0 == owner_workspace)
            .unwrap()
            .user
            .clone();

        sqlx::query(
            "INSERT INTO realms(id,workspace_id,slug,name,issuer,security_config)
             VALUES('rlm_delegated',$1,'delegated','Delegated',
                    'https://delegated.example.test','{}')",
        )
        .bind(&owner_workspace)
        .execute(&pool)
        .await
        .unwrap();

        let assigned = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{owner_workspace}/users/{}/roles",
                member_user.id.0
            ),
            Some(json!({
                "role_id":"rol_developer",
                // BREAKING: targeting moved from a single resource to a named resource set. The
                // built-in "Entire workspace" set exists from the moment a Workspace is created.
                "resource_set_id": built_in_resource_set(&pool, &owner_workspace).await,
                "expected_user_revision":member_user.revision
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(assigned.status(), StatusCode::CREATED);
        let assigned: WorkspaceUserRoleAssignmentSummary = decode(assigned).await;

        let selected = send(
            &app,
            Method::POST,
            "/v1/account-context/select-workspace",
            Some(json!({"workspace_id":owner_workspace})),
            Some(&member_session),
        )
        .await;
        assert_eq!(selected.status(), StatusCode::OK);

        let created = send(
            &app,
            Method::POST,
            "/v1/realms/rlm_delegated/clients",
            Some(json!({
                "name":"Delegated Client",
                "client_type":"public",
                "token_endpoint_auth_method":"none",
                "grant_types":["authorization_code"]
            })),
            Some(&member_session),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);
        let created: shared::OAuthClient = decode(created).await;
        let attribution: (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT created_by_account_id,created_by_workspace_user_id
             FROM oauth_clients WHERE id=$1",
        )
        .bind(&created.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(attribution.0.as_deref(), Some(member_account_id.as_str()));
        assert_eq!(attribution.1.as_deref(), Some(member_user.id.as_ref()));

        let stale_revoke = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{owner_workspace}/users/{}/roles/{}/revoke",
                member_user.id.0, assigned.id.0
            ),
            Some(json!({"expected_revision":assigned.revision + 1})),
            Some(&owner_session),
        )
        .await;
        assert_eq!(stale_revoke.status(), StatusCode::CONFLICT);

        let revoked = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{owner_workspace}/users/{}/roles/{}/revoke",
                member_user.id.0, assigned.id.0
            ),
            Some(json!({"expected_revision":assigned.revision})),
            Some(&owner_session),
        )
        .await;
        assert_eq!(revoked.status(), StatusCode::NO_CONTENT);

        let denied_after_revoke = send(
            &app,
            Method::GET,
            &format!("/v1/realms/rlm_delegated/clients/{}", created.id),
            None,
            Some(&member_session),
        )
        .await;
        assert_eq!(denied_after_revoke.status(), StatusCode::FORBIDDEN);

        let current_revision: i64 = sqlx::query_scalar(
            "SELECT revision FROM workspace_users WHERE workspace_id=$1 AND id=$2",
        )
        .bind(&owner_workspace)
        .bind(member_user.id.as_ref())
        .fetch_one(&pool)
        .await
        .unwrap();
        let client_grant = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{owner_workspace}/users/{}/grants",
                member_user.id.0
            ),
            Some(json!({
                "target":{
                    "kind":"client",
                    "realm_id":"rlm_delegated",
                    "client_id":created.id
                },
                "permissions":["client:read"],
                "expected_user_revision":current_revision
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(client_grant.status(), StatusCode::CREATED);

        let allowed_client = send(
            &app,
            Method::GET,
            &format!("/v1/realms/rlm_delegated/clients/{}", created.id),
            None,
            Some(&member_session),
        )
        .await;
        assert_eq!(allowed_client.status(), StatusCode::OK);

        let owner_client = send(
            &app,
            Method::POST,
            "/v1/realms/rlm_delegated/clients",
            Some(json!({
                "name":"Owner Client",
                "client_type":"public",
                "token_endpoint_auth_method":"none",
                "grant_types":["authorization_code"]
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(owner_client.status(), StatusCode::CREATED);
        let owner_client: shared::OAuthClient = decode(owner_client).await;
        let denied_other_client = send(
            &app,
            Method::GET,
            &format!("/v1/realms/rlm_delegated/clients/{}", owner_client.id),
            None,
            Some(&member_session),
        )
        .await;
        assert_eq!(denied_other_client.status(), StatusCode::FORBIDDEN);

        let current_revision: i64 = sqlx::query_scalar(
            "SELECT revision FROM workspace_users WHERE workspace_id=$1 AND id=$2",
        )
        .bind(&owner_workspace)
        .bind(member_user.id.as_ref())
        .fetch_one(&pool)
        .await
        .unwrap();
        let grant_manager = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{owner_workspace}/users/{}/grants",
                member_user.id.0
            ),
            Some(json!({
                "target":{"kind":"realm","realm_id":"rlm_delegated"},
                "permissions":["grant:write"],
                "expected_user_revision":current_revision
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(grant_manager.status(), StatusCode::CREATED);

        let current_revision: i64 = sqlx::query_scalar(
            "SELECT revision FROM workspace_users WHERE workspace_id=$1 AND id=$2",
        )
        .bind(&owner_workspace)
        .bind(member_user.id.as_ref())
        .fetch_one(&pool)
        .await
        .unwrap();
        let escalation = send(
            &app,
            Method::POST,
            &format!(
                "/v1/workspaces/{owner_workspace}/users/{}/grants",
                member_user.id.0
            ),
            Some(json!({
                "target":{"kind":"realm","realm_id":"rlm_delegated"},
                "permissions":["audit:read"],
                "expected_user_revision":current_revision
            })),
            Some(&member_session),
        )
        .await;
        assert_eq!(escalation.status(), StatusCode::NOT_FOUND);

        let audit_attribution: (i64, i64, i64, i64) = sqlx::query_as(
            "SELECT COUNT(*),
                    COUNT(*) FILTER (WHERE actor_account_id IS NOT NULL),
                    COUNT(*) FILTER (WHERE actor_workspace_user_id IS NOT NULL),
                    COUNT(*) FILTER (WHERE authorization_revision IS NOT NULL)
             FROM unified_audit_events
             WHERE workspace_id=$1 AND event_type IN (
                'workspace_invitation.activated',
                'workspace_user.role.assigned',
                'workspace_user.role.revoked',
                'workspace_user.grant.created'
             )",
        )
        .bind(&owner_workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(audit_attribution.0 >= 5);
        assert_eq!(audit_attribution.1, audit_attribution.0);
        assert_eq!(audit_attribution.2, audit_attribution.0);
        assert_eq!(audit_attribution.3, audit_attribution.0);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn concurrent_workspace_membership_changes_have_one_winner(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = test_app(pool.clone(), communication.clone());
        let owner = signup(&app, &communication, "owner@example.test", "Owner Space").await;
        signup(&app, &communication, "member@example.test", "Member Space").await;
        let owner_workspace = owner.workspace.unwrap().id.0;
        let owner_session = login(&app, "owner@example.test").await.session_handle.0;
        let invitation = send(
            &app,
            Method::POST,
            &format!("/v1/workspaces/{owner_workspace}/invitations"),
            Some(json!({
                "email":"member@example.test",
                "intended_membership_role":"member",
                "role_ids":[],
                "grants":[]
            })),
            Some(&owner_session),
        )
        .await;
        assert_eq!(invitation.status(), StatusCode::CREATED);
        let member: (String, i64) = sqlx::query_as(
            "SELECT workspace_user.id,workspace_user.revision
             FROM workspace_users workspace_user
             JOIN account_identifiers identifier ON identifier.account_id=workspace_user.account_id
             WHERE workspace_user.workspace_id=$1
               AND identifier.normalized_value='member@example.test'",
        )
        .bind(&owner_workspace)
        .fetch_one(&pool)
        .await
        .unwrap();

        let uri = format!(
            "/v1/workspaces/{owner_workspace}/users/{}/disable",
            member.0
        );
        let first_app = app.clone();
        let second_app = app.clone();
        let first_uri = uri.clone();
        let first_session = owner_session.clone();
        let expected_revision = member.1;
        let (first, second) = tokio::join!(
            send(
                &first_app,
                Method::POST,
                &first_uri,
                Some(json!({"expected_revision":expected_revision})),
                Some(&first_session),
            ),
            send(
                &second_app,
                Method::POST,
                &uri,
                Some(json!({"expected_revision":expected_revision})),
                Some(&owner_session),
            )
        );
        let statuses = [first.status(), second.status()];
        assert_eq!(
            statuses
                .iter()
                .filter(|status| **status == StatusCode::OK)
                .count(),
            1
        );
        assert_eq!(
            statuses
                .iter()
                .filter(|status| {
                    matches!(**status, StatusCode::CONFLICT | StatusCode::NOT_FOUND)
                })
                .count(),
            1
        );
    }
}
