use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post, put},
};
use chrono::{DateTime, Utc};
use shared::{
    ConsolePermission, ManagementAccessGrantSummary, ManagementGrantStatus, ManagementTarget,
    PutManagementAccessGrantRequest, UpdateManagementAccessGrantRequest,
};
use sqlx::{Postgres, Transaction};

use crate::{
    AppState,
    audit::{self, AuditEvent, AuditMetadata},
    communication::{Communication, CommunicationKind},
    domain::{new_id, normalize_email},
    error::KernelError,
    operator::{ManagementContext, permission_from_code},
};

type PendingGrantRow = (String, String, String, DateTime<Utc>, DateTime<Utc>);

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/realms/{realm_id}/access-grants",
            get(list_realm_grants).post(create_realm_grant),
        )
        .route(
            "/realms/{realm_id}/access-grants/{grant_id}",
            put(update_realm_grant).delete(revoke_realm_grant),
        )
        .route(
            "/realms/{realm_id}/access-grants/{grant_id}/resend",
            post(resend_realm_invitation),
        )
        .route(
            "/realms/{realm_id}/clients/{client_id}/access-grants",
            get(list_client_grants).post(create_client_grant),
        )
        .route(
            "/realms/{realm_id}/clients/{client_id}/access-grants/{grant_id}",
            put(update_client_grant).delete(revoke_client_grant),
        )
        .route(
            "/realms/{realm_id}/clients/{client_id}/access-grants/{grant_id}/resend",
            post(resend_client_invitation),
        )
}

#[derive(Clone)]
struct Target {
    realm_id: String,
    client_id: Option<String>,
}

impl Target {
    fn kind(&self) -> &'static str {
        if self.client_id.is_some() {
            "client"
        } else {
            "realm"
        }
    }

    fn shared(&self) -> ManagementTarget {
        match &self.client_id {
            Some(client_id) => ManagementTarget::Client {
                realm_id: self.realm_id.clone(),
                client_id: client_id.clone(),
            },
            None => ManagementTarget::Realm {
                realm_id: self.realm_id.clone(),
            },
        }
    }
}

async fn require_owner(
    transaction: &mut Transaction<'_, Postgres>,
    context: &ManagementContext,
    target: &Target,
) -> Result<String, KernelError> {
    if context.legacy_bootstrap {
        return sqlx::query_scalar("SELECT workspace_id FROM realms WHERE id=$1")
            .bind(&target.realm_id)
            .fetch_optional(&mut **transaction)
            .await?
            .ok_or_else(|| KernelError::not_found("realm"));
    }
    let operator_id = context
        .operator_id
        .as_deref()
        .ok_or_else(KernelError::unauthorized)?;
    let workspace_id: Option<String> = sqlx::query_scalar(
        "SELECT r.workspace_id FROM authorization_state s JOIN realms r ON r.id=$3
         WHERE s.singleton=TRUE AND s.revision=$2
           AND ($4::TEXT IS NULL OR EXISTS(SELECT 1 FROM oauth_clients c
             WHERE c.realm_id=r.id AND c.id=$4))
           AND (EXISTS(SELECT 1 FROM customer_workspace_memberships m
             WHERE m.workspace_id=r.workspace_id AND m.operator_id=$1 AND m.role='owner'
               AND m.revoked_at IS NULL)
             OR EXISTS(SELECT 1 FROM operator_role_assignments a
               JOIN operator_role_permissions p ON p.role_id=a.role_id
               WHERE a.operator_id=$1 AND a.realm_id IS NULL AND a.revoked_at IS NULL
                 AND p.permission_code='platform_manage'))",
    )
    .bind(operator_id)
    .bind(context.authorization_revision)
    .bind(&target.realm_id)
    .bind(target.client_id.as_deref())
    .fetch_optional(&mut **transaction)
    .await?;
    workspace_id.ok_or_else(KernelError::forbidden)
}

fn validate_permissions(
    target: &Target,
    values: Vec<ConsolePermission>,
) -> Result<Vec<ConsolePermission>, KernelError> {
    let mut values = values;
    values.sort_by_key(|permission| permission.code());
    values.dedup();
    if values.is_empty() {
        return Err(KernelError::field_validation(
            "permissions",
            "at least one permission is required",
        ));
    }
    let allowed = |permission: ConsolePermission| {
        if target.client_id.is_some() {
            matches!(
                permission,
                ConsolePermission::ClientRead | ConsolePermission::ClientManage
            )
        } else {
            permission != ConsolePermission::PlatformManage
        }
    };
    if !values.iter().copied().all(allowed) {
        return Err(KernelError::field_validation(
            "permissions",
            "permission is not valid for this target",
        ));
    }
    for (read, manage) in [
        (ConsolePermission::RealmRead, ConsolePermission::RealmManage),
        (
            ConsolePermission::ClientRead,
            ConsolePermission::ClientManage,
        ),
        (
            ConsolePermission::ResourceRead,
            ConsolePermission::ResourceManage,
        ),
        (ConsolePermission::UserRead, ConsolePermission::UserManage),
        (ConsolePermission::AgentRead, ConsolePermission::AgentManage),
        (
            ConsolePermission::ServiceRead,
            ConsolePermission::ServiceManage,
        ),
        (
            ConsolePermission::WorkloadRead,
            ConsolePermission::WorkloadManage,
        ),
        (ConsolePermission::RoleRead, ConsolePermission::RoleManage),
        (ConsolePermission::GrantRead, ConsolePermission::GrantManage),
        (
            ConsolePermission::PolicyRead,
            ConsolePermission::PolicyManage,
        ),
        (
            ConsolePermission::RelationshipRead,
            ConsolePermission::RelationshipManage,
        ),
        (
            ConsolePermission::DelegationRead,
            ConsolePermission::DelegationManage,
        ),
        (
            ConsolePermission::ApprovalRead,
            ConsolePermission::ApprovalManage,
        ),
        (
            ConsolePermission::SessionRead,
            ConsolePermission::SessionRevoke,
        ),
        (ConsolePermission::KeysRead, ConsolePermission::KeysRotate),
        (
            ConsolePermission::ConnectionRead,
            ConsolePermission::ConnectionManage,
        ),
    ] {
        if values.contains(&manage) && !values.contains(&read) {
            return Err(KernelError::field_validation(
                "permissions",
                format!("{} requires {}", manage.code(), read.code()),
            ));
        }
    }
    if (values.contains(&ConsolePermission::UserCredentialsManage)
        || values.contains(&ConsolePermission::UserSessionRevoke)
        || values.contains(&ConsolePermission::UserSessionRevokeAll))
        && !values.contains(&ConsolePermission::UserRead)
    {
        return Err(KernelError::field_validation(
            "permissions",
            "User management permissions require user_read",
        ));
    }
    if values.contains(&ConsolePermission::DelegationRevoke)
        && !values.contains(&ConsolePermission::DelegationRead)
    {
        return Err(KernelError::field_validation(
            "permissions",
            "delegation_revoke requires delegation_read",
        ));
    }
    Ok(values)
}

async fn replace_permissions(
    transaction: &mut Transaction<'_, Postgres>,
    table: &str,
    foreign_key: &str,
    id: &str,
    permissions: &[ConsolePermission],
) -> Result<(), KernelError> {
    let delete_sql = format!("DELETE FROM {table} WHERE {foreign_key}=$1");
    sqlx::query(&delete_sql)
        .bind(id)
        .execute(&mut **transaction)
        .await?;
    let insert_sql = format!("INSERT INTO {table}({foreign_key},permission_code) VALUES($1,$2)");
    for permission in permissions {
        sqlx::query(&insert_sql)
            .bind(id)
            .bind(permission.code())
            .execute(&mut **transaction)
            .await?;
    }
    Ok(())
}

async fn create(
    state: &AppState,
    context: &ManagementContext,
    target: Target,
    input: PutManagementAccessGrantRequest,
) -> Result<ManagementAccessGrantSummary, KernelError> {
    let (_, email) = normalize_email(&input.email)?;
    let permissions = validate_permissions(&target, input.permissions)?;
    let creator = context
        .operator_id
        .as_deref()
        .ok_or_else(KernelError::unauthorized)?;
    let mut transaction = state.db().begin().await?;
    let workspace_id = require_owner(&mut transaction, context, &target).await?;
    let recipient: Option<String> = sqlx::query_scalar(
        "SELECT operator_id FROM operator_email_identifiers WHERE normalized_email=$1",
    )
    .bind(&email)
    .fetch_optional(&mut *transaction)
    .await?;
    let (id, status, expires_at, communication_kind) = if let Some(recipient) = recipient {
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT id FROM management_access_grants WHERE operator_id=$1 AND target_type=$2
             AND realm_id=$3 AND client_id IS NOT DISTINCT FROM $4 AND revoked_at IS NULL FOR UPDATE",
        )
        .bind(&recipient)
        .bind(target.kind())
        .bind(&target.realm_id)
        .bind(target.client_id.as_deref())
        .fetch_optional(&mut *transaction)
        .await?;
        let id = existing.unwrap_or_else(|| new_id("mag"));
        sqlx::query(
            "INSERT INTO management_access_grants
             (id,workspace_id,operator_id,target_type,realm_id,client_id,created_by_operator_id)
             VALUES($1,$2,$3,$4,$5,$6,$7)
             ON CONFLICT(id) DO UPDATE SET updated_at=NOW(),revoked_at=NULL",
        )
        .bind(&id)
        .bind(&workspace_id)
        .bind(recipient)
        .bind(target.kind())
        .bind(&target.realm_id)
        .bind(target.client_id.as_deref())
        .bind(creator)
        .execute(&mut *transaction)
        .await?;
        replace_permissions(
            &mut transaction,
            "management_access_grant_permissions",
            "grant_id",
            &id,
            &permissions,
        )
        .await?;
        (
            id,
            ManagementGrantStatus::Active,
            None,
            CommunicationKind::AccessGranted,
        )
    } else {
        let existing: Option<String> = sqlx::query_scalar(
            "SELECT id FROM pending_management_invitations WHERE normalized_email=$1
             AND target_type=$2 AND realm_id=$3 AND client_id IS NOT DISTINCT FROM $4
             AND revoked_at IS NULL AND activated_at IS NULL FOR UPDATE",
        )
        .bind(&email)
        .bind(target.kind())
        .bind(&target.realm_id)
        .bind(target.client_id.as_deref())
        .fetch_optional(&mut *transaction)
        .await?;
        let id = existing.unwrap_or_else(|| new_id("pmi"));
        let expires_at: DateTime<Utc> = sqlx::query_scalar(
            "INSERT INTO pending_management_invitations
             (id,normalized_email,workspace_id,target_type,realm_id,client_id,created_by_operator_id,expires_at)
             VALUES($1,$2,$3,$4,$5,$6,$7,NOW()+make_interval(secs=>$8))
             ON CONFLICT(id) DO UPDATE SET expires_at=EXCLUDED.expires_at,updated_at=NOW(),
               last_sent_at=NOW(),send_count=pending_management_invitations.send_count+1,revoked_at=NULL
             RETURNING expires_at",
        )
        .bind(&id)
        .bind(&email)
        .bind(&workspace_id)
        .bind(target.kind())
        .bind(&target.realm_id)
        .bind(target.client_id.as_deref())
        .bind(creator)
        .bind(i32::try_from(state.security().invitation_ttl_seconds).map_err(|_| KernelError::Internal)?)
        .fetch_one(&mut *transaction)
        .await?;
        replace_permissions(
            &mut transaction,
            "pending_management_invitation_permissions",
            "invitation_id",
            &id,
            &permissions,
        )
        .await?;
        (
            id,
            ManagementGrantStatus::Pending,
            Some(expires_at.to_rfc3339()),
            CommunicationKind::AccessInvitation,
        )
    };
    bump_and_audit(
        &mut transaction,
        context,
        &target,
        &id,
        "management.access.shared",
    )
    .await?;
    transaction.commit().await?;
    if let Err(error) = send_notice(state, email.clone(), communication_kind) {
        tracing::warn!(%error, "management access changed but communication was not delivered");
    }
    Ok(ManagementAccessGrantSummary {
        id,
        email,
        target: target.shared(),
        permissions,
        status,
        created_at: Utc::now().to_rfc3339(),
        expires_at,
    })
}

fn send_notice(
    state: &AppState,
    email: String,
    kind: CommunicationKind,
) -> Result<(), KernelError> {
    let mut url = state
        .security()
        .public_ui_origin
        .clone()
        .ok_or_else(|| KernelError::configuration("public UI origin is unavailable"))?;
    url.set_path(if matches!(kind, CommunicationKind::AccessInvitation) {
        "/signup"
    } else {
        "/console"
    });
    state.communication().send(&Communication {
        kind,
        recipient: email,
        action_url: url.into(),
    })
}

async fn bump_and_audit(
    transaction: &mut Transaction<'_, Postgres>,
    context: &ManagementContext,
    target: &Target,
    id: &str,
    event_type: &'static str,
) -> Result<(), KernelError> {
    sqlx::query(
        "UPDATE authorization_state SET revision=revision+1,updated_at=NOW() WHERE singleton=TRUE",
    )
    .execute(&mut **transaction)
    .await?;
    append_access_audit(transaction, context, target, id, event_type).await
}

async fn append_access_audit(
    transaction: &mut Transaction<'_, Postgres>,
    context: &ManagementContext,
    target: &Target,
    id: &str,
    event_type: &'static str,
) -> Result<(), KernelError> {
    let permission_codes: Vec<String> = sqlx::query_scalar(
        "SELECT permission_code FROM management_access_grant_permissions WHERE grant_id=$1
         UNION SELECT permission_code FROM pending_management_invitation_permissions WHERE invitation_id=$1
         ORDER BY permission_code",
    )
    .bind(id)
    .fetch_all(&mut **transaction)
    .await?;
    audit::append_with_actor(
        transaction,
        AuditEvent {
            realm_id: &target.realm_id,
            event_type,
            object_type: "management_access",
            object_id: id,
            metadata: AuditMetadata {
                kind: Some(target.kind().into()),
                related_id: target.client_id.clone(),
                permission_codes: Some(permission_codes),
                ..AuditMetadata::default()
            },
        },
        context.audit_actor(),
    )
    .await
}

async fn list(
    state: &AppState,
    context: &ManagementContext,
    target: Target,
) -> Result<Vec<ManagementAccessGrantSummary>, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_owner(&mut transaction, context, &target).await?;
    let expired: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM pending_management_invitations i WHERE i.target_type=$1
         AND i.realm_id=$2 AND i.client_id IS NOT DISTINCT FROM $3 AND i.revoked_at IS NULL
         AND i.activated_at IS NULL AND i.expires_at<=NOW() FOR UPDATE",
    )
    .bind(target.kind())
    .bind(&target.realm_id)
    .bind(target.client_id.as_deref())
    .fetch_all(&mut *transaction)
    .await?;
    for invitation_id in expired {
        let recorded: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM audit_events WHERE realm_id=$1
             AND event_type='management.invitation.expired' AND object_id=$2)",
        )
        .bind(&target.realm_id)
        .bind(&invitation_id)
        .fetch_one(&mut *transaction)
        .await?;
        if !recorded {
            append_access_audit(
                &mut transaction,
                context,
                &target,
                &invitation_id,
                "management.invitation.expired",
            )
            .await?;
        }
    }
    transaction.commit().await?;
    let active: Vec<(String, String, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT g.id,e.normalized_email,p.permission_code,g.created_at
         FROM management_access_grants g JOIN operator_email_identifiers e ON e.operator_id=g.operator_id
         JOIN management_access_grant_permissions p ON p.grant_id=g.id
         WHERE g.target_type=$1 AND g.realm_id=$2 AND g.client_id IS NOT DISTINCT FROM $3
           AND g.revoked_at IS NULL ORDER BY g.created_at,g.id,p.permission_code",
    )
    .bind(target.kind())
    .bind(&target.realm_id)
    .bind(target.client_id.as_deref())
    .fetch_all(state.db())
    .await?;
    let pending: Vec<PendingGrantRow> = sqlx::query_as(
        "SELECT i.id,i.normalized_email,p.permission_code,i.created_at,i.expires_at
         FROM pending_management_invitations i
         JOIN pending_management_invitation_permissions p ON p.invitation_id=i.id
         WHERE i.target_type=$1 AND i.realm_id=$2 AND i.client_id IS NOT DISTINCT FROM $3
           AND i.revoked_at IS NULL AND i.activated_at IS NULL
         ORDER BY i.created_at,i.id,p.permission_code",
    )
    .bind(target.kind())
    .bind(&target.realm_id)
    .bind(target.client_id.as_deref())
    .fetch_all(state.db())
    .await?;
    let mut summaries = Vec::new();
    for (id, email, code, created_at) in active {
        push_summary(
            &mut summaries,
            &target,
            id,
            email,
            code,
            created_at,
            None,
            ManagementGrantStatus::Active,
        );
    }
    for (id, email, code, created_at, expires_at) in pending {
        let status = if expires_at <= state.now() {
            ManagementGrantStatus::Expired
        } else {
            ManagementGrantStatus::Pending
        };
        push_summary(
            &mut summaries,
            &target,
            id,
            email,
            code,
            created_at,
            Some(expires_at),
            status,
        );
    }
    Ok(summaries)
}

#[allow(clippy::too_many_arguments)]
fn push_summary(
    values: &mut Vec<ManagementAccessGrantSummary>,
    target: &Target,
    id: String,
    email: String,
    code: String,
    created_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    status: ManagementGrantStatus,
) {
    let Some(permission) = permission_from_code(&code) else {
        return;
    };
    if let Some(existing) = values.iter_mut().find(|value| value.id == id) {
        existing.permissions.push(permission);
        return;
    }
    values.push(ManagementAccessGrantSummary {
        id,
        email,
        target: target.shared(),
        permissions: vec![permission],
        status,
        created_at: created_at.to_rfc3339(),
        expires_at: expires_at.map(|value| value.to_rfc3339()),
    });
}

async fn update(
    state: &AppState,
    context: &ManagementContext,
    target: Target,
    id: String,
    input: UpdateManagementAccessGrantRequest,
) -> Result<StatusCode, KernelError> {
    let permissions = validate_permissions(&target, input.permissions)?;
    let mut transaction = state.db().begin().await?;
    require_owner(&mut transaction, context, &target).await?;
    let active: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM management_access_grants WHERE id=$1 AND target_type=$2
           AND realm_id=$3 AND client_id IS NOT DISTINCT FROM $4 AND revoked_at IS NULL)",
    )
    .bind(&id)
    .bind(target.kind())
    .bind(&target.realm_id)
    .bind(target.client_id.as_deref())
    .fetch_one(&mut *transaction)
    .await?;
    if active {
        replace_permissions(
            &mut transaction,
            "management_access_grant_permissions",
            "grant_id",
            &id,
            &permissions,
        )
        .await?;
    } else {
        let pending: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pending_management_invitations WHERE id=$1 AND target_type=$2
             AND realm_id=$3 AND client_id IS NOT DISTINCT FROM $4 AND revoked_at IS NULL AND activated_at IS NULL)",
        ).bind(&id).bind(target.kind()).bind(&target.realm_id).bind(target.client_id.as_deref())
            .fetch_one(&mut *transaction).await?;
        if !pending {
            return Err(KernelError::not_found("access grant"));
        }
        replace_permissions(
            &mut transaction,
            "pending_management_invitation_permissions",
            "invitation_id",
            &id,
            &permissions,
        )
        .await?;
    }
    bump_and_audit(
        &mut transaction,
        context,
        &target,
        &id,
        "management.access.updated",
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke(
    state: &AppState,
    context: &ManagementContext,
    target: Target,
    id: String,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_owner(&mut transaction, context, &target).await?;
    let active = sqlx::query(
        "UPDATE management_access_grants SET revoked_at=NOW(),updated_at=NOW()
         WHERE id=$1 AND target_type=$2 AND realm_id=$3 AND client_id IS NOT DISTINCT FROM $4 AND revoked_at IS NULL",
    ).bind(&id).bind(target.kind()).bind(&target.realm_id).bind(target.client_id.as_deref())
        .execute(&mut *transaction).await?.rows_affected();
    let pending = sqlx::query(
        "UPDATE pending_management_invitations SET revoked_at=NOW(),updated_at=NOW()
         WHERE id=$1 AND target_type=$2 AND realm_id=$3 AND client_id IS NOT DISTINCT FROM $4
           AND revoked_at IS NULL AND activated_at IS NULL",
    )
    .bind(&id)
    .bind(target.kind())
    .bind(&target.realm_id)
    .bind(target.client_id.as_deref())
    .execute(&mut *transaction)
    .await?
    .rows_affected();
    if active + pending == 0 {
        return Err(KernelError::not_found("access grant"));
    }
    bump_and_audit(
        &mut transaction,
        context,
        &target,
        &id,
        "management.access.revoked",
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn resend(
    state: &AppState,
    context: &ManagementContext,
    target: Target,
    id: String,
) -> Result<StatusCode, KernelError> {
    let mut transaction = state.db().begin().await?;
    require_owner(&mut transaction, context, &target).await?;
    let email: String = sqlx::query_scalar(
        "UPDATE pending_management_invitations SET expires_at=NOW()+make_interval(secs=>$5),
         last_sent_at=NOW(),send_count=send_count+1,updated_at=NOW()
         WHERE id=$1 AND target_type=$2 AND realm_id=$3 AND client_id IS NOT DISTINCT FROM $4
           AND revoked_at IS NULL AND activated_at IS NULL RETURNING normalized_email",
    )
    .bind(&id)
    .bind(target.kind())
    .bind(&target.realm_id)
    .bind(target.client_id.as_deref())
    .bind(
        i32::try_from(state.security().invitation_ttl_seconds)
            .map_err(|_| KernelError::Internal)?,
    )
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(|| KernelError::not_found("pending invitation"))?;
    bump_and_audit(
        &mut transaction,
        context,
        &target,
        &id,
        "management.invitation.resent",
    )
    .await?;
    transaction.commit().await?;
    send_notice(state, email, CommunicationKind::AccessInvitation)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_realm_grants(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementContext>,
    Path(realm_id): Path<String>,
) -> Result<Json<Vec<ManagementAccessGrantSummary>>, KernelError> {
    Ok(Json(
        list(
            &s,
            &c,
            Target {
                realm_id,
                client_id: None,
            },
        )
        .await?,
    ))
}
async fn create_realm_grant(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementContext>,
    Path(realm_id): Path<String>,
    Json(i): Json<PutManagementAccessGrantRequest>,
) -> Result<(StatusCode, Json<ManagementAccessGrantSummary>), KernelError> {
    Ok((
        StatusCode::CREATED,
        Json(
            create(
                &s,
                &c,
                Target {
                    realm_id,
                    client_id: None,
                },
                i,
            )
            .await?,
        ),
    ))
}
async fn update_realm_grant(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementContext>,
    Path((realm_id, id)): Path<(String, String)>,
    Json(i): Json<UpdateManagementAccessGrantRequest>,
) -> Result<StatusCode, KernelError> {
    update(
        &s,
        &c,
        Target {
            realm_id,
            client_id: None,
        },
        id,
        i,
    )
    .await
}
async fn revoke_realm_grant(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementContext>,
    Path((realm_id, id)): Path<(String, String)>,
) -> Result<StatusCode, KernelError> {
    revoke(
        &s,
        &c,
        Target {
            realm_id,
            client_id: None,
        },
        id,
    )
    .await
}
async fn resend_realm_invitation(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementContext>,
    Path((realm_id, id)): Path<(String, String)>,
) -> Result<StatusCode, KernelError> {
    resend(
        &s,
        &c,
        Target {
            realm_id,
            client_id: None,
        },
        id,
    )
    .await
}
async fn list_client_grants(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementContext>,
    Path((realm_id, client_id)): Path<(String, String)>,
) -> Result<Json<Vec<ManagementAccessGrantSummary>>, KernelError> {
    Ok(Json(
        list(
            &s,
            &c,
            Target {
                realm_id,
                client_id: Some(client_id),
            },
        )
        .await?,
    ))
}
async fn create_client_grant(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementContext>,
    Path((realm_id, client_id)): Path<(String, String)>,
    Json(i): Json<PutManagementAccessGrantRequest>,
) -> Result<(StatusCode, Json<ManagementAccessGrantSummary>), KernelError> {
    Ok((
        StatusCode::CREATED,
        Json(
            create(
                &s,
                &c,
                Target {
                    realm_id,
                    client_id: Some(client_id),
                },
                i,
            )
            .await?,
        ),
    ))
}
async fn update_client_grant(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementContext>,
    Path((realm_id, client_id, id)): Path<(String, String, String)>,
    Json(i): Json<UpdateManagementAccessGrantRequest>,
) -> Result<StatusCode, KernelError> {
    update(
        &s,
        &c,
        Target {
            realm_id,
            client_id: Some(client_id),
        },
        id,
        i,
    )
    .await
}
async fn revoke_client_grant(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementContext>,
    Path((realm_id, client_id, id)): Path<(String, String, String)>,
) -> Result<StatusCode, KernelError> {
    revoke(
        &s,
        &c,
        Target {
            realm_id,
            client_id: Some(client_id),
        },
        id,
    )
    .await
}
async fn resend_client_invitation(
    State(s): State<AppState>,
    Extension(c): Extension<ManagementContext>,
    Path((realm_id, client_id, id)): Path<(String, String, String)>,
) -> Result<StatusCode, KernelError> {
    resend(
        &s,
        &c,
        Target {
            realm_id,
            client_id: Some(client_id),
        },
        id,
    )
    .await
}

#[cfg(test)]
mod tests {
    use shared::{ConsolePermission, PutManagementAccessGrantRequest};

    use super::{Target, validate_permissions};
    use crate::{
        AppState,
        config::SecurityConfig,
        operator::{ManagementContext, has_client_permission, has_permission},
    };

    #[test]
    fn client_grants_are_exact_and_manage_requires_read() {
        let client = Target {
            realm_id: "rlm_one".into(),
            client_id: Some("cli_one".into()),
        };
        assert!(validate_permissions(&client, vec![ConsolePermission::ClientManage]).is_err());
        assert!(
            validate_permissions(
                &client,
                vec![
                    ConsolePermission::ClientRead,
                    ConsolePermission::ClientManage
                ],
            )
            .is_ok()
        );
        assert!(validate_permissions(&client, vec![ConsolePermission::ResourceRead]).is_err());
    }

    #[test]
    fn realm_grants_never_escalate_to_platform_authority() {
        let realm = Target {
            realm_id: "rlm_one".into(),
            client_id: None,
        };
        assert!(validate_permissions(&realm, vec![ConsolePermission::PlatformManage]).is_err());
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn exact_client_grant_never_reveals_siblings_or_resources_and_revokes_immediately(
        pool: sqlx::PgPool,
    ) {
        for (operator, login) in [("opr_owner", "owner"), ("opr_guest", "guest")] {
            sqlx::query(
                "INSERT INTO operator_principals(id,login_name,display_name) VALUES($1,$2,$2)",
            )
            .bind(operator)
            .bind(login)
            .execute(&pool)
            .await
            .unwrap();
        }
        sqlx::query("INSERT INTO operator_email_identifiers(id,operator_id,normalized_email,verified_at) VALUES('oei_guest','opr_guest','guest@example.com',NOW())")
            .execute(&pool).await.unwrap();
        for (workspace, realm, slug) in [
            ("wsp_owner", "rlm_owner", "owner-realm"),
            ("wsp_foreign", "rlm_foreign", "foreign-realm"),
        ] {
            sqlx::query("INSERT INTO customer_workspaces(id,name) VALUES($1,$2)")
                .bind(workspace)
                .bind(slug)
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query("INSERT INTO realms(id,workspace_id,slug,name,issuer,security_config) VALUES($1,$2,$3,$3,$4,'{}')")
                .bind(realm).bind(workspace).bind(slug).bind(format!("https://{slug}.example"))
                .execute(&pool).await.unwrap();
        }
        sqlx::query("INSERT INTO customer_workspace_memberships(id,workspace_id,operator_id,role) VALUES('wmb_owner','wsp_owner','opr_owner','owner')")
            .execute(&pool).await.unwrap();
        for client in ["cli_shared", "cli_sibling"] {
            sqlx::query("INSERT INTO oauth_clients(id,realm_id,workspace_id,name,client_type,token_endpoint_auth_method,grant_types) VALUES($1,'rlm_owner','wsp_owner',$1,'public','none',ARRAY['authorization_code'])")
                .bind(client).execute(&pool).await.unwrap();
        }
        let revision: i64 =
            sqlx::query_scalar("SELECT revision FROM authorization_state WHERE singleton=TRUE")
                .fetch_one(&pool)
                .await
                .unwrap();
        let context = ManagementContext {
            operator_id: Some("opr_owner".into()),
            session_id: None,
            client_id: None,
            account_id: None,
            workspace_id: None,
            workspace_user_id: None,
            authorization_revision: revision,
            session_revision: 1,
            legacy_bootstrap: false,
            correlation_id: None,
        };
        let state = AppState::from_config(
            pool.clone(),
            SecurityConfig::for_tests("01234567890123456789012345678901"),
        );
        let grant = super::create(
            &state,
            &context,
            Target {
                realm_id: "rlm_owner".into(),
                client_id: Some("cli_shared".into()),
            },
            PutManagementAccessGrantRequest {
                email: "guest@example.com".into(),
                permissions: vec![
                    ConsolePermission::ClientRead,
                    ConsolePermission::ClientManage,
                ],
            },
        )
        .await
        .unwrap();
        assert!(
            has_client_permission(
                &state,
                "opr_guest",
                "client_read",
                "rlm_owner",
                "cli_shared",
            )
            .await
            .unwrap()
        );
        assert!(
            !has_client_permission(
                &state,
                "opr_guest",
                "client_read",
                "rlm_owner",
                "cli_sibling",
            )
            .await
            .unwrap()
        );
        assert!(
            !has_permission(&state, "opr_guest", "resource_read", Some("rlm_owner"))
                .await
                .unwrap()
        );
        assert!(
            !has_permission(&state, "opr_guest", "realm_read", Some("rlm_foreign"))
                .await
                .unwrap()
        );
        let current_revision: i64 =
            sqlx::query_scalar("SELECT revision FROM authorization_state WHERE singleton=TRUE")
                .fetch_one(&pool)
                .await
                .unwrap();
        let current = ManagementContext {
            authorization_revision: current_revision,
            ..context
        };
        super::revoke(
            &state,
            &current,
            Target {
                realm_id: "rlm_owner".into(),
                client_id: Some("cli_shared".into()),
            },
            grant.id,
        )
        .await
        .unwrap();
        assert!(
            !has_client_permission(
                &state,
                "opr_guest",
                "client_read",
                "rlm_owner",
                "cli_shared",
            )
            .await
            .unwrap()
        );
    }
}
