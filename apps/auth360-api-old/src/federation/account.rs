use super::{providers::Context, service};
use crate::{
    AppState,
    contracts::secrets::SecretInput,
    domain::new_id,
    error::KernelError,
    management_identity::no_store_headers,
    plane_audit::{self, AuditActor, AuditEvent, AuditTarget},
};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::HeaderMap,
    routing::post,
};
use serde::{Deserialize, Serialize};
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Proof {
    pub session_handle: SecretInput,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Enrollment {
    pub session_handle: SecretInput,
    pub password: SecretInput,
}
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Unlink {
    pub session_handle: SecretInput,
    pub identity_id: String,
}
#[derive(Serialize, sqlx::FromRow, utoipa::ToSchema)]
pub(super) struct LinkedIdentity {
    id: String,
    provider_id: String,
    provider_name: String,
    issuer: String,
    subject: String,
}
#[derive(Serialize, utoipa::ToSchema)]
pub(super) struct Methods {
    local_password_allowed: bool,
    has_password: bool,
    password_setup_recommended: bool,
    identities: Vec<LinkedIdentity>,
}
pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/authentication/methods", post(management_methods))
        .route("/authentication/password", post(management_password))
        .route("/authentication/unlink", post(management_unlink))
        .route(
            "/realm/{realm_id}/authentication/methods",
            post(realm_methods),
        )
        .route(
            "/realm/{realm_id}/authentication/password",
            post(realm_password),
        )
        .route(
            "/realm/{realm_id}/authentication/unlink",
            post(realm_unlink),
        )
}
pub(super) async fn password_state(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    s: &AppState,
    p: &Context,
    user: &str,
) -> Result<(bool, bool), KernelError> {
    let table = if p.realm_id.is_some() {
        "realm_user_credentials"
    } else {
        "user_credentials"
    };
    let realm_policy = if p.realm_id.is_some() {
        "AND EXISTS(SELECT 1 FROM realms r WHERE r.id=u.realm_id AND r.local_password_allowed)"
    } else {
        ""
    };
    let allowed: bool = sqlx::query_scalar(&format!(
        "SELECT u.local_password_allowed {realm_policy} FROM {} u WHERE ({}) AND id=$2",
        p.users(),
        p.scope("u", 1)
    ))
    .bind(&p.realm_id)
    .bind(user)
    .fetch_one(&mut **tx)
    .await?;
    let has:bool=sqlx::query_scalar(&format!("SELECT EXISTS(SELECT 1 FROM {table} c WHERE ({}) AND {}=$2 AND status='active' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>$3))",p.scope("c",1),p.user_column()))
        .bind(&p.realm_id).bind(user).bind(s.now()).fetch_one(&mut **tx).await?;
    Ok((allowed, has))
}
pub(super) async fn methods(
    s: &AppState,
    p: Context,
    proof: Proof,
) -> Result<Methods, KernelError> {
    let mut tx = s.db().begin().await?;
    p.lock(&mut tx).await?;
    let own = service::session(s, &p, &mut tx, &proof.session_handle.0, false).await?;
    let (allowed, has) = password_state(&mut tx, s, &p, &own.user_id).await?;
    let identities=sqlx::query_as(&format!("SELECT e.id,e.provider_id,p.name AS provider_name,e.issuer,e.subject FROM {}_external_identities e JOIN {}_login_providers p ON p.id=e.provider_id WHERE ({}) AND e.{}=$2 AND e.revoked_at IS NULL AND p.enabled ORDER BY e.id",p.prefix(),p.prefix(),p.scope("e",1),p.user_column()))
        .bind(&p.realm_id).bind(&own.user_id).fetch_all(&mut *tx).await?;
    reconcile_reminder(&mut tx, &p, &own.user_id, allowed && !has).await?;
    tx.commit().await?;
    Ok(Methods {
        local_password_allowed: allowed,
        has_password: has,
        password_setup_recommended: allowed && !has,
        identities,
    })
}
async fn reconcile_reminder(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    p: &Context,
    user: &str,
    active: bool,
) -> Result<(), KernelError> {
    if p.realm_id.is_some() {
        sqlx::query("INSERT INTO realm_account_notifications(id,realm_id,realm_user_id,source_key,lifecycle) VALUES($1,$2,$3,'password_setup',$4) ON CONFLICT(realm_id,realm_user_id,source_key) DO UPDATE SET lifecycle=EXCLUDED.lifecycle")
            .bind(new_id("ran")).bind(&p.realm_id).bind(user).bind(if active{"active"}else{"resolved"}).execute(&mut **tx).await?;
    } else {
        sqlx::query("INSERT INTO console_notifications(id,recipient_user_id,source_key,kind,lifecycle) VALUES($1,$2,'password_setup','setup',$3) ON CONFLICT(recipient_user_id,source_key) DO UPDATE SET lifecycle=EXCLUDED.lifecycle")
            .bind(new_id("ntf")).bind(user).bind(if active{"active"}else{"resolved"}).execute(&mut **tx).await?;
    }
    Ok(())
}
pub(super) async fn password(
    s: &AppState,
    p: Context,
    input: Enrollment,
) -> Result<(), KernelError> {
    // Verify recent control before spending password-hashing work, then recheck under locks.
    let mut proof = s.db().begin().await?;
    p.lock(&mut proof).await?;
    let own = service::session(s, &p, &mut proof, &input.session_handle.0, true).await?;
    let (allowed, has) = password_state(&mut proof, s, &p, &own.user_id).await?;
    if !allowed || has {
        return Err(KernelError::forbidden());
    }
    proof.rollback().await?;
    let pepper = (if p.realm_id.is_some() {
        s.security().realm_credential_pepper.as_ref()
    } else {
        s.security().account_credential_pepper.as_ref()
    })
    .ok_or_else(|| KernelError::unavailable_capability("password_authentication"))?;
    let hash = crate::password::hash(s, &input.password.0, pepper)?;
    let mut tx = s.db().begin().await?;
    p.lock(&mut tx).await?;
    let own = service::session(s, &p, &mut tx, &input.session_handle.0, true).await?;
    let (allowed, has) = password_state(&mut tx, s, &p, &own.user_id).await?;
    if !allowed {
        return Err(KernelError::forbidden());
    }
    if has {
        return Err(KernelError::conflict(
            "A local password is already enrolled",
        ));
    }
    // Expired password rows may still occupy the single-active-credential index.
    let table = if p.realm_id.is_some() {
        "realm_user_credentials"
    } else {
        "user_credentials"
    };
    sqlx::query(&format!("UPDATE {table} c SET status='revoked',revoked_at=NOW() WHERE ({}) AND {}=$2 AND status='active'",p.scope("c",1),p.user_column()))
        .bind(&p.realm_id).bind(&own.user_id).execute(&mut *tx).await?;
    let query = if p.realm_id.is_some() {
        "INSERT INTO realm_user_credentials(id,realm_id,realm_user_id,password_hash,status) VALUES($1,$2,$3,$4,'active')"
    } else {
        "INSERT INTO user_credentials(id,user_id,password_hash,status) SELECT $1,$3,$4,'active' WHERE $2::text IS NULL"
    };
    sqlx::query(query)
        .bind(new_id(if p.realm_id.is_some() { "rucr" } else { "ucr" }))
        .bind(&p.realm_id)
        .bind(&own.user_id)
        .bind(hash)
        .execute(&mut *tx)
        .await?;
    reconcile_reminder(&mut tx, &p, &own.user_id, false).await?;
    let actor = if let Some(realm) = &p.realm_id {
        AuditActor::realm_session(&own.user_id, Some(&own.id), realm)
    } else {
        AuditActor::management_session(&own.user_id, Some(&own.id), None)
    };
    let mut target = AuditTarget::new("authentication_method", &own.user_id);
    if let Some(realm) = &p.realm_id {
        target = target.in_realm(realm);
    }
    plane_audit::append(&mut tx, actor, AuditEvent::new("password.enrolled", target)).await?;
    tx.commit().await?;
    Ok(())
}
pub(super) async fn unlink(s: &AppState, p: Context, input: Unlink) -> Result<(), KernelError> {
    let mut tx = s.db().begin().await?;
    p.lock(&mut tx).await?;
    let own = service::session(s, &p, &mut tx, &input.session_handle.0, true).await?;
    let (allowed, has) = password_state(&mut tx, s, &p, &own.user_id).await?;
    let others:i64=sqlx::query_scalar(&format!("SELECT count(*) FROM {}_external_identities e JOIN {}_login_providers p ON p.id=e.provider_id WHERE ({}) AND e.{}=$2 AND e.id<>$3 AND e.revoked_at IS NULL AND p.enabled",p.prefix(),p.prefix(),p.scope("e",1),p.user_column()))
        .bind(&p.realm_id).bind(&own.user_id).bind(&input.identity_id).fetch_one(&mut *tx).await?;
    if !(allowed && has) && others == 0 {
        return Err(KernelError::conflict(
            "Enroll another permitted authentication method before unlinking",
        ));
    }
    let changed=sqlx::query(&format!("UPDATE {}_external_identities e SET revoked_at=$4 WHERE ({}) AND e.{}=$2 AND id=$3 AND revoked_at IS NULL",p.prefix(),p.scope("e",1),p.user_column()))
        .bind(&p.realm_id).bind(&own.user_id).bind(&input.identity_id).bind(s.now()).execute(&mut *tx).await?;
    if changed.rows_affected() != 1 {
        return Err(KernelError::not_found("linked identity"));
    }
    let actor = if let Some(realm) = &p.realm_id {
        AuditActor::realm_session(&own.user_id, Some(&own.id), realm)
    } else {
        AuditActor::management_session(&own.user_id, Some(&own.id), None)
    };
    let mut target = AuditTarget::new("external_identity", &input.identity_id);
    if let Some(realm) = &p.realm_id {
        target = target.in_realm(realm);
    }
    plane_audit::append(&mut tx, actor, AuditEvent::new("identity.unlinked", target)).await?;
    tx.commit().await?;
    Ok(())
}
#[utoipa::path(post, path = "/authentication/methods", operation_id = "federation_account_management_methods", tag = "federated_authentication",
    request_body = Proof,
    responses((status = 200, description = "Success; no-store", body = Methods),(status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),(status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),(status = 403, description = "Policy refusal", body = crate::contracts::errors::ControlErrorResponse),(status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),(status = 409, description = "Current state conflict", body = crate::contracts::errors::ControlErrorResponse),(status = 503, description = "Provider unavailable", body = crate::contracts::errors::ControlErrorResponse)), security())]
async fn management_methods(
    State(s): State<AppState>,
    Json(i): Json<Proof>,
) -> Result<(HeaderMap, Json<Methods>), KernelError> {
    Ok((
        no_store_headers(),
        Json(methods(&s, Context::default(), i).await?),
    ))
}
#[utoipa::path(post, path = "/realm/{realm_id}/authentication/methods", operation_id = "federation_account_realm_methods", tag = "federated_authentication",
    params(("realm_id" = String, Path, description = "Bound resource identifier")),
    request_body = Proof,
    responses((status = 200, description = "Success; no-store", body = Methods),(status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),(status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),(status = 403, description = "Policy refusal", body = crate::contracts::errors::ControlErrorResponse),(status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),(status = 409, description = "Current state conflict", body = crate::contracts::errors::ControlErrorResponse),(status = 503, description = "Provider unavailable", body = crate::contracts::errors::ControlErrorResponse)), security())]
async fn realm_methods(
    State(s): State<AppState>,
    Path(p): Path<Context>,
    Json(i): Json<Proof>,
) -> Result<(HeaderMap, Json<Methods>), KernelError> {
    Ok((no_store_headers(), Json(methods(&s, p, i).await?)))
}
#[utoipa::path(post, path = "/authentication/password", operation_id = "federation_account_management_password", tag = "federated_authentication",
    request_body = Enrollment,
    responses((status = 200, description = "Success; no-store", body = bool),(status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),(status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),(status = 403, description = "Policy refusal", body = crate::contracts::errors::ControlErrorResponse),(status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),(status = 409, description = "Current state conflict", body = crate::contracts::errors::ControlErrorResponse),(status = 503, description = "Provider unavailable", body = crate::contracts::errors::ControlErrorResponse)), security())]
async fn management_password(
    State(s): State<AppState>,
    Json(i): Json<Enrollment>,
) -> Result<(HeaderMap, Json<bool>), KernelError> {
    password(&s, Context::default(), i).await?;
    Ok((no_store_headers(), Json(true)))
}
#[utoipa::path(post, path = "/realm/{realm_id}/authentication/password", operation_id = "federation_account_realm_password", tag = "federated_authentication",
    params(("realm_id" = String, Path, description = "Bound resource identifier")),
    request_body = Enrollment,
    responses((status = 200, description = "Success; no-store", body = bool),(status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),(status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),(status = 403, description = "Policy refusal", body = crate::contracts::errors::ControlErrorResponse),(status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),(status = 409, description = "Current state conflict", body = crate::contracts::errors::ControlErrorResponse),(status = 503, description = "Provider unavailable", body = crate::contracts::errors::ControlErrorResponse)), security())]
async fn realm_password(
    State(s): State<AppState>,
    Path(p): Path<Context>,
    Json(i): Json<Enrollment>,
) -> Result<(HeaderMap, Json<bool>), KernelError> {
    password(&s, p, i).await?;
    Ok((no_store_headers(), Json(true)))
}
#[utoipa::path(post, path = "/authentication/unlink", operation_id = "federation_account_management_unlink", tag = "federated_authentication",
    request_body = Unlink,
    responses((status = 200, description = "Success; no-store", body = bool),(status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),(status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),(status = 403, description = "Policy refusal", body = crate::contracts::errors::ControlErrorResponse),(status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),(status = 409, description = "Current state conflict", body = crate::contracts::errors::ControlErrorResponse),(status = 503, description = "Provider unavailable", body = crate::contracts::errors::ControlErrorResponse)), security())]
async fn management_unlink(
    State(s): State<AppState>,
    Json(i): Json<Unlink>,
) -> Result<(HeaderMap, Json<bool>), KernelError> {
    unlink(&s, Context::default(), i).await?;
    Ok((no_store_headers(), Json(true)))
}
#[utoipa::path(post, path = "/realm/{realm_id}/authentication/unlink", operation_id = "federation_account_realm_unlink", tag = "federated_authentication",
    params(("realm_id" = String, Path, description = "Bound resource identifier")),
    request_body = Unlink,
    responses((status = 200, description = "Success; no-store", body = bool),(status = 400, description = "Invalid input", body = crate::contracts::errors::ControlErrorResponse),(status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),(status = 403, description = "Policy refusal", body = crate::contracts::errors::ControlErrorResponse),(status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),(status = 409, description = "Current state conflict", body = crate::contracts::errors::ControlErrorResponse),(status = 503, description = "Provider unavailable", body = crate::contracts::errors::ControlErrorResponse)), security())]
async fn realm_unlink(
    State(s): State<AppState>,
    Path(p): Path<Context>,
    Json(i): Json<Unlink>,
) -> Result<(HeaderMap, Json<bool>), KernelError> {
    unlink(&s, p, i).await?;
    Ok((no_store_headers(), Json(true)))
}
