//! Revision-checked administrator policy with explicit no-stranding previews.
use crate::{
    business_http::{BusinessState, bearer, no_store},
    directory_store::{authorize_directory, directory_audit},
    transport::{ApiError, SafeJson, SafePath as Path, SafeQuery as Query},
};
use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;
/// Exact proposed method policy; no identity authority or scope assignment is changed.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyChange {
    /// Omit for directory policy; otherwise selects a same-directory application.
    pub client_id: Option<Uuid>,
    /// Directory or selected application's current optimistic revision.
    pub expected_revision: u64,
    /// Required for directory policy and forbidden for an application policy.
    pub allow_passkeys: Option<bool>,
    /// Directory passwords; omission preserves current state. Forbidden for application policy.
    pub allow_passwords: Option<bool>,
    /// Require verified passkey evidence for the selected boundary.
    pub require_passkey: bool,
}
/// Safe application dependency metadata, disclosed only with client read permission.
#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct BlockingApplication {
    /// Same-directory application identifier.
    pub id: Uuid,
    /// Administrator-configured display name.
    pub name: String,
}
/// Truthful current readiness and proposed-policy blockers, never account identifiers.
#[derive(Serialize, ToSchema)]
pub struct PolicyPreview {
    /// Current directory feature availability.
    pub passkeys_allowed: bool,
    /// Current persisted password allowance.
    pub passwords_allowed: bool,
    /// Current requirement at the selected directory/application boundary.
    pub passkey_required: bool,
    /// Selected boundary's current revision, or committed new revision.
    pub revision: u64,
    /// Active users without a passkey, requiring setup before directory enforcement.
    pub unenrolled_users: i64,
    /// Active passkey users without another usable method.
    pub passkey_only_users: i64,
    /// Fixed machine-readable reasons preventing the proposal.
    pub blockers: Vec<&'static str>,
    /// Bounded current blocking applications, only for authorized client readers.
    pub blocking_applications: Vec<BlockingApplication>,
    /// Total dependencies; may exceed the bounded named list.
    pub blocking_application_count: i64,
    /// Whether the caller can view the blocking application names/settings.
    pub can_read_applications: bool,
    /// Whether the proposed policy committed.
    pub applied: bool,
}
/// Evaluates and optionally commits while holding the existing serialized security gate.
async fn change(
    state: &BusinessState,
    directory: Uuid,
    headers: HeaderMap,
    input: PolicyChange,
    commit: bool,
) -> Result<Response, ApiError> {
    if input.expected_revision == 0 || input.expected_revision > i64::MAX as u64 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
    }
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let mut tx = state
        .store
        .transaction()
        .await
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
    authorize_directory(
        &mut tx,
        actor,
        directory,
        if input.client_id.is_some() {
            "clients.write"
        } else {
            "directory.write"
        },
    )
    .await?;
    let (allowed,required,passwords,revision,status):(bool,bool,bool,i64,String)=sqlx::query_as("SELECT passkeys_allowed,passkey_required,passwords_allowed,revision,status FROM identity_directories WHERE id=$1").bind(directory).fetch_optional(&mut *tx).await.map_err(|_|ApiError(StatusCode::SERVICE_UNAVAILABLE,"unavailable"))?.ok_or(ApiError(StatusCode::NOT_FOUND,"not_found"))?;
    if status != "active" {
        return Err(ApiError(StatusCode::CONFLICT, "directory_inactive"));
    }
    let (current, current_required) = if let Some(client) = input.client_id {
        if input.allow_passkeys.is_some() || input.allow_passwords.is_some() {
            return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
        }
        sqlx::query_as("SELECT revision,passkey_required FROM customer_clients WHERE identity_directory_id=$1 AND id=$2 AND NOT retired AND authorization_code").bind(directory).bind(client).fetch_optional(&mut *tx).await.map_err(|_|ApiError(StatusCode::SERVICE_UNAVAILABLE,"unavailable"))?.ok_or(ApiError(StatusCode::NOT_FOUND,"not_found"))?
    } else {
        if input.allow_passkeys.is_none() {
            return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_request"));
        }
        (revision, required)
    };
    if current != input.expected_revision as i64 {
        return Err(ApiError(StatusCode::CONFLICT, "revision_conflict"));
    }
    let unenrolled:i64=sqlx::query_scalar("SELECT count(*) FROM customer_users u WHERE u.identity_directory_id=$1 AND u.status='active' AND NOT EXISTS(SELECT 1 FROM customer_passkeys k WHERE (k.identity_directory_id,k.user_id)=(u.identity_directory_id,u.id) AND k.status='active')").bind(directory).fetch_one(&mut *tx).await.map_err(|_|ApiError(StatusCode::SERVICE_UNAVAILABLE,"unavailable"))?;
    let sole:i64=sqlx::query_scalar("SELECT count(*) FROM customer_users u WHERE u.identity_directory_id=$1 AND u.status='active' AND EXISTS(SELECT 1 FROM customer_passkeys k WHERE (k.identity_directory_id,k.user_id)=(u.identity_directory_id,u.id) AND k.status='active') AND NOT EXISTS(SELECT 1 FROM customer_user_credentials c WHERE (c.identity_directory_id,c.user_id)=(u.identity_directory_id,u.id) AND $2) AND NOT EXISTS(SELECT 1 FROM customer_external_links l JOIN customer_identity_providers p ON (p.identity_directory_id,p.id)=(l.identity_directory_id,l.provider_id) WHERE l.identity_directory_id=u.identity_directory_id AND l.user_id=u.id AND l.active AND p.enabled AND NOT p.retired AND p.encrypted_secret IS NOT NULL AND l.issuer=p.issuer)").bind(directory).bind(input.allow_passwords.unwrap_or(passwords)).fetch_one(&mut *tx).await.map_err(|_|ApiError(StatusCode::SERVICE_UNAVAILABLE,"unavailable"))?;
    let proposed_allowed = input.allow_passkeys.unwrap_or(allowed);
    let proposed_passwords = input.allow_passwords.unwrap_or(passwords);
    let mut blockers = vec![];
    let mut blocking_applications = vec![];
    let mut blocking_application_count = 0;
    let can_read_applications =
        match authorize_directory(&mut tx, actor, directory, "clients.read").await {
            Ok(()) => true,
            Err(
                customer_identity_application::administration::AdministrationError::Forbidden
                | customer_identity_application::administration::AdministrationError::NotFound,
            ) => false,
            Err(error) => return Err(error.into()),
        };
    if input.require_passkey && !proposed_allowed {
        blockers.push("passkeys_disabled");
    }
    if (proposed_allowed || input.require_passkey) && state.passkeys.is_none() {
        blockers.push("operator_configuration_missing");
    }
    if input.client_id.is_none() {
        let providers: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_identity_providers WHERE identity_directory_id=$1 AND enabled AND NOT retired AND encrypted_secret IS NOT NULL)")
            .bind(directory).fetch_one(&mut *tx).await.map_err(|_|ApiError(StatusCode::SERVICE_UNAVAILABLE,"unavailable"))?;
        if !proposed_passwords && !proposed_allowed && !providers {
            blockers.push("no_authentication_methods");
        }
        // Evaluate each active account against the complete proposed set, not just stored credentials.
        let stranded: i64 = sqlx::query_scalar("SELECT count(*) FROM customer_users u WHERE u.identity_directory_id=$1 AND u.status='active' AND NOT (($2 AND EXISTS(SELECT 1 FROM customer_passkeys k WHERE k.identity_directory_id=u.identity_directory_id AND k.user_id=u.id AND k.status='active')) OR (NOT $4 AND NOT u.passkey_reauthentication_required AND (($3 AND EXISTS(SELECT 1 FROM customer_user_credentials c WHERE c.identity_directory_id=u.identity_directory_id AND c.user_id=u.id)) OR EXISTS(SELECT 1 FROM customer_external_links l JOIN customer_identity_providers p ON (p.identity_directory_id,p.id)=(l.identity_directory_id,l.provider_id) WHERE l.identity_directory_id=u.identity_directory_id AND l.user_id=u.id AND l.active AND p.enabled AND NOT p.retired AND p.encrypted_secret IS NOT NULL AND l.issuer=p.issuer))))")
            .bind(directory).bind(proposed_allowed && state.passkeys.is_some()).bind(proposed_passwords).bind(input.require_passkey).fetch_one(&mut *tx).await.map_err(|_|ApiError(StatusCode::SERVICE_UNAVAILABLE,"unavailable"))?;
        if stranded > 0 {
            blockers.push("customers_would_lose_access");
        }
        if input.require_passkey && unenrolled > 0 {
            blockers.push("users_need_passkey_enrollment");
        }
        if !proposed_allowed && sole > 0 {
            blockers.push("passkey_only_users_would_lose_access");
        }
        if !proposed_allowed {
            blocking_application_count = sqlx::query_scalar("SELECT count(*) FROM customer_clients WHERE identity_directory_id=$1 AND NOT retired AND passkey_required").bind(directory).fetch_one(&mut *tx).await.map_err(|_|ApiError(StatusCode::SERVICE_UNAVAILABLE,"unavailable"))?;
            if blocking_application_count > 0 {
                blockers.push("applications_require_passkeys");
                if can_read_applications {
                    blocking_applications = sqlx::query_as("SELECT id,name FROM customer_clients WHERE identity_directory_id=$1 AND NOT retired AND passkey_required ORDER BY name,id LIMIT 100").bind(directory).fetch_all(&mut *tx).await.map_err(|_|ApiError(StatusCode::SERVICE_UNAVAILABLE,"unavailable"))?;
                }
            }
        }
    } else if input.require_passkey && !allowed {
        blockers.push("directory_passkeys_disabled");
    }
    if commit && !blockers.is_empty() {
        return Err(ApiError(StatusCode::CONFLICT, "unsafe_passkey_policy"));
    }
    let mut final_revision = current;
    if commit {
        if let Some(client) = input.client_id {
            sqlx::query("UPDATE customer_clients SET passkey_required=$3,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2 AND revision=$4").bind(directory).bind(client).bind(input.require_passkey).bind(current).execute(&mut *tx).await.map_err(|_|ApiError(StatusCode::SERVICE_UNAVAILABLE,"unavailable"))?;
            // Current application policy is checked by consent, code/refresh,
            // introspection and UserInfo; other applications remain independent.
            sqlx::query("UPDATE customer_oauth_grants SET revoked=true WHERE identity_directory_id=$1 AND client_id=$2 AND NOT revoked").bind(directory).bind(client).execute(&mut *tx).await.map_err(|_|ApiError(StatusCode::SERVICE_UNAVAILABLE,"unavailable"))?;
        } else {
            sqlx::query("UPDATE identity_directories SET passkeys_allowed=$2,passkey_required=$3,passwords_allowed=$5,revision=revision+1 WHERE id=$1 AND revision=$4").bind(directory).bind(proposed_allowed).bind(input.require_passkey).bind(current).bind(proposed_passwords).execute(&mut *tx).await.map_err(|_|ApiError(StatusCode::SERVICE_UNAVAILABLE,"unavailable"))?;
            if allowed != proposed_allowed
                || required != input.require_passkey
                || passwords != proposed_passwords
            {
                sqlx::query("UPDATE customer_user_sessions SET revoked=true,revision=revision+1 WHERE identity_directory_id=$1 AND NOT revoked").bind(directory).execute(&mut *tx).await.map_err(|_|ApiError(StatusCode::SERVICE_UNAVAILABLE,"unavailable"))?;
            }
        }
        final_revision += 1;
        directory_audit(
            &mut tx,
            actor,
            directory,
            "passkey.policy_changed",
            input.client_id.unwrap_or(directory),
            final_revision,
        )
        .await?;
    }
    tx.commit()
        .await
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
    Ok(no_store(PolicyPreview {
        passwords_allowed: if commit {
            proposed_passwords
        } else {
            passwords
        },
        passkeys_allowed: if commit { proposed_allowed } else { allowed },
        passkey_required: if commit {
            input.require_passkey
        } else {
            current_required
        },
        revision: final_revision as u64,
        unenrolled_users: unenrolled,
        passkey_only_users: sole,
        blockers,
        blocking_applications,
        blocking_application_count,
        can_read_applications,
        applied: commit,
    }))
}

/// Preview method policy after current scoped administrator authorization.
#[utoipa::path(post,operation_id="passkey_policy_preview",path="/v1/admin/identity-directories/{identity_directory_id}/passkey-policy/preview",params(("identity_directory_id"=Uuid,Path)),request_body=PolicyChange,responses((status=200,description="Policy decision",body=PolicyPreview),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Unsafe policy or stale revision",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn preview(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<PolicyChange>,
) -> Result<Response, ApiError> {
    change(&state, directory, headers, input, false).await
}

/// Apply method policy after current scoped administrator authorization.
#[utoipa::path(post,operation_id="passkey_policy_apply",path="/v1/admin/identity-directories/{identity_directory_id}/passkey-policy/apply",params(("identity_directory_id"=Uuid,Path)),request_body=PolicyChange,responses((status=200,description="Policy decision",body=PolicyPreview),(status=400,description="Invalid request",body=crate::transport::ErrorBody),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=409,description="Unsafe policy or stale revision",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn apply(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    SafeJson(input): SafeJson<PolicyChange>,
) -> Result<Response, ApiError> {
    change(&state, directory, headers, input, true).await
}

/// Safe current directory method policy, without executing a proposal.
#[derive(Serialize, ToSchema)]
pub struct AuthenticationMethods {
    /// Saved password allowance, independent of the stricter requirement.
    pub passwords_allowed: bool,
    /// Saved passkey allowance.
    pub passkeys_allowed: bool,
    /// Normal customer access requires a passkey.
    pub passkey_required: bool,
    /// Operator has configured a usable verifier.
    pub passkeys_configured: bool,
    /// Current directory revision for preview/apply.
    pub revision: i64,
}
/// Optional same-directory application policy selector.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyReadQuery {
    /// Absent for directory policy.
    pub client_id: Option<Uuid>,
}
/// Reads policy after current directory read authorization.
#[utoipa::path(get,operation_id="authentication_methods",path="/v1/admin/identity-directories/{identity_directory_id}/authentication-methods",params(("identity_directory_id"=Uuid,Path),("client_id"=Option<Uuid>,Query,description="Same-directory application policy; requires clients.read")),responses((status=200,description="Current directory or application authentication methods",body=AuthenticationMethods),(status=401,description="Unauthenticated",body=crate::transport::ErrorBody),(status=403,description="Forbidden",body=crate::transport::ErrorBody),(status=404,description="Not found",body=crate::transport::ErrorBody),(status=503,description="Unavailable",body=crate::transport::ErrorBody)),security(("bearerAuth"=[])))]
pub(crate) async fn read(
    State(state): State<Arc<BusinessState>>,
    Path(directory): Path<Uuid>,
    headers: HeaderMap,
    Query(query): Query<PolicyReadQuery>,
) -> Result<Response, ApiError> {
    let actor = state
        .store
        .administrator_context(&bearer(&headers)?)
        .await?;
    let mut tx = state
        .store
        .transaction()
        .await
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
    authorize_directory(
        &mut tx,
        actor,
        directory,
        if query.client_id.is_some() {
            "clients.read"
        } else {
            "directory.read"
        },
    )
    .await?;
    let row: Option<(bool,bool,bool,i64)> = sqlx::query_as("SELECT passwords_allowed,passkeys_allowed,passkey_required,revision FROM identity_directories WHERE id=$1")
        .bind(directory).fetch_optional(&mut *tx).await.map_err(|_|ApiError(StatusCode::SERVICE_UNAVAILABLE,"unavailable"))?;
    let (passwords_allowed, passkeys_allowed, mut passkey_required, mut revision) =
        row.ok_or(ApiError(StatusCode::NOT_FOUND, "not_found"))?;
    if let Some(client) = query.client_id {
        (passkey_required, revision) = sqlx::query_as("SELECT passkey_required,revision FROM customer_clients WHERE identity_directory_id=$1 AND id=$2 AND NOT retired AND authorization_code")
            .bind(directory).bind(client).fetch_optional(&mut *tx).await.map_err(|_|ApiError(StatusCode::SERVICE_UNAVAILABLE,"unavailable"))?.ok_or(ApiError(StatusCode::NOT_FOUND,"not_found"))?;
    }
    tx.commit()
        .await
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
    Ok(no_store(AuthenticationMethods {
        passwords_allowed,
        passkeys_allowed,
        passkey_required,
        revision,
        passkeys_configured: state.passkeys.is_some(),
    }))
}

/// Mounts explicit preview and apply operations.
pub(crate) fn router() -> Router<Arc<BusinessState>> {
    Router::new()
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/authentication-methods",
            get(read),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/passkey-policy/preview",
            post(preview),
        )
        .route(
            "/v1/admin/identity-directories/{identity_directory_id}/passkey-policy/apply",
            post(apply),
        )
}
