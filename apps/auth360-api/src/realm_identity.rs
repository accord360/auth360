//! Realm-local application identity: the directory of Realm Users, their identifiers, lifecycle,
//! and credential recovery.
//!
//! A Realm User belongs to exactly one Realm and owns its identifiers and credentials there. The
//! same address registered in two Realms produces two unrelated Users, and a credential valid in
//! one Realm is invalid in every other — the pepper differs, so a hash from the management plane
//! or another Realm cannot verify here.
//!
//! Nothing here references a management identity as an identity. The one management reference is
//! the audit actor, which attributes an administrative action to the administrator who performed
//! it and confers nothing.
//!
//! The service functions take a Realm and know nothing about Tenants. The managed handlers below
//! resolve Tenant authority and then call them; the standalone handlers (9.8) call the same
//! functions with the one configured Realm, so both deployments run identical behaviour.
//!
//! This module is not yet routed: `unified_identity` remains authoritative until the cutover at
//! section 12.2.
#![allow(dead_code)]

use crate::contracts::permissions::ConsolePermission;
use crate::contracts::secrets::SecretInput;
use crate::directory::DirectoryQuery;
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};

use crate::{
    AppState,
    auth_mechanics::{
        AuthPlane,
        identifier::NormalizedIdentifier,
        verifier::{DigestPurpose, generate_handle, keyed_digest},
    },
    context::ManagementRequestContext,
    domain::{new_id, validate_name},
    error::KernelError,
    management_authorization::{AuthorityTarget, require_permission},
    management_identity::no_store_headers,
    password,
    plane_audit::{self, AuditActor, AuditEvent, AuditTarget},
};

/// Realm directories are paged. The bound is what stops one response from enumerating a whole
/// Realm's user base in a single request.
const MAX_REALM_USERS: i64 = 100;
const MAX_IDENTIFIERS: i64 = 20;
/// A recovery link is short-lived: it is the only thing standing between a mailbox and an account.
const RECOVERY_TTL_SECONDS: i32 = 3600;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/users/directory",
            get(entity_directory),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/users",
            get(list_users).post(create_user),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}",
            get(read_user).patch(update_user).delete(delete_user),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}/identifiers",
            post(add_identifier),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}/recovery",
            post(start_recovery),
        )
        .route(
            "/tenants/{tenant_id}/realms/{realm_id}/provision-management-user",
            post(provision_management_user),
        )
}

/// The standalone binding deliberately has no Tenant segment. The optional scope carried by the
/// shared handlers selects the direct Realm-administrator authority path instead.
pub(crate) fn standalone_router() -> Router<AppState> {
    Router::new()
        .route("/realm/{realm_id}/users/directory", get(entity_directory))
        .route("/realm/{realm_id}/users", get(list_users).post(create_user))
        .route(
            "/realm/{realm_id}/users/{realm_user_id}",
            get(read_user).patch(update_user).delete(delete_user),
        )
        .route(
            "/realm/{realm_id}/users/{realm_user_id}/identifiers",
            post(add_identifier),
        )
        .route(
            "/realm/{realm_id}/users/{realm_user_id}/recovery",
            post(start_recovery),
        )
}

/// The public completion of a recovery, exercised by the Realm User rather than an administrator.
pub(crate) fn public_router() -> Router<AppState> {
    Router::new().route("/realm/recovery/complete", post(complete_recovery))
}

fn realm_pepper(state: &AppState) -> Result<&crate::config::SecretKey, KernelError> {
    state
        .security()
        .realm_credential_pepper
        .as_ref()
        .ok_or_else(|| KernelError::configuration("Realm credential pepper is unavailable"))
}

fn realm_key(state: &AppState) -> Result<&crate::config::SecretKey, KernelError> {
    state
        .security()
        .realm_session_key
        .as_ref()
        .ok_or_else(|| KernelError::configuration("Realm session key is unavailable"))
}

pub(crate) fn recovery_verifier(state: &AppState, token: &str) -> Result<Vec<u8>, KernelError> {
    keyed_digest(
        realm_key(state)?,
        AuthPlane::Application,
        DigestPurpose::RecoveryToken,
        token.as_bytes(),
    )
}

// ---------------------------------------------------------------------------
// Contracts
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub(crate) struct RealmUserSummary {
    pub id: String,
    pub realm_id: String,
    pub display_name: String,
    pub status: String,
    pub revision: i64,
    /// Whether a usable credential exists. A `claim_required` User has none until recovery
    /// establishes one, and the console needs to show that without exposing anything about it.
    pub has_active_credential: bool,
    pub identifiers: Vec<RealmIdentifier>,
    /// Whether the activation/recovery link that accompanies this response was actually
    /// delivered. A communication failure never rolls back the already-committed Realm User —
    /// it surfaces here so the caller can offer an explicit resend instead of retrying the
    /// create and hitting a uniqueness conflict on the same identifier.
    pub delivery: DeliveryStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DeliveryStatus {
    Sent,
    Failed,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub(crate) struct RealmIdentifier {
    pub id: String,
    pub kind: String,
    pub value: String,
    pub is_primary: bool,
    pub verified: bool,
}

#[derive(sqlx::FromRow)]
struct RealmUserRow {
    id: String,
    display_name: String,
    status: String,
    revision: i64,
    has_active_credential: bool,
}

#[derive(sqlx::FromRow)]
struct IdentifierRow {
    id: String,
    realm_user_id: String,
    kind: String,
    value: String,
    is_primary: bool,
    verified: bool,
}

const USER_SELECT: &str = "SELECT u.id, u.display_name, u.status, u.revision,
                EXISTS(
                    SELECT 1 FROM realm_user_credentials c
                    WHERE c.realm_id=u.realm_id AND c.realm_user_id=u.id
                      AND c.status='active' AND c.revoked_at IS NULL
                ) AS has_active_credential
         FROM realm_users u";

// ---------------------------------------------------------------------------
// Services
// ---------------------------------------------------------------------------

/// Creates a Realm User with one primary email and no credential.
///
/// No credential is set here on purpose: an administrator creating a User must not choose that
/// person's password. The User starts `claim_required` and becomes usable only through a recovery
/// the User themselves completes.
pub(crate) async fn create_realm_user(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    realm_id: &str,
    display_name: &str,
    email: &NormalizedIdentifier,
) -> Result<String, KernelError> {
    let realm_user_id = new_id("rusr");
    sqlx::query(
        "INSERT INTO realm_users(id, realm_id, display_name, status)
         VALUES($1, $2, $3, 'claim_required')",
    )
    .bind(&realm_user_id)
    .bind(realm_id)
    .bind(display_name)
    .execute(&mut **transaction)
    .await
    .map_err(|error| KernelError::from_write(error, "realm user already exists"))?;

    sqlx::query(
        "INSERT INTO realm_user_identifiers(
            id, realm_id, realm_user_id, kind, value, normalized_value, is_primary
         ) VALUES($1, $2, $3, 'email', $4, $5, TRUE)",
    )
    .bind(new_id("ruid"))
    .bind(realm_id)
    .bind(&realm_user_id)
    .bind(email.normalized())
    .bind(email.normalized())
    .execute(&mut **transaction)
    .await
    .map_err(|error| {
        KernelError::from_write(error, "that identifier is already used in this realm")
    })?;

    Ok(realm_user_id)
}

/// Loads one Realm User with its identifiers, or not-found when it belongs to another Realm.
pub(crate) async fn load_realm_user(
    executor: &mut sqlx::PgConnection,
    realm_id: &str,
    realm_user_id: &str,
) -> Result<RealmUserSummary, KernelError> {
    let query = format!("{USER_SELECT} WHERE u.deleted_at IS NULL AND u.realm_id=$1 AND u.id=$2");
    let row: Option<RealmUserRow> = sqlx::query_as(&query)
        .bind(realm_id)
        .bind(realm_user_id)
        .fetch_optional(&mut *executor)
        .await?;
    let row = row.ok_or_else(|| KernelError::not_found("realm user"))?;

    let identifiers = load_identifiers(executor, realm_id, std::slice::from_ref(&row.id)).await?;
    Ok(into_summary(row, realm_id, &identifiers))
}

async fn load_identifiers(
    executor: &mut sqlx::PgConnection,
    realm_id: &str,
    realm_user_ids: &[String],
) -> Result<Vec<IdentifierRow>, KernelError> {
    let rows: Vec<IdentifierRow> = sqlx::query_as(
        "SELECT id, realm_user_id, kind, value, is_primary, (verified_at IS NOT NULL) AS verified
         FROM realm_user_identifiers
         WHERE realm_id=$1 AND realm_user_id = ANY($2) AND disabled_at IS NULL
         ORDER BY is_primary DESC, kind, normalized_value
         LIMIT $3",
    )
    .bind(realm_id)
    .bind(realm_user_ids)
    .bind(MAX_IDENTIFIERS * (realm_user_ids.len() as i64).max(1))
    .fetch_all(&mut *executor)
    .await?;
    Ok(rows)
}

fn into_summary(
    row: RealmUserRow,
    realm_id: &str,
    identifiers: &[IdentifierRow],
) -> RealmUserSummary {
    RealmUserSummary {
        identifiers: identifiers
            .iter()
            .filter(|identifier| identifier.realm_user_id == row.id)
            .map(|identifier| RealmIdentifier {
                id: identifier.id.clone(),
                kind: identifier.kind.clone(),
                value: identifier.value.clone(),
                is_primary: identifier.is_primary,
                verified: identifier.verified,
            })
            .collect(),
        id: row.id,
        realm_id: realm_id.to_owned(),
        display_name: row.display_name,
        status: row.status,
        revision: row.revision,
        has_active_credential: row.has_active_credential,
        delivery: DeliveryStatus::Sent,
    }
}

/// Starts a credential recovery and returns the one-time token.
///
/// Deleting the previous live row rather than adding one is what makes the earlier link stop
/// working: the partial unique index permits a single live recovery per User, so a resend replaces
/// the secret instead of leaving several independently usable.
pub(crate) async fn start_credential_recovery(
    state: &AppState,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    realm_id: &str,
    realm_user_id: &str,
) -> Result<String, KernelError> {
    let token = generate_handle(&mut |buf| state.fill_random(buf), "rcv")?;
    let verifier = recovery_verifier(state, &token)?;

    sqlx::query(
        "DELETE FROM realm_credential_recoveries
         WHERE realm_id=$1 AND realm_user_id=$2 AND consumed_at IS NULL",
    )
    .bind(realm_id)
    .bind(realm_user_id)
    .execute(&mut **transaction)
    .await?;

    sqlx::query(
        "INSERT INTO realm_credential_recoveries(
            id, realm_id, realm_user_id, token_verifier, expires_at
         ) VALUES($1, $2, $3, $4, NOW()+make_interval(secs=>$5))",
    )
    .bind(new_id("rcv"))
    .bind(realm_id)
    .bind(realm_user_id)
    .bind(verifier)
    .bind(RECOVERY_TTL_SECONDS)
    .execute(&mut **transaction)
    .await?;

    Ok(token)
}

/// Completes a recovery: establishes the credential, activates a claimed User, and invalidates
/// every existing session.
///
/// Bumping `security_revision` is what ends the old sessions. Session resolution compares the
/// session's recorded revision against the User's, so the change invalidates them all without
/// having to find their rows.
pub(crate) async fn complete_credential_recovery(
    state: &AppState,
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    token: &str,
    password: &str,
) -> Result<(String, String), KernelError> {
    let verifier = recovery_verifier(state, token)?;
    // Resolve without a row lock, then lock Realm before recovery/User/session rows.
    let realm: Option<String> = sqlx::query_scalar(
        "SELECT realm_id FROM realm_credential_recoveries WHERE token_verifier=$1",
    )
    .bind(&verifier)
    .fetch_optional(&mut **transaction)
    .await?;
    if let Some(realm) = realm {
        sqlx::query("SELECT id FROM realms WHERE id=$1 FOR NO KEY UPDATE")
            .bind(realm)
            .execute(&mut **transaction)
            .await?;
    }
    let recovery: Option<(String, String, String)> = sqlx::query_as(
        "SELECT id, realm_id, realm_user_id FROM realm_credential_recoveries
         WHERE token_verifier=$1 AND consumed_at IS NULL AND expires_at>NOW()
         FOR UPDATE",
    )
    .bind(verifier)
    .fetch_optional(&mut **transaction)
    .await?;
    // The same failure whether the token is unknown, already spent, or expired.
    let (recovery_id, realm_id, realm_user_id) =
        recovery.ok_or_else(KernelError::invalid_credentials)?;

    let password_allowed: bool = sqlx::query_scalar("SELECT u.local_password_allowed AND r.local_password_allowed FROM realm_users u JOIN realms r ON r.id=u.realm_id WHERE u.realm_id=$1 AND u.id=$2")
        .bind(&realm_id).bind(&realm_user_id).fetch_one(&mut **transaction).await?;
    if !password_allowed {
        return Err(KernelError::forbidden());
    }

    // A disabled User does not become usable by proving control of their mailbox.
    let status: String = sqlx::query_scalar("SELECT status FROM realm_users WHERE id=$1")
        .bind(&realm_user_id)
        .fetch_one(&mut **transaction)
        .await?;
    if status == "disabled" {
        return Err(KernelError::invalid_credentials());
    }

    let password_hash = password::hash(state, password, realm_pepper(state)?)?;

    sqlx::query(
        "UPDATE realm_user_credentials SET status='revoked', revoked_at=NOW(), updated_at=NOW()
         WHERE realm_id=$1 AND realm_user_id=$2 AND status='active'",
    )
    .bind(&realm_id)
    .bind(&realm_user_id)
    .execute(&mut **transaction)
    .await?;

    sqlx::query(
        "INSERT INTO realm_user_credentials(id, realm_id, realm_user_id, password_hash, status)
         VALUES($1, $2, $3, $4, 'active')",
    )
    .bind(new_id("rucr"))
    .bind(&realm_id)
    .bind(&realm_user_id)
    .bind(password_hash)
    .execute(&mut **transaction)
    .await?;

    // A claimed User becomes usable, and the address they proved control of becomes verified.
    sqlx::query(
        "UPDATE realm_users
         SET status=CASE WHEN status='claim_required' THEN 'active' ELSE status END,
             security_revision=security_revision+1, revision=revision+1, updated_at=NOW()
         WHERE realm_id=$1 AND id=$2",
    )
    .bind(&realm_id)
    .bind(&realm_user_id)
    .execute(&mut **transaction)
    .await?;

    sqlx::query(
        "UPDATE realm_user_identifiers SET verified_at=NOW(), updated_at=NOW()
         WHERE realm_id=$1 AND realm_user_id=$2 AND is_primary AND verified_at IS NULL",
    )
    .bind(&realm_id)
    .bind(&realm_user_id)
    .execute(&mut **transaction)
    .await?;

    sqlx::query(
        "UPDATE realm_user_sessions
         SET revoked_at=NOW(), revocation_reason='credential_change'
         WHERE realm_id=$1 AND realm_user_id=$2 AND revoked_at IS NULL",
    )
    .bind(&realm_id)
    .bind(&realm_user_id)
    .execute(&mut **transaction)
    .await?;

    sqlx::query("UPDATE realm_credential_recoveries SET consumed_at=NOW() WHERE id=$1")
        .bind(&recovery_id)
        .execute(&mut **transaction)
        .await?;

    Ok((realm_id, realm_user_id))
}

/// Sets a Realm User's lifecycle, revoking sessions when they lose the ability to sign in.
pub(crate) async fn set_realm_user_lifecycle(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    realm_id: &str,
    realm_user_id: &str,
    status: &str,
    expected_revision: i64,
) -> Result<i64, KernelError> {
    sqlx::query("SELECT id FROM realms WHERE id=$1 FOR NO KEY UPDATE")
        .bind(realm_id)
        .execute(&mut **transaction)
        .await?;
    let current: Option<(i64, String)> = sqlx::query_as(
        "SELECT revision, status FROM realm_users WHERE realm_id=$1 AND id=$2 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(realm_id)
    .bind(realm_user_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let (revision, current_status) = current.ok_or_else(|| KernelError::not_found("realm user"))?;
    if revision != expected_revision {
        return Err(KernelError::revision_conflict(
            "the realm user changed since it was read",
            revision,
        ));
    }
    // A claimed User cannot be activated by an administrator: only the recovery they complete
    // themselves may do that. Activating them here would produce a User with no credential and no
    // remaining signal that one is missing.
    if current_status == "claim_required" && status == "active" {
        return Err(KernelError::conflict(
            "a claim_required user becomes active through credential recovery",
        ));
    }

    let revision: i64 = sqlx::query_scalar(
        "UPDATE realm_users
         SET status=$3,
             disabled_at=CASE WHEN $3='disabled' THEN COALESCE(disabled_at, NOW()) ELSE NULL END,
             revision=revision+1,
             security_revision=CASE WHEN $3='disabled' THEN security_revision+1
                                    ELSE security_revision END,
             updated_at=NOW()
         WHERE realm_id=$1 AND id=$2
         RETURNING revision",
    )
    .bind(realm_id)
    .bind(realm_user_id)
    .bind(status)
    .fetch_one(&mut **transaction)
    .await?;

    if status == "disabled" {
        sqlx::query(
            "UPDATE realm_user_sessions
             SET revoked_at=NOW(), revocation_reason='lifecycle_change'
             WHERE realm_id=$1 AND realm_user_id=$2 AND revoked_at IS NULL",
        )
        .bind(realm_id)
        .bind(realm_user_id)
        .execute(&mut **transaction)
        .await?;
    }

    Ok(revision)
}

// ---------------------------------------------------------------------------
// Managed handlers
// ---------------------------------------------------------------------------

/// Resolves management authority over one Realm, in either deployment mode.
///
/// `tenant_id` is `Some` in managed mode and `None` in standalone. That is the **only** difference
/// between the two, and it lives here rather than in every handler: Realm administration behaviour
/// is identical in both modes, so both compose the same routers over this one seam (9.8).
///
/// Managed mode checks two things, and both matter: the permission must cover this Realm, and the
/// Realm must belong to this Tenant. Checking only the first would let a Tenant-wide grant reach a
/// Realm somebody else owns.
///
/// Standalone mode has no Tenant and no resource set. Its administrator holds a direct Realm
/// mapping over the one configured Realm (9.5), which is a distinct shape in `user_role_mappings`
/// rather than a Tenant mapping with the Tenant fields left null.
pub(crate) async fn require_realm_authority(
    executor: &mut sqlx::PgConnection,
    context: &ManagementRequestContext,
    tenant_id: Option<&str>,
    realm_id: &str,
    permission: ConsolePermission,
) -> Result<(), KernelError> {
    let Some(tenant_id) = tenant_id else {
        return require_standalone_realm_authority(executor, context, realm_id, permission).await;
    };

    require_permission(
        &mut *executor,
        context,
        tenant_id,
        permission,
        AuthorityTarget::Realm(realm_id),
    )
    .await?;

    let owned: Option<String> = sqlx::query_scalar(
        "SELECT realm_id FROM tenant_realm_mappings WHERE tenant_id=$1 AND realm_id=$2",
    )
    .bind(tenant_id)
    .bind(realm_id)
    .fetch_optional(&mut *executor)
    .await?;
    owned
        .map(|_| ())
        .ok_or_else(|| KernelError::not_found("realm"))
}

/// Standalone authority: a direct Realm role mapping, or deployment-wide platform authority.
async fn require_standalone_realm_authority(
    executor: &mut sqlx::PgConnection,
    context: &ManagementRequestContext,
    realm_id: &str,
    permission: ConsolePermission,
) -> Result<(), KernelError> {
    let held: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM user_role_mappings urm
            JOIN role_permission_mappings rpm ON rpm.role_id = urm.role_id
            WHERE urm.user_id=$1 AND urm.revoked_at IS NULL
              AND (urm.expires_at IS NULL OR urm.expires_at > NOW())
              AND rpm.permission_code=$3
              AND (urm.realm_id=$2 OR urm.platform_scoped)
         )",
    )
    .bind(&context.user_id)
    .bind(realm_id)
    .bind(permission.canonical_code())
    .fetch_one(&mut *executor)
    .await?;

    if held {
        Ok(())
    } else {
        Err(KernelError::not_found("realm"))
    }
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct CreateRealmUserRequest {
    display_name: String,
    email: String,
}

#[derive(serde::Deserialize)]
struct RealmPath {
    tenant_id: Option<String>,
    realm_id: String,
}

#[derive(serde::Deserialize)]
struct RealmUserPath {
    tenant_id: Option<String>,
    realm_id: String,
    realm_user_id: String,
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct ProvisionManagementUserRequest {
    user_id: String,
}

/// Copies only verified profile information into a new Realm-local identity. There is deliberately
/// no foreign key or durable mapping between the management and application identity planes.
#[utoipa::path(post, path = "/tenants/{tenant_id}/realms/{realm_id}/provision-management-user", operation_id = "realm_identity_provision_management_user", params(("tenant_id" = String, Path), ("realm_id" = String, Path)), request_body = ProvisionManagementUserRequest, responses((status = 201, description = "Success", body = RealmUserSummary), (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse), (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse), (status = 409, description = "Conflicting revision or state", body = crate::contracts::errors::ControlErrorResponse)), security(("managementSession" = [])))]
async fn provision_management_user(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
    Json(input): Json<ProvisionManagementUserRequest>,
) -> Result<(StatusCode, HeaderMap, Json<RealmUserSummary>), KernelError> {
    let tenant_id = tenant_id.ok_or_else(|| KernelError::not_found("realm"))?;
    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        Some(&tenant_id),
        &realm_id,
        ConsolePermission::UserManage,
    )
    .await?;
    let profile: Option<(String, String)> = sqlx::query_as(
        "SELECT u.display_name, i.value
         FROM tenant_user_mappings m JOIN users u ON u.id=m.user_id
         JOIN user_identifiers i ON i.user_id=u.id AND i.is_primary AND i.verified_at IS NOT NULL AND i.disabled_at IS NULL
         WHERE m.tenant_id=$1 AND m.user_id=$2 AND m.status='active' AND u.status='active'",
    ).bind(&tenant_id).bind(&input.user_id).fetch_optional(&mut *transaction).await?;
    let (display_name, email) = profile.ok_or_else(|| KernelError::not_found("management user"))?;
    let email = NormalizedIdentifier::parse_email(&email)?;
    let realm_user_id =
        create_realm_user(&mut transaction, &realm_id, &display_name, &email).await?;
    let token =
        start_credential_recovery(&state, &mut transaction, &realm_id, &realm_user_id).await?;
    audit(
        &mut transaction,
        &context,
        Some(&tenant_id),
        &realm_id,
        "realm_user.provisioned_from_management",
        &realm_user_id,
    )
    .await?;
    let mut summary = load_realm_user(&mut transaction, &realm_id, &realm_user_id).await?;
    transaction.commit().await?;
    let mut action_url = state
        .security()
        .public_ui_origin
        .clone()
        .ok_or_else(|| KernelError::configuration("public UI origin is unavailable"))?;
    action_url.set_path("/recover");
    action_url.query_pairs_mut().append_pair("token", &token);
    // The Realm User already exists and committed: a delivery failure here must not surface as a
    // request error, or a retry with the same email hits a uniqueness conflict against the row
    // that already exists. Report the failure through `delivery` instead; the console can offer
    // an explicit resend (which reuses this same activation-issuance path via `start_recovery`).
    if state
        .communication()
        .send(&crate::communication::Communication {
            kind: crate::communication::CommunicationKind::AccessInvitation,
            recipient: email.display().to_owned(),
            action_url: action_url.into(),
        })
        .is_err()
    {
        summary.delivery = DeliveryStatus::Failed;
    }
    Ok((StatusCode::CREATED, no_store_headers(), Json(summary)))
}

#[utoipa::path(
    post, path = "/tenants/{tenant_id}/realms/{realm_id}/users", operation_id = "realm_identity_create_user", tag = "realm_identity",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path)),
    request_body = CreateRealmUserRequest,
    responses(
        (status = 201, description = "Success", body = RealmUserSummary),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security(("managementSession" = []))
)]
async fn create_user(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
    Json(input): Json<CreateRealmUserRequest>,
) -> Result<(StatusCode, HeaderMap, Json<RealmUserSummary>), KernelError> {
    let display_name = validate_name(&input.display_name)?;
    let email = NormalizedIdentifier::parse_email(&input.email)?;

    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::UserManage,
    )
    .await?;

    let realm_user_id =
        create_realm_user(&mut transaction, &realm_id, &display_name, &email).await?;
    // A newly provisioned Realm identity is claim-required. Issue its one-hour, Realm-bound
    // activation/recovery link through the configured sink; no management credential is copied
    // or made valid in this identity plane.
    let activation_token =
        start_credential_recovery(&state, &mut transaction, &realm_id, &realm_user_id).await?;
    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        "realm_user.created",
        &realm_user_id,
    )
    .await?;
    let mut summary = load_realm_user(&mut transaction, &realm_id, &realm_user_id).await?;
    transaction.commit().await?;

    let mut activation_url = state
        .security()
        .public_ui_origin
        .clone()
        .ok_or_else(|| KernelError::configuration("public UI origin is unavailable"))?;
    activation_url.set_path("/recover");
    activation_url
        .query_pairs_mut()
        .append_pair("token", &activation_token);
    // `ENVIRONMENT=local` selects DevelopmentLogCommunication in configuration. Non-local mode
    // has no console fallback: DisabledCommunication returns a bounded delivery error instead.
    // The Realm User row already committed above, so a delivery failure here must not surface as
    // a request error — a retry against the same email would otherwise hit a uniqueness conflict
    // on a row that already exists. Report it through `delivery` instead; the console can offer
    // an explicit resend via `start_recovery`, which reuses this same activation-issuance path.
    if state
        .communication()
        .send(&crate::communication::Communication {
            kind: crate::communication::CommunicationKind::AccessInvitation,
            recipient: email.display().to_owned(),
            action_url: activation_url.into(),
        })
        .is_err()
    {
        summary.delivery = DeliveryStatus::Failed;
    }

    Ok((StatusCode::CREATED, no_store_headers(), Json(summary)))
}

#[derive(serde::Serialize, utoipa::ToSchema)]
#[schema(as = RealmUserDirectory)]
struct EntityDirectory {
    items: Vec<RealmUserSummary>,
    next_cursor: Option<String>,
}
#[utoipa::path(get,path="/tenants/{tenant_id}/realms/{realm_id}/users/directory",operation_id="realm_identity_directory",params(("tenant_id"=String,Path),("realm_id"=String,Path),DirectoryQuery),responses((status=200,description="Authorized directory",body=EntityDirectory),(status=404,description="Unavailable",body=crate::contracts::errors::ControlErrorResponse)),security(("managementSession"=[])))]
async fn entity_directory(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
    Query(query): Query<DirectoryQuery>,
) -> Result<(HeaderMap, Json<EntityDirectory>), KernelError> {
    let mut tx = state.db().begin().await?;
    require_realm_authority(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::UserRead,
    )
    .await?;
    let page = query.validate("realm-users", &realm_id, &["active", "disabled"])?;
    let mut sql = sqlx::QueryBuilder::new(
        "SELECT id,display_name,status,revision,has_active_credential FROM (",
    );
    sql.push(USER_SELECT)
        .push(" WHERE u.deleted_at IS NULL AND u.realm_id=")
        .push_bind(&realm_id)
        .push(") directory WHERE true");
    page.append_columns(&mut sql, "display_name", "id");
    let mut rows = sql
        .build_query_as::<RealmUserRow>()
        .fetch_all(&mut *tx)
        .await?;
    let more = rows.len() > page.limit;
    rows.truncate(page.limit);
    let next_cursor = if more {
        rows.last()
            .map(|r| page.cursor(&r.display_name, &r.id))
            .transpose()?
    } else {
        None
    };
    let ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
    let identifiers = load_identifiers(&mut tx, &realm_id, &ids).await?;
    let items = rows
        .into_iter()
        .map(|r| into_summary(r, &realm_id, &identifiers))
        .collect();
    tx.commit().await?;
    Ok((
        no_store_headers(),
        Json(EntityDirectory { items, next_cursor }),
    ))
}
#[utoipa::path(
    get, path = "/tenants/{tenant_id}/realms/{realm_id}/users", operation_id = "realm_identity_list_users", tag = "realm_identity",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path)),
    responses(
        (status = 200, description = "Success", body = Vec<RealmUserSummary>),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security(("managementSession" = []))
)]
async fn list_users(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmPath {
        tenant_id,
        realm_id,
    }): Path<RealmPath>,
) -> Result<(HeaderMap, Json<Vec<RealmUserSummary>>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_realm_authority(
        &mut connection,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::UserRead,
    )
    .await?;

    let query = format!(
        "{USER_SELECT} WHERE u.deleted_at IS NULL AND u.realm_id=$1 ORDER BY u.display_name, u.id LIMIT $2"
    );
    let rows: Vec<RealmUserRow> = sqlx::query_as(&query)
        .bind(&realm_id)
        .bind(MAX_REALM_USERS)
        .fetch_all(&mut *connection)
        .await?;

    let ids: Vec<String> = rows.iter().map(|row| row.id.clone()).collect();
    let identifiers = load_identifiers(&mut connection, &realm_id, &ids).await?;

    Ok((
        no_store_headers(),
        Json(
            rows.into_iter()
                .map(|row| into_summary(row, &realm_id, &identifiers))
                .collect(),
        ),
    ))
}

#[utoipa::path(
    get, path = "/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}", operation_id = "realm_identity_read_user", tag = "realm_identity",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("realm_user_id" = String, Path)),
    responses(
        (status = 200, description = "Success", body = RealmUserSummary),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security(("managementSession" = []))
)]
async fn read_user(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmUserPath {
        tenant_id,
        realm_id,
        realm_user_id,
    }): Path<RealmUserPath>,
) -> Result<(HeaderMap, Json<RealmUserSummary>), KernelError> {
    let mut connection = state.db().acquire().await?;
    require_realm_authority(
        &mut connection,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::UserRead,
    )
    .await?;
    let summary = load_realm_user(&mut connection, &realm_id, &realm_user_id).await?;
    Ok((no_store_headers(), Json(summary)))
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct UpdateRealmUserRequest {
    expected_revision: i64,
    display_name: Option<String>,
    status: Option<String>,
}

#[utoipa::path(patch, path = "/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}",
 params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("realm_user_id" = String, Path)),
 request_body = UpdateRealmUserRequest, responses((status = 200, description = "Success", body = RealmUserSummary)), security(("managementSession" = [])))]
async fn update_user(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmUserPath {
        tenant_id,
        realm_id,
        realm_user_id,
    }): Path<RealmUserPath>,
    Json(input): Json<UpdateRealmUserRequest>,
) -> Result<(HeaderMap, Json<RealmUserSummary>), KernelError> {
    let display_name = input
        .display_name
        .as_deref()
        .map(validate_name)
        .transpose()?;
    if let Some(status) = &input.status
        && !matches!(status.as_str(), "active" | "disabled")
    {
        return Err(KernelError::field_validation(
            "status",
            "status must be active or disabled",
        ));
    }

    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::UserManage,
    )
    .await?;

    let renamed = display_name.is_some();
    if let Some(display_name) = display_name {
        let updated = sqlx::query(
            "UPDATE realm_users SET display_name=$3, revision=revision+1, updated_at=NOW()
             WHERE realm_id=$1 AND id=$2 AND deleted_at IS NULL AND revision=$4",
        )
        .bind(&realm_id)
        .bind(&realm_user_id)
        .bind(&display_name)
        .bind(input.expected_revision)
        .execute(&mut *transaction)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(KernelError::revision_conflict(
                "the realm user changed since it was read",
                input.expected_revision,
            ));
        }
    }

    if let Some(status) = &input.status {
        // A combined rename and lifecycle change must not be rejected by its own first half, so
        // the lifecycle step expects the revision the rename just produced.
        let expected = if renamed {
            input.expected_revision + 1
        } else {
            input.expected_revision
        };
        set_realm_user_lifecycle(
            &mut transaction,
            &realm_id,
            &realm_user_id,
            status,
            expected,
        )
        .await?;
    }

    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        "realm_user.updated",
        &realm_user_id,
    )
    .await?;
    let summary = load_realm_user(&mut transaction, &realm_id, &realm_user_id).await?;
    transaction.commit().await?;
    Ok((no_store_headers(), Json(summary)))
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = AddRealmIdentifierRequest)]
struct AddIdentifierRequest {
    kind: String,
    value: String,
}

#[utoipa::path(post, path = "/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}/identifiers",
 params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("realm_user_id" = String, Path)),
 request_body = AddIdentifierRequest, responses((status = 201, description = "Success", body = RealmUserSummary)), security(("managementSession" = [])))]
async fn add_identifier(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmUserPath {
        tenant_id,
        realm_id,
        realm_user_id,
    }): Path<RealmUserPath>,
    Json(input): Json<AddIdentifierRequest>,
) -> Result<(StatusCode, HeaderMap, Json<RealmUserSummary>), KernelError> {
    let normalized = match input.kind.as_str() {
        "email" => NormalizedIdentifier::parse_email(&input.value)?
            .normalized()
            .to_owned(),
        "username" => {
            let trimmed = input.value.trim().to_lowercase();
            if trimmed.is_empty() || trimmed.len() > 320 {
                return Err(KernelError::field_validation("value", "value is invalid"));
            }
            trimmed
        }
        _ => {
            return Err(KernelError::field_validation(
                "kind",
                "kind must be email or username",
            ));
        }
    };

    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::UserManage,
    )
    .await?;
    // Confirms the User is in this Realm before naming it in the insert.
    load_realm_user(&mut transaction, &realm_id, &realm_user_id).await?;

    sqlx::query(
        "INSERT INTO realm_user_identifiers(
            id, realm_id, realm_user_id, kind, value, normalized_value, is_primary
         ) VALUES($1, $2, $3, $4, $5, $6, FALSE)",
    )
    .bind(new_id("ruid"))
    .bind(&realm_id)
    .bind(&realm_user_id)
    .bind(&input.kind)
    .bind(&normalized)
    .bind(&normalized)
    .execute(&mut *transaction)
    .await
    .map_err(|error| {
        KernelError::from_write(error, "that identifier is already used in this realm")
    })?;

    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        "realm_user_identifier.added",
        &realm_user_id,
    )
    .await?;
    let summary = load_realm_user(&mut transaction, &realm_id, &realm_user_id).await?;
    transaction.commit().await?;
    Ok((StatusCode::CREATED, no_store_headers(), Json(summary)))
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct RecoveryStarted {
    realm_user_id: String,
    expires_in_seconds: i64,
    delivery: DeliveryStatus,
}

#[utoipa::path(
    post, path = "/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}/recovery", operation_id = "realm_identity_start_recovery", tag = "realm_identity",
    params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("realm_user_id" = String, Path)),
    responses(
        (status = 200, description = "Success", body = RecoveryStarted),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security(("managementSession" = []))
)]
async fn start_recovery(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmUserPath {
        tenant_id,
        realm_id,
        realm_user_id,
    }): Path<RealmUserPath>,
) -> Result<(HeaderMap, Json<RecoveryStarted>), KernelError> {
    let mut transaction = state.db().begin().await?;
    require_realm_authority(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::UserCredentialsManage,
    )
    .await?;
    let user = load_realm_user(&mut transaction, &realm_id, &realm_user_id).await?;

    let token =
        start_credential_recovery(&state, &mut transaction, &realm_id, &realm_user_id).await?;

    // The token goes to the Realm User's own address and never into the administrator's response:
    // an administrator may start a recovery and must not be able to complete one.
    let recipient = user
        .identifiers
        .iter()
        .find(|identifier| identifier.is_primary && identifier.kind == "email")
        .ok_or_else(|| KernelError::conflict("the realm user has no primary email"))?;

    let mut url = state
        .security()
        .public_ui_origin
        .clone()
        .ok_or_else(|| KernelError::configuration("public UI origin is unavailable"))?;
    url.set_path("/recover");
    url.query_pairs_mut().append_pair("token", &token);
    let recipient = recipient.value.clone();

    audit(
        &mut transaction,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        "realm_user_recovery.started",
        &realm_user_id,
    )
    .await?;
    transaction.commit().await?;

    // The recovery token already committed: a delivery failure here must not fail the request —
    // the caller would otherwise have no way to tell a genuinely failed recovery start from one
    // whose link simply didn't arrive, and retrying this same resend action is exactly what
    // should happen next.
    let delivery = if state
        .communication()
        .send(&crate::communication::Communication {
            kind: crate::communication::CommunicationKind::AccessInvitation,
            recipient,
            action_url: url.into(),
        })
        .is_ok()
    {
        DeliveryStatus::Sent
    } else {
        DeliveryStatus::Failed
    };

    Ok((
        no_store_headers(),
        Json(RecoveryStarted {
            realm_user_id,
            expires_in_seconds: RECOVERY_TTL_SECONDS.into(),
            delivery,
        }),
    ))
}

#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
struct CompleteRecoveryRequest {
    token: SecretInput,
    password: SecretInput,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
struct RecoveryCompleted {
    realm_id: String,
    realm_user_id: String,
}

#[utoipa::path(
    post, path = "/realm/recovery/complete", operation_id = "realm_identity_complete_recovery", tag = "realm_identity",
    request_body = CompleteRecoveryRequest,
    responses(
        (status = 200, description = "Success", body = RecoveryCompleted),
        (status = 400, description = "Validation failure", body = crate::contracts::errors::ControlErrorResponse),
        (status = 401, description = "Authentication required", body = crate::contracts::errors::ControlErrorResponse),
        (status = 404, description = "Resource unavailable", body = crate::contracts::errors::ControlErrorResponse),
        (status = 409, description = "Configuration conflict", body = crate::contracts::errors::ControlErrorResponse),
        (status = 500, description = "Internal error", body = crate::contracts::errors::ControlErrorResponse),
    ), security()
)]
async fn complete_recovery(
    State(state): State<AppState>,
    Json(input): Json<CompleteRecoveryRequest>,
) -> Result<(HeaderMap, Json<RecoveryCompleted>), KernelError> {
    if input.token.0.len() > 512 {
        return Err(KernelError::invalid_credentials());
    }
    let mut transaction = state.db().begin().await?;
    let (realm_id, realm_user_id) =
        complete_credential_recovery(&state, &mut transaction, &input.token.0, &input.password.0)
            .await?;

    // An application-plane event: the Realm User acted, and no management identity is involved.
    // Recovery establishes a credential, not a session, so there is no session to attribute.
    plane_audit::append(
        &mut transaction,
        AuditActor::realm_session(&realm_user_id, None, &realm_id),
        AuditEvent::new(
            "realm_user_recovery.completed",
            AuditTarget::new("realm_user", &realm_user_id).in_realm(&realm_id),
        ),
    )
    .await?;
    transaction.commit().await?;

    Ok((
        no_store_headers(),
        Json(RecoveryCompleted {
            realm_id,
            realm_user_id,
        }),
    ))
}

/// A management actor acting on a Realm identity. The Realm User is the target, never the actor:
/// the CHECK on `plane_audit_events` makes the hybrid shape unrecordable.
async fn audit(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    context: &ManagementRequestContext,
    tenant_id: Option<&str>,
    realm_id: &str,
    event_type: &str,
    realm_user_id: &str,
) -> Result<(), KernelError> {
    plane_audit::append(
        transaction,
        AuditActor::management(context, tenant_id),
        AuditEvent::new(
            event_type,
            AuditTarget::new("realm_user", realm_user_id).in_realm(realm_id),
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
    use url::Url;

    use super::{public_router, router, standalone_router};
    use crate::{
        AppState,
        communication::TestCommunication,
        config::{DeploymentMode, SecurityConfig},
        management_identity::{
            require_management,
            tests::{decode, signup},
        },
    };

    const PASSWORD: &str = "correct horse battery";

    fn realm_app(pool: PgPool, communication: Arc<TestCommunication>) -> Router {
        let state = AppState::from_config(pool, SecurityConfig::for_tests("test"))
            .with_communication(communication);
        crate::management_identity::public_router()
            .merge(public_router())
            .merge(crate::realm_authentication::public_router())
            .merge(
                router()
                    .merge(crate::tenant_realms::router())
                    .layer(from_fn_with_state(state.clone(), require_management)),
            )
            .with_state(state)
    }

    fn standalone_app(pool: PgPool, communication: Arc<TestCommunication>) -> Router {
        let mut config = SecurityConfig::for_tests("test");
        config.deployment_mode = DeploymentMode::Standalone;
        config.standalone_realm_slug = Some("standalone".into());
        let state = AppState::from_config(pool, config).with_communication(communication);
        standalone_router()
            .layer(from_fn_with_state(state.clone(), require_management))
            .with_state(state)
    }

    async fn send(
        app: &Router,
        method: Method,
        uri: &str,
        session: Option<&str>,
        body: Option<Value>,
    ) -> Response<Body> {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(session) = session {
            request = request.header("cookie", format!("auth360_management_session={session}"));
        }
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

    /// Signs an owner up and gives them a Realm.
    async fn realm(
        app: &Router,
        communication: &TestCommunication,
        email: &str,
        slug: &str,
    ) -> (String, String, String) {
        let verified = signup(app, communication, email).await;
        let session = verified["session_handle"].as_str().unwrap().to_owned();
        let tenant = verified["tenant_id"].as_str().unwrap().to_owned();
        let created: Value = decode(
            send(
                app,
                Method::POST,
                &format!("/tenants/{tenant}/realms"),
                Some(&session),
                Some(json!({
                    "slug": slug,
                    "name": slug
                })),
            )
            .await,
        )
        .await;
        (session, tenant, created["id"].as_str().unwrap().to_owned())
    }

    async fn create_realm_user(
        app: &Router,
        session: &str,
        tenant: &str,
        realm_id: &str,
        email: &str,
    ) -> Value {
        let response = send(
            app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/users"),
            Some(session),
            Some(json!({ "display_name": "Ada", "email": email })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        decode(response).await
    }

    fn recovery_token(communication: &TestCommunication) -> String {
        let action_url = communication
            .messages()
            .into_iter()
            .rev()
            .find(|message| message.2.contains("/recover"))
            .expect("recovery message")
            .2;
        Url::parse(&action_url)
            .unwrap()
            .query_pairs()
            .find_map(|(name, value)| (name == "token").then(|| value.into_owned()))
            .expect("token")
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn deletion_retires_user_preserves_history_and_releases_email(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realm_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) = realm(
            &app,
            &communication,
            "owner-delete@example.com",
            "delete-users",
        )
        .await;
        let user =
            create_realm_user(&app, &session, &tenant, &realm_id, "delete@example.com").await;
        let id = user["id"].as_str().unwrap();

        let token = recovery_token(&communication);
        assert_eq!(
            send(
                &app,
                Method::POST,
                "/realm/recovery/complete",
                None,
                Some(json!({"token":token,"password":PASSWORD}))
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            send(
                &app,
                Method::POST,
                &format!("/realm/{realm_id}/authenticate"),
                None,
                Some(json!({"email":"delete@example.com","password":PASSWORD}))
            )
            .await
            .status(),
            StatusCode::OK
        );
        let (_, foreign_tenant, foreign_realm) = realm(
            &app,
            &communication,
            "foreign-delete@example.com",
            "foreign-delete",
        )
        .await;
        assert_eq!(
            send(
                &app,
                Method::DELETE,
                &format!("/tenants/{foreign_tenant}/realms/{foreign_realm}/users/{id}"),
                Some(&session),
                None
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        let path = format!("/tenants/{tenant}/realms/{realm_id}/users/{id}");
        assert_eq!(
            send(&app, Method::DELETE, &path, None, None).await.status(),
            StatusCode::UNAUTHORIZED
        );

        sqlx::query("INSERT INTO realm_groups(id,realm_id,name,slug,status,created_by_user_id) SELECT 'rgrp_delete_blocker',$1,'Blocker','blocker','active',id FROM users LIMIT 1")
            .bind(&realm_id).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO realm_group_user_mappings(id,realm_id,realm_group_id,realm_user_id,created_by_user_id) SELECT 'rgum_blocker',$1,'rgrp_delete_blocker',$2,id FROM users LIMIT 1")
            .bind(&realm_id).bind(id).execute(&pool).await.unwrap();
        assert_eq!(
            send(&app, Method::DELETE, &path, Some(&session), None)
                .await
                .status(),
            StatusCode::CONFLICT
        );
        sqlx::query("DELETE FROM realm_group_user_mappings WHERE realm_id=$1")
            .bind(&realm_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("CREATE FUNCTION fail_delete_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type='realm_user.deleted' THEN RAISE EXCEPTION 'test rollback'; END IF; RETURN NEW; END $$").execute(&pool).await.unwrap();
        sqlx::query("CREATE TRIGGER fail_delete_audit BEFORE INSERT ON plane_audit_events FOR EACH ROW EXECUTE FUNCTION fail_delete_audit()").execute(&pool).await.unwrap();
        assert_eq!(
            send(&app, Method::DELETE, &path, Some(&session), None)
                .await
                .status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            send(&app, Method::GET, &path, Some(&session), None)
                .await
                .status(),
            StatusCode::OK
        );
        sqlx::query("DROP TRIGGER fail_delete_audit ON plane_audit_events")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            send(&app, Method::DELETE, &path, Some(&session), None)
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            send(&app, Method::GET, &path, Some(&session), None)
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            send(&app, Method::DELETE, &path, Some(&session), None)
                .await
                .status(),
            StatusCode::NOT_FOUND
        );

        assert_eq!(
            send(
                &app,
                Method::POST,
                &format!("/realm/{realm_id}/authenticate"),
                None,
                Some(json!({"email":"delete@example.com","password":PASSWORD}))
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );
        let live: i64 = sqlx::query_scalar("SELECT count(*) FROM realm_user_sessions WHERE realm_user_id=$1 AND revoked_at IS NULL").bind(id).fetch_one(&pool).await.unwrap();
        assert_eq!(live, 0);
        let retired: bool = sqlx::query_scalar(
            "SELECT deleted_at IS NOT NULL AND status='disabled' FROM realm_users WHERE id=$1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(retired);
        assert!(
            sqlx::query("UPDATE realm_users SET status='active',disabled_at=NULL WHERE id=$1")
                .bind(id)
                .execute(&pool)
                .await
                .is_err()
        );
        let recreated =
            create_realm_user(&app, &session, &tenant, &realm_id, "delete@example.com").await;
        assert_ne!(recreated["id"], user["id"]);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn the_same_address_in_two_realms_is_two_unrelated_users(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realm_app(pool.clone(), communication.clone());
        let (first_session, first_tenant, first_realm) =
            realm(&app, &communication, "first@example.test", "first").await;
        let (second_session, second_tenant, second_realm) =
            realm(&app, &communication, "second@example.test", "second").await;

        let one = create_realm_user(
            &app,
            &first_session,
            &first_tenant,
            &first_realm,
            "ada@example.com",
        )
        .await;
        let two = create_realm_user(
            &app,
            &second_session,
            &second_tenant,
            &second_realm,
            "ada@example.com",
        )
        .await;
        assert_ne!(one["id"], two["id"]);
        assert_eq!(one["realm_id"], first_realm);
        assert_eq!(two["realm_id"], second_realm);

        // The same address twice inside one Realm is a conflict, because uniqueness is per Realm.
        let duplicate = send(
            &app,
            Method::POST,
            &format!("/tenants/{first_tenant}/realms/{first_realm}/users"),
            Some(&first_session),
            Some(json!({ "display_name": "Someone else", "email": "ada@example.com" })),
        )
        .await;
        assert_eq!(duplicate.status(), StatusCode::CONFLICT);

        // Neither Realm's directory shows the other's User.
        let listed: Value = decode(
            send(
                &app,
                Method::GET,
                &format!("/tenants/{first_tenant}/realms/{first_realm}/users"),
                Some(&first_session),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert_eq!(listed[0]["id"], one["id"]);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn standalone_realm_administrator_uses_the_shared_user_directory(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let managed = realm_app(pool.clone(), communication.clone());
        let (session, _tenant, realm_id) =
            realm(&managed, &communication, "admin@example.test", "standalone").await;
        let user_id: String = sqlx::query_scalar(
            "SELECT user_id FROM user_identifiers WHERE normalized_value='admin@example.test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO user_role_mappings(id, user_id, role_id, platform_scoped, realm_id)
             VALUES('urm_standalone_test', $1, 'rol_builtin_realm_administrator', FALSE, $2)",
        )
        .bind(user_id)
        .bind(&realm_id)
        .execute(&pool)
        .await
        .unwrap();

        let standalone = standalone_app(pool, communication);
        let response = send(
            &standalone,
            Method::POST,
            &format!("/realm/{realm_id}/users"),
            Some(&session),
            Some(json!({ "display_name": "Ada", "email": "ada@standalone.test" })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn management_user_provisioning_copies_only_verified_profile_data(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realm_app(pool.clone(), communication.clone());
        let verified = signup(&app, &communication, "provisioner@example.test").await;
        let session = verified["session_handle"].as_str().unwrap();
        let tenant = verified["tenant_id"].as_str().unwrap();
        let management_user_id = verified["user_id"].as_str().unwrap();
        let created: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms"),
                Some(session),
                Some(json!({
                    "slug": "provisioned",
                    "name": "Provisioned"
                })),
            )
            .await,
        )
        .await;
        let realm_id = created["id"].as_str().unwrap();

        let realm_user: Value = decode(
            send(
                &app,
                Method::POST,
                &format!("/tenants/{tenant}/realms/{realm_id}/provision-management-user"),
                Some(session),
                Some(json!({ "user_id": management_user_id })),
            )
            .await,
        )
        .await;
        assert_eq!(realm_user["status"], "claim_required");
        assert_eq!(
            realm_user["identifiers"][0]["value"],
            "provisioner@example.test"
        );
        assert_eq!(realm_user["has_active_credential"], false);
        let copied_user_id = realm_user["id"].as_str().unwrap();
        assert_ne!(copied_user_id, management_user_id);
        let cross_plane_links: i64 =
            sqlx::query_scalar("SELECT count(*) FROM realm_users WHERE id=$1 AND realm_id=$2")
                .bind(copied_user_id)
                .bind(realm_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(cross_plane_links, 1);
        assert!(communication.messages().iter().any(
            |message| message.0 == "access_invitation" && message.2.contains("/recover?token=")
        ));
    }

    /// A communication failure must not orphan the already-committed Realm User: creation still
    /// reports success (the row is real and usable), just with `delivery: "failed"`, and a
    /// subsequent resend against the same user succeeds without hitting the uniqueness conflict a
    /// failed retry-by-recreate would.
    #[sqlx::test(migrations = "./migrations")]
    async fn communication_failure_reports_delivery_failed_instead_of_orphaning_the_user(
        pool: PgPool,
    ) {
        let communication = Arc::new(TestCommunication::default());
        let app = realm_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) =
            realm(&app, &communication, "owner@example.test", "delivery").await;

        let failing_state = AppState::from_config(pool.clone(), SecurityConfig::for_tests("test"))
            .with_communication(Arc::new(crate::communication::FailingCommunication));
        let failing_app = router()
            .merge(crate::tenant_realms::router())
            .layer(from_fn_with_state(
                failing_state.clone(),
                require_management,
            ))
            .with_state(failing_state);

        let created = send(
            &failing_app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/users"),
            Some(&session),
            Some(json!({ "display_name": "Ada", "email": "ada@delivery.test" })),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);
        let created: Value = decode(created).await;
        assert_eq!(created["delivery"], "failed");
        let realm_user_id = created["id"].as_str().unwrap().to_owned();

        // Retrying the create against the same email must not be required, and would conflict if
        // it were attempted — the row already exists and is usable via resend instead.
        let duplicate = send(
            &failing_app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/users"),
            Some(&session),
            Some(json!({ "display_name": "Ada", "email": "ada@delivery.test" })),
        )
        .await;
        assert_eq!(duplicate.status(), StatusCode::CONFLICT);

        let resend = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/users/{realm_user_id}/recovery"),
            Some(&session),
            None,
        )
        .await;
        assert_eq!(resend.status(), StatusCode::OK);
        let resend: Value = decode(resend).await;
        assert_eq!(resend["delivery"], "sent");
        assert!(
            communication
                .messages()
                .iter()
                .any(|message| message.1 == "ada@delivery.test")
        );
    }

    /// The other half of the standalone seam. Tenant ownership is the managed shape of authority,
    /// and it must not reach the standalone surface: a Tenant mapping carries no `realm_id` and is
    /// not platform-scoped, so the only thing that opens `/realm/*` is the direct Realm mapping
    /// standalone bootstrap writes (9.5). Answering not-found rather than forbidden also keeps the
    /// standalone deployment from confirming that the Realm exists.
    #[sqlx::test(migrations = "./migrations")]
    async fn a_tenant_mapping_does_not_grant_standalone_realm_authority(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let managed = realm_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) =
            realm(&managed, &communication, "owner@example.test", "standalone").await;

        // The same session administers the Realm through the managed, Tenant-scoped surface.
        let through_tenant = send(
            &managed,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/users"),
            Some(&session),
            Some(json!({ "display_name": "Ada", "email": "ada@managed.test" })),
        )
        .await;
        assert_eq!(through_tenant.status(), StatusCode::CREATED);

        let standalone = standalone_app(pool, communication);
        let through_standalone = send(
            &standalone,
            Method::POST,
            &format!("/realm/{realm_id}/users"),
            Some(&session),
            Some(json!({ "display_name": "Grace", "email": "grace@standalone.test" })),
        )
        .await;
        assert_eq!(through_standalone.status(), StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_created_user_cannot_authenticate_until_they_claim_it(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realm_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) =
            realm(&app, &communication, "owner@example.test", "production").await;
        let user = create_realm_user(&app, &session, &tenant, &realm_id, "ada@example.com").await;
        let user_id = user["id"].as_str().unwrap();

        // An administrator creates the User but does not choose their password.
        assert_eq!(user["status"], "claim_required");
        assert_eq!(user["has_active_credential"], false);
        let credentials: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM realm_user_credentials WHERE realm_user_id=$1",
        )
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(credentials, 0);

        // Nor can they simply mark the User active: only the recovery does that.
        let forced = send(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/realms/{realm_id}/users/{user_id}"),
            Some(&session),
            Some(json!({ "expected_revision": 1, "status": "active" })),
        )
        .await;
        assert_eq!(forced.status(), StatusCode::CONFLICT);

        let started = send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/users/{user_id}/recovery"),
            Some(&session),
            None,
        )
        .await;
        assert_eq!(started.status(), StatusCode::OK);

        // The token was mailed to the Realm User, not returned to the administrator.
        let body: Value = decode(started).await;
        assert!(body.get("token").is_none());
        let token = recovery_token(&communication);
        let recipient = communication
            .messages()
            .into_iter()
            .rev()
            .find(|message| message.2.contains("/recover"))
            .unwrap()
            .1;
        assert_eq!(recipient, "ada@example.com");

        let completed = send(
            &app,
            Method::POST,
            "/realm/recovery/complete",
            None,
            Some(json!({ "token": token, "password": PASSWORD })),
        )
        .await;
        assert_eq!(completed.status(), StatusCode::OK);

        let after: Value = decode(
            send(
                &app,
                Method::GET,
                &format!("/tenants/{tenant}/realms/{realm_id}/users/{user_id}"),
                Some(&session),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(after["status"], "active");
        assert_eq!(after["has_active_credential"], true);
        assert_eq!(
            after["identifiers"][0]["verified"], true,
            "completing recovery proves control of the address"
        );

        // The link is single use.
        let replay = send(
            &app,
            Method::POST,
            "/realm/recovery/complete",
            None,
            Some(json!({ "token": token, "password": PASSWORD })),
        )
        .await;
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_realm_credential_is_not_a_management_credential(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realm_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) =
            realm(&app, &communication, "owner@example.test", "production").await;
        let user = create_realm_user(&app, &session, &tenant, &realm_id, "ada@example.com").await;
        let user_id = user["id"].as_str().unwrap();

        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/users/{user_id}/recovery"),
            Some(&session),
            None,
        )
        .await;
        let token = recovery_token(&communication);
        send(
            &app,
            Method::POST,
            "/realm/recovery/complete",
            None,
            Some(json!({ "token": token, "password": PASSWORD })),
        )
        .await;

        // The management owner and the Realm User chose the same password. The stored hashes must
        // still differ, because the peppers differ — one plane's credential cannot be replayed
        // into the other even with identical input.
        let realm_hash: String = sqlx::query_scalar(
            "SELECT password_hash FROM realm_user_credentials WHERE realm_user_id=$1",
        )
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let management_hash: String = sqlx::query_scalar(
            "SELECT c.password_hash FROM user_credentials c
             JOIN user_identifiers i ON i.user_id = c.user_id
             WHERE i.normalized_value='owner@example.test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_ne!(realm_hash, management_hash);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_foreign_realms_users_are_not_reachable(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realm_app(pool.clone(), communication.clone());
        let (first_session, first_tenant, first_realm) =
            realm(&app, &communication, "first@example.test", "first").await;
        let (second_session, second_tenant, _) =
            realm(&app, &communication, "second@example.test", "second").await;
        let user = create_realm_user(
            &app,
            &first_session,
            &first_tenant,
            &first_realm,
            "ada@example.com",
        )
        .await;
        let user_id = user["id"].as_str().unwrap();

        // Addressing another Tenant's Realm through your own Tenant: the Realm exists, but is not
        // owned here, and the answer says nothing more than that.
        let through_own_tenant = send(
            &app,
            Method::GET,
            &format!("/tenants/{second_tenant}/realms/{first_realm}/users/{user_id}"),
            Some(&second_session),
            None,
        )
        .await;
        assert_eq!(through_own_tenant.status(), StatusCode::NOT_FOUND);

        // Addressing the owning Tenant without authority over it.
        let through_owning_tenant = send(
            &app,
            Method::GET,
            &format!("/tenants/{first_tenant}/realms/{first_realm}/users/{user_id}"),
            Some(&second_session),
            None,
        )
        .await;
        assert_eq!(through_owning_tenant.status(), StatusCode::NOT_FOUND);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn disabling_a_user_revokes_their_sessions_and_blocks_recovery(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realm_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) =
            realm(&app, &communication, "owner@example.test", "production").await;
        let user = create_realm_user(&app, &session, &tenant, &realm_id, "ada@example.com").await;
        let user_id = user["id"].as_str().unwrap();

        // Claim the account, then stand a session up directly: 7.2 owns login.
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/users/{user_id}/recovery"),
            Some(&session),
            None,
        )
        .await;
        let token = recovery_token(&communication);
        send(
            &app,
            Method::POST,
            "/realm/recovery/complete",
            None,
            Some(json!({ "token": token, "password": PASSWORD })),
        )
        .await;

        sqlx::query(
            "INSERT INTO realm_user_sessions(
                id, realm_id, realm_user_id, handle_verifier, authentication_method,
                security_revision, expires_at
             ) VALUES('russ_test', $1, $2, decode(repeat('ab', 32), 'hex'), 'password', 1,
                      NOW()+INTERVAL '1 hour')",
        )
        .bind(&realm_id)
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

        let revision: i64 = sqlx::query_scalar("SELECT revision FROM realm_users WHERE id=$1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        let disabled = send(
            &app,
            Method::PATCH,
            &format!("/tenants/{tenant}/realms/{realm_id}/users/{user_id}"),
            Some(&session),
            Some(json!({ "expected_revision": revision, "status": "disabled" })),
        )
        .await;
        assert_eq!(disabled.status(), StatusCode::OK);

        let reason: Option<String> = sqlx::query_scalar(
            "SELECT revocation_reason FROM realm_user_sessions WHERE id='russ_test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(reason.as_deref(), Some("lifecycle_change"));

        // A disabled User does not get back in by proving control of their mailbox.
        send(
            &app,
            Method::POST,
            &format!("/tenants/{tenant}/realms/{realm_id}/users/{user_id}/recovery"),
            Some(&session),
            None,
        )
        .await;
        let token = recovery_token(&communication);
        let refused = send(
            &app,
            Method::POST,
            "/realm/recovery/complete",
            None,
            Some(json!({ "token": token, "password": PASSWORD })),
        )
        .await;
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_resend_invalidates_the_previous_recovery_link(pool: PgPool) {
        let communication = Arc::new(TestCommunication::default());
        let app = realm_app(pool.clone(), communication.clone());
        let (session, tenant, realm_id) =
            realm(&app, &communication, "owner@example.test", "production").await;
        let user = create_realm_user(&app, &session, &tenant, &realm_id, "ada@example.com").await;
        let user_id = user["id"].as_str().unwrap();

        let recovery_uri = format!("/tenants/{tenant}/realms/{realm_id}/users/{user_id}/recovery");
        send(&app, Method::POST, &recovery_uri, Some(&session), None).await;
        let first = recovery_token(&communication);
        send(&app, Method::POST, &recovery_uri, Some(&session), None).await;
        let second = recovery_token(&communication);
        assert_ne!(first, second);

        let stale = send(
            &app,
            Method::POST,
            "/realm/recovery/complete",
            None,
            Some(json!({ "token": first, "password": PASSWORD })),
        )
        .await;
        assert_eq!(stale.status(), StatusCode::UNAUTHORIZED);

        let live = send(
            &app,
            Method::POST,
            "/realm/recovery/complete",
            None,
            Some(json!({ "token": second, "password": PASSWORD })),
        )
        .await;
        assert_eq!(live.status(), StatusCode::OK);

        let live_rows: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM realm_credential_recoveries WHERE consumed_at IS NULL",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(live_rows, 0);
    }
}

#[utoipa::path(delete, path = "/tenants/{tenant_id}/realms/{realm_id}/users/{realm_user_id}",
 params(("tenant_id" = String, Path), ("realm_id" = String, Path), ("realm_user_id" = String, Path)),
 responses((status = 204, description = "Deleted"), (status = 404, description = "Not found"), (status = 409, description = "Remove assignments first")), security(("managementSession" = [])))]
async fn delete_user(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementRequestContext>,
    Path(RealmUserPath {
        tenant_id,
        realm_id,
        realm_user_id,
    }): Path<RealmUserPath>,
) -> Result<StatusCode, KernelError> {
    let mut tx = state.db().begin().await?;
    require_realm_authority(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        ConsolePermission::UserManage,
    )
    .await?;
    crate::realm_retirement::retire(&mut tx, &realm_id, &realm_user_id, false).await?;
    audit(
        &mut tx,
        &context,
        tenant_id.as_deref(),
        &realm_id,
        "realm_user.deleted",
        &realm_user_id,
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
